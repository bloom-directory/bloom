use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness,
};
use bloom_bitcoin::{EsploraUtxo, FeeEstimates};
use k256::elliptic_curve::sec1::ToSec1Point as _;
use k256::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha256};

use crate::types::{BitcoinAmount, BitcoinFeeRate, BitcoinOutpoint};

/// Maximum inputs per Bitcoin transaction (matches local Signer batch limit 32).
pub const MAX_INPUTS: usize = 32;
/// Standard Bitcoin Core mempool ancestor chain limit.
pub const MAX_ANCESTOR_DEPTH: u32 = 25;
pub const MIN_FEE_RATE_SAT_VB: u64 = 1;
pub const MAX_FEE_RATE_SAT_VB: u64 = 500;
pub const MAX_FEE_SATS: u64 = 1_000_000;
/// Conservative P2WPKH witness byte size per input.
const P2WPKH_WITNESS_BYTES_PER_INPUT: u64 = 108;

/// Format satoshis as a decimal BTC string with 8 fractional digits.
pub fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

/// Parse user-supplied Bitcoin amount: `"all"`, `"100000 sats"`, `"0.001 BTC"`, or `"0.001"`.
pub fn parse_amount(raw: &str) -> Result<BitcoinAmount, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("amount must not be empty".into());
    }
    if trimmed.eq_ignore_ascii_case("all") || trimmed.eq_ignore_ascii_case("max") {
        return Ok(BitcoinAmount::All);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(num) = lower
        .strip_suffix("sats")
        .or_else(|| lower.strip_suffix("sat"))
    {
        let sats: u64 = num
            .trim()
            .replace('_', "")
            .parse()
            .map_err(|_| format!("invalid satoshi amount '{raw}'"))?;
        if sats == 0 {
            return Err("amount must be greater than zero".into());
        }
        return Ok(BitcoinAmount::Sats(sats));
    }
    let btc_str = lower
        .strip_suffix("btc")
        .unwrap_or(&lower)
        .trim()
        .replace('_', "");
    let sats = parse_btc_decimal_to_sats(&btc_str)?;
    if sats == 0 {
        return Err("amount must be greater than zero".into());
    }
    Ok(BitcoinAmount::Sats(sats))
}

fn parse_btc_decimal_to_sats(s: &str) -> Result<u64, String> {
    if s.is_empty() {
        return Err(format!("invalid BTC amount '{s}'"));
    }
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() {
                return Err(format!("invalid BTC amount '{s}'"));
            }
            (w, f)
        }
        None => (s, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid BTC amount '{s}'"));
    }
    if frac_str.len() > 8 {
        return Err(format!("BTC amount '{s}' has more than 8 decimal places"));
    }
    let whole: u64 = whole_str
        .parse()
        .map_err(|_| format!("invalid BTC amount '{s}'"))?;
    let frac: u64 = if frac_str.is_empty() {
        0
    } else {
        let padded = format!("{frac_str:0<8}");
        padded
            .parse()
            .map_err(|_| format!("invalid BTC amount '{s}'"))?
    };
    whole
        .checked_mul(100_000_000)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| format!("BTC amount '{s}' overflows satoshis"))
}

pub fn parse_fee_rate(raw: Option<&str>) -> Result<BitcoinFeeRate, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(BitcoinFeeRate::Fast);
    };
    match raw.to_ascii_lowercase().as_str() {
        "fast" => Ok(BitcoinFeeRate::Fast),
        "medium" | "normal" => Ok(BitcoinFeeRate::Medium),
        "slow" => Ok(BitcoinFeeRate::Slow),
        other => {
            let digits = other
                .strip_suffix("sat/vb")
                .or_else(|| other.strip_suffix("sats/vb"))
                .unwrap_or(other)
                .trim();
            let rate: u64 = digits
                .parse()
                .map_err(|_| format!("invalid fee_rate '{raw}'"))?;
            if !(MIN_FEE_RATE_SAT_VB..=MAX_FEE_RATE_SAT_VB).contains(&rate) {
                return Err(format!(
                    "fee_rate {rate} sat/vB is outside {MIN_FEE_RATE_SAT_VB}..={MAX_FEE_RATE_SAT_VB}"
                ));
            }
            Ok(BitcoinFeeRate::SatPerVb(rate))
        }
    }
}

pub fn resolve_fee_rate_sat_vb(choice: BitcoinFeeRate, estimates: &FeeEstimates) -> u64 {
    let raw = match choice {
        BitcoinFeeRate::Fast => estimates.fast_sat_vb.max(2),
        BitcoinFeeRate::Medium => estimates.medium_sat_vb.max(1),
        BitcoinFeeRate::Slow => estimates.slow_sat_vb.max(1),
        BitcoinFeeRate::SatPerVb(rate) => rate,
    };
    raw.clamp(MIN_FEE_RATE_SAT_VB, MAX_FEE_RATE_SAT_VB)
}

pub fn secp256k1_compressed_from_spki(spki_der: &[u8]) -> Result<[u8; 33], String> {
    let pk = k256::PublicKey::from_public_key_der(spki_der)
        .map_err(|e| format!("invalid secp256k1 SPKI DER: {e}"))?;
    let compressed = pk.to_sec1_point(true);
    compressed
        .as_bytes()
        .try_into()
        .map_err(|_| "compressed secp256k1 point must be 33 bytes".into())
}

pub fn derive_p2wpkh_address(compressed_pubkey: &[u8; 33]) -> Result<String, String> {
    let pk = CompressedPublicKey::from_slice(compressed_pubkey)
        .map_err(|e| format!("invalid compressed pubkey: {e}"))?;
    Ok(Address::p2wpkh(&pk, Network::Bitcoin).to_string())
}

#[derive(Debug)]
pub struct BuiltUnsignedTx {
    pub unsigned_tx_hex: String,
    pub inputs: Vec<BitcoinOutpoint>,
    pub amount_sats: u64,
    pub change_sats: u64,
    pub change_vout: Option<u32>,
    pub fee_sats: u64,
    pub estimated_vbytes: u64,
    pub preimage_sha256s: Vec<[u8; 32]>,
    pub ancestor_depth: u32,
    pub parent_txids: Vec<String>,
    pub remaining_utxos: usize,
}

/// Classification of a UTXO against our outbox lock/change state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoSpendability {
    /// Confirmed UTXO (spendable if not locked).
    Confirmed { locked: bool },
    /// Our own unconfirmed change UTXO at `parent_depth` (spendable if not locked and `parent_depth + 1 <= MAX_ANCESTOR_DEPTH`).
    OwnUnconfirmedChange { parent_depth: u32, locked: bool },
    /// Unconfirmed third-party incoming UTXO (never spendable until confirmed).
    UnconfirmedIncoming { locked: bool },
}

impl UtxoSpendability {
    pub fn is_locked(self) -> bool {
        match self {
            Self::Confirmed { locked }
            | Self::OwnUnconfirmedChange { locked, .. }
            | Self::UnconfirmedIncoming { locked } => locked,
        }
    }

    /// Returns `Some((parent_depth, is_unconfirmed_change))` when the UTXO is
    /// eligible to be spent (treating `allow_locked` as true for required
    /// conflict inputs of a replacement).
    pub fn spendable_depth(self, allow_locked: bool) -> Option<(u32, bool)> {
        match self {
            Self::Confirmed { locked } if allow_locked || !locked => Some((0, false)),
            Self::OwnUnconfirmedChange {
                parent_depth,
                locked,
            } if (allow_locked || !locked) && parent_depth < MAX_ANCESTOR_DEPTH => {
                Some((parent_depth, true))
            }
            _ => None,
        }
    }
}

/// Classify a single Esplora UTXO using the shared spendability rules.
pub fn classify_utxo(
    utxo: &EsploraUtxo,
    locked_outpoints: &HashSet<(String, u32)>,
    own_unconfirmed_change: &HashMap<(String, u32), u32>,
) -> UtxoSpendability {
    let key = (utxo.txid.clone(), utxo.vout);
    let locked = locked_outpoints.contains(&key);
    if utxo.status.confirmed {
        UtxoSpendability::Confirmed { locked }
    } else if let Some(&parent_depth) = own_unconfirmed_change.get(&key) {
        UtxoSpendability::OwnUnconfirmedChange {
            parent_depth,
            locked,
        }
    } else {
        UtxoSpendability::UnconfirmedIncoming { locked }
    }
}

/// Estimate virtual bytes of a P2WPKH-input transaction with `outputs` outputs.
fn estimate_vbytes(input_count: usize, outputs: &[TxOut]) -> u64 {
    let dummy_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            };
            input_count
        ],
        output: outputs.to_vec(),
    };
    let base_size = dummy_tx.base_size() as u64;
    let witness_bytes = 2 + P2WPKH_WITNESS_BYTES_PER_INPUT * (input_count as u64);
    let weight = base_size * 4 + witness_bytes;
    weight.div_ceil(4)
}

/// Select UTXOs and build a canonical unsigned BIP-143 P2WPKH transaction.
///
/// Safety invariants:
/// - Confirmed UTXOs and our own unconfirmed change (up to ancestor depth 25)
///   are spendable. Unconfirmed incoming third-party UTXOs are excluded.
/// - Locked UTXOs (pending, sent, or unresolved) are excluded unless
///   `required_conflict_groups` is non-empty (replacement of an `unresolved.md`
///   tx or replacement chain), in which case at least one input must come from
///   every group in the chain so no earlier unconfirmed tx can also confirm.
/// - At most 32 inputs. `BitcoinAmount::All` sweeps the 32 largest spendable UTXOs.
#[allow(clippy::too_many_arguments)]
pub fn select_and_build_unsigned_tx(
    sender_compressed_pubkey: &[u8; 33],
    destination_addr: &str,
    amount: BitcoinAmount,
    fee_rate_sat_vb: u64,
    esplora_utxos: &[EsploraUtxo],
    locked_outpoints: &HashSet<(String, u32)>,
    own_unconfirmed_change: &HashMap<(String, u32), u32>,
    required_conflict_groups: &[HashSet<(String, u32)>],
) -> Result<BuiltUnsignedTx, String> {
    if !(MIN_FEE_RATE_SAT_VB..=MAX_FEE_RATE_SAT_VB).contains(&fee_rate_sat_vb) {
        return Err(format!(
            "fee rate {fee_rate_sat_vb} sat/vB is outside {MIN_FEE_RATE_SAT_VB}..={MAX_FEE_RATE_SAT_VB}"
        ));
    }

    let sender_pk = CompressedPublicKey::from_slice(sender_compressed_pubkey)
        .map_err(|e| format!("invalid sender pubkey: {e}"))?;
    let change_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let change_dust = change_script.minimal_non_dust().to_sat();
    let script_code = change_script
        .p2wpkh_script_code()
        .ok_or_else(|| "failed to derive P2WPKH script code".to_owned())?;

    let dest = Address::from_str(destination_addr.trim())
        .map_err(|e| format!("invalid Bitcoin destination address: {e}"))?
        .require_network(Network::Bitcoin)
        .map_err(|e| format!("destination address must be Bitcoin mainnet: {e}"))?;
    let dest_script = dest.script_pubkey();
    let dest_dust = dest_script.minimal_non_dust().to_sat();

    #[derive(Clone)]
    struct Candidate {
        outpoint: BitcoinOutpoint,
        parent_depth: u32,
        is_unconfirmed_change: bool,
        conflict_group_hits: usize,
    }

    let mut candidates = Vec::new();
    for utxo in esplora_utxos {
        let key = (utxo.txid.clone(), utxo.vout);
        let conflict_group_hits = required_conflict_groups
            .iter()
            .filter(|group| group.contains(&key))
            .count();
        let class = classify_utxo(utxo, locked_outpoints, own_unconfirmed_change);
        if let Some((parent_depth, is_unconfirmed_change)) =
            class.spendable_depth(conflict_group_hits > 0)
        {
            candidates.push(Candidate {
                outpoint: BitcoinOutpoint {
                    txid: utxo.txid.clone(),
                    vout: utxo.vout,
                    value_sats: utxo.value,
                },
                parent_depth,
                is_unconfirmed_change,
                conflict_group_hits,
            });
        }
    }

    if candidates.is_empty() {
        return Err(
            "no spendable UTXOs available (unconfirmed incoming funds are excluded)".into(),
        );
    }

    // Sort: inputs covering the most required conflict groups first, then largest value first.
    candidates.sort_by(|a, b| {
        b.conflict_group_hits
            .cmp(&a.conflict_group_hits)
            .then_with(|| b.outpoint.value_sats.cmp(&a.outpoint.value_sats))
            .then_with(|| a.outpoint.txid.cmp(&b.outpoint.txid))
            .then_with(|| a.outpoint.vout.cmp(&b.outpoint.vout))
    });

    let all_groups_covered = |chosen: &[Candidate]| -> bool {
        required_conflict_groups.iter().all(|group| {
            chosen
                .iter()
                .any(|c| group.contains(&(c.outpoint.txid.clone(), c.outpoint.vout)))
        })
    };

    if !all_groups_covered(&candidates) {
        return Err(
            "replacement requires reusing at least one locked input from every unresolved ancestor, but one or more are no longer spendable".into(),
        );
    }

    let total_spendable_count = candidates.len();
    let (selected, amount_sats, change_sats, remaining_utxos) = match amount {
        BitcoinAmount::All => {
            let take = candidates.len().min(MAX_INPUTS);
            let chosen = candidates[..take].to_vec();
            let remaining = total_spendable_count.saturating_sub(take);
            let total_in: u64 = chosen
                .iter()
                .try_fold(0u64, |acc, c| acc.checked_add(c.outpoint.value_sats))
                .ok_or_else(|| "input value overflow".to_owned())?;
            let probe_outputs = vec![TxOut {
                value: Amount::from_sat(dest_dust),
                script_pubkey: dest_script.clone(),
            }];
            let vbytes = estimate_vbytes(chosen.len(), &probe_outputs);
            let fee = vbytes
                .checked_mul(fee_rate_sat_vb)
                .ok_or_else(|| "fee overflow".to_owned())?;
            if fee > MAX_FEE_SATS {
                return Err(format!(
                    "sweep fee {fee} sats exceeds ceiling {MAX_FEE_SATS} sats"
                ));
            }
            if total_in <= fee || total_in - fee < dest_dust {
                return Err(format!(
                    "spendable balance ({total_in} sats) is too small to cover fee ({fee} sats) and dust ({dest_dust} sats)"
                ));
            }
            (chosen, total_in - fee, 0u64, remaining)
        }
        BitcoinAmount::Sats(target) => {
            if target < dest_dust {
                return Err(format!(
                    "amount {target} sats is below dust limit ({dest_dust} sats)"
                ));
            }
            let mut chosen = Vec::new();
            let mut total_in = 0u64;
            let mut final_change = 0u64;
            let mut satisfied = false;

            for cand in candidates.iter().take(MAX_INPUTS) {
                chosen.push(cand.clone());
                total_in = total_in
                    .checked_add(cand.outpoint.value_sats)
                    .ok_or_else(|| "input value overflow".to_owned())?;

                if !all_groups_covered(&chosen) {
                    continue;
                }

                let outputs_with_change = vec![
                    TxOut {
                        value: Amount::from_sat(target),
                        script_pubkey: dest_script.clone(),
                    },
                    TxOut {
                        value: Amount::from_sat(change_dust),
                        script_pubkey: change_script.clone(),
                    },
                ];
                let vbytes_2 = estimate_vbytes(chosen.len(), &outputs_with_change);
                let fee_2 = vbytes_2.saturating_mul(fee_rate_sat_vb);
                if total_in >= target.saturating_add(fee_2).saturating_add(change_dust) {
                    final_change = total_in - target - fee_2;
                    satisfied = true;
                    break;
                }

                let outputs_no_change = vec![TxOut {
                    value: Amount::from_sat(target),
                    script_pubkey: dest_script.clone(),
                }];
                let vbytes_1 = estimate_vbytes(chosen.len(), &outputs_no_change);
                let fee_1 = vbytes_1.saturating_mul(fee_rate_sat_vb);
                if total_in >= target.saturating_add(fee_1) {
                    let leftover = total_in - target;
                    // Only fold sub-dust leftover into fee if it stays within fee bounds.
                    if leftover <= MAX_FEE_SATS && leftover <= vbytes_1 * MAX_FEE_RATE_SAT_VB {
                        final_change = 0;
                        satisfied = true;
                        break;
                    }
                }
            }
            if !satisfied {
                return Err(format!(
                    "insufficient spendable funds for {target} sats plus fee (checked {} of {total_spendable_count} UTXOs, max {MAX_INPUTS} inputs)",
                    chosen.len()
                ));
            }
            (chosen, target, final_change, 0usize)
        }
    };

    if !all_groups_covered(&selected) {
        return Err(
            "replacement transaction failed to include a conflicting input for every unresolved ancestor".into(),
        );
    }

    let mut tx_inputs = Vec::with_capacity(selected.len());
    let mut parent_txids = Vec::new();
    let mut total_parent_ancestors = 0u32;
    for cand in &selected {
        let txid = Txid::from_str(&cand.outpoint.txid)
            .map_err(|e| format!("invalid UTXO txid '{}': {e}", cand.outpoint.txid))?;
        tx_inputs.push(TxIn {
            previous_output: OutPoint {
                txid,
                vout: cand.outpoint.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });
        if cand.is_unconfirmed_change && !parent_txids.contains(&cand.outpoint.txid) {
            total_parent_ancestors = total_parent_ancestors.saturating_add(cand.parent_depth);
            parent_txids.push(cand.outpoint.txid.clone());
        }
    }
    let ancestor_depth = total_parent_ancestors.saturating_add(1);
    if ancestor_depth > MAX_ANCESTOR_DEPTH {
        return Err(format!(
            "unconfirmed change ancestor count {ancestor_depth} exceeds mempool limit {MAX_ANCESTOR_DEPTH}"
        ));
    }

    let mut outputs = vec![TxOut {
        value: Amount::from_sat(amount_sats),
        script_pubkey: dest_script,
    }];
    let change_vout = if change_sats > 0 {
        outputs.push(TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script,
        });
        Some(1u32)
    } else {
        None
    };

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: outputs,
    };

    let total_in: u64 = selected
        .iter()
        .try_fold(0u64, |acc, c| acc.checked_add(c.outpoint.value_sats))
        .ok_or_else(|| "input sum overflow".to_owned())?;
    let total_out = amount_sats
        .checked_add(change_sats)
        .ok_or_else(|| "output sum overflow".to_owned())?;
    let fee_sats = total_in
        .checked_sub(total_out)
        .ok_or_else(|| "outputs exceed inputs".to_owned())?;
    let estimated_vbytes = estimate_vbytes(selected.len(), &tx.output);
    if fee_sats > MAX_FEE_SATS {
        return Err(format!(
            "fee {fee_sats} sats exceeds hard ceiling {MAX_FEE_SATS} sats"
        ));
    }
    if fee_sats < estimated_vbytes * MIN_FEE_RATE_SAT_VB
        || fee_sats > estimated_vbytes * MAX_FEE_RATE_SAT_VB
    {
        return Err(format!(
            "fee {fee_sats} sats for {estimated_vbytes} vB is outside {MIN_FEE_RATE_SAT_VB}..={MAX_FEE_RATE_SAT_VB} sat/vB"
        ));
    }

    let mut cache = SighashCache::new(&tx);
    let mut preimage_sha256s = Vec::with_capacity(selected.len());
    for (idx, cand) in selected.iter().enumerate() {
        let mut preimage = Vec::new();
        cache
            .segwit_v0_encode_signing_data_to(
                &mut preimage,
                idx,
                &script_code,
                Amount::from_sat(cand.outpoint.value_sats),
                EcdsaSighashType::All,
            )
            .map_err(|e| format!("failed to encode BIP-143 preimage for input {idx}: {e}"))?;
        let first_sha: [u8; 32] = Sha256::digest(&preimage).into();
        preimage_sha256s.push(first_sha);
    }

    Ok(BuiltUnsignedTx {
        unsigned_tx_hex: serialize_hex(&tx),
        inputs: selected.into_iter().map(|c| c.outpoint).collect(),
        amount_sats,
        change_sats,
        change_vout,
        fee_sats,
        estimated_vbytes,
        preimage_sha256s,
        ancestor_depth,
        parent_txids,
        remaining_utxos,
    })
}

/// Parse a raw previous transaction, verify its `txid` matches `expected_txid`,
/// strip SegWit witness data, and return `(tx, stripped_hex)`.
pub fn parse_and_strip_prev_tx(
    raw_hex: &str,
    expected_txid: &str,
) -> Result<(Transaction, String), String> {
    let mut tx: Transaction = deserialize_hex(raw_hex)
        .map_err(|e| format!("invalid prev_tx hex for {expected_txid}: {e}"))?;
    let actual_txid = tx.compute_txid().to_string();
    if !actual_txid.eq_ignore_ascii_case(expected_txid) {
        return Err(format!(
            "Esplora prev_tx txid mismatch: requested {expected_txid}, got {actual_txid}"
        ));
    }
    for input in &mut tx.input {
        input.witness.clear();
    }
    let stripped = serialize_hex(&tx);
    Ok((tx, stripped))
}

/// Verify that `prev_tx`'s output at `input.vout` exists, matches
/// `input.value_sats`, and pays to the sender's P2WPKH script.
pub fn verify_prev_tx_output(
    prev_tx: &Transaction,
    input: &BitcoinOutpoint,
    sender_compressed_pubkey: &[u8; 33],
) -> Result<(), String> {
    let sender_pk = CompressedPublicKey::from_slice(sender_compressed_pubkey)
        .map_err(|e| format!("invalid sender pubkey: {e}"))?;
    let expected_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let output = prev_tx.output.get(input.vout as usize).ok_or_else(|| {
        format!(
            "Esplora prev_tx {} has no output at vout {}",
            input.txid, input.vout
        )
    })?;
    if output.value.to_sat() != input.value_sats {
        return Err(format!(
            "Esplora UTXO value mismatch for {}:{}: UTXO list reported {} sats, prev_tx output has {} sats",
            input.txid,
            input.vout,
            input.value_sats,
            output.value.to_sat()
        ));
    }
    if output.script_pubkey != expected_script {
        return Err(format!(
            "Esplora prev_tx {}:{} script_pubkey does not match sender P2WPKH script",
            input.txid, input.vout
        ));
    }
    Ok(())
}

/// Verify that every 65-byte recoverable secp256k1 signature matches the
/// sender's compressed public key over the BIP-143 double-SHA256 sighash
/// (`Sha256(preimage_sha256s[i])`).
pub fn verify_p2wpkh_signatures(
    compressed_pubkey: &[u8; 33],
    preimage_sha256s: &[[u8; 32]],
    signatures_65b: &[[u8; 65]],
) -> Result<(), String> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier as _;

    if preimage_sha256s.len() != signatures_65b.len() {
        return Err(format!(
            "signature count ({}) does not match input count ({})",
            signatures_65b.len(),
            preimage_sha256s.len()
        ));
    }
    let verifying_key = k256::ecdsa::VerifyingKey::from_sec1_bytes(compressed_pubkey)
        .map_err(|e| format!("invalid sender compressed pubkey: {e}"))?;
    for (idx, (first_sha, sig_bytes)) in preimage_sha256s.iter().zip(signatures_65b).enumerate() {
        let sighash: [u8; 32] = Sha256::digest(first_sha).into();
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes[..64])
            .map_err(|e| format!("invalid ECDSA signature for input {idx}: {e}"))?
            .normalize_s();
        verifying_key
            .verify_prehash(&sighash, &sig)
            .map_err(|e| format!("signature verification failed for input {idx}: {e}"))?;
    }
    Ok(())
}

/// Assemble a signed SegWit P2WPKH transaction from Signer's 65-byte `(r, s, v)`
/// recoverable signatures. Returns `(signed_tx_hex, txid)`.
pub fn assemble_signed_p2wpkh_tx(
    unsigned_tx_hex: &str,
    compressed_pubkey: &[u8; 33],
    signatures_65b: &[[u8; 65]],
) -> Result<(String, String), String> {
    let mut tx: Transaction =
        deserialize_hex(unsigned_tx_hex).map_err(|e| format!("invalid unsigned tx hex: {e}"))?;
    if tx.input.len() != signatures_65b.len() {
        return Err(format!(
            "signature count ({}) does not match input count ({})",
            signatures_65b.len(),
            tx.input.len()
        ));
    }
    for (idx, sig_bytes) in signatures_65b.iter().enumerate() {
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes[..64])
            .map_err(|e| format!("invalid ECDSA signature for input {idx}: {e}"))?
            .normalize_s();
        let mut der = sig.to_der().as_bytes().to_vec();
        der.push(EcdsaSighashType::All.to_u32() as u8);
        let mut witness = Witness::new();
        witness.push(der);
        witness.push(compressed_pubkey.as_slice());
        tx.input[idx].witness = witness;
    }
    let txid = tx.compute_txid().to_string();
    Ok((serialize_hex(&tx), txid))
}
