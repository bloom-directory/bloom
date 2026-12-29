use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bloom_bitcoin::BitcoinClient;
use bloom_broker_api::{Digest32, KeyRef};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};

use crate::outbox::{BitcoinOutbox, BitcoinOutboxState, validate_entry_id};
use crate::signing::{
    BitcoinApprovalStatus, BitcoinSignError, BitcoinSignOutcome, BitcoinSigningBackend,
    BitcoinTransferSigner, SignBitcoinTransferRequest, bitcoin_signing_operation_id,
};
use crate::tx::{
    UtxoSpendability, assemble_signed_p2wpkh_tx, classify_utxo, derive_p2wpkh_address, format_btc,
    parse_amount, parse_fee_rate, resolve_fee_rate_sat_vb, select_and_build_unsigned_tx,
    verify_p2wpkh_signatures,
};
use crate::types::{
    BitcoinBalanceBreakdown, BitcoinTransferIntent, BitcoinTxStatus, StagedBitcoinTransfer,
};

pub struct BitcoinAccountPin {
    pub wallet: String,
    pub chain: String,
    pub compressed_pubkey: [u8; 33],
    pub key_ref: KeyRef,
}

pub struct BitcoinTransferEngine {
    client: Arc<BitcoinClient>,
    outbox: BitcoinOutbox,
    signer: Option<Arc<dyn BitcoinSigningBackend>>,
    /// Serializes `stage`, `confirm`, `cancel`, and `sweep_expired` so two
    /// stages cannot double-select the same UTXOs and `cancel`/`sweep` cannot
    /// race `confirm`.
    lock: tokio::sync::Mutex<()>,
}

impl BitcoinTransferEngine {
    pub fn new(
        client: Arc<BitcoinClient>,
        outbox: BitcoinOutbox,
        signer: Option<Arc<BitcoinTransferSigner>>,
    ) -> Self {
        Self::with_backend(
            client,
            outbox,
            signer.map(|s| s as Arc<dyn BitcoinSigningBackend>),
        )
    }

    pub fn with_backend(
        client: Arc<BitcoinClient>,
        outbox: BitcoinOutbox,
        signer: Option<Arc<dyn BitcoinSigningBackend>>,
    ) -> Self {
        Self {
            client,
            outbox,
            signer,
            lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn client(&self) -> &Arc<BitcoinClient> {
        &self.client
    }

    pub fn outbox(&self) -> &BitcoinOutbox {
        &self.outbox
    }

    /// Compute the balance breakdown for an address:
    /// - `confirmed_sats`: confirmed UTXOs
    /// - `unconfirmed_incoming_sats`: unconfirmed third-party UTXOs (not spendable)
    /// - `unconfirmed_change_sats`: our own unconfirmed change UTXOs (spendable up to depth 25)
    /// - `locked_sats`: inputs locked by pending, sent, or unresolved outbox entries
    /// - `spendable_sats`: confirmed + eligible own unconfirmed change - locked
    pub async fn balance_breakdown(
        &self,
        wallet: &str,
        chain: &str,
        address: &str,
    ) -> Result<BitcoinBalanceBreakdown, String> {
        let utxos = self
            .client
            .address_utxos(address)
            .await
            .map_err(|e| e.to_string())?;
        let locked = self
            .outbox
            .locked_outpoints(wallet, chain, &HashSet::new())
            .map_err(|e| e.to_string())?;
        let own_change = self
            .outbox
            .own_unconfirmed_change_outpoints(wallet, chain)
            .map_err(|e| e.to_string())?;

        let mut confirmed_sats = 0u64;
        let mut unconfirmed_incoming_sats = 0u64;
        let mut unconfirmed_change_sats = 0u64;
        let mut locked_sats = 0u64;
        let mut spendable_sats = 0u64;

        for utxo in &utxos {
            let class = classify_utxo(utxo, &locked, &own_change);
            if class.is_locked() {
                locked_sats = locked_sats.saturating_add(utxo.value);
            }
            match class {
                UtxoSpendability::Confirmed { .. } => {
                    confirmed_sats = confirmed_sats.saturating_add(utxo.value);
                }
                UtxoSpendability::OwnUnconfirmedChange { .. } => {
                    unconfirmed_change_sats = unconfirmed_change_sats.saturating_add(utxo.value);
                }
                UtxoSpendability::UnconfirmedIncoming { .. } => {
                    unconfirmed_incoming_sats =
                        unconfirmed_incoming_sats.saturating_add(utxo.value);
                }
            }
            if class.spendable_depth(false).is_some() {
                spendable_sats = spendable_sats.saturating_add(utxo.value);
            }
        }

        Ok(BitcoinBalanceBreakdown {
            confirmed_sats,
            unconfirmed_incoming_sats,
            unconfirmed_change_sats,
            locked_sats,
            spendable_sats,
        })
    }

    /// Stage a new Bitcoin transfer intent into `outbox/pending/<id>/`.
    pub async fn stage(
        &self,
        pin: &BitcoinAccountPin,
        intent: &BitcoinTransferIntent,
    ) -> Result<(StagedBitcoinTransfer, String), String> {
        if self.signer.is_none() {
            return Err("Bitcoin transfer signer is not configured".to_owned());
        }
        let _guard = self.lock.lock().await;
        let sender_address = derive_p2wpkh_address(&pin.compressed_pubkey)?;
        let amount = parse_amount(&intent.amount)?;
        let fee_choice = parse_fee_rate(intent.fee_rate.as_deref())?;

        let genesis_hash = self
            .client
            .genesis_hash()
            .await
            .map_err(|e| e.to_string())?;
        let estimates = self
            .client
            .fee_estimates()
            .await
            .map_err(|e| e.to_string())?;
        let fee_rate_sat_vb = resolve_fee_rate_sat_vb(fee_choice, &estimates);

        let esplora_utxos = self
            .client
            .address_utxos(&sender_address)
            .await
            .map_err(|e| e.to_string())?;

        let mut required_conflict_groups: Vec<HashSet<(String, u32)>> = Vec::new();
        let mut exempt_unresolved_ids: HashSet<String> = HashSet::new();
        if let Some(ref unresolved_id) = intent.replaces_unresolved_id {
            validate_entry_id(unresolved_id)?;
            // Forbid a second concurrent replacement of the same unresolved
            // transaction (including an already-Unresolved replacement) so two
            // replacements cannot pick disjoint inputs and both confirm.
            for state in [BitcoinOutboxState::Pending, BitcoinOutboxState::Sent] {
                for existing in self
                    .outbox
                    .list_entries(&pin.wallet, &pin.chain, state)
                    .map_err(|e| e.to_string())?
                {
                    if existing.replaces_unresolved_id.as_deref() == Some(unresolved_id.as_str())
                        && matches!(
                            existing.status,
                            BitcoinTxStatus::Pending
                                | BitcoinTxStatus::Sent
                                | BitcoinTxStatus::Unresolved
                                | BitcoinTxStatus::Confirmed
                        )
                    {
                        return Err(format!(
                            "unresolved transfer '{unresolved_id}' already has an active replacement '{}'",
                            existing.id
                        ));
                    }
                }
            }
            // Walk the entire replacement chain so replacing a replacement
            // cannot bypass an earlier ancestor that already confirmed or
            // omit a conflicting input from an earlier unconfirmed ancestor.
            let mut cursor = Some(unresolved_id.clone());
            let mut visited = HashSet::new();
            let mut is_tip = true;
            while let Some(cur_id) = cursor {
                if !visited.insert(cur_id.clone()) {
                    return Err(format!("replacement chain cycle detected at '{cur_id}'"));
                }
                let entry = self
                    .outbox
                    .load(&pin.wallet, &pin.chain, BitcoinOutboxState::Sent, &cur_id)
                    .map_err(|e| format!("replaces_unresolved_id '{cur_id}': {e}"))?;
                if entry.status == BitcoinTxStatus::Confirmed {
                    return Err(format!(
                        "cannot replace '{unresolved_id}': ancestor '{cur_id}' is already confirmed"
                    ));
                }
                if is_tip && entry.status != BitcoinTxStatus::Unresolved {
                    return Err(format!(
                        "transfer '{cur_id}' is not unresolved (status: {:?})",
                        entry.status
                    ));
                }
                is_tip = false;
                if entry.status != BitcoinTxStatus::Superseded {
                    let group: HashSet<(String, u32)> = entry
                        .inputs
                        .iter()
                        .map(|inp| (inp.txid.clone(), inp.vout))
                        .collect();
                    if !group.is_empty() {
                        required_conflict_groups.push(group);
                    }
                    if entry.status == BitcoinTxStatus::Unresolved {
                        exempt_unresolved_ids.insert(cur_id);
                    }
                }
                cursor = entry.replaces_unresolved_id;
            }
        }

        let locked = self
            .outbox
            .locked_outpoints(&pin.wallet, &pin.chain, &exempt_unresolved_ids)
            .map_err(|e| e.to_string())?;
        let own_change = self
            .outbox
            .own_unconfirmed_change_outpoints(&pin.wallet, &pin.chain)
            .map_err(|e| e.to_string())?;

        let built = select_and_build_unsigned_tx(
            &pin.compressed_pubkey,
            &intent.to,
            amount,
            fee_rate_sat_vb,
            &esplora_utxos,
            &locked,
            &own_change,
            &required_conflict_groups,
        )?;

        // Fetch unique previous transactions for Broker's prev_tx verification,
        // validating txid, output value, and sender P2WPKH script before staging
        // so a disagreeing Esplora fails early rather than after owner approval.
        // Strip SegWit witness bytes (txid is invariant) and enforce Broker's
        // 256 KiB RPC base64url string limit at stage time.
        const MAX_EVIDENCE_RAW_JSON_BYTES: usize = 196_608;
        let mut prev_txs_by_txid: HashMap<String, bitcoin::Transaction> = HashMap::new();
        let mut prev_txs_hex = Vec::new();
        for inp in &built.inputs {
            if !prev_txs_by_txid.contains_key(&inp.txid) {
                let raw = self
                    .client
                    .raw_tx_hex(&inp.txid)
                    .await
                    .map_err(|e| format!("failed to fetch prev_tx {}: {e}", inp.txid))?;
                let (prev_tx, stripped) = crate::tx::parse_and_strip_prev_tx(&raw, &inp.txid)?;
                prev_txs_by_txid.insert(inp.txid.clone(), prev_tx);
                prev_txs_hex.push(stripped);
            }
            let prev_tx = &prev_txs_by_txid[&inp.txid];
            crate::tx::verify_prev_tx_output(prev_tx, inp, &pin.compressed_pubkey)?;
        }
        let evidence_json_len = serde_json::to_vec(&serde_json::json!({
            "unsigned_tx_hex": &built.unsigned_tx_hex,
            "prev_txs_hex": &prev_txs_hex,
        }))
        .map_err(|e| e.to_string())?
        .len();
        if evidence_json_len > MAX_EVIDENCE_RAW_JSON_BYTES {
            return Err(format!(
                "previous-transaction evidence ({evidence_json_len} bytes) exceeds Broker wire limit ({MAX_EVIDENCE_RAW_JSON_BYTES} bytes); split this into smaller sends"
            ));
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let rand_suffix: u32 = rand::thread_rng().r#gen();
        let id = format!("btc-{now_ms}-{rand_suffix:08x}");

        let staged = StagedBitcoinTransfer {
            id,
            wallet: pin.wallet.clone(),
            chain: pin.chain.clone(),
            sender_address,
            sender_compressed_pubkey_hex: hex::encode(pin.compressed_pubkey),
            account_key_ref: pin.key_ref.clone(),
            to: intent.to.trim().to_owned(),
            amount_sats: built.amount_sats,
            change_sats: built.change_sats,
            change_vout: built.change_vout,
            fee_sats: built.fee_sats,
            fee_rate_sat_vb,
            estimated_vbytes: built.estimated_vbytes,
            inputs: built.inputs,
            unsigned_tx_hex: built.unsigned_tx_hex,
            prev_txs_hex,
            preimage_sha256s_hex: built.preimage_sha256s.iter().map(hex::encode).collect(),
            genesis_hash,
            ancestor_depth: built.ancestor_depth,
            parent_txids: built.parent_txids,
            remaining_utxos: built.remaining_utxos,
            replaces_unresolved_id: intent.replaces_unresolved_id.clone(),
            status: BitcoinTxStatus::Pending,
            txid: None,
            signed_tx_hex: None,
            approval_id: None,
            approval_ceremony_url: None,
            approval_issued_at_ms: None,
            approval_expires_at_ms: None,
            approval_attempt: 0,
            created_at_ms: now_ms,
            broadcast_at_ms: None,
            error: None,
        };

        let plan_md = render_plan_md(&staged);
        self.outbox
            .save(BitcoinOutboxState::Pending, &staged, Some(&plan_md))
            .map_err(|e| e.to_string())?;
        Ok((staged, plan_md))
    }

    /// Confirm a staged transfer: obtain Broker/Signer approval + signatures,
    /// assemble and durably record the signed SegWit transaction in `sent/`
    /// BEFORE broadcasting to Esplora (so a broadcast timeout can never be
    /// cancelled and double-paid).
    pub async fn confirm(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<BitcoinSignOutcome, BitcoinSignError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.confirm_at(wallet, chain, id, now_ms).await
    }

    pub async fn confirm_at(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        now_ms: u64,
    ) -> Result<BitcoinSignOutcome, BitcoinSignError> {
        let _guard = self.lock.lock().await;
        validate_entry_id(id).map_err(BitcoinSignError::Permanent)?;
        let signer = self.signer.as_ref().ok_or_else(|| {
            BitcoinSignError::Permanent("Bitcoin transfer signer is not configured".to_owned())
        })?;
        let mut staged = self
            .outbox
            .load(wallet, chain, BitcoinOutboxState::Pending, id)
            .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;

        // Refuse to sign a replacement or transfer whose ancestor or inputs
        // are already spent by a Confirmed transfer in `sent/`.
        let sent_entries = self
            .outbox
            .list_entries(wallet, chain, BitcoinOutboxState::Sent)
            .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
        if let Some(ref orig_id) = staged.replaces_unresolved_id
            && sent_entries
                .iter()
                .any(|e| &e.id == orig_id && e.status == BitcoinTxStatus::Confirmed)
        {
            return Err(BitcoinSignError::Permanent(format!(
                "cannot confirm replacement '{id}': original transfer '{orig_id}' is already confirmed"
            )));
        }
        let confirmed_inputs: HashSet<(String, u32)> = sent_entries
            .iter()
            .filter(|e| e.status == BitcoinTxStatus::Confirmed)
            .flat_map(|e| e.inputs.iter().map(|i| (i.txid.clone(), i.vout)))
            .collect();
        if staged
            .inputs
            .iter()
            .any(|i| confirmed_inputs.contains(&(i.txid.clone(), i.vout)))
        {
            return Err(BitcoinSignError::Permanent(format!(
                "cannot confirm transfer '{id}': one or more inputs were already spent by a confirmed transfer"
            )));
        }

        let preimage_sha256s: Vec<[u8; 32]> = staged
            .preimage_sha256s_hex
            .iter()
            .map(|h| {
                hex::decode(h)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| {
                        BitcoinSignError::Permanent("corrupt preimage_sha256 hex".to_owned())
                    })
            })
            .collect::<Result<_, _>>()?;
        let compressed_pubkey: [u8; 33] = hex::decode(&staged.sender_compressed_pubkey_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                BitcoinSignError::Permanent("corrupt sender_compressed_pubkey_hex".to_owned())
            })?;

        let plan_md = render_plan_md(&staged);
        let plan_digest = Digest32::from_bytes(Sha256::digest(plan_md.as_bytes()).into());

        // Ask Broker for the live approval status instead of guessing from
        // local timestamps or Broker error text.
        let mut recovered_signatures: Option<Vec<[u8; 65]>> = None;
        if let Some(ref existing_id) = staged.approval_id {
            match signer
                .approval_status(existing_id.clone())
                .await
                .map_err(BitcoinSignError::Transient)?
            {
                BitcoinApprovalStatus::Pending {
                    ceremony_url,
                    ceremony_expires_at_ms,
                } => {
                    let url = ceremony_url
                        .or_else(|| staged.approval_ceremony_url.clone())
                        .unwrap_or_default();
                    let exp = ceremony_expires_at_ms
                        .or(staged.approval_expires_at_ms)
                        .unwrap_or(now_ms + 300_000);
                    return Ok(BitcoinSignOutcome::ApprovalRequired {
                        approval_id: existing_id.clone(),
                        ceremony_url: url,
                        ceremony_expires_at_ms: exp,
                    });
                }
                BitcoinApprovalStatus::Active => {
                    // Owner approved; proceed to sign with existing approval_id.
                }
                BitcoinApprovalStatus::Exhausted => {
                    // Broker already consumed this approval. Recover the earlier
                    // signing result before asking for a second ceremony.
                    let signing_op_id = bitcoin_signing_operation_id(
                        &staged.id,
                        &staged.unsigned_tx_hex,
                        &staged.prev_txs_hex,
                        staged.approval_attempt,
                    )
                    .map_err(BitcoinSignError::Permanent)?;
                    if let Some(signatures) = signer
                        .recover_signed_transfer(signing_op_id, preimage_sha256s.len())
                        .await
                        .map_err(BitcoinSignError::Transient)?
                    {
                        recovered_signatures = Some(signatures);
                    } else {
                        staged.approval_id = None;
                        staged.approval_ceremony_url = None;
                        staged.approval_issued_at_ms = None;
                        staged.approval_expires_at_ms = None;
                        staged.approval_attempt = staged.approval_attempt.saturating_add(1);
                        self.outbox
                            .save(BitcoinOutboxState::Pending, &staged, None)
                            .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                    }
                }
                BitcoinApprovalStatus::Cancelled => {
                    let msg = "owner declined the approval; transfer cancelled".to_owned();
                    staged.status = BitcoinTxStatus::Cancelled;
                    staged.error = Some(msg.clone());
                    self.outbox
                        .transition(
                            wallet,
                            chain,
                            BitcoinOutboxState::Pending,
                            BitcoinOutboxState::Failed,
                            &staged,
                        )
                        .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                    return Err(BitcoinSignError::Permanent(msg));
                }
                BitcoinApprovalStatus::Terminal => {
                    staged.approval_id = None;
                    staged.approval_ceremony_url = None;
                    staged.approval_issued_at_ms = None;
                    staged.approval_expires_at_ms = None;
                    staged.approval_attempt = staged.approval_attempt.saturating_add(1);
                    self.outbox
                        .save(BitcoinOutboxState::Pending, &staged, None)
                        .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                }
            }
        }

        // If no approval_id was recorded yet and the stored prepare window has
        // already passed, clear the stale timestamps and raise approval_attempt
        // so Broker does not reject the retry with SelectorMismatch.
        if staged.approval_id.is_none()
            && staged
                .approval_expires_at_ms
                .is_some_and(|exp| now_ms >= exp)
        {
            staged.approval_issued_at_ms = None;
            staged.approval_expires_at_ms = None;
            staged.approval_attempt = staged.approval_attempt.saturating_add(1);
            self.outbox
                .save(BitcoinOutboxState::Pending, &staged, None)
                .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
        }

        // Persist approval timestamps before calling prepare so retries after a
        // dropped prepare response send identical terms under the same op id.
        let (issued_at_ms, expires_at_ms) =
            match (staged.approval_issued_at_ms, staged.approval_expires_at_ms) {
                (Some(i), Some(e)) => (i, e),
                _ => {
                    let i = now_ms;
                    let e = now_ms + 600_000;
                    staged.approval_issued_at_ms = Some(i);
                    staged.approval_expires_at_ms = Some(e);
                    self.outbox
                        .save(BitcoinOutboxState::Pending, &staged, None)
                        .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                    (i, e)
                }
            };

        let outcome = if let Some(signatures) = recovered_signatures {
            BitcoinSignOutcome::Signed { signatures }
        } else {
            match signer
                .sign_transfer(SignBitcoinTransferRequest {
                    entry_id: &staged.id,
                    wallet_id: wallet,
                    account_key_ref: staged.account_key_ref.clone(),
                    unsigned_tx_hex: &staged.unsigned_tx_hex,
                    prev_txs_hex: &staged.prev_txs_hex,
                    preimage_sha256s: &preimage_sha256s,
                    destination: &staged.to,
                    amount_sats: staged.amount_sats,
                    fee_sats: staged.fee_sats,
                    genesis_hash: &staged.genesis_hash,
                    approval_id: staged.approval_id.clone(),
                    approval_attempt: staged.approval_attempt,
                    issued_at_ms,
                    expires_at_ms,
                    canonical_plan_facts_digest: plan_digest,
                })
                .await
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    if err.is_conflict() {
                        let signing_op_id = bitcoin_signing_operation_id(
                            &staged.id,
                            &staged.unsigned_tx_hex,
                            &staged.prev_txs_hex,
                            staged.approval_attempt,
                        )
                        .map_err(BitcoinSignError::Permanent)?;
                        match signer
                            .recover_signed_transfer(signing_op_id, preimage_sha256s.len())
                            .await
                        {
                            Ok(Some(signatures)) => BitcoinSignOutcome::Signed { signatures },
                            Ok(None) => {
                                staged.approval_id = None;
                                staged.approval_ceremony_url = None;
                                staged.approval_issued_at_ms = None;
                                staged.approval_expires_at_ms = None;
                                staged.approval_attempt = staged.approval_attempt.saturating_add(1);
                                let _ =
                                    self.outbox.save(BitcoinOutboxState::Pending, &staged, None);
                                return Err(err);
                            }
                            Err(recover_err) => {
                                return Err(BitcoinSignError::Transient(format!(
                                    "{err} (recovery failed: {recover_err})"
                                )));
                            }
                        }
                    } else {
                        if staged.approval_id.is_none() && err.is_permanent() {
                            staged.approval_issued_at_ms = None;
                            staged.approval_expires_at_ms = None;
                            staged.approval_attempt = staged.approval_attempt.saturating_add(1);
                            let _ = self.outbox.save(BitcoinOutboxState::Pending, &staged, None);
                        }
                        return Err(err);
                    }
                }
            }
        };

        match outcome {
            BitcoinSignOutcome::ApprovalRequired {
                ref approval_id,
                ref ceremony_url,
                ceremony_expires_at_ms,
            } => {
                staged.approval_id = Some(approval_id.clone());
                staged.approval_ceremony_url = Some(ceremony_url.clone());
                staged.approval_expires_at_ms = Some(ceremony_expires_at_ms);
                self.outbox
                    .save(BitcoinOutboxState::Pending, &staged, None)
                    .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                Ok(outcome)
            }
            BitcoinSignOutcome::Signed { ref signatures } => {
                verify_p2wpkh_signatures(&compressed_pubkey, &preimage_sha256s, signatures)
                    .map_err(BitcoinSignError::Transient)?;
                let (signed_hex, txid) = assemble_signed_p2wpkh_tx(
                    &staged.unsigned_tx_hex,
                    &compressed_pubkey,
                    signatures,
                )
                .map_err(BitcoinSignError::Transient)?;
                // Persist signed bytes + txid in `sent/` BEFORE broadcasting so
                // a network timeout after Esplora accepted the tx can never be
                // cancelled or double-paid. Keep `error` set until Esplora
                // accepts the broadcast so `tx_hash` is not emitted prematurely.
                staged.status = BitcoinTxStatus::Sent;
                staged.txid = Some(txid.clone());
                staged.signed_tx_hex = Some(signed_hex.clone());
                staged.broadcast_at_ms = Some(now_ms);
                staged.error = Some("broadcast in progress".to_owned());
                self.outbox
                    .transition(
                        wallet,
                        chain,
                        BitcoinOutboxState::Pending,
                        BitcoinOutboxState::Sent,
                        &staged,
                    )
                    .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                match self.client.broadcast_tx(&signed_hex).await {
                    Ok(broadcast_txid) => {
                        if broadcast_txid != txid {
                            tracing::warn!(
                                expected = %txid,
                                returned = %broadcast_txid,
                                "Esplora returned different txid string than computed"
                            );
                        }
                        staged.error = None;
                        self.outbox
                            .save(BitcoinOutboxState::Sent, &staged, None)
                            .map_err(|e| BitcoinSignError::Transient(e.to_string()))?;
                        self.client.invalidate_address_cache(&staged.sender_address);
                        Ok(outcome)
                    }
                    Err(err) => {
                        let msg = format!(
                            "signed transaction {txid} was saved to sent/ before broadcast failed ({err}); inputs remain locked while reconciler checks status"
                        );
                        staged.error = Some(msg.clone());
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &staged, None);
                        Err(BitcoinSignError::Transient(msg))
                    }
                }
            }
        }
    }

    /// Cancel a pending transfer, releasing its locked UTXOs.
    /// Once signed and transitioned to `sent/`, cancellation is impossible.
    pub async fn cancel(&self, wallet: &str, chain: &str, id: &str) -> Result<(), String> {
        let _guard = self.lock.lock().await;
        validate_entry_id(id)?;
        let mut staged = self
            .outbox
            .load(wallet, chain, BitcoinOutboxState::Pending, id)
            .map_err(|e| e.to_string())?;
        if staged.signed_tx_hex.is_some() {
            return Err(format!(
                "transfer '{id}' is already signed and cannot be cancelled"
            ));
        }
        let open_ceremony = staged.approval_id.as_ref().and_then(|_| {
            crate::signing::bitcoin_approval_operation_id(
                &staged.id,
                &staged.unsigned_tx_hex,
                &staged.prev_txs_hex,
                staged.approval_attempt,
            )
            .ok()
        });
        staged.status = BitcoinTxStatus::Cancelled;
        self.outbox
            .transition(
                wallet,
                chain,
                BitcoinOutboxState::Pending,
                BitcoinOutboxState::Failed,
                &staged,
            )
            .map_err(|e| e.to_string())?;
        if let (Some(op_id), Some(signer)) = (open_ceremony, self.signer.as_ref())
            && let Err(error) = signer.cancel_ceremony(op_id).await
        {
            tracing::debug!(%error, "bitcoin.outbox.discard.ceremony_cancel_failed");
        }
        Ok(())
    }

    /// Move an unapproved, unsigned `pending/` entry to `failed/` (used when
    /// `send.tx` is definitely refused by policy/claim checks so its selected
    /// UTXOs are not left locked).
    pub async fn fail_unapproved_pending(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        reason: &str,
    ) -> Result<bool, String> {
        let _guard = self.lock.lock().await;
        validate_entry_id(id)?;
        let mut staged = self
            .outbox
            .load(wallet, chain, BitcoinOutboxState::Pending, id)
            .map_err(|e| e.to_string())?;
        if staged.approval_id.is_some() || staged.signed_tx_hex.is_some() {
            return Ok(false);
        }
        staged.status = BitcoinTxStatus::Failed;
        staged.error = Some(reason.to_owned());
        self.outbox
            .transition(
                wallet,
                chain,
                BitcoinOutboxState::Pending,
                BitcoinOutboxState::Failed,
                &staged,
            )
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Expire stale unapproved pending entries for this engine's chain under
    /// the engine lock.
    pub async fn sweep_expired(
        &self,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Vec<StagedBitcoinTransfer>, String> {
        let _guard = self.lock.lock().await;
        self.outbox
            .sweep_expired_for_chain(self.client.chain_name(), now_ms, ttl_ms)
            .map_err(|e| e.to_string())
    }
}

pub fn render_plan_md(staged: &StagedBitcoinTransfer) -> String {
    let effective_fee_rate = if staged.estimated_vbytes > 0 {
        staged.fee_sats as f64 / staged.estimated_vbytes as f64
    } else {
        staged.fee_rate_sat_vb as f64
    };
    let effective_fee_rate_str = if (effective_fee_rate - effective_fee_rate.round()).abs() < 0.05 {
        format!("{:.0}", effective_fee_rate.round())
    } else {
        format!("{effective_fee_rate:.1}")
    };
    let mut out = format!(
        "# Bitcoin Transfer Plan `{}`\n\n\
         - **Chain:** `{}`\n\
         - **From:** `{}`\n\
         - **To:** `{}`\n\
         - **Amount:** `{} BTC` ({} sats)\n\
         - **Fee:** `{} BTC` ({} sats, {} sat/vB, ~{} vB)\n\
         - **Change:** `{} BTC` ({} sats)\n\
         - **Inputs:** {} UTXO(s) (RBF enabled)\n",
        staged.id,
        staged.chain,
        staged.sender_address,
        staged.to,
        format_btc(staged.amount_sats),
        staged.amount_sats,
        format_btc(staged.fee_sats),
        staged.fee_sats,
        effective_fee_rate_str,
        staged.estimated_vbytes,
        format_btc(staged.change_sats),
        staged.change_sats,
        staged.inputs.len(),
    );
    if staged.remaining_utxos > 0 {
        out.push_str(&format!(
            "- **Note:** Sweep capped at {} inputs; **{}** smaller spendable UTXO(s) remain unspent.\n",
            crate::tx::MAX_INPUTS,
            staged.remaining_utxos
        ));
    }
    if let Some(ref replaced) = staged.replaces_unresolved_id {
        out.push_str(&format!(
            "- **Replaces unresolved transfer:** `{replaced}` (reuses locked conflicting input)\n"
        ));
    }
    out
}
