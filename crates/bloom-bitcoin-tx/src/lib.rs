//! Bitcoin L1 P2WPKH transaction engine, outbox, signing, and reconciliation.

#![forbid(unsafe_code)]

pub mod engine;
pub mod outbox;
pub mod reconcile;
pub mod signing;
pub mod tx;
pub mod types;

pub use engine::{
    BitcoinAccountPin, BitcoinTransferEngine, is_definite_prepare_refusal, render_plan_md,
};
pub use outbox::{BitcoinOutbox, BitcoinOutboxState, FINAL_CONFIRMATIONS, OutboxError};
pub use reconcile::BitcoinReconciler;
pub use signing::{
    BITCOIN_CONFIRM_ACTION_CLASS, BitcoinApprovalStatus, BitcoinSignOutcome, BitcoinSigningBackend,
    BitcoinTransferSigner, SignBitcoinTransferRequest, bitcoin_approval_operation_id,
};
pub use tx::{
    MAX_ANCESTOR_DEPTH, MAX_FEE_RATE_SAT_VB, MAX_FEE_SATS, MAX_INPUTS, MIN_FEE_RATE_SAT_VB,
    assemble_signed_p2wpkh_tx, derive_p2wpkh_address, format_btc, parse_amount, parse_fee_rate,
    resolve_fee_rate_sat_vb, secp256k1_compressed_from_spki, select_and_build_unsigned_tx,
};
pub use types::{
    APPROVAL_CHALLENGE_FILE, BROADCAST_ATTEMPTED_FILE, BitcoinAmount, BitcoinBalanceBreakdown,
    BitcoinFeeRate, BitcoinOutpoint, BitcoinReceipt, BitcoinTransferIntent, BitcoinTxStatus,
    INTENT_FILE, PLAN_FILE, RECEIPT_FILE, STATUS_FILE, StagedBitcoinTransfer, TX_HASH_FILE,
    UNRESOLVED_FILE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_bitcoin::{EsploraTxStatus, EsploraUtxo};
    use std::collections::{HashMap, HashSet};

    fn test_pubkey() -> [u8; 33] {
        hex::decode("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c")
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn utxo(tag: u8, vout: u32, value: u64, confirmed: bool) -> EsploraUtxo {
        EsploraUtxo {
            txid: hex::encode([tag; 32]),
            vout,
            status: EsploraTxStatus {
                confirmed,
                block_height: confirmed.then_some(890_000),
                block_hash: None,
                block_time: None,
            },
            value,
        }
    }

    #[test]
    fn parses_btc_sats_and_all_amounts() {
        assert_eq!(parse_amount("all").unwrap(), BitcoinAmount::All);
        assert_eq!(
            parse_amount("100000 sats").unwrap(),
            BitcoinAmount::Sats(100_000)
        );
        assert_eq!(
            parse_amount("0.001 BTC").unwrap(),
            BitcoinAmount::Sats(100_000)
        );
        assert_eq!(parse_amount("0.001").unwrap(), BitcoinAmount::Sats(100_000));
        assert_eq!(format_btc(120_000), "0.00120000");
        assert!(parse_amount("0").is_err());
        assert!(parse_amount("-1").is_err());
        assert!(parse_amount("0.+5").is_err());
        assert!(parse_amount("+0.5").is_err());
        assert!(parse_amount(".5").is_err());
        assert!(parse_amount("1.").is_err());
    }

    #[test]
    fn excludes_unconfirmed_incoming_but_allows_own_unconfirmed_change_up_to_25() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let incoming = utxo(1, 0, 100_000, false);
        let own = utxo(2, 1, 50_000, false);

        // Unconfirmed incoming alone -> rejected.
        let err = select_and_build_unsigned_tx(
            &test_pubkey(),
            dest,
            BitcoinAmount::Sats(20_000),
            5,
            std::slice::from_ref(&incoming),
            &HashSet::new(),
            &HashMap::new(),
            &[],
        )
        .unwrap_err();
        assert!(err.contains("no spendable UTXOs"));

        // Own unconfirmed change at depth 24 -> allowed (child depth 25).
        let mut own_map = HashMap::new();
        own_map.insert((own.txid.clone(), 1), 24);
        let built = select_and_build_unsigned_tx(
            &test_pubkey(),
            dest,
            BitcoinAmount::Sats(20_000),
            5,
            &[incoming.clone(), own.clone()],
            &HashSet::new(),
            &own_map,
            &[],
        )
        .unwrap();
        assert_eq!(built.ancestor_depth, 25);
        assert_eq!(built.inputs.len(), 1);
        assert_eq!(built.inputs[0].txid, own.txid);

        // Own unconfirmed change at depth 25 -> exceeds mempool limit 25, excluded.
        own_map.insert((own.txid.clone(), 1), 25);
        assert!(
            select_and_build_unsigned_tx(
                &test_pubkey(),
                dest,
                BitcoinAmount::Sats(20_000),
                5,
                &[own],
                &HashSet::new(),
                &own_map,
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn all_sweep_caps_at_32_largest_and_reports_remaining_utxos() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let utxos: Vec<EsploraUtxo> = (1..=35u8)
            .map(|i| utxo(i, 0, (i as u64) * 10_000, true))
            .collect();
        let built = select_and_build_unsigned_tx(
            &test_pubkey(),
            dest,
            BitcoinAmount::All,
            5,
            &utxos,
            &HashSet::new(),
            &HashMap::new(),
            &[],
        )
        .unwrap();
        assert_eq!(built.inputs.len(), 32);
        assert_eq!(built.remaining_utxos, 3);
        // Largest UTXO (35 * 10_000 = 350_000) is first.
        assert_eq!(built.inputs[0].value_sats, 350_000);
    }

    #[test]
    fn replacement_requires_conflicting_locked_input() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let u1 = utxo(1, 0, 50_000, true);
        let u2 = utxo(2, 0, 200_000, true);
        let mut locked = HashSet::new();
        locked.insert((u1.txid.clone(), 0));
        let mut required = HashSet::new();
        required.insert((u1.txid.clone(), 0));

        // Even though u2 is larger (200k vs 50k), replacement must pick u1 first!
        let built = select_and_build_unsigned_tx(
            &test_pubkey(),
            dest,
            BitcoinAmount::Sats(30_000),
            5,
            &[u1.clone(), u2],
            &locked,
            &HashMap::new(),
            &[required],
        )
        .unwrap();
        assert!(built.inputs.iter().any(|i| i.txid == u1.txid));
    }

    #[test]
    fn intent_rejects_unknown_fields() {
        let bad = r#"{"to":"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu","amount":"10000 sats","replaces_unresolved":"btc-1"}"#;
        assert!(serde_json::from_str::<BitcoinTransferIntent>(bad).is_err());
    }

    #[test]
    fn two_depth_13_unconfirmed_change_chains_exceed_25_ancestor_limit() {
        let dest = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        let change_a = utxo(1, 1, 50_000, false);
        let change_b = utxo(2, 1, 50_000, false);
        let mut own_change = HashMap::new();
        own_change.insert((change_a.txid.clone(), 1), 13u32);
        own_change.insert((change_b.txid.clone(), 1), 13u32);

        // Spending both requires 13 + 13 + 1 = 27 ancestors > 25 even though
        // each individual parent chain is only depth 13.
        let err = select_and_build_unsigned_tx(
            &test_pubkey(),
            dest,
            BitcoinAmount::Sats(80_000),
            5,
            &[change_a, change_b],
            &HashSet::new(),
            &own_change,
            &[],
        )
        .unwrap_err();
        assert!(
            err.contains("exceeds mempool limit"),
            "expected ancestor limit rejection, got: {err}"
        );
    }
}
