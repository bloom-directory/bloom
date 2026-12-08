use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::{get, post};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
};
use bloom_bitcoin::BitcoinClient;
use bloom_bitcoin_tx::{
    BitcoinAccountPin, BitcoinOutbox, BitcoinOutboxState, BitcoinReconciler, BitcoinTransferEngine,
    BitcoinTransferIntent, BitcoinTxStatus, RECEIPT_FILE, UNRESOLVED_FILE,
    assemble_signed_p2wpkh_tx, derive_p2wpkh_address,
};
use bloom_broker_api::{Digest32, KeyRef, KeySpec, Token};
use bloom_proto::{BITCOIN_MAINNET_GENESIS_HASH, BitcoinSpec, EndpointSpec};
use k256::ecdsa::SigningKey;
use parking_lot::RwLock;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockEsploraState {
    utxos_json: String,
    raw_txs: HashMap<String, String>,
    tx_statuses: HashMap<String, Option<String>>,
    broadcasts: Vec<String>,
}

async fn spawn_esplora(state: Arc<RwLock<MockEsploraState>>) -> String {
    let s1 = state.clone();
    let s2 = state.clone();
    let s3 = state.clone();
    let s4 = state.clone();
    let app = Router::new()
        .route(
            "/block-height/0",
            get(|| async { BITCOIN_MAINNET_GENESIS_HASH }),
        )
        .route("/blocks/tip/height", get(|| async { "890125" }))
        .route(
            "/fee-estimates",
            get(|| async { r#"{"1":10.0,"2":8.0,"6":4.0,"12":2.0}"# }),
        )
        .route(
            "/address/{addr}/utxo",
            get(move |Path(_addr): Path<String>| {
                let s = s1.clone();
                async move { s.read().utxos_json.clone() }
            }),
        )
        .route(
            "/tx/{txid}/hex",
            get(move |Path(txid): Path<String>| {
                let s = s2.clone();
                async move {
                    match s.read().raw_txs.get(&txid).cloned() {
                        Some(hex) => (StatusCode::OK, hex),
                        None => (StatusCode::NOT_FOUND, "not found".to_owned()),
                    }
                }
            }),
        )
        .route(
            "/tx/{txid}/status",
            get(move |Path(txid): Path<String>| {
                let s = s3.clone();
                async move {
                    match s.read().tx_statuses.get(&txid).cloned().flatten() {
                        Some(json) => (StatusCode::OK, json),
                        None => (StatusCode::NOT_FOUND, "Transaction not found".to_owned()),
                    }
                }
            }),
        )
        .route(
            "/tx",
            post(move |body: String| {
                let s = s4.clone();
                async move {
                    let tx: Transaction = deserialize_hex(body.trim()).unwrap();
                    let txid = tx.compute_txid().to_string();
                    s.write().broadcasts.push(body);
                    txid
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn dummy_key_ref() -> KeyRef {
    KeyRef {
        backend: Token::new("local").unwrap(),
        backend_instance: Token::new("w").unwrap(),
        locator: "btc-0".into(),
        key_spec: KeySpec::Secp256k1,
        public_key_fingerprint: Digest32::from_bytes([7; 32]),
        derivation: None,
    }
}

#[tokio::test]
async fn stage_sign_assemble_confirm_and_cascade_eviction_unresolved() {
    let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());

    let funding_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: sender_script.clone(),
        }],
    };
    let funding_txid = funding_tx.compute_txid().to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut guard = state.write();
        guard
            .raw_txs
            .insert(funding_txid.clone(), serialize_hex(&funding_tx));
        guard.utxos_json = serde_json::json!([{
            "txid": funding_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
    }

    let url = spawn_esplora(state.clone()).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
        })
        .unwrap(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(tmp.path().join(".bitcoin-outbox")).unwrap();
    let engine = BitcoinTransferEngine::new(client.clone(), outbox.clone(), None);

    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };
    let dest = Address::p2wpkh(&sender_pk, Network::Bitcoin).to_string();
    let (mut parent, plan_md) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: dest.clone(),
                amount: "0.0005 BTC".into(),
                fee_rate: Some("fast".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    assert!(plan_md.contains("0.00050000 BTC"));
    assert_eq!(parent.amount_sats, 50_000);
    assert!(parent.change_sats > 100_000);
    assert_eq!(parent.prev_txs_hex.len(), 1);

    // Sign each sighash with k256 and assemble the signed SegWit transaction.
    let mut sigs = Vec::new();
    for sighash_hex in &parent.sighashes_hex {
        let digest: [u8; 32] = hex::decode(sighash_hex).unwrap().try_into().unwrap();
        let (sig, rec) = sk.sign_prehash_recoverable(&digest);
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = rec.to_byte();
        sigs.push(out);
    }
    let (signed_hex, parent_txid) =
        assemble_signed_p2wpkh_tx(&parent.unsigned_tx_hex, &compressed_pubkey, &sigs).unwrap();
    let parsed_signed: Transaction = deserialize_hex(&signed_hex).unwrap();
    assert_eq!(parsed_signed.compute_txid().to_string(), parent_txid);
    assert_eq!(parsed_signed.input[0].witness.len(), 2);

    // Simulate broadcast -> Sent state.
    parent.status = BitcoinTxStatus::Sent;
    parent.txid = Some(parent_txid.clone());
    parent.signed_tx_hex = Some(signed_hex.clone());
    parent.broadcast_at_ms = Some(1);
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &parent,
        )
        .unwrap();

    // Now expose parent's unconfirmed change on Esplora and stage a child spending it.
    {
        let mut guard = state.write();
        guard.raw_txs.insert(parent_txid.clone(), signed_hex);
        guard.utxos_json = serde_json::json!([{
            "txid": parent_txid,
            "vout": parent.change_vout.unwrap(),
            "status": {"confirmed": false},
            "value": parent.change_sats
        }])
        .to_string();
        guard.tx_statuses.insert(
            parent_txid.clone(),
            Some(r#"{"confirmed":false}"#.to_owned()),
        );
    }
    client.invalidate_address_cache(&sender_addr);
    let balance = engine
        .balance_breakdown("main", "bitcoin", &sender_addr)
        .await
        .unwrap();
    assert_eq!(balance.unconfirmed_change_sats, parent.change_sats);
    assert_eq!(balance.spendable_sats, parent.change_sats);

    let (mut child, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: dest,
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(child.ancestor_depth, 2);
    assert_eq!(child.parent_txids, vec![parent_txid.clone()]);

    child.status = BitcoinTxStatus::Sent;
    child.txid = Some(hex::encode([0x99u8; 32]));
    child.broadcast_at_ms = Some(1);
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &child,
        )
        .unwrap();

    // Evict parent from Esplora -> reconciler marks BOTH parent and child unresolved!
    state.write().tx_statuses.insert(parent_txid.clone(), None);
    state.write().tx_statuses.insert(
        child.txid.clone().unwrap(),
        Some(r#"{"confirmed":false}"#.to_owned()),
    );
    let reconciler =
        BitcoinReconciler::new(client.clone(), outbox.clone()).with_eviction_grace_ms(0);
    let updated = reconciler
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert_eq!(updated, 2);

    assert!(
        outbox
            .entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &parent.id)
            .join(UNRESOLVED_FILE)
            .exists()
    );
    assert!(
        outbox
            .entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &child.id)
            .join(UNRESOLVED_FILE)
            .exists()
    );

    // Parent's inputs remain locked after becoming unresolved!
    let locked = outbox.locked_outpoints("main", "bitcoin", None).unwrap();
    assert!(locked.contains(&(funding_txid, 0)));

    // Finally, verify receipt.json writing when a sent tx confirms.
    let mut confirmed_entry = parent.clone();
    confirmed_entry.id = "btc-confirm-test".into();
    confirmed_entry.status = BitcoinTxStatus::Sent;
    confirmed_entry.txid = Some(hex::encode([0x55u8; 32]));
    outbox
        .save(BitcoinOutboxState::Sent, &confirmed_entry, None)
        .unwrap();
    state.write().tx_statuses.insert(
        confirmed_entry.txid.clone().unwrap(),
        Some(r#"{"confirmed":true,"block_height":890124,"block_hash":"0000000000000000000123456789abcdef0123456789abcdef0123456789abcd","block_time":1700000100}"#.to_owned()),
    );
    let updated2 = reconciler
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert_eq!(updated2, 1);
    assert!(
        outbox
            .entry_dir(
                "main",
                "bitcoin",
                BitcoinOutboxState::Sent,
                "btc-confirm-test"
            )
            .join(RECEIPT_FILE)
            .exists()
    );
}
