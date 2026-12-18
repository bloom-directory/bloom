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
    reject_broadcast: bool,
    tip_height: Option<u64>,
}

async fn spawn_esplora(state: Arc<RwLock<MockEsploraState>>) -> String {
    let s0 = state.clone();
    let s1 = state.clone();
    let s2 = state.clone();
    let s3 = state.clone();
    let s4 = state.clone();
    let app = Router::new()
        .route(
            "/block-height/0",
            get(|| async { BITCOIN_MAINNET_GENESIS_HASH }),
        )
        .route(
            "/blocks/tip/height",
            get(move || {
                let s = s0.clone();
                async move { s.read().tip_height.unwrap_or(890125).to_string() }
            }),
        )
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
            "/tx/{txid}",
            get(move |Path(txid): Path<String>| {
                let s = s3.clone();
                async move {
                    match s.read().tx_statuses.get(&txid).cloned().flatten() {
                        Some(json) => (
                            StatusCode::OK,
                            format!(r#"{{"txid":"{txid}","status":{json}}}"#),
                        ),
                        None => (StatusCode::NOT_FOUND, "Transaction not found".to_owned()),
                    }
                }
            }),
        )
        .route(
            "/tx/{txid}/status",
            get(|Path(_txid): Path<String>| async {
                // Live Esplora returns 200 {"confirmed":false} even for unknown txids.
                (StatusCode::OK, r#"{"confirmed":false}"#.to_owned())
            }),
        )
        .route(
            "/tx",
            post(move |body: String| {
                let s = s4.clone();
                async move {
                    if s.read().reject_broadcast {
                        return (StatusCode::BAD_REQUEST, "min relay fee not met".to_owned());
                    }
                    let tx: Transaction = deserialize_hex(body.trim()).unwrap();
                    let txid = tx.compute_txid().to_string();
                    s.write().broadcasts.push(body);
                    (StatusCode::OK, txid)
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
    let engine =
        BitcoinTransferEngine::with_backend(client.clone(), outbox.clone(), Some(dummy_backend()));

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

    // Sign each double-SHA256 sighash (derived from preimage_sha256) with k256
    // and assemble the signed SegWit transaction.
    let mut sigs = Vec::new();
    for preimage_sha256_hex in &parent.preimage_sha256s_hex {
        use sha2::{Digest as _, Sha256};
        let first_sha: [u8; 32] = hex::decode(preimage_sha256_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let digest: [u8; 32] = Sha256::digest(first_sha).into();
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

    // Evict parent from Esplora (and reject rebroadcast, e.g. min relay fee) ->
    // reconciler marks BOTH parent and child unresolved!
    {
        let mut guard = state.write();
        guard.reject_broadcast = true;
        guard.tx_statuses.insert(parent_txid.clone(), None);
        guard.tx_statuses.insert(
            child.txid.clone().unwrap(),
            Some(r#"{"confirmed":false}"#.to_owned()),
        );
    }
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

    // Path traversal in replaces_unresolved_id is rejected (F19).
    let bad_replace = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "20000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: Some("../escape".into()),
            },
        )
        .await;
    assert!(bad_replace.is_err());

    // Parent's inputs remain locked after becoming unresolved!
    let locked = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap();
    assert!(locked.contains(&(funding_txid.clone(), 0)));

    // Stage one replacement for the unresolved parent (reusing funding_txid:0).
    state.write().utxos_json = serde_json::json!([{
        "txid": funding_txid,
        "vout": 0,
        "status": {"confirmed": true, "block_height": 890100},
        "value": 200_000
    }])
    .to_string();
    client.invalidate_address_cache(&sender_addr);
    let (mut replacement, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "50000 sats".into(),
                fee_rate: Some("12".into()),
                replaces_unresolved_id: Some(parent.id.clone()),
            },
        )
        .await
        .unwrap();
    // A second concurrent replacement of the same unresolved tx is rejected (F9).
    let second_replacement = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "50000 sats".into(),
                fee_rate: Some("15".into()),
                replaces_unresolved_id: Some(parent.id.clone()),
            },
        )
        .await;
    assert!(
        second_replacement.is_err(),
        "second concurrent replacement must be rejected"
    );

    // When the replacement confirms at 1 confirmation, the original unresolved
    // entry is marked Superseded and its unresolved.md is removed (its inputs
    // remain locked until the winner reaches FINAL_CONFIRMATIONS).
    replacement.status = BitcoinTxStatus::Sent;
    replacement.txid = Some(hex::encode([0x55u8; 32]));
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &replacement,
        )
        .unwrap();
    state.write().tx_statuses.insert(
        replacement.txid.clone().unwrap(),
        Some(r#"{"confirmed":true,"block_height":890124,"block_hash":"0000000000000000000123456789abcdef0123456789abcdef0123456789abcd","block_time":1700000100}"#.to_owned()),
    );
    let updated2 = reconciler
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert!(updated2 >= 1);
    assert!(
        outbox
            .entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &replacement.id)
            .join(RECEIPT_FILE)
            .exists()
    );
    let orig_after = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Sent, &parent.id)
        .unwrap();
    assert_eq!(orig_after.status, BitcoinTxStatus::Superseded);
    assert!(
        !outbox
            .entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &parent.id)
            .join(UNRESOLVED_FILE)
            .exists()
    );
    // tx_hash file is written on transition to sent/ (I7).
    assert!(
        outbox
            .entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &replacement.id)
            .join(bloom_bitcoin_tx::TX_HASH_FILE)
            .exists()
    );
}

#[tokio::test]
async fn replacing_a_replacement_refuses_if_ancestor_confirmed_and_sweep_expires_pending() {
    let dir = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(dir.path().join("btc-outbox")).unwrap();
    let sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());

    let make_funding = |tag: u32, sats: u64| Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(tag),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: sender_script.clone(),
        }],
    };
    let funding_a = make_funding(10, 50_000);
    let funding_b = make_funding(11, 200_000);
    let txid_a = funding_a.compute_txid().to_string();
    let txid_b = funding_b.compute_txid().to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut guard = state.write();
        guard
            .raw_txs
            .insert(txid_a.clone(), serialize_hex(&funding_a));
        guard
            .raw_txs
            .insert(txid_b.clone(), serialize_hex(&funding_b));
        guard.utxos_json = serde_json::json!([
            {"txid": txid_a, "vout": 0, "status": {"confirmed": true, "block_height": 890100}, "value": 50_000},
            {"txid": txid_b, "vout": 0, "status": {"confirmed": true, "block_height": 890100}, "value": 200_000}
        ])
        .to_string();
    }
    let base_url = spawn_esplora(state.clone()).await;
    let spec = BitcoinSpec {
        name: "bitcoin".into(),
        endpoints: vec![EndpointSpec {
            url: base_url,
            weight: 100,
            cu_per_sec: None,
            max_rps: None,
            http_only: true,
        }],
        expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
    };
    let client = Arc::new(BitcoinClient::new(spec).unwrap());
    let engine =
        BitcoinTransferEngine::with_backend(client.clone(), outbox.clone(), Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    // Stage A spending txid_b:0 (largest), mark Unresolved, then B replaces A spending both UTXOs.
    let (mut a, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "30000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    a.status = BitcoinTxStatus::Unresolved;
    a.txid = Some(hex::encode([0xa1u8; 32]));
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &a,
        )
        .unwrap();

    // Stage B replacing A (spends both a's input and the other UTXO).
    let (mut b, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "210000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: Some(a.id.clone()),
            },
        )
        .await
        .unwrap();
    b.status = BitcoinTxStatus::Unresolved;
    b.txid = Some(hex::encode([0xb2u8; 32]));
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &b,
        )
        .unwrap();

    // Now A confirms on-chain!
    a.status = BitcoinTxStatus::Confirmed;
    outbox.save(BitcoinOutboxState::Sent, &a, None).unwrap();

    // Attempting to stage C with replaces_unresolved_id = B must be refused (I1).
    let err = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "100000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: Some(b.id.clone()),
            },
        )
        .await
        .expect_err("must refuse replacing B when ancestor A is already confirmed");
    assert!(err.contains("already confirmed"), "unexpected error: {err}");

    // Verify sweep_expired removes stale pending entries (I22).
    // Finalize A (>= FINAL_CONFIRMATIONS) and mark B Superseded so B's unique
    // input unlocks and a fresh pending entry can stage.
    outbox
        .write_receipt(
            "main",
            "bitcoin",
            &a.id,
            &bloom_bitcoin_tx::BitcoinReceipt {
                txid: a.txid.clone().unwrap(),
                to: a.to.clone(),
                amount_sats: a.amount_sats,
                fee_sats: a.fee_sats,
                block_height: Some(890_100),
                block_hash: Some("00".repeat(32)),
                block_time: Some(1_700_000_000),
                confirmations: bloom_bitcoin_tx::FINAL_CONFIRMATIONS,
            },
        )
        .unwrap();
    b.status = BitcoinTxStatus::Superseded;
    outbox.save(BitcoinOutboxState::Sent, &b, None).unwrap();
    let (stale, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "10000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    let swept = outbox
        .sweep_expired(stale.created_at_ms + 3_600_000, 1_800_000)
        .unwrap();
    assert_eq!(swept.len(), 1);
    assert!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Pending, &stale.id)
            .is_err()
    );
    let failed_entry = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Failed, &stale.id)
        .unwrap();
    assert_eq!(failed_entry.status, BitcoinTxStatus::Expired);
}

struct FakeBitcoinBackend {
    signing_key: k256::ecdsa::SigningKey,
    status: parking_lot::Mutex<bloom_bitcoin_tx::BitcoinApprovalStatus>,
    approval_id: bloom_broker_api::Digest32,
}

fn dummy_backend() -> Arc<dyn bloom_bitcoin_tx::BitcoinSigningBackend> {
    Arc::new(FakeBitcoinBackend {
        signing_key: SigningKey::from_slice(&[0x01u8; 32]).unwrap(),
        status: parking_lot::Mutex::new(bloom_bitcoin_tx::BitcoinApprovalStatus::Active),
        approval_id: bloom_broker_api::Digest32::from_bytes([0xaa; 32]),
    })
}

impl bloom_bitcoin_tx::BitcoinSigningBackend for FakeBitcoinBackend {
    fn sign_transfer<'a>(
        &'a self,
        request: bloom_bitcoin_tx::SignBitcoinTransferRequest<'a>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<bloom_bitcoin_tx::BitcoinSignOutcome, String>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if request.approval_id.is_none() {
                return Ok(bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired {
                    approval_id: self.approval_id.clone(),
                    ceremony_url: "http://127.0.0.1:28735/ceremony/test".into(),
                    ceremony_expires_at_ms: request.expires_at_ms,
                });
            }
            let mut sigs = Vec::with_capacity(request.preimage_sha256s.len());
            for preimage in request.preimage_sha256s {
                use sha2::Digest as _;
                let sighash: [u8; 32] = sha2::Sha256::digest(preimage).into();
                let (sig, rec) = self.signing_key.sign_prehash_recoverable(&sighash);
                let mut raw = [0u8; 65];
                raw[..64].copy_from_slice(&sig.to_bytes());
                raw[64] = rec.to_byte();
                sigs.push(raw);
            }
            Ok(bloom_bitcoin_tx::BitcoinSignOutcome::Signed { signatures: sigs })
        })
    }

    fn approval_status<'a>(
        &'a self,
        _approval_id: bloom_broker_api::Digest32,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<bloom_bitcoin_tx::BitcoinApprovalStatus, String>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move { Ok(self.status.lock().clone()) })
    }
}

#[tokio::test]
async fn confirm_with_fake_broker_handles_pending_active_and_broadcast_failure() {
    let signing_key = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let prev_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: sender_script,
        }],
    };
    let prev_txid = prev_tx.compute_txid().to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut g = state.write();
        g.raw_txs.insert(prev_txid.clone(), serialize_hex(&prev_tx));
        g.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890_000},
            "value": 100_000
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
    let temp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(temp.path().join("btc-outbox")).unwrap();

    let approval_id = bloom_broker_api::Digest32::from_bytes([0xab; 32]);
    let backend = Arc::new(FakeBitcoinBackend {
        signing_key,
        status: parking_lot::Mutex::new(bloom_bitcoin_tx::BitcoinApprovalStatus::Pending {
            ceremony_url: Some("http://127.0.0.1:28735/ceremony/test".into()),
            ceremony_expires_at_ms: Some(9_999_999_999_999),
        }),
        approval_id,
    });
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(backend.clone()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    // 1. First confirm prepares approval.
    let outcome = engine.confirm("main", "bitcoin", &staged.id).await.unwrap();
    assert!(matches!(
        outcome,
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));

    // 2. Retry while Pending returns ApprovalRequired cleanly (I1).
    let outcome2 = engine.confirm("main", "bitcoin", &staged.id).await.unwrap();
    assert!(matches!(
        outcome2,
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));

    // 3. Once Active, confirm signs and broadcasts; broadcast failure keeps
    //    tx_hash out of intent.json (I5).
    state.write().reject_broadcast = true;
    *backend.status.lock() = bloom_bitcoin_tx::BitcoinApprovalStatus::Active;
    let err = engine
        .confirm("main", "bitcoin", &staged.id)
        .await
        .unwrap_err();
    assert!(err.contains("broadcast failed"), "unexpected error: {err}");
    let sent_dir = outbox.entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &staged.id);
    let intent_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(sent_dir.join("intent.json")).unwrap()).unwrap();
    assert!(
        intent_val.get("tx_hash").is_none(),
        "tx_hash must not be in intent.json after failed broadcast"
    );
    let attempt_val: serde_json::Value = serde_json::from_slice(
        &std::fs::read(sent_dir.join(bloom_bitcoin_tx::BROADCAST_ATTEMPTED_FILE)).unwrap(),
    )
    .unwrap();
    assert!(attempt_val.get("txid").and_then(|v| v.as_str()).is_some());
    assert!(
        attempt_val
            .get("error")
            .and_then(|v| v.as_str())
            .is_some_and(|e| e.contains("min relay fee not met"))
    );
}

#[tokio::test]
async fn owner_decline_moves_entry_to_failed_and_cancel_cancels_ceremony() {
    struct RecordingBackend {
        inner: FakeBitcoinBackend,
        cancelled_ops: parking_lot::Mutex<Vec<bloom_broker_api::OperationId>>,
    }

    impl bloom_bitcoin_tx::BitcoinSigningBackend for RecordingBackend {
        fn sign_transfer<'a>(
            &'a self,
            request: bloom_bitcoin_tx::SignBitcoinTransferRequest<'a>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinSignOutcome, String>,
                    > + Send
                    + 'a,
            >,
        > {
            self.inner.sign_transfer(request)
        }

        fn approval_status<'a>(
            &'a self,
            approval_id: bloom_broker_api::Digest32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinApprovalStatus, String>,
                    > + Send
                    + 'a,
            >,
        > {
            self.inner.approval_status(approval_id)
        }

        fn cancel_ceremony<'a>(
            &'a self,
            operation_id: bloom_broker_api::OperationId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            self.cancelled_ops.lock().push(operation_id);
            Box::pin(async { Ok(()) })
        }
    }

    let signing_key = SigningKey::from_slice(&[0x43u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let prev_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: sender_script,
        }],
    };
    let prev_txid = prev_tx.compute_txid().to_string();
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut g = state.write();
        g.raw_txs.insert(prev_txid.clone(), serialize_hex(&prev_tx));
        g.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890_000},
            "value": 100_000
        }])
        .to_string();
    }
    let url = spawn_esplora(state).await;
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
    let temp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(temp.path().join("btc-outbox")).unwrap();
    let backend = Arc::new(RecordingBackend {
        inner: FakeBitcoinBackend {
            signing_key,
            status: parking_lot::Mutex::new(bloom_bitcoin_tx::BitcoinApprovalStatus::Cancelled),
            approval_id: bloom_broker_api::Digest32::from_bytes([0xcd; 32]),
        },
        cancelled_ops: parking_lot::Mutex::new(Vec::new()),
    });
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(backend.clone()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    // Owner decline (R11): prepare -> Cancelled -> moves to failed/ and refuses.
    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        engine.confirm("main", "bitcoin", &staged.id).await.unwrap(),
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));
    let err = engine
        .confirm("main", "bitcoin", &staged.id)
        .await
        .unwrap_err();
    assert!(err.contains("owner declined"), "unexpected error: {err}");
    assert!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Pending, &staged.id)
            .is_err()
    );
    let failed = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Failed, &staged.id)
        .unwrap();
    assert_eq!(failed.status, BitcoinTxStatus::Cancelled);

    // Explicit cancel (R12): best-effort cancels the open ceremony in Broker.
    let (staged2, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        engine
            .confirm("main", "bitcoin", &staged2.id)
            .await
            .unwrap(),
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));
    engine.cancel("main", "bitcoin", &staged2.id).await.unwrap();
    assert_eq!(backend.cancelled_ops.lock().len(), 1);
}

#[tokio::test]
async fn refused_first_prepare_resets_timestamps_and_raises_attempt_after_11_minutes() {
    struct FlakyPrepareBackend {
        fail_next: parking_lot::Mutex<Option<String>>,
        seen_attempts: parking_lot::Mutex<Vec<(u32, u64, u64)>>,
        approval_id: bloom_broker_api::Digest32,
    }

    impl bloom_bitcoin_tx::BitcoinSigningBackend for FlakyPrepareBackend {
        fn sign_transfer<'a>(
            &'a self,
            request: bloom_bitcoin_tx::SignBitcoinTransferRequest<'a>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinSignOutcome, String>,
                    > + Send
                    + 'a,
            >,
        > {
            self.seen_attempts.lock().push((
                request.approval_attempt,
                request.issued_at_ms,
                request.expires_at_ms,
            ));
            let err = self.fail_next.lock().take();
            let approval_id = self.approval_id.clone();
            Box::pin(async move {
                if let Some(msg) = err {
                    return Err(msg);
                }
                Ok(bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired {
                    approval_id,
                    ceremony_url: "http://127.0.0.1:28735/ceremony/fresh".into(),
                    ceremony_expires_at_ms: request.expires_at_ms,
                })
            })
        }

        fn approval_status<'a>(
            &'a self,
            _approval_id: bloom_broker_api::Digest32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinApprovalStatus, String>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(bloom_bitcoin_tx::BitcoinApprovalStatus::Active) })
        }
    }

    let signing_key = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let prev_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: sender_script,
        }],
    };
    let prev_txid = prev_tx.compute_txid().to_string();
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut g = state.write();
        g.raw_txs.insert(prev_txid.clone(), serialize_hex(&prev_tx));
        g.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890_000},
            "value": 100_000
        }])
        .to_string();
    }
    let url = spawn_esplora(state).await;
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
    let temp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(temp.path().join("btc-outbox")).unwrap();
    let backend = Arc::new(FlakyPrepareBackend {
        fail_next: parking_lot::Mutex::new(Some("Broker transport timeout".into())),
        seen_attempts: parking_lot::Mutex::new(Vec::new()),
        approval_id: bloom_broker_api::Digest32::from_bytes([0xef; 32]),
    });
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(backend.clone()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };
    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    // First prepare fails with a transient error (timestamps stay saved).
    let t0 = 1_700_000_000_000u64;
    assert!(
        engine
            .confirm_at("main", "bitcoin", &staged.id, t0)
            .await
            .is_err()
    );
    let after_transient = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Pending, &staged.id)
        .unwrap();
    assert_eq!(after_transient.approval_issued_at_ms, Some(t0));
    assert_eq!(after_transient.approval_expires_at_ms, Some(t0 + 600_000));

    // Advance 11 minutes: expired timestamps are cleared and approval_attempt rises.
    let t1 = t0 + 11 * 60 * 1_000;
    assert!(matches!(
        engine
            .confirm_at("main", "bitcoin", &staged.id, t1)
            .await
            .unwrap(),
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));
    let attempts = backend.seen_attempts.lock().clone();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0], (0, t0, t0 + 600_000));
    assert_eq!(attempts[1], (1, t1, t1 + 600_000));

    // Definite refusal clears timestamps immediately without waiting for expiry.
    engine.cancel("main", "bitcoin", &staged.id).await.unwrap();
    let (staged2, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "20000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    *backend.fail_next.lock() = Some("POLICY_DENIED: destination outside wallet policy".into());
    assert!(
        engine
            .confirm_at("main", "bitcoin", &staged2.id, t1)
            .await
            .is_err()
    );
    let after_refusal = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Pending, &staged2.id)
        .unwrap();
    assert_eq!(after_refusal.approval_issued_at_ms, None);
    assert_eq!(after_refusal.approval_expires_at_ms, None);
    assert_eq!(after_refusal.approval_attempt, 1);
}

#[tokio::test]
async fn superseded_parent_cascades_superseded_to_descendant() {
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    let parent_txid = hex::encode([0xaa; 32]);
    let replacement_txid = hex::encode([0xbb; 32]);
    let child_txid = hex::encode([0xcc; 32]);
    state.write().tx_statuses.insert(
        replacement_txid.clone(),
        Some(r#"{"confirmed":true,"block_height":890120}"#.into()),
    );
    let url = spawn_esplora(state).await;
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
    let temp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(temp.path().join("btc-outbox")).unwrap();
    let shared_input = bloom_bitcoin_tx::BitcoinOutpoint {
        txid: hex::encode([0x11; 32]),
        vout: 0,
        value_sats: 100_000,
    };
    let make_entry = |id: &str,
                      txid: &str,
                      inputs: Vec<bloom_bitcoin_tx::BitcoinOutpoint>,
                      parents: Vec<String>,
                      status: BitcoinTxStatus| {
        bloom_bitcoin_tx::StagedBitcoinTransfer {
            id: id.into(),
            wallet: "main".into(),
            chain: "bitcoin".into(),
            sender_address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu".into(),
            sender_compressed_pubkey_hex:
                "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c".into(),
            account_key_ref: dummy_key_ref(),
            to: "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el".into(),
            amount_sats: 50_000,
            change_sats: 48_000,
            change_vout: Some(1),
            fee_sats: 2_000,
            fee_rate_sat_vb: 10,
            estimated_vbytes: 141,
            inputs,
            unsigned_tx_hex: String::new(),
            prev_txs_hex: Vec::new(),
            preimage_sha256s_hex: Vec::new(),
            genesis_hash: BITCOIN_MAINNET_GENESIS_HASH.into(),
            ancestor_depth: if parents.is_empty() { 0 } else { 1 },
            parent_txids: parents,
            remaining_utxos: 0,
            replaces_unresolved_id: None,
            status,
            txid: Some(txid.into()),
            signed_tx_hex: None,
            approval_id: None,
            approval_ceremony_url: None,
            approval_issued_at_ms: None,
            approval_expires_at_ms: None,
            approval_attempt: 0,
            created_at_ms: 1_000,
            broadcast_at_ms: Some(1_000),
            error: None,
        }
    };

    let parent = make_entry(
        "btc-parent",
        &parent_txid,
        vec![shared_input.clone()],
        vec![],
        BitcoinTxStatus::Unresolved,
    );
    let replacement = make_entry(
        "btc-replacement",
        &replacement_txid,
        vec![shared_input],
        vec![],
        BitcoinTxStatus::Sent,
    );
    let child = make_entry(
        "btc-child",
        &child_txid,
        vec![bloom_bitcoin_tx::BitcoinOutpoint {
            txid: parent_txid.clone(),
            vout: 1,
            value_sats: 48_000,
        }],
        vec![parent_txid],
        BitcoinTxStatus::Unresolved,
    );
    outbox
        .save(BitcoinOutboxState::Sent, &parent, None)
        .unwrap();
    outbox
        .save(BitcoinOutboxState::Sent, &replacement, None)
        .unwrap();
    outbox.save(BitcoinOutboxState::Sent, &child, None).unwrap();

    // Check R101 effective fee rate & R96 evidence-size cap wording in plan.md.
    let mut plan_entry = replacement.clone();
    plan_entry.fee_sats = 2_820;
    plan_entry.estimated_vbytes = 141;
    plan_entry.fee_rate_sat_vb = 10;
    plan_entry.remaining_utxos = 2;
    let plan = bloom_bitcoin_tx::render_plan_md(&plan_entry);
    assert!(
        plan.contains("20 sat/vB"),
        "expected effective rate: {plan}"
    );
    assert!(
        plan.contains("Sweep capped at 32 inputs; **2** smaller spendable UTXO(s) remain unspent."),
        "expected 32-input cap wording: {plan}"
    );

    let reconciler = BitcoinReconciler::new(client, outbox.clone());
    reconciler
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();

    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-parent")
            .unwrap()
            .status,
        BitcoinTxStatus::Superseded
    );
    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-child")
            .unwrap()
            .status,
        BitcoinTxStatus::Superseded
    );
}

#[tokio::test]
async fn confirm_exhausted_approval_recovers_signed_result_without_re_requesting() {
    let signing_key = SigningKey::from_slice(&[0x43u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());
    let prev_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: sender_script,
        }],
    };
    let prev_txid = prev_tx.compute_txid().to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut g = state.write();
        g.raw_txs.insert(prev_txid.clone(), serialize_hex(&prev_tx));
        g.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890_000},
            "value": 100_000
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
    let outbox = BitcoinOutbox::new(tmp.path().join("btc-outbox")).unwrap();

    struct ExhaustedRecoverBackend {
        approval_id: Digest32,
        recovered: parking_lot::Mutex<Vec<[u8; 65]>>,
        sign_calls: std::sync::atomic::AtomicUsize,
    }
    impl bloom_bitcoin_tx::BitcoinSigningBackend for ExhaustedRecoverBackend {
        fn sign_transfer<'a>(
            &'a self,
            request: bloom_bitcoin_tx::SignBitcoinTransferRequest<'a>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinSignOutcome, String>,
                    > + Send
                    + 'a,
            >,
        > {
            self.sign_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired {
                    approval_id: self.approval_id.clone(),
                    ceremony_url: "http://127.0.0.1:28735/ceremony/first".into(),
                    ceremony_expires_at_ms: request.expires_at_ms,
                })
            })
        }
        fn approval_status<'a>(
            &'a self,
            _approval_id: Digest32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinApprovalStatus, String>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(bloom_bitcoin_tx::BitcoinApprovalStatus::Exhausted) })
        }
        fn recover_signed_transfer<'a>(
            &'a self,
            _operation_id: bloom_broker_api::OperationId,
            expected_inputs: usize,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Option<Vec<[u8; 65]>>, String>> + Send + 'a,
            >,
        > {
            let sigs = self.recovered.lock().clone();
            assert_eq!(expected_inputs, sigs.len());
            Box::pin(async move { Ok(Some(sigs)) })
        }
    }

    let backend = Arc::new(ExhaustedRecoverBackend {
        approval_id: Digest32::from_bytes([0x55; 32]),
        recovered: parking_lot::Mutex::new(Vec::new()),
        sign_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(backend.clone()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };
    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "20000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    // Compute the exact signature that Broker would have stored before the
    // response was lost.
    let preimage: [u8; 32] = hex::decode(&staged.preimage_sha256s_hex[0])
        .unwrap()
        .try_into()
        .unwrap();
    let sighash: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(preimage).into()
    };
    let (sig, rec) = signing_key.sign_prehash_recoverable(&sighash);
    let mut raw_sig = [0u8; 65];
    raw_sig[..64].copy_from_slice(&sig.to_bytes());
    raw_sig[64] = rec.to_byte();
    *backend.recovered.lock() = vec![raw_sig];

    // First confirm records approval_id via ApprovalRequired.
    let first = engine.confirm("main", "bitcoin", &staged.id).await.unwrap();
    assert!(matches!(
        first,
        bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired { .. }
    ));
    assert_eq!(
        backend.sign_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // Second confirm sees Exhausted, recovers signatures via operation_status,
    // broadcasts, and never calls sign_transfer again or bumps approval_attempt.
    let second = engine.confirm("main", "bitcoin", &staged.id).await.unwrap();
    assert!(matches!(
        second,
        bloom_bitcoin_tx::BitcoinSignOutcome::Signed { .. }
    ));
    assert_eq!(
        backend.sign_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "Exhausted recovery must not call sign_transfer or open a second ceremony"
    );
    let sent = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Sent, &staged.id)
        .unwrap();
    assert_eq!(sent.approval_attempt, 0);
    assert_eq!(state.read().broadcasts.len(), 1);
}

#[tokio::test]
async fn corrupt_outbox_entry_fails_closed_for_locks_and_stage() {
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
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
            script_pubkey: ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash()),
        }],
    };
    let funding_txid = funding_tx.compute_txid().to_string();
    let funding_hex = serialize_hex(&funding_tx);

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut guard = state.write();
        guard.utxos_json = serde_json::json!([{
            "txid": funding_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
        guard.raw_txs.insert(funding_txid.clone(), funding_hex);
    }
    let url = spawn_esplora(state).await;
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
    let outbox = BitcoinOutbox::new(tmp.path().to_path_buf()).unwrap();
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "50000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    // Corrupt pending/<id>/status.json: list_entries, locked_outpoints, balance_breakdown,
    // and stage must all fail closed rather than silently dropping the UTXO lock.
    let pending_status = outbox
        .entry_dir("main", "bitcoin", BitcoinOutboxState::Pending, &staged.id)
        .join(bloom_bitcoin_tx::STATUS_FILE);
    std::fs::write(&pending_status, b"{corrupt json").unwrap();

    let list_err = outbox
        .list_entries("main", "bitcoin", BitcoinOutboxState::Pending)
        .unwrap_err();
    assert!(
        matches!(
            list_err,
            bloom_bitcoin_tx::OutboxError::CorruptEntry {
                state: "pending",
                ..
            }
        ),
        "expected CorruptEntry for pending, got {list_err:?}"
    );
    assert!(
        outbox
            .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
            .is_err()
    );
    let stage_err = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "50000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        stage_err.contains("corrupt Bitcoin outbox entry") && stage_err.contains(&staged.id),
        "stage error should identify corrupt entry: {stage_err}"
    );
    assert!(
        engine
            .balance_breakdown("main", "bitcoin", &sender_addr)
            .await
            .is_err()
    );

    // Move corrupt entry to sent/ and remove pending/: sent/ must also fail closed.
    let sent_dir = outbox.entry_dir("main", "bitcoin", BitcoinOutboxState::Sent, &staged.id);
    std::fs::create_dir_all(sent_dir.parent().unwrap()).unwrap();
    std::fs::rename(
        outbox.entry_dir("main", "bitcoin", BitcoinOutboxState::Pending, &staged.id),
        &sent_dir,
    )
    .unwrap();
    let sent_err = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap_err();
    assert!(
        matches!(
            sent_err,
            bloom_bitcoin_tx::OutboxError::CorruptEntry { state: "sent", .. }
        ),
        "expected CorruptEntry for sent, got {sent_err:?}"
    );
}

#[tokio::test]
async fn shallow_confirmation_keeps_inputs_locked_and_demotes_on_reorg() {
    let signing_key = SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap();
    let compressed_pubkey: [u8; 33] = signing_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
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
            script_pubkey: ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash()),
        }],
    };
    let funding_txid = funding_tx.compute_txid().to_string();
    let funding_hex = serialize_hex(&funding_tx);

    let state = Arc::new(RwLock::new(MockEsploraState {
        tip_height: Some(890125),
        ..Default::default()
    }));
    {
        let mut guard = state.write();
        guard.utxos_json = serde_json::json!([{
            "txid": funding_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
        guard.raw_txs.insert(funding_txid.clone(), funding_hex);
    }
    let url = spawn_esplora(state.clone()).await;
    let make_client = || {
        Arc::new(
            BitcoinClient::new(BitcoinSpec {
                name: "bitcoin".into(),
                endpoints: vec![EndpointSpec {
                    url: url.clone(),
                    weight: 100,
                    cu_per_sec: None,
                    max_rps: None,
                    http_only: true,
                }],
                expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
            })
            .unwrap(),
        )
    };
    let client = make_client();
    let tmp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(tmp.path().to_path_buf()).unwrap();
    let engine =
        BitcoinTransferEngine::with_backend(client.clone(), outbox.clone(), Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let (mut staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "50000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    let txid = hex::encode([0x77u8; 32]);
    staged.status = BitcoinTxStatus::Sent;
    staged.txid = Some(txid.clone());
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &staged,
        )
        .unwrap();

    // 1 confirmation at tip 890125 -> Confirmed with receipt, but inputs stay locked.
    state.write().tx_statuses.insert(
        txid.clone(),
        Some(r#"{"confirmed":true,"block_height":890125,"block_hash":"0000000000000000000123456789abcdef0123456789abcdef0123456789abcd","block_time":1700000100}"#.to_owned()),
    );
    let reconciler = BitcoinReconciler::new(client, outbox.clone()).with_eviction_grace_ms(0);
    assert_eq!(
        reconciler
            .reconcile_wallet_chain("main", "bitcoin")
            .await
            .unwrap(),
        1
    );
    let receipt = outbox
        .read_receipt("main", "bitcoin", &staged.id)
        .unwrap()
        .expect("receipt written at 1 confirmation");
    assert_eq!(receipt.confirmations, 1);
    let locked = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap();
    assert!(
        locked.contains(&(funding_txid.clone(), 0)),
        "1-confirmation transfer must keep spent inputs locked against a shallow reorg"
    );

    // 1-block reorg puts the tx back in the mempool (confirmed: false):
    // reconciler removes receipt.json and demotes status back to Sent.
    state
        .write()
        .tx_statuses
        .insert(txid.clone(), Some(r#"{"confirmed":false}"#.to_owned()));
    assert_eq!(
        reconciler
            .reconcile_wallet_chain("main", "bitcoin")
            .await
            .unwrap(),
        1
    );
    let after_reorg = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Sent, &staged.id)
        .unwrap();
    assert_eq!(after_reorg.status, BitcoinTxStatus::Sent);
    assert!(
        outbox
            .read_receipt("main", "bitcoin", &staged.id)
            .unwrap()
            .is_none(),
        "reorged tx must have receipt.json removed"
    );

    // Once re-confirmed and buried to FINAL_CONFIRMATIONS (6), inputs are released.
    {
        let mut guard = state.write();
        guard.tip_height = Some(890125 + bloom_bitcoin_tx::FINAL_CONFIRMATIONS - 1);
        guard.tx_statuses.insert(
            txid,
            Some(r#"{"confirmed":true,"block_height":890125,"block_hash":"0000000000000000000123456789abcdef0123456789abcdef0123456789abcd","block_time":1700000100}"#.to_owned()),
        );
    }
    let fresh_reconciler =
        BitcoinReconciler::new(make_client(), outbox.clone()).with_eviction_grace_ms(0);
    assert_eq!(
        fresh_reconciler
            .reconcile_wallet_chain("main", "bitcoin")
            .await
            .unwrap(),
        1
    );
    let final_receipt = outbox
        .read_receipt("main", "bitcoin", &staged.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        final_receipt.confirmations,
        bloom_bitcoin_tx::FINAL_CONFIRMATIONS
    );
    let locked_after_final = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap();
    assert!(
        !locked_after_final.contains(&(funding_txid, 0)),
        "finalized transfer should release spent input lock"
    );
}

#[tokio::test]
async fn stage_refused_without_signer_and_locks_nothing() {
    let sk = SigningKey::from_slice(&[0x55u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_addr = Address::p2wpkh(&sender_pk, Network::Bitcoin).to_string();
    let sender_script = Address::p2wpkh(&sender_pk, Network::Bitcoin).script_pubkey();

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
            script_pubkey: sender_script,
        }],
    };
    let funding_txid = funding_tx.compute_txid().to_string();
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut s = state.write();
        s.utxos_json = serde_json::json!([{
            "txid": funding_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
        s.raw_txs.insert(funding_txid, serialize_hex(&funding_tx));
    }
    let base_url = spawn_esplora(state).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: base_url,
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
    let engine = BitcoinTransferEngine::new(client, outbox.clone(), None);
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let err = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "50000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("signer is not configured"),
        "unexpected error: {err}"
    );
    assert!(
        outbox
            .list_entries("main", "bitcoin", BitcoinOutboxState::Pending)
            .unwrap()
            .is_empty(),
        "refused stage must not create pending entries"
    );
    assert!(
        outbox
            .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
            .unwrap()
            .is_empty(),
        "refused stage must not lock UTXOs"
    );
}

#[tokio::test]
async fn superseded_unique_inputs_stay_locked_until_winner_final_and_reorg_restores_loser() {
    let sk = SigningKey::from_slice(&[0x66u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_addr = Address::p2wpkh(&sender_pk, Network::Bitcoin).to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    state.write().tip_height = Some(890_124);
    let base_url = spawn_esplora(state.clone()).await;
    let make_client = || {
        Arc::new(
            BitcoinClient::new(BitcoinSpec {
                name: "bitcoin".into(),
                endpoints: vec![EndpointSpec {
                    url: base_url.clone(),
                    weight: 100,
                    cu_per_sec: None,
                    max_rps: None,
                    http_only: true,
                }],
                expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
            })
            .unwrap(),
        )
    };
    let tmp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(tmp.path().join(".bitcoin-outbox")).unwrap();

    let shared_utxo = (hex::encode([0x11u8; 32]), 0u32);
    let unique_a_utxo = (hex::encode([0x22u8; 32]), 0u32);
    let unique_b_utxo = (hex::encode([0x33u8; 32]), 0u32);
    let txid_a = hex::encode([0xaau8; 32]);
    let txid_b = hex::encode([0xbbu8; 32]);

    let make_sent = |id: &str, txid: &str, inputs: Vec<(String, u32)>| {
        bloom_bitcoin_tx::StagedBitcoinTransfer {
            id: id.into(),
            wallet: "main".into(),
            chain: "bitcoin".into(),
            sender_address: sender_addr.clone(),
            sender_compressed_pubkey_hex: hex::encode(compressed_pubkey),
            account_key_ref: dummy_key_ref(),
            to: sender_addr.clone(),
            amount_sats: 50_000,
            change_sats: 40_000,
            change_vout: Some(1),
            fee_sats: 1_000,
            fee_rate_sat_vb: 5,
            estimated_vbytes: 200,
            inputs: inputs
                .into_iter()
                .map(|(t, v)| bloom_bitcoin_tx::BitcoinOutpoint {
                    txid: t,
                    vout: v,
                    value_sats: 50_000,
                })
                .collect(),
            unsigned_tx_hex: "02000000".into(),
            prev_txs_hex: vec![],
            preimage_sha256s_hex: vec![],
            genesis_hash: BITCOIN_MAINNET_GENESIS_HASH.into(),
            ancestor_depth: 0,
            parent_txids: vec![],
            remaining_utxos: 0,
            replaces_unresolved_id: None,
            status: BitcoinTxStatus::Sent,
            txid: Some(txid.into()),
            signed_tx_hex: None,
            approval_id: None,
            approval_ceremony_url: None,
            approval_issued_at_ms: None,
            approval_expires_at_ms: None,
            approval_attempt: 0,
            created_at_ms: 1_000,
            broadcast_at_ms: Some(1_000),
            error: None,
        }
    };

    let entry_a = make_sent(
        "btc-a",
        &txid_a,
        vec![shared_utxo.clone(), unique_a_utxo.clone()],
    );
    let entry_b = make_sent(
        "btc-b",
        &txid_b,
        vec![shared_utxo.clone(), unique_b_utxo.clone()],
    );
    outbox
        .save(BitcoinOutboxState::Sent, &entry_a, None)
        .unwrap();
    outbox
        .save(BitcoinOutboxState::Sent, &entry_b, None)
        .unwrap();

    // Step 1: A confirms at 1 confirmation; B becomes Superseded.
    {
        let mut s = state.write();
        s.tx_statuses.insert(
            txid_a.clone(),
            Some(r#"{"confirmed":true,"block_height":890124,"block_hash":"0000000000000000000123456789abcdef0123456789abcdef0123456789abcd","block_time":1700000100}"#.into()),
        );
        s.tx_statuses
            .insert(txid_b.clone(), Some(r#"{"confirmed":false}"#.into()));
    }
    BitcoinReconciler::new(make_client(), outbox.clone())
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-a")
            .unwrap()
            .status,
        BitcoinTxStatus::Confirmed
    );
    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-b")
            .unwrap()
            .status,
        BitcoinTxStatus::Superseded
    );

    // S1: At 1 confirmation (< FINAL_CONFIRMATIONS), B's unique input MUST stay locked!
    let locked_at_1_conf = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap();
    assert!(
        locked_at_1_conf.contains(&unique_b_utxo),
        "Superseded sibling's unique input must remain locked while winner has < 6 confs"
    );
    assert!(locked_at_1_conf.contains(&shared_utxo));
    assert!(locked_at_1_conf.contains(&unique_a_utxo));

    // Step 2 (C1): A is reorged out (unconfirmed) and B mines instead!
    {
        let mut s = state.write();
        s.tip_height = Some(890_125);
        s.tx_statuses
            .insert(txid_a.clone(), Some(r#"{"confirmed":false}"#.into()));
        s.tx_statuses.insert(
            txid_b.clone(),
            Some(r#"{"confirmed":true,"block_height":890125,"block_hash":"0000000000000000000223456789abcdef0123456789abcdef0123456789abcd","block_time":1700000200}"#.into()),
        );
    }
    BitcoinReconciler::new(make_client(), outbox.clone())
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-b")
            .unwrap()
            .status,
        BitcoinTxStatus::Confirmed,
        "demoted winner must restore Superseded sibling and re-poll it to Confirmed"
    );
    assert!(
        outbox
            .read_receipt("main", "bitcoin", "btc-b")
            .unwrap()
            .is_some(),
        "restored sibling B must receive receipt.json"
    );
    assert_eq!(
        outbox
            .load("main", "bitcoin", BitcoinOutboxState::Sent, "btc-a")
            .unwrap()
            .status,
        BitcoinTxStatus::Superseded,
        "demoted A must now be Superseded by confirmed B"
    );
    assert!(
        outbox
            .read_receipt("main", "bitcoin", "btc-a")
            .unwrap()
            .is_none(),
        "demoted A must have receipt.json removed"
    );

    // Step 3 (S1): Once B reaches FINAL_CONFIRMATIONS (6), A's unique input unlocks!
    {
        let mut s = state.write();
        s.tip_height = Some(890_125 + bloom_bitcoin_tx::FINAL_CONFIRMATIONS - 1);
    }
    BitcoinReconciler::new(make_client(), outbox.clone())
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    let locked_after_final = outbox
        .locked_outpoints("main", "bitcoin", &std::collections::HashSet::new())
        .unwrap();
    assert!(
        !locked_after_final.contains(&unique_a_utxo),
        "Superseded sibling's unique input should unlock once winner reaches FINAL_CONFIRMATIONS"
    );
    assert!(!locked_after_final.contains(&unique_b_utxo));
    assert!(!locked_after_final.contains(&shared_utxo));
}

#[tokio::test]
async fn all_sweep_fails_closed_when_evidence_exceeds_broker_wire_limit() {
    let sk = SigningKey::from_slice(&[0x77u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_addr = Address::p2wpkh(&sender_pk, Network::Bitcoin).to_string();

    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        use bitcoin::hashes::Hash as _;
        let mut s = state.write();
        let addr_parsed: Address<bitcoin::address::NetworkUnchecked> = sender_addr.parse().unwrap();
        let script_pubkey = addr_parsed.assume_checked().script_pubkey();
        let mut utxo_entries = Vec::new();
        // Create 4 confirmed UTXOs whose stripped prev_txs each have ~30 KiB
        // (~60 KiB hex each => ~240 KiB JSON > 196_608 limit).
        for idx in 0..4u8 {
            let mut outputs = vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: script_pubkey.clone(),
            }];
            for _ in 0..900 {
                outputs.push(TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: script_pubkey.clone(),
                });
            }
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: bitcoin::Txid::from_raw_hash(
                            bitcoin::hashes::sha256d::Hash::from_slice(&[idx + 1; 32]).unwrap(),
                        ),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                }],
                output: outputs,
            };
            let txid = tx.compute_txid().to_string();
            let raw_hex = serialize_hex(&tx);
            utxo_entries.push(serde_json::json!({
                "txid": txid,
                "vout": 0,
                "status": {"confirmed": true, "block_height": 890000},
                "value": 100_000
            }));
            s.raw_txs.insert(txid, raw_hex);
        }
        s.utxos_json = serde_json::Value::Array(utxo_entries).to_string();
    }

    let base_url = spawn_esplora(state).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: base_url,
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
    let engine = BitcoinTransferEngine::with_backend(client, outbox, Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let err = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "all".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("exceeds Broker wire limit"),
        "oversized all-sweep must fail closed instead of silently trimming inputs: {err}"
    );
}

#[tokio::test]
async fn stage_rejects_disagreeing_esplora_prev_tx() {
    use bitcoin::hashes::Hash as _;

    let sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
    let compressed_pubkey: [u8; 33] = sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let sender_pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let sender_script = ScriptBuf::new_p2wpkh(&sender_pk.wpubkey_hash());

    let other_sk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let other_compressed: [u8; 33] = other_sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();
    let other_pk = CompressedPublicKey::from_slice(&other_compressed).unwrap();
    let other_script = ScriptBuf::new_p2wpkh(&other_pk.wpubkey_hash());

    let make_tx = |nonce: u8, outputs: Vec<TxOut>| Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_raw_hash(
                    bitcoin::hashes::sha256d::Hash::from_slice(&[nonce; 32]).unwrap(),
                ),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: outputs,
    };

    // Case 1: UTXO list claims 200_000 sats, prev_tx output only has 150_000 sats.
    let val_mismatch_tx = make_tx(
        1,
        vec![TxOut {
            value: Amount::from_sat(150_000),
            script_pubkey: sender_script.clone(),
        }],
    );
    let val_mismatch_txid = val_mismatch_tx.compute_txid().to_string();

    // Case 2: Esplora serves a different tx under the requested txid.
    let wrong_tx = make_tx(
        2,
        vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: sender_script.clone(),
        }],
    );
    let fake_txid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();

    // Case 3: prev_tx output script_pubkey pays to a different P2WPKH key.
    let script_mismatch_tx = make_tx(
        3,
        vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: other_script,
        }],
    );
    let script_mismatch_txid = script_mismatch_tx.compute_txid().to_string();

    // Case 4: UTXO list references vout 1, but prev_tx only has 1 output.
    let oob_vout_tx = make_tx(
        4,
        vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: sender_script.clone(),
        }],
    );
    let oob_vout_txid = oob_vout_tx.compute_txid().to_string();

    let cases = [
        (
            "value mismatch",
            val_mismatch_txid.clone(),
            0u32,
            200_000u64,
            serialize_hex(&val_mismatch_tx),
            "UTXO value mismatch",
        ),
        (
            "txid mismatch",
            fake_txid,
            0u32,
            200_000u64,
            serialize_hex(&wrong_tx),
            "prev_tx txid mismatch",
        ),
        (
            "script mismatch",
            script_mismatch_txid,
            0u32,
            200_000u64,
            serialize_hex(&script_mismatch_tx),
            "script_pubkey does not match sender P2WPKH script",
        ),
        (
            "out-of-bounds vout",
            oob_vout_txid,
            1u32,
            200_000u64,
            serialize_hex(&oob_vout_tx),
            "has no output at vout 1",
        ),
    ];

    for (label, txid, vout, reported_value, raw_hex, expected_err) in cases {
        let state = Arc::new(RwLock::new(MockEsploraState::default()));
        {
            let mut s = state.write();
            s.raw_txs.insert(txid.clone(), raw_hex);
            s.utxos_json = serde_json::json!([{
                "txid": txid,
                "vout": vout,
                "status": {"confirmed": true, "block_height": 890100},
                "value": reported_value
            }])
            .to_string();
        }
        let base_url = spawn_esplora(state).await;
        let client = Arc::new(
            BitcoinClient::new(BitcoinSpec {
                name: "bitcoin".into(),
                endpoints: vec![EndpointSpec {
                    url: base_url,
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
        let engine =
            BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(dummy_backend()));
        let pin = BitcoinAccountPin {
            wallet: "main".into(),
            chain: "bitcoin".into(),
            compressed_pubkey,
            key_ref: dummy_key_ref(),
        };

        let err = engine
            .stage(
                &pin,
                &BitcoinTransferIntent {
                    to: sender_addr.clone(),
                    amount: "100000 sats".into(),
                    fee_rate: Some("5".into()),
                    replaces_unresolved_id: None,
                },
            )
            .await
            .expect_err(&format!("{label} must fail at stage time"));
        assert!(
            err.contains(expected_err),
            "{label}: expected error containing '{expected_err}', got: {err}"
        );
        let pending = outbox
            .list_entries("main", "bitcoin", BitcoinOutboxState::Pending)
            .unwrap();
        assert!(
            pending.is_empty(),
            "{label}: failed stage must not leave a pending entry"
        );
    }
}

fn test_keypair_and_prev_tx(value_sats: u64) -> (SigningKey, [u8; 33], String, String, String) {
    let sk = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let vk = sk.verifying_key();
    let compressed_pubkey: [u8; 33] = vk.to_sec1_point(true).as_bytes().try_into().unwrap();
    let sender_addr = derive_p2wpkh_address(&compressed_pubkey).unwrap();
    let pk = CompressedPublicKey::from_slice(&compressed_pubkey).unwrap();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()),
        }],
    };
    let txid = tx.compute_txid().to_string();
    let raw_hex = serialize_hex(&tx);
    (sk, compressed_pubkey, sender_addr, txid, raw_hex)
}

#[tokio::test]
async fn fail_unapproved_pending_unlocks_utxos_and_cancel_works_offline() {
    let (sk, compressed_pubkey, sender_addr, prev_txid, prev_hex) =
        test_keypair_and_prev_tx(200_000);
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut s = state.write();
        s.raw_txs.insert(prev_txid.clone(), prev_hex);
        s.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
    }
    let base_url = spawn_esplora(state).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: base_url,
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
    let engine = BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    // H1: stage a transfer, then move it to failed/ on definite refusal; UTXO
    // must immediately unlock so the next stage succeeds.
    let (staged1, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "100000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    assert!(
        engine
            .fail_unapproved_pending("main", "bitcoin", &staged1.id, "POLICY_DENIED")
            .await
            .unwrap()
    );
    let failed = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Failed, &staged1.id)
        .unwrap();
    assert_eq!(failed.status, BitcoinTxStatus::Failed);

    let (staged2, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "100000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    // L3: cancel must succeed even when Esplora is completely unreachable.
    let dead_client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: "http://127.0.0.1:1".into(),
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
        })
        .unwrap(),
    );
    let offline_engine =
        BitcoinTransferEngine::with_backend(dead_client, outbox.clone(), Some(dummy_backend()));
    offline_engine
        .cancel("main", "bitcoin", &staged2.id)
        .await
        .expect("cancel must not require reachable Esplora");
    let cancelled = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Failed, &staged2.id)
        .unwrap();
    assert_eq!(cancelled.status, BitcoinTxStatus::Cancelled);

    // M2: stray dot-prefixed temp directory must be ignored by list_entries.
    let stray_tmp = outbox
        .root()
        .join("main")
        .join("bitcoin")
        .join("pending")
        .join(".btc-incomplete.123.0.tmp");
    std::fs::create_dir_all(&stray_tmp).unwrap();
    assert!(
        outbox
            .list_entries("main", "bitcoin", BitcoinOutboxState::Pending)
            .unwrap()
            .is_empty()
    );
    let _ = sk;
}

#[tokio::test]
async fn reconciler_skips_rebroadcast_when_pending_replacement_exists() {
    use sha2::{Digest as _, Sha256};

    let (sk, compressed_pubkey, sender_addr, prev_txid, prev_hex) =
        test_keypair_and_prev_tx(200_000);
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut s = state.write();
        s.raw_txs.insert(prev_txid.clone(), prev_hex);
        s.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
    }
    let base_url = spawn_esplora(state.clone()).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: base_url,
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
    let engine =
        BitcoinTransferEngine::with_backend(client.clone(), outbox.clone(), Some(dummy_backend()));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };

    let (mut orig, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr.clone(),
                amount: "100000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();
    let mut sigs = Vec::new();
    for pre in &orig.preimage_sha256s_hex {
        let first = hex::decode(pre).unwrap();
        let digest: [u8; 32] = Sha256::digest(&first).into();
        let (sig, rec) = sk.sign_prehash_recoverable(&digest);
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = rec.to_byte();
        sigs.push(out);
    }
    let (signed_hex, orig_txid) =
        assemble_signed_p2wpkh_tx(&orig.unsigned_tx_hex, &compressed_pubkey, &sigs).unwrap();
    orig.status = BitcoinTxStatus::Unresolved;
    orig.txid = Some(orig_txid.clone());
    orig.signed_tx_hex = Some(signed_hex);
    outbox
        .transition(
            "main",
            "bitcoin",
            BitcoinOutboxState::Pending,
            BitcoinOutboxState::Sent,
            &orig,
        )
        .unwrap();

    // Stage a pending replacement targeting `orig.id`.
    let (_replacement, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "100000 sats".into(),
                fee_rate: Some("10".into()),
                replaces_unresolved_id: Some(orig.id.clone()),
            },
        )
        .await
        .unwrap();

    // Reconcile while `orig_txid` is 404 on Esplora: must NOT rebroadcast `orig`!
    let reconciler = BitcoinReconciler::new(client, outbox.clone()).with_eviction_grace_ms(0);
    reconciler
        .reconcile_wallet_chain("main", "bitcoin")
        .await
        .unwrap();
    assert!(
        state.read().broadcasts.is_empty(),
        "reconciler must not rebroadcast an unresolved tx while a pending replacement exists"
    );
    let still_unresolved = outbox
        .load("main", "bitcoin", BitcoinOutboxState::Sent, &orig.id)
        .unwrap();
    assert_eq!(still_unresolved.status, BitcoinTxStatus::Unresolved);
}

#[tokio::test]
async fn confirm_rejects_bad_signature_before_moving_to_sent() {
    use sha2::{Digest as _, Sha256};

    let (_sk, compressed_pubkey, sender_addr, prev_txid, prev_hex) =
        test_keypair_and_prev_tx(200_000);
    let state = Arc::new(RwLock::new(MockEsploraState::default()));
    {
        let mut s = state.write();
        s.raw_txs.insert(prev_txid.clone(), prev_hex);
        s.utxos_json = serde_json::json!([{
            "txid": prev_txid,
            "vout": 0,
            "status": {"confirmed": true, "block_height": 890100},
            "value": 200_000
        }])
        .to_string();
    }
    let base_url = spawn_esplora(state).await;
    let client = Arc::new(
        BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url: base_url,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
        })
        .unwrap(),
    );

    struct BadSigBackend;
    impl bloom_bitcoin_tx::BitcoinSigningBackend for BadSigBackend {
        fn sign_transfer<'a>(
            &'a self,
            request: bloom_bitcoin_tx::SignBitcoinTransferRequest<'a>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinSignOutcome, String>,
                    > + Send
                    + 'a,
            >,
        > {
            // Return syntactically valid ECDSA signature from the WRONG key.
            let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32].into()).unwrap();
            let mut sigs = Vec::new();
            for pre in request.preimage_sha256s {
                let sighash: [u8; 32] = Sha256::digest(pre).into();
                let (sig, rec) = wrong_sk.sign_prehash_recoverable(&sighash);
                let mut raw = [0u8; 65];
                raw[..64].copy_from_slice(&sig.to_bytes());
                raw[64] = rec.to_byte();
                sigs.push(raw);
            }
            Box::pin(async move {
                Ok(bloom_bitcoin_tx::BitcoinSignOutcome::Signed { signatures: sigs })
            })
        }

        fn approval_status<'a>(
            &'a self,
            _approval_id: Digest32,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bloom_bitcoin_tx::BitcoinApprovalStatus, String>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(bloom_bitcoin_tx::BitcoinApprovalStatus::Active) })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let outbox = BitcoinOutbox::new(tmp.path().join(".bitcoin-outbox")).unwrap();
    let engine =
        BitcoinTransferEngine::with_backend(client, outbox.clone(), Some(Arc::new(BadSigBackend)));
    let pin = BitcoinAccountPin {
        wallet: "main".into(),
        chain: "bitcoin".into(),
        compressed_pubkey,
        key_ref: dummy_key_ref(),
    };
    let (staged, _) = engine
        .stage(
            &pin,
            &BitcoinTransferIntent {
                to: sender_addr,
                amount: "100000 sats".into(),
                fee_rate: Some("5".into()),
                replaces_unresolved_id: None,
            },
        )
        .await
        .unwrap();

    let err = engine
        .confirm("main", "bitcoin", &staged.id)
        .await
        .unwrap_err();
    assert!(
        err.contains("signature verification failed"),
        "expected signature verification error, got: {err}"
    );
    assert!(
        outbox
            .list_entries("main", "bitcoin", BitcoinOutboxState::Sent)
            .unwrap()
            .is_empty(),
        "bad signature must never move entry to sent/"
    );
}
