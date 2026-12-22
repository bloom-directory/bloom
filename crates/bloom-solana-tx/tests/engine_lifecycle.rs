//! End-to-end transfer lifecycle: stage → sign → broadcast, driven by a stub
//! Solana RPC node and a real-Ed25519 Broker fixture.

use std::sync::Arc;

use bloom_broker_api::{
    ApprovalPrepareRequest, ApprovalPrepareState, Base64UrlBytes, CryptoSuite, DecimalU64,
    Digest32, KeyPublic, KeyRef, KeyRequest, KeyRole, KeySpec, MachineBrokerRequest,
    MachineBrokerResponse, MachineBrokerService, NormalizedSignature, ProtocolError,
    ProtocolErrorCode, ProvenanceCatalog, ProvenanceOperationClass, ProvenanceRecord,
    ProvenanceSubject, SealedApprovalPrepareResponse, ServiceFuture, SigningPayloads,
    SigningResult, Token, WalletPublic, WalletRequest,
};
use bloom_machine_client::MachineBrokerClient;
use bloom_solana::{EndpointSpec, SolanaClient, SolanaSpec};
use bloom_solana_tx::engine::{SolanaSentOutcome, SolanaTransferEngine};
use bloom_solana_tx::outbox::{SolanaOutbox, SolanaOutboxState};
use bloom_solana_tx::signing::SolanaTransferSigner;
use bloom_solana_tx::types::SolanaTxStatus;
use sha2::{Digest as _, Sha256};

fn token(s: &str) -> Token {
    Token::new(s).unwrap()
}
fn digest(byte: u8) -> Digest32 {
    Digest32::from_bytes([byte; 32])
}

struct BrokerFixture {
    child_signing_key: ed25519_dalek::SigningKey,
    child_key_ref: KeyRef,
    /// How many `signing.sign` requests reached the Broker.
    signs: std::sync::atomic::AtomicUsize,
}

impl BrokerFixture {
    fn new() -> Self {
        let child_signing_key = ed25519_dalek::SigningKey::from_bytes(&[0xaa; 32]);
        let pubkey = child_signing_key.verifying_key().to_bytes();
        Self {
            child_signing_key,
            signs: std::sync::atomic::AtomicUsize::new(0),
            child_key_ref: KeyRef {
                backend: token("local"),
                backend_instance: token("primary"),
                locator: "wallet/derived/solana-0".into(),
                key_spec: KeySpec::Ed25519,
                public_key_fingerprint: Digest32::from_bytes(Sha256::digest(pubkey).into()),
                derivation: None,
            },
        }
    }
    fn child_pubkey(&self) -> [u8; 32] {
        self.child_signing_key.verifying_key().to_bytes()
    }
}

impl MachineBrokerService for BrokerFixture {
    fn dispatch<'a>(
        &'a self,
        request: MachineBrokerRequest,
    ) -> ServiceFuture<'a, MachineBrokerResponse> {
        Box::pin(async move {
            match request {
                MachineBrokerRequest::WalletGetPublic(WalletRequest { wallet_id }) => {
                    Ok(MachineBrokerResponse::WalletGetPublic(WalletPublic {
                        wallet_id,
                        wallet_kind: token("local"),
                        root_key_ref: None,
                        key_refs: vec![self.child_key_ref.clone()],
                        policy_version: DecimalU64::new(1),
                        policy_digest: digest(1),
                        wallet_revocation_epoch: DecimalU64::new(1),
                    }))
                }
                // Selection resolves candidates from the fresh account
                // projection; serve the fixture's single active child.
                MachineBrokerRequest::WalletAccounts(WalletRequest { wallet_id }) => Ok(
                    MachineBrokerResponse::WalletAccounts(bloom_broker_api::WalletAccountsPublic {
                        wallet_id,
                        seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                        accounts: vec![bloom_broker_api::DerivedAccountPublic {
                            key_ref: self.child_key_ref.clone(),
                            wallet_seed_profile:
                                bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                            derivation_profile:
                                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                            path: "m/44'/501'/0'/0'".into(),
                            canonical_public_key: Base64UrlBytes::from_bytes(&self.child_pubkey()),
                            public_key_encoding:
                                bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
                            public_key_fingerprint: self
                                .child_key_ref
                                .public_key_fingerprint
                                .clone(),
                            supported_crypto_suites: vec![CryptoSuite::Ed25519Message],
                            chain_projections: vec![],
                            lifecycle: bloom_broker_api::AccountLifecycleState::Active,
                        }],
                    }),
                ),
                MachineBrokerRequest::KeyGetPublic(KeyRequest { key_ref }) => {
                    Ok(MachineBrokerResponse::KeyGetPublic(KeyPublic {
                        role: KeyRole::Derived,
                        key_ref,
                        canonical_public_key: Base64UrlBytes::from_bytes(&self.child_pubkey()),
                        addresses: vec![],
                        supported_crypto_suites: vec![CryptoSuite::Ed25519Message],
                    }))
                }
                MachineBrokerRequest::SigningSign(sign_request) => {
                    self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let SigningPayloads::Single { payload } = &sign_request.payloads else {
                        return Err(ProtocolError::new(
                            ProtocolErrorCode::MalformedFrame,
                            "expected single payload",
                        ));
                    };
                    use ed25519_dalek::Signer as _;
                    let signature = self.child_signing_key.sign(payload.decode().as_slice());
                    Ok(MachineBrokerResponse::SigningSign(SigningResult {
                        operation_id: sign_request.operation_id,
                        operation_digest: sign_request.operation_digest,
                        signatures: vec![NormalizedSignature {
                            crypto_suite: CryptoSuite::Ed25519Message,
                            bytes: Base64UrlBytes::from_bytes(&signature.to_bytes()),
                        }],
                        signer_receipt_digest: digest(90),
                        broker_receipt_digest: digest(91),
                    }))
                }
                MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
                    surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                    terms,
                    ..
                }) => Ok(MachineBrokerResponse::SealedApprovalPrepare(
                    SealedApprovalPrepareResponse {
                        approval_id: terms.approval_id().unwrap_or_else(|_| digest(7)),
                        state: ApprovalPrepareState::AwaitingCeremony,
                        ceremony_url: "http://localhost:18734/ceremony".into(),
                        ceremony_expires_at_ms: terms.expires_at_ms,
                        review_manifest_digest: digest(92),
                    },
                )),
                other => Err(ProtocolError::new(
                    ProtocolErrorCode::UnknownMethod,
                    format!("unhandled {other:?}"),
                )),
            }
        })
    }
}

fn catalog() -> ProvenanceCatalog {
    ProvenanceCatalog {
        schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
        records: vec![ProvenanceRecord {
            subject: ProvenanceSubject::System {
                component_id: token("bloom-machine"),
                operation_class: token("solana.transfer.confirm"),
            },
            publisher: token("bloom-installer"),
            petal_lineage: None,
            operation_classes: vec![ProvenanceOperationClass {
                operation_class: token("solana.native-transfer"),
                fee_asset: Some(bloom_broker_api::ProvenanceFeeAsset {
                    chain: token("solana"),
                    asset: "native".into(),
                }),
            }],
            installer_key_id: token("installer-key"),
            installer_signature: Base64UrlBytes::from_bytes(&[11; 64]),
        }],
    }
}

fn submitted_transaction_signature(request: &serde_json::Value) -> String {
    let tx_b64 = request["params"][0]
        .as_str()
        .expect("transaction parameter");
    let tx = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, tx_b64)
        .expect("base64 transaction");
    assert_eq!(tx.first(), Some(&1), "expected one transaction signature");
    bs58::encode(&tx[1..65]).into_string()
}

/// A stub Solana JSON-RPC node answering blockhash + sendTransaction.
async fn spawn_node() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let request_json = serde_json::from_str::<serde_json::Value>(body)
                    .unwrap_or(serde_json::Value::Null);
                let method = request_json
                    .get("method")
                    .and_then(|m| m.as_str())
                    .map(String::from)
                    .unwrap_or_default();
                let result = match method.as_str() {
                    "getGenesisHash" => r#""test-genesis""#.to_string(),
                    "getLatestBlockhash" => {
                        let blockhash = bs58::encode([0x42u8; 32]).into_string();
                        format!(
                            r#"{{"context":{{"slot":1}},"value":{{"blockhash":"{blockhash}","lastValidBlockHeight":100}}}}"#
                        )
                    }
                    "getBlockHeight" => "1".to_string(),
                    "getFeeForMessage" => r#"{"context":{"slot":1},"value":5000}"#.to_string(),
                    "simulateTransaction" => r#"{"context":{"slot":1},"value":{"err":null,"logs":["Program 11111111111111111111111111111111 success"],"unitsConsumed":150}}"#.to_string(),
                    "sendTransaction" => serde_json::to_string(
                        &submitted_transaction_signature(&request_json),
                    )
                    .unwrap(),
                    _ => r#"{"code":-32601,"message":"method not found"}"#.to_string(),
                };
                let payload = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

/// A stub node answering `getLatestBlockhash` (with a configurable
/// `lastValidBlockHeight`) and `getBlockHeight` (with a configurable
/// current height), for the `stage()` expiry tests below (Fix D,
/// PLAN-SOLANA-PR-FIXES.md).
async fn spawn_node_with_heights(
    current_block_height: u64,
    last_valid_block_height: u64,
) -> String {
    spawn_node_with_sampled_slot_rate(
        current_block_height,
        last_valid_block_height,
        None,
        0,
        Arc::default(),
        false,
    )
    .await
}

/// As [`spawn_node_with_heights`], also answering `getRecentPerformanceSamples`
/// with `slots_per_minute` when given, as a cluster reports its slot rate.
async fn spawn_node_with_slot_rate(
    current_block_height: u64,
    last_valid_block_height: u64,
    slots_per_minute: Option<u64>,
) -> String {
    spawn_node_with_sampled_slot_rate(
        current_block_height,
        last_valid_block_height,
        slots_per_minute,
        0,
        Arc::default(),
        true,
    )
    .await
}

/// As [`spawn_node_with_slot_rate`], failing the first `unread_samples`
/// `getRecentPerformanceSamples` calls and counting every one in `samples`.
/// With `rotate_blockhash`, each `getLatestBlockhash` answers a new
/// blockhash, as a live cluster does; without, always the same one.
async fn spawn_node_with_sampled_slot_rate(
    current_block_height: u64,
    last_valid_block_height: u64,
    slots_per_minute: Option<u64>,
    unread_samples: usize,
    samples: Arc<std::sync::atomic::AtomicUsize>,
    rotate_blockhash: bool,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blockhashes = Arc::new(std::sync::atomic::AtomicU8::new(0x42));
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let samples = samples.clone();
            let blockhashes = blockhashes.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let request_json = serde_json::from_str::<serde_json::Value>(body)
                    .unwrap_or(serde_json::Value::Null);
                let method = request_json
                    .get("method")
                    .and_then(|m| m.as_str())
                    .map(String::from)
                    .unwrap_or_default();
                let sample_read = method == "getRecentPerformanceSamples"
                    && samples.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= unread_samples;
                let result = match method.as_str() {
                    "getGenesisHash" => r#""test-genesis""#.to_string(),
                    "getLatestBlockhash" => {
                        // A new blockhash each time, as a live cluster gives.
                        let byte = blockhashes.fetch_add(
                            u8::from(rotate_blockhash),
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        let blockhash = bs58::encode([byte; 32]).into_string();
                        format!(
                            r#"{{"context":{{"slot":{current_block_height}}},"value":{{"blockhash":"{blockhash}","lastValidBlockHeight":{last_valid_block_height}}}}}"#
                        )
                    }
                    "getBlockHeight" => current_block_height.to_string(),
                    "getFeeForMessage" => {
                        format!(r#"{{"context":{{"slot":{current_block_height}}},"value":5000}}"#)
                    }
                    "getRecentPerformanceSamples" if sample_read && slots_per_minute.is_some() => {
                        let slots = slots_per_minute.unwrap();
                        format!(
                            r#"[{{"slot":{current_block_height},"numSlots":{slots},"numTransactions":1,"samplePeriodSecs":60}}]"#
                        )
                    }
                    _ => r#"{"code":-32601,"message":"method not found"}"#.to_string(),
                };
                let payload = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

/// A stub node that answers everything staging asks but has no fee quote
/// for the message, as a lagging endpoint may.
async fn spawn_unquoting_node() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let method = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v.get("method")?.as_str().map(String::from))
                    .unwrap_or_default();
                let result = match method.as_str() {
                    "getGenesisHash" => r#""test-genesis""#.to_string(),
                    "getLatestBlockhash" => format!(
                        r#"{{"context":{{"slot":1}},"value":{{"blockhash":"{}","lastValidBlockHeight":100}}}}"#,
                        bs58::encode([0x42u8; 32]).into_string()
                    ),
                    "getBlockHeight" => "1".to_string(),
                    _ => r#"{"context":{"slot":1},"value":null}"#.to_string(),
                };
                let payload = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

/// An endpoint with no fee quote is the RPC's failure, not the request's:
/// staging fails as a chain error a retry may clear, and stages nothing.
#[tokio::test]
async fn a_missing_fee_quote_is_an_rpc_failure() {
    let endpoint = spawn_unquoting_node().await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let error = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000_000,
        )
        .await
        .expect_err("no fee quote, no staged entry");
    assert!(
        matches!(error, bloom_solana_tx::engine::EngineError::Chain(_)) && !error.is_permanent(),
        "{error:?}"
    );
    assert!(
        outbox
            .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
            .unwrap()
            .is_empty()
    );
}

// Fix D (PLAN-SOLANA-PR-FIXES.md): stage() hardcoded expires_ms: 0, which
// sweep_expired's `!= 0` guard treats as "never expires". A staged transfer
// whose blockhash has already gone (or is about to go) stale must get a
// real, reapable expiry instead.
#[tokio::test]
async fn stage_refuses_an_already_stale_latest_blockhash() {
    // The blockhash's last-valid height is already behind the current
    // height: it's stale the moment it's staged.
    let endpoint = spawn_node_with_heights(/* current */ 500, /* last_valid */ 350).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");

    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let now_ms = 1_000_000u128;
    let error = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            now_ms,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("staged blockhash expired"));
    assert!(
        outbox
            .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
            .unwrap()
            .is_empty(),
        "an RPC's stale latest blockhash must never reach durable state"
    );
}

/// The owner's ceremony never outlives the blockhash it approves: an
/// approval after the blockhash expired would only lead to a second request
/// for the replacement. Bloom converts the blocks left at the cluster's
/// measured slot time, so devnet's faster blocks close the page sooner than
/// mainnet's. With plenty of blocks left, the 90 s ceiling binds; with too
/// few to approve in, no ceremony opens and the transfer reads as expired,
/// so it is staged again.
#[tokio::test]
async fn the_approval_ends_no_later_than_the_blockhash() {
    async fn prepare(
        current: u64,
        last_valid: u64,
        slots_per_minute: Option<u64>,
    ) -> Result<bloom_solana_tx::signing::SolanaSignOutcome, bloom_solana_tx::engine::EngineError>
    {
        let endpoint = spawn_node_with_slot_rate(current, last_valid, slots_per_minute).await;
        let dir = tempfile::tempdir().unwrap();
        let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
        let broker = Arc::new(BrokerFixture::new());
        let signer = SolanaTransferSigner::from_catalog(
            MachineBrokerClient::new(broker.clone()),
            &catalog(),
        )
        .unwrap();
        let engine = SolanaTransferEngine::new(outbox, client(&endpoint), signer, "solana-devnet");
        let fee_payer = broker.child_pubkey();
        let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
            .verifying_key()
            .to_bytes();
        let staged = engine
            .stage(
                "wallet",
                &fee_payer,
                Default::default(),
                &destination,
                1_000_000,
                true,
                1_000,
            )
            .await
            .unwrap();
        engine
            .sign("wallet", &staged.id, &fee_payer, None, None, 2_000)
            .await
    }
    async fn ceremony_ends(current: u64, last_valid: u64, slots_per_minute: Option<u64>) -> u64 {
        let Ok(bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired {
            ceremony_expires_at_ms,
            ..
        }) = prepare(current, last_valid, slots_per_minute).await
        else {
            panic!("the first confirm prepares the ceremony");
        };
        ceremony_expires_at_ms
    }
    // Mainnet's 150 slots a minute (400 ms): 100 blocks left are 40 s.
    assert_eq!(ceremony_ends(500, 600, Some(150)).await, 2_000 + 100 * 400);
    // Devnet's 250 a minute (240 ms): its 150-block window is 36 s, not 60.
    assert_eq!(ceremony_ends(500, 650, Some(250)).await, 2_000 + 150 * 240);
    // A slow sample never stretches a block past 400 ms.
    assert_eq!(ceremony_ends(500, 600, Some(100)).await, 2_000 + 100 * 400);
    // Samples that cannot be read: 200 ms, short of devnet's 240.
    assert_eq!(ceremony_ends(500, 600, None).await, 2_000 + 100 * 200);
    // 400 blocks left: the 90 s ceiling.
    assert_eq!(ceremony_ends(500, 900, Some(150)).await, 2_000 + 90_000);
    // The last valid block, and 4 s of blocks: too little to approve in.
    for last_valid in [500, 510] {
        let outcome = prepare(500, last_valid, Some(150)).await;
        assert!(
            matches!(
                outcome,
                Err(bloom_solana_tx::engine::EngineError::BlockhashExpired { .. })
            ),
            "{last_valid}: {outcome:?}"
        );
    }
}

/// A transfer `sign` will not open a ceremony for, because too little of its
/// blockhash is left, can be staged again: restage does not answer that the
/// blockhash is still valid.
#[tokio::test]
async fn a_blockhash_too_close_to_expiry_to_ask_can_be_restaged() {
    let endpoint = spawn_node_with_slot_rate(500, 510, Some(150)).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine = SolanaTransferEngine::new(outbox, client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let replacement = engine
        .restage_expired("wallet", &staged.id, &fee_payer, 2_000)
        .await
        .unwrap();
    assert_ne!(replacement.id, staged.id);
}

/// A restage that gets back the expired entry's own blockhash, from an RPC
/// lagging behind the cluster, would stage that same entry again; it is
/// refused, and the entry stays as it was.
#[tokio::test]
async fn a_restage_given_the_same_blockhash_keeps_the_entry() {
    let endpoint = spawn_node_with_heights(500, 510).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &[0xbb; 32],
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let refused = engine
        .restage_expired("wallet", &staged.id, &fee_payer, 2_000)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, bloom_solana_tx::engine::EngineError::NotYet(why)
            if why.contains("no newer blockhash")),
        "{refused}"
    );
    assert!(
        outbox
            .read_in_state(
                "wallet",
                "solana-devnet",
                &staged.id,
                SolanaOutboxState::Pending
            )
            .is_ok()
    );
}

/// A swept entry restaged through an RPC still serving its blockhash gets no
/// replacement written: one written with the old blockhash would be the
/// expired message again, and would stay the reserved replacement for every
/// later restage.
#[tokio::test]
async fn a_failed_entry_restaged_on_its_own_blockhash_writes_no_replacement() {
    let endpoint = spawn_node_with_heights(500, 510).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &[0xbb; 32],
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    // The sweep's move, without waiting for the height to pass.
    let mut entry = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Pending,
        )
        .unwrap();
    entry.staged.status = SolanaTxStatus::Expired;
    entry.dir = outbox
        .transition(&entry, SolanaOutboxState::Failed)
        .unwrap();
    entry.state = SolanaOutboxState::Failed;
    outbox.rewrite_intent(&entry).unwrap();

    for _ in 0..2 {
        let refused = engine
            .restage_expired("wallet", &staged.id, &fee_payer, 2_000)
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("no newer blockhash"),
            "{refused}"
        );
        assert!(
            outbox
                .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    // A replacement an earlier Bloom already wrote with the old blockhash
    // stays reserved, so no wait clears it: the refusal is permanent and
    // says so, rather than "restage again in a few seconds".
    let stuck_id = format!("{}-stuck", staged.id);
    let pending_dir = entry
        .dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("pending");
    let stuck_dir = pending_dir.join(&stuck_id);
    std::fs::create_dir_all(&stuck_dir).unwrap();
    let mut intent: serde_json::Value =
        serde_json::from_slice(&std::fs::read(entry.dir.join("intent.json")).unwrap()).unwrap();
    intent["id"] = stuck_id.clone().into();
    intent["status"] = "pending".into();
    std::fs::write(
        stuck_dir.join("intent.json"),
        serde_json::to_vec(&intent).unwrap(),
    )
    .unwrap();
    std::fs::write(entry.dir.join(".restage_replacement"), &stuck_id).unwrap();
    let refused = engine
        .restage_expired("wallet", &staged.id, &fee_payer, 2_000)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, bloom_solana_tx::engine::EngineError::Invalid(why)
            if why.contains(&stuck_id) && !why.contains("few seconds")),
        "{refused:?}"
    );
}

/// `sign` and `restage` judge one blockhash at one slot rate, even when the
/// cluster's samples read only some of the time: a transfer `sign` called
/// too close to expiry to ask the owner is never one `restage` calls still
/// valid.
#[tokio::test]
async fn sign_and_restage_agree_when_the_slot_rate_reads_only_sometimes() {
    let samples = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // 20 blocks left: 4 s at the 200 ms fallback, too little to ask the
    // owner; 8 s at the cluster's 400 ms, enough.
    let endpoint =
        spawn_node_with_sampled_slot_rate(500, 520, Some(150), 1, samples.clone(), true).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine = SolanaTransferEngine::new(outbox, client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let refused = engine
        .sign("wallet", &staged.id, &fee_payer, None, None, 2_000)
        .await;
    assert!(
        matches!(
            refused,
            Err(bloom_solana_tx::engine::EngineError::BlockhashExpired { .. })
        ),
        "{refused:?}"
    );
    engine
        .restage_expired("wallet", &staged.id, &fee_payer, 3_000)
        .await
        .unwrap();
    assert_eq!(samples.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Once the owner has approved, `sign` goes straight to Broker: it reads no
/// slot rate, whose only use is to size an approval that already exists.
#[tokio::test]
async fn an_approved_sign_reads_no_slot_rate() {
    let samples = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let endpoint =
        spawn_node_with_sampled_slot_rate(500, 600, Some(150), 0, samples.clone(), true).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let engine = |broker: &Arc<BrokerFixture>| {
        let signer = SolanaTransferSigner::from_catalog(
            MachineBrokerClient::new(broker.clone()),
            &catalog(),
        )
        .unwrap();
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet")
    };
    let asking = engine(&broker);
    let fee_payer = broker.child_pubkey();
    let staged = asking
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &[0xbb; 32],
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired { approval_id, .. } = asking
        .sign("wallet", &staged.id, &fee_payer, None, None, 1_100)
        .await
        .unwrap()
    else {
        panic!("the first confirm prepares the ceremony");
    };
    // A fresh engine, as after a restart: nothing cached to lean on.
    let before = samples.load(std::sync::atomic::Ordering::SeqCst);
    let signed = engine(&broker)
        .sign(
            "wallet",
            &staged.id,
            &fee_payer,
            None,
            Some(approval_id),
            1_200,
        )
        .await
        .unwrap();
    assert!(matches!(
        signed,
        bloom_solana_tx::signing::SolanaSignOutcome::Signed { .. }
    ));
    assert_eq!(samples.load(std::sync::atomic::Ordering::SeqCst), before);
}

#[tokio::test]
async fn stage_with_a_fresh_blockhash_is_not_reaped_immediately() {
    // Plenty of blocks remain before the blockhash goes stale.
    let endpoint = spawn_node_with_heights(/* current */ 500, /* last_valid */ 650).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");

    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let now_ms = 1_000_000u128;
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            now_ms,
        )
        .await
        .unwrap();
    assert!(
        staged.expires_ms > now_ms,
        "a fresh blockhash must expire well after now, got expires_ms={} for now_ms={now_ms}",
        staged.expires_ms
    );

    let swept = outbox
        .sweep_expired(
            now_ms,
            &std::collections::HashMap::from([("solana-devnet".to_string(), 500_u64)]),
        )
        .unwrap();
    assert_eq!(swept, 0, "a not-yet-stale stage must survive a sweep pass");
}

fn client(endpoint: &str) -> SolanaClient {
    SolanaClient::build(&SolanaSpec {
        name: "solana-devnet".into(),
        endpoints: vec![EndpointSpec {
            url: endpoint.to_string(),
            weight: 100,
            cu_per_sec: None,
            max_rps: None,
            http_only: false,
        }],
        expected_genesis_base58: Some("test-genesis".into()),
    })
    .unwrap()
}

#[tokio::test]
async fn full_transfer_lifecycle_stage_sign_broadcast() {
    let endpoint = spawn_node().await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");

    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();

    // Stage.
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    assert_eq!(staged.status, SolanaTxStatus::Pending);
    assert_eq!(staged.lamports, 1_000_000);
    assert_eq!(staged.blockhash, bs58::encode([0x42u8; 32]).into_string());

    // First sign attempt prepares the ceremony (no approval id yet).
    let first = engine
        .sign("wallet", &staged.id, &fee_payer, None, None, 1_100)
        .await
        .unwrap();
    let approval_id = match first {
        bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired { approval_id, .. } => {
            approval_id
        }
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    // Still pending: no signature recorded yet.
    assert!(
        outbox
            .read_in_state(
                "wallet",
                "solana-devnet",
                &staged.id,
                SolanaOutboxState::Pending
            )
            .is_ok()
    );

    // Retry with the approval id: signs, but stays pending — the entry only
    // moves to `sent` once `broadcast` actually succeeds (Fix C,
    // PLAN-SOLANA-PR-FIXES.md: signing alone must never strand an entry in
    // `sent` for a broadcast that hasn't happened yet).
    let signed = engine
        .sign(
            "wallet",
            &staged.id,
            &fee_payer,
            None,
            Some(approval_id),
            1_200,
        )
        .await
        .unwrap();
    assert!(matches!(
        signed,
        bloom_solana_tx::signing::SolanaSignOutcome::Signed { .. }
    ));
    let still_pending = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Pending,
        )
        .unwrap();
    let expected_signature = outbox
        .recorded_signature(&still_pending)
        .unwrap()
        .expect("signed entry");

    // Broadcast: durably records the exact attempt and claims the entry for
    // reconciliation before submitting the assembled transaction.
    let signature = engine.broadcast("wallet", &staged.id, 1_300).await.unwrap();
    assert_eq!(signature, expected_signature);
    let sent = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
    // The broadcast attempt marker is recorded next to the sent entry.
    assert!(
        sent.dir
            .join(bloom_solana_tx::outbox::BROADCAST_ATTEMPT_FILE)
            .exists()
    );
    // `intent.json`'s persisted status must agree with the directory it now
    // lives in — broadcast() derives the transition target from
    // `SolanaOutboxState::from_status(&staged.status)` (the previously
    // dead-code mapping the plan asked to wire in) and rewrites
    // `intent.json` accordingly, rather than leaving it stale at Pending.
    assert_eq!(sent.staged.status, SolanaTxStatus::Sent);
    let simulation: serde_json::Value =
        serde_json::from_slice(&std::fs::read(sent.dir.join("simulation.json")).unwrap()).unwrap();
    assert_eq!(simulation["success"], true);
    assert_eq!(simulation["units_consumed"], 150);
    assert!(simulation.get("signature").is_none());
    assert_eq!(
        bloom_solana_tx::outbox::SolanaOutboxState::from_status(&sent.staged.status),
        SolanaOutboxState::Sent
    );
    // Only an accepted submission is recorded as one.
    let submission: serde_json::Value = serde_json::from_slice(
        &std::fs::read(sent.dir.join(bloom_solana_tx::outbox::SUBMISSION_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(submission["signature"], expected_signature);
    assert!(
        !sent
            .dir
            .join(bloom_solana_tx::outbox::BROADCAST_ERROR_FILE)
            .exists()
    );
    assert_eq!(
        engine.sent_outcome("wallet", &staged.id).await.unwrap(),
        SolanaSentOutcome::Submitted
    );
    // Once the reconciler marks it unresolved, an accepted submission is no
    // longer reported as a send.
    std::fs::write(
        sent.dir.join(bloom_solana_tx::types::UNRESOLVED_FILE),
        b"Unresolved",
    )
    .unwrap();
    assert_eq!(
        engine.sent_outcome("wallet", &staged.id).await.unwrap(),
        SolanaSentOutcome::Unresolved
    );
    // A finalized receipt decides: a transaction that failed on chain is not
    // a send, though the RPC accepted it.
    std::fs::write(
        sent.dir.join("receipt.json"),
        serde_json::to_vec(&serde_json::json!({
            "outcome": "failed",
            "signature": expected_signature,
            "err": {"InstructionError": [0, {"Custom": 1}]},
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        engine.sent_outcome("wallet", &staged.id).await.unwrap(),
        SolanaSentOutcome::FailedOnChain { error } if error.contains("InstructionError")
    ));
}

// ------------------------------------------------------------------
// Signing idempotency: a recorded signature is the approval's single use.
// ------------------------------------------------------------------

/// Bloom confirms a Solana transfer itself once the owner approves, and an
/// agent may write `confirm` again meanwhile, so two confirms can reach
/// `sign` for one entry. The second must hand back the signature the first
/// recorded instead of asking the Broker to sign again: that request would
/// be refused as a replay of a used approval, and the caller would believe
/// nothing was signed while signed bytes sat ready to broadcast.
#[tokio::test]
async fn a_recorded_signature_is_returned_without_a_second_broker_request() {
    let endpoint = spawn_node().await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let destination = [0xbb; 32];
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired {
        approval_id,
        ceremony_expires_at_ms,
        ..
    } = engine
        .sign("wallet", &staged.id, &fee_payer, None, None, 1_100)
        .await
        .unwrap()
    else {
        panic!("the first confirm prepares the ceremony");
    };
    // The stub's blockhash has 99 blocks left and it reports no slot rate,
    // so the ceremony closes with it at 200 ms a block, not at 90 s.
    assert_eq!(ceremony_expires_at_ms, 1_100 + 99 * 200);
    let first = engine
        .sign(
            "wallet",
            &staged.id,
            &fee_payer,
            None,
            Some(approval_id.clone()),
            1_200,
        )
        .await
        .unwrap();
    let bloom_solana_tx::signing::SolanaSignOutcome::Signed { signature: first } = first else {
        panic!("an active approval signs");
    };
    assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);

    // The repeat, with or without the approval id, returns the same
    // signature and leaves the Broker alone.
    for approval in [Some(approval_id), None] {
        let again = engine
            .sign("wallet", &staged.id, &fee_payer, None, approval, 1_300)
            .await
            .unwrap();
        let bloom_solana_tx::signing::SolanaSignOutcome::Signed { signature: again } = again else {
            panic!("a signed entry stays signed");
        };
        assert_eq!(again, first);
    }
    assert_eq!(
        broker.signs.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a recorded signature must not cost a second signing request"
    );

    // The entry is still pending and broadcasts exactly those bytes once.
    let signature = engine.broadcast("wallet", &staged.id, 1_400).await.unwrap();
    assert_eq!(signature, bs58::encode(first).into_string());
    assert!(
        outbox
            .read_in_state(
                "wallet",
                "solana-devnet",
                &staged.id,
                SolanaOutboxState::Sent
            )
            .is_ok()
    );
}

// ------------------------------------------------------------------
// Staging idempotency: one message is one chain transaction.
// ------------------------------------------------------------------

#[tokio::test]
async fn staging_an_identical_active_transfer_is_idempotent() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height, false, false, requests).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();

    // The stub serves one fixed recent blockhash, so two stagings of the
    // same economic intent serialize to the same message — and therefore
    // the same deterministic Solana signature.
    let first = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let second = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            2_000,
        )
        .await
        .unwrap();
    assert_eq!(first.id, second.id, "the existing entry must be returned");
    assert_eq!(first.message_b64, second.message_b64);
    assert_eq!(
        outbox
            .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
            .unwrap()
            .len(),
        1,
        "no second receipt-eligible identity for one on-chain transfer"
    );

    // A different amount is a genuinely different transfer and still stages.
    let distinct = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            2_000_000,
            true,
            3_000,
        )
        .await
        .unwrap();
    assert_ne!(distinct.id, first.id);
    assert_ne!(distinct.message_b64, first.message_b64);
}

#[tokio::test]
async fn an_identical_transfer_cannot_be_staged_again_after_dispatch() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height, false, false, requests).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();

    let staged = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let first = engine
        .sign(
            "wallet",
            &staged.id,
            &broker.child_pubkey(),
            None,
            None,
            1_100,
        )
        .await
        .unwrap();
    let approval_id = match first {
        bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired { approval_id, .. } => {
            approval_id
        }
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    engine
        .sign(
            "wallet",
            &staged.id,
            &broker.child_pubkey(),
            None,
            Some(approval_id),
            1_200,
        )
        .await
        .unwrap();
    engine.broadcast("wallet", &staged.id, 1_300).await.unwrap();

    // The same message was already dispatched: its single deterministic
    // signature names one on-chain transaction, so a second outbox identity
    // could only ever produce a second success receipt for that one payment.
    let error = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            2_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("already dispatched"), "{error}");
    assert!(
        outbox
            .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
            .unwrap()
            .is_empty(),
        "the refused duplicate must not leave durable state behind"
    );
}

/// A stub node whose `sendTransaction` answers with a non-retryable
/// JSON-RPC error `fail_times` times before succeeding, and otherwise
/// behaves like [`spawn_node`]. Used to exercise the "broadcast RPC call
/// fails after a successful `sign()`" window (Fix C,
/// PLAN-SOLANA-PR-FIXES.md).
async fn spawn_node_with_flaky_broadcast(fail_times: Arc<std::sync::atomic::AtomicU64>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let fail_times = fail_times.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let request_json = serde_json::from_str::<serde_json::Value>(body)
                    .unwrap_or(serde_json::Value::Null);
                let method = request_json
                    .get("method")
                    .and_then(|m| m.as_str())
                    .map(String::from)
                    .unwrap_or_default();
                let payload = match method.as_str() {
                    "getGenesisHash" => {
                        r#"{"jsonrpc":"2.0","id":1,"result":"test-genesis"}"#.to_string()
                    }
                    "getLatestBlockhash" => {
                        let blockhash = bs58::encode([0x42u8; 32]).into_string();
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":{{"context":{{"slot":1}},"value":{{"blockhash":"{blockhash}","lastValidBlockHeight":100}}}}}}"#
                        )
                    }
                    "getBlockHeight" => {
                        r#"{"jsonrpc":"2.0","id":1,"result":1}"#.to_string()
                    }
                    "getFeeForMessage" => {
                        r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":5000}}"#.to_string()
                    }
                    "simulateTransaction" => {
                        r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":{"err":null,"logs":[],"unitsConsumed":150}}}"#.to_string()
                    }
                    "sendTransaction" => {
                        let remaining = fail_times.try_update(
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                            |n| n.checked_sub(1),
                        );
                        if remaining.is_ok_and(|n| n > 0) {
                            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"simulated broadcast failure"}}"#.to_string()
                        } else {
                            format!(
                                r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#,
                                serde_json::to_string(&submitted_transaction_signature(&request_json)).unwrap()
                            )
                        }
                    }
                    _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#.to_string(),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

async fn spawn_node_with_controls(
    block_height: Arc<std::sync::atomic::AtomicU64>,
    simulation_fails: bool,
    mismatched_signature: bool,
    requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let block_height = block_height.clone();
            let requests = requests.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let request_json = serde_json::from_str::<serde_json::Value>(body)
                    .unwrap_or(serde_json::Value::Null);
                requests.lock().unwrap().push(request_json.clone());
                let method = request_json["method"].as_str().unwrap_or_default();
                let result = match method {
                    "getGenesisHash" => serde_json::json!("test-genesis"),
                    "getLatestBlockhash" => {
                        let height = block_height.load(std::sync::atomic::Ordering::SeqCst);
                        serde_json::json!({
                            "context": { "slot": height },
                            "value": {
                                "blockhash": bs58::encode([((height % 250) + 1) as u8; 32]).into_string(),
                                "lastValidBlockHeight": height + 100
                            }
                        })
                    }
                    "getBlockHeight" => {
                        serde_json::json!(block_height.load(std::sync::atomic::Ordering::SeqCst))
                    }
                    "getFeeForMessage" => serde_json::json!({
                        "context": { "slot": 1 }, "value": 5_000
                    }),
                    "simulateTransaction" => serde_json::json!({
                        "context": { "slot": 1 },
                        "value": {
                            "err": simulation_fails.then(|| serde_json::json!({
                                "InstructionError": [0, "InsufficientFunds"]
                            })),
                            "logs": ["Program log: preflight"],
                            "unitsConsumed": 321
                        }
                    }),
                    "sendTransaction" => {
                        if mismatched_signature {
                            serde_json::json!(bs58::encode([9u8; 64]).into_string())
                        } else {
                            serde_json::json!(submitted_transaction_signature(&request_json))
                        }
                    }
                    _ => serde_json::Value::Null,
                };
                let payload = serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "result": result
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

/// Stage + sign (through the two-step approval ceremony) a transfer and
/// return once it's signed and pending, ready for `broadcast`.
async fn stage_and_sign(
    engine: &SolanaTransferEngine,
    broker: &BrokerFixture,
) -> bloom_solana_tx::types::StagedSolanaTransfer {
    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    let first = engine
        .sign("wallet", &staged.id, &fee_payer, None, None, 1_100)
        .await
        .unwrap();
    let approval_id = match first {
        bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired { approval_id, .. } => {
            approval_id
        }
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    let signed = engine
        .sign(
            "wallet",
            &staged.id,
            &fee_payer,
            None,
            Some(approval_id),
            1_200,
        )
        .await
        .unwrap();
    assert!(matches!(
        signed,
        bloom_solana_tx::signing::SolanaSignOutcome::Signed { .. }
    ));
    staged
}

#[tokio::test]
async fn ambiguous_broadcast_failure_is_durable_and_not_retried() {
    let fail_times = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let endpoint = spawn_node_with_flaky_broadcast(fail_times).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");

    let staged = stage_and_sign(&engine, &broker).await;
    let expected_signature = outbox
        .recorded_signature(
            &outbox
                .read_in_state(
                    "wallet",
                    "solana-devnet",
                    &staged.id,
                    SolanaOutboxState::Pending,
                )
                .unwrap(),
        )
        .unwrap()
        .unwrap();

    // A node error is ambiguous: the endpoint may have accepted the exact
    // transaction before its response was lost. The entry must therefore be
    // durable and non-cancellable before the request begins.
    let first_attempt = engine.broadcast("wallet", &staged.id, 1_300).await;
    assert!(
        first_attempt.is_err(),
        "expected the first broadcast to fail"
    );
    let entry = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .expect("an ambiguous attempt must be owned by reconciliation");
    assert!(
        entry
            .dir
            .join(bloom_solana_tx::outbox::BROADCAST_ATTEMPT_FILE)
            .exists()
    );
    assert_eq!(
        outbox.walk_all_sent().unwrap()[0].signature,
        expected_signature
    );

    // The failure is recorded beside the `sent/` entry: the request was
    // made, so whether it was submitted is unknown, and the entry is not
    // reported as submitted.
    assert!(
        !entry
            .dir
            .join(bloom_solana_tx::outbox::SUBMISSION_FILE)
            .exists()
    );
    let recorded: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            entry
                .dir
                .join(bloom_solana_tx::outbox::BROADCAST_ERROR_FILE),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(recorded["submitted"], "unknown");
    assert_eq!(recorded["signature"], expected_signature);
    assert!(matches!(
        engine.sent_outcome("wallet", &staged.id).await.unwrap(),
        SolanaSentOutcome::Unknown { error: Some(_) }
    ));

    // Neither retry nor cancellation may create a second economic effect.
    assert!(engine.broadcast("wallet", &staged.id, 1_400).await.is_err());
    assert!(engine.cancel("wallet", &staged.id).await.is_err());
}

#[tokio::test]
async fn a_durable_broadcast_attempt_is_not_cancellable() {
    // Never recovers: every `sendTransaction` call fails.
    let fail_times = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let endpoint = spawn_node_with_flaky_broadcast(fail_times).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");

    let staged = stage_and_sign(&engine, &broker).await;
    assert!(engine.broadcast("wallet", &staged.id, 1_300).await.is_err());

    engine
        .cancel("wallet", &staged.id)
        .await
        .expect_err("a possibly-submitted transfer cannot be reported cancelled");
    let attempted = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
    assert_eq!(attempted.staged.status, SolanaTxStatus::Sent);
}

#[tokio::test]
async fn signing_and_broadcast_both_refuse_an_expired_blockhash() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height.clone(), false, false, requests.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();

    let unsigned = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    height.store(102, std::sync::atomic::Ordering::SeqCst);
    let sign_error = engine
        .sign(
            "wallet",
            &unsigned.id,
            &broker.child_pubkey(),
            None,
            None,
            1_100,
        )
        .await
        .unwrap_err();
    assert!(sign_error.to_string().contains("restage the transfer"));

    height.store(1, std::sync::atomic::Ordering::SeqCst);
    let signed = stage_and_sign(&engine, &broker).await;
    height.store(102, std::sync::atomic::Ordering::SeqCst);
    let broadcast_error = engine
        .broadcast("wallet", &signed.id, 1_300)
        .await
        .unwrap_err();
    assert!(broadcast_error.to_string().contains("restage the transfer"));
    outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &signed.id,
            SolanaOutboxState::Pending,
        )
        .expect("expired signed transfer remains pending for explicit restaging");
    assert!(
        !requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| { r["method"] == "sendTransaction" })
    );
}

#[tokio::test]
async fn expired_transfer_restages_with_fresh_facts_and_no_reused_authority() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height.clone(), false, false, requests).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let original = engine
        .stage(
            "wallet",
            &broker.child_pubkey(),
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();

    let too_early = engine
        .restage_expired("wallet", &original.id, &broker.child_pubkey(), 1_250)
        .await
        .unwrap_err();
    assert!(
        matches!(&too_early, bloom_solana_tx::engine::EngineError::NotYet(why)
            if why.contains("remains valid")),
        "{too_early}"
    );

    assert_eq!(
        outbox
            .sweep_expired(
                u128::MAX,
                &std::collections::HashMap::from([("solana-devnet".to_string(), 1_000_000_u64)]),
            )
            .unwrap(),
        1
    );
    outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &original.id,
            SolanaOutboxState::Failed,
        )
        .expect("the sweeper moves stale entries to failed before users can restage them");

    height.store(102, std::sync::atomic::Ordering::SeqCst);
    let replacement = engine
        .restage_expired("wallet", &original.id, &broker.child_pubkey(), 1_300)
        .await
        .unwrap();
    assert_ne!(replacement.id, original.id);
    assert_ne!(replacement.blockhash, original.blockhash);
    assert_eq!(replacement.destination, original.destination);
    assert_eq!(replacement.lamports, original.lamports);
    assert_eq!(replacement.status, SolanaTxStatus::Pending);

    let expired = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &original.id,
            SolanaOutboxState::Failed,
        )
        .unwrap();
    assert_eq!(expired.staged.status, SolanaTxStatus::Expired);
    assert!(!expired.dir.join(".signature").exists());
    let advice: serde_json::Value =
        serde_json::from_slice(&std::fs::read(expired.dir.join("restage_advice.json")).unwrap())
            .unwrap();
    assert_eq!(advice["replacement_id"], replacement.id);

    let pending = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &replacement.id,
            SolanaOutboxState::Pending,
        )
        .unwrap();
    assert!(outbox.recorded_signature(&pending).unwrap().is_none());
    assert!(!pending.dir.join("approval.json").exists());

    height.store(103, std::sync::atomic::Ordering::SeqCst);
    let retried = engine
        .restage_expired("wallet", &original.id, &broker.child_pubkey(), 1_400)
        .await
        .unwrap();
    assert_eq!(retried.id, replacement.id);
    assert_eq!(retried.message_b64, replacement.message_b64);
}

#[tokio::test]
async fn failed_signature_verifying_simulation_is_persisted_and_blocks_broadcast() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height.clone(), true, false, requests.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let staged = stage_and_sign(&engine, &broker).await;

    let error = engine
        .broadcast("wallet", &staged.id, 1_300)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("simulation failed"));
    // Simulation gave the signed bytes to an RPC, so they may still land.
    // Neither cancel nor restage may present the original as terminal.
    let sent = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
    assert!(engine.cancel("wallet", &staged.id).await.is_err());
    height.store(
        staged.last_valid_block_height + 1,
        std::sync::atomic::Ordering::SeqCst,
    );
    assert!(
        engine
            .restage_expired("wallet", &staged.id, &broker.child_pubkey(), 1_400)
            .await
            .is_err()
    );
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(sent.dir.join("simulation.json")).unwrap()).unwrap();
    assert_eq!(artifact["success"], false);
    assert_eq!(artifact["units_consumed"], 321);
    assert!(artifact.get("signature").is_none());
    // In `sent/`, but recorded as never submitted: a later confirm must not
    // report it as sent.
    assert!(
        !sent
            .dir
            .join(bloom_solana_tx::outbox::SUBMISSION_FILE)
            .exists()
    );
    let recorded: serde_json::Value = serde_json::from_slice(
        &std::fs::read(sent.dir.join(bloom_solana_tx::outbox::BROADCAST_ERROR_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(recorded["submitted"], false);
    assert!(
        recorded["error"]
            .as_str()
            .unwrap()
            .contains("simulation failed"),
        "{recorded}"
    );
    assert!(matches!(
        engine.sent_outcome("wallet", &staged.id).await.unwrap(),
        SolanaSentOutcome::NotSubmitted { error, valid_until_block_height }
            if error.contains("simulation failed")
                && valid_until_block_height == staged.last_valid_block_height
    ));
    // The signed bytes reached the RPC for simulation, so the record must
    // not invite a replacement while the transaction can still land.
    let next = recorded["next"].as_str().unwrap();
    assert!(
        next.contains(&format!(
            "valid until block height {}",
            staged.last_valid_block_height
        )) && next.contains("Do not stage it again"),
        "{next}"
    );

    let requests = requests.lock().unwrap();
    let simulation = requests
        .iter()
        .find(|request| request["method"] == "simulateTransaction")
        .expect("simulation request");
    assert_eq!(simulation["params"][1]["sigVerify"], true);
    assert_eq!(simulation["params"][1]["replaceRecentBlockhash"], false);
    assert!(
        !requests
            .iter()
            .any(|request| request["method"] == "sendTransaction")
    );
}

#[tokio::test]
async fn mismatched_rpc_signature_remains_a_reconcilable_sent_attempt() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height, false, true, requests).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let staged = stage_and_sign(&engine, &broker).await;

    let error = engine
        .broadcast("wallet", &staged.id, 1_300)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("RPC returned transaction signature")
    );
    let sent = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .expect("a dispatched request must remain reconcilable despite an untrusted response");
    let recorded = outbox
        .recorded_signature(&sent)
        .expect("read local signature")
        .expect("local deterministic signature");
    assert_eq!(bs58::decode(recorded).into_vec().unwrap().len(), 64);
}

#[tokio::test]
async fn tampered_private_signature_is_reverified_before_rpc_submission() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_controls(height, false, false, requests.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let staged = stage_and_sign(&engine, &broker).await;
    outbox
        .record_signature(
            "wallet",
            "solana-devnet",
            &staged.id,
            &bs58::encode([9u8; 64]).into_string(),
        )
        .unwrap();

    let error = engine
        .broadcast("wallet", &staged.id, 1_300)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not verify"));
    assert!(!requests.lock().unwrap().iter().any(|request| {
        matches!(
            request["method"].as_str(),
            Some("simulateTransaction" | "sendTransaction")
        )
    }));
}

#[tokio::test]
async fn broadcast_requires_genesis_before_outbox_or_network_effects() {
    let endpoint = spawn_node().await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let spec = SolanaSpec {
        name: "solana-devnet".into(),
        endpoints: vec![EndpointSpec {
            url: endpoint,
            weight: 100,
            cu_per_sec: None,
            max_rps: None,
            http_only: false,
        }],
        expected_genesis_base58: None,
    };
    let client = SolanaClient::build(&spec).unwrap();
    let engine = SolanaTransferEngine::new(outbox, client, signer, "solana-devnet");

    // Missing cluster identity is rejected before touching the outbox.
    let err = engine
        .broadcast("wallet", "0001-00001", 1_000)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("without an expected genesis hash"),
        "{err}"
    );
}

/// A stub node whose `simulateTransaction` reports that it started and then
/// waits for `release`, so a test can run the sweep in the middle of a
/// broadcast.
async fn spawn_node_with_held_simulation(
    block_height: Arc<std::sync::atomic::AtomicU64>,
    simulation_started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let block_height = block_height.clone();
            let simulation_started = simulation_started.clone();
            let release = release.clone();
            let requests = requests.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let request_json = serde_json::from_str::<serde_json::Value>(body)
                    .unwrap_or(serde_json::Value::Null);
                requests.lock().unwrap().push(request_json.clone());
                let height = block_height.load(std::sync::atomic::Ordering::SeqCst);
                let result = match request_json["method"].as_str().unwrap_or_default() {
                    "getGenesisHash" => serde_json::json!("test-genesis"),
                    "getLatestBlockhash" => serde_json::json!({
                        "context": { "slot": height },
                        "value": {
                            "blockhash": bs58::encode([0x42u8; 32]).into_string(),
                            "lastValidBlockHeight": height + 100
                        }
                    }),
                    "getBlockHeight" => serde_json::json!(height),
                    "getFeeForMessage" => serde_json::json!({
                        "context": { "slot": 1 }, "value": 5_000
                    }),
                    "simulateTransaction" => {
                        simulation_started.notify_one();
                        release.notified().await;
                        serde_json::json!({
                            "context": { "slot": 1 },
                            "value": { "err": null, "logs": [], "unitsConsumed": 150 }
                        })
                    }
                    "sendTransaction" => {
                        serde_json::json!(submitted_transaction_signature(&request_json))
                    }
                    _ => serde_json::Value::Null,
                };
                let payload = serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "result": result
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

#[tokio::test]
async fn simulated_bytes_cannot_be_swept_or_cancelled() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let simulation_started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_node_with_held_simulation(
        height.clone(),
        simulation_started.clone(),
        release.clone(),
        requests.clone(),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let staged = stage_and_sign(&engine, &broker).await;

    // Broadcast passes its freshness check, then the cluster crosses the
    // blockhash window while simulation is in flight. The signed bytes are
    // already with an RPC, so neither the sweep nor cancel may retire them.
    let sweep = async {
        simulation_started.notified().await;
        height.store(
            staged.last_valid_block_height + 1,
            std::sync::atomic::Ordering::SeqCst,
        );
        assert!(
            outbox
                .cancel("wallet", "solana-devnet", &staged.id)
                .is_err()
        );
        let swept = outbox
            .sweep_expired(
                u128::MAX,
                &std::collections::HashMap::from([(
                    "solana-devnet".to_string(),
                    staged.last_valid_block_height + 1,
                )]),
            )
            .unwrap();
        release.notify_one();
        swept
    };
    let (broadcast, swept) = tokio::join!(engine.broadcast("wallet", &staged.id, 1_300), sweep);

    assert_eq!(swept, 0);
    broadcast.unwrap();
    let state_root = dir.path().join("outbox/wallet/solana-devnet");
    assert!(!state_root.join("pending").join(&staged.id).exists());
    assert!(!state_root.join("failed").join(&staged.id).exists());
    outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
}

#[tokio::test]
async fn sign_reuses_recorded_signature_without_reasking_broker() {
    let height = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let simulation_started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint =
        spawn_node_with_held_simulation(height, simulation_started, release, requests).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let staged = stage_and_sign(&engine, &broker).await;
    let entry = outbox
        .read_in_state(
            "wallet",
            "solana-devnet",
            &staged.id,
            SolanaOutboxState::Pending,
        )
        .unwrap();
    let expected_sig = outbox.recorded_signature(&entry).unwrap().unwrap();
    let fee_payer = broker.child_pubkey();

    // Retry sign with approval_id = None (as happens after clear_approval_challenge
    // when a pre-transition RPC failed). Must reuse the verified recorded signature
    // instead of opening a conflicting ceremony with Broker.
    let retry = engine
        .sign("wallet", &staged.id, &fee_payer, None, None, 1_400)
        .await
        .unwrap();
    match retry {
        bloom_solana_tx::signing::SolanaSignOutcome::Signed { signature } => {
            assert_eq!(bs58::encode(signature).into_string(), expected_sig);
        }
        other => panic!("expected recorded Signed outcome, got {other:?}"),
    }
}

/// A stub node that answers only `getGenesisHash`, with `genesis`.
async fn spawn_genesis_node(genesis: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let payload = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{genesis}"}}"#);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/")
}

/// Mainnet and test clusters never share an intent: off mainnet-beta the
/// intent must say `test_network`, and on mainnet-beta it must not. The
/// cluster's proven genesis decides, not the chain's name.
#[tokio::test]
async fn an_intent_must_name_the_kind_of_sol_it_moves() {
    for (genesis, chain) in [
        (bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH, "solana"),
        (bloom_proto::chain::SOLANA_DEVNET_GENESIS_HASH, "solana"),
    ] {
        let endpoint = spawn_genesis_node(genesis).await;
        let client = SolanaClient::build(&SolanaSpec {
            name: chain.into(),
            endpoints: vec![EndpointSpec {
                url: endpoint,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some(genesis.into()),
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
        let broker = Arc::new(BrokerFixture::new());
        let signer = SolanaTransferSigner::from_catalog(
            MachineBrokerClient::new(broker.clone()),
            &catalog(),
        )
        .unwrap();
        let engine = SolanaTransferEngine::new(outbox.clone(), client, signer, chain);
        let mainnet = genesis == bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH;

        engine
            .require_network(!mainnet)
            .await
            .unwrap_or_else(|e| panic!("{genesis}: {e}"));
        let refused = engine
            .require_network(mainnet)
            .await
            .expect_err("the other kind of SOL is refused")
            .to_string();
        let expected = if mainnet {
            "is Solana mainnet, where SOL is real money"
        } else {
            "is a test network: its SOL has no value"
        };
        assert!(refused.contains(expected), "{refused}");

        // `stage` holds the same line itself, whoever calls it: the other
        // kind of SOL stages nothing.
        let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
            .verifying_key()
            .to_bytes();
        let refused = engine
            .stage(
                "wallet",
                &broker.child_pubkey(),
                Default::default(),
                &destination,
                1_000_000,
                mainnet,
                1_000,
            )
            .await
            .expect_err("stage refuses the other kind of SOL")
            .to_string();
        assert!(refused.contains(expected), "{refused}");
        assert!(
            outbox
                .list("wallet", chain, SolanaOutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }
}

/// A restage replaces a transfer on the cluster it was staged and approved
/// on. Once the chain's pin points at another cluster, say a test pin moved
/// to mainnet, it is refused, and no replacement is written.
#[tokio::test]
async fn a_restage_refuses_a_cluster_other_than_the_one_staged_on() {
    let endpoint = spawn_node_with_slot_rate(500, 510, Some(150)).await;
    let dir = tempfile::tempdir().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let broker = Arc::new(BrokerFixture::new());
    let signer =
        SolanaTransferSigner::from_catalog(MachineBrokerClient::new(broker.clone()), &catalog())
            .unwrap();
    let engine =
        SolanaTransferEngine::new(outbox.clone(), client(&endpoint), signer, "solana-devnet");
    let fee_payer = broker.child_pubkey();
    let destination = ed25519_dalek::SigningKey::from_bytes(&[0xbb; 32])
        .verifying_key()
        .to_bytes();
    let staged = engine
        .stage(
            "wallet",
            &fee_payer,
            Default::default(),
            &destination,
            1_000_000,
            true,
            1_000,
        )
        .await
        .unwrap();
    // Staged on a cluster the chain no longer identifies as.
    let intent = dir
        .path()
        .join("outbox/wallet/solana-devnet/pending")
        .join(&staged.id)
        .join("intent.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&intent).unwrap()).unwrap();
    record["genesis_hash"] = "earlier-genesis".into();
    std::fs::write(&intent, serde_json::to_vec(&record).unwrap()).unwrap();

    let refused = engine
        .restage_expired("wallet", &staged.id, &fee_payer, 2_000)
        .await
        .expect_err("a different cluster is refused")
        .to_string();
    assert!(
        refused.contains("was staged on earlier-genesis")
            && refused.contains("nothing was restaged"),
        "{refused}"
    );
    assert_eq!(
        outbox
            .list("wallet", "solana-devnet", SolanaOutboxState::Pending)
            .unwrap()
            .len(),
        1,
        "no replacement is staged"
    );
}
