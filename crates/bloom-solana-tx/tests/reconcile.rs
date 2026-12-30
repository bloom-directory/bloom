//! Reconciliation test: a staged+sent transfer is reconciled to a receipt
//! via a stubbed `getSignatureStatuses` node.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bloom_proto::AuditLog;
use bloom_solana::{EndpointSpec, SolanaChainRegistry, SolanaClient, SolanaSpec};
use bloom_solana_tx::outbox::{SolanaOutbox, SolanaOutboxState};
use bloom_solana_tx::reconcile::SolanaReconciler;
use bloom_solana_tx::types::{SolanaTxStatus, StagedSolanaTransfer};
use serde_json::json;
use tempfile::TempDir;

fn audit(dir: &TempDir) -> Arc<AuditLog> {
    Arc::new(AuditLog::open(dir.path().join("audit.jsonl")).unwrap())
}

async fn spawn_status_stub(
    confirmations: Option<u64>,
    err: bool,
    finalized: bool,
    block_height: u64,
) -> String {
    spawn_counting_status_stub(
        confirmations,
        err,
        finalized,
        block_height,
        Arc::new(AtomicUsize::new(0)),
    )
    .await
}

/// [`spawn_status_stub`], counting its `getSignatureStatuses` calls and
/// answering one status per signature asked, each at a slot equal to its
/// signature's first byte so a status read against the wrong entry shows.
/// Like a node, it refuses the whole call if any signature is malformed.
async fn spawn_counting_status_stub(
    confirmations: Option<u64>,
    err: bool,
    finalized: bool,
    block_height: u64,
    status_calls: Arc<AtomicUsize>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let status_calls = status_calls.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0_u8; 4096];
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(header_end) = buf.windows(4).position(|part| part == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&buf).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let parsed = serde_json::from_str::<serde_json::Value>(body).ok();
                let method = parsed
                    .as_ref()
                    .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(String::from))
                    .unwrap_or_default();
                let asked: Vec<Option<u8>> = parsed
                    .as_ref()
                    .and_then(|v| v["params"][0].as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .map(|signature| {
                        bs58::decode(signature.as_str().unwrap_or_default())
                            .into_vec()
                            .ok()
                            .filter(|bytes| bytes.len() == 64)
                            .map(|bytes| bytes[0])
                    })
                    .collect();
                let result = match method.as_str() {
                    "getSignatureStatuses" if asked.iter().any(Option::is_none) => {
                        status_calls.fetch_add(1, Ordering::SeqCst);
                        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid param: WrongSize"}}"#
                            .to_string()
                    }
                    "getSignatureStatuses" => {
                        status_calls.fetch_add(1, Ordering::SeqCst);
                        let status = |first_byte: u8| if let Some(c) = confirmations {
                            json!({
                                "slot": first_byte,
                                "confirmations": c,
                                "err": if err { json!({"InstructionError": [0, "Custom"]}) } else { serde_json::Value::Null },
                                "confirmation_status": if c == 0 {
                                    serde_json::Value::Null
                                } else if finalized {
                                    json!("finalized")
                                } else {
                                    json!("processed")
                                },
                            })
                        } else {
                            serde_json::Value::Null
                        };
                        let value: Vec<_> = asked.iter().flatten().map(|byte| status(*byte)).collect();
                        json!({ "context": {"slot": 42}, "value": value }).to_string()
                    }
                    "getBlockHeight" => block_height.to_string(),
                    _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#
                        .to_string(),
                };
                let payload =
                    if matches!(method.as_str(), "getSignatureStatuses" | "getBlockHeight")
                        && !result.contains(r#""error""#)
                    {
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)
                    } else {
                        result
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

fn sent_entry(id: &str) -> StagedSolanaTransfer {
    StagedSolanaTransfer {
        id: id.into(),
        wallet: "alice".into(),
        chain: "solana-devnet".into(),
        fee_payer: "FEEPAYER111111111111111111111111111111111".into(),
        account_fingerprint: None,
        account_derivation_path: None,
        destination: "DEST111111111111111111111111111111111111111".into(),
        lamports: 1,
        fee_lamports: 5_000,
        genesis_hash: "GENESIS111111111111111111111111111111111111".into(),
        blockhash: "BLOCKHASH111111111111111111111111111111111111".into(),
        last_valid_block_height: 1,
        message_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"m"),
        payload_digest_hex: "ab".repeat(32),
        // The stub answers this signature at slot 42, its first byte.
        signature: Some(bs58::encode([42_u8; 64]).into_string()),
        created_ms: 1,
        expires_ms: 0,
        status: SolanaTxStatus::Sent,
    }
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
        expected_genesis_base58: None,
    })
    .unwrap()
}

#[tokio::test]
async fn reconciles_success_to_receipt() {
    let endpoint = spawn_status_stub(Some(1), false, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let s = sent_entry("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    let updated = reconciler.tick().await;
    assert_eq!(updated, 1);

    let receipt = outbox
        .read_receipt("alice", "solana-devnet", "0001-00001")
        .unwrap()
        .expect("receipt written");
    assert_eq!(receipt.outcome, "success");
    assert_eq!(receipt.slot, Some(42));
    // A second tick is a no-op: the entry is already mined.
    assert_eq!(reconciler.tick().await, 0);
}

#[tokio::test]
async fn reconciles_failure_to_receipt() {
    let endpoint = spawn_status_stub(Some(1), true, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let s = sent_entry("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 1);

    let receipt = outbox
        .read_receipt("alice", "solana-devnet", "0001-00001")
        .unwrap()
        .unwrap();
    assert_eq!(receipt.outcome, "failed");
    assert!(receipt.err.is_some());
}

#[tokio::test]
async fn unseen_signature_stays_unreconciled() {
    // The node returns a null entry: signature not observed yet.
    let endpoint = spawn_status_stub(None, false, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let s = sent_entry("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn processed_signature_stays_unreconciled() {
    let endpoint = spawn_status_stub(Some(1), false, false, 2).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let s = sent_entry("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_none()
    );
}

/// A finalized receipt of a transfer staged on a cluster Bloom pins links
/// the explorer; a local validator has none to link. The link follows the
/// genesis the transfer was staged on, which the cluster proved.
#[tokio::test]
async fn a_finalized_receipt_links_the_explorer_for_a_pinned_cluster() {
    let endpoint = spawn_status_stub(Some(32), false, true, 2).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let mut s = sent_entry("0001-00001");
    s.genesis_hash = bloom_proto::chain::SOLANA_DEVNET_GENESIS_HASH.into();
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(
        SolanaClient::build(&SolanaSpec {
            name: "solana-devnet".into(),
            endpoints: vec![EndpointSpec {
                url: endpoint,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some(bloom_proto::chain::SOLANA_DEVNET_GENESIS_HASH.into()),
        })
        .unwrap(),
    );
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 1);
    let receipt = outbox
        .read_receipt("alice", "solana-devnet", "0001-00001")
        .unwrap()
        .expect("finalized receipt");
    assert_eq!(
        receipt.explorer_url.as_deref(),
        Some(
            format!(
                "https://explorer.solana.com/tx/{}?cluster=devnet",
                s.signature.as_deref().unwrap()
            )
            .as_str()
        )
    );
}

/// Every endpoint answering `null` after the window does not prove the
/// transfer failed: RPC history can miss a landed transaction. The entry
/// stays `sent` and tells the operator what to check.
#[tokio::test]
async fn unanimous_absence_after_expiry_stays_unresolved() {
    let first = spawn_status_stub(None, false, true, 2).await;
    let second = spawn_status_stub(None, false, true, 3).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_sent(&dir);

    let entry = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-00001",
            SolanaOutboxState::Sent,
        )
        .unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(two_endpoint_client(&first, &second));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_none()
    );
    assert_eq!(outbox.walk_all_sent().unwrap().len(), 1);
    let notice = std::fs::read_to_string(entry.dir.join("unresolved.md")).unwrap();
    assert!(notice.contains(sent_entry("x").signature.as_deref().unwrap()));
    assert!(!notice.contains("payment is done"), "{notice}");
}

#[tokio::test]
async fn audit_prewrite_failure_prevents_receipt_projection() {
    let endpoint = spawn_status_stub(Some(1), false, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let staged = sent_entry("0001-00001");
    outbox.write_pending(&staged, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, staged.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let audit = audit(&dir);
    audit.fail_next_write_for_test();
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit.clone());
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_none()
    );
    assert!(audit.mutation_degradation().is_some());
}

#[tokio::test]
async fn receipt_projection_result_loss_latches_on_restart() {
    let endpoint = spawn_status_stub(Some(1), false, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let staged = sent_entry("0001-00001");
    outbox.write_pending(&staged, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, staged.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let audit_path = dir.path().join("audit.jsonl");
    let audit = audit(&dir);
    audit.fail_after_writes_for_test(1);
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit.clone());
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_some()
    );
    drop(reconciler);
    drop(audit);
    let restarted = AuditLog::open(audit_path).unwrap();
    assert!(restarted.mutation_degradation().is_some());
    assert_eq!(restarted.pending_effect_correlations().unwrap().len(), 1);
}

// ------------------------------------------------------------------
// One endpoint's null never outweighs another endpoint's observation.
// ------------------------------------------------------------------

fn seed_sent(dir: &TempDir) -> SolanaOutbox {
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let staged = sent_entry("0001-00001");
    outbox.write_pending(&staged, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, staged.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    outbox
}

fn two_endpoint_client(preferred: &str, backup: &str) -> SolanaClient {
    SolanaClient::build(&SolanaSpec {
        name: "solana-devnet".into(),
        endpoints: vec![
            EndpointSpec {
                url: preferred.to_string(),
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            },
            EndpointSpec {
                url: backup.to_string(),
                weight: 50,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            },
        ],
        expected_genesis_base58: None,
    })
    .unwrap()
}

#[tokio::test]
async fn a_null_from_the_preferred_endpoint_does_not_override_a_finalized_peer() {
    // The preferred endpoint never saw the signature and reports a block
    // height past the validity window; the second endpoint finalized it. A
    // single-endpoint absence inference would record a false failure here.
    let lagging = spawn_status_stub(None, false, true, 2).await;
    let healthy = spawn_status_stub(Some(1), false, true, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_sent(&dir);

    let registry = SolanaChainRegistry::new();
    registry.add(two_endpoint_client(&lagging, &healthy));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    assert_eq!(reconciler.tick().await, 1);

    let receipt = outbox
        .read_receipt("alice", "solana-devnet", "0001-00001")
        .unwrap()
        .expect("the finalized peer's observation wins");
    assert_eq!(receipt.outcome, "success");
    assert_eq!(receipt.slot, Some(42));
}

/// Seed `count` sent entries, each with its own signature.
fn seed_many_sent(dir: &TempDir, count: usize) -> SolanaOutbox {
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    for n in 1..=count {
        let id = format!("0001-{n:05}");
        let mut staged = sent_entry(&id);
        // The stub answers each at slot `n % 256`, its first byte; the
        // second keeps signatures distinct past 255 entries.
        let mut bytes = [n as u8; 64];
        bytes[1] = (n >> 8) as u8;
        let signature = bs58::encode(bytes).into_string();
        staged.signature = Some(signature.clone());
        outbox.write_pending(&staged, "plan").unwrap();
        let entry = outbox.read("alice", "solana-devnet", &id).unwrap();
        outbox
            .write_broadcast_attempt(&entry, &signature, b"raw", 1)
            .unwrap();
        outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    }
    outbox
}

/// A tick asks the chain about every unreconciled entry in one call, not one
/// call each.
#[tokio::test]
async fn one_status_call_covers_every_sent_entry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let endpoint = spawn_counting_status_stub(Some(1), false, true, 1, calls.clone()).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_many_sent(&dir, 3);
    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));

    assert_eq!(reconciler.tick().await, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for n in 1..=3 {
        let receipt = outbox
            .read_receipt("alice", "solana-devnet", &format!("0001-{n:05}"))
            .unwrap()
            .expect("receipt written");
        assert_eq!(receipt.outcome, "success");
        // Each entry got its own signature's status, not a neighbour's.
        assert_eq!(receipt.slot, Some(n as u64));
    }
}

/// A node refuses a whole status call over one malformed signature, so a
/// damaged record is left out of the batch: it does not hold up the other
/// entries on its chain.
#[tokio::test]
async fn a_malformed_signature_does_not_stall_its_chain() {
    let calls = Arc::new(AtomicUsize::new(0));
    let endpoint = spawn_counting_status_stub(Some(1), false, true, 1, calls.clone()).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_many_sent(&dir, 1);
    let mut damaged = sent_entry("0001-00002");
    damaged.signature = Some("not-a-signature".into());
    outbox.write_pending(&damaged, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00002").unwrap();
    outbox
        .write_broadcast_attempt(&entry, "not-a-signature", b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));

    assert_eq!(reconciler.tick().await, 1);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_some()
    );
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00002")
            .unwrap()
            .is_none()
    );
}

/// A transfer marked unresolved that an RPC reports after all is no longer
/// unresolved: the notice goes once its confirmation is written.
#[tokio::test]
async fn a_later_sighting_removes_the_unresolved_notice() {
    let endpoint = spawn_status_stub(Some(1), false, false, 1).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_sent(&dir);
    let entry = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-00001",
            SolanaOutboxState::Sent,
        )
        .unwrap();
    std::fs::write(entry.dir.join("unresolved.md"), "Unresolved: ...").unwrap();
    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));

    assert_eq!(reconciler.tick().await, 0);
    assert!(!entry.dir.join("unresolved.md").exists());
}

/// An entry marked unresolved can no longer land, so it is asked about
/// again only after its backoff, not on every tick.
#[tokio::test]
async fn unresolved_entry_backs_off_instead_of_repolling_every_tick() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0_u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = req.split("\r\n\r\n").nth(1).unwrap_or_default();
                let method = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(String::from))
                    .unwrap_or_default();
                let result = match method.as_str() {
                    "getSignatureStatuses" => {
                        json!({ "context": {"slot": 42}, "value": [serde_json::Value::Null] })
                            .to_string()
                    }
                    "getBlockHeight" => "200".to_string(),
                    _ => "null".to_string(),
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

    let dir = TempDir::new().unwrap();
    let outbox = seed_sent(&dir);
    let registry = SolanaChainRegistry::new();
    registry.add(client(&format!("http://{addr}/")));
    let reconciler = SolanaReconciler::new(outbox, registry, audit(&dir))
        .with_unresolved_repoll_interval(Duration::from_millis(50));

    // First tick probes RPC and writes unresolved.md.
    assert_eq!(reconciler.tick().await, 0);
    let after_first = requests.load(Ordering::SeqCst);
    assert!(after_first > 0, "first tick should probe RPC");

    // Immediate second tick skips the unresolved entry with zero RPC calls.
    assert_eq!(reconciler.tick().await, 0);
    assert_eq!(
        requests.load(Ordering::SeqCst),
        after_first,
        "unresolved entry must not be re-polled during backoff"
    );

    // Once the backoff interval elapses, a later tick probes again.
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(reconciler.tick().await, 0);
    assert!(
        requests.load(Ordering::SeqCst) > after_first,
        "unresolved entry should be re-polled after backoff expires"
    );
}

/// A node answering each JSON-RPC call with `answer(method, call number)`,
/// a full response body; the call number counts calls of that method.
async fn spawn_scripted_stub(
    answer: impl Fn(&str, usize) -> String + Send + Sync + 'static,
) -> String {
    let answer = Arc::new(answer);
    let counts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
        String,
        usize,
    >::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let answer = answer.clone();
            let counts = counts.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0_u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                let method = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v["method"].as_str().map(String::from))
                    .unwrap_or_default();
                let call = {
                    let mut counts = counts.lock().unwrap();
                    let count = counts.entry(method.clone()).or_default();
                    *count += 1;
                    *count
                };
                let payload = answer(&method, call);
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

fn status_answer(status: serde_json::Value, count: usize) -> String {
    json!({"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 42}, "value": vec![status; count]}})
        .to_string()
}

/// A failed block-height read is not retried for every other unseen entry
/// in the same tick: one failure answers the rest, so a tick over three
/// entries reads the height as often as a tick over one (the client's own
/// retries included).
#[tokio::test]
async fn a_failed_height_read_is_not_retried_within_a_tick() {
    async fn height_calls(entries: usize) -> usize {
        let height_calls = Arc::new(AtomicUsize::new(0));
        let counter = height_calls.clone();
        let endpoint = spawn_scripted_stub(move |method, _| match method {
            "getSignatureStatuses" => status_answer(serde_json::Value::Null, entries),
            "getBlockHeight" => {
                counter.fetch_add(1, Ordering::SeqCst);
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"node is behind"}}"#
                    .to_string()
            }
            _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#
                .to_string(),
        })
        .await;
        let dir = TempDir::new().unwrap();
        let outbox = seed_many_sent(&dir, entries);
        let registry = SolanaChainRegistry::new();
        registry.add(client(&endpoint));
        let reconciler = SolanaReconciler::new(outbox, registry, audit(&dir));
        assert_eq!(reconciler.tick().await, 0);
        height_calls.load(Ordering::SeqCst)
    }
    let one = height_calls(1).await;
    assert!(one > 0);
    assert_eq!(height_calls(3).await, one);
}

/// More unreconciled entries than one status call may carry are asked about
/// in batches: 300 entries take two calls, and each still gets its own
/// signature's status.
#[tokio::test]
async fn entries_beyond_one_batch_are_asked_in_a_second_call() {
    let calls = Arc::new(AtomicUsize::new(0));
    let endpoint = spawn_counting_status_stub(Some(1), false, true, 1, calls.clone()).await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_many_sent(&dir, 300);
    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));

    assert_eq!(reconciler.tick().await, 300);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    for n in [1_usize, 255, 256, 257, 300] {
        let receipt = outbox
            .read_receipt("alice", "solana-devnet", &format!("0001-{n:05}"))
            .unwrap()
            .expect("receipt written");
        assert_eq!(receipt.slot, Some(u64::from(n as u8)), "entry {n}");
    }
}

/// A status answer that does not hold one status per signature asked cannot
/// be matched to its entries, so nothing is written from it: the entries
/// stay sent, without receipts, for a later tick.
#[tokio::test]
async fn a_status_answer_of_the_wrong_length_writes_nothing() {
    let finalized = json!({
        "slot": 7,
        "confirmations": null,
        "err": null,
        "confirmation_status": "finalized",
    });
    let endpoint = spawn_scripted_stub(move |method, _| match method {
        "getSignatureStatuses" => status_answer(finalized.clone(), 2),
        "getBlockHeight" => r#"{"jsonrpc":"2.0","id":1,"result":1}"#.to_string(),
        _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#
            .to_string(),
    })
    .await;
    let dir = TempDir::new().unwrap();
    let outbox = seed_many_sent(&dir, 3);
    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));

    assert_eq!(reconciler.tick().await, 0);
    for n in 1..=3 {
        assert!(
            outbox
                .read_receipt("alice", "solana-devnet", &format!("0001-{n:05}"))
                .unwrap()
                .is_none(),
            "entry {n}"
        );
    }
}
