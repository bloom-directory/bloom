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
/// answering one status per signature asked.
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
                let asked = parsed
                    .as_ref()
                    .and_then(|v| v["params"][0].as_array().map(Vec::len))
                    .unwrap_or(1);
                let result = match method.as_str() {
                    "getSignatureStatuses" => {
                        status_calls.fetch_add(1, Ordering::SeqCst);
                        let status = if let Some(c) = confirmations {
                            json!({
                                "slot": 42,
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
                        json!({ "context": {"slot": 42}, "value": vec![status; asked] }).to_string()
                    }
                    "getBlockHeight" => block_height.to_string(),
                    _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#
                        .to_string(),
                };
                let payload =
                    if matches!(method.as_str(), "getSignatureStatuses" | "getBlockHeight") {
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
        signature: Some("SIG1111111111111111111111111111111111111111111111111111111111111".into()),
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

/// At finality `confirmation.json` is brought up to `finalized` before the
/// receipt is written. An entry with a receipt is never revisited, so if
/// that write fails the receipt must wait for the next tick; written first,
/// it would leave `processed` beside it for good.
#[tokio::test]
async fn no_receipt_is_written_while_the_final_confirmation_cannot_be() {
    let endpoint = spawn_status_stub(Some(32), false, true, 2).await;
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    let s = sent_entry("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, s.signature.as_deref().unwrap(), b"raw", 1)
        .unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    // A directory where `confirmation.json` goes: writing it fails.
    let sent = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    let blocked = sent.dir.join(bloom_solana_tx::types::CONFIRMATION_FILE);
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("keep"), b"").unwrap();

    let registry = SolanaChainRegistry::new();
    registry.add(client(&endpoint));
    let reconciler = SolanaReconciler::new(outbox.clone(), registry, audit(&dir));
    reconciler.tick().await;
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_none()
    );

    // Once it can be written, the next tick writes both.
    std::fs::remove_dir_all(&blocked).unwrap();
    assert_eq!(reconciler.tick().await, 1);
    assert!(
        outbox
            .read_receipt("alice", "solana-devnet", "0001-00001")
            .unwrap()
            .is_some()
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
    // The cluster's non-final view is published beside the entry, so a
    // reader sees the transfer landing before the receipt exists.
    let sent = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    let confirmation: serde_json::Value = serde_json::from_slice(
        &std::fs::read(sent.dir.join(bloom_solana_tx::types::CONFIRMATION_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(confirmation["confirmation_status"], "processed");
    assert_eq!(confirmation["slot"], 42);
    assert_eq!(confirmation["signature"], s.signature.as_deref().unwrap());
}

/// A finalized receipt on a cluster Bloom pins links the explorer; a local
/// validator has none to link.
#[tokio::test]
async fn a_finalized_receipt_links_the_explorer_for_a_pinned_cluster() {
    let endpoint = spawn_status_stub(Some(32), false, true, 2).await;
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
    // `confirmation.json` reaches the final view with the receipt.
    let sent = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    let confirmation: serde_json::Value = serde_json::from_slice(
        &std::fs::read(sent.dir.join(bloom_solana_tx::types::CONFIRMATION_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(confirmation["confirmation_status"], "finalized");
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

    // An earlier tick saw it `processed`, on a fork since dropped.
    let entry = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-00001",
            SolanaOutboxState::Sent,
        )
        .unwrap();
    std::fs::write(
        entry.dir.join("confirmation.json"),
        br#"{"schema":"bloom.solana-confirmation/1","confirmation_status":"processed"}"#,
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
    // The `processed` view no longer holds, so it is not left to read as a
    // landing beside the notice.
    assert!(!entry.dir.join("confirmation.json").exists());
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
        let signature = format!("SIG{n}{}", "1".repeat(60));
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
    }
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
