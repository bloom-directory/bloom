//! Outbox lifecycle and reconciliation tests driven by fixtures (no network).

use bloom_solana_tx::outbox::{
    APPROVAL_CHALLENGE_FILE, OutboxError, SolanaOutbox, SolanaOutboxState,
};
use bloom_solana_tx::types::{SolanaTxStatus, StagedSolanaTransfer};
use tempfile::TempDir;

fn staged(id: &str) -> StagedSolanaTransfer {
    StagedSolanaTransfer {
        id: id.to_string(),
        wallet: "alice".into(),
        chain: "solana-devnet".into(),
        fee_payer: "FEEPAYER111111111111111111111111111111111".into(),
        account_fingerprint: None,
        account_derivation_path: None,
        destination: "DEST111111111111111111111111111111111111111".into(),
        lamports: 1_000_000,
        fee_lamports: 5_000,
        genesis_hash: "GENESIS111111111111111111111111111111111111".into(),
        blockhash: "BLOCKHASH111111111111111111111111111111111111".into(),
        last_valid_block_height: 123456,
        message_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"legacy-message-bytes",
        ),
        payload_digest_hex: "ab".repeat(32),
        signature: None,
        created_ms: 1000,
        expires_ms: 0,
        status: SolanaTxStatus::Pending,
    }
}

fn outbox() -> (TempDir, SolanaOutbox) {
    let dir = TempDir::new().unwrap();
    let outbox = SolanaOutbox::new(dir.path().join("outbox")).unwrap();
    (dir, outbox)
}

fn heights_past_window(chain: &str, height: u64) -> std::collections::HashMap<String, u64> {
    std::collections::HashMap::from([(chain.to_string(), height)])
}

#[test]
fn interrupted_terminal_move_preserves_the_reason_and_restage_lookup() {
    for status in [SolanaTxStatus::Expired, SolanaTxStatus::Cancelled] {
        let (_dir, outbox) = outbox();
        outbox
            .write_pending(&staged("interrupted"), "plan")
            .unwrap();
        let mut entry = outbox
            .read("alice", "solana-devnet", "interrupted")
            .unwrap();
        entry.staged.status = status;
        outbox
            .transition(&entry, SolanaOutboxState::Failed)
            .unwrap();
        // Simulate death before rewrite_intent: the on-disk intent is pending.
        assert_eq!(
            outbox
                .read("alice", "solana-devnet", "interrupted")
                .unwrap()
                .staged
                .status,
            status
        );
        assert_eq!(
            outbox
                .read_restageable("alice", "solana-devnet", "interrupted")
                .unwrap()
                .0
                .staged
                .status,
            status
        );
    }
}

/// A cancel says whether the entry carried an approval challenge as it
/// moved, which is when a confirm can no longer record one: the engine
/// withdraws the owner's ceremony on that answer.
#[test]
fn a_cancel_reports_the_challenge_it_carried() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-plain"), "plan").unwrap();
    assert!(
        !outbox
            .cancel("alice", "solana-devnet", "0001-plain")
            .unwrap()
    );

    outbox.write_pending(&staged("0001-asked"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-asked").unwrap();
    outbox
        .write_approval_challenge(&entry, br#"{"ceremony_url":"http://localhost/owner"}"#)
        .unwrap();
    assert!(
        outbox
            .cancel("alice", "solana-devnet", "0001-asked")
            .unwrap()
    );
    let cancelled = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-asked",
            SolanaOutboxState::Failed,
        )
        .unwrap();
    assert!(!cancelled.dir.join("approval_challenge.json").exists());
}

/// A pending entry advertises the approval its challenge names, and no
/// other; once it has left `pending/` it advertises none.
#[test]
fn an_entry_advertises_only_the_approval_its_challenge_names() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-asked"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-asked").unwrap();
    assert!(!outbox.advertises_approval(&entry, "ap-1"));
    outbox
        .write_approval_challenge(&entry, br#"{"approval_id":"ap-1"}"#)
        .unwrap();
    assert!(outbox.advertises_approval(&entry, "ap-1"));
    assert!(!outbox.advertises_approval(&entry, "ap-2"));

    outbox
        .cancel("alice", "solana-devnet", "0001-asked")
        .unwrap();
    assert!(!outbox.advertises_approval(&entry, "ap-1"));
}

/// Recording a cancel can fail after the entry has moved; the cancel still
/// reports the challenge it took, so its ceremony is withdrawn.
#[test]
fn a_cancel_that_cannot_record_itself_still_reports_its_challenge() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-asked"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-asked").unwrap();
    outbox
        .write_approval_challenge(&entry, br#"{"ceremony_url":"http://localhost/owner"}"#)
        .unwrap();
    // `cancel.txt` cannot be written: a directory holds its name.
    std::fs::create_dir(entry.dir.join("cancel.txt")).unwrap();

    assert!(
        outbox
            .cancel("alice", "solana-devnet", "0001-asked")
            .expect("the entry moved, so the cancel stands")
    );
    outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-asked",
            SolanaOutboxState::Failed,
        )
        .unwrap();
}

/// A cancelled entry keeps no replayable signature: what was signed is
/// discarded with it, so nothing can broadcast it later.
#[test]
fn a_cancel_forgets_the_recorded_signature() {
    let (_dir, outbox) = outbox();
    outbox
        .write_pending(&staged("0001-cancel"), "plan")
        .unwrap();
    outbox
        .record_signature("alice", "solana-devnet", "0001-cancel", "SIGSIGSIG")
        .unwrap();
    outbox
        .cancel("alice", "solana-devnet", "0001-cancel")
        .unwrap();
    let cancelled = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-cancel",
            SolanaOutboxState::Failed,
        )
        .unwrap();
    assert_eq!(cancelled.staged.status, SolanaTxStatus::Cancelled);
    assert_eq!(outbox.recorded_signature(&cancelled).unwrap(), None);
    assert!(!cancelled.dir.join(".signature").exists());
}

#[test]
fn stage_and_read_roundtrip() {
    let (_dir, outbox) = outbox();
    let s = staged("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();

    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    assert_eq!(entry.state, SolanaOutboxState::Pending);
    assert_eq!(entry.staged.destination, s.destination);
    assert_eq!(entry.staged.lamports, 1_000_000);

    // intent.json is write-once in spirit: re-writing identical bytes is
    // fine, but the stored record is what later reads return.
    let stored: StagedSolanaTransfer =
        serde_json::from_slice(&std::fs::read(entry.dir.join("intent.json")).unwrap()).unwrap();
    assert_eq!(stored, s);
}

#[test]
fn transition_moves_entry_atomically() {
    let (_dir, outbox) = outbox();
    let s = staged("0001-00001");
    outbox.write_pending(&s, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();

    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-00001",
                SolanaOutboxState::Pending
            )
            .is_err()
    );
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-00001",
                SolanaOutboxState::Sent
            )
            .is_ok()
    );
}

#[test]
fn approval_challenge_is_pending_only_and_cleared_on_terminal_transition() {
    let (_dir, outbox) = outbox();
    outbox
        .write_pending(&staged("approval-challenge"), "plan")
        .unwrap();
    let entry = outbox
        .read("alice", "solana-devnet", "approval-challenge")
        .unwrap();

    outbox
        .write_approval_challenge(&entry, br#"{"ceremony_url":"http://localhost/owner"}"#)
        .unwrap();
    assert!(entry.dir.join(APPROVAL_CHALLENGE_FILE).exists());

    let sent_dir = outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();
    assert!(!sent_dir.join(APPROVAL_CHALLENGE_FILE).exists());

    let sent = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "approval-challenge",
            SolanaOutboxState::Sent,
        )
        .unwrap();
    let error = outbox
        .write_approval_challenge(&sent, b"stale challenge")
        .unwrap_err();
    assert!(matches!(error, OutboxError::StateMismatch { .. }));
}

#[test]
fn read_in_state_distinguishes_wrong_state() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-00001"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .transition(&entry, SolanaOutboxState::Failed)
        .unwrap();

    let err = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-00001",
            SolanaOutboxState::Sent,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            bloom_solana_tx::outbox::OutboxError::StateMismatch { .. }
        ),
        "{err}"
    );
}

#[test]
fn walk_all_sent_skips_unsigned_entries() {
    let (_dir, outbox) = outbox();
    // A pending entry with no signature is not "sent".
    outbox.write_pending(&staged("0001-00001"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox.transition(&entry, SolanaOutboxState::Sent).unwrap();

    // No signature recorded -> walk skips it.
    assert!(outbox.walk_all_sent().unwrap().is_empty());

    // Stamp a signature by rewriting intent.json (simulating the signing
    // step, which is §4-blocked) and the entry becomes visible.
    let mut s = staged("0001-00001");
    s.signature = Some("SIG1111111111111111111111111111111111111111111111111111111111111".into());
    let dir = outbox.root().join("alice/solana-devnet/sent/0001-00001");
    std::fs::write(
        dir.join("intent.json"),
        serde_json::to_vec_pretty(&s).unwrap(),
    )
    .unwrap();

    let sent = outbox.walk_all_sent().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].signature, s.signature.clone().unwrap());
    assert!(!sent[0].mined);
}

#[test]
fn broadcast_attempt_binds_raw_tx_hash() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-00001"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();

    outbox
        .write_broadcast_attempt(&entry, "SIG", b"signed-tx-bytes", 2000)
        .unwrap();
    let raw = std::fs::read(entry.dir.join("raw_tx")).unwrap();
    assert_eq!(raw, b"signed-tx-bytes");
}

/// An older binary wrote the broadcast marker, then crashed before moving the
/// entry to `sent`. Those bytes may be on-chain: restage must refuse them and
/// the expiry sweep must hand them to reconciliation, never to `failed`.
#[test]
fn marked_pending_entry_is_not_restageable_and_sweeps_to_sent() {
    let (_dir, outbox) = outbox();
    let mut marked = staged("0001-marked");
    marked.expires_ms = 500;
    outbox.write_pending(&marked, "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", &marked.id).unwrap();
    outbox
        .write_broadcast_attempt(&entry, "SIG1", b"signed-tx-bytes", 2000)
        .unwrap();

    let error = outbox
        .read_restageable("alice", "solana-devnet", &marked.id)
        .unwrap_err();
    assert!(matches!(error, OutboxError::BroadcastAttempted(_)));

    let heights = heights_past_window("solana-devnet", 999_999);
    assert_eq!(outbox.sweep_expired(1000, &heights).unwrap(), 1);
    let entry = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            &marked.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
    assert_eq!(entry.staged.status, SolanaTxStatus::Sent);
    assert_eq!(outbox.walk_all_sent().unwrap()[0].signature, "SIG1");
}

#[test]
fn broadcast_attempt_makes_a_pending_entry_non_cancellable() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-00001"), "plan").unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    outbox
        .write_broadcast_attempt(&entry, "SIG", b"signed-tx-bytes", 2000)
        .unwrap();

    let error = outbox
        .cancel("alice", "solana-devnet", "0001-00001")
        .unwrap_err();
    assert!(matches!(error, OutboxError::BroadcastAttempted(_)));
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-00001",
                SolanaOutboxState::Pending,
            )
            .is_ok()
    );
}

#[test]
fn cancel_moves_pending_to_failed() {
    let (_dir, outbox) = outbox();
    outbox.write_pending(&staged("0001-00001"), "plan").unwrap();
    outbox
        .cancel("alice", "solana-devnet", "0001-00001")
        .unwrap();
    let entry = outbox.read("alice", "solana-devnet", "0001-00001").unwrap();
    assert_eq!(entry.state, SolanaOutboxState::Failed);
    assert_eq!(entry.staged.status, SolanaTxStatus::Cancelled);
}

#[test]
fn sweep_expired_removes_only_expired() {
    let (_dir, outbox) = outbox();
    let mut expiring = staged("0001-00001");
    expiring.expires_ms = 500;
    outbox.write_pending(&expiring, "plan").unwrap();
    outbox.write_pending(&staged("0002-00002"), "plan").unwrap();

    let removed = outbox
        .sweep_expired(1000, &heights_past_window("solana-devnet", 123457))
        .unwrap();
    assert_eq!(removed, 1);
    let expired = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-00001",
            SolanaOutboxState::Failed,
        )
        .unwrap();
    assert_eq!(expired.staged.status, SolanaTxStatus::Expired);
    assert!(!expired.dir.join("restage.md").exists());
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0002-00002",
                SolanaOutboxState::Pending
            )
            .is_ok()
    );
}

#[test]
fn sweep_requires_live_cluster_height_not_just_the_wall_estimate() {
    let (_dir, outbox) = outbox();
    let mut expiring = staged("0001-00001");
    expiring.expires_ms = 500;
    outbox.write_pending(&expiring, "plan").unwrap();

    // The wall-clock estimate has fired, but the cluster is still inside the
    // blockhash window: `restage_expired` would refuse this entry, so the
    // sweeper must not strand it in `failed` either.
    assert_eq!(
        outbox
            .sweep_expired(1000, &heights_past_window("solana-devnet", 123456))
            .unwrap(),
        0
    );
    // No height observation at all (RPC down): retain and retry later.
    assert_eq!(outbox.sweep_expired(1000, &Default::default()).unwrap(), 0);
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-00001",
                SolanaOutboxState::Pending
            )
            .is_ok()
    );
}

#[test]
fn sweep_retires_signed_entry_only_after_history_proves_absence() {
    let (_dir, outbox) = outbox();
    let mut signed = staged("0001-signed");
    signed.expires_ms = 500;
    outbox.write_pending(&signed, "plan").unwrap();
    outbox
        .record_signature("alice", "solana-devnet", "0001-signed", "SIG1")
        .unwrap();

    let candidates = outbox
        .expired_pending(1000, &heights_past_window("solana-devnet", 999_999))
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert!(candidates[0].dir.join("intent.json").exists());
    assert!(candidates[0].dir.join(".signature").exists());
    assert_eq!(
        outbox
            .sweep_expired(1000, &heights_past_window("solana-devnet", 999_999),)
            .unwrap(),
        0,
        "missing/error status observations must retain the entry"
    );
    assert!(
        outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-signed",
                SolanaOutboxState::Failed
            )
            .is_err()
    );

    // Every endpoint answering `null` is not an observation: the signed
    // entry stays pending for the operator to cancel or restage.
    assert_eq!(
        outbox
            .sweep_targets(
                1000,
                &heights_past_window("solana-devnet", 999_999),
                &Default::default(),
            )
            .unwrap()
            .len(),
        0
    );
    outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            "0001-signed",
            SolanaOutboxState::Pending,
        )
        .unwrap();
}

#[test]
fn sweep_sends_observed_simulation_signature_to_reconciliation() {
    let (_dir, outbox) = outbox();
    let mut signed = staged("0001-observed");
    signed.expires_ms = 500;
    outbox.write_pending(&signed, "plan").unwrap();
    outbox
        .record_signature("alice", "solana-devnet", &signed.id, "SIG1")
        .unwrap();
    assert_eq!(
        outbox
            .sweep_expired_with_statuses(
                1000,
                &heights_past_window("solana-devnet", 999_999),
                &std::collections::HashSet::from([("solana-devnet".into(), "SIG1".into())]),
            )
            .unwrap(),
        1
    );
    let entry = outbox
        .read_in_state(
            "alice",
            "solana-devnet",
            &signed.id,
            SolanaOutboxState::Sent,
        )
        .unwrap();
    assert_eq!(entry.staged.status, SolanaTxStatus::Sent);
    let reconcilable = outbox.walk_all_sent().unwrap();
    assert_eq!(reconcilable.len(), 1);
    assert_eq!(reconcilable[0].signature, "SIG1");
}

// Fix C's related dead-code cleanup (PLAN-SOLANA-PR-FIXES.md): from_status
// was marked #[allow(dead_code)] with no real caller — pin the mapping it
// defines now that the engine's broadcast() actually derives its
// transition target from it.
#[test]
fn from_status_maps_every_status_to_its_outbox_state() {
    assert_eq!(
        SolanaOutboxState::from_status(&SolanaTxStatus::Pending),
        SolanaOutboxState::Pending
    );
    assert_eq!(
        SolanaOutboxState::from_status(&SolanaTxStatus::Sent),
        SolanaOutboxState::Sent
    );
    assert_eq!(
        SolanaOutboxState::from_status(&SolanaTxStatus::Cancelled),
        SolanaOutboxState::Failed
    );
    assert_eq!(
        SolanaOutboxState::from_status(&SolanaTxStatus::Expired),
        SolanaOutboxState::Failed
    );
}

#[test]
fn allocated_ids_do_not_depend_on_process_local_restart_state() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("outbox");
    let first = SolanaOutbox::new(&root).unwrap().allocate_id();
    let second = SolanaOutbox::new(&root).unwrap().allocate_id();

    assert!(first.starts_with("sol-"), "unexpected id {first}");
    assert!(second.starts_with("sol-"), "unexpected id {second}");
    assert_ne!(first, second, "reopening the outbox reused an identity");
}

#[test]
fn duplicate_stage_is_rejected_without_overwriting_the_original() {
    let (_dir, outbox) = outbox();
    let original = staged("same-id");
    outbox.write_pending(&original, "original plan").unwrap();

    let mut replacement = original.clone();
    replacement.lamports = 999;
    let error = outbox
        .write_pending(&replacement, "replacement plan")
        .unwrap_err();
    assert!(matches!(error, OutboxError::TargetExists(_)));
    assert_eq!(
        outbox
            .read("alice", "solana-devnet", "same-id")
            .unwrap()
            .staged
            .lamports,
        original.lamports
    );
}

#[test]
fn transition_collision_preserves_both_entries() {
    let (_dir, outbox) = outbox();
    let original = staged("same-id");
    outbox.write_pending(&original, "pending plan").unwrap();
    let pending = outbox.read("alice", "solana-devnet", "same-id").unwrap();
    let target = outbox.root().join("alice/solana-devnet/sent/same-id");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("sentinel"), b"must survive").unwrap();

    let error = outbox
        .transition(&pending, SolanaOutboxState::Sent)
        .unwrap_err();
    assert!(matches!(error, OutboxError::TargetExists(_)));
    assert_eq!(
        std::fs::read(target.join("sentinel")).unwrap(),
        b"must survive"
    );
    assert!(pending.dir.join("intent.json").exists());
}

#[test]
fn recorded_signature_is_private_and_absent_from_public_intent() {
    let (_dir, outbox) = outbox();
    let mut unsigned = staged("private-signature");
    unsigned.signature = None;
    outbox.write_pending(&unsigned, "plan").unwrap();
    let entry = outbox
        .record_signature(
            "alice",
            "solana-devnet",
            "private-signature",
            "replayable-signature",
        )
        .unwrap();
    outbox
        .write_approval(&entry, b"private approval resume state")
        .unwrap();

    let public = std::fs::read_to_string(entry.dir.join("intent.json")).unwrap();
    assert!(!public.contains("replayable-signature"));
    assert_eq!(
        outbox.recorded_signature(&entry).unwrap().as_deref(),
        Some("replayable-signature")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(entry.dir.join(".signature"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(entry.dir.join("approval.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

/// The expiry sweep polls a chain's block height only when one of its pending
/// entries is past its wall-clock expiry estimate: a chain with nothing due,
/// or only entries with no estimate, is skipped, and one due entry among
/// fresh ones is enough.
#[test]
fn only_chains_with_an_entry_past_its_expiry_estimate_are_due() {
    let (_dir, outbox) = outbox();
    assert!(
        outbox
            .chains_with_pending_past_expiry(1000)
            .unwrap()
            .is_empty()
    );

    let mut due = staged("0001-due");
    due.expires_ms = 500;
    outbox.write_pending(&due, "plan").unwrap();
    let mut fresh = staged("0002-fresh");
    fresh.expires_ms = 5_000;
    outbox.write_pending(&fresh, "plan").unwrap();
    let mut mainnet_fresh = staged("0003-mainnet-fresh");
    mainnet_fresh.chain = "solana-mainnet".into();
    mainnet_fresh.expires_ms = 5_000;
    outbox.write_pending(&mainnet_fresh, "plan").unwrap();
    let mut local_unestimated = staged("0004-local-unestimated");
    local_unestimated.chain = "solana-local".into();
    outbox.write_pending(&local_unestimated, "plan").unwrap();

    assert_eq!(
        outbox.chains_with_pending_past_expiry(1000).unwrap(),
        std::collections::HashSet::from(["solana-devnet".to_string()])
    );
    assert_eq!(
        outbox.chains_with_pending_past_expiry(5_000).unwrap(),
        std::collections::HashSet::from([
            "solana-devnet".to_string(),
            "solana-mainnet".to_string()
        ])
    );
}
