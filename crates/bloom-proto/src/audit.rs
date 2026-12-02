//! Hash-chained append-only audit log.
//!
//! Every entry references the prior entry's blake3 digest. Tampering
//! with any line breaks the chain.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_PENDING_MACHINE_EFFECTS: usize = 64;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain broken at line {line}: prev hash mismatch")]
    Broken { line: usize },
    #[error("audit journal is degraded: {0}")]
    Degraded(String),
    #[error("audit signature invalid at line {line}")]
    Signature { line: usize },
    #[error("audit identity mismatch at line {line}")]
    Identity { line: usize },
    #[error("audit sequence invalid at line {line}")]
    Sequence { line: usize },
}

/// One audit record. Always serialized as a single JSON line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Unix epoch milliseconds.
    pub ts_ms: u64,
    /// What happened. e.g. "wallet.create", "tx.stage", "tx.broadcast".
    pub kind: String,
    /// Optional wallet name (when relevant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    /// Optional chain name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Free-form details.
    #[serde(default)]
    pub data: serde_json::Value,
    /// Hex of the blake3 digest of the previous record's full line. Empty
    /// for the first record.
    pub prev: String,
    /// Hex of the blake3 digest of *this* record minus the `digest` field
    /// itself — i.e. the digest binds the (timestamp, kind, … prev) tuple.
    pub digest: String,
}

#[derive(Clone)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditInner>>,
}

struct AuditInner {
    path: PathBuf,
    last_digest: String,
    sequence: u64,
    pending_effects: std::collections::BTreeSet<String>,
    journal_snapshot: Option<JournalSnapshot>,
    identity: Option<AuditIdentity>,
    degraded: Option<String>,
    degradation_latched: bool,
    #[cfg(any(test, feature = "audit-test-seam"))]
    fail_next_write: bool,
    #[cfg(any(test, feature = "audit-test-seam"))]
    fail_after_writes: Option<usize>,
}

fn latch_degradation(inner: &mut AuditInner, reason: String, cause_code: &'static str) {
    inner.degradation_latched = true;
    if inner.degraded.is_none() {
        inner.degraded = Some(reason);
        tracing::error!(
            event = "machine.mutations_disabled",
            cause_code,
            mutations_disabled_latched = true
        );
    }
}

#[cfg(test)]
thread_local! {
    /// Runs once after open's last verification read (the rotation-history
    /// check) and before the snapshot that closes it, so a test can write to
    /// the journal at the latest point inside the verified window.
    static AFTER_OPEN_VERIFICATION_FOR_TEST: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
    /// Runs once inside an append, right before the journal is opened for
    /// writing, so a test can move the file's metadata between the precheck
    /// and the lock-time check.
    static BEFORE_APPEND_OPEN_FOR_TEST: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
    /// Runs once inside an append, after the write is synced and its snapshot
    /// taken, before the path is read back for the commit check.
    static AFTER_APPEND_SYNC_FOR_TEST: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
    /// Runs once inside `metadata_only_drift`, after the snapshots show a
    /// change-time-only move and before the journal is opened to re-verify
    /// it, so a test can put a different file at the path for that read.
    static BEFORE_DRIFT_REVERIFICATION_FOR_TEST: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
    /// Runs once inside `metadata_only_drift`, after the whole journal has
    /// re-verified and before its metadata is checked again: the last point
    /// at which an edit can land behind an acceptance.
    static AFTER_DRIFT_REVERIFICATION_FOR_TEST: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
}

/// Cheap identity and mutation evidence for the journal verified at startup.
/// This detects replacement, truncation, growth, and ordinary in-place edits
/// without re-authenticating every historical signature before each append.
///
/// Both timestamps are kept. A content write moves mtime; mtime can also be
/// reset by a writer, which ctime cannot, so ctime is what makes an in-place
/// edit evident. ctime alone over-reports, though: extended attributes move it
/// without touching a byte (macOS stamps a `com.apple.provenance` xattr on
/// files a newly built binary touches). A mismatch confined to ctime is
/// therefore not taken at face value either way; `metadata_only_drift` settles
/// it by re-verifying the journal. Mode, owner and link count are kept so that
/// a chmod, a chown or a new hard link, which also move only ctime, are not
/// mistaken for that drift: each changes who can reach the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
struct JournalSnapshot {
    len: u64,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(unix)]
    links: u64,
    #[cfg(unix)]
    modified_secs: i64,
    #[cfg(unix)]
    modified_nanos: i64,
    #[cfg(unix)]
    change_time_secs: i64,
    #[cfg(unix)]
    change_time_nanos: i64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
}

/// The Machine service identity used to sign its local audit journal. This is
/// the already-pinned application identity, never a wallet or custody key.
#[derive(Clone)]
pub struct AuditIdentity {
    service_id: String,
    key_id: String,
    signing_key: Arc<SigningKey>,
}

/// Packaging-pinned historical application key and the exact archived segment
/// it is allowed to authenticate during audit-key rotation verification.
#[derive(Clone)]
pub struct AuditTrustedPredecessor {
    service_id: String,
    key_id: String,
    public_key: [u8; 32],
    archive_path: PathBuf,
}

impl AuditTrustedPredecessor {
    pub fn new(
        service_id: impl Into<String>,
        key_id: impl Into<String>,
        public_key: [u8; 32],
        archive_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            service_id: service_id.into(),
            key_id: key_id.into(),
            public_key,
            archive_path: archive_path.into(),
        }
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    pub fn archive_path(&self) -> &Path {
        &self.archive_path
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedHistoryDocument {
    schema: String,
    predecessors: Vec<TrustedHistoryEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedHistoryEntry {
    service_id: String,
    key_id: String,
    public_key_hex: String,
    archive_path: PathBuf,
}

#[derive(Clone)]
struct AuditVerifierIdentity {
    service_id: String,
    key_id: String,
    public_key: [u8; 32],
}

impl AuditIdentity {
    fn verifier(&self) -> AuditVerifierIdentity {
        AuditVerifierIdentity {
            service_id: self.service_id.clone(),
            key_id: self.key_id.clone(),
            public_key: self.signing_key.verifying_key().to_bytes(),
        }
    }
}

impl AuditIdentity {
    pub fn new(
        service_id: impl Into<String>,
        key_id: impl Into<String>,
        signing_key: Arc<SigningKey>,
    ) -> Self {
        Self {
            service_id: service_id.into(),
            key_id: key_id.into(),
            signing_key,
        }
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedAuditLine {
    #[serde(flatten)]
    record: AuditRecord,
    sequence: u64,
    service_id: String,
    key_id: String,
    public_key_hex: String,
    signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationMarker {
    schema: String,
    service_id: String,
    old_key_id: String,
    new_key_id: String,
    archive_name: String,
    next_name: String,
    proof_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationProof {
    #[serde(flatten)]
    payload: RotationProofPayload,
    old_signature_hex: String,
    new_signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationProofPayload {
    schema: String,
    service_id: String,
    old_key_id: String,
    old_public_key_hex: String,
    old_sequence: u64,
    final_old_head: String,
    new_key_id: String,
    new_public_key_hex: String,
    new_sequence: u64,
    first_new_head: String,
    archive_name: String,
}

#[derive(Clone)]
struct VerifiedTail {
    sequence: u64,
    pending_effects: std::collections::BTreeSet<String>,
}

impl AuditLog {
    /// Rotate the service audit key while both application identities are
    /// available. The old key signs a final authorization for the new key;
    /// the new key's genesis binds that signed old head. Both journal segments
    /// remain owner-readable and independently verifiable.
    pub fn rotate_identity(
        path: impl AsRef<Path>,
        old_identity: AuditIdentity,
        new_identity: AuditIdentity,
    ) -> Result<PathBuf, AuditError> {
        Self::rotate_identity_with_history(path, old_identity, new_identity, &[])
    }

    pub fn rotate_identity_with_history(
        path: impl AsRef<Path>,
        old_identity: AuditIdentity,
        new_identity: AuditIdentity,
        trusted_history: &[AuditTrustedPredecessor],
    ) -> Result<PathBuf, AuditError> {
        let path = path.as_ref();
        if old_identity.service_id != new_identity.service_id
            || old_identity.key_id == new_identity.key_id
        {
            return Err(AuditError::Degraded(
                "audit rotation requires one service and distinct key IDs".to_owned(),
            ));
        }
        let marker_path = path.with_extension("rotation.json");
        if marker_path.exists() {
            return Self::resume_identity_rotation_with_history(
                path,
                old_identity,
                new_identity,
                trusted_history,
            );
        }
        let old = Self::open_signed_with_history(path, old_identity.clone(), trusted_history)?;
        if let Some(reason) = old.mutation_degradation() {
            return Err(AuditError::Degraded(reason));
        }
        let archive = Self::rotation_archive_path(path, &old_identity.key_id);
        let archive_name = archive
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AuditError::Degraded("audit archive name is not UTF-8".to_owned()))?
            .to_owned();
        let next = path.with_extension("rotation-next.jsonl");
        let proof_path = Self::rotation_proof_path(path, &old_identity.key_id);
        for (kind, candidate) in [
            ("archive", archive.as_path()),
            ("next segment", next.as_path()),
            ("rotation proof", proof_path.as_path()),
            ("rotation marker", marker_path.as_path()),
        ] {
            if candidate.exists() {
                return Err(AuditError::Degraded(format!(
                    "audit rotation {kind} already exists at {}",
                    candidate.display()
                )));
            }
        }
        let next_name = next
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AuditError::Degraded("audit next name is not UTF-8".to_owned()))?
            .to_owned();
        let proof_name = proof_path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AuditError::Degraded("audit proof name is not UTF-8".to_owned()))?
            .to_owned();
        let marker = RotationMarker {
            schema: "bloom.machine-audit-rotation.v1".to_owned(),
            service_id: old_identity.service_id.clone(),
            old_key_id: old_identity.key_id.clone(),
            new_key_id: new_identity.key_id.clone(),
            archive_name: archive_name.clone(),
            next_name,
            proof_name: proof_name.clone(),
        };
        // This durable marker is the point of no return. It precedes the first
        // journal mutation, so any interruption makes both the old and new
        // identity startup paths latch until packaging completes recovery.
        write_new_synced(&marker_path, &serde_json::to_vec(&marker)?)?;
        sync_parent(path)?;
        finish_rotation_from_marker(path, old_identity, new_identity, trusted_history, &marker)
    }

    /// Idempotently continue a durable rotation transaction using both the
    /// old and new application identities. This is the packaging recovery
    /// entry point after a crash at any phase.
    pub fn resume_identity_rotation_with_history(
        path: impl AsRef<Path>,
        old_identity: AuditIdentity,
        new_identity: AuditIdentity,
        trusted_history: &[AuditTrustedPredecessor],
    ) -> Result<PathBuf, AuditError> {
        let path = path.as_ref();
        let marker_path = path.with_extension("rotation.json");
        let marker: RotationMarker = serde_json::from_slice(&std::fs::read(&marker_path)?)?;
        if marker.schema != "bloom.machine-audit-rotation.v1"
            || marker.service_id != old_identity.service_id
            || marker.service_id != new_identity.service_id
            || marker.old_key_id != old_identity.key_id
            || marker.new_key_id != new_identity.key_id
        {
            return Err(AuditError::Degraded(
                "audit rotation marker conflicts with supplied identities".to_owned(),
            ));
        }
        finish_rotation_from_marker(path, old_identity, new_identity, trusted_history, &marker)
    }

    pub fn rotation_archive_path(path: &Path, old_key_id: &str) -> PathBuf {
        let archive_tag = &blake3::hash(old_key_id.as_bytes()).to_hex().to_string()[..16];
        path.with_extension(format!("key-{archive_tag}.jsonl"))
    }

    pub fn rotation_proof_path(path: &Path, old_key_id: &str) -> PathBuf {
        let archive_tag = &blake3::hash(old_key_id.as_bytes()).to_hex().to_string()[..16];
        path.with_extension(format!("key-{archive_tag}.rotation-proof.json"))
    }

    pub fn load_root_trusted_history(
        path: &Path,
    ) -> Result<Vec<AuditTrustedPredecessor>, AuditError> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        require_root_public_metadata(path)?;
        let document: TrustedHistoryDocument = serde_json::from_slice(&std::fs::read(path)?)?;
        if document.schema != "bloom.machine-audit-trust.v1" {
            return Err(AuditError::Degraded(
                "Machine audit history has an unsupported schema".to_owned(),
            ));
        }
        document
            .predecessors
            .into_iter()
            .map(|entry| {
                if entry.service_id != "bloom-machine" || !entry.archive_path.is_absolute() {
                    return Err(AuditError::Degraded(
                        "Machine audit predecessor has invalid service or relative archive path"
                            .to_owned(),
                    ));
                }
                let public_key: [u8; 32] = hex::decode(entry.public_key_hex)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| {
                        AuditError::Degraded(
                            "Machine audit predecessor public key is invalid".to_owned(),
                        )
                    })?;
                Ok(AuditTrustedPredecessor::new(
                    entry.service_id,
                    entry.key_id,
                    public_key,
                    entry.archive_path,
                ))
            })
            .collect()
    }

    /// Installer-only writer for the root-owned trust history. The history is
    /// public metadata, but must not be writable by the Machine principal.
    pub fn write_root_trusted_history(
        path: &Path,
        predecessors: &[AuditTrustedPredecessor],
    ) -> Result<(), AuditError> {
        if path.exists() {
            require_root_public_metadata(path)?;
        }
        let parent = path.parent().ok_or_else(|| {
            AuditError::Degraded("Machine audit history path has no parent".to_owned())
        })?;
        std::fs::create_dir_all(parent)?;
        let document = TrustedHistoryDocument {
            schema: "bloom.machine-audit-trust.v1".to_owned(),
            predecessors: predecessors
                .iter()
                .map(|entry| TrustedHistoryEntry {
                    service_id: entry.service_id.clone(),
                    key_id: entry.key_id.clone(),
                    public_key_hex: hex::encode(entry.public_key),
                    archive_path: entry.archive_path.clone(),
                })
                .collect(),
        };
        let temporary = path.with_extension("json.tmp");
        if temporary.exists() {
            return Err(AuditError::Degraded(format!(
                "stale Machine audit history temporary exists at {}",
                temporary.display()
            )));
        }
        write_new_synced(&temporary, &serde_json::to_vec_pretty(&document)?)?;
        require_root_public_metadata(&temporary)?;
        std::fs::rename(&temporary, path)?;
        sync_parent(path)
    }

    /// Open a service-signed production journal. Integrity failures are
    /// latched rather than preventing startup, so read/status surfaces remain
    /// available while every subsequent mutation fails closed.
    pub fn open_signed(
        path: impl Into<PathBuf>,
        identity: AuditIdentity,
    ) -> Result<Self, AuditError> {
        Self::open_signed_with_history(path, identity, &[])
    }

    pub fn open_signed_with_history(
        path: impl Into<PathBuf>,
        identity: AuditIdentity,
        trusted_history: &[AuditTrustedPredecessor],
    ) -> Result<Self, AuditError> {
        Self::open_inner(path.into(), Some(identity), trusted_history, true)
    }

    /// Explicit unsigned compatibility seam for unit tests and retired
    /// components. Production Machine construction must use `open_signed`.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        Self::open_inner(path.into(), None, &[], true)
    }

    fn open_inner(
        path: PathBuf,
        identity: Option<AuditIdentity>,
        trusted_history: &[AuditTrustedPredecessor],
        recover_rotation_marker: bool,
    ) -> Result<Self, AuditError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if identity.is_none() && path.exists() && first_nonempty_line_is_signed(&path)? {
            return Err(AuditError::Degraded(
                "refusing to reopen a signed audit journal without its application identity"
                    .to_owned(),
            ));
        }
        let rotation_recovery_error = recover_rotation_marker
            .then(|| {
                identity.as_ref().and_then(|current| {
                    recover_rotation(&path, &current.verifier(), trusted_history).err()
                })
            })
            .flatten()
            .map(|error| error.to_string());
        let (legacy_binding, legacy_error) = if identity.is_some() {
            match prepare_legacy_migration(&path) {
                Ok(binding) => (binding, None),
                Err(error) => (None, Some(error.to_string())),
            }
        } else {
            (None, None)
        };
        let verifier = identity.as_ref().map(AuditIdentity::verifier);
        // Bind the verification pass to the file it read: a write during the
        // pass would otherwise leave unverified bytes behind a snapshot that
        // every later append trusts.
        let snapshot_before = journal_snapshot(&path)?;
        let inspected = inspect(&path, verifier.as_ref());
        // The rotation-history check below re-verifies the current segment
        // only when this full pass succeeded over an unchanged file.
        let current_verified = inspected.is_ok() && journal_snapshot(&path)? == snapshot_before;
        let (last_digest, sequence, pending_effects, degraded, inspected_latched) = if path.exists()
        {
            match inspected {
                Ok((digest, tail)) => {
                    let degraded = pending_effect_degradation(&tail.pending_effects);
                    (digest, tail.sequence, tail.pending_effects, degraded, false)
                }
                Err(error) if identity.is_some() => (
                    String::new(),
                    0,
                    std::collections::BTreeSet::new(),
                    Some(error.to_string()),
                    true,
                ),
                Err(error) => return Err(error),
            }
        } else {
            (
                String::new(),
                0,
                std::collections::BTreeSet::new(),
                None,
                false,
            )
        };
        let history_error = identity
            .as_ref()
            .and_then(|current| {
                verify_rotation_history(
                    &path,
                    &current.verifier(),
                    trusted_history,
                    current_verified,
                )
                .err()
            })
            .map(|error| error.to_string());
        #[cfg(test)]
        if let Some(hook) = AFTER_OPEN_VERIFICATION_FOR_TEST.with(|hook| hook.take()) {
            hook(&path);
        }
        // Every read above, the rotation-history check included, happened
        // between these two snapshots; a write anywhere in that window means
        // what was verified is not the file later appends will trust.
        let journal_snapshot = journal_snapshot(&path)?;
        let changed_during_verification = if journal_snapshot == snapshot_before {
            None
        } else if metadata_only_drift(
            snapshot_before.as_ref(),
            journal_snapshot.as_ref(),
            &path,
            verifier.as_ref(),
            &last_digest,
            sequence,
        ) {
            warn_accepted_drift(
                "open_verification",
                &path,
                snapshot_before.as_ref(),
                journal_snapshot.as_ref(),
            );
            None
        } else {
            Some("journal changed while it was being verified".to_owned())
        };
        let degradation_latched = inspected_latched
            || changed_during_verification.is_some()
            || legacy_error.is_some()
            || rotation_recovery_error.is_some()
            || history_error.is_some();
        let log = Self {
            inner: Arc::new(Mutex::new(AuditInner {
                path,
                last_digest,
                sequence,
                pending_effects,
                journal_snapshot,
                identity,
                degraded: changed_during_verification
                    .or(legacy_error)
                    .or(degraded)
                    .or(rotation_recovery_error)
                    .or(history_error),
                degradation_latched,
                #[cfg(any(test, feature = "audit-test-seam"))]
                fail_next_write: false,
                #[cfg(any(test, feature = "audit-test-seam"))]
                fail_after_writes: None,
            })),
        };
        if log.mutation_degradation().is_some() {
            tracing::error!(
                event = "machine.mutations_disabled",
                cause_code = "audit_startup_verification",
                mutations_disabled_latched = true
            );
        }
        if let Some(binding) = legacy_binding {
            log.append(AuditRecord {
                ts_ms: 0,
                kind: "machine.audit.legacy_genesis".to_owned(),
                wallet: None,
                chain: None,
                data: serde_json::json!({
                    "legacy_schema": "bloom-unsigned-audit/v0",
                    "legacy_head": binding.head,
                    "legacy_count": binding.count,
                    "legacy_source_blake3": binding.source_blake3,
                    "preserved_as": binding.preserved_name,
                }),
                prev: String::new(),
                digest: String::new(),
            })?;
        }
        Ok(log)
    }

    pub fn append(&self, record: AuditRecord) -> Result<AuditRecord, AuditError> {
        let mut g = self.inner.lock();
        Self::append_locked(&mut g, record, false)
    }

    fn append_locked(
        g: &mut AuditInner,
        mut record: AuditRecord,
        allow_degraded_reconciliation: bool,
    ) -> Result<AuditRecord, AuditError> {
        if !allow_degraded_reconciliation && let Some(reason) = &g.degraded {
            return Err(AuditError::Degraded(reason.clone()));
        }
        // The complete journal was authenticated at open. Keep mutation-time
        // checks constant-time by comparing filesystem identity and mutation
        // evidence with the state captured after the last durable append.
        let observed_snapshot = match journal_snapshot(&g.path) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let reason = error.to_string();
                latch_degradation(g, reason.clone(), "audit_storage");
                return Err(AuditError::Degraded(reason));
            }
        };
        if observed_snapshot != g.journal_snapshot {
            let verifier = g.identity.as_ref().map(AuditIdentity::verifier);
            if metadata_only_drift(
                g.journal_snapshot.as_ref(),
                observed_snapshot.as_ref(),
                &g.path,
                verifier.as_ref(),
                &g.last_digest,
                g.sequence,
            ) {
                warn_accepted_drift(
                    "append_precheck",
                    &g.path,
                    g.journal_snapshot.as_ref(),
                    observed_snapshot.as_ref(),
                );
                // Carry the moved change time forward; the bytes are verified.
                g.journal_snapshot = observed_snapshot;
            } else {
                let reason = "journal changed since its last verified mutation".to_owned();
                latch_degradation(g, reason.clone(), "audit_journal_changed");
                return Err(AuditError::Degraded(reason));
            }
        }
        let mut next_pending_effects = g.pending_effects.clone();
        if !apply_effect_transition(&mut next_pending_effects, &record) {
            let reason = "audit effect transition is invalid".to_owned();
            latch_degradation(g, reason.clone(), "audit_transition_invalid");
            return Err(AuditError::Degraded(reason));
        }
        record.prev = g.last_digest.clone();
        record.ts_ms = now_ms();
        record.digest = String::new();
        let body = serde_json::to_string(&record)?;
        let digest = blake3::hash(body.as_bytes()).to_hex().to_string();
        record.digest = digest.clone();
        let line = if let Some(identity) = &g.identity {
            let public_key_hex = hex::encode(identity.signing_key.verifying_key().to_bytes());
            let sequence = g
                .sequence
                .checked_add(1)
                .ok_or_else(|| AuditError::Degraded("audit sequence exhausted".to_owned()))?;
            let signature = identity.signing_key.sign(&audit_signature_bytes(
                sequence,
                &identity.service_id,
                &identity.key_id,
                &public_key_hex,
                &record,
            )?);
            serde_json::to_string(&SignedAuditLine {
                record: record.clone(),
                sequence,
                service_id: identity.service_id.clone(),
                key_id: identity.key_id.clone(),
                public_key_hex,
                signature_hex: hex::encode(signature.to_bytes()),
            })?
        } else {
            serde_json::to_string(&record)?
        };
        #[cfg(any(test, feature = "audit-test-seam"))]
        if g.fail_next_write {
            g.fail_next_write = false;
            let reason = "injected audit write failure".to_owned();
            latch_degradation(g, reason.clone(), "audit_storage");
            return Err(AuditError::Degraded(reason));
        }
        #[cfg(any(test, feature = "audit-test-seam"))]
        if let Some(remaining) = g.fail_after_writes.as_mut() {
            if *remaining == 0 {
                g.fail_after_writes = None;
                let reason = "injected delayed audit write failure".to_owned();
                latch_degradation(g, reason.clone(), "audit_storage");
                return Err(AuditError::Degraded(reason));
            }
            *remaining -= 1;
        }
        let file_existed = g.journal_snapshot.is_some();
        let verifier = g.identity.as_ref().map(AuditIdentity::verifier);
        let committed_sequence = if g.identity.is_some() {
            g.sequence.saturating_add(1)
        } else {
            g.sequence
        };
        let write_result = (|| -> Result<JournalSnapshot, std::io::Error> {
            let mut options = OpenOptions::new();
            options.append(true).write(true);
            if file_existed {
                options.create(false);
            } else {
                options.create_new(true);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            #[cfg(test)]
            if let Some(hook) = BEFORE_APPEND_OPEN_FOR_TEST.with(|hook| hook.take()) {
                hook(&g.path);
            }
            let mut f = options.open(&g.path)?;
            // Coordinate independent Machine processes as well as clones of
            // this AuditLog. The metadata recheck after acquiring the lock
            // turns a concurrent append into a fail-closed snapshot mismatch.
            fs2::FileExt::lock_exclusive(&f)?;
            let opened_snapshot = snapshot_from_metadata(&f.metadata()?);
            if file_existed && Some(&opened_snapshot) != g.journal_snapshot.as_ref() {
                // The re-verification reads the whole journal, and a writer
                // that does not take this lock can edit it during that read.
                // Such an edit would be in the file but not in
                // `opened_snapshot`, and the snapshot taken after the write
                // below would absorb it as trusted. `metadata_only_drift`
                // reads the file this handle has open (same device and inode)
                // and requires its metadata to be unchanged after the read,
                // so such an edit fails the append closed.
                if !metadata_only_drift(
                    g.journal_snapshot.as_ref(),
                    Some(&opened_snapshot),
                    &g.path,
                    verifier.as_ref(),
                    &g.last_digest,
                    g.sequence,
                ) {
                    return Err(std::io::Error::other(
                        "journal changed while opening it for append",
                    ));
                }
                warn_accepted_drift(
                    "append_open",
                    &g.path,
                    g.journal_snapshot.as_ref(),
                    Some(&opened_snapshot),
                );
            }
            f.write_all(line.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_data()?;
            let written_snapshot = snapshot_from_metadata(&f.metadata()?);
            #[cfg(test)]
            if let Some(hook) = AFTER_APPEND_SYNC_FOR_TEST.with(|hook| hook.take()) {
                hook(&g.path);
            }
            let committed_snapshot = journal_snapshot(&g.path)?;
            if committed_snapshot.as_ref() != Some(&written_snapshot) {
                // No recheck is needed here: an edit landing during this
                // re-verification is not in `committed_snapshot`, which is
                // what the next append compares against, so it latches then.
                if !metadata_only_drift(
                    Some(&written_snapshot),
                    committed_snapshot.as_ref(),
                    &g.path,
                    verifier.as_ref(),
                    &digest,
                    committed_sequence,
                ) {
                    return Err(std::io::Error::other(
                        "journal changed while committing an append",
                    ));
                }
                warn_accepted_drift(
                    "append_commit",
                    &g.path,
                    Some(&written_snapshot),
                    committed_snapshot.as_ref(),
                );
            }
            Ok(committed_snapshot.unwrap_or(written_snapshot))
        })();
        let written_snapshot = match write_result {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let reason = error.to_string();
                latch_degradation(g, reason, "audit_storage");
                return Err(AuditError::Io(error));
            }
        };
        if !file_existed && let Err(error) = sync_parent(&g.path) {
            let reason = error.to_string();
            latch_degradation(g, reason, "audit_storage");
            return Err(error);
        }
        g.last_digest = digest;
        g.pending_effects = next_pending_effects;
        g.journal_snapshot = Some(written_snapshot);
        // The same next-sequence rule the commit check verified against.
        g.sequence = committed_sequence;
        Ok(record)
    }

    pub fn mutation_degradation(&self) -> Option<String> {
        self.inner.lock().degraded.clone()
    }

    /// Latch all future mutations while preserving authenticated read/status
    /// access. Used when packaging-owned trust metadata is malformed or
    /// unavailable; the evidence itself is never rewritten by Machine.
    pub fn latch_mutations(&self, reason: impl Into<String>) {
        let mut g = self.inner.lock();
        let reason = reason.into();
        latch_degradation(&mut g, reason, "authority_edge_checkpoint");
    }

    pub fn sequence(&self) -> u64 {
        self.inner.lock().sequence
    }

    /// Return the exact unresolved external-effect correlation, if any. This
    /// is a read/status operation and remains available while mutations are
    /// latched.
    pub fn pending_effect_correlation(&self) -> Result<Option<String>, AuditError> {
        Ok(self.pending_effect_correlations()?.into_iter().next())
    }

    pub fn pending_effect_correlations(&self) -> Result<Vec<String>, AuditError> {
        let g = self.inner.lock();
        // The journal was verified in full at open and every append since
        // kept this set exact. While the file is still the one this process
        // last verified or wrote, the set needs no rescan; any outside change,
        // or a latched failure to report, takes the full pass below.
        if !g.degradation_latched && journal_snapshot(&g.path)? == g.journal_snapshot {
            return Ok(g.pending_effects.iter().cloned().collect());
        }
        let verifier = g.identity.as_ref().map(AuditIdentity::verifier);
        let (_, tail) = inspect(&g.path, verifier.as_ref())?;
        Ok(tail.pending_effects.into_iter().collect())
    }

    /// Explicit operator recovery for an effect whose intent was durable but
    /// whose result was not. This only closes the journal record; it never
    /// invokes or redispatches the underlying handler.
    pub fn reconcile_pending_effect(
        &self,
        correlation_id: &str,
        outcome: &str,
        confirmation: &str,
    ) -> Result<AuditRecord, AuditError> {
        if !matches!(outcome, "committed" | "aborted") {
            return Err(AuditError::Degraded(
                "reconciliation outcome must be committed or aborted".to_owned(),
            ));
        }
        let expected_confirmation = format!(
            "RECONCILE MACHINE AUDIT {correlation_id} AS {}",
            outcome.to_ascii_uppercase()
        );
        if confirmation != expected_confirmation {
            return Err(AuditError::Degraded(format!(
                "confirmation must exactly equal {expected_confirmation:?}"
            )));
        }
        let mut g = self.inner.lock();
        if g.identity.is_none() {
            return Err(AuditError::Degraded(
                "unsigned test journals cannot use production reconciliation".to_owned(),
            ));
        }
        let verifier = g.identity.as_ref().map(AuditIdentity::verifier);
        let (digest, tail) = inspect(&g.path, verifier.as_ref())?;
        if !tail.pending_effects.contains(correlation_id) {
            return Err(AuditError::Degraded(
                "requested correlation is not the journal's unresolved effect".to_owned(),
            ));
        }
        let pending_degradation = pending_effect_degradation(&tail.pending_effects);
        if g.degradation_latched || g.degraded != pending_degradation {
            return Err(AuditError::Degraded(g.degraded.clone().unwrap_or_else(|| {
                "audit reconciliation refused because the active degradation is not solely an unresolved effect"
                    .to_owned()
            })));
        }
        g.last_digest = digest;
        g.sequence = tail.sequence;
        g.pending_effects = tail.pending_effects;
        g.journal_snapshot = journal_snapshot(&g.path)?;
        let result = Self::append_locked(
            &mut g,
            AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.result".to_owned(),
                wallet: None,
                chain: None,
                data: serde_json::json!({
                    "operation": "operator.reconcile",
                    "correlation_id": correlation_id,
                    "outcome": outcome,
                    "result": {
                        "source": "explicit_local_operator_reconciliation",
                        "redispatched": false,
                    },
                }),
                prev: String::new(),
                digest: String::new(),
            },
            true,
        )?;
        let verifier = g.identity.as_ref().map(AuditIdentity::verifier);
        let (_, tail) = inspect(&g.path, verifier.as_ref())?;
        g.pending_effects = tail.pending_effects.clone();
        g.journal_snapshot = journal_snapshot(&g.path)?;
        g.degraded = pending_effect_degradation(&tail.pending_effects);
        Ok(result)
    }

    #[cfg(any(test, feature = "audit-test-seam"))]
    pub fn fail_next_write_for_test(&self) {
        self.inner.lock().fail_next_write = true;
    }

    #[cfg(any(test, feature = "audit-test-seam"))]
    pub fn fail_after_writes_for_test(&self, successful_writes: usize) {
        self.inner.lock().fail_after_writes = Some(successful_writes);
    }

    /// Hex of the most recently appended record's digest (empty if log is empty).
    pub fn head_hash(&self) -> String {
        self.inner.lock().last_digest.clone()
    }

    /// On-disk path of the audit log file.
    pub fn path(&self) -> PathBuf {
        self.inner.lock().path.clone()
    }

    /// Total number of entries currently persisted on disk. Lines that
    /// fail to parse are skipped (consistent with `verify`'s tolerance of
    /// blank lines). Returns 0 if the file does not exist.
    pub fn count(&self) -> Result<usize, AuditError> {
        let g = self.inner.lock();
        if !g.path.exists() {
            return Ok(0);
        }
        let f = std::fs::File::open(&g.path)?;
        let mut n = 0usize;
        for line in BufReader::new(f).lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            n += 1;
        }
        Ok(n)
    }

    /// Read up to the last `n` records from the log, oldest-first. Empty
    /// vec if the log is missing.
    pub fn tail(&self, n: usize) -> Result<Vec<AuditRecord>, AuditError> {
        let g = self.inner.lock();
        if !g.path.exists() || n == 0 {
            return Ok(Vec::new());
        }
        let f = std::fs::File::open(&g.path)?;
        let mut buf: std::collections::VecDeque<AuditRecord> =
            std::collections::VecDeque::with_capacity(n);
        for (line_no, line) in BufReader::new(f).lines().enumerate() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            let rec: AuditRecord = match decode_record(&line) {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!(line = line_no + 1, error = %e, "audit.tail.skip_unparsable");
                    continue;
                }
            };
            if buf.len() == n {
                buf.pop_front();
            }
            buf.push_back(rec);
        }
        Ok(buf.into_iter().collect())
    }

    /// Walk the log and return Ok(()) iff the hash chain is intact.
    pub fn verify(path: &Path) -> Result<(), AuditError> {
        inspect(path, None)?;
        Ok(())
    }

    pub fn verify_signed(path: &Path, identity: &AuditIdentity) -> Result<(), AuditError> {
        let verifier = identity.verifier();
        inspect(path, Some(&verifier))?;
        Ok(())
    }
}

struct LegacyBinding {
    head: String,
    count: usize,
    source_blake3: String,
    preserved_name: String,
}

/// Move a fully verified unsigned predecessor aside and return the values to
/// bind into the first signed record. Malformed legacy input is never renamed
/// or trusted. The fixed preservation name also makes a crash between rename
/// and signed-genesis creation safely resumable.
fn prepare_legacy_migration(path: &Path) -> Result<Option<LegacyBinding>, AuditError> {
    let preserved = path.with_extension("legacy-unsigned-v0.jsonl");
    let source = if path.exists() && !first_nonempty_line_is_signed(path)? {
        if preserved.exists() {
            return Err(AuditError::Degraded(format!(
                "both unsigned journal {} and preserved predecessor {} exist",
                path.display(),
                preserved.display()
            )));
        }
        // Full legacy verification is mandatory before moving evidence.
        inspect(path, None)?;
        std::fs::rename(path, &preserved)?;
        sync_parent(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&preserved, std::fs::Permissions::from_mode(0o600))?;
        }
        preserved.as_path()
    } else if !path.exists() && preserved.exists() {
        // Resume an interrupted migration. Re-verify rather than trusting the
        // mere presence of the preservation file.
        inspect(&preserved, None)?;
        preserved.as_path()
    } else {
        return Ok(None);
    };
    let bytes = std::fs::read(source)?;
    let (head, tail) = inspect(source, None)?;
    let count = std::str::from_utf8(&bytes)
        .map_err(|_| AuditError::Degraded("legacy audit is not UTF-8".to_owned()))?
        .lines()
        .filter(|line| !line.is_empty())
        .count();
    if tail.sequence != 0 || !tail.pending_effects.is_empty() {
        return Err(AuditError::Degraded(
            "legacy predecessor is not an unsigned v0 journal".to_owned(),
        ));
    }
    Ok(Some(LegacyBinding {
        head,
        count,
        source_blake3: blake3::hash(&bytes).to_hex().to_string(),
        preserved_name: preserved
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("audit.legacy-unsigned-v0.jsonl")
            .to_owned(),
    }))
}

fn first_nonempty_line_is_signed(path: &Path) -> Result<bool, AuditError> {
    let file = std::fs::File::open(path)?;
    for line in BufReader::new(file).lines() {
        let line = line?;
        if !line.is_empty() {
            let value: serde_json::Value = serde_json::from_str(&line)?;
            return Ok(value.get("sequence").is_some());
        }
    }
    Ok(false)
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<(), AuditError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn require_root_public_metadata(path: &Path) -> Result<(), AuditError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(AuditError::Degraded(format!(
            "Machine audit trust file {} is not a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            return Err(AuditError::Degraded(format!(
                "Machine audit trust file {} must be root-owned and not group/world writable",
                path.display()
            )));
        }
    }
    Ok(())
}

fn sync_parent(path: &Path) -> Result<(), AuditError> {
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn finish_rotation_from_marker(
    path: &Path,
    old_identity: AuditIdentity,
    new_identity: AuditIdentity,
    trusted_history: &[AuditTrustedPredecessor],
    marker: &RotationMarker,
) -> Result<PathBuf, AuditError> {
    let parent = path
        .parent()
        .ok_or_else(|| AuditError::Degraded("audit path has no parent".to_owned()))?;
    let archive = parent.join(&marker.archive_name);
    let next = parent.join(&marker.next_name);
    let proof_path = parent.join(&marker.proof_name);
    if archive.parent() != Some(parent)
        || next.parent() != Some(parent)
        || proof_path.parent() != Some(parent)
        || marker.archive_name.contains('/')
        || marker.next_name.contains('/')
        || marker.proof_name.contains('/')
    {
        return Err(AuditError::Degraded(
            "audit rotation marker contains a non-local segment path".to_owned(),
        ));
    }
    let trusted = AuditTrustedPredecessor::new(
        old_identity.service_id.clone(),
        old_identity.key_id.clone(),
        old_identity.signing_key.verifying_key().to_bytes(),
        archive.clone(),
    );
    let mut complete_history = trusted_history.to_vec();
    if !complete_history.iter().any(|entry| {
        entry.service_id == trusted.service_id
            && entry.key_id == trusted.key_id
            && entry.archive_path == trusted.archive_path
    }) {
        complete_history.push(trusted);
    }

    // Once the predecessor has been renamed, verifier-only forward recovery
    // is sufficient and remains idempotent.
    if archive.exists() || !path.exists() {
        recover_rotation(path, &new_identity.verifier(), &complete_history)?;
        return Ok(archive);
    }

    let old = AuditLog::open_inner(
        path.to_owned(),
        Some(old_identity.clone()),
        trusted_history,
        false,
    )?;
    if let Some(reason) = old.mutation_degradation() {
        return Err(AuditError::Degraded(reason));
    }
    let old_lines = read_signed_lines(path)?;
    let final_record = match old_lines.last() {
        Some(line) if line.record.kind == "machine.audit.key_rotation.final" => {
            if line.record.data["next_key_id"].as_str() != Some(new_identity.key_id.as_str())
                || line.record.data["next_public_key_hex"].as_str()
                    != Some(new_identity.public_key_hex().as_str())
                || line.record.data["predecessor_archive"].as_str()
                    != Some(marker.archive_name.as_str())
            {
                return Err(AuditError::Degraded(
                    "durable audit rotation final conflicts with marker".to_owned(),
                ));
            }
            line.record.clone()
        }
        _ => old.append(AuditRecord {
            ts_ms: 0,
            kind: "machine.audit.key_rotation.final".to_owned(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "next_key_id": new_identity.key_id,
                "next_public_key_hex": new_identity.public_key_hex(),
                "predecessor_archive": marker.archive_name,
            }),
            prev: String::new(),
            digest: String::new(),
        })?,
    };
    let old_sequence = old.sequence();
    let authorization_message = serde_json::json!({
        "domain": "bloom-audit-key-rotation/v1",
        "service_id": old_identity.service_id,
        "old_key_id": old_identity.key_id,
        "old_sequence": old_sequence,
        "old_head": final_record.digest,
        "new_key_id": new_identity.key_id,
        "new_public_key_hex": new_identity.public_key_hex(),
        "predecessor_archive": marker.archive_name,
    });
    let authorization_bytes = serde_json::to_vec(&authorization_message)?;
    let old_authorization_hex = hex::encode(
        old_identity
            .signing_key
            .sign(&authorization_bytes)
            .to_bytes(),
    );

    let genesis_record = if next.exists() {
        let (_, tail) = inspect(&next, Some(&new_identity.verifier()))?;
        let lines = read_signed_lines(&next)?;
        let first = lines.first().ok_or_else(|| {
            AuditError::Degraded("audit rotation next segment is empty".to_owned())
        })?;
        if lines.len() != 1
            || first.record.kind != "machine.audit.key_rotation.genesis"
            || first.record.data["authorization"] != authorization_message
            || tail.sequence != old_sequence.checked_add(1).unwrap_or(0)
        {
            return Err(AuditError::Degraded(
                "audit rotation next segment conflicts with durable marker".to_owned(),
            ));
        }
        first.record.clone()
    } else {
        if proof_path.exists() {
            return Err(AuditError::Degraded(
                "audit rotation proof exists without its next segment".to_owned(),
            ));
        }
        let new_log = AuditLog::open_inner(next.clone(), Some(new_identity.clone()), &[], false)?;
        new_log.inner.lock().sequence = old_sequence;
        new_log.append(AuditRecord {
            ts_ms: 0,
            kind: "machine.audit.key_rotation.genesis".to_owned(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "authorization": authorization_message,
                "old_public_key_hex": old_identity.public_key_hex(),
                "old_authorization_hex": old_authorization_hex,
                "predecessor_archive": marker.archive_name,
                "rotation_proof": marker.proof_name,
            }),
            prev: String::new(),
            digest: String::new(),
        })?
    };
    let new_sequence = old_sequence
        .checked_add(1)
        .ok_or_else(|| AuditError::Degraded("audit sequence exhausted".to_owned()))?;
    let proof_payload = RotationProofPayload {
        schema: "bloom.machine-audit-rotation-proof.v1".to_owned(),
        service_id: old_identity.service_id.clone(),
        old_key_id: old_identity.key_id.clone(),
        old_public_key_hex: old_identity.public_key_hex(),
        old_sequence,
        final_old_head: final_record.digest,
        new_key_id: new_identity.key_id.clone(),
        new_public_key_hex: new_identity.public_key_hex(),
        new_sequence,
        first_new_head: genesis_record.digest,
        archive_name: marker.archive_name.clone(),
    };
    if proof_path.exists() {
        let existing: RotationProof = serde_json::from_slice(&std::fs::read(&proof_path)?)?;
        if serde_json::to_value(&existing.payload)? != serde_json::to_value(&proof_payload)? {
            return Err(AuditError::Degraded(
                "audit rotation proof conflicts with resumed transaction".to_owned(),
            ));
        }
    } else {
        let proof_bytes = serde_json::to_vec(&proof_payload)?;
        let proof = RotationProof {
            old_signature_hex: hex::encode(old_identity.signing_key.sign(&proof_bytes).to_bytes()),
            new_signature_hex: hex::encode(new_identity.signing_key.sign(&proof_bytes).to_bytes()),
            payload: proof_payload,
        };
        write_new_synced(&proof_path, &serde_json::to_vec(&proof)?)?;
    }
    std::fs::rename(path, &archive)?;
    sync_parent(path)?;
    std::fs::rename(&next, path)?;
    sync_parent(path)?;
    verify_rotation_history(path, &new_identity.verifier(), &complete_history, false)?;
    std::fs::remove_file(path.with_extension("rotation.json"))?;
    sync_parent(path)?;
    Ok(archive)
}

fn recover_rotation(
    path: &Path,
    current: &AuditVerifierIdentity,
    trusted_history: &[AuditTrustedPredecessor],
) -> Result<(), AuditError> {
    let marker_path = path.with_extension("rotation.json");
    if !marker_path.exists() {
        return Ok(());
    }
    let marker: RotationMarker = serde_json::from_slice(&std::fs::read(&marker_path)?)?;
    if marker.schema != "bloom.machine-audit-rotation.v1"
        || marker.service_id != current.service_id
        || marker.new_key_id != current.key_id
    {
        return Err(AuditError::Degraded(
            "audit rotation marker conflicts with the pinned current identity".to_owned(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AuditError::Degraded("audit path has no parent".to_owned()))?;
    let archive = parent.join(&marker.archive_name);
    let next = parent.join(&marker.next_name);
    let proof = parent.join(&marker.proof_name);
    if archive.parent() != Some(parent)
        || next.parent() != Some(parent)
        || proof.parent() != Some(parent)
        || marker.archive_name.contains('/')
        || marker.next_name.contains('/')
        || marker.proof_name.contains('/')
    {
        return Err(AuditError::Degraded(
            "audit rotation marker contains a non-local segment path".to_owned(),
        ));
    }
    let predecessor = trusted_history
        .iter()
        .find(|entry| {
            entry.service_id == marker.service_id
                && entry.key_id == marker.old_key_id
                && entry.archive_path == archive
        })
        .ok_or_else(|| {
            AuditError::Degraded(
                "audit rotation recovery lacks the packaging-pinned predecessor".to_owned(),
            )
        })?;
    let old_verifier = AuditVerifierIdentity {
        service_id: predecessor.service_id.clone(),
        key_id: predecessor.key_id.clone(),
        public_key: predecessor.public_key,
    };
    match (path.exists(), archive.exists(), next.exists()) {
        (true, false, true) => {
            inspect(path, Some(&old_verifier))?;
            inspect(&next, Some(current))?;
            std::fs::rename(path, &archive)?;
            sync_parent(path)?;
            std::fs::rename(&next, path)?;
            sync_parent(path)?;
        }
        (false, true, true) => {
            inspect(&archive, Some(&old_verifier))?;
            inspect(&next, Some(current))?;
            std::fs::rename(&next, path)?;
            sync_parent(path)?;
        }
        (true, true, false) => {
            inspect(&archive, Some(&old_verifier))?;
            inspect(path, Some(current))?;
        }
        state => {
            return Err(AuditError::Degraded(format!(
                "conflicting audit rotation files (current, archive, next) = {state:?}"
            )));
        }
    }
    verify_rotation_history(path, current, trusted_history, false)?;
    std::fs::remove_file(&marker_path)?;
    sync_parent(path)
}

/// `current_verified` says the caller has just verified the whole current
/// segment with `current`, so that pass is not repeated.
fn verify_rotation_history(
    path: &Path,
    current: &AuditVerifierIdentity,
    trusted_history: &[AuditTrustedPredecessor],
    current_verified: bool,
) -> Result<(), AuditError> {
    let mut consumed = std::collections::BTreeSet::new();
    verify_rotation_segment(
        path,
        current,
        trusted_history,
        &mut consumed,
        current_verified,
    )?;
    if consumed.len() != trusted_history.len() {
        return Err(AuditError::Degraded(
            "packaging supplied extra or conflicting audit predecessor history".to_owned(),
        ));
    }
    Ok(())
}

fn verify_rotation_segment(
    path: &Path,
    current: &AuditVerifierIdentity,
    trusted_history: &[AuditTrustedPredecessor],
    consumed: &mut std::collections::BTreeSet<usize>,
    verified: bool,
) -> Result<(), AuditError> {
    if !verified {
        inspect(path, Some(current))?;
    }
    // Only a segment that begins with a rotation genesis has predecessors;
    // read the rest of it only then.
    let Some(first) = first_signed_line(path)? else {
        if trusted_history.is_empty() {
            return Ok(());
        }
        return Err(AuditError::Degraded(
            "empty current audit segment conflicts with predecessor history".to_owned(),
        ));
    };
    if first.record.kind != "machine.audit.key_rotation.genesis" {
        return Ok(());
    }
    let lines = read_signed_lines(path)?;
    let authorization = &first.record.data["authorization"];
    let old_key_id = authorization["old_key_id"]
        .as_str()
        .ok_or(AuditError::Signature { line: 1 })?;
    let old_head = authorization["old_head"]
        .as_str()
        .ok_or(AuditError::Signature { line: 1 })?;
    let old_sequence = authorization["old_sequence"]
        .as_u64()
        .ok_or(AuditError::Signature { line: 1 })?;
    let archive_name = first.record.data["predecessor_archive"]
        .as_str()
        .ok_or(AuditError::Signature { line: 1 })?;
    let old_public: [u8; 32] = hex::decode(
        first.record.data["old_public_key_hex"]
            .as_str()
            .ok_or(AuditError::Signature { line: 1 })?,
    )
    .ok()
    .and_then(|bytes| bytes.try_into().ok())
    .ok_or(AuditError::Signature { line: 1 })?;
    let matches = trusted_history
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry.service_id == current.service_id
                && entry.key_id == old_key_id
                && entry.public_key == old_public
                && entry
                    .archive_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    == Some(archive_name)
        })
        .collect::<Vec<_>>();
    let [(index, predecessor)] = matches.as_slice() else {
        return Err(AuditError::Degraded(
            "rotated audit genesis has no unique packaging-pinned predecessor".to_owned(),
        ));
    };
    if !consumed.insert(*index) {
        return Err(AuditError::Degraded(
            "audit predecessor history contains a cycle".to_owned(),
        ));
    }
    let old_verifier = AuditVerifierIdentity {
        service_id: predecessor.service_id.clone(),
        key_id: predecessor.key_id.clone(),
        public_key: predecessor.public_key,
    };
    let (archive_head, archive_tail) = inspect(&predecessor.archive_path, Some(&old_verifier))?;
    if archive_head != old_head || archive_tail.sequence != old_sequence {
        return Err(AuditError::Degraded(
            "rotated audit authorization does not bind the archived predecessor tail".to_owned(),
        ));
    }
    let old_lines = read_signed_lines(&predecessor.archive_path)?;
    let final_old = old_lines
        .last()
        .ok_or_else(|| AuditError::Degraded("rotated audit predecessor is empty".to_owned()))?;
    let expected_current_public = hex::encode(current.public_key);
    if final_old.record.kind != "machine.audit.key_rotation.final"
        || final_old.record.data["next_key_id"].as_str() != Some(current.key_id.as_str())
        || final_old.record.data["next_public_key_hex"].as_str()
            != Some(expected_current_public.as_str())
        || final_old.record.data["predecessor_archive"].as_str() != Some(archive_name)
    {
        return Err(AuditError::Degraded(
            "archived audit final record does not authorize the current segment".to_owned(),
        ));
    }
    let proof_name = first.record.data["rotation_proof"]
        .as_str()
        .ok_or(AuditError::Signature { line: 1 })?;
    let parent = path
        .parent()
        .ok_or_else(|| AuditError::Degraded("audit path has no parent".to_owned()))?;
    let proof_path = parent.join(proof_name);
    if proof_path.parent() != Some(parent) || proof_name.contains('/') {
        return Err(AuditError::Degraded(
            "audit rotation proof has a non-local path".to_owned(),
        ));
    }
    verify_rotation_proof(
        &proof_path,
        &old_verifier,
        current,
        &predecessor.archive_path,
        archive_head,
        archive_tail.sequence,
        path,
        &lines,
    )?;
    verify_rotation_segment(
        &predecessor.archive_path,
        &old_verifier,
        trusted_history,
        consumed,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_rotation_proof(
    proof_path: &Path,
    old: &AuditVerifierIdentity,
    new: &AuditVerifierIdentity,
    archive_path: &Path,
    old_head: String,
    old_sequence: u64,
    _new_segment_path: &Path,
    new_lines: &[SignedAuditLine],
) -> Result<(), AuditError> {
    let proof: RotationProof = serde_json::from_slice(&std::fs::read(proof_path)?)?;
    let first_new = new_lines
        .first()
        .ok_or_else(|| AuditError::Degraded("audit rotation new segment is empty".to_owned()))?;
    let archive_name = archive_path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| AuditError::Degraded("audit archive name is not UTF-8".to_owned()))?;
    let payload = &proof.payload;
    if payload.schema != "bloom.machine-audit-rotation-proof.v1"
        || payload.service_id != old.service_id
        || payload.service_id != new.service_id
        || payload.old_key_id != old.key_id
        || payload.old_public_key_hex != hex::encode(old.public_key)
        || payload.old_sequence != old_sequence
        || payload.final_old_head != old_head
        || payload.new_key_id != new.key_id
        || payload.new_public_key_hex != hex::encode(new.public_key)
        || payload.new_sequence != first_new.sequence
        || first_new.sequence != old_sequence.checked_add(1).unwrap_or(0)
        || payload.first_new_head != first_new.record.digest
        || payload.archive_name != archive_name
    {
        return Err(AuditError::Degraded(
            "audit rotation proof does not bind the exact segment boundary".to_owned(),
        ));
    }
    let bytes = serde_json::to_vec(payload)?;
    verify_detached_signature(old, &bytes, &proof.old_signature_hex)?;
    verify_detached_signature(new, &bytes, &proof.new_signature_hex)?;
    Ok(())
}

fn verify_detached_signature(
    identity: &AuditVerifierIdentity,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), AuditError> {
    let signature: [u8; 64] = hex::decode(signature_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AuditError::Signature { line: 0 })?;
    VerifyingKey::from_bytes(&identity.public_key)
        .map_err(|_| AuditError::Signature { line: 0 })?
        .verify(message, &Signature::from_bytes(&signature))
        .map_err(|_| AuditError::Signature { line: 0 })
}

/// The first non-empty line of a signed journal, without reading the rest.
fn first_signed_line(path: &Path) -> Result<Option<SignedAuditLine>, AuditError> {
    if !path.exists() {
        return Ok(None);
    }
    let file = std::fs::File::open(path)?;
    for line in BufReader::new(file).lines() {
        let line = line?;
        if !line.is_empty() {
            return Ok(Some(serde_json::from_str(&line)?));
        }
    }
    Ok(None)
}

fn read_signed_lines(path: &Path) -> Result<Vec<SignedAuditLine>, AuditError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = std::fs::File::open(path)?;
    BufReader::new(file)
        .lines()
        .filter_map(|line| match line {
            Ok(line) if line.is_empty() => None,
            other => Some(other),
        })
        .map(|line| Ok(serde_json::from_str(&line?)?))
        .collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn decode_record(line: &str) -> Result<AuditRecord, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    if value.get("sequence").is_some() {
        serde_json::from_str::<SignedAuditLine>(line).map(|line| line.record)
    } else {
        serde_json::from_str(line)
    }
}

fn audit_signature_bytes(
    sequence: u64,
    service_id: &str,
    key_id: &str,
    public_key_hex: &str,
    record: &AuditRecord,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = b"bloom-service-audit/v1\0".to_vec();
    bytes.extend_from_slice(sequence.to_string().as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(service_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(key_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(public_key_hex.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&serde_json::to_vec(record)?);
    Ok(bytes)
}

fn journal_snapshot(path: &Path) -> Result<Option<JournalSnapshot>, std::io::Error> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some(snapshot_from_metadata(&metadata))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn snapshot_from_metadata(metadata: &std::fs::Metadata) -> JournalSnapshot {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        JournalSnapshot {
            len: metadata.len(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            links: metadata.nlink(),
            modified_secs: metadata.mtime(),
            modified_nanos: metadata.mtime_nsec(),
            change_time_secs: metadata.ctime(),
            change_time_nanos: metadata.ctime_nsec(),
        }
    }
    #[cfg(not(unix))]
    {
        JournalSnapshot {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }
}

/// Whether `observed` differs from `expected` in its change time alone: same
/// length, file, mode, owner, link count and mtime, different ctime. That is
/// the signature of a metadata operation rather than a content write, but
/// mtime is forgeable, so this is evidence to be checked, not a verdict; see
/// `metadata_only_drift`.
fn differs_only_in_change_time(expected: &JournalSnapshot, observed: &JournalSnapshot) -> bool {
    #[cfg(unix)]
    {
        // Every other field must match, including any added to the snapshot
        // later, without having to be listed here.
        let expected_with_observed_change_time = JournalSnapshot {
            change_time_secs: observed.change_time_secs,
            change_time_nanos: observed.change_time_nanos,
            ..expected.clone()
        };
        expected_with_observed_change_time == *observed && expected != observed
    }
    #[cfg(not(unix))]
    {
        let _ = (expected, observed);
        false
    }
}

/// Whether a snapshot mismatch is a metadata-only change the verified journal
/// survives: only its change time moved, and a full re-verification of the
/// file still ends at the record this log last trusted, at the sequence it
/// last trusted. The re-verification is a pass over the whole journal, which
/// is what keeps the ordinary append path cheap: it runs once per metadata
/// event, not once per append. A read or verification failure answers false,
/// so every caller fails closed exactly as it would for a changed file.
///
/// The path names whatever file is there when it is opened, and someone who
/// can write the journal's directory can swap a clean copy in for the read
/// and put an edited file back afterwards. So the journal is opened once and
/// verified through that handle, and only if the handle, and the path itself
/// rather than a link at it, are the file `observed` describes. The handle
/// must still match after the read: a write during it moves ctime even when
/// mtime is put back.
fn metadata_only_drift(
    expected: Option<&JournalSnapshot>,
    observed: Option<&JournalSnapshot>,
    path: &Path,
    identity: Option<&AuditVerifierIdentity>,
    last_digest: &str,
    sequence: u64,
) -> bool {
    let (Some(expected), Some(observed)) = (expected, observed) else {
        return false;
    };
    if !differs_only_in_change_time(expected, observed) {
        return false;
    }
    #[cfg(test)]
    if let Some(hook) = BEFORE_DRIFT_REVERIFICATION_FOR_TEST.with(|hook| hook.take()) {
        hook(path);
    }
    let is_observed = |metadata: std::io::Result<std::fs::Metadata>| {
        metadata.is_ok_and(|metadata| snapshot_from_metadata(&metadata) == *observed)
    };
    let Ok(journal) = std::fs::File::open(path) else {
        return false;
    };
    if !is_observed(journal.metadata()) || !is_observed(std::fs::symlink_metadata(path)) {
        return false;
    }
    let reverified = matches!(
        inspect_file(&journal, identity),
        Ok((digest, tail)) if digest == last_digest && tail.sequence == sequence
    );
    #[cfg(test)]
    if reverified && let Some(hook) = AFTER_DRIFT_REVERIFICATION_FOR_TEST.with(|hook| hook.take()) {
        hook(path);
    }
    reverified && is_observed(journal.metadata())
}

/// An accepted drift is still a change to the journal's inode that Machine
/// did not make, such as an xattr, or a chmod that was put back. The bytes
/// re-verified, so the log goes on, but an operator reading the Machine log
/// must be able to see that it happened and where.
fn warn_accepted_drift(
    site: &str,
    path: &Path,
    expected: Option<&JournalSnapshot>,
    observed: Option<&JournalSnapshot>,
) {
    tracing::warn!(
        site,
        path = %path.display(),
        expected = ?expected,
        observed = ?observed,
        "audit.journal.metadata_drift_accepted"
    );
}

fn inspect(
    path: &Path,
    expected_identity: Option<&AuditVerifierIdentity>,
) -> Result<(String, VerifiedTail), AuditError> {
    if !path.exists() {
        return Ok((
            String::new(),
            VerifiedTail {
                sequence: 0,
                pending_effects: std::collections::BTreeSet::new(),
            },
        ));
    }
    inspect_file(&std::fs::File::open(path)?, expected_identity)
}

/// Verifies the journal behind an open handle, from its first byte. A caller
/// holding the handle can bind what was verified to that handle's metadata,
/// which a second open of the path cannot.
fn inspect_file(
    journal: &std::fs::File,
    expected_identity: Option<&AuditVerifierIdentity>,
) -> Result<(String, VerifiedTail), AuditError> {
    let mut f = journal;
    let len = f.metadata()?.len();
    if len != 0 {
        f.seek(SeekFrom::End(-1))?;
        let mut final_byte = [0_u8; 1];
        f.read_exact(&mut final_byte)?;
        if final_byte[0] != b'\n' {
            return Err(AuditError::Degraded(
                "audit journal is not newline-terminated".to_owned(),
            ));
        }
    }
    f.seek(SeekFrom::Start(0))?;
    let mut prev = String::new();
    let mut sequence = 0_u64;
    let mut pending_effects = std::collections::BTreeSet::new();
    let mut inferred_identity: Option<(String, String, [u8; 32])> = None;
    // Every line of a segment carries the same key; decode it once.
    let mut decoded_key: Option<([u8; 32], VerifyingKey)> = None;
    for (i, raw) in BufReader::new(f).lines().enumerate() {
        let raw = raw?;
        if raw.is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&raw)?;
        let signed = value.get("sequence").is_some();
        if expected_identity.is_some() && !signed {
            return Err(AuditError::Signature { line: i + 1 });
        }
        let mut record = if signed {
            let line: SignedAuditLine = serde_json::from_str(&raw)?;
            let expected_sequence =
                if sequence == 0 && line.record.kind == "machine.audit.key_rotation.genesis" {
                    line.record.data["authorization"]["old_sequence"]
                        .as_u64()
                        .and_then(|value| value.checked_add(1))
                        .ok_or(AuditError::Sequence { line: i + 1 })?
                } else {
                    sequence
                        .checked_add(1)
                        .ok_or(AuditError::Sequence { line: i + 1 })?
                };
            if line.sequence != expected_sequence {
                return Err(AuditError::Sequence { line: i + 1 });
            }
            let key_bytes: [u8; 32] = hex::decode(&line.public_key_hex)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(AuditError::Signature { line: i + 1 })?;
            if let Some(identity) = expected_identity
                && (line.service_id != identity.service_id
                    || line.key_id != identity.key_id
                    || key_bytes != identity.public_key)
            {
                return Err(AuditError::Identity { line: i + 1 });
            }
            match &inferred_identity {
                Some((service, key, public))
                    if service != &line.service_id
                        || key != &line.key_id
                        || public != &key_bytes =>
                {
                    return Err(AuditError::Identity { line: i + 1 });
                }
                None => {
                    inferred_identity =
                        Some((line.service_id.clone(), line.key_id.clone(), key_bytes));
                }
                _ => {}
            }
            let signature_bytes: [u8; 64] = hex::decode(&line.signature_hex)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(AuditError::Signature { line: i + 1 })?;
            let public = match &decoded_key {
                Some((bytes, key)) if *bytes == key_bytes => *key,
                _ => {
                    let key = VerifyingKey::from_bytes(&key_bytes)
                        .map_err(|_| AuditError::Signature { line: i + 1 })?;
                    decoded_key = Some((key_bytes, key));
                    key
                }
            };
            public
                .verify(
                    &audit_signature_bytes(
                        line.sequence,
                        &line.service_id,
                        &line.key_id,
                        &line.public_key_hex,
                        &line.record,
                    )?,
                    &Signature::from_bytes(&signature_bytes),
                )
                .map_err(|_| AuditError::Signature { line: i + 1 })?;
            if line.record.kind == "machine.audit.key_rotation.genesis" {
                verify_rotation_genesis(&line, i + 1)?;
            }
            sequence = line.sequence;
            line.record
        } else {
            serde_json::from_str(&raw)?
        };
        if record.prev != prev {
            return Err(AuditError::Broken { line: i + 1 });
        }
        let saved = std::mem::take(&mut record.digest);
        let body = serde_json::to_string(&record)?;
        let digest = blake3::hash(body.as_bytes()).to_hex().to_string();
        if digest != saved {
            return Err(AuditError::Broken { line: i + 1 });
        }
        prev = saved;
        if record.kind == "machine.effect.intent" {
            let correlation =
                effect_correlation(&record).ok_or(AuditError::Broken { line: i + 1 })?;
            if pending_effects.len() >= MAX_PENDING_MACHINE_EFFECTS
                || !pending_effects.insert(correlation.to_owned())
            {
                return Err(AuditError::Broken { line: i + 1 });
            }
        } else if record.kind == "machine.effect.result" {
            let correlation =
                effect_correlation(&record).ok_or(AuditError::Broken { line: i + 1 })?;
            if !pending_effects.remove(correlation) {
                return Err(AuditError::Broken { line: i + 1 });
            }
        }
    }
    Ok((
        prev,
        VerifiedTail {
            sequence,
            pending_effects,
        },
    ))
}

fn effect_correlation(record: &AuditRecord) -> Option<&str> {
    record
        .data
        .get("correlation_id")
        .or_else(|| record.data.get("details")?.get("correlation_id"))
        .and_then(serde_json::Value::as_str)
}

fn apply_effect_transition(
    pending: &mut std::collections::BTreeSet<String>,
    record: &AuditRecord,
) -> bool {
    match record.kind.as_str() {
        "machine.effect.intent" => effect_correlation(record).is_some_and(|correlation| {
            pending.len() < MAX_PENDING_MACHINE_EFFECTS && pending.insert(correlation.to_owned())
        }),
        "machine.effect.result" => {
            effect_correlation(record).is_some_and(|correlation| pending.remove(correlation))
        }
        _ => true,
    }
}

fn pending_effect_degradation(pending: &std::collections::BTreeSet<String>) -> Option<String> {
    (!pending.is_empty()).then(|| {
        format!(
            "external effects {pending:?} have durable intents but no results; explicit reconciliation is required"
        )
    })
}

fn verify_rotation_genesis(line: &SignedAuditLine, line_number: usize) -> Result<(), AuditError> {
    let authorization = line
        .record
        .data
        .get("authorization")
        .ok_or(AuditError::Signature { line: line_number })?;
    if authorization
        .get("domain")
        .and_then(serde_json::Value::as_str)
        != Some("bloom-audit-key-rotation/v1")
        || authorization
            .get("service_id")
            .and_then(serde_json::Value::as_str)
            != Some(line.service_id.as_str())
        || authorization
            .get("new_key_id")
            .and_then(serde_json::Value::as_str)
            != Some(line.key_id.as_str())
        || authorization
            .get("new_public_key_hex")
            .and_then(serde_json::Value::as_str)
            != Some(line.public_key_hex.as_str())
    {
        return Err(AuditError::Identity { line: line_number });
    }
    let old_public_bytes: [u8; 32] = line
        .record
        .data
        .get("old_public_key_hex")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AuditError::Signature { line: line_number })?;
    let old_signature_bytes: [u8; 64] = line
        .record
        .data
        .get("old_authorization_hex")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AuditError::Signature { line: line_number })?;
    VerifyingKey::from_bytes(&old_public_bytes)
        .map_err(|_| AuditError::Signature { line: line_number })?
        .verify(
            &serde_json::to_vec(authorization)?,
            &Signature::from_bytes(&old_signature_bytes),
        )
        .map_err(|_| AuditError::Signature { line: line_number })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(byte: u8, key_id: &str) -> AuditIdentity {
        AuditIdentity::new(
            "bloom-machine",
            key_id,
            Arc::new(SigningKey::from_bytes(&[byte; 32])),
        )
    }

    fn record(kind: &str, value: usize) -> AuditRecord {
        AuditRecord {
            ts_ms: 0,
            kind: kind.into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({"value": value}),
            prev: String::new(),
            digest: String::new(),
        }
    }

    #[test]
    fn mutation_degradation_preserves_the_first_cause() {
        let directory = tempfile::tempdir().unwrap();
        let log = AuditLog::open(directory.path().join("audit.jsonl")).unwrap();
        log.latch_mutations("first safe cause");
        log.latch_mutations("later safe cause");
        assert_eq!(
            log.mutation_degradation().as_deref(),
            Some("first safe cause")
        );
    }

    fn write_rotation_marker_fixture(
        path: &Path,
        old: &AuditIdentity,
        new: &AuditIdentity,
    ) -> RotationMarker {
        let archive = AuditLog::rotation_archive_path(path, old.key_id());
        let next = path.with_extension("rotation-next.jsonl");
        let proof = AuditLog::rotation_proof_path(path, old.key_id());
        let marker = RotationMarker {
            schema: "bloom.machine-audit-rotation.v1".into(),
            service_id: old.service_id().into(),
            old_key_id: old.key_id().into(),
            new_key_id: new.key_id().into(),
            archive_name: archive.file_name().unwrap().to_str().unwrap().into(),
            next_name: next.file_name().unwrap().to_str().unwrap().into(),
            proof_name: proof.file_name().unwrap().to_str().unwrap().into(),
        };
        write_new_synced(
            &path.with_extension("rotation.json"),
            &serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        marker
    }

    fn signed_fixture(count: usize) -> (tempfile::TempDir, PathBuf, AuditIdentity) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let identity = identity(7, "machine-audit-1");
        let log = AuditLog::open_signed(&path, identity.clone()).unwrap();
        for value in 0..count {
            log.append(record("test", value)).unwrap();
        }
        (dir, path, identity)
    }

    #[test]
    fn round_trip_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        for i in 0..5 {
            log.append(AuditRecord {
                ts_ms: 0,
                kind: "test".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({"i": i}),
                prev: String::new(),
                digest: String::new(),
            })
            .unwrap();
        }
        AuditLog::verify(&p).unwrap();
    }

    #[test]
    fn detects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        log.append(AuditRecord {
            ts_ms: 0,
            kind: "a".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({}),
            prev: String::new(),
            digest: String::new(),
        })
        .unwrap();
        log.append(AuditRecord {
            ts_ms: 0,
            kind: "b".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({}),
            prev: String::new(),
            digest: String::new(),
        })
        .unwrap();
        // Corrupt the first line.
        let s = std::fs::read_to_string(&p).unwrap();
        let mut lines: Vec<&str> = s.lines().collect();
        let mut tampered: AuditRecord = serde_json::from_str(lines[0]).unwrap();
        tampered.kind = "evil".into();
        let new_first = serde_json::to_string(&tampered).unwrap();
        lines[0] = &new_first;
        let body = lines.join("\n") + "\n";
        std::fs::write(&p, body).unwrap();
        assert!(AuditLog::verify(&p).is_err());
    }

    #[test]
    fn signed_journal_rejects_payload_digest_signature_and_key_id_tamper() {
        for field in ["payload", "digest", "signature_hex", "key_id"] {
            let (_dir, path, identity) = signed_fixture(2);
            let source = std::fs::read_to_string(&path).unwrap();
            let mut lines: Vec<serde_json::Value> = source
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            match field {
                "payload" => lines[0]["data"]["value"] = serde_json::json!(99),
                "digest" => lines[0]["digest"] = serde_json::json!("00"),
                "signature_hex" => lines[0]["signature_hex"] = serde_json::json!("00"),
                "key_id" => lines[0]["key_id"] = serde_json::json!("attacker"),
                _ => unreachable!(),
            }
            let body = lines
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join("\n")
                + "\n";
            std::fs::write(&path, body).unwrap();
            assert!(
                AuditLog::verify_signed(&path, &identity).is_err(),
                "{field} tamper must fail"
            );
        }
    }

    #[test]
    fn signed_journal_rejects_non_tail_deletion_and_reorder() {
        for reorder in [false, true] {
            let (_dir, path, identity) = signed_fixture(4);
            let source = std::fs::read_to_string(&path).unwrap();
            let mut lines: Vec<&str> = source.lines().collect();
            if reorder {
                lines.swap(1, 2);
            } else {
                lines.remove(1);
            }
            std::fs::write(&path, lines.join("\n") + "\n").unwrap();
            assert!(AuditLog::verify_signed(&path, &identity).is_err());
        }
    }

    #[test]
    fn startup_and_runtime_tamper_latch_mutations_but_reads_remain() {
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity.clone()).unwrap();
        let mut source = std::fs::read_to_string(&path).unwrap();
        source = source.replacen("\"value\":0", "\"value\":9", 1);
        std::fs::write(&path, &source).unwrap();
        assert!(matches!(
            running.append(record("blocked", 3)),
            Err(AuditError::Degraded(_))
        ));
        assert!(running.mutation_degradation().is_some());
        assert_eq!(running.count().unwrap(), 2, "read/status remains available");

        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_some());
        assert!(restarted.append(record("blocked", 4)).is_err());
        assert_eq!(restarted.tail(10).unwrap().len(), 2);
    }

    #[test]
    #[cfg(unix)]
    fn runtime_snapshot_survives_a_change_time_only_metadata_update() {
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity.clone()).unwrap();
        let before = journal_snapshot(&path).unwrap().unwrap();
        touch_change_time_only(&path);
        let after = journal_snapshot(&path).unwrap().unwrap();
        // The reproduction: not a byte changed, yet the snapshot moved, and
        // on the old len/inode/ctime comparison that alone latched the log.
        assert_ne!(before, after);
        assert!(differs_only_in_change_time(&before, &after));
        running.append(record("after-metadata", 2)).unwrap();
        assert!(running.mutation_degradation().is_none());
        // Another metadata-only move after the carried-forward snapshot.
        touch_change_time_only(&path);
        running.append(record("after-metadata", 3)).unwrap();
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_none());
        assert_eq!(restarted.tail(10).unwrap().len(), 4);
    }

    /// Moves the journal's ctime without touching its bytes or its mtime,
    /// the way chmod, chown or an xattr write does. On macOS the system's
    /// `com.apple.provenance` xattr did exactly this on the Machine's first
    /// start after a rebuild, and latched the journal.
    #[cfg(unix)]
    fn touch_change_time_only(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        let start = change_time(path);
        // Two real mode changes, ending where it started: each one is a ctime
        // update POSIX guarantees, whatever the filesystem's view of a no-op.
        // On a filesystem with coarse timestamps both can land in the tick
        // the file was written in, so repeat until the clock has moved.
        for _ in 0..2_000 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode ^ 0o040)).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            if change_time(path) != start {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("the journal's change time did not move in four seconds");
    }

    #[cfg(unix)]
    fn change_time(path: &Path) -> (i64, i64) {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    }

    /// The two drift checks inside the append closure, exercised one hook at
    /// a time: a change-time-only move between the precheck and the lock, and
    /// one between the synced write and the commit read-back. Each is
    /// accepted, the append lands, and nothing latches. With either check
    /// reverted to plain equality this fails.
    #[cfg(unix)]
    #[test]
    fn append_survives_a_change_time_only_move_inside_its_own_window() {
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity.clone()).unwrap();
        BEFORE_APPEND_OPEN_FOR_TEST.with(|hook| hook.set(Some(touch_change_time_only)));
        running.append(record("before-open", 2)).unwrap();
        assert!(running.mutation_degradation().is_none());
        AFTER_APPEND_SYNC_FOR_TEST.with(|hook| hook.set(Some(touch_change_time_only)));
        running.append(record("after-sync", 3)).unwrap();
        assert!(running.mutation_degradation().is_none());
        assert_eq!(running.sequence(), 4);
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_none());
        assert_eq!(restarted.tail(10).unwrap().len(), 4);
    }

    /// An edit that lands while the lock-time drift is being re-verified is
    /// in the file but not in the snapshot the acceptance was based on. The
    /// append must fail closed rather than absorb it into the trusted
    /// post-write snapshot.
    #[cfg(unix)]
    #[test]
    fn append_rejects_an_edit_that_lands_behind_an_accepted_drift() {
        fn append_a_foreign_line(path: &Path) {
            OpenOptions::new()
                .append(true)
                .open(path)
                .unwrap()
                .write_all(b"{\"forged\":true}\n")
                .unwrap();
        }
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity.clone()).unwrap();
        BEFORE_APPEND_OPEN_FOR_TEST.with(|hook| hook.set(Some(touch_change_time_only)));
        AFTER_DRIFT_REVERIFICATION_FOR_TEST.with(|hook| hook.set(Some(append_a_foreign_line)));
        let error = running.append(record("raced", 2)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("journal changed while opening it for append"),
            "{error}"
        );
        assert!(running.mutation_degradation().is_some());
        assert_eq!(running.sequence(), 2, "nothing was trusted");
        // The foreign line is what a restart finds, and it latches there too.
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn startup_survives_a_change_time_only_update_during_verification() {
        let (_dir, path, identity) = signed_fixture(2);
        AFTER_OPEN_VERIFICATION_FOR_TEST.with(|hook| hook.set(Some(touch_change_time_only)));
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_none());
        restarted.append(record("after-metadata", 2)).unwrap();
        assert_eq!(restarted.tail(10).unwrap().len(), 3);
    }

    /// mtime can be put back by whoever edited the file; ctime cannot. An
    /// in-place edit that keeps the length and restores mtime therefore looks
    /// like a change-time-only move, and must still latch, which is why that
    /// move is accepted only after the whole journal re-verifies.
    #[cfg(unix)]
    #[test]
    fn runtime_snapshot_rejects_an_in_place_edit_behind_a_restored_mtime() {
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity).unwrap();
        overwrite_in_place_keeping_mtime(&path, &edit_value_one(&path));
        assert_latched_as_changed(&running);
    }

    /// The journal at `path` with its record of value 1 changed to value 2:
    /// same length, and no longer validly signed.
    #[cfg(unix)]
    fn edit_value_one(path: &Path) -> Vec<u8> {
        let original = std::fs::read_to_string(path).unwrap();
        let edited = original.replacen(r#""value":1"#, r#""value":2"#, 1);
        assert_ne!(edited, original);
        edited.into_bytes()
    }

    /// Writes `bytes` over the journal in place and puts its mtime back, so
    /// that only its change time shows the write.
    #[cfg(unix)]
    fn overwrite_in_place_keeping_mtime(path: &Path, bytes: &[u8]) {
        let before = journal_snapshot(path).unwrap().unwrap();
        assert_eq!(bytes.len() as u64, before.len);
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        // The write must land in a later ctime tick than the fixture write,
        // or on a coarse-timestamp filesystem it presents as no change at
        // all; rewriting the same bytes moves ctime each time.
        for _ in 0..2_000 {
            let mut file = OpenOptions::new().write(true).open(path).unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
            file.set_modified(modified).unwrap();
            drop(file);
            let after = journal_snapshot(path).unwrap().unwrap();
            if after != before {
                assert!(
                    differs_only_in_change_time(&before, &after),
                    "the write must present as a change-time-only move for the test to mean anything"
                );
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("the journal's change time did not move in four seconds");
    }

    #[cfg(unix)]
    fn assert_latched_as_changed(running: &AuditLog) {
        assert!(matches!(
            running.append(record("blocked", 2)),
            Err(AuditError::Degraded(_))
        ));
        assert_eq!(
            running.mutation_degradation().as_deref(),
            Some("journal changed since its last verified mutation")
        );
    }

    /// Re-verifying is not enough: it must end at the record and sequence
    /// the log last trusted. Here a different, validly signed history of the
    /// same length and sequence is written over the journal in place with
    /// mtime put back. Every signature checks, and the next append would
    /// chain from a digest that is no longer in the file.
    #[cfg(unix)]
    #[test]
    fn runtime_snapshot_rejects_another_signed_history_written_in_place() {
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity.clone()).unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let other_path = other_dir.path().join("audit.jsonl");
        let other = AuditLog::open_signed(&other_path, identity.clone()).unwrap();
        other.append(record("test", 0)).unwrap();
        other.append(record("test", 2)).unwrap();
        assert_eq!(other.sequence(), running.sequence());
        assert_ne!(other.head_hash(), running.head_hash());
        overwrite_in_place_keeping_mtime(&path, &std::fs::read(&other_path).unwrap());
        AuditLog::verify_signed(&path, &identity)
            .expect("the history written in place must verify for the test to mean anything");
        assert_latched_as_changed(&running);
    }

    /// A chmod, a new hard link, and a move that leaves a symlink at the
    /// path each move only the journal's change time, but each changes who
    /// can reach it, so none is a drift a running log accepts.
    #[cfg(unix)]
    #[test]
    fn runtime_snapshot_rejects_a_mode_change_a_hard_link_and_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        for mutation in ["mode", "hard link", "symlink"] {
            let (_dir, path, identity) = signed_fixture(2);
            let running = AuditLog::open_signed(&path, identity).unwrap();
            let before = journal_snapshot(&path).unwrap().unwrap();
            match mutation {
                "mode" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
                        .unwrap();
                }
                "hard link" => {
                    std::fs::hard_link(&path, path.with_extension("linked.jsonl")).unwrap();
                }
                "symlink" => {
                    let moved = path.with_extension("moved.jsonl");
                    std::fs::rename(&path, &moved).unwrap();
                    std::os::unix::fs::symlink(&moved, &path).unwrap();
                    // A rename need not move ctime; make sure it has moved, so
                    // that through the link this is a change-time-only move
                    // and only the link itself is left to refuse it.
                    touch_change_time_only(&path);
                    let after = journal_snapshot(&path).unwrap().unwrap();
                    assert!(differs_only_in_change_time(&before, &after));
                }
                _ => unreachable!(),
            }
            assert_ne!(
                journal_snapshot(&path).unwrap().unwrap(),
                before,
                "{mutation}"
            );
            assert_latched_as_changed(&running);
        }
    }

    /// A path names whatever file is there when it is opened. Someone who
    /// can write the journal's directory could show the re-verification a
    /// clean copy and put the edited file back afterwards; the drift must be
    /// re-verified on the file whose metadata it then trusts.
    #[cfg(unix)]
    #[test]
    fn drift_is_reverified_on_the_file_its_metadata_describes() {
        fn swap_in_a_clean_copy(path: &Path) {
            std::fs::rename(path, path.with_extension("edited.jsonl")).unwrap();
            std::fs::copy(path.with_extension("clean.jsonl"), path).unwrap();
        }
        fn swap_the_edit_back(path: &Path) {
            std::fs::rename(path.with_extension("edited.jsonl"), path).unwrap();
        }
        let (_dir, path, identity) = signed_fixture(2);
        let running = AuditLog::open_signed(&path, identity).unwrap();
        std::fs::copy(&path, path.with_extension("clean.jsonl")).unwrap();
        overwrite_in_place_keeping_mtime(&path, &edit_value_one(&path));
        BEFORE_DRIFT_REVERIFICATION_FOR_TEST.with(|hook| hook.set(Some(swap_in_a_clean_copy)));
        AFTER_DRIFT_REVERIFICATION_FOR_TEST.with(|hook| hook.set(Some(swap_the_edit_back)));
        assert_latched_as_changed(&running);
    }

    #[test]
    fn runtime_snapshot_rejects_growth_truncation_and_replacement() {
        for mutation in ["growth", "truncation", "replacement"] {
            let (_dir, path, identity) = signed_fixture(2);
            let running = AuditLog::open_signed(&path, identity).unwrap();
            match mutation {
                "growth" => {
                    OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(b"unexpected\n")
                        .unwrap();
                }
                "truncation" => {
                    let file = OpenOptions::new().write(true).open(&path).unwrap();
                    file.set_len(file.metadata().unwrap().len() / 2).unwrap();
                }
                "replacement" => {
                    let original = std::fs::read(&path).unwrap();
                    std::fs::rename(&path, path.with_extension("replaced.jsonl")).unwrap();
                    std::fs::write(&path, original).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    running.append(record("blocked", 3)),
                    Err(AuditError::Degraded(_))
                ),
                "{mutation} must latch mutations"
            );
            assert!(running.mutation_degradation().is_some());
        }
    }

    #[test]
    fn startup_rejects_signed_tail_without_record_delimiter() {
        let (_dir, path, identity) = signed_fixture(2);
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        assert_eq!(std::fs::read(&path).unwrap().last(), Some(&b'\n'));
        file.set_len(len - 1).unwrap();
        drop(file);
        let truncated = std::fs::read(&path).unwrap();

        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert_eq!(
            restarted.mutation_degradation().as_deref(),
            Some("audit journal is degraded: audit journal is not newline-terminated")
        );
        assert!(matches!(
            restarted.append(record("must-not-concatenate", 3)),
            Err(AuditError::Degraded(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), truncated);
    }

    #[test]
    fn malformed_signed_or_legacy_evidence_starts_readable_and_mutation_latched() {
        for source in [
            r#"{"sequence":1}"#,
            r#"{"ts_ms":0,"kind":"legacy","data":{},"prev":"","digest":"bad"}"#,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("audit.jsonl");
            std::fs::write(&path, source.as_bytes()).unwrap();
            let before = std::fs::read(&path).unwrap();
            let log = AuditLog::open_signed(&path, identity(19, "machine-audit-malformed"))
                .expect("malformed evidence must not prevent read/status startup");
            assert!(log.mutation_degradation().is_some());
            assert_eq!(log.count().unwrap(), 1);
            assert!(log.tail(10).unwrap().len() <= 1);
            assert!(log.append(record("must-not-migrate", 1)).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert!(!path.with_extension("legacy-unsigned-v0.jsonl").exists());
        }
    }

    #[test]
    fn malformed_root_history_can_be_latched_without_losing_journal_status() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let history = directory.path().join("machine-audit-history.json");
        std::fs::write(&history, b"not-json").unwrap();
        let history_error = match AuditLog::load_root_trusted_history(&history) {
            Err(error) => error,
            Ok(_) => panic!("malformed history unexpectedly loaded"),
        };
        let log = AuditLog::open_signed(&path, identity(20, "machine-audit-history-bad"))
            .expect("journal must remain status-capable");
        log.latch_mutations(format!("invalid packaging history: {history_error}"));
        assert!(log.mutation_degradation().is_some());
        assert_eq!(log.count().unwrap(), 0);
        assert!(log.tail(1).unwrap().is_empty());
        assert!(log.append(record("blocked", 1)).is_err());
        assert_eq!(std::fs::read(&history).unwrap(), b"not-json");
    }

    #[test]
    fn forced_write_failure_latches_without_publishing_a_record() {
        let (_dir, path, identity) = signed_fixture(1);
        let log = AuditLog::open_signed(&path, identity).unwrap();
        log.fail_next_write_for_test();
        assert!(log.append(record("not-written", 2)).is_err());
        assert!(log.mutation_degradation().is_some());
        assert_eq!(log.count().unwrap(), 1);
        assert!(log.append(record("still-blocked", 3)).is_err());
    }

    #[test]
    fn verified_unsigned_upgrade_is_preserved_and_bound_by_signed_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let legacy = AuditLog::open(&path).unwrap();
        legacy.append(record("legacy", 1)).unwrap();
        legacy.append(record("legacy", 2)).unwrap();
        let legacy_head = legacy.head_hash();
        drop(legacy);

        let identity = identity(8, "machine-audit-upgrade");
        let signed = AuditLog::open_signed(&path, identity.clone()).unwrap();
        assert!(signed.mutation_degradation().is_none());
        let genesis = signed.tail(1).unwrap().pop().unwrap();
        assert_eq!(genesis.kind, "machine.audit.legacy_genesis");
        assert_eq!(genesis.data["legacy_head"], legacy_head);
        assert_eq!(genesis.data["legacy_count"], 2);
        assert!(path.with_extension("legacy-unsigned-v0.jsonl").is_file());
        AuditLog::verify_signed(&path, &identity).unwrap();
    }

    #[test]
    fn signed_journal_cannot_be_reopened_or_extended_as_unsigned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let signed = AuditLog::open_signed(&path, identity(81, "machine-audit-signed")).unwrap();
        signed.append(record("signed", 1)).unwrap();
        let original = std::fs::read(&path).unwrap();
        drop(signed);

        let error = match AuditLog::open(&path) {
            Ok(_) => panic!("signed journal reopened without its identity"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("without its application identity")
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn a_journal_written_during_open_verification_latches_degradation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let id = identity(12, "machine-audit-open-race");
        let log = AuditLog::open_signed(&path, id.clone()).unwrap();
        log.append(record("first", 1)).unwrap();
        drop(log);
        fn write_during_verification(path: &Path) {
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .append(true)
                .open(path)
                .unwrap()
                .write_all(b"\n")
                .unwrap();
        }
        AFTER_OPEN_VERIFICATION_FOR_TEST.with(|hook| hook.set(Some(write_during_verification)));
        let reopened = AuditLog::open_signed(&path, id).unwrap();
        let reason = reopened.mutation_degradation().expect("must latch");
        assert!(
            reason.contains("changed while it was being verified"),
            "{reason}"
        );
        assert!(reopened.append(record("after", 2)).is_err());
    }

    #[test]
    fn pending_effects_come_from_memory_until_the_journal_changes_outside_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open_signed(&path, identity(11, "machine-audit-status")).unwrap();
        let effect = |kind: &str| AuditRecord {
            ts_ms: 0,
            kind: kind.into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({"correlation_id": "op:1"}),
            prev: String::new(),
            digest: String::new(),
        };
        log.append(effect("machine.effect.intent")).unwrap();
        assert_eq!(
            log.pending_effect_correlations().unwrap(),
            vec!["op:1".to_owned()]
        );
        log.append(effect("machine.effect.result")).unwrap();
        assert!(log.pending_effect_correlations().unwrap().is_empty());

        // An in-place edit that keeps the length still changes the file's
        // change time, so the status read verifies the journal again.
        {
            use std::io::{Seek as _, Write as _};
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.seek(std::io::SeekFrom::Start(2)).unwrap();
            file.write_all(b"X").unwrap();
        }
        assert!(log.pending_effect_correlations().is_err());
        let log = {
            drop(log);
            std::fs::remove_file(&path).unwrap();
            AuditLog::open_signed(&path, identity(11, "machine-audit-status")).unwrap()
        };
        log.append(record("fresh", 1)).unwrap();
        assert!(log.pending_effect_correlations().unwrap().is_empty());

        // An outside write changes the file this process verified, so the
        // status read verifies the whole journal again and reports the damage.
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"ts_ms\":0}\n")
            .unwrap();
        assert!(log.pending_effect_correlations().is_err());
    }

    #[test]
    fn unmatched_intent_requires_exact_non_redispatch_reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let identity = identity(9, "machine-audit-reconcile");
        let log = AuditLog::open_signed(&path, identity.clone()).unwrap();
        log.append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.intent".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({"correlation_id":"op:1"}),
            prev: String::new(),
            digest: String::new(),
        })
        .unwrap();
        drop(log);
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert_eq!(
            restarted.pending_effect_correlation().unwrap().as_deref(),
            Some("op:1")
        );
        assert!(restarted.append(record("must-not-dispatch", 1)).is_err());
        assert!(
            restarted
                .reconcile_pending_effect("op:1", "aborted", "wrong")
                .is_err()
        );
        let result = restarted
            .reconcile_pending_effect("op:1", "aborted", "RECONCILE MACHINE AUDIT op:1 AS ABORTED")
            .unwrap();
        assert_eq!(result.data["result"]["redispatched"], false);
        assert!(restarted.mutation_degradation().is_none());
        restarted.append(record("allowed", 2)).unwrap();
    }

    #[test]
    fn reconciling_one_of_multiple_intents_keeps_mutations_latched_until_all_close() {
        let (_dir, path, identity) = signed_fixture(0);
        let log = AuditLog::open_signed(&path, identity.clone()).unwrap();
        for correlation in ["op:a", "op:b"] {
            log.append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.intent".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({"correlation_id": correlation}),
                prev: String::new(),
                digest: String::new(),
            })
            .unwrap();
        }
        drop(log);
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        assert!(restarted.mutation_degradation().is_some());
        restarted
            .reconcile_pending_effect("op:a", "aborted", "RECONCILE MACHINE AUDIT op:a AS ABORTED")
            .unwrap();
        assert!(restarted.mutation_degradation().is_some());
        assert_eq!(
            restarted.pending_effect_correlations().unwrap(),
            vec!["op:b".to_owned()]
        );
        assert!(restarted.append(record("still-latched", 1)).is_err());
        restarted
            .reconcile_pending_effect(
                "op:b",
                "committed",
                "RECONCILE MACHINE AUDIT op:b AS COMMITTED",
            )
            .unwrap();
        assert!(restarted.mutation_degradation().is_none());
        restarted.append(record("unlatched", 2)).unwrap();
    }

    #[test]
    fn reconciliation_and_remaining_latch_are_atomic_against_concurrent_mutations() {
        let (_dir, path, identity) = signed_fixture(0);
        let log = AuditLog::open_signed(&path, identity.clone()).unwrap();
        for correlation in ["race:a", "race:b"] {
            log.append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.intent".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({"correlation_id": correlation}),
                prev: String::new(),
                digest: String::new(),
            })
            .unwrap();
        }
        drop(log);
        let restarted = Arc::new(AuditLog::open_signed(&path, identity).unwrap());
        let barrier = Arc::new(std::sync::Barrier::new(33));
        let mut racers = Vec::new();
        for value in 0..32 {
            let audit = restarted.clone();
            let barrier = barrier.clone();
            racers.push(std::thread::spawn(move || {
                barrier.wait();
                audit.append(record("concurrent-mutation-must-fail", value))
            }));
        }
        barrier.wait();
        restarted
            .reconcile_pending_effect(
                "race:a",
                "aborted",
                "RECONCILE MACHINE AUDIT race:a AS ABORTED",
            )
            .unwrap();
        for racer in racers {
            assert!(racer.join().unwrap().is_err());
        }
        assert_eq!(
            restarted.pending_effect_correlations().unwrap(),
            vec!["race:b".to_owned()]
        );
        assert!(
            restarted
                .tail(64)
                .unwrap()
                .iter()
                .all(|record| record.kind != "concurrent-mutation-must-fail")
        );
    }

    #[test]
    fn reconciliation_cannot_clear_an_independent_degradation_latch() {
        let (_dir, path, identity) = signed_fixture(0);
        let log = AuditLog::open_signed(&path, identity.clone()).unwrap();
        log.append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.intent".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({"correlation_id": "independent:a"}),
            prev: String::new(),
            digest: String::new(),
        })
        .unwrap();
        drop(log);
        let restarted = AuditLog::open_signed(&path, identity).unwrap();
        restarted.latch_mutations("packaging trust evidence invalid");
        let error = restarted
            .reconcile_pending_effect(
                "independent:a",
                "aborted",
                "RECONCILE MACHINE AUDIT independent:a AS ABORTED",
            )
            .unwrap_err();
        assert!(error.to_string().contains("durable intents but no results"));
        assert_eq!(
            restarted.pending_effect_correlations().unwrap(),
            vec!["independent:a".to_owned()]
        );
        assert!(
            restarted
                .mutation_degradation()
                .unwrap()
                .contains("durable intents but no results")
        );
    }

    #[test]
    fn application_key_rotation_cross_binds_segments_and_restarts() {
        let (_dir, path, old) = signed_fixture(2);
        let new = identity(10, "machine-audit-2");
        let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
        AuditLog::verify_signed(&archive, &old).unwrap();
        AuditLog::verify_signed(&path, &new).unwrap();
        let history = [AuditTrustedPredecessor::new(
            old.service_id(),
            old.key_id(),
            old.signing_key.verifying_key().to_bytes(),
            archive,
        )];
        let restarted = AuditLog::open_signed_with_history(&path, new, &history).unwrap();
        assert!(restarted.mutation_degradation().is_none());
        assert_eq!(restarted.sequence(), 4);
        assert_eq!(
            restarted.tail(1).unwrap()[0].kind,
            "machine.audit.key_rotation.genesis"
        );
        restarted.append(record("post-rotation", 3)).unwrap();
        assert_eq!(restarted.sequence(), 5);
    }

    #[test]
    fn rotation_sequence_is_global_and_proof_binds_the_exact_increment() {
        let (_dir, path, old) = signed_fixture(5);
        let new = identity(17, "machine-audit-global-sequence");
        let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
        let old_lines = read_signed_lines(&archive).unwrap();
        let new_lines = read_signed_lines(&path).unwrap();
        assert_eq!(old_lines.last().unwrap().sequence, 6);
        assert_eq!(new_lines.first().unwrap().sequence, 7);
        let proof: RotationProof = serde_json::from_slice(
            &std::fs::read(AuditLog::rotation_proof_path(&path, old.key_id())).unwrap(),
        )
        .unwrap();
        assert_eq!(proof.payload.old_sequence, 6);
        assert_eq!(proof.payload.new_sequence, 7);
        let history = [AuditTrustedPredecessor::new(
            old.service_id(),
            old.key_id(),
            old.signing_key.verifying_key().to_bytes(),
            archive,
        )];
        let restarted = AuditLog::open_signed_with_history(&path, new, &history).unwrap();
        assert!(restarted.mutation_degradation().is_none());
        assert_eq!(restarted.sequence(), 7);
    }

    #[test]
    fn rotation_retry_resumes_marker_only_and_marker_plus_final_without_next() {
        for phase in ["marker_only", "marker_plus_final"] {
            let (_dir, path, old) = signed_fixture(2);
            let new = identity(18, "machine-audit-forward-resume");
            let marker = write_rotation_marker_fixture(&path, &old, &new);
            if phase == "marker_plus_final" {
                let old_log =
                    AuditLog::open_inner(path.clone(), Some(old.clone()), &[], false).unwrap();
                old_log
                    .append(AuditRecord {
                        ts_ms: 0,
                        kind: "machine.audit.key_rotation.final".into(),
                        wallet: None,
                        chain: None,
                        data: serde_json::json!({
                            "next_key_id": new.key_id(),
                            "next_public_key_hex": new.public_key_hex(),
                            "predecessor_archive": marker.archive_name,
                        }),
                        prev: String::new(),
                        digest: String::new(),
                    })
                    .unwrap();
            }
            let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
            let history = [AuditTrustedPredecessor::new(
                old.service_id(),
                old.key_id(),
                old.signing_key.verifying_key().to_bytes(),
                archive,
            )];
            let restarted = AuditLog::open_signed_with_history(&path, new, &history).unwrap();
            assert!(restarted.mutation_degradation().is_none(), "phase={phase}");
            assert_eq!(restarted.sequence(), 4, "phase={phase}");
            assert!(!path.with_extension("rotation.json").exists());
        }
    }

    #[test]
    fn rotation_restart_rejects_boundary_head_and_either_cross_signature_tamper() {
        for field in [
            "final_old_head",
            "first_new_head",
            "old_signature_hex",
            "new_signature_hex",
        ] {
            let (_dir, path, old) = signed_fixture(2);
            let new = identity(14, "machine-audit-cross-signatures");
            let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
            let proof_path = AuditLog::rotation_proof_path(&path, old.key_id());
            let mut proof: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&proof_path).unwrap()).unwrap();
            if matches!(field, "final_old_head" | "first_new_head") {
                proof["payload"][field] = serde_json::Value::String("00".repeat(32));
            } else {
                proof[field] = serde_json::Value::String("00".repeat(64));
            }
            std::fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
            let history = [AuditTrustedPredecessor::new(
                old.service_id(),
                old.key_id(),
                old.signing_key.verifying_key().to_bytes(),
                archive,
            )];
            let restarted =
                AuditLog::open_signed_with_history(&path, new.clone(), &history).unwrap();
            assert!(
                restarted.mutation_degradation().is_some(),
                "tampered field {field} must latch mutations"
            );
        }
    }

    #[test]
    fn application_key_rotation_recovers_each_rename_interruption() {
        for phase in ["before_old_rename", "between_renames", "after_both_renames"] {
            let (_dir, path, old) = signed_fixture(2);
            let new = identity(11, "machine-audit-recovery");
            let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
            let next = path.with_extension("rotation-next.jsonl");
            let marker_path = path.with_extension("rotation.json");
            let marker = RotationMarker {
                schema: "bloom.machine-audit-rotation.v1".into(),
                service_id: "bloom-machine".into(),
                old_key_id: old.key_id().into(),
                new_key_id: new.key_id().into(),
                archive_name: archive.file_name().unwrap().to_str().unwrap().into(),
                next_name: next.file_name().unwrap().to_str().unwrap().into(),
                proof_name: AuditLog::rotation_proof_path(&path, old.key_id())
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .into(),
            };
            if phase == "before_old_rename" {
                std::fs::rename(&path, &next).unwrap();
                std::fs::rename(&archive, &path).unwrap();
            } else if phase == "between_renames" {
                std::fs::rename(&path, &next).unwrap();
            }
            write_new_synced(&marker_path, &serde_json::to_vec(&marker).unwrap()).unwrap();
            let history = [AuditTrustedPredecessor::new(
                old.service_id(),
                old.key_id(),
                old.signing_key.verifying_key().to_bytes(),
                archive.clone(),
            )];
            let recovered =
                AuditLog::open_signed_with_history(&path, new.clone(), &history).unwrap();
            assert!(recovered.mutation_degradation().is_none(), "phase={phase}");
            assert!(path.is_file());
            assert!(archive.is_file());
            assert!(!next.exists());
            assert!(!marker_path.exists());
        }
    }

    #[test]
    fn durable_rotation_marker_before_first_mutation_latches_old_and_new_startup() {
        let (_dir, path, old) = signed_fixture(2);
        let new = identity(15, "machine-audit-early-marker");
        let archive = AuditLog::rotation_archive_path(&path, old.key_id());
        let next = path.with_extension("rotation-next.jsonl");
        let proof = AuditLog::rotation_proof_path(&path, old.key_id());
        let marker = RotationMarker {
            schema: "bloom.machine-audit-rotation.v1".into(),
            service_id: old.service_id().into(),
            old_key_id: old.key_id().into(),
            new_key_id: new.key_id().into(),
            archive_name: archive.file_name().unwrap().to_str().unwrap().into(),
            next_name: next.file_name().unwrap().to_str().unwrap().into(),
            proof_name: proof.file_name().unwrap().to_str().unwrap().into(),
        };
        write_new_synced(
            &path.with_extension("rotation.json"),
            &serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();

        let old_restart = AuditLog::open_signed(&path, old.clone()).unwrap();
        assert!(old_restart.mutation_degradation().is_some());
        assert!(old_restart.append(record("must-not-continue", 3)).is_err());

        let history = [AuditTrustedPredecessor::new(
            old.service_id(),
            old.key_id(),
            old.signing_key.verifying_key().to_bytes(),
            archive,
        )];
        let new_restart = AuditLog::open_signed_with_history(&path, new, &history).unwrap();
        assert!(new_restart.mutation_degradation().is_some());
    }

    #[test]
    fn rotation_preflights_every_output_before_appending_final_authorization() {
        for conflict in ["archive", "next", "proof", "marker"] {
            let (_dir, path, old) = signed_fixture(2);
            let new = identity(16, "machine-audit-preflight");
            let candidate = match conflict {
                "archive" => AuditLog::rotation_archive_path(&path, old.key_id()),
                "next" => path.with_extension("rotation-next.jsonl"),
                "proof" => AuditLog::rotation_proof_path(&path, old.key_id()),
                "marker" => path.with_extension("rotation.json"),
                _ => unreachable!(),
            };
            std::fs::write(candidate, b"conflict").unwrap();
            assert!(AuditLog::rotate_identity(&path, old.clone(), new).is_err());
            let lines = read_signed_lines(&path).unwrap();
            assert_eq!(lines.len(), 2, "conflict={conflict}");
            assert_ne!(
                lines.last().unwrap().record.kind,
                "machine.audit.key_rotation.final",
                "conflict={conflict}"
            );
        }
    }

    #[test]
    fn rotation_restart_rejects_missing_extra_or_tampered_pinned_history() {
        let (_dir, path, old) = signed_fixture(2);
        let new = identity(12, "machine-audit-history");
        let archive = AuditLog::rotate_identity(&path, old.clone(), new.clone()).unwrap();
        let missing = AuditLog::open_signed(&path, new.clone()).unwrap();
        assert!(missing.mutation_degradation().is_some());

        let mut archive_source = std::fs::read_to_string(&archive).unwrap();
        archive_source = archive_source.replacen("\"value\":0", "\"value\":8", 1);
        std::fs::write(&archive, archive_source).unwrap();
        let history = [AuditTrustedPredecessor::new(
            old.service_id(),
            old.key_id(),
            old.signing_key.verifying_key().to_bytes(),
            archive.clone(),
        )];
        let tampered = AuditLog::open_signed_with_history(&path, new.clone(), &history).unwrap();
        assert!(tampered.mutation_degradation().is_some());

        let extra = [
            history[0].clone(),
            AuditTrustedPredecessor::new(
                "bloom-machine",
                "unrelated",
                [99; 32],
                archive.with_extension("unrelated.jsonl"),
            ),
        ];
        let extra_log = AuditLog::open_signed_with_history(&path, new, &extra).unwrap();
        assert!(extra_log.mutation_degradation().is_some());
    }
}
