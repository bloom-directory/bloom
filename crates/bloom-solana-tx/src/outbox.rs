//! Persistence for staged / sent / failed Solana transfers.
//!
//! Layout (identical to `bloom-tx`'s outbox):
//! `<home>/.solana-outbox/<wallet>/<chain>/{pending,sent,failed}/<id>/...`
//!
//! `intent.json` contains only public transfer facts and is atomically updated
//! when state changes; the mined-outcome sibling is `receipt.json`, written
//! only by the reconciliation loop. Broadcast attempts carry a marker
//! (`broadcast_attempted.json`) plus a `raw_tx` blob whose hash is bound into
//! the marker, so a retry can never substitute different bytes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{
    RECEIPT_FILE, SolanaReceipt, SolanaSentEntry, SolanaTxStatus, StagedSolanaTransfer,
};

#[derive(Debug, Error)]
pub enum OutboxError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("staged transfer '{id}' is in '{actual}', not '{expected}'")]
    StateMismatch {
        id: String,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("invalid id '{0}'")]
    InvalidId(String),
    #[error("invalid wallet '{0}'")]
    InvalidWallet(String),
    #[error("invalid chain '{0}'")]
    InvalidChain(String),
    #[error("transfer '{0}' already has a durable broadcast attempt and cannot be cancelled")]
    BroadcastAttempted(String),
    #[error("outbox target already exists: {0}")]
    TargetExists(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolanaOutboxState {
    Pending,
    Sent,
    Failed,
}

impl SolanaOutboxState {
    pub fn dirname(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }

    /// Map a status to its on-disk state — the single source of truth the
    /// engine's transition points derive their target state from (see
    /// `SolanaTransferEngine::broadcast`), rather than each call site
    /// hardcoding a state literal that could drift from the `status` field
    /// it's paired with.
    pub fn from_status(s: &SolanaTxStatus) -> Self {
        match s {
            SolanaTxStatus::Pending => Self::Pending,
            SolanaTxStatus::Sent => Self::Sent,
            SolanaTxStatus::Cancelled | SolanaTxStatus::Expired => Self::Failed,
        }
    }

    /// Parse an on-disk directory name back into a state (used by the VFS
    /// projection).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "sent" => Some(Self::Sent),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// A located entry: its persisted state, staged record, and directory.
#[derive(Debug, Clone)]
pub struct SolanaOutboxEntry {
    pub state: SolanaOutboxState,
    pub staged: StagedSolanaTransfer,
    pub dir: PathBuf,
}

/// A broadcast attempt's durable marker, mirroring `bloom-tx`'s
/// `BroadcastAttempt` (without a nonce — Solana has none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolanaBroadcastAttempt {
    pub schema: String,
    pub signature: String,
    pub raw_tx_blake3: String,
    pub raw_tx_path: String,
    pub fee_payer: String,
    pub destination: String,
    pub lamports: u64,
    pub blockhash: String,
    pub created_ms: u128,
    /// Where to look the signature up, when the cluster has a public explorer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explorer_url: Option<String>,
}

pub const BROADCAST_ATTEMPT_FILE: &str = "broadcast_attempted.json";
pub const BROADCAST_RAW_TX: &str = "raw_tx";
pub const APPROVAL_CHALLENGE_FILE: &str = "approval_challenge.json";
/// Written beside a `sent/` entry once the RPC accepted its transaction. An
/// entry moves to `sent/` before simulation, so `sent/` alone means only
/// that a submission may have been attempted.
pub const SUBMISSION_FILE: &str = "submitted.json";
/// Written beside a `sent/` entry whose broadcast stopped after the entry
/// moved there: whether the transaction was submitted, and why it stopped.
pub const BROADCAST_ERROR_FILE: &str = "broadcast_error.json";
const PRIVATE_SIGNATURE_FILE: &str = ".signature";
const PRIVATE_APPROVAL_FILE: &str = "approval.json";
const RESTAGE_RESERVATION_FILE: &str = ".restage_replacement";
/// The schema of a Solana `broadcast_attempted.json`, which tells it apart
/// from the EVM file of the same name.
pub const SOLANA_BROADCAST_SCHEMA: &str = "bloom.solana-broadcast-attempt/1";

#[derive(Clone)]
pub struct SolanaOutbox {
    inner: Arc<OutboxInner>,
}

struct OutboxInner {
    root: PathBuf,
}

/// The result of searching an outbox for an entry carrying one exact
/// serialized message.
#[derive(Debug, PartialEq, Eq)]
pub enum MessageDuplicate {
    /// An identical still-pending entry already exists; staging the same
    /// intent again must return it, not create a second transfer.
    Pending(Box<StagedSolanaTransfer>),
    /// An identical entry was already dispatched. Its deterministic
    /// signature names one on-chain transaction, so a second entry could
    /// never produce a second payment — only a second success receipt for
    /// the same transfer.
    Dispatched,
}

impl SolanaOutbox {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, OutboxError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self {
            inner: Arc::new(OutboxInner { root }),
        })
    }

    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    fn validate_segment(seg: &str) -> Result<(), OutboxError> {
        if seg.is_empty() || seg.contains('/') || seg.contains('\\') || seg == "." || seg == ".." {
            return Err(OutboxError::InvalidWallet(seg.into()));
        }
        Ok(())
    }

    pub fn wallet_chain_dir(&self, wallet: &str, chain: &str) -> Result<PathBuf, OutboxError> {
        Self::validate_segment(wallet).map_err(|_| OutboxError::InvalidWallet(wallet.into()))?;
        Self::validate_segment(chain).map_err(|_| OutboxError::InvalidChain(chain.into()))?;
        Ok(self.inner.root.join(wallet).join(chain))
    }

    fn state_dir(
        &self,
        wallet: &str,
        chain: &str,
        state: SolanaOutboxState,
    ) -> Result<PathBuf, OutboxError> {
        Ok(self.wallet_chain_dir(wallet, chain)?.join(state.dirname()))
    }

    /// Allocate a collision-resistant id. It carries no process-local counter,
    /// so a daemon restart cannot reuse an existing outbox identity.
    pub fn allocate_id(&self) -> String {
        let mut bytes = [0_u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        format!("sol-{}", hex::encode(bytes))
    }

    /// Persist one replacement identity before staging it. Retries after any
    /// later filesystem or process failure reuse this identity instead of
    /// creating multiple independently actionable transfers.
    pub fn reserve_restage_replacement(
        &self,
        entry: &SolanaOutboxEntry,
    ) -> Result<String, OutboxError> {
        let path = entry.dir.join(RESTAGE_RESERVATION_FILE);
        if path.exists() {
            let id = String::from_utf8(fs::read(path)?)
                .map_err(|_| OutboxError::Other("restage replacement id is not UTF-8".into()))?;
            Self::validate_segment(&id).map_err(|_| OutboxError::InvalidId(id.clone()))?;
            return Ok(id);
        }
        let id = self.allocate_id();
        write_private_atomic(&path, id.as_bytes())?;
        sync_dir(&entry.dir)?;
        Ok(id)
    }

    /// Persist a staged transfer in `pending/<id>/` along with its plan file.
    /// `intent.json` excludes the private pre-broadcast signature;
    /// `plan.md` is caller-owned.
    pub fn write_pending(
        &self,
        staged: &StagedSolanaTransfer,
        plan_md: &str,
    ) -> Result<PathBuf, OutboxError> {
        Self::validate_segment(&staged.id)
            .map_err(|_| OutboxError::InvalidId(staged.id.clone()))?;
        let parent = self.state_dir(&staged.wallet, &staged.chain, SolanaOutboxState::Pending)?;
        fs::create_dir_all(&parent)?;
        let dir = parent.join(&staged.id);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(OutboxError::TargetExists(dir.display().to_string()));
            }
            Err(error) => return Err(error.into()),
        }
        let mut public = staged.clone();
        let legacy_signature = public.signature.take();
        write_atomic(
            dir.join("intent.json"),
            &serde_json::to_vec_pretty(&public)?,
        )?;
        write_atomic(dir.join("plan.md"), plan_md.as_bytes())?;
        if let Some(signature) = legacy_signature {
            write_private_atomic(&dir.join(PRIVATE_SIGNATURE_FILE), signature.as_bytes())?;
        }
        sync_dir(&dir)?;
        sync_dir(&parent)?;
        Ok(dir)
    }

    /// Write the broadcast-attempt marker and its raw-tx blob (mode 0600),
    /// binding the raw bytes' blake3 hash into the marker.
    pub fn write_broadcast_attempt(
        &self,
        entry: &SolanaOutboxEntry,
        signature: &str,
        raw_tx: &[u8],
        created_ms: u128,
    ) -> Result<(), OutboxError> {
        let raw_blake3 = blake3_hash(raw_tx);
        let attempt = SolanaBroadcastAttempt {
            schema: SOLANA_BROADCAST_SCHEMA.to_string(),
            signature: signature.to_string(),
            raw_tx_blake3: raw_blake3,
            raw_tx_path: BROADCAST_RAW_TX.to_string(),
            fee_payer: entry.staged.fee_payer.clone(),
            destination: entry.staged.destination.clone(),
            lamports: entry.staged.lamports,
            blockhash: entry.staged.blockhash.clone(),
            created_ms,
            explorer_url: crate::types::explorer_url(&entry.staged.genesis_hash, signature),
        };
        // The marker makes this entry non-cancellable and discoverable by
        // reconciliation, so publish it only after the complete private raw
        // transaction has landed atomically. A crash can leave an unreferenced
        // raw blob, but never a marker that names missing or partial bytes.
        write_private_atomic(&entry.dir.join(BROADCAST_RAW_TX), raw_tx)?;
        write_atomic(
            entry.dir.join(BROADCAST_ATTEMPT_FILE),
            &serde_json::to_vec_pretty(&attempt)?,
        )?;
        let _ = fs::remove_file(entry.dir.join(PRIVATE_SIGNATURE_FILE));
        sync_dir(&entry.dir)?;
        Ok(())
    }

    /// Move `pending/<id>` → `<new_state>/<id>` (atomic via `fs::rename`).
    pub fn transition(
        &self,
        entry: &SolanaOutboxEntry,
        new_state: SolanaOutboxState,
    ) -> Result<PathBuf, OutboxError> {
        let (target, _, synced) = self.transition_dropping_challenge(entry, new_state)?;
        synced?;
        Ok(target)
    }

    /// [`Self::transition`], also saying whether the entry carried an
    /// approval challenge when it moved (one leaving `pending` drops it),
    /// and whether the move was synced to disk, which a caller that must
    /// act on the dropped challenge cannot let hide it.
    fn transition_dropping_challenge(
        &self,
        entry: &SolanaOutboxEntry,
        new_state: SolanaOutboxState,
    ) -> Result<(PathBuf, bool, Result<(), OutboxError>), OutboxError> {
        if entry.state == new_state {
            return Ok((entry.dir.clone(), false, Ok(())));
        }
        let target_parent = self.state_dir(&entry.staged.wallet, &entry.staged.chain, new_state)?;
        fs::create_dir_all(&target_parent)?;
        let target = target_parent.join(&entry.staged.id);
        if target.exists() {
            return Err(OutboxError::TargetExists(target.display().to_string()));
        }
        if new_state == SolanaOutboxState::Failed {
            // Persist the reason before the atomic move. Readers use it if a
            // crash prevents the subsequent intent rewrite, preserving the
            // expired/restage route rather than inventing a generic failure.
            let status = match entry.staged.status {
                SolanaTxStatus::Expired | SolanaTxStatus::Cancelled => entry.staged.status,
                _ => SolanaTxStatus::Cancelled,
            };
            write_atomic(
                entry.dir.join("transition-status.json"),
                &serde_json::to_vec(&status)?,
            )?;
        }
        fs::rename(&entry.dir, &target)?;
        if new_state == SolanaOutboxState::Failed {
            let _ = fs::remove_file(target.join(BROADCAST_RAW_TX));
            // Retain the transaction identifier for later status queries.
        }
        let mut dropped_challenge = false;
        if matches!(
            new_state,
            SolanaOutboxState::Sent | SolanaOutboxState::Failed
        ) {
            let _ = fs::remove_file(target.join(PRIVATE_APPROVAL_FILE));
            // Any answer but "not there" counts as a challenge: withdrawing
            // a ceremony that does not exist is harmless, leaving a live one
            // is not.
            dropped_challenge = !matches!(
                fs::remove_file(target.join(APPROVAL_CHALLENGE_FILE)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            );
        }
        // Persist the move in both directories, or a crash can resurrect
        // the source entry beside (or instead of) the target. The move has
        // happened either way, so a failure is returned beside what it
        // dropped rather than in place of it.
        let synced = sync_dir(&target_parent).and_then(|()| match entry.dir.parent() {
            Some(source_parent) => sync_dir(source_parent),
            None => Ok(()),
        });
        Ok((target, dropped_challenge, synced))
    }

    /// Overwrite `intent.json` for an already-located entry in place (same
    /// directory, updated payload) — used to keep the persisted `status`
    /// field in sync with the entry's actual on-disk state after a
    /// transition, e.g. once a broadcast succeeds.
    pub fn rewrite_intent(&self, entry: &SolanaOutboxEntry) -> Result<(), OutboxError> {
        let mut public = entry.staged.clone();
        public.signature = None;
        write_atomic(
            entry.dir.join("intent.json"),
            &serde_json::to_vec_pretty(&public)?,
        )?;
        Ok(())
    }

    /// Search for `id` across pending/sent/failed, returning the first hit.
    pub fn read(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<SolanaOutboxEntry, OutboxError> {
        for state in [
            SolanaOutboxState::Pending,
            SolanaOutboxState::Sent,
            SolanaOutboxState::Failed,
        ] {
            let dir = self.state_dir(wallet, chain, state)?.join(id);
            if dir.join("intent.json").exists() {
                let staged = read_projected_intent(&dir, state)?;
                return Ok(SolanaOutboxEntry { state, staged, dir });
            }
        }
        Err(OutboxError::NotFound(id.into()))
    }

    /// Read `id` from whichever projection can still be restaged, returning
    /// the entry together with the state it was found in.
    ///
    /// A stale transfer is swept from `pending` into `failed`, so recovery has
    /// to be reachable from both. Callers that only looked in `pending` would
    /// report a state error for exactly the case the restage path exists to
    /// serve. This deliberately applies no status policy: *whether* a given
    /// entry may be restaged is the engine's decision, and keeping the lookup
    /// in one place stops the two layers from disagreeing about where to look.
    pub fn read_restageable(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<(SolanaOutboxEntry, SolanaOutboxState), OutboxError> {
        for state in [SolanaOutboxState::Pending, SolanaOutboxState::Failed] {
            if let Ok(entry) = self.read_in_state(wallet, chain, id, state) {
                // A broadcast marker means the signed bytes may be on-chain;
                // a replacement could pay twice.
                if entry.dir.join(BROADCAST_ATTEMPT_FILE).exists() {
                    return Err(OutboxError::BroadcastAttempted(id.into()));
                }
                return Ok((entry, state));
            }
        }
        Err(OutboxError::NotFound(id.into()))
    }

    /// Find any entry in this wallet+chain whose staged message is exactly
    /// `message_b64`.
    ///
    /// The message commits to fee payer, destination, amount, and recent
    /// blockhash, and the Ed25519 signature over it is deterministic, so two
    /// entries with the same message are the same Solana transaction
    /// regardless of their outbox IDs.
    pub fn find_by_message(
        &self,
        wallet: &str,
        chain: &str,
        message_b64: &str,
    ) -> Result<Option<MessageDuplicate>, OutboxError> {
        for state in [SolanaOutboxState::Pending, SolanaOutboxState::Sent] {
            for id in self.list(wallet, chain, state)? {
                let dir = self.state_dir(wallet, chain, state)?.join(&id);
                let intent = dir.join("intent.json");
                if !intent.exists() {
                    continue;
                }
                let staged: StagedSolanaTransfer = serde_json::from_slice(&fs::read(intent)?)?;
                if staged.message_b64 == message_b64 {
                    return Ok(Some(match state {
                        SolanaOutboxState::Pending => MessageDuplicate::Pending(Box::new(staged)),
                        _ => MessageDuplicate::Dispatched,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Read `id` only if it currently lives in `expected`, mirroring
    /// `bloom-tx`'s fail-closed state check.
    pub fn read_in_state(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        expected: SolanaOutboxState,
    ) -> Result<SolanaOutboxEntry, OutboxError> {
        let dir = self.state_dir(wallet, chain, expected)?.join(id);
        if dir.join("intent.json").exists() {
            let staged = read_projected_intent(&dir, expected)?;
            return Ok(SolanaOutboxEntry {
                state: expected,
                staged,
                dir,
            });
        }
        for other in [
            SolanaOutboxState::Pending,
            SolanaOutboxState::Sent,
            SolanaOutboxState::Failed,
        ] {
            if other == expected {
                continue;
            }
            if self
                .state_dir(wallet, chain, other)?
                .join(id)
                .join("intent.json")
                .exists()
            {
                return Err(OutboxError::StateMismatch {
                    id: id.to_string(),
                    expected: expected.dirname(),
                    actual: other.dirname(),
                });
            }
        }
        Err(OutboxError::NotFound(id.into()))
    }

    pub fn list(
        &self,
        wallet: &str,
        chain: &str,
        state: SolanaOutboxState,
    ) -> Result<Vec<String>, OutboxError> {
        let dir = self.state_dir(wallet, chain, state)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Some(name) = entry.file_name().to_str()
            {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Walk every `<root>/<wallet>/<chain>/sent/<id>/` and return a
    /// [`SolanaSentEntry`] per entry whose `intent.json` parses and has a
    /// recorded signature. Malformed entries are skipped with a warning.
    pub fn walk_all_sent(&self) -> Result<Vec<SolanaSentEntry>, OutboxError> {
        let mut out = Vec::new();
        if !self.inner.root.exists() {
            return Ok(out);
        }
        for w in fs::read_dir(&self.inner.root)? {
            let w = w?;
            if !w.file_type()?.is_dir() {
                continue;
            }
            let wname = match w.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue,
            };
            for c in fs::read_dir(w.path())? {
                let c = c?;
                if !c.file_type()?.is_dir() {
                    continue;
                }
                let cname = match c.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let sent = c.path().join("sent");
                if !sent.exists() {
                    continue;
                }
                for ent in fs::read_dir(&sent)? {
                    let ent = match ent {
                        Ok(e) => e,
                        Err(e) => {
                            tracing::warn!(error = %e, path = %sent.display(), "solana_outbox.walk_sent.readdir_failed");
                            continue;
                        }
                    };
                    let dir = ent.path();
                    let intent_path = dir.join("intent.json");
                    if !intent_path.exists() {
                        continue;
                    }
                    match parse_sent_entry(&wname, &cname, &dir, &intent_path) {
                        Some(se) => out.push(se),
                        None => {
                            tracing::warn!(path = %dir.display(), "solana_outbox.walk_sent.skip_malformed")
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Write a sibling artefact next to an existing sent entry.
    pub fn write_sent_sibling(
        &self,
        entry: &SolanaSentEntry,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), OutboxError> {
        let dir = self
            .state_dir(&entry.wallet, &entry.chain, SolanaOutboxState::Sent)?
            .join(&entry.id);
        fs::create_dir_all(&dir)?;
        self.write_artefact(&dir, name, bytes)
    }

    fn write_artefact(&self, dir: &Path, name: &str, body: &[u8]) -> Result<(), OutboxError> {
        if name.contains('/') || name.contains('\\') {
            return Err(OutboxError::InvalidId(name.into()));
        }
        write_atomic(dir.join(name), body)?;
        Ok(())
    }

    /// Read the mined-outcome `receipt.json` for an entry in any state.
    pub fn read_receipt(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<Option<SolanaReceipt>, OutboxError> {
        let entry = match self.read(wallet, chain, id) {
            Ok(e) => e,
            Err(OutboxError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let path = entry.dir.join(RECEIPT_FILE);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(&path)?)?))
    }

    /// Record the transaction signature on a still-pending entry. The
    /// replayable signature stays in a private sidecar until broadcast
    /// succeeds; it is never projected through public `intent.json`.
    pub fn record_signature(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        signature: &str,
    ) -> Result<SolanaOutboxEntry, OutboxError> {
        let entry = self.read_in_state(wallet, chain, id, SolanaOutboxState::Pending)?;
        write_private_atomic(
            &entry.dir.join(PRIVATE_SIGNATURE_FILE),
            signature.as_bytes(),
        )?;
        Ok(entry)
    }

    /// Read the private pre-broadcast signature, with a compatibility fallback
    /// for entries written by the pre-sidecar format.
    pub fn recorded_signature(
        &self,
        entry: &SolanaOutboxEntry,
    ) -> Result<Option<String>, OutboxError> {
        let path = entry.dir.join(PRIVATE_SIGNATURE_FILE);
        if path.exists() {
            return Ok(Some(String::from_utf8(fs::read(path)?).map_err(|_| {
                OutboxError::Other("recorded signature is not UTF-8".into())
            })?));
        }
        let attempt_path = entry.dir.join(BROADCAST_ATTEMPT_FILE);
        if attempt_path.exists() {
            let attempt: SolanaBroadcastAttempt = serde_json::from_slice(&fs::read(attempt_path)?)?;
            return Ok(Some(attempt.signature));
        }
        Ok(entry.staged.signature.clone())
    }

    /// Atomically persist the sanitized, public preflight result next to an
    /// entry already claimed as `sent`, since simulation exposes signed bytes.
    pub fn write_simulation(
        &self,
        entry: &SolanaOutboxEntry,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        if entry.state != SolanaOutboxState::Sent {
            return Err(OutboxError::StateMismatch {
                id: entry.staged.id.clone(),
                expected: SolanaOutboxState::Sent.dirname(),
                actual: entry.state.dirname(),
            });
        }
        self.write_artefact(&entry.dir, "simulation.json", body)
    }

    /// Record that the RPC accepted `entry`'s transaction.
    pub fn write_submission(
        &self,
        entry: &SolanaOutboxEntry,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        self.write_sent_artefact(entry, SUBMISSION_FILE, body)
    }

    /// Record why `entry`'s broadcast stopped after it moved to `sent/`.
    pub fn write_broadcast_error(
        &self,
        entry: &SolanaOutboxEntry,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        self.write_sent_artefact(entry, BROADCAST_ERROR_FILE, body)
    }

    fn write_sent_artefact(
        &self,
        entry: &SolanaOutboxEntry,
        name: &str,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        if entry.state != SolanaOutboxState::Sent {
            return Err(OutboxError::StateMismatch {
                id: entry.staged.id.clone(),
                expected: SolanaOutboxState::Sent.dirname(),
                actual: entry.state.dirname(),
            });
        }
        self.write_artefact(&entry.dir, name, body)
    }

    /// Atomically persist the approval-resume projection as a private host
    /// artifact. The wallet VFS never exposes this file.
    pub fn write_approval(
        &self,
        entry: &SolanaOutboxEntry,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        if entry.state != SolanaOutboxState::Pending {
            return Err(OutboxError::StateMismatch {
                id: entry.staged.id.clone(),
                expected: SolanaOutboxState::Pending.dirname(),
                actual: entry.state.dirname(),
            });
        }
        write_private_atomic(&entry.dir.join(PRIVATE_APPROVAL_FILE), body)
    }

    /// Atomically publish the sanitized owner-visible approval projection next
    /// to a pending transfer. Unlike the compatibility-only private approval
    /// sidecar, this file is intentionally readable through the wallet VFS.
    pub fn write_approval_challenge(
        &self,
        entry: &SolanaOutboxEntry,
        body: &[u8],
    ) -> Result<(), OutboxError> {
        if entry.state != SolanaOutboxState::Pending {
            return Err(OutboxError::StateMismatch {
                id: entry.staged.id.clone(),
                expected: SolanaOutboxState::Pending.dirname(),
                actual: entry.state.dirname(),
            });
        }
        self.write_artefact(&entry.dir, APPROVAL_CHALLENGE_FILE, body)
    }

    /// Whether `entry`, still in `pending/`, already advertises approval
    /// `approval_id` in its challenge: an earlier confirm recorded the same
    /// ceremony, which the owner can still open from that link.
    pub fn advertises_approval(&self, entry: &SolanaOutboxEntry, approval_id: &str) -> bool {
        entry.state == SolanaOutboxState::Pending
            && fs::read(entry.dir.join(APPROVAL_CHALLENGE_FILE))
                .ok()
                .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
                .is_some_and(|challenge| challenge["approval_id"] == approval_id)
    }

    /// Remove a completed or superseded approval projection so a stale
    /// ceremony URL is never advertised after signing succeeds.
    pub fn clear_approval_challenge(&self, entry: &SolanaOutboxEntry) -> Result<(), OutboxError> {
        match fs::remove_file(entry.dir.join(APPROVAL_CHALLENGE_FILE)) {
            Ok(()) => sync_dir(&entry.dir),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Link an expired entry to its freshly staged successor without copying
    /// any private approval or signing material into public artifacts.
    pub fn write_restage_advice(
        &self,
        entry: &SolanaOutboxEntry,
        replacement_id: &str,
    ) -> Result<(), OutboxError> {
        let advice = serde_json::json!({
            "schema": "bloom.solana-restage-advice/1",
            "reason": "blockhash_expired",
            "replacement_id": replacement_id,
            "wallet": &entry.staged.wallet,
            "chain": &entry.staged.chain,
        });
        self.write_artefact(
            &entry.dir,
            "restage_advice.json",
            &serde_json::to_vec_pretty(&advice)?,
        )?;
        self.write_artefact(
            &entry.dir,
            "restage.md",
            format!(
                "The staged blockhash expired. Replacement: `{replacement_id}`. Review its fresh intent and plan before confirming.\n"
            )
            .as_bytes(),
        )
    }

    /// Cancel a still-pending entry, returning whether it carried an approval
    /// challenge when it moved to `failed/`. A locally recorded signature
    /// does not imply submission, so signed pending entries remain
    /// cancellable.
    pub fn cancel(&self, wallet: &str, chain: &str, id: &str) -> Result<bool, OutboxError> {
        let entry = self.read_in_state(wallet, chain, id, SolanaOutboxState::Pending)?;
        if entry.dir.join(BROADCAST_ATTEMPT_FILE).exists() {
            return Err(OutboxError::BroadcastAttempted(id.to_owned()));
        }
        let mut staged = entry.staged.clone();
        staged.status = SolanaTxStatus::Cancelled;
        let entry = SolanaOutboxEntry {
            state: entry.state,
            staged: staged.clone(),
            dir: entry.dir.clone(),
        };
        let (new_dir, had_challenge, synced) =
            self.transition_dropping_challenge(&entry, SolanaOutboxState::Failed)?;
        if let Err(error) = synced {
            // The move is done, so the cancel goes on: failing now would
            // keep the caller from withdrawing a dropped challenge's
            // ceremony. Only a crash before the directories reach disk
            // could put the entry back in `pending/`, uncancelled.
            tracing::warn!(%error, path = %new_dir.display(), "solana_outbox.cancel.sync_failed");
        }
        // The move to `failed/` is the cancel: nothing sends from there.
        // What follows only records it, so a failure here must not hide the
        // challenge the move took, or its ceremony would never be withdrawn
        // and no retry could find it.
        let _ = fs::remove_file(new_dir.join(PRIVATE_SIGNATURE_FILE));
        let mut public = staged;
        public.signature = None;
        let recorded = serde_json::to_vec_pretty(&public)
            .map_err(OutboxError::from)
            .and_then(|intent| write_atomic(new_dir.join("intent.json"), &intent))
            .and_then(|()| write_atomic(new_dir.join("cancel.txt"), b"cancelled by user"));
        if let Err(error) = recorded {
            tracing::warn!(
                %error,
                path = %new_dir.display(),
                "solana_outbox.cancel.record_failed"
            );
        }
        Ok(had_challenge)
    }

    /// Remove pending entries whose expiry has elapsed.
    ///
    /// `expires_ms` is a wall-clock *estimate* of blockhash validity (slot
    /// time × remaining height). An estimate must never terminate a transfer
    /// on its own: an entry is only moved to `failed` when the cluster's
    /// live block height — supplied by the caller per chain — has actually
    /// passed the blockhash's `last_valid_block_height`. Entries whose chain
    /// has no live height observation (RPC unavailable) are retained for a
    /// later tick, as are entries whose height is still inside the window
    /// even though the estimate has fired.
    pub fn sweep_expired(
        &self,
        now_ms: u128,
        live_block_heights: &std::collections::HashMap<String, u64>,
    ) -> Result<usize, OutboxError> {
        self.sweep_expired_with_statuses(now_ms, live_block_heights, &Default::default())
    }

    /// `observed` holds the (chain, signature) pairs some endpoint reported,
    /// searching transaction history after the window closed. Absence is
    /// never proof a signed transfer did not land, so:
    /// - a broadcast marker or an observed signature moves the entry to
    ///   `sent` for reconciliation;
    /// - an unobserved signature stays `pending` for the operator to cancel
    ///   or restage;
    /// - only an unsigned entry becomes `failed/expired`.
    pub fn sweep_expired_with_statuses(
        &self,
        now_ms: u128,
        live_block_heights: &std::collections::HashMap<String, u64>,
        observed: &std::collections::HashSet<(String, String)>,
    ) -> Result<usize, OutboxError> {
        let mut count = 0;
        for (mut expired, state) in self.sweep_targets(now_ms, live_block_heights, observed)? {
            expired.staged.status = if state == SolanaOutboxState::Sent {
                SolanaTxStatus::Sent
            } else {
                SolanaTxStatus::Expired
            };
            // A concurrent broadcast may have moved the entry to `sent`.
            // Only one rename can win; never recreate the pending directory.
            let dir = match self.transition(&expired, state) {
                Ok(dir) => dir,
                Err(OutboxError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            expired.state = state;
            expired.dir = dir;
            self.rewrite_intent(&expired)?;
            if state == SolanaOutboxState::Failed {
                // The entry carried no signature, so nothing can have landed.
                // Say so beside it, and say how to send the same transfer:
                // the sweep is the only writer that retires an entry nobody
                // is watching.
                self.write_artefact(
                    &expired.dir,
                    "restage.md",
                    format!(
                        "This transfer expired before it was signed: its blockhash stopped being \
                         valid at block {}. Nothing was sent.\n\n\
                         To send it, write `y` to `restage` beside this file, or run \
                         `bloom wallet restage {} {} {} [--account <n>]` with the number of \
                         the account it was staged from{}: that stages the same account, \
                         destination and amount again with a fresh blockhash. It does not \
                         ask the owner: `restage_advice.json` here then names the \
                         replacement, and writing `y` to its `confirm` asks them.\n",
                        expired.staged.last_valid_block_height,
                        expired.staged.wallet,
                        expired.staged.chain,
                        expired.staged.id,
                        expired
                            .staged
                            .account_fingerprint
                            .as_deref()
                            .map(|fingerprint| format!(
                                " (the one whose fingerprint is {fingerprint} in \
                                 `wallets/{}/accounts.json`)",
                                expired.staged.wallet
                            ))
                            .unwrap_or_default(),
                    )
                    .as_bytes(),
                )?;
            }
            count += 1;
        }
        Ok(count)
    }

    /// The expired pending entries a sweep would move, with their target
    /// state. Empty when the sweep has nothing to do.
    pub fn sweep_targets(
        &self,
        now_ms: u128,
        live_block_heights: &std::collections::HashMap<String, u64>,
        observed: &std::collections::HashSet<(String, String)>,
    ) -> Result<Vec<(SolanaOutboxEntry, SolanaOutboxState)>, OutboxError> {
        let mut targets = Vec::new();
        for entry in self.expired_pending(now_ms, live_block_heights)? {
            let state = if entry.dir.join(BROADCAST_ATTEMPT_FILE).exists() {
                SolanaOutboxState::Sent
            } else {
                match self.recorded_signature(&entry)? {
                    None => SolanaOutboxState::Failed,
                    Some(signature) => {
                        if !observed.contains(&(entry.staged.chain.clone(), signature)) {
                            continue;
                        }
                        SolanaOutboxState::Sent
                    }
                }
            };
            targets.push((entry, state));
        }
        Ok(targets)
    }

    /// Pending entries [`Self::sweep_expired`] would expire, read without
    /// changing anything, so a caller can tell whether a sweep would do any
    /// work.
    pub fn expired_pending(
        &self,
        now_ms: u128,
        live_block_heights: &std::collections::HashMap<String, u64>,
    ) -> Result<Vec<SolanaOutboxEntry>, OutboxError> {
        let mut expired = Vec::new();
        if !self.inner.root.exists() {
            return Ok(expired);
        }
        for w in fs::read_dir(&self.inner.root)? {
            let w = w?;
            if !w.file_type()?.is_dir() {
                continue;
            }
            for c in fs::read_dir(w.path())? {
                let c = c?;
                if !c.file_type()?.is_dir() {
                    continue;
                }
                let pending = c.path().join("pending");
                if !pending.exists() {
                    continue;
                }
                for ent in fs::read_dir(&pending)? {
                    let ent = ent?;
                    let intent_path = ent.path().join("intent.json");
                    if !intent_path.exists() {
                        continue;
                    }
                    let staged: StagedSolanaTransfer =
                        serde_json::from_slice(&fs::read(&intent_path)?)?;
                    // Signed bytes may already have reached an RPC, through
                    // an older binary's simulation or a crash after the
                    // broadcast marker. The sweep decides by marker and
                    // observed signature; see `sweep_expired_with_statuses`.
                    let entry = SolanaOutboxEntry {
                        state: SolanaOutboxState::Pending,
                        staged,
                        dir: ent.path(),
                    };
                    let cluster_past_window = live_block_heights
                        .get(&entry.staged.chain)
                        .is_some_and(|height| *height > entry.staged.last_valid_block_height);
                    if entry.staged.expires_ms != 0
                        && now_ms >= entry.staged.expires_ms
                        && cluster_past_window
                    {
                        expired.push(entry);
                    }
                }
            }
        }
        Ok(expired)
    }

    /// Chains that currently have at least one pending entry whose wall-clock
    /// `expires_ms` estimate has passed. Used by the expiry sweep to avoid
    /// polling RPC block heights on chains with nothing due to expire.
    pub fn chains_with_pending_past_expiry(
        &self,
        now_ms: u128,
    ) -> Result<std::collections::HashSet<String>, OutboxError> {
        let mut chains = std::collections::HashSet::new();
        if !self.inner.root.exists() {
            return Ok(chains);
        }
        for w in fs::read_dir(&self.inner.root)? {
            let w = w?;
            if !w.file_type()?.is_dir() {
                continue;
            }
            for c in fs::read_dir(w.path())? {
                let c = c?;
                if !c.file_type()?.is_dir() {
                    continue;
                }
                let pending = c.path().join("pending");
                if !pending.exists() {
                    continue;
                }
                for ent in fs::read_dir(&pending)? {
                    let ent = ent?;
                    let intent_path = ent.path().join("intent.json");
                    if !intent_path.exists() {
                        continue;
                    }
                    let staged: StagedSolanaTransfer =
                        serde_json::from_slice(&fs::read(&intent_path)?)?;
                    if staged.expires_ms != 0 && now_ms >= staged.expires_ms {
                        chains.insert(staged.chain);
                    }
                }
            }
        }
        Ok(chains)
    }
}

fn blake3_hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn read_projected_intent(
    dir: &Path,
    state: SolanaOutboxState,
) -> Result<StagedSolanaTransfer, OutboxError> {
    let mut staged: StagedSolanaTransfer =
        serde_json::from_slice(&fs::read(dir.join("intent.json"))?)?;
    match state {
        SolanaOutboxState::Sent => staged.status = SolanaTxStatus::Sent,
        SolanaOutboxState::Failed
            if !matches!(
                staged.status,
                SolanaTxStatus::Expired | SolanaTxStatus::Cancelled
            ) =>
        {
            staged.status = match fs::read(dir.join("transition-status.json")) {
                Ok(bytes) => match serde_json::from_slice::<SolanaTxStatus>(&bytes)? {
                    SolanaTxStatus::Expired => SolanaTxStatus::Expired,
                    _ => SolanaTxStatus::Cancelled,
                },
                // Legacy interrupted moves cannot prove expiry; never offer
                // automatic restaging based on a guessed terminal reason.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    SolanaTxStatus::Cancelled
                }
                Err(error) => return Err(error.into()),
            };
        }
        _ => {}
    }
    Ok(staged)
}

fn write_atomic(path: impl AsRef<Path>, body: &[u8]) -> Result<(), OutboxError> {
    write_atomic_with_mode(path.as_ref(), body, 0o600)
}

fn write_private_atomic(path: &Path, body: &[u8]) -> Result<(), OutboxError> {
    write_atomic_with_mode(path, body, 0o600)
}

fn write_atomic_with_mode(path: &Path, body: &[u8], mode: u32) -> Result<(), OutboxError> {
    // Never create the parent: an entry directory that vanished was moved to
    // another state, and recreating it would split one transfer in two.
    let parent = path
        .parent()
        .ok_or_else(|| OutboxError::Other("outbox artifact has no parent".into()))?;
    let mut random = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| OutboxError::Other("outbox artifact name is not UTF-8".into()))?;
    let temporary = parent.join(format!(".{name}.{}.tmp", hex::encode(random)));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&temporary)?;
    if let Err(error) = (|| -> Result<(), std::io::Error> {
        file.write_all(body)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })() {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    sync_dir(parent)?;
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), OutboxError> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

fn parse_sent_entry(
    wallet: &str,
    chain: &str,
    dir: &Path,
    intent_path: &Path,
) -> Option<SolanaSentEntry> {
    let bytes = fs::read(intent_path).ok()?;
    let staged: StagedSolanaTransfer = serde_json::from_slice(&bytes).ok()?;
    let signature = fs::read(dir.join(BROADCAST_ATTEMPT_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<SolanaBroadcastAttempt>(&bytes).ok())
        .map(|attempt| attempt.signature)
        .or_else(|| {
            fs::read(dir.join(PRIVATE_SIGNATURE_FILE))
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        })
        .or(staged.signature.clone())?;
    let sent_at = fs::metadata(intent_path).ok()?.modified().ok()?;
    let mined = dir.join(RECEIPT_FILE).exists();
    Some(SolanaSentEntry {
        wallet: wallet.to_string(),
        chain: chain.to_string(),
        id: staged.id,
        signature,
        fee_payer: staged.fee_payer,
        destination: staged.destination,
        lamports: staged.lamports,
        blockhash: staged.blockhash,
        last_valid_block_height: staged.last_valid_block_height,
        genesis_hash: staged.genesis_hash,
        sent_at,
        mined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn staged(id: &str) -> StagedSolanaTransfer {
        StagedSolanaTransfer {
            id: id.into(),
            wallet: "alice".into(),
            chain: "solana-devnet".into(),
            fee_payer: "11111111111111111111111111111111".into(),
            account_fingerprint: None,
            account_derivation_path: None,
            destination: "11111111111111111111111111111111".into(),
            lamports: 1,
            fee_lamports: 5000,
            genesis_hash: "devnet".into(),
            blockhash: "blockhash".into(),
            last_valid_block_height: 10,
            message_b64: "AA==".into(),
            payload_digest_hex: "00".repeat(32),
            signature: Some("sig".into()),
            created_ms: 1,
            expires_ms: 0,
            status: SolanaTxStatus::Sent,
        }
    }

    /// Place `id` directly into `state` with the given status.
    fn place(root: &std::path::Path, id: &str, state: SolanaOutboxState, status: SolanaTxStatus) {
        let dir = root
            .join("alice/solana-devnet")
            .join(state.dirname())
            .join(id);
        fs::create_dir_all(&dir).unwrap();
        let mut entry = staged(id);
        entry.status = status;
        fs::write(dir.join("intent.json"), serde_json::to_vec(&entry).unwrap()).unwrap();
    }

    #[test]
    fn a_restageable_entry_is_found_in_pending_and_in_failed() {
        let td = tempdir().unwrap();
        let root = td.path().join(".solana-outbox");
        place(
            &root,
            "0001",
            SolanaOutboxState::Pending,
            SolanaTxStatus::Pending,
        );
        // The sweeper moves a stale entry here; recovery must still find it.
        place(
            &root,
            "0002",
            SolanaOutboxState::Failed,
            SolanaTxStatus::Expired,
        );
        let outbox = SolanaOutbox::new(&root).unwrap();

        let (pending, found_in) = outbox
            .read_restageable("alice", "solana-devnet", "0001")
            .expect("a pending entry is restageable");
        assert_eq!(found_in, SolanaOutboxState::Pending);
        assert_eq!(pending.staged.id, "0001");

        // The regression: looking only in `pending` reported a state error for
        // precisely the swept entry the restage path exists to recover.
        let (failed, found_in) = outbox
            .read_restageable("alice", "solana-devnet", "0002")
            .expect("a swept entry must remain reachable from failed");
        assert_eq!(found_in, SolanaOutboxState::Failed);
        assert_eq!(failed.staged.id, "0002");
        assert_eq!(failed.staged.status, SolanaTxStatus::Expired);
    }

    #[test]
    fn the_lookup_applies_no_status_policy_and_reports_an_absent_id() {
        let td = tempdir().unwrap();
        let root = td.path().join(".solana-outbox");
        // A policy refusal also lands in `failed`. The lookup still finds it —
        // refusing to revive it is the engine's decision, made on the status —
        // so that the caller can report why rather than "no such transfer".
        place(
            &root,
            "0003",
            SolanaOutboxState::Failed,
            SolanaTxStatus::Cancelled,
        );
        let outbox = SolanaOutbox::new(&root).unwrap();

        let (refused, found_in) = outbox
            .read_restageable("alice", "solana-devnet", "0003")
            .expect("the lookup is state-based, not status-based");
        assert_eq!(found_in, SolanaOutboxState::Failed);
        assert_eq!(refused.staged.status, SolanaTxStatus::Cancelled);

        // `sent` is terminal and is never a restage source.
        place(&root, "0004", SolanaOutboxState::Sent, SolanaTxStatus::Sent);
        let outbox = SolanaOutbox::new(&root).unwrap();
        assert!(matches!(
            outbox.read_restageable("alice", "solana-devnet", "0004"),
            Err(OutboxError::NotFound(_))
        ));
        assert!(matches!(
            outbox.read_restageable("alice", "solana-devnet", "nope"),
            Err(OutboxError::NotFound(_))
        ));
    }
}
