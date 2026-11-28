//! Persistence for staged / sent / failed txs under the home dir.
//!
//! Layout: `<home>/outbox/<wallet>/<chain>/{pending,sent,failed}/<id>/...`

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bloom_broker_api::Digest32;
use bloom_proto::{StagedTx, TxStatus};
use fs2::FileExt as _;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Broker signing state, kept in an entry directory or in a batch directory.
pub const SIGNING_STATE_FILE: &str = "ceremony.json";
/// Directory under the outbox root holding one signing state per EVM batch.
pub const BATCH_SIGNING_STATE_DIR: &str = ".batch-signing";

/// Lock file under the outbox root. Signing holds it while it records that a
/// single or batch signing request is being sent, and the expiry sweep and
/// every discard hold it from their final "provably unsigned" check through
/// the move to failed/, so neither can act on a stale check.
const LIFECYCLE_LOCK_FILE: &str = ".lifecycle.lock";

/// Held lifecycle lock; dropping it releases the lock.
pub struct LifecycleLock(#[allow(dead_code)] fs::File);

#[derive(Deserialize)]
struct SigningStateSummary {
    #[serde(default)]
    sign_dispatched: bool,
    #[serde(default)]
    action_id: String,
}

#[derive(Deserialize)]
struct BatchStateSummary {
    #[serde(default)]
    sign_dispatched: bool,
    wallet: String,
    ordered_refs: Vec<BatchStateRef>,
    #[serde(default)]
    ordered_payload_digests: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct BatchStateRef {
    chain: String,
    id: String,
}

/// A dispatched batch's payload digest for one child and its ordered refs.
type BatchAttempt = (Option<Digest32>, Vec<String>);

/// The pending attempts that dispatched batch signing states may have
/// signed. Read once per sweep or discard.
#[derive(Default)]
pub struct BatchIndex {
    /// `(wallet, chain, id)` to the payload digest each dispatched batch
    /// signed for it (`None` for a legacy state that records no digest) and
    /// that batch's ordered `chain:id` refs.
    dispatched: HashMap<(String, String, String), Vec<BatchAttempt>>,
    /// Some batch state could not be read, so it may cover any entry.
    unreadable: bool,
}

impl BatchIndex {
    /// The ordered refs of a readable dispatched batch that may have signed
    /// this specific attempt. A batch that signed an earlier attempt under
    /// the same ID does not count: its payload digest differs.
    fn covering(&self, staged: &StagedTx) -> Option<&[String]> {
        let key = (
            staged.wallet.clone(),
            staged.chain.clone(),
            staged.id.clone(),
        );
        let digest = crate::tx_engine::staged_payload_digest(staged);
        self.dispatched
            .get(&key)?
            .iter()
            .find(|(signed, _)| match (signed, &digest) {
                (Some(signed), Some(digest)) => signed == digest,
                _ => true,
            })
            .map(|(_, refs)| refs.as_slice())
    }

    fn covers(&self, staged: &StagedTx) -> bool {
        self.unreadable || self.covering(staged).is_some()
    }
}

/// What may have signed a kept entry, which decides how to reconcile it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningEvidence {
    /// The entry's own hash, broadcast attempt, raw bytes, or signing
    /// request: confirming the entry again reconciles it.
    Entry,
    /// The entry's own same-nonce cancellation (`bloom wallet cancel`):
    /// only running that cancel again reconciles it.
    Cancel,
    /// A dispatched batch signing request. Only `confirm-batch` with these
    /// `chain:id` refs, in this order, reconciles it.
    Batch { ordered_refs: Vec<String> },
    /// A batch signing state that cannot be read, so it may cover any entry.
    UnreadableBatch,
}

/// Make a directory's entry list durable: a created or renamed child survives
/// power loss only once its parent directory is synced.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Whether anything is at `path`. Only a clean "not found" proves absence.
fn may_exist(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Whether a per-entry signing state records a dispatched signing request.
/// A state that cannot be read or parsed counts as dispatched.
fn signing_dispatched(path: &Path) -> bool {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<SigningStateSummary>(&bytes)
            .map_or(true, |state| state.sign_dispatched),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Whether the entry's own same-nonce cancellation may have been signed or
/// broadcast: a cancel hash, attempt marker or raw bytes, or a dispatched
/// signing request for the cancel action (its action ID ends in `:cancel`).
pub fn cancel_attempted(entry: &OutboxEntry) -> bool {
    let cancel = BroadcastAttemptKind::CancelReplacement;
    may_exist(&entry.dir.join("cancel_tx_hash"))
        || may_exist(&entry.dir.join(cancel.marker_name()))
        || may_exist(&entry.dir.join(cancel.raw_name()))
        || fs::read(entry.dir.join(SIGNING_STATE_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<SigningStateSummary>(&bytes).ok())
            .is_some_and(|state| state.sign_dispatched && state.action_id.ends_with(":cancel"))
}

/// Beside a failed entry that may have been signed; see
/// [`Outbox::mark_possibly_signed_failed`].
pub const SIGNING_UNKNOWN_FILE: &str = "signing_unknown.json";

fn signing_unknown_record(entry: &OutboxEntry) -> serde_json::Value {
    let staged = &entry.staged;
    let (chain, from, nonce) = (&staged.chain, &staged.from, staged.nonce);
    let hash = recorded_hash(entry);
    let check = match &hash {
        Some(hash) => format!(
            "Check whether it mined: `bloom vfs cat chains/{chain}/tx/{hash}/receipt.json`. If it did not, check the nonce:"
        ),
        None => "No transaction hash is recorded. Check the nonce:".to_owned(),
    };
    serde_json::json!({
        "schema": "bloom.outbox-signing-unknown/1",
        "tx_id": staged.id,
        "chain": chain,
        "from": from,
        "nonce": nonce,
        "tx_hash": hash,
        "next": format!(
            "Signing outcome unknown. An older Bloom moved this entry to failed/ although it may have been signed, so it can still land. Do not stage this payment again or reuse nonce {nonce} until you know its outcome. {check} `bloom vfs cat chains/{chain}/addresses/{from}/nonce`. A value above {nonce} means nonce {nonce} is used, possibly by this transaction. Otherwise a signed copy may still land: ask the owner before retrying, because a retry can pay twice."
        ),
    })
}

/// The transaction hash an entry records, from its intent or any broadcast
/// attempt marker.
fn recorded_hash(entry: &OutboxEntry) -> Option<String> {
    entry.staged.tx_hash.clone().or_else(|| {
        BroadcastAttemptKind::ALL.iter().find_map(|kind| {
            let bytes = fs::read(entry.dir.join(kind.marker_name())).ok()?;
            Some(
                serde_json::from_slice::<BroadcastAttempt>(&bytes)
                    .ok()?
                    .tx_hash,
            )
        })
    })
}

/// A parsed view of a `<root>/<wallet>/<chain>/sent/<id>/intent.json` entry.
/// Used by background scanners (e.g. `BumpScanner`) that walk all sent entries.
#[derive(Debug, Clone)]
pub struct SentEntry {
    pub wallet: String,
    pub chain: String,
    /// Outbox id (e.g. `"0001-12345"`), NOT the tx hash.
    pub id: String,
    /// Parsed from `staged.tx_hash`; entries without a hash are skipped.
    pub hash: alloy::primitives::B256,
    pub from: alloy::primitives::Address,
    pub to: Option<alloy::primitives::Address>,
    pub value: alloy::primitives::U256,
    /// Raw hex string from `staged.data_hex`.
    pub data: String,
    pub nonce: u64,
    pub fees: bloom_mempool::TxFees,
    /// `intent.json` mtime — used as a stable proxy for when the tx was
    /// sent. The directory's mtime is unreliable because background
    /// scanners (e.g. `BumpScanner`) write sibling artefacts into the
    /// same dir, which would otherwise reset dwell calculations.
    pub sent_at: std::time::SystemTime,
    /// `true` when `staged.status` is `Success` or `Reverted`.
    pub mined: bool,
}

/// Filename of the mined-outcome sibling artefact, written by the
/// reconciliation loop next to a `sent/<id>/` entry. We never mutate the
/// write-once `intent.json` (its mtime is the `sent_at` proxy), so the mined
/// status lives here instead.
pub const RECEIPT_FILE: &str = "receipt.json";

/// Persistent record of a sent tx's mined outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinedReceipt {
    /// `"success"`, `"reverted"`, or `"cancelled"` when the same-nonce cancel mined.
    pub outcome: String,
    pub tx_hash: String,
    #[serde(default)]
    pub block_number: Option<u64>,
    /// Actual created address from the mined receipt; absent for calls and failures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    /// Decoded revert reason (best-effort) when `outcome == "reverted"`.
    #[serde(default)]
    pub revert_reason: Option<String>,
}

impl MinedReceipt {
    pub fn is_success(&self) -> bool {
        self.outcome == "success"
    }
}

#[derive(Debug, Error)]
pub enum OutboxError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    /// Caller asked for `id` in `expected` but it actually lives in `actual`.
    /// The op was refused so the caller can't accidentally operate on a tx
    /// that has already moved past the expected state.
    #[error("staged tx '{id}' is in '{actual}', not '{expected}'")]
    StateMismatch {
        id: String,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("staged tx '{id}' expired at {expired_at} (now {now})")]
    StagedExpired {
        id: String,
        expired_at: u128,
        now: u128,
    },
    #[error("invalid id '{0}'")]
    InvalidId(String),
    #[error("invalid wallet '{0}'")]
    InvalidWallet(String),
    #[error("invalid chain '{0}'")]
    InvalidChain(String),
    #[error("structured valuation unavailable for staged tx '{0}'")]
    UnknownValuation(String),
    #[error("cannot discard a possibly signed transaction '{id}': {}", match (tx_hash, evidence) {
        (Some(hash), _) => format!("it may have been broadcast as {hash}"),
        (None, SigningEvidence::Entry) => "a signing request may have been sent, but no transaction hash is recorded".to_owned(),
        (None, SigningEvidence::Cancel) => "a cancellation of it may have been signed, but no transaction hash is recorded; reconcile it by running `bloom wallet cancel` for it again".to_owned(),
        (None, SigningEvidence::Batch { ordered_refs }) => format!("a batch signing request covering it may have been sent; reconcile that batch with `bloom wallet confirm-batch` for wallet '{wallet}' and its staging account, listing its refs in exactly this order: {}", ordered_refs.join(" ")),
        (None, SigningEvidence::UnreadableBatch) => format!("a batch signing record under outbox/{BATCH_SIGNING_STATE_DIR} could not be read, so Bloom cannot prove this entry was never signed"),
    })]
    PossiblySigned {
        wallet: String,
        id: String,
        tx_hash: Option<String>,
        evidence: SigningEvidence,
    },
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxState {
    Pending,
    Sent,
    Failed,
}

impl OutboxState {
    pub fn dirname(&self) -> &'static str {
        match self {
            OutboxState::Pending => "pending",
            OutboxState::Sent => "sent",
            OutboxState::Failed => "failed",
        }
    }
    pub fn from_status(s: &TxStatus) -> Self {
        match s {
            TxStatus::Pending => OutboxState::Pending,
            TxStatus::Sent | TxStatus::Success | TxStatus::Reverted => OutboxState::Sent,
            TxStatus::Failed | TxStatus::Cancelled => OutboxState::Failed,
        }
    }
    /// Parse the on-disk dir name back into an [`OutboxState`].
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(OutboxState::Pending),
            "sent" => Some(OutboxState::Sent),
            "failed" => Some(OutboxState::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutboxEntry {
    pub state: OutboxState,
    pub staged: StagedTx,
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Copy)]
pub struct CentralActionIdentity<'a> {
    pub petal_id: &'a str,
    pub petal_digest: &'a str,
    pub petal_version: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BroadcastTransport {
    PublicRpc,
    PrivateRpc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastAttemptKind {
    Confirm,
    Replacement,
    CancelReplacement,
}

impl BroadcastAttemptKind {
    pub fn marker_name(self) -> &'static str {
        match self {
            Self::Confirm => "broadcast_attempted.json",
            Self::Replacement => "replacement_broadcast_attempted.json",
            Self::CancelReplacement => "cancel_broadcast_attempted.json",
        }
    }

    pub fn raw_name(self) -> &'static str {
        match self {
            Self::Confirm => "raw_tx",
            Self::Replacement => "replacement_raw_tx",
            Self::CancelReplacement => "cancel_raw_tx",
        }
    }

    const ALL: [Self; 3] = [Self::Confirm, Self::Replacement, Self::CancelReplacement];
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastAttempt {
    pub schema: String,
    pub tx_hash: String,
    pub raw_tx_blake3: String,
    pub raw_tx_path: String,
    pub from: String,
    pub to: Option<String>,
    pub nonce: u64,
    pub chain_id: u64,
    pub created_ms: u128,
    pub transport: BroadcastTransport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_provider: Option<String>,
}

pub struct SameNonceAttemptQuery<'a> {
    pub wallet: &'a str,
    pub chain: &'a str,
    pub from: &'a str,
    pub chain_id: u64,
    pub nonce: u64,
    pub excluding_id: &'a str,
    pub excluding_kind: BroadcastAttemptKind,
}

/// Projection interface for the central outbox. When attached to an
/// [`Outbox`], every staged / transitioned EVM tx is mirrored into the
/// central action store under a stable `action_id`, giving the daemon a
/// single unified view across all surfaces.
pub trait CentralOutboxProjection: Send + Sync {
    /// Allocate (or look up) a central action_id for the given
    /// `(surface, venue_local_id)` pair.
    fn allocate_action_id(
        &self,
        surface: &str,
        venue_local_id: &str,
        wallet: &str,
        staged_at_ms: u64,
    ) -> Result<String, String>;

    /// Create the pending action directory with the standard files.
    fn stage_action(
        &self,
        action_id: &str,
        intent_json: &[u8],
        plan_md: &str,
        policy_check_json: &[u8],
        identity: CentralActionIdentity<'_>,
    ) -> Result<(), String>;

    /// Move the action from one state to another.
    fn transition_action(&self, action_id: &str, from: &str, to: &str) -> Result<(), String>;

    /// Write a runtime-generated artifact under a central action directory.
    fn write_action_file(
        &self,
        action_id: &str,
        state: &str,
        file: &str,
        data: &[u8],
    ) -> Result<(), String>;

    /// Read a runtime-generated artifact from a central action directory.
    fn read_action_file(&self, action_id: &str, state: &str, file: &str)
    -> Result<Vec<u8>, String>;
}

#[derive(Clone)]
pub struct Outbox {
    inner: Arc<OutboxInner>,
}

struct OutboxInner {
    root: PathBuf,
    next_id: RwLock<u64>,
    projection: Option<Arc<dyn CentralOutboxProjection>>,
}

impl Outbox {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, OutboxError> {
        Self::new_inner(root, None)
    }

    /// Create an outbox that mirrors every stage/transition into the
    /// central action store via `projection`.
    pub fn new_with_projection(
        root: impl Into<PathBuf>,
        projection: Arc<dyn CentralOutboxProjection>,
    ) -> Result<Self, OutboxError> {
        let outbox = Self::new_inner(root, Some(projection))?;
        outbox.reconcile_terminal_actions()?;
        Ok(outbox)
    }

    fn new_inner(
        root: impl Into<PathBuf>,
        projection: Option<Arc<dyn CentralOutboxProjection>>,
    ) -> Result<Self, OutboxError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        // Publish a newly created root itself, not only entries under it.
        if let Some(parent) = root.parent() {
            sync_dir(parent)?;
        }
        Ok(Self {
            inner: Arc::new(OutboxInner {
                root,
                next_id: RwLock::new(1),
                projection,
            }),
        })
    }

    /// Repair wallet-first transitions interrupted before the central projection.
    /// Run before serving requests; this only updates projections, never transactions.
    fn reconcile_terminal_actions(&self) -> Result<(), OutboxError> {
        for wallet in fs::read_dir(&self.inner.root)? {
            let wallet = wallet?;
            if !wallet.file_type()?.is_dir()
                || wallet.file_name().to_string_lossy().starts_with('.')
            {
                continue;
            }
            for chain in fs::read_dir(wallet.path())? {
                let chain = chain?;
                if !chain.file_type()?.is_dir() {
                    continue;
                }
                for state in [OutboxState::Sent, OutboxState::Failed] {
                    let entries = match fs::read_dir(chain.path().join(state.dirname())) {
                        Ok(entries) => entries,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.into()),
                    };
                    for entry in entries {
                        let entry = entry?;
                        if !entry.file_type()?.is_dir() {
                            continue;
                        }
                        // An unreadable record is left unrepaired, as the sweep does,
                        // rather than keeping the whole wallet daemon from starting.
                        let path = entry.path().join("intent.json");
                        let staged =
                            fs::read(&path)
                                .map_err(|error| error.to_string())
                                .and_then(|bytes| {
                                    serde_json::from_slice::<StagedTx>(&bytes)
                                        .map_err(|error| error.to_string())
                                });
                        match staged {
                            Ok(staged) => self.reconcile_terminal_action(&OutboxEntry {
                                state,
                                staged,
                                dir: entry.path(),
                            })?,
                            Err(error) => tracing::warn!(
                                path = %path.display(), %error, "outbox.reconcile_entry_unreadable"
                            ),
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn reconcile_terminal_action(&self, entry: &OutboxEntry) -> Result<(), OutboxError> {
        let Some(action_id) = &entry.staged.action_id else {
            return Ok(());
        };
        if entry.state == OutboxState::Pending {
            return Ok(());
        }
        // A damaged id must not name a central path; skip it like an
        // unreadable intent.
        if !bloom_proto::is_valid_action_id(action_id) {
            tracing::warn!(id = %entry.staged.id, %action_id, "outbox.reconcile_action_id_invalid");
            return Ok(());
        }
        // The central transition also repairs status.json when its rename
        // already completed. Never infer a new action from the wallet id.
        self.transition_central_action(action_id, OutboxState::Pending, entry.state)?;
        if entry.state == OutboxState::Sent
            && let Err(error) = crate::tx_engine::repair_central_evm_result(self, entry)
        {
            // As at send time, the sent row stays the record.
            tracing::warn!(id = %entry.staged.id, %action_id, %error, "tx.central_result_unwritten");
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// Mirror a runtime-generated action artifact into the central outbox
    /// projection, when one is attached.
    pub fn write_central_action_artifact(
        &self,
        action_id: &str,
        state: OutboxState,
        file: &str,
        data: &[u8],
    ) -> Result<(), OutboxError> {
        if file != "approval_challenge.json" && file != "result.json" && file != "status.json" {
            return Err(OutboxError::Other(format!(
                "central artifact '{file}' is not runtime-writable"
            )));
        }
        if let Some(projection) = &self.inner.projection {
            projection
                .write_action_file(action_id, state.dirname(), file, data)
                .map_err(OutboxError::Other)?;
        }
        Ok(())
    }

    /// Read a runtime-generated action artifact from the central outbox
    /// projection, when one is attached.
    pub fn read_central_action_artifact(
        &self,
        action_id: &str,
        state: OutboxState,
        file: &str,
    ) -> Result<Option<Vec<u8>>, OutboxError> {
        if file != "approval_challenge.json" && file != "result.json" && file != "status.json" {
            return Err(OutboxError::Other(format!(
                "central artifact '{file}' is not runtime-readable"
            )));
        }
        if let Some(projection) = &self.inner.projection {
            match projection.read_action_file(action_id, state.dirname(), file) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.contains("not found") => Ok(None),
                Err(e) => Err(OutboxError::Other(e)),
            }
        } else {
            Ok(None)
        }
    }

    /// Mirror a runtime-generated pending action artifact into the central
    /// outbox projection, when one is attached.
    pub fn write_central_pending_artifact(
        &self,
        action_id: &str,
        file: &str,
        data: &[u8],
    ) -> Result<(), OutboxError> {
        self.write_central_action_artifact(action_id, OutboxState::Pending, file, data)
    }

    /// Move the central projected action, if a projection is attached.
    pub fn transition_central_action(
        &self,
        action_id: &str,
        from: OutboxState,
        to: OutboxState,
    ) -> Result<(), OutboxError> {
        if let Some(projection) = &self.inner.projection {
            projection
                .transition_action(action_id, from.dirname(), to.dirname())
                .map_err(OutboxError::Other)?;
        }
        Ok(())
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
        state: OutboxState,
    ) -> Result<PathBuf, OutboxError> {
        Ok(self.wallet_chain_dir(wallet, chain)?.join(state.dirname()))
    }

    /// Allocate a fresh id like `0001-tx`.
    pub fn allocate_id(&self) -> String {
        let mut g = self.inner.next_id.write();
        let id = *g;
        *g = id.wrapping_add(1);
        let suffix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() % 100_000)
            .unwrap_or(0);
        format!("{:04}-{:05}", id, suffix)
    }

    /// Persist a staged tx in `pending/<id>/` along with its derived
    /// artefacts. The caller owns plan.md / policy_check.json content.
    /// When a central outbox projection is attached, also stages a
    /// central action and stamps the returned `action_id` into
    /// `intent.json`.
    pub fn write_pending(&self, staged: &StagedTx, plan_md: &str) -> Result<PathBuf, OutboxError> {
        let mut staged = staged.clone();
        let execution_origin = staged.resolved_execution_origin();
        execution_origin.validate().map_err(OutboxError::Other)?;

        // Project to central outbox if a projection is wired.
        if let Some(proj) = &self.inner.projection {
            // A failed deployment can be submitted again with the same local
            // content ID. Give its new attempt a separate central history.
            let previous = match self.read(&staged.wallet, &staged.chain, &staged.id) {
                Ok(entry) => Some(entry),
                Err(OutboxError::NotFound(_)) => None,
                Err(error) => return Err(error),
            };
            let local_id = match previous.as_ref() {
                Some(entry) if entry.state == OutboxState::Failed => {
                    format!(
                        "{}-retry-{}",
                        staged.id,
                        entry.staged.action_id.as_deref().unwrap_or("legacy")
                    )
                }
                _ => staged.id.clone(),
            };
            let action_id = proj
                .allocate_action_id("evm", &local_id, &staged.wallet, staged.created_ms as u64)
                .map_err(OutboxError::Other)?;
            staged.action_id = Some(action_id.clone());

            let intent_json = serde_json::to_vec_pretty(&staged)?;
            let policy_check_json = serde_json::to_vec_pretty(&staged.policy_checks)?;
            proj.stage_action(
                &action_id,
                &intent_json,
                plan_md,
                &policy_check_json,
                CentralActionIdentity {
                    petal_id: &execution_origin.petal_id,
                    petal_digest: &execution_origin.petal_digest,
                    petal_version: &execution_origin.petal_version,
                },
            )
            .map_err(OutboxError::Other)?;
        }

        let dir = self
            .state_dir(&staged.wallet, &staged.chain, OutboxState::Pending)?
            .join(&staged.id);
        self.create_dir_durable(&dir)?;
        self.write_artefact(&dir, "plan.md", plan_md.as_bytes())?;
        self.write_artefact(
            &dir,
            "policy_check.json",
            &serde_json::to_vec_pretty(&staged.policy_checks)?,
        )?;
        // Publish the complete identity last; a retry can never observe a torn
        // intent and reinterpret an already-staged deployment as a new one.
        self.write_artefact(&dir, "intent.json", &serde_json::to_vec_pretty(&staged)?)?;
        Ok(dir)
    }

    /// Write a `nonce_conflict.json` artefact next to a pending tx, used
    /// when stage detects that `(from, nonce)` collides with an
    /// externally-observed pending tx in the mempool index. The pending
    /// dir must already exist (typically written by `write_pending`
    /// immediately before).
    pub fn write_nonce_conflict(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        body: &serde_json::Value,
    ) -> Result<PathBuf, OutboxError> {
        let dir = self
            .state_dir(wallet, chain, OutboxState::Pending)?
            .join(id);
        fs::create_dir_all(&dir)?;
        self.write_artefact(
            &dir,
            "nonce_conflict.json",
            &serde_json::to_vec_pretty(body)?,
        )?;
        Ok(dir.join("nonce_conflict.json"))
    }

    /// Write a `mev_risk.json` artefact next to a pending tx with the
    /// stage-time output of `bloom_mempool::heuristic::evaluate`. The
    /// pending dir must already exist (typically written by
    /// `write_pending` immediately before). Mirrors
    /// [`Self::write_nonce_conflict`].
    pub fn write_mev_risk(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        report: &bloom_mempool::MevRiskReport,
    ) -> Result<PathBuf, OutboxError> {
        let dir = self
            .state_dir(wallet, chain, OutboxState::Pending)?
            .join(id);
        fs::create_dir_all(&dir)?;
        self.write_artefact(&dir, "mev_risk.json", &serde_json::to_vec_pretty(report)?)?;
        Ok(dir.join("mev_risk.json"))
    }

    pub fn write_broadcast_attempt(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
        attempt: &BroadcastAttempt,
    ) -> Result<PathBuf, OutboxError> {
        let path = entry.dir.join(kind.marker_name());
        self.write_artefact(
            &entry.dir,
            kind.marker_name(),
            &serde_json::to_vec_pretty(attempt)?,
        )?;
        Ok(path)
    }

    pub fn read_broadcast_attempt(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
    ) -> Result<Option<BroadcastAttempt>, OutboxError> {
        let path = entry.dir.join(kind.marker_name());
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(path)?)?))
    }

    pub fn has_broadcast_attempt(&self, entry: &OutboxEntry) -> Result<bool, OutboxError> {
        for kind in BroadcastAttemptKind::ALL {
            if self.read_broadcast_attempt(entry, kind)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn write_broadcast_raw_tx(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
        raw: &[u8],
    ) -> Result<PathBuf, OutboxError> {
        self.write_artefact(&entry.dir, kind.raw_name(), raw)?;
        Ok(entry.dir.join(kind.raw_name()))
    }

    pub fn read_broadcast_raw_tx(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
        attempt: &BroadcastAttempt,
    ) -> Result<Vec<u8>, OutboxError> {
        let expected = kind.raw_name();
        if attempt.raw_tx_path != expected {
            return Err(OutboxError::InvalidId(format!(
                "broadcast raw path '{}' did not match expected '{}'",
                attempt.raw_tx_path, expected
            )));
        }
        let raw = fs::read(entry.dir.join(expected))?;
        let got = blake3::hash(&raw).to_hex().to_string();
        if got != attempt.raw_tx_blake3 {
            return Err(OutboxError::InvalidId(format!(
                "broadcast raw tx hash mismatch for {}",
                entry.staged.id
            )));
        }
        Ok(raw)
    }

    pub fn remove_broadcast_raw_tx(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
    ) -> Result<(), OutboxError> {
        let path = entry.dir.join(kind.raw_name());
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Retire a node-rejected attempt so a later write signs a new one
    /// instead of replaying it. Its marker stays as non-executable evidence
    /// at `<marker>.rejected-<tx hash>`, which the receipt reconciler still
    /// follows; the signing record is hidden and the raw bytes are deleted.
    pub fn set_aside_rejected_attempt(
        &self,
        entry: &OutboxEntry,
        kind: BroadcastAttemptKind,
        signing_record: &str,
    ) -> Result<(), OutboxError> {
        let Some(attempt) = self.read_broadcast_attempt(entry, kind)? else {
            return Ok(());
        };
        let suffix = format!("rejected-{}", attempt.tx_hash);
        // The marker moves after the signing record: until it does, a retry
        // replays the refused bytes and, refused again, finishes this. The
        // raw bytes go last; without a marker nothing reads them.
        for (name, retired) in [
            (signing_record, format!(".{signing_record}.{suffix}")),
            (
                kind.marker_name(),
                format!("{}.{suffix}", kind.marker_name()),
            ),
        ] {
            match fs::rename(entry.dir.join(name), entry.dir.join(retired)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.remove_broadcast_raw_tx(entry, kind)
    }

    pub fn broadcast_attempts_for_nonce(
        &self,
        query: SameNonceAttemptQuery<'_>,
    ) -> Result<Vec<(String, OutboxState, BroadcastAttemptKind, BroadcastAttempt)>, OutboxError>
    {
        let mut out = Vec::new();
        for state in [OutboxState::Pending, OutboxState::Sent, OutboxState::Failed] {
            let dir = self.state_dir(query.wallet, query.chain, state)?;
            if !dir.exists() {
                continue;
            }
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let id = entry.file_name().to_string_lossy().to_string();
                for kind in BroadcastAttemptKind::ALL {
                    if id == query.excluding_id && kind == query.excluding_kind {
                        continue;
                    }
                    let path = entry.path().join(kind.marker_name());
                    if !path.exists() {
                        continue;
                    }
                    let attempt: BroadcastAttempt = serde_json::from_slice(&fs::read(path)?)?;
                    if attempt.chain_id == query.chain_id
                        && attempt.nonce == query.nonce
                        && attempt.from.eq_ignore_ascii_case(query.from)
                    {
                        out.push((id.clone(), state, kind, attempt));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Return the highest nonce `addr` has reserved on this chain: every
    /// `pending/` entry, and every `sent/` entry with no mined receipt yet.
    /// Returns `None` when there are none.
    ///
    /// Called by `TxEngine::stage()` under a per-(wallet, chain, from) async mutex
    /// to compute the auto-increment next nonce when multiple txs are staged
    /// before any are broadcast (e.g. a DeFi `approve` → `swap` bundle, which
    /// must occupy consecutive nonces).
    ///
    /// This counts *every* pending entry for `addr`, whether or not it has
    /// broadcast yet — that is what keeps sequential staging contiguous. The
    /// hazard it creates (a staged-but-never-broadcast entry reserving a slot,
    /// so a later tx broadcasts into a gap that never fills and is stranded) is
    /// caught at broadcast time by the nonce-gap guard in
    /// [`TxEngine::assert_nonce_not_ahead_of_chain`], not here — reservation
    /// stays optimistic, broadcast stays safe. Callers that need an exact nonce
    /// bypass this entirely via the intent `nonce` override.
    ///
    /// Unmined `sent/` entries count because the RPC's pending nonce can lag
    /// a broadcast (load-balanced endpoints), and the next step of a
    /// multi-step Petal action is staged the moment the previous one
    /// broadcasts. Without them that step could take the nonce of a
    /// transaction already in flight and never be sendable. A sent entry
    /// that is mined (its nonce is below the chain's) or replaced at its
    /// nonce no longer raises the result; one that is stuck keeps its nonce
    /// until it is replaced or cancelled, as the explicit-nonce check in
    /// `TxEngine::stage()` already requires.
    pub fn highest_reserved_nonce(
        &self,
        wallet: &str,
        chain: &str,
        addr: alloy::primitives::Address,
    ) -> Result<Option<u64>, OutboxError> {
        let mut max_nonce: Option<u64> = None;
        for state in [OutboxState::Pending, OutboxState::Sent] {
            let dir = self.state_dir(wallet, chain, state)?;
            if !dir.exists() {
                continue;
            }
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let intent_path = entry.path().join("intent.json");
                if !intent_path.exists()
                    || (state == OutboxState::Sent && entry.path().join(RECEIPT_FILE).exists())
                {
                    continue;
                }
                // A concurrent pending → sent rename can move the entry after
                // the exists() check; the other state's walk counts it.
                let bytes = match fs::read(&intent_path) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                let staged: StagedTx = match serde_json::from_slice(&bytes) {
                    Ok(staged) => staged,
                    // sent/ is long-lived history: one unreadable row must not
                    // block every auto-nonce stage, as walk_all_sent skips it.
                    Err(error) if state == OutboxState::Sent => {
                        tracing::warn!(%error, path = %intent_path.display(), "outbox.reserved_nonce.skip_malformed_sent");
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                if staged.from.parse::<alloy::primitives::Address>().ok() == Some(addr) {
                    max_nonce = Some(max_nonce.map_or(staged.nonce, |m| m.max(staged.nonce)));
                }
            }
        }
        Ok(max_nonce)
    }

    /// Search for `id` across pending/sent/failed and return the first hit.
    /// Prefer [`Self::read_in_state`] when the caller knows where the entry
    /// is supposed to be — this method exists for diagnostics and is the
    /// reason fix #2 had to plumb state through confirm/replace/cancel.
    pub fn read(&self, wallet: &str, chain: &str, id: &str) -> Result<OutboxEntry, OutboxError> {
        for state in [OutboxState::Pending, OutboxState::Sent, OutboxState::Failed] {
            let dir = self.state_dir(wallet, chain, state)?.join(id);
            let intent = dir.join("intent.json");
            let bytes = match fs::read(&intent) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let mut staged: StagedTx = serde_json::from_slice(&bytes)?;
            // An entry in `failed/` can never be sent, whatever status a
            // crash before `transition_with_status` rewrote it left behind.
            if state == OutboxState::Failed
                && OutboxState::from_status(&staged.status) != OutboxState::Failed
            {
                staged.status = TxStatus::Failed;
            }
            if let Ok(bytes) = fs::read(dir.join(RECEIPT_FILE))
                && let Ok(receipt) = serde_json::from_slice::<MinedReceipt>(&bytes)
                && receipt.outcome == "cancelled"
            {
                staged.status = TxStatus::Cancelled;
            }
            return Ok(OutboxEntry { state, staged, dir });
        }
        Err(OutboxError::NotFound(id.into()))
    }

    /// Read `id` only if it currently lives in `expected`. Returns
    /// `NotFound` if the id doesn't exist in *that* state — even if it
    /// exists elsewhere — and `StateMismatch` if it lives in a different
    /// state. Callers that must guarantee a tx is still pending (confirm,
    /// replace, cancel) MUST use this rather than [`Self::read`].
    pub fn read_in_state(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        expected: OutboxState,
    ) -> Result<OutboxEntry, OutboxError> {
        let dir = self.state_dir(wallet, chain, expected)?.join(id);
        let intent = dir.join("intent.json");
        if intent.exists() {
            let staged: StagedTx = serde_json::from_slice(&fs::read(&intent)?)?;
            return Ok(OutboxEntry {
                state: expected,
                staged,
                dir,
            });
        }
        // Differentiate "exists in another state" vs "totally absent" so
        // callers (and humans reading errors) can tell which case it is.
        for other in [OutboxState::Pending, OutboxState::Sent, OutboxState::Failed] {
            if other == expected {
                continue;
            }
            let other_dir = self.state_dir(wallet, chain, other)?.join(id);
            if other_dir.join("intent.json").exists() {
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
        state: OutboxState,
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

    /// Move pending/<id> → <new_state>/<id> (atomic via fs::rename).
    /// When a central outbox projection is attached and the entry has an
    /// `action_id`, the central action is transitioned as well.
    pub fn transition(
        &self,
        entry: &OutboxEntry,
        new_state: OutboxState,
    ) -> Result<PathBuf, OutboxError> {
        if entry.state == new_state {
            self.reconcile_terminal_action(entry)?;
            return Ok(entry.dir.clone());
        }
        let target_parent = self.state_dir(&entry.staged.wallet, &entry.staged.chain, new_state)?;
        self.create_dir_durable(&target_parent)?;
        let target = target_parent.join(&entry.staged.id);
        // Preserve the previous attempt until both stores have transitioned.
        // Successful retries retain its files outside the live state scans.
        let previous = if target.exists() {
            let archive = target_parent
                .parent()
                .unwrap()
                .join("archive")
                .join(&entry.staged.id);
            self.create_dir_durable(&archive)?;
            let attempt = tempfile::Builder::new()
                .prefix("attempt-")
                .tempdir_in(&archive)?
                .keep();
            sync_dir(&archive)?;
            let backup = attempt.join("entry");
            fs::rename(&target, &backup)?;
            sync_dir(&attempt)?;
            sync_dir(&target_parent)?;
            Some(backup)
        } else {
            None
        };
        if let Err(error) = fs::rename(&entry.dir, &target) {
            if let Some(backup) = &previous {
                fs::rename(backup, &target)
                    .and_then(|()| sync_dir(&target_parent))
                    .map_err(|restore| OutboxError::Other(format!(
                    "wallet transition failed: {error}; previous record remains at {}: {restore}", backup.display()
                )))?;
            }
            return Err(error.into());
        }
        sync_dir(&target_parent)?;
        if let Some(source_parent) = entry.dir.parent() {
            sync_dir(source_parent)?;
        }

        // Project transition to central outbox.
        if let (Some(proj), Some(action_id)) = (&self.inner.projection, &entry.staged.action_id) {
            let from_str = match entry.state {
                OutboxState::Pending => "pending",
                OutboxState::Sent => "sent",
                OutboxState::Failed => "failed",
            };
            let to_str = match new_state {
                OutboxState::Pending => "pending",
                OutboxState::Sent => "sent",
                OutboxState::Failed => "failed",
            };
            if let Err(e) = proj.transition_action(action_id, from_str, to_str) {
                // Sync both parents so the rolled-back location survives.
                let rollback = fs::rename(&target, &entry.dir)
                    .and_then(|()| sync_dir(&target_parent))
                    .and_then(|()| entry.dir.parent().map_or(Ok(()), sync_dir));
                let rollback_detail = match rollback {
                    Ok(()) => match &previous {
                        Some(backup) => match fs::rename(backup, &target)
                            .and_then(|()| sync_dir(&target_parent))
                        {
                            Ok(()) => {
                                "wallet outbox transition and previous record restored".to_string()
                            }
                            Err(err) => format!(
                                "pending restored; previous record remains at {}: {err}",
                                backup.display()
                            ),
                        },
                        None => "wallet outbox transition rolled back".to_string(),
                    },
                    Err(err) => format!("wallet outbox rollback failed: {err}"),
                };
                return Err(OutboxError::Other(format!(
                    "central outbox transition failed for action {action_id} ({from_str}->{to_str}): {e}; {rollback_detail}"
                )));
            }
        }

        if matches!(new_state, OutboxState::Sent | OutboxState::Failed) {
            for kind in BroadcastAttemptKind::ALL {
                let _ = fs::remove_file(target.join(kind.raw_name()));
            }
        }

        Ok(target)
    }

    /// Public accessor for `<root>/<wallet>/<chain>/sent/<id>/`.
    /// Used by external scanners (e.g. `bump_scanner`) that need to write
    /// sibling artefacts next to a persisted sent entry.
    pub fn sent_dir(&self, wallet: &str, chain: &str, id: &str) -> Result<PathBuf, OutboxError> {
        Ok(self.state_dir(wallet, chain, OutboxState::Sent)?.join(id))
    }

    /// Walk every `<root>/<wallet>/<chain>/sent/<id>/` directory and
    /// return a `SentEntry` per entry whose `intent.json` parses and
    /// has a `tx_hash` set. Malformed entries are skipped with a
    /// `tracing::warn!`. This is best-effort and intended for
    /// background scanners.
    pub fn walk_all_sent(&self) -> Result<Vec<SentEntry>, OutboxError> {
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
                            tracing::warn!(error = %e, path = %sent.display(), "outbox.walk_sent.readdir_entry_failed");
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
                            tracing::warn!(path = %dir.display(), "outbox.walk_sent.skip_malformed")
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Write a sibling artefact file next to an existing sent entry.
    /// Creates the directory if needed (e.g. after an external
    /// `fs::rename` that didn't pre-create the target).
    pub fn write_sent_sibling(
        &self,
        entry: &SentEntry,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), OutboxError> {
        let dir = self.sent_dir(&entry.wallet, &entry.chain, &entry.id)?;
        fs::create_dir_all(&dir)?;
        self.write_artefact(&dir, name, bytes)?;
        Ok(())
    }

    /// `create_dir_all`, then sync every parent up to the outbox root so the
    /// new directories survive power loss.
    fn create_dir_durable(&self, dir: &Path) -> Result<(), OutboxError> {
        fs::create_dir_all(dir)?;
        for parent in dir.ancestors().skip(1) {
            sync_dir(parent)?;
            if parent == self.inner.root {
                break;
            }
        }
        Ok(())
    }

    pub fn write_artefact(&self, dir: &Path, name: &str, body: &[u8]) -> Result<(), OutboxError> {
        if name.contains('/') || name.contains('\\') {
            return Err(OutboxError::InvalidId(name.into()));
        }
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(body)?;
        temp.as_file().sync_all()?;
        temp.persist(dir.join(name)).map_err(|error| error.error)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Set `depends_on` on a still-pending entry by rewriting its
    /// `intent.json`. Used by the DeFi layer to record that a route must not
    /// broadcast until its preceding approve has mined successfully.
    pub fn set_pending_depends_on(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        dep_id: &str,
    ) -> Result<(), OutboxError> {
        let entry = self.read_in_state(wallet, chain, id, OutboxState::Pending)?;
        let mut staged = entry.staged;
        staged.depends_on = Some(dep_id.to_string());
        // intent.json holds the staged nonce: a torn rewrite would strand the entry.
        self.write_artefact(
            &entry.dir,
            "intent.json",
            &serde_json::to_vec_pretty(&staged)?,
        )?;
        Ok(())
    }

    /// Read the mined-outcome `receipt.json` for an entry in any state, if the
    /// reconciliation loop has written one yet.
    pub fn read_receipt(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<Option<MinedReceipt>, OutboxError> {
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

    /// Move an entry to the directory `status` belongs in and persist
    /// `status` in its intent. Only `status` changes: the intent is re-read
    /// after the move, so fields written since the caller's read survive. If
    /// the process dies between the move and the rewrite, [`Self::read`]
    /// reports the entry as failed.
    pub(crate) fn transition_with_status(
        &self,
        entry: &OutboxEntry,
        status: TxStatus,
    ) -> Result<PathBuf, OutboxError> {
        let new_dir = self.transition(entry, OutboxState::from_status(&status))?;
        let mut staged: StagedTx = serde_json::from_slice(&fs::read(new_dir.join("intent.json"))?)?;
        staged.status = status;
        self.write_artefact(
            &new_dir,
            "intent.json",
            &serde_json::to_vec_pretty(&staged)?,
        )?;
        Ok(new_dir)
    }

    /// Take the outbox lifecycle lock (see [`LIFECYCLE_LOCK_FILE`]). It is a
    /// file lock, so it also excludes other processes using this outbox.
    pub fn lock_lifecycle(&self) -> Result<LifecycleLock, OutboxError> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.inner.root.join(LIFECYCLE_LOCK_FILE))?;
        file.lock_exclusive()?;
        Ok(LifecycleLock(file))
    }

    /// Move a pending entry to failed/ as cancelled, only if it is provably
    /// unsigned. A possibly signed entry stays pending, because its
    /// transaction can still land and its nonce must not be reused.
    pub fn cancel(&self, wallet: &str, chain: &str, id: &str) -> Result<(), OutboxError> {
        let _lock = self.lock_lifecycle()?;
        let entry = self.read_in_state(wallet, chain, id, OutboxState::Pending)?;
        let batches = self.batch_index();
        if self.possibly_signed(&entry, &batches) {
            let evidence = if cancel_attempted(&entry) {
                SigningEvidence::Cancel
            } else if self.possibly_signed(&entry, &BatchIndex::default()) {
                SigningEvidence::Entry
            } else if let Some(refs) = batches.covering(&entry.staged) {
                SigningEvidence::Batch {
                    ordered_refs: refs.to_vec(),
                }
            } else {
                SigningEvidence::UnreadableBatch
            };
            return Err(OutboxError::PossiblySigned {
                wallet: wallet.into(),
                id: id.into(),
                tx_hash: recorded_hash(&entry),
                evidence,
            });
        }
        let new_dir = self.transition_with_status(&entry, TxStatus::Cancelled)?;
        self.write_artefact(&new_dir, "cancel.txt", b"cancelled by user")?;
        Ok(())
    }

    /// Read every dispatched batch signing state once.
    pub fn batch_index(&self) -> BatchIndex {
        let mut index = BatchIndex::default();
        let dir = self.inner.root.join(BATCH_SIGNING_STATE_DIR);
        let batches = match fs::read_dir(&dir) {
            Ok(batches) => batches,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return index,
            Err(error) => {
                tracing::warn!(path = %dir.display(), %error, "outbox.batch_state_unreadable");
                index.unreadable = true;
                return index;
            }
        };
        for batch in batches {
            let path = match batch {
                Ok(batch) => batch.path().join(SIGNING_STATE_FILE),
                Err(error) => {
                    tracing::warn!(path = %dir.display(), %error, "outbox.batch_state_unreadable");
                    index.unreadable = true;
                    continue;
                }
            };
            // Stray files beside the batch directories are not batch states.
            if !path.parent().is_some_and(Path::is_dir) {
                continue;
            }
            let state = match fs::read(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => Err(error.to_string()),
                Ok(bytes) => serde_json::from_slice::<BatchStateSummary>(&bytes)
                    .map_err(|error| error.to_string()),
            };
            let state = match state {
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "outbox.batch_state_unreadable");
                    index.unreadable = true;
                    continue;
                }
            };
            if !state.sign_dispatched {
                continue;
            }
            let digests_match = state.ordered_payload_digests.len() == state.ordered_refs.len();
            let refs = state
                .ordered_refs
                .iter()
                .map(|child| format!("{}:{}", child.chain, child.id))
                .collect::<Vec<_>>();
            for (position, child) in state.ordered_refs.into_iter().enumerate() {
                let digest = digests_match
                    .then(|| {
                        serde_json::from_value(state.ordered_payload_digests[position].clone()).ok()
                    })
                    .flatten();
                index
                    .dispatched
                    .entry((state.wallet.clone(), child.chain, child.id))
                    .or_default()
                    .push((digest, refs.clone()));
            }
        }
        index
    }

    /// Whether an entry is not provably unsigned: it records a hash, any
    /// broadcast attempt or signed raw transaction, a dispatched signing
    /// request of its own, or a dispatched batch signing request that covers
    /// this attempt. Anything that cannot be read counts as signed.
    pub fn possibly_signed(&self, entry: &OutboxEntry, batches: &BatchIndex) -> bool {
        entry.staged.tx_hash.is_some()
            || BroadcastAttemptKind::ALL.iter().any(|kind| {
                may_exist(&entry.dir.join(kind.marker_name()))
                    || may_exist(&entry.dir.join(kind.raw_name()))
            })
            || signing_dispatched(&entry.dir.join(SIGNING_STATE_FILE))
            || batches.covers(&entry.staged)
    }

    /// Pending entries whose expiry has passed and that are provably
    /// unsigned, read without changing anything, so a caller can tell whether
    /// a sweep would do any work. An entry that cannot be read is skipped.
    pub fn expired_pending(&self, now_ms: u128) -> Result<Vec<OutboxEntry>, OutboxError> {
        let batches = self.batch_index();
        let mut expired = Vec::new();
        let skip = |path: &Path, error: &dyn std::fmt::Display| {
            tracing::warn!(path = %path.display(), %error, "outbox.sweep_entry_unreadable");
        };
        let wallets = match fs::read_dir(&self.inner.root) {
            Ok(wallets) => wallets,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(expired),
            Err(error) => return Err(error.into()),
        };
        for w in wallets {
            let Ok(w) = w else { continue };
            if w.file_name().into_string().is_err() || !w.path().is_dir() {
                continue;
            }
            let chains = match fs::read_dir(w.path()) {
                Ok(chains) => chains,
                Err(error) => {
                    skip(&w.path(), &error);
                    continue;
                }
            };
            for c in chains.flatten() {
                let pending = c.path().join("pending");
                if c.file_name().into_string().is_err() || !pending.is_dir() {
                    continue;
                }
                let entries = match fs::read_dir(&pending) {
                    Ok(entries) => entries,
                    Err(error) => {
                        skip(&pending, &error);
                        continue;
                    }
                };
                for ent in entries.flatten() {
                    let intent_path = ent.path().join("intent.json");
                    if !may_exist(&intent_path) {
                        continue;
                    }
                    let staged = fs::read(&intent_path)
                        .map_err(|error| error.to_string())
                        .and_then(|bytes| {
                            serde_json::from_slice::<StagedTx>(&bytes)
                                .map_err(|error| error.to_string())
                        });
                    let staged = match staged {
                        Ok(staged) => staged,
                        Err(error) => {
                            skip(&intent_path, &error);
                            continue;
                        }
                    };
                    if staged.expires_ms == 0 || now_ms < staged.expires_ms {
                        continue;
                    }
                    let entry = OutboxEntry {
                        state: OutboxState::Pending,
                        staged,
                        dir: ent.path(),
                    };
                    // A possibly signed transaction can still land after its
                    // stage TTL. Keep it pending so a confirm retry reconciles it.
                    if !self.possibly_signed(&entry, &batches) {
                        expired.push(entry);
                    }
                }
            }
        }
        Ok(expired)
    }

    /// Move expired, provably unsigned pending entries to failed/. Possibly
    /// signed entries stay pending for reconciliation.
    pub fn sweep_expired(&self, now_ms: u128) -> Result<usize, OutboxError> {
        let selected = self.expired_pending(now_ms)?;
        self.retire_expired(selected, now_ms)
    }

    /// Mark failed entries that may have been signed. This Bloom never moves
    /// such an entry to failed/, but Bloom 0.4.1 and earlier did (the expiry
    /// sweep and discards read no signing evidence), and so does a rollback to
    /// such a release. Moving them back to pending could clash with a nonce
    /// reused since, so each gets `signing_unknown.json` saying how to check
    /// its outcome before anyone retries the payment or reuses its nonce.
    /// Returns the entries newly marked.
    pub fn mark_possibly_signed_failed(&self) -> Result<Vec<OutboxEntry>, OutboxError> {
        let mut batches = self.batch_index();
        // An unreadable batch state "covers" every entry; that is enough to
        // keep a pending entry, but would mark every failed one.
        batches.unreadable = false;
        let mut marked = Vec::new();
        let wallets = match fs::read_dir(&self.inner.root) {
            Ok(wallets) => wallets,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(marked),
            Err(error) => return Err(error.into()),
        };
        for wallet in wallets.flatten() {
            let Ok(chains) = fs::read_dir(wallet.path()) else {
                continue;
            };
            for chain in chains.flatten() {
                let Ok(entries) = fs::read_dir(chain.path().join("failed")) else {
                    continue;
                };
                for dir in entries.flatten().map(|entry| entry.path()) {
                    if may_exist(&dir.join(SIGNING_UNKNOWN_FILE)) {
                        continue;
                    }
                    let Some(staged) = fs::read(dir.join("intent.json"))
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<StagedTx>(&bytes).ok())
                    else {
                        continue;
                    };
                    let entry = OutboxEntry {
                        state: OutboxState::Failed,
                        staged,
                        dir,
                    };
                    if !self.possibly_signed(&entry, &batches) && !cancel_attempted(&entry) {
                        continue;
                    }
                    let record = serde_json::to_vec_pretty(&signing_unknown_record(&entry))?;
                    match self.write_artefact(&entry.dir, SIGNING_UNKNOWN_FILE, &record) {
                        Ok(()) => marked.push(entry),
                        Err(error) => {
                            tracing::warn!(path = %entry.dir.display(), %error, "outbox.signing_unknown_mark_failed")
                        }
                    }
                }
            }
        }
        Ok(marked)
    }

    /// Recheck and move entries [`Self::expired_pending`] selected. Signing
    /// may have dispatched since the selection, so the final check and the
    /// move happen under the lock signing holds while it records a dispatch.
    fn retire_expired(
        &self,
        selected: Vec<OutboxEntry>,
        now_ms: u128,
    ) -> Result<usize, OutboxError> {
        if selected.is_empty() {
            return Ok(0);
        }
        let _lock = self.lock_lifecycle()?;
        let batches = self.batch_index();
        let mut swept = 0;
        for selected in selected {
            let staged = &selected.staged;
            let Ok(entry) = self.read_in_state(
                &staged.wallet,
                &staged.chain,
                &staged.id,
                OutboxState::Pending,
            ) else {
                continue;
            };
            if self.possibly_signed(&entry, &batches) {
                tracing::info!(id = %staged.id, wallet = %staged.wallet, chain = %staged.chain, "outbox.sweep_kept_possibly_signed");
                continue;
            }
            match self.transition_with_status(&entry, TxStatus::Failed) {
                Ok(dir) => {
                    swept += 1;
                    if let Err(e) =
                        self.write_artefact(&dir, "expired.txt", b"expired before approval")
                    {
                        tracing::warn!(
                            id = %staged.id,
                            wallet = %staged.wallet,
                            chain = %staged.chain,
                            error = %e,
                            "outbox.sweep_expired_marker_failed"
                        );
                    }
                    tracing::debug!(
                        id = %staged.id,
                        wallet = %staged.wallet,
                        chain = %staged.chain,
                        expired_at = staged.expires_ms,
                        now_ms,
                        "outbox.sweep_expired"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        id = %staged.id,
                        wallet = %staged.wallet,
                        chain = %staged.chain,
                        error = %e,
                        "outbox.sweep_transition_failed"
                    );
                }
            }
        }
        Ok(swept)
    }

    /// Sum the structured valuation of every staged tx for `wallet` whose
    /// `created_ms >= since_ms`, across all chains and the Pending and Sent
    /// states. Failed outbox entries and terminal unsuccessful transaction
    /// statuses are excluded.
    ///
    /// Used by the policy engine to enforce `caps.per_day_usd`. We
    /// include pending entries (not just sent) on purpose: a pending
    /// stage represents committed user intent and should count
    /// against the rolling cap, otherwise stacking many pending
    /// stages becomes a trivial bypass.
    ///
    /// Legacy entries that only contain the old floating-point `usd_value`
    /// field make the rolling ledger unavailable because that field was not
    /// bound to an asset or amount and may have originated from an untrusted
    /// hint. This fails closed for policies that require a trustworthy cap.
    pub fn sum_usd_since(
        &self,
        wallet: &str,
        since_ms: u128,
        exclude_action: Option<(&str, &str)>,
    ) -> Result<f64, OutboxError> {
        Self::validate_segment(wallet).map_err(|_| OutboxError::InvalidWallet(wallet.into()))?;
        let wallet_dir = self.inner.root.join(wallet);
        if !wallet_dir.exists() {
            return Ok(0.0);
        }
        let mut total = 0.0f64;
        for c in fs::read_dir(&wallet_dir)? {
            let c = c?;
            if !c.file_type()?.is_dir() {
                continue;
            }
            for state in [OutboxState::Pending, OutboxState::Sent] {
                let state_dir = c.path().join(state.dirname());
                if !state_dir.exists() {
                    continue;
                }
                for ent in fs::read_dir(&state_dir)? {
                    let ent = ent?;
                    let intent_path = ent.path().join("intent.json");
                    if !intent_path.exists() {
                        continue;
                    }
                    let staged: StagedTx = serde_json::from_slice(&fs::read(&intent_path)?)?;
                    if staged.created_ms < since_ms {
                        continue;
                    }
                    if exclude_action
                        .is_some_and(|(chain, id)| staged.chain == chain && staged.id == id)
                        || matches!(
                            staged.status,
                            TxStatus::Reverted | TxStatus::Failed | TxStatus::Cancelled
                        )
                    {
                        continue;
                    }
                    let Some(quote) = staged.valuation else {
                        if staged.usd_value.is_some() {
                            return Err(OutboxError::UnknownValuation(
                                ent.path().display().to_string(),
                            ));
                        }
                        continue;
                    };
                    if quote.usd_micro >= 0 {
                        total += quote.usd_micro as f64 / 1_000_000.0;
                    }
                }
            }
        }
        Ok(total)
    }
}

/// Parse a single `<root>/<wallet>/<chain>/sent/<id>/intent.json` into a
/// [`SentEntry`]. Returns `None` if the file can't be parsed or is missing
/// required fields (no `tx_hash`, unparseable addresses, no fee fields).
fn parse_sent_entry(
    wallet: &str,
    chain: &str,
    dir: &Path,
    intent_path: &Path,
) -> Option<SentEntry> {
    let bytes = fs::read(intent_path).ok()?;
    let staged: StagedTx = serde_json::from_slice(&bytes).ok()?;
    let hash_str = staged.tx_hash.as_deref()?; // skip if no hash
    let hash: alloy::primitives::B256 = hash_str.parse().ok()?;
    let from: alloy::primitives::Address = staged.from.parse().ok()?;
    let to = match staged.transaction_kind().ok()? {
        alloy::primitives::TxKind::Call(address) => Some(address),
        alloy::primitives::TxKind::Create => None,
    };
    let value: alloy::primitives::U256 = staged.value_wei.parse().ok()?;
    let fees = if let Some(mfp) = staged.max_fee_per_gas.as_deref() {
        let max_fee_per_gas = mfp.parse::<u128>().ok()?;
        let max_priority_fee_per_gas = staged
            .max_priority_fee_per_gas
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(0);
        bloom_mempool::TxFees::Eip1559 {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }
    } else {
        let gp = staged.gas_price.as_deref()?;
        bloom_mempool::TxFees::Legacy {
            gas_price: gp.parse::<u128>().ok()?,
        }
    };
    // intent.json is written once at entry creation and never modified;
    // its mtime is therefore a stable proxy for when the tx was sent.
    // The directory's mtime is unsuitable because BumpScanner writes
    // sibling artefacts (bump.tx, cancel.tx, bump_advice.json) into the
    // same dir on every scan, which would reset dwell-based stuck
    // detection.
    let sent_at = fs::metadata(dir.join("intent.json"))
        .ok()
        .and_then(|m| m.modified().ok())
        .unwrap_or_else(std::time::SystemTime::now);
    // The mined outcome is recorded as a `receipt.json` sibling (the write-once
    // intent.json is never mutated). Treat either signal as mined.
    let mined = dir.join(RECEIPT_FILE).exists()
        || matches!(staged.status, TxStatus::Success | TxStatus::Reverted);
    Some(SentEntry {
        wallet: wallet.to_string(),
        chain: chain.to_string(),
        id: staged.id,
        hash,
        from,
        to,
        value,
        data: staged.data_hex,
        nonce: staged.nonce,
        fees,
        sent_at,
        mined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_proto::TxStatus;

    fn fake_staged(id: &str) -> StagedTx {
        StagedTx {
            id: id.into(),
            wallet: "alice".into(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: "0x0000000000000000000000000000000000000001".into(),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21000,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 0,
            expires_ms: 0,
            status: TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::Unknown,
            tx_hash: None,
            token: None,
            nft: None,
            call: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        }
    }

    #[test]
    fn write_read_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("0001-test");
        ob.write_pending(&staged, "# plan").unwrap();
        let read = ob.read("alice", "anvil", "0001-test").unwrap();
        assert_eq!(read.staged.id, "0001-test");
        assert_eq!(read.state, OutboxState::Pending);
    }

    #[test]
    fn set_pending_depends_on_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        ob.write_pending(&fake_staged("route"), "# plan").unwrap();
        ob.set_pending_depends_on("alice", "anvil", "route", "approve")
            .unwrap();
        let read = ob.read("alice", "anvil", "route").unwrap();
        assert_eq!(read.staged.depends_on.as_deref(), Some("approve"));
    }

    #[test]
    fn read_receipt_reflects_written_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let mut staged = fake_staged("dep");
        staged.tx_hash = Some(format!("{:#x}", alloy::primitives::B256::repeat_byte(7)));
        // parse_sent_entry requires a fee field + tx_hash to surface the entry.
        staged.max_fee_per_gas = Some("100".into());
        staged.max_priority_fee_per_gas = Some("10".into());
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "dep").unwrap();
        ob.transition(&entry, OutboxState::Sent).unwrap();
        // No receipt yet.
        assert!(ob.read_receipt("alice", "anvil", "dep").unwrap().is_none());
        // Walk sees it as not-yet-mined.
        assert!(!ob.walk_all_sent().unwrap()[0].mined);
        // Write a success receipt → read_receipt + mined both reflect it.
        let rec = MinedReceipt {
            outcome: "success".into(),
            tx_hash: staged.tx_hash.clone().unwrap(),
            block_number: Some(123),
            contract_address: None,
            revert_reason: None,
        };
        let se = &ob.walk_all_sent().unwrap()[0];
        ob.write_sent_sibling(se, RECEIPT_FILE, &serde_json::to_vec(&rec).unwrap())
            .unwrap();
        let got = ob.read_receipt("alice", "anvil", "dep").unwrap().unwrap();
        assert!(got.is_success());
        assert!(ob.walk_all_sent().unwrap()[0].mined);
    }

    #[test]
    fn transition_pending_to_sent() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("a");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "a").unwrap();
        let _new_dir = ob.transition(&entry, OutboxState::Sent).unwrap();
        let after = ob.read("alice", "anvil", "a").unwrap();
        assert_eq!(after.state, OutboxState::Sent);
    }

    #[test]
    fn artefact_survives_transition_to_sent() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("art");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "art").unwrap();
        ob.write_artefact(&entry.dir, "review_intent.json", b"{\"title\":\"x\"}")
            .unwrap();
        // pending → sent renames the dir; the artifact must ride along.
        ob.transition(&entry, OutboxState::Sent).unwrap();
        let sent_dir = ob.sent_dir("alice", "anvil", "art").unwrap();
        let body = std::fs::read(sent_dir.join("review_intent.json")).unwrap();
        assert_eq!(body, b"{\"title\":\"x\"}");
    }

    #[test]
    fn highest_reserved_nonce_auto_increments_over_all_pending() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let from: alloy::primitives::Address = "0x0000000000000000000000000000000000000001"
            .parse()
            .unwrap();

        // No pending entries → no reservation (caller falls back to chain nonce).
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            None
        );

        // Every pending entry counts, broadcast or not — a bundle staged before
        // any broadcast (approve at 0, swap at 1) must keep consecutive nonces.
        let mut a = fake_staged("0001-a");
        a.nonce = 0;
        ob.write_pending(&a, "# plan").unwrap();
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            Some(0)
        );
        let mut b = fake_staged("0002-b");
        b.nonce = 1;
        ob.write_pending(&b, "# plan").unwrap();
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            Some(1),
            "reservation advances so the next stage gets nonce 2"
        );
    }

    /// bloom#217: an approve broadcasts (pending → sent) and the next step is
    /// staged at once, while the RPC's pending nonce may not include it yet.
    /// The sent entry keeps its nonce until it has a mined receipt.
    #[test]
    fn highest_reserved_nonce_counts_sent_entries_until_mined() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let from: alloy::primitives::Address = "0x0000000000000000000000000000000000000001"
            .parse()
            .unwrap();
        let mut approve = fake_staged("0017-approve");
        approve.nonce = 5;
        ob.write_pending(&approve, "# plan").unwrap();
        let pending = ob.read("alice", "anvil", "0017-approve").unwrap();
        let sent_dir = ob.transition_with_status(&pending, TxStatus::Sent).unwrap();
        assert_eq!(
            ob.read("alice", "anvil", "0017-approve").unwrap().state,
            OutboxState::Sent
        );
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            Some(5),
            "the in-flight approve holds nonce 5, so the deposit gets 6"
        );

        // Other senders' entries never count.
        let other: alloy::primitives::Address = "0x0000000000000000000000000000000000000002"
            .parse()
            .unwrap();
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", other).unwrap(),
            None
        );

        // Once mined, the chain nonce covers it and the entry stops counting.
        fs::write(sent_dir.join(RECEIPT_FILE), b"{}").unwrap();
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            None
        );
    }

    /// One unreadable unmined sent/ row must not block every auto-nonce stage.
    #[test]
    fn highest_reserved_nonce_skips_an_unreadable_sent_entry() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let from: alloy::primitives::Address = "0x0000000000000000000000000000000000000001"
            .parse()
            .unwrap();
        let mut ok = fake_staged("0001-ok");
        ok.nonce = 3;
        ob.write_pending(&ok, "# plan").unwrap();
        let broken = ob.state_dir("alice", "anvil", OutboxState::Sent).unwrap();
        let broken = broken.join("0002-broken");
        fs::create_dir_all(&broken).unwrap();
        fs::write(broken.join("intent.json"), b"{not json").unwrap();
        assert_eq!(
            ob.highest_reserved_nonce("alice", "anvil", from).unwrap(),
            Some(3)
        );

        // An unreadable pending entry may hold a live nonce, so it still fails.
        let pending = ob
            .state_dir("alice", "anvil", OutboxState::Pending)
            .unwrap();
        fs::write(pending.join("0001-ok").join("intent.json"), b"{not json").unwrap();
        assert!(ob.highest_reserved_nonce("alice", "anvil", from).is_err());
    }

    #[test]
    fn broadcast_attempt_and_raw_tx_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("attempt");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "attempt").unwrap();
        let raw = b"\x02\xc0";
        let attempt = BroadcastAttempt {
            schema: "bloom.broadcast_attempted.v1".into(),
            tx_hash: "0xabababababababababababababababababababababababababababababababab".into(),
            raw_tx_blake3: blake3::hash(raw).to_hex().to_string(),
            raw_tx_path: BroadcastAttemptKind::Confirm.raw_name().into(),
            from: staged.from.clone(),
            to: staged.to.clone(),
            nonce: staged.nonce,
            chain_id: staged.chain_id,
            created_ms: 1,
            transport: BroadcastTransport::PublicRpc,
            private_provider: None,
        };

        ob.write_broadcast_raw_tx(&entry, BroadcastAttemptKind::Confirm, raw)
            .unwrap();
        ob.write_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm, &attempt)
            .unwrap();

        let read = ob
            .read_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm)
            .unwrap()
            .unwrap();
        assert_eq!(read.tx_hash, attempt.tx_hash);
        let read_raw = ob
            .read_broadcast_raw_tx(&entry, BroadcastAttemptKind::Confirm, &read)
            .unwrap();
        assert_eq!(read_raw, raw);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(entry.dir.join("raw_tx"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn broadcast_raw_tx_is_removed_on_transition() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("raw-cleanup");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "raw-cleanup").unwrap();
        ob.write_broadcast_raw_tx(&entry, BroadcastAttemptKind::Confirm, b"\x01")
            .unwrap();
        ob.transition(&entry, OutboxState::Sent).unwrap();
        let sent_dir = ob.sent_dir("alice", "anvil", "raw-cleanup").unwrap();
        assert!(!sent_dir.join("raw_tx").exists());
    }

    #[test]
    fn outbox_cancel_local_discard_does_not_write_broadcast_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        ob.write_pending(&fake_staged("local-cancel"), "p").unwrap();
        ob.cancel("alice", "anvil", "local-cancel").unwrap();
        let entry = ob.read("alice", "anvil", "local-cancel").unwrap();
        assert_eq!(entry.state, OutboxState::Failed);
        assert!(!entry.dir.join("broadcast_attempted.json").exists());
        assert!(!entry.dir.join("raw_tx").exists());
    }

    #[test]
    fn outbox_cancel_local_discard_requires_pending() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        ob.write_pending(&fake_staged("sent-cancel"), "p").unwrap();
        let entry = ob.read("alice", "anvil", "sent-cancel").unwrap();
        ob.transition(&entry, OutboxState::Sent).unwrap();

        let err = ob.cancel("alice", "anvil", "sent-cancel").unwrap_err();
        assert!(matches!(err, OutboxError::StateMismatch { .. }));
        let entry = ob.read("alice", "anvil", "sent-cancel").unwrap();
        assert_eq!(entry.state, OutboxState::Sent);
    }

    #[test]
    fn broadcast_attempts_for_nonce_finds_other_kind_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("same-id");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "same-id").unwrap();
        let attempt = BroadcastAttempt {
            schema: "bloom.broadcast_attempted.v1".into(),
            tx_hash: "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".into(),
            raw_tx_blake3: blake3::hash(b"x").to_hex().to_string(),
            raw_tx_path: BroadcastAttemptKind::Replacement.raw_name().into(),
            from: staged.from.clone(),
            to: staged.to.clone(),
            nonce: staged.nonce,
            chain_id: staged.chain_id,
            created_ms: 1,
            transport: BroadcastTransport::PublicRpc,
            private_provider: None,
        };
        ob.write_broadcast_attempt(&entry, BroadcastAttemptKind::Replacement, &attempt)
            .unwrap();

        let hits = ob
            .broadcast_attempts_for_nonce(SameNonceAttemptQuery {
                wallet: "alice",
                chain: "anvil",
                from: &staged.from,
                chain_id: staged.chain_id,
                nonce: staged.nonce,
                excluding_id: "same-id",
                excluding_kind: BroadcastAttemptKind::Confirm,
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].2, BroadcastAttemptKind::Replacement);
    }

    #[test]
    fn cancel_moves_to_failed() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        ob.write_pending(&fake_staged("c"), "p").unwrap();
        ob.cancel("alice", "anvil", "c").unwrap();
        let after = ob.read("alice", "anvil", "c").unwrap();
        assert_eq!(after.state, OutboxState::Failed);
        assert_eq!(after.staged.status, TxStatus::Cancelled);
    }

    #[test]
    fn invalid_wallet_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        assert!(ob.wallet_chain_dir("../etc", "anvil").is_err());
    }

    #[test]
    fn sweep_expires() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let mut s = fake_staged("x");
        s.expires_ms = 100;
        ob.write_pending(&s, "p").unwrap();
        let n = ob.sweep_expired(200).unwrap();
        assert_eq!(n, 1);
        let entry = ob.read("alice", "anvil", "x").unwrap();
        assert_eq!(entry.state, OutboxState::Failed);
        // The status has to move with the directory, or a reader cannot tell
        // an expired entry from one still waiting for approval.
        assert_eq!(entry.staged.status, TxStatus::Failed);
        assert!(entry.dir.join("expired.txt").exists());
    }

    /// Entries that leave the pending queue for `failed/` must read as
    /// terminal: left as `pending` or `sent`, a Petal polling the entry waits
    /// for a transaction that can never be sent. A user cancel reads
    /// `cancelled`; everything else reads `failed`. The real policy-denial
    /// producer is covered by `policy_hard_deny_blocks_confirm_and_marks_failed`.
    #[test]
    fn every_producer_that_leaves_the_pending_queue_records_why() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();

        ob.write_pending(&fake_staged("cancelled"), "p").unwrap();
        ob.cancel("alice", "anvil", "cancelled").unwrap();

        let mut expired = fake_staged("expired");
        expired.expires_ms = 100;
        ob.write_pending(&expired, "p").unwrap();
        assert_eq!(ob.sweep_expired(200).unwrap(), 1);

        // A field written after the caller's read survives the rewrite.
        ob.write_pending(&fake_staged("denied"), "p").unwrap();
        let entry = ob.read("alice", "anvil", "denied").unwrap();
        ob.set_pending_depends_on("alice", "anvil", "denied", "dep-1")
            .unwrap();
        ob.transition_with_status(&entry, TxStatus::Failed).unwrap();

        // A crash after the move, before the status rewrite: from pending,
        // and from sent (a cancel replacement moves a sent entry).
        ob.write_pending(&fake_staged("crashed"), "p").unwrap();
        let entry = ob.read("alice", "anvil", "crashed").unwrap();
        ob.transition(&entry, OutboxState::Failed).unwrap();
        let mut sent = fake_staged("replaced");
        ob.write_pending(&sent, "p").unwrap();
        let entry = ob.read("alice", "anvil", "replaced").unwrap();
        let dir = ob.transition(&entry, OutboxState::Sent).unwrap();
        sent.status = TxStatus::Sent;
        ob.write_artefact(&dir, "intent.json", &serde_json::to_vec(&sent).unwrap())
            .unwrap();
        let entry = ob.read("alice", "anvil", "replaced").unwrap();
        ob.transition(&entry, OutboxState::Failed).unwrap();

        assert_eq!(
            ob.read("alice", "anvil", "denied")
                .unwrap()
                .staged
                .depends_on
                .as_deref(),
            Some("dep-1")
        );
        for (id, expected) in [
            ("cancelled", TxStatus::Cancelled),
            ("expired", TxStatus::Failed),
            ("denied", TxStatus::Failed),
            ("crashed", TxStatus::Failed),
            ("replaced", TxStatus::Failed),
        ] {
            let entry = ob.read("alice", "anvil", id).unwrap();
            assert_eq!(
                (entry.state, entry.staged.status),
                (OutboxState::Failed, expected),
                "{id}"
            );
            assert_eq!(entry.dir.join("cancel.txt").exists(), id == "cancelled");
        }
    }

    fn write_expired(ob: &Outbox, id: &str) -> PathBuf {
        let mut staged = fake_staged(id);
        staged.expires_ms = 100;
        ob.write_pending(&staged, "p").unwrap()
    }

    fn write_batch(root: &Path, name: &str, body: serde_json::Value) {
        let batch = root.join(BATCH_SIGNING_STATE_DIR).join(name);
        fs::create_dir_all(&batch).unwrap();
        fs::write(batch.join(SIGNING_STATE_FILE), body.to_string()).unwrap();
    }

    /// The transaction behind a possibly signed entry can still land after
    /// the stage TTL, so the sweep must leave it pending for reconciliation.
    /// Only a provably unsigned entry is moved to failed/.
    #[test]
    fn sweep_keeps_possibly_signed_entries_pending() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let mut kept = Vec::new();
        for kind in BroadcastAttemptKind::ALL {
            let id = format!("marker-{}", kind.marker_name());
            fs::write(write_expired(&ob, &id).join(kind.marker_name()), "{}").unwrap();
            kept.push(id);
            // Raw bytes are written before the attempt marker.
            let id = format!("raw-{}", kind.raw_name());
            fs::write(write_expired(&ob, &id).join(kind.raw_name()), "signed").unwrap();
            kept.push(id);
        }
        let mut hashed = fake_staged("hashed");
        hashed.expires_ms = 100;
        hashed.tx_hash = Some("0x11".into());
        ob.write_pending(&hashed, "p").unwrap();
        kept.push("hashed".into());
        for (id, state) in [
            ("dispatched", r#"{"sign_dispatched":true}"#),
            ("corrupt", "{"),
        ] {
            fs::write(write_expired(&ob, id).join(SIGNING_STATE_FILE), state).unwrap();
            kept.push(id.into());
        }
        fs::create_dir(write_expired(&ob, "state-is-dir").join(SIGNING_STATE_FILE)).unwrap();
        kept.push("state-is-dir".into());

        // Batch membership is by attempt: the payload digest must match, and
        // a legacy state without digests stays conservative.
        let digest = crate::tx_engine::staged_payload_digest(&fake_staged("x")).unwrap();
        let mut other = fake_staged("x");
        other.nonce = 9;
        let old_digest = crate::tx_engine::staged_payload_digest(&other).unwrap();
        for id in ["batched", "legacy-batched", "retried"] {
            write_expired(&ob, id);
        }
        kept.extend(["batched".into(), "legacy-batched".into()]);
        write_batch(
            dir.path(),
            "current",
            serde_json::json!({"wallet":"alice","sign_dispatched":true,
                "ordered_refs":[{"chain":"anvil","id":"batched"}],
                "ordered_payload_digests":[digest]}),
        );
        write_batch(
            dir.path(),
            "legacy",
            serde_json::json!({"wallet":"alice","sign_dispatched":true,
                "ordered_refs":[{"chain":"anvil","id":"legacy-batched"}]}),
        );
        write_batch(
            dir.path(),
            "old-attempt",
            serde_json::json!({"wallet":"alice","sign_dispatched":true,
                "ordered_refs":[{"chain":"anvil","id":"retried"}],
                "ordered_payload_digests":[old_digest]}),
        );
        // A stray file beside the batch directories is not a batch state.
        fs::write(dir.path().join(BATCH_SIGNING_STATE_DIR).join("stray"), "x").unwrap();

        let undispatched = write_expired(&ob, "undispatched");
        fs::write(
            undispatched.join(SIGNING_STATE_FILE),
            r#"{"sign_dispatched":false}"#,
        )
        .unwrap();
        write_expired(&ob, "untouched");

        assert_eq!(ob.sweep_expired(200).unwrap(), 3);
        for id in &kept {
            assert_eq!(
                ob.read("alice", "anvil", id).unwrap().state,
                OutboxState::Pending,
                "{id}"
            );
        }
        for id in ["retried", "undispatched", "untouched"] {
            assert_eq!(
                ob.read("alice", "anvil", id).unwrap().state,
                OutboxState::Failed,
                "{id}"
            );
        }
        assert!(ob.expired_pending(200).unwrap().is_empty());
    }

    /// One unreadable entry or batch state neither aborts the sweep (staging
    /// runs it first) nor counts as proof that anything is unsigned.
    #[test]
    fn sweep_isolates_unreadable_entries_and_batch_states() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let corrupt = write_expired(&ob, "corrupt-intent");
        fs::write(corrupt.join("intent.json"), "{").unwrap();
        write_expired(&ob, "plain");
        assert_eq!(ob.sweep_expired(200).unwrap(), 1);
        assert!(corrupt.join("intent.json").exists());
        assert_eq!(
            ob.read("alice", "anvil", "plain").unwrap().state,
            OutboxState::Failed
        );

        // A batch state that cannot be read may cover any entry.
        fs::create_dir_all(
            dir.path()
                .join(BATCH_SIGNING_STATE_DIR)
                .join("broken")
                .join(SIGNING_STATE_FILE),
        )
        .unwrap();
        write_expired(&ob, "maybe-batched");
        assert_eq!(ob.sweep_expired(200).unwrap(), 0);
        assert_eq!(
            ob.read("alice", "anvil", "maybe-batched").unwrap().state,
            OutboxState::Pending
        );
    }

    /// Cancel still keeps an entry an unreadable batch state may cover, but
    /// names that state as the reason rather than a signing request of the
    /// entry's own, which a retried confirm could reconcile.
    #[test]
    fn cancel_names_an_unreadable_batch_state_as_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        fs::create_dir_all(
            dir.path()
                .join(BATCH_SIGNING_STATE_DIR)
                .join("broken")
                .join(SIGNING_STATE_FILE),
        )
        .unwrap();
        ob.write_pending(&fake_staged("unrelated"), "p").unwrap();
        let error = ob.cancel("alice", "anvil", "unrelated").unwrap_err();
        assert!(
            matches!(
                error,
                OutboxError::PossiblySigned {
                    evidence: SigningEvidence::UnreadableBatch,
                    ..
                }
            ),
            "{error}"
        );
        assert!(
            error.to_string().contains("batch signing record"),
            "{error}"
        );

        let own = ob.write_pending(&fake_staged("own"), "p").unwrap();
        fs::write(own.join(SIGNING_STATE_FILE), r#"{"sign_dispatched":true}"#).unwrap();
        let error = ob.cancel("alice", "anvil", "own").unwrap_err();
        assert!(
            matches!(
                error,
                OutboxError::PossiblySigned {
                    evidence: SigningEvidence::Entry,
                    ..
                }
            ),
            "{error}"
        );
    }

    /// An entry kept only because a readable batch may have signed it names
    /// that batch's exact ordered refs: single confirm reads only the
    /// entry's own state and cannot reconcile the batch.
    #[test]
    fn cancel_names_the_covering_batch_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let digest = crate::tx_engine::staged_payload_digest(&fake_staged("x")).unwrap();
        for id in ["second", "first"] {
            ob.write_pending(&fake_staged(id), "p").unwrap();
        }
        write_batch(
            dir.path(),
            "set",
            serde_json::json!({"wallet":"alice","sign_dispatched":true,
                "ordered_refs":[{"chain":"anvil","id":"second"},{"chain":"anvil","id":"first"}],
                "ordered_payload_digests":[digest, digest]}),
        );
        let error = ob.cancel("alice", "anvil", "first").unwrap_err();
        assert!(
            matches!(
                &error,
                OutboxError::PossiblySigned {
                    evidence: SigningEvidence::Batch { ordered_refs },
                    ..
                } if ordered_refs == &["anvil:second", "anvil:first"]
            ),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("wallet 'alice' and its staging account, listing its refs in exactly this order: anvil:second anvil:first"),
            "{error}"
        );
    }

    /// Signing can dispatch after the sweep selected an entry. The sweep's
    /// final check runs under the lifecycle lock, after the selection, so it
    /// sees the dispatch marker and keeps the entry.
    #[test]
    fn sweep_rechecks_after_selection_under_the_lifecycle_lock() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let entry = write_expired(&ob, "racing");
        let selected = ob.expired_pending(200).unwrap();
        assert_eq!(selected.len(), 1);
        // Signing publishes its dispatch marker between selection and move.
        fs::write(
            entry.join(SIGNING_STATE_FILE),
            r#"{"sign_dispatched":true}"#,
        )
        .unwrap();
        assert_eq!(ob.retire_expired(selected, 200).unwrap(), 0);
        assert_eq!(
            ob.read("alice", "anvil", "racing").unwrap().state,
            OutboxState::Pending
        );

        // While another holder has the lock, the sweep waits for it.
        let held = ob.lock_lifecycle().unwrap();
        fs::remove_file(entry.join(SIGNING_STATE_FILE)).unwrap();
        let sweeper = {
            let ob = ob.clone();
            std::thread::spawn(move || ob.sweep_expired(200).unwrap())
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!sweeper.is_finished());
        drop(held);
        assert_eq!(sweeper.join().unwrap(), 1);
    }

    /// Discard uses the same rule as the sweep and reports the recorded hash
    /// when there is one.
    #[test]
    fn cancel_keeps_possibly_signed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let raw = ob.write_pending(&fake_staged("raw"), "p").unwrap();
        fs::write(raw.join("cancel_raw_tx"), "signed").unwrap();
        let error = ob.cancel("alice", "anvil", "raw").unwrap_err();
        assert!(
            matches!(
                error,
                OutboxError::PossiblySigned {
                    tx_hash: None,
                    evidence: SigningEvidence::Cancel,
                    ..
                }
            ),
            "{error}"
        );
        assert!(
            error.to_string().contains("running `bloom wallet cancel`"),
            "{error}"
        );
        assert_eq!(
            ob.read("alice", "anvil", "raw").unwrap().state,
            OutboxState::Pending
        );

        // Which action's signing request was dispatched decides which
        // command reconciles it.
        for (id, action, expected) in [
            ("confirming", "31337:confirming", SigningEvidence::Entry),
            (
                "cancelling",
                "31337:cancelling:cancel",
                SigningEvidence::Cancel,
            ),
        ] {
            let dir = ob.write_pending(&fake_staged(id), "p").unwrap();
            fs::write(
                dir.join(SIGNING_STATE_FILE),
                serde_json::json!({"sign_dispatched": true, "action_id": action}).to_string(),
            )
            .unwrap();
            let error = ob.cancel("alice", "anvil", id).unwrap_err();
            let OutboxError::PossiblySigned { evidence, .. } = error else {
                panic!("{error}");
            };
            assert_eq!(evidence, expected, "{id}");
        }

        let attempted = ob.write_pending(&fake_staged("attempted"), "p").unwrap();
        fs::write(
            attempted.join(BroadcastAttemptKind::Replacement.marker_name()),
            serde_json::json!({"schema":"bloom.broadcast_attempted.v1","tx_hash":"0xabc",
                "raw_tx_blake3":"","raw_tx_path":"replacement_raw_tx","from":"0x1","to":null,
                "nonce":0,"chain_id":31337,"created_ms":0,"transport":"public_rpc"})
            .to_string(),
        )
        .unwrap();
        let error = ob.cancel("alice", "anvil", "attempted").unwrap_err();
        assert!(error.to_string().contains("0xabc"), "{error}");

        ob.write_pending(&fake_staged("unsigned"), "p").unwrap();
        ob.cancel("alice", "anvil", "unsigned").unwrap();
        let discarded = ob.read("alice", "anvil", "unsigned").unwrap();
        assert_eq!(discarded.state, OutboxState::Failed);
        assert!(discarded.dir.join("cancel.txt").exists());
    }

    /// Bloom 0.4.1 moved expired entries to failed/ without reading signing
    /// evidence. Such entries are marked, never moved back; unsigned failed
    /// entries are left alone, and marking is idempotent.
    #[test]
    fn possibly_signed_failed_entries_are_marked() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        // How 0.4.1 swept: a plain move, whatever the entry holds.
        let fail = |id: &str, evidence: &dyn Fn(&Path)| {
            let path = ob.write_pending(&fake_staged(id), "p").unwrap();
            evidence(&path);
            let entry = ob.read("alice", "anvil", id).unwrap();
            ob.transition(&entry, OutboxState::Failed).unwrap();
        };
        fail("unsigned", &|_| {});
        fail("dispatched", &|path| {
            fs::write(path.join(SIGNING_STATE_FILE), r#"{"sign_dispatched":true}"#).unwrap()
        });
        fail("broadcast", &|path| {
            fs::write(
                path.join(BroadcastAttemptKind::Confirm.marker_name()),
                serde_json::json!({"schema":"bloom.broadcast_attempted.v1","tx_hash":"0xabc",
                    "raw_tx_blake3":"","raw_tx_path":"raw_tx","from":"0x1","to":null,
                    "nonce":0,"chain_id":31337,"created_ms":0,"transport":"public_rpc"})
                .to_string(),
            )
            .unwrap()
        });
        // An unreadable batch state keeps pending entries, but must not mark
        // every failed one.
        let batch = dir.path().join(BATCH_SIGNING_STATE_DIR).join("bad");
        fs::create_dir_all(&batch).unwrap();
        fs::write(batch.join(SIGNING_STATE_FILE), "invalid").unwrap();

        let mut marked = ob
            .mark_possibly_signed_failed()
            .unwrap()
            .into_iter()
            .map(|entry| entry.staged.id)
            .collect::<Vec<_>>();
        marked.sort();
        assert_eq!(marked, ["broadcast", "dispatched"]);
        for (id, hash) in [("broadcast", Some("0xabc")), ("dispatched", None)] {
            let entry = ob.read("alice", "anvil", id).unwrap();
            assert_eq!(entry.state, OutboxState::Failed, "{id}");
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(entry.dir.join(SIGNING_UNKNOWN_FILE)).unwrap())
                    .unwrap();
            assert_eq!(record["tx_hash"].as_str(), hash, "{id}");
            let next = record["next"].as_str().unwrap();
            assert!(next.starts_with("Signing outcome unknown"), "{next}");
            assert!(
                next.contains(&format!(
                    "bloom vfs cat chains/anvil/addresses/{}/nonce",
                    entry.staged.from
                )),
                "{next}"
            );
            assert_eq!(
                next.contains("bloom vfs cat chains/anvil/tx/0xabc/receipt.json"),
                hash.is_some(),
                "{next}"
            );
        }
        let unsigned = ob.read("alice", "anvil", "unsigned").unwrap();
        assert!(!unsigned.dir.join(SIGNING_UNKNOWN_FILE).exists());
        assert!(ob.mark_possibly_signed_failed().unwrap().is_empty());
    }

    /// Fix #8: `read_in_state` must NotFound an id that exists in a
    /// different state, even though the older `read` would have returned
    /// it. This protects callers from accidentally operating on a tx
    /// that has already moved on.
    #[test]
    fn read_in_state_rejects_wrong_state() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        ob.write_pending(&fake_staged("a"), "p").unwrap();
        let entry = ob.read("alice", "anvil", "a").unwrap();
        ob.transition(&entry, OutboxState::Sent).unwrap();
        // Same id but asking for pending — must NotFound (StateMismatch
        // technically, depending on whether other states have it).
        let r = ob.read_in_state("alice", "anvil", "a", OutboxState::Pending);
        assert!(matches!(r, Err(OutboxError::StateMismatch { .. })));
        // And the sent state must succeed.
        let r2 = ob
            .read_in_state("alice", "anvil", "a", OutboxState::Sent)
            .unwrap();
        assert_eq!(r2.state, OutboxState::Sent);
    }

    /// Fix #8: A nonexistent id is NotFound (not StateMismatch).
    #[test]
    fn read_in_state_missing_id_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let r = ob.read_in_state("alice", "anvil", "ghost", OutboxState::Pending);
        assert!(matches!(r, Err(OutboxError::NotFound(_))));
    }

    /// `sum_usd_since` ignores entries older than the cutoff and unpriced
    /// entries without a legacy USD hint, and aggregates across chains/states.
    #[test]
    fn sum_usd_since_aggregates_across_chains_and_states() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();

        // Recent: anvil + base, both sent. Stale: too old. Unpriced: no contribution.
        let mut a = fake_staged("a");
        a.created_ms = 2_000;
        a.usd_value = Some(999.0); // legacy value must not be trusted
        a.valuation = Some(bloom_proto::ValuationQuote {
            asset_id: "native:anvil".into(),
            amount_base_units: "1".into(),
            usd_micro: 100_000_000,
            source: "test".into(),
            quote_timestamp_ms: 2_000,
            fetched_at_ms: 2_000,
            max_age_ms: 60_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        });
        ob.write_pending(&a, "p").unwrap();
        ob.transition(&ob.read("alice", "anvil", "a").unwrap(), OutboxState::Sent)
            .unwrap();

        let mut b = fake_staged("b");
        b.chain = "base".into();
        b.created_ms = 2_500;
        b.usd_value = Some(999.0); // legacy value must not be trusted
        b.valuation = Some(bloom_proto::ValuationQuote {
            asset_id: "native:base".into(),
            amount_base_units: "1".into(),
            usd_micro: 50_000_000,
            source: "test".into(),
            quote_timestamp_ms: 2_500,
            fetched_at_ms: 2_500,
            max_age_ms: 60_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        });
        ob.write_pending(&b, "p").unwrap();

        let mut c = fake_staged("c");
        c.created_ms = 100; // before cutoff
        c.usd_value = Some(999.0);
        ob.write_pending(&c, "p").unwrap();

        let mut d = fake_staged("d");
        d.created_ms = 3_000;
        d.usd_value = Some(999.0); // legacy-only value is unpriced
        ob.write_pending(&d, "p").unwrap();

        let result = ob.sum_usd_since("alice", 1_000, None);
        assert!(matches!(result, Err(OutboxError::UnknownValuation(_))));
    }

    #[test]
    fn sum_usd_since_unknown_wallet_returns_zero() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let total = ob.sum_usd_since("alice", 0, None).unwrap();
        assert_eq!(total, 0.0);
    }

    #[test]
    fn sum_usd_since_excludes_current_action_and_failed_legacy_rows() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let quote = |usd_micro| bloom_proto::ValuationQuote {
            asset_id: "native:anvil".into(),
            amount_base_units: "1".into(),
            usd_micro,
            source: "test".into(),
            quote_timestamp_ms: 2_000,
            fetched_at_ms: 2_000,
            max_age_ms: 60_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        };

        let mut current = fake_staged("current");
        current.created_ms = 2_000;
        current.valuation = Some(quote(6_000_000));
        ob.write_pending(&current, "p").unwrap();

        let mut other = fake_staged("other");
        other.created_ms = 2_000;
        other.valuation = Some(quote(5_000_000));
        ob.write_pending(&other, "p").unwrap();

        let mut failed_legacy = fake_staged("failed-legacy");
        failed_legacy.created_ms = 2_000;
        failed_legacy.usd_value = Some(999.0);
        ob.write_pending(&failed_legacy, "p").unwrap();
        ob.cancel("alice", "anvil", "failed-legacy").unwrap();

        let total = ob
            .sum_usd_since("alice", 1_000, Some(("anvil", "current")))
            .unwrap();
        assert_eq!(total, 5.0);
    }

    #[test]
    fn write_mev_risk_writes_to_pending_dir() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("0001-mev");
        ob.write_pending(&staged, "p").unwrap();

        let report = bloom_mempool::MevRiskReport {
            risk: bloom_mempool::MevRisk::Low,
            checks: vec![],
            advice: String::new(),
        };
        let path = ob
            .write_mev_risk("alice", "anvil", "0001-mev", &report)
            .unwrap();

        let expected = dir
            .path()
            .join("alice")
            .join("anvil")
            .join("pending")
            .join("0001-mev")
            .join("mev_risk.json");
        assert_eq!(path, expected);
        assert!(path.exists());

        let read_body: bloom_mempool::MevRiskReport =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(read_body.risk, bloom_mempool::MevRisk::Low);
        assert!(read_body.checks.is_empty());
        assert!(read_body.advice.is_empty());
    }

    #[test]
    fn write_nonce_conflict_writes_to_pending_dir() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("0001-conflict");
        ob.write_pending(&staged, "p").unwrap();

        let body = serde_json::json!({
            "conflict_nonce": 7,
            "external_hash": "0xabababababababababababababababababababababababababababababababab",
            "external_observed_at": 1_700_000_000u64,
            "advice": "use a different nonce",
        });
        let path = ob
            .write_nonce_conflict("alice", "anvil", "0001-conflict", &body)
            .unwrap();

        let expected = dir
            .path()
            .join("alice")
            .join("anvil")
            .join("pending")
            .join("0001-conflict")
            .join("nonce_conflict.json");
        assert_eq!(path, expected);
        assert!(path.exists());

        let read_body: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(read_body, body);
    }

    // --- Central outbox projection tests ---

    use std::sync::Mutex;

    struct MockProjection {
        allocated: Mutex<Vec<(String, String)>>, // (surface, venue_local_id)
        staged: Mutex<Vec<String>>,              // action_ids staged
        transitions: Mutex<Vec<(String, String, String)>>, // (id, from, to)
        fail_transition: Mutex<Option<String>>,
        action_files: Mutex<Vec<(String, String, String)>>,
        file_data: Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }

    impl MockProjection {
        fn new() -> Self {
            Self {
                allocated: Mutex::new(vec![]),
                staged: Mutex::new(vec![]),
                transitions: Mutex::new(vec![]),
                fail_transition: Mutex::new(None),
                action_files: Mutex::new(vec![]),
                file_data: Mutex::new(Default::default()),
            }
        }
    }

    impl CentralOutboxProjection for MockProjection {
        fn allocate_action_id(
            &self,
            surface: &str,
            venue_local_id: &str,
            _wallet: &str,
            _staged_at_ms: u64,
        ) -> Result<String, String> {
            let mut g = self.allocated.lock().unwrap();
            let n = g.len();
            g.push((surface.to_string(), venue_local_id.to_string()));
            Ok(format!("act-{n:04}"))
        }

        fn stage_action(
            &self,
            action_id: &str,
            _intent_json: &[u8],
            _plan_md: &str,
            _policy_check_json: &[u8],
            identity: CentralActionIdentity<'_>,
        ) -> Result<(), String> {
            self.staged.lock().unwrap().push(format!(
                "{}:{}:{}:{}",
                action_id, identity.petal_id, identity.petal_digest, identity.petal_version
            ));
            Ok(())
        }

        fn transition_action(&self, action_id: &str, from: &str, to: &str) -> Result<(), String> {
            if let Some(err) = self.fail_transition.lock().unwrap().clone() {
                return Err(err);
            }
            self.transitions.lock().unwrap().push((
                action_id.to_string(),
                from.to_string(),
                to.to_string(),
            ));
            Ok(())
        }

        fn write_action_file(
            &self,
            action_id: &str,
            state: &str,
            file: &str,
            data: &[u8],
        ) -> Result<(), String> {
            self.file_data
                .lock()
                .unwrap()
                .insert(format!("{action_id}/{state}/{file}"), data.to_vec());
            self.action_files.lock().unwrap().push((
                action_id.to_string(),
                state.to_string(),
                file.to_string(),
            ));
            Ok(())
        }

        fn read_action_file(
            &self,
            action_id: &str,
            state: &str,
            file: &str,
        ) -> Result<Vec<u8>, String> {
            self.file_data
                .lock()
                .unwrap()
                .get(&format!("{action_id}/{state}/{file}"))
                .cloned()
                .ok_or_else(|| "not found".into())
        }
    }

    #[test]
    fn terminal_wallet_crash_is_repaired_on_retry_and_restart() {
        for state in [OutboxState::Sent, OutboxState::Failed] {
            let dir = tempfile::tempdir().unwrap();
            let projection = Arc::new(MockProjection::new());
            let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
            let staged = fake_staged("crash");
            outbox.write_pending(&staged, "plan").unwrap();
            let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
            let action_id = pending.staged.action_id.clone().unwrap();
            // Persist exactly the crash window: wallet rename completed, central
            // transition never called. The intent still has its pending status.
            let parent = outbox.state_dir("alice", "anvil", state).unwrap();
            outbox.create_dir_durable(&parent).unwrap();
            fs::rename(&pending.dir, parent.join(&staged.id)).unwrap();
            sync_dir(&parent).unwrap();
            sync_dir(pending.dir.parent().unwrap()).unwrap();
            drop(outbox);
            let reopened = Outbox::new(dir.path()).unwrap();
            let terminal = reopened.read("alice", "anvil", &staged.id).unwrap();
            let bytes = fs::read(terminal.dir.join("intent.json")).unwrap();
            drop(reopened);
            let reopened = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
            assert_eq!(
                *projection.transitions.lock().unwrap(),
                vec![(action_id.clone(), "pending".into(), state.dirname().into())]
            );
            reopened.transition(&terminal, state).unwrap();
            assert_eq!(projection.transitions.lock().unwrap().len(), 2);
            assert_eq!(fs::read(terminal.dir.join("intent.json")).unwrap(), bytes);
            // Projection errors remain visible and leave the durable wallet alone.
            *projection.fail_transition.lock().unwrap() = Some("unavailable".into());
            assert!(reopened.transition(&terminal, state).is_err());
            assert!(Outbox::new_with_projection(dir.path(), projection.clone()).is_err());
            assert_eq!(fs::read(terminal.dir.join("intent.json")).unwrap(), bytes);
        }
    }

    /// Persist a sent row whose `kind` broadcast produced `hash`.
    fn sent_after_broadcast(
        outbox: &Outbox,
        id: &str,
        kind: BroadcastAttemptKind,
        hash: &str,
    ) -> OutboxEntry {
        let mut staged = fake_staged(id);
        staged.gas_price = Some("1".into());
        outbox.write_pending(&staged, "plan").unwrap();
        let mut entry = outbox.read("alice", "anvil", &staged.id).unwrap();
        let attempt = BroadcastAttempt {
            schema: "bloom.broadcast_attempted.v1".into(),
            tx_hash: hash.into(),
            raw_tx_blake3: String::new(),
            raw_tx_path: kind.raw_name().into(),
            from: staged.from.clone(),
            to: staged.to.clone(),
            nonce: 0,
            chain_id: staged.chain_id,
            created_ms: 1,
            transport: BroadcastTransport::PublicRpc,
            private_provider: None,
        };
        outbox
            .write_broadcast_attempt(&entry, kind, &attempt)
            .unwrap();
        entry.staged.status = TxStatus::Sent;
        entry.staged.tx_hash = Some(hash.into());
        outbox
            .write_artefact(
                &entry.dir,
                "intent.json",
                &serde_json::to_vec(&entry.staged).unwrap(),
            )
            .unwrap();
        outbox.transition(&entry, OutboxState::Sent).unwrap();
        outbox.read("alice", "anvil", id).unwrap()
    }

    fn central_json(projection: &MockProjection, action_id: &str, file: &str) -> serde_json::Value {
        serde_json::from_slice(
            &projection
                .read_action_file(action_id, "sent", file)
                .unwrap(),
        )
        .unwrap()
    }

    /// A crash after the wallet move loses the central result; restart rebuilds
    /// it from the recorded hash and attempt, once.
    #[test]
    fn restart_rebuilds_a_lost_central_result() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let hash = format!("0x{}", "ab".repeat(32));
        let entry = sent_after_broadcast(&outbox, "lost", BroadcastAttemptKind::Confirm, &hash);
        let action_id = entry.staged.action_id.clone().unwrap();
        drop(outbox);

        let written = || projection.action_files.lock().unwrap().len();
        Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        assert_eq!(written(), 2);
        let read = |file| central_json(&projection, &action_id, file);
        assert_eq!(read("result.json")["tx_hash"], hash);
        assert_eq!(read("result.json")["action_kind"], "evm_confirm");
        assert_eq!(read("status.json")["outcome"], "sent");
        Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        assert_eq!(written(), 2, "a complete result is not rewritten");
    }

    /// A crash after a fee replacement updates the wallet row but before the
    /// central result leaves the original hash centrally; restart replaces it.
    #[test]
    fn restart_replaces_a_stale_central_hash() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let original = format!("0x{}", "11".repeat(32));
        let replacement = format!("0x{}", "22".repeat(32));
        let entry = sent_after_broadcast(
            &outbox,
            "bumped",
            BroadcastAttemptKind::Replacement,
            &replacement,
        );
        let action_id = entry.staged.action_id.clone().unwrap();
        for file in ["result.json", "status.json"] {
            projection
                .write_action_file(
                    &action_id,
                    "sent",
                    file,
                    &serde_json::to_vec(&serde_json::json!({ "tx_hash": original })).unwrap(),
                )
                .unwrap();
        }
        drop(outbox);

        Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let read = |file| central_json(&projection, &action_id, file);
        assert_eq!(read("result.json")["tx_hash"], replacement);
        assert_eq!(read("result.json")["action_kind"], "evm_replace");
        assert_eq!(read("status.json")["tx_hash"], replacement);
    }

    /// A terminal intent whose persisted action id could escape the central
    /// outbox is skipped without any central call; valid entries still repair.
    #[test]
    fn reconciliation_skips_invalid_action_ids() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let hash = format!("0x{}", "ab".repeat(32));
        let valid = sent_after_broadcast(&outbox, "valid", BroadcastAttemptKind::Confirm, &hash);
        let valid_id = valid.staged.action_id.clone().unwrap();
        for (id, action_id) in [("empty", ""), ("dot", "."), ("escape", "../outside")] {
            let mut entry = sent_after_broadcast(&outbox, id, BroadcastAttemptKind::Confirm, &hash);
            entry.staged.action_id = Some(action_id.into());
            outbox
                .write_artefact(
                    &entry.dir,
                    "intent.json",
                    &serde_json::to_vec(&entry.staged).unwrap(),
                )
                .unwrap();
        }
        drop(outbox);
        projection.transitions.lock().unwrap().clear();
        projection.action_files.lock().unwrap().clear();
        projection.file_data.lock().unwrap().clear();

        Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let transitions = projection.transitions.lock().unwrap().clone();
        assert_eq!(
            transitions,
            vec![(valid_id.clone(), "pending".into(), "sent".into())]
        );
        let files = projection.action_files.lock().unwrap().clone();
        assert!(files.iter().all(|(action_id, _, _)| *action_id == valid_id));
        assert_eq!(
            central_json(&projection, &valid_id, "result.json")["tx_hash"],
            hash
        );
    }

    /// A missing or malformed terminal intent is skipped, untouched, and does
    /// not keep the daemon from starting or block repair of other entries.
    #[test]
    fn reconciliation_skips_unreadable_terminal_entries() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let staged = fake_staged("crash");
        outbox.write_pending(&staged, "plan").unwrap();
        let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
        let sent = outbox
            .state_dir("alice", "anvil", OutboxState::Sent)
            .unwrap();
        outbox.create_dir_durable(&sent).unwrap();
        fs::rename(&pending.dir, sent.join(&staged.id)).unwrap();
        fs::create_dir(sent.join("missing")).unwrap();
        fs::create_dir(sent.join("corrupt")).unwrap();
        fs::write(sent.join("corrupt/intent.json"), "{").unwrap();
        drop(outbox);
        Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        assert_eq!(projection.transitions.lock().unwrap().len(), 1);
        assert_eq!(fs::read(sent.join("corrupt/intent.json")).unwrap(), b"{");
        assert!(!sent.join("missing/intent.json").exists());
    }

    #[test]
    fn reconciliation_leaves_pending_and_legacy_entries_alone() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("legacy");
        outbox.write_pending(&staged, "plan").unwrap();
        let entry = outbox.read("alice", "anvil", &staged.id).unwrap();
        outbox.transition(&entry, OutboxState::Sent).unwrap();
        let projection = Arc::new(MockProjection::new());
        let reopened = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        reopened
            .write_pending(&fake_staged("pending"), "plan")
            .unwrap();
        reopened.reconcile_terminal_actions().unwrap();
        assert!(projection.transitions.lock().unwrap().is_empty());
    }

    #[test]
    fn corrupt_previous_attempt_refuses_resubmission() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let staged = fake_staged("deploy-corrupt");
        outbox.write_pending(&staged, "first").unwrap();
        outbox.cancel("alice", "anvil", &staged.id).unwrap();
        let previous = outbox.read("alice", "anvil", &staged.id).unwrap();
        fs::write(previous.dir.join("intent.json"), b"invalid json").unwrap();
        assert!(matches!(
            outbox.write_pending(&staged, "retry"),
            Err(OutboxError::Json(_))
        ));
        fs::remove_file(previous.dir.join("intent.json")).unwrap();
        fs::create_dir(previous.dir.join("intent.json")).unwrap();
        assert!(matches!(
            outbox.write_pending(&staged, "retry"),
            Err(OutboxError::Io(_))
        ));
        assert_eq!(projection.allocated.lock().unwrap().len(), 1);
        assert!(
            outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn failed_projection_restores_both_wallet_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let staged = fake_staged("deploy-rollback");
        outbox.write_pending(&staged, "first").unwrap();
        outbox.cancel("alice", "anvil", &staged.id).unwrap();
        let failed = outbox.read("alice", "anvil", &staged.id).unwrap();
        let previous_bytes = fs::read(failed.dir.join("intent.json")).unwrap();
        outbox.write_pending(&staged, "retry").unwrap();
        let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
        *projection.fail_transition.lock().unwrap() = Some("central store unavailable".into());
        assert!(outbox.cancel("alice", "anvil", &staged.id).is_err());
        assert_eq!(
            fs::read(failed.dir.join("intent.json")).unwrap(),
            previous_bytes
        );
        assert!(pending.dir.join("intent.json").exists());
        assert_eq!(
            outbox.read("alice", "anvil", &staged.id).unwrap().state,
            OutboxState::Pending
        );
        *projection.fail_transition.lock().unwrap() = None;
        outbox.cancel("alice", "anvil", &staged.id).unwrap();
        let archive = dir.path().join("alice/anvil/archive").join(&staged.id);
        assert!(fs::read_dir(archive).unwrap().any(|attempt| {
            fs::read(attempt.unwrap().path().join("entry/intent.json"))
                .ok()
                .as_deref()
                == Some(previous_bytes.as_slice())
        }));
    }

    #[test]
    fn discarded_identical_resubmission_has_a_fresh_central_action() {
        let dir = tempfile::tempdir().unwrap();
        let projection = Arc::new(MockProjection::new());
        let outbox = Outbox::new_with_projection(dir.path(), projection.clone()).unwrap();
        let staged = fake_staged("deploy-identical");
        outbox.write_pending(&staged, "first attempt").unwrap();
        let first = outbox
            .read(&staged.wallet, &staged.chain, &staged.id)
            .unwrap();
        outbox.transition(&first, OutboxState::Failed).unwrap();
        outbox.write_pending(&staged, "second attempt").unwrap();
        let second = outbox
            .read(&staged.wallet, &staged.chain, &staged.id)
            .unwrap();
        assert_ne!(first.staged.action_id, second.staged.action_id);
        outbox.transition(&second, OutboxState::Failed).unwrap();
        let transitions = projection.transitions.lock().unwrap();
        assert_eq!(transitions.len(), 2);
        assert_ne!(transitions[0].0, transitions[1].0);
        let allocated = projection.allocated.lock().unwrap();
        assert_ne!(
            allocated[0].1, allocated[1].1,
            "the central index must receive a fresh attempt identity"
        );
    }

    #[test]
    fn projection_round_trips_stage_and_transition() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockProjection::new());
        let ob = Outbox::new_with_projection(dir.path(), mock.clone()).unwrap();

        let staged = fake_staged("0001-evm");
        ob.write_pending(&staged, "# plan").unwrap();

        // action_id should be stamped into intent.json.
        let entry = ob.read("alice", "anvil", "0001-evm").unwrap();
        assert_eq!(
            entry.staged.action_id.as_deref(),
            Some("act-0000"),
            "action_id should be stamped into the staged tx"
        );

        // Mock should have recorded the allocation + stage.
        assert_eq!(mock.allocated.lock().unwrap().len(), 1);
        let staged_actions = mock.staged.lock().unwrap();
        assert_eq!(staged_actions.len(), 1);
        let origin = staged.resolved_execution_origin();
        assert_eq!(
            staged_actions[0],
            format!(
                "act-0000:{}:{}:{}",
                origin.petal_id, origin.petal_digest, origin.petal_version
            )
        );
        drop(staged_actions);

        // Transition to sent.
        ob.transition(&entry, OutboxState::Sent).unwrap();

        // Mock should have recorded the transition.
        let ts = mock.transitions.lock().unwrap();
        assert_eq!(ts.len(), 1, "one transition should be projected");
        assert_eq!(ts[0].0, "act-0000");
        assert_eq!(ts[0].1, "pending");
        assert_eq!(ts[0].2, "sent");
    }

    #[test]
    fn projection_uses_persisted_petal_execution_origin() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockProjection::new());
        let ob = Outbox::new_with_projection(dir.path(), mock.clone()).unwrap();
        let mut staged = fake_staged("0001-petal");
        staged.execution_origin = Some(bloom_proto::plan::ExecutionOrigin {
            petal_id: "petal:polymarket".into(),
            petal_digest: "a".repeat(64),
            petal_version: "v1-package".into(),
            route_id: Some("r000001".into()),
        });

        ob.write_pending(&staged, "# plan").unwrap();

        assert_eq!(
            mock.staged.lock().unwrap().as_slice(),
            [format!(
                "act-0000:petal:polymarket:{}:v1-package",
                "a".repeat(64)
            )]
        );
    }

    #[test]
    fn projection_skipped_when_no_action_id() {
        // Without a projection, no action_id is set.
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::new(dir.path()).unwrap();
        let staged = fake_staged("no-proj");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "no-proj").unwrap();
        assert!(entry.staged.action_id.is_none());
    }

    #[test]
    fn projection_writes_runtime_artifacts_in_final_state() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockProjection::new());
        let ob = Outbox::new_with_projection(dir.path(), mock.clone()).unwrap();

        ob.write_central_action_artifact("act-final", OutboxState::Sent, "result.json", b"{}")
            .unwrap();

        let files = mock.action_files.lock().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "act-final");
        assert_eq!(files[0].1, "sent");
        assert_eq!(files[0].2, "result.json");
    }

    #[test]
    fn projection_rejects_legacy_approval_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockProjection::new());
        let ob = Outbox::new_with_projection(dir.path(), mock.clone()).unwrap();

        let write = ob
            .write_central_action_artifact(
                "act-legacy",
                OutboxState::Pending,
                "approval.json",
                b"{}",
            )
            .unwrap_err();
        assert!(write.to_string().contains("not runtime-writable"));

        let read = ob
            .read_central_action_artifact("act-legacy", OutboxState::Pending, "approval.json")
            .unwrap_err();
        assert!(read.to_string().contains("not runtime-readable"));
        assert!(mock.action_files.lock().unwrap().is_empty());
    }

    #[test]
    fn projection_transition_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockProjection::new());
        *mock.fail_transition.lock().unwrap() = Some("projection store offline".into());
        let ob = Outbox::new_with_projection(dir.path(), mock).unwrap();

        let staged = fake_staged("0001-evm");
        ob.write_pending(&staged, "# plan").unwrap();
        let entry = ob.read("alice", "anvil", "0001-evm").unwrap();
        let err = ob.transition(&entry, OutboxState::Sent).unwrap_err();

        assert!(
            err.to_string().contains("central outbox transition failed"),
            "{err}"
        );
        assert!(
            err.to_string().contains("projection store offline"),
            "{err}"
        );
        assert!(
            ob.read("alice", "anvil", "0001-evm").is_ok(),
            "wallet outbox should remain retryable in pending after projection failure"
        );
    }
}
