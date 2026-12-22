//! The Solana transfer engine: stage → confirm/sign → verified simulation → broadcast,
//! mirroring `bloom-tx`'s `TxEngine` shape for the native-transfer MVP.
//!
//! The engine owns the orchestration: it fetches the recent blockhash, builds
//! the canonical legacy message, stages it in the durable outbox, signs it
//! through the Broker/Signer triad (the [`crate::signing::SolanaTransferSigner`]),
//! records the signature, assembles the signed transaction, and broadcasts it
//! via the read client's gated `sendTransaction`. Reconciliation is separate
//! (see [`crate::reconcile`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bloom_broker_api::{Digest32, KeyRef};
use bloom_solana::{SolanaClient, SolanaRpcError};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::outbox::{OutboxError, SolanaOutbox, SolanaOutboxEntry, SolanaOutboxState};
use crate::signing::{SolanaSignOutcome, SolanaTransferSigner};
use crate::types::{SolanaTxStatus, StagedSolanaTransfer};
use crate::{assemble_transaction, build_transfer_message, verify_signature};

/// A restage whose RPC still serves the expired entry's own blockhash.
const NO_NEWER_BLOCKHASH: &str =
    "the cluster offered no newer blockhash yet; restage again in a few seconds";
const SIMULATION_SCHEMA: &str = "bloom.solana-simulation/1";

#[derive(serde::Serialize)]
struct SimulationArtifact<'a> {
    schema: &'static str,
    block_height: u64,
    last_valid_block_height: u64,
    success: bool,
    error: &'a Option<serde_json::Value>,
    units_consumed: Option<u64>,
    logs: &'a Option<Vec<String>>,
}

/// Longest approval and signing TTL for a staged transfer (ms). The Signer
/// clamps the owner's ceremony to the TTL, so it bounds how long the approval
/// page stays open.
///
/// The other clock, the blockhash, usually binds first: [`SolanaTransferEngine::sign`]
/// asks for an approval that ends when the staged blockhash is estimated to
/// expire, if that is sooner. 150 blocks are about 60 s on mainnet-beta and
/// about 36 s on devnet, so without that cap an owner could approve a
/// transfer whose blockhash had already gone, and be asked again for its
/// replacement. A dead blockhash never gets through either way: `sign` and
/// [`SolanaTransferEngine::broadcast`] both re-check the live block height
/// (see pm#58 and bloom#259 for the decoupling designs).
const SIGN_TTL_MS: u64 = 90_000;

/// The shortest approval Bloom asks an owner for. A blockhash with less
/// estimated time left than this is treated as expired before a ceremony
/// opens: the owner could not approve in time, and Broker rejects an
/// approval that ends before it starts.
const MIN_APPROVAL_MS: u128 = 5_000;

/// Bounds on the time per block Bloom uses to turn a blockhash's remaining
/// blocks into a wall-clock expiry: for the owner's approval window and the
/// sweep that retires a stale stage. Bloom measures the cluster's recent slot
/// time; a block takes at least one slot, so the estimate errs short, closing
/// an approval or reaping a stage a little early rather than late. Mainnet
/// runs at about 400 ms a slot, devnet nearer 240 ms (150 blocks there last
/// about 36 s, not a minute). The ceiling keeps the estimate short of a slow
/// sample; the floor guards against a nonsense one.
const MAX_SLOT_MS: u128 = 400;
const MIN_SLOT_MS: u128 = 100;
/// Used when the cluster's samples cannot be read: below devnet's ~240 ms a
/// block, so an approval never outlives its blockhash there; on mainnet it
/// closes the page early, at about 30 s of a minute.
const FALLBACK_SLOT_MS: u128 = 200;
/// How long one estimate of the time per block is reused. Every decision
/// about one blockhash in that time — whether `sign` may still ask the owner,
/// and whether `restage` may replace it — uses the same rate, so a flaky read
/// cannot make one call it expired and the other call it valid.
const SLOT_ESTIMATE_TTL: Duration = Duration::from_secs(60);

/// A native SOL transfer intent as supplied by the write surface
/// (`wallets/<wallet>/<index>/chains/<chain>/outbox/new.tx`).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaTransferIntent {
    /// Destination public key, base58.
    pub destination: String,
    /// Native SOL debit in lamports.
    pub lamports: u64,
    /// Which derived Solana child to spend from, named by its public-key
    /// fingerprint (hex) or a unique prefix of one.
    ///
    /// Required once the wallet has more than one active Solana child.
    /// Omitting it stays valid for a single-child wallet, which is
    /// unambiguous; it is never a request to pick whichever child is listed
    /// first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_fingerprint: Option<String>,
    /// Must be `true` to stage on any cluster but mainnet-beta, and is
    /// refused there: an intent says which kind of SOL it moves, so a
    /// rehearsal is never sent as a payment, nor a payment as a rehearsal.
    #[serde(default)]
    pub test_network: bool,
}

/// Optional exact child-account binding persisted with a staged transfer.
///
/// Keeping the fingerprint and derivation path together prevents this API
/// from growing a separate positional argument for every account identity
/// fact while preserving legacy stages that may carry only a fingerprint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SolanaAccountPin {
    pub fingerprint: Option<String>,
    pub derivation_path: Option<String>,
}

struct StageRequest<'a> {
    wallet: &'a str,
    fee_payer: &'a [u8; 32],
    account_pin: SolanaAccountPin,
    destination: &'a [u8; 32],
    lamports: u64,
    /// What the intent says it moves; checked against the cluster's genesis.
    test_network: bool,
    now_ms: u128,
    /// A restage's expired blockhash: an RPC still serving it would stage
    /// the expired message again.
    retired_blockhash: Option<&'a str>,
}

impl SolanaTransferIntent {
    /// The destination as its raw 32-byte public key.
    pub fn destination_bytes(&self) -> Result<[u8; 32], String> {
        let bytes = bs58::decode(&self.destination)
            .into_vec()
            .map_err(|e| e.to_string())?;
        bytes
            .try_into()
            .map_err(|_| "destination must be a 32-byte base58 public key".to_string())
    }
}

/// How [`EngineError::BlockhashExpired`] begins, so a caller that sees only
/// the message (the CLI, across IPC) can tell it from an approval wait.
pub const BLOCKHASH_EXPIRED: &str = "staged blockhash expired";

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("outbox: {0}")]
    Outbox(#[from] OutboxError),
    #[error("chain: {0}")]
    Chain(#[from] SolanaRpcError),
    #[error("signing: {0}")]
    Signer(crate::signing::SolanaSignError),
    #[error("invalid transfer: {0}")]
    Invalid(String),
    /// The staged blockhash can no longer be included: the cluster's block
    /// height has passed its last valid height. Typed so a caller can tell
    /// "stage it again" from every other refusal.
    #[error(
        "{expired}, or expires too soon to ask the owner: it is valid until block height {last_valid_block_height}, and the current block height is {current}; restage the transfer (while an approval of it can still send it, restage waits for block height {last_valid_block_height} to pass)",
        expired = BLOCKHASH_EXPIRED
    )]
    BlockhashExpired {
        last_valid_block_height: u64,
        current: u64,
    },
    /// The cluster answering is not the one the transfer was staged on.
    #[error("live cluster genesis {observed} differs from staged genesis {staged}")]
    GenesisChanged { observed: String, staged: String },

    /// Refused for now: the cluster has not moved far enough yet, and time,
    /// not a change to the request, clears it. Retry the same request later.
    #[error("{0}")]
    NotYet(String),
}

impl EngineError {
    /// Whether no retry of the same entry can succeed: its blockhash
    /// expired, the cluster is not the one it was staged on, the entry
    /// fails Bloom's own checks, or Broker refused in a way its retry
    /// contract says stands. A refusal only time clears ([`Self::NotYet`]),
    /// RPC and outbox errors, and a Broker refusal it says to retry, may be
    /// transient.
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::BlockhashExpired { .. }
            | Self::GenesisChanged { .. }
            | Self::Invalid(_)
            | Self::Chain(SolanaRpcError::GenesisMismatch { .. }) => true,
            Self::Signer(error) => error.is_permanent(),
            Self::NotYet(_) | Self::Outbox(_) | Self::Chain(_) => false,
        }
    }
}

/// Orchestrates the native SOL transfer lifecycle.
pub struct SolanaTransferEngine {
    outbox: SolanaOutbox,
    client: SolanaClient,
    signer: SolanaTransferSigner,
    chain: String,
    operation_locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    slot_estimate: Mutex<Option<(Instant, u128)>>,
}

impl SolanaTransferEngine {
    pub fn new(
        outbox: SolanaOutbox,
        client: SolanaClient,
        signer: SolanaTransferSigner,
        chain: impl Into<String>,
    ) -> Self {
        Self {
            outbox,
            client,
            signer,
            chain: chain.into(),
            operation_locks: Mutex::new(HashMap::new()),
            slot_estimate: Mutex::new(None),
        }
    }

    pub fn outbox(&self) -> &SolanaOutbox {
        &self.outbox
    }

    /// Whether the cluster is past the last block at which `entry`'s
    /// blockhash is valid. Once it is, nothing can send that message, so no
    /// approval of it can either.
    pub async fn blockhash_passed(&self, entry: &SolanaOutboxEntry) -> Result<bool, EngineError> {
        Ok(self.client.get_block_height().await? > entry.staged.last_valid_block_height)
    }

    pub fn chain(&self) -> &str {
        &self.chain
    }

    fn operation_lock(&self, wallet: &str, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = format!("{wallet}\0{}\0{id}", self.chain);
        let mut locks = self
            .operation_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        lock
    }

    async fn require_fresh_blockhash(
        &self,
        last_valid_block_height: u64,
    ) -> Result<u64, EngineError> {
        let current = self.client.get_block_height().await?;
        check_fresh_blockhash(current, last_valid_block_height)
    }

    /// Bloom's estimate of the cluster's time per block; see [`MAX_SLOT_MS`].
    /// One estimate, read or fallen back to, serves every caller for
    /// [`SLOT_ESTIMATE_TTL`].
    async fn ms_per_block(&self) -> u128 {
        let cached = *self
            .slot_estimate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, ms)) = cached
            && at.elapsed() < SLOT_ESTIMATE_TTL
        {
            return ms;
        }
        let ms = match self.client.recent_ms_per_slot().await {
            Ok(ms) => u128::from(ms).clamp(MIN_SLOT_MS, MAX_SLOT_MS),
            Err(error) => {
                tracing::debug!(%error, chain = %self.chain, "solana_engine.slot_time_unread");
                FALLBACK_SLOT_MS
            }
        };
        let mut slot_estimate = self
            .slot_estimate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A concurrent caller may have stored one first; keep theirs.
        match *slot_estimate {
            Some((at, cached)) if at.elapsed() < SLOT_ESTIMATE_TTL => cached,
            _ => {
                *slot_estimate = Some((Instant::now(), ms));
                ms
            }
        }
    }

    /// Stage a native transfer: fetch a recent blockhash, build the canonical
    /// legacy message, and persist the write-once intent in `pending/<id>/`.
    ///
    /// Staging an economically identical active transfer is idempotent: the
    /// same message (same payer, destination, lamports, and blockhash) is one
    /// Solana transaction with one deterministic signature, so the existing
    /// entry is returned instead of creating a second receipt-eligible
    /// outbox identity for the same payment.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage(
        &self,
        wallet: &str,
        fee_payer: &[u8; 32],
        account_pin: SolanaAccountPin,
        destination: &[u8; 32],
        lamports: u64,
        test_network: bool,
        now_ms: u128,
    ) -> Result<StagedSolanaTransfer, EngineError> {
        // The empty id cannot collide with real outbox ids, so it names the
        // per-wallet staging lane: two concurrent stagings of the same
        // economic intent must both pass (or fail) the duplicate check
        // together, not interleave around it.
        let operation_lock = self.operation_lock(wallet, "");
        let _operation_guard = operation_lock.lock().await;
        let id = self.outbox.allocate_id();
        self.stage_with_id(
            id,
            StageRequest {
                wallet,
                fee_payer,
                account_pin,
                destination,
                lamports,
                test_network,
                now_ms,
                retired_blockhash: None,
            },
        )
        .await
    }

    /// Refuse an intent whose `test_network` does not match the cluster,
    /// as the cluster proves it by genesis, before anything is staged.
    pub async fn require_network(&self, test_network: bool) -> Result<(), EngineError> {
        let genesis = self.client.verify_genesis().await?;
        self.check_network(&genesis, test_network)
    }

    /// Refuse to replace `staged` unless the chain still identifies as the
    /// cluster it was staged and approved on, never one a changed pin now
    /// points at.
    pub async fn require_cluster(&self, staged: &StagedSolanaTransfer) -> Result<(), EngineError> {
        let live = self.client.verify_genesis().await?;
        if live == staged.genesis_hash {
            return Ok(());
        }
        Err(EngineError::Invalid(format!(
            "{} now identifies as cluster {live}, but {} was staged on {}; nothing was \
             restaged. Stage a new transfer on the cluster you mean",
            self.chain, staged.id, staged.genesis_hash
        )))
    }

    fn check_network(&self, genesis: &str, test_network: bool) -> Result<(), EngineError> {
        let chain = &self.chain;
        match (
            genesis == bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH,
            test_network,
        ) {
            (false, false) => Err(EngineError::Invalid(format!(
                "{chain} is a test network: its SOL has no value, so nothing was staged. \
                 Add \"test_network\":true only when the user asked for a test-network \
                 transfer; a payment goes on solana-mainnet"
            ))),
            (true, true) => Err(EngineError::Invalid(format!(
                "{chain} is Solana mainnet, where SOL is real money, but the intent says \
                 \"test_network\":true, so nothing was staged. A rehearsal goes on \
                 solana-devnet; drop the flag only if the user asked for a real payment"
            ))),
            _ => Ok(()),
        }
    }

    async fn stage_with_id(
        &self,
        id: String,
        request: StageRequest<'_>,
    ) -> Result<StagedSolanaTransfer, EngineError> {
        let StageRequest {
            wallet,
            fee_payer,
            account_pin,
            destination,
            lamports,
            test_network,
            now_ms,
            retired_blockhash,
        } = request;
        // Verify cluster genesis first so a slow genesis probe cannot age the
        // fetched blockhash and a wrong-cluster error is never masked by a
        // blockhash or height error. Every configured endpoint must still
        // identify as the configured cluster before any transfer is staged.
        let genesis_hash = self.client.verify_genesis().await?;
        // Mainnet and test clusters never share an intent; enforced here so
        // no caller of `stage` can skip it.
        self.check_network(&genesis_hash, test_network)?;
        let (blockhash_res, height_res, ms_per_block) = tokio::join!(
            self.client.get_latest_blockhash(),
            self.client.get_block_height(),
            self.ms_per_block(),
        );
        let blockhash = blockhash_res?;
        // Checked before anything is written: a replacement staged with the
        // old blockhash would be the expired message again, and would stay
        // the reserved replacement for every later restage.
        if retired_blockhash == Some(blockhash.blockhash.as_str()) {
            return Err(EngineError::NotYet(NO_NEWER_BLOCKHASH.into()));
        }
        let current_height = check_fresh_blockhash(height_res?, blockhash.last_valid_block_height)?;
        // What the RPC answered, not the request, is at fault below: a
        // retry, or another endpoint, may answer properly.
        let blockhash_bytes: [u8; 32] = bs58::decode(&blockhash.blockhash)
            .into_vec()
            .map_err(|e| SolanaRpcError::Decode(format!("blockhash base58: {e}")))?
            .try_into()
            .map_err(|_| SolanaRpcError::Decode("blockhash must be 32 bytes".into()))?;
        let message = build_transfer_message(fee_payer, destination, lamports, &blockhash_bytes)
            .map_err(|e| EngineError::Invalid(e.to_string()))?;
        let message_b64 = base64::engine::general_purpose::STANDARD.encode(&message);
        let fee_lamports = self
            .client
            .get_fee_for_message(&message_b64)
            .await?
            .ok_or_else(|| {
                SolanaRpcError::Decode("RPC could not quote the exact message fee".into())
            })?;
        let payload_digest_hex = hex::encode(Sha256::digest(&message));
        // One message is one chain transaction: the Ed25519 signature over
        // it is deterministic, so a duplicate staged entry could never buy a
        // second payment — only a second success receipt for the same one.
        match self
            .outbox
            .find_by_message(wallet, &self.chain, &message_b64)?
        {
            Some(crate::outbox::MessageDuplicate::Pending(existing)) => {
                return Ok(*existing);
            }
            Some(crate::outbox::MessageDuplicate::Dispatched) => {
                return Err(EngineError::Invalid(
                    "an identical transfer (same account, destination, amount, and blockhash) \
                     was already dispatched; its outcome is reconciled by signature — read its \
                     receipt, or wait for the blockhash to rotate before paying again"
                        .into(),
                ));
            }
            None => {}
        }
        // Turn the fetched blockhash's `last_valid_block_height` into a
        // wall-clock expiry so a staged-but-abandoned transfer is eventually
        // reaped by the sweep guard instead of lingering forever (the sweep's
        // `!= 0` guard treats `expires_ms: 0` as "never expires").
        let expires_ms = now_ms
            + u128::from(
                blockhash
                    .last_valid_block_height
                    .saturating_sub(current_height),
            ) * ms_per_block;
        let staged = StagedSolanaTransfer {
            id,
            wallet: wallet.to_string(),
            chain: self.chain.clone(),
            fee_payer: bs58::encode(fee_payer).into_string(),
            account_fingerprint: account_pin.fingerprint,
            account_derivation_path: account_pin.derivation_path,
            destination: bs58::encode(destination).into_string(),
            lamports,
            fee_lamports,
            genesis_hash,
            blockhash: blockhash.blockhash,
            last_valid_block_height: blockhash.last_valid_block_height,
            message_b64,
            payload_digest_hex,
            signature: None,
            created_ms: now_ms,
            expires_ms,
            status: SolanaTxStatus::Pending,
        };
        let notice = crate::types::test_sol_notice(&staged.chain, &staged.genesis_hash)
            .map(|notice| format!("{notice}\n"))
            .unwrap_or_default();
        self.outbox.write_pending(
            &staged,
            &format!(
                "{notice}Solana native transfer: {} → {} ({lamports} lamports)\nblockhash {} valid through block {}\n",
                staged.fee_payer,
                staged.destination,
                staged.blockhash,
                staged.last_valid_block_height,
            ),
        )?;
        Ok(staged)
    }

    /// Replace an expired pending transfer with the same economic intent and
    /// a fresh blockhash/fee quote. This is deliberately explicit: the old
    /// message cannot be mutated after approval, and its approval/signature
    /// are never reused for the replacement.
    pub async fn restage_expired(
        &self,
        wallet: &str,
        id: &str,
        fee_payer: &[u8; 32],
        now_ms: u128,
    ) -> Result<StagedSolanaTransfer, EngineError> {
        let operation_lock = self.operation_lock(wallet, id);
        let _operation_guard = operation_lock.lock().await;
        let (entry, found_in) = self.outbox.read_restageable(wallet, &self.chain, id)?;
        // A swept entry is only recoverable if it went stale. Anything else in
        // `failed` — a policy refusal, say — is a decision, not an accident,
        // and must not be revived by restaging it.
        if found_in == SolanaOutboxState::Failed && entry.staged.status != SolanaTxStatus::Expired {
            return Err(EngineError::Invalid(
                "only an expired failed transfer can be restaged".into(),
            ));
        }
        // Expired, or too close to it to ask the owner: `sign` refuses to
        // open a ceremony then, so restage must accept what it refused.
        let current = self.client.get_block_height().await?;
        let left_ms = u128::from(entry.staged.last_valid_block_height.saturating_sub(current))
            * self.ms_per_block().await;
        if current <= entry.staged.last_valid_block_height && left_ms >= MIN_APPROVAL_MS {
            return Err(EngineError::NotYet(format!(
                "staged blockhash remains valid through block {}; current block height is {current}",
                entry.staged.last_valid_block_height
            )));
        }
        let stored_fee_payer: [u8; 32] = bs58::decode(&entry.staged.fee_payer)
            .into_vec()
            .map_err(|error| EngineError::Invalid(format!("fee payer base58: {error}")))?
            .try_into()
            .map_err(|_| EngineError::Invalid("fee payer must be 32 bytes".into()))?;
        if stored_fee_payer != *fee_payer {
            return Err(EngineError::Invalid(
                "resolved signing key differs from the staged fee payer".into(),
            ));
        }
        let destination: [u8; 32] = bs58::decode(&entry.staged.destination)
            .into_vec()
            .map_err(|error| EngineError::Invalid(format!("destination base58: {error}")))?
            .try_into()
            .map_err(|_| EngineError::Invalid("destination must be 32 bytes".into()))?;
        self.require_cluster(&entry.staged).await?;
        let replacement_id = self.outbox.reserve_restage_replacement(&entry)?;
        let replacement = match self.outbox.read(wallet, &self.chain, &replacement_id) {
            Ok(replacement) => replacement.staged,
            Err(OutboxError::NotFound(_)) => {
                self.stage_with_id(
                    replacement_id,
                    StageRequest {
                        wallet,
                        fee_payer,
                        // The replacement is the same transfer from the same account,
                        // so it carries the original pin forward rather than being
                        // re-resolved.
                        account_pin: SolanaAccountPin {
                            fingerprint: entry.staged.account_fingerprint.clone(),
                            derivation_path: entry.staged.account_derivation_path.clone(),
                        },
                        destination: &destination,
                        lamports: entry.staged.lamports,
                        // The original's own kind of SOL: the cluster was
                        // just checked to be the one it was staged on.
                        test_network: entry.staged.genesis_hash
                            != bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH,
                        now_ms,
                        retired_blockhash: Some(&entry.staged.blockhash),
                    },
                )
                .await?
            }
            Err(error) => return Err(error.into()),
        };
        // Staging refuses the old blockhash before writing anything, so
        // only an earlier Bloom left a replacement with it on disk. Retiring
        // the entry for its own message would leave nothing to send, and the
        // replacement stays reserved, so no wait clears it.
        if replacement.blockhash == entry.staged.blockhash {
            return Err(EngineError::Invalid(format!(
                "{id} is reserved to be replaced by {}, which carries its own expired \
                 blockhash, so it cannot be restaged. Stage the transfer again as a new one",
                replacement.id
            )));
        }

        let mut expired = entry;
        expired.staged.status = SolanaTxStatus::Expired;
        if expired.state == SolanaOutboxState::Pending {
            let old_dir = self
                .outbox
                .transition(&expired, SolanaOutboxState::Failed)?;
            expired.state = SolanaOutboxState::Failed;
            expired.dir = old_dir;
        }
        self.outbox.rewrite_intent(&expired)?;
        self.outbox
            .write_restage_advice(&expired, &replacement.id)?;
        Ok(replacement)
    }

    /// Cancel a transfer only while no broadcast attempt can be in flight.
    /// When a ceremony was prepared for the entry, best-effort cancels it on
    /// the Broker after the outbox transition succeeds (matching EVM).
    pub async fn cancel(&self, wallet: &str, id: &str) -> Result<(), EngineError> {
        let operation_lock = self.operation_lock(wallet, id);
        let operation_guard = operation_lock.lock().await;
        let message = self
            .outbox
            .read_in_state(wallet, &self.chain, id, SolanaOutboxState::Pending)
            .ok()
            .and_then(|entry| {
                base64::engine::general_purpose::STANDARD
                    .decode(&entry.staged.message_b64)
                    .ok()
            });
        // A confirm records the challenge outside this lock, so whether the
        // entry has one is read as it moves: one recorded before the move
        // goes with it, and one attempted after finds no entry, fails, and
        // withdraws the ceremony itself. Looking before the move would miss
        // one recorded in between, leaving the owner a live link.
        let had_challenge = self.outbox.cancel(wallet, &self.chain, id)?;
        let ceremony_message = message.filter(|_| had_challenge);
        // The entry is already in `failed/`, so other work on it need not
        // wait for Broker. This cancel still waits for Broker to withdraw the
        // ceremony (up to the client's request timeout) before it returns,
        // as an EVM cancel does.
        drop(operation_guard);
        if let Some(message) = ceremony_message {
            self.signer.cancel_approval_ceremony(&message).await;
        }
        Ok(())
    }

    /// Withdraw the owner's ceremony for `staged`, best effort: for a
    /// ceremony Broker prepared whose challenge could not be recorded, so
    /// neither the agent nor a later cancel can find it.
    pub async fn withdraw_ceremony(&self, staged: &StagedSolanaTransfer) {
        if let Ok(message) = base64::engine::general_purpose::STANDARD.decode(&staged.message_b64) {
            self.signer.cancel_approval_ceremony(&message).await;
        }
    }

    /// Confirm and sign a staged transfer. On `Signed` the signature is
    /// recorded in the outbox, but the entry **stays `pending`** — it only
    /// moves to `sent` once [`Self::broadcast`] claims the submission before
    /// dispatch. A signed
    /// message with no broadcast attempt yet is still exactly as
    /// retryable/cancellable as an unsigned one. After dispatch, `sent`
    /// conservatively means the outcome may be unknown and reconciliation
    /// owns the deterministic signature. On
    /// `ApprovalRequired` the ceremony details are returned and the entry
    /// stays pending for a retry with the returned `approval_id`.
    ///
    /// Signing holds the entry's operation lock, so it is serialized against
    /// a concurrent confirm, cancel, restage or broadcast of the same entry.
    /// A signature already recorded for the entry is returned as `Signed`
    /// without asking the Broker again: that signature was the approval's
    /// single use, and a second request would be refused as a replay even
    /// though the signed bytes are ready to broadcast.
    pub async fn sign(
        &self,
        wallet: &str,
        id: &str,
        fee_payer: &[u8; 32],
        account_key_ref: Option<KeyRef>,
        approval_id: Option<Digest32>,
        now_ms: u128,
    ) -> Result<SolanaSignOutcome, EngineError> {
        let operation_lock = self.operation_lock(wallet, id);
        let _operation_guard = operation_lock.lock().await;
        let entry =
            self.outbox
                .read_in_state(wallet, &self.chain, id, SolanaOutboxState::Pending)?;
        let message = base64::engine::general_purpose::STANDARD
            .decode(&entry.staged.message_b64)
            .map_err(|e| EngineError::Invalid(format!("message base64: {e}")))?;
        validate_staged_message(&entry.staged, fee_payer, &message)?;
        validate_staged_account(&entry.staged, account_key_ref.as_ref())?;
        if let Some(recorded) = self.outbox.recorded_signature(&entry)? {
            let signature: [u8; 64] = bs58::decode(&recorded)
                .into_vec()
                .map_err(|e| EngineError::Invalid(format!("signature base58: {e}")))?
                .try_into()
                .map_err(|_| EngineError::Invalid("signature must be 64 bytes".into()))?;
            if !verify_signature(fee_payer, &message, &signature) {
                return Err(EngineError::Invalid(
                    "recorded signature does not verify over the staged message".into(),
                ));
            }
            return Ok(SolanaSignOutcome::Signed { signature });
        }
        // The approval ends no later than the blockhash: an owner who approves
        // after it has expired would approve a transfer that can no longer go
        // out. The slot estimate errs short, so the page may close a little
        // before the transfer stops being signable, never after.
        let current_height = self
            .require_fresh_blockhash(entry.staged.last_valid_block_height)
            .await?;
        let request_ttl_ms = now_ms + u128::from(SIGN_TTL_MS);
        let expires_at_ms = if approval_id.is_some() {
            // A sign under an approval the owner already gave goes ahead at
            // once, without estimating anything: the request only has to
            // live long enough to be answered, and broadcast re-checks the
            // live height.
            request_ttl_ms
        } else {
            let blockhash_expires_ms = now_ms
                + u128::from(
                    entry
                        .staged
                        .last_valid_block_height
                        .saturating_sub(current_height),
                ) * self.ms_per_block().await;
            // Too little time left to ask the owner: stage it again instead.
            if blockhash_expires_ms < now_ms + MIN_APPROVAL_MS {
                return Err(EngineError::BlockhashExpired {
                    last_valid_block_height: entry.staged.last_valid_block_height,
                    current: current_height,
                });
            }
            request_ttl_ms.min(blockhash_expires_ms)
        };
        let canonical_plan_facts = serde_jcs::to_vec(&entry.staged)
            .map_err(|e| EngineError::Invalid(format!("canonical plan facts: {e}")))?;
        let plan_facts_digest = Digest32::from_bytes(Sha256::digest(&canonical_plan_facts).into());

        let outcome = self
            .signer
            .sign_transfer(crate::signing::SignTransferRequest {
                wallet_id: wallet,
                fee_payer,
                account_key_ref,
                message_bytes: &message,
                destination: &entry.staged.destination,
                lamports: entry.staged.lamports,
                fee_lamports: entry.staged.fee_lamports,
                genesis_hash: &entry.staged.genesis_hash,
                recent_blockhash: &entry.staged.blockhash,
                last_valid_block_height: entry.staged.last_valid_block_height,
                approval_id,
                issued_at_ms: now_ms.min(u128::from(u64::MAX)) as u64,
                expires_at_ms: expires_at_ms.min(u128::from(u64::MAX)) as u64,
                canonical_plan_facts_digest: plan_facts_digest,
            })
            .await
            .map_err(EngineError::Signer)?;

        if let SolanaSignOutcome::Signed { signature } = &outcome {
            let signature_b58 = bs58::encode(signature).into_string();
            self.outbox
                .record_signature(wallet, &self.chain, id, &signature_b58)?;
        }
        Ok(outcome)
    }

    /// Broadcast a signed transfer with at-most-once submission semantics.
    ///
    /// The exact raw transaction and deterministic signature are durably
    /// recorded, and the entry is made non-cancellable, before the network
    /// write begins. A timeout or lost response is therefore reconciled by
    /// signature instead of being misreported as a safe-to-retry pending
    /// transfer. `sent` means "a broadcast may have been attempted", not that
    /// the endpoint acknowledged or the cluster finalized it.
    pub async fn broadcast(
        &self,
        wallet: &str,
        id: &str,
        now_ms: u128,
    ) -> Result<String, EngineError> {
        let operation_lock = self.operation_lock(wallet, id);
        let _operation_guard = operation_lock.lock().await;
        if self.client.configured_genesis().is_none_or(str::is_empty) {
            return Err(EngineError::Invalid(
                "cannot broadcast without an expected genesis hash".into(),
            ));
        }
        let entry =
            self.outbox
                .read_in_state(wallet, &self.chain, id, SolanaOutboxState::Pending)?;
        // Both preflight reads must pass before anything is written, and
        // neither depends on the other, so they are issued together: after
        // the owner approves, every round trip to the cluster is time the
        // blockhash has left. The genesis result is still judged first, so a
        // wrong cluster is reported as such even when the window has closed.
        let (observed_genesis, block_height) = tokio::join!(
            self.client.verify_genesis(),
            self.require_fresh_blockhash(entry.staged.last_valid_block_height),
        );
        let observed_genesis = observed_genesis?;
        if observed_genesis != entry.staged.genesis_hash {
            return Err(EngineError::GenesisChanged {
                observed: observed_genesis,
                staged: entry.staged.genesis_hash.clone(),
            });
        }
        let block_height = block_height?;
        let signature_b58 = self
            .outbox
            .recorded_signature(&entry)?
            .ok_or_else(|| EngineError::Invalid("entry has no recorded signature".into()))?;
        let signature: [u8; 64] = bs58::decode(&signature_b58)
            .into_vec()
            .map_err(|e| EngineError::Invalid(format!("signature base58: {e}")))?
            .try_into()
            .map_err(|_| EngineError::Invalid("signature must be 64 bytes".into()))?;
        let message = base64::engine::general_purpose::STANDARD
            .decode(&entry.staged.message_b64)
            .map_err(|e| EngineError::Invalid(format!("message base64: {e}")))?;
        let fee_payer: [u8; 32] = bs58::decode(&entry.staged.fee_payer)
            .into_vec()
            .map_err(|e| EngineError::Invalid(format!("fee payer base58: {e}")))?
            .try_into()
            .map_err(|_| EngineError::Invalid("fee payer must be 32 bytes".into()))?;
        validate_staged_message(&entry.staged, &fee_payer, &message)?;
        if !verify_signature(&fee_payer, &message, &signature) {
            return Err(EngineError::Invalid(
                "recorded signature does not verify over the staged message".into(),
            ));
        }
        let tx_bytes = assemble_transaction(&message, &signature)
            .map_err(|e| EngineError::Invalid(e.to_string()))?;
        let tx_b64 = base64::engine::general_purpose::STANDARD.encode(&tx_bytes);

        // Persist the exact attempt before any network effect. The marker is
        // written after the private raw bytes, so every published marker is
        // complete and hash-verifiable after a crash.
        self.outbox
            .write_broadcast_attempt(&entry, &signature_b58, &tx_bytes, now_ms)?;

        // Claim the entry for reconciliation before simulation, which already
        // gives the signed bytes to an RPC. Once in `sent`, neither cancel nor
        // restage can present a transaction that may still land as terminal,
        // and a crash, failed simulation or ambiguous response is recoverable
        // by deterministic signature without retrying the write.
        let mut staged = entry.staged.clone();
        staged.status = SolanaTxStatus::Sent;
        let target_state = SolanaOutboxState::from_status(&staged.status);
        let sent_dir = self.outbox.transition(&entry, target_state)?;
        let sent_entry = SolanaOutboxEntry {
            state: target_state,
            staged,
            dir: sent_dir,
        };
        self.outbox.rewrite_intent(&sent_entry)?;

        // Every way out from here leaves a marker beside the `sent/` entry,
        // so a later confirm can tell a submitted transfer from one Bloom
        // stopped before submitting, and a background broadcast's failure is
        // readable where the entry now is.
        match self
            .simulate_and_submit(&sent_entry, &tx_b64, &signature_b58, block_height)
            .await
        {
            Ok(submitted) => {
                let marker = serde_json::json!({
                    "schema": SUBMISSION_SCHEMA,
                    "signature": submitted,
                    "submitted_at_ms": now_ms_u64(),
                });
                // The transfer is submitted whether or not this lands; the
                // reconciler's receipt says so too, so a failure here only
                // costs a later confirm its early answer.
                if let Err(error) = serde_json::to_vec_pretty(&marker)
                    .map_err(OutboxError::from)
                    .and_then(|bytes| self.outbox.write_submission(&sent_entry, &bytes))
                {
                    tracing::warn!(wallet, id, %error, "solana_outbox.submission_unrecorded");
                }
                Ok(submitted)
            }
            Err((submission, error)) => {
                let valid_until = sent_entry.staged.last_valid_block_height;
                let (submitted, next) = match submission {
                    // Simulation already handed the signed bytes to an RPC,
                    // so the transaction can still land until its blockhash
                    // expires, whoever submits it. A replacement staged
                    // before then could pay twice.
                    Submission::NotAttempted => (
                        serde_json::json!(false),
                        format!(
                            "Bloom did not submit this transaction, but it is signed and stays valid until block height {valid_until}. Do not stage it again before then: Bloom looks it up by signature and records receipt.json here if it lands, or unresolved.md once it can no longer land."
                        ),
                    ),
                    Submission::Unknown => (
                        serde_json::json!("unknown"),
                        "The transaction may have been submitted. Do not stage it again: Bloom looks it up by signature and records receipt.json or unresolved.md here.".to_owned(),
                    ),
                };
                let record = serde_json::json!({
                    "schema": BROADCAST_ERROR_SCHEMA,
                    "signature": signature_b58,
                    "at_ms": now_ms_u64(),
                    "submitted": submitted,
                    "error": error.to_string(),
                    "next": next,
                });
                if let Err(write_error) = serde_json::to_vec_pretty(&record)
                    .map_err(OutboxError::from)
                    .and_then(|bytes| self.outbox.write_broadcast_error(&sent_entry, &bytes))
                {
                    tracing::warn!(
                        wallet,
                        id,
                        error = %write_error,
                        "solana_outbox.broadcast_error_unrecorded"
                    );
                }
                Err(error)
            }
        }
    }

    /// Simulate the signed bytes, then submit them. A failure says whether
    /// `sendTransaction` was reached: before it, nothing was submitted.
    async fn simulate_and_submit(
        &self,
        sent_entry: &SolanaOutboxEntry,
        tx_b64: &str,
        signature_b58: &str,
        block_height: u64,
    ) -> Result<String, (Submission, EngineError)> {
        let not_attempted = |error: EngineError| (Submission::NotAttempted, error);
        // Run an explicit signature-verifying preflight over the exact bytes
        // that will be submitted and persist only its public diagnostics.
        let simulation = self
            .client
            .simulate_transaction(tx_b64)
            .await
            .map_err(|error| not_attempted(error.into()))?;
        let artifact = SimulationArtifact {
            schema: SIMULATION_SCHEMA,
            block_height,
            last_valid_block_height: sent_entry.staged.last_valid_block_height,
            success: simulation.err.is_none(),
            error: &simulation.err,
            units_consumed: simulation.units_consumed,
            logs: &simulation.logs,
        };
        let artifact_bytes = serde_json::to_vec_pretty(&artifact).map_err(|error| {
            not_attempted(EngineError::Invalid(format!(
                "simulation artifact: {error}"
            )))
        })?;
        self.outbox
            .write_simulation(sent_entry, &artifact_bytes)
            .map_err(|error| not_attempted(error.into()))?;
        if let Some(error) = simulation.err {
            return Err(not_attempted(EngineError::Invalid(format!(
                "signed transaction simulation failed: {error}"
            ))));
        }

        // A failed or lost response does not prove the transaction was not
        // forwarded, so from here an error leaves the submission unknown.
        let submitted = self
            .client
            .send_transaction(tx_b64)
            .await
            .map_err(|error| (Submission::Unknown, error.into()))?;
        if submitted != signature_b58 {
            return Err((
                Submission::Unknown,
                EngineError::Invalid(format!(
                    "RPC returned transaction signature {submitted}, but Bloom submitted {signature_b58}"
                )),
            ));
        }
        Ok(submitted)
    }

    /// What became of an entry in `sent/`, once any broadcast of it still
    /// running has finished: this waits on the entry's operation lock.
    pub async fn sent_outcome(
        &self,
        wallet: &str,
        id: &str,
    ) -> Result<SolanaSentOutcome, EngineError> {
        let operation_lock = self.operation_lock(wallet, id);
        let _operation_guard = operation_lock.lock().await;
        let entry = self
            .outbox
            .read_in_state(wallet, &self.chain, id, SolanaOutboxState::Sent)?;
        // A receipt is final, so it decides: one that failed on chain is
        // not a send, though the RPC accepted it.
        if let Some(receipt) = self.outbox.read_receipt(wallet, &self.chain, id)? {
            return Ok(if receipt.is_success() {
                SolanaSentOutcome::Submitted
            } else {
                SolanaSentOutcome::FailedOnChain {
                    error: receipt
                        .err
                        .map_or_else(|| "no error given".to_owned(), |err| err.to_string()),
                }
            });
        }
        // The reconciler gave up looking: an accepted submission whose
        // signature no RPC reports once its blockhash expired is not known
        // to be a send.
        if entry.dir.join(crate::types::UNRESOLVED_FILE).is_file() {
            return Ok(SolanaSentOutcome::Unresolved);
        }
        if entry.dir.join(crate::outbox::SUBMISSION_FILE).is_file() {
            return Ok(SolanaSentOutcome::Submitted);
        }
        let Ok(bytes) = std::fs::read(entry.dir.join(crate::outbox::BROADCAST_ERROR_FILE)) else {
            // In `sent/` with no outcome recorded: Bloom stopped
            // mid-broadcast, or an earlier build sent it.
            return Ok(SolanaSentOutcome::Unknown { error: None });
        };
        let record: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(OutboxError::from)?;
        let error = record["error"].as_str().unwrap_or_default().to_owned();
        Ok(if record["submitted"] == false {
            SolanaSentOutcome::NotSubmitted {
                error,
                valid_until_block_height: entry.staged.last_valid_block_height,
            }
        } else {
            SolanaSentOutcome::Unknown { error: Some(error) }
        })
    }
}

/// Whether a broadcast that failed after its entry moved to `sent/` reached
/// `sendTransaction`.
enum Submission {
    NotAttempted,
    Unknown,
}

/// What became of an entry in `sent/`; see
/// [`SolanaTransferEngine::sent_outcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolanaSentOutcome {
    /// The RPC accepted the transaction, or Bloom found it succeeded on
    /// chain.
    Submitted,
    /// It landed and was finalized, but failed on chain for `error`: the
    /// fee was paid and nothing was transferred.
    FailedOnChain { error: String },
    /// Bloom stopped before submitting it, for `error`. Its signed bytes
    /// reached an RPC during simulation, so it can still land until
    /// `valid_until_block_height`.
    NotSubmitted {
        error: String,
        valid_until_block_height: u64,
    },
    /// It may have been submitted; reconciliation settles it by signature.
    Unknown { error: Option<String> },
    /// No RPC reported it by the time its blockhash expired, so it can no
    /// longer land, but it may have landed unseen: `unresolved.md` says how
    /// to check before paying again.
    Unresolved,
}

const SUBMISSION_SCHEMA: &str = "bloom.solana-submission/1";
const BROADCAST_ERROR_SCHEMA: &str = "bloom.solana-broadcast-error/1";

fn now_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

fn check_fresh_blockhash(current: u64, last_valid_block_height: u64) -> Result<u64, EngineError> {
    if current > last_valid_block_height {
        return Err(EngineError::BlockhashExpired {
            last_valid_block_height,
            current,
        });
    }
    Ok(current)
}

/// The signing key must be the exact derived child the transfer was staged
/// for.
///
/// The staged message bytes commit to one fee payer, and the sealed approval
/// commits to one `KeyRef`. Re-resolving the wallet's children at signing time
/// could pick a different active child, which would then be asked to sign a
/// message it was never staged for, so the pinned fingerprint is checked
/// rather than trusted.
///
/// An entry staged before account selection existed carries no fingerprint. It
/// is accepted, because it cannot have been staged against a second child, and
/// `validate_staged_message` has already tied the key to the staged fee payer.
fn validate_staged_account(
    staged: &StagedSolanaTransfer,
    account_key_ref: Option<&bloom_broker_api::KeyRef>,
) -> Result<(), EngineError> {
    let Some(pinned) = staged.account_fingerprint.as_deref() else {
        return Ok(());
    };
    let Some(selected) = account_key_ref else {
        return Err(EngineError::Invalid(
            "staged transfer pins a derived Solana account but none was selected for signing"
                .into(),
        ));
    };
    if selected.public_key_fingerprint.as_str() != pinned {
        return Err(EngineError::Invalid(
            "selected Solana account differs from the account this transfer was staged for".into(),
        ));
    }
    if let Some(expected_path) = staged.account_derivation_path.as_deref() {
        let selected_path = match selected.derivation.as_ref() {
            Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                path,
                ..
            }) => path.as_str(),
            _ => {
                return Err(EngineError::Invalid(
                    "selected Solana account has no canonical BIP-39 derivation path".into(),
                ));
            }
        };
        if selected_path != expected_path {
            return Err(EngineError::Invalid(
                "selected Solana account derivation path differs from the staged transfer".into(),
            ));
        }
    }
    Ok(())
}

fn validate_staged_message(
    staged: &StagedSolanaTransfer,
    expected_fee_payer: &[u8; 32],
    message: &[u8],
) -> Result<(), EngineError> {
    let stored_fee_payer: [u8; 32] = bs58::decode(&staged.fee_payer)
        .into_vec()
        .map_err(|e| EngineError::Invalid(format!("fee payer base58: {e}")))?
        .try_into()
        .map_err(|_| EngineError::Invalid("fee payer must be 32 bytes".into()))?;
    if &stored_fee_payer != expected_fee_payer {
        return Err(EngineError::Invalid(
            "resolved signing key differs from the staged fee payer".into(),
        ));
    }
    let destination: [u8; 32] = bs58::decode(&staged.destination)
        .into_vec()
        .map_err(|e| EngineError::Invalid(format!("destination base58: {e}")))?
        .try_into()
        .map_err(|_| EngineError::Invalid("destination must be 32 bytes".into()))?;
    let blockhash: [u8; 32] = bs58::decode(&staged.blockhash)
        .into_vec()
        .map_err(|e| EngineError::Invalid(format!("blockhash base58: {e}")))?
        .try_into()
        .map_err(|_| EngineError::Invalid("blockhash must be 32 bytes".into()))?;
    let expected =
        build_transfer_message(&stored_fee_payer, &destination, staged.lamports, &blockhash)
            .map_err(|e| EngineError::Invalid(e.to_string()))?;
    if expected != message {
        return Err(EngineError::Invalid(
            "serialized message differs from immutable staged transfer facts".into(),
        ));
    }
    let digest = hex::encode(Sha256::digest(message));
    if digest != staged.payload_digest_hex {
        return Err(EngineError::Invalid(
            "serialized message digest differs from staged payload digest".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_ref_with(fingerprint: &str) -> KeyRef {
        KeyRef {
            backend: bloom_broker_api::Token::new("local").unwrap(),
            backend_instance: bloom_broker_api::Token::new("primary").unwrap(),
            locator: "wallet/derived/0".into(),
            key_spec: bloom_broker_api::KeySpec::Ed25519,
            public_key_fingerprint: Digest32::new(fingerprint.to_owned()).unwrap(),
            derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref: bloom_broker_api::Token::new("wallet-seed").unwrap(),
                profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                path: "m/44'/501'/0'/0'".into(),
            }),
        }
    }

    #[test]
    fn a_pinned_account_must_be_reselected_exactly_to_sign() {
        let (mut staged, _, _) = staged_fixture();
        let pinned = "aa".repeat(32);
        staged.account_fingerprint = Some(pinned.clone());

        // The account the transfer was staged for.
        validate_staged_account(&staged, Some(&key_ref_with(&pinned)))
            .expect("the pinned account signs its own staged transfer");

        // A different active child must not be able to sign a message that
        // was built for, and approved against, another account.
        let other = "bb".repeat(32);
        let error = validate_staged_account(&staged, Some(&key_ref_with(&other)))
            .expect_err("a substituted account must fail closed");
        assert!(
            matches!(&error, EngineError::Invalid(message) if message.contains("differs from the account")),
            "{error:?}"
        );

        // Dropping the selector entirely must not silently fall back to
        // resolving the wallet's children by order.
        let error = validate_staged_account(&staged, None)
            .expect_err("a pinned transfer must not sign without its account");
        assert!(
            matches!(&error, EngineError::Invalid(message) if message.contains("none was selected")),
            "{error:?}"
        );

        staged.account_derivation_path = Some("m/44'/501'/0'/0'".into());
        validate_staged_account(&staged, Some(&key_ref_with(&pinned)))
            .expect("the canonical staged path matches the selected account");
        let mut wrong_path = key_ref_with(&pinned);
        let Some(bloom_broker_api::DerivationRef::Bip39Multicurve { path, .. }) =
            wrong_path.derivation.as_mut()
        else {
            unreachable!()
        };
        *path = "m/44'/501'/1'/0'".into();
        let error = validate_staged_account(&staged, Some(&wrong_path))
            .expect_err("a substituted derivation path must fail closed");
        assert!(
            matches!(&error, EngineError::Invalid(message) if message.contains("derivation path differs")),
            "{error:?}"
        );
    }

    #[test]
    fn an_entry_staged_before_selection_existed_still_signs() {
        let (staged, _, _) = staged_fixture();
        assert!(staged.account_fingerprint.is_none());
        // No pin to enforce, and such an entry cannot have been staged against
        // a second child. `validate_staged_message` still ties the key to the
        // staged fee payer.
        validate_staged_account(&staged, None).expect("legacy entries keep working");
        validate_staged_account(&staged, Some(&key_ref_with(&"cc".repeat(32))))
            .expect("legacy entries do not constrain the selector");
    }

    fn staged_fixture() -> (StagedSolanaTransfer, [u8; 32], Vec<u8>) {
        let payer = [0x11; 32];
        let destination = [0x22; 32];
        let blockhash = [0x42; 32];
        let message = build_transfer_message(&payer, &destination, 1_000_000, &blockhash).unwrap();
        let staged = StagedSolanaTransfer {
            id: "0001-test".into(),
            wallet: "wallet".into(),
            chain: "solana-devnet".into(),
            fee_payer: bs58::encode(payer).into_string(),
            account_fingerprint: None,
            account_derivation_path: None,
            destination: bs58::encode(destination).into_string(),
            lamports: 1_000_000,
            fee_lamports: 5_000,
            genesis_hash: "test-genesis".into(),
            blockhash: bs58::encode(blockhash).into_string(),
            last_valid_block_height: 100,
            message_b64: base64::engine::general_purpose::STANDARD.encode(&message),
            payload_digest_hex: hex::encode(Sha256::digest(&message)),
            signature: None,
            created_ms: 1,
            expires_ms: 2,
            status: SolanaTxStatus::Pending,
        };
        (staged, payer, message)
    }

    #[test]
    fn staged_message_validation_binds_economic_and_freshness_facts() {
        let (staged, payer, message) = staged_fixture();
        validate_staged_message(&staged, &payer, &message).unwrap();

        let mut changed_amount = staged.clone();
        changed_amount.lamports += 1;
        assert!(validate_staged_message(&changed_amount, &payer, &message).is_err());

        let mut changed_blockhash = staged.clone();
        changed_blockhash.blockhash = bs58::encode([0x43; 32]).into_string();
        assert!(validate_staged_message(&changed_blockhash, &payer, &message).is_err());

        let mut changed_digest = staged;
        changed_digest.payload_digest_hex = "00".repeat(32);
        assert!(validate_staged_message(&changed_digest, &payer, &message).is_err());
    }
}
