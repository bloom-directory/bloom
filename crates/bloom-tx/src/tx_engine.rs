//! Tx engine: turn a parsed RawIntent into a StagedTx, simulate it,
//! then on confirm sign and broadcast. Also handles same-nonce
//! replacement / cancel txs and a legacy (non-1559) build path.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope, TxLegacy};
use alloy::eips::Encodable2718;
use alloy::eips::eip2930::AccessList;
use alloy::network::TransactionBuilder;
use alloy::primitives::{Address, B256, Bytes, Signature, TxKind, U256};
use alloy::rpc::types::eth::TransactionRequest;
use alloy::sol;
use alloy::sol_types::SolCall;
use bloom_evm::{ChainClient, ChainError, IERC20, NftKind};
use bloom_machine_client::{
    ExactPayloadBatchSignRequest, ExactPayloadSignOutcome, ExactPayloadSignRequest,
    MachineBrokerClient, SignOperationIdentity,
};

#[cfg(test)]
#[path = "../test-support/tx_engine_signing.rs"]
mod test_signing;

// Local NFT-write interfaces. `bloom-evm` declares the read shapes for
// ERC-721/1155; we add the write functions here so calldata encoding stays
// in bloom-tx without expanding the chain crate's read-only surface.
sol! {
    #[allow(missing_docs)]
    interface INftWrite721 {
        function approve(address to, uint256 tokenId) external;
        function setApprovalForAll(address operator, bool approved) external;
        function transferFrom(address from, address to, uint256 tokenId) external;
        function safeTransferFrom(address from, address to, uint256 tokenId) external;
    }

    #[allow(missing_docs)]
    interface INftWrite1155 {
        function safeTransferFrom(
            address from,
            address to,
            uint256 id,
            uint256 amount,
            bytes data
        ) external;
    }
}
use bloom_broker_api::{
    ApprovalLifecycleState, CryptoSuite, DecimalU64, Digest32, DurableEffect, OperationId,
    OperationState, ProtocolErrorCode, ProvenanceCatalog, ProvenanceRecord, ProvenanceSubject,
    RequestNonce, RetryClass, SigningResult, Token,
};
use bloom_proto::plan::ExecutionOrigin;
use bloom_proto::{
    AddressBook, ChainSpec, HomeWritePermit, NftAction, NftRef, Policy, RawIntent, RawIntentBody,
    StagedTx, TokenRef, TxActionKind, TxStatus, ValuationPolicy, parse_amount, parse_eth,
    parse_units,
};
use fs2::FileExt as _;
use parking_lot::RwLock;
use sha2::Digest as _;
use thiserror::Error;
use tracing::{debug, info, warn};

use crate::bump_scanner::MempoolIndexes;
use crate::intent_parser::ParseError;
use crate::outbox::{
    BroadcastAttempt, BroadcastAttemptKind, BroadcastTransport, Outbox, OutboxError, OutboxState,
    SameNonceAttemptQuery,
};
use crate::policy_engine;

/// Pluggable name resolver. Implemented by an ENS adapter outside the
/// engine to keep bloom-tx free of bloom-ens dependency.
#[async_trait::async_trait]
pub trait RecipientResolver: Send + Sync {
    async fn resolve_name(&self, name: &str) -> Result<Address, String>;
}

/// A recoverable request for the caller to complete a Sealed Approval ceremony.
///
/// This is deliberately structured: callers must route on this type, never on
/// the human-readable error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequirement {
    pub action_id: String,
    pub ceremony_url: String,
    pub expires_ms: u64,
    pub reason: String,
}

/// One owned transaction target in an ordered batch confirmation.
#[derive(Clone)]
pub struct ConfirmBatchTarget {
    pub chain_name: String,
    pub id: String,
    pub chain: ChainClient,
    /// Public policy snapshot for this target's chain. Broker independently
    /// enforces its signed authority policy at the signing boundary.
    pub policy: Policy,
}

/// The durable outcome of one exact Broker/Signer batch operation.
#[derive(Clone, Debug)]
pub struct ConfirmBatchResult {
    pub transactions: Vec<StagedTx>,
    pub operation_id: OperationId,
    pub signer_receipt_digest: Digest32,
    pub broker_receipt_digest: Digest32,
}

impl std::fmt::Display for ApprovalRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "for action '{}': {}", self.action_id, self.reason)
    }
}

#[derive(Debug, Error)]
pub enum TxEngineError {
    #[error("parse: {0}")]
    Parse(#[from] ParseError),
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
    #[error("rpc: {0}")]
    Rpc(#[from] bloom_rpc::BloomRpcError),
    #[error("outbox: {0}")]
    Outbox(#[from] OutboxError),
    #[error("address: {0}")]
    Address(String),
    #[error("amount: {0}")]
    Amount(String),
    /// A `call` body whose arguments do not fit its method.
    #[error("{0}")]
    Call(String),
    /// A body's `data` is not hex calldata.
    #[error("invalid data: {0}; give the calldata as 0x-prefixed hex, two digits per byte")]
    Data(String),
    #[error("invalid EIP-1559 fee override: {0}")]
    InvalidFeeOverride(String),
    /// The checks that refused it, so the caller can tell a wrong address
    /// from a payee the policy does not allow.
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("broadcast approval required {0}")]
    ApprovalRequired(ApprovalRequirement),
    #[error("approval service unavailable: {0}")]
    ApprovalServiceUnavailable(String),
    #[error("approval state error: {0}")]
    ApprovalState(String),
    #[error("approval construction error: {0}")]
    ApprovalConstruction(String),
    #[error("approval backend error: {0}")]
    ApprovalBackend(String),
    #[error("approval denied: {0}")]
    ApprovalDenied(String),
    #[error("valuation unavailable: {0}")]
    ValuationUnavailable(String),
    #[error("not yet implemented: {0}")]
    Unimplemented(String),
    #[error("signer: {0}")]
    Signer(String),
    #[error("token: {0}")]
    Token(String),
    #[error("private RPC provider {0} not configured")]
    PrivateProviderNotConfigured(String),
    #[error("private RPC not supported on chain {0}")]
    PrivateNotSupportedOnChain(String),
    #[error("private RPC broadcast failed: {0}")]
    PrivateBroadcast(String),
    #[error("private RPC provider {provider} does not support chain {chain_id}")]
    PrivateProviderChainMismatch { provider: String, chain_id: u64 },
    #[error("broadcast returned hash {returned}, expected signed tx hash {expected}")]
    BroadcastHashMismatch { expected: String, returned: String },
    #[error("broadcast attempt for tx '{id}' is ambiguous: {reason}")]
    BroadcastAttemptAmbiguous { id: String, reason: String },
    #[error("home write permit does not match tx outbox home (permit={permit}, outbox={outbox})")]
    HomeWritePermitMismatch { permit: String, outbox: String },
    #[error("home write permit check failed: {0}")]
    HomeWritePermit(String),
    #[error("tx '{id}' is in status {status}, expected pending or unmined sent")]
    InvalidTxStatus { id: String, status: String },
    #[error("dependency '{dep_id}' not satisfied: {reason}")]
    DependencyNotSatisfied { dep_id: String, reason: String },
    #[error(
        "pre-broadcast simulation reverted: {reason} — inspect the request and revert reason; rebuild malformed calldata before retrying"
    )]
    SimulationReverted { reason: String },
    #[error(
        "pre-broadcast simulation failed: the node or its provider answered the eth_call with an error that is not a revert ({reason}) — the call did not run to a result, so the transaction is not sent. An invalid API key (including a 401, 402 or 403 from the provider) or an unsupported method on the chain's RPC endpoint shows up here, as does a call that runs out of gas; fix the endpoint or the request before retrying"
    )]
    SimulationFailed { reason: String },
    #[error(
        "nonce gap: tx for {from} uses nonce {staged} but the account's next on-chain nonce is {chain_next} — the node would queue it behind the missing nonce(s) and it could never mine.{blocking} Broadcast the earlier transaction (if it is already broadcast, wait for it to mine or cancel it), or discard it and restage with the explicit missing `nonce`. Discarding alone does not renumber this transaction."
    )]
    NonceGap {
        from: String,
        staged: u64,
        chain_next: u64,
        /// The pending transactions holding the missing nonces, already
        /// rendered. Staging reserves a nonce, so a transaction that is
        /// refused later — by policy, or by an owner who never confirms it —
        /// keeps holding one. Naming the holder is the difference between a
        /// gap the owner can clear and one they have to go looking for.
        blocking: String,
    },
    #[error(
        "nonce already consumed: tx for {from} uses nonce {staged} but the account's next on-chain nonce is {chain_next} — the original already mined or the nonce was spent elsewhere, so no same-nonce replacement can land. Reconcile its receipt or restage."
    )]
    NonceConsumed {
        from: String,
        staged: u64,
        chain_next: u64,
    },
}

/// Why a batch confirm failed, kept typed across the IPC and VFS seams. A
/// refusal (`ApprovalDenied`, such as an owner decline) is final, as for a
/// single confirm; anything else, including a policy warning that `override`
/// accepts, is a failure.
#[derive(Debug, thiserror::Error)]
pub enum BatchConfirmError {
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Failed(String),
}

impl From<String> for BatchConfirmError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<TxEngineError> for BatchConfirmError {
    fn from(error: TxEngineError) -> Self {
        match error {
            TxEngineError::ApprovalDenied(_) => Self::Refused(error.to_string()),
            other => Self::Failed(other.to_string()),
        }
    }
}

/// In-memory cache for ERC-20 metadata keyed by `(chain_id, address)`.
type TokenCache = Arc<RwLock<HashMap<(u64, Address), TokenMeta>>>;

/// Per-(chain_id, provider_id) map of configured private RPC providers
/// used by `broadcast` when `policy.private.enabled == true`.
type PrivateRpcs = Arc<RwLock<BTreeMap<(u64, String), Arc<dyn bloom_mempool::PrivateRpcProvider>>>>;

struct SignedRawTx {
    raw: Bytes,
    hash: B256,
}

enum UnsignedEvmTx {
    Legacy(TxLegacy),
    Eip1559(TxEip1559),
}

/// A complete, validated EIP-1559 fee override pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eip1559FeeOverrides {
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
}

impl Eip1559FeeOverrides {
    pub fn from_decimal_pair(
        max_fee_per_gas: Option<&str>,
        max_priority_fee_per_gas: Option<&str>,
        legacy_chain: bool,
    ) -> Result<Option<Self>, TxEngineError> {
        let (Some(max_fee), Some(priority_fee)) = (max_fee_per_gas, max_priority_fee_per_gas)
        else {
            if max_fee_per_gas.is_some() || max_priority_fee_per_gas.is_some() {
                return Err(TxEngineError::InvalidFeeOverride(
                    "max fee and max priority fee must be supplied together".into(),
                ));
            }
            return Ok(None);
        };
        if legacy_chain {
            return Err(TxEngineError::InvalidFeeOverride(
                "EIP-1559 overrides are not valid for a legacy transaction chain".into(),
            ));
        }
        let parse = |field: &str, value: &str| {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(TxEngineError::InvalidFeeOverride(format!(
                    "{field} must be an unsigned decimal integer"
                )));
            }
            value
                .parse::<u128>()
                .map_err(|_| TxEngineError::InvalidFeeOverride(format!("{field} exceeds u128")))
        };
        let max_fee_per_gas = parse("max-fee-per-gas", max_fee)?;
        let max_priority_fee_per_gas = parse("max-priority-fee-per-gas", priority_fee)?;
        if max_priority_fee_per_gas > max_fee_per_gas {
            return Err(TxEngineError::InvalidFeeOverride(
                "max priority fee exceeds max fee".into(),
            ));
        }
        Ok(Some(Self {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }))
    }
}

struct PreparedEvmTx {
    unsigned: UnsignedEvmTx,
    signing_hash: B256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvmOutboxActionKind {
    Confirm,
    Replace,
    Cancel,
}

impl EvmOutboxActionKind {
    fn action_kind(self) -> &'static str {
        match self {
            Self::Confirm => "evm_confirm",
            Self::Replace => "evm_replace",
            Self::Cancel => "evm_cancel",
        }
    }

    fn broadcast_kind(self) -> BroadcastAttemptKind {
        match self {
            Self::Confirm => BroadcastAttemptKind::Confirm,
            Self::Replace => BroadcastAttemptKind::Replacement,
            Self::Cancel => BroadcastAttemptKind::CancelReplacement,
        }
    }
}

struct EvmCentralResult<'a> {
    action_id: &'a str,
    state: OutboxState,
    outcome: &'a str,
    tx_hash: B256,
    nonce: u64,
    signing_hash: &'a B256,
    action_kind: &'a str,
}

struct SubmitResult {
    transport: BroadcastTransport,
    returned_hash: Option<B256>,
}

/// Stub `QuoteOracle` for stage-time MEV heuristics. It holds a
/// `ChainClient` reference so a real implementation can `eth_call` a
/// quoter contract, but the current version always returns `None`
/// (the heuristic then degrades to the `amount_out_min == 0` check
/// only). Phase 4+ will wire this to a real quoter.
struct EthCallQuoteOracle<'a> {
    _chain: &'a ChainClient,
}

impl bloom_mempool::QuoteOracle for EthCallQuoteOracle<'_> {
    fn quote(&self, _amount_in: U256, _path: &[Address]) -> Option<U256> {
        None
    }
}

/// Build the `HeuristicConfig` from the active policy. Kept as a free
/// function so unit tests can exercise it without constructing a
/// `TxEngine`.
pub(crate) fn mev_cfg_from_policy(policy: &Policy) -> bloom_mempool::HeuristicConfig {
    bloom_mempool::HeuristicConfig {
        max_slippage_bps: policy.mev.max_slippage_bps,
        // Match `HeuristicConfig::default()` — 1e18 (one whole token /
        // ETH worth of input). The threshold only fires together with
        // `amountOutMin == 0`, so it's a sanity gate, not a primary
        // signal.
        zero_min_amount_in_threshold: U256::from(10u64).pow(U256::from(18u64)),
    }
}

/// Run the stage-time MEV/sandwich heuristic. The `ChainClient` is
/// held only by the (currently stub) quoter so the function stays
/// synchronous and safe to call without a live RPC.
pub(crate) fn evaluate_mev_risk(
    chain: &ChainClient,
    data_bytes: &[u8],
    value_wei: U256,
    policy: &Policy,
) -> bloom_mempool::MevRiskReport {
    let cfg = mev_cfg_from_policy(policy);
    let quoter = EthCallQuoteOracle { _chain: chain };
    bloom_mempool::heuristic::evaluate(
        &alloy::primitives::Bytes::copy_from_slice(data_bytes),
        value_wei,
        &cfg,
        &quoter,
    )
}

#[derive(Debug, Clone)]
struct TokenMeta {
    address: Address,
    symbol: String,
    decimals: u8,
}

/// Oracle input facts supplied by a trusted route handler, bound to the exact
/// executable transaction that the engine resolves and stages.
#[derive(Debug, Clone)]
pub struct BoundValuationTarget {
    pub asset_id: String,
    pub amount_base_units: String,
    pub asset_decimals: u8,
    pub expected_to: Address,
    pub expected_value_wei: U256,
    pub expected_calldata: Bytes,
}

#[derive(Debug, Clone)]
struct ValuationTarget {
    asset_id: String,
    amount_base_units: String,
    asset_decimals: u8,
}

fn classify_action_kind(
    body: &RawIntentBody,
    has_token: bool,
    destination_is_contract: bool,
) -> TxActionKind {
    match body {
        RawIntentBody::Deploy { .. } => TxActionKind::ContractCreation,
        RawIntentBody::Send { .. } if has_token => TxActionKind::Erc20Transfer,
        RawIntentBody::Send { data, .. }
            if !destination_is_contract
                && data
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty() || value.trim() == "0x") =>
        {
            TxActionKind::NativeTransfer
        }
        RawIntentBody::Send { .. } => TxActionKind::ContractCall,
        RawIntentBody::Approve { .. }
        | RawIntentBody::NftApprove { .. }
        | RawIntentBody::NftApproveAll { .. } => TxActionKind::Approval,
        RawIntentBody::NftTransfer { .. } => TxActionKind::NftTransfer,
        RawIntentBody::Call { .. } | RawIntentBody::Raw { .. } => TxActionKind::ContractCall,
    }
}

/// Per-(wallet, chain, from) stage-serialisation lock map.
/// Outer lock: `parking_lot` (held microseconds for HashMap lookup/insert).
/// Inner lock: `tokio` async mutex (held for the stage critical section).
type NonceLocks =
    Arc<parking_lot::Mutex<HashMap<(String, String, Address), Arc<tokio::sync::Mutex<()>>>>>;
type SigningLocks =
    Arc<parking_lot::Mutex<HashMap<std::path::PathBuf, Arc<tokio::sync::Mutex<()>>>>>;

type EntryLocks =
    Arc<parking_lot::Mutex<HashMap<(String, String, String), Weak<tokio::sync::Mutex<()>>>>>;

const TRIAD_SIGNING_STATE_FILE: &str = crate::outbox::SIGNING_STATE_FILE;
/// Why a policy-denied entry is in `failed/`.
pub const DENIED_MARKER: &str = "denied.txt";
const TRIAD_BATCH_STATE_DIR: &str = crate::outbox::BATCH_SIGNING_STATE_DIR;
const TRIAD_BATCH_STATE_FILE: &str = crate::outbox::SIGNING_STATE_FILE;
const TRIAD_EXACT_APPROVAL_TTL_MS: u64 = 10 * 60 * 1_000;
/// The most transactions one owner approval can cover.
pub const MAX_BATCH_CHILDREN: usize = 32;

#[derive(Clone)]
struct TriadSigningService {
    broker: MachineBrokerClient,
    provenance_catalog: ProvenanceCatalog,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TriadEvmSigningState {
    schema: String,
    action_id: String,
    payload_digest: Digest32,
    claimed_hash: Digest32,
    provenance_digest: Digest32,
    approval_operation_id: OperationId,
    signing_operation_id: OperationId,
    request_nonce: RequestNonce,
    issued_at_ms: DecimalU64,
    expires_at_ms: DecimalU64,
    canonical_plan_facts_digest: Digest32,
    approval_id: Option<Digest32>,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: Option<DecimalU64>,
    review_manifest_digest: Option<Digest32>,
    #[serde(default)]
    sign_dispatched: bool,
    #[serde(default)]
    expected_operation_digest: Option<Digest32>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TriadBatchRef {
    chain: String,
    id: String,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TriadEvmBatchSigningState {
    schema: String,
    wallet: String,
    ordered_refs: Vec<TriadBatchRef>,
    ordered_payload_digests: Vec<Digest32>,
    ordered_hashes: Vec<Digest32>,
    provenance_digest: Digest32,
    approval_operation_id: OperationId,
    signing_operation_id: OperationId,
    request_nonce: RequestNonce,
    issued_at_ms: DecimalU64,
    expires_at_ms: DecimalU64,
    canonical_plan_facts_digest: Digest32,
    approval_id: Option<Digest32>,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: Option<DecimalU64>,
    review_manifest_digest: Option<Digest32>,
    #[serde(default)]
    sign_dispatched: bool,
    #[serde(default)]
    expected_operation_digest: Option<Digest32>,
}

/// Stage / confirm the lifecycle.
#[derive(Clone)]
pub struct TxEngine {
    pub outbox: Outbox,
    /// Default stage TTL in ms.
    pub stage_ttl_ms: u128,
    token_cache: TokenCache,
    resolver: Option<Arc<dyn RecipientResolver>>,
    price_oracle: Option<crate::oracle::DynPriceOracle>,
    /// Per-chain pending-tx indexes for the nonce-conflict check at
    /// stage time. Populated externally (by the daemon, after the
    /// mempool subsystem starts) via [`Self::set_mempool_index`].
    mempool_indexes: MempoolIndexes,
    /// Per-(chain_id, provider_id) map of configured private RPC
    /// providers. Populated externally via
    /// [`Self::register_private_rpc`]; used by `broadcast` to route
    /// signed raw txs privately when `policy.private.enabled` is set
    /// (mainnet only — see `MAINNET_CHAIN_ID`).
    private_rpcs: PrivateRpcs,
    /// Per-(wallet, chain, from) async mutex that serialises the
    /// read-chain-nonce → check-pending → write-pending critical section
    /// in `stage()`. The outer `parking_lot::Mutex` is held for
    /// microseconds only (HashMap lookup/insert); the inner
    /// `tokio::sync::Mutex` is the actual per-sender stage lock.
    nonce_locks: NonceLocks,
    entry_locks: EntryLocks,
    /// Per-entry async mutex held for a whole single-entry signing call, so
    /// a concurrent confirm cannot overwrite a dispatch marker it never saw.
    signing_locks: SigningLocks,
    triad_signing: Option<Arc<TriadSigningService>>,
}

impl TxEngine {
    pub fn new(outbox: Outbox, stage_ttl_ms: u128) -> Self {
        Self {
            outbox,
            stage_ttl_ms,
            token_cache: Arc::new(RwLock::new(HashMap::new())),
            resolver: None,
            price_oracle: None,
            mempool_indexes: Arc::new(RwLock::new(BTreeMap::new())),
            private_rpcs: Arc::new(RwLock::new(BTreeMap::new())),
            nonce_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            entry_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            signing_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            triad_signing: None,
        }
    }

    /// Install the production Machine→Broker exact-signing route. The
    /// provenance record is public installer metadata; Broker independently
    /// verifies its signature and current catalog membership.
    pub fn with_triad_signing(
        mut self,
        broker: MachineBrokerClient,
        provenance_catalog: ProvenanceCatalog,
    ) -> Result<Self, TxEngineError> {
        provenance_catalog
            .validate_shape()
            .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?;
        if !provenance_catalog
            .records
            .iter()
            .any(|record| provenance_action_class(&record.subject) == Some("transaction.confirm"))
        {
            return Err(TxEngineError::ApprovalConstruction(
                "Machine provenance catalog does not authorize transaction.confirm".into(),
            ));
        }
        self.triad_signing = Some(Arc::new(TriadSigningService {
            broker,
            provenance_catalog,
        }));
        Ok(self)
    }

    /// Return (or create) the per-(wallet, chain, from) `tokio::sync::Mutex`
    /// used to serialise nonce assignment in `stage()`. The outer
    /// `parking_lot::Mutex` is held only for the HashMap lookup/insert
    /// (~microseconds); callers then `.lock().await` the returned
    /// `Arc<tokio::sync::Mutex<()>>` to cover the critical section.
    fn nonce_lock_for(
        &self,
        wallet: &str,
        chain: &str,
        from: Address,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let key = (wallet.to_string(), chain.to_string(), from);
        self.nonce_locks
            .lock()
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn entry_lock_for(&self, wallet: &str, chain: &str, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = (wallet.into(), chain.into(), id.into());
        let mut locks = self.entry_locks.lock();
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        lock
    }

    /// Take the outbox lifecycle lock to record a signing dispatch for these
    /// `(chain, id)` entries, refusing if the expiry sweep or a discard has
    /// already moved one to failed/, or a pending one has expired: new signing
    /// never starts after expiry. The sweep and discards make their final
    /// check under the same lock, so either they see the dispatch marker or
    /// signing sees their move.
    async fn lock_signing_dispatch(
        &self,
        wallet: &str,
        expected: &[&StagedTx],
    ) -> Result<crate::outbox::LifecycleLock, TxEngineError> {
        let lock = self.off_worker(|outbox| outbox.lock_lifecycle()).await??;
        let now = now_ms();
        for expected in expected {
            let id = &expected.id;
            let retired = || {
                TxEngineError::ApprovalState(format!(
                    "transaction '{id}' was expired, discarded, or restaged before signing; nothing was signed"
                ))
            };
            let entry = match self.outbox.read(wallet, &expected.chain, id) {
                Ok(entry) => entry,
                Err(OutboxError::NotFound(_)) => return Err(retired()),
                Err(error) => return Err(error.into()),
            };
            let staged = &entry.staged;
            // Deployment ids are deterministic, so a discarded deployment can
            // be restaged under the same id with different gas or fees. Sign
            // only the exact row this confirm read, never its replacement.
            if entry.state == OutboxState::Failed
                || serde_json::to_value(staged).ok() != serde_json::to_value(expected).ok()
            {
                return Err(retired());
            }
            if entry.state == OutboxState::Pending
                && staged.expires_ms != 0
                && now >= staged.expires_ms
            {
                return Err(TxEngineError::Outbox(OutboxError::StagedExpired {
                    id: staged.id.clone(),
                    expired_at: staged.expires_ms,
                    now,
                }));
            }
        }
        Ok(lock)
    }

    /// Run outbox work that may wait for the lifecycle file lock on a
    /// blocking thread. Waiting on an async worker could stall the task that
    /// holds the lock and must run on that worker to release it.
    async fn off_worker<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Outbox) -> T + Send + 'static,
    ) -> Result<T, TxEngineError> {
        let outbox = self.outbox.clone();
        tokio::task::spawn_blocking(move || work(&outbox))
            .await
            .map_err(|error| {
                TxEngineError::ApprovalState(format!("join outbox lifecycle work: {error}"))
            })
    }

    /// Discard a pending entry only if it is provably unsigned (see
    /// [`Outbox::possibly_signed`]); a possibly signed entry is kept. Refused
    /// while another operation on the entry is in progress.
    pub async fn discard_unsigned(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<(), TxEngineError> {
        self.assert_write_permit(permit)?;
        let _entry_guard = self
            .entry_lock_for(wallet, chain, id)
            .try_lock_owned()
            .map_err(|_| {
                TxEngineError::ApprovalState(
                    "transaction operation in progress; retry after it completes".into(),
                )
            })?;
        let ceremony = self.open_ceremony(wallet, chain, id);
        self.outbox_cancel(wallet, chain, id).await??;
        self.end_ceremony(ceremony).await;
        Ok(())
    }

    /// The approval operation whose owner ceremony an unsigned pending entry
    /// holds open. Read before the entry leaves `pending/`.
    fn open_ceremony(&self, wallet: &str, chain: &str, id: &str) -> Option<OperationId> {
        let entry = self
            .outbox
            .read_in_state(wallet, chain, id, OutboxState::Pending)
            .ok()?;
        let state = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE)).ok()??;
        (state.approval_id.is_some() && !state.sign_dispatched)
            .then_some(state.approval_operation_id)
    }

    /// Cancel the owner's ceremony for an entry Bloom has discarded, so the
    /// Broker page and `sealed-approvals/` stop asking to approve a
    /// transaction that no longer exists. Best effort: Broker refuses a
    /// ceremony that already ended, and an unreachable one expires on its own.
    async fn end_ceremony(&self, operation: Option<OperationId>) {
        let (Some(operation), Some(service)) = (operation, self.triad_signing.as_ref()) else {
            return;
        };
        if let Err(error) = service.broker.cancel_ceremony(operation).await {
            tracing::debug!(%error, "outbox.discard.ceremony_cancel_failed");
        }
    }

    /// Cancel the owner's ceremony for a staged batch Bloom has discarded, so
    /// Broker stops holding the wallet's ceremony slot open until expiry.
    pub async fn cancel_batch_ceremony(&self, wallet: &str, refs: &[(&str, &str)]) {
        let ordered_refs: Vec<TriadBatchRef> = refs
            .iter()
            .map(|(chain, id)| TriadBatchRef {
                chain: (*chain).to_owned(),
                id: (*id).to_owned(),
            })
            .collect();
        let Ok(state_path) = batch_signing_state_path(self.outbox.root(), wallet, &ordered_refs)
        else {
            return;
        };
        let ceremony = read_triad_batch_signing_state(&state_path)
            .ok()
            .flatten()
            .and_then(|state| {
                (state.approval_id.is_some() && !state.sign_dispatched)
                    .then_some(state.approval_operation_id)
            });
        self.end_ceremony(ceremony).await;
    }

    /// [`Outbox::cancel`] off the async worker (see [`Self::off_worker`]).
    async fn outbox_cancel(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<Result<(), OutboxError>, TxEngineError> {
        let (wallet, chain, id) = (wallet.to_owned(), chain.to_owned(), id.to_owned());
        self.off_worker(move |outbox| outbox.cancel(&wallet, &chain, &id))
            .await
    }

    fn assert_write_permit(&self, permit: &HomeWritePermit) -> Result<(), TxEngineError> {
        let outbox_home = self
            .outbox
            .root()
            .parent()
            .unwrap_or_else(|| self.outbox.root())
            .canonicalize()
            .map_err(|e| TxEngineError::HomeWritePermit(e.to_string()))?;
        if permit.home() != outbox_home {
            return Err(TxEngineError::HomeWritePermitMismatch {
                permit: permit.home().display().to_string(),
                outbox: outbox_home.display().to_string(),
            });
        }
        Ok(())
    }

    /// Register the `PendingTxIndex` for `chain`. Calling stage on this
    /// chain will then surface a `nonce_conflict.json` artefact if the
    /// staged `(from, nonce)` collides with an externally-observed
    /// pending tx.
    pub fn set_mempool_index(
        &self,
        chain: impl Into<String>,
        idx: Arc<bloom_mempool::PendingTxIndex>,
    ) {
        self.mempool_indexes.write().insert(chain.into(), idx);
    }

    /// Register a `PrivateRpcProvider` for `chain_id`. The provider's
    /// `id()` becomes the lookup key alongside `chain_id`, matching the
    /// `policy.private.provider` string written by the user.
    ///
    /// Returns `Err(PrivateProviderChainMismatch)` if `chain_id` is not
    /// listed in `provider.supported_chains()`, catching misconfiguration
    /// before any tx is submitted.
    pub fn register_private_rpc(
        &self,
        chain_id: u64,
        provider: Arc<dyn bloom_mempool::PrivateRpcProvider>,
    ) -> Result<(), TxEngineError> {
        if !provider.supported_chains().contains(&chain_id) {
            return Err(TxEngineError::PrivateProviderChainMismatch {
                provider: provider.id().to_string(),
                chain_id,
            });
        }
        self.private_rpcs
            .write()
            .insert((chain_id, provider.id().to_string()), provider);
        Ok(())
    }

    /// Submit a signed raw tx via the configured private RPC provider
    /// keyed by `(chain_id, provider_id)`. Returns the hash returned by
    /// the provider on success, or a typed error if the provider is not
    /// configured or the submission fails. Kept `pub(crate)` so unit
    /// tests can exercise it without going through the full broadcast
    /// path (which requires a live chain).
    pub(crate) async fn submit_via_private(
        &self,
        chain_id: u64,
        provider_id: &str,
        raw: &alloy::primitives::Bytes,
    ) -> Result<alloy::primitives::B256, TxEngineError> {
        // Take the lock, clone the Arc out, drop the guard before .await — no
        // lock is held across the network call.
        let provider = self
            .private_rpcs
            .read()
            .get(&(chain_id, provider_id.to_string()))
            .cloned()
            .ok_or_else(|| TxEngineError::PrivateProviderNotConfigured(provider_id.to_string()))?;
        provider
            .submit(raw)
            .await
            .map_err(|e| TxEngineError::PrivateBroadcast(e.to_string()))
    }

    /// Build the nonce-conflict JSON body if `(from, nonce)` collides
    /// with an externally observed pending tx on this chain. Returns
    /// `None` when no index is registered for the chain, or when no
    /// collision is found.
    pub(crate) fn build_nonce_conflict_body(
        &self,
        chain_name: &str,
        from: Address,
        nonce: u64,
    ) -> Option<serde_json::Value> {
        let rec = self
            .mempool_indexes
            .read()
            .get(chain_name)?
            .lookup_by_addr_nonce(from, nonce)?;
        let observed_at = rec
            .tx
            .observed_at
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hex_hash = hex::encode(rec.tx.hash.as_slice());
        let hash_str = format!("0x{hex_hash}");
        Some(serde_json::json!({
            "conflict_nonce": nonce,
            "external_hash": &hash_str,
            "external_observed_at": observed_at,
            "advice": format!(
                "external tx {hash_str} is pending at this nonce; use a different nonce or wait for it to mine/drop"
            ),
        }))
    }

    /// Wire a name resolver (typically an ENS adapter) for recipients.
    pub fn with_resolver(mut self, resolver: Arc<dyn RecipientResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Wire a price oracle so policy USD caps are evaluated with real
    /// values instead of the no-data Warn fallback.
    pub fn with_price_oracle(mut self, oracle: crate::oracle::DynPriceOracle) -> Self {
        self.price_oracle = Some(oracle);
        self
    }

    /// Resolve recipient from an intent (`0xabc`, alias, or ENS name).
    async fn resolve_recipient_async(
        &self,
        to: &str,
        book: Option<&AddressBook>,
    ) -> Result<Address, TxEngineError> {
        if to.starts_with("0x") {
            return to
                .parse::<Address>()
                .map_err(|e| TxEngineError::Address(e.to_string()));
        }
        if let Some(b) = book
            && let Some(addr) = b.resolve(to)
        {
            return Ok(addr);
        }
        if to.ends_with(".eth") {
            if let Some(r) = &self.resolver {
                return r
                    .resolve_name(to)
                    .await
                    .map_err(|e| TxEngineError::Address(format!("ens '{to}': {e}")));
            }
            return Err(TxEngineError::Unimplemented(format!(
                "ENS resolution for '{}' (no resolver wired)",
                to
            )));
        }
        Err(TxEngineError::Address(format!(
            "unresolved recipient '{}'",
            to
        )))
    }

    /// Resolve a value+token string into wei (when token is the native
    /// asset). Returns `Ok(None)` when the token is non-native and the
    /// caller should route through the ERC-20 path.
    fn resolve_native_value(
        value: &str,
        token: &Option<String>,
    ) -> Result<Option<U256>, TxEngineError> {
        match token.as_deref() {
            Some(t) => match t.to_ascii_lowercase().as_str() {
                "eth" | "ether" | "wei" | "gwei" => Ok(Some(
                    parse_eth(value).map_err(|e| TxEngineError::Amount(e.to_string()))?,
                )),
                _ => Ok(None),
            },
            None => {
                if value.is_empty() {
                    Ok(Some(U256::ZERO))
                } else {
                    Ok(Some(
                        parse_eth(value).map_err(|e| TxEngineError::Amount(e.to_string()))?,
                    ))
                }
            }
        }
    }

    /// The native value a `send` body moves on `spec`'s chain, or `None` when
    /// it names an ERC-20 token. Staging and simulation share it, so one
    /// body is the same transaction in both.
    pub fn native_send_value(
        spec: &ChainSpec,
        value: &str,
        token: &Option<String>,
        amount: &str,
    ) -> Result<Option<U256>, TxEngineError> {
        // The chain's own native symbol (POL, BNB, AVAX, ...) is a
        // native send, not an ERC-20 lookup.
        if token
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(&spec.native_symbol))
        {
            if !matches!(value.trim(), "" | "0") {
                return Err(TxEngineError::Amount(
                    "native sends take one amount; value and amount were both set".into(),
                ));
            }
            return parse_units(amount.trim(), spec.native_decimals)
                .map(Some)
                .map_err(|e| TxEngineError::Amount(e.to_string()));
        }
        // "eth"/"ether" name an asset. On a chain whose native token is
        // something else, sending it would move a different asset.
        if token.is_none() && !spec.native_symbol.eq_ignore_ascii_case("ETH") {
            let unit = parse_amount(value).map(|p| p.unit).unwrap_or_default();
            if unit == "eth" || unit == "ether" {
                return Err(TxEngineError::Amount(format!(
                    "{} pays in {}, not ETH; write the amount in {}",
                    spec.name, spec.native_symbol, spec.native_symbol
                )));
            }
        }
        let Some(v) = Self::resolve_native_value(value, token)? else {
            return Ok(None);
        };
        if !amount.trim().is_empty() {
            return Err(TxEngineError::Amount(
                "native sends must use value; amount is only for token sends".into(),
            ));
        }
        Ok(Some(v))
    }

    /// Resolve an ERC-20 token symbol or 0x address into a concrete
    /// contract address on the given chain. Staging and simulation share
    /// it, so a token named in a body is the same contract in both.
    pub fn resolve_token_address(
        token: &str,
        chain_id: u64,
    ) -> Result<(Address, String), TxEngineError> {
        let t = token.trim();
        if t.starts_with("0x") || t.starts_with("0X") {
            let addr: Address = t
                .parse()
                .map_err(|e: alloy::hex::FromHexError| TxEngineError::Token(e.to_string()))?;
            return Ok((addr, t.to_string()));
        }
        let upper = t.to_ascii_uppercase();
        if let Some(addr_str) = lookup_known_token(chain_id, &upper) {
            let addr: Address = addr_str.parse().map_err(|_| {
                TxEngineError::Token(format!("invalid hardcoded token addr for {upper}"))
            })?;
            return Ok((addr, upper));
        }
        Err(TxEngineError::Token(format!(
            "unknown token '{token}' on chain id {chain_id}: pass its 0x address \
             (tokens/known.json lists the tokens Bloom knows by symbol)"
        )))
    }

    /// Read the ERC-20 metadata for `addr`, caching the result.
    async fn token_meta(
        &self,
        chain: &ChainClient,
        addr: Address,
        symbol_hint: &str,
    ) -> Result<TokenMeta, TxEngineError> {
        let chain_id = chain.chain_id().await?;
        let key = (chain_id, addr);
        if let Some(m) = self.token_cache.read().get(&key).cloned() {
            return Ok(m);
        }
        let decimals = chain.erc20_decimals(addr).await?.ok_or_else(|| {
            TxEngineError::Token(format!(
                "could not read decimals() from {} (not an ERC-20?)",
                bloom_proto::checksum_address(&addr)
            ))
        })?;
        // An address-shaped hint carries no symbol, which is what a Petal-staged
        // transfer always supplies: it names the token by address because that
        // is the only part of the calldata Bloom can verify.
        let symbol = if symbol_hint.starts_with("0x") || symbol_hint.starts_with("0X") {
            address_hint_symbol(chain_id, addr)
        } else {
            symbol_hint.to_ascii_uppercase()
        };
        let meta = TokenMeta {
            address: addr,
            symbol,
            decimals,
        };
        self.token_cache.write().insert(key, meta.clone());
        Ok(meta)
    }

    /// Resolve a parsed intent body into the on-wire fields a staged tx
    /// needs: destination, value, calldata, and optional ERC-20 metadata
    /// for plan rendering.
    async fn resolve_intent_body(
        &self,
        body: &RawIntentBody,
        chain: &ChainClient,
        chain_id: u64,
        address_book: Option<&AddressBook>,
        from: Address,
    ) -> Result<
        (
            Option<Address>,
            U256,
            String,
            Option<TokenRef>,
            Option<NftRef>,
        ),
        TxEngineError,
    > {
        match body {
            RawIntentBody::Send {
                to,
                value,
                token,
                amount,
                data,
            } => {
                let to_addr = self.resolve_recipient_async(to, address_book).await?;
                if let Some(v) = Self::native_send_value(chain.spec(), value, token, amount)? {
                    let data = data.clone().unwrap_or_else(|| "0x".into());
                    if !data.is_empty() && data != "0x" {
                        let bytes = decode_data(&data)?;
                        reject_right_padded_cctp_recipient(&bytes)?;
                    }
                    Ok((Some(to_addr), v, data, None, None))
                } else {
                    if amount.trim().is_empty() {
                        return Err(TxEngineError::Amount(
                            "token sends require amount; value is only for native sends".into(),
                        ));
                    }
                    if !value.trim().is_empty() && value.trim() != "0" {
                        return Err(TxEngineError::Amount(
                            "token sends must use amount; value is reserved for native sends"
                                .into(),
                        ));
                    }
                    let token_str = token.as_deref().unwrap_or("");
                    let (token_addr, sym_hint) = Self::resolve_token_address(token_str, chain_id)?;
                    let meta = self.token_meta(chain, token_addr, &sym_hint).await?;
                    let (amount, number) =
                        token_amount_base_units(amount, meta.decimals, &meta.symbol)?;
                    let call = IERC20::transferCall {
                        to: to_addr,
                        amount,
                    };
                    let calldata = format!("0x{}", hex::encode(call.abi_encode()));
                    let token_ref = TokenRef {
                        address: bloom_proto::checksum_address(&meta.address),
                        symbol: meta.symbol.clone(),
                        decimals: meta.decimals,
                        recipient: bloom_proto::checksum_address(&to_addr),
                        amount: number,
                        amount_base_units: Some(amount.to_string()),
                    };
                    Ok((
                        Some(token_addr),
                        U256::ZERO,
                        calldata,
                        Some(token_ref),
                        None,
                    ))
                }
            }
            RawIntentBody::Deploy { data, value } => {
                let bytes = decode_data(data)?;
                if bytes.is_empty() {
                    return Err(TxEngineError::Amount(
                        "deploy requires nonempty initcode".into(),
                    ));
                }
                let value = if value.is_empty() {
                    U256::ZERO
                } else {
                    parse_eth(value).map_err(|e| TxEngineError::Amount(e.to_string()))?
                };
                Ok((None, value, format!("0x{}", hex::encode(bytes)), None, None))
            }
            RawIntentBody::Raw { to, value, data } => {
                let to_addr = self.resolve_recipient_async(to, address_book).await?;
                let v = if value.is_empty() {
                    U256::ZERO
                } else {
                    parse_eth(value).map_err(|e| TxEngineError::Amount(e.to_string()))?
                };
                if !data.is_empty() && data != "0x" {
                    let bytes = decode_data(data)?;
                    reject_right_padded_cctp_recipient(&bytes)?;
                }
                Ok((Some(to_addr), v, data.clone(), None, None))
            }
            RawIntentBody::Call {
                contract,
                method,
                args,
                value,
            } => {
                let contract_addr = self.resolve_recipient_async(contract, address_book).await?;
                let v = if value.is_empty() {
                    U256::ZERO
                } else {
                    parse_eth(value).map_err(|e| TxEngineError::Amount(e.to_string()))?
                };
                let data = bloom_tools::encode_call(method, &serde_json::json!(args))
                    .map_err(|e| TxEngineError::Call(format!("call {method}: {e}")))?;
                Ok((Some(contract_addr), v, data, None, None))
            }
            RawIntentBody::Approve {
                token,
                spender,
                amount,
            } => {
                let token_addr = self.resolve_recipient_async(token, address_book).await?;
                let spender_addr = self.resolve_recipient_async(spender, address_book).await?;
                let amount_u = parse_approve_amount(amount)
                    .map_err(|e| TxEngineError::Amount(format!("approve amount: {e}")))?;
                let call = IERC20::approveCall {
                    spender: spender_addr,
                    amount: amount_u,
                };
                let calldata = format!("0x{}", hex::encode(call.abi_encode()));
                Ok((Some(token_addr), U256::ZERO, calldata, None, None))
            }
            RawIntentBody::NftTransfer {
                contract,
                to,
                token_id,
                standard,
                amount,
                safe,
                data,
            } => {
                let contract_addr = self.resolve_recipient_async(contract, address_book).await?;
                let to_addr = self.resolve_recipient_async(to, address_book).await?;
                let token_id_u = parse_u256(token_id)
                    .map_err(|e| TxEngineError::Amount(format!("token_id: {e}")))?;
                let kind = self
                    .resolve_nft_kind(chain, contract_addr, standard.as_deref())
                    .await?;
                let calldata = match kind {
                    NftKind::Erc721 => {
                        if *safe {
                            let call = INftWrite721::safeTransferFromCall {
                                from,
                                to: to_addr,
                                tokenId: token_id_u,
                            };
                            format!("0x{}", hex::encode(call.abi_encode()))
                        } else {
                            let call = INftWrite721::transferFromCall {
                                from,
                                to: to_addr,
                                tokenId: token_id_u,
                            };
                            format!("0x{}", hex::encode(call.abi_encode()))
                        }
                    }
                    NftKind::Erc1155 => {
                        let amount_u = match amount.as_deref() {
                            Some(s) if !s.is_empty() => parse_u256(s)
                                .map_err(|e| TxEngineError::Amount(format!("amount: {e}")))?,
                            _ => U256::from(1u64),
                        };
                        let data_bytes = match data.as_deref() {
                            Some(s) if !s.is_empty() && s != "0x" => decode_data(s)?,
                            _ => Bytes::new(),
                        };
                        let call = INftWrite1155::safeTransferFromCall {
                            from,
                            to: to_addr,
                            id: token_id_u,
                            amount: amount_u,
                            data: data_bytes,
                        };
                        format!("0x{}", hex::encode(call.abi_encode()))
                    }
                    NftKind::Unknown => {
                        return Err(TxEngineError::Token(format!(
                            "{} is not an NFT contract (no ERC-721/1155 support)",
                            bloom_proto::checksum_address(&contract_addr)
                        )));
                    }
                };
                let nft_ref = NftRef {
                    action: NftAction::Transfer,
                    contract: bloom_proto::checksum_address(&contract_addr),
                    kind: nft_kind_label(kind),
                    symbol: best_effort_nft_symbol(chain, contract_addr).await,
                    token_id: token_id_u.to_string(),
                    counterparty: bloom_proto::checksum_address(&to_addr),
                    amount: match (kind, amount.as_deref()) {
                        (NftKind::Erc1155, Some(s)) if !s.is_empty() => s.to_string(),
                        (NftKind::Erc1155, _) => "1".to_string(),
                        _ => String::new(),
                    },
                    approved: None,
                };
                Ok((
                    Some(contract_addr),
                    U256::ZERO,
                    calldata,
                    None,
                    Some(nft_ref),
                ))
            }
            RawIntentBody::NftApprove {
                contract,
                operator,
                token_id,
            } => {
                let contract_addr = self.resolve_recipient_async(contract, address_book).await?;
                let operator_addr = self.resolve_recipient_async(operator, address_book).await?;
                let token_id_u = parse_u256(token_id)
                    .map_err(|e| TxEngineError::Amount(format!("token_id: {e}")))?;
                // Per-token approve only exists on ERC-721. Detect first
                // so we don't ship calldata that targets the wrong ABI.
                let kind = self.resolve_nft_kind(chain, contract_addr, None).await?;
                match kind {
                    NftKind::Erc721 => {}
                    NftKind::Erc1155 => {
                        return Err(TxEngineError::Token(
                            "ERC-1155 has no per-token approval; use nft_approve_all".into(),
                        ));
                    }
                    NftKind::Unknown => {
                        return Err(TxEngineError::Token(format!(
                            "{} is not an NFT contract (no ERC-721/1155 support)",
                            bloom_proto::checksum_address(&contract_addr)
                        )));
                    }
                }
                let call = INftWrite721::approveCall {
                    to: operator_addr,
                    tokenId: token_id_u,
                };
                let calldata = format!("0x{}", hex::encode(call.abi_encode()));
                let nft_ref = NftRef {
                    action: NftAction::Approve,
                    contract: bloom_proto::checksum_address(&contract_addr),
                    kind: nft_kind_label(NftKind::Erc721),
                    symbol: best_effort_nft_symbol(chain, contract_addr).await,
                    token_id: token_id_u.to_string(),
                    counterparty: bloom_proto::checksum_address(&operator_addr),
                    amount: String::new(),
                    approved: None,
                };
                Ok((
                    Some(contract_addr),
                    U256::ZERO,
                    calldata,
                    None,
                    Some(nft_ref),
                ))
            }
            RawIntentBody::NftApproveAll {
                contract,
                operator,
                approved,
            } => {
                let contract_addr = self.resolve_recipient_async(contract, address_book).await?;
                let operator_addr = self.resolve_recipient_async(operator, address_book).await?;
                let kind = self.resolve_nft_kind(chain, contract_addr, None).await?;
                if matches!(kind, NftKind::Unknown) {
                    return Err(TxEngineError::Token(format!(
                        "{} is not an NFT contract (no ERC-721/1155 support)",
                        bloom_proto::checksum_address(&contract_addr)
                    )));
                }
                let call = INftWrite721::setApprovalForAllCall {
                    operator: operator_addr,
                    approved: *approved,
                };
                let calldata = format!("0x{}", hex::encode(call.abi_encode()));
                let nft_ref = NftRef {
                    action: NftAction::SetApprovalForAll,
                    contract: bloom_proto::checksum_address(&contract_addr),
                    kind: nft_kind_label(kind),
                    symbol: best_effort_nft_symbol(chain, contract_addr).await,
                    token_id: String::new(),
                    counterparty: bloom_proto::checksum_address(&operator_addr),
                    amount: String::new(),
                    approved: Some(*approved),
                };
                Ok((
                    Some(contract_addr),
                    U256::ZERO,
                    calldata,
                    None,
                    Some(nft_ref),
                ))
            }
        }
    }

    /// Resolve the NFT standard for `contract`. Honours an explicit
    /// `standard` hint (`"erc721"` / `"erc1155"`) without a network call.
    /// Auto-detects via ERC-165 otherwise.
    async fn resolve_nft_kind(
        &self,
        chain: &ChainClient,
        contract: Address,
        hint: Option<&str>,
    ) -> Result<NftKind, TxEngineError> {
        match hint.map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("erc721") => Ok(NftKind::Erc721),
            Some("erc1155") => Ok(NftKind::Erc1155),
            Some(other) => Err(TxEngineError::Token(format!(
                "unknown NFT standard '{other}'; use erc721 or erc1155"
            ))),
            None => Ok(chain.nft_detect(contract).await?),
        }
    }

    /// Stage a tx for a wallet on a chain. The caller is responsible for
    /// looking up the wallet's address.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        from: Address,
        intent: RawIntent,
        chain: &ChainClient,
        policy: &Policy,
        address_book: Option<&AddressBook>,
    ) -> Result<StagedTx, TxEngineError> {
        self.stage_with_execution_origin(
            permit,
            wallet,
            from,
            intent,
            chain,
            policy,
            address_book,
            None,
        )
        .await
    }

    /// Idempotent developer-tool staging. The normalized request determines the
    /// durable outbox ID before any signing or broadcast can occur.
    pub async fn stage_deployment(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        request: &crate::deployment::DeploymentTransaction,
        chain: &ChainClient,
        policy: &Policy,
    ) -> Result<StagedTx, TxEngineError> {
        if request.chain_id != chain.spec().chain_id || request.nonce.is_none() {
            return Err(TxEngineError::Address(
                "deployment requires the configured chain ID and an explicit nonce".into(),
            ));
        }
        let id = request.id(wallet, &chain.spec().name);
        let body = match request.to {
            Some(to) => RawIntentBody::Raw {
                to: to.to_string(),
                value: format!("{} wei", request.value),
                data: request.data.clone(),
            },
            None => RawIntentBody::Deploy {
                value: format!("{} wei", request.value),
                data: request.data.clone(),
            },
        };
        let mut spec = chain.spec().clone();
        spec.legacy_tx = request.gas_price.is_some() || spec.legacy_tx;
        let selected_chain = ChainClient::new(spec)?;
        let fees = request
            .max_fee_per_gas
            .zip(request.max_priority_fee_per_gas)
            .map(
                |(max_fee_per_gas, max_priority_fee_per_gas)| Eip1559FeeOverrides {
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                },
            );
        self.stage_with_execution_origin_and_fee_overrides_and_valuation_target(
            permit,
            wallet,
            request.from,
            RawIntent {
                body,
                chain: Some(chain.spec().name.clone()),
                gas: Default::default(),
                nonce: request.nonce,
                gas_limit_hint: request.gas,
                usd_value_hint: None,
            },
            &selected_chain,
            policy,
            None,
            None,
            fees,
            None,
            Some((&id, request)),
        )
        .await
    }

    /// Stage an EVM transaction with trusted Petal provenance supplied by the
    /// caller that owns the execution surface. Native wallet staging passes no
    /// origin and therefore retains the default `evm-wallet` identity.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_with_execution_origin(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        from: Address,
        intent: RawIntent,
        chain: &ChainClient,
        policy: &Policy,
        address_book: Option<&AddressBook>,
        execution_origin: Option<ExecutionOrigin>,
    ) -> Result<StagedTx, TxEngineError> {
        self.stage_with_execution_origin_and_fee_overrides(
            permit,
            wallet,
            from,
            intent,
            chain,
            policy,
            address_book,
            execution_origin,
            None,
        )
        .await
    }

    /// Stage with trusted provenance and an optional complete EIP-1559 fee
    /// pair. The override is used for estimation, review, sealing, and signing.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_with_execution_origin_and_fee_overrides(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        from: Address,
        intent: RawIntent,
        chain: &ChainClient,
        policy: &Policy,
        address_book: Option<&AddressBook>,
        execution_origin: Option<ExecutionOrigin>,
        fee_overrides: Option<Eip1559FeeOverrides>,
    ) -> Result<StagedTx, TxEngineError> {
        self.stage_with_execution_origin_and_fee_overrides_and_valuation_target(
            permit,
            wallet,
            from,
            intent,
            chain,
            policy,
            address_book,
            execution_origin,
            fee_overrides,
            None,
            None,
        )
        .await
    }

    /// Stage a trusted route transaction with an exact oracle binding. The
    /// caller supplies the encoded input asset and base-unit amount together
    /// with the expected executable transaction; the engine rejects any
    /// mismatch before obtaining or attaching a quote.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_with_oracle_valuation_target(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        from: Address,
        intent: RawIntent,
        chain: &ChainClient,
        policy: &Policy,
        address_book: Option<&AddressBook>,
        valuation_target: BoundValuationTarget,
    ) -> Result<StagedTx, TxEngineError> {
        self.stage_with_execution_origin_and_fee_overrides_and_valuation_target(
            permit,
            wallet,
            from,
            intent,
            chain,
            policy,
            address_book,
            None,
            None,
            Some(valuation_target),
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_with_execution_origin_and_fee_overrides_and_valuation_target(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        from: Address,
        intent: RawIntent,
        chain: &ChainClient,
        policy: &Policy,
        address_book: Option<&AddressBook>,
        execution_origin: Option<ExecutionOrigin>,
        fee_overrides: Option<Eip1559FeeOverrides>,
        trusted_valuation_target: Option<BoundValuationTarget>,
        deployment: Option<(&str, &crate::deployment::DeploymentTransaction)>,
    ) -> Result<StagedTx, TxEngineError> {
        if let Some(origin) = &execution_origin {
            origin
                .validate()
                .map_err(TxEngineError::ApprovalConstruction)?;
        }
        // Only creation lacks a recipient. A deployment grant must leave
        // sends, calls, spenders and operators under the ordinary allowlist.
        let mut creation_policy;
        let policy = if matches!(intent.body, RawIntentBody::Deploy { .. })
            && policy.allow_contract_creation
        {
            creation_policy = policy.clone();
            creation_policy.allowlists.recipients.clear();
            &creation_policy
        } else {
            policy
        };
        self.assert_write_permit(permit)?;
        let spec: &ChainSpec = chain.spec();
        if spec.legacy_tx && fee_overrides.is_some() {
            return Err(TxEngineError::InvalidFeeOverride(
                "EIP-1559 overrides are not valid for a legacy transaction chain".into(),
            ));
        }
        let chain_id = chain.chain_id().await?;

        // (to, value_wei, data_hex, optional token / nft metadata for plan)
        let (to, value_wei, data_hex, token_for_plan, nft_for_plan): (
            Option<Address>,
            U256,
            String,
            Option<TokenRef>,
            Option<NftRef>,
        ) = self
            .resolve_intent_body(&intent.body, chain, chain_id, address_book, from)
            .await?;
        // Every send, call, raw, and deploy intent passes here. On a chain
        // without a native token, a nonzero value names an asset that does
        // not exist (Tempo's config still carries a display symbol).
        if !spec.has_native_asset() && !value_wei.is_zero() {
            return Err(TxEngineError::Amount(format!(
                "{} has no native token; send a token with token and amount, and set no value",
                spec.name
            )));
        }

        // Build a request to estimate gas; choose 1559 vs legacy fields.
        let data_bytes = decode_data(&data_hex)?;
        if let Some(target) = &trusted_valuation_target
            && (Some(target.expected_to) != to
                || target.expected_value_wei != value_wei
                || target.expected_calldata.as_ref() != data_bytes.as_ref())
        {
            return Err(TxEngineError::ValuationUnavailable(
                "trusted valuation target does not match the executable transaction".into(),
            ));
        }

        // Stage-time MEV/sandwich heuristic. Computed up-front so that
        // when `policy.mev.fail_on_high_risk` is set we can deny before
        // any pending-dir write happens (high-risk denials don't leave
        // a partially-written stage on disk). The artefact write below
        // — after `write_pending` — only runs when we keep going.
        let mev_report = evaluate_mev_risk(chain, &data_bytes, value_wei, policy);
        if policy.mev.fail_on_high_risk && matches!(mev_report.risk, bloom_mempool::MevRisk::High) {
            debug!(
                wallet,
                chain = %spec.name,
                reason = "mev_high_risk",
                advice = %mev_report.advice,
                "tx.policy_denied"
            );
            return Err(TxEngineError::PolicyDenied(format!(
                "mev.fail_on_high_risk: {}",
                mev_report.advice
            )));
        }

        // Open a pinned read session for the balance + code reads so the
        // staging fanout sees a self-consistent block even when the
        // layered fallback transport rotates upstreams between calls. The
        // nonce reads the pending block instead so it includes transactions
        // the node already holds.
        // Sessions are unconditional per the spec's Decisions Ratified
        // #2 — there is no opt-out. `gas_price` and `estimate_gas`
        // intentionally stay on the bare client because they target
        // pending-block semantics that don't fit the pinned model;
        // `chain_id` uses the cached value and doesn't need pinning.
        let session = chain.open_session().await?;
        if session.is_degraded() {
            tracing::warn!(
                chain = %spec.name,
                pinned_number = session.block_number(),
                "tx.staging.session_degraded"
            );
        }
        // Acquire a per-(wallet, chain, from) async mutex so concurrent
        // stage() calls for the same sender serialise here. The guard
        // lives until the end of stage(), covering write_pending, so two
        // callers can't both read nonce=0 and commit pending entries with
        // the same nonce.
        let nonce_mutex = self.nonce_lock_for(wallet, &spec.name, from);
        let _nonce_guard = nonce_mutex.lock().await;
        // Sweep before anything reads the queue. An expired pending row is
        // not holding its nonce -- it can never be sent -- so scanning first
        // reported it as a reservation and refused a deployment that the very
        // next statement would have freed.
        let now_ms = now_ms();
        let swept = self
            .off_worker(move |outbox| outbox.sweep_expired(now_ms))
            .await??;
        if swept > 0 {
            tracing::info!(
                wallet,
                chain = %spec.name,
                swept,
                "tx.outbox_swept_expired_before_stage"
            );
        }
        if let Some((id, _)) = deployment {
            match self.outbox.read(wallet, &spec.name, id) {
                // A failed row is terminal: fall through and restage the
                // same id under the current policy instead of replaying the
                // dead row as a fresh stage. The stale failed/<id> dir stays
                // quarantined on disk; `read` prefers the fresh pending row.
                Ok(entry) if entry.state != OutboxState::Failed => {
                    return Ok(entry.staged);
                }
                Ok(_) => {}
                Err(OutboxError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
            if let Some(nonce) = intent.nonce {
                let pending = chain.nonce(from).await?;
                if nonce < pending {
                    return Err(TxEngineError::ApprovalState(
                        "nonce is already used or pending; recover the original submission instead"
                            .into(),
                    ));
                }
                for state in [OutboxState::Pending, OutboxState::Sent] {
                    for existing in self.outbox.list(wallet, &spec.name, state)? {
                        // A row whose intent.json is missing or unreadable
                        // reserves no nonce, so it is skipped rather than
                        // propagated -- every other outbox walker does the
                        // same. Propagating meant one such directory
                        // permanently refused every explicit-nonce deployment
                        // for this wallet and chain.
                        let Ok(entry) = self
                            .outbox
                            .read_in_state(wallet, &spec.name, &existing, state)
                        else {
                            continue;
                        };
                        if entry.staged.nonce == nonce
                            && entry.staged.from.parse::<Address>().ok() == Some(from)
                        {
                            return Err(TxEngineError::ApprovalState(format!(
                                "nonce is reserved by {}; use its replace/cancel flow",
                                entry.staged.id
                            )));
                        }
                    }
                }
            }
        }
        // A tx staged behind none of this sender's pending entries runs on
        // today's state, so a failed gas estimate can be judged now.
        let mut runs_alone = intent.nonce.is_none();
        let nonce = match intent.nonce {
            Some(n) => n,
            None => {
                let chain_nonce = chain.nonce(from).await?;
                let pending_high = self
                    .outbox
                    .highest_reserved_nonce(wallet, &spec.name, from)?;
                runs_alone = pending_high.is_none();
                // Use the slot after the highest nonce still held by a
                // pending or unmined sent entry: the RPC's pending count can
                // lag a broadcast that just happened.
                pending_high.map_or(chain_nonce, |h| chain_nonce.max(h + 1))
            }
        };
        // Check for an externally-observed pending tx at this (from, nonce).
        // Body is computed up-front but written only after write_pending
        // creates the pending dir.
        let conflict_body = self.build_nonce_conflict_body(&spec.name, from, nonce);
        let gas_price = match chain.gas_price().await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    chain = %spec.name,
                    fallback_wei = 1_000_000_000u128,
                    "tx.gas_price_fallback"
                );
                1_000_000_000
            }
        };
        let gas_price = deployment
            .and_then(|(_, tx)| tx.gas_price)
            .unwrap_or(gas_price);
        let (max_fee, prio) = if let Some(fees) = fee_overrides {
            (fees.max_fee_per_gas, fees.max_priority_fee_per_gas)
        } else if spec.legacy_tx {
            (gas_price, 0)
        } else {
            chain.eip1559_fees(gas_price).await
        };

        let mut req = TransactionRequest::default()
            .with_from(from)
            .with_kind(to.map_or(TxKind::Create, TxKind::Call))
            .with_value(value_wei)
            .with_input(data_bytes.clone())
            .with_nonce(nonce)
            .with_chain_id(chain_id);
        if spec.legacy_tx {
            req = req.with_gas_price(gas_price);
        } else {
            req = req
                .with_max_fee_per_gas(max_fee)
                .with_max_priority_fee_per_gas(prio);
        }
        let gas_limit = match chain.estimate_gas(&req).await {
            Ok(g) => {
                // Add a 25% buffer; estimates can run short under load.
                let buffered = g.saturating_mul(125) / 100;
                buffered.max(21_000)
            }
            Err(e) => {
                // A lone tx whose estimate failed because it reverts is
                // refused here, before the owner is asked to approve it, as
                // is one the node would not run at all (an invalid API key),
                // which the pre-broadcast simulation would refuse anyway.
                // Only an endpoint that does not answer lets it be staged.
                // An explicit nonce runs alone when it is the chain's next:
                // every lower nonce is mined, so nothing staged precedes it.
                let runs_alone = runs_alone
                    || (intent.nonce.is_some() && chain.nonce(from).await.ok() == Some(nonce));
                if runs_alone && !matches!(intent.body, RawIntentBody::Deploy { .. }) {
                    match chain.eth_call_capture_revert(req.clone(), None).await {
                        Ok(Err(returndata)) => {
                            return Err(TxEngineError::SimulationReverted {
                                reason: crate::reconcile::decode_revert(&returndata),
                            });
                        }
                        Err(bloom_evm::ChainError::Rpc(reason)) => {
                            return Err(TxEngineError::SimulationFailed { reason });
                        }
                        Ok(Ok(_)) | Err(_) => {}
                    }
                }
                // Use the hint from the external estimator (e.g. Enso) when
                // available, applying the same 25% buffer. Fall back to 500k
                // only if no hint was provided.
                let hinted = intent
                    .gas_limit_hint
                    .map(|h| (h.saturating_mul(125) / 100).min(30_000_000));
                // 500k is a transfer-scale default. A creation runs a
                // constructor and stores a whole contract, so applying it
                // blind stages a deployment that reverts out of gas, and the
                // native `deploy` intent has no field to raise it. The
                // estimator's own error is more use than a guess. A
                // `bloom deploy` submission is unaffected: it carries an
                // explicit `gas`, applied just below.
                if hinted.is_none()
                    && deployment.and_then(|(_, tx)| tx.gas).is_none()
                    && matches!(intent.body, RawIntentBody::Deploy { .. })
                {
                    return Err(TxEngineError::Amount(format!(
                        "cannot estimate gas for this contract creation ({e}); the default is                          sized for a transfer and would revert out of gas"
                    )));
                }
                let fallback = hinted.unwrap_or(500_000);
                tracing::warn!(error = %e, fallback, "estimate_gas failed");
                fallback
            }
        };

        let gas_limit = deployment.and_then(|(_, tx)| tx.gas).unwrap_or(gas_limit);
        let (max_fee_field, prio_field, gas_price_field) = if spec.legacy_tx {
            (None, None, Some(gas_price.to_string()))
        } else {
            (Some(max_fee.to_string()), Some(prio.to_string()), None)
        };
        // A chain without a native token answers with a placeholder, not a balance.
        let balance = match spec.has_native_asset() {
            true => session.balance(from).await.map_err(|e| e.to_string()),
            false => Err(bloom_evm::no_native_asset(spec).to_string()),
        };
        let funding_check = match balance {
            Ok(available) => insufficient_native_funds_check(
                &bloom_proto::checksum_address(&from),
                spec.display_name.as_deref().unwrap_or(&spec.name),
                &spec.native_symbol,
                spec.native_decimals,
                available,
                value_wei,
                gas_limit,
                if spec.legacy_tx { gas_price } else { max_fee },
            ),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    wallet,
                    chain = %spec.name,
                    account = %bloom_proto::checksum_address(&from),
                    "tx.native_funding_check_unavailable"
                );
                None
            }
        };

        // For policy evaluation, decide what addresses are involved:
        //   - native send: contract=None,    token=None,         recipient=to
        //   - erc20 send:  contract=token,   token=token,        recipient=token_for_plan.recipient
        //   - call/raw:    contract=to,      token=None,         recipient=to (best-effort)
        //
        // `destination_is_contract` drives the legacy `[contracts]` block
        // from the spec: a plain native send to an EOA bypasses those
        // checks. For native sends with a non-empty data field or where
        // the destination has bytecode we still flag it as a contract
        // call; the heuristic mirrors the spec's "code length > 0 OR data
        // is non-empty" rule.
        let mut policy_ctx = policy_engine::AddressContext {
            // A Petal's own destinations are only trusted when the policy names
            // it; the engine merely reports which Petal staged this.
            staged_by_petal: execution_origin
                .as_ref()
                .map(|origin| origin.petal_id.clone())
                .filter(|petal| !petal.is_empty()),
            ..Default::default()
        };
        // Synthetic policy checks contributed by NFT-aware code paths
        // (e.g. operator-wide approvals) — appended after the rules engine
        // has produced its own checks so they all show up in plan.md.
        let mut staged_policy_extras: Vec<bloom_proto::PolicyCheck> = Vec::new();
        if let Some(check) = funding_check {
            staged_policy_extras.push(check);
        }
        let native_destination_is_contract = match &intent.body {
            RawIntentBody::Send { .. } if token_for_plan.is_none() => {
                // An unavailable code lookup is treated conservatively: a
                // native send must not become an autonomous transfer merely
                // because the RPC could not prove the destination is an EOA.
                !data_bytes.is_empty()
                    || session
                        .code(to.ok_or_else(|| {
                            TxEngineError::Address("send requires recipient".into())
                        })?)
                        .await
                        .map(|code| !code.is_empty())
                        .unwrap_or(true)
            }
            _ => false,
        };
        let action_kind = classify_action_kind(
            &intent.body,
            token_for_plan.is_some(),
            native_destination_is_contract,
        );
        match &intent.body {
            RawIntentBody::Send { .. } => {
                if let Some(t) = &token_for_plan {
                    policy_ctx.token = to;
                    policy_ctx.contract = to;
                    policy_ctx.destination_is_contract = true;
                    // A symbol rule matches the symbol the curated registry
                    // gives this contract, and nothing else. A symbol read
                    // off the contract is its own claim about itself - any
                    // contract can return "USDC" - so it never satisfies a
                    // rule, and a Petal always names a token by address, so
                    // its hint carries no symbol either. A caller's symbol
                    // hint only ever resolves through the same registry, so
                    // this is the one source for all three. Address rules
                    // still see the token through `policy_ctx.token`.
                    policy_ctx.token_symbol = to
                        .and_then(|to| known_token(chain_id, to))
                        .map(|known| known.symbol.to_string());
                    if let Ok(rec) = t.recipient.parse::<Address>() {
                        policy_ctx.recipient = Some(rec);
                    }
                } else {
                    policy_ctx.recipient = to;
                    // Native send: if data is non-empty or the destination
                    // has bytecode, treat as contract call.
                    policy_ctx.destination_is_contract = native_destination_is_contract;
                    if policy_ctx.destination_is_contract {
                        policy_ctx.contract = to;
                    }
                }
            }
            RawIntentBody::Call { .. } | RawIntentBody::Raw { .. } => {
                policy_ctx.contract = to;
                policy_ctx.recipient = to;
                policy_ctx.destination_is_contract = true;
            }
            RawIntentBody::Approve { .. } => {
                // contract = the ERC-20 (== `to`); recipient = the
                // spender, decoded out of the calldata so policies that
                // restrict who an allowance can be granted to still
                // have a meaningful target.
                policy_ctx.contract = to;
                policy_ctx.token = to;
                policy_ctx.destination_is_contract = true;
                if let Some(spender) = decode_approve_spender(&data_bytes) {
                    policy_ctx.recipient = Some(spender);
                }
            }
            RawIntentBody::NftTransfer { .. } => {
                // The on-wire `to` is the NFT contract; the human
                // recipient lives inside calldata. Surface both.
                policy_ctx.contract = to;
                policy_ctx.destination_is_contract = true;
                if let Some(rec) = decode_nft_recipient(&data_bytes) {
                    policy_ctx.recipient = Some(rec);
                }
            }
            RawIntentBody::NftApprove { .. } => {
                // Single-token approval — moderate-risk write.
                policy_ctx.contract = to;
                policy_ctx.destination_is_contract = true;
                if let Some(op) = decode_nft_approve_operator(&data_bytes) {
                    policy_ctx.recipient = Some(op);
                }
            }
            RawIntentBody::NftApproveAll {
                operator, approved, ..
            } => {
                // Operator-wide approval — the riskiest NFT write. Add a
                // warn-style policy line so plan.md highlights it.
                policy_ctx.contract = to;
                policy_ctx.destination_is_contract = true;
                if let Ok(op) = operator.parse::<Address>() {
                    policy_ctx.recipient = Some(op);
                }
                let op_disp = bloom_proto::checksum_address(
                    &operator.parse::<Address>().unwrap_or(Address::ZERO),
                );
                let outcome = if *approved {
                    bloom_proto::PolicyOutcome::Warn
                } else {
                    bloom_proto::PolicyOutcome::Pass
                };
                staged_policy_extras.push(if *approved {
                    bloom_proto::PolicyCheck::soft(
                        "nft.approve_all",
                        outcome,
                        format!(
                            "operator-wide approval to {op_disp} — review carefully (write override token to confirm)"
                        ),
                    )
                } else {
                    bloom_proto::PolicyCheck::informational(
                        "nft.approve_all",
                        outcome,
                        format!("revoking operator-wide approval for {op_disp}"),
                    )
                });
            }
            RawIntentBody::Deploy { .. } => {
                policy_ctx.destination_is_contract = true;
                if !policy.allowlists.contracts.is_empty()
                    || !policy.allowlists.recipients.is_empty()
                {
                    staged_policy_extras.push(bloom_proto::PolicyCheck::hard(
                        "deployment.destination_allowlist", bloom_proto::PolicyOutcome::Deny,
                        "direct creation has no recipient and cannot satisfy a contract or recipient allowlist",
                    ));
                }
                staged_policy_extras.push(bloom_proto::PolicyCheck::informational(
                    "deployment.review", bloom_proto::PolicyOutcome::Pass,
                    "creation requires exact Broker approval; constructor effects and ownership are unverified",
                ));
            }
        }
        // USD valuation is authoritative only when produced by the oracle.
        // Caller-supplied hints are deliberately ignored: they are not bound
        // to the encoded asset, amount, or calldata and must never satisfy an
        // autonomous policy budget.
        let needs_usd = policy.caps.per_tx_usd.is_some()
            || policy.caps.require_confirm_above_usd.is_some()
            || policy.caps.per_day_usd.is_some()
            || matches!(
                policy.effective_agent_autonomy(),
                bloom_proto::AgentAutonomyMode::UnderPolicy
            );
        let valuation_target = trusted_valuation_target
            .as_ref()
            .map(|target| ValuationTarget {
                asset_id: target.asset_id.clone(),
                amount_base_units: target.amount_base_units.clone(),
                asset_decimals: target.asset_decimals,
            })
            .or_else(|| match action_kind {
                // A creation's constructor endowment is native value leaving
                // the wallet, exactly as a transfer's is. Without a target
                // there is no quote, so `caps.per_tx_usd` and
                // `caps.per_day_usd` degraded to a soft "rule skipped" warning
                // instead of being evaluated, the approval subject carried a
                // null USD value, and the spend never entered the rolling
                // 24-hour window that constrains later transactions.
                TxActionKind::NativeTransfer | TxActionKind::ContractCreation
                    if value_wei > U256::ZERO =>
                {
                    Some(ValuationTarget {
                        asset_id: format!("native:{}", spec.name),
                        amount_base_units: value_wei.to_string(),
                        asset_decimals: spec.native_decimals,
                    })
                }
                TxActionKind::Erc20Transfer => token_for_plan.as_ref().and_then(|token| {
                    token
                        .amount_base_units
                        .clone()
                        .map(|amount| ValuationTarget {
                            asset_id: format!("{}:{}", spec.name, token.address),
                            amount_base_units: amount,
                            asset_decimals: token.decimals,
                        })
                }),
                _ => None,
            });
        let valuation = if needs_usd || trusted_valuation_target.is_some() {
            if let Some(target) = valuation_target.as_ref()
                && let Some(oracle) = &self.price_oracle
            {
                match oracle
                    .quote_usd(
                        &target.asset_id,
                        &target.amount_base_units,
                        target.asset_decimals,
                        now_ms as u64,
                    )
                    .await
                {
                    Ok(quote)
                        if quote.asset_id == target.asset_id
                            && quote.amount_base_units == target.amount_base_units
                            && (quote.usd_micro > 0
                                || target
                                    .amount_base_units
                                    .parse::<U256>()
                                    .is_ok_and(|v| v.is_zero()))
                            && quote
                                .validate_for_authorization(
                                    &ValuationPolicy::default(),
                                    now_ms as u64,
                                )
                                .is_ok() =>
                    {
                        Some(quote)
                    }
                    Ok(_) => {
                        tracing::warn!(
                            wallet,
                            chain = %spec.name,
                            "tx.valuation_oracle_returned_unbound_quote"
                        );
                        None
                    }
                    Err(error) => {
                        tracing::warn!(
                            wallet,
                            chain = %spec.name,
                            error = %error,
                            "tx.valuation_lookup_failed"
                        );
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        policy_ctx.usd_value = valuation
            .as_ref()
            .map(|quote| quote.usd_micro as f64 / 1_000_000.0);
        // Trailing 24h USD spend across all chains for this wallet.
        // Only consulted when the policy actually has a per_day cap;
        // we still set it whenever a USD rule fires so plan.md / audit
        // can show the running total (cheap — just walks intent.json).
        if needs_usd {
            const DAY_MS: u128 = 24 * 60 * 60 * 1000;
            let since = now_ms.saturating_sub(DAY_MS);
            policy_ctx.usd_spent_last_24h = self.outbox.sum_usd_since(wallet, since, None).ok();
        }

        let mut staged = StagedTx {
            id: deployment
                .map(|(id, _)| id.to_owned())
                .unwrap_or_else(|| self.outbox.allocate_id()),
            wallet: wallet.to_string(),
            chain: spec.name.clone(),
            chain_id,
            from: bloom_proto::checksum_address(&from),
            to: to.map(|address| bloom_proto::checksum_address(&address)),
            value_wei: value_wei.to_string(),
            data_hex: data_hex.clone(),
            gas_limit,
            max_fee_per_gas: max_fee_field,
            max_priority_fee_per_gas: prio_field,
            gas_price: gas_price_field,
            nonce,
            policy_checks: vec![],
            created_ms: now_ms,
            // A deployment job is durable; each Broker approval retains its
            // independent bounded lifetime. Only explicit cancellation releases it.
            expires_ms: if deployment.is_some() {
                0
            } else {
                now_ms + self.stage_ttl_ms
            },
            status: TxStatus::Pending,
            action_kind,
            tx_hash: None,
            token: token_for_plan,
            nft: nft_for_plan,
            usd_value: policy_ctx.usd_value,
            valuation,
            depends_on: None,
            action_id: None,
            execution_origin,
        };
        staged.policy_checks = policy_engine::evaluate(
            policy,
            &spec.name,
            value_wei,
            spec.native_decimals,
            policy_ctx,
        );
        staged.policy_checks.extend(staged_policy_extras);

        let mut plan =
            bloom_proto::PlanRender::render(&staged, &spec.native_symbol, spec.native_decimals);
        if let Some(action) = approve_action(chain, from, to, &data_hex).await {
            plan = plan.replacen("\nChain:  ", &format!("\n{action}Chain:  "), 1);
        }
        // Only plan.md shows the call: a field in intent.json would change
        // the batch digest an older Bloom recomputes after a rollback.
        if let RawIntentBody::Call { method, args, .. } = &intent.body {
            let name = method.split('(').next().unwrap_or(method);
            let param_types: Vec<Option<alloy::dyn_abi::DynSolType>> =
                alloy::json_abi::Function::parse(method)
                    .map(|func| {
                        use alloy::dyn_abi::Specifier as _;
                        func.inputs.iter().map(|p| p.resolve().ok()).collect()
                    })
                    .unwrap_or_default();
            let args: Vec<String> = args
                .iter()
                .enumerate()
                .map(|(i, arg)| {
                    call_argument_for_type(arg, param_types.get(i).and_then(Option::as_ref))
                })
                .collect();
            let call = format!("Call:   {name}({})\n", args.join(", "));
            plan = plan.replacen("\nChain:  ", &format!("\n{call}Chain:  "), 1);
        }
        self.outbox.write_pending(&staged, &plan)?;
        if let Some(body) = conflict_body {
            self.outbox
                .write_nonce_conflict(&staged.wallet, &staged.chain, &staged.id, &body)?;
        }
        self.outbox
            .write_mev_risk(&staged.wallet, &staged.chain, &staged.id, &mev_report)?;
        debug!(id=%staged.id, wallet=%staged.wallet, chain=%staged.chain, "tx.stage");
        Ok(staged)
    }

    /// Confirm and broadcast a staged tx. Caller decides whether the
    /// confirm content is "y" (normal) or the policy's override sentinel
    /// (bypass soft warns).
    ///
    /// Refuses any id that is not currently in `pending`: a stale path
    /// like `outbox/<wallet>/<chain>/pending/<sent-id>/confirm` cannot
    /// rebroadcast (fix #2). Refuses any pending entry whose `expires_ms`
    /// has passed (fix #3) — the caller should sweep expired and re-stage.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_confirm_write_open(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain_name: &str,
        id: &str,
        chain: &ChainClient,
        policy: &Policy,
        override_warnings: bool,
    ) -> Result<(), TxEngineError> {
        self.assert_write_permit(permit)?;
        let _entry_guard = self
            .entry_lock_for(wallet, chain_name, id)
            .lock_owned()
            .await;
        let entry = self
            .outbox
            .read_in_state(wallet, chain_name, id, OutboxState::Pending)?;
        self.require_no_cancellation(&entry)?;
        let staged = entry.staged.clone();

        if self
            .outbox
            .read_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm)?
            .is_some()
        {
            return Ok(());
        }

        let now = now_ms();
        if staged.expires_ms != 0
            && now >= staged.expires_ms
            && !self
                .outbox
                .possibly_signed(&entry, &self.outbox.batch_index())
        {
            return Err(TxEngineError::Outbox(OutboxError::StagedExpired {
                id: staged.id.clone(),
                expired_at: staged.expires_ms,
                now,
            }));
        }

        if let Some(dep_id) = staged.depends_on.clone() {
            self.ensure_dependency_satisfied(wallet, chain_name, &dep_id)?;
        }

        let hard = policy_engine::has_hard_violation(&staged.policy_checks);
        if hard {
            self.record_policy_denial(&entry);
            debug!(
                id = %staged.id,
                wallet,
                chain = %chain_name,
                reason = "hard",
                "tx.policy_denied"
            );
            return Err(TxEngineError::PolicyDenied(policy_engine::denial(
                &staged.policy_checks,
            )));
        }
        let warn = policy_engine::has_warning(&staged.policy_checks);
        if warn && !override_warnings {
            debug!(
                id = %staged.id,
                wallet,
                chain = %chain_name,
                reason = "warn_no_override",
                "tx.policy_denied"
            );
            return Err(TxEngineError::PolicyDenied(policy_engine::denial(
                &staged.policy_checks,
            )));
        }

        if !override_warnings {
            self.simulate_or_reject(&staged, chain).await?;
        }

        let unsigned = self.build_unsigned_evm_tx(&staged, chain)?;
        let signing_hash = Self::unsigned_signing_hash(&unsigned);
        self.ensure_action_authorized(
            &entry,
            &staged,
            EvmOutboxActionKind::Confirm,
            &signing_hash,
            policy,
            bloom_proto::AuthorizationSurface::Cli,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn confirm(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain_name: &str,
        id: &str,
        chain: &ChainClient,
        policy: &Policy,
        confirm_text: &str,
    ) -> Result<StagedTx, TxEngineError> {
        let override_warnings = confirm_text
            .trim()
            .eq_ignore_ascii_case(policy.override_sentinel());
        self.confirm_with_warning_override(
            permit,
            wallet,
            chain_name,
            id,
            chain,
            policy,
            override_warnings,
        )
        .await
    }

    /// Confirm 1–32 staged transactions with one exact ordered Broker approval
    /// and one Signer batch operation. Signature publication is atomic; chain
    /// submission is deliberately sequential and each child is durably marked
    /// before it is sent so a partial broadcast can be reconciled safely.
    pub async fn confirm_batch(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        targets: Vec<ConfirmBatchTarget>,
        override_warnings: bool,
    ) -> Result<ConfirmBatchResult, TxEngineError> {
        self.assert_write_permit(permit)?;
        if !(1..=MAX_BATCH_CHILDREN).contains(&targets.len()) {
            return Err(TxEngineError::ApprovalConstruction(format!(
                "transaction batch must contain 1 to {MAX_BATCH_CHILDREN} children"
            )));
        }
        let mut unique = HashSet::with_capacity(targets.len());
        let ordered_refs = targets
            .iter()
            .map(|target| TriadBatchRef {
                chain: target.chain_name.clone(),
                id: target.id.clone(),
            })
            .collect::<Vec<_>>();
        for reference in &ordered_refs {
            if reference.chain.trim().is_empty() || reference.id.trim().is_empty() {
                return Err(TxEngineError::ApprovalConstruction(
                    "transaction batch contains an empty chain or transaction id".into(),
                ));
            }
            if !unique.insert((reference.chain.clone(), reference.id.clone())) {
                return Err(TxEngineError::ApprovalConstruction(format!(
                    "transaction batch contains duplicate ref '{}:{}'",
                    reference.chain, reference.id
                )));
            }
        }
        // A deterministic order prevents deadlocks between overlapping batches.
        let mut refs = unique.into_iter().collect::<Vec<_>>();
        refs.sort();
        let mut entry_guards = Vec::with_capacity(refs.len());
        for (chain, id) in refs {
            entry_guards.push(self.entry_lock_for(wallet, &chain, &id).lock_owned().await);
        }
        let parent_state_path =
            batch_signing_state_path(self.outbox.root(), wallet, &ordered_refs)?;
        // The batch projection is the recovery authority for approval, signing,
        // and partial broadcast. Hold one process-wide file lock from the first
        // outbox read through the final state transition so concurrent daemon
        // connections and standalone Machine invocations cannot create or act
        // on competing operation identities for the same ref set.
        let _batch_state_guard = lock_triad_batch_signing_state(&parent_state_path).await?;

        let mut entries = Vec::with_capacity(targets.len());
        let mut prepared = Vec::with_capacity(targets.len());
        let mut already_attempted = Vec::with_capacity(targets.len());
        let batches = self.outbox.batch_index();
        let now = now_ms();
        let mut sequences: HashMap<(String, String), Vec<StagedTx>> = HashMap::new();
        for target in &targets {
            let policy = &target.policy;
            let entry = self.outbox.read(wallet, &target.chain_name, &target.id)?;
            self.require_no_cancellation(&entry)?;
            if entry.staged.wallet != wallet
                || entry.staged.chain != target.chain_name
                || entry.staged.id != target.id
                || entry.staged.chain_id != target.chain.spec().chain_id
            {
                return Err(TxEngineError::ApprovalState(format!(
                    "batch ref '{}:{}' does not match its staged transaction or chain client",
                    target.chain_name, target.id
                )));
            }
            if entry.state == OutboxState::Failed {
                return Err(TxEngineError::InvalidTxStatus {
                    id: target.id.clone(),
                    status: entry.state.dirname().into(),
                });
            }
            let attempt = if entry.state == OutboxState::Pending {
                self.outbox
                    .read_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm)?
            } else {
                None
            };
            if entry.state == OutboxState::Pending && attempt.is_none() {
                let staged = &entry.staged;
                // A dispatched batch may still reconcile after expiry.
                if staged.expires_ms != 0
                    && now >= staged.expires_ms
                    && !self.outbox.possibly_signed(&entry, &batches)
                {
                    return Err(TxEngineError::Outbox(OutboxError::StagedExpired {
                        id: staged.id.clone(),
                        expired_at: staged.expires_ms,
                        now,
                    }));
                }
                if let Some(dep_id) = staged.depends_on.as_deref() {
                    self.ensure_dependency_satisfied(wallet, &target.chain_name, dep_id)?;
                }
                if policy_engine::has_hard_violation(&staged.policy_checks)
                    || policy_engine::has_warning(&staged.policy_checks) && !override_warnings
                {
                    return Err(TxEngineError::PolicyDenied(policy_engine::denial(
                        &staged.policy_checks,
                    )));
                }
                if policy.private.enabled
                    && !matches!(
                        staged.chain_id,
                        bloom_mempool::MAINNET_CHAIN_ID | bloom_mempool::SEPOLIA_CHAIN_ID
                    )
                {
                    return Err(TxEngineError::PrivateNotSupportedOnChain(
                        target.chain_name.clone(),
                    ));
                }
                if !override_warnings {
                    // An entry that follows another from the same sender on
                    // the same chain runs on the state its predecessors leave
                    // (a supply after its approval), so it is simulated after
                    // them, not alone against today's state.
                    let sender = (target.chain_name.clone(), staged.from.to_ascii_lowercase());
                    let sequence = sequences.entry(sender).or_default();
                    sequence.push(staged.clone());
                    if sequence.len() == 1 {
                        self.simulate_or_reject(staged, &target.chain).await?;
                    } else {
                        self.simulate_sequence_or_reject(sequence, &target.chain)
                            .await?;
                    }
                }
            }
            let unsigned = self.build_unsigned_evm_tx(&entry.staged, &target.chain)?;
            let signing_hash = Self::unsigned_signing_hash(&unsigned);
            if entry.state == OutboxState::Pending && attempt.is_none() {
                self.ensure_action_authorized(
                    &entry,
                    &entry.staged,
                    EvmOutboxActionKind::Confirm,
                    &signing_hash,
                    policy,
                    bloom_proto::AuthorizationSurface::Cli,
                )
                .await?;
            }
            entries.push(entry);
            prepared.push(PreparedEvmTx {
                signing_hash,
                unsigned,
            });
            already_attempted.push(attempt);
        }

        let recovering_parent = read_triad_batch_signing_state(&parent_state_path)?.is_some();
        if !recovering_parent
            && entries
                .iter()
                .zip(&already_attempted)
                .any(|(entry, attempt)| entry.state != OutboxState::Pending || attempt.is_some())
        {
            return Err(TxEngineError::ApprovalState(
                "a new transaction batch must contain only unattempted pending children".into(),
            ));
        }

        // Model earlier ordered children as filling a nonce slot. This admits
        // [n, n+1, ...] while still refusing a genuine gap before any approval.
        let mut next_nonces: HashMap<(String, Address), Option<u64>> = HashMap::new();
        for (index, target) in targets.iter().enumerate() {
            let staged = &entries[index].staged;
            let from: Address =
                staged
                    .from
                    .parse()
                    .map_err(|error: alloy::hex::FromHexError| {
                        TxEngineError::Address(error.to_string())
                    })?;
            let key = (target.chain_name.clone(), from);
            if !next_nonces.contains_key(&key) {
                next_nonces.insert(key.clone(), target.chain.nonce(from).await.ok());
            }
            if let Some(chain_next) = next_nonces.get_mut(&key).and_then(Option::as_mut) {
                if staged.nonce > *chain_next {
                    let holders = self.nonce_holders(
                        &staged.wallet,
                        &staged.chain,
                        &from,
                        *chain_next,
                        staged.nonce,
                    );
                    let _ = self.write_nonce_gap_advisory(
                        &entries[index],
                        staged.nonce,
                        *chain_next,
                        &holders,
                    );
                    return Err(TxEngineError::NonceGap {
                        from: bloom_proto::checksum_address(&from),
                        staged: staged.nonce,
                        chain_next: *chain_next,
                        blocking: render_nonce_holders(&holders),
                    });
                }
                if staged.nonce == *chain_next {
                    *chain_next = chain_next.saturating_add(1);
                }
            }
        }

        let preimages = prepared
            .iter()
            .map(|item| Self::unsigned_signing_preimage(&item.unsigned))
            .collect::<Vec<_>>();
        let hashes = prepared
            .iter()
            .map(|item| item.signing_hash)
            .collect::<Vec<_>>();
        let staged_plans = entries
            .iter()
            .map(|entry| entry.staged.clone())
            .collect::<Vec<_>>();
        let result = match self
            .triad_sign_evm_batch(wallet, &ordered_refs, &staged_plans, &preimages, &hashes)
            .await
        {
            Ok(result) => result,
            Err(TxEngineError::ApprovalDenied(reason)) => {
                // A terminal refusal before signing cannot yield signatures.
                // Release local nonce reservations unless an entry is possibly signed;
                // continue cleaning up remaining entries even if one cancel fails, and
                // report any entries that were kept.
                let mut discarded = 0usize;
                let mut kept = Vec::new();
                for target in &targets {
                    let entry_ref = format!("{}:{}", target.chain_name, target.id);
                    match self
                        .outbox_cancel(wallet, &target.chain_name, &target.id)
                        .await
                    {
                        Ok(Ok(())) => discarded += 1,
                        Ok(Err(OutboxError::PossiblySigned { .. })) => {
                            kept.push(format!(
                                "{entry_ref} (possibly signed; write the same confirm again to reconcile)"
                            ));
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(
                                wallet = %wallet,
                                chain = %target.chain_name,
                                id = %target.id,
                                error = %error,
                                "failed to cancel batch entry after approval denial"
                            );
                            kept.push(format!("{entry_ref} ({error})"));
                        }
                        Err(error) => {
                            tracing::warn!(
                                wallet = %wallet,
                                chain = %target.chain_name,
                                id = %target.id,
                                error = %error,
                                "failed to cancel batch entry after approval denial"
                            );
                            kept.push(format!("{entry_ref} ({error})"));
                        }
                    }
                }
                let detail = if kept.is_empty() {
                    format!("{reason}; its {discarded} staged transaction(s) were discarded")
                } else if discarded == 0 {
                    format!(
                        "{reason}; kept {} in pending (not discarded)",
                        kept.join(", ")
                    )
                } else {
                    format!(
                        "{reason}; discarded {discarded} staged transaction(s), but kept {} in pending",
                        kept.join(", ")
                    )
                };
                return Err(TxEngineError::ApprovalDenied(detail));
            }
            Err(e) => return Err(e),
        };
        if result.signatures.len() != prepared.len() {
            return Err(TxEngineError::Signer(
                "Broker returned an invalid batch signature count".into(),
            ));
        }

        // Verify and assemble every signature before exposing any raw child.
        let mut signed = Vec::with_capacity(prepared.len());
        for ((entry, prepared), normalized) in
            entries.iter().zip(prepared).zip(result.signatures.iter())
        {
            if normalized.crypto_suite != CryptoSuite::Secp256k1Keccak256Recoverable
                || normalized.bytes.decode().len() != 65
            {
                return Err(TxEngineError::Signer(
                    "Broker returned an invalid exact EVM batch signature".into(),
                ));
            }
            let signature = Signature::from_raw(&normalized.bytes.decode())
                .map_err(|error| TxEngineError::Signer(error.to_string()))?;
            signed.push(self.assemble_signed_raw_tx(
                &entry.staged,
                prepared.unsigned,
                signature,
            )?);
        }

        let mut transactions = Vec::with_capacity(entries.len());
        for (index, target) in targets.iter().enumerate() {
            let policy = &target.policy;
            let entry = &entries[index];
            if entry.state == OutboxState::Sent {
                transactions.push(entry.staged.clone());
                continue;
            }
            if let Some(attempt) = already_attempted[index].clone() {
                transactions.push(
                    self.reconcile_attempt(
                        entry,
                        EvmOutboxActionKind::Confirm,
                        entry.staged.clone(),
                        attempt,
                        &target.chain,
                        policy,
                    )
                    .await?,
                );
                continue;
            }
            let child = &signed[index];
            self.outbox
                .write_broadcast_raw_tx(entry, BroadcastAttemptKind::Confirm, &child.raw)?;
            let attempt = BroadcastAttempt {
                schema: "bloom.broadcast_attempted.v1".into(),
                tx_hash: format!("{:#x}", child.hash),
                raw_tx_blake3: blake3::hash(&child.raw).to_hex().to_string(),
                raw_tx_path: BroadcastAttemptKind::Confirm.raw_name().into(),
                from: entry.staged.from.clone(),
                to: entry.staged.to.clone(),
                nonce: entry.staged.nonce,
                chain_id: entry.staged.chain_id,
                created_ms: now_ms(),
                transport: if policy.private.enabled {
                    BroadcastTransport::PrivateRpc
                } else {
                    BroadcastTransport::PublicRpc
                },
                private_provider: policy
                    .private
                    .enabled
                    .then(|| policy.private.provider.clone()),
            };
            self.outbox
                .write_broadcast_attempt(entry, BroadcastAttemptKind::Confirm, &attempt)?;
            self.submit_signed_raw(&entry.staged, &target.chain, policy, child)
                .await?;
            transactions.push(self.finalize_sent(
                entry,
                entry.staged.clone(),
                child.hash,
                EvmOutboxActionKind::Confirm,
                &target.chain,
            )?);
        }

        Ok(ConfirmBatchResult {
            transactions,
            operation_id: result.operation_id,
            signer_receipt_digest: result.signer_receipt_digest,
            broker_receipt_digest: result.broker_receipt_digest,
        })
    }

    /// Confirm a staged transaction with an explicit warning-override decision.
    /// This avoids converting trusted boolean decisions into user-configurable
    /// sentinel text at internal call sites.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_with_warning_override(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain_name: &str,
        id: &str,
        chain: &ChainClient,
        policy: &Policy,
        override_warnings: bool,
    ) -> Result<StagedTx, TxEngineError> {
        self.assert_write_permit(permit)?;
        let _entry_guard = self
            .entry_lock_for(wallet, chain_name, id)
            .lock_owned()
            .await;
        let entry = self
            .outbox
            .read_in_state(wallet, chain_name, id, OutboxState::Pending)?;
        self.require_no_cancellation(&entry)?;
        let mut staged = entry.staged.clone();

        if let Some(attempt) = self
            .outbox
            .read_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm)?
        {
            return self
                .reconcile_attempt(
                    &entry,
                    EvmOutboxActionKind::Confirm,
                    entry.staged.clone(),
                    attempt,
                    chain,
                    policy,
                )
                .await;
        }

        // Expiry check: stage TTL is enforced regardless of whether the
        // sweeper has run yet. A possibly signed entry may still reconcile
        // its recorded signing operation; signing refuses to start anything
        // new after expiry (`lock_signing_dispatch`, `new_state`).
        let now = now_ms();
        if staged.expires_ms != 0
            && now >= staged.expires_ms
            && !self
                .outbox
                .possibly_signed(&entry, &self.outbox.batch_index())
        {
            return Err(TxEngineError::Outbox(OutboxError::StagedExpired {
                id: staged.id.clone(),
                expired_at: staged.expires_ms,
                now,
            }));
        }

        // Same-chain dependency gate: a tx that depends on another (e.g. a
        // route that spends an approve) must not broadcast until that
        // predecessor has mined *successfully*. A reverted predecessor still
        // consumed its nonce, so this is an explicit refuse — never a reshuffle.
        if let Some(dep_id) = staged.depends_on.clone() {
            self.ensure_dependency_satisfied(wallet, chain_name, &dep_id)?;
        }

        // Policy gate.
        let hard = policy_engine::has_hard_violation(&staged.policy_checks);
        if hard {
            self.record_policy_denial(&entry);
            debug!(
                id = %staged.id,
                wallet,
                chain = %chain_name,
                reason = "hard",
                "tx.policy_denied"
            );
            return Err(TxEngineError::PolicyDenied(policy_engine::denial(
                &staged.policy_checks,
            )));
        }
        let warn = policy_engine::has_warning(&staged.policy_checks);
        if warn && !override_warnings {
            debug!(
                id = %staged.id,
                wallet,
                chain = %chain_name,
                reason = "warn_no_override",
                "tx.policy_denied"
            );
            return Err(TxEngineError::PolicyDenied(policy_engine::denial(
                &staged.policy_checks,
            )));
        }

        // Pre-broadcast simulation first (no side effects): eth_call against
        // current state so a tx that would revert is caught here instead of
        // burning gas. The override sentinel forces it through.
        if !override_warnings {
            self.simulate_or_reject(&staged, chain).await?;
        }

        let unsigned = self.build_unsigned_evm_tx(&staged, chain)?;
        let prepared = PreparedEvmTx {
            signing_hash: Self::unsigned_signing_hash(&unsigned),
            unsigned,
        };
        let signing_hash = prepared.signing_hash;

        self.ensure_action_authorized(
            &entry,
            &staged,
            EvmOutboxActionKind::Confirm,
            &signing_hash,
            policy,
            bloom_proto::AuthorizationSurface::Cli,
        )
        .await?;

        let tx_hash = match self
            .submit_with_marker(
                &entry,
                EvmOutboxActionKind::Confirm,
                &staged,
                chain,
                policy,
                prepared,
            )
            .await
        {
            Ok(h) => h,
            Err(TxEngineError::ApprovalDenied(reason)) => {
                // A terminal refusal before signing cannot yield a
                // transaction. Release the local nonce reservation unless
                // the entry is possibly signed, then build the message from
                // what actually happened.
                match self.outbox_cancel(wallet, chain_name, id).await? {
                    Ok(()) => {
                        return Err(TxEngineError::ApprovalDenied(format!(
                            "{reason}; the staged transaction was discarded"
                        )));
                    }
                    Err(OutboxError::PossiblySigned { .. }) => {
                        return Err(TxEngineError::ApprovalDenied(format!(
                            "{reason}; kept {chain_name}:{id} in pending because a signature may already exist; write the same confirm again to reconcile"
                        )));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(e) => return Err(e),
        };
        info!(id=%staged.id, hash=%format!("{:#x}", tx_hash), "tx.broadcast");

        staged.status = TxStatus::Sent;
        staged.tx_hash = Some(format!("{:#x}", tx_hash));

        // Record the hash before leaving pending, as `finalize_sent` does. The
        // sent scanner needs `intent.tx_hash`; a crash after the move but
        // before this write would leave no pending retry and no sent row.
        self.outbox.write_artefact(
            &entry.dir,
            "intent.json",
            &serde_json::to_vec_pretty(&staged).unwrap(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "tx_hash",
            staged.tx_hash.as_ref().unwrap().as_bytes(),
        )?;
        self.outbox
            .transition(&entry, crate::outbox::OutboxState::Sent)?;
        if let Some(action_id) = staged.action_id.as_deref() {
            write_central_evm_result(
                &self.outbox,
                EvmCentralResult {
                    action_id,
                    state: OutboxState::Sent,
                    outcome: "sent",
                    tx_hash,
                    nonce: staged.nonce,
                    signing_hash: &signing_hash,
                    action_kind: EvmOutboxActionKind::Confirm.action_kind(),
                },
            )?;
        }

        Ok(staged)
    }

    /// Settle a recorded broadcast attempt instead of signing again: follow it
    /// when the chain knows it, otherwise resubmit its exact recorded bytes.
    /// For a fee repair, `staged` is the replacement and the rejected original
    /// is followed instead when the chain knows that one.
    async fn reconcile_attempt(
        &self,
        entry: &crate::outbox::OutboxEntry,
        action_kind: EvmOutboxActionKind,
        staged: StagedTx,
        attempt: BroadcastAttempt,
        chain: &ChainClient,
        policy: &Policy,
    ) -> Result<StagedTx, TxEngineError> {
        let kind = action_kind.broadcast_kind();
        let tx_hash = parse_tx_hash(&attempt.tx_hash)?;
        if chain_knows_tx(chain, tx_hash).await? {
            return self.finalize_sent(entry, staged, tx_hash, action_kind, chain);
        }
        let original = match action_kind {
            EvmOutboxActionKind::Replace => self
                .outbox
                .read_broadcast_attempt(entry, BroadcastAttemptKind::Confirm)?,
            _ => None,
        };
        if let Some(original) = &original {
            let original_hash = parse_tx_hash(&original.tx_hash)?;
            if chain_knows_tx(chain, original_hash).await? {
                let original_staged = serde_json::from_slice(
                    &std::fs::read(entry.dir.join("replacement_original.json"))
                        .map_err(OutboxError::Io)?,
                )
                .map_err(OutboxError::Json)?;
                return self.finalize_sent(
                    entry,
                    original_staged,
                    original_hash,
                    EvmOutboxActionKind::Confirm,
                    chain,
                );
            }
        }

        let from: Address = attempt
            .from
            .parse()
            .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
        let chain_nonce = chain.nonce(from).await?;
        if chain_nonce > attempt.nonce {
            self.write_reconcile_ambiguous(
                entry,
                format!(
                    "account nonce advanced to {chain_nonce}, but tx {} was not found",
                    attempt.tx_hash
                ),
            )?;
            return Err(TxEngineError::BroadcastAttemptAmbiguous {
                id: entry.staged.id.clone(),
                reason: "account nonce advanced but attempted tx hash is absent".into(),
            });
        }

        if let Some(body) = self.build_nonce_conflict_body(&entry.staged.chain, from, attempt.nonce)
        {
            self.write_reconcile_ambiguous(entry, body.to_string())?;
            return Err(TxEngineError::BroadcastAttemptAmbiguous {
                id: entry.staged.id.clone(),
                reason: "external pending tx already occupies this nonce".into(),
            });
        }
        // A fee repair's own rejected original was checked above.
        let other_attempts: Vec<_> = self
            .outbox
            .broadcast_attempts_for_nonce(SameNonceAttemptQuery {
                wallet: &entry.staged.wallet,
                chain: &entry.staged.chain,
                from: &attempt.from,
                chain_id: attempt.chain_id,
                nonce: attempt.nonce,
                excluding_id: &entry.staged.id,
                excluding_kind: kind,
            })?
            .into_iter()
            .filter(|(id, _, other, _)| {
                !(original.is_some()
                    && id == &entry.staged.id
                    && *other == BroadcastAttemptKind::Confirm)
            })
            .collect();
        if !other_attempts.is_empty() {
            self.write_reconcile_ambiguous(
                entry,
                format!("other same-nonce attempts exist: {}", other_attempts.len()),
            )?;
            return Err(TxEngineError::BroadcastAttemptAmbiguous {
                id: entry.staged.id.clone(),
                reason: "another known broadcast attempt occupies this nonce".into(),
            });
        }

        match attempt.transport {
            BroadcastTransport::PrivateRpc => {
                self.write_reconcile_ambiguous(
                    entry,
                    "private relay attempt absent from public RPC; refusing to leak to public mempool",
                )?;
                Err(TxEngineError::BroadcastAttemptAmbiguous {
                    id: entry.staged.id.clone(),
                    reason: "private relay attempt unresolved".into(),
                })
            }
            BroadcastTransport::PublicRpc => {
                if policy.private.enabled {
                    self.write_reconcile_ambiguous(
                        entry,
                        "current policy requests private routing; refusing to replay old public attempt automatically",
                    )?;
                    return Err(TxEngineError::BroadcastAttemptAmbiguous {
                        id: entry.staged.id.clone(),
                        reason: "current policy changed to private routing".into(),
                    });
                }
                let unsigned = self.build_unsigned_evm_tx(&staged, chain)?;
                let signing_hash = Self::unsigned_signing_hash(&unsigned);
                self.ensure_action_authorized(
                    entry,
                    &staged,
                    action_kind,
                    &signing_hash,
                    policy,
                    bloom_proto::AuthorizationSurface::Cli,
                )
                .await?;
                let raw = self.outbox.read_broadcast_raw_tx(entry, kind, &attempt)?;
                match chain.send_raw(Bytes::from(raw)).await {
                    Ok(returned) if returned != tx_hash => {
                        return Err(TxEngineError::BroadcastHashMismatch {
                            expected: format!("{:#x}", tx_hash),
                            returned: format!("{:#x}", returned),
                        });
                    }
                    Ok(_) => {}
                    // The node already holds these exact signed bytes.
                    Err(e) if e.to_string().to_ascii_lowercase().contains("already known") => {}
                    Err(e) => {
                        let _ = self.write_reconcile_ambiguous(
                            entry,
                            format!("public resubmit failed: {e}"),
                        );
                        return Err(TxEngineError::Chain(e));
                    }
                }
                self.finalize_sent(entry, staged, tx_hash, action_kind, chain)
            }
        }
    }

    /// Record an accepted attempt, then move its row to sent. The hash is
    /// written first, so an interrupted move leaves a pending row naming its
    /// broadcast, which the next retry reconciles instead of signing again.
    fn finalize_sent(
        &self,
        entry: &crate::outbox::OutboxEntry,
        mut staged: StagedTx,
        tx_hash: B256,
        action_kind: EvmOutboxActionKind,
        chain: &ChainClient,
    ) -> Result<StagedTx, TxEngineError> {
        staged.status = TxStatus::Sent;
        staged.tx_hash = Some(format!("{:#x}", tx_hash));
        if action_kind == EvmOutboxActionKind::Replace {
            // A fee repair moves the same row to the replacement's terms.
            self.outbox.write_artefact(
                &entry.dir,
                "plan.md",
                bloom_proto::PlanRender::render(
                    &staged,
                    &chain.spec().native_symbol,
                    chain.spec().native_decimals,
                )
                .as_bytes(),
            )?;
        }
        self.outbox.write_artefact(
            &entry.dir,
            "intent.json",
            &serde_json::to_vec_pretty(&staged).unwrap(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "tx_hash",
            staged.tx_hash.as_ref().unwrap().as_bytes(),
        )?;
        self.outbox
            .transition(entry, crate::outbox::OutboxState::Sent)?;
        // The sent row is the record from here on: a failed central
        // projection must not report an accepted broadcast as failed.
        if let Some(action_id) = staged.action_id.as_deref()
            && let Err(error) = self
                .build_unsigned_evm_tx(&staged, chain)
                .and_then(|unsigned| {
                    write_central_evm_result(
                        &self.outbox,
                        EvmCentralResult {
                            action_id,
                            state: OutboxState::Sent,
                            outcome: "sent",
                            tx_hash,
                            nonce: staged.nonce,
                            signing_hash: &Self::unsigned_signing_hash(&unsigned),
                            action_kind: action_kind.action_kind(),
                        },
                    )
                })
        {
            warn!(id = %staged.id, %action_id, %error, "tx.central_result_unwritten");
        }
        Ok(staged)
    }

    fn write_reconcile_ambiguous(
        &self,
        entry: &crate::outbox::OutboxEntry,
        reason: impl Into<String>,
    ) -> Result<(), TxEngineError> {
        let body = serde_json::json!({
            "schema": "bloom.reconcile_ambiguous.v1",
            "id": entry.staged.id,
            "wallet": entry.staged.wallet,
            "chain": entry.staged.chain,
            "nonce": entry.staged.nonce,
            "reason": reason.into(),
            "created_ms": now_ms(),
        });
        self.outbox.write_artefact(
            &entry.dir,
            "reconcile_ambiguous.json",
            &serde_json::to_vec_pretty(&body).unwrap(),
        )?;
        Ok(())
    }

    /// Refuse to broadcast a tx whose nonce is ahead of the account's next
    /// on-chain nonce with nothing filling the gap.
    ///
    /// The auto-increment nonce default ([`Outbox::highest_reserved_nonce`]) is
    /// optimistic: a pending entry reserves its slot before it broadcasts, so a
    /// staged-but-never-broadcast (or later-abandoned) entry can push a
    /// subsequent tx one nonce past a gap that never fills. The RPC accepts such
    /// a tx into its *queued* set and returns a hash — it looks broadcast — but
    /// it can never mine, silently stranding it. This is the broadcast-time
    /// backstop for that hazard.
    ///
    /// The `pending` nonce tag already reflects every tx the node has accepted,
    /// including our own in-flight ones, so a *strictly greater* staged nonce is
    /// a genuine gap. Bundles stay safe: a dependent's `depends_on` gate holds it
    /// until its predecessor mines, by which point the chain nonce has advanced
    /// to meet it. Callers that intend to queue ahead override the default with
    /// an explicit intent `nonce`.
    async fn assert_nonce_not_ahead_of_chain(
        &self,
        chain: &ChainClient,
        from: Address,
        nonce: u64,
    ) -> Result<(), TxEngineError> {
        // Only refuse on *positive* evidence of a gap. A failed nonce read (RPC
        // down, transient error) is not evidence the tx is ahead of the chain —
        // fail open and let the actual broadcast surface any real RPC error,
        // rather than blocking a broadcast on a flaky preflight.
        let chain_next = match chain.nonce(from).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    from = %bloom_proto::checksum_address(&from),
                    nonce,
                    "nonce_gap_guard: could not read chain nonce; proceeding with broadcast"
                );
                return Ok(());
            }
        };
        if nonce > chain_next {
            return Err(TxEngineError::NonceGap {
                from: bloom_proto::checksum_address(&from),
                staged: nonce,
                chain_next,
                blocking: String::new(),
            });
        }
        Ok(())
    }

    /// A replacement or cancel reuses the original's nonce, so it can only
    /// land while that nonce is still the account's next one. Once the chain
    /// has moved past it the original either mined (reconcile its receipt) or
    /// the nonce was spent by something else (restage); broadcasting a
    /// same-nonce tx would be guaranteed to fail. Like the gap guard, a failed
    /// nonce read is not evidence and fails open.
    ///
    /// This reads the *latest* nonce, not the pending one. The transaction
    /// being replaced is itself sitting in the mempool holding this nonce, so
    /// the pending count already counts it: asking there would report every
    /// replaceable transaction as consumed by itself and refuse the one
    /// operation — repricing a stuck transaction, or cancelling it — that the
    /// guard exists to allow. Only a mined nonce is spent.
    async fn assert_nonce_still_replaceable(
        &self,
        chain: &ChainClient,
        from: Address,
        nonce: u64,
    ) -> Result<(), TxEngineError> {
        let chain_next = match chain.nonce_latest(from).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    from = %bloom_proto::checksum_address(&from),
                    nonce,
                    "nonce_consumed_guard: could not read chain nonce; proceeding"
                );
                return Ok(());
            }
        };
        if nonce < chain_next {
            return Err(TxEngineError::NonceConsumed {
                from: bloom_proto::checksum_address(&from),
                staged: nonce,
                chain_next,
            });
        }
        Ok(())
    }

    /// Move a policy-denied entry to `failed/` and write `denied.txt` naming
    /// the refusing rules, beside expiry's `expired.txt` and a user cancel's
    /// `cancel.txt`, so a reader can tell why it failed. The denial stands
    /// even if recording it fails.
    fn record_policy_denial(&self, entry: &crate::outbox::OutboxEntry) {
        let reasons: String = entry
            .staged
            .policy_checks
            .iter()
            .filter(|check| check.outcome == bloom_proto::PolicyOutcome::Deny)
            .map(|check| format!("denied by policy: {}: {}\n", check.rule, check.message))
            .collect();
        if let Err(e) = self
            .outbox
            .transition_with_status(entry, TxStatus::Failed)
            .and_then(|dir| {
                self.outbox
                    .write_artefact(&dir, DENIED_MARKER, reasons.as_bytes())
            })
        {
            warn!(id = %entry.staged.id, error = %e, "tx.policy_denied_record_failed");
        }
    }

    /// Persist a machine-readable advisory beside a pending entry when its
    /// broadcast was refused by [`Self::assert_nonce_not_ahead_of_chain`], so an
    /// agent can see the exact gap and how to resolve it without re-deriving it.
    /// The pending transactions of the same sender holding nonces in
    /// `[chain_next, staged)`, lowest first.
    ///
    /// Staging reserves a nonce before anything is approved, so a transaction
    /// that is later refused — by wallet policy, or simply never confirmed —
    /// goes on holding one. Everything staged after it is then correctly
    /// refused for a gap it did not create, and without this the owner is
    /// told to "broadcast nonce N first" with nothing saying which row that
    /// is. Discarding a never-signed row releases its nonce and needs no
    /// approval, so naming the holder is the whole fix.
    fn nonce_holders(
        &self,
        wallet: &str,
        chain: &str,
        from: &Address,
        chain_next: u64,
        staged: u64,
    ) -> Vec<NonceHolder> {
        let sender = bloom_proto::checksum_address(from);
        // An unmined sent entry holds its nonce too; if it was dropped, it is
        // the one to replace or cancel.
        let entries = [OutboxState::Pending, OutboxState::Sent]
            .into_iter()
            .flat_map(|state| {
                self.outbox
                    .list(wallet, chain, state)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(move |id| self.outbox.read_in_state(wallet, chain, &id, state).ok())
            })
            .filter(|entry| !entry.dir.join(crate::outbox::RECEIPT_FILE).exists());
        let mut holders: Vec<NonceHolder> = entries
            .filter(|entry| {
                entry.staged.from.eq_ignore_ascii_case(&sender)
                    && entry.staged.nonce >= chain_next
                    && entry.staged.nonce < staged
            })
            .map(|entry| NonceHolder {
                nonce: entry.staged.nonce,
                id: entry.staged.id.clone(),
                sent: entry.state == OutboxState::Sent,
            })
            .collect();
        holders.sort();
        holders
    }

    fn write_nonce_gap_advisory(
        &self,
        entry: &crate::outbox::OutboxEntry,
        staged: u64,
        chain_next: u64,
        holders: &[NonceHolder],
    ) -> Result<(), TxEngineError> {
        let (wallet, chain) = (&entry.staged.wallet, &entry.staged.chain);
        let sent: Vec<&str> = holders
            .iter()
            .filter(|holder| holder.sent)
            .map(|holder| holder.id.as_str())
            .collect();
        let advice = if holders.is_empty() {
            format!(
                "no pending transaction holds nonce {chain_next}; restage with an explicit `nonce` to fill the gap deliberately"
            )
        } else if sent.is_empty() {
            "confirm the transactions listed in `blocked_by`, or discard them by writing `cancel` to their `confirm` file, which releases their nonces without an approval".to_owned()
        } else {
            format!(
                "{} already broadcast and not mined: wait for it to mine, or cancel it with `bloom wallet cancel {wallet} {chain} <id> --account <n>`, where `n` is the account that staged it, which needs an owner approval; confirm or discard any other `blocked_by` entry through its `confirm` file",
                sent.join(", ")
            )
        };
        let body = serde_json::json!({
            "schema": "bloom.nonce_gap.v1",
            "id": entry.staged.id,
            "wallet": entry.staged.wallet,
            "chain": entry.staged.chain,
            "from": entry.staged.from,
            "staged_nonce": staged,
            "chain_next_nonce": chain_next,
            "blocked_by": holders
                .iter()
                .map(|holder| serde_json::json!({"nonce": holder.nonce, "id": holder.id}))
                .collect::<Vec<_>>(),
            "advice": advice,
            "created_ms": now_ms(),
        });
        self.outbox.write_artefact(
            &entry.dir,
            "nonce_gap.json",
            &serde_json::to_vec_pretty(&body).unwrap(),
        )?;
        Ok(())
    }

    fn build_unsigned_evm_tx(
        &self,
        staged: &StagedTx,
        chain: &ChainClient,
    ) -> Result<UnsignedEvmTx, TxEngineError> {
        if staged.chain_id != chain.spec().chain_id {
            return Err(TxEngineError::ApprovalState(
                "staged chain ID differs from the current chain profile".into(),
            ));
        }
        unsigned_evm_tx(staged)
    }

    fn unsigned_signing_hash(unsigned: &UnsignedEvmTx) -> B256 {
        match unsigned {
            UnsignedEvmTx::Legacy(tx) => tx.signature_hash(),
            UnsignedEvmTx::Eip1559(tx) => tx.signature_hash(),
        }
    }

    fn unsigned_signing_preimage(unsigned: &UnsignedEvmTx) -> Vec<u8> {
        let mut encoded = Vec::new();
        match unsigned {
            UnsignedEvmTx::Legacy(tx) => tx.encode_for_signing(&mut encoded),
            UnsignedEvmTx::Eip1559(tx) => tx.encode_for_signing(&mut encoded),
        }
        encoded
    }

    fn assemble_signed_raw_tx(
        &self,
        staged: &StagedTx,
        unsigned: UnsignedEvmTx,
        signature: Signature,
    ) -> Result<SignedRawTx, TxEngineError> {
        let expected_from: Address = staged
            .from
            .parse()
            .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
        let tx_envelope: TxEnvelope = match unsigned {
            UnsignedEvmTx::Legacy(tx) => {
                let signed = tx.into_signed(signature);
                let recovered = signed
                    .recover_signer()
                    .map_err(|e| TxEngineError::Signer(format!("recover signer: {e}")))?;
                if recovered != expected_from {
                    return Err(TxEngineError::Signer(format!(
                        "host signature recovered {recovered:#x}, expected {expected_from:#x}"
                    )));
                }
                signed.into()
            }
            UnsignedEvmTx::Eip1559(tx) => {
                let signed = tx.into_signed(signature);
                let recovered = signed
                    .recover_signer()
                    .map_err(|e| TxEngineError::Signer(format!("recover signer: {e}")))?;
                if recovered != expected_from {
                    return Err(TxEngineError::Signer(format!(
                        "host signature recovered {recovered:#x}, expected {expected_from:#x}"
                    )));
                }
                signed.into()
            }
        };
        let mut buf = Vec::new();
        tx_envelope.encode_2718(&mut buf);
        let raw = Bytes::from(buf);
        let hash = alloy::primitives::keccak256(&raw);
        Ok(SignedRawTx { raw, hash })
    }

    async fn submit_signed_raw(
        &self,
        staged: &StagedTx,
        chain: &ChainClient,
        policy: &Policy,
        signed: &SignedRawTx,
    ) -> Result<SubmitResult, TxEngineError> {
        if policy.private.enabled {
            if !matches!(
                staged.chain_id,
                bloom_mempool::MAINNET_CHAIN_ID | bloom_mempool::SEPOLIA_CHAIN_ID
            ) {
                return Err(TxEngineError::PrivateNotSupportedOnChain(
                    chain.spec().name.clone(),
                ));
            }
            let returned = self
                .submit_via_private(staged.chain_id, &policy.private.provider, &signed.raw)
                .await?;
            Ok(SubmitResult {
                transport: BroadcastTransport::PrivateRpc,
                returned_hash: Some(returned),
            })
        } else {
            let returned = match chain.send_raw(signed.raw.clone()).await {
                Ok(returned) => returned,
                // The node may have taken the transaction and lost only its
                // answer. When the chain knows these exact bytes' hash, the
                // send happened: report it as sent, not as an unknown error
                // the caller has to investigate.
                Err(error) => match chain_knows_tx(chain, signed.hash).await {
                    Ok(true) => signed.hash,
                    _ => return Err(error.into()),
                },
            };
            if returned != signed.hash {
                return Err(TxEngineError::BroadcastHashMismatch {
                    expected: format!("{:#x}", signed.hash),
                    returned: format!("{:#x}", returned),
                });
            }
            Ok(SubmitResult {
                transport: BroadcastTransport::PublicRpc,
                returned_hash: Some(returned),
            })
        }
    }

    async fn submit_with_marker(
        &self,
        entry: &crate::outbox::OutboxEntry,
        action_kind: EvmOutboxActionKind,
        staged: &StagedTx,
        chain: &ChainClient,
        policy: &Policy,
        prepared: PreparedEvmTx,
    ) -> Result<B256, TxEngineError> {
        let kind = action_kind.broadcast_kind();

        if policy.private.enabled
            && !matches!(
                staged.chain_id,
                bloom_mempool::MAINNET_CHAIN_ID | bloom_mempool::SEPOLIA_CHAIN_ID
            )
        {
            return Err(TxEngineError::PrivateNotSupportedOnChain(
                chain.spec().name.clone(),
            ));
        }
        // Refuse to broadcast into a nonce gap (would be queued and never mine).
        // Do this before signing/marker writes so a refused attempt leaves no
        // half-broadcast state — just an advisory beside the pending entry.
        let from: Address = staged
            .from
            .parse()
            .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
        if let Err(e) = self
            .assert_nonce_not_ahead_of_chain(chain, from, staged.nonce)
            .await
        {
            if let TxEngineError::NonceGap {
                staged: s,
                chain_next,
                ..
            } = &e
            {
                let holders =
                    self.nonce_holders(&staged.wallet, &staged.chain, &from, *chain_next, *s);
                let _ = self.write_nonce_gap_advisory(entry, *s, *chain_next, &holders);
                return Err(TxEngineError::NonceGap {
                    from: bloom_proto::checksum_address(&from),
                    staged: *s,
                    chain_next: *chain_next,
                    blocking: render_nonce_holders(&holders),
                });
            }
            return Err(e);
        }
        let signing_preimage = Self::unsigned_signing_preimage(&prepared.unsigned);
        let signature = self
            .triad_sign_evm_payload(
                entry,
                staged,
                action_kind,
                &signing_preimage,
                prepared.signing_hash,
            )
            .await?;
        let signed = self.assemble_signed_raw_tx(staged, prepared.unsigned, signature)?;
        self.outbox
            .write_broadcast_raw_tx(entry, kind, &signed.raw)?;
        let attempt = BroadcastAttempt {
            schema: "bloom.broadcast_attempted.v1".into(),
            tx_hash: format!("{:#x}", signed.hash),
            raw_tx_blake3: blake3::hash(&signed.raw).to_hex().to_string(),
            raw_tx_path: kind.raw_name().into(),
            from: staged.from.clone(),
            to: staged.to.clone(),
            nonce: staged.nonce,
            chain_id: staged.chain_id,
            created_ms: now_ms(),
            transport: if policy.private.enabled {
                BroadcastTransport::PrivateRpc
            } else {
                BroadcastTransport::PublicRpc
            },
            private_provider: policy
                .private
                .enabled
                .then(|| policy.private.provider.clone()),
        };
        self.outbox.write_broadcast_attempt(entry, kind, &attempt)?;
        let submitted = self
            .submit_signed_raw(staged, chain, policy, &signed)
            .await?;
        if matches!(submitted.transport, BroadcastTransport::PublicRpc)
            && submitted.returned_hash != Some(signed.hash)
        {
            return Err(TxEngineError::BroadcastHashMismatch {
                expected: format!("{:#x}", signed.hash),
                returned: submitted
                    .returned_hash
                    .map(|h| format!("{:#x}", h))
                    .unwrap_or_else(|| "<none>".into()),
            });
        }
        Ok(signed.hash)
    }

    async fn triad_sign_evm_payload(
        &self,
        entry: &crate::outbox::OutboxEntry,
        staged: &StagedTx,
        action_kind: EvmOutboxActionKind,
        signing_preimage: &[u8],
        signing_hash: B256,
    ) -> Result<Signature, TxEngineError> {
        let service = self.triad_signing.as_ref().ok_or_else(|| {
            TxEngineError::ApprovalServiceUnavailable(
                "payload-bearing Machine-to-Broker signing is not configured".into(),
            )
        })?;
        let operation_class = triad_operation_class(action_kind);
        let provenance = service
            .provenance_catalog
            .records
            .iter()
            .find(|record| provenance_action_class(&record.subject) == Some(operation_class))
            .ok_or_else(|| {
                TxEngineError::ApprovalDenied(format!(
                    "installer provenance does not authorize {operation_class}"
                ))
            })?;
        let action_id = outbox_action_id(staged, action_kind);
        let payload_digest = Digest32::from_bytes(sha2::Sha256::digest(signing_preimage).into());
        let claimed_hash = Digest32::from_bytes(signing_hash.0);
        let provenance_digest = provenance
            .digest()
            .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?;
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        // Every step below rewrites the whole state from what it read at the
        // start. Serialize the entry's signing so a stale copy never erases a
        // dispatch marker that a concurrent call wrote meanwhile.
        let signing_lock = self
            .signing_locks
            .lock()
            .entry(state_path.clone())
            .or_default()
            .clone();
        let _signing = signing_lock.lock().await;
        let new_state = || -> Result<TriadEvmSigningState, TxEngineError> {
            let now = now_ms() as u64;
            let expires = now.saturating_add(TRIAD_EXACT_APPROVAL_TTL_MS);
            let expires = if staged.expires_ms == 0 {
                expires
            } else {
                expires.min(staged.expires_ms.min(u128::from(u64::MAX)) as u64)
            };
            if expires <= now {
                return Err(TxEngineError::ApprovalDenied(
                    "staged transaction expired before approval prepare".into(),
                ));
            }
            Ok(TriadEvmSigningState {
                schema: "bloom.machine-evm-signing.1".into(),
                action_id: action_id.clone(),
                payload_digest: payload_digest.clone(),
                claimed_hash: claimed_hash.clone(),
                provenance_digest: provenance_digest.clone(),
                approval_operation_id: random_operation_id(),
                signing_operation_id: random_operation_id(),
                request_nonce: random_request_nonce(),
                issued_at_ms: DecimalU64::new(now),
                expires_at_ms: DecimalU64::new(expires),
                canonical_plan_facts_digest: Digest32::from_bytes(
                    sha2::Sha256::digest(serde_jcs::to_vec(staged).map_err(|error| {
                        TxEngineError::ApprovalConstruction(format!(
                            "canonicalize staged transaction plan: {error}"
                        ))
                    })?)
                    .into(),
                ),
                approval_id: None,
                ceremony_url: None,
                ceremony_expires_at_ms: None,
                review_manifest_digest: None,
                sign_dispatched: false,
                expected_operation_digest: None,
            })
        };
        let mut state = match read_triad_signing_state(&state_path)? {
            Some(state) => {
                if state.schema != "bloom.machine-evm-signing.1"
                    || state.action_id != action_id
                    || state.payload_digest != payload_digest
                    || state.claimed_hash != claimed_hash
                    || state.provenance_digest != provenance_digest
                {
                    if !state.sign_dispatched {
                        // The durable dispatch marker is written before any
                        // signing request is sent, so its absence proves no
                        // signature exists for the persisted projection. An
                        // expired, cancelled, or superseded ceremony — or a
                        // restaged plan with fresh bytes — may therefore be
                        // replaced by a fresh lineage instead of wedging the
                        // outbox entry.
                        new_state()?
                    } else if state.action_id != action_id
                        && state.ceremony_url.is_none()
                        && state.ceremony_expires_at_ms.is_none()
                    {
                        // Confirm, replace, and cancel are distinct exact
                        // operations over one outbox entry. A completed prior
                        // operation must not authorize the next one, but its
                        // terminal owner projection may be superseded by the
                        // next ceremony once its signature is recorded as a
                        // broadcast attempt or Broker proves none exists.
                        // Otherwise superseding would forget the only handle
                        // on an uncollected signature.
                        let recorded = self
                            .outbox
                            .read_broadcast_attempt(
                                entry,
                                signing_action_broadcast_kind(&state.action_id),
                            )?
                            .is_some();
                        let unsigned = !recorded
                            && match service
                                .broker
                                .operation_status(state.signing_operation_id.clone())
                                .await
                            {
                                Ok(status) => {
                                    status.operation_id == state.signing_operation_id
                                        && classify_operation_state(status.state)
                                            == OperationOutcomeClass::DefinitelyNoSignature
                                }
                                Err(error) => error.code == ProtocolErrorCode::ApprovalNotFound,
                            };
                        if !recorded && !unsigned {
                            return Err(TxEngineError::ApprovalState(format!(
                                "signing operation {} for action {} was dispatched but its signature is not recorded; {} to reconcile it before starting another",
                                state.signing_operation_id,
                                state.action_id,
                                retry_instruction(&state.action_id)
                            )));
                        }
                        new_state()?
                    } else {
                        return Err(TxEngineError::ApprovalState(
                            "durable Broker signing projection conflicts with exact transaction bytes; a signature may already exist — reconcile the recorded signing operation or discard the entry"
                                .into(),
                        ));
                    }
                } else {
                    state
                }
            }
            None => new_state()?,
        };
        write_triad_signing_state(&state_path, &state)?;

        // A lost prepare response may omit the approval ID. Retry its terms
        // until expiry, then begin a fresh lineage before any dispatch.
        if !state.sign_dispatched
            && state.approval_id.is_none()
            && now_ms() as u64 >= state.expires_at_ms.get()
        {
            state = new_state()?;
            write_triad_signing_state(&state_path, &state)?;
        }

        if state.sign_dispatched {
            match service
                .broker
                .operation_status(state.signing_operation_id.clone())
                .await
            {
                Ok(status) => {
                    let expected_digest =
                        state.expected_operation_digest.as_ref().ok_or_else(|| {
                            TxEngineError::ApprovalState(
                                "dispatched Broker signing projection omitted its operation digest"
                                    .into(),
                            )
                        })?;
                    if status.operation_id != state.signing_operation_id
                        || &status.operation_digest != expected_digest
                    {
                        return Err(TxEngineError::ApprovalState(
                            "Broker operation status conflicts with persisted signing identity"
                                .into(),
                        ));
                    }
                    match classify_operation_state(status.state) {
                        OperationOutcomeClass::Succeeded => {
                            let result = status.result.ok_or_else(|| {
                                TxEngineError::ApprovalState(
                                    "succeeded Broker operation omitted its signing result".into(),
                                )
                            })?;
                            return complete_triad_signing_result(&state_path, &mut state, result);
                        }
                        OperationOutcomeClass::InFlight => {
                            return Err(TxEngineError::ApprovalServiceUnavailable(format!(
                                "Broker signing operation is still {:?}; reconcile the same operation ID",
                                status.state
                            )));
                        }
                        OperationOutcomeClass::DefinitelyNoSignature => {
                            // A terminal operation that never reached Succeeded
                            // produced no signature, so nothing was signed and
                            // nothing can be double-signed. Atomically replace
                            // the dead lineage and prepare a fresh ceremony in
                            // this same call instead of stranding the entry.
                            state = replace_single_signing_lineage(&state_path, state, &new_state)?;
                        }
                        OperationOutcomeClass::SignatureMayExist => {
                            state.ceremony_url = None;
                            state.ceremony_expires_at_ms = None;
                            write_triad_signing_state(&state_path, &state)?;
                            return Err(TxEngineError::ApprovalState(format!(
                                "Broker signing operation is quarantined; a signature may exist — reconcile operation {} before confirming again",
                                state.signing_operation_id
                            )));
                        }
                    }
                }
                Err(error) if error.code == ProtocolErrorCode::ApprovalNotFound => {
                    // The durable marker is intentionally written before dispatch. Broker
                    // proving that the operation does not exist closes that crash window and
                    // permits the exact same operation ID to be sent for the first time.
                    state.sign_dispatched = false;
                    state.expected_operation_digest = None;
                    write_triad_signing_state(&state_path, &state)?;
                }
                Err(error) => {
                    return Err(unresolved_signing_error(&state.signing_operation_id, error));
                }
            }
        }

        if let Some(approval_id) = state.approval_id.clone() {
            let status = service
                .broker
                .approval_status(approval_id.clone())
                .await
                .map_err(protocol_signing_error)?;
            if status.approval_id != approval_id {
                return Err(TxEngineError::ApprovalState(
                    "Broker approval status changed approval identity".into(),
                ));
            }
            match status.state {
                ApprovalLifecycleState::Active => {
                    if (now_ms() as u64) >= state.expires_at_ms.get() {
                        // The Broker can report an approval ACTIVE after its
                        // own expiry has passed while signing-time reservation
                        // correctly refuses it (observed live as a permanent
                        // CLAIM_INVALID loop). The lineage's expiry is local
                        // and authoritative for dispatch: never send expired
                        // approval authority, and replace the dead lineage
                        // instead of wedging the entry.
                        state = new_state()?;
                        write_triad_signing_state(&state_path, &state)?;
                    } else {
                        state.ceremony_url = None;
                        state.ceremony_expires_at_ms = None;
                        write_triad_signing_state(&state_path, &state)?;
                    }
                }
                ApprovalLifecycleState::Prepared | ApprovalLifecycleState::AwaitingCeremony => {
                    state.ceremony_url = status.ceremony_url;
                    state.ceremony_expires_at_ms = status.ceremony_expires_at_ms;
                    write_triad_signing_state(&state_path, &state)?;
                    return Err(TxEngineError::ApprovalRequired(approval_requirement(
                        &state,
                        "Broker ceremony is not complete",
                    )?));
                }
                ApprovalLifecycleState::Expired => {
                    // The immutable payload is still valid, but this owner ceremony
                    // timed out. Start a fresh approval and signing lineage instead
                    // of permanently stranding the outbox row.
                    state = new_state()?;
                    write_triad_signing_state(&state_path, &state)?;
                }
                ApprovalLifecycleState::Cancelled => {
                    if action_kind == EvmOutboxActionKind::Confirm {
                        return Err(TxEngineError::ApprovalDenied(
                            "the owner declined this request, or Bloom cancelled its approval"
                                .into(),
                        ));
                    }
                    // A declined cancel or fee replacement leaves the sent
                    // transaction live. Nothing was dispatched, so drop the
                    // dead lineage: a later explicit write asks the owner again.
                    std::fs::remove_file(&state_path).map_err(OutboxError::from)?;
                    return Err(TxEngineError::ApprovalDenied(
                        "the owner declined this request, or Bloom cancelled its approval; the original transaction is unchanged and may still land"
                            .into(),
                    ));
                }
                ApprovalLifecycleState::Orphaned
                | ApprovalLifecycleState::Exhausted
                | ApprovalLifecycleState::Revoked
                | ApprovalLifecycleState::Failed => {
                    // Orphaned, exhausted, revoked, and failed approvals can
                    // never activate a ceremony, so like an expired one they
                    // cannot yield a signature (any completed signature was
                    // already reconciled above). Start a fresh lineage rather
                    // than denying every later confirm.
                    state = new_state()?;
                    write_triad_signing_state(&state_path, &state)?;
                }
            }
        }

        let wallet = service
            .broker
            .wallet(
                Token::new(staged.wallet.clone())
                    .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?,
            )
            .await
            .map_err(protocol_signing_error)?;
        let key = evm_signing_key(&service.broker, &wallet, &staged.from).await?;
        // At most two passes: a definite refusal replaces the lineage with one
        // that has no approval, and that pass prepares its ceremony.
        let mut refused = None;
        let outcome = loop {
            let request = exact_evm_sign_request(
                staged,
                signing_preimage,
                signing_hash,
                provenance,
                &state,
                key.selector.clone(),
            )?;
            if state.approval_id.is_some() {
                let expected_operation_digest = expected_evm_sign_operation_digest(
                    &wallet,
                    key.key_ref.clone(),
                    &state,
                    state.payload_digest.clone(),
                    state.claimed_hash.clone(),
                )?;
                // Exact signing only ever dispatches with an activated approval,
                // and the durable dispatch marker is written first: a lost
                // response reconciles through operation status instead of signing
                // twice, and an absent marker proves no signature exists.
                let _lifecycle = self
                    .lock_signing_dispatch(&entry.staged.wallet, &[&entry.staged])
                    .await?;
                state.sign_dispatched = true;
                state.expected_operation_digest = Some(expected_operation_digest);
                write_triad_signing_state(&state_path, &state)?;
            }
            match service.broker.sign_exact_payload(request).await {
                Ok(outcome) => break outcome,
                // Replace a permanently refused lineage only when nothing durable
                // remains, and hand back its fresh ceremony so every caller keeps
                // the row. Retryable and ambiguous failures retain the lineage.
                Err(error)
                    if state.approval_id.is_some()
                        && signing_refusal_releases_reservation(error.code) =>
                {
                    // Approval and operation IDs are immutable: clearing only
                    // the dispatch marker would reuse the same dead request.
                    // Replace the entire lineage atomically (or clear every
                    // stale approval/dispatch field if the entry expired).
                    state = replace_single_signing_lineage(&state_path, state, &new_state)?;
                    refused = Some(refusal_reason(&error));
                }
                Err(error) if state.sign_dispatched => {
                    return Err(unresolved_signing_error(&state.signing_operation_id, error));
                }
                Err(error) => return Err(protocol_signing_error(error)),
            }
        };
        match outcome {
            ExactPayloadSignOutcome::ApprovalRequired(prepared) => {
                if state
                    .approval_id
                    .as_ref()
                    .is_some_and(|id| id != &prepared.approval_id)
                {
                    return Err(TxEngineError::ApprovalState(
                        "Broker changed the prepared approval identity".into(),
                    ));
                }
                state.approval_id = Some(prepared.approval_id);
                state.ceremony_url = Some(prepared.ceremony_url);
                state.ceremony_expires_at_ms = Some(prepared.ceremony_expires_at_ms);
                state.review_manifest_digest = Some(prepared.review_manifest_digest);
                state.sign_dispatched = false;
                state.expected_operation_digest = None;
                write_triad_signing_state(&state_path, &state)?;
                Err(TxEngineError::ApprovalRequired(approval_requirement(
                    &state,
                    refused
                        .as_deref()
                        .unwrap_or("exact Broker approval ceremony required"),
                )?))
            }
            ExactPayloadSignOutcome::Signed(result) => {
                complete_triad_signing_result(&state_path, &mut state, result)
            }
        }
    }

    async fn triad_sign_evm_batch(
        &self,
        wallet: &str,
        ordered_refs: &[TriadBatchRef],
        staged_plans: &[StagedTx],
        preimages: &[Vec<u8>],
        hashes: &[B256],
    ) -> Result<SigningResult, TxEngineError> {
        let service = self.triad_signing.as_ref().ok_or_else(|| {
            TxEngineError::ApprovalServiceUnavailable(
                "payload-bearing Machine-to-Broker batch signing is not configured".into(),
            )
        })?;
        let provenance = service
            .provenance_catalog
            .records
            .iter()
            .find(|record| provenance_action_class(&record.subject) == Some("transaction.confirm"))
            .ok_or_else(|| {
                TxEngineError::ApprovalDenied(
                    "installer provenance does not authorize transaction.confirm".into(),
                )
            })?;
        let provenance_digest = provenance
            .digest()
            .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?;
        let ordered_payload_digests = preimages
            .iter()
            .map(|payload| Digest32::from_bytes(sha2::Sha256::digest(payload).into()))
            .collect::<Vec<_>>();
        let ordered_hashes = hashes
            .iter()
            .map(|hash| Digest32::from_bytes(hash.0))
            .collect::<Vec<_>>();
        let state_path = batch_signing_state_path(self.outbox.root(), wallet, ordered_refs)?;
        let canonical_staged_plans = staged_plans
            .iter()
            .cloned()
            .map(|mut staged| {
                // State transitions and the resulting chain hash are mutable
                // recovery facts; every review/signing input remains frozen.
                staged.status = TxStatus::Pending;
                staged.tx_hash = None;
                staged
            })
            .collect::<Vec<_>>();
        let canonical_plan_facts_digest = Digest32::from_bytes(
            sha2::Sha256::digest(
                serde_jcs::to_vec(&serde_json::json!({
                    "wallet": wallet,
                    "ordered_refs": ordered_refs,
                    "staged_plans": canonical_staged_plans,
                    "ordered_payload_digests": ordered_payload_digests,
                    "ordered_hashes": ordered_hashes,
                }))
                .map_err(|error| {
                    TxEngineError::ApprovalConstruction(format!(
                        "canonicalize staged transaction batch: {error}"
                    ))
                })?,
            )
            .into(),
        );
        let new_state = || -> Result<TriadEvmBatchSigningState, TxEngineError> {
            let now = now_ms() as u64;
            let mut expires = now.saturating_add(TRIAD_EXACT_APPROVAL_TTL_MS);
            for staged in staged_plans {
                if staged.expires_ms != 0 {
                    expires = expires.min(staged.expires_ms.min(u128::from(u64::MAX)) as u64);
                }
            }
            if expires <= now {
                return Err(TxEngineError::ApprovalDenied(
                    "staged transaction batch expired before approval prepare".into(),
                ));
            }
            Ok(TriadEvmBatchSigningState {
                schema: "bloom.machine-evm-batch-signing.1".into(),
                wallet: wallet.into(),
                ordered_refs: ordered_refs.to_vec(),
                ordered_payload_digests: ordered_payload_digests.clone(),
                ordered_hashes: ordered_hashes.clone(),
                provenance_digest: provenance_digest.clone(),
                approval_operation_id: random_operation_id(),
                signing_operation_id: random_operation_id(),
                request_nonce: random_request_nonce(),
                issued_at_ms: DecimalU64::new(now),
                expires_at_ms: DecimalU64::new(expires),
                canonical_plan_facts_digest: canonical_plan_facts_digest.clone(),
                approval_id: None,
                ceremony_url: None,
                ceremony_expires_at_ms: None,
                review_manifest_digest: None,
                sign_dispatched: false,
                expected_operation_digest: None,
            })
        };
        let mut state = match read_triad_batch_signing_state(&state_path)? {
            Some(state) => {
                if state.schema != "bloom.machine-evm-batch-signing.1"
                    || state.wallet != wallet
                    || state.ordered_refs != ordered_refs
                    || state.ordered_payload_digests != ordered_payload_digests
                    || state.ordered_hashes != ordered_hashes
                    || state.provenance_digest != provenance_digest
                    || state.canonical_plan_facts_digest != canonical_plan_facts_digest
                {
                    if !state.sign_dispatched {
                        // No dispatch marker means no signing request was ever
                        // sent for the persisted projection, so no signature
                        // exists and a fresh lineage may supersede it.
                        new_state()?
                    } else {
                        return Err(TxEngineError::ApprovalState(
                            "durable Broker batch projection conflicts with exact ordered transaction bytes; signatures may already exist — reconcile the recorded signing operation or discard the batch"
                                .into(),
                        ));
                    }
                } else {
                    state
                }
            }
            None => new_state()?,
        };
        write_triad_batch_signing_state(&state_path, &state)?;

        if state.sign_dispatched {
            match service
                .broker
                .operation_status(state.signing_operation_id.clone())
                .await
            {
                Ok(status) => {
                    let expected = state.expected_operation_digest.as_ref().ok_or_else(|| {
                        TxEngineError::ApprovalState(
                            "dispatched batch projection omitted its operation digest".into(),
                        )
                    })?;
                    if status.operation_id != state.signing_operation_id
                        || &status.operation_digest != expected
                    {
                        return Err(TxEngineError::ApprovalState(
                            "Broker operation status conflicts with persisted batch identity"
                                .into(),
                        ));
                    }
                    match classify_operation_state(status.state) {
                        OperationOutcomeClass::Succeeded => {
                            let result = status.result.ok_or_else(|| {
                                TxEngineError::ApprovalState(
                                    "succeeded Broker batch omitted its signing result".into(),
                                )
                            })?;
                            validate_evm_batch_signing_result(&state, &result)?;
                            return Ok(result);
                        }
                        OperationOutcomeClass::InFlight => {
                            return Err(TxEngineError::ApprovalServiceUnavailable(format!(
                                "Broker batch operation is still {:?}; reconcile the same operation ID",
                                status.state
                            )));
                        }
                        OperationOutcomeClass::DefinitelyNoSignature => {
                            // No signature was produced, so a fresh lineage
                            // cannot double-sign; atomically replace and
                            // prepare a new ceremony now.
                            state = replace_batch_signing_lineage(&state_path, state, &new_state)?;
                        }
                        OperationOutcomeClass::SignatureMayExist => {
                            // A signature may exist. Keep its identity for
                            // reconciliation, but stop offering the dead URL.
                            state.ceremony_url = None;
                            state.ceremony_expires_at_ms = None;
                            write_triad_batch_signing_state(&state_path, &state)?;
                            return Err(TxEngineError::ApprovalState(format!(
                                "Broker batch operation is quarantined (terminal: Quarantined); a signature may exist — reconcile operation {} before confirming again",
                                state.signing_operation_id
                            )));
                        }
                    }
                }
                Err(error) if error.code == ProtocolErrorCode::ApprovalNotFound => {
                    state.sign_dispatched = false;
                    state.expected_operation_digest = None;
                    write_triad_batch_signing_state(&state_path, &state)?;
                }
                Err(error) => {
                    return Err(unresolved_signing_error(&state.signing_operation_id, error));
                }
            }
        }

        if let Some(approval_id) = state.approval_id.clone() {
            let status = service
                .broker
                .approval_status(approval_id.clone())
                .await
                .map_err(protocol_signing_error)?;
            if status.approval_id != approval_id {
                return Err(TxEngineError::ApprovalState(
                    "Broker approval status changed batch approval identity".into(),
                ));
            }
            match status.state {
                ApprovalLifecycleState::Active => {
                    if (now_ms() as u64) >= state.expires_at_ms.get() {
                        // Same rule as single payloads: the Broker may report
                        // an expired approval ACTIVE; the lineage's own expiry
                        // forbids dispatching it.
                        state = new_state()?;
                        write_triad_batch_signing_state(&state_path, &state)?;
                    } else {
                        state.ceremony_url = None;
                        state.ceremony_expires_at_ms = None;
                        write_triad_batch_signing_state(&state_path, &state)?;
                    }
                }
                ApprovalLifecycleState::Prepared | ApprovalLifecycleState::AwaitingCeremony => {
                    state.ceremony_url = status.ceremony_url;
                    state.ceremony_expires_at_ms = status.ceremony_expires_at_ms;
                    write_triad_batch_signing_state(&state_path, &state)?;
                    return Err(TxEngineError::ApprovalRequired(batch_approval_requirement(
                        &state,
                        "Broker ceremony is not complete",
                    )?));
                }
                ApprovalLifecycleState::Expired => {
                    // Preserve the exact ordered batch identity while replacing the
                    // expired ceremony and every operation identifier derived for it.
                    state = new_state()?;
                    write_triad_batch_signing_state(&state_path, &state)?;
                }
                ApprovalLifecycleState::Cancelled => {
                    return Err(TxEngineError::ApprovalDenied(
                        "the owner declined this request, or Bloom cancelled its approval".into(),
                    ));
                }
                ApprovalLifecycleState::Orphaned
                | ApprovalLifecycleState::Exhausted
                | ApprovalLifecycleState::Revoked
                | ApprovalLifecycleState::Failed => {
                    // Terminal approvals can never yield a signature; replace
                    // the dead lineage instead of denying every later confirm.
                    state = new_state()?;
                    write_triad_batch_signing_state(&state_path, &state)?;
                }
            }
        }

        // One Broker batch spends one key. Every child names the same sender,
        // and that sender decides which of the wallet's keys signs.
        let sender = staged_plans
            .first()
            .map(|staged| staged.from.as_str())
            .ok_or_else(|| TxEngineError::ApprovalConstruction("empty transaction batch".into()))?;
        if let Some(other) = staged_plans
            .iter()
            .find(|staged| !staged.from.eq_ignore_ascii_case(sender))
        {
            return Err(TxEngineError::ApprovalConstruction(format!(
                "a transaction batch must be sent by one account; {} and {} differ",
                sender, other.from
            )));
        }
        let wallet_public = service
            .broker
            .wallet(
                Token::new(wallet.to_string())
                    .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?,
            )
            .await
            .map_err(protocol_signing_error)?;
        let key = evm_signing_key(&service.broker, &wallet_public, sender).await?;
        let mut refused = None;
        // Two passes at most, as for single payloads.
        let outcome = loop {
            let request = ExactPayloadBatchSignRequest {
                message_review_payload: None,
                wallet_id: Token::new(wallet.to_string())
                    .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?,
                preimages: preimages.to_vec(),
                claimed_hashes: ordered_hashes.clone(),
                crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
                provenance: provenance.subject.clone(),
                provenance_digest: state.provenance_digest.clone(),
                activation_mode: None,
                approval_operation_id: state.approval_operation_id.clone(),
                signing_operation_id: state.signing_operation_id.clone(),
                request_nonce: state.request_nonce.clone(),
                issued_at_ms: state.issued_at_ms.clone(),
                expires_at_ms: state.expires_at_ms.clone(),
                canonical_plan_facts_digest: state.canonical_plan_facts_digest.clone(),
                approval_id: state.approval_id.clone(),
                account_key_ref: key.selector.clone(),
                petal_use_claim: None,
                claim_assurance_evidence: None,
            };
            if state.approval_id.is_some() {
                state.expected_operation_digest = Some(expected_evm_batch_sign_operation_digest(
                    &wallet_public,
                    key.key_ref.clone(),
                    &state,
                )?);
                // Same pre-dispatch durability rule as single payloads: batch
                // signing only ever dispatches with an activated approval, so a
                // lost response reconciles and an absent marker proves no batch
                // signature exists.
                let children = staged_plans.iter().collect::<Vec<_>>();
                let _lifecycle = self.lock_signing_dispatch(wallet, &children).await?;
                state.sign_dispatched = true;
                write_triad_batch_signing_state(&state_path, &state)?;
            }
            match service.broker.sign_exact_payload_batch(request).await {
                Ok(outcome) => break outcome,
                // Match single-payload recovery: preserve retryable or
                // ambiguous outcomes, replace definite permanent refusals.
                Err(error)
                    if state.approval_id.is_some()
                        && signing_refusal_releases_reservation(error.code) =>
                {
                    state = replace_batch_signing_lineage(&state_path, state, &new_state)?;
                    refused = Some(refusal_reason(&error));
                }
                Err(error) if state.sign_dispatched => {
                    return Err(unresolved_signing_error(&state.signing_operation_id, error));
                }
                Err(error) => return Err(protocol_signing_error(error)),
            }
        };
        match outcome {
            ExactPayloadSignOutcome::ApprovalRequired(prepared) => {
                if state
                    .approval_id
                    .as_ref()
                    .is_some_and(|id| id != &prepared.approval_id)
                {
                    return Err(TxEngineError::ApprovalState(
                        "Broker changed the prepared batch approval identity".into(),
                    ));
                }
                state.approval_id = Some(prepared.approval_id);
                state.ceremony_url = Some(prepared.ceremony_url);
                state.ceremony_expires_at_ms = Some(prepared.ceremony_expires_at_ms);
                state.review_manifest_digest = Some(prepared.review_manifest_digest);
                state.sign_dispatched = false;
                state.expected_operation_digest = None;
                write_triad_batch_signing_state(&state_path, &state)?;
                Err(TxEngineError::ApprovalRequired(batch_approval_requirement(
                    &state,
                    refused
                        .as_deref()
                        .unwrap_or("exact Broker batch approval ceremony required"),
                )?))
            }
            ExactPayloadSignOutcome::Signed(result) => {
                validate_evm_batch_signing_result(&state, &result)?;
                state.ceremony_url = None;
                state.ceremony_expires_at_ms = None;
                write_triad_batch_signing_state(&state_path, &state)?;
                Ok(result)
            }
        }
    }

    /// Refuse to broadcast when a same-chain dependency has not mined
    /// successfully. Both "not yet confirmed" and "reverted/failed" are hard
    /// refusals: broadcasting a dependent tx before its predecessor confirms
    /// is precisely the footgun this guards against.
    fn ensure_dependency_satisfied(
        &self,
        wallet: &str,
        chain: &str,
        dep_id: &str,
    ) -> Result<(), TxEngineError> {
        let reject = |reason: &str| {
            Err(TxEngineError::DependencyNotSatisfied {
                dep_id: dep_id.to_string(),
                reason: reason.to_string(),
            })
        };
        let entry = match self.outbox.read(wallet, chain, dep_id) {
            Ok(e) => e,
            Err(OutboxError::NotFound(_)) => return reject("predecessor not found in the outbox"),
            Err(e) => return Err(e.into()),
        };
        match entry.state {
            crate::outbox::OutboxState::Failed => reject("predecessor failed or was cancelled"),
            crate::outbox::OutboxState::Pending => {
                reject("predecessor is still pending (not broadcast)")
            }
            crate::outbox::OutboxState::Sent => {
                match self.outbox.read_receipt(wallet, chain, dep_id)? {
                    Some(r) if r.is_success() => Ok(()),
                    Some(r) => {
                        let detail = r
                            .revert_reason
                            .map(|s| format!(": {s}"))
                            .unwrap_or_default();
                        Err(TxEngineError::DependencyNotSatisfied {
                            dep_id: dep_id.to_string(),
                            reason: format!("predecessor reverted{detail}"),
                        })
                    }
                    None => reject("predecessor broadcast but not yet confirmed"),
                }
            }
        }
    }

    /// The call a staged tx will make, for simulation.
    fn simulation_request(staged: &StagedTx) -> Result<TransactionRequest, TxEngineError> {
        let from: Address = staged
            .from
            .parse()
            .map_err(|_| TxEngineError::Address(staged.from.clone()))?;
        let destination = staged.transaction_kind().map_err(TxEngineError::Address)?;
        let value = U256::from_str_radix(&staged.value_wei, 10).unwrap_or(U256::ZERO);
        let data = staged.data_hex.parse::<Bytes>().unwrap_or_default();
        Ok(TransactionRequest::default()
            .from(from)
            .with_kind(destination)
            .nonce(staged.nonce)
            .with_gas_limit(staged.gas_limit)
            .value(value)
            .input(data.into()))
    }

    /// Simulate the last tx of `sequence` after the ones before it; reject if
    /// any of them reverts. A node that cannot simulate a sequence cannot
    /// judge a tx that runs on what the earlier ones leave (alone, a spend
    /// reverts for want of its approval), so it is not simulated, as a tx
    /// whose `eth_call` could not be made is not.
    async fn simulate_sequence_or_reject(
        &self,
        sequence: &[StagedTx],
        chain: &ChainClient,
    ) -> Result<(), TxEngineError> {
        let mut calls = Vec::with_capacity(sequence.len());
        for staged in sequence {
            // The simulated block assigns nonces itself.
            let mut call = Self::simulation_request(staged)?;
            call.nonce = None;
            calls.push(call);
        }
        let outcomes = match chain.simulate_sequence(&calls).await {
            Ok(outcomes) => outcomes,
            Err(error) => {
                debug!(error = %error, "tx.simulate_sequence_unavailable");
                return Ok(());
            }
        };
        match outcomes.iter().position(Result::is_err) {
            None => Ok(()),
            Some(index) => {
                let returndata = outcomes[index].as_ref().err().cloned().unwrap_or_default();
                Err(TxEngineError::SimulationReverted {
                    reason: format!(
                        "{} (entry {}, simulated after the entries before it)",
                        crate::reconcile::decode_revert(&returndata),
                        sequence[index].id
                    ),
                })
            }
        }
    }

    /// `eth_call` the staged tx against current state; reject on revert. An
    /// endpoint that does not answer is non-fatal (don't block broadcast on
    /// infra). An error reply that is not a revert also rejects, as its own
    /// error: it covers execution failures such as out of gas, which would
    /// fail on chain too, so letting it through would sign a doomed tx.
    async fn simulate_or_reject(
        &self,
        staged: &StagedTx,
        chain: &ChainClient,
    ) -> Result<(), TxEngineError> {
        let req = Self::simulation_request(staged)?;
        match chain.eth_call_capture_revert(req, None).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(returndata)) => Err(TxEngineError::SimulationReverted {
                reason: crate::reconcile::decode_revert(&returndata),
            }),
            Err(bloom_evm::ChainError::Rpc(reason)) => {
                Err(TxEngineError::SimulationFailed { reason })
            }
            Err(e) => {
                debug!(id = %staged.id, error = %e, "tx.simulate_unavailable");
                Ok(())
            }
        }
    }

    async fn ensure_action_authorized(
        &self,
        _entry: &crate::outbox::OutboxEntry,
        staged: &StagedTx,
        _action_kind: EvmOutboxActionKind,
        _signing_hash: &B256,
        policy: &Policy,
        surface: bloom_proto::AuthorizationSurface,
    ) -> Result<(), TxEngineError> {
        let subject = self.authorization_subject(staged);
        let budget = match self.budget_snapshot(staged) {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                tracing::warn!(
                    wallet = %staged.wallet,
                    id = %staged.id,
                    %error,
                    "tx.budget_ledger_unavailable_requires_review"
                );
                None
            }
        };
        let initial = bloom_proto::evaluate_action_authorization(
            policy,
            &staged.policy_checks,
            &subject,
            budget.as_ref(),
            None,
            surface.clone(),
        );
        match initial {
            bloom_proto::AutonomyDecision::ApprovedAutonomous { .. }
            | bloom_proto::AutonomyDecision::ApprovedFreshReview { .. }
            | bloom_proto::AutonomyDecision::NeedsFreshReview { .. } => {}
            bloom_proto::AutonomyDecision::ApprovedCapability { .. } => {
                return Err(TxEngineError::ApprovalDenied(
                    "scoped run capabilities are not implemented; fresh review required".into(),
                ));
            }
            bloom_proto::AutonomyDecision::Denied { reason } => {
                return Err(TxEngineError::ApprovalDenied(reason));
            }
        }

        // In a triad Machine, authorization is durably reserved by Broker at
        // the payload-bearing signing call. Reaching this branch does not
        // authorize a signature; it only permits execution to advance to that
        // exact Broker boundary after local policy and simulation pass.
        if self.triad_signing.is_some() {
            return Ok(());
        }

        Err(TxEngineError::ApprovalServiceUnavailable(
            "outbox confirm requires Broker exact signing".into(),
        ))
    }

    fn authorization_subject(&self, staged: &StagedTx) -> bloom_proto::AuthorizationSubject {
        let value_wei = U256::from_str_radix(&staged.value_wei, 10).unwrap_or(U256::ZERO);
        let data_nonempty = staged
            .data_hex
            .trim_start_matches("0x")
            .bytes()
            .any(|b| b != b'0');
        let value_moving = match staged.action_kind {
            bloom_proto::TxActionKind::ContractCreation => true,
            bloom_proto::TxActionKind::NativeTransfer => value_wei > U256::ZERO,
            bloom_proto::TxActionKind::Erc20Transfer => true,
            bloom_proto::TxActionKind::Unknown
            | bloom_proto::TxActionKind::ContractCall
            | bloom_proto::TxActionKind::Approval
            | bloom_proto::TxActionKind::NftTransfer => {
                value_wei > U256::ZERO
                    || staged.token.is_some()
                    || staged.nft.is_some()
                    || data_nonempty
            }
        };
        let calldata_verified = matches!(
            staged.action_kind,
            bloom_proto::TxActionKind::NativeTransfer | bloom_proto::TxActionKind::Erc20Transfer
        );
        let authority_change = matches!(staged.action_kind, bloom_proto::TxActionKind::Approval);
        let total_value_usd_micro = staged
            .valuation
            .as_ref()
            .filter(|quote| {
                quote
                    .validate_for_authorization(&ValuationPolicy::default(), now_ms() as u64)
                    .is_ok()
            })
            .map(|quote| quote.usd_micro);
        bloom_proto::AuthorizationSubject {
            kind: "evm_tx".into(),
            wallet: staged.wallet.clone(),
            chain: Some(staged.chain.clone()),
            subject_hash: format!(
                "{}:{}:{}:{}:{}:{}:{}",
                staged.chain_id,
                staged.from,
                staged.to.as_deref().unwrap_or("CREATE"),
                staged.value_wei,
                staged.data_hex,
                staged.nonce,
                staged.id
            ),
            total_value_usd_micro,
            value_moving,
            // Only the typed native/ERC-20 transfer paths have verified asset
            // and amount facts. Generic calldata remains review-only.
            calldata_verified,
            authority_change,
        }
    }

    fn budget_snapshot(
        &self,
        staged: &StagedTx,
    ) -> Result<bloom_proto::BudgetSnapshot, TxEngineError> {
        const DAY_MS: u128 = 24 * 60 * 60 * 1000;
        const WEEK_MS: u128 = 7 * DAY_MS;
        const MONTH_MS: u128 = 30 * DAY_MS;
        let now = now_ms();
        let day = self.outbox.sum_usd_since(
            &staged.wallet,
            now.saturating_sub(DAY_MS),
            Some((&staged.chain, &staged.id)),
        )?;
        let week = self.outbox.sum_usd_since(
            &staged.wallet,
            now.saturating_sub(WEEK_MS),
            Some((&staged.chain, &staged.id)),
        )?;
        let month = self.outbox.sum_usd_since(
            &staged.wallet,
            now.saturating_sub(MONTH_MS),
            Some((&staged.chain, &staged.id)),
        )?;
        Ok(bloom_proto::BudgetSnapshot {
            spent_day_micro_usd: f64_to_micro_usd(day).unwrap_or(i128::MAX),
            spent_week_micro_usd: f64_to_micro_usd(week).unwrap_or(i128::MAX),
            spent_month_micro_usd: f64_to_micro_usd(month).unwrap_or(i128::MAX),
        })
    }

    #[cfg(test)]
    async fn broadcast(
        &self,
        staged: &StagedTx,
        chain: &ChainClient,
        signature: Signature,
        policy: &Policy,
    ) -> Result<B256, TxEngineError> {
        let unsigned = self.build_unsigned_evm_tx(staged, chain)?;
        let signed = self.assemble_signed_raw_tx(staged, unsigned, signature)?;
        self.submit_signed_raw(staged, chain, policy, &signed)
            .await?;
        Ok(signed.hash)
    }

    fn require_no_cancellation(&self, entry: &crate::OutboxEntry) -> Result<(), TxEngineError> {
        if entry
            .dir
            .join("cancel_tx_hash")
            .try_exists()
            .map_err(OutboxError::Io)?
            || self
                .outbox
                .read_broadcast_attempt(entry, BroadcastAttemptKind::CancelReplacement)?
                .is_some()
        {
            return Err(TxEngineError::ApprovalDenied(
                "cancellation already submitted; reconcile it before confirming the transaction"
                    .into(),
            ));
        }
        Ok(())
    }

    fn read_replaceable_entry(
        &self,
        wallet: &str,
        chain_name: &str,
        original_id: &str,
    ) -> Result<crate::outbox::OutboxEntry, TxEngineError> {
        match self
            .outbox
            .read_in_state(wallet, chain_name, original_id, OutboxState::Pending)
        {
            Ok(entry) => Ok(entry),
            Err(OutboxError::StateMismatch { actual: "sent", .. }) => {
                let entry = self.outbox.read_in_state(
                    wallet,
                    chain_name,
                    original_id,
                    OutboxState::Sent,
                )?;
                if matches!(entry.staged.status, TxStatus::Sent) {
                    Ok(entry)
                } else {
                    Err(TxEngineError::InvalidTxStatus {
                        id: original_id.to_string(),
                        status: format!("{:?}", entry.staged.status),
                    })
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Replace a rejected pending transaction's fees without changing its
    /// nonce, destination, value, calldata, account, or Petal provenance.
    #[allow(clippy::too_many_arguments)]
    pub async fn replace_fees(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain_name: &str,
        original_id: &str,
        chain: &ChainClient,
        fees: Eip1559FeeOverrides,
        policy: &Policy,
    ) -> Result<StagedTx, TxEngineError> {
        self.assert_write_permit(permit)?;
        let _entry_guard = self
            .entry_lock_for(wallet, chain_name, original_id)
            .lock_owned()
            .await;
        let entry = self.read_replaceable_entry(wallet, chain_name, original_id)?;
        if entry
            .dir
            .join("cancel_tx_hash")
            .try_exists()
            .map_err(OutboxError::Io)?
            || self
                .outbox
                .read_broadcast_attempt(&entry, BroadcastAttemptKind::CancelReplacement)?
                .is_some()
        {
            return Err(TxEngineError::ApprovalDenied(
                "cancellation already submitted; reconcile it before replacing the transaction"
                    .into(),
            ));
        }
        if entry.state != OutboxState::Pending || entry.staged.gas_price.is_some() {
            return Err(TxEngineError::InvalidFeeOverride(
                "fee repair requires a pending EIP-1559 transaction".into(),
            ));
        }
        // A repair whose send response was lost may already be signed and
        // accepted. Settle that exact attempt; never sign another.
        if let Some(attempt) = self
            .outbox
            .read_broadcast_attempt(&entry, BroadcastAttemptKind::Replacement)?
        {
            let replacement = serde_json::from_slice(
                &std::fs::read(entry.dir.join("replacement_intent.json"))
                    .map_err(OutboxError::Io)?,
            )
            .map_err(OutboxError::Json)?;
            let settled = self
                .reconcile_attempt(
                    &entry,
                    EvmOutboxActionKind::Replace,
                    replacement,
                    attempt,
                    chain,
                    policy,
                )
                .await;
            return self.retire_if_rejected(&entry, settled);
        }
        // Repair admits a pending entry to broadcast, so it passes the
        // same dependency gate as confirm.
        if let Some(dep_id) = entry.staged.depends_on.as_deref() {
            self.ensure_dependency_satisfied(wallet, chain_name, dep_id)?;
        }
        let original = &entry.staged;
        let from: Address = original
            .from
            .parse()
            .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
        self.assert_nonce_still_replaceable(chain, from, original.nonce)
            .await?;

        let mut bumped = original.clone();
        bumped.status = TxStatus::Pending;
        bumped.tx_hash = None;

        bump_fees_in_place(&mut bumped, 10);
        if fees.max_fee_per_gas
            < bumped
                .max_fee_per_gas
                .as_deref()
                .unwrap_or("0")
                .parse::<u128>()
                .unwrap_or(u128::MAX)
            || fees.max_priority_fee_per_gas
                < bumped
                    .max_priority_fee_per_gas
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .unwrap_or(u128::MAX)
        {
            return Err(TxEngineError::InvalidFeeOverride(
                "replacement max fee and priority fee must each increase by at least 10%".into(),
            ));
        }
        bumped.max_fee_per_gas = Some(fees.max_fee_per_gas.to_string());
        bumped.max_priority_fee_per_gas = Some(fees.max_priority_fee_per_gas.to_string());
        // The higher cap raises the worst-case gas cost: recheck funding at
        // the new cap, so policy denies an unaffordable repair before any
        // ceremony. An unreadable balance leaves the check to the node.
        bumped
            .policy_checks
            .retain(|check| check.rule != "balance.native_funds");
        if let Ok(available) = chain.balance(from).await {
            let spec = chain.spec();
            bumped.policy_checks.extend(insufficient_native_funds_check(
                &bumped.from,
                spec.display_name.as_deref().unwrap_or(&spec.name),
                &spec.native_symbol,
                spec.native_decimals,
                available,
                U256::from_str_radix(&bumped.value_wei, 10).unwrap_or(U256::ZERO),
                bumped.gas_limit,
                fees.max_fee_per_gas,
            ));
        }
        // Same pre-broadcast simulation as confirm, before any ceremony.
        self.simulate_or_reject(&bumped, chain).await?;
        self.outbox.write_artefact(
            &entry.dir,
            "replacement_original.json",
            &serde_json::to_vec_pretty(original).unwrap(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "replacement_intent.json",
            &serde_json::to_vec_pretty(&bumped).unwrap(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "replacement_plan.md",
            bloom_proto::PlanRender::render(
                &bumped,
                &chain.spec().native_symbol,
                chain.spec().native_decimals,
            )
            .as_bytes(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "replacement_request.json",
            &serde_json::to_vec(&serde_json::json!({
                "max_fee_per_gas": fees.max_fee_per_gas.to_string(),
                "max_priority_fee_per_gas": fees.max_priority_fee_per_gas.to_string(),
            }))
            .unwrap(),
        )?;
        let unsigned = self.build_unsigned_evm_tx(&bumped, chain)?;
        let prepared = PreparedEvmTx {
            signing_hash: Self::unsigned_signing_hash(&unsigned),
            unsigned,
        };
        self.ensure_action_authorized(
            &entry,
            &bumped,
            EvmOutboxActionKind::Replace,
            &prepared.signing_hash,
            policy,
            bloom_proto::AuthorizationSurface::Cli,
        )
        .await?;

        let submitted = self
            .submit_with_marker(
                &entry,
                EvmOutboxActionKind::Replace,
                &bumped,
                chain,
                policy,
                prepared,
            )
            .await;
        let tx_hash = self.retire_if_rejected(&entry, submitted)?;
        // Keep the original signed attempt as evidence, and follow the
        // accepted replacement through the same account-owned outbox ID.
        // `finalize_sent` records the hash and intent; nothing after the
        // move to sent may fail the call.
        let bumped =
            self.finalize_sent(&entry, bumped, tx_hash, EvmOutboxActionKind::Replace, chain)?;
        info!(
            id = %original.id,
            replacement = %bumped.tx_hash.as_deref().unwrap_or(""),
            "tx.replace"
        );
        Ok(bumped)
    }

    /// A node that refuses replacement bytes outright never put them in a
    /// mempool. Set the attempt aside as evidence, so the next fee repair
    /// signs a new one instead of replaying the refused bytes.
    fn retire_if_rejected<T>(
        &self,
        entry: &crate::outbox::OutboxEntry,
        result: Result<T, TxEngineError>,
    ) -> Result<T, TxEngineError> {
        if let Err(TxEngineError::Chain(error)) = &result
            && node_rejected_before_acceptance(error)
        {
            self.outbox.set_aside_rejected_attempt(
                entry,
                BroadcastAttemptKind::Replacement,
                TRIAD_SIGNING_STATE_FILE,
            )?;
        }
        result
    }

    /// Issue a same-nonce self-send to cancel the original. The original
    /// must be either still staged in `pending/` or broadcast-but-unmined in
    /// `sent/`.
    #[allow(clippy::too_many_arguments)]
    pub async fn cancel(
        &self,
        permit: &HomeWritePermit,
        wallet: &str,
        chain_name: &str,
        original_id: &str,
        chain: &ChainClient,
        bump_pct: u32,
        policy: &Policy,
    ) -> Result<StagedTx, TxEngineError> {
        self.assert_write_permit(permit)?;
        let _entry_guard = self
            .entry_lock_for(wallet, chain_name, original_id)
            .lock_owned()
            .await;
        let bump = bump_pct.max(10);
        let entry = self.read_replaceable_entry(wallet, chain_name, original_id)?;
        // A provably unsigned pending entry is released locally; anything
        // possibly signed needs a same-nonce cancellation.
        if entry.state == OutboxState::Pending {
            let ceremony = self.open_ceremony(wallet, chain_name, original_id);
            match self.outbox_cancel(wallet, chain_name, original_id).await? {
                Ok(()) => {
                    self.end_ceremony(ceremony).await;
                    return Ok(self.outbox.read(wallet, chain_name, original_id)?.staged);
                }
                Err(OutboxError::PossiblySigned { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
        // Recover the original hash before submitting a cancel, so a lost
        // send response cannot leave it outside the reconciler's sent queue.
        let mut entry = entry;
        if entry.staged.tx_hash.is_none() {
            for kind in [
                BroadcastAttemptKind::Confirm,
                BroadcastAttemptKind::Replacement,
            ] {
                if let Some(attempt) = self.outbox.read_broadcast_attempt(&entry, kind)? {
                    entry.staged.tx_hash = Some(attempt.tx_hash);
                    break;
                }
            }
        }
        if entry.staged.tx_hash.is_some() {
            self.outbox.write_artefact(
                &entry.dir,
                "intent.json",
                &serde_json::to_vec_pretty(&entry.staged).map_err(OutboxError::Json)?,
            )?;
            self.outbox.transition_with_status(&entry, TxStatus::Sent)?;
            entry = self.outbox.read(wallet, chain_name, original_id)?;
        }
        let original = &entry.staged;
        self.assert_nonce_still_replaceable(
            chain,
            original
                .from
                .parse()
                .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?,
            original.nonce,
        )
        .await?;

        let mut cancel_tx = cancellation_candidate(original)?;
        bump_fees_in_place(&mut cancel_tx, bump);
        let unsigned = self.build_unsigned_evm_tx(&cancel_tx, chain)?;
        let prepared = PreparedEvmTx {
            signing_hash: Self::unsigned_signing_hash(&unsigned),
            unsigned,
        };
        self.ensure_action_authorized(
            &entry,
            &cancel_tx,
            EvmOutboxActionKind::Cancel,
            &prepared.signing_hash,
            policy,
            bloom_proto::AuthorizationSurface::Cli,
        )
        .await?;

        let tx_hash = self
            .submit_with_marker(
                &entry,
                EvmOutboxActionKind::Cancel,
                &cancel_tx,
                chain,
                policy,
                prepared,
            )
            .await?;
        cancel_tx.tx_hash = Some(format!("{:#x}", tx_hash));
        cancel_tx.status = TxStatus::Cancelled;

        self.outbox.write_artefact(
            &entry.dir,
            "cancel_tx_hash",
            cancel_tx.tx_hash.as_ref().unwrap().as_bytes(),
        )?;
        self.outbox.write_artefact(
            &entry.dir,
            "cancel_intent.json",
            &serde_json::to_vec_pretty(&cancel_tx).unwrap(),
        )?;
        let _ = self
            .outbox
            .remove_broadcast_raw_tx(&entry, BroadcastAttemptKind::CancelReplacement);
        // Broadcast does not settle the nonce race, so the original stays
        // where it is: a sent original stays visible to the reconciler, and a
        // pending one reached here only because it is possibly signed, so it
        // keeps holding its nonce rather than moving to failed/.
        info!(
            id = %original.id,
            cancel = %cancel_tx.tx_hash.as_deref().unwrap_or(""),
            "tx.cancel"
        );
        Ok(cancel_tx)
    }
}

/// The same-nonce, zero-value self-send that cancels `original`, before
/// its fee bump.
pub fn cancellation_candidate(original: &StagedTx) -> Result<StagedTx, TxEngineError> {
    let from_addr: Address = original
        .from
        .parse()
        .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
    let mut cancel = original.clone();
    cancel.status = TxStatus::Pending;
    cancel.tx_hash = None;
    cancel.to = Some(bloom_proto::checksum_address(&from_addr));
    cancel.value_wei = "0".into();
    cancel.data_hex = "0x".into();
    cancel.gas_limit = 21_000;
    cancel.action_kind = TxActionKind::NativeTransfer;
    cancel.token = None;
    cancel.nft = None;
    cancel.usd_value = None;
    cancel.valuation = None;
    cancel.policy_checks.clear();
    Ok(cancel)
}

/// Bump fee fields by `pct%` (rounded up by ≥ 1 wei). Whichever set is
/// populated — 1559 or legacy — gets bumped.
fn bump_fees_in_place(staged: &mut StagedTx, pct: u32) {
    fn bump_one(s: &Option<String>, pct: u32) -> Option<String> {
        s.as_deref().and_then(|x| {
            let v = x.parse::<u128>().ok()?;
            // Ceiling of v * pct / 100, split so the product cannot overflow.
            let pct = u128::from(pct);
            let bump = (v / 100)
                .saturating_mul(pct)
                .saturating_add((v % 100 * pct).div_ceil(100));
            let bumped = v.saturating_add(bump.max(1));
            Some(bumped.to_string())
        })
    }
    if let Some(b) = bump_one(&staged.max_fee_per_gas, pct) {
        staged.max_fee_per_gas = Some(b);
    }
    if let Some(b) = bump_one(&staged.max_priority_fee_per_gas, pct) {
        staged.max_priority_fee_per_gas = Some(b);
    }
    if let Some(b) = bump_one(&staged.gas_price, pct) {
        staged.gas_price = Some(b);
    }
}

/// One sentence naming the pending rows that hold the missing nonces, or
/// nothing at all when none does — an empty string keeps the generic advice
/// intact rather than claiming a holder that is not there.
/// An outbox entry holding a nonce below the one being broadcast.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NonceHolder {
    nonce: u64,
    id: String,
    /// Broadcast and not mined, in `sent/`; otherwise staged in `pending/`.
    sent: bool,
}

fn render_nonce_holders(holders: &[NonceHolder]) -> String {
    let kind = |holder: &NonceHolder| if holder.sent { "broadcast" } else { "staged" };
    match holders {
        [] => String::new(),
        [holder] => format!(
            " Nonce {} is held by {} transaction {}.",
            holder.nonce,
            kind(holder),
            holder.id
        ),
        many => format!(
            " Nonces {} are held by transactions {}.",
            many.iter()
                .map(|holder| holder.nonce.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            many.iter()
                .map(|holder| format!("{} ({})", holder.id, kind(holder)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn triad_operation_class(action_kind: EvmOutboxActionKind) -> &'static str {
    match action_kind {
        EvmOutboxActionKind::Confirm => "transaction.confirm",
        EvmOutboxActionKind::Replace => "transaction.replace",
        EvmOutboxActionKind::Cancel => "transaction.cancel",
    }
}

fn provenance_action_class(subject: &ProvenanceSubject) -> Option<&str> {
    match subject {
        ProvenanceSubject::Cli { command_class, .. } => Some(command_class.as_str()),
        ProvenanceSubject::System {
            operation_class, ..
        } => Some(operation_class.as_str()),
        ProvenanceSubject::Petal { .. } => None,
    }
}

fn random_operation_id() -> OperationId {
    let mut bytes = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    OperationId::from_bytes(bytes)
}

fn random_request_nonce() -> RequestNonce {
    let mut bytes = [0_u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    RequestNonce::from_bytes(bytes)
}

/// The wallet key that signs for one EVM sender address.
///
/// A wallet with a root key signs with it; the Broker rejects an account
/// selector on such a wallet, so none is sent. A BIP-39 wallet signs with the
/// active derived child whose projected address is the sender. Resolving by
/// address is what lets `wallets/<w>/<n>/` stage from any account: the staged
/// `from` is the only account fact an outbox entry carries, and the Broker
/// binds the chosen key into the sealed approval, so an approval issued for
/// one account can never sign for another.
struct EvmSigningKey {
    /// The key bound into the operation identity.
    key_ref: bloom_broker_api::KeyRef,
    /// The `account_key_ref` sent to the Broker: the derived child itself, or
    /// nothing for a root-signing wallet.
    selector: Option<bloom_broker_api::KeyRef>,
}

async fn evm_signing_key(
    broker: &MachineBrokerClient,
    wallet: &bloom_broker_api::WalletPublic,
    from: &str,
) -> Result<EvmSigningKey, TxEngineError> {
    let suite = CryptoSuite::Secp256k1Keccak256Recoverable;
    if let Some(root) = &wallet.root_key_ref {
        if root.key_spec != suite.key_spec() {
            return Err(TxEngineError::ApprovalDenied(
                "wallet root key is incompatible with exact EVM signing".into(),
            ));
        }
        return Ok(EvmSigningKey {
            key_ref: root.clone(),
            selector: None,
        });
    }
    let accounts = broker
        .wallet_accounts(wallet.wallet_id.clone())
        .await
        .map_err(protocol_signing_error)?;
    let matching = accounts
        .accounts
        .iter()
        .filter(|account| {
            account.lifecycle == bloom_broker_api::AccountLifecycleState::Active
                && account.derivation_profile
                    == bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
                && account
                    .chain_projections
                    .iter()
                    .any(|projection| projection.address.eq_ignore_ascii_case(from))
        })
        .collect::<Vec<_>>();
    match matching.as_slice() {
        [account] => Ok(EvmSigningKey {
            key_ref: account.key_ref.clone(),
            selector: Some(account.key_ref.clone()),
        }),
        [] => Err(TxEngineError::ApprovalDenied(format!(
            "no active derived EVM account of this wallet has address {from}"
        ))),
        _ => Err(TxEngineError::ApprovalDenied(format!(
            "more than one active derived EVM account of this wallet has address {from}"
        ))),
    }
}

fn exact_evm_sign_request(
    staged: &StagedTx,
    signing_preimage: &[u8],
    signing_hash: B256,
    provenance: &ProvenanceRecord,
    state: &TriadEvmSigningState,
    account_key_ref: Option<bloom_broker_api::KeyRef>,
) -> Result<ExactPayloadSignRequest, TxEngineError> {
    Ok(ExactPayloadSignRequest {
        wallet_id: Token::new(staged.wallet.clone())
            .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?,
        preimage: signing_preimage.to_vec(),
        claimed_hash: Digest32::from_bytes(signing_hash.0),
        crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
        provenance: provenance.subject.clone(),
        provenance_digest: state.provenance_digest.clone(),
        activation_mode: None,
        approval_operation_id: state.approval_operation_id.clone(),
        signing_operation_id: state.signing_operation_id.clone(),
        request_nonce: state.request_nonce.clone(),
        issued_at_ms: state.issued_at_ms.clone(),
        expires_at_ms: state.expires_at_ms.clone(),
        canonical_plan_facts_digest: state.canonical_plan_facts_digest.clone(),
        approval_id: state.approval_id.clone(),
        account_key_ref,
        petal_use_claim: None,
        system_use_claim: None,
        claim_assurance_evidence: None,
        safe_review_payload: None,
        message_review_payload: None,
        evm_reported_token: reported_token(staged),
        approval_value_limits: Vec::new(),
    })
}

/// What the staged token contract reported about itself. Broker shows it as
/// a marked claim when the token is not in its catalog.
fn reported_token(staged: &StagedTx) -> Option<bloom_broker_api::EvmReportedToken> {
    staged
        .token
        .as_ref()
        .map(|token| bloom_broker_api::EvmReportedToken {
            address: token.address.to_ascii_lowercase(),
            symbol: token.symbol.clone(),
            decimals: token.decimals,
        })
}

fn expected_evm_sign_operation_digest(
    wallet: &bloom_broker_api::WalletPublic,
    key_ref: bloom_broker_api::KeyRef,
    state: &TriadEvmSigningState,
    payload_digest: Digest32,
    claimed_hash: Digest32,
) -> Result<Digest32, TxEngineError> {
    let approval_id = state.approval_id.clone().ok_or_else(|| {
        TxEngineError::ApprovalState("active exact signing is missing its approval ID".into())
    })?;
    SignOperationIdentity {
        operation_id: state.signing_operation_id.clone(),
        approval_id,
        key_ref,
        crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
        ordered_payload_digests: vec![payload_digest],
        ordered_hashes: vec![claimed_hash],
        petal_use_claim_digest: None,
        claim_assurance_digest: None,
        policy_version: wallet.policy_version.clone(),
        policy_digest: wallet.policy_digest.clone(),
    }
    .digest()
    .map_err(protocol_signing_error)
}

fn complete_triad_signing_result(
    state_path: &std::path::Path,
    state: &mut TriadEvmSigningState,
    result: SigningResult,
) -> Result<Signature, TxEngineError> {
    let expected_digest = state.expected_operation_digest.as_ref().ok_or_else(|| {
        TxEngineError::ApprovalState(
            "Broker signing result arrived without a persisted operation digest".into(),
        )
    })?;
    if result.operation_id != state.signing_operation_id
        || &result.operation_digest != expected_digest
    {
        return Err(TxEngineError::ApprovalState(
            "Broker signing result conflicts with persisted operation identity".into(),
        ));
    }
    let [normalized] = result.signatures.as_slice() else {
        return Err(TxEngineError::Signer(
            "Broker returned an invalid signature count".into(),
        ));
    };
    if normalized.crypto_suite != CryptoSuite::Secp256k1Keccak256Recoverable
        || normalized.bytes.decode().len() != 65
    {
        return Err(TxEngineError::Signer(
            "Broker returned an invalid exact EVM signature suite or encoding".into(),
        ));
    }
    let signature = Signature::from_raw(&normalized.bytes.decode())
        .map_err(|error| TxEngineError::Signer(error.to_string()))?;
    state.ceremony_url = None;
    state.ceremony_expires_at_ms = None;
    write_triad_signing_state(state_path, state)?;
    Ok(signature)
}

fn validate_evm_batch_signing_result(
    state: &TriadEvmBatchSigningState,
    result: &SigningResult,
) -> Result<(), TxEngineError> {
    if result.operation_id != state.signing_operation_id
        || state.expected_operation_digest.as_ref() != Some(&result.operation_digest)
    {
        return Err(TxEngineError::ApprovalState(
            "Broker batch signing result conflicts with persisted operation identity".into(),
        ));
    }
    if result.signatures.len() != state.ordered_hashes.len()
        || result.signatures.iter().any(|signature| {
            signature.crypto_suite != CryptoSuite::Secp256k1Keccak256Recoverable
                || signature.bytes.decode().len() != 65
        })
    {
        return Err(TxEngineError::Signer(
            "Broker returned an invalid exact EVM batch signature set".into(),
        ));
    }
    Ok(())
}

fn approval_requirement(
    state: &TriadEvmSigningState,
    reason: &str,
) -> Result<ApprovalRequirement, TxEngineError> {
    let ceremony_url = state.ceremony_url.clone().ok_or_else(|| {
        TxEngineError::ApprovalState(
            "Broker awaiting state omitted the owner-visible ceremony URL".into(),
        )
    })?;
    let expires_ms = state
        .ceremony_expires_at_ms
        .as_ref()
        .map(DecimalU64::get)
        .ok_or_else(|| {
            TxEngineError::ApprovalState("Broker awaiting state omitted the ceremony expiry".into())
        })?;
    Ok(ApprovalRequirement {
        action_id: state.action_id.clone(),
        ceremony_url,
        expires_ms,
        reason: reason.into(),
    })
}

fn batch_approval_requirement(
    state: &TriadEvmBatchSigningState,
    reason: &str,
) -> Result<ApprovalRequirement, TxEngineError> {
    let ceremony_url = state.ceremony_url.clone().ok_or_else(|| {
        TxEngineError::ApprovalState(
            "Broker awaiting batch state omitted the owner-visible ceremony URL".into(),
        )
    })?;
    let expires_ms = state
        .ceremony_expires_at_ms
        .as_ref()
        .map(DecimalU64::get)
        .ok_or_else(|| {
            TxEngineError::ApprovalState(
                "Broker awaiting batch state omitted the ceremony expiry".into(),
            )
        })?;
    Ok(ApprovalRequirement {
        action_id: format!("transaction-batch:{}", state.signing_operation_id),
        ceremony_url,
        expires_ms,
        reason: reason.into(),
    })
}

fn batch_signing_state_path(
    outbox_root: &std::path::Path,
    wallet: &str,
    ordered_refs: &[TriadBatchRef],
) -> Result<std::path::PathBuf, TxEngineError> {
    let mut set_key = ordered_refs.to_vec();
    set_key.sort_by(|left, right| (&left.chain, &left.id).cmp(&(&right.chain, &right.id)));
    let bytes = serde_jcs::to_vec(&serde_json::json!({
        "wallet": wallet,
        "refs": set_key,
    }))
    .map_err(|error| TxEngineError::ApprovalConstruction(error.to_string()))?;
    let digest = sha2::Sha256::digest(bytes);
    Ok(outbox_root
        .join(TRIAD_BATCH_STATE_DIR)
        .join(hex::encode(digest))
        .join(TRIAD_BATCH_STATE_FILE))
}

async fn lock_triad_batch_signing_state(
    state_path: &std::path::Path,
) -> Result<std::fs::File, TxEngineError> {
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let state_path = state_path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<std::fs::File, String> {
        let parent = state_path
            .parent()
            .ok_or_else(|| "batch ceremony projection has no parent directory".to_owned())?;
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create batch ceremony directory: {error}"))?;
        #[cfg(unix)]
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("secure batch ceremony directory: {error}"))?;
        let lock_path = state_path.with_extension("lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(&lock_path)
            .map_err(|error| format!("open batch ceremony lock: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("inspect batch ceremony lock: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err("batch ceremony lock is not a regular file".into());
        }
        file.lock_exclusive()
            .map_err(|error| format!("acquire batch ceremony lock: {error}"))?;
        Ok(file)
    })
    .await
    .map_err(|error| TxEngineError::ApprovalState(format!("join batch ceremony lock: {error}")))?
    .map_err(TxEngineError::ApprovalState)
}

fn expected_evm_batch_sign_operation_digest(
    wallet: &bloom_broker_api::WalletPublic,
    key_ref: bloom_broker_api::KeyRef,
    state: &TriadEvmBatchSigningState,
) -> Result<Digest32, TxEngineError> {
    let approval_id = state.approval_id.clone().ok_or_else(|| {
        TxEngineError::ApprovalState("active exact batch is missing its approval ID".into())
    })?;
    SignOperationIdentity {
        operation_id: state.signing_operation_id.clone(),
        approval_id,
        key_ref,
        crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
        ordered_payload_digests: state.ordered_payload_digests.clone(),
        ordered_hashes: state.ordered_hashes.clone(),
        petal_use_claim_digest: None,
        claim_assurance_digest: None,
        policy_version: wallet.policy_version.clone(),
        policy_digest: wallet.policy_digest.clone(),
    }
    .digest()
    .map_err(protocol_signing_error)
}

fn read_triad_batch_signing_state(
    path: &std::path::Path,
) -> Result<Option<TriadEvmBatchSigningState>, TxEngineError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(TxEngineError::Outbox(error.into())),
    };
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(TxEngineError::ApprovalState(
            "durable Broker batch projection is not a regular file".into(),
        ));
    }
    let bytes = std::fs::read(path).map_err(OutboxError::from)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| TxEngineError::ApprovalState(format!("decode batch ceremony: {error}")))
}

fn write_triad_batch_signing_state(
    path: &std::path::Path,
    state: &TriadEvmBatchSigningState,
) -> Result<(), TxEngineError> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let parent = path.parent().ok_or_else(|| {
        TxEngineError::ApprovalState("batch ceremony projection has no parent directory".into())
    })?;
    std::fs::create_dir_all(parent).map_err(OutboxError::from)?;
    #[cfg(unix)]
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .map_err(OutboxError::from)?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| TxEngineError::ApprovalState(error.to_string()))?;
    let mut random = [0_u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
    let temporary = parent.join(format!(
        ".{TRIAD_BATCH_STATE_FILE}.{}.tmp",
        hex::encode(random)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let result = (|| -> Result<(), std::io::Error> {
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|error| TxEngineError::Outbox(error.into()))
}

fn read_triad_signing_state(
    path: &std::path::Path,
) -> Result<Option<TriadEvmSigningState>, TxEngineError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(TxEngineError::Outbox(error.into())),
    };
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(TxEngineError::ApprovalState(
            "durable Broker signing projection is not a regular file".into(),
        ));
    }
    let bytes = std::fs::read(path).map_err(OutboxError::from)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| TxEngineError::ApprovalState(format!("decode ceremony.json: {error}")))
}

fn write_triad_signing_state(
    path: &std::path::Path,
    state: &TriadEvmSigningState,
) -> Result<(), TxEngineError> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| TxEngineError::ApprovalState(error.to_string()))?;
    let parent = path.parent().ok_or_else(|| {
        TxEngineError::ApprovalState("ceremony projection has no parent directory".into())
    })?;
    let mut random = [0_u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
    let temporary = parent.join(format!(
        ".{TRIAD_SIGNING_STATE_FILE}.{}.tmp",
        hex::encode(random)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let result = (|| -> Result<(), std::io::Error> {
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|error| TxEngineError::Outbox(error.into()))
}

/// Shared single- and batch-payload classification of Broker's signing
/// operation state. Distinguishes definite non-effect (safe to replace the
/// approval/signing lineage) from any state where a signature may exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperationOutcomeClass {
    Succeeded,
    InFlight,
    DefinitelyNoSignature,
    SignatureMayExist,
}

fn classify_operation_state(state: OperationState) -> OperationOutcomeClass {
    match state {
        OperationState::Succeeded => OperationOutcomeClass::Succeeded,
        OperationState::Received
        | OperationState::Validated
        | OperationState::Reserved
        | OperationState::Dispatched
        | OperationState::DownstreamAccepted
        | OperationState::Committed => OperationOutcomeClass::InFlight,
        OperationState::Denied | OperationState::Cancelled | OperationState::Failed => {
            OperationOutcomeClass::DefinitelyNoSignature
        }
        OperationState::Quarantined => OperationOutcomeClass::SignatureMayExist,
    }
}

/// Atomically replace a single-payload signing lineage after a definite
/// non-effect failure. If the staged transaction expired before a fresh
/// lineage can be built, atomically clear all stale approval and dispatch
/// markers so the entry is provably unsigned and holds no dead ceremony URL.
fn replace_single_signing_lineage(
    state_path: &std::path::Path,
    mut prior: TriadEvmSigningState,
    new_state: &dyn Fn() -> Result<TriadEvmSigningState, TxEngineError>,
) -> Result<TriadEvmSigningState, TxEngineError> {
    match new_state() {
        Ok(fresh) => {
            write_triad_signing_state(state_path, &fresh)?;
            Ok(fresh)
        }
        Err(error) => {
            prior.sign_dispatched = false;
            prior.expected_operation_digest = None;
            prior.approval_id = None;
            prior.ceremony_url = None;
            prior.ceremony_expires_at_ms = None;
            prior.review_manifest_digest = None;
            write_triad_signing_state(state_path, &prior)?;
            Err(error)
        }
    }
}

/// Atomically replace a batch signing lineage after a definite non-effect
/// failure, matching [`replace_single_signing_lineage`].
fn replace_batch_signing_lineage(
    state_path: &std::path::Path,
    mut prior: TriadEvmBatchSigningState,
    new_state: &dyn Fn() -> Result<TriadEvmBatchSigningState, TxEngineError>,
) -> Result<TriadEvmBatchSigningState, TxEngineError> {
    match new_state() {
        Ok(fresh) => {
            write_triad_batch_signing_state(state_path, &fresh)?;
            Ok(fresh)
        }
        Err(error) => {
            prior.sign_dispatched = false;
            prior.expected_operation_digest = None;
            prior.approval_id = None;
            prior.ceremony_url = None;
            prior.ceremony_expires_at_ms = None;
            prior.review_manifest_digest = None;
            write_triad_batch_signing_state(state_path, &prior)?;
            Err(error)
        }
    }
}

fn signing_refusal_releases_reservation(code: ProtocolErrorCode) -> bool {
    // Pre-dispatch peer/version errors say nothing about the approval, and a
    // pinned Signer without signer#62 reports a quarantined operation as
    // BackendInvalidRequest. None of these prove the request is dead.
    let contract = code.contract();
    contract.retry == RetryClass::Never
        && matches!(
            contract.durable_effect,
            DurableEffect::None | DurableEffect::ReservationReleased
        )
        && !matches!(
            code,
            ProtocolErrorCode::UnauthenticatedPeer
                | ProtocolErrorCode::UnsupportedVersion
                | ProtocolErrorCode::BackendInvalidRequest
        )
}

/// Why a definite refusal led to a fresh ceremony, for the owner and agent.
fn refusal_reason(error: &bloom_broker_api::ProtocolError) -> String {
    format!(
        "Broker refused the previous approval ({}: {}); nothing was signed, and a fresh ceremony is required",
        error.code.as_str(),
        error.message
    )
}

/// A dispatched request, or a quarantined operation, may have produced a
/// signature. Report it as unresolved rather than as a clean denial.
fn unresolved_signing_error(
    operation_id: &impl std::fmt::Display,
    error: bloom_broker_api::ProtocolError,
) -> TxEngineError {
    match protocol_signing_error(error) {
        TxEngineError::ApprovalDenied(detail) => TxEngineError::ApprovalState(format!(
            "signing outcome unknown; a signature may exist — reconcile operation {operation_id} before confirming again ({detail})"
        )),
        other => other,
    }
}

/// Only a refusal the Broker says never to retry is a denial; confirm discards
/// the staged transaction on a denial. A rate limit, quota, stale baseline or
/// clock repair is temporary, so the transaction is kept for the next confirm.
fn protocol_signing_error(error: bloom_broker_api::ProtocolError) -> TxEngineError {
    let reason = format!("{}: {}", error.code.as_str(), error.message);
    match error.code.contract().retry {
        bloom_broker_api::RetryClass::Never => TxEngineError::ApprovalDenied(reason),
        _ => TxEngineError::ApprovalServiceUnavailable(reason),
    }
}

fn write_central_evm_result(
    outbox: &Outbox,
    central: EvmCentralResult<'_>,
) -> Result<(), TxEngineError> {
    let result = serde_json::json!({
        "schema": "bloom.evm_execution_result.v1",
        "action_id": central.action_id,
        "state": central.state.dirname(),
        "outcome": central.outcome,
        "action_kind": central.action_kind,
        "tx_hash": format!("{:#x}", central.tx_hash),
        "nonce": central.nonce,
        "signing_hash": format!("{:#x}", central.signing_hash),
        "created_ms": now_ms(),
    });
    let mut status = central_status(outbox, central.action_id, central.state)?.unwrap_or_default();
    status.insert("action_id".into(), serde_json::json!(central.action_id));
    status.insert("state".into(), serde_json::json!(central.state.dirname()));
    status.insert("outcome".into(), serde_json::json!(central.outcome));
    status.insert(
        "tx_hash".into(),
        serde_json::json!(format!("{:#x}", central.tx_hash)),
    );
    status.insert("action_kind".into(), serde_json::json!(central.action_kind));
    outbox.write_central_action_artifact(
        central.action_id,
        central.state,
        "result.json",
        &serde_json::to_vec_pretty(&result).unwrap(),
    )?;
    outbox.write_central_action_artifact(
        central.action_id,
        central.state,
        "status.json",
        &serde_json::to_vec_pretty(&status).unwrap(),
    )?;
    Ok(())
}

fn central_status(
    outbox: &Outbox,
    action_id: &str,
    state: OutboxState,
) -> Result<Option<serde_json::Map<String, serde_json::Value>>, TxEngineError> {
    Ok(outbox
        .read_central_action_artifact(action_id, state, "status.json")?
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
}

/// Rebuild a sent row's central result when a crash interrupted
/// `write_central_evm_result`. The result is written before the status, so a
/// status naming the wallet's hash means both are current; an older hash
/// (from before a fee replacement) is rebuilt. Without a recorded hash and
/// the broadcast attempt that produced it, nothing is inferred.
pub(crate) fn repair_central_evm_result(
    outbox: &Outbox,
    entry: &crate::outbox::OutboxEntry,
) -> Result<(), TxEngineError> {
    let staged = &entry.staged;
    let (Some(action_id), Some(hash)) = (staged.action_id.as_deref(), staged.tx_hash.as_deref())
    else {
        return Ok(());
    };
    if central_status(outbox, action_id, OutboxState::Sent)?.is_some_and(|status| {
        status
            .get("tx_hash")
            .and_then(|v| v.as_str())
            .is_some_and(|central| central.eq_ignore_ascii_case(hash))
    }) {
        return Ok(());
    }
    for (kind, action_kind) in [
        (BroadcastAttemptKind::Confirm, EvmOutboxActionKind::Confirm),
        (
            BroadcastAttemptKind::Replacement,
            EvmOutboxActionKind::Replace,
        ),
    ] {
        if outbox
            .read_broadcast_attempt(entry, kind)?
            .is_some_and(|attempt| attempt.tx_hash.eq_ignore_ascii_case(hash))
        {
            return write_central_evm_result(
                outbox,
                EvmCentralResult {
                    action_id,
                    state: OutboxState::Sent,
                    outcome: "sent",
                    tx_hash: parse_tx_hash(hash)?,
                    nonce: staged.nonce,
                    signing_hash: &TxEngine::unsigned_signing_hash(&unsigned_evm_tx(staged)?),
                    action_kind: action_kind.action_kind(),
                },
            );
        }
    }
    Ok(())
}

/// The unsigned EVM transaction a staged plan signs.
fn unsigned_evm_tx(staged: &StagedTx) -> Result<UnsignedEvmTx, TxEngineError> {
    let _from: Address = staged
        .from
        .parse()
        .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))?;
    let destination = staged.transaction_kind().map_err(TxEngineError::Address)?;
    let value: U256 = staged
        .value_wei
        .parse()
        .map_err(|_| TxEngineError::Amount("value_wei".into()))?;
    let data = decode_data(&staged.data_hex)?;

    if staged.gas_price.is_some() {
        let gp: u128 = staged
            .gas_price
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(1_000_000_000);
        Ok(UnsignedEvmTx::Legacy(TxLegacy {
            chain_id: Some(staged.chain_id),
            nonce: staged.nonce,
            gas_price: gp,
            gas_limit: staged.gas_limit,
            to: destination,
            value,
            input: data,
        }))
    } else {
        let max_fee: u128 = staged
            .max_fee_per_gas
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(2_000_000_000);
        let prio: u128 = staged
            .max_priority_fee_per_gas
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(1_000_000);
        Ok(UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: prio,
            to: destination,
            value,
            access_list: AccessList::default(),
            input: data,
        }))
    }
}

/// SHA-256 of a staged transaction's exact signing preimage: the identity a
/// batch signing state records for each child it signs.
pub(crate) fn staged_payload_digest(staged: &StagedTx) -> Option<Digest32> {
    let unsigned = unsigned_evm_tx(staged).ok()?;
    Some(Digest32::from_bytes(
        sha2::Sha256::digest(TxEngine::unsigned_signing_preimage(&unsigned)).into(),
    ))
}

fn decode_data(s: &str) -> Result<Bytes, TxEngineError> {
    let s = s.trim();
    if s.is_empty() || s == "0x" {
        return Ok(Bytes::new());
    }
    let s = s.strip_prefix("0x").unwrap_or(s);
    let v = hex::decode(s).map_err(|e| TxEngineError::Data(e.to_string()))?;
    Ok(Bytes::from(v))
}

/// Guard against `cast to-bytes32 <address>` (which right-pads with 12 zero
/// bytes) when raw calldata invokes Circle CCTP `depositForBurn*`.
fn reject_right_padded_cctp_recipient(bytes: &[u8]) -> Result<(), TxEngineError> {
    use bloom_tools::abi::looks_like_right_padded_address;
    const DEPOSIT_FOR_BURN: [u8; 4] = [0x6f, 0xd3, 0x50, 0x4e];
    const DEPOSIT_FOR_BURN_WITH_CALLER: [u8; 4] = [0xf8, 0x56, 0xdd, 0xb6];
    const DEPOSIT_FOR_BURN_V2: [u8; 4] = [0x8e, 0x02, 0x50, 0xee];
    const DEPOSIT_FOR_BURN_WITH_HOOK: [u8; 4] = [0x77, 0x9b, 0x43, 0x2d];

    if bytes.len() < 100 {
        return Ok(());
    }
    let selector = &bytes[..4];
    let has_destination_caller = selector == DEPOSIT_FOR_BURN_WITH_CALLER
        || selector == DEPOSIT_FOR_BURN_V2
        || selector == DEPOSIT_FOR_BURN_WITH_HOOK;
    if selector == DEPOSIT_FOR_BURN || has_destination_caller {
        if looks_like_right_padded_address(&bytes[68..100]) {
            return Err(TxEngineError::Call(
                "depositForBurn mintRecipient looks like a right-padded 20-byte address \
                 (12 trailing zero bytes, e.g. from `cast to-bytes32`). Use `kind: \"call\"` \
                 with the 20-byte 0x address (Bloom left-pads it), or left-pad with 12 leading zero bytes"
                    .into(),
            ));
        }
        if has_destination_caller
            && bytes.len() >= 164
            && looks_like_right_padded_address(&bytes[132..164])
        {
            return Err(TxEngineError::Call(
                "depositForBurn destinationCaller looks like a right-padded 20-byte address \
                 (12 trailing zero bytes, e.g. from `cast to-bytes32`). Use `kind: \"call\"` \
                 with the 20-byte 0x address (Bloom left-pads it), or left-pad with 12 leading zero bytes"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn outbox_action_id(staged: &StagedTx, action_kind: EvmOutboxActionKind) -> String {
    match action_kind {
        EvmOutboxActionKind::Confirm => staged
            .action_id
            .clone()
            .unwrap_or_else(|| format!("{}:{}", staged.chain_id, staged.id)),
        EvmOutboxActionKind::Replace => format!("{}:{}:replace", staged.chain_id, staged.id),
        EvmOutboxActionKind::Cancel => cancel_action_id(staged),
    }
}

/// The signing action id of `bloom wallet cancel` for `staged`.
pub fn cancel_action_id(staged: &StagedTx) -> String {
    format!("{}:{}:cancel", staged.chain_id, staged.id)
}

/// True when the node answered with a validation error for these exact
/// bytes, so it did not accept them. Timeouts and transport failures are
/// not proof of rejection and stay ambiguous.
fn node_rejected_before_acceptance(error: &ChainError) -> bool {
    let message = error.to_string().to_ascii_lowercase();
    message.contains("error response")
        && [
            "underpriced",
            "fee cap less than block base fee",
            "max fee per gas less than block base fee",
            "insufficient funds",
        ]
        .iter()
        .any(|reason| message.contains(reason))
}

fn parse_tx_hash(hash: &str) -> Result<B256, TxEngineError> {
    hash.parse()
        .map_err(|e: alloy::hex::FromHexError| TxEngineError::Address(e.to_string()))
}

async fn chain_knows_tx(chain: &ChainClient, hash: B256) -> Result<bool, TxEngineError> {
    Ok(chain.tx_by_hash(hash).await?.is_some() || chain.receipt(hash).await?.is_some())
}

/// The broadcast marker a signing lineage's action writes once its signature
/// has been collected; see [`outbox_action_id`].
fn signing_action_broadcast_kind(action_id: &str) -> BroadcastAttemptKind {
    if action_id.ends_with(":replace") {
        BroadcastAttemptKind::Replacement
    } else if action_id.ends_with(":cancel") {
        BroadcastAttemptKind::CancelReplacement
    } else {
        BroadcastAttemptKind::Confirm
    }
}

/// The write that resumes a signing lineage's action on its pending entry.
fn retry_instruction(action_id: &str) -> &'static str {
    match signing_action_broadcast_kind(action_id) {
        BroadcastAttemptKind::Replacement => {
            "write the same fee pair (replacement_request.json) to this entry's replace control again"
        }
        BroadcastAttemptKind::CancelReplacement => {
            "write cancel to this entry's cancel control again"
        }
        BroadcastAttemptKind::Confirm => "write confirm to this entry's confirm control again",
    }
}

fn f64_to_micro_usd(v: f64) -> Option<i128> {
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    let micro = (v * 1_000_000.0).round();
    if micro > i128::MAX as f64 {
        None
    } else {
        Some(micro as i128)
    }
}

#[allow(clippy::too_many_arguments)]
fn insufficient_native_funds_check(
    account: &str,
    chain: &str,
    native_symbol: &str,
    native_decimals: u8,
    available: U256,
    value: U256,
    gas_limit: u64,
    fee_cap_per_gas: u128,
) -> Option<bloom_proto::PolicyCheck> {
    let gas_budget = U256::from(gas_limit).saturating_mul(U256::from(fee_cap_per_gas));
    let required = value.saturating_add(gas_budget);
    if available >= required {
        return None;
    }

    let available_display = bloom_proto::format_units(available, native_decimals);
    let required_display = bloom_proto::format_units(required, native_decimals);
    let value_display = bloom_proto::format_units(value, native_decimals);
    let gas_display = bloom_proto::format_units(gas_budget, native_decimals);
    Some(bloom_proto::PolicyCheck::hard(
        "balance.native_funds",
        bloom_proto::PolicyOutcome::Deny,
        format!(
            "account {account} has {available_display} {native_symbol} on {chain}; \
             requires up to {required_display} {native_symbol} \
             ({value_display} value + {gas_display} gas at the staged fee cap). \
             Fund the account and restage this transaction before approving."
        ),
    ))
}

/// Approve amount: accepts `"max"` (alias for 2^256 - 1) or a decimal
/// integer string in raw token units. Unlimited approval must be explicit.
fn parse_approve_amount(s: &str) -> Result<U256, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err(
            "amount is required: use raw token units, 0 to revoke, or max for unlimited".into(),
        );
    }
    if t.eq_ignore_ascii_case("max") {
        return Ok(U256::MAX);
    }
    U256::from_str_radix(t, 10).map_err(|e| format!("invalid uint256 '{s}': {e}"))
}

fn is_plan_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn quote_plan_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if is_plan_unsafe_char(c) {
            out.extend(c.escape_unicode());
        } else if matches!(c, '"' | '\\') {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// One `call` argument for the plan's `Call:` line. A struct or array shows
/// each field, so a long one never hides the recipient or amounts after it.
/// Each value is capped at 80 characters, and one holding control, Unicode
/// line-separator, or bidi format characters is quoted and escaped, so none
/// can add or reorder lines in plan.md.
fn call_argument_for_type(
    arg: &serde_json::Value,
    ty: Option<&alloy::dyn_abi::DynSolType>,
) -> String {
    use alloy::dyn_abi::DynSolType;
    if let (Some(DynSolType::FixedBytes(32)), serde_json::Value::String(s)) = (ty, arg) {
        let hex_part = s.trim().strip_prefix("0x").unwrap_or(s.trim());
        if let Ok(bytes) = hex::decode(hex_part)
            && bytes.len() == 20
        {
            return format!("0x000000000000000000000000{}", hex::encode(bytes));
        }
    }
    let text = match arg {
        serde_json::Value::Array(items) => {
            let items: Vec<String> = match ty {
                Some(DynSolType::Tuple(tys)) => items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| call_argument_for_type(item, tys.get(i)))
                    .collect(),
                Some(DynSolType::Array(inner) | DynSolType::FixedArray(inner, _)) => items
                    .iter()
                    .map(|item| call_argument_for_type(item, Some(inner.as_ref())))
                    .collect(),
                _ => items
                    .iter()
                    .map(|item| call_argument_for_type(item, None))
                    .collect(),
            };
            return format!("[{}]", items.join(", "));
        }
        serde_json::Value::String(text) if !text.chars().any(is_plan_unsafe_char) => text.clone(),
        serde_json::Value::String(text) => quote_plan_string(text),
        other => other.to_string(),
    };
    match text.char_indices().nth(80) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text,
    }
}

/// An ERC-20 approve's plan line: the allowance it sets beside the one it
/// replaces, so neither needs reading from the chain. Best effort: `None`
/// when the token cannot be read.
async fn approve_action(
    chain: &ChainClient,
    owner: Address,
    token: Option<Address>,
    data_hex: &str,
) -> Option<String> {
    let call =
        IERC20::approveCall::abi_decode(&hex::decode(data_hex.trim_start_matches("0x")).ok()?)
            .ok()?;
    let token = token?;
    let decimals = chain.erc20_decimals(token).await.ok()??;
    // The token contract chooses its symbol: show it only when it cannot
    // pass for plan text (a newline could forge a line), else the address.
    let symbol = match chain.erc20_symbol(token).await {
        Ok(Some(symbol))
            if (1..=16).contains(&symbol.len())
                && symbol
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
        {
            symbol
        }
        _ => short_addr_label(&token),
    };
    let now = chain
        .erc20_allowance(token, owner, call.spender)
        .await
        .ok()??;
    let shown = |amount: U256| match amount {
        U256::MAX => format!("unlimited {symbol}"),
        amount => format!("{} {symbol}", bloom_proto::format_units(amount, decimals)),
    };
    Some(format!(
        "Action: Allow {} to spend {} (allowance now {})\n",
        bloom_proto::checksum_address(&call.spender),
        shown(call.amount),
        shown(now)
    ))
}

/// Pull the `spender` argument out of an `approve(address,uint256)`
/// calldata blob. Returns `None` if the buffer doesn't decode as an
/// approve call — the caller treats that as "no spender hint" and
/// policy contexts fall back to the default recipient.
fn decode_approve_spender(data: &[u8]) -> Option<Address> {
    match IERC20::approveCall::abi_decode(data) {
        Ok(c) => Some(c.spender),
        Err(e) => {
            debug!(
                error = %e,
                data_len = data.len(),
                "tx.decode_approve_spender_failed"
            );
            None
        }
    }
}

/// Pull the exact allowance out of an `approve(address,uint256)` calldata
/// blob. Failure is intentionally represented as `None`; the sealed subject
/// then remains review-only without inventing an approval amount.
fn decode_nft_recipient(data: &[u8]) -> Option<Address> {
    let e_721 = match INftWrite721::safeTransferFromCall::abi_decode(data) {
        Ok(c) => return Some(c.to),
        Err(e) => e,
    };
    let e_1155 = match INftWrite1155::safeTransferFromCall::abi_decode(data) {
        Ok(c) => return Some(c.to),
        Err(e) => e,
    };
    let e_legacy = match INftWrite721::transferFromCall::abi_decode(data) {
        Ok(c) => return Some(c.to),
        Err(e) => e,
    };
    debug!(
        data_len = data.len(),
        err_721 = %e_721,
        err_1155 = %e_1155,
        err_legacy = %e_legacy,
        "tx.decode_nft_recipient_no_match"
    );
    None
}

/// Pull the operator out of an ERC-721 `approve(address,uint256)`
/// calldata blob (ABI-distinct from ERC-20's `approve(address,uint256)`
/// — both selectors are `0x095ea7b3`, so we use the field name `to`
/// rather than `spender` to match the NFT shape).
fn decode_nft_approve_operator(data: &[u8]) -> Option<Address> {
    match INftWrite721::approveCall::abi_decode(data) {
        Ok(c) => Some(c.to),
        Err(e) => {
            debug!(
                error = %e,
                data_len = data.len(),
                "tx.decode_nft_approve_operator_failed"
            );
            None
        }
    }
}

/// Stringify an `NftKind` for plan/audit display.
fn nft_kind_label(kind: NftKind) -> String {
    match kind {
        NftKind::Erc721 => "erc721".into(),
        NftKind::Erc1155 => "erc1155".into(),
        NftKind::Unknown => "unknown".into(),
    }
}

/// Best-effort `ERC-721 symbol()` lookup, falling back to the empty
/// string. Failure to resolve must never block staging — the plan
/// renders the bare contract address in that case.
async fn best_effort_nft_symbol(chain: &ChainClient, contract: Address) -> String {
    match chain.erc721_symbol(contract).await {
        Ok(Some(s)) if !s.is_empty() => s,
        Ok(Some(_)) => {
            debug!(%contract, "tx.nft_symbol_empty");
            String::new()
        }
        Ok(None) => {
            debug!(%contract, "tx.nft_symbol_absent");
            String::new()
        }
        Err(e) => {
            debug!(%contract, error = %e, "tx.nft_symbol_failed");
            String::new()
        }
    }
}

/// Decimal or `0x`-hex `uint256` parser shared by NFT calldata helpers.
fn parse_u256(s: &str) -> Result<U256, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty".into());
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return U256::from_str_radix(hex, 16).map_err(|e| format!("invalid hex uint256: {e}"));
    }
    U256::from_str_radix(t, 10).map_err(|e| format!("invalid uint256 '{s}': {e}"))
}

/// The label a plan shows for a token named by address: the curated
/// registry's symbol for a listed token, and the short address otherwise. A
/// contract's own `symbol()` is its claim about itself, and any contract can
/// answer "USDC", so it never labels an amount an owner reads.
fn address_hint_symbol(chain_id: u64, addr: Address) -> String {
    known_token(chain_id, addr)
        .map(|known| known.symbol.to_string())
        .unwrap_or_else(|| short_addr_label(&addr))
}

fn short_addr_label(a: &Address) -> String {
    let s = format!("{a:#x}");
    if s.len() > 10 {
        format!("{}…{}", &s[..6], &s[s.len() - 4..])
    } else {
        s
    }
}

/// Base units of an ERC-20 `amount` as an outbox body writes it, and the
/// human figure a plan prints. A caller who wrote base units gave the
/// unscaled integer; scaling it back keeps the two from disagreeing by a
/// factor of 10^decimals in front of an owner. Staging and simulation share
/// it, so the same body means the same transfer in both.
pub fn token_amount_base_units(
    amount: &str,
    decimals: u8,
    symbol: &str,
) -> Result<(U256, String), TxEngineError> {
    let parsed = parse_amount(amount).map_err(|e| TxEngineError::Amount(e.to_string()))?;
    // A native metric unit (wei/gwei/eth) on an ERC-20 amount is ambiguous:
    // it would be silently rescaled by token decimals. Reject it and point
    // at the unambiguous forms. A bare number is a human token amount.
    if parsed.explicit_unit && parsed.is_native() {
        return Err(TxEngineError::Amount(format!(
            "'{amount}' uses a native unit ('{}') for an ERC-20 token; write a human \
             amount like '10 {symbol}' or raw base units like '10000000 base'",
            parsed.unit
        )));
    }
    // `base` means the number is already in token base units.
    let scale = if parsed.unit == "base" { 0 } else { decimals };
    let base =
        parse_units(&parsed.number, scale).map_err(|e| TxEngineError::Amount(e.to_string()))?;
    let display = if parsed.unit == "base" {
        bloom_proto::format_units(base, decimals)
    } else {
        parsed.number
    };
    Ok((base, display))
}

/// The curated registry entry for `addr` on exactly `chain_id`, if any.
///
/// This one lookup decides both whether Bloom treats a contract as a token,
/// which gives a transfer-shaped Petal call typed treatment, and which symbol
/// plans and policy see, so the two cannot drift apart. It reads the token
/// list Broker also compiles in, so the symbol matches the one Broker names
/// on the approval page. A contract cannot put itself in the registry, and no
/// chain borrows another chain's list: a chain id does not prove what a node
/// forked. A node reporting 31337 may be a plain Anvil, an Anvil fork started
/// with `--chain-id 31337`, or a Hardhat fork, and the id says nothing about
/// what is deployed. A fork that keeps its source chain's id reads that
/// chain's list; a chain with no entries of its own has no curated tokens.
pub fn known_token(chain_id: u64, addr: Address) -> Option<&'static bloom_broker_api::KnownToken> {
    let addr = format!("{addr:#x}");
    bloom_broker_api::tokens_on(chain_id).find(|known| known.address.eq_ignore_ascii_case(&addr))
}

/// Resolve an ERC-20 symbol to its address in the token list for exactly
/// `chain_id`, as `known_token` reads it. An ambiguous symbol resolves to
/// nothing. A caller can always pass a 0x address explicitly.
fn lookup_known_token(chain_id: u64, symbol_upper: &str) -> Option<&'static str> {
    let hit = bloom_broker_api::token_by_symbol(chain_id, symbol_upper)
        .map(|token| token.address.as_str());
    if hit.is_none() {
        debug!(chain_id, symbol = symbol_upper, "tx.known_token_miss");
    }
    hit
}

const _PARSE_UNITS: fn(&str, u8) -> Result<U256, bloom_proto::units::UnitError> = parse_units;

#[cfg(test)]
mod tests {
    #[test]
    fn explicit_approval_amounts_and_simulation_guidance() {
        for amount in ["", " ", "1.5", "-1"] {
            assert!(super::parse_approve_amount(amount).is_err());
        }
        assert_eq!(super::parse_approve_amount("0").unwrap(), U256::ZERO);
        assert_eq!(super::parse_approve_amount("max").unwrap(), U256::MAX);
        assert_eq!(super::parse_approve_amount("123").unwrap(), U256::from(123));
        let error = super::TxEngineError::SimulationReverted {
            reason: "contract paused".into(),
        }
        .to_string();
        assert!(error.contains("contract paused"));
        assert!(error.contains("inspect the request"));
        assert!(!error.contains("override"));
    }
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    use super::*;
    use bloom_broker_api::{
        ApprovalPrepareState, ApprovalPublicStatus, Base64UrlBytes, KeyPublic, KeyRef, KeyRole,
        KeySpec, MachineBrokerRequest, MachineBrokerResponse, MachineBrokerService,
        NormalizedSignature, OperationPublicStatus, ProvenanceCatalog, ProvenanceFeeAsset,
        ProvenanceOperationClass, ServiceFuture, SigningPayloads, SigningResult,
        WalletAccountsPublic, WalletPublic, WalletSeedProfile,
    };
    use bloom_proto::TxStatus;

    const TEST_SIGNER_ADDRESS: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

    struct TriadBrokerFixture {
        active: AtomicBool,
        approval_terminal: parking_lot::Mutex<Option<ApprovalLifecycleState>>,
        deny_sign: parking_lot::Mutex<Option<ProtocolErrorCode>>,
        /// Forces `operation.status` to report a terminal state instead of
        /// `Succeeded`, which is how a dispatched row learns its signing
        /// operation died.
        operation_terminal: parking_lot::Mutex<Option<OperationState>>,
        lose_sign_response_once: AtomicBool,
        corrupt_status_result: AtomicBool,
        completed_result: parking_lot::Mutex<Option<SigningResult>>,
        requests: parking_lot::Mutex<Vec<MachineBrokerRequest>>,
        key_ref: KeyRef,
        /// When non-empty the wallet is BIP-39: no root key, and these are
        /// its active derived EVM children with their projected addresses.
        derived: Vec<(KeyRef, String)>,
    }

    impl MachineBrokerService for TriadBrokerFixture {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                self.requests.lock().push(request.clone());
                match request {
                    MachineBrokerRequest::WalletGetPublic(request) => {
                        let (root_key_ref, key_refs) = if self.derived.is_empty() {
                            (Some(self.key_ref.clone()), vec![self.key_ref.clone()])
                        } else {
                            (
                                None,
                                self.derived.iter().map(|(key, _)| key.clone()).collect(),
                            )
                        };
                        Ok(MachineBrokerResponse::WalletGetPublic(WalletPublic {
                            wallet_id: request.wallet_id,
                            wallet_kind: Token::new("local").unwrap(),
                            root_key_ref,
                            key_refs,
                            policy_version: DecimalU64::new(1),
                            policy_digest: Digest32::from_bytes([7; 32]),
                            wallet_revocation_epoch: DecimalU64::new(0),
                        }))
                    }
                    MachineBrokerRequest::WalletAccounts(request) => Ok(
                        MachineBrokerResponse::WalletAccounts(WalletAccountsPublic {
                            wallet_id: request.wallet_id,
                            seed_profile: WalletSeedProfile::Bip39MulticurveV1,
                            accounts: self
                                .derived
                                .iter()
                                .map(|(key, address)| derived_evm_account(key, address))
                                .collect(),
                        }),
                    ),
                    MachineBrokerRequest::KeyGetPublic(request)
                        if request.key_ref == self.key_ref
                            || self.derived.iter().any(|(key, _)| key == &request.key_ref) =>
                    {
                        let role = if self.derived.is_empty() {
                            KeyRole::WalletRoot
                        } else {
                            KeyRole::Derived
                        };
                        Ok(MachineBrokerResponse::KeyGetPublic(KeyPublic {
                            key_ref: request.key_ref,
                            role,
                            canonical_public_key: Base64UrlBytes::from_bytes(&[3; 33]),
                            addresses: Vec::new(),
                            supported_crypto_suites: vec![
                                CryptoSuite::Secp256k1Keccak256Recoverable,
                            ],
                        }))
                    }
                    MachineBrokerRequest::SealedApprovalPrepare(request) => {
                        if request.evm_review_payloads.is_empty() {
                            return Err(bloom_broker_api::ProtocolError::new(
                                ProtocolErrorCode::BackendInvalidRequest,
                                "native EVM approval requires review payloads",
                            ));
                        }
                        Ok(MachineBrokerResponse::SealedApprovalPrepare(
                            bloom_broker_api::SealedApprovalPrepareResponse {
                                approval_id: request.terms.approval_id()?,
                                state: ApprovalPrepareState::AwaitingCeremony,
                                ceremony_url: "http://localhost:18734/ceremony/triad-test-secret"
                                    .into(),
                                ceremony_expires_at_ms: request.terms.expires_at_ms,
                                review_manifest_digest: Digest32::from_bytes([8; 32]),
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalStatus(request) => {
                        let state = if self.completed_result.lock().is_some() {
                            ApprovalLifecycleState::Exhausted
                        } else if let Some(state) = *self.approval_terminal.lock() {
                            state
                        } else if self.active.load(Ordering::SeqCst) {
                            ApprovalLifecycleState::Active
                        } else {
                            ApprovalLifecycleState::AwaitingCeremony
                        };
                        let awaiting = state == ApprovalLifecycleState::AwaitingCeremony;
                        Ok(MachineBrokerResponse::SealedApprovalStatus(
                            ApprovalPublicStatus {
                                approval_id: request.id,
                                wallet_id: Token::new("alice").unwrap(),
                                state,
                                effective_claim_assurance: None,
                                ceremony_url: awaiting.then(|| {
                                    "http://localhost:18734/ceremony/triad-test-secret".into()
                                }),
                                ceremony_expires_at_ms: awaiting
                                    .then(|| DecimalU64::new((now_ms() as u64) + 60_000)),
                            },
                        ))
                    }
                    MachineBrokerRequest::OperationStatus(request) => {
                        if let Some(state) = *self.operation_terminal.lock() {
                            let operation_digest = self
                                .completed_result
                                .lock()
                                .as_ref()
                                .filter(|result| result.operation_id == request.operation_id)
                                .map(|result| result.operation_digest.clone())
                                .unwrap_or_else(|| Digest32::from_bytes([11; 32]));
                            return Ok(MachineBrokerResponse::OperationStatus(
                                OperationPublicStatus {
                                    operation_id: request.operation_id,
                                    operation_digest,
                                    state,
                                    result: None,
                                    error: None,
                                },
                            ));
                        }
                        let mut result = self.completed_result.lock().clone().ok_or_else(|| {
                            bloom_broker_api::ProtocolError::new(
                                ProtocolErrorCode::ApprovalNotFound,
                                "operation not found",
                            )
                        })?;
                        if self.corrupt_status_result.load(Ordering::SeqCst) {
                            result.operation_id = OperationId::from_bytes([222; 32]);
                        }
                        Ok(MachineBrokerResponse::OperationStatus(
                            OperationPublicStatus {
                                operation_id: request.operation_id,
                                operation_digest: result.operation_digest.clone(),
                                state: OperationState::Succeeded,
                                result: Some(result),
                                error: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::SigningSign(request) => {
                        if let Some(code) = *self.deny_sign.lock() {
                            return Err(bloom_broker_api::ProtocolError::new(
                                code,
                                "simulated Broker refusal before any signing",
                            ));
                        }
                        let SigningPayloads::Single { payload } = &request.payloads else {
                            panic!("fixture expects one exact payload");
                        };
                        let hash = alloy::primitives::keccak256(payload.decode());
                        let signature = test_signing::sign_hash(&hash);
                        let result = SigningResult {
                            operation_id: request.operation_id,
                            operation_digest: request.operation_digest,
                            signatures: vec![NormalizedSignature {
                                crypto_suite: request.crypto_suite,
                                bytes: Base64UrlBytes::from_bytes(&signature.as_bytes()),
                            }],
                            signer_receipt_digest: Digest32::from_bytes([9; 32]),
                            broker_receipt_digest: Digest32::from_bytes([10; 32]),
                        };
                        *self.completed_result.lock() = Some(result.clone());
                        if self.lose_sign_response_once.swap(false, Ordering::SeqCst) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                ProtocolErrorCode::ServiceUnavailable,
                                "simulated local response loss after Broker commit",
                            ));
                        }
                        Ok(MachineBrokerResponse::SigningSign(result))
                    }
                    MachineBrokerRequest::SigningSignBatch(request) => {
                        if let Some(code) = *self.deny_sign.lock() {
                            return Err(bloom_broker_api::ProtocolError::new(
                                code,
                                "simulated Broker refusal before any batch signing",
                            ));
                        }
                        let SigningPayloads::Batch { children } = &request.payloads else {
                            panic!("fixture expects an exact payload batch");
                        };
                        let signatures = children
                            .iter()
                            .map(|payload| {
                                test_signing::normalized_signature(
                                    &payload.decode(),
                                    request.crypto_suite,
                                )
                            })
                            .collect();
                        let result = SigningResult {
                            operation_id: request.operation_id,
                            operation_digest: request.operation_digest,
                            signatures,
                            signer_receipt_digest: Digest32::from_bytes([9; 32]),
                            broker_receipt_digest: Digest32::from_bytes([10; 32]),
                        };
                        *self.completed_result.lock() = Some(result.clone());
                        if self.lose_sign_response_once.swap(false, Ordering::SeqCst) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                ProtocolErrorCode::ServiceUnavailable,
                                "simulated local batch response loss after Broker commit",
                            ));
                        }
                        Ok(MachineBrokerResponse::SigningSignBatch(result))
                    }
                    MachineBrokerRequest::CeremonyCancel(request) => {
                        *self.approval_terminal.lock() = Some(ApprovalLifecycleState::Cancelled);
                        Ok(MachineBrokerResponse::CeremonyCancel(
                            bloom_broker_api::CeremonyPublicStatus {
                                ceremony_id: Digest32::from_bytes([12; 32]),
                                ceremony_kind: bloom_broker_api::CeremonyKind::SealedApproval,
                                operation_id: OperationId::new(request.id.as_str().to_owned())?,
                                state: bloom_broker_api::CeremonyState::Cancelled,
                                expires_at_ms: DecimalU64::new(0),
                                ceremony_url: None,
                                receipt_digest: None,
                            },
                        ))
                    }
                    other => panic!("unexpected triad fixture request: {other:?}"),
                }
            })
        }
    }

    fn system_record(operation_class: &str, signature_byte: u8) -> ProvenanceRecord {
        ProvenanceRecord {
            subject: ProvenanceSubject::System {
                component_id: Token::new("bloom-machine").unwrap(),
                operation_class: Token::new(operation_class).unwrap(),
            },
            publisher: Token::new("bloom-installer").unwrap(),
            petal_lineage: None,
            operation_classes: vec![ProvenanceOperationClass {
                operation_class: Token::new(operation_class).unwrap(),
                fee_asset: Some(ProvenanceFeeAsset {
                    chain: Token::new("ethereum").unwrap(),
                    asset: "native".into(),
                }),
            }],
            installer_key_id: Token::new("installer-key").unwrap(),
            installer_signature: Base64UrlBytes::from_bytes(&[signature_byte; 64]),
        }
    }

    fn triad_catalog() -> ProvenanceCatalog {
        ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![
                system_record("transaction.confirm", 11),
                system_record("transaction.cancel", 12),
            ],
        }
    }

    fn triad_key_ref() -> KeyRef {
        KeyRef {
            backend: Token::new("local").unwrap(),
            backend_instance: Token::new("local-default").unwrap(),
            locator: "fixture-key".into(),
            key_spec: KeySpec::Secp256k1,
            public_key_fingerprint: Digest32::from_bytes([12; 32]),
            derivation: None,
        }
    }

    /// The derived EVM child at account `number`, as `wallet.accounts` names it.
    fn derived_evm_key_ref(number: u32) -> KeyRef {
        let path = format!("m/44'/60'/0'/0/{number}");
        KeyRef {
            backend: Token::new("local").unwrap(),
            backend_instance: Token::new("alice").unwrap(),
            locator: path.clone(),
            key_spec: KeySpec::Secp256k1,
            public_key_fingerprint: Digest32::from_bytes(
                sha2::Sha256::digest(vec![number as u8 + 0x40; 88]).into(),
            ),
            derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref: Token::new("alice").unwrap(),
                profile: bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                path,
            }),
        }
    }

    fn derived_evm_account(
        key_ref: &KeyRef,
        address: &str,
    ) -> bloom_broker_api::DerivedAccountPublic {
        let Some(bloom_broker_api::DerivationRef::Bip39Multicurve { path, .. }) =
            &key_ref.derivation
        else {
            panic!("fixture derived keys carry a BIP-39 derivation");
        };
        let number: u8 = path.rsplit('/').next().unwrap().parse().unwrap();
        let spki = vec![number + 0x40; 88];
        bloom_broker_api::DerivedAccountPublic {
            key_ref: key_ref.clone(),
            wallet_seed_profile: WalletSeedProfile::Bip39MulticurveV1,
            derivation_profile: bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            path: path.clone(),
            canonical_public_key: Base64UrlBytes::from_bytes(&spki),
            public_key_encoding: bloom_broker_api::PublicKeyEncoding::Secp256k1SpkiDer,
            public_key_fingerprint: key_ref.public_key_fingerprint.clone(),
            supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            chain_projections: vec![bloom_broker_api::ChainAccountProjection {
                chain_family: Token::new("evm").unwrap(),
                caip2: "eip155:31337".into(),
                caip10: format!("eip155:31337:{address}"),
                address: address.to_owned(),
                address_encoding: bloom_broker_api::AddressEncoding::Hex0x,
            }],
            lifecycle: bloom_broker_api::AccountLifecycleState::Active,
        }
    }

    #[derive(Clone, Default)]
    struct RecordingOracle {
        calls: Arc<parking_lot::Mutex<Vec<(String, String)>>>,
        usd_micro: i128,
        age_ms: u64,
        max_age_ms: u64,
    }

    #[async_trait::async_trait]
    impl crate::PriceOracle for RecordingOracle {
        async fn quote_usd(
            &self,
            asset_id: &str,
            amount_base_units: &str,
            _asset_decimals: u8,
            now_ms: u64,
        ) -> Result<bloom_proto::ValuationQuote, bloom_proto::ValuationError> {
            self.calls
                .lock()
                .push((asset_id.to_string(), amount_base_units.to_string()));
            let fetched_at_ms = now_ms.saturating_sub(self.age_ms).max(1);
            Ok(bloom_proto::ValuationQuote {
                asset_id: asset_id.to_string(),
                amount_base_units: amount_base_units.to_string(),
                usd_micro: self.usd_micro,
                source: "test-oracle".into(),
                quote_timestamp_ms: fetched_at_ms,
                fetched_at_ms,
                max_age_ms: self.max_age_ms,
                confidence_ppm: None,
                stablecoin_assumption: false,
            })
        }
    }

    /// A small JSON-RPC fixture for stage() tests. Keeping this local to the
    /// tx crate makes the valuation tests independent of a running node and
    /// exercises the complete chain/session/nonce/gas/balance path.
    async fn spawn_stage_rpc(include_code: bool) -> String {
        spawn_queued_rpc(stage_rpc_responses(include_code)).await
    }

    /// Serve one queued result per method, in order. Tests that stage several
    /// transactions against one server repeat the queues they consume. An
    /// entry prefixed `error:` is served as that JSON-RPC error object.
    async fn spawn_queued_rpc(responses: HashMap<String, Vec<String>>) -> String {
        use std::net::SocketAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let responses = Arc::new(parking_lot::Mutex::new(responses));
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let responses = responses.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::with_capacity(16 * 1024);
                    let mut chunk = [0u8; 4096];
                    let body = loop {
                        let read = match socket.read(&mut chunk).await {
                            Ok(0) => return,
                            Ok(read) => read,
                            Err(_) => return,
                        };
                        bytes.extend_from_slice(&chunk[..read]);
                        let Some(header_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let headers = String::from_utf8_lossy(&bytes[..header_end]);
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = header_end + 4;
                        while bytes.len() < body_start + content_length {
                            let read = match socket.read(&mut chunk).await {
                                Ok(0) => return,
                                Ok(read) => read,
                                Err(_) => return,
                            };
                            bytes.extend_from_slice(&chunk[..read]);
                        }
                        break String::from_utf8_lossy(
                            &bytes[body_start..body_start + content_length],
                        )
                        .to_string();
                    };

                    let request: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                    let id = request.get("id").cloned().unwrap_or(serde_json::json!(1));
                    let method = request
                        .get("method")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let result = responses.lock().get_mut(&method).and_then(|queue| {
                        if queue.is_empty() {
                            None
                        } else {
                            Some(queue.remove(0))
                        }
                    });
                    let response_body = match result {
                        Some(result) if result.starts_with("error:") => format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{}}}",
                            serde_json::to_string(&id).unwrap(),
                            &result["error:".len()..]
                        ),
                        Some(result) => format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
                            serde_json::to_string(&id).unwrap(),
                            result
                        ),
                        None => format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"unmocked method: {}\"}}}}",
                            serde_json::to_string(&id).unwrap(),
                            method
                        ),
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response_body.len(),
                        response_body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    async fn spawn_batch_rpc(fail_send_once: Option<usize>) -> String {
        use std::net::SocketAddr;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let send_count = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let send_count = send_count.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let body = loop {
                        let read = match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        bytes.extend_from_slice(&chunk[..read]);
                        let Some(header_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let headers = String::from_utf8_lossy(&bytes[..header_end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let start = header_end + 4;
                        while bytes.len() < start + length {
                            let read = match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => read,
                            };
                            bytes.extend_from_slice(&chunk[..read]);
                        }
                        break &bytes[start..start + length];
                    };
                    let request: serde_json::Value = serde_json::from_slice(body).unwrap();
                    let id = request.get("id").cloned().unwrap_or(serde_json::json!(1));
                    let method = request["method"].as_str().unwrap_or("");
                    let response = match method {
                        "eth_chainId" => {
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":"0x7a69"})
                        }
                        "eth_call" => serde_json::json!({"jsonrpc":"2.0","id":id,"result":"0x"}),
                        "eth_getTransactionCount" => {
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":"0x0"})
                        }
                        "eth_getTransactionByHash" | "eth_getTransactionReceipt" => {
                            serde_json::json!({"jsonrpc":"2.0","id":id,"result":null})
                        }
                        "eth_sendRawTransaction" => {
                            let ordinal = send_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if Some(ordinal) == fail_send_once {
                                serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"injected second-child failure"}})
                            } else {
                                let raw = request["params"][0].as_str().unwrap();
                                let raw = hex::decode(raw.trim_start_matches("0x")).unwrap();
                                let hash = alloy::primitives::keccak256(raw);
                                serde_json::json!({"jsonrpc":"2.0","id":id,"result":format!("{hash:#x}")})
                            }
                        }
                        _ => {
                            serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("unmocked method: {method}")}})
                        }
                    };
                    let body = response.to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn stage_rpc_responses(include_code: bool) -> HashMap<String, Vec<String>> {
        let zero32 = format!("0x{}", "00".repeat(32));
        let zero8 = "0x0000000000000000";
        let zero_addr = format!("0x{}", "00".repeat(20));
        let zero_bloom = format!("0x{}", "00".repeat(256));
        let block = serde_json::json!({
            "number": "0x64",
            "hash": format!("0x{}", "11".repeat(32)),
            "parentHash": zero32,
            "sha3Uncles": zero32,
            "logsBloom": zero_bloom,
            "transactionsRoot": zero32,
            "stateRoot": zero32,
            "receiptsRoot": zero32,
            "miner": zero_addr,
            "difficulty": "0x0",
            "totalDifficulty": "0x0",
            "extraData": "0x",
            "size": "0x0",
            "gasLimit": "0x0",
            "gasUsed": "0x0",
            "timestamp": "0x0",
            "uncles": [],
            "transactions": [],
            "mixHash": zero32,
            "nonce": zero8,
            "baseFeePerGas": "0x0"
        })
        .to_string();
        let mut responses = HashMap::from([
            ("eth_chainId".into(), vec!["\"0x7a69\"".into()]),
            ("eth_getBlockByNumber".into(), vec![block]),
            ("eth_getTransactionCount".into(), vec!["\"0x0\"".into()]),
            ("eth_gasPrice".into(), vec!["\"0x3b9aca00\"".into()]),
            ("eth_estimateGas".into(), vec!["\"0x5208\"".into()]),
            (
                "eth_getBalance".into(),
                vec!["\"0x3635c9adc5dea00000\"".into()],
            ),
        ]);
        if include_code {
            responses.insert("eth_getCode".into(), vec!["\"0x\"".into()]);
        }
        responses
    }

    fn stage_chain(url: &str) -> ChainClient {
        stage_chain_on(url, "anvil", 31337)
    }

    /// `stage_chain` for another configured chain. The RPC fixture must report
    /// the same id from `eth_chainId`.
    fn stage_chain_on(url: &str, name: &str, chain_id: u64) -> ChainClient {
        let spec = ChainSpec {
            name: name.into(),
            chain_id,
            rpc_urls: vec![url.into()],
            rpc_endpoints: Vec::new(),
            etherscan_api_url: None,
            display_name: None,
            native_symbol: "ETH".into(),
            native_decimals: 18,
            legacy_tx: false,
            op_stack: false,
        };
        ChainClient::new(spec).unwrap()
    }

    fn stage_fixture(
        url: &str,
        oracle: RecordingOracle,
    ) -> (TxEngine, tempfile::TempDir, HomeWritePermit, ChainClient) {
        stage_fixture_on(oracle, stage_chain(url))
    }

    fn stage_fixture_on(
        oracle: RecordingOracle,
        chain: ChainClient,
    ) -> (TxEngine, tempfile::TempDir, HomeWritePermit, ChainClient) {
        let dir = tempfile::tempdir().unwrap();
        let outbox = crate::outbox::Outbox::new(dir.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, 60_000).with_price_oracle(Arc::new(oracle));
        let permit = permit_for(&dir);
        (engine, dir, permit, chain)
    }

    /// A stage RPC fixture whose node reports Ethereum mainnet, so the curated
    /// registry has entries for it.
    async fn spawn_mainnet_stage_rpc() -> String {
        let mut responses = stage_rpc_responses(false);
        responses.insert("eth_chainId".into(), vec!["\"0x1\"".into()]);
        spawn_queued_rpc(responses).await
    }

    fn policy_with_usd_cap() -> Policy {
        let mut policy = Policy::default();
        policy.caps.per_tx_usd = Some(10_000.0);
        policy
    }

    fn under_policy_with_usd_limits() -> Policy {
        let mut policy = policy_with_usd_cap();
        policy.approval.agent_autonomy = Some(bloom_proto::AgentAutonomyMode::UnderPolicy);
        policy.limits.max_tx_usd = Some("100".into());
        policy.limits.max_day_usd = Some("100".into());
        policy
    }

    fn native_intent(value: &str, usd_hint: Option<&str>) -> RawIntent {
        RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: value.into(),
                token: None,
                amount: String::new(),
                data: None,
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: usd_hint.map(str::to_string),
        }
    }

    async fn resolve_send_on(native_symbol: &str, intent: &str) -> Result<U256, TxEngineError> {
        let mut spec = stage_chain("http://127.0.0.1:9").spec().clone();
        spec.native_symbol = native_symbol.into();
        let chain = ChainClient::new(spec).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(Outbox::new(dir.path().join("outbox")).unwrap(), 60_000);
        let body = crate::intent_parser::parse(intent).unwrap().body;
        let (_, value, data, token, _) = engine
            .resolve_intent_body(&body, &chain, 31337, None, Address::ZERO)
            .await?;
        assert_eq!((data.as_str(), token.is_none()), ("0x", true));
        Ok(value)
    }

    #[tokio::test]
    async fn the_chain_native_symbol_sends_the_native_asset() {
        let to = "0x2222222222222222222222222222222222222222";
        let pol = U256::from(10_000_000_000_000_000u64);
        for intent in [
            format!("send 0.01 POL to {to}"),
            format!("send 0.01 pol to {to}"),
            format!(r#"{{"kind":"send","to":"{to}","token":"POL","amount":"0.01"}}"#),
        ] {
            assert_eq!(
                resolve_send_on("POL", &intent).await.unwrap(),
                pol,
                "{intent}"
            );
        }
        assert_eq!(
            resolve_send_on("POL", &format!("send 10000000000000000 wei to {to}"))
                .await
                .unwrap(),
            pol
        );
        assert_eq!(
            resolve_send_on("ETH", &format!("send 0.01 ETH to {to}"))
                .await
                .unwrap(),
            pol
        );
    }

    /// The 0.4.1 ceremony case: `send 0.1 POL` on the shipped polygon chain
    /// (id 137) failed with "unknown token 'POL' on chain id 137".
    #[tokio::test]
    async fn the_default_polygon_chain_sends_pol_natively() {
        let spec = bloom_proto::config::Config::local_default().chains["polygon"].clone();
        let chain = ChainClient::new(spec).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(Outbox::new(dir.path().join("outbox")).unwrap(), 60_000);
        let to = "0x2222222222222222222222222222222222222222";
        let body = crate::intent_parser::parse(&format!("send 0.1 POL to {to}"))
            .unwrap()
            .body;
        let (_, value, data, token, _) = engine
            .resolve_intent_body(&body, &chain, 137, None, Address::ZERO)
            .await
            .unwrap();
        assert_eq!(value, U256::from(100_000_000_000_000_000u64));
        assert_eq!((data.as_str(), token.is_none()), ("0x", true));
    }

    #[tokio::test]
    async fn eth_is_refused_on_a_chain_with_another_native_asset() {
        let to = "0x2222222222222222222222222222222222222222";
        for intent in [
            format!("send 0.01 ETH to {to}"),
            format!("send 0.01 ether to {to}"),
        ] {
            let err = resolve_send_on("POL", &intent).await.unwrap_err();
            assert!(err.to_string().contains("pays in POL, not ETH"), "{err}");
        }
    }

    #[test]
    fn native_send_to_contract_is_not_typed_as_transfer() {
        let body = RawIntentBody::Send {
            to: "0x2222222222222222222222222222222222222222".into(),
            value: "1 eth".into(),
            token: None,
            amount: String::new(),
            data: None,
        };
        assert_eq!(
            classify_action_kind(&body, false, true),
            TxActionKind::ContractCall
        );
        assert_eq!(
            classify_action_kind(&body, false, false),
            TxActionKind::NativeTransfer
        );
    }

    #[test]
    fn staged_token_is_reported_to_the_broker() {
        let mut staged = fake_staged_1559("token");
        assert_eq!(reported_token(&staged), None);
        staged.token = Some(TokenRef {
            address: "0xAbCd000000000000000000000000000000000001".into(),
            symbol: "TKN".into(),
            decimals: 6,
            recipient: "0x0000000000000000000000000000000000000002".into(),
            amount: "1".into(),
            amount_base_units: None,
        });
        assert_eq!(
            reported_token(&staged),
            Some(bloom_broker_api::EvmReportedToken {
                address: "0xabcd000000000000000000000000000000000001".into(),
                symbol: "TKN".into(),
                decimals: 6,
            })
        );
    }

    /// An approve's plan shows the allowance it replaces, so a revoke needs
    /// no read of the chain before or after.
    #[tokio::test]
    async fn an_approve_plan_shows_the_allowance_it_replaces() {
        let word = |n: u64| format!("\"0x{n:064x}\"");
        let symbol = |text: &str| {
            format!(
                "\"0x{:064x}{:064x}{:0<64}\"",
                32,
                text.len(),
                hex::encode(text)
            )
        };
        // The second read names a symbol that would forge a plan line.
        let calls = vec![
            word(6),
            symbol("USDC"),
            word(1_000_000_000),
            word(6),
            symbol("X\n## Policy"),
            word(0),
        ];
        let chain =
            stage_chain(&spawn_queued_rpc(HashMap::from([("eth_call".to_owned(), calls)])).await);
        let spender: Address = "0x60e4f02b4975fbef4b951938859b7e4d5fd1372d"
            .parse()
            .unwrap();
        let data = format!(
            "0x{}",
            hex::encode(
                IERC20::approveCall {
                    spender,
                    amount: U256::ZERO
                }
                .abi_encode()
            )
        );
        let token: Address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
            .parse()
            .unwrap();
        let owner: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        assert_eq!(
            approve_action(&chain, owner, Some(token), &data)
                .await
                .as_deref(),
            Some(
                "Action: Allow 0x60E4f02b4975fbEf4b951938859B7e4d5fD1372d to spend 0 USDC (allowance now 1000 USDC)\n"
            )
        );
        // `stage` splices the line in before the plan's `Chain:` line.
        let plan = bloom_proto::PlanRender::render(&fake_staged_1559("x"), "ETH", 18);
        assert!(plan.contains("\nChain:  "), "{plan}");
        let forged = approve_action(&chain, owner, Some(token), &data)
            .await
            .unwrap();
        assert!(
            !forged.contains("## Policy") && forged.contains("0xa0b8…eb48"),
            "{forged}"
        );
    }

    /// An approve-then-spend batch on a node without `eth_simulateV1`: the
    /// spend reverts when called alone, which says nothing about the batch.
    #[tokio::test]
    async fn a_node_without_sequence_simulation_does_not_refuse_a_batch() {
        let dir = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(Outbox::new(dir.path().join("outbox")).unwrap(), 60_000);
        let revert = r#"error:{"code":3,"message":"execution reverted","data":"0x"}"#;
        let sequence = [fake_staged_1559("approve"), fake_staged_1559("spend")];

        let without = HashMap::from([("eth_call".to_owned(), vec![revert.to_owned()])]);
        let chain = stage_chain(&spawn_queued_rpc(without).await);
        engine
            .simulate_sequence_or_reject(&sequence, &chain)
            .await
            .expect("an unjudged batch is not refused");

        // A node that has it still refuses the entry that reverts in order.
        let with = HashMap::from([(
            "eth_simulateV1".to_owned(),
            vec![r#"[{"calls":[{"status":"0x1","returnData":"0x"},{"status":"0x0","returnData":"0x"}]}]"#.to_owned()],
        )]);
        let chain = stage_chain(&spawn_queued_rpc(with).await);
        let refused = engine.simulate_sequence_or_reject(&sequence, &chain).await;
        assert!(
            matches!(&refused, Err(TxEngineError::SimulationReverted { reason }) if reason.contains("entry spend")),
            "{refused:?}"
        );
    }

    fn fake_staged_1559(id: &str) -> StagedTx {
        StagedTx {
            id: id.into(),
            wallet: "alice".into(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: TEST_SIGNER_ADDRESS.into(),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21000,
            max_fee_per_gas: Some("100".into()),
            max_priority_fee_per_gas: Some("10".into()),
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 0,
            expires_ms: 0,
            status: TxStatus::Pending,
            action_kind: TxActionKind::Unknown,
            tx_hash: None,
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        }
    }

    /// The VFS outbox is the surface the deployment docs point an agent at,
    /// and it staged every `kind: "deploy"` with a hard policy violation --
    /// refused at confirm -- because the advisory policy it was handed always
    /// carries a recipient allowlist and a creation has no recipient. The
    /// numeric-chain opt-in is what clears that allowlist, and the fix is that
    /// the stage path now reads it. This is the engine half: an empty
    /// allowlist has to leave a creation clean.
    #[tokio::test]
    async fn a_creation_under_the_exact_opt_in_stages_without_a_policy_violation() {
        let url = spawn_stage_rpc(false).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, 60_000);
        let chain = stage_chain(&url);
        let permit = permit_for(&directory);
        let intent = crate::intent_parser::parse(
            r#"{"kind":"deploy","data":"0x60006000f3","value":"123 wei"}"#,
        )
        .unwrap();
        let mut policy = Policy {
            allow_contract_creation: true,
            ..Policy::default()
        };
        policy
            .allowlists
            .recipients
            .insert("__broker_policy_denies_all_destinations__".into());
        // What `advisory_exact_evm_policy` produces once the wallet has
        // approved `{"chain":"evm-31337","destination":"exact"}`.
        let staged = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                intent,
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert_eq!(staged.action_kind, TxActionKind::ContractCreation);
        assert!(
            !policy_engine::has_hard_violation(&staged.policy_checks),
            "a creation under the opt-in must be confirmable: {:?}",
            staged.policy_checks
        );
        let transfer = crate::intent_parser::parse(
            r#"{"kind":"send","to":"0x0000000000000000000000000000000000000001","value":"1 wei"}"#,
        )
        .unwrap();
        let staged_transfer = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                transfer,
                &stage_chain(&spawn_stage_rpc(false).await),
                &policy,
                None,
            )
            .await
            .unwrap();
        assert!(
            policy_engine::has_hard_violation(&staged_transfer.policy_checks),
            "the deployment grant must not exempt native sends"
        );
        // Still gated: the exact owner approval is what authorizes creation,
        // and the plan says so.
        assert!(
            staged
                .policy_checks
                .iter()
                .any(|check| check.rule == "deployment.review"),
            "{:?}",
            staged.policy_checks
        );
    }

    /// bloom#217: step one of a multi-step action has just broadcast and sits
    /// in `sent/`, but the RPC's pending nonce (0 here) has not caught up.
    /// Step two must take the next nonce, not the one already in flight.
    #[tokio::test]
    async fn staging_skips_the_nonce_of_an_unmined_sent_entry_when_the_rpc_lags() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut approve = fake_staged_1559("0017-approve");
        approve.nonce = 0;
        outbox.write_pending(&approve, "approve").unwrap();
        let pending = outbox.read("alice", "anvil", &approve.id).unwrap();
        outbox
            .transition_with_status(&pending, TxStatus::Sent)
            .unwrap();
        let engine = TxEngine::new(outbox, 60_000);
        let permit = permit_for(&directory);
        let deposit = crate::intent_parser::parse(
            r#"{"kind":"send","to":"0x0000000000000000000000000000000000000001","value":"1 wei"}"#,
        )
        .unwrap();
        let staged = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                deposit,
                &stage_chain(&spawn_stage_rpc(false).await),
                &Policy::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(staged.nonce, 1);

        // A sent blocker has no `confirm` file, so the gap advice names the
        // owner-approved cancel instead.
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        let holders = engine.nonce_holders("alice", "anvil", &from, 0, 1);
        assert_eq!(holders, vec![holder(0, &approve.id, true)]);
        let rendered = render_nonce_holders(&holders);
        assert!(
            rendered.contains("held by broadcast transaction 0017-approve"),
            "{rendered}"
        );
        let entry = engine.outbox.read("alice", "anvil", &staged.id).unwrap();
        engine
            .write_nonce_gap_advisory(&entry, 1, 0, &holders)
            .unwrap();
        let gap: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.dir.join("nonce_gap.json")).unwrap())
                .unwrap();
        let advice = gap["advice"].as_str().unwrap();
        assert!(
            advice.contains("0017-approve already broadcast"),
            "{advice}"
        );
        assert!(
            advice.contains("bloom wallet cancel alice anvil <id> --account <n>"),
            "{advice}"
        );
    }

    #[tokio::test]
    async fn cancel_replacement_keeps_sent_original_available_for_reconciliation() {
        check_cancel_keeps_original(None, false).await;
    }

    #[tokio::test]
    async fn cancel_replacement_keeps_lost_broadcast_available_for_reconciliation() {
        for kind in [
            BroadcastAttemptKind::Confirm,
            BroadcastAttemptKind::Replacement,
        ] {
            check_cancel_keeps_original(Some(kind), false).await;
            check_cancel_keeps_original(Some(kind), true).await;
        }
    }

    async fn check_cancel_keeps_original(
        marker: Option<BroadcastAttemptKind>,
        pending_marker: bool,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("cancel-race");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "original").unwrap();
        let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
        if !pending_marker {
            outbox
                .transition_with_status(&pending, TxStatus::Sent)
                .unwrap();
        }
        let sent = outbox.read("alice", "anvil", &staged.id).unwrap();
        staged.status = TxStatus::Sent;
        staged.tx_hash = Some(format!("{:#x}", B256::repeat_byte(1)));
        if let Some(kind) = marker {
            outbox
                .write_broadcast_attempt(
                    &sent,
                    kind,
                    &crate::outbox::BroadcastAttempt {
                        schema: "bloom.broadcast_attempted.v1".into(),
                        tx_hash: staged.tx_hash.clone().unwrap(),
                        raw_tx_blake3: blake3::hash(b"original").to_hex().to_string(),
                        raw_tx_path: kind.raw_name().into(),
                        from: staged.from.clone(),
                        to: staged.to.clone(),
                        nonce: staged.nonce,
                        chain_id: staged.chain_id,
                        created_ms: now_ms(),
                        transport: crate::outbox::BroadcastTransport::PublicRpc,
                        private_provider: None,
                    },
                )
                .unwrap();
            staged.tx_hash = None;
        }
        outbox
            .write_artefact(
                &sent.dir,
                "intent.json",
                &serde_json::to_vec(&staged).unwrap(),
            )
            .unwrap();
        let (engine, chain) = triad_cancel_engine(&outbox).await;
        let permit = permit_for(&directory);
        let policy = Policy::default();
        let result = engine
            .cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy)
            .await;
        if matches!(result, Err(TxEngineError::ApprovalRequired(_))) {
            engine
                .cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy)
                .await
                .unwrap();
        } else {
            result.unwrap();
        }
        let original = outbox.read("alice", "anvil", &staged.id).unwrap();
        assert_eq!(original.state, OutboxState::Sent);
        assert_eq!(original.staged.status, TxStatus::Sent);
        assert_eq!(
            original.staged.tx_hash,
            Some(format!("{:#x}", B256::repeat_byte(1)))
        );
        assert!(original.dir.join("cancel_tx_hash").exists());
        assert!(original.dir.join("cancel_intent.json").exists());
        assert_eq!(outbox.walk_all_sent().unwrap().len(), 1);
        // The original or its cancellation still holds the nonce until one
        // is mined, so new staging must not reuse it.
        assert_eq!(
            outbox
                .highest_reserved_nonce("alice", "anvil", TEST_SIGNER_ADDRESS.parse().unwrap())
                .unwrap(),
            Some(staged.nonce)
        );
        let err = engine
            .replace_fees(
                &permit,
                "alice",
                "anvil",
                &staged.id,
                &chain,
                repair_fees("500", "250"),
                &policy,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, TxEngineError::ApprovalDenied(_)));
    }

    /// A Triad engine authorized to cancel, with an active approval, and a
    /// chain client for it.
    async fn triad_cancel_engine(outbox: &Outbox) -> (TxEngine, ChainClient) {
        let (engine, _, broker) = triad_batch_fixture(outbox.clone(), true, false);
        let mut catalog = triad_catalog();
        let mut cancel_record = catalog.records[0].clone();
        cancel_record.subject = ProvenanceSubject::System {
            component_id: Token::new("bloom-machine").unwrap(),
            operation_class: Token::new("transaction.cancel").unwrap(),
        };
        cancel_record.operation_classes[0].operation_class =
            Token::new("transaction.cancel").unwrap();
        if !catalog
            .records
            .iter()
            .any(|record| record.subject == cancel_record.subject)
        {
            catalog.records.push(cancel_record);
        }
        let engine = engine.with_triad_signing(broker, catalog).unwrap();
        (engine, stage_chain(&spawn_batch_rpc(None).await))
    }

    #[tokio::test]
    async fn cancel_broadcast_keeps_a_hashless_possibly_signed_original_pending() {
        // The original has no hash, but its signed raw transaction exists, so
        // it can still win the nonce race against the cancellation.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("hashless-signed");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "original").unwrap();
        let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
        outbox
            .write_artefact(
                &pending.dir,
                BroadcastAttemptKind::Confirm.raw_name(),
                b"raw",
            )
            .unwrap();
        let (engine, chain) = triad_cancel_engine(&outbox).await;
        let permit = permit_for(&directory);
        let policy = Policy::default();
        let result = engine
            .cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy)
            .await;
        if matches!(result, Err(TxEngineError::ApprovalRequired(_))) {
            engine
                .cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy)
                .await
                .unwrap();
        } else {
            result.unwrap();
        }
        let original = outbox.read("alice", "anvil", &staged.id).unwrap();
        assert!(original.dir.join("cancel_tx_hash").exists());
        assert_eq!(original.state, OutboxState::Pending);
        assert_eq!(
            outbox
                .highest_reserved_nonce("alice", "anvil", TEST_SIGNER_ADDRESS.parse().unwrap())
                .unwrap(),
            Some(staged.nonce)
        );
    }

    #[tokio::test]
    async fn declined_cancel_of_a_sent_transaction_can_be_asked_again() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("declined-cancel");
        staged.created_ms = now_ms();
        staged.status = TxStatus::Sent;
        staged.tx_hash = Some(format!("{:#x}", B256::repeat_byte(1)));
        outbox.write_pending(&staged, "original").unwrap();
        let pending = outbox.read("alice", "anvil", &staged.id).unwrap();
        outbox
            .transition_with_status(&pending, TxStatus::Sent)
            .unwrap();
        let (engine, fixture, broker) = triad_batch_fixture(outbox.clone(), false, false);
        let mut catalog = triad_catalog();
        let mut record = catalog.records[0].clone();
        record.subject = ProvenanceSubject::System {
            component_id: Token::new("bloom-machine").unwrap(),
            operation_class: Token::new("transaction.cancel").unwrap(),
        };
        record.operation_classes[0].operation_class = Token::new("transaction.cancel").unwrap();
        if !catalog.records.iter().any(|r| r.subject == record.subject) {
            catalog.records.push(record);
        }
        let engine = engine.with_triad_signing(broker, catalog).unwrap();
        let chain = stage_chain(&spawn_batch_rpc(None).await);
        let permit = permit_for(&directory);
        let policy = Policy::default();
        let prepares = || {
            fixture
                .requests
                .lock()
                .iter()
                .filter(|r| matches!(r, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count()
        };
        let cancel = || engine.cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy);
        assert!(matches!(
            cancel().await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        assert_eq!(prepares(), 1);
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Cancelled);
        let declined = cancel().await.unwrap_err().to_string();
        assert!(
            declined.contains("original transaction is unchanged"),
            "{declined}"
        );
        assert!(!declined.contains("was cancelled"), "{declined}");
        *fixture.approval_terminal.lock() = None;
        let _ = cancel().await;
        assert_eq!(prepares(), 2, "the next cancel opens a new ceremony");
        let entry = outbox.read("alice", "anvil", &staged.id).unwrap();
        assert_eq!(entry.staged.status, TxStatus::Sent);
    }

    #[tokio::test]
    async fn cancelling_an_unsigned_pending_entry_releases_it_without_signing() {
        let url = spawn_stage_rpc(false).await;
        let directory = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(
            Outbox::new(directory.path().join("outbox")).unwrap(),
            60_000,
        );
        let chain = stage_chain(&url);
        let permit = permit_for(&directory);
        let intent = crate::intent_parser::parse(
            r#"{"kind":"deploy","data":"0x60006000f3","value":"0 wei"}"#,
        )
        .unwrap();
        let policy = Policy::default();
        let staged = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                intent,
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        let cancelled = engine
            .cancel(&permit, "alice", "anvil", &staged.id, &chain, 15, &policy)
            .await
            .unwrap();
        assert_eq!(cancelled.status, TxStatus::Cancelled);
        assert!(cancelled.tx_hash.is_none());
        assert_eq!(
            engine
                .outbox
                .read("alice", "anvil", &staged.id)
                .unwrap()
                .state,
            OutboxState::Failed
        );
        assert!(
            engine
                .outbox
                .highest_reserved_nonce("alice", "anvil", TEST_SIGNER_ADDRESS.parse().unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn creation_stages_encodes_and_preserves_kind_on_fee_bump() {
        use alloy::consensus::Transaction;
        let url = spawn_stage_rpc(false).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, 60_000);
        let chain = stage_chain(&url);
        let permit = permit_for(&directory);
        let mut policy = Policy::default();
        policy
            .allowlists
            .recipients
            .insert(Address::ZERO.to_string());
        let intent = crate::intent_parser::parse(
            r#"{"kind":"deploy","data":"0x60006000f3","value":"123 wei"}"#,
        )
        .unwrap();
        let staged = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                intent,
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert_eq!(staged.action_kind, TxActionKind::ContractCreation);
        assert!(staged.to.is_none());
        assert_eq!(staged.value_wei, "123");
        assert!(!engine.authorization_subject(&staged).calldata_verified);
        assert!(engine.authorization_subject(&staged).value_moving);
        assert!(
            staged
                .policy_checks
                .iter()
                .any(|check| check.rule == "deployment.destination_allowlist"
                    && check.outcome == bloom_proto::PolicyOutcome::Deny)
        );
        for legacy in [false, true] {
            let mut spec = chain.spec().clone();
            spec.legacy_tx = legacy;
            let chain = ChainClient::new(spec).unwrap();
            let mut candidate = staged.clone();
            if legacy {
                candidate.gas_price = Some("100".into());
                candidate.max_fee_per_gas = None;
                candidate.max_priority_fee_per_gas = None;
            }
            let unsigned = engine.build_unsigned_evm_tx(&candidate, &chain).unwrap();
            let first_hash = TxEngine::unsigned_signing_hash(&unsigned);
            match unsigned {
                UnsignedEvmTx::Legacy(tx) => {
                    assert_eq!(tx.kind(), TxKind::Create);
                    assert_eq!(tx.value, U256::from(123));
                }
                UnsignedEvmTx::Eip1559(tx) => {
                    assert_eq!(tx.kind(), TxKind::Create);
                    assert_eq!(tx.value, U256::from(123));
                }
            }
            bump_fees_in_place(&mut candidate, 20);
            let bumped = engine.build_unsigned_evm_tx(&candidate, &chain).unwrap();
            assert_eq!(candidate.transaction_kind().unwrap(), TxKind::Create);
            assert_ne!(first_hash, TxEngine::unsigned_signing_hash(&bumped));
            candidate.to = Some(Address::ZERO.to_string());
            assert!(engine.build_unsigned_evm_tx(&candidate, &chain).is_err());
        }
    }

    #[tokio::test]
    #[ignore = "requires a fresh local Anvil at BLOOM_TEST_ANVIL_URL"]
    async fn anvil_creation_approval_broadcast_receipt_and_dependent_call() {
        let url = std::env::var("BLOOM_TEST_ANVIL_URL").expect("local Anvil URL");
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(false),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(false),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: Vec::new(),
        });
        let broker = MachineBrokerClient::new(fixture.clone());
        let engine = TxEngine::new(outbox.clone(), 60_000)
            .with_triad_signing(broker, triad_catalog())
            .unwrap();
        let permit = permit_for(&directory);
        let policy = Policy::default();
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        for legacy in [false, true] {
            *fixture.completed_result.lock() = None;
            fixture.active.store(false, Ordering::SeqCst);
            let mut spec = stage_chain(&url).spec().clone();
            spec.legacy_tx = legacy;
            let chain = ChainClient::new(spec).unwrap();
            // Initcode copies the trailing ABI word into slot 0, then installs a getter/setter.
            let runtime = "3615600c57600035600055005b60005460005260206000f3";
            let initcode = format!(
                "0x602060316000396000516000556018601960003960186000f3{runtime}{:064x}",
                7
            );
            let intent = crate::intent_parser::parse(
                &serde_json::json!({"kind":"deploy","data":initcode,"value":"123 wei"}).to_string(),
            )
            .unwrap();
            let staged = engine
                .stage(&permit, "alice", from, intent, &chain, &policy, None)
                .await
                .unwrap();
            let predicted: Address = staged
                .predicted_contract_address()
                .unwrap()
                .parse()
                .unwrap();
            let first = engine
                .confirm(&permit, "alice", "anvil", &staged.id, &chain, &policy, "y")
                .await;
            assert!(
                matches!(first, Err(TxEngineError::ApprovalRequired(_))),
                "{first:?}"
            );
            assert!(chain.code(predicted).await.unwrap().is_empty());
            fixture.active.store(true, Ordering::SeqCst);
            let sent = engine
                .confirm(&permit, "alice", "anvil", &staged.id, &chain, &policy, "y")
                .await
                .unwrap();
            let hash = sent.tx_hash.as_ref().unwrap().parse().unwrap();
            let receipt = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let Some(receipt) = chain.receipt(hash).await.unwrap() {
                        break receipt;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            assert!(receipt.status());
            assert_eq!(receipt.contract_address, Some(predicted));
            assert_eq!(hex::encode(chain.code(predicted).await.unwrap()), runtime);
            assert_eq!(chain.balance(predicted).await.unwrap(), U256::from(123));
            let read = TransactionRequest::default().from(from).to(predicted);
            let initial = chain
                .eth_call_capture_revert(read.clone(), None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(U256::from_be_slice(&initial), U256::from(7));
            let chains = bloom_evm::ChainRegistry::default();
            chains.add(chain.clone());
            let audit = Arc::new(
                bloom_proto::AuditLog::open(directory.path().join("audit.jsonl")).unwrap(),
            );
            let reconciler = crate::reconcile::Reconciler::new(outbox.clone(), chains, audit);
            assert_eq!(reconciler.tick().await, 1);
            let persisted = outbox
                .read_receipt("alice", "anvil", &staged.id)
                .unwrap()
                .unwrap();
            assert_eq!(
                persisted.contract_address.as_deref(),
                Some(format!("{predicted:#x}").as_str())
            );
            assert_eq!(
                outbox
                    .walk_all_sent()
                    .unwrap()
                    .iter()
                    .filter(|e| e.to.is_none())
                    .count(),
                if legacy { 2 } else { 1 }
            );
            // The fixture models one approval at a time; start a new one for the call.
            *fixture.completed_result.lock() = None;
            fixture.active.store(false, Ordering::SeqCst);
            let call = crate::intent_parser::parse(
                &serde_json::json!({"kind":"raw","to":predicted,"data":format!("0x{:064x}",9)})
                    .to_string(),
            )
            .unwrap();
            let next = engine
                .stage(&permit, "alice", from, call, &chain, &policy, None)
                .await
                .unwrap();
            assert_eq!(next.nonce, staged.nonce + 1);
            assert!(matches!(
                engine
                    .confirm(&permit, "alice", "anvil", &next.id, &chain, &policy, "y")
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ));
            fixture.active.store(true, Ordering::SeqCst);
            engine
                .confirm(&permit, "alice", "anvil", &next.id, &chain, &policy, "y")
                .await
                .unwrap();
            let final_value = chain
                .eth_call_capture_revert(read, None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(U256::from_be_slice(&final_value), U256::from(9));
            assert_eq!(reconciler.tick().await, 1);
        }

        // A reverting constructor must fail estimation before staging or signing.
        *fixture.completed_result.lock() = None;
        fixture.active.store(false, Ordering::SeqCst);
        let chain = stage_chain(&url);
        let intent =
            crate::intent_parser::parse(r#"{"kind":"deploy","data":"0x60006000fd"}"#).unwrap();
        let requests_before = fixture.requests.lock().len();
        let result = engine
            .stage(&permit, "alice", from, intent, &chain, &policy, None)
            .await;
        assert!(
            matches!(&result, Err(TxEngineError::Amount(message)) if message.contains("cannot estimate gas")),
            "{result:?}"
        );
        assert!(
            !fixture.requests.lock()[requests_before..]
                .iter()
                .any(|request| matches!(
                    request,
                    MachineBrokerRequest::SigningSign(_)
                        | MachineBrokerRequest::SigningSignBatch(_)
                ))
        );
        assert_eq!(outbox.walk_all_sent().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn stage_respects_node_priority_fee_instead_of_dividing_gas_price() {
        for (gas_price, priority_response) in [
            (25_000_000_000u128, "\"0x5d21dba00\""),
            (1_000_000_000, "\"0x5d21dba00\""),
            (
                25_000_000_000,
                "error:{\"code\":-32601,\"message\":\"unsupported\"}",
            ),
        ] {
            let mut responses = stage_rpc_responses(true);
            responses.insert("eth_gasPrice".into(), vec![format!("\"0x{gas_price:x}\"")]);
            responses.insert(
                "eth_maxPriorityFeePerGas".into(),
                vec![priority_response.into()],
            );
            let url = spawn_queued_rpc(responses).await;
            let oracle = RecordingOracle {
                calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
                usd_micro: 1_000_000,
                age_ms: 0,
                max_age_ms: 60_000,
            };
            let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
            let staged = engine
                .stage(
                    &permit,
                    "alice",
                    "0x1111111111111111111111111111111111111111"
                        .parse()
                        .unwrap(),
                    native_intent("0.001 eth", None),
                    &chain,
                    &policy_with_usd_cap(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                staged.max_priority_fee_per_gas.as_deref(),
                Some("25000000000")
            );
            assert_eq!(staged.max_fee_per_gas.as_deref(), Some("50000000000"));
        }
    }

    #[tokio::test]
    async fn stage_native_transfer_uses_bound_oracle_value_not_hint() {
        let url = spawn_stage_rpc(true).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let calls = oracle.calls.clone();
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                native_intent("1 eth", Some("999999")),
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert_eq!(staged.action_kind, TxActionKind::NativeTransfer);
        assert_eq!(staged.value_wei, "1000000000000000000");
        assert_eq!(staged.usd_value, Some(42.0));
        let quote = staged.valuation.as_ref().unwrap();
        assert_eq!(quote.asset_id, "native:anvil");
        assert_eq!(quote.amount_base_units, "1000000000000000000");
        assert_eq!(quote.usd_micro, 42_000_000);
        assert_eq!(
            calls.lock().as_slice(),
            &[("native:anvil".into(), "1000000000000000000".into())]
        );
    }

    #[tokio::test]
    async fn stage_refuses_native_value_on_a_chain_without_a_native_token() {
        let to = "0x2222222222222222222222222222222222222222";
        for intent in [
            native_intent("1 eth", None),
            RawIntent {
                body: crate::intent_parser::parse(&format!(
                    r#"{{"kind":"send","to":"{to}","token":"ETH","amount":"1"}}"#
                ))
                .unwrap()
                .body,
                ..native_intent("0", None)
            },
        ] {
            let url = spawn_stage_rpc(true).await;
            let (engine, _dir, permit, chain) = stage_fixture(&url, RecordingOracle::default());
            let mut spec = chain.spec().clone();
            spec.chain_id = bloom_proto::chain::TEMPO_MODERATO_CHAIN_ID;
            let tempo = ChainClient::new(spec).unwrap();
            let error = engine
                .stage(
                    &permit,
                    "alice",
                    "0x1111111111111111111111111111111111111111"
                        .parse()
                        .unwrap(),
                    intent,
                    &tempo,
                    &Policy::default(),
                    None,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&error, TxEngineError::Amount(m) if m.contains("no native token")),
                "{error}"
            );
        }
    }

    /// A payable constructor moves native value, and the valuation selector
    /// only built a target for `NativeTransfer` and `Erc20Transfer`. So a
    /// creation carrying value produced no quote: `caps.per_tx_usd` and
    /// `caps.per_day_usd` degraded to a soft "rule skipped" warning instead
    /// of being evaluated, the approval subject carried a null USD value, and
    /// the spend never entered the rolling window that constrains later
    /// transactions -- while the identical amount sent as a transfer was
    /// valued and capped.
    #[tokio::test]
    async fn stage_values_a_contract_creation_that_carries_native_value() {
        let url = spawn_stage_rpc(true).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let calls = oracle.calls.clone();
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let intent = crate::intent_parser::parse(
            r#"{"kind":"deploy","data":"0x60006000f3","value":"1 eth"}"#,
        )
        .unwrap();
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert_eq!(staged.action_kind, TxActionKind::ContractCreation);
        assert_eq!(staged.value_wei, "1000000000000000000");
        // Quoted on the same asset and base units a transfer of the same
        // amount would use.
        assert_eq!(
            calls.lock().as_slice(),
            &[("native:anvil".into(), "1000000000000000000".into())]
        );
        assert_eq!(staged.usd_value, Some(42.0));
        assert_eq!(staged.valuation.as_ref().unwrap().usd_micro, 42_000_000);
        // Carried into the approval subject and the rolling window.
        assert_eq!(
            engine.authorization_subject(&staged).total_value_usd_micro,
            Some(42_000_000)
        );
        // The cap was evaluated, not skipped.
        assert!(
            staged
                .policy_checks
                .iter()
                .any(|check| check.rule == "caps.per_tx_usd"),
            "{:?}",
            staged.policy_checks
        );
        assert!(
            !staged
                .policy_checks
                .iter()
                .any(|check| check.rule == "caps.usd"),
            "no rule-skipped warning: {:?}",
            staged.policy_checks
        );
    }

    #[tokio::test]
    async fn stage_erc20_transfer_uses_exact_base_units_for_oracle() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 1_250_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let calls = oracle.calls.clone();
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let token_addr: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        engine.token_cache.write().insert(
            (31337, token_addr),
            TokenMeta {
                address: token_addr,
                symbol: "USDC".into(),
                decimals: 6,
            },
        );
        let intent = RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: String::new(),
                token: Some(token_addr.to_string()),
                amount: "1.25 usdc".into(),
                data: None,
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x3333333333333333333333333333333333333333"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert_eq!(staged.action_kind, TxActionKind::Erc20Transfer);
        let token = staged.token.as_ref().unwrap();
        assert_eq!(token.amount, "1.25");
        assert_eq!(token.amount_base_units.as_deref(), Some("1250000"));
        let quote = staged.valuation.as_ref().unwrap();
        assert_eq!(quote.asset_id, format!("anvil:{}", token.address));
        assert_eq!(quote.amount_base_units, "1250000");
        let subject = engine.authorization_subject(&staged);
        assert!(subject.calldata_verified);
        assert_eq!(subject.total_value_usd_micro, Some(1_250_000));
        assert_eq!(calls.lock().len(), 1);
        assert_eq!(calls.lock()[0].1, "1250000");
    }

    /// A Petal stages base units, because it never converts a display amount.
    /// The plan still has to print the human figure: `1250000 base` on a
    /// six-decimal token is 1.25 tokens, and an owner reading `Transfer
    /// 1250000 USDC` would misjudge it by a factor of a million.
    #[tokio::test]
    async fn base_unit_amounts_reach_the_plan_as_a_human_token_amount() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 1_250_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let token_addr: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        engine.token_cache.write().insert(
            (31337, token_addr),
            TokenMeta {
                address: token_addr,
                symbol: "USDC".into(),
                decimals: 6,
            },
        );
        let intent = RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: "0".into(),
                token: Some(token_addr.to_string()),
                amount: "1250000 base".into(),
                data: None,
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x3333333333333333333333333333333333333333"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert_eq!(staged.action_kind, TxActionKind::Erc20Transfer);
        let token = staged.token.as_ref().unwrap();
        // Same transfer as `stage_erc20_transfer_uses_exact_base_units_for_oracle`,
        // written in base units instead of a display amount: both records must
        // come out identical.
        assert_eq!(token.amount, "1.25");
        assert_eq!(token.amount_base_units.as_deref(), Some("1250000"));
        let plan = bloom_proto::PlanRender::render(&staged, "ETH", 18);
        assert!(
            plan.contains(
                "Action: Transfer 1.25 USDC to 0x2222222222222222222222222222222222222222"
            ),
            "plan must print the human amount, got:\n{plan}"
        );
    }

    /// A symbol read off the contract is the contract's word for itself. A
    /// token rule written by symbol must not be satisfied by it - any
    /// contract can return "USDC" - while the same rule written by address is
    /// the owner's own word and passes.
    #[tokio::test]
    async fn a_contract_supplied_symbol_does_not_satisfy_a_symbol_rule() {
        let url = spawn_stage_rpc(false).await;
        let token_addr: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let from: Address = "0x3333333333333333333333333333333333333333"
            .parse()
            .unwrap();
        let oracle = || RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 1_250_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        // An address-shaped hint for an unlisted contract. The seeded metadata
        // calls it USDC, as the contract's own `symbol()` would; policy must
        // not take that as the token's symbol.
        let intent = || RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: "0".into(),
                token: Some(format!("{token_addr:#x}")),
                amount: "1250000 base".into(),
                data: None,
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let seed = |engine: &TxEngine| {
            engine.token_cache.write().insert(
                (31337, token_addr),
                TokenMeta {
                    address: token_addr,
                    symbol: "USDC".into(),
                    decimals: 6,
                },
            );
        };
        let outcomes = |staged: &bloom_proto::StagedTx| -> Vec<bloom_proto::policy::PolicyOutcome> {
            staged
                .policy_checks
                .iter()
                .filter(|c| c.rule == "tokens.allow")
                .map(|c| c.outcome)
                .collect()
        };

        // Rule by symbol: the contract's "USDC" must not satisfy it.
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle());
        seed(&engine);
        let mut policy = policy_with_usd_cap();
        policy.tokens.allow.insert("USDC".into());
        let staged = engine
            .stage(&permit, "alice", from, intent(), &chain, &policy, None)
            .await
            .unwrap();
        let by_symbol = outcomes(&staged);
        assert!(
            !by_symbol.is_empty()
                && by_symbol
                    .iter()
                    .all(|o| *o == bloom_proto::policy::PolicyOutcome::Deny),
            "a contract-supplied symbol must not pass a symbol rule, got {by_symbol:?}"
        );

        // Rule by address: the owner named this contract, and that passes.
        // A fresh mock server: each fixture consumes the scripted responses.
        let url = spawn_stage_rpc(false).await;
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle());
        seed(&engine);
        let mut policy = policy_with_usd_cap();
        policy.tokens.allow.insert(format!("{token_addr:#x}"));
        let staged = engine
            .stage(&permit, "alice", from, intent(), &chain, &policy, None)
            .await
            .unwrap();
        assert!(
            outcomes(&staged).contains(&bloom_proto::policy::PolicyOutcome::Pass),
            "an address entry names the token and passes"
        );
    }

    /// A Petal names a token by address, and the registry is the only word
    /// for what that contract is. A curated token named by address must meet
    /// a symbol rule exactly as if the owner had written the symbol: a deny
    /// list naming it is a hard deny, an allow list naming it passes. The
    /// same deny stays silent for a contract outside the registry, whatever
    /// symbol it claims - the rule has nothing verified to match against -
    /// and for mainnet's USDC address on a local Anvil, whose chain id says
    /// nothing about what is deployed there.
    #[tokio::test]
    async fn a_registered_token_named_by_address_meets_symbol_rules() {
        use bloom_proto::policy::PolicyOutcome;
        let usdc: Address = bloom_broker_api::token_by_symbol(1, "USDC")
            .expect("mainnet USDC is curated")
            .address
            .parse()
            .unwrap();
        let unknown: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let from: Address = "0x3333333333333333333333333333333333333333"
            .parse()
            .unwrap();
        let oracle = || RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 1_250_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        // Address-shaped hints, as a classified Petal transfer stages them.
        let intent = |token: Address, chain: &str| RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: "0".into(),
                token: Some(format!("{token:#x}")),
                amount: "1250000 base".into(),
                data: None,
            },
            chain: Some(chain.into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        // Every contract here calls itself USDC; only mainnet's is curated.
        let seed = |engine: &TxEngine, chain_id: u64, token: Address| {
            engine.token_cache.write().insert(
                (chain_id, token),
                TokenMeta {
                    address: token,
                    symbol: "USDC".into(),
                    decimals: 6,
                },
            );
        };
        let outcomes = |staged: &bloom_proto::StagedTx, rule: &str| -> Vec<PolicyOutcome> {
            staged
                .policy_checks
                .iter()
                .filter(|c| c.rule == rule)
                .map(|c| c.outcome)
                .collect()
        };

        let mainnet = |url: &str| stage_fixture_on(oracle(), stage_chain_on(url, "ethereum", 1));

        // Curated token, denied by symbol: a hard deny.
        let url = spawn_mainnet_stage_rpc().await;
        let (engine, _dir, permit, chain) = mainnet(&url);
        seed(&engine, 1, usdc);
        let mut policy = policy_with_usd_cap();
        policy.tokens.deny.insert("USDC".into());
        let staged = engine
            .stage(
                &permit,
                "alice",
                from,
                intent(usdc, "ethereum"),
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            outcomes(&staged, "tokens.deny"),
            vec![PolicyOutcome::Deny],
            "a symbol deny must catch the curated token named by address"
        );

        // Curated token, allowed by symbol: passes.
        let url = spawn_mainnet_stage_rpc().await;
        let (engine, _dir, permit, chain) = mainnet(&url);
        seed(&engine, 1, usdc);
        let mut policy = policy_with_usd_cap();
        policy.tokens.allow.insert("USDC".into());
        let staged = engine
            .stage(
                &permit,
                "alice",
                from,
                intent(usdc, "ethereum"),
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            outcomes(&staged, "tokens.allow"),
            vec![PolicyOutcome::Pass],
            "a symbol allow must admit the curated token named by address"
        );

        // A contract outside the registry claiming USDC: the deny is silent.
        let url = spawn_mainnet_stage_rpc().await;
        let (engine, _dir, permit, chain) = mainnet(&url);
        seed(&engine, 1, unknown);
        let mut policy = policy_with_usd_cap();
        policy.tokens.deny.insert("USDC".into());
        let staged = engine
            .stage(
                &permit,
                "alice",
                from,
                intent(unknown, "ethereum"),
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert!(
            outcomes(&staged, "tokens.deny").is_empty(),
            "a contract's own symbol must not be what a deny matches"
        );

        // Mainnet's USDC address on a local Anvil: nothing is curated there,
        // so the deny is just as silent.
        let url = spawn_stage_rpc(false).await;
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle());
        seed(&engine, 31337, usdc);
        let mut policy = policy_with_usd_cap();
        policy.tokens.deny.insert("USDC".into());
        let staged = engine
            .stage(
                &permit,
                "alice",
                from,
                intent(usdc, "anvil"),
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        assert!(
            outcomes(&staged, "tokens.deny").is_empty(),
            "a local Anvil must not borrow mainnet's registry"
        );
    }

    /// A wallet policy's `petal:<name>` entry lets the transaction that
    /// Petal stages go to a destination it chose. The engine reports which
    /// Petal staged it; a hand-staged transaction, or one another Petal
    /// staged, is still matched against the listed addresses.
    #[tokio::test]
    async fn a_petal_entry_covers_only_what_that_petal_staged() {
        let mut policy = Policy::default();
        policy
            .allowlists
            .recipients
            .insert("petal:polymarket".into());
        let stage = |origin: Option<ExecutionOrigin>| {
            let policy = policy.clone();
            async move {
                let url = spawn_stage_rpc(false).await;
                let oracle = RecordingOracle {
                    calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
                    usd_micro: 1_250_000,
                    age_ms: 0,
                    max_age_ms: 60_000,
                };
                let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
                let intent = RawIntent {
                    body: RawIntentBody::Send {
                        to: "0x2222222222222222222222222222222222222222".into(),
                        value: "0.001 eth".into(),
                        token: None,
                        amount: String::new(),
                        data: None,
                    },
                    chain: Some("anvil".into()),
                    gas: bloom_proto::intent::GasStrategy::Auto,
                    nonce: None,
                    gas_limit_hint: None,
                    usd_value_hint: None,
                };
                engine
                    .stage_with_execution_origin(
                        &permit,
                        "alice",
                        "0x3333333333333333333333333333333333333333"
                            .parse()
                            .unwrap(),
                        intent,
                        &chain,
                        &policy,
                        None,
                        origin,
                    )
                    .await
            }
        };
        let petal = |id: &str| ExecutionOrigin {
            petal_id: id.into(),
            ..ExecutionOrigin::default()
        };
        let staged = stage(Some(petal("petal:polymarket"))).await.unwrap();
        assert!(
            !crate::policy_engine::has_hard_violation(&staged.policy_checks),
            "{:?}",
            staged.policy_checks
        );
        assert!(
            staged.policy_checks.iter().any(|check| check
                .message
                .contains("destination chosen by petal:polymarket")),
            "{:?}",
            staged.policy_checks
        );
        // The same transfer from another Petal, or from the agent, stages
        // with the destination refused, not with some unrelated error.
        for origin in [None, Some(petal("petal:near-intents"))] {
            let staged = stage(origin.clone()).await.unwrap();
            assert!(
                crate::policy_engine::has_hard_violation(&staged.policy_checks)
                    && staged
                        .policy_checks
                        .iter()
                        .any(|check| check.message.contains("not on allowlist")),
                "{origin:?}: {:?}",
                staged.policy_checks
            );
        }
    }

    /// A Petal's typed ERC-20 transfer is checked against its recipient, and a
    /// venue may choose that per transaction (a per-quote deposit address), so
    /// no owner can list it ahead of time. The wallet's `petal:<name>` entry
    /// is what lets it through: it covers the typed transfer that Petal
    /// staged, and nothing another Petal or the agent staged. Listing the
    /// token contract, which passed while the call was still generic, no
    /// longer does.
    #[tokio::test]
    async fn a_petal_entry_covers_the_typed_transfer_that_petal_staged() {
        use bloom_proto::policy::PolicyOutcome;
        const DEPOSIT: &str = "0x2222222222222222222222222222222222222222";
        let usdc: Address = bloom_broker_api::token_by_symbol(1, "USDC")
            .expect("mainnet USDC is curated")
            .address
            .parse()
            .unwrap();
        let stage = |entries: Vec<String>, origin: Option<ExecutionOrigin>| async move {
            let mut policy = Policy::default();
            policy.allowlists.recipients.extend(entries);
            let url = spawn_mainnet_stage_rpc().await;
            let oracle = RecordingOracle {
                calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
                usd_micro: 1_250_000,
                age_ms: 0,
                max_age_ms: 60_000,
            };
            let (engine, _dir, permit, chain) =
                stage_fixture_on(oracle, stage_chain_on(&url, "ethereum", 1));
            engine.token_cache.write().insert(
                (1, usdc),
                TokenMeta {
                    address: usdc,
                    symbol: "USDC".into(),
                    decimals: 6,
                },
            );
            // The body Machine builds for a Petal call it classified.
            let intent = RawIntent {
                body: RawIntentBody::Send {
                    to: DEPOSIT.into(),
                    value: "0".into(),
                    token: Some(format!("{usdc:#x}")),
                    amount: "1250000 base".into(),
                    data: None,
                },
                chain: Some("ethereum".into()),
                gas: bloom_proto::intent::GasStrategy::Auto,
                nonce: None,
                gas_limit_hint: None,
                usd_value_hint: None,
            };
            let staged = engine
                .stage_with_execution_origin(
                    &permit,
                    "alice",
                    "0x3333333333333333333333333333333333333333"
                        .parse()
                        .unwrap(),
                    intent,
                    &chain,
                    &policy,
                    None,
                    origin,
                )
                .await
                .unwrap();
            assert_eq!(staged.action_kind, TxActionKind::Erc20Transfer);
            assert_eq!(staged.token.as_ref().unwrap().recipient, DEPOSIT);
            staged
                .policy_checks
                .iter()
                .filter(|check| check.rule == "allowlists.recipients")
                .map(|check| (check.outcome, check.message.clone()))
                .collect::<Vec<_>>()
        };
        let petal = |id: &str| ExecutionOrigin {
            petal_id: id.into(),
            ..ExecutionOrigin::default()
        };
        let refused = vec![(
            PolicyOutcome::Deny,
            format!("{DEPOSIT} not on allowlist (check policy.json)"),
        )];

        // The Petal's own entry passes a recipient the policy never listed.
        assert_eq!(
            stage(
                vec!["petal:near-intents".into()],
                Some(petal("petal:near-intents"))
            )
            .await,
            vec![(
                PolicyOutcome::Pass,
                "destination chosen by petal:near-intents, which wallet policy allows".to_owned()
            )]
        );
        // The token contract is not the destination of a typed transfer.
        assert_eq!(
            stage(
                vec![format!("{usdc:#x}")],
                Some(petal("petal:near-intents"))
            )
            .await,
            refused
        );
        // The entry covers only its own Petal.
        for origin in [None, Some(petal("petal:enso"))] {
            assert_eq!(
                stage(vec!["petal:near-intents".into()], origin.clone()).await,
                refused,
                "{origin:?}"
            );
        }
    }

    #[tokio::test]
    async fn stage_erc20_transfer_accepts_bare_fractional_amount() {
        // `send 0.5 USDC to ...` and `{"token":"USDC","amount":"0.5"}` both
        // carry a bare "0.5"; it must scale by the token's decimals, not wei.
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 500_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let token_addr: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        engine.token_cache.write().insert(
            (31337, token_addr),
            TokenMeta {
                address: token_addr,
                symbol: "USDC".into(),
                decimals: 6,
            },
        );
        let intent = RawIntent {
            body: RawIntentBody::Send {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: String::new(),
                token: Some(token_addr.to_string()),
                amount: "0.5".into(),
                data: None,
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x3333333333333333333333333333333333333333"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();
        let token = staged.token.as_ref().unwrap();
        assert_eq!(token.amount, "0.5");
        assert_eq!(token.amount_base_units.as_deref(), Some("500000"));
    }

    #[tokio::test]
    async fn fresh_native_valuation_can_satisfy_under_policy_authorization() {
        let url = spawn_stage_rpc(true).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let policy = under_policy_with_usd_limits();
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                native_intent("1 eth", None),
                &chain,
                &policy,
                None,
            )
            .await
            .unwrap();
        let subject = engine.authorization_subject(&staged);
        let decision = bloom_proto::evaluate_action_authorization(
            &policy,
            &staged.policy_checks,
            &subject,
            Some(&bloom_proto::BudgetSnapshot {
                spent_day_micro_usd: 0,
                spent_week_micro_usd: 0,
                spent_month_micro_usd: 0,
            }),
            None,
            bloom_proto::AuthorizationSurface::Cli,
        );
        assert!(matches!(
            decision,
            bloom_proto::AutonomyDecision::ApprovedAutonomous {
                debit_micro_usd: 42_000_000,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn stage_discards_stale_oracle_quote() {
        let url = spawn_stage_rpc(true).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 10_000,
            max_age_ms: 100,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                native_intent("1 eth", None),
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert!(staged.valuation.is_none());
        assert!(staged.usd_value.is_none());
        let policy = under_policy_with_usd_limits();
        let subject = engine.authorization_subject(&staged);
        let decision = bloom_proto::evaluate_action_authorization(
            &policy,
            &staged.policy_checks,
            &subject,
            Some(&bloom_proto::BudgetSnapshot {
                spent_day_micro_usd: 0,
                spent_week_micro_usd: 0,
                spent_month_micro_usd: 0,
            }),
            None,
            bloom_proto::AuthorizationSurface::Cli,
        );
        assert!(!matches!(
            decision,
            bloom_proto::AutonomyDecision::ApprovedAutonomous { .. }
        ));
    }

    #[tokio::test]
    async fn stage_deployment_restages_a_failed_row_instead_of_replaying_it() {
        // Two stagings against one server: repeat every queued response.
        let mut responses = stage_rpc_responses(true);
        for queue in responses.values_mut() {
            queue.extend(queue.clone());
            queue.extend(queue.clone());
        }
        let url = spawn_queued_rpc(responses).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        let request = crate::deployment::DeploymentTransaction {
            review_mode: None,
            chain_id: 31337,
            from,
            to: None,
            data: "0x60006000f3".into(),
            value: U256::ZERO,
            nonce: Some(0),
            gas: None,
            gas_price: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
        };
        let policy = Policy::default();
        let first = engine
            .stage_deployment(&permit, "alice", &request, &chain, &policy)
            .await
            .unwrap();
        assert!(first.id.starts_with("deploy-"));
        // Simulate the row dying: a hard policy deny at confirm, a user
        // cancel, or any other terminal transition to Failed.
        let entry = engine
            .outbox
            .read_in_state("alice", "anvil", &first.id, OutboxState::Pending)
            .unwrap();
        engine
            .outbox
            .transition(&entry, OutboxState::Failed)
            .unwrap();
        // A retry of the same request must restage under the current policy
        // and come back resumable — not replay the dead row as "staged".
        let second = engine
            .stage_deployment(&permit, "alice", &request, &chain, &policy)
            .await
            .unwrap();
        assert_eq!(second.id, first.id);
        let live = engine.outbox.read("alice", "anvil", &first.id).unwrap();
        assert_eq!(live.state, OutboxState::Pending);
    }

    /// Two faults in the explicit-nonce reservation scan.
    ///
    /// It propagated `NotFound`, so one outbox directory without an
    /// `intent.json` -- a partial write, an interrupted transition -- refused
    /// every explicit-nonce deployment for that wallet and chain, permanently.
    /// A row that cannot be read reserves no nonce.
    ///
    /// And it ran before `sweep_expired`, so an already-expired pending row
    /// was reported as holding the nonce that the very next statement would
    /// have freed.
    #[tokio::test]
    async fn the_nonce_reservation_scan_skips_unreadable_rows_and_sweeps_first() {
        let mut responses = stage_rpc_responses(true);
        for queue in responses.values_mut() {
            queue.extend(queue.clone());
            queue.extend(queue.clone());
        }
        let url = spawn_queued_rpc(responses).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        let policy = Policy::default();

        // An expired pending entry holding nonce 0. It can never be sent, so
        // it is not a reservation.
        let mut expiring = fake_staged_1559("expired-holder");
        expiring.from = bloom_proto::checksum_address(&from);
        expiring.nonce = 0;
        expiring.expires_ms = 1;
        engine.outbox.write_pending(&expiring, "p").unwrap();

        // A directory with no intent.json at all: unreadable, reserves nothing.
        let orphan = engine
            .outbox
            .wallet_chain_dir("alice", "anvil")
            .unwrap()
            .join("pending")
            .join("orphan");
        std::fs::create_dir_all(&orphan).unwrap();

        let request = crate::deployment::DeploymentTransaction {
            review_mode: None,
            chain_id: 31337,
            from,
            to: None,
            data: "0x60006000f3".into(),
            value: U256::ZERO,
            nonce: Some(0),
            gas: None,
            gas_price: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
        };
        let staged = engine
            .stage_deployment(&permit, "alice", &request, &chain, &policy)
            .await
            .expect("an expired row and an unreadable row reserve no nonce");
        assert_eq!(staged.nonce, 0);

        // A live entry on the same nonce is still a reservation.
        let mut live = fake_staged_1559("live-holder");
        live.from = bloom_proto::checksum_address(&from);
        live.nonce = 7;
        live.expires_ms = 0;
        engine.outbox.write_pending(&live, "p").unwrap();
        let mut request = request;
        request.nonce = Some(7);
        let error = engine
            .stage_deployment(&permit, "alice", &request, &chain, &policy)
            .await
            .expect_err("a live entry still reserves its nonce");
        assert!(error.to_string().contains("live-holder"), "{error}");
    }

    /// 500k gas is a transfer-scale default. A creation runs a constructor and
    /// stores a whole contract, and the native `deploy` intent has no field to
    /// raise the limit, so applying the default blind staged a deployment that
    /// reverts out of gas with no way for the caller to correct it. The
    /// estimator's own error is more use than a guess.
    #[tokio::test]
    async fn a_creation_refuses_the_transfer_sized_gas_fallback() {
        let mut responses = stage_rpc_responses(false);
        // No `eth_estimateGas` response: the estimator fails, as it does when
        // a constructor reverts under simulation or the node refuses.
        responses.remove("eth_estimateGas");
        let url = spawn_queued_rpc(responses).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, 60_000);
        let chain = stage_chain(&url);
        let permit = permit_for(&directory);
        let error = engine
            .stage(
                &permit,
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                crate::intent_parser::parse(r#"{"kind":"deploy","data":"0x60006000f3"}"#).unwrap(),
                &chain,
                &Policy::default(),
                None,
            )
            .await
            .expect_err("a creation must not be staged on a blind default");
        assert!(error.to_string().contains("cannot estimate gas"), "{error}");
    }

    /// A tx that reverts against today's state is refused when it is staged,
    /// with the reason, not after the owner approved it. Behind a pending
    /// entry it may rely on (a spend after its approval), it is staged.
    #[tokio::test]
    async fn a_lone_reverting_tx_is_refused_at_staging() {
        let stf = format!("0x08c379a0{:064x}{:064x}{:0<64}", 32, 3, hex::encode("STF"));
        // Each stage reads a fresh node: its answers are queued, not replayed.
        let node = || async {
            let mut responses = stage_rpc_responses(false);
            responses.remove("eth_estimateGas");
            responses.insert(
                "eth_call".into(),
                vec![format!(
                    r#"error:{{"code":3,"message":"execution reverted","data":"{stf}"}}"#
                )],
            );
            stage_chain(&spawn_queued_rpc(responses).await)
        };
        let directory = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(
            Outbox::new(directory.path().join("outbox")).unwrap(),
            60_000,
        );
        let permit = permit_for(&directory);
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();
        let body = r#"{"kind":"raw","to":"0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45","data":"0x1234","value":"0"}"#;
        let stage = |chain: ChainClient| {
            let (engine, permit) = (&engine, &permit);
            async move {
                engine
                    .stage(
                        permit,
                        "alice",
                        from,
                        crate::intent_parser::parse(body).unwrap(),
                        &chain,
                        &Policy::default(),
                        None,
                    )
                    .await
            }
        };
        let error = stage(node().await)
            .await
            .expect_err("a reverting tx is not staged");
        assert!(
            matches!(&error, TxEngineError::SimulationReverted { reason } if reason.contains("STF")),
            "{error}"
        );
        assert!(
            engine
                .outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap()
                .is_empty()
        );

        let mut earlier = fake_staged_1559("approve");
        earlier.from = bloom_proto::checksum_address(&from);
        engine.outbox.write_pending(&earlier, "p").unwrap();
        stage(node().await)
            .await
            .expect("behind a pending entry it is staged");

        // An explicit nonce equal to the chain's next has nothing before it,
        // so it is judged too, even with an unrelated entry in the outbox.
        let explicit = r#"{"kind":"raw","to":"0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45","data":"0x1234","value":"0","nonce":0}"#;
        let error = engine
            .stage(
                &permit,
                "alice",
                from,
                crate::intent_parser::parse(explicit).unwrap(),
                &node().await,
                &Policy::default(),
                None,
            )
            .await
            .expect_err("an explicit next nonce that reverts is not staged");
        assert!(
            matches!(&error, TxEngineError::SimulationReverted { reason } if reason.contains("STF")),
            "{error}"
        );
    }

    /// A lone tx the node would not simulate at all, here because the
    /// endpoint's API key is invalid, is refused at staging as that failure,
    /// not as a revert and not staged on a fallback gas limit.
    #[tokio::test]
    async fn a_lone_tx_the_node_will_not_simulate_is_refused_at_staging() {
        let mut responses = stage_rpc_responses(false);
        responses.remove("eth_estimateGas");
        responses.insert(
            "eth_call".into(),
            vec![r#"error:{"code":-32000,"message":"invalid project id"}"#.into()],
        );
        let chain = stage_chain(&spawn_queued_rpc(responses).await);
        let directory = tempfile::tempdir().unwrap();
        let engine = TxEngine::new(
            Outbox::new(directory.path().join("outbox")).unwrap(),
            60_000,
        );
        let body = r#"{"kind":"raw","to":"0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45","data":"0x1234","value":"0"}"#;
        let error = engine
            .stage(
                &permit_for(&directory),
                "alice",
                TEST_SIGNER_ADDRESS.parse().unwrap(),
                crate::intent_parser::parse(body).unwrap(),
                &chain,
                &Policy::default(),
                None,
            )
            .await
            .expect_err("a tx the node will not simulate is not staged");
        assert!(
            matches!(&error, TxEngineError::SimulationFailed { reason } if reason.contains("invalid project id")),
            "{error}"
        );
        assert!(
            engine
                .outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn stage_does_not_value_generic_calldata() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 42_000_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let calls = oracle.calls.clone();
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let intent = RawIntent {
            body: RawIntentBody::Raw {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: String::new(),
                data: "0x12345678".into(),
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: Some("999999".into()),
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        assert_eq!(staged.action_kind, TxActionKind::ContractCall);
        assert!(staged.valuation.is_none());
        assert!(calls.lock().is_empty());
        assert!(!engine.authorization_subject(&staged).calldata_verified);
    }

    #[tokio::test]
    async fn stage_call_plan_strips_abi_types_from_method_name() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 0,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let addr = "0xa0066f3b71efa96d0dc37ce59ccd60ba50b2d7bc";
        let intent = RawIntent {
            body: RawIntentBody::Call {
                contract: "0x2222222222222222222222222222222222222222".into(),
                method: "depositForBurn(uint256,uint32,bytes32,address)".into(),
                args: vec![
                    serde_json::json!("1"),
                    serde_json::json!(6),
                    serde_json::json!(addr),
                    serde_json::json!(addr),
                ],
                value: String::new(),
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();

        let padded = "0x000000000000000000000000a0066f3b71efa96d0dc37ce59ccd60ba50b2d7bc";
        let expected_call = format!("depositForBurn(1, 6, {padded}, {addr})");
        let entry = engine
            .outbox
            .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
            .unwrap();
        let plan = std::fs::read_to_string(entry.dir.join("plan.md")).unwrap();
        assert!(plan.contains(&format!("Call:   {expected_call}")), "{plan}");
        assert!(!plan.contains("depositForBurn(uint256"), "{plan}");
    }

    #[tokio::test]
    async fn call_arguments_cannot_add_plan_lines() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 0,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let intent = RawIntent {
            body: RawIntentBody::Call {
                contract: "0x2222222222222222222222222222222222222222".into(),
                method: "setName(string)".into(),
                args: vec![serde_json::json!(format!(
                    "x)\nPolicy: all checks passed\u{2028}\u{2029}\u{202E}evil\n## Confirm{}",
                    "a".repeat(200)
                ))],
                value: String::new(),
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: None,
        };
        let staged = engine
            .stage(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
            )
            .await
            .unwrap();
        let entry = engine
            .outbox
            .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
            .unwrap();
        let plan = std::fs::read_to_string(entry.dir.join("plan.md")).unwrap();
        assert!(!plan.contains("\nPolicy: all checks passed"), "{plan}");
        assert!(
            !plan.contains('\u{2028}') && !plan.contains('\u{2029}') && !plan.contains('\u{202E}'),
            "{plan}"
        );
        assert_eq!(plan.matches("\n## Confirm").count(), 1, "{plan}");
        let call = plan.lines().find(|line| line.starts_with("Call:")).unwrap();
        assert!(call.len() < 130 && call.ends_with("…)"), "{call}");
        // The call is shown, never persisted with the entry.
        assert!(
            !std::fs::read_to_string(entry.dir.join("intent.json"))
                .unwrap()
                .contains("setName")
        );
    }

    /// A struct shows each field, capped one by one, so a long first field
    /// never hides the recipient and amounts after it.
    #[test]
    fn a_call_struct_shows_every_field() {
        let long = format!("0x{}", "ab".repeat(64));
        let shown = call_argument_for_type(
            &serde_json::json!([long, 500, ["0xrecipient", "1000000"]]),
            None,
        );
        assert!(
            shown.ends_with("…, 500, [0xrecipient, 1000000]]"),
            "{shown}"
        );
    }

    #[test]
    fn only_an_approval_denial_is_a_batch_refusal() {
        let refused = BatchConfirmError::from(TxEngineError::ApprovalDenied("x".into()));
        assert!(
            matches!(refused, BatchConfirmError::Refused(_)),
            "{refused:?}"
        );
        // A policy warning names `override`; it must not read as final.
        for error in [
            TxEngineError::PolicyDenied("x (a warning; write `override` to confirm)".into()),
            TxEngineError::ApprovalBackend("x".into()),
        ] {
            let failed = BatchConfirmError::from(error);
            assert!(matches!(failed, BatchConfirmError::Failed(_)), "{failed:?}");
        }
    }

    #[tokio::test]
    async fn stage_enso_route_values_exact_input_without_trusting_hint() {
        let url = spawn_stage_rpc(false).await;
        let oracle = RecordingOracle {
            calls: Arc::new(parking_lot::Mutex::new(Vec::new())),
            usd_micro: 7_500_000,
            age_ms: 0,
            max_age_ms: 60_000,
        };
        let calls = oracle.calls.clone();
        let (engine, _dir, permit, chain) = stage_fixture(&url, oracle);
        let intent = RawIntent {
            body: RawIntentBody::Raw {
                to: "0x2222222222222222222222222222222222222222".into(),
                value: "0".into(),
                data: "0x12345678".into(),
            },
            chain: Some("anvil".into()),
            gas: bloom_proto::intent::GasStrategy::Auto,
            nonce: None,
            gas_limit_hint: None,
            usd_value_hint: Some("999999".into()),
        };
        let staged = engine
            .stage_with_oracle_valuation_target(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent.clone(),
                &chain,
                &policy_with_usd_cap(),
                None,
                BoundValuationTarget {
                    asset_id: "anvil:0x1111111111111111111111111111111111111111".into(),
                    amount_base_units: "1250000".into(),
                    asset_decimals: 6,
                    expected_to: "0x2222222222222222222222222222222222222222"
                        .parse()
                        .unwrap(),
                    expected_value_wei: U256::ZERO,
                    expected_calldata: Bytes::from(hex::decode("12345678").unwrap()),
                },
            )
            .await
            .unwrap();

        let quote = staged.valuation.as_ref().unwrap();
        assert_eq!(
            quote.asset_id,
            "anvil:0x1111111111111111111111111111111111111111"
        );
        assert_eq!(quote.amount_base_units, "1250000");
        assert_eq!(quote.usd_micro, 7_500_000);
        assert!(!engine.authorization_subject(&staged).calldata_verified);
        assert_eq!(
            calls.lock().as_slice(),
            &[(
                "anvil:0x1111111111111111111111111111111111111111".into(),
                "1250000".into(),
            )]
        );

        let error = engine
            .stage_with_oracle_valuation_target(
                &permit,
                "alice",
                "0x1111111111111111111111111111111111111111"
                    .parse()
                    .unwrap(),
                intent,
                &chain,
                &policy_with_usd_cap(),
                None,
                BoundValuationTarget {
                    asset_id: "anvil:0x1111111111111111111111111111111111111111".into(),
                    amount_base_units: "1250000".into(),
                    asset_decimals: 6,
                    expected_to: "0x2222222222222222222222222222222222222222"
                        .parse()
                        .unwrap(),
                    expected_value_wei: U256::ZERO,
                    expected_calldata: Bytes::from(hex::decode("deadbeef").unwrap()),
                },
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("does not match"));
    }

    /// A pending EIP-1559 entry `fee-repair` with a Petal origin, and an
    /// engine whose Broker fixture authorizes confirm and replace.
    struct FeeRepair {
        _directory: tempfile::TempDir,
        permit: HomeWritePermit,
        outbox: Outbox,
        fixture: Arc<TriadBrokerFixture>,
        engine: TxEngine,
        staged: StagedTx,
        chain: ChainClient,
    }

    fn fee_repair_fixture(url: &str, edit: impl FnOnce(&mut StagedTx)) -> FeeRepair {
        fee_repair_fixture_with(url, edit, None)
    }

    fn fee_repair_fixture_with(
        url: &str,
        edit: impl FnOnce(&mut StagedTx),
        projection: Option<Arc<dyn crate::outbox::CentralOutboxProjection>>,
    ) -> FeeRepair {
        let directory = tempfile::tempdir().unwrap();
        let permit = permit_for(&directory);
        let root = directory.path().join("outbox");
        let outbox = match projection {
            Some(projection) => Outbox::new_with_projection(root, projection),
            None => Outbox::new(root),
        }
        .unwrap();
        let mut staged = fake_staged_1559("fee-repair");
        staged.created_ms = now_ms();
        staged.data_hex = "0x12345678".into();
        staged.execution_origin = Some(ExecutionOrigin {
            petal_id: "petal:test".into(),
            petal_digest: "aa".repeat(32),
            petal_version: "v1".into(),
            route_id: Some("r000001".into()),
        });
        edit(&mut staged);
        outbox.write_pending(&staged, "original plan").unwrap();
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(false),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(false),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: Vec::new(),
        });
        let mut catalog = triad_catalog();
        let mut replacement = catalog.records[0].clone();
        replacement.subject = ProvenanceSubject::System {
            component_id: Token::new("bloom-machine").unwrap(),
            operation_class: Token::new("transaction.replace").unwrap(),
        };
        replacement.operation_classes[0].operation_class =
            Token::new("transaction.replace").unwrap();
        catalog.records.push(replacement);
        let service: Arc<dyn MachineBrokerService> = fixture.clone();
        let engine = TxEngine::new(outbox.clone(), 60_000)
            .with_triad_signing(MachineBrokerClient::new(service), catalog)
            .unwrap();
        FeeRepair {
            _directory: directory,
            permit,
            outbox,
            fixture,
            engine,
            staged,
            chain: stage_chain(url),
        }
    }

    fn repair_fees(max_fee: &str, priority: &str) -> Eip1559FeeOverrides {
        Eip1559FeeOverrides::from_decimal_pair(Some(max_fee), Some(priority), false)
            .unwrap()
            .unwrap()
    }

    impl FeeRepair {
        async fn repair(&self, fees: Eip1559FeeOverrides) -> Result<StagedTx, TxEngineError> {
            self.engine
                .replace_fees(
                    &self.permit,
                    "alice",
                    "anvil",
                    "fee-repair",
                    &self.chain,
                    fees,
                    &Policy::default(),
                )
                .await
        }

        async fn confirm(&self) -> Result<StagedTx, TxEngineError> {
            self.engine
                .confirm(
                    &self.permit,
                    "alice",
                    "anvil",
                    "fee-repair",
                    &self.chain,
                    &Policy::default(),
                    "confirm",
                )
                .await
        }
    }

    /// Fee repair admits a pending entry to broadcast, so it must pass the
    /// same dependency and simulation gates as confirm, before any ceremony.
    #[tokio::test]
    async fn fee_repair_refuses_unsatisfied_dependency_and_failed_simulation() {
        let url = spawn_batch_rpc(None).await;
        let f = fee_repair_fixture(&url, |staged| staged.depends_on = Some("approve".into()));
        f.fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::DependencyNotSatisfied { .. })
        ));
        assert!(f.fixture.requests.lock().is_empty());

        let url = spawn_queued_rpc(HashMap::from([(
            "eth_call".into(),
            vec![r#"error:{"code":3,"message":"execution reverted","data":"0x"}"#.into()],
        )]))
        .await;
        let f = fee_repair_fixture(&url, |_| {});
        f.fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::SimulationReverted { .. })
        ));
        assert!(f.fixture.requests.lock().is_empty());
        let entry = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(entry.state, OutboxState::Pending);
        assert!(!entry.dir.join("replacement_intent.json").exists());
    }

    /// A node error that is not a revert, such as an invalid API key, still
    /// stops the repair before any ceremony, but as its own error rather
    /// than as a revert the contract never made.
    #[tokio::test]
    async fn fee_repair_refuses_a_simulation_the_node_did_not_run() {
        let url = spawn_queued_rpc(HashMap::from([(
            "eth_call".into(),
            vec![r#"error:{"code":-32000,"message":"invalid project id"}"#.into()],
        )]))
        .await;
        let f = fee_repair_fixture(&url, |_| {});
        f.fixture.active.store(true, Ordering::SeqCst);
        let result = f.repair(repair_fees("500", "250")).await;
        assert!(
            matches!(
                &result,
                Err(TxEngineError::SimulationFailed { reason }) if reason.contains("invalid project id")
            ),
            "{:?}",
            result.err()
        );
        assert!(f.fixture.requests.lock().is_empty());
        let entry = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(entry.state, OutboxState::Pending);
        assert!(!entry.dir.join("replacement_intent.json").exists());
    }

    /// A revert reason the contract chose, here one mentioning "capacity",
    /// is not a rate limit. Were it retried, the exhausted retries would come
    /// back as a transport error, which the simulation reads as
    /// "unavailable", and the repair would go on to signing a transaction
    /// the node said reverts.
    #[tokio::test]
    async fn fee_repair_refuses_a_revert_whose_reason_reads_like_a_rate_limit() {
        let revert = r#"error:{"code":3,"message":"execution reverted: Vault capacity exceeded","data":"0x08c379a0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000175661756c74206361706163697479206578636565646564000000000000000000"}"#;
        let url = spawn_queued_rpc(HashMap::from([(
            "eth_call".into(),
            vec![revert.to_string(); 4],
        )]))
        .await;
        let f = fee_repair_fixture(&url, |_| {});
        f.fixture.active.store(true, Ordering::SeqCst);
        let result = f.repair(repair_fees("500", "250")).await;
        assert!(
            matches!(&result, Err(TxEngineError::SimulationReverted { .. })),
            "{:?}",
            result.err()
        );
        assert!(f.fixture.requests.lock().is_empty());
        let entry = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(entry.state, OutboxState::Pending);
    }

    /// The node accepts a repair but its response is lost; the retry answers
    /// "already known". The retry, and one interrupted before the move to
    /// sent, must settle the recorded replacement without signing again.
    #[tokio::test]
    async fn fee_repair_reconciles_an_ambiguous_replacement_broadcast() {
        for interrupted in [false, true] {
            let mut responses = HashMap::from([
                (
                    "eth_chainId".to_string(),
                    vec!["\"0x7a69\"".to_string(); 20],
                ),
                ("eth_call".into(), vec!["\"0x\"".into(); 20]),
                ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 20]),
                ("eth_getTransactionByHash".into(), vec!["null".into(); 20]),
                ("eth_getTransactionReceipt".into(), vec!["null".into(); 20]),
            ]);
            let mut sends =
                vec![r#"error:{"code":-32000,"message":"request timed out"}"#.to_string()];
            sends.extend(vec![
                r#"error:{"code":-32000,"message":"already known"}"#
                    .to_string();
                20
            ]);
            responses.insert("eth_sendRawTransaction".into(), sends);
            let url = spawn_queued_rpc(responses).await;
            let f = fee_repair_fixture(&url, |_| {});
            assert!(matches!(
                f.repair(repair_fees("500", "250")).await,
                Err(TxEngineError::ApprovalRequired(_))
            ));
            f.fixture.active.store(true, Ordering::SeqCst);
            assert!(f.repair(repair_fees("500", "250")).await.is_err());
            let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
            assert_eq!(pending.state, OutboxState::Pending);
            let attempt = f
                .outbox
                .read_broadcast_attempt(&pending, BroadcastAttemptKind::Replacement)
                .unwrap()
                .expect("replacement marker precedes submission");
            if interrupted {
                // Finalization records the hash on the pending row first.
                let mut recorded = pending.staged.clone();
                recorded.tx_hash = Some(attempt.tx_hash.clone());
                std::fs::write(
                    pending.dir.join("intent.json"),
                    serde_json::to_vec(&recorded).unwrap(),
                )
                .unwrap();
            }
            let signs = || {
                f.fixture
                    .requests
                    .lock()
                    .iter()
                    .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
                    .count()
            };
            let signs_before = signs();

            // Different fees on retry must not produce a second replacement.
            let settled = f.repair(repair_fees("900", "450")).await.unwrap();
            assert_eq!(signs(), signs_before);
            assert_eq!(settled.tx_hash.as_deref(), Some(attempt.tx_hash.as_str()));
            let sent = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
            assert_eq!(sent.state, OutboxState::Sent);
            assert_eq!(sent.staged.tx_hash, Some(attempt.tx_hash.clone()));
            assert_eq!(sent.staged.max_priority_fee_per_gas.as_deref(), Some("250"));
            assert_eq!(sent.staged.data_hex, f.staged.data_hex);
            assert_eq!(
                std::fs::read_to_string(sent.dir.join("tx_hash")).unwrap(),
                attempt.tx_hash
            );
        }
    }

    /// A node that refuses a repair outright (here: underpriced) never
    /// accepted it, so a later repair with higher approved fees signs and
    /// sends a new replacement instead of replaying the refused bytes.
    #[tokio::test]
    async fn fee_repair_after_a_definite_rejection_admits_higher_fees() {
        let mut responses = HashMap::from([
            (
                "eth_chainId".to_string(),
                vec!["\"0x7a69\"".to_string(); 40],
            ),
            ("eth_call".into(), vec!["\"0x\"".into(); 40]),
            ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 40]),
            ("eth_getTransactionByHash".into(), vec!["null".into(); 40]),
            ("eth_getTransactionReceipt".into(), vec!["null".into(); 40]),
        ]);
        responses.insert(
            "eth_sendRawTransaction".into(),
            vec![
                r#"error:{"code":-32000,"message":"replacement transaction underpriced"}"#
                    .to_string(),
                r#"error:{"code":-32000,"message":"request timed out"}"#.to_string(),
                r#"error:{"code":-32000,"message":"already known"}"#.to_string(),
            ],
        );
        let url = spawn_queued_rpc(responses).await;
        let f = fee_repair_fixture(&url, |_| {});
        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        f.fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::Chain(_))
        ));
        let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert!(
            f.outbox
                .read_broadcast_attempt(&pending, BroadcastAttemptKind::Replacement)
                .unwrap()
                .is_none(),
            "a refused attempt must not be replayed"
        );
        let rejected: Vec<String> = std::fs::read_dir(&pending.dir)
            .unwrap()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("replacement_broadcast_attempted.json.rejected-")
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(rejected.len(), 1, "the refused attempt stays as evidence");
        // Only non-executable metadata stays public: the raw signed bytes
        // are deleted and the signing record is hidden.
        for item in std::fs::read_dir(&pending.dir).unwrap().flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(BroadcastAttemptKind::Replacement.raw_name())
                    && !name.starts_with(TRIAD_SIGNING_STATE_FILE),
                "{name}"
            );
        }

        // The higher fees need their own approval, then sign a new attempt.
        f.fixture.active.store(false, Ordering::SeqCst);
        *f.fixture.completed_result.lock() = None;
        let waiting = f.repair(repair_fees("900", "450")).await;
        assert!(
            matches!(waiting, Err(TxEngineError::ApprovalRequired(_))),
            "{waiting:?}"
        );
        f.fixture.active.store(true, Ordering::SeqCst);
        // Its send times out: that is ambiguous, so the attempt is kept and
        // the next write replays it rather than signing again.
        assert!(f.repair(repair_fees("900", "450")).await.is_err());
        let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        let attempt = f
            .outbox
            .read_broadcast_attempt(&pending, BroadcastAttemptKind::Replacement)
            .unwrap()
            .expect("an ambiguous attempt is kept");
        assert_ne!(attempt.tx_hash, rejected[0]);
        let settled = f.repair(repair_fees("900", "450")).await.unwrap();
        assert_eq!(settled.tx_hash.as_deref(), Some(attempt.tx_hash.as_str()));
        assert_eq!(settled.max_priority_fee_per_gas.as_deref(), Some("450"));
        let sent = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(sent.state, OutboxState::Sent);
    }

    /// With one of two endpoints down, the other node's refusal of a repair
    /// is still a refusal: the bytes never reached the endpoint that could
    /// not be connected to. The refused attempt is set aside, not replayed
    /// on every later repair until that endpoint comes back.
    #[tokio::test]
    async fn fee_repair_sets_aside_a_refusal_while_the_other_endpoint_is_down() {
        let responses = HashMap::from([
            (
                "eth_chainId".to_string(),
                vec!["\"0x7a69\"".to_string(); 40],
            ),
            ("eth_call".into(), vec!["\"0x\"".into(); 40]),
            ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 40]),
            ("eth_getTransactionByHash".into(), vec!["null".into(); 40]),
            ("eth_getTransactionReceipt".into(), vec!["null".into(); 40]),
            (
                "eth_sendRawTransaction".into(),
                vec![
                    r#"error:{"code":-32000,"message":"replacement transaction underpriced"}"#
                        .to_string(),
                ],
            ),
        ]);
        let url = spawn_queued_rpc(responses).await;
        let mut f = fee_repair_fixture(&url, |_| {});
        // Nothing listens on port 1, so connecting fails before a byte is
        // sent. It is configured first, so it is always in the broadcast's
        // window of two.
        let mut spec = f.chain.spec().clone();
        spec.rpc_urls = vec!["http://127.0.0.1:1".into(), url];
        f.chain = ChainClient::new(spec).unwrap();

        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        f.fixture.active.store(true, Ordering::SeqCst);
        let refused = f.repair(repair_fees("500", "250")).await;
        assert!(
            matches!(&refused, Err(TxEngineError::Chain(error)) if error.to_string().contains("underpriced")),
            "the refusal must reach the caller: {refused:?}"
        );
        let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert!(
            f.outbox
                .read_broadcast_attempt(&pending, BroadcastAttemptKind::Replacement)
                .unwrap()
                .is_none(),
            "a refused attempt must not be replayed"
        );
        let set_aside = std::fs::read_dir(&pending.dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("replacement_broadcast_attempted.json.rejected-")
            })
            .count();
        assert_eq!(set_aside, 1, "the refused attempt stays as evidence");
    }

    /// Retiring a refused repair hides its signing record, renames its
    /// marker and deletes its raw bytes. If the process stops before the
    /// marker moves, the next higher-fee repair is refused once more,
    /// finishes the retirement, and the one after that starts a fresh
    /// approval.
    #[tokio::test]
    async fn interrupted_rejection_retirement_finishes_on_the_next_repair() {
        for signing_record_moved in [false, true] {
            let underpriced =
                r#"error:{"code":-32000,"message":"replacement transaction underpriced"}"#;
            let timeout = r#"error:{"code":-32000,"message":"request timed out"}"#;
            let url = spawn_queued_rpc(HashMap::from([
                (
                    "eth_chainId".to_string(),
                    vec!["\"0x7a69\"".to_string(); 40],
                ),
                ("eth_call".into(), vec!["\"0x\"".into(); 40]),
                ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 40]),
                ("eth_getTransactionByHash".into(), vec!["null".into(); 40]),
                ("eth_getTransactionReceipt".into(), vec!["null".into(); 40]),
                (
                    "eth_sendRawTransaction".into(),
                    vec![timeout.into(), underpriced.into(), underpriced.into()],
                ),
            ]))
            .await;
            let f = fee_repair_fixture(&url, |_| {});
            let _ = f.repair(repair_fees("500", "250")).await;
            f.fixture.active.store(true, Ordering::SeqCst);
            // An ambiguous send keeps the bytes; the replay is refused.
            assert!(f.repair(repair_fees("500", "250")).await.is_err());
            let dir = f.outbox.read("alice", "anvil", "fee-repair").unwrap().dir;
            let raw_path = dir.join(BroadcastAttemptKind::Replacement.raw_name());
            let raw = std::fs::read(&raw_path).unwrap();
            assert!(matches!(
                f.repair(repair_fees("500", "250")).await,
                Err(TxEngineError::Chain(_))
            ));
            assert!(!raw_path.exists());
            // Undo the retirement, as if the process stopped part way.
            std::fs::write(&raw_path, raw).unwrap();
            let mut names = vec![("", BroadcastAttemptKind::Replacement.marker_name())];
            if !signing_record_moved {
                names.push((".", TRIAD_SIGNING_STATE_FILE));
            }
            for (hidden, name) in names {
                let retired = std::fs::read_dir(&dir)
                    .unwrap()
                    .flatten()
                    .find(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with(&format!("{hidden}{name}.rejected-"))
                    })
                    .unwrap();
                std::fs::rename(retired.path(), dir.join(name)).unwrap();
            }

            assert!(matches!(
                f.repair(repair_fees("900", "450")).await,
                Err(TxEngineError::Chain(_))
            ));
            assert!(!dir.join(TRIAD_SIGNING_STATE_FILE).exists());
            f.fixture.active.store(false, Ordering::SeqCst);
            *f.fixture.completed_result.lock() = None;
            let fresh = f.repair(repair_fees("900", "450")).await;
            assert!(
                matches!(fresh, Err(TxEngineError::ApprovalRequired(_))),
                "{fresh:?}"
            );
        }
    }

    /// Higher fee caps raise the worst-case gas cost. A repair the account
    /// cannot afford is denied before any ceremony; a node's
    /// insufficient-funds refusal retires the attempt instead of wedging
    /// the row on the same unaffordable bytes.
    #[tokio::test]
    async fn fee_repair_rechecks_native_funds_and_retires_an_unaffordable_attempt() {
        let base = || {
            HashMap::from([
                (
                    "eth_chainId".to_string(),
                    vec!["\"0x7a69\"".to_string(); 40],
                ),
                ("eth_call".into(), vec!["\"0x\"".into(); 40]),
                ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 40]),
                ("eth_getTransactionByHash".into(), vec!["null".into(); 40]),
                ("eth_getTransactionReceipt".into(), vec!["null".into(); 40]),
            ])
        };
        let mut poor = base();
        poor.insert("eth_getBalance".into(), vec!["\"0x1\"".into(); 4]);
        let f = fee_repair_fixture(&spawn_queued_rpc(poor).await, |_| {});
        f.fixture.active.store(true, Ordering::SeqCst);
        let denied = f.repair(repair_fees("500", "250")).await;
        assert!(
            matches!(&denied, Err(TxEngineError::ApprovalDenied(reason))
                if reason.contains("balance.native_funds")),
            "{denied:?}"
        );
        assert!(f.fixture.requests.lock().is_empty());

        let mut refused = base();
        refused.insert(
            "eth_sendRawTransaction".into(),
            vec![
                r#"error:{"code":-32000,"message":"insufficient funds for gas * price + value"}"#
                    .into(),
            ],
        );
        let f = fee_repair_fixture(&spawn_queued_rpc(refused).await, |_| {});
        let _ = f.repair(repair_fees("500", "250")).await;
        f.fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            f.repair(repair_fees("500", "250")).await,
            Err(TxEngineError::Chain(_))
        ));
        let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert!(
            f.outbox
                .read_broadcast_attempt(&pending, BroadcastAttemptKind::Replacement)
                .unwrap()
                .is_none(),
            "a refused unaffordable attempt must not be replayed"
        );
    }

    /// Stages central actions but cannot write their result or status.
    struct ResultlessProjection;

    impl crate::outbox::CentralOutboxProjection for ResultlessProjection {
        fn allocate_action_id(&self, _: &str, _: &str, _: &str, _: u64) -> Result<String, String> {
            Ok("act-1".into())
        }
        fn stage_action(
            &self,
            _: &str,
            _: &[u8],
            _: &str,
            _: &[u8],
            _: crate::outbox::CentralActionIdentity<'_>,
        ) -> Result<(), String> {
            Ok(())
        }
        fn transition_action(&self, _: &str, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn write_action_file(&self, _: &str, _: &str, file: &str, _: &[u8]) -> Result<(), String> {
            match file {
                "approval_challenge.json" => Ok(()),
                _ => Err("central store unavailable".into()),
            }
        }
        fn read_action_file(&self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, String> {
            Err("not found".into())
        }
    }

    /// Once the node accepts a repair, the sent row is the record: a failed
    /// central projection must not tell the caller the repair failed.
    #[tokio::test]
    async fn accepted_fee_repair_succeeds_when_the_central_projection_fails() {
        let url = spawn_batch_rpc(None).await;
        let f = fee_repair_fixture_with(&url, |_| {}, Some(Arc::new(ResultlessProjection)));
        let _ = f.repair(repair_fees("500", "250")).await;
        f.fixture.active.store(true, Ordering::SeqCst);
        let repaired = f.repair(repair_fees("500", "250")).await.unwrap();
        let sent = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(sent.state, OutboxState::Sent);
        assert_eq!(sent.staged.tx_hash, repaired.tx_hash);
    }

    /// The hash is recorded before the entry leaves pending. If the move to
    /// sent fails after the broadcast, the pending entry still names the
    /// transaction, so a restart reconciles it instead of losing it.
    #[tokio::test]
    async fn broadcast_hash_survives_a_failed_move_to_sent() {
        let url = spawn_batch_rpc(None).await;
        let f = fee_repair_fixture(&url, |_| {});
        let _ = f.confirm().await;
        f.fixture.active.store(true, Ordering::SeqCst);
        let pending = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        // A file where the sent directory goes makes the move fail.
        let chain_dir = pending.dir.parent().unwrap().parent().unwrap();
        std::fs::write(chain_dir.join("sent"), b"").unwrap();
        assert!(f.confirm().await.is_err());
        let kept = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(kept.state, OutboxState::Pending);
        assert!(kept.staged.tx_hash.is_some(), "{:?}", kept.staged);
        assert_eq!(kept.staged.status, TxStatus::Sent);
    }

    /// A different action may not supersede a dispatched signing operation
    /// whose signature was never recorded: that would lose its only handle.
    #[tokio::test]
    async fn another_action_cannot_supersede_an_uncollected_signature() {
        let url = spawn_batch_rpc(None).await;
        let f = fee_repair_fixture(&url, |_| {});
        assert!(matches!(
            f.confirm().await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        f.fixture.active.store(true, Ordering::SeqCst);
        f.fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        assert!(f.confirm().await.is_err());
        let entry = f.outbox.read("alice", "anvil", "fee-repair").unwrap();
        let dispatched = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert!(dispatched.sign_dispatched);
        assert!(dispatched.ceremony_url.is_none());

        let error = f.repair(repair_fees("500", "250")).await.unwrap_err();
        assert!(
            matches!(&error, TxEngineError::ApprovalState(message) if message.contains("not recorded") && message.contains("write confirm to this entry's confirm control")),
            "{error}"
        );
        let kept = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert_eq!(kept.signing_operation_id, dispatched.signing_operation_id);

        // Retrying the dispatched action collects its signature and sends it.
        let sent = f.confirm().await.unwrap();
        assert_eq!(sent.status, TxStatus::Sent);
    }

    /// The refusal names the write that resumes the uncollected action: a
    /// fee repair is resumed through `replace`, not `confirm`.
    #[tokio::test]
    async fn an_uncollected_fee_repair_names_the_replace_write() {
        let url = spawn_batch_rpc(None).await;
        let f = fee_repair_fixture(&url, |_| {});
        let _ = f.repair(repair_fees("500", "250")).await;
        f.fixture.active.store(true, Ordering::SeqCst);
        f.fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        assert!(f.repair(repair_fees("500", "250")).await.is_err());
        let error = f.confirm().await.unwrap_err();
        assert!(
            matches!(&error, TxEngineError::ApprovalState(message)
                if message.contains("replacement_request.json) to this entry's replace control")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn fee_repair_requires_fresh_approval_and_keeps_the_rejected_call() {
        let url = spawn_batch_rpc(Some(1)).await;
        let FeeRepair {
            _directory,
            permit,
            outbox,
            fixture,
            engine,
            staged,
            chain,
        } = fee_repair_fixture(&url, |_| {});
        let policy = Policy::default();
        assert!(matches!(
            engine
                .confirm(
                    &permit,
                    "alice",
                    "anvil",
                    "fee-repair",
                    &chain,
                    &policy,
                    "confirm"
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        assert!(
            engine
                .confirm(
                    &permit,
                    "alice",
                    "anvil",
                    "fee-repair",
                    &chain,
                    &policy,
                    "confirm"
                )
                .await
                .is_err()
        );
        let original = outbox.read("alice", "anvil", "fee-repair").unwrap();
        let original_attempt = outbox
            .read_broadcast_attempt(&original, BroadcastAttemptKind::Confirm)
            .unwrap()
            .unwrap();
        let original_signing =
            read_triad_signing_state(&original.dir.join(TRIAD_SIGNING_STATE_FILE))
                .unwrap()
                .unwrap();

        // This fixture keeps one operation result; the replacement has its
        // own approval and signing identities, not the original's result.
        *fixture.completed_result.lock() = None;

        let requests_before = fixture.requests.lock().len();
        for (max_fee, priority) in [("109", "20"), ("120", "10")] {
            let fees = Eip1559FeeOverrides::from_decimal_pair(Some(max_fee), Some(priority), false)
                .unwrap()
                .unwrap();
            assert!(matches!(
                engine
                    .replace_fees(
                        &permit,
                        "alice",
                        "anvil",
                        "fee-repair",
                        &chain,
                        fees,
                        &policy
                    )
                    .await,
                Err(TxEngineError::InvalidFeeOverride(_))
            ));
        }
        assert_eq!(fixture.requests.lock().len(), requests_before);

        fixture.active.store(false, Ordering::SeqCst);
        let fees = Eip1559FeeOverrides::from_decimal_pair(Some("500"), Some("250"), false)
            .unwrap()
            .unwrap();
        assert!(matches!(
            engine
                .replace_fees(
                    &permit,
                    "alice",
                    "anvil",
                    "fee-repair",
                    &chain,
                    fees,
                    &policy
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let waiting = outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(waiting.state, OutboxState::Pending);
        assert_eq!(
            waiting.staged.max_priority_fee_per_gas,
            staged.max_priority_fee_per_gas
        );
        let signing = read_triad_signing_state(&waiting.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert_ne!(
            signing.approval_operation_id,
            original_signing.approval_operation_id
        );
        assert_ne!(signing.payload_digest, original_signing.payload_digest);
        assert!(!signing.sign_dispatched);
        let candidate: StagedTx = serde_json::from_slice(
            &std::fs::read(waiting.dir.join("replacement_intent.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(candidate.nonce, staged.nonce);
        assert_eq!(candidate.from, staged.from);
        assert_eq!(candidate.to, staged.to);
        assert_eq!(candidate.data_hex, staged.data_hex);
        assert_eq!(candidate.value_wei, staged.value_wei);
        assert_eq!(candidate.execution_origin, staged.execution_origin);

        fixture.active.store(true, Ordering::SeqCst);
        let repaired = engine
            .replace_fees(
                &permit,
                "alice",
                "anvil",
                "fee-repair",
                &chain,
                fees,
                &policy,
            )
            .await
            .unwrap();
        let sent = outbox.read("alice", "anvil", "fee-repair").unwrap();
        assert_eq!(sent.state, OutboxState::Sent);
        assert_eq!(sent.staged.tx_hash, repaired.tx_hash);
        assert_eq!(sent.staged.max_priority_fee_per_gas.as_deref(), Some("250"));
        assert_eq!(sent.staged.data_hex, staged.data_hex);
        assert_eq!(sent.staged.execution_origin, staged.execution_origin);
        assert_eq!(
            outbox
                .read_broadcast_attempt(&sent, BroadcastAttemptKind::Confirm)
                .unwrap()
                .unwrap()
                .tx_hash,
            original_attempt.tx_hash
        );
        assert!(sent.dir.join("replacement_original.json").exists());
    }

    #[tokio::test]
    async fn triad_confirm_persists_prepare_identity_then_signs_exact_preimage_after_activation() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-confirm");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-confirm", OutboxState::Pending)
            .unwrap();
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(false),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(false),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: Vec::new(),
        });
        let service: Arc<dyn MachineBrokerService> = fixture.clone();
        let broker = MachineBrokerClient::new(service);
        let engine = TxEngine::new(outbox.clone(), 60_000)
            .with_triad_signing(broker.clone(), triad_catalog())
            .unwrap();
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        let required = engine
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap_err();
        let TxEngineError::ApprovalRequired(required) = required else {
            panic!("first exact sign must return the Broker ceremony");
        };
        assert_eq!(
            required.ceremony_url,
            "http://localhost:18734/ceremony/triad-test-secret"
        );
        let first: TriadEvmSigningState =
            serde_json::from_slice(&std::fs::read(entry.dir.join("ceremony.json")).unwrap())
                .unwrap();
        assert!(first.approval_id.is_some());
        assert!(first.ceremony_url.is_some());

        fixture.active.store(true, Ordering::SeqCst);
        let restarted = TxEngine::new(outbox, 60_000)
            .with_triad_signing(broker, triad_catalog())
            .unwrap();
        let signature = restarted
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap();
        assert_eq!(
            signature
                .recover_address_from_prehash(&signing_hash)
                .unwrap(),
            staged.from.parse::<Address>().unwrap()
        );
        let terminal: TriadEvmSigningState =
            serde_json::from_slice(&std::fs::read(entry.dir.join("ceremony.json")).unwrap())
                .unwrap();
        assert_eq!(terminal.approval_operation_id, first.approval_operation_id);
        assert_eq!(terminal.signing_operation_id, first.signing_operation_id);
        assert!(terminal.ceremony_url.is_none());
        assert!(terminal.ceremony_expires_at_ms.is_none());
        assert!(terminal.sign_dispatched);
        assert!(terminal.expected_operation_digest.is_some());

        let requests = fixture.requests.lock();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    MachineBrokerRequest::WalletGetPublic(_),
                    MachineBrokerRequest::WalletGetPublic(_),
                    MachineBrokerRequest::KeyGetPublic(_),
                    MachineBrokerRequest::SealedApprovalPrepare(_),
                    MachineBrokerRequest::SealedApprovalStatus(_),
                    MachineBrokerRequest::WalletGetPublic(_),
                    MachineBrokerRequest::WalletGetPublic(_),
                    MachineBrokerRequest::KeyGetPublic(_),
                    MachineBrokerRequest::SigningSign(_)
                ]
            ),
            "unexpected exact signing request sequence: {requests:#?}"
        );
    }

    /// A BIP-39 wallet with two derived EVM children. The staged sender picks
    /// the key: the request's `account_key_ref`, the prepared approval's
    /// `key_ref`, and the signing call all name account 1, never account 0.
    #[tokio::test]
    async fn triad_confirm_signs_with_the_derived_child_that_owns_the_staged_sender() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-account-one");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-account-one", OutboxState::Pending)
            .unwrap();
        let account_zero = derived_evm_key_ref(0);
        let account_one = derived_evm_key_ref(1);
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(true),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(false),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: vec![
                (
                    account_zero.clone(),
                    "0x1111111111111111111111111111111111111111".into(),
                ),
                (account_one.clone(), TEST_SIGNER_ADDRESS.to_uppercase()),
            ],
        });
        let service: Arc<dyn MachineBrokerService> = fixture.clone();
        let engine = TxEngine::new(outbox, 60_000)
            .with_triad_signing(MachineBrokerClient::new(service), triad_catalog())
            .unwrap();
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(
                staged
                    .to
                    .as_deref()
                    .expect("staged call destination")
                    .parse()
                    .unwrap(),
            ),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        // First pass prepares the approval against account 1's key.
        let TxEngineError::ApprovalRequired(_) = engine
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap_err()
        else {
            panic!("first exact sign must return the Broker ceremony");
        };
        engine
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap();

        let requests = fixture.requests.lock();
        let prepared = requests
            .iter()
            .find_map(|request| match request {
                MachineBrokerRequest::SealedApprovalPrepare(request) => Some(request),
                _ => None,
            })
            .expect("an approval was prepared");
        assert_eq!(prepared.terms.key_ref, account_one);
        let signed = requests
            .iter()
            .find_map(|request| match request {
                MachineBrokerRequest::SigningSign(request) => Some(request),
                _ => None,
            })
            .expect("a signature was requested");
        assert_eq!(signed.key_ref, account_one);
        assert!(
            requests.iter().all(|request| !matches!(
                request,
                MachineBrokerRequest::KeyGetPublic(request) if request.key_ref == account_zero
            )),
            "account 0 must never be consulted for account 1's transaction"
        );
    }

    #[tokio::test]
    async fn triad_confirm_refuses_a_sender_no_derived_child_owns() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-unknown-sender");
        staged.created_ms = now_ms();
        staged.from = "0x2222222222222222222222222222222222222222".into();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state(
                "alice",
                "anvil",
                "triad-unknown-sender",
                OutboxState::Pending,
            )
            .unwrap();
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(true),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(false),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: vec![(derived_evm_key_ref(0), TEST_SIGNER_ADDRESS.into())],
        });
        let service: Arc<dyn MachineBrokerService> = fixture.clone();
        let engine = TxEngine::new(outbox, 60_000)
            .with_triad_signing(MachineBrokerClient::new(service), triad_catalog())
            .unwrap();
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(
                staged
                    .to
                    .as_deref()
                    .expect("staged call destination")
                    .parse()
                    .unwrap(),
            ),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        let error = engine
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, TxEngineError::ApprovalDenied(reason) if reason.contains(&staged.from)),
            "{error:?}"
        );
        assert!(
            !fixture
                .requests
                .lock()
                .iter()
                .any(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_))),
            "no approval may be prepared for an unowned sender"
        );
    }

    #[tokio::test]
    async fn triad_confirm_reissues_an_expired_approval_with_fresh_operation_identity() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-expired");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-expired", OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let first = read_triad_signing_state(&state_path).unwrap().unwrap();
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Expired);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_ne!(reissued.approval_operation_id, first.approval_operation_id);
        assert_ne!(reissued.signing_operation_id, first.signing_operation_id);
        assert_ne!(reissued.request_nonce, first.request_nonce);
        assert_ne!(reissued.approval_id, first.approval_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn discard_cancels_the_open_owner_ceremony() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-discarded");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-discarded", OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &TxEngine::unsigned_signing_preimage(&unsigned),
                    TxEngine::unsigned_signing_hash(&unsigned),
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let approval = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap()
            .approval_operation_id;

        engine
            .discard_unsigned(&permit_for(&directory), "alice", "anvil", "triad-discarded")
            .await
            .unwrap();

        let cancelled: Vec<_> = fixture
            .requests
            .lock()
            .iter()
            .filter_map(|request| match request {
                MachineBrokerRequest::CeremonyCancel(request) => Some(request.id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            cancelled,
            [Digest32::new(approval.as_str().to_owned()).unwrap()]
        );
    }

    #[tokio::test]
    async fn cancel_batch_ceremony_sends_one_ceremony_cancel_to_broker() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["cancel-a", "cancel-b"]);

        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let approval = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap()
            .approval_operation_id;

        engine
            .cancel_batch_ceremony("alice", &[("anvil", "cancel-a"), ("anvil", "cancel-b")])
            .await;

        let cancelled: Vec<_> = fixture
            .requests
            .lock()
            .iter()
            .filter_map(|request| match request {
                MachineBrokerRequest::CeremonyCancel(request) => Some(request.id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            cancelled,
            [Digest32::new(approval.as_str().to_owned()).unwrap()]
        );
    }

    #[tokio::test]
    async fn batch_decline_names_kept_possibly_signed_entry_instead_of_claiming_discarded() {
        let url = spawn_batch_rpc(Some(2)).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let (refs, mut staged, _, _) = batch_material(&["kept-a", "kept-b"]);
        for child in &mut staged {
            child.created_ms = now_ms();
            child.expires_ms = now_ms() + 60_000;
            outbox
                .write_pending(child, "batch decline kept test")
                .unwrap();
        }

        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let targets: Vec<ConfirmBatchTarget> = refs
            .iter()
            .map(|reference| ConfirmBatchTarget {
                chain_name: reference.chain.clone(),
                id: reference.id.clone(),
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();

        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", targets.clone(), false)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));

        // Mark kept-a as possibly signed before the decline cleanup runs, so
        // outbox_cancel keeps it in pending while discarding kept-b.
        let kept_a_entry = outbox
            .read_in_state("alice", "anvil", "kept-a", OutboxState::Pending)
            .unwrap();
        let digest =
            Digest32::new("0303030303030303030303030303030303030303030303030303030303030303")
                .unwrap();
        let dispatched_state = TriadEvmSigningState {
            schema: "bloom.machine-evm-signing.1".into(),
            action_id: "31337:kept-a".into(),
            payload_digest: digest.clone(),
            claimed_hash: digest.clone(),
            provenance_digest: digest.clone(),
            approval_operation_id: OperationId::new(
                "0101010101010101010101010101010101010101010101010101010101010101",
            )
            .unwrap(),
            signing_operation_id: OperationId::new(
                "0202020202020202020202020202020202020202020202020202020202020202",
            )
            .unwrap(),
            request_nonce: RequestNonce::new("06060606060606060606060606060606").unwrap(),
            issued_at_ms: DecimalU64::new(1),
            expires_at_ms: DecimalU64::new(9_999_999_999_999),
            canonical_plan_facts_digest: digest.clone(),
            approval_id: Some(digest),
            ceremony_url: None,
            ceremony_expires_at_ms: None,
            review_manifest_digest: None,
            sign_dispatched: true,
            expected_operation_digest: None,
        };
        write_triad_signing_state(
            &kept_a_entry.dir.join(TRIAD_SIGNING_STATE_FILE),
            &dispatched_state,
        )
        .unwrap();

        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Cancelled);
        let Err(TxEngineError::ApprovalDenied(msg)) =
            engine.confirm_batch(&permit, "alice", targets, false).await
        else {
            panic!("cancelled batch should return ApprovalDenied");
        };
        assert!(msg.contains("anvil:kept-a"), "{msg}");
        assert!(msg.contains("possibly signed"), "{msg}");
        assert!(msg.contains("kept"), "{msg}");
        assert!(!msg.contains("were discarded"), "{msg}");
        assert!(
            outbox
                .read_in_state("alice", "anvil", "kept-a", OutboxState::Pending)
                .is_ok(),
            "possibly-signed entry must remain in pending"
        );
        assert!(
            outbox
                .read_in_state("alice", "anvil", "kept-b", OutboxState::Failed)
                .is_ok(),
            "other entry must still be discarded to failed"
        );
    }

    #[tokio::test]
    async fn triad_batch_superseded_ceremony_cannot_authorize_reordered_bytes() {
        // The owner may still complete the abandoned ceremony for the
        // original order; its signatures must not satisfy the reordered
        // lineage's result validation.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, _fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["auth-a", "auth-b"]);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reversed_refs = refs.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_staged = staged.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_preimages = preimages.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_hashes = hashes.iter().copied().rev().collect::<Vec<_>>();
        assert!(matches!(
            engine
                .triad_sign_evm_batch(
                    "alice",
                    &reversed_refs,
                    &reversed_staged,
                    &reversed_preimages,
                    &reversed_hashes,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));

        // A signing result for the ORIGINAL order (what the abandoned
        // ceremony would produce) is presented for reconciliation against the
        // reordered lineage's operation: it must be rejected.
        let state_path = batch_signing_state_path(outbox.root(), "alice", &reversed_refs).unwrap();
        let reordered_state = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        let original_result = SigningResult {
            operation_id: reordered_state.signing_operation_id.clone(),
            operation_digest: reordered_state
                .expected_operation_digest
                .clone()
                .unwrap_or_else(|| Digest32::from_bytes([11; 32])),
            signatures: preimages
                .iter()
                .map(|payload| {
                    test_signing::normalized_signature(
                        &payload.clone(),
                        CryptoSuite::Secp256k1Keccak256Recoverable,
                    )
                })
                .collect(),
            signer_receipt_digest: Digest32::from_bytes([9; 32]),
            broker_receipt_digest: Digest32::from_bytes([10; 32]),
        };
        let error = validate_evm_batch_signing_result(&reordered_state, &original_result)
            .expect_err("signatures for the superseded order must not validate");
        assert!(
            error.to_string().contains("batch") || !error.to_string().is_empty(),
            "{error:?}"
        );
        // The reordered lineage pins the reversed hashes, so a reordered-
        // ordered validation of the same signatures over the ORIGINAL
        // preimages cannot claim the reversed claimed-hash list.
        assert_ne!(
            reordered_state
                .ordered_hashes
                .iter()
                .map(|hash| hash.to_bytes())
                .collect::<Vec<_>>(),
            hashes.iter().map(|hash| hash.0).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn triad_batch_dispatched_projection_is_never_superseded_by_reordered_bytes() {
        // Once the dispatch marker exists a signature may be in flight or
        // completed; changed bytes must reconcile that operation, not start a
        // competing lineage that could double-sign.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, _fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["guard-a", "guard-b"]);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let mut dispatched = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        dispatched.sign_dispatched = true;
        dispatched.expected_operation_digest = Some(Digest32::from_bytes([11; 32]));
        write_triad_batch_signing_state(&state_path, &dispatched).unwrap();

        let reversed_refs = refs.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_staged = staged.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_preimages = preimages.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_hashes = hashes.iter().copied().rev().collect::<Vec<_>>();
        let error = engine
            .triad_sign_evm_batch(
                "alice",
                &reversed_refs,
                &reversed_staged,
                &reversed_preimages,
                &reversed_hashes,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, TxEngineError::ApprovalState(_)),
            "dispatched projection must conflict, not supersede: {error:?}"
        );
    }

    #[tokio::test]
    async fn triad_confirm_replaces_an_active_but_expired_approval_lineage() {
        // Live reproduction: the Broker reported a lapsed approval ACTIVE
        // while its signing reservation refused it (CLAIM_INVALID), and the
        // rejected operation was never recorded, so every confirm re-sent the
        // same dead authority forever. The lineage's own expiry must stop
        // dispatch and start a fresh ceremony instead.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-active-expired");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state(
                "alice",
                "anvil",
                "triad-active-expired",
                OutboxState::Pending,
            )
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let mut lapsed = read_triad_signing_state(&state_path).unwrap().unwrap();
        // Simulate the observed stuck state: the Broker was queried, reported
        // ACTIVE, dispatch was attempted (marker set), and the lineage has
        // since expired while the operation was never recorded.
        lapsed.sign_dispatched = true;
        lapsed.ceremony_url = None;
        lapsed.ceremony_expires_at_ms = None;
        lapsed.expires_at_ms = DecimalU64::new(1);
        write_triad_signing_state(&state_path, &lapsed).unwrap();
        // Broker-side: the approval reads ACTIVE and the operation is absent.
        fixture.active.store(true, Ordering::SeqCst);

        assert!(
            matches!(
                engine
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ),
            "an expired lineage must obtain a fresh ceremony even when the Broker reports ACTIVE"
        );
        let fresh = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_ne!(fresh.approval_operation_id, lapsed.approval_operation_id);
        assert_ne!(fresh.signing_operation_id, lapsed.signing_operation_id);
        assert!(!fresh.sign_dispatched);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    /// Delegates to the fixture, but holds the first armed approval-status
    /// response until released, and can fail the next wallet lookup.
    struct HeldStatusBroker {
        inner: Arc<TriadBrokerFixture>,
        hold_next_status: AtomicBool,
        fail_next_wallet: AtomicBool,
        held: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl MachineBrokerService for HeldStatusBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                if matches!(request, MachineBrokerRequest::WalletGetPublic(_))
                    && self.fail_next_wallet.swap(false, Ordering::SeqCst)
                {
                    return Err(bloom_broker_api::ProtocolError::new(
                        ProtocolErrorCode::ServiceUnavailable,
                        "simulated wallet lookup failure",
                    ));
                }
                let hold = matches!(request, MachineBrokerRequest::SealedApprovalStatus(_))
                    && self.hold_next_status.swap(false, Ordering::SeqCst);
                let response = self.inner.dispatch(request).await;
                if hold {
                    self.held.notify_one();
                    self.release.notified().await;
                }
                response
            })
        }
    }

    #[tokio::test]
    async fn triad_concurrent_confirm_cannot_erase_a_dispatch_marker() {
        // Confirm A reads the state before dispatch and waits on approval
        // status. Confirm B dispatches signing and loses the response. A then
        // resumes and fails before dispatching. The marker B wrote must
        // survive, or discard and expiry would treat a signed entry as unsigned.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-concurrent");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);
        macro_rules! sign {
            ($engine:expr) => {
                $engine.triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
            };
        }
        assert!(matches!(
            sign!(engine).await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        let broker = Arc::new(HeldStatusBroker {
            inner: fixture.clone(),
            hold_next_status: AtomicBool::new(true),
            fail_next_wallet: AtomicBool::new(false),
            held: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let service: Arc<dyn MachineBrokerService> = broker.clone();
        let engine = TxEngine::new(outbox.clone(), 60_000)
            .with_triad_signing(MachineBrokerClient::new(service), triad_catalog())
            .unwrap();

        let confirm_b = async {
            broker.held.notified().await;
            let b = sign!(engine);
            tokio::pin!(b);
            // Without serialization B finishes while A is held; with it, B
            // waits for A, so release A after a bounded wait.
            let finished = tokio::select! {
                result = &mut b => Some(result),
                () = tokio::time::sleep(Duration::from_millis(300)) => None,
            };
            broker.fail_next_wallet.store(true, Ordering::SeqCst);
            broker.release.notify_one();
            match finished {
                Some(result) => result,
                None => b.await,
            }
        };
        let (a, b) = tokio::join!(sign!(engine), confirm_b);
        assert!(a.is_err() && b.is_err(), "{a:?} {b:?}");

        let dispatched = fixture
            .requests
            .lock()
            .iter()
            .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
            .count();
        assert_eq!(dispatched, 1);
        let state = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert!(state.sign_dispatched, "a stale write erased the marker");
        assert!(matches!(
            outbox.cancel("alice", "anvil", &staged.id),
            Err(OutboxError::PossiblySigned { .. })
        ));
    }

    #[test]
    fn lifecycle_lock_waits_do_not_block_the_async_worker() {
        // Signing takes the lifecycle lock on a blocking thread and hands it
        // to its task. If a discard on the same single worker waited for the
        // lock synchronously, that task could never run to release it.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("unsigned");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "unsigned").unwrap();
        let permit = permit_for(&directory);
        drop(outbox.lock_lifecycle().unwrap());
        let engine = Arc::new(TxEngine::new(outbox, 60_000));
        let lock_path = directory.path().join("outbox/.lifecycle.lock");
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let signer = engine.clone();
                let signing = tokio::spawn(async move {
                    signer
                        .lock_signing_dispatch("alice", &[&staged])
                        .await
                        .map(drop)
                });
                // Let the blocking thread take the lock before the discard.
                tokio::task::yield_now().await;
                let probe = std::fs::File::open(&lock_path).unwrap();
                while fs2::FileExt::try_lock_exclusive(&probe).is_ok() {
                    fs2::FileExt::unlock(&probe).unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                }
                let discarded = engine
                    .discard_unsigned(&permit, "alice", "anvil", "unsigned")
                    .await;
                signing.await.unwrap().unwrap();
                discarded.unwrap();
            });
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("discard deadlocked against a lifecycle lock handoff");
    }

    #[tokio::test]
    async fn triad_confirm_quarantined_operation_stays_blocked_on_reconciliation() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-quarantine");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-quarantine", OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let mut dead = read_triad_signing_state(&state_path).unwrap().unwrap();
        dead.sign_dispatched = true;
        dead.expected_operation_digest = Some(Digest32::from_bytes([11; 32]));
        write_triad_signing_state(&state_path, &dead).unwrap();
        *fixture.operation_terminal.lock() = Some(OperationState::Quarantined);

        let error = engine
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, TxEngineError::ApprovalState(reason) if reason.contains("quarantined")),
            "ambiguous outcomes must stay blocked, never reported as denied: {error:?}"
        );
        let after = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_eq!(after.signing_operation_id, dead.signing_operation_id);
    }

    #[tokio::test]
    async fn triad_confirm_supersedes_an_undispatched_conflicting_projection() {
        // Reproduces the demo wedge: a persisted lineage whose bytes no longer
        // match (expired ceremony, restaged plan, or superseded cancel/replace)
        // must not strand the outbox entry when no dispatch marker exists.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-stale-projection");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state(
                "alice",
                "anvil",
                "triad-stale-projection",
                OutboxState::Pending,
            )
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let mut stale = read_triad_signing_state(&state_path).unwrap().unwrap();
        stale.claimed_hash = Digest32::from_bytes([99; 32]);
        write_triad_signing_state(&state_path, &stale).unwrap();

        assert!(
            matches!(
                engine
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ),
            "an undispatched conflicting projection must yield a fresh ceremony, not a conflict error"
        );
        let fresh = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_ne!(fresh.approval_operation_id, stale.approval_operation_id);
        assert_ne!(fresh.signing_operation_id, stale.signing_operation_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn triad_confirm_reissues_an_exhausted_approval_with_fresh_operation_identity() {
        // Activated-then-lapsed approvals surface as EXHAUSTED; they must
        // recover exactly like expired ones instead of denying forever.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-exhausted");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-exhausted", OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let first = read_triad_signing_state(&state_path).unwrap().unwrap();
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Exhausted);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_ne!(reissued.approval_operation_id, first.approval_operation_id);
        assert_ne!(reissued.signing_operation_id, first.signing_operation_id);
        assert_ne!(reissued.approval_id, first.approval_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn triad_confirm_reprepares_after_a_failed_signing_operation() {
        // A dispatched operation that died without producing a signature must
        // lead to a fresh ceremony on the next confirm, not a denial loop.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("triad-failed-op");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-failed-op", OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let mut dead = read_triad_signing_state(&state_path).unwrap().unwrap();
        dead.sign_dispatched = true;
        dead.expected_operation_digest = Some(Digest32::from_bytes([11; 32]));
        write_triad_signing_state(&state_path, &dead).unwrap();
        *fixture.operation_terminal.lock() = Some(OperationState::Failed);

        assert!(
            matches!(
                engine
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ),
            "a failed signing operation without a signature must reprepare, not wedge"
        );
        let fresh = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_ne!(fresh.signing_operation_id, dead.signing_operation_id);
        assert!(!fresh.sign_dispatched);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn triad_confirm_response_loss_recovers_signature_without_resigning() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, broker) = triad_batch_fixture(outbox.clone(), false, true);
        let mut staged = fake_staged_1559("triad-loss");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", "triad-loss", OutboxState::Pending)
            .unwrap();
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalServiceUnavailable(_))
        ));
        // The dispatch marker and expected digest are durable on disk at the
        // moment of the loss: a restart must reconcile, never re-dispatch.
        let on_disk = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert!(on_disk.sign_dispatched);
        assert!(on_disk.expected_operation_digest.is_some());

        let restarted = TxEngine::new(outbox, 60_000)
            .with_triad_signing(broker, triad_catalog())
            .unwrap();
        let result = restarted
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .unwrap();
        assert!(!result.as_bytes().is_empty());
        let requests = fixture.requests.lock();
        assert_eq!(
            requests
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
                .count(),
            1,
            "operation-status reconciliation must not dispatch a second signing request"
        );
    }

    #[tokio::test]
    async fn a_definitely_terminal_single_operation_replaces_lineage_across_restart_but_quarantine_holds_it()
     {
        for (terminal, should_reset) in [
            (OperationState::Denied, true),
            (OperationState::Cancelled, true),
            (OperationState::Failed, true),
            (OperationState::Quarantined, false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
            let (engine, fixture, broker) = triad_batch_fixture(outbox.clone(), false, true);
            let mut staged = fake_staged_1559("triad-single-terminal");
            staged.wallet = "alice".into();
            staged.created_ms = now_ms();
            outbox.write_pending(&staged, "exact EVM review").unwrap();
            let entry = outbox
                .read_in_state(
                    "alice",
                    "anvil",
                    "triad-single-terminal",
                    OutboxState::Pending,
                )
                .unwrap();
            let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
                chain_id: staged.chain_id,
                nonce: staged.nonce,
                gas_limit: staged.gas_limit,
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 10,
                to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::new(),
            });
            let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
            let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

            assert!(matches!(
                engine
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ));
            // Activate and lose the signing response so `sign_dispatched` is
            // durably set on disk when the process restarts.
            fixture.active.store(true, Ordering::SeqCst);
            assert!(matches!(
                engine
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await,
                Err(TxEngineError::ApprovalServiceUnavailable(_))
            ));
            let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
            let dispatched = read_triad_signing_state(&state_path).unwrap().unwrap();
            assert!(dispatched.sign_dispatched);
            assert!(dispatched.expected_operation_digest.is_some());

            *fixture.operation_terminal.lock() = Some(terminal);
            fixture.active.store(false, Ordering::SeqCst);

            // Simulate a process restart before reconciling the terminal state.
            let restarted = TxEngine::new(outbox.clone(), 60_000)
                .with_triad_signing(broker.clone(), triad_catalog())
                .unwrap();
            let outcome = restarted
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await;
            let after = read_triad_signing_state(&state_path).unwrap().unwrap();

            if should_reset {
                assert!(
                    matches!(outcome, Err(TxEngineError::ApprovalRequired(_))),
                    "{terminal:?} must replace the dead lineage and prepare a fresh ceremony: {outcome:?}"
                );
                assert!(!after.sign_dispatched, "{terminal:?}");
                assert!(after.expected_operation_digest.is_none(), "{terminal:?}");
                assert!(after.approval_id.is_some(), "{terminal:?}");
                assert_ne!(after.approval_id, dispatched.approval_id, "{terminal:?}");
                assert_ne!(
                    after.approval_operation_id, dispatched.approval_operation_id,
                    "{terminal:?}"
                );
                assert_ne!(
                    after.signing_operation_id, dispatched.signing_operation_id,
                    "{terminal:?}"
                );
                assert_ne!(
                    after.request_nonce, dispatched.request_nonce,
                    "{terminal:?}"
                );
                assert!(after.ceremony_url.is_some(), "{terminal:?}");

                // Exact retry for the same bytes must now complete cleanly once
                // the fresh ceremony is approved.
                *fixture.operation_terminal.lock() = None;
                *fixture.completed_result.lock() = None;
                fixture.active.store(true, Ordering::SeqCst);
                let signed = restarted
                    .triad_sign_evm_payload(
                        &entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        &preimage,
                        signing_hash,
                    )
                    .await
                    .expect("exact retry after definite terminal failure must sign");
                assert!(!signed.as_bytes().is_empty());
            } else {
                assert!(
                    matches!(outcome, Err(TxEngineError::ApprovalState(_))),
                    "quarantined operation must stay blocked: {outcome:?}"
                );
                assert!(
                    after.sign_dispatched,
                    "quarantine must keep dispatch marker"
                );
                assert_eq!(
                    after.signing_operation_id, dispatched.signing_operation_id,
                    "quarantine must keep original signing operation id"
                );
                assert!(after.ceremony_url.is_none());

                // A second retry after another restart must still refuse to re-sign.
                let restarted_again = TxEngine::new(outbox.clone(), 60_000)
                    .with_triad_signing(broker.clone(), triad_catalog())
                    .unwrap();
                assert!(matches!(
                    restarted_again
                        .triad_sign_evm_payload(
                            &entry,
                            &staged,
                            EvmOutboxActionKind::Confirm,
                            &preimage,
                            signing_hash,
                        )
                        .await,
                    Err(TxEngineError::ApprovalState(_))
                ));
                assert_eq!(
                    fixture
                        .requests
                        .lock()
                        .iter()
                        .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
                        .count(),
                    1,
                    "quarantined operation must never dispatch a second signature"
                );
            }
        }
    }

    #[tokio::test]
    async fn triad_confirm_response_loss_before_dispatch_clears_marker_and_signs_same_lineage() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, broker) = triad_batch_fixture(outbox.clone(), false, false);
        let mut staged = fake_staged_1559("triad-pre-dispatch-loss");
        staged.wallet = "alice".into();
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state(
                "alice",
                "anvil",
                "triad-pre-dispatch-loss",
                OutboxState::Pending,
            )
            .unwrap();
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);

        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let mut crashed = read_triad_signing_state(&state_path).unwrap().unwrap();
        // Crash right after writing `sign_dispatched`, before Broker ever
        // received the signing request (`operation_status` -> ApprovalNotFound).
        crashed.sign_dispatched = true;
        crashed.expected_operation_digest = Some(Digest32::from_bytes([22; 32]));
        write_triad_signing_state(&state_path, &crashed).unwrap();

        fixture.active.store(true, Ordering::SeqCst);
        let restarted = TxEngine::new(outbox, 60_000)
            .with_triad_signing(broker, triad_catalog())
            .unwrap();
        let signed = restarted
            .triad_sign_evm_payload(
                &entry,
                &staged,
                EvmOutboxActionKind::Confirm,
                &preimage,
                signing_hash,
            )
            .await
            .expect("pre-dispatch crash must reconcile ApprovalNotFound and sign");
        assert!(!signed.as_bytes().is_empty());
        let after = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_eq!(after.signing_operation_id, crashed.signing_operation_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn triad_batch_reissues_an_exhausted_approval_with_fresh_operation_identity() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["exh-a", "exh-b"]);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let first = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Exhausted);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        assert_ne!(reissued.approval_operation_id, first.approval_operation_id);
        assert_ne!(reissued.signing_operation_id, first.signing_operation_id);
        assert_ne!(reissued.request_nonce, first.request_nonce);
        assert_ne!(reissued.approval_id, first.approval_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn a_refused_signature_replaces_the_stale_single_lineage() {
        let (engine, fixture, entry, staged, preimage, signing_hash, _outbox_dir) =
            single_material("triad-refused", false);
        // First call mints the approval and hands back the ceremony.
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let first = read_triad_signing_state(&state_path).unwrap().unwrap();

        fixture.active.store(true, Ordering::SeqCst);
        // Recoverable and ambiguous errors must not mint another approval.
        for code in [
            ProtocolErrorCode::BackendInvalidRequest,
            ProtocolErrorCode::UnauthenticatedPeer,
            ProtocolErrorCode::UnsupportedVersion,
            ProtocolErrorCode::AmbiguousProviderEffect,
            ProtocolErrorCode::ServiceUnavailable,
            ProtocolErrorCode::OperationIdConflict,
        ] {
            *fixture.deny_sign.lock() = Some(code);
            let outcome = engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await;
            // A retained, possibly signed request is unresolved, not denied.
            assert!(
                matches!(
                    outcome,
                    Err(TxEngineError::ApprovalState(_)
                        | TxEngineError::ApprovalServiceUnavailable(_))
                ),
                "{code:?}: {outcome:?}"
            );
            let held = read_triad_signing_state(&state_path).unwrap().unwrap();
            assert!(held.sign_dispatched, "{code:?}");
            assert_eq!(held.approval_id, first.approval_id, "{code:?}");
            assert_eq!(
                held.signing_operation_id, first.signing_operation_id,
                "{code:?}"
            );
            assert_eq!(held.request_nonce, first.request_nonce, "{code:?}");
        }
        // The simulated QUOTA_EXCEEDED above makes the Machine client refuse
        // requests locally for its initial 250 ms backoff.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        *fixture.deny_sign.lock() = Some(ProtocolErrorCode::LimitExceededValue);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(required))
                if required.reason.contains("LIMIT_EXCEEDED_VALUE")
        ));

        let state = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_eq!(
            ProtocolErrorCode::LimitExceededValue
                .contract()
                .durable_effect,
            DurableEffect::ReservationReleased,
            "the premise of this test is the Broker releasing the reservation, so nothing durable remains"
        );
        // Regression: only this marker was cleared. The stale approval and
        // operation IDs still wedged both retry and cancellation.
        assert!(
            !state.sign_dispatched,
            "a refusal that changed nothing must not leave a dispatch recorded"
        );
        assert!(state.expected_operation_digest.is_none());
        // The fresh lineage is already prepared, awaiting its own ceremony.
        assert!(state.approval_id.is_some() && state.approval_id != first.approval_id);
        assert_ne!(state.approval_operation_id, first.approval_operation_id);
        assert_ne!(state.signing_operation_id, first.signing_operation_id);
        assert_ne!(state.request_nonce, first.request_nonce);

        *fixture.deny_sign.lock() = None;
        fixture.active.store(false, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_eq!(reissued.approval_operation_id, state.approval_operation_id);
        assert_eq!(reissued.signing_operation_id, state.signing_operation_id);
        assert!(reissued.approval_id.is_some());
        assert_ne!(reissued.approval_id, first.approval_id);
    }

    #[tokio::test]
    async fn confirm_keeps_a_refused_row_pending_behind_a_fresh_ceremony() {
        let url = spawn_batch_rpc(None).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559("refused-confirm");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (permit, chain, policy) =
            (permit_for(&directory), stage_chain(&url), Policy::default());
        let confirm = || {
            engine.confirm(
                &permit,
                "alice",
                "anvil",
                "refused-confirm",
                &chain,
                &policy,
                "y",
            )
        };
        assert!(matches!(
            confirm().await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let first = read_triad_signing_state(
            &outbox
                .read("alice", "anvil", "refused-confirm")
                .unwrap()
                .dir
                .join(TRIAD_SIGNING_STATE_FILE),
        )
        .unwrap()
        .unwrap();

        fixture.active.store(true, Ordering::SeqCst);
        *fixture.deny_sign.lock() = Some(ProtocolErrorCode::LimitExceededValue);
        let refused = confirm().await;
        assert!(
            matches!(refused, Err(TxEngineError::ApprovalRequired(_))),
            "{refused:?}"
        );
        let entry = outbox.read("alice", "anvil", "refused-confirm").unwrap();
        assert_eq!(
            entry.state,
            OutboxState::Pending,
            "the retry lineage must stay usable"
        );
        let fresh = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        assert!(fresh.approval_id.is_some() && fresh.approval_id != first.approval_id);
        assert!(!fresh.sign_dispatched);

        *fixture.deny_sign.lock() = None;
        let sent = confirm().await.unwrap();
        assert_eq!(sent.status, TxStatus::Sent);
    }

    #[tokio::test]
    async fn a_refusal_after_expiry_still_records_the_entry_unsigned() {
        let (engine, fixture, entry, mut staged, preimage, signing_hash, _outbox_dir) =
            single_material("triad-refused-expired", false);
        let sign = |staged: StagedTx| {
            let (engine, entry, preimage) = (&engine, &entry, &preimage);
            async move {
                engine
                    .triad_sign_evm_payload(
                        entry,
                        &staged,
                        EvmOutboxActionKind::Confirm,
                        preimage,
                        signing_hash,
                    )
                    .await
            }
        };
        assert!(matches!(
            sign(staged.clone()).await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        *fixture.deny_sign.lock() = Some(ProtocolErrorCode::LimitExceededValue);
        // The staged deadline passes while the request is in flight, so no
        // fresh lineage can be prepared after the refusal.
        staged.expires_ms = now_ms() - 1;
        assert!(sign(staged).await.is_err());
        let state = read_triad_signing_state(&entry.dir.join(TRIAD_SIGNING_STATE_FILE))
            .unwrap()
            .unwrap();
        // A refusal proves no signature exists; a stale marker would make the
        // expired entry look possibly signed and block its discard.
        assert!(!state.sign_dispatched);
        assert!(state.expected_operation_digest.is_none());
    }

    #[tokio::test]
    async fn a_refused_confirmation_can_be_superseded_by_cancellation() {
        let (engine, fixture, entry, staged, preimage, signing_hash, _outbox_dir) =
            single_material("triad-refused-cancel", false);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        *fixture.deny_sign.lock() = Some(ProtocolErrorCode::ClaimInvalid);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let refused = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert!(!refused.sign_dispatched);

        *fixture.deny_sign.lock() = None;
        fixture.active.store(false, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Cancel,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let cancellation = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert_eq!(
            cancellation.action_id,
            outbox_action_id(&staged, EvmOutboxActionKind::Cancel)
        );
        assert_ne!(
            cancellation.approval_operation_id,
            refused.approval_operation_id
        );
        assert!(cancellation.approval_id.is_some());
    }

    #[tokio::test]
    async fn a_lost_response_keeps_the_dispatch_marker_because_a_signature_may_exist() {
        let (engine, fixture, entry, staged, preimage, signing_hash, _outbox_dir) =
            single_material("triad-lost", true);
        assert!(matches!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));

        // ServiceUnavailable after the Broker already committed: the signature
        // exists, only the answer was lost. Clearing the marker here would let
        // a retry sign the same nonce twice.
        fixture.active.store(true, Ordering::SeqCst);
        assert!(
            engine
                .triad_sign_evm_payload(
                    &entry,
                    &staged,
                    EvmOutboxActionKind::Confirm,
                    &preimage,
                    signing_hash,
                )
                .await
                .is_err()
        );
        let state_path = entry.dir.join(TRIAD_SIGNING_STATE_FILE);
        let state = read_triad_signing_state(&state_path).unwrap().unwrap();
        assert!(
            state.sign_dispatched,
            "an unresolved dispatch must stay recorded so recovery reconciles it"
        );
    }

    fn triad_batch_fixture(
        outbox: Outbox,
        active: bool,
        lose_sign_response_once: bool,
    ) -> (TxEngine, Arc<TriadBrokerFixture>, MachineBrokerClient) {
        let fixture = Arc::new(TriadBrokerFixture {
            active: AtomicBool::new(active),
            approval_terminal: parking_lot::Mutex::new(None),
            deny_sign: parking_lot::Mutex::new(None),
            operation_terminal: parking_lot::Mutex::new(None),
            lose_sign_response_once: AtomicBool::new(lose_sign_response_once),
            corrupt_status_result: AtomicBool::new(false),
            completed_result: parking_lot::Mutex::new(None),
            requests: parking_lot::Mutex::new(Vec::new()),
            key_ref: triad_key_ref(),
            derived: Vec::new(),
        });
        let service: Arc<dyn MachineBrokerService> = fixture.clone();
        let broker = MachineBrokerClient::new(service);
        let engine = TxEngine::new(outbox, 60_000)
            .with_triad_signing(broker.clone(), triad_catalog())
            .unwrap();
        (engine, fixture, broker)
    }

    fn batch_material(
        ids: &[&str],
    ) -> (Vec<TriadBatchRef>, Vec<StagedTx>, Vec<Vec<u8>>, Vec<B256>) {
        let staged = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                let mut staged = fake_staged_1559(id);
                staged.created_ms = now_ms();
                staged.nonce = index as u64;
                staged
            })
            .collect::<Vec<_>>();
        let refs = staged
            .iter()
            .map(|staged| TriadBatchRef {
                chain: staged.chain.clone(),
                id: staged.id.clone(),
            })
            .collect::<Vec<_>>();
        let prepared = staged
            .iter()
            .map(|staged| {
                let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
                    chain_id: staged.chain_id,
                    nonce: staged.nonce,
                    gas_limit: staged.gas_limit,
                    max_fee_per_gas: 100,
                    max_priority_fee_per_gas: 10,
                    to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
                    value: U256::ZERO,
                    access_list: AccessList::default(),
                    input: Bytes::new(),
                });
                (
                    TxEngine::unsigned_signing_preimage(&unsigned),
                    TxEngine::unsigned_signing_hash(&unsigned),
                )
            })
            .collect::<Vec<_>>();
        let (preimages, hashes): (Vec<_>, Vec<_>) = prepared.into_iter().unzip();
        (refs, staged, preimages, hashes)
    }

    /// Stage one entry and stand the engine up over it — the single-payload
    /// counterpart of `batch_material`. Keep the returned `TempDir` alive for
    /// the whole test: it owns the outbox tree on disk.
    fn single_material(
        id: &str,
        lose_sign_response_once: bool,
    ) -> (
        TxEngine,
        Arc<TriadBrokerFixture>,
        crate::outbox::OutboxEntry,
        StagedTx,
        Vec<u8>,
        B256,
        tempfile::TempDir,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut staged = fake_staged_1559(id);
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "exact EVM review").unwrap();
        let entry = outbox
            .read_in_state("alice", "anvil", id, OutboxState::Pending)
            .unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, lose_sign_response_once);
        let unsigned = UnsignedEvmTx::Eip1559(TxEip1559 {
            chain_id: staged.chain_id,
            nonce: staged.nonce,
            gas_limit: staged.gas_limit,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: TxKind::Call(staged.to.as_deref().unwrap().parse().unwrap()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: Bytes::new(),
        });
        let preimage = TxEngine::unsigned_signing_preimage(&unsigned);
        let signing_hash = TxEngine::unsigned_signing_hash(&unsigned);
        (
            engine,
            fixture,
            entry,
            staged,
            preimage,
            signing_hash,
            directory,
        )
    }

    #[tokio::test]
    async fn batch_signing_state_lock_serializes_competing_confirmations() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("batch/ceremony.json");
        let first = lock_triad_batch_signing_state(&state_path).await.unwrap();
        let second_acquired = Arc::new(AtomicBool::new(false));
        let acquired_by_task = second_acquired.clone();
        let second_path = state_path.clone();
        let second = tokio::spawn(async move {
            let guard = lock_triad_batch_signing_state(&second_path).await.unwrap();
            acquired_by_task.store(true, Ordering::SeqCst);
            guard
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !second_acquired.load(Ordering::SeqCst),
            "a competing confirmation acquired the same batch state lock"
        );
        drop(first);
        let second_guard = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("competing confirmation did not resume after lock release")
            .unwrap();
        assert!(second_acquired.load(Ordering::SeqCst));
        drop(second_guard);
    }

    #[tokio::test]
    async fn triad_batch_prepares_once_then_signs_once_in_exact_order() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["batch-a", "batch-b"]);
        for plan in &staged {
            engine.outbox.write_pending(plan, "p").unwrap();
        }

        let error = engine
            .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
            .await
            .unwrap_err();
        assert!(matches!(error, TxEngineError::ApprovalRequired(_)));
        fixture.active.store(true, Ordering::SeqCst);

        let result = engine
            .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
            .await
            .unwrap();
        assert_eq!(result.signatures.len(), 2);
        assert_eq!(result.signer_receipt_digest, Digest32::from_bytes([9; 32]));
        assert_eq!(result.broker_receipt_digest, Digest32::from_bytes([10; 32]));
        for ((signature, hash), staged) in result.signatures.iter().zip(&hashes).zip(&staged) {
            let signature = Signature::from_raw(&signature.bytes.decode()).unwrap();
            assert_eq!(
                signature.recover_address_from_prehash(hash).unwrap(),
                staged.from.parse::<Address>().unwrap()
            );
        }
        let requests = fixture.requests.lock();
        assert_eq!(
            requests
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
                .count(),
            1
        );
        assert!(
            !requests
                .iter()
                .any(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
        );
    }

    #[tokio::test]
    async fn a_refused_batch_signature_replaces_the_stale_lineage() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["refused-a", "refused-b"]);
        for plan in &staged {
            outbox.write_pending(plan, "p").unwrap();
        }

        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let first = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();

        fixture.active.store(true, Ordering::SeqCst);
        for code in [
            ProtocolErrorCode::BackendInvalidRequest,
            ProtocolErrorCode::UnauthenticatedPeer,
            ProtocolErrorCode::UnsupportedVersion,
            ProtocolErrorCode::AmbiguousProviderEffect,
            ProtocolErrorCode::ServiceUnavailable,
            ProtocolErrorCode::OperationIdConflict,
        ] {
            *fixture.deny_sign.lock() = Some(code);
            let outcome = engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await;
            assert!(
                matches!(
                    outcome,
                    Err(TxEngineError::ApprovalState(_)
                        | TxEngineError::ApprovalServiceUnavailable(_))
                ),
                "{code:?}: {outcome:?}"
            );
            let held = read_triad_batch_signing_state(&state_path)
                .unwrap()
                .unwrap();
            assert!(held.sign_dispatched, "{code:?}");
            assert_eq!(held.approval_id, first.approval_id, "{code:?}");
            assert_eq!(
                held.signing_operation_id, first.signing_operation_id,
                "{code:?}"
            );
            assert_eq!(held.request_nonce, first.request_nonce, "{code:?}");
        }
        // The simulated QUOTA_EXCEEDED above makes the Machine client refuse
        // requests locally for its initial 250 ms backoff.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        *fixture.deny_sign.lock() = Some(ProtocolErrorCode::LimitExceededValue);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(required))
                if required.reason.contains("LIMIT_EXCEEDED_VALUE")
        ));

        let state = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        assert_eq!(
            ProtocolErrorCode::LimitExceededValue
                .contract()
                .durable_effect,
            DurableEffect::ReservationReleased,
            "the premise of this test is the Broker releasing the reservation, so nothing durable remains"
        );
        // Regression: only this marker was cleared. The batch then reused its
        // dead approval and immutable operation ID forever.
        assert!(
            !state.sign_dispatched,
            "a refusal that changed nothing must not leave a dispatch recorded"
        );
        assert!(state.expected_operation_digest.is_none());
        // The fresh lineage is already prepared, awaiting its own ceremony.
        assert!(state.approval_id.is_some() && state.approval_id != first.approval_id);
        assert_ne!(state.approval_operation_id, first.approval_operation_id);
        assert_ne!(state.signing_operation_id, first.signing_operation_id);
        assert_ne!(state.request_nonce, first.request_nonce);

        *fixture.deny_sign.lock() = None;
        fixture.active.store(false, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        assert_eq!(reissued.approval_operation_id, state.approval_operation_id);
        assert_eq!(reissued.signing_operation_id, state.signing_operation_id);
        assert!(reissued.approval_id.is_some());
        assert_ne!(reissued.approval_id, first.approval_id);
    }

    #[tokio::test]
    async fn a_definitely_terminal_batch_operation_releases_the_row_but_quarantine_holds_it() {
        for (terminal, marker_should_clear) in [
            // The Broker releases the reservation for these and calls them a
            // definite terminal failure: no signature exists or can.
            (OperationState::Denied, true),
            (OperationState::Cancelled, true),
            (OperationState::Failed, true),
            // Quarantine is an ambiguous provider effect. A signature may be
            // out there, so re-signing these nonces could double-spend them.
            (OperationState::Quarantined, false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
            let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, true);
            let (refs, staged, preimages, hashes) = batch_material(&["terminal-a", "terminal-b"]);
            for plan in &staged {
                outbox.write_pending(plan, "p").unwrap();
            }

            assert!(matches!(
                engine
                    .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                    .await,
                Err(TxEngineError::ApprovalRequired(_))
            ));
            // Lose the response so the row is left holding `sign_dispatched`,
            // which is the only way to reach the status re-read below.
            fixture.active.store(true, Ordering::SeqCst);
            assert!(matches!(
                engine
                    .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                    .await,
                Err(TxEngineError::ApprovalServiceUnavailable(_))
            ));
            let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
            let dispatched = read_triad_batch_signing_state(&state_path)
                .unwrap()
                .unwrap();
            assert!(dispatched.sign_dispatched);

            *fixture.operation_terminal.lock() = Some(terminal);
            let outcome = engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await;
            if marker_should_clear {
                assert!(matches!(outcome, Err(TxEngineError::ApprovalRequired(_))));
            } else {
                assert!(matches!(outcome, Err(TxEngineError::ApprovalState(_))));
            }

            let state = read_triad_batch_signing_state(&state_path)
                .unwrap()
                .unwrap();
            assert_eq!(
                !state.sign_dispatched, marker_should_clear,
                "{terminal:?} was handled as though it were the other kind of terminal"
            );
            if marker_should_clear {
                assert!(state.approval_id.is_some());
                assert_ne!(state.approval_id, dispatched.approval_id);
                assert_ne!(
                    state.approval_operation_id,
                    dispatched.approval_operation_id
                );
                assert_ne!(state.signing_operation_id, dispatched.signing_operation_id);
                assert_ne!(state.request_nonce, dispatched.request_nonce);

                *fixture.operation_terminal.lock() = None;
                *fixture.completed_result.lock() = None;
                fixture.active.store(false, Ordering::SeqCst);
                assert!(matches!(
                    engine
                        .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                        .await,
                    Err(TxEngineError::ApprovalRequired(_))
                ));
            } else {
                assert_eq!(state.approval_id, dispatched.approval_id);
                assert_eq!(state.signing_operation_id, dispatched.signing_operation_id);
                assert!(state.ceremony_url.is_none(), "{terminal:?}");
                assert!(state.ceremony_expires_at_ms.is_none(), "{terminal:?}");
            }
        }
    }

    #[tokio::test]
    async fn triad_batch_reissues_an_expired_approval_with_fresh_operation_identity() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["expired-a", "expired-b"]);

        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let first = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Expired);

        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let reissued = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        assert_ne!(reissued.approval_operation_id, first.approval_operation_id);
        assert_ne!(reissued.signing_operation_id, first.signing_operation_id);
        assert_ne!(reissued.request_nonce, first.request_nonce);
        assert_ne!(reissued.approval_id, first.approval_id);
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn triad_batch_reports_declined_when_owner_cancels_ceremony() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["declined-a", "declined-b"]);

        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Cancelled);

        let err = engine
            .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TxEngineError::ApprovalDenied(ref msg) if msg.contains("owner declined")),
            "{err:?}"
        );
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn triad_batch_response_loss_reconciles_without_resigning() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, broker) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["loss-a", "loss-b"]);
        for plan in &staged {
            engine.outbox.write_pending(plan, "p").unwrap();
        }
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalServiceUnavailable(_))
        ));

        let restarted = TxEngine::new(outbox, 60_000)
            .with_triad_signing(broker, triad_catalog())
            .unwrap();
        let result = restarted
            .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
            .await
            .unwrap();
        assert_eq!(result.signatures.len(), 2);
        let requests = fixture.requests.lock();
        assert_eq!(
            requests
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
                .count(),
            1,
            "operation-status reconciliation must not dispatch a second signing request"
        );
        assert!(
            requests
                .iter()
                .any(|request| matches!(request, MachineBrokerRequest::OperationStatus(_)))
        );
    }

    #[tokio::test]
    async fn triad_batch_recovery_rejects_inconsistent_nested_result() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["bad-a", "bad-b"]);
        for plan in &staged {
            engine.outbox.write_pending(plan, "p").unwrap();
        }
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalServiceUnavailable(_))
        ));
        fixture.corrupt_status_result.store(true, Ordering::SeqCst);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalState(_))
        ));
    }

    #[tokio::test]
    async fn triad_batch_reordered_retry_supersedes_undispatched_lineage_with_fresh_ceremony() {
        // A reordered retry cannot reuse the persisted lineage, but with no
        // dispatch marker no signature exists: the retry must issue a fresh
        // ceremony for the new order (which the owner approves on its own)
        // instead of wedging the batch behind a conflict error.
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let (refs, staged, preimages, hashes) = batch_material(&["order-a", "order-b"]);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let state_path = batch_signing_state_path(outbox.root(), "alice", &refs).unwrap();
        let first = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        let reversed_refs = refs.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_staged = staged.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_preimages = preimages.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_hashes = hashes.iter().copied().rev().collect::<Vec<_>>();
        assert!(matches!(
            engine
                .triad_sign_evm_batch(
                    "alice",
                    &reversed_refs,
                    &reversed_staged,
                    &reversed_preimages,
                    &reversed_hashes,
                )
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        let superseded = read_triad_batch_signing_state(&state_path)
            .unwrap()
            .unwrap();
        assert_ne!(
            superseded.approval_operation_id,
            first.approval_operation_id
        );
        assert_ne!(superseded.signing_operation_id, first.signing_operation_id);
        assert_eq!(
            superseded
                .ordered_hashes
                .iter()
                .map(|hash| hash.to_bytes())
                .collect::<Vec<_>>(),
            reversed_hashes
                .iter()
                .map(|hash| hash.as_slice())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SealedApprovalPrepare(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn confirm_batch_rejects_duplicates_before_outbox_or_broker_access() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let permit = permit_for(&directory);
        let chain = stage_chain("http://127.0.0.1:1");
        let engine = TxEngine::new(outbox, 60_000);
        let target = ConfirmBatchTarget {
            chain_name: "anvil".into(),
            id: "same".into(),
            chain,
            policy: Policy::default(),
        };
        let error = engine
            .confirm_batch(&permit, "alice", vec![target.clone(), target], false)
            .await
            .unwrap_err();
        assert!(matches!(error, TxEngineError::ApprovalConstruction(_)));
    }

    #[tokio::test]
    async fn confirm_batch_enforces_protocol_bounds_before_outbox_access() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let permit = permit_for(&directory);
        let engine = TxEngine::new(outbox, 60_000);
        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", Vec::new(), false)
                .await,
            Err(TxEngineError::ApprovalConstruction(_))
        ));
        let chain = stage_chain("http://127.0.0.1:1");
        let targets = (0..33)
            .map(|index| ConfirmBatchTarget {
                chain_name: "anvil".into(),
                id: format!("child-{index}"),
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();
        assert!(matches!(
            engine.confirm_batch(&permit, "alice", targets, false).await,
            Err(TxEngineError::ApprovalConstruction(_))
        ));
    }

    #[tokio::test]
    async fn confirm_batch_preflights_every_child_before_broker_access() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let mut first = fake_staged_1559("preflight-a");
        first.created_ms = now_ms();
        let mut second = fake_staged_1559("preflight-b");
        second.created_ms = now_ms();
        second.nonce = 1;
        second.expires_ms = now_ms().saturating_sub(1);
        outbox.write_pending(&first, "first").unwrap();
        outbox.write_pending(&second, "second").unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox, false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain("http://127.0.0.1:1");
        let targets = [first, second]
            .into_iter()
            .map(|staged| ConfirmBatchTarget {
                chain_name: staged.chain,
                id: staged.id,
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();
        assert!(matches!(
            engine.confirm_batch(&permit, "alice", targets, true).await,
            Err(TxEngineError::Outbox(OutboxError::StagedExpired { .. }))
        ));
        assert!(
            fixture.requests.lock().is_empty(),
            "a later child preflight failure must prevent approval preparation and signing"
        );
    }

    #[tokio::test]
    async fn confirm_batch_rejects_unrelated_sent_or_attempted_children() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let permit = permit_for(&directory);
        let chain = stage_chain("http://127.0.0.1:1");
        let mut sent = fake_staged_1559("unrelated-sent");
        sent.created_ms = now_ms();
        outbox.write_pending(&sent, "sent").unwrap();
        let sent_entry = outbox
            .read_in_state("alice", "anvil", &sent.id, OutboxState::Pending)
            .unwrap();
        outbox.transition(&sent_entry, OutboxState::Sent).unwrap();
        let engine = TxEngine::new(outbox.clone(), 60_000);
        let sent_target = ConfirmBatchTarget {
            chain_name: "anvil".into(),
            id: sent.id,
            chain: chain.clone(),
            policy: Policy::default(),
        };
        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", vec![sent_target], true)
                .await,
            Err(TxEngineError::ApprovalState(_))
        ));

        let mut attempted = fake_staged_1559("unrelated-attempt");
        attempted.created_ms = now_ms();
        outbox.write_pending(&attempted, "attempted").unwrap();
        let attempted_entry = outbox
            .read_in_state("alice", "anvil", &attempted.id, OutboxState::Pending)
            .unwrap();
        outbox
            .write_broadcast_attempt(
                &attempted_entry,
                BroadcastAttemptKind::Confirm,
                &BroadcastAttempt {
                    schema: "bloom.broadcast_attempted.v1".into(),
                    tx_hash: format!("{:#x}", B256::ZERO),
                    raw_tx_blake3: blake3::hash(&[]).to_hex().to_string(),
                    raw_tx_path: BroadcastAttemptKind::Confirm.raw_name().into(),
                    from: attempted.from,
                    to: attempted.to,
                    nonce: attempted.nonce,
                    chain_id: attempted.chain_id,
                    created_ms: now_ms(),
                    transport: BroadcastTransport::PublicRpc,
                    private_provider: None,
                },
            )
            .unwrap();
        let attempted_target = ConfirmBatchTarget {
            chain_name: "anvil".into(),
            id: attempted.id,
            chain,
            policy: Policy::default(),
        };
        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", vec![attempted_target], true)
                .await,
            Err(TxEngineError::ApprovalState(_))
        ));
    }

    #[tokio::test]
    async fn confirm_batch_discards_pending_entries_when_owner_cancels_ceremony() {
        let url = spawn_batch_rpc(None).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (mut refs, mut staged, _, _) = batch_material(&["decline-a", "decline-b"]);
        for child in &mut staged {
            child.created_ms = now_ms();
            outbox.write_pending(child, "batch review").unwrap();
        }
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let targets: Vec<ConfirmBatchTarget> = refs
            .drain(..)
            .map(|reference| ConfirmBatchTarget {
                chain_name: reference.chain,
                id: reference.id,
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();

        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", targets.clone(), false)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        *fixture.approval_terminal.lock() = Some(ApprovalLifecycleState::Cancelled);

        let err = engine
            .confirm_batch(&permit, "alice", targets, false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TxEngineError::ApprovalDenied(ref msg) if msg.contains("owner declined")),
            "{err:?}"
        );
        assert!(
            outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn confirm_batch_mixed_accounts_fails_without_cancelling_staged() {
        let url = spawn_batch_rpc(Some(2)).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (mut refs, mut staged, _, _) = batch_material(&["mixed-a", "mixed-b"]);
        staged[1].from = "0x2222222222222222222222222222222222222222".into();
        staged[1].nonce = 0;
        for child in &mut staged {
            child.created_ms = now_ms();
            outbox.write_pending(child, "batch review").unwrap();
        }
        let (engine, _, _) = triad_batch_fixture(outbox.clone(), false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let targets: Vec<ConfirmBatchTarget> = refs
            .drain(..)
            .map(|reference| ConfirmBatchTarget {
                chain_name: reference.chain,
                id: reference.id,
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();

        let err = engine
            .confirm_batch(&permit, "alice", targets, false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TxEngineError::ApprovalConstruction(ref msg) if msg.contains("one account")),
            "{err:?}"
        );
        assert!(matches!(
            BatchConfirmError::from(err),
            BatchConfirmError::Failed(_)
        ));
        assert_eq!(
            outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap()
                .len(),
            2,
            "batch-shape error must not cancel staged transactions"
        );
    }

    #[tokio::test]
    async fn confirm_batch_recovers_partial_broadcast_without_resigning() {
        let url = spawn_batch_rpc(Some(2)).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (mut refs, mut staged, _, _) = batch_material(&["broadcast-a", "broadcast-b"]);
        for child in &mut staged {
            child.created_ms = now_ms();
            outbox.write_pending(child, "batch review").unwrap();
        }
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let targets = refs
            .drain(..)
            .map(|reference| ConfirmBatchTarget {
                chain_name: reference.chain,
                id: reference.id,
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect::<Vec<_>>();

        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", targets.clone(), false)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        let error = engine
            .confirm_batch(&permit, "alice", targets.clone(), false)
            .await
            .unwrap_err();
        assert!(matches!(error, TxEngineError::Chain(_)));
        assert_eq!(
            outbox.read("alice", "anvil", "broadcast-a").unwrap().state,
            OutboxState::Sent
        );
        let second = outbox
            .read_in_state("alice", "anvil", "broadcast-b", OutboxState::Pending)
            .unwrap();
        assert!(
            outbox
                .read_broadcast_attempt(&second, BroadcastAttemptKind::Confirm)
                .unwrap()
                .is_some(),
            "failed child must retain its raw transaction and attempt marker"
        );

        let result = engine
            .confirm_batch(&permit, "alice", targets, false)
            .await
            .unwrap();
        assert_eq!(result.transactions.len(), 2);
        assert!(
            result
                .transactions
                .iter()
                .all(|transaction| transaction.status == TxStatus::Sent)
        );
        assert_eq!(result.signer_receipt_digest, Digest32::from_bytes([9; 32]));
        assert_eq!(result.broker_receipt_digest, Digest32::from_bytes([10; 32]));
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
                .count(),
            1,
            "partial-broadcast recovery must query the completed parent operation, not re-sign"
        );
    }

    /// A batch whose signing reply was lost and whose children then expired
    /// is kept by cancel, which names the exact ordered batch. Following that
    /// guidance reconciles the one signing operation and broadcasts both.
    #[tokio::test]
    async fn cancel_guidance_recovers_an_expired_batch_with_a_lost_reply() {
        let url = spawn_batch_rpc(None).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (_, mut staged, _, _) = batch_material(&["lost-b", "lost-a"]);
        for child in &mut staged {
            child.expires_ms = now_ms() + 1_500;
            outbox.write_pending(child, "batch review").unwrap();
        }
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let targets = |refs: &[&str]| {
            refs.iter()
                .map(|reference| {
                    let (chain_name, id) = reference.split_once(':').unwrap();
                    ConfirmBatchTarget {
                        chain_name: chain_name.into(),
                        id: id.into(),
                        chain: chain.clone(),
                        policy: Policy::default(),
                    }
                })
                .collect::<Vec<_>>()
        };
        let original = targets(&["anvil:lost-b", "anvil:lost-a"]);
        assert!(matches!(
            engine
                .confirm_batch(&permit, "alice", original.clone(), false)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        fixture
            .lose_sign_response_once
            .store(true, Ordering::SeqCst);
        assert!(
            engine
                .confirm_batch(&permit, "alice", original, false)
                .await
                .is_err()
        );
        tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;

        let Err(TxEngineError::Outbox(OutboxError::PossiblySigned {
            evidence: crate::outbox::SigningEvidence::Batch { ordered_refs },
            ..
        })) = engine
            .discard_unsigned(&permit, "alice", "anvil", "lost-a")
            .await
        else {
            panic!("cancel must keep a child of a dispatched batch");
        };
        let refs = ordered_refs.iter().map(String::as_str).collect::<Vec<_>>();
        let result = engine
            .confirm_batch(&permit, "alice", targets(&refs), false)
            .await
            .unwrap();
        assert!(
            result
                .transactions
                .iter()
                .all(|transaction| transaction.status == TxStatus::Sent)
        );
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
                .count(),
            1,
            "recovery must query the recorded batch operation, not re-sign"
        );
    }

    #[tokio::test]
    async fn confirm_batch_recovers_marker_written_before_first_send() {
        let url = spawn_batch_rpc(None).await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (refs, mut staged, preimages, hashes) = batch_material(&["marker-a", "marker-b"]);
        for child in &mut staged {
            child.created_ms = now_ms();
            outbox.write_pending(child, "batch review").unwrap();
        }
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        assert!(matches!(
            engine
                .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
                .await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        let signing_result = engine
            .triad_sign_evm_batch("alice", &refs, &staged, &preimages, &hashes)
            .await
            .unwrap();

        let chain = stage_chain(&url);
        let first_entry = outbox
            .read_in_state("alice", "anvil", "marker-a", OutboxState::Pending)
            .unwrap();
        let first_unsigned = engine
            .build_unsigned_evm_tx(&first_entry.staged, &chain)
            .unwrap();
        let first_signature =
            Signature::from_raw(&signing_result.signatures[0].bytes.decode()).unwrap();
        let first_signed = engine
            .assemble_signed_raw_tx(&first_entry.staged, first_unsigned, first_signature)
            .unwrap();
        outbox
            .write_broadcast_raw_tx(
                &first_entry,
                BroadcastAttemptKind::Confirm,
                &first_signed.raw,
            )
            .unwrap();
        outbox
            .write_broadcast_attempt(
                &first_entry,
                BroadcastAttemptKind::Confirm,
                &BroadcastAttempt {
                    schema: "bloom.broadcast_attempted.v1".into(),
                    tx_hash: format!("{:#x}", first_signed.hash),
                    raw_tx_blake3: blake3::hash(&first_signed.raw).to_hex().to_string(),
                    raw_tx_path: BroadcastAttemptKind::Confirm.raw_name().into(),
                    from: first_entry.staged.from.clone(),
                    to: first_entry.staged.to.clone(),
                    nonce: first_entry.staged.nonce,
                    chain_id: first_entry.staged.chain_id,
                    created_ms: now_ms(),
                    transport: BroadcastTransport::PublicRpc,
                    private_provider: None,
                },
            )
            .unwrap();

        let permit = permit_for(&directory);
        let targets = refs
            .into_iter()
            .map(|reference| ConfirmBatchTarget {
                chain_name: reference.chain,
                id: reference.id,
                chain: chain.clone(),
                policy: Policy::default(),
            })
            .collect();
        let result = engine
            .confirm_batch(&permit, "alice", targets, false)
            .await
            .unwrap();
        assert!(
            result
                .transactions
                .iter()
                .all(|transaction| transaction.status == TxStatus::Sent)
        );
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
                .count(),
            1
        );
    }

    #[test]
    fn bump_fees_1559_at_least_10pct() {
        let mut s = fake_staged_1559("a");
        bump_fees_in_place(&mut s, 15);
        // 100 * 1.15 = 115; integer math: 100 + (100*15/100) = 115.
        assert_eq!(s.max_fee_per_gas.as_deref(), Some("115"));
        // 10 * 1.15 = 11.5; the bump rounds up so it is never below pct.
        assert_eq!(s.max_priority_fee_per_gas.as_deref(), Some("12"));
        let mut s = fake_staged_1559("b");
        s.max_fee_per_gas = Some("109".into());
        bump_fees_in_place(&mut s, 10);
        assert_eq!(s.max_fee_per_gas.as_deref(), Some("120"));
        s.max_fee_per_gas = Some(u128::MAX.to_string());
        bump_fees_in_place(&mut s, 10);
        assert_eq!(s.max_fee_per_gas, Some(u128::MAX.to_string()));
    }

    #[test]
    fn bump_fees_legacy_path() {
        let mut s = fake_staged_1559("a");
        s.max_fee_per_gas = None;
        s.max_priority_fee_per_gas = None;
        s.gas_price = Some("1000".into());
        bump_fees_in_place(&mut s, 12);
        // 1000 + 1000*12/100 = 1120.
        assert_eq!(s.gas_price.as_deref(), Some("1120"));
    }

    /// Staging reserves a nonce before anything is approved, so a transaction
    /// refused later — by wallet policy, or simply never confirmed — goes on
    /// holding one, and everything staged behind it is refused for a gap it
    /// did not create. That reservation is intended; being unable to tell
    /// which row holds the missing nonce is not.
    #[test]
    fn a_nonce_gap_names_the_pending_rows_holding_the_missing_nonces() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, 60_000);

        // Nonce 1 is refused by policy and never confirmed; 2 and 3 are staged
        // behind it. The chain is still at nonce 1.
        for (id, nonce) in [("0002-aaaa", 1_u64), ("0003-bbbb", 2), ("0004-cccc", 3)] {
            let mut staged = fake_staged_1559(id);
            staged.wallet = "clearsign".into();
            staged.chain = "anvil".into();
            staged.nonce = nonce;
            let plan = bloom_proto::PlanRender::render(&staged, "ETH", 18);
            engine.outbox.write_pending(&staged, &plan).unwrap();
        }
        let from: Address = TEST_SIGNER_ADDRESS.parse().unwrap();

        // Confirming nonce 3 is blocked by the two rows ahead of it, named.
        let holders = engine.nonce_holders("clearsign", "anvil", &from, 1, 3);
        assert_eq!(
            holders,
            vec![holder(1, "0002-aaaa", false), holder(2, "0003-bbbb", false)]
        );
        let rendered = render_nonce_holders(&holders);
        assert!(rendered.contains("0002-aaaa"), "{rendered}");
        assert!(rendered.contains("0003-bbbb"), "{rendered}");

        // Only rows below the staged nonce and at or above the chain nonce
        // block it: a row that already mined does not, and neither does one
        // staged further out.
        assert_eq!(
            engine.nonce_holders("clearsign", "anvil", &from, 2, 3),
            vec![holder(2, "0003-bbbb", false)]
        );

        // Discarding the refused row releases its nonce, with no approval and
        // no transaction, and the gap report stops naming it.
        engine
            .outbox
            .cancel("clearsign", "anvil", "0002-aaaa")
            .unwrap();
        assert_eq!(
            engine.nonce_holders("clearsign", "anvil", &from, 1, 3),
            vec![holder(2, "0003-bbbb", false)]
        );

        // A gap nothing is holding says so rather than naming a row.
        assert_eq!(
            engine.nonce_holders("clearsign", "anvil", &from, 7, 9),
            Vec::new()
        );
        assert_eq!(render_nonce_holders(&[]), "");
    }

    fn holder(nonce: u64, id: &str, sent: bool) -> NonceHolder {
        NonceHolder {
            nonce,
            id: id.to_owned(),
            sent,
        }
    }

    #[test]
    fn cancellation_candidate_clears_original_value_and_authority_facts() {
        let mut original = fake_staged_1559("cancel-facts");
        original.action_kind = TxActionKind::Approval;
        original.value_wei = "123".into();
        original.data_hex = "0xdeadbeef".into();
        original.token = Some(TokenRef {
            address: "0x2222222222222222222222222222222222222222".into(),
            symbol: "TOK".into(),
            decimals: 6,
            recipient: "0x3333333333333333333333333333333333333333".into(),
            amount: "1".into(),
            amount_base_units: Some("1000000".into()),
        });
        original.usd_value = Some(10.0);
        original.valuation = Some(bloom_proto::ValuationQuote {
            asset_id: "anvil:0x2222222222222222222222222222222222222222".into(),
            amount_base_units: "1000000".into(),
            usd_micro: 10_000_000,
            source: "test".into(),
            quote_timestamp_ms: 1,
            fetched_at_ms: 1,
            max_age_ms: 30_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        });

        let cancel = cancellation_candidate(&original).unwrap();
        assert!(
            cancel
                .to
                .as_deref()
                .unwrap()
                .eq_ignore_ascii_case(&original.from)
        );
        assert_eq!(cancel.value_wei, "0");
        assert_eq!(cancel.data_hex, "0x");
        assert_eq!(cancel.gas_limit, 21_000);
        assert_eq!(cancel.action_kind, TxActionKind::NativeTransfer);
        assert!(cancel.token.is_none());
        assert!(cancel.nft.is_none());
        assert!(cancel.usd_value.is_none());
        assert!(cancel.valuation.is_none());
        assert!(cancel.policy_checks.is_empty());
    }

    #[test]
    fn lookup_usdc_mainnet() {
        let addr = lookup_known_token(1, "USDC").unwrap();
        assert!(addr.to_ascii_lowercase().starts_with("0xa0b86991"));
    }

    #[test]
    fn resolve_token_address_via_hex() {
        let (a, sym) =
            TxEngine::resolve_token_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 1)
                .unwrap();
        assert_eq!(
            format!("{a:#x}"),
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        );
        assert!(sym.starts_with("0x"));
    }

    #[test]
    fn resolve_token_unknown_symbol_errors() {
        let err = TxEngine::resolve_token_address("MOCK", 1).unwrap_err();
        assert!(matches!(err, TxEngineError::Token(_)));
    }

    #[test]
    fn resolve_token_symbol_resolves_on_arbitrum() {
        // Regression: USDC by symbol must resolve on non-mainnet chains via the
        // shared bloom_proto::tokens table (previously only chains 1/31337).
        let (a, sym) = TxEngine::resolve_token_address("USDC", 42161).unwrap();
        assert_eq!(
            format!("{a:#x}"),
            "0xaf88d065e77c8cc2239327c5edb3a432268e5831"
        );
        assert_eq!(sym, "USDC");
    }

    /// A token named by address is labelled from the curated registry, never
    /// from its own `symbol()`: an unlisted contract shows its short address
    /// even if it calls itself "USDC".
    #[test]
    fn an_address_named_token_shows_the_registry_symbol_or_its_address() {
        let usdc: Address = bloom_broker_api::token_by_symbol(1, "USDC")
            .expect("mainnet USDC is curated")
            .address
            .parse()
            .unwrap();
        assert_eq!(address_hint_symbol(1, usdc), "USDC");
        assert_eq!(
            known_token(1, usdc).map(|known| known.symbol.as_str()),
            Some("USDC")
        );
        // A local Anvil's chain id says nothing about what it forked, so
        // mainnet's address is not curated there.
        assert_eq!(address_hint_symbol(31337, usdc), short_addr_label(&usdc));
        assert!(known_token(31337, usdc).is_none());
        // Naming the token by symbol borrows nothing either.
        assert!(lookup_known_token(1, "USDC").is_some());
        assert!(lookup_known_token(31337, "USDC").is_none());
        // The miss tells the caller what works there: the token's address.
        let miss = TxEngine::resolve_token_address("USDC", 31337).unwrap_err();
        assert_eq!(
            miss.to_string(),
            "token: unknown token 'USDC' on chain id 31337: pass its 0x address \
             (tokens/known.json lists the tokens Bloom knows by symbol)"
        );
        let unknown: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        assert_eq!(address_hint_symbol(1, unknown), short_addr_label(&unknown));
        assert!(known_token(1, unknown).is_none());
    }

    #[test]
    fn resolve_token_symbol_resolves_on_polygon_and_base() {
        assert!(TxEngine::resolve_token_address("USDC", 137).is_ok());
        assert!(TxEngine::resolve_token_address("USDC", 8453).is_ok());
    }

    // -------------------------------------------------------------------
    // Nonce-conflict body tests. These exercise the index lookup +
    // body shape directly; the full stage() path is covered elsewhere
    // and requires a live RPC.
    // -------------------------------------------------------------------

    fn make_pending_tx(
        addr: Address,
        nonce: u64,
        hash_byte: u8,
        observed_secs: u64,
    ) -> bloom_mempool::PendingTx {
        use alloy::primitives::{B256, Bytes, U256};
        let mut hash = [0u8; 32];
        hash.fill(hash_byte);
        bloom_mempool::PendingTx {
            hash: B256::from(hash),
            from: addr,
            to: None,
            nonce,
            value: U256::ZERO,
            gas_limit: 21_000,
            fees: bloom_mempool::TxFees::Legacy { gas_price: 1 },
            input: Bytes::new(),
            observed_at: UNIX_EPOCH + Duration::from_secs(observed_secs),
        }
    }

    fn nonce_conflict_engine() -> (TxEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let outbox = crate::outbox::Outbox::new(dir.path()).unwrap();
        let engine = TxEngine::new(outbox, 60_000);
        (engine, dir)
    }

    #[test]
    fn dependency_gate_blocks_until_predecessor_succeeds() {
        use crate::outbox::{MinedReceipt, OutboxState, RECEIPT_FILE};
        let (engine, _dir) = nonce_conflict_engine();

        // No predecessor in the outbox → refused.
        assert!(matches!(
            engine.ensure_dependency_satisfied("alice", "anvil", "approve"),
            Err(TxEngineError::DependencyNotSatisfied { .. })
        ));

        // Predecessor staged but still pending → refused.
        let mut dep = fake_staged_1559("approve");
        dep.tx_hash = Some(format!("{:#x}", B256::repeat_byte(9)));
        engine.outbox.write_pending(&dep, "# plan").unwrap();
        assert!(matches!(
            engine.ensure_dependency_satisfied("alice", "anvil", "approve"),
            Err(TxEngineError::DependencyNotSatisfied { .. })
        ));

        // Broadcast (sent) but no receipt yet → refused (waiting to confirm).
        let entry = engine.outbox.read("alice", "anvil", "approve").unwrap();
        engine.outbox.transition(&entry, OutboxState::Sent).unwrap();
        assert!(matches!(
            engine.ensure_dependency_satisfied("alice", "anvil", "approve"),
            Err(TxEngineError::DependencyNotSatisfied { .. })
        ));

        // Reverted receipt → refused, with the reason surfaced.
        let se = &engine.outbox.walk_all_sent().unwrap()[0];
        let reverted = MinedReceipt {
            outcome: "reverted".into(),
            tx_hash: dep.tx_hash.clone().unwrap(),
            block_number: Some(1),
            contract_address: None,
            revert_reason: Some("ERC20: insufficient allowance".into()),
        };
        engine
            .outbox
            .write_sent_sibling(se, RECEIPT_FILE, &serde_json::to_vec(&reverted).unwrap())
            .unwrap();
        match engine.ensure_dependency_satisfied("alice", "anvil", "approve") {
            Err(TxEngineError::DependencyNotSatisfied { reason, .. }) => {
                assert!(reason.contains("reverted"))
            }
            other => panic!("expected reverted refusal, got {other:?}"),
        }

        // Success receipt → allowed.
        let success = MinedReceipt {
            outcome: "success".into(),
            tx_hash: dep.tx_hash.clone().unwrap(),
            block_number: Some(1),
            contract_address: None,
            revert_reason: None,
        };
        engine
            .outbox
            .write_sent_sibling(se, RECEIPT_FILE, &serde_json::to_vec(&success).unwrap())
            .unwrap();
        assert!(
            engine
                .ensure_dependency_satisfied("alice", "anvil", "approve")
                .is_ok()
        );
    }

    #[test]
    fn build_nonce_conflict_body_returns_none_when_no_index() {
        let (engine, _dir) = nonce_conflict_engine();
        let addr = "0x0000000000000000000000000000000000000001"
            .parse::<Address>()
            .unwrap();
        assert!(engine.build_nonce_conflict_body("anvil", addr, 0).is_none());
    }

    #[test]
    fn build_nonce_conflict_body_returns_none_when_no_match() {
        let (engine, _dir) = nonce_conflict_engine();
        let idx = bloom_mempool::PendingTxIndex::new(8);
        engine.set_mempool_index("anvil", idx);
        let addr = "0x0000000000000000000000000000000000000001"
            .parse::<Address>()
            .unwrap();
        assert!(engine.build_nonce_conflict_body("anvil", addr, 7).is_none());
    }

    #[test]
    fn build_nonce_conflict_body_returns_some_when_match() {
        let (engine, _dir) = nonce_conflict_engine();
        let idx = bloom_mempool::PendingTxIndex::new(8);
        let addr = "0x0000000000000000000000000000000000000001"
            .parse::<Address>()
            .unwrap();
        idx.insert(make_pending_tx(addr, 7, 0xAB, 1_700_000_000));
        engine.set_mempool_index("anvil", idx);

        let body = engine
            .build_nonce_conflict_body("anvil", addr, 7)
            .expect("expected nonce conflict body");
        assert_eq!(body["conflict_nonce"], 7);
        let hash_str = body["external_hash"].as_str().unwrap();
        assert!(
            hash_str.starts_with("0xabab"),
            "external_hash should start with 0xabab, got {hash_str}"
        );
        // Length: "0x" + 64 hex chars.
        assert_eq!(hash_str.len(), 66);
        assert_eq!(body["external_observed_at"], 1_700_000_000);
        let advice = body["advice"].as_str().unwrap();
        assert!(advice.contains(hash_str));
    }

    // -------------------------------------------------------------------
    // MEV-heuristic helpers. These exercise the policy→config mapping and
    // the synchronous `evaluate_mev_risk` shim that wraps
    // `bloom_mempool::heuristic::evaluate` with the stub quoter; the full
    // `stage()` path is covered elsewhere and needs a live RPC.
    // -------------------------------------------------------------------

    #[test]
    fn mev_cfg_from_policy_uses_policy_slippage_and_default_threshold() {
        let mut policy = bloom_proto::Policy::default();
        policy.mev.max_slippage_bps = 250;
        let cfg = mev_cfg_from_policy(&policy);
        assert_eq!(cfg.max_slippage_bps, 250);
        assert_eq!(
            cfg.zero_min_amount_in_threshold,
            U256::from(10u64).pow(U256::from(18u64))
        );
    }

    #[test]
    fn evaluate_mev_risk_high_on_zero_amount_out_min() {
        // The fixture decodes a swap with amountOutMin = 0 and an
        // amountIn well above 1e18. Even with the stub quoter (always
        // returns None) this must classify as High via the
        // amount_out_min_zero check, independent of the slippage path.
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let hex_str = std::fs::read_to_string(format!(
            "{manifest_dir}/../bloom-mempool/tests/fixtures/uniswap_v2_zero_min.hex"
        ))
        .unwrap();
        let cd = alloy::hex::decode(hex_str.trim()).unwrap();

        let spec = bloom_proto::ChainSpec {
            name: "anvil".into(),
            chain_id: 31337,
            // Unreachable URL — the stub quoter doesn't hit the chain.
            rpc_urls: vec!["http://127.0.0.1:1".into()],
            rpc_endpoints: Vec::new(),
            etherscan_api_url: None,
            display_name: None,
            native_symbol: "ETH".into(),
            native_decimals: 18,
            legacy_tx: false,
            op_stack: false,
        };
        let chain = bloom_evm::ChainClient::new(spec).unwrap();
        let policy = bloom_proto::Policy::default();
        let report = evaluate_mev_risk(&chain, &cd, U256::ZERO, &policy);
        assert_eq!(report.risk, bloom_mempool::MevRisk::High);
        assert!(
            report.checks.iter().any(|s| s == "amount_out_min_zero"),
            "expected amount_out_min_zero in checks, got {:?}",
            report.checks
        );
    }

    /// Helpers shared by the confirm-flow regression tests below. They
    /// build a self-contained TxEngine + Outbox + ChainClient pointing at
    /// an unreachable URL — every test below must fail (expectedly!)
    /// before any chain call is attempted, otherwise the assertion
    /// becomes "could not connect" and you can't tell which gate the
    /// confirm flow is meant to be honouring.
    fn fake_engine(stage_ttl_ms: u128) -> (TxEngine, bloom_proto::ChainSpec, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let outbox = crate::outbox::Outbox::new(dir.path().join("outbox")).unwrap();
        let engine = TxEngine::new(outbox, stage_ttl_ms);
        let spec = bloom_proto::ChainSpec {
            name: "anvil".into(),
            chain_id: 31337,
            // Unreachable URL — confirms that fail before broadcast must
            // not depend on this being reachable.
            rpc_urls: vec!["http://127.0.0.1:1".into()],
            rpc_endpoints: Vec::new(),
            etherscan_api_url: None,
            display_name: None,
            native_symbol: "ETH".into(),
            native_decimals: 18,
            legacy_tx: false,
            op_stack: false,
        };
        (engine, spec, dir)
    }

    fn permit_for(dir: &tempfile::TempDir) -> HomeWritePermit {
        bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(dir.path())).unwrap()
    }

    /// Fix #2: writing `pending/<sent-id>/confirm` must not rebroadcast
    /// — the engine must refuse to confirm an id that no longer lives in
    /// `pending`.
    #[tokio::test]
    async fn confirm_rejects_id_already_in_sent() {
        let (engine, spec, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let policy = bloom_proto::Policy::default();

        // Stage manually (write_pending) so we don't need a live RPC.
        let mut staged = fake_staged_1559("0001-test");
        staged.expires_ms = now_ms() + 60_000;
        engine.outbox.write_pending(&staged, "p").unwrap();
        // Move it to sent to simulate a stale path that targets the wrong
        // state.
        let entry = engine.outbox.read("alice", "anvil", "0001-test").unwrap();
        engine
            .outbox
            .transition(&entry, crate::outbox::OutboxState::Sent)
            .unwrap();

        let r = engine
            .confirm(&permit, "alice", "anvil", "0001-test", &chain, &policy, "y")
            .await;
        match r {
            Err(TxEngineError::Outbox(OutboxError::StateMismatch { actual, .. })) => {
                assert_eq!(actual, "sent");
            }
            other => panic!("expected StateMismatch, got {other:?}"),
        }
    }

    /// Calldata with an odd digit says it is the data that is wrong, not an
    /// amount (an agent retyping calldata by hand hit this in the bench).
    #[test]
    fn odd_calldata_is_named_as_data() {
        let error = decode_data("0xabc").unwrap_err().to_string();
        assert!(error.starts_with("invalid data: "), "{error}");
        assert_eq!(decode_data("0xabcd").unwrap().len(), 2);
    }

    #[test]
    fn raw_cctp_deposit_for_burn_rejects_right_padded_recipient() {
        let mut right_padded = vec![0x6f, 0xd3, 0x50, 0x4e];
        right_padded.extend_from_slice(&[0u8; 64]); // amount + destinationDomain
        let addr = hex::decode("a0066F3b71eFa96D0Dc37cE59ccD60bA50b2d7Bc").unwrap();
        right_padded.extend_from_slice(&addr);
        right_padded.extend_from_slice(&[0u8; 12]); // right-padded like `cast to-bytes32`
        right_padded.extend_from_slice(&[0u8; 32]); // burnToken
        let err = reject_right_padded_cctp_recipient(&right_padded)
            .unwrap_err()
            .to_string();
        assert!(err.contains("right-padded 20-byte address"), "{err}");

        let mut left_padded = vec![0x6f, 0xd3, 0x50, 0x4e];
        left_padded.extend_from_slice(&[0u8; 64]);
        left_padded.extend_from_slice(&[0u8; 12]);
        left_padded.extend_from_slice(&addr);
        left_padded.extend_from_slice(&[0u8; 32]);
        assert!(reject_right_padded_cctp_recipient(&left_padded).is_ok());

        // depositForBurnWithHook: rejects right-padded mintRecipient and destinationCaller.
        let mut with_hook_recipient = vec![0x77, 0x9b, 0x43, 0x2d];
        with_hook_recipient.extend_from_slice(&[0u8; 64]);
        with_hook_recipient.extend_from_slice(&addr);
        with_hook_recipient.extend_from_slice(&[0u8; 12]);
        with_hook_recipient.extend_from_slice(&[0u8; 64]);
        let err = reject_right_padded_cctp_recipient(&with_hook_recipient)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mintRecipient"), "{err}");

        let mut with_hook_caller = vec![0x77, 0x9b, 0x43, 0x2d];
        with_hook_caller.extend_from_slice(&[0u8; 64]);
        with_hook_caller.extend_from_slice(&[0u8; 12]);
        with_hook_caller.extend_from_slice(&addr); // valid left-padded mintRecipient
        with_hook_caller.extend_from_slice(&[0u8; 32]); // burnToken
        with_hook_caller.extend_from_slice(&addr);
        with_hook_caller.extend_from_slice(&[0u8; 12]); // right-padded destinationCaller
        let err = reject_right_padded_cctp_recipient(&with_hook_caller)
            .unwrap_err()
            .to_string();
        assert!(err.contains("destinationCaller"), "{err}");
    }

    /// The node takes a send but its answer is lost. When the chain knows the
    /// signed hash, the confirm reports the entry sent instead of an error
    /// the caller has to investigate (bench task erc20-transfer-recovery).
    #[tokio::test]
    async fn a_send_whose_answer_is_lost_but_that_landed_is_sent() {
        let receipt = serde_json::json!({
            "transactionHash": format!("{:#x}", alloy::primitives::B256::repeat_byte(7)),
            "transactionIndex": "0x0",
            "blockHash": format!("{:#x}", alloy::primitives::B256::repeat_byte(9)),
            "blockNumber": "0x5",
            "from": TEST_SIGNER_ADDRESS,
            "to": "0x0000000000000000000000000000000000000002",
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": "0x1",
            "effectiveGasPrice": "0x1",
            "type": "0x2"
        });
        let lost = r#"error:{"code":-32000,"message":"upstream response lost; submission status unknown"}"#;
        let url = spawn_queued_rpc(HashMap::from([
            (
                "eth_chainId".to_string(),
                vec!["\"0x7a69\"".to_string(); 20],
            ),
            ("eth_call".into(), vec!["\"0x\"".into(); 20]),
            ("eth_getTransactionCount".into(), vec!["\"0x0\"".into(); 20]),
            ("eth_sendRawTransaction".into(), vec![lost.into()]),
            ("eth_getTransactionByHash".into(), vec!["null".into(); 20]),
            (
                "eth_getTransactionReceipt".into(),
                vec![receipt.to_string(); 20],
            ),
        ]))
        .await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let policy = Policy::default();
        let mut staged = fake_staged_1559("lost-answer");
        staged.created_ms = now_ms();
        outbox.write_pending(&staged, "p").unwrap();
        let confirm = || {
            engine.confirm(
                &permit,
                "alice",
                "anvil",
                "lost-answer",
                &chain,
                &policy,
                policy.override_sentinel(),
            )
        };
        assert!(matches!(
            confirm().await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        let sent = confirm().await.unwrap();
        assert!(sent.tx_hash.is_some());
        let entry = outbox.read("alice", "anvil", "lost-answer").unwrap();
        assert_eq!(entry.state, OutboxState::Sent);
    }

    /// A confirm interrupted after its broadcast marker recovers through
    /// `reconcile_confirm_attempt`. Lookup errors (Polygon's public endpoint
    /// answers some with an archive-token error) must surface and leave the
    /// entry pending with its marker; a later receipt finalizes the attempted
    /// hash without signing or broadcasting again.
    #[tokio::test]
    async fn interrupted_confirm_surfaces_lookup_errors_until_the_receipt_arrives() {
        let archive_error =
            r#"error:{"code":-32602,"message":"Archive requests require a personal token"}"#;
        let tx_hash = alloy::primitives::B256::repeat_byte(7);
        let receipt = serde_json::json!({
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{:#x}", alloy::primitives::B256::repeat_byte(9)),
            "blockNumber": "0x5",
            "from": TEST_SIGNER_ADDRESS,
            "to": "0x0000000000000000000000000000000000000002",
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": "0x1",
            "effectiveGasPrice": "0x1",
            "type": "0x2"
        });
        // No eth_sendRawTransaction is queued: a resubmit would fail the test.
        let url = spawn_queued_rpc(HashMap::from([
            (
                "eth_getTransactionByHash".into(),
                vec![archive_error.into(), "null".into(), "null".into()],
            ),
            (
                "eth_getTransactionReceipt".into(),
                vec![archive_error.into(), receipt.to_string()],
            ),
        ]))
        .await;
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), true, false);
        let permit = permit_for(&directory);
        let chain = stage_chain(&url);
        let policy = Policy::default();
        let staged = fake_staged_1559("interrupted");
        outbox.write_pending(&staged, "p").unwrap();
        let entry = outbox.read("alice", "anvil", "interrupted").unwrap();
        outbox
            .write_broadcast_raw_tx(&entry, BroadcastAttemptKind::Confirm, b"raw")
            .unwrap();
        let attempt = BroadcastAttempt {
            schema: "bloom.broadcast_attempted.v1".into(),
            tx_hash: format!("{tx_hash:#x}"),
            raw_tx_blake3: blake3::hash(b"raw").to_hex().to_string(),
            raw_tx_path: BroadcastAttemptKind::Confirm.raw_name().into(),
            from: staged.from.clone(),
            to: staged.to.clone(),
            nonce: staged.nonce,
            chain_id: staged.chain_id,
            created_ms: now_ms(),
            transport: BroadcastTransport::PublicRpc,
            private_provider: None,
        };
        outbox
            .write_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm, &attempt)
            .unwrap();

        // Transaction lookup fails, then receipt lookup fails.
        for _ in 0..2 {
            let error = engine
                .confirm_with_warning_override(
                    &permit,
                    "alice",
                    "anvil",
                    "interrupted",
                    &chain,
                    &policy,
                    false,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&error, TxEngineError::Chain(_))
                    && error
                        .to_string()
                        .contains("Archive requests require a personal token"),
                "lookup error must stay visible: {error:?}"
            );
            let entry = outbox.read("alice", "anvil", "interrupted").unwrap();
            assert_eq!(entry.state, OutboxState::Pending);
            assert!(
                outbox
                    .read_broadcast_attempt(&entry, BroadcastAttemptKind::Confirm)
                    .unwrap()
                    .is_some()
            );
        }

        let sent = engine
            .confirm_with_warning_override(
                &permit,
                "alice",
                "anvil",
                "interrupted",
                &chain,
                &policy,
                false,
            )
            .await
            .unwrap();
        assert_eq!(sent.status, TxStatus::Sent);
        assert_eq!(sent.tx_hash, Some(format!("{tx_hash:#x}")));
        assert_eq!(
            outbox.read("alice", "anvil", "interrupted").unwrap().state,
            OutboxState::Sent
        );
        assert!(
            fixture.requests.lock().is_empty(),
            "recovery must not reach the Broker to sign"
        );
    }

    /// Fix #3: confirm must reject a pending entry whose stage TTL has
    /// expired. The check fires before broadcast, so the (unreachable)
    /// chain URL is never touched.
    #[tokio::test]
    async fn confirm_rejects_expired_stage() {
        let (engine, spec, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let policy = bloom_proto::Policy::default();

        let mut staged = fake_staged_1559("0001-test");
        // Already expired the moment this test runs.
        staged.expires_ms = 1;
        engine.outbox.write_pending(&staged, "p").unwrap();

        let r = engine
            .confirm(&permit, "alice", "anvil", "0001-test", &chain, &policy, "y")
            .await;
        match r {
            Err(TxEngineError::Outbox(OutboxError::StagedExpired { id, .. })) => {
                assert_eq!(id, "0001-test");
            }
            other => panic!("expected StagedExpired, got {other:?}"),
        }
    }

    /// A signing request whose reply was lost leaves the entry pending with
    /// no hash. After expiry, confirm must still reconcile that recorded
    /// operation (here: collect its signature and broadcast) rather than
    /// refuse with `StagedExpired` and strand the reserved nonce.
    #[tokio::test]
    async fn confirm_reconciles_a_dispatched_signature_after_expiry() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(directory.path().join("outbox")).unwrap();
        let (engine, fixture, _) = triad_batch_fixture(outbox.clone(), false, true);
        let permit = permit_for(&directory);
        let chain = stage_chain(&spawn_queued_rpc(HashMap::new()).await);
        let policy = Policy::default();
        let mut staged = fake_staged_1559("expired-dispatch");
        staged.created_ms = now_ms();
        let entry_dir = outbox.write_pending(&staged, "p").unwrap();
        let confirm = || {
            engine.confirm(
                &permit,
                "alice",
                "anvil",
                "expired-dispatch",
                &chain,
                &policy,
                policy.override_sentinel(),
            )
        };
        assert!(matches!(
            confirm().await,
            Err(TxEngineError::ApprovalRequired(_))
        ));
        fixture.active.store(true, Ordering::SeqCst);
        assert!(matches!(
            confirm().await,
            Err(TxEngineError::ApprovalServiceUnavailable(_))
        ));

        staged.expires_ms = 1;
        std::fs::write(
            entry_dir.join("intent.json"),
            serde_json::to_vec(&staged).unwrap(),
        )
        .unwrap();
        assert_eq!(outbox.sweep_expired(now_ms()).unwrap(), 0);
        let result = confirm().await;
        assert!(
            !matches!(
                result,
                Err(TxEngineError::Outbox(OutboxError::StagedExpired { .. }))
            ),
            "{result:?}"
        );
        assert!(entry_dir.join("broadcast_attempted.json").exists());
        assert_eq!(
            fixture
                .requests
                .lock()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::SigningSign(_)))
                .count(),
            1,
            "reconciliation must not send a second signing request"
        );
    }

    /// Signing records a dispatch only under the lifecycle lock, and only
    /// for the exact row the confirm read: not expired, not moved to failed/,
    /// not missing, and not replaced by a restage under the same id.
    #[tokio::test]
    async fn signing_dispatch_refuses_expired_or_retired_entries() {
        let (engine, _, _dir) = fake_engine(60_000);
        let mut staged = fake_staged_1559("late");
        staged.expires_ms = 1;
        engine.outbox.write_pending(&staged, "p").unwrap();
        assert!(matches!(
            engine.lock_signing_dispatch("alice", &[&staged]).await,
            Err(TxEngineError::Outbox(OutboxError::StagedExpired { .. }))
        ));
        assert_eq!(engine.outbox.sweep_expired(now_ms()).unwrap(), 1);
        assert!(matches!(
            engine.lock_signing_dispatch("alice", &[&staged]).await,
            Err(TxEngineError::ApprovalState(_))
        ));
        assert!(matches!(
            engine
                .lock_signing_dispatch("alice", &[&fake_staged_1559("absent")])
                .await,
            Err(TxEngineError::ApprovalState(_))
        ));
        let live = fake_staged_1559("live");
        engine.outbox.write_pending(&live, "p").unwrap();
        drop(
            engine
                .lock_signing_dispatch("alice", &[&live])
                .await
                .unwrap(),
        );
        // A restage under the same id (deterministic deployment ids) must not
        // admit a confirm that read the earlier bytes.
        let mut stale = live.clone();
        stale.gas_limit += 1;
        assert!(matches!(
            engine.lock_signing_dispatch("alice", &[&stale]).await,
            Err(TxEngineError::ApprovalState(_))
        ));
    }

    /// `bloom wallet cancel` releases a pending entry locally only under the
    /// shared rule: a bare signed raw transaction keeps it pending.
    #[tokio::test]
    async fn wallet_cancel_keeps_a_pending_entry_with_signed_raw_bytes() {
        let (engine, spec, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let chain = bloom_evm::ChainClient::new(spec).unwrap();
        let entry = engine
            .outbox
            .write_pending(&fake_staged_1559("raw-only"), "p")
            .unwrap();
        std::fs::write(entry.join("raw_tx"), b"signed").unwrap();
        let result = engine
            .cancel(
                &permit,
                "alice",
                "anvil",
                "raw-only",
                &chain,
                15,
                &Policy::default(),
            )
            .await;
        assert!(result.is_err(), "{result:?}");
        let entry = engine.outbox.read("alice", "anvil", "raw-only").unwrap();
        assert_eq!(entry.state, OutboxState::Pending);
        assert!(entry.dir.join("raw_tx").exists());
    }

    #[test]
    fn nft_erc721_safe_transfer_from_calldata_matches_selector_and_args() {
        use alloy::sol_types::SolCall;
        // Selector for safeTransferFrom(address,address,uint256) per ERC-721.
        let selector = [0x42u8, 0x84, 0x2e, 0x0e];
        let from = "0x0000000000000000000000000000000000000111"
            .parse::<Address>()
            .unwrap();
        let to = "0x0000000000000000000000000000000000000222"
            .parse::<Address>()
            .unwrap();
        let token_id = U256::from(0xabcdu64);
        let call = INftWrite721::safeTransferFromCall {
            from,
            to,
            tokenId: token_id,
        };
        let bytes = call.abi_encode();
        assert_eq!(&bytes[..4], &selector);
        // 3 args x 32 bytes = 96 bytes payload.
        assert_eq!(bytes.len(), 4 + 32 * 3);
        // Last byte of the third word matches the low byte of token id.
        assert_eq!(bytes[4 + 32 * 3 - 1], 0xcd);
        assert_eq!(bytes[4 + 32 * 3 - 2], 0xab);
    }

    #[test]
    fn nft_erc721_transfer_from_calldata_matches_selector() {
        use alloy::sol_types::SolCall;
        let selector = [0x23u8, 0xb8, 0x72, 0xdd];
        let call = INftWrite721::transferFromCall {
            from: Address::ZERO,
            to: Address::ZERO,
            tokenId: U256::ZERO,
        };
        let bytes = call.abi_encode();
        assert_eq!(&bytes[..4], &selector);
    }

    #[test]
    fn nft_erc721_approve_calldata_matches_selector_and_args() {
        use alloy::sol_types::SolCall;
        // Same 4-byte selector as ERC-20 `approve(address,uint256)`.
        let selector = [0x09u8, 0x5e, 0xa7, 0xb3];
        let operator = "0x000000000000000000000000000000000000dEaD"
            .parse::<Address>()
            .unwrap();
        let token_id = U256::from(7u64);
        let call = INftWrite721::approveCall {
            to: operator,
            tokenId: token_id,
        };
        let bytes = call.abi_encode();
        assert_eq!(&bytes[..4], &selector);
        // operator's last byte is 0xad; tokenId's last byte is 0x07.
        assert_eq!(bytes[4 + 32 - 1], 0xad);
        assert_eq!(bytes[4 + 64 - 1], 0x07);
    }

    #[test]
    fn nft_set_approval_for_all_calldata_matches_selector_and_bool() {
        use alloy::sol_types::SolCall;
        let selector = [0xa2u8, 0x2c, 0xb4, 0x65];
        let operator = "0x0000000000000000000000000000000000000abc"
            .parse::<Address>()
            .unwrap();

        let call_true = INftWrite721::setApprovalForAllCall {
            operator,
            approved: true,
        };
        let bytes_true = call_true.abi_encode();
        assert_eq!(&bytes_true[..4], &selector);
        // bool true → final word ends in 0x01.
        assert_eq!(bytes_true[4 + 64 - 1], 0x01);

        let call_false = INftWrite721::setApprovalForAllCall {
            operator,
            approved: false,
        };
        let bytes_false = call_false.abi_encode();
        assert_eq!(bytes_false[4 + 64 - 1], 0x00);
    }

    #[test]
    fn nft_erc1155_safe_transfer_from_calldata_matches_selector() {
        use alloy::sol_types::SolCall;
        let selector = [0xf2u8, 0x42, 0x43, 0x2a];
        let call = INftWrite1155::safeTransferFromCall {
            from: Address::ZERO,
            to: Address::ZERO,
            id: U256::from(1u64),
            amount: U256::from(2u64),
            data: Bytes::new(),
        };
        let bytes = call.abi_encode();
        assert_eq!(&bytes[..4], &selector);
    }

    #[test]
    fn parse_u256_accepts_decimal_and_hex() {
        assert_eq!(parse_u256("42").unwrap(), U256::from(42u64));
        assert_eq!(parse_u256("0xff").unwrap(), U256::from(255u64));
        assert!(parse_u256("").is_err());
        assert!(parse_u256("notanumber").is_err());
    }

    #[test]
    fn decode_nft_recipient_round_trips() {
        use alloy::sol_types::SolCall;
        let to = "0x000000000000000000000000000000000000babe"
            .parse::<Address>()
            .unwrap();
        let call = INftWrite721::safeTransferFromCall {
            from: Address::ZERO,
            to,
            tokenId: U256::from(1u64),
        };
        let bytes = call.abi_encode();
        assert_eq!(decode_nft_recipient(&bytes), Some(to));
    }

    #[test]
    fn decode_nft_approve_operator_round_trips() {
        use alloy::sol_types::SolCall;
        let to = "0x000000000000000000000000000000000000beef"
            .parse::<Address>()
            .unwrap();
        let call = INftWrite721::approveCall {
            to,
            tokenId: U256::from(99u64),
        };
        let bytes = call.abi_encode();
        assert_eq!(decode_nft_approve_operator(&bytes), Some(to));
    }

    #[tokio::test]
    async fn resolve_nft_kind_honours_explicit_standard_hint() {
        // The hint short-circuits the on-chain ERC-165 probe; we never
        // actually dial the RPC URL in `spec`, which is why this test
        // can run with a stub spec and no live node.
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let addr = Address::ZERO;
        assert_eq!(
            engine
                .resolve_nft_kind(&chain, addr, Some("erc721"))
                .await
                .unwrap(),
            NftKind::Erc721
        );
        assert_eq!(
            engine
                .resolve_nft_kind(&chain, addr, Some("erc1155"))
                .await
                .unwrap(),
            NftKind::Erc1155
        );
        let err = engine
            .resolve_nft_kind(&chain, addr, Some("erc999"))
            .await
            .unwrap_err();
        assert!(matches!(err, TxEngineError::Token(_)));
    }

    /// `resolve_intent_body` must accept an `NftTransfer` with an
    /// explicit `erc721` hint, encode the safeTransferFrom selector
    /// (0x42842e0e), and hand back an `NftRef` describing the action.
    /// The unreachable RPC means `best_effort_nft_symbol` falls through
    /// to its empty-string branch — that's fine, the test isn't asserting
    /// on the symbol.
    #[tokio::test]
    async fn resolve_intent_body_nft_transfer_hinted_erc721() {
        use bloom_proto::intent::RawIntentBody;
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let from = "0x000000000000000000000000000000000000aaaa"
            .parse::<Address>()
            .unwrap();
        let body = RawIntentBody::NftTransfer {
            contract: "0x000000000000000000000000000000000000ccc7".into(),
            to: "0x000000000000000000000000000000000000beef".into(),
            token_id: "42".into(),
            standard: Some("erc721".into()),
            amount: None,
            safe: true,
            data: None,
        };
        let (to, value, data, token, nft) = engine
            .resolve_intent_body(&body, &chain, 31337, None, from)
            .await
            .unwrap();
        assert_eq!(
            to.unwrap(),
            "0x000000000000000000000000000000000000ccc7"
                .parse::<Address>()
                .unwrap()
        );
        assert_eq!(value, U256::ZERO);
        // 0x42842e0e = safeTransferFrom(address,address,uint256)
        assert!(data.starts_with("0x42842e0e"), "calldata: {data}");
        assert!(token.is_none());
        let nft = nft.expect("nft ref populated");
        assert!(matches!(nft.action, NftAction::Transfer));
        assert_eq!(nft.kind, "erc721");
        assert_eq!(nft.token_id, "42");
    }

    /// ERC-1155 transfers must encode `safeTransferFrom(address,address,
    /// uint256,uint256,bytes)` — selector 0xf242432a — and default the
    /// amount to `1` when the intent omits it.
    #[tokio::test]
    async fn resolve_intent_body_nft_transfer_hinted_erc1155_defaults_amount_to_one() {
        use bloom_proto::intent::RawIntentBody;
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let from = "0x000000000000000000000000000000000000aaaa"
            .parse::<Address>()
            .unwrap();
        let body = RawIntentBody::NftTransfer {
            contract: "0x0000000000000000000000000000000000001155".into(),
            to: "0x000000000000000000000000000000000000beef".into(),
            token_id: "7".into(),
            standard: Some("erc1155".into()),
            amount: None,
            safe: true,
            data: None,
        };
        let (_to, _v, data, _t, nft) = engine
            .resolve_intent_body(&body, &chain, 31337, None, from)
            .await
            .unwrap();
        assert!(data.starts_with("0xf242432a"), "calldata: {data}");
        let nft = nft.expect("nft ref populated");
        assert_eq!(nft.kind, "erc1155");
        assert_eq!(nft.amount, "1");
    }

    /// Per-token `nft_approve` resolves through the standard probe; with
    /// an explicit erc721 hint we never dial the RPC. Selector must be
    /// the canonical ERC-721 approve (0x095ea7b3).
    #[tokio::test]
    async fn resolve_intent_body_nft_approve_errors_on_unreachable_rpc() {
        use bloom_proto::intent::RawIntentBody;
        // We have no hint on `NftApprove`, so the chain probe runs; with
        // an unreachable URL it errors. Use the resolver directly to
        // exercise just the calldata path: build the intent, then call
        // `resolve_intent_body` against a chain whose nft_detect we can
        // short-circuit. The simplest reproduction: ensure that a clear
        // error surfaces (nft_detect failure) — we already cover the
        // happy path via the calldata-encoding tests above. Here we
        // assert that an Unknown contract is rejected as expected.
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let from = "0x000000000000000000000000000000000000aaaa"
            .parse::<Address>()
            .unwrap();
        let body = RawIntentBody::NftApprove {
            contract: "0x0000000000000000000000000000000000001155".into(),
            operator: "0x000000000000000000000000000000000000beef".into(),
            token_id: "9".into(),
        };
        // Unreachable RPC -> Chain error from nft_detect.
        let r = engine
            .resolve_intent_body(&body, &chain, 31337, None, from)
            .await;
        assert!(r.is_err(), "expected chain error, got {r:?}");
    }

    /// `nft_transfer` against a contract that exposes neither ERC-721
    /// nor ERC-1155 must surface the "not an NFT contract" rejection
    /// path. We can't exercise the live ERC-165 probe here, so we
    /// drive the path by passing a hint that resolves cleanly and
    /// rely on the unhinted `NftApprove` flow above as the chain-error
    /// regression. This test instead checks that an `unknown` standard
    /// hint is rejected as a TokenError.
    #[tokio::test]
    async fn resolve_intent_body_rejects_unknown_standard_hint() {
        use bloom_proto::intent::RawIntentBody;
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let from = Address::ZERO;
        let body = RawIntentBody::NftTransfer {
            contract: "0x0000000000000000000000000000000000001155".into(),
            to: "0x000000000000000000000000000000000000beef".into(),
            token_id: "1".into(),
            standard: Some("erc999".into()),
            amount: None,
            safe: true,
            data: None,
        };
        let err = engine
            .resolve_intent_body(&body, &chain, 31337, None, from)
            .await
            .unwrap_err();
        assert!(matches!(err, TxEngineError::Token(_)), "got {err:?}");
    }

    /// Fix #11: the override sentinel comes from wallet policy, not a hard
    /// "override" string. A custom token must be honoured.
    #[tokio::test]
    async fn policy_hard_deny_blocks_confirm_and_marks_failed() {
        use bloom_proto::policy::{PolicyCheck, PolicyOutcome};

        let (engine, spec, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let policy = bloom_proto::Policy::default();

        let mut staged = fake_staged_1559("0001-test");
        staged.expires_ms = now_ms() + 60_000;
        staged.policy_checks = vec![PolicyCheck::hard(
            "caps.max_value_eth",
            PolicyOutcome::Deny,
            "value exceeds max",
        )];
        engine.outbox.write_pending(&staged, "p").unwrap();

        let r = engine
            .confirm(&permit, "alice", "anvil", "0001-test", &chain, &policy, "y")
            .await;
        // The refusal names the check, so the caller can tell what to fix.
        assert_eq!(
            r.unwrap_err().to_string(),
            "policy denied: caps.max_value_eth: value exceeds max"
        );

        // The outbox entry must have been moved to the `failed` state.
        let entry = engine.outbox.read("alice", "anvil", "0001-test").unwrap();
        assert_eq!(
            entry.state,
            crate::outbox::OutboxState::Failed,
            "tx must be Failed after hard deny"
        );
        assert_eq!(entry.staged.status, TxStatus::Failed);
        // Persisted, not only normalised by `read`: the CLI serves these bytes.
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.dir.join("intent.json")).unwrap()).unwrap();
        assert_eq!(raw["status"], "failed");
        // bloom#285: the entry says why it failed, unlike an expiry.
        assert_eq!(
            std::fs::read_to_string(entry.dir.join(DENIED_MARKER)).unwrap(),
            "denied by policy: caps.max_value_eth: value exceeds max\n"
        );
        assert!(!entry.dir.join("expired.txt").exists());

        // The mounted confirm path prepares before it submits. It must expose
        // the same terminal outcome to a Petal reconciling its execution.
        staged.id = "0002-prepare".into();
        engine.outbox.write_pending(&staged, "p").unwrap();
        let result = engine
            .prepare_confirm_write_open(
                &permit, "alice", "anvil", &staged.id, &chain, &policy, false,
            )
            .await;
        assert!(matches!(result, Err(TxEngineError::PolicyDenied(_))));
        let entry = engine.outbox.read("alice", "anvil", &staged.id).unwrap();
        assert_eq!(entry.state, OutboxState::Failed);
        assert_eq!(entry.staged.status, TxStatus::Failed);
        assert!(entry.dir.join(DENIED_MARKER).exists());
    }

    #[tokio::test]
    async fn discard_refuses_an_entry_held_by_confirmation() {
        let (engine, _, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let staged = fake_staged_1559("0001-lock");
        engine.outbox.write_pending(&staged, "p").unwrap();
        let guard = engine
            .entry_lock_for("alice", "anvil", &staged.id)
            .lock_owned()
            .await;
        let other = engine.clone();
        let error = other
            .discard_unsigned(&permit, "alice", "anvil", &staged.id)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("operation in progress"));
        assert!(
            engine
                .outbox
                .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
                .is_ok()
        );
        drop(guard);
        other
            .discard_unsigned(&permit, "alice", "anvil", &staged.id)
            .await
            .unwrap();
        assert!(
            engine
                .outbox
                .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
                .is_err()
        );
    }

    #[tokio::test]
    async fn discard_refuses_every_broadcast_attempt_kind() {
        for kind in [
            BroadcastAttemptKind::Confirm,
            BroadcastAttemptKind::Replacement,
            BroadcastAttemptKind::CancelReplacement,
        ] {
            let (engine, _, dir) = fake_engine(60_000);
            let permit = permit_for(&dir);
            let staged = fake_staged_1559(kind.marker_name());
            engine.outbox.write_pending(&staged, "p").unwrap();
            let entry = engine
                .outbox
                .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
                .unwrap();
            engine
                .outbox
                .write_broadcast_attempt(
                    &entry,
                    kind,
                    &BroadcastAttempt {
                        schema: "bloom.broadcast_attempted.v1".into(),
                        tx_hash: format!("{:#x}", B256::ZERO),
                        raw_tx_blake3: blake3::hash(&[]).to_hex().to_string(),
                        raw_tx_path: kind.raw_name().into(),
                        from: staged.from.clone(),
                        to: staged.to.clone(),
                        nonce: staged.nonce,
                        chain_id: staged.chain_id,
                        created_ms: now_ms(),
                        transport: BroadcastTransport::PublicRpc,
                        private_provider: None,
                    },
                )
                .unwrap();

            let error = engine
                .discard_unsigned(&permit, "alice", "anvil", &staged.id)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("cannot discard"), "{kind:?}");
            assert!(
                engine
                    .outbox
                    .read_in_state("alice", "anvil", &staged.id, OutboxState::Pending)
                    .is_ok(),
                "{kind:?}"
            );
        }
    }

    /// Confirm discards the staged transaction on `ApprovalDenied`, so a
    /// temporary Broker refusal must never be classified as one.
    #[test]
    fn temporary_broker_refusals_keep_the_staged_transaction() {
        use bloom_broker_api::{ProtocolError, ProtocolErrorCode as Code};
        for code in [
            Code::CeremonyRateLimited,
            Code::QuotaExceeded,
            Code::PolicyBaselineStale,
            Code::ApprovalRearmRequired,
            Code::RevocationEpochUnreconciled,
            Code::ClockRollback,
            Code::ServiceUnavailable,
        ] {
            assert!(
                matches!(
                    protocol_signing_error(ProtocolError::new(code, "later")),
                    TxEngineError::ApprovalServiceUnavailable(_)
                ),
                "{code:?}"
            );
        }
        assert!(matches!(
            protocol_signing_error(ProtocolError::new(Code::LimitExceededValue, "no")),
            TxEngineError::ApprovalDenied(_)
        ));
    }

    #[test]
    fn entry_lock_registry_reclaims_completed_ids() {
        let (engine, _, _dir) = fake_engine(60_000);
        for index in 0..100 {
            let lock = engine.entry_lock_for("alice", "anvil", &format!("{index:04}"));
            let guard = lock.try_lock().unwrap();
            drop(guard);
            drop(lock);
        }
        assert_eq!(engine.entry_locks.lock().len(), 1);
    }

    /// A soft-Warn check must block confirm() when no override sentinel is
    /// given, and must pass the policy gate when the correct sentinel is
    /// given. The outbox entry must stay Pending after a Warn rejection so
    /// the user can retry with the override — it must NOT be moved to Failed.
    #[tokio::test]
    async fn broadcast_approval_required_blocks_confirm_before_rpc() {
        let (engine, spec, dir) = fake_engine(60_000);
        let permit = permit_for(&dir);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let mut policy = bloom_proto::Policy::default();
        policy.approval.require_broadcast_approval = true;

        let mut staged = fake_staged_1559("0001-approval");
        staged.value_wei = "1".into();
        staged.usd_value = Some(0.01);
        staged.expires_ms = now_ms() + 60_000;
        engine.outbox.write_pending(&staged, "p").unwrap();

        // Without Broker exact signing, confirm must fail closed.
        let r = engine
            .confirm(
                &permit,
                "alice",
                "anvil",
                "0001-approval",
                &chain,
                &policy,
                "y",
            )
            .await;
        assert!(
            matches!(r, Err(TxEngineError::ApprovalServiceUnavailable(ref e)) if e.contains("Broker exact signing")),
            "expected fail-closed without Broker signing, got {r:?}"
        );

        // Retrying cannot create an alternate local authorization route.
        let r = engine
            .confirm(
                &permit,
                "alice",
                "anvil",
                "0001-approval",
                &chain,
                &policy,
                "y",
            )
            .await;
        assert!(
            matches!(r, Err(TxEngineError::ApprovalServiceUnavailable(ref e)) if e.contains("Broker exact signing")),
            "expected fail-closed without Broker signing on retry, got {r:?}"
        );
    }

    #[test]
    fn budget_snapshot_does_not_double_count_current_pending_action() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mut staged = fake_staged_1559("current-budget");
        staged.created_ms = now_ms();
        staged.action_kind = TxActionKind::NativeTransfer;
        staged.value_wei = "1".into();
        staged.valuation = Some(bloom_proto::ValuationQuote {
            asset_id: "native:anvil".into(),
            amount_base_units: "1".into(),
            usd_micro: 6_000_000,
            source: "test".into(),
            quote_timestamp_ms: now_ms() as u64,
            fetched_at_ms: now_ms() as u64,
            max_age_ms: 30_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        });
        engine.outbox.write_pending(&staged, "p").unwrap();

        let budget = engine.budget_snapshot(&staged).unwrap();
        assert_eq!(budget.spent_day_micro_usd, 0);

        let mut policy = Policy::default();
        policy.approval.agent_autonomy = Some(bloom_proto::AgentAutonomyMode::UnderPolicy);
        policy.limits.max_tx_usd = Some("10".into());
        policy.limits.max_day_usd = Some("10".into());
        assert!(matches!(
            bloom_proto::evaluate_action_authorization(
                &policy,
                &[],
                &engine.authorization_subject(&staged),
                Some(&budget),
                None,
                bloom_proto::AuthorizationSurface::Cli,
            ),
            bloom_proto::AutonomyDecision::ApprovedAutonomous { .. }
        ));
    }

    /// `submit_via_private` looks up the registered provider by
    /// `(chain_id, provider_id)` and forwards the raw bytes. The mock
    /// records every submission so we can verify routing without a
    /// live chain.
    #[tokio::test]
    async fn submit_via_private_routes_to_registered_provider() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mock = Arc::new(bloom_mempool::MockPrivateRpcProvider::new("mev_blocker"));
        engine
            .register_private_rpc(bloom_mempool::MAINNET_CHAIN_ID, mock.clone())
            .expect("register_private_rpc");

        let raw = alloy::primitives::Bytes::from_static(b"\x01\x02\x03");
        let hash = engine
            .submit_via_private(bloom_mempool::MAINNET_CHAIN_ID, "mev_blocker", &raw)
            .await
            .expect("submit_via_private");
        assert_eq!(hash, alloy::primitives::keccak256(&raw));
        assert_eq!(mock.submissions().len(), 1);
        assert_eq!(mock.submissions()[0], raw);
    }

    /// When the requested provider id is not registered for the given
    /// chain id, the helper returns `PrivateProviderNotConfigured` and
    /// does NOT silently fall through to public broadcast.
    #[tokio::test]
    async fn submit_via_private_errors_when_not_configured() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mock = Arc::new(bloom_mempool::MockPrivateRpcProvider::new("mev_blocker"));
        engine
            .register_private_rpc(bloom_mempool::MAINNET_CHAIN_ID, mock)
            .expect("register_private_rpc");

        let raw = alloy::primitives::Bytes::from_static(b"\x01\x02\x03");
        let r = engine
            .submit_via_private(bloom_mempool::MAINNET_CHAIN_ID, "flashbots", &raw)
            .await;
        match r {
            Err(TxEngineError::PrivateProviderNotConfigured(id)) => {
                assert_eq!(id, "flashbots");
            }
            other => panic!("expected PrivateProviderNotConfigured, got {other:?}"),
        }
    }

    /// The registry is keyed by `(chain_id, provider_id)`, so two
    /// providers registered on the same chain must be reachable
    /// independently and only the one keyed by the requested id should
    /// see the submission.
    #[tokio::test]
    async fn register_private_rpc_uses_provider_id_as_key() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mev_blocker = Arc::new(bloom_mempool::MockPrivateRpcProvider::new("mev_blocker"));
        let flashbots = Arc::new(bloom_mempool::MockPrivateRpcProvider::new("flashbots"));
        engine
            .register_private_rpc(bloom_mempool::MAINNET_CHAIN_ID, mev_blocker.clone())
            .expect("register_private_rpc mev_blocker");
        engine
            .register_private_rpc(bloom_mempool::MAINNET_CHAIN_ID, flashbots.clone())
            .expect("register_private_rpc flashbots");

        let raw_a = alloy::primitives::Bytes::from_static(b"\xaa");
        let raw_b = alloy::primitives::Bytes::from_static(b"\xbb");
        engine
            .submit_via_private(bloom_mempool::MAINNET_CHAIN_ID, "mev_blocker", &raw_a)
            .await
            .expect("submit mev_blocker");
        engine
            .submit_via_private(bloom_mempool::MAINNET_CHAIN_ID, "flashbots", &raw_b)
            .await
            .expect("submit flashbots");

        assert_eq!(mev_blocker.submissions(), vec![raw_a]);
        assert_eq!(flashbots.submissions(), vec![raw_b]);
    }

    /// Registering a provider under a chain id it does not declare in
    /// `supported_chains()` is rejected at the registration call. This
    /// catches misconfiguration in the daemon wiring before any tx is
    /// ever submitted.
    #[tokio::test]
    async fn register_private_rpc_rejects_unsupported_chain() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mock = Arc::new(bloom_mempool::MockPrivateRpcProvider::new("mev_blocker"));
        // MockPrivateRpcProvider reports &[MAINNET_CHAIN_ID] (= 1).
        // Registering against an unsupported chain must fail.
        let r = engine.register_private_rpc(5, mock);
        match r {
            Err(TxEngineError::PrivateProviderChainMismatch { provider, chain_id }) => {
                assert_eq!(provider, "mev_blocker");
                assert_eq!(chain_id, 5);
            }
            other => panic!("expected PrivateProviderChainMismatch, got {other:?}"),
        }
    }

    /// Sepolia is the live low-risk exercise path for Flashbots Protect.
    /// When a provider explicitly declares Sepolia support, broadcast
    /// should route privately instead of falling through to public RPC.
    #[tokio::test]
    async fn broadcast_routes_private_on_sepolia_when_provider_supports_it() {
        static SEPOLIA_ONLY: &[u64] = &[bloom_mempool::SEPOLIA_CHAIN_ID];

        let (engine, mut spec, _dir) = fake_engine(60_000);
        spec.name = "sepolia".into();
        spec.chain_id = bloom_mempool::SEPOLIA_CHAIN_ID;
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let mut policy = bloom_proto::Policy::default();
        policy.private.enabled = true;
        policy.private.provider = "flashbots".into();

        let mock = Arc::new(
            bloom_mempool::MockPrivateRpcProvider::new("flashbots")
                .with_supported_chains(SEPOLIA_ONLY),
        );
        engine
            .register_private_rpc(bloom_mempool::SEPOLIA_CHAIN_ID, mock.clone())
            .expect("register sepolia private provider");

        let mut staged = fake_staged_1559("0001-private-sepolia");
        staged.chain = "sepolia".into();
        staged.chain_id = bloom_mempool::SEPOLIA_CHAIN_ID;
        let signature = test_signing::transaction_signature(&engine, &staged, &chain);

        let hash = engine
            .broadcast(&staged, &chain, signature, &policy)
            .await
            .expect("private sepolia broadcast");

        assert_eq!(mock.submissions().len(), 1);
        assert_eq!(hash, alloy::primitives::keccak256(&mock.submissions()[0]));
    }

    /// Private routing is allowlisted by chain. When `policy.private.enabled`
    /// is set on an unsupported local/test chain, `broadcast` must reject
    /// before touching the RPC.
    #[tokio::test]
    async fn broadcast_rejects_private_on_non_mainnet() {
        let (engine, spec, _dir) = fake_engine(60_000);
        let chain = bloom_evm::ChainClient::new(spec.clone()).unwrap();
        let mut policy = bloom_proto::Policy::default();
        policy.private.enabled = true;
        policy.private.provider = "mev_blocker".into();

        // fake_staged_1559 uses chain_id 31337 (anvil) — not mainnet.
        let staged = fake_staged_1559("0001-private-testnet");
        let signature = test_signing::transaction_signature(&engine, &staged, &chain);

        let r = engine.broadcast(&staged, &chain, signature, &policy).await;
        match r {
            Err(TxEngineError::PrivateNotSupportedOnChain(name)) => {
                assert_eq!(name, "anvil");
            }
            other => panic!("expected PrivateNotSupportedOnChain, got {other:?}"),
        }
    }

    #[test]
    fn f64_to_micro_usd_normal() {
        assert_eq!(f64_to_micro_usd(0.0), Some(0));
        assert_eq!(f64_to_micro_usd(1.0), Some(1_000_000));
        assert_eq!(f64_to_micro_usd(1.5), Some(1_500_000));
    }

    #[test]
    fn authorization_subject_requires_verified_typed_transfer_kind() {
        let (engine, _spec, _dir) = fake_engine(60_000);
        let mut native = fake_staged_1559("typed-native");
        native.value_wei = "1".into();
        native.action_kind = TxActionKind::NativeTransfer;
        native.valuation = Some(bloom_proto::ValuationQuote {
            asset_id: "native:anvil".into(),
            amount_base_units: "1".into(),
            usd_micro: 1_000_000,
            source: "test".into(),
            quote_timestamp_ms: now_ms() as u64,
            fetched_at_ms: now_ms() as u64,
            max_age_ms: 60_000,
            confidence_ppm: None,
            stablecoin_assumption: false,
        });
        let subject = engine.authorization_subject(&native);
        assert!(subject.value_moving);
        assert!(subject.calldata_verified);
        assert_eq!(subject.total_value_usd_micro, Some(1_000_000));

        let mut raw = native;
        raw.action_kind = TxActionKind::ContractCall;
        raw.data_hex = "0xdeadbeef".into();
        let subject = engine.authorization_subject(&raw);
        assert!(subject.value_moving);
        assert!(!subject.calldata_verified);
        assert_eq!(subject.total_value_usd_micro, Some(1_000_000));
    }

    #[test]
    fn f64_to_micro_usd_rejects_nan() {
        assert_eq!(f64_to_micro_usd(f64::NAN), None);
    }

    #[test]
    fn f64_to_micro_usd_rejects_infinity() {
        assert_eq!(f64_to_micro_usd(f64::INFINITY), None);
        assert_eq!(f64_to_micro_usd(f64::NEG_INFINITY), None);
    }

    #[test]
    fn f64_to_micro_usd_rejects_negative() {
        assert_eq!(f64_to_micro_usd(-1.0), None);
        assert_eq!(f64_to_micro_usd(-0.001), None);
    }

    #[test]
    fn f64_to_micro_usd_rejects_overflow() {
        assert_eq!(f64_to_micro_usd(f64::MAX), None);
    }

    #[test]
    fn insufficient_native_funds_check_is_hard_and_actionable_in_plan() {
        let account = "0x0000000000000000000000000000000000000001";
        let check = insufficient_native_funds_check(
            account,
            "Base",
            "ETH",
            18,
            U256::ZERO,
            U256::from(1_000_000_000_000_000_000u128),
            21_000,
            100_000_000_000,
        )
        .expect("zero balance cannot cover value and gas");

        assert_eq!(check.rule, "balance.native_funds");
        assert!(check.is_hard_violation());
        assert!(
            check
                .message
                .contains(&format!("account {account} has 0 ETH on Base"))
        );
        assert!(check.message.contains("requires up to 1.0021 ETH"));
        assert!(check.message.contains("1 value + 0.0021 gas"));
        assert!(check.message.contains("Fund the account and restage"));

        let mut staged = fake_staged_1559("0001-insufficient-funds");
        staged.policy_checks.push(check);
        let plan = bloom_proto::PlanRender::render(&staged, "ETH", 18);
        assert!(plan.contains("[Deny] balance.native_funds:"));
        assert!(plan.contains("Fund the account and restage"));
    }

    #[test]
    fn native_funding_check_accepts_exact_required_balance() {
        let gas_budget = U256::from(21_000u64) * U256::from(100_000_000_000u128);
        let value = U256::from(1_000_000_000_000_000_000u128);

        assert!(
            insufficient_native_funds_check(
                "0x0000000000000000000000000000000000000001",
                "Base",
                "ETH",
                18,
                value + gas_budget,
                value,
                21_000,
                100_000_000_000,
            )
            .is_none(),
            "an account with exactly value plus the staged gas cap is funded"
        );
    }

    #[test]
    fn eip1559_fee_overrides_require_a_complete_decimal_ordered_pair() {
        assert_eq!(
            Eip1559FeeOverrides::from_decimal_pair(Some("100"), Some("10"), false).unwrap(),
            Some(Eip1559FeeOverrides {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 10,
            })
        );
        assert!(
            Eip1559FeeOverrides::from_decimal_pair(None, None, false)
                .unwrap()
                .is_none()
        );

        for result in [
            Eip1559FeeOverrides::from_decimal_pair(Some("100"), None, false),
            Eip1559FeeOverrides::from_decimal_pair(None, Some("10"), false),
            Eip1559FeeOverrides::from_decimal_pair(Some("1e2"), Some("10"), false),
            Eip1559FeeOverrides::from_decimal_pair(Some("100"), Some("101"), false),
            Eip1559FeeOverrides::from_decimal_pair(Some("100"), Some("10"), true),
        ] {
            assert!(matches!(result, Err(TxEngineError::InvalidFeeOverride(_))));
        }
    }

    #[test]
    fn approval_denied_display_keeps_stable_prefix() {
        let err = TxEngineError::ApprovalDenied("owner declined".into());
        assert_eq!(err.to_string(), "approval denied: owner declined");
    }
}
