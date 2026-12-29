//! Daemon library — wires public projections, chain, transaction, and VFS into a
//! single runtime that can serve VFS calls. The actual NFS mount lives
//! in `bloom-mount` and is feature-gated; this library always exposes the
//! VFS via [`Daemon`] for in-process consumers like the CLI.

#![forbid(unsafe_code)]

pub mod deployment;
pub mod ipc;

mod ens_resolver;
mod price_oracle;

#[cfg(all(test, feature = "triad-dev-harness"))]
#[path = "tests/polymarket_authorization.rs"]
mod polymarket_authorization;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy::network::TransactionBuilder;
use alloy::primitives::{Address, Bytes, U256};
use alloy::rpc::types::eth::TransactionRequest;
use alloy::sol_types::SolCall;
use bloom_evm::{ChainClient, ChainRegistry, IERC20};

use bloom_ens::EnsClient;
use bloom_etherscan::EtherscanClient;
use bloom_machine_client::MachineJournalHeadProvider;
use bloom_machine_client::{
    CachedWalletProjectionReader, FileProjectionStore, MachineBrokerClient,
    TrustedPetalSignRequest, WalletProjectionReader,
};
use bloom_paid_http::PaidHttpChainRpcResolver;
use bloom_petals::abi::{
    ApprovalRequired, ChainRequest, ChainResponse, EvmOutboxInspection, EvmOutboxOutcome,
    EvmTransactionRequest, PetalRouteContext,
};
use bloom_petals::{
    ApprovalPending, HostError, HostVfsEntry, HttpRequest, HttpResponse, LateVfsHost, NameRegistry,
    NetPolicy, PayloadBatchSignOutcome, PayloadBatchSignRequest, PayloadSignRequest, PetalHost,
    PetalRouter, PetalRunner, PetalStore, PetalVm, SignOutcome,
};
use bloom_prices::PricesClient;
use bloom_proto::audit::AuditRecord;
use bloom_proto::petal_identity::PETAL_ID_PREFIX;
use bloom_proto::{
    AddressBook, AuditIdentity, AuditLog, ChainSpec, Config, GasStrategy, HomeDir, HomeWritePermit,
    RawIntent, RawIntentBody, intent_hash_of,
};
use bloom_revert::{
    AbiSource, BuiltinDecoder, DecoderChain, EtherscanAbiDecoder, EtherscanAbiSource,
    OpenchainDecoder, boxed,
};
use bloom_tx::DynPriceOracle;
use bloom_tx::outbox::{CentralActionIdentity, CentralOutboxProjection, Outbox, OutboxState};
use bloom_tx::tx_engine::{
    ConfirmBatchResult, ConfirmBatchTarget, Eip1559FeeOverrides, TxEngine, TxEngineError,
};
use bloom_vfs::handler::{EntryKind, Handler, HandlerError};
use bloom_vfs::handlers::outbox::StagedPetalIdentity;
use bloom_vfs::handlers::status::{MempoolBackendStatus, PrivateRpcBackendStatus};
use bloom_vfs::handlers::wallets::{AccountPetalContext, AccountPetalMount, AccountSessionEntry};
use bloom_vfs::handlers::{
    AddressBookHandler, CentralOutbox, ChainsHandler, DocsHandler, EnsHandler, OutboxHandler,
    PETAL_SIGNING_STATE_SCHEMA, PetalKeyRequestsHandler, PetalSigningRequestProjection,
    PetalSigningRequestsHandler, PricesHandler, RequestsHandler, SimulateHandler, StatusHandler,
    ToolsHandler, ViewsHandler, WalletsHandler, WatchHandler,
};
use bloom_vfs::{
    BrokerExactPayloadSigner, FileOperationIndex, OperationIndex, PathCache, Vfs, VfsPath,
};
use bloom_watch::{WatchExecutor, WatchRegistry};
use futures::StreamExt;
use sha2::Digest as _;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{Instrument as _, debug, info, warn};

const WALLET_PROJECTION_LIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// §20 production background-effect inventory. Security-relevant network
/// decisions and durable projections are journaled; purely observational
/// availability caches are intentionally non-authorizing.
pub const BACKGROUND_EFFECT_AUDIT_MATRIX: &[(&str, &str)] = &[
    (
        "Broker wallet projection boot refresh",
        "signed intent/result before Broker read and durable cache replacement",
    ),
    ("tx receipt/trace reconciliation", "signed intent/result"),
    (
        "receipt.json mined-result projection",
        "signed intent/result",
    ),
    ("basefee bump advisory input/output", "signed intent/result"),
    (
        "expired outbox durable state moves",
        "signed intent/result before moving staged entries to expired",
    ),
    (
        "mempool subscription cache",
        "ephemeral non-authorizing observation; no durable authority result",
    ),
    (
        "watch polling and durable live/history rotation",
        "signed intent/result around externally derived watch network calls and projections",
    ),
    (
        "bloom-rpc endpoint health probe loop",
        "volatile transport scoring only; cannot authorize effects or create durable projections",
    ),
    (
        "private RPC health probe",
        "in-memory availability status only; cannot select or authorize submission",
    ),
    (
        "update checker",
        "advisory release metadata only; never installs or executes updates",
    ),
];

/// Development builds only: `BLOOM_DEV_PETAL_ENDPOINTS="api.example.com=http://127.0.0.1:18080,..."`
/// sends a Petal's HTTPS request for that host to a local stand-in server, with the venue's
/// host in the `Host` header. Network policy and the audit log still see the venue's own URL.
/// Benchmarks use it to run Petals against simulated venues; release builds ignore it.
#[cfg(feature = "triad-dev-harness")]
fn dev_petal_endpoint(url: &str) -> Option<(String, String)> {
    static MAP: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
    let map = MAP.get_or_init(|| {
        parse_dev_petal_endpoints(&std::env::var("BLOOM_DEV_PETAL_ENDPOINTS").unwrap_or_default())
    });
    rewrite_dev_petal_endpoint(map, url)
}

#[cfg(not(feature = "triad-dev-harness"))]
fn dev_petal_endpoint(_url: &str) -> Option<(String, String)> {
    None
}

#[cfg(any(test, feature = "triad-dev-harness"))]
fn parse_dev_petal_endpoints(value: &str) -> Vec<(String, String)> {
    value
        .split(',')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(_, origin)| origin.starts_with("http://127.0.0.1:"))
        .map(|(host, origin)| {
            (
                host.trim().to_ascii_lowercase(),
                origin.trim_end_matches('/').to_string(),
            )
        })
        .collect()
}

#[cfg(any(test, feature = "triad-dev-harness"))]
fn rewrite_dev_petal_endpoint(map: &[(String, String)], url: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let (_, origin) = map.iter().find(|(name, _)| *name == host)?;
    let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
    Some((format!("{origin}{}{query}", parsed.path()), host))
}

#[cfg(test)]
mod dev_petal_endpoint_tests {
    use super::*;

    #[test]
    fn a_mapped_venue_goes_to_its_local_stand_in_with_its_own_host() {
        let map = parse_dev_petal_endpoints(
            "api.hyperliquid.xyz=http://127.0.0.1:18080/, evil.example=https://attacker.example",
        );
        assert_eq!(map.len(), 1, "only loopback http origins are accepted");
        assert_eq!(
            rewrite_dev_petal_endpoint(&map, "https://API.hyperliquid.xyz/info?x=1"),
            Some((
                "http://127.0.0.1:18080/info?x=1".into(),
                "api.hyperliquid.xyz".into()
            ))
        );
        assert_eq!(
            rewrite_dev_petal_endpoint(&map, "https://clob.polymarket.com/book"),
            None
        );
    }
}

const PETAL_HTTP_MAX_REDIRECTS: usize = 5;

/// Concrete adapter that bridges the Machine-owned central outbox and
/// purpose-specific operation index for the EVM tx-engine outbox.
struct EvmOutboxProjection {
    central: CentralOutbox,
    operations: Arc<dyn OperationIndex>,
}

impl EvmOutboxProjection {
    fn new(central: CentralOutbox, operations: Arc<dyn OperationIndex>) -> Self {
        Self {
            central,
            operations,
        }
    }
}

impl CentralOutboxProjection for EvmOutboxProjection {
    fn allocate_action_id(
        &self,
        surface: &str,
        venue_local_id: &str,
        wallet: &str,
        staged_at_ms: u64,
    ) -> Result<String, String> {
        self.operations
            .allocate(surface, venue_local_id, wallet, staged_at_ms)
    }

    fn stage_action(
        &self,
        action_id: &str,
        intent_json: &[u8],
        plan_md: &str,
        policy_check_json: &[u8],
        identity: CentralActionIdentity<'_>,
    ) -> Result<(), String> {
        let intent_hash = intent_hash_of(intent_json);
        self.central
            .stage_with_identity(
                action_id,
                intent_json,
                &intent_hash,
                plan_md,
                policy_check_json,
                &StagedPetalIdentity {
                    petal_id: identity.petal_id.to_string(),
                    petal_digest: identity.petal_digest.to_string(),
                    petal_version: identity.petal_version.to_string(),
                },
            )
            .map_err(|e| e.to_string())
    }

    fn transition_action(&self, action_id: &str, from: &str, to: &str) -> Result<(), String> {
        self.central
            .transition(action_id, from, to)
            .map_err(|e| e.to_string())
    }

    fn write_action_file(
        &self,
        action_id: &str,
        state: &str,
        file: &str,
        data: &[u8],
    ) -> Result<(), String> {
        self.central
            .write_action_file(action_id, state, file, data)
            .map_err(|e| e.to_string())
    }

    fn read_action_file(
        &self,
        action_id: &str,
        state: &str,
        file: &str,
    ) -> Result<Vec<u8>, String> {
        self.central
            .read_action_file(action_id, state, file)
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("home: {0}")]
    Home(#[from] bloom_proto::HomeError),
    #[error("config: {0}")]
    Config(#[from] bloom_proto::ConfigError),
    #[error("chain: {0}")]
    Chain(#[from] bloom_evm::ChainError),
    #[error("solana config: {0}")]
    SolanaConfig(String),
    #[error("outbox: {0}")]
    Outbox(String),
    #[error("audit: {0}")]
    Audit(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("watch: {0}")]
    Watch(String),
}

struct DaemonPetalHost {
    vfs: Arc<LateVfsHost>,
    http: reqwest::Client,
    audit: Arc<AuditLog>,
    http_audit_lock: tokio::sync::Mutex<()>,
    tx_outbox: Option<PetalTxOutbox>,
    tx_stage_lock: tokio::sync::Mutex<()>,
    broker: Option<MachineBrokerClient>,
    wallets: Option<Arc<WalletsHandler>>,
    provenance_catalog: Option<bloom_broker_api::ProvenanceCatalog>,
    petal_key_state_root: Option<PathBuf>,
    petal_key_lock: tokio::sync::Mutex<()>,
    petal_signing_state_root: Option<PathBuf>,
    petal_signing_lock: tokio::sync::Mutex<()>,
    petal_runner: Option<bloom_petals::PetalRunner>,
}

const PETAL_KEY_STATE_SCHEMA: &str = "bloom.machine.petal-key-request.v3";
const PETAL_KEY_STATE_SCHEMA_V2: &str = "bloom.machine.petal-key-request.v2";
const PETAL_KEY_INPUT_CLASS: &str = "petal-key-scope-v2";

/// Status written over any Petal ceremony projection that still advertised an
/// owner ceremony when this process started.
///
/// Broker holds ceremony sessions in memory only, so a URL staged by an
/// earlier run resolves to nothing once the triad restarts: completing it
/// fails with an unexplained `403` or `CEREMONY_REPLAY`. A durable projection
/// that keeps claiming `awaiting_user` / `awaiting_owner_approval` is
/// indistinguishable from a live one, so a consumer scanning for work picks it
/// up and burns real authenticator counters on it. Machine cannot vouch for a
/// ceremony it staged before its own start, so it stops advertising it and
/// names the reason. Both projections restage on the next Petal call.
const PETAL_CEREMONY_INVALIDATED_STATUS: &str = "ceremony_unavailable_after_restart";

/// Machine-owned public reconciliation record. The ceremony URL is retained
/// here for an owner-readable status projection, but is never returned across
/// the Petal host boundary.
/// A recorded session stop: the journaled Broker operation and the approval
/// statuses it observed. `complete` is set only when every approval the
/// Broker reported is terminal; a partial record keeps the session's
/// signing authority unchanged until a retry completes.
#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct SessionStopRecord {
    at_ms: u64,
    operation_id: bloom_broker_api::OperationId,
    approvals: Vec<bloom_broker_api::ApprovalPublicStatus>,
    #[serde(default = "session_stop_complete_default")]
    complete: bool,
}

fn session_stop_complete_default() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PetalKeyRequestState {
    schema: String,
    key_slot: String,
    scope: bloom_broker_api::PetalKeyScope,
    scope_digest: bloom_broker_api::Digest32,
    /// Digest of the installer-signed provenance record that Broker will
    /// independently require for a Petal-scoped Sealed Approval. This is
    /// public authorization metadata, not a capability or secret.
    provenance_digest: Option<bloom_broker_api::Digest32>,
    status: String,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: bloom_broker_api::DecimalU64,
    public_key: Option<bloom_broker_api::KeyPublic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reusable_approval_id: Option<bloom_broker_api::Digest32>,
    /// The installed Petal mount this request ran under, resolved from the
    /// package hash at request time. Old records have none; the session
    /// tree renders them under `unknown-<hash prefix>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    petal_mount: Option<String>,
    #[serde(default)]
    requested_at_ms: u64,
    /// Last local observation; never used to derive authority expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    succeeded_at_ms: Option<u64>,
    /// Expiry of the exact terms accepted by Broker. Older records have
    /// unknown expiry and remain guarded until explicitly stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stopped: Option<SessionStopRecord>,
}

impl PetalKeyRequestState {
    fn guest_outcome(&self) -> Result<bloom_petals::PetalKeyOutcome, HostError> {
        let operation_id = self.scope.custody_operation_id.as_str().to_string();
        let scope_digest = self.scope_digest.as_str().to_string();
        match (&self.status[..], &self.public_key) {
            ("succeeded", Some(key)) => Ok(bloom_petals::PetalKeyOutcome::Ready {
                operation_id,
                scope_digest,
                key_ref_jcs: serde_jcs::to_vec(&key.key_ref).map_err(|error| {
                    HostError::Backend(format!("canonicalize public Petal KeyRef: {error}"))
                })?,
                addresses: key.addresses.clone(),
            }),
            _ => Ok(bloom_petals::PetalKeyOutcome::Pending {
                operation_id,
                scope_digest,
            }),
        }
    }
}

fn terminal_petal_key_ceremony_status(
    state: bloom_broker_api::CeremonyState,
) -> Option<(&'static str, &'static str)> {
    let status =
        bloom_vfs::handlers::petal_key_requests::terminal_petal_key_ceremony_status(state)?;
    let message = match status {
        "cancelled" => "Petal key custody ceremony was cancelled",
        "expired" => "Petal key custody ceremony expired before completion",
        _ => "Petal key custody ceremony failed",
    };
    Some((status, message))
}

#[derive(Clone)]
struct PetalTxOutbox {
    tx_engine: TxEngine,
    chains: ChainRegistry,
    wallet_projections: Arc<dyn WalletProjectionReader>,
    address_book: Arc<AddressBook>,
    write_permit: Option<Arc<HomeWritePermit>>,
}

fn petal_review_payload<'a>(
    operation_class: &str,
    claimed_class: &str,
    action: Option<&'a [u8]>,
    crypto_suite: bloom_broker_api::CryptoSuite,
    preimage: &[u8],
) -> Result<Option<&'a [u8]>, HostError> {
    if operation_class != claimed_class {
        return Err(HostError::Invalid(
            "Petal operation class does not match its claim".into(),
        ));
    }
    if operation_class == bloom_broker_api::SAFE_CONFIRM_OPERATION_CLASS {
        action.map(Some).ok_or_else(|| {
            HostError::Invalid("Safe confirmation requires a review envelope".into())
        })
    } else {
        let message = action.filter(|bytes| {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .ok()
                .is_some_and(|value| value["schema"] == "bloom.message.review.v1")
        });
        let signed_message = bloom_machine_client::is_signed_message(crypto_suite, preimage);
        if (bloom_broker_api::MESSAGE_REVIEW_OPERATION_CLASSES.contains(&operation_class)
            || signed_message)
            && message.is_none()
        {
            return Err(HostError::Invalid(
                "This signing operation requires a message review envelope".into(),
            ));
        }
        Ok(message)
    }
}

impl DaemonPetalHost {
    /// Resolve the path-selected owner against fresh Broker membership before
    /// preparing any approval, custody ceremony, or signature. The path
    /// `(wallet, number, suite)` is the authority; an injected per-route
    /// fingerprint must equal the key it resolves to. `named` is a
    /// Petal-supplied key reference: it may name the resolved owner or a
    /// key this wallet delegated from that owner in a recorded Petal key
    /// state — never a key of another account or wallet. `Ok(None)` means
    /// the wallet's root key signs.
    async fn account_owner(
        &self,
        context: &PetalRouteContext,
        wallet: &str,
        suite: bloom_broker_api::CryptoSuite,
        named: Option<&bloom_broker_api::KeyRef>,
    ) -> Result<Option<bloom_broker_api::KeyRef>, HostError> {
        let account = context.trusted_account().ok_or_else(|| {
            HostError::Denied("Petal authority requires an explicit wallet/index route".into())
        })?;
        if account.wallet != wallet {
            return Err(HostError::Denied(
                "wallet differs from mounted account".into(),
            ));
        }
        let broker = self
            .broker
            .as_ref()
            .ok_or_else(|| HostError::Backend("Broker unavailable".into()))?;
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let descriptor = broker
            .wallet(wallet_id.clone())
            .await
            .map_err(|error| HostError::Denied(error.to_string()))?;
        let number = account.number;
        let fingerprint = account.owner_key_fingerprint.as_deref();
        if let Some(root) = descriptor.root_key_ref {
            if number != 0
                || root.key_spec != suite.key_spec()
                || fingerprint
                    .is_some_and(|fingerprint| root.public_key_fingerprint.as_str() != fingerprint)
            {
                return Err(HostError::Denied(
                    "root key does not match mounted account and signing family".into(),
                ));
            }
            if let Some(named) = named
                && named != &root
                && !self.key_delegated_from(wallet, &root, named)
            {
                return Err(HostError::Denied(
                    "Petal-supplied key is not the mounted account's owner or one of its                      delegated session keys"
                        .into(),
                ));
            }
            return Ok(None);
        }
        let path = match suite {
            bloom_broker_api::CryptoSuite::Ed25519Message => format!("m/44'/501'/{number}'/0'"),
            _ => format!("m/44'/60'/0'/0/{number}"),
        };
        let accounts = broker
            .wallet_accounts(wallet_id)
            .await
            .map_err(|error| HostError::Denied(error.to_string()))?;
        let matches = accounts
            .accounts
            .iter()
            .filter(|key| {
                key.path == path
                    && key.lifecycle == bloom_broker_api::AccountLifecycleState::Active
                    && key.supported_crypto_suites.contains(&suite)
                    && descriptor.key_refs.contains(&key.key_ref)
                    && fingerprint.is_none_or(|fingerprint| {
                        key.public_key_fingerprint.as_str() == fingerprint
                    })
            })
            .collect::<Vec<_>>();
        let [key] = matches.as_slice() else {
            return Err(HostError::Denied(
                "mounted account has no unique active owner for signing family".into(),
            ));
        };
        if let Some(named) = named
            && named != &key.key_ref
            && !self.key_delegated_from(wallet, &key.key_ref, named)
        {
            return Err(HostError::Denied(
                "Petal-supplied key is not the mounted account's owner or one of its                  delegated session keys"
                    .into(),
            ));
        }
        Ok(Some(key.key_ref.clone()))
    }

    /// Numbered Petal calls can only inspect or confirm their selected sender's
    /// outbox. Core outbox records persist the sender address (not a KeyRef), so
    /// resolve the exact active owner first and compare its authenticated address.
    async fn authorize_petal_outbox_owner(
        &self,
        context: &PetalRouteContext,
        wallet: &str,
        staged: &bloom_proto::StagedTx,
    ) -> Result<(), HostError> {
        let owner = self
            .account_owner(
                context,
                wallet,
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                None,
            )
            .await?;
        let service = self
            .tx_outbox
            .as_ref()
            .ok_or_else(|| HostError::Denied("EVM outbox is unavailable".into()))?;
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let projection = service
            .wallet_projections
            .get_wallet(&wallet_id)
            .await
            .map_err(|error| HostError::Denied(error.to_string()))?;
        let address = if let Some(owner) = owner {
            let inventory = projection
                .account_inventory()
                .map_err(|error| HostError::Denied(error.to_string()))?;
            let account = inventory
                .accounts
                .iter()
                .find(|account| account.key_ref == owner)
                .ok_or_else(|| HostError::Denied("selected owner absent from projection".into()))?;
            let addresses: Vec<_> = account
                .chain_projections
                .iter()
                .filter(|p| p.chain_family.as_str() == "evm")
                .map(|p| p.address.parse::<Address>())
                .collect::<Result<_, _>>()
                .map_err(|error| HostError::Denied(format!("owner address: {error}")))?;
            match addresses.first() {
                Some(first) if addresses.iter().all(|address| address == first) => *first,
                _ => {
                    return Err(HostError::Denied(
                        "selected owner has no unique EVM address".into(),
                    ));
                }
            }
        } else {
            projection
                .primary_address()
                .map_err(|error| HostError::Denied(error.to_string()))?
                .parse::<Address>()
                .map_err(|error| HostError::Denied(error.to_string()))?
        };
        if staged.wallet != wallet || staged.from.parse::<Address>().ok() != Some(address) {
            return Err(HostError::Denied(
                "outbox entry belongs to another account".into(),
            ));
        }
        Ok(())
    }

    /// Whether `named` is a key this wallet's Petal key states record as
    /// delegated from `owner`. Session keys are the legitimate explicit
    /// selection; their revocation and scope are enforced by Broker.
    fn key_delegated_from(
        &self,
        wallet: &str,
        owner: &bloom_broker_api::KeyRef,
        named: &bloom_broker_api::KeyRef,
    ) -> bool {
        Self::petal_key_states_from_root(self.petal_key_state_root.as_deref(), Some(wallet))
            .iter()
            .any(|(_, state)| {
                state
                    .public_key
                    .as_ref()
                    .is_some_and(|public| &public.key_ref == named)
                    && &state.scope.parent_key_ref == owner
            })
    }

    fn authorize_guest_vfs_path(path: &str) -> Result<(), HostError> {
        let parsed = VfsPath::parse(path)
            .map_err(|error| HostError::Invalid(format!("Petal VFS path: {error}")))?;
        if matches!(
            parsed.first(),
            Some("petal-key-requests" | "petal-signing-requests")
        ) {
            return Err(HostError::Denied(
                "Petal ceremony request projections are owner-only".into(),
            ));
        }
        let segments = parsed.segments();
        let owner_wallet_ceremony_projection = segments.first().map(String::as_str)
            == Some("wallets")
            && ((segments.len() == 2 && segments[1] == "new")
                || (segments.len() >= 2 && segments[1] == "registrations")
                || (segments.len() == 2 && segments[1] == "recover")
                || (segments.len() >= 2 && segments[1] == "recoveries")
                || (segments.len() == 4
                    && segments[2] == "sealed-approvals"
                    && segments[3] == "new.json")
                || (segments.len() == 5
                    && segments[2] == "sealed-approvals"
                    && segments[4] == "renew")
                || (segments.len() == 5
                    && segments[2] == "policy-updates"
                    && segments[3] == "latest"
                    && matches!(
                        segments[4].as_str(),
                        "approval_challenge.json" | "status.json"
                    ))
                || (segments.len() == 6
                    && segments[2] == "policy-updates"
                    && segments[3] == "pending"
                    && matches!(
                        segments[5].as_str(),
                        "approval_challenge.json" | "status.json"
                    )));
        if owner_wallet_ceremony_projection {
            return Err(HostError::Denied(
                "wallet ceremony launch projections are owner-only".into(),
            ));
        }
        Ok(())
    }

    fn new(vfs: Arc<LateVfsHost>, audit: Arc<AuditLog>) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()
            .expect("daemon petal http client must build");
        Self {
            vfs,
            http,
            audit,
            http_audit_lock: tokio::sync::Mutex::new(()),
            tx_outbox: None,
            tx_stage_lock: tokio::sync::Mutex::new(()),
            broker: None,
            wallets: None,
            provenance_catalog: None,
            petal_key_state_root: None,
            petal_key_lock: tokio::sync::Mutex::new(()),
            petal_signing_state_root: None,
            petal_signing_lock: tokio::sync::Mutex::new(()),
            petal_runner: None,
        }
    }

    fn with_tx_outbox(mut self, tx_outbox: PetalTxOutbox) -> Self {
        self.tx_outbox = Some(tx_outbox);
        self
    }

    fn with_broker(mut self, broker: Option<MachineBrokerClient>) -> Self {
        self.broker = broker;
        self
    }

    fn with_wallets(mut self, wallets: Arc<WalletsHandler>) -> Self {
        self.wallets = Some(wallets);
        self
    }

    async fn ensure_petal_eligibility(
        &self,
        wallet: &str,
        package_hash: &bloom_broker_api::Digest32,
    ) -> Result<Option<bloom_machine_client::PendingPolicyUpdate>, HostError> {
        let Some(wallets) = self.wallets.as_ref() else {
            return Ok(None);
        };
        petal_eligibility_outcome(
            wallet,
            wallets.ensure_petal_eligibility(wallet, package_hash).await,
        )
    }

    fn with_provenance_catalog(
        mut self,
        provenance_catalog: Option<bloom_broker_api::ProvenanceCatalog>,
    ) -> Self {
        self.provenance_catalog = provenance_catalog;
        self
    }

    fn with_petal_key_state_root(mut self, root: PathBuf) -> Self {
        self.petal_key_state_root = Some(root);
        self
    }

    fn with_petal_signing_state_root(mut self, root: PathBuf) -> Self {
        self.petal_signing_state_root = Some(root);
        self
    }

    fn with_petal_runner(mut self, runner: bloom_petals::PetalRunner) -> Self {
        self.petal_runner = Some(runner);
        self
    }

    /// Where a Petal key request's state lives. The identity includes the
    /// wallet: two wallets may run the same Petal with the same key slot and
    /// must never share request state. A file written under the earlier
    /// wallet-free identity is moved here the first time it is looked up, so
    /// an in-flight ceremony survives the upgrade.
    fn petal_key_state_path(
        &self,
        wallet_id: &str,
        lineage_id: &str,
        key_slot: &str,
    ) -> Result<PathBuf, HostError> {
        let root = self.petal_key_state_root.as_ref().ok_or_else(|| {
            HostError::Backend("Petal key request state is not configured".into())
        })?;
        let identity = blake3::hash(
            format!(
                "bloom-petal-key-request-state/v3\0{}\0{}\0{}",
                wallet_id, lineage_id, key_slot
            )
            .as_bytes(),
        );
        let path = root.join(format!("{}.json", identity.to_hex()));
        if !path.exists() {
            let legacy_identity = blake3::hash(
                format!(
                    "bloom-petal-key-request-state/v2\0{}\0{}",
                    lineage_id, key_slot
                )
                .as_bytes(),
            );
            let legacy = root.join(format!("{}.json", legacy_identity.to_hex()));
            if legacy.exists()
                && matches!(
                    Self::read_petal_key_state(&legacy),
                    Ok(Some(state)) if state.scope.wallet_id.as_str() == wallet_id
                )
            {
                // The wallet-free v2 identity could name a record belonging
                // to another wallet that ran the same Petal and slot; only a
                // record this wallet owns moves, and everything else stays
                // where it is for its own wallet to find.
                std::fs::rename(&legacy, &path).map_err(|error| {
                    HostError::Backend(format!("migrate Petal key request state: {error}"))
                })?;
            }
        }
        Ok(path)
    }

    /// Every Petal key state recorded for one wallet. The state root holds
    /// hash-named files; unreadable entries are skipped with a warning
    /// rather than hiding the rest of the inventory.
    fn petal_key_states_from_root(
        root: Option<&Path>,
        wallet_id: Option<&str>,
    ) -> Vec<(PathBuf, PetalKeyRequestState)> {
        let Some(root) = root else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        let mut states = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|extension| extension != "json")
            {
                continue;
            }
            match Self::read_petal_key_state(&path) {
                Ok(Some(state))
                    if wallet_id.is_none_or(|wallet| state.scope.wallet_id.as_str() == wallet) =>
                {
                    states.push((path, state));
                }
                Ok(_) => {}
                Err(error) => {
                    warn!(
                        path = %path.display(),
                        error = %error,
                        "petal_key_state.unreadable"
                    );
                }
            }
        }
        states
    }

    /// The installed mount name for a package hash, if that exact package is
    /// installed under a name.
    fn petal_mount_for_hash(&self, package_hash: &str) -> Option<String> {
        let runner = self.petal_runner.as_ref()?;
        match runner.local_petal_mounts() {
            Ok(mounts) => mounts
                .into_iter()
                .find(|(_, hash)| hash == package_hash)
                .map(|(mount, _)| mount),
            Err(error) => {
                warn!(%package_hash, %error, "petal_key_state.mount_resolution_failed");
                None
            }
        }
    }

    fn read_petal_key_state(path: &Path) -> Result<Option<PetalKeyRequestState>, HostError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| HostError::Denied(format!("Petal key state is invalid: {error}"))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(HostError::Backend(format!(
                "read Petal key state {}: {error}",
                path.display()
            ))),
        }
    }

    fn write_petal_key_state(path: &Path, state: &PetalKeyRequestState) -> Result<(), HostError> {
        let parent = path.parent().ok_or_else(|| {
            HostError::Backend("Petal key state path has no parent directory".into())
        })?;
        std::fs::create_dir_all(parent).map_err(|error| {
            HostError::Backend(format!(
                "create Petal key state directory {}: {error}",
                parent.display()
            ))
        })?;
        let temporary = path.with_extension("json.tmp");
        let bytes = serde_jcs::to_vec(state)
            .map_err(|error| HostError::Backend(format!("encode Petal key state: {error}")))?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|error| {
            HostError::Backend(format!(
                "open Petal key state {}: {error}",
                temporary.display()
            ))
        })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| {
                HostError::Backend(format!(
                    "write Petal key state {}: {error}",
                    temporary.display()
                ))
            })?;
        std::fs::rename(&temporary, path).map_err(|error| {
            HostError::Backend(format!(
                "commit Petal key state {}: {error}",
                path.display()
            ))
        })?;
        Ok(())
    }

    async fn prepare_petal_key_reusable_approval(
        &self,
        broker: &MachineBrokerClient,
        wallet: &bloom_broker_api::WalletPublic,
        scope: &bloom_broker_api::PetalKeyScope,
        key_ref: &bloom_broker_api::KeyRef,
        provenance_digest: bloom_broker_api::Digest32,
    ) -> Result<(bloom_broker_api::SealedApprovalPrepareResponse, u64), HostError> {
        let catalog = self.provenance_catalog.as_ref().ok_or_else(|| {
            HostError::Backend("installer provenance catalog is not configured".into())
        })?;
        let mut routes = scope.allowed_routes.clone();
        routes.sort();
        routes.dedup();
        let mut route_grants = Vec::with_capacity(routes.len());
        for route in routes {
            let subject = bloom_broker_api::ProvenanceSubject::Petal {
                package_hash: scope.package_hash.clone(),
                route: route.clone(),
            };
            let record = catalog.record(&subject).ok_or_else(|| {
                HostError::Denied(format!(
                    "Petal reusable approval route {route:?} is absent from installer provenance"
                ))
            })?;
            let mut allowed_operation_classes = record
                .operation_classes
                .iter()
                .filter(|entry| {
                    scope
                        .allowed_operation_classes
                        .contains(&entry.operation_class)
                })
                .map(|entry| entry.operation_class.clone())
                .collect::<Vec<_>>();
            allowed_operation_classes.sort_by(|left, right| left.as_str().cmp(right.as_str()));
            if allowed_operation_classes.is_empty() {
                return Err(HostError::Denied(format!(
                    "Petal reusable approval route {route:?} has no scoped provenance class"
                )));
            }
            route_grants.push(bloom_broker_api::PetalRouteGrant {
                route,
                allowed_operation_classes,
                provenance_digest: record.digest().map_err(|error| {
                    HostError::Denied(format!("digest route provenance: {error}"))
                })?,
            });
        }
        let subject_classes = route_grants
            .iter()
            .find(|grant| grant.route == scope.route)
            .map(|grant| grant.allowed_operation_classes.clone())
            .ok_or_else(|| HostError::Denied("derived-key origin route is not granted".into()))?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .map_err(|error| HostError::Backend(format!("read system time: {error}")))?;
        let lifetime_ms = scope.maximum_lifetime_ms.get();
        let approval_lifetime_ms = if lifetime_ms > 120_000 {
            lifetime_ms - 60_000
        } else {
            lifetime_ms / 2
        };
        if approval_lifetime_ms == 0 {
            return Err(HostError::Denied(
                "derived-key lifetime is too short for reusable approval".into(),
            ));
        }
        let scope_digest = scope
            .digest()
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let operation_digest = blake3::hash(
            [
                b"bloom-petal-reusable-approval-operation/v1\0".as_slice(),
                scope_digest.as_str().as_bytes(),
                key_ref.public_key_fingerprint.as_str().as_bytes(),
            ]
            .concat()
            .as_slice(),
        );
        let operation_id = bloom_broker_api::OperationId::from_bytes(*operation_digest.as_bytes());
        let request_nonce_hex = hex::encode(sha2::Sha256::digest(
            [
                b"bloom-petal-reusable-approval-nonce/v1\0".as_slice(),
                operation_id.as_str().as_bytes(),
            ]
            .concat(),
        ));
        let request_nonce = bloom_broker_api::RequestNonce::new(&request_nonce_hex[..32])
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let terms = bloom_broker_api::SealedApprovalTerms {
            subject: bloom_broker_api::ApprovalSubject::Petal {
                package_hash: scope.package_hash.clone(),
                route: scope.route.clone(),
                agent_id: Some(scope.key_slot.as_str().into()),
            },
            wallet_id: scope.wallet_id.clone(),
            key_ref: key_ref.clone(),
            allowed_crypto_suites: scope.allowed_crypto_suites.clone(),
            selector: bloom_broker_api::ApprovalSelector::Petal {
                package_hash: scope.package_hash.clone(),
                route: scope.route.clone(),
                allowed_operation_classes: subject_classes,
                route_grants,
                required_claim_assurance: bloom_broker_api::ClaimAssuranceLevel::MachineAsserted,
            },
            limits: bloom_broker_api::ApprovalLimits {
                max_operations: bloom_broker_api::DecimalU64::new(256),
                max_signatures: bloom_broker_api::DecimalU64::new(256),
                operation_rate_limits: Vec::new(),
                signature_rate_limits: Vec::new(),
                value_limits: Vec::new(),
            },
            activation_mode: if key_ref.backend.as_str() == "local" {
                bloom_broker_api::ActivationMode::BootBound
            } else {
                bloom_broker_api::ActivationMode::BackendManaged
            },
            wallet_revocation_epoch: wallet.wallet_revocation_epoch.clone(),
            policy_version: wallet.policy_version.clone(),
            policy_digest: wallet.policy_digest.clone(),
            provenance_digest,
            request_nonce,
            issued_at_ms: bloom_broker_api::DecimalU64::new(now_ms),
            not_before_ms: bloom_broker_api::DecimalU64::new(now_ms),
            expires_at_ms: bloom_broker_api::DecimalU64::new(
                now_ms.saturating_add(approval_lifetime_ms),
            ),
            renewal_of: None,
        };
        let plan = serde_json::json!({
            "schema": "bloom.machine.petal-key-reusable-approval-facts.v1",
            "wallet_id": &scope.wallet_id,
            "package_hash": &scope.package_hash,
            "key_slot": &scope.key_slot,
            "key_ref": key_ref,
            "selector": &terms.selector,
            "limits": &terms.limits,
            "expires_at_ms": &terms.expires_at_ms,
        });
        let plan_digest = bloom_broker_api::Digest32::from_bytes(
            sha2::Sha256::digest(serde_jcs::to_vec(&plan).map_err(|error| {
                HostError::Invalid(format!("canonicalize approval plan: {error}"))
            })?)
            .into(),
        );
        let authority_expires_at_ms = terms.expires_at_ms.get();
        let expected_approval_id = terms
            .approval_id()
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let prepared = broker
            .prepare_approval(bloom_broker_api::ApprovalPrepareRequest {
                evm_reported_token: None,
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                evm_review_payloads: Vec::new(),
                safe_review_payloads: Vec::new(),
                message_review_payloads: Vec::new(),
                operation_id,
                terms,
                canonical_plan_facts_digest: plan_digest,
                // A Petal approval carries neither claim: the Petal path
                // proves itself through provenance, and the system claim
                // belongs to the native Solana transfer path.
                petal_use_claim: None,
                system_use_claim: None,
            })
            .await
            .map_err(|error| {
                HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
            })?;
        if prepared.approval_id != expected_approval_id {
            return Err(HostError::Denied(
                "Broker returned an approval outside the requested terms".into(),
            ));
        }
        Ok((prepared, authority_expires_at_ms))
    }

    fn reusable_approval_for_key(
        &self,
        key_ref: &bloom_broker_api::KeyRef,
    ) -> Result<Option<bloom_broker_api::Digest32>, HostError> {
        let Some(root) = &self.petal_key_state_root else {
            return Ok(None);
        };
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(HostError::Backend(format!(
                    "list Petal key approval state: {error}"
                )));
            }
        };
        let mut matched = None;
        for entry in entries.take(1024) {
            let path = entry
                .map_err(|error| {
                    HostError::Backend(format!("read Petal key state entry: {error}"))
                })?
                .path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let Some(state) = Self::read_petal_key_state(&path)? else {
                continue;
            };
            if state.status == "succeeded"
                && state
                    .public_key
                    .as_ref()
                    .is_some_and(|public| &public.key_ref == key_ref)
            {
                let approval_id = state.reusable_approval_id.ok_or_else(|| {
                    HostError::Denied("Petal key has no reusable approval binding".into())
                })?;
                if matched.replace(approval_id).is_some() {
                    return Err(HostError::Denied(
                        "multiple reusable approvals match the selected Petal key".into(),
                    ));
                }
            }
        }
        Ok(matched)
    }

    fn petal_signing_paths(
        &self,
        context: &PetalRouteContext,
        wallet: &str,
        operation_class: &str,
        claimed_hash: &[u8; 32],
        canonical_claim: &[u8],
        account_key: Option<&bloom_broker_api::KeyRef>,
    ) -> Result<(String, PathBuf, PathBuf), HostError> {
        let root = self.petal_signing_state_root.as_ref().ok_or_else(|| {
            HostError::Backend("Petal exact signing state is not configured".into())
        })?;
        let mut identity = blake3::Hasher::new();
        identity.update(b"bloom-petal-exact-signing/v2\0");
        let key_identity = serde_jcs::to_vec(&account_key)
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        for part in [
            context.package_hash.as_bytes(),
            context.route_id.as_bytes(),
            wallet.as_bytes(),
            operation_class.as_bytes(),
            claimed_hash,
            canonical_claim,
            &key_identity,
        ] {
            identity.update(&(part.len() as u64).to_be_bytes());
            identity.update(part);
        }
        let request_id = identity.finalize().to_hex().to_string();
        Ok((
            request_id.clone(),
            root.join(".state").join(format!("{request_id}.json")),
            root.join(format!("{request_id}.json")),
        ))
    }

    fn petal_reusable_signing_paths(
        &self,
        context: &PetalRouteContext,
        wallet: &str,
        operation_class: &str,
        signature_count: usize,
        account_key: Option<&bloom_broker_api::KeyRef>,
        review_binding: Option<&bloom_broker_api::Digest32>,
    ) -> Result<(String, PathBuf, PathBuf), HostError> {
        let root = self
            .petal_signing_state_root
            .as_ref()
            .ok_or_else(|| HostError::Backend("Petal signing state is not configured".into()))?;
        let mut identity = blake3::Hasher::new();
        identity.update(b"bloom-petal-reusable-batch-signing/v2\0");
        let key_identity = serde_jcs::to_vec(&account_key)
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let signature_count = (signature_count as u64).to_be_bytes();
        for part in [
            context.package_hash.as_bytes(),
            context.route_id.as_bytes(),
            wallet.as_bytes(),
            operation_class.as_bytes(),
            signature_count.as_slice(),
            &key_identity,
        ] {
            identity.update(&(part.len() as u64).to_be_bytes());
            identity.update(part);
        }
        if let Some(binding) = review_binding {
            identity.update(b"solana-message-review/v1\0");
            identity.update(binding.as_str().as_bytes());
        }
        let request_id = identity.finalize().to_hex().to_string();
        Ok((
            request_id.clone(),
            root.join(".state").join(format!("{request_id}.json")),
            root.join(format!("{request_id}.json")),
        ))
    }

    fn write_petal_signing_projection(
        path: &Path,
        state: &PetalSigningRequestProjection,
    ) -> Result<(), HostError> {
        let parent = path.parent().ok_or_else(|| {
            HostError::Backend("Petal signing projection has no parent directory".into())
        })?;
        std::fs::create_dir_all(parent).map_err(|error| {
            HostError::Backend(format!(
                "create Petal signing projection directory {}: {error}",
                parent.display()
            ))
        })?;
        let bytes = serde_json::to_vec_pretty(state).map_err(|error| {
            HostError::Backend(format!("encode Petal signing projection: {error}"))
        })?;
        let temporary = path.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|error| {
            HostError::Backend(format!(
                "open Petal signing projection {}: {error}",
                temporary.display()
            ))
        })?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| {
                HostError::Backend(format!(
                    "write Petal signing projection {}: {error}",
                    temporary.display()
                ))
            })?;
        std::fs::rename(&temporary, path).map_err(|error| {
            HostError::Backend(format!(
                "commit Petal signing projection {}: {error}",
                path.display()
            ))
        })
    }

    fn petal_execution_origin(
        context: &PetalRouteContext,
    ) -> Result<bloom_proto::plan::ExecutionOrigin, HostError> {
        if context.petal_root.trim().is_empty()
            || context.route_id.trim().is_empty()
            || !bloom_petals::store::is_valid_hex_hash(&context.package_hash)
            || !matches!(context.op.as_str(), "lookup" | "list" | "read" | "write")
        {
            return Err(HostError::Invalid(
                "trusted Petal route context is incomplete or has an invalid package hash".into(),
            ));
        }
        Ok(bloom_proto::plan::ExecutionOrigin {
            petal_id: format!("{PETAL_ID_PREFIX}{}", context.petal_root),
            petal_digest: context.package_hash.clone(),
            petal_version: "v1-package".into(),
            route_id: Some(context.route_id.clone()),
        })
    }

    fn audit_http_intent(&self, method: &str, url: &str, body: &[u8]) -> Result<String, HostError> {
        let payload_hash = bloom_tools::sha256_hex(body);
        let operation_id = bloom_tools::sha256_hex(
            format!(
                "bloom-machine-petal-http/v1\0{method}\0{}\0{payload_hash}\0{}",
                audit_http_target(url),
                body.len()
            )
            .as_bytes(),
        );
        let correlation_id = format!("{operation_id}:{}", self.audit.sequence() + 1);
        self.audit
            .append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.intent".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({
                    "operation": "petal.http_fetch",
                    "operation_id": operation_id,
                    "correlation_id": correlation_id,
                    "method": method,
                    "target": audit_http_target(url),
                    "payload_sha256": payload_hash,
                    "payload_size": body.len(),
                }),
                prev: String::new(),
                digest: String::new(),
            })
            .map_err(|error| HostError::Backend(format!("Machine audit unavailable: {error}")))?;
        Ok(correlation_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_http_fetch(
        &self,
        correlation_id: &str,
        method: &str,
        url: &str,
        outcome: &str,
        status: Option<u16>,
        body_len: Option<usize>,
        error: Option<&str>,
    ) -> Result<(), HostError> {
        let mut data = serde_json::json!({
            "method": method,
            "target": audit_http_target(url),
            "outcome": outcome,
        });
        if let Some(status) = status {
            data["status"] = serde_json::json!(status);
        }
        if let Some(body_len) = body_len {
            data["body_len"] = serde_json::json!(body_len);
        }
        if let Some(error) = error {
            data["error"] = serde_json::json!(error);
        }
        self.audit
            .append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.result".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({
                    "operation": "petal.http_fetch",
                    "correlation_id": correlation_id,
                    "outcome": outcome,
                    "result": data,
                }),
                prev: String::new(),
                digest: String::new(),
            })
            .map(|_| ())
            .map_err(|error| HostError::Backend(format!("Machine audit unavailable: {error}")))
    }

    #[allow(clippy::too_many_arguments)]
    fn audited_http_error(
        &self,
        correlation_id: &str,
        method: &str,
        url: &str,
        outcome: &str,
        status: Option<u16>,
        body_len: Option<usize>,
        error: HostError,
    ) -> HostError {
        self.audit_http_fetch(
            correlation_id,
            method,
            url,
            outcome,
            status,
            body_len,
            Some(&error.to_string()),
        )
        .err()
        .unwrap_or(error)
    }
}

#[async_trait::async_trait]
impl PetalHost for DaemonPetalHost {
    async fn vfs_lookup(&self, path: &str) -> Result<HostVfsEntry, HostError> {
        Self::authorize_guest_vfs_path(path)?;
        self.vfs.vfs_lookup(path).await
    }

    async fn vfs_read(&self, path: &str) -> Result<Vec<u8>, HostError> {
        Self::authorize_guest_vfs_path(path)?;
        self.vfs.vfs_read(path).await
    }

    async fn vfs_list(&self, path: &str) -> Result<Vec<HostVfsEntry>, HostError> {
        Self::authorize_guest_vfs_path(path)?;
        self.vfs.vfs_list(path).await
    }

    async fn vfs_write(&self, path: &str, bytes: &[u8]) -> Result<(), HostError> {
        Self::authorize_guest_vfs_path(path)?;
        self.vfs.vfs_write(path, bytes).await
    }

    async fn petal_key_request(
        &self,
        req: bloom_petals::PetalKeyRequest,
    ) -> Result<bloom_petals::PetalKeyOutcome, HostError> {
        let _guard = self.petal_key_lock.lock().await;
        let broker = self.broker.as_ref().ok_or_else(|| {
            HostError::Backend("SERVICE_UNAVAILABLE: Broker client is not configured".into())
        })?;
        let context = req.context.as_ref().ok_or_else(|| {
            HostError::Denied("Petal key request requires trusted route provenance".into())
        })?;
        Self::petal_execution_origin(context)?;
        let wallet_id = bloom_broker_api::Token::new(req.wallet_id.clone())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let key_slot = bloom_broker_api::Token::new(req.key_slot.clone())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let allowed_operation_classes = req
            .allowed_operation_classes
            .iter()
            .map(|class| bloom_broker_api::Token::new(class.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        if req.maximum_lifetime_ms == 0 {
            return Err(HostError::Invalid(
                "Petal key maximum_lifetime_ms must be greater than zero".into(),
            ));
        }
        let suites = req
            .allowed_crypto_suites
            .iter()
            .map(|suite| {
                serde_json::from_value::<bloom_broker_api::CryptoSuite>(serde_json::Value::String(
                    suite.clone(),
                ))
                .map_err(|_| HostError::Invalid(format!("unsupported crypto suite {suite:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if suites.is_empty() {
            return Err(HostError::Invalid(
                "Petal key request requires at least one crypto suite".into(),
            ));
        }

        if suites
            .iter()
            .any(|suite| suite.key_spec() != suites[0].key_spec())
        {
            return Err(HostError::Invalid(
                "Petal key request suites must name a single key family".into(),
            ));
        }
        let selected_parent = self
            .account_owner(context, &req.wallet_id, suites[0], None)
            .await?;

        let wallet = broker.wallet(wallet_id.clone()).await.map_err(|error| {
            HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
        })?;
        // Owner-key candidates come from authenticated classification, never
        // from the shape of `KeyRef.derivation`: a BIP-39 child carries a
        // derivation reference too, and filtering on its absence excluded
        // the owner's own keys. A legacy wallet names its signable root; a
        // BIP-39 wallet's owner keys are its active derived accounts.
        let eligible_parents = if let Some(root) = &wallet.root_key_ref {
            if suites.iter().all(|suite| suite.key_spec() == root.key_spec) {
                vec![root.clone()]
            } else {
                Vec::new()
            }
        } else {
            broker
                .wallet_accounts(wallet_id.clone())
                .await
                .map_err(|error| {
                    HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
                })?
                .accounts
                .into_iter()
                .filter(|account| {
                    account.lifecycle == bloom_broker_api::AccountLifecycleState::Active
                        && selected_parent
                            .as_ref()
                            .is_none_or(|selected| &account.key_ref == selected)
                        && suites
                            .iter()
                            .all(|suite| account.supported_crypto_suites.contains(suite))
                })
                .map(|account| account.key_ref)
                .collect::<Vec<_>>()
        };
        let [parent_key_ref] = eligible_parents.as_slice() else {
            return Err(HostError::Denied(
                "wallet must expose exactly one parent KeyRef compatible with the requested suites"
                    .into(),
            ));
        };
        let provenance_subject = bloom_broker_api::ProvenanceSubject::Petal {
            package_hash: bloom_broker_api::Digest32::new(context.package_hash.clone())
                .map_err(|error| HostError::Invalid(error.to_string()))?,
            route: context.route_id.clone(),
        };
        let provenance_record = self
            .provenance_catalog
            .as_ref()
            .and_then(|catalog| catalog.record(&provenance_subject))
            .ok_or_else(|| {
                HostError::Denied("Petal route is absent from installer provenance".into())
            })?;
        let lineage = provenance_record
            .petal_lineage
            .as_ref()
            .filter(|entry| entry.active)
            .ok_or_else(|| {
                HostError::Denied("Petal package has no active lineage membership".into())
            })?;
        if !req.allowed_routes.contains(&context.route_id) {
            return Err(HostError::Denied(
                "executing route is outside the requested Petal key scope".into(),
            ));
        }
        let numbered_parent = context
            .trusted_account()
            .filter(|account| account.number > 0)
            .map(|_| parent_key_ref);
        let operation_hash = petal_scoped_identity(
            "bloom-petal-key-custody-operation/v2",
            wallet_id.as_str(),
            &lineage.lineage_id,
            key_slot.as_str(),
            numbered_parent,
        )?;
        let custody_operation_id =
            bloom_broker_api::OperationId::from_bytes(*operation_hash.as_bytes());
        let scope = bloom_broker_api::PetalKeyScope {
            wallet_id: wallet_id.clone(),
            parent_key_ref: parent_key_ref.clone(),
            package_hash: bloom_broker_api::Digest32::new(context.package_hash.clone())
                .map_err(|error| HostError::Invalid(error.to_string()))?,
            route: context.route_id.clone(),
            lineage_id: lineage.lineage_id.clone(),
            key_slot: key_slot.clone(),
            allowed_routes: req.allowed_routes.clone(),
            allowed_operation_classes,
            allowed_crypto_suites: suites,
            maximum_lifetime_ms: bloom_broker_api::DecimalU64::new(req.maximum_lifetime_ms),
            custody_operation_id: custody_operation_id.clone(),
        };
        let scope_digest = scope
            .digest()
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        if let Some(pending) = self
            .ensure_petal_eligibility(&req.wallet_id, &scope.package_hash)
            .await?
        {
            return Ok(bloom_petals::PetalKeyOutcome::Pending {
                operation_id: pending.operation_id.as_str().to_owned(),
                scope_digest: scope_digest.as_str().to_owned(),
            });
        }
        let provenance_digest = Some(
            provenance_record
                .digest()
                .map_err(|error| HostError::Denied(error.to_string()))?,
        );
        // A core session path has one slot per account, not one per family.
        // Reject conflicting family bindings instead of making stop ambiguous.
        for (_, stored) in Self::petal_key_states_from_root(
            self.petal_key_state_root.as_deref(),
            Some(wallet_id.as_str()),
        ) {
            if stored.scope.lineage_id == lineage.lineage_id
                && stored.key_slot == req.key_slot
                && stored.scope.parent_key_ref != *parent_key_ref
                && owner_account_number(&stored.scope.parent_key_ref)
                    == owner_account_number(parent_key_ref)
            {
                return Err(HostError::Denied(
                    "session slot already belongs to another family or owner of this account"
                        .into(),
                ));
            }
        }
        let path = if let Some(parent) = numbered_parent {
            let root = self.petal_key_state_root.as_ref().ok_or_else(|| {
                HostError::Backend("Petal key request state is not configured".into())
            })?;
            let identity = petal_scoped_identity(
                "bloom-petal-key-request-state/v3",
                wallet_id.as_str(),
                &lineage.lineage_id,
                key_slot.as_str(),
                Some(parent),
            )?;
            root.join(format!("{}.json", identity.to_hex()))
        } else {
            self.petal_key_state_path(wallet_id.as_str(), &lineage.lineage_id, key_slot.as_str())?
        };

        if let Some(mut stored) = Self::read_petal_key_state(&path)? {
            if !matches!(
                stored.schema.as_str(),
                PETAL_KEY_STATE_SCHEMA | PETAL_KEY_STATE_SCHEMA_V2
            ) || stored.key_slot != req.key_slot
                || stored
                    .scope
                    .digest()
                    .map_err(|error| HostError::Denied(error.to_string()))?
                    != scope_digest
                || stored.scope_digest != scope_digest
                || stored.provenance_digest != provenance_digest
                || !matches!(
                    (
                        stored.status.as_str(),
                        stored.public_key.is_some(),
                        stored.ceremony_url.is_some()
                    ),
                    ("awaiting_user", false, true)
                        | ("awaiting_user", true, true)
                        | ("succeeded", true, false)
                        | ("failed" | "cancelled" | "expired" | "revoked" | "orphaned", _, false)
                        // A record this process retired at startup advertises
                        // no ceremony. Its terms are still this request's
                        // terms, so it is reconciled and restaged below rather
                        // than rejected as a conflicting reuse forever.
                        | (PETAL_CEREMONY_INVALIDATED_STATUS, _, false)
                )
            {
                return Err(HostError::Denied(
                    "Petal key request_id was already used with different terms".into(),
                ));
            }
            if matches!(
                stored.status.as_str(),
                "failed" | "cancelled" | "expired" | "revoked" | "orphaned"
            ) {
                return Err(HostError::Denied(format!(
                    "Petal key custody ceremony already ended in terminal state: {}",
                    stored.status
                )));
            }
            if let Some(derived_key_ref) = stored.public_key.as_ref().map(|key| key.key_ref.clone())
            {
                if let Some(approval_id) = stored.reusable_approval_id.clone() {
                    let approval = broker.approval_status(approval_id).await.map_err(|error| {
                        HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
                    })?;
                    match approval.state {
                        bloom_broker_api::ApprovalLifecycleState::Active => {
                            stored.status = "succeeded".into();
                            stored.ceremony_url = None;
                            stored.succeeded_at_ms = Some(
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|duration| duration.as_millis() as u64)
                                    .unwrap_or(0),
                            );
                            Self::write_petal_key_state(&path, &stored)?;
                            return stored.guest_outcome();
                        }
                        bloom_broker_api::ApprovalLifecycleState::Prepared
                        | bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
                            if stored.status != PETAL_CEREMONY_INVALIDATED_STATUS =>
                        {
                            return stored.guest_outcome();
                        }
                        // The approval is still waiting on an owner, but the
                        // ceremony that would have carried it was retired at
                        // startup. Leaving it as is would advertise nothing an
                        // owner can act on ever again, so stage a fresh one.
                        bloom_broker_api::ApprovalLifecycleState::Prepared
                        | bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony => {}
                        state => {
                            if let Some(terminal_status) =
                                bloom_vfs::handlers::petal_key_requests::terminal_petal_approval_status(
                                    state,
                                )
                            {
                                stored.status = terminal_status.into();
                                stored.ceremony_url = None;
                                Self::write_petal_key_state(&path, &stored)?;
                            }
                            return Err(HostError::Denied(format!(
                                "Petal reusable approval is not active: {state:?}"
                            )));
                        }
                    }
                }
                let (reusable, authority_expires_at_ms) = self
                    .prepare_petal_key_reusable_approval(
                        broker,
                        &wallet,
                        &scope,
                        &derived_key_ref,
                        provenance_digest.clone().ok_or_else(|| {
                            HostError::Denied("Petal provenance digest is missing".into())
                        })?,
                    )
                    .await?;
                stored.reusable_approval_id = Some(reusable.approval_id);
                stored.authority_expires_at_ms = Some(authority_expires_at_ms);
                stored.status = "awaiting_user".into();
                stored.ceremony_url = Some(reusable.ceremony_url);
                stored.ceremony_expires_at_ms = reusable.ceremony_expires_at_ms;
                Self::write_petal_key_state(&path, &stored)?;
                return stored.guest_outcome();
            }
            match broker
                .custody_result(bloom_broker_api::OperationRequest {
                    operation_id: custody_operation_id.clone(),
                })
                .await
            {
                Ok(result) => {
                    if result.ceremony_kind != bloom_broker_api::CeremonyKind::KeyDerive
                        || result.custody_operation_id != custody_operation_id
                        || result.wallet_id.as_ref() != Some(&wallet_id)
                        || result.encrypted_browser_result.is_some()
                    {
                        return Err(HostError::Denied(
                            "Broker returned a custody result outside the requested Petal scope"
                                .into(),
                        ));
                    }
                    let [derived_key_ref] = result.public_key_refs.as_slice() else {
                        return Err(HostError::Denied(
                            "Petal custody result must contain exactly one public KeyRef".into(),
                        ));
                    };
                    let public = broker
                        .key(bloom_broker_api::KeyRequest {
                            key_ref: derived_key_ref.clone(),
                        })
                        .await
                        .map_err(|error| {
                            HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
                        })?;
                    if public.key_ref != *derived_key_ref
                        || !scope
                            .allowed_crypto_suites
                            .iter()
                            .all(|suite| public.supported_crypto_suites.contains(suite))
                    {
                        return Err(HostError::Denied(
                            "Broker returned public key metadata outside the Petal scope".into(),
                        ));
                    }
                    if stored
                        .public_key
                        .as_ref()
                        .is_some_and(|previous| previous != &public)
                    {
                        return Err(HostError::Denied(
                            "persisted Petal public key conflicts with Broker custody result"
                                .into(),
                        ));
                    }
                    let (reusable, authority_expires_at_ms) = self
                        .prepare_petal_key_reusable_approval(
                            broker,
                            &wallet,
                            &scope,
                            &public.key_ref,
                            provenance_digest.clone().ok_or_else(|| {
                                HostError::Denied("Petal provenance digest is missing".into())
                            })?,
                        )
                        .await?;
                    stored.public_key = Some(public);
                    stored.reusable_approval_id = Some(reusable.approval_id);
                    stored.authority_expires_at_ms = Some(authority_expires_at_ms);
                    stored.status = "awaiting_user".into();
                    stored.ceremony_url = Some(reusable.ceremony_url);
                    stored.ceremony_expires_at_ms = reusable.ceremony_expires_at_ms;
                    Self::write_petal_key_state(&path, &stored)?;
                    return stored.guest_outcome();
                }
                Err(error)
                    if error.code == bloom_broker_api::ProtocolErrorCode::ApprovalNotFound =>
                {
                    // Broker never completed the custody operation this record
                    // was staged for, and a record retired at startup no longer
                    // advertises a ceremony that could complete it. Nothing is
                    // left to wait on, so fall through to restage custody from
                    // the start under the same deterministic operation ID.
                    if stored.status != PETAL_CEREMONY_INVALIDATED_STATUS {
                        if let Ok(status) =
                            broker.ceremony_status(custody_operation_id.clone()).await
                            && status.operation_id == custody_operation_id
                            && let Some((terminal_status, message)) =
                                terminal_petal_key_ceremony_status(status.state)
                        {
                            stored.status = terminal_status.into();
                            stored.ceremony_url = None;
                            Self::write_petal_key_state(&path, &stored)?;
                            return Err(HostError::Denied(message.into()));
                        }
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|duration| duration.as_millis() as u64)
                            .unwrap_or(0);
                        if stored.ceremony_expires_at_ms.get() <= now_ms {
                            stored.status = "expired".into();
                            stored.ceremony_url = None;
                            Self::write_petal_key_state(&path, &stored)?;
                            return Err(HostError::Denied(
                                "Petal key custody ceremony expired before completion".into(),
                            ));
                        }
                        return stored.guest_outcome();
                    }
                }
                Err(error) => {
                    let terminal_status =
                        match broker.ceremony_status(custody_operation_id.clone()).await {
                            Ok(status) if status.operation_id == custody_operation_id => {
                                terminal_petal_key_ceremony_status(status.state)
                                    .map(|(status_str, _)| status_str)
                            }
                            _ => None,
                        }
                        .or_else(|| {
                            (error.code.contract().retry == bloom_broker_api::RetryClass::Never)
                                .then_some("failed")
                        });
                    if let Some(terminal_status) = terminal_status {
                        stored.status = terminal_status.into();
                        stored.ceremony_url = None;
                        Self::write_petal_key_state(&path, &stored)?;
                    }
                    return Err(HostError::Denied(format!(
                        "{}: {}",
                        error.code.as_str(),
                        error.message
                    )));
                }
            }
        }

        let prepared = broker
            .prepare_custody(
                bloom_machine_client::CustodyPrepareMethod::KeyDerive,
                bloom_broker_api::CustodyPrepareRequest {
                    surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                    ceremony_kind: bloom_broker_api::CeremonyKind::KeyDerive,
                    custody_operation_id: custody_operation_id.clone(),
                    wallet_id: Some(wallet_id),
                    key_ref: Some(parent_key_ref.clone()),
                    exact_terms_digest: scope
                        .request_digest()
                        .map_err(|error| HostError::Invalid(error.to_string()))?,
                    expected_input_class: bloom_broker_api::Token::new(PETAL_KEY_INPUT_CLASS)
                        .expect("static Petal key input class is valid"),
                    browser_output_recipient_key: None,
                    petal_key_scope: Some(scope.clone()),
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                    account_terms: None,
                },
            )
            .await
            .map_err(|error| {
                HostError::Denied(format!("{}: {}", error.code.as_str(), error.message))
            })?;
        if prepared.ceremony_kind != bloom_broker_api::CeremonyKind::KeyDerive
            || prepared.custody_operation_id != custody_operation_id
        {
            return Err(HostError::Denied(
                "Broker returned a mismatched Petal custody preparation".into(),
            ));
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let stored = PetalKeyRequestState {
            schema: PETAL_KEY_STATE_SCHEMA.into(),
            key_slot: req.key_slot,
            scope,
            scope_digest,
            provenance_digest,
            status: "awaiting_user".into(),
            ceremony_url: Some(prepared.ceremony_url),
            ceremony_expires_at_ms: prepared.ceremony_expires_at_ms,
            public_key: None,
            reusable_approval_id: None,
            petal_mount: self.petal_mount_for_hash(&context.package_hash),
            requested_at_ms: now_ms,
            succeeded_at_ms: None,
            authority_expires_at_ms: None,
            stopped: None,
        };
        Self::write_petal_key_state(&path, &stored)?;
        stored.guest_outcome()
    }

    async fn http_fetch(
        &self,
        req: HttpRequest,
        policy: NetPolicy,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, HostError> {
        // Keep each network intent/result pair adjacent. The audit journal
        // itself supports multiple outstanding correlations, but serializing
        // Petal HTTP makes crash reconciliation and operator diagnosis exact.
        let _audit_guard = self.http_audit_lock.lock().await;
        let mut method = req.method;
        let mut url = req.url;
        let mut body = req.body;
        let mut headers = req.headers;
        for redirect_count in 0..=PETAL_HTTP_MAX_REDIRECTS {
            let correlation_id = self.audit_http_intent(&method, &url, &body)?;
            if let Err(e) = policy.check(&method, &url) {
                return Err(self.audited_http_error(
                    &correlation_id,
                    &method,
                    &url,
                    "denied",
                    None,
                    None,
                    e,
                ));
            }
            let reqwest_method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| {
                let err = HostError::Invalid(format!("http method: {e}"));
                self.audited_http_error(&correlation_id, &method, &url, "error", None, None, err)
            })?;
            let mut builder = match dev_petal_endpoint(&url) {
                // Policy and audit above saw the venue's own URL; only the socket differs.
                Some((local, host)) => self
                    .http
                    .request(reqwest_method, local)
                    .header(reqwest::header::HOST, host),
                None => self.http.request(reqwest_method, &url),
            };
            for (name, value) in &headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let resp = builder.body(body.clone()).send().await.map_err(|e| {
                let err = petal_http_transport_error("send", &method, &url, e);
                self.audited_http_error(&correlation_id, &method, &url, "error", None, None, err)
            })?;
            let status = resp.status().as_u16();
            if resp.status().is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                let Some(location) = location else {
                    let err = HostError::Backend("http redirect missing Location".into());
                    return Err(self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "error",
                        Some(status),
                        None,
                        err,
                    ));
                };
                if redirect_count == PETAL_HTTP_MAX_REDIRECTS {
                    let err = HostError::Backend("http redirect limit exceeded".into());
                    return Err(self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "error",
                        Some(status),
                        None,
                        err,
                    ));
                }
                let next_url = match resolve_redirect_target(&url, &location) {
                    Ok(url) => url,
                    Err(e) => {
                        return Err(self.audited_http_error(
                            &correlation_id,
                            &method,
                            &url,
                            "error",
                            Some(status),
                            None,
                            e,
                        ));
                    }
                };
                let next_method = redirect_method(&method, status);
                if let Err(e) = policy.check(&next_method, &next_url) {
                    return Err(self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "denied_redirect",
                        Some(status),
                        None,
                        e,
                    ));
                }
                if let Err(e) =
                    prepare_redirect_request(&url, &next_url, &next_method, &mut headers, &mut body)
                {
                    return Err(self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "denied_redirect",
                        Some(status),
                        None,
                        e,
                    ));
                }
                self.audit_http_fetch(
                    &correlation_id,
                    &method,
                    &url,
                    "redirect",
                    Some(status),
                    None,
                    None,
                )?;
                method = next_method;
                url = next_url;
                continue;
            }
            let headers = resp
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            if resp.content_length().is_some_and(|len| {
                usize::try_from(len)
                    .map(|len| len > max_response_bytes)
                    .unwrap_or(true)
            }) {
                let err = HostError::Backend("http response too large".into());
                return Err(self.audited_http_error(
                    &correlation_id,
                    &method,
                    &url,
                    "error",
                    Some(status),
                    None,
                    err,
                ));
            }
            let mut body = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| {
                    let err = petal_http_transport_error("body", &method, &url, e);
                    self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "error",
                        Some(status),
                        Some(body.len()),
                        err,
                    )
                })?;
                if body.len().saturating_add(chunk.len()) > max_response_bytes {
                    let err = HostError::Backend("http response too large".into());
                    return Err(self.audited_http_error(
                        &correlation_id,
                        &method,
                        &url,
                        "error",
                        Some(status),
                        Some(body.len().saturating_add(chunk.len())),
                        err,
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            self.audit_http_fetch(
                &correlation_id,
                &method,
                &url,
                "ok",
                Some(status),
                Some(body.len()),
                None,
            )?;
            return Ok(HttpResponse {
                status,
                headers,
                body,
            });
        }
        unreachable!("bounded redirect loop returns before exhausting iterator")
    }

    async fn sign_payload_outcome(
        &self,
        req: PayloadSignRequest,
    ) -> Result<SignOutcome, HostError> {
        let broker = self.broker.as_ref().ok_or_else(|| {
            HostError::Backend("SERVICE_UNAVAILABLE: Broker client is not configured".into())
        })?;
        let wallet_id = bloom_broker_api::Token::new(req.wallet.clone())
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let context = req.context.as_ref().ok_or_else(|| {
            warn!(
                wallet = %req.wallet,
                operation_class = %req.operation_class,
                reason = "request carried no trusted Petal route context",
                "petal.sign_payload_denied"
            );
            HostError::Denied("payload signing requires trusted Petal route provenance".into())
        })?;
        let crypto_suite = match req.signature_algorithm.as_str() {
            "secp256k1-keccak256-recoverable" => {
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable
            }
            "secp256k1-sha256-recoverable" => {
                bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable
            }
            "ed25519-message" => bloom_broker_api::CryptoSuite::Ed25519Message,
            _ => {
                return Err(HostError::Invalid(format!(
                    "unsupported signature algorithm {:?}",
                    req.signature_algorithm
                )));
            }
        };
        let account_key = self
            .account_owner(context, &req.wallet, crypto_suite, req.key_ref.as_ref())
            .await?;
        let claim: bloom_broker_api::PetalUseClaim =
            serde_json::from_slice(&req.petal_use_claim_jcs)
                .map_err(|error| HostError::Invalid(format!("decode PetalUseClaim: {error}")))?;
        let canonical_claim = serde_jcs::to_vec(&claim)
            .map_err(|error| HostError::Invalid(format!("canonicalize PetalUseClaim: {error}")))?;
        if canonical_claim != req.petal_use_claim_jcs {
            return Err(HostError::Invalid(
                "PetalUseClaim must use exact RFC 8785 canonical JSON".into(),
            ));
        }
        let review_payload = petal_review_payload(
            &req.operation_class,
            claim.operation_class.as_str(),
            req.action.as_deref(),
            crypto_suite,
            &req.preimage,
        )?;
        let trusted_package_hash = bloom_broker_api::Digest32::new(context.package_hash.clone())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        if let Some(pending) = self
            .ensure_petal_eligibility(&req.wallet, &trusted_package_hash)
            .await?
        {
            return Ok(SignOutcome::ApprovalPending(ApprovalPending {
                action_id: pending.operation_id.as_str().to_owned(),
                expires_ms: pending
                    .prepare
                    .as_ref()
                    .map(|prepare| prepare.ceremony_expires_at_ms.get())
                    .unwrap_or(0),
            }));
        }
        if req.selector == bloom_broker_api::PetalSignSelector::Exact {
            if req.key_ref.is_some() {
                warn!(
                    wallet = %req.wallet,
                    operation_class = %req.operation_class,
                    package_hash = %context.package_hash,
                    route = %context.route_id,
                    reason = "exact Petal signing supplied a key reference",
                    "petal.sign_payload_denied"
                );
                return Err(HostError::Denied(
                    "exact Petal signing uses Machine-owned root selection and approval state"
                        .into(),
                ));
            }
            let trusted_subject = bloom_broker_api::ProvenanceSubject::Petal {
                package_hash: trusted_package_hash.clone(),
                route: context.route_id.clone(),
            };
            let (request_id, exact_state_path, owner_projection_path) = self.petal_signing_paths(
                context,
                &req.wallet,
                &req.operation_class,
                &req.claimed_hash,
                &canonical_claim,
                account_key.as_ref(),
            )?;
            if req
                .approval_hint
                .as_deref()
                .is_some_and(|hint| hint != request_id)
            {
                warn!(
                    wallet = %req.wallet,
                    operation_class = %req.operation_class,
                    package_hash = %context.package_hash,
                    route = %context.route_id,
                    request_id = %request_id,
                    reason = "approval hint does not match the derived request id",
                    "petal.sign_payload_denied"
                );
                return Err(HostError::Denied(
                    "approval artifact does not match the exact Petal operation".into(),
                ));
            }
            let payload_digest =
                bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&req.preimage).into());
            let canonical_facts = serde_json::json!({
                "schema": "bloom.machine.petal-exact-facts.v1",
                "request_id": request_id,
                "package_hash": context.package_hash,
                "route": context.route_id,
                "wallet": req.wallet,
                "operation_class": req.operation_class,
                "crypto_suite": crypto_suite,
                "payload_digest": payload_digest,
                "claimed_hash": hex::encode(req.claimed_hash),
                "petal_use_claim_digest": bloom_broker_api::Digest32::from_bytes(
                    sha2::Sha256::digest(&canonical_claim).into()
                ),
                "claim_assurance_evidence_digest": req.claim_assurance_evidence.as_ref()
                    .map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
                "action_digest": req.action.as_ref().map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
                "advisory_digest": req.advisory.as_ref().map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
            });
            let catalog = self.provenance_catalog.clone().ok_or_else(|| {
                HostError::Backend("installer provenance catalog is not configured".into())
            })?;
            let signer = BrokerExactPayloadSigner::new(broker.clone(), catalog)
                .with_account_key(account_key.clone());
            let _guard = self.petal_signing_lock.lock().await;
            let outcome = signer
                .sign_or_prepare_petal(
                    &exact_state_path,
                    &request_id,
                    &req.wallet,
                    &req.operation_class,
                    &req.preimage,
                    bloom_broker_api::Digest32::from_bytes(req.claimed_hash),
                    crypto_suite,
                    &canonical_facts,
                    &trusted_subject,
                    &claim,
                    req.claim_assurance_evidence.as_deref(),
                    review_payload,
                )
                .await
                .map_err(|reason| {
                    // Host-side only. The Petal guest and the mount both
                    // collapse this to an unqualified permission error, so
                    // without this line an operator cannot tell which
                    // condition refused the signature. Machine logs never
                    // enter an evaluated agent's container, so recording the
                    // reason here does not widen what the guest can observe.
                    warn!(
                        wallet = %req.wallet,
                        operation_class = %req.operation_class,
                        package_hash = %context.package_hash,
                        route = %context.route_id,
                        request_id = %request_id,
                        reason = %reason,
                        "petal.sign_payload_denied"
                    );
                    exact_signing_host_error(reason)
                })?;
            return match outcome {
                bloom_vfs::ExactPayloadOutcome::ApprovalRequired {
                    approval_id,
                    ceremony_url,
                    ceremony_expires_at_ms,
                } => {
                    Self::write_petal_signing_projection(
                        &owner_projection_path,
                        &PetalSigningRequestProjection {
                            schema: PETAL_SIGNING_STATE_SCHEMA.into(),
                            request_id: request_id.clone(),
                            package_hash: context.package_hash.clone(),
                            route_id: context.route_id.clone(),
                            wallet: req.wallet.clone(),
                            operation_class: req.operation_class.clone(),
                            payload_digest: payload_digest.as_str().into(),
                            approval_id: Some(approval_id.as_str().into()),
                            status: "awaiting_owner_approval".into(),
                            ceremony_url: Some(ceremony_url),
                            ceremony_expires_at_ms: Some(ceremony_expires_at_ms),
                        },
                    )?;
                    Ok(SignOutcome::ApprovalPending(ApprovalPending {
                        action_id: request_id,
                        expires_ms: ceremony_expires_at_ms,
                    }))
                }
                bloom_vfs::ExactPayloadOutcome::Signed(bytes) => {
                    Self::write_petal_signing_projection(
                        &owner_projection_path,
                        &PetalSigningRequestProjection {
                            schema: PETAL_SIGNING_STATE_SCHEMA.into(),
                            request_id,
                            package_hash: context.package_hash.clone(),
                            route_id: context.route_id.clone(),
                            wallet: req.wallet.clone(),
                            operation_class: req.operation_class.clone(),
                            payload_digest: payload_digest.as_str().into(),
                            approval_id: None,
                            status: "signed".into(),
                            ceremony_url: None,
                            ceremony_expires_at_ms: None,
                        },
                    )?;
                    Ok(SignOutcome::Signature(bytes))
                }
            };
        }
        let selected_key_ref = req.key_ref.or(account_key);
        let approval_hint = match (req.approval_hint, selected_key_ref.as_ref()) {
            (Some(hint), _) => Some(hint),
            (None, Some(key_ref)) => self
                .reusable_approval_for_key(key_ref)?
                .map(|approval_id| approval_id.as_str().to_owned()),
            (None, None) => None,
        };
        let approval_id = approval_hint
            .map(bloom_broker_api::Digest32::new)
            .transpose()
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        let trusted_request = TrustedPetalSignRequest {
            wallet_id,
            preimage: req.preimage,
            claimed_hash: bloom_broker_api::Digest32::from_bytes(req.claimed_hash),
            crypto_suite,
            operation_class: bloom_broker_api::Token::new(req.operation_class)
                .map_err(|error| HostError::Invalid(error.to_string()))?,
            selector: req.selector,
            claim,
            claim_assurance_evidence: req.claim_assurance_evidence,
            approval_id,
            trusted_provenance: bloom_broker_api::ProvenanceSubject::Petal {
                package_hash: trusted_package_hash,
                route: context.route_id.clone(),
            },
            frozen_action: req.action,
            frozen_advisory: req.advisory,
        };
        let result = match selected_key_ref {
            Some(key_ref) => {
                broker
                    .sign_petal_payload_with_key(trusted_request, key_ref)
                    .await
            }
            None => broker.sign_petal_payload(trusted_request).await,
        }
        .map_err(|error| {
            warn!(
                package_hash = %context.package_hash,
                route = %context.route_id,
                protocol_error_code = error.code.as_str(),
                "petal.sign_payload_denied"
            );
            exact_signing_host_error(bloom_vfs::ExactSigningError::from_broker(error, true))
        })?;
        let [signature] = result.signatures.as_slice() else {
            return Err(HostError::Backend(
                "Broker returned an invalid signature count".into(),
            ));
        };
        let bytes = signature.bytes.decode();
        match signature.crypto_suite.signature_encoding() {
            bloom_broker_api::SignatureEncoding::Secp256k1Recoverable65 if bytes.len() == 65 => {}
            bloom_broker_api::SignatureEncoding::Ed25519Raw64 if bytes.len() == 64 => {}
            _ => {
                return Err(HostError::Backend(
                    "Broker returned an invalid normalized signature".into(),
                ));
            }
        }
        Ok(SignOutcome::Signature(bytes))
    }

    async fn sign_payload_batch_outcome(
        &self,
        mut req: PayloadBatchSignRequest,
    ) -> Result<PayloadBatchSignOutcome, HostError> {
        if req.key_ref.is_some() {
            return Err(HostError::Denied(
                "Petal payload batches require Machine-owned approval and root selection".into(),
            ));
        }
        // A Petal's reusable preference is not session authority. Until Broker
        // supports verified order sessions, step up to exact approval before
        // choosing durable paths or interpreting approval hints. Keep CLOB auth
        // on its distinct one-use scope; never downgrade an existing attempt.
        let review_payload = if bloom_broker_api::POLYMARKET_REVIEW_OPERATION_CLASSES
            .contains(&req.operation_class.as_str())
        {
            req.selector = bloom_broker_api::PetalSignSelector::Exact;
            let bytes = req.action.as_deref().ok_or_else(|| {
                HostError::Invalid(
                    "Polymarket exact signing requires its complete prepared record".into(),
                )
            })?;
            if bytes.len() > bloom_broker_api::SINGLE_PAYLOAD_MAX_BYTES
                || req.payloads.len() != 1
                || req.signature_algorithm != "secp256k1-keccak256-recoverable"
                || !serde_json::from_slice::<serde_json::Value>(bytes)
                    .ok()
                    .is_some_and(|value| value.as_array().is_some_and(|items| items.len() == 1))
            {
                return Err(HostError::Invalid("Polymarket exact signing requires one bounded prepared record and one recoverable Keccak payload".into()));
            }
            Some(bytes)
        } else {
            None
        };
        let broker = self.broker.as_ref().ok_or_else(|| {
            HostError::Backend("SERVICE_UNAVAILABLE: Broker client is not configured".into())
        })?;
        bloom_broker_api::Token::new(req.wallet.clone())
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let context = req.context.as_ref().ok_or_else(|| {
            HostError::Denied("payload batch signing requires trusted Petal provenance".into())
        })?;
        let crypto_suite = match req.signature_algorithm.as_str() {
            "secp256k1-keccak256-recoverable" => {
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable
            }
            "secp256k1-sha256-recoverable" => {
                bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable
            }
            "ed25519-message" => bloom_broker_api::CryptoSuite::Ed25519Message,
            _ => {
                return Err(HostError::Invalid(format!(
                    "unsupported signature algorithm {:?}",
                    req.signature_algorithm
                )));
            }
        };
        if review_payload.is_none()
            && req.operation_class != bloom_broker_api::POLYMARKET_CLOB_AUTH_CLASS
            && req
                .payloads
                .iter()
                .any(|item| bloom_machine_client::is_signed_message(crypto_suite, &item.preimage))
        {
            return Err(HostError::Invalid(
                "Signed-message batches require the single-payload exact path with a review envelope".into()));
        }
        let account_key = self
            .account_owner(context, &req.wallet, crypto_suite, None)
            .await?;
        let claim: bloom_broker_api::PetalUseClaim =
            serde_json::from_slice(&req.petal_use_claim_jcs)
                .map_err(|error| HostError::Invalid(format!("decode PetalUseClaim: {error}")))?;
        let canonical_claim = serde_jcs::to_vec(&claim)
            .map_err(|error| HostError::Invalid(format!("canonicalize PetalUseClaim: {error}")))?;
        if canonical_claim != req.petal_use_claim_jcs {
            return Err(HostError::Invalid(
                "PetalUseClaim must use exact RFC 8785 canonical JSON".into(),
            ));
        }
        let preimages = req
            .payloads
            .iter()
            .map(|item| item.preimage.clone())
            .collect::<Vec<_>>();
        let claimed_hashes = req
            .payloads
            .iter()
            .map(|item| bloom_broker_api::Digest32::from_bytes(item.claimed_hash))
            .collect::<Vec<_>>();
        let recomputed_hashes = preimages
            .iter()
            .map(|payload| match crypto_suite {
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable => {
                    bloom_broker_api::Digest32::from_bytes(
                        alloy::primitives::keccak256(payload).into(),
                    )
                }
                bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable
                | bloom_broker_api::CryptoSuite::Ed25519Message => {
                    bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(payload).into())
                }
            })
            .collect::<Vec<_>>();
        if claimed_hashes != recomputed_hashes {
            return Err(HostError::Denied(
                "payload batch claimed hashes do not match exact payload bytes".into(),
            ));
        }
        let mut batch_hasher = sha2::Sha256::new();
        batch_hasher.update(b"bloom.petal.payload-batch.v1\0");
        batch_hasher.update((preimages.len() as u64).to_be_bytes());
        for payload in &preimages {
            batch_hasher.update((payload.len() as u64).to_be_bytes());
            batch_hasher.update(payload);
        }
        let batch_digest_bytes: [u8; 32] = batch_hasher.finalize().into();
        let batch_digest = bloom_broker_api::Digest32::from_bytes(batch_digest_bytes);
        let trusted_package_hash = bloom_broker_api::Digest32::new(context.package_hash.clone())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        if claim.package_hash != trusted_package_hash
            || claim.route != context.route_id
            || claim.operation_class.as_str() != req.operation_class
            || claim.crypto_suite != crypto_suite
            || claim.payload_digest != batch_digest
            || claim.ordered_hashes != recomputed_hashes
        {
            return Err(HostError::Denied(
                "payload batch claim does not match trusted route or exact ordered payloads".into(),
            ));
        }
        if let Some(pending) = self
            .ensure_petal_eligibility(&req.wallet, &trusted_package_hash)
            .await?
        {
            return Ok(PayloadBatchSignOutcome::ApprovalPending(ApprovalPending {
                action_id: pending.operation_id.as_str().to_owned(),
                expires_ms: pending
                    .prepare
                    .as_ref()
                    .map(|prepare| prepare.ceremony_expires_at_ms.get())
                    .unwrap_or(0),
            }));
        }
        let trusted_subject = bloom_broker_api::ProvenanceSubject::Petal {
            package_hash: trusted_package_hash,
            route: context.route_id.clone(),
        };
        let solana_review_binding =
            if bloom_broker_api::pumpfun_review_required(&req.operation_class) {
                if crypto_suite != bloom_broker_api::CryptoSuite::Ed25519Message
                    || preimages.len() != 1
                {
                    return Err(HostError::Denied(
                        "Pump transaction review requires one Ed25519 message".into(),
                    ));
                }
                Some(
                    bloom_broker_api::solana_message_binding(&preimages[0])
                        .map_err(|error| HostError::Denied(error.to_string()))?,
                )
            } else {
                None
            };
        let (request_id, exact_state_path, owner_projection_path) = match req.selector {
            bloom_broker_api::PetalSignSelector::Exact => self.petal_signing_paths(
                context,
                &req.wallet,
                &req.operation_class,
                &batch_digest_bytes,
                &canonical_claim,
                account_key.as_ref(),
            )?,
            bloom_broker_api::PetalSignSelector::Reusable => self.petal_reusable_signing_paths(
                context,
                &req.wallet,
                &req.operation_class,
                preimages.len(),
                account_key.as_ref(),
                solana_review_binding.as_ref(),
            )?,
        };
        if req
            .approval_hint
            .as_deref()
            .is_some_and(|hint| hint != request_id)
        {
            return Err(HostError::Denied(
                "approval artifact does not match the Petal batch authorization".into(),
            ));
        }
        let payload_digests = preimages
            .iter()
            .map(|payload| {
                bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(payload).into())
            })
            .collect::<Vec<_>>();
        let mut canonical_facts = match req.selector {
            bloom_broker_api::PetalSignSelector::Exact => serde_json::json!({
                "schema": "bloom.machine.petal-exact-batch-facts.v1",
                "request_id": request_id,
                "package_hash": context.package_hash,
                "route": context.route_id,
                "wallet": req.wallet,
                "operation_class": req.operation_class,
                "crypto_suite": crypto_suite,
                "batch_payload_digest": batch_digest,
                "ordered_payload_digests": payload_digests,
                "ordered_hashes": recomputed_hashes,
                "petal_use_claim_digest": bloom_broker_api::Digest32::from_bytes(
                    sha2::Sha256::digest(&canonical_claim).into()
                ),
                "claim_assurance_evidence_digest": req.claim_assurance_evidence.as_ref()
                    .map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
                "action_digest": req.action.as_ref().map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
                "advisory_digest": req.advisory.as_ref().map(|bytes| hex::encode(sha2::Sha256::digest(bytes))),
            }),
            bloom_broker_api::PetalSignSelector::Reusable => serde_json::json!({
                "schema": "bloom.machine.petal-reusable-batch-facts.v1",
                "request_id": request_id,
                "package_hash": context.package_hash,
                "route": context.route_id,
                "wallet": req.wallet,
                "operation_class": req.operation_class,
                "crypto_suite": crypto_suite,
                "max_operations": 1,
                "max_signatures": preimages.len(),
                "required_claim_assurance": claim.claim_assurance.level(),
            }),
        };
        if let Some(binding) = solana_review_binding {
            canonical_facts["solana_message_binding"] = serde_json::json!(binding);
        }
        let catalog = self.provenance_catalog.clone().ok_or_else(|| {
            HostError::Backend("installer provenance catalog is not configured".into())
        })?;
        let signer =
            BrokerExactPayloadSigner::new(broker.clone(), catalog).with_account_key(account_key);
        let _guard = self.petal_signing_lock.lock().await;
        let outcome = if req.selector == bloom_broker_api::PetalSignSelector::Reusable {
            signer
                .sign_or_prepare_reusable_petal_batch(
                    &exact_state_path,
                    &request_id,
                    &req.wallet,
                    &req.operation_class,
                    &preimages,
                    &claimed_hashes,
                    crypto_suite,
                    &canonical_facts,
                    &trusted_subject,
                    &claim,
                    req.claim_assurance_evidence.as_deref(),
                )
                .await
        } else {
            signer
                .sign_or_prepare_petal_batch(
                    &exact_state_path,
                    &request_id,
                    &req.wallet,
                    &req.operation_class,
                    &preimages,
                    &claimed_hashes,
                    crypto_suite,
                    &canonical_facts,
                    &trusted_subject,
                    &claim,
                    req.claim_assurance_evidence.as_deref(),
                    review_payload,
                )
                .await
        }
        .map_err(exact_signing_host_error)?;
        match outcome {
            bloom_vfs::ExactPayloadBatchOutcome::ApprovalRequired {
                approval_id,
                ceremony_url,
                ceremony_expires_at_ms,
            } => {
                Self::write_petal_signing_projection(
                    &owner_projection_path,
                    &PetalSigningRequestProjection {
                        schema: PETAL_SIGNING_STATE_SCHEMA.into(),
                        request_id: request_id.clone(),
                        package_hash: context.package_hash.clone(),
                        route_id: context.route_id.clone(),
                        wallet: req.wallet,
                        operation_class: req.operation_class,
                        payload_digest: batch_digest.as_str().into(),
                        approval_id: Some(approval_id.as_str().into()),
                        status: "awaiting_owner_approval".into(),
                        ceremony_url: Some(ceremony_url),
                        ceremony_expires_at_ms: Some(ceremony_expires_at_ms),
                    },
                )?;
                Ok(PayloadBatchSignOutcome::ApprovalPending(ApprovalPending {
                    action_id: request_id,
                    expires_ms: ceremony_expires_at_ms,
                }))
            }
            bloom_vfs::ExactPayloadBatchOutcome::Signed(signatures) => {
                Self::write_petal_signing_projection(
                    &owner_projection_path,
                    &PetalSigningRequestProjection {
                        schema: PETAL_SIGNING_STATE_SCHEMA.into(),
                        request_id,
                        package_hash: context.package_hash.clone(),
                        route_id: context.route_id.clone(),
                        wallet: req.wallet,
                        operation_class: req.operation_class,
                        payload_digest: batch_digest.as_str().into(),
                        approval_id: None,
                        status: "signed".into(),
                        ceremony_url: None,
                        ceremony_expires_at_ms: None,
                    },
                )?;
                Ok(PayloadBatchSignOutcome::Signatures(signatures))
            }
        }
    }

    async fn evm_tx_stage(
        &self,
        req: EvmTransactionRequest,
    ) -> Result<EvmOutboxOutcome, HostError> {
        let context = req.context.as_ref().ok_or_else(|| {
            HostError::Denied("Petal EVM outbox requires trusted Petal route context".into())
        })?;
        let origin = Self::petal_execution_origin(context)?;
        let account_key = self
            .account_owner(
                context,
                &req.wallet,
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                None,
            )
            .await?;
        let service = self
            .tx_outbox
            .as_ref()
            .ok_or_else(|| HostError::Denied("EVM outbox is unavailable".into()))?;
        let permit = service
            .write_permit
            .as_deref()
            .ok_or_else(|| HostError::Denied("EVM outbox requires daemon write permit".into()))?;
        if req.value_wei.is_empty() || !req.value_wei.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(HostError::Invalid(
                "value-wei must be an unsigned decimal integer".into(),
            ));
        }
        if !req.data_hex.starts_with("0x")
            || !req.data_hex.len().is_multiple_of(2)
            || req.data_hex != req.data_hex.to_ascii_lowercase()
            || hex::decode(&req.data_hex[2..]).is_err()
        {
            return Err(HostError::Invalid(
                "data-hex must be canonical 0x-prefixed hex".into(),
            ));
        }
        let wallet_id = bloom_broker_api::Token::new(req.wallet.clone())
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let wallet_projection = service
            .wallet_projections
            .get_wallet(&wallet_id)
            .await
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let chain = service
            .chains
            .get(&req.chain)
            .ok_or_else(|| HostError::NotFound(format!("chain {}", req.chain)))?;
        let selected_address = match &account_key {
            Some(key) => {
                let account = wallet_projection
                    .account_inventory()
                    .map_err(|error| HostError::Denied(error.to_string()))?
                    .accounts
                    .iter()
                    .find(|account| &account.key_ref == key)
                    .ok_or_else(|| {
                        HostError::Denied("selected EVM account absent from projection".into())
                    })?;
                // The projection for the requested chain decides the sender;
                // an EVM key projects one address, so a chain the Broker has
                // not projected yet falls back to the agreeing family set
                // rather than to whatever is listed first.
                let evm: Vec<&bloom_broker_api::ChainAccountProjection> = account
                    .chain_projections
                    .iter()
                    .filter(|projection| projection.chain_family.as_str() == "evm")
                    .collect();
                let wanted = format!("eip155:{}", chain.spec().chain_id);
                evm.iter()
                    .find(|projection| projection.caip2 == wanted)
                    .copied()
                    .or_else(|| {
                        (!evm.is_empty()
                            && evm
                                .windows(2)
                                .all(|pair| pair[0].address == pair[1].address))
                        .then(|| evm[0])
                    })
                    .map(|projection| projection.address.as_str())
                    .ok_or_else(|| {
                        HostError::Denied(format!(
                            "selected EVM account has no unambiguous projection for chain {}",
                            req.chain
                        ))
                    })?
            }
            None => wallet_projection
                .primary_address()
                .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?,
        };
        let wallet_address = selected_address
            .parse::<Address>()
            .map_err(|error| HostError::Invalid(format!("wallet address: {error}")))?;
        let wallet_policy = bloom_vfs::advisory_evm_policy(&wallet_projection, &req.chain)
            .map_err(|error| HostError::Invalid(format!("wallet policy: {error}")))?;
        let fee_overrides = Eip1559FeeOverrides::from_decimal_pair(
            req.max_fee_per_gas.as_deref(),
            req.max_priority_fee_per_gas.as_deref(),
            chain.spec().legacy_tx,
        )
        .map_err(|error| HostError::Invalid(error.to_string()))?;
        let requested_to = req
            .to
            .parse::<Address>()
            .map_err(|error| HostError::Invalid(format!("to address: {error}")))?;
        let requested_value = req
            .value_wei
            .parse::<U256>()
            .map_err(|error| HostError::Invalid(format!("value-wei: {error}")))?;
        // Keep pending-action reuse and staging atomic within the daemon. Without
        // this guard, concurrent retries can both miss the pending scan.
        let _stage_guard = self.tx_stage_lock.lock().await;
        for pending_id in service
            .tx_engine
            .outbox
            .list(&req.wallet, &req.chain, OutboxState::Pending)
            .map_err(|error| HostError::Backend(format!("list pending EVM outbox: {error}")))?
        {
            let entry = service
                .tx_engine
                .outbox
                .read_in_state(&req.wallet, &req.chain, &pending_id, OutboxState::Pending)
                .map_err(|error| HostError::Backend(format!("read pending EVM outbox: {error}")))?;
            if petal_pending_request_matches(
                &entry.staged,
                &req,
                &origin,
                wallet_address,
                requested_to,
                requested_value,
            ) {
                return petal_outbox_outcome(
                    &service.tx_engine,
                    &req.wallet,
                    &req.chain,
                    &pending_id,
                    None,
                );
            }
        }
        // The registry is consulted by chain and the signature carries the id
        // the node reports, not the configured one, so the classifier needs
        // both. It is read here, after the pending scan, so that reusing an
        // entry never needs the node; staging then reads the same cached
        // value, and a node that cannot say which chain it is fails the
        // stage rather than being guessed at.
        let reported_chain_id = chain
            .chain_id()
            .await
            .map_err(|error| HostError::Backend(format!("chain id for {}: {error}", req.chain)))?;
        let typed_erc20_transfer = decode_petal_erc20_transfer(
            &req,
            chain.spec().chain_id,
            reported_chain_id,
            requested_to,
            requested_value,
        )?;
        let staged = service
            .tx_engine
            .stage_with_execution_origin_and_fee_overrides(
                permit,
                &req.wallet,
                wallet_address,
                RawIntent {
                    body: match typed_erc20_transfer {
                        Some((recipient, amount)) => RawIntentBody::Send {
                            to: bloom_proto::checksum_address(&recipient),
                            value: "0".into(),
                            token: Some(req.to),
                            amount: format!("{amount} base"),
                            data: None,
                        },
                        None => RawIntentBody::Raw {
                            to: req.to,
                            value: format!("{} wei", req.value_wei),
                            data: req.data_hex,
                        },
                    },
                    chain: Some(req.chain.clone()),
                    gas: GasStrategy::Auto,
                    nonce: req.nonce,
                    gas_limit_hint: None,
                    usd_value_hint: None,
                },
                &chain,
                &wallet_policy,
                Some(service.address_book.as_ref()),
                Some(origin),
                fee_overrides,
            )
            .await
            .map_err(|e| HostError::Backend(format!("stage EVM outbox: {e}")))?;
        petal_outbox_outcome(
            &service.tx_engine,
            &req.wallet,
            &req.chain,
            &staged.id,
            None,
        )
    }

    async fn evm_tx_confirm(
        &self,
        wallet: String,
        chain_name: String,
        outbox_id: String,
        acknowledge_warnings: bool,
        context: Option<PetalRouteContext>,
    ) -> Result<EvmOutboxOutcome, HostError> {
        let context = context.as_ref().ok_or_else(|| {
            HostError::Denied("Petal EVM outbox requires trusted Petal route context".into())
        })?;
        let origin = Self::petal_execution_origin(context)?;
        let service = self
            .tx_outbox
            .as_ref()
            .ok_or_else(|| HostError::Denied("EVM outbox is unavailable".into()))?;
        let permit = service
            .write_permit
            .as_deref()
            .ok_or_else(|| HostError::Denied("EVM outbox requires daemon write permit".into()))?;
        let entry = service
            .tx_engine
            .outbox
            .read(&wallet, &chain_name, &outbox_id)
            .map_err(|e| HostError::NotFound(format!("outbox {outbox_id}: {e}")))?;
        self.authorize_petal_outbox_owner(context, &wallet, &entry.staged)
            .await?;
        // Scoped to the package, like inspection: a Petal that stages from one
        // route and confirms from another is the documented layout, and Morpho
        // and Robinhood both use it. Route-binding made their confirm
        // unreachable, so a multi-step deposit wedged at its first step. The
        // digest is what establishes "this same trusted Petal"; the route id
        // names a file inside one immutable artifact, not a principal.
        if !entry
            .staged
            .resolved_execution_origin()
            .same_package(&origin)
        {
            return Err(HostError::Denied(
                "outbox entry was not staged by this trusted Petal".into(),
            ));
        }
        let package_hash = bloom_broker_api::Digest32::new(context.package_hash.clone())
            .map_err(|error| HostError::Invalid(error.to_string()))?;
        if let Some(pending) = self
            .ensure_petal_eligibility(&wallet, &package_hash)
            .await?
        {
            let prepare = pending.prepare.ok_or_else(|| {
                HostError::Denied(format!(
                    "Petal policy approval is pending; inspect {}",
                    pending.status_path
                ))
            })?;
            return petal_outbox_outcome(
                &service.tx_engine,
                &wallet,
                &chain_name,
                &outbox_id,
                Some(bloom_tx::ApprovalRequirement {
                    action_id: pending.operation_id.as_str().to_owned(),
                    ceremony_url: prepare.ceremony_url,
                    expires_ms: prepare.ceremony_expires_at_ms.get(),
                    reason: "wallet policy approval is required for this Petal package".into(),
                }),
            );
        }
        let wallet_id = bloom_broker_api::Token::new(wallet.clone())
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let wallet_projection = service
            .wallet_projections
            .get_wallet(&wallet_id)
            .await
            .map_err(|error| HostError::Invalid(format!("wallet: {error}")))?;
        let wallet_policy = bloom_vfs::advisory_evm_policy(&wallet_projection, &chain_name)
            .map_err(|error| HostError::Invalid(format!("wallet policy: {error}")))?;
        let chain = service
            .chains
            .get(&chain_name)
            .ok_or_else(|| HostError::NotFound(format!("chain {chain_name}")))?;
        match service
            .tx_engine
            .confirm_with_warning_override(
                permit,
                &wallet,
                &chain_name,
                &outbox_id,
                &chain,
                &wallet_policy,
                acknowledge_warnings,
            )
            .await
        {
            Ok(_) => {
                petal_outbox_outcome(&service.tx_engine, &wallet, &chain_name, &outbox_id, None)
            }
            Err(bloom_tx::TxEngineError::ApprovalRequired(requirement)) => petal_outbox_outcome(
                &service.tx_engine,
                &wallet,
                &chain_name,
                &outbox_id,
                Some(requirement),
            ),
            Err(bloom_tx::TxEngineError::PolicyDenied(_)) => Err(HostError::Backend(
                petal_policy_denial(&service.tx_engine, &wallet, &chain_name, &outbox_id),
            )),
            // The owner declined: final, as for a direct confirm.
            Err(error @ bloom_tx::TxEngineError::ApprovalDenied(_)) => {
                Err(HostError::Denied(format!("confirm EVM outbox: {error}")))
            }
            Err(error) => Err(HostError::Backend(format!("confirm EVM outbox: {error}"))),
        }
    }

    async fn evm_tx_inspect(
        &self,
        wallet: String,
        chain_name: String,
        outbox_id: String,
        context: Option<PetalRouteContext>,
    ) -> Result<EvmOutboxInspection, HostError> {
        let context = context.as_ref().ok_or_else(|| {
            HostError::Denied("Petal EVM outbox requires trusted Petal route context".into())
        })?;
        let origin = Self::petal_execution_origin(context)?;
        let service = self
            .tx_outbox
            .as_ref()
            .ok_or_else(|| HostError::Denied("EVM outbox is unavailable".into()))?;
        let entry = service
            .tx_engine
            .outbox
            .read(&wallet, &chain_name, &outbox_id)
            .map_err(|e| HostError::NotFound(format!("outbox {outbox_id}: {e}")))?;
        self.authorize_petal_outbox_owner(context, &wallet, &entry.staged)
            .await?;
        // Inspection is read-only, so it is scoped to the package rather than
        // to the route that staged the entry: a Petal's status route must be
        // able to reconcile what its execute route staged. Confirmation is
        // scoped the same way; see `evm_tx_confirm` for why.
        if !entry
            .staged
            .resolved_execution_origin()
            .same_package(&origin)
        {
            return Err(HostError::Denied(
                "outbox entry was not staged by this trusted Petal".into(),
            ));
        }
        let receipt = service
            .tx_engine
            .outbox
            .read_receipt(&wallet, &chain_name, &outbox_id)
            .map_err(|e| HostError::Backend(format!("read EVM outbox receipt: {e}")))?;
        // A same-nonce cancellation that may be signed or broadcast is not
        // visible in the status; report it, or the Petal sees an untouched
        // pending or sent entry.
        let state = match &receipt {
            Some(receipt) => receipt.outcome.clone(),
            None if entry.state != bloom_tx::outbox::OutboxState::Failed
                && bloom_tx::outbox::cancel_attempted(&entry) =>
            {
                "cancelling".to_owned()
            }
            // An older Bloom released this entry although it may be signed;
            // "failed" would invite a second payment.
            None if entry.state == bloom_tx::outbox::OutboxState::Failed
                && entry
                    .dir
                    .join(bloom_tx::outbox::SIGNING_UNKNOWN_FILE)
                    .exists() =>
            {
                "signing_unknown".to_owned()
            }
            None => entry.staged.status.to_string(),
        };
        let receipt_json = receipt
            .map(|receipt| serde_json::to_string(&receipt))
            .transpose()
            .map_err(|e| HostError::Backend(format!("encode EVM outbox receipt: {e}")))?;
        // A broadcast whose RPC reply was lost records its hash only in the
        // attempt marker; report it so the caller can still track the tx.
        let tx_hash = match entry.staged.tx_hash.clone() {
            Some(hash) => Some(hash),
            None => service
                .tx_engine
                .outbox
                .read_broadcast_attempt(&entry, bloom_tx::outbox::BroadcastAttemptKind::Confirm)
                .map_err(|e| HostError::Backend(format!("read EVM broadcast attempt: {e}")))?
                .map(|attempt| attempt.tx_hash),
        };
        Ok(EvmOutboxInspection {
            outbox_id,
            state,
            tx_hash,
            receipt_json,
        })
    }

    async fn chain_read(&self, req: ChainRequest) -> Result<ChainResponse, HostError> {
        let context = req.context.as_ref().ok_or_else(|| {
            HostError::Denied("Petal chain read requires trusted Petal route context".into())
        })?;
        Self::petal_execution_origin(context)?;
        let service = self
            .tx_outbox
            .as_ref()
            .ok_or_else(|| HostError::Denied("chain reads are unavailable".into()))?;
        let chain = service
            .chains
            .get(&req.chain)
            .ok_or_else(|| HostError::NotFound(format!("chain {}", req.chain)))?;
        let result_json = daemon_petal_chain_read(&chain, &req.method, &req.params_json).await?;
        Ok(ChainResponse { result_json })
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PetalEthCall {
    to: String,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    input: Option<String>,
}

async fn daemon_petal_chain_read(
    chain: &ChainClient,
    method: &str,
    params_json: &str,
) -> Result<String, HostError> {
    let params: Vec<serde_json::Value> = serde_json::from_str(params_json)
        .map_err(|e| HostError::Invalid(format!("chain params-json must be an array: {e}")))?;
    let result = match method {
        "eth_chainId" if params.is_empty() => format!(
            "0x{:x}",
            chain
                .chain_id()
                .await
                .map_err(|e| HostError::Backend(format!("chain id: {e}")))?
        ),
        "eth_getBalance" if matches!(params.len(), 1 | 2) => {
            require_latest_block_param(&params, 1)?;
            let address = parse_petal_address(&params[0], "eth_getBalance address")?;
            let balance = chain.balance(address).await.map_err(|e| match e {
                // Deterministic, not an outage: do not invite a retry.
                bloom_evm::ChainError::NoNativeAsset(_) => HostError::Invalid(e.to_string()),
                e => HostError::Backend(format!("native balance: {e}")),
            })?;
            format!("{balance:#x}")
        }
        "eth_getCode" if matches!(params.len(), 1 | 2) => {
            require_latest_block_param(&params, 1)?;
            let address = parse_petal_address(&params[0], "eth_getCode address")?;
            let code = chain
                .code(address)
                .await
                .map_err(|e| HostError::Backend(format!("contract code: {e}")))?;
            format!("0x{}", hex::encode(code))
        }
        "eth_call" if matches!(params.len(), 1 | 2) => {
            require_latest_block_param(&params, 1)?;
            let call: PetalEthCall = serde_json::from_value(params[0].clone())
                .map_err(|e| HostError::Invalid(format!("invalid eth_call request: {e}")))?;
            if call.data.is_some() && call.input.is_some() {
                return Err(HostError::Invalid(
                    "eth_call must not supply both data and input".into(),
                ));
            }
            let to = call
                .to
                .parse::<Address>()
                .map_err(|e| HostError::Invalid(format!("eth_call to address: {e}")))?;
            let mut tx = TransactionRequest::default().with_to(to);
            if let Some(from) = call.from {
                tx = tx.with_from(
                    from.parse::<Address>()
                        .map_err(|e| HostError::Invalid(format!("eth_call from address: {e}")))?,
                );
            }
            if let Some(value) = call.value {
                tx = tx.with_value(parse_petal_hex_quantity(&value, "eth_call value")?);
            }
            let input = call.data.or(call.input).unwrap_or_else(|| "0x".into());
            tx = tx.with_input(Bytes::from(parse_petal_hex_bytes(&input, "eth_call data")?));
            let bytes = chain
                .eth_call_at_block(tx, Some("latest"))
                .await
                .map_err(|e| HostError::Backend(format!("eth_call: {e}")))?;
            format!("0x{}", hex::encode(bytes))
        }
        "eth_getTransactionReceipt" => {
            let [hash_param] = params.as_slice() else {
                return Err(HostError::Invalid(
                    "eth_getTransactionReceipt takes a single transaction hash".into(),
                ));
            };
            let hash: alloy::primitives::B256 = hash_param
                .as_str()
                .ok_or_else(|| {
                    HostError::Invalid("eth_getTransactionReceipt hash must be a string".into())
                })?
                .parse()
                .map_err(|e| HostError::Invalid(format!("eth_getTransactionReceipt hash: {e}")))?;
            // The guest parses this response as raw JSON, so return the
            // receipt object (or null) without the string-quoting tail below.
            let receipt = chain
                .receipt_json(hash)
                .await
                .map_err(|e| HostError::Backend(format!("transaction receipt: {e}")))?;
            return serde_json::to_string(&receipt)
                .map_err(|e| HostError::Backend(format!("encode receipt: {e}")));
        }
        "eth_chainId" | "eth_getBalance" | "eth_getCode" | "eth_call" => {
            return Err(HostError::Invalid(format!(
                "invalid {method} parameters; only latest-block reads are allowed"
            )));
        }
        _ => {
            return Err(HostError::Denied(format!(
                "chain method {method} is not in the read-only allowlist"
            )));
        }
    };
    serde_json::to_string(&result)
        .map_err(|e| HostError::Backend(format!("encode chain response: {e}")))
}

fn require_latest_block_param(params: &[serde_json::Value], index: usize) -> Result<(), HostError> {
    if let Some(block) = params.get(index)
        && block.as_str() != Some("latest")
    {
        return Err(HostError::Denied(
            "only latest-block chain reads are allowed".into(),
        ));
    }
    Ok(())
}

fn parse_petal_address(value: &serde_json::Value, field: &str) -> Result<Address, HostError> {
    value
        .as_str()
        .ok_or_else(|| HostError::Invalid(format!("{field} must be a string")))?
        .parse::<Address>()
        .map_err(|e| HostError::Invalid(format!("{field}: {e}")))
}

fn parse_petal_hex_quantity(value: &str, field: &str) -> Result<U256, HostError> {
    if !value.starts_with("0x") || value.len() < 3 {
        return Err(HostError::Invalid(format!(
            "{field} must be a 0x-prefixed hex quantity"
        )));
    }
    value
        .parse::<U256>()
        .map_err(|e| HostError::Invalid(format!("{field}: {e}")))
}

fn parse_petal_hex_bytes(value: &str, field: &str) -> Result<Vec<u8>, HostError> {
    let Some(value) = value.strip_prefix("0x") else {
        return Err(HostError::Invalid(format!(
            "{field} must be canonical 0x-prefixed hex"
        )));
    };
    if !value.len().is_multiple_of(2) {
        return Err(HostError::Invalid(format!(
            "{field} must have an even number of hex digits"
        )));
    }
    hex::decode(value).map_err(|e| HostError::Invalid(format!("{field}: {e}")))
}

/// Recognize the one contract-call shape whose policy semantics Bloom can
/// verify without trusting Petal-authored labels: canonical ERC-20
/// `transfer(address,uint256)`. The transaction engine reconstructs the
/// calldata from these decoded fields and reads token metadata onchain before
/// classifying it as an ERC-20 transfer. Everything else remains a generic
/// contract call, as does any call when the node reports a chain id other
/// than the configured one.
fn decode_petal_erc20_transfer(
    request: &EvmTransactionRequest,
    spec_chain_id: u64,
    reported_chain_id: u64,
    requested_to: Address,
    requested_value: U256,
) -> Result<Option<(Address, U256)>, HostError> {
    if !requested_value.is_zero() {
        return Ok(None);
    }
    // The registry is read by chain, and the signature is for the id the
    // node reports. If the two disagree, a token curated for the configured
    // chain would be typed and priced under that chain's name while being
    // signed for another. Nothing here can say which chain is meant, so the
    // call stays generic with its bytes intact.
    if reported_chain_id != spec_chain_id {
        return Ok(None);
    }
    // The selector and ABI shape say what the call looks like, not what the
    // contract at `to` does with it. Any contract can answer `decimals()`,
    // return "USDC" from `symbol()`, and run something else entirely under
    // 0xa9059cbb. Typed treatment vouches for semantics, so it is only given
    // to a contract Bloom already knows is a token. Anything else stays a
    // generic call with its bytes intact - and is not validated below either,
    // because Bloom will not be rebuilding it.
    if bloom_tx::tx_engine::known_token(reported_chain_id, requested_to).is_none() {
        return Ok(None);
    }
    let calldata = parse_petal_hex_bytes(&request.data_hex, "data-hex")?;
    if !calldata.starts_with(&IERC20::transferCall::SELECTOR) {
        return Ok(None);
    }
    // A registered token runs `transfer` whatever follows its two words:
    // Solidity ignores trailing calldata. Left generic, a longer call would
    // move the same tokens to the same recipient while policy checked the
    // token contract in place of that recipient, so one extra byte would step
    // around the recipient rule the canonical call is held to. Only the exact
    // shape is typed; any other length under this selector is refused.
    if calldata.len() != IERC20::transferCall::SELECTOR.len() + 64 {
        return Err(HostError::Invalid(format!(
            "ERC-20 transfer calldata to a registered token must be exactly 68 bytes, not {}",
            calldata.len()
        )));
    }
    // The engine rebuilds the call from the decoded fields, so anything the
    // decoder tolerates and drops would be a silent payload change. Validate
    // the encoding, then require the re-encoding to reproduce the exact bytes:
    // dirty padding in the address word fails both checks instead of being
    // staged as a different transaction than the Petal handed over.
    let call = IERC20::transferCall::abi_decode_validate(&calldata)
        .map_err(|error| HostError::Invalid(format!("ERC-20 transfer calldata: {error}")))?;
    if call.abi_encode() != calldata {
        return Err(HostError::Invalid(
            "ERC-20 transfer calldata is not canonical: re-encoding the decoded \
             recipient and amount does not reproduce the supplied bytes"
                .into(),
        ));
    }
    Ok(Some((call.to, call.amount)))
}

/// Retain account-0 operation hashes exactly. Additional accounts bind the
/// entire parent (or stop target) KeyRef, not a guest slot or display path.
fn petal_scoped_identity(
    domain: &str,
    wallet: &str,
    lineage: &str,
    slot: &str,
    key: Option<&bloom_broker_api::KeyRef>,
) -> Result<blake3::Hash, HostError> {
    let legacy = format!("{domain}\0{wallet}\0{lineage}\0{slot}");
    let Some(key) = key else {
        return Ok(blake3::hash(legacy.as_bytes()));
    };
    let canonical =
        serde_jcs::to_vec(key).map_err(|error| HostError::Invalid(error.to_string()))?;
    let mut hash = blake3::Hasher::new();
    hash.update(b"bloom-numbered-petal-identity/v1\0");
    hash.update(&(legacy.len() as u64).to_be_bytes());
    hash.update(legacy.as_bytes());
    hash.update(&canonical);
    Ok(hash.finalize())
}

/// Used only to detect session-name collisions, never to authorize a key.
fn owner_account_number(key: &bloom_broker_api::KeyRef) -> Option<u32> {
    match &key.derivation {
        None => Some(0),
        Some(bloom_broker_api::DerivationRef::Bip39Multicurve { path, .. }) => path
            .strip_prefix("m/44'/60'/0'/0/")
            .or_else(|| {
                path.strip_prefix("m/44'/501'/")
                    .and_then(|rest| rest.strip_suffix("'/0'"))
            })
            .and_then(|number| number.parse().ok()),
        _ => None,
    }
}

fn petal_pending_request_matches(
    staged: &bloom_proto::StagedTx,
    request: &EvmTransactionRequest,
    origin: &bloom_proto::plan::ExecutionOrigin,
    requested_from: Address,
    requested_to: Address,
    requested_value: U256,
) -> bool {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(u128::MAX);
    // Scoped to the package, like confirm and inspection. A route that stages
    // the step another route already staged (Morpho's `confirm` restaging
    // after a lost outbox id) must find that entry, not stage a duplicate at
    // the next nonce that needs its own approval.
    staged.expires_ms > now_ms
        && staged.resolved_execution_origin().same_package(origin)
        && staged.from.parse::<Address>().ok() == Some(requested_from)
        && staged
            .to
            .as_deref()
            .and_then(|to| to.parse::<Address>().ok())
            == Some(requested_to)
        && staged.value_wei.parse::<U256>().ok() == Some(requested_value)
        // `evm_tx_stage` accepts only lowercase canonical hex, and the engine
        // stores calldata lowercase, so the strings compare exactly.
        && staged.data_hex == request.data_hex
        && request.nonce.is_none_or(|nonce| staged.nonce == nonce)
        && request
            .max_fee_per_gas
            .as_ref()
            .is_none_or(|fee| decimal_strings_equal(staged.max_fee_per_gas.as_deref(), fee))
        && request.max_priority_fee_per_gas.as_ref().is_none_or(|fee| {
            decimal_strings_equal(staged.max_priority_fee_per_gas.as_deref(), fee)
        })
}

fn decimal_strings_equal(stored: Option<&str>, requested: &str) -> bool {
    match (
        stored.and_then(|value| value.parse::<U256>().ok()),
        requested.parse::<U256>().ok(),
    ) {
        (Some(stored), Some(requested)) => stored == requested,
        _ => false,
    }
}

fn petal_outbox_outcome(
    tx_engine: &TxEngine,
    wallet: &str,
    chain: &str,
    outbox_id: &str,
    approval_requirement: Option<bloom_tx::ApprovalRequirement>,
) -> Result<EvmOutboxOutcome, HostError> {
    let entry = tx_engine
        .outbox
        .read(wallet, chain, outbox_id)
        .map_err(|e| HostError::Backend(format!("read staged EVM outbox: {e}")))?;
    let plan_md = std::fs::read_to_string(entry.dir.join("plan.md"))
        .map_err(|e| HostError::Backend(format!("read staged EVM plan: {e}")))?;
    let approval_required = approval_requirement.map(|requirement| ApprovalRequired {
        action_id: requirement.action_id,
        ceremony_url: requirement.ceremony_url,
        expires_ms: requirement.expires_ms,
    });
    Ok(EvmOutboxOutcome {
        outbox_id: outbox_id.into(),
        plan_md,
        approval_required,
    })
}

/// The refusal a Petal reports when policy denies a confirm, naming each
/// check that denied it. `policy denied` alone does not say whether the
/// recipient, the contract or an unacknowledged warning was the cause, so the
/// agent reading it has nothing to act on. The checks are the ones recorded
/// at staging, read back from the entry the engine just refused.
fn petal_policy_denial(tx_engine: &TxEngine, wallet: &str, chain: &str, outbox_id: &str) -> String {
    use bloom_proto::policy::PolicyOutcome;

    let mut refusal = String::from("confirm EVM outbox: policy denied");
    let Ok(entry) = tx_engine.outbox.read(wallet, chain, outbox_id) else {
        return refusal;
    };
    let checks = &entry.staged.policy_checks;
    // A hard deny refuses on its own; without one, the refusal came from
    // warnings the Petal did not acknowledge.
    let blocking = if checks.iter().any(|c| c.outcome == PolicyOutcome::Deny) {
        PolicyOutcome::Deny
    } else {
        PolicyOutcome::Warn
    };
    let causes: Vec<String> = checks
        .iter()
        .filter(|c| c.outcome == blocking)
        .map(|c| format!("{}: {}", c.rule, c.message))
        .collect();
    if !causes.is_empty() {
        refusal.push_str(": ");
        refusal.push_str(&causes.join("; "));
    }
    refusal
}

fn petal_http_transport_error(
    phase: &str,
    method: &str,
    url: &str,
    error: reqwest::Error,
) -> HostError {
    // URL userinfo, paths and queries can hold credentials, so the message
    // names only method and host. reqwest prints the URL from its own field,
    // which without_url() clears; the source chain (DNS, connect, TLS,
    // timeout) is appended as is and, in the pinned reqwest, carries no URL.
    let host = url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "<invalid url>".into());
    let error = error.without_url();
    let mut message = format!("http_fetch {phase}: {method} {host}: {error}");
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    HostError::Backend(message)
}

fn resolve_redirect_target(current_url: &str, location: &str) -> Result<String, HostError> {
    let base = url::Url::parse(current_url).map_err(|e| HostError::Invalid(format!("url: {e}")))?;
    base.join(location)
        .map(|url| url.to_string())
        .map_err(|e| HostError::Invalid(format!("redirect location: {e}")))
}

fn redirect_method(method: &str, status: u16) -> String {
    let upper = method.to_ascii_uppercase();
    if matches!(status, 301..=303) && upper != "GET" && upper != "HEAD" {
        "GET".into()
    } else {
        upper
    }
}

fn prepare_redirect_request(
    current_url: &str,
    next_url: &str,
    next_method: &str,
    headers: &mut Vec<(String, String)>,
    body: &mut Vec<u8>,
) -> Result<(), HostError> {
    let same_origin = same_origin(current_url, next_url)?;
    let bodyless = matches!(next_method, "GET" | "HEAD");
    if !same_origin {
        headers.clear();
        if !bodyless && !body.is_empty() {
            return Err(HostError::Denied(
                "cross-origin redirect would replay request body".into(),
            ));
        }
    }
    if bodyless {
        body.clear();
    }
    Ok(())
}

fn same_origin(a: &str, b: &str) -> Result<bool, HostError> {
    let a = url::Url::parse(a).map_err(|e| HostError::Invalid(format!("url: {e}")))?;
    let b = url::Url::parse(b).map_err(|e| HostError::Invalid(format!("url: {e}")))?;
    Ok(a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default())
}

fn audit_http_target(raw: &str) -> serde_json::Value {
    match url::Url::parse(raw) {
        Ok(url) => serde_json::json!({
            "scheme": url.scheme(),
            "host": url.host_str(),
            "port": url.port(),
        }),
        Err(_) => serde_json::json!({ "invalid": true }),
    }
}

fn default_machine_audit_history_path() -> PathBuf {
    let uid = rustix::process::geteuid().as_raw();
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(format!(
            "/Library/Application Support/BloomTriad/config/{uid}/machine-audit-history.json"
        ))
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from(format!("/etc/bloom/{uid}/machine-audit-history.json"))
    }
}

fn default_machine_checkpoint_path() -> PathBuf {
    if let Some(path) = std::env::var_os("BLOOM_MACHINE_AUDIT_CHECKPOINT_DIR") {
        return PathBuf::from(path);
    }
    let uid = rustix::process::geteuid().as_raw();
    #[cfg(target_os = "macos")]
    return PathBuf::from(format!(
        "/private/var/db/bloom/{uid}/machine/audit-checkpoints"
    ));
    #[cfg(not(target_os = "macos"))]
    PathBuf::from(format!("/var/lib/bloom/{uid}/machine/audit-checkpoints"))
}

fn default_authority_edge_history_path() -> PathBuf {
    if let Some(path) = std::env::var_os("BLOOM_AUTHORITY_EDGE_HISTORY") {
        return PathBuf::from(path);
    }
    let uid = rustix::process::geteuid().as_raw();
    #[cfg(target_os = "macos")]
    return PathBuf::from(format!(
        "/Library/Application Support/BloomTriad/config/{uid}/authority-edge-history.json"
    ));
    #[cfg(not(target_os = "macos"))]
    PathBuf::from(format!("/etc/bloom/{uid}/authority-edge-history.json"))
}

struct MachineAuditHeadProvider(Arc<AuditLog>);

impl MachineJournalHeadProvider for MachineAuditHeadProvider {
    fn verified_head(
        &self,
    ) -> Result<(u64, bloom_broker_api::Digest32), bloom_broker_api::ProtocolError> {
        if let Some(reason) = self.0.mutation_degradation() {
            return Err(bloom_broker_api::ProtocolError::new(
                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                format!("Machine audit journal is degraded: {reason}"),
            ));
        }
        let hash = self.0.head_hash();
        let hash = if hash.is_empty() {
            "00".repeat(32)
        } else {
            hash
        };
        Ok((self.0.sequence(), bloom_broker_api::Digest32::new(hash)?))
    }

    fn latch_mutations(&self, reason: String) {
        self.0.latch_mutations(reason);
    }
}

/// Opens Machine's authenticated audit journal and attaches it to the
/// Machine-to-Broker client before that client can dispatch an RPC.
pub fn attach_machine_authority_journal(
    home: &HomeDir,
    client: &MachineBrokerClient,
) -> Result<Arc<AuditLog>, DaemonError> {
    let identity = client.local_application_identity().ok_or_else(|| {
        DaemonError::Audit(
            "production Machine construction requires an authenticated application identity"
                .to_owned(),
        )
    })?;
    let audit_history_path = std::env::var_os("BLOOM_MACHINE_AUDIT_HISTORY")
        .map(PathBuf::from)
        .unwrap_or_else(default_machine_audit_history_path);
    let (audit_history, audit_history_error) =
        match AuditLog::load_root_trusted_history(&audit_history_path) {
            Ok(history) => (history, None),
            Err(error) => (
                Vec::new(),
                Some(format!(
                    "packaging-pinned Machine audit history is invalid: {error}"
                )),
            ),
        };
    let audit = AuditLog::open_signed_with_history(
        home.audit_path(),
        AuditIdentity::new(
            identity.service_id.as_str(),
            identity.application_key_id.as_str(),
            identity.signing_key,
        ),
        &audit_history,
    )
    .map_err(|error| DaemonError::Audit(error.to_string()))?;
    if let Some(reason) = audit_history_error {
        audit.latch_mutations(reason);
    }
    let audit = Arc::new(audit);
    #[cfg(feature = "triad-dev-harness")]
    let history_owner = if std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT").is_some() {
        rustix::process::geteuid().as_raw()
    } else {
        0
    };
    #[cfg(not(feature = "triad-dev-harness"))]
    let history_owner = 0;
    let attachment = bloom_machine_client::AuthorityEdgeHistory::load_trusted(
        default_authority_edge_history_path(),
        history_owner,
    )
    .map_err(|error| error.to_string())
    .and_then(|history| {
        client
            .attach_authority_journal_with_history(
                Arc::new(MachineAuditHeadProvider(audit.clone())),
                default_machine_checkpoint_path(),
                rustix::process::geteuid().as_raw(),
                history,
            )
            .map_err(|error| error.to_string())
    });
    if let Err(error) = attachment {
        audit.latch_mutations(format!(
            "Machine authority-edge checkpoint/history degradation: {error}"
        ));
    }
    Ok(audit)
}

#[derive(Clone)]
struct CanonicalBatchConfirmation {
    tx_engine: TxEngine,
    home_write_permit: Arc<HomeWritePermit>,
    chains: ChainRegistry,
    wallet_projections: Arc<dyn WalletProjectionReader>,
    wallets: Arc<WalletsHandler>,
    audit: Arc<AuditLog>,
}

fn batch_confirmation_result_json(
    result: Result<ConfirmBatchResult, TxEngineError>,
) -> Result<serde_json::Value, bloom_tx::tx_engine::BatchConfirmError> {
    match result {
        Ok(result) => Ok(serde_json::json!({
            "status": "succeeded",
            "operation_id": result.operation_id,
            "signer_receipt_digest": result.signer_receipt_digest,
            "broker_receipt_digest": result.broker_receipt_digest,
            "transactions": result.transactions.iter().map(|transaction| serde_json::json!({
                "chain": transaction.chain,
                "id": transaction.id,
                "status": transaction.status,
                "tx_hash": transaction.tx_hash,
            })).collect::<Vec<_>>(),
        })),
        Err(TxEngineError::ApprovalRequired(requirement)) => Ok(serde_json::json!({
            "status": "awaiting_ceremony",
            "action_id": requirement.action_id,
            "ceremony_url": requirement.ceremony_url,
            "ceremony_expires_at": requirement.expires_ms,
            "reason": requirement.reason,
        })),
        Err(error) => Err(error.into()),
    }
}

impl ipc::BatchConfirmationService for CanonicalBatchConfirmation {
    fn confirm_batch<'a>(
        &'a self,
        request: ipc::BatchConfirmIpcRequest,
    ) -> ipc::BatchConfirmFuture<'a> {
        Box::pin(async move {
            let max = bloom_tx::tx_engine::MAX_BATCH_CHILDREN;
            if !(1..=max).contains(&request.txs.len()) {
                return Err(format!("transaction batch must contain 1 to {max} children").into());
            }
            if request.account >= (1_u32 << 31) {
                return Err("account must be between 0 and 2147483647".to_owned().into());
            }
            let wallet_id = bloom_broker_api::Token::new(request.wallet.clone())
                .map_err(|error| format!("invalid wallet ID: {error}"))?;
            let projection = self
                .wallet_projections
                .get_wallet(&wallet_id)
                .await
                .map_err(|error| format!("load public wallet projection: {error}"))?;
            let mut targets = Vec::with_capacity(request.txs.len());
            let mut unique_refs = std::collections::BTreeSet::new();
            for reference in &request.txs {
                let (chain_name, id) = reference
                    .split_once(':')
                    .ok_or_else(|| format!("tx ref '{reference}' must be chain:id"))?;
                let chain_name = chain_name.trim();
                let id = id.trim();
                if chain_name.is_empty() || id.is_empty() {
                    return Err(format!(
                        "tx ref '{reference}' must include non-empty chain and id"
                    )
                    .into());
                }
                if !unique_refs.insert((chain_name.to_owned(), id.to_owned())) {
                    return Err(
                        format!("transaction batch contains duplicate ref '{reference}'").into(),
                    );
                }
                let map_refusal = |error: bloom_vfs::HandlerError| match error {
                    bloom_vfs::HandlerError::Refused(message) => {
                        bloom_tx::tx_engine::BatchConfirmError::Refused(message)
                    }
                    other => bloom_tx::tx_engine::BatchConfirmError::Failed(other.to_string()),
                };
                self.wallets
                    .require_outbox_account(&request.wallet, request.account, chain_name, id)
                    .await
                    .map_err(map_refusal)?;
                self.wallets
                    .require_outbox_petal_eligibility(&request.wallet, chain_name, id)
                    .await
                    .map_err(map_refusal)?;
                let chain = self
                    .chains
                    .get(chain_name)
                    .ok_or_else(|| format!("chain '{chain_name}' is not configured"))?;
                let policy = bloom_vfs::advisory_evm_policy(&projection, chain_name)
                    .map_err(|error| format!("derive key-free advisory policy: {error}"))?;
                targets.push(ConfirmBatchTarget {
                    chain_name: chain_name.to_owned(),
                    id: id.to_owned(),
                    chain,
                    policy,
                });
            }
            let override_warnings = targets.iter().all(|target| {
                request
                    .text
                    .trim()
                    .eq_ignore_ascii_case(target.policy.override_sentinel())
            });
            let request_bytes = serde_jcs::to_vec(&request)
                .map_err(|error| format!("canonicalize batch execution intent: {error}"))?;
            let payload_digest = bloom_tools::sha256_hex(&request_bytes);
            let operation_id = bloom_tools::sha256_hex(
                format!(
                    "bloom-machine-batch-confirm/v1\0{payload_digest}\0{}",
                    request_bytes.len()
                )
                .as_bytes(),
            );
            let correlation_id = format!("{operation_id}:{}", self.audit.sequence() + 1);
            self.audit
                .append(AuditRecord {
                    ts_ms: 0,
                    kind: "machine.effect.intent".into(),
                    wallet: Some(request.wallet.clone()),
                    chain: None,
                    data: serde_json::json!({
                        "operation": "tx.confirm_batch",
                        "operation_id": operation_id,
                        "correlation_id": correlation_id.clone(),
                        "payload_sha256": payload_digest,
                        "payload_size": request_bytes.len(),
                        "ordered_tx_refs": request.txs.clone(),
                    }),
                    prev: String::new(),
                    digest: String::new(),
                })
                .map_err(|error| {
                    format!("Machine audit unavailable before batch dispatch: {error}")
                })?;
            let result = self
                .tx_engine
                .confirm_batch(
                    &self.home_write_permit,
                    &request.wallet,
                    targets,
                    override_warnings,
                )
                .await;
            let projected = batch_confirmation_result_json(result);
            let (outcome, result_data) = match &projected {
                Ok(value) => ("ok", value.clone()),
                Err(error) => ("error", serde_json::json!({"error": error.to_string()})),
            };
            self.audit
                .append(AuditRecord {
                    ts_ms: 0,
                    kind: "machine.effect.result".into(),
                    wallet: Some(request.wallet),
                    chain: None,
                    data: serde_json::json!({
                        "operation": "tx.confirm_batch",
                        "correlation_id": correlation_id,
                        "outcome": outcome,
                        "result": result_data,
                    }),
                    prev: String::new(),
                    digest: String::new(),
                })
                .map_err(|error| {
                    format!("Machine audit unavailable after batch dispatch: {error}")
                })?;
            projected
        })
    }
}

/// The daemon's account-session seam: the session inventory and stop over
/// the local Petal key-state files plus the Broker edge. Listing, stat, and
/// `session.json` reads never call Broker. Installed Petals are dispatched
/// only through the root `petals/` mount, never per account.
struct AccountPetals {
    runner: bloom_petals::PetalRunner,
    key_state_root: PathBuf,
    broker: Option<MachineBrokerClient>,
}

impl AccountPetals {
    fn rendered_mount(state: &PetalKeyRequestState) -> String {
        state
            .petal_mount
            .clone()
            .unwrap_or_else(|| format!("unknown-{}", &state.scope.package_hash.as_str()[..12]))
    }

    /// A revocation status is terminal when the approval can no longer sign.
    fn terminal(status: &bloom_broker_api::ApprovalPublicStatus) -> bool {
        use bloom_broker_api::ApprovalLifecycleState::*;
        matches!(
            status.state,
            Revoked | Failed | Exhausted | Expired | Cancelled | Orphaned
        )
    }

    /// The states whose delegating parent is one of this account's family
    /// keys: a state whose parent belongs to another account's key never
    /// appears under this number.
    fn states_for(&self, account: &AccountPetalContext) -> Vec<(PathBuf, PetalKeyRequestState)> {
        DaemonPetalHost::petal_key_states_from_root(
            Some(&self.key_state_root),
            Some(&account.wallet),
        )
        .into_iter()
        .filter(|(_, state)| {
            let parent = state.scope.parent_key_ref.public_key_fingerprint.as_str();
            account.evm_fingerprint.as_deref() == Some(parent)
                || account.solana_fingerprint.as_deref() == Some(parent)
        })
        .collect()
    }

    /// The mount name whose installed package is exactly the scope's, when
    /// that package is still installed under some name.
    fn installed_mount_for(&self, state: &PetalKeyRequestState) -> Option<String> {
        let hash = state.scope.package_hash.as_str();
        self.runner
            .local_petal_mounts()
            .ok()?
            .into_iter()
            .find(|(_, mounted)| mounted == hash)
            .map(|(mount, _)| mount)
    }

    /// The truthful authority derivation, shared by the session document
    /// and the install guard: pending until the key exists, stopped once
    /// every revoked approval is terminal, replaced once the scoped package
    /// is no longer installed, expired at the accepted approval's expiry,
    /// else active. Unobserved approval completion stays pending and guarded.
    fn session_authority(&self, state: &PetalKeyRequestState) -> &'static str {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        if state.stopped.as_ref().is_some_and(|record| record.complete) {
            "stopped"
        } else if self.installed_mount_for(state).is_none() {
            "package_replaced"
        } else if state
            .authority_expires_at_ms
            .is_some_and(|expires| now_ms >= expires)
        {
            "expired"
        } else if matches!(
            state.status.as_str(),
            "failed" | "cancelled" | "expired" | "revoked" | "orphaned"
        ) {
            match state.status.as_str() {
                "cancelled" => "cancelled",
                "expired" => "expired",
                "revoked" => "revoked",
                "orphaned" => "orphaned",
                _ => "failed",
            }
        } else if state.status != "succeeded" {
            "pending"
        } else {
            "active"
        }
    }

    /// The mounted session paths an install of `package_hash` would leave
    /// behind: every state scoped to that package whose derived authority
    /// is still active, named the way the tree mounts them.
    fn active_session_slots(&self, package_hash: &str) -> Vec<String> {
        DaemonPetalHost::petal_key_states_from_root(Some(&self.key_state_root), None)
            .iter()
            .filter(|(_, state)| state.scope.package_hash.as_str() == package_hash)
            .filter(|(_, state)| matches!(self.session_authority(state), "active" | "pending"))
            .map(|(_, state)| {
                let number = match &state.scope.parent_key_ref.derivation {
                    Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                        profile,
                        path,
                        ..
                    }) => bloom_vfs::handlers::derivation_path_number(*profile, path),
                    _ => None,
                };
                format!(
                    "wallets/{}/{}/sessions/{}/{}",
                    state.scope.wallet_id.as_str(),
                    number.unwrap_or(0),
                    Self::rendered_mount(state),
                    state.key_slot
                )
            })
            .collect()
    }

    fn session_entry(
        &self,
        account: &AccountPetalContext,
        state: &PetalKeyRequestState,
    ) -> AccountSessionEntry {
        let owner = |family: &str, fingerprint: &str, path: Option<String>| {
            serde_json::json!({
                "family": family,
                "fingerprint": fingerprint,
                "path": path,
            })
        };
        let parent_fingerprint = state
            .scope
            .parent_key_ref
            .public_key_fingerprint
            .as_str()
            .to_owned();
        let parent_path = match &state.scope.parent_key_ref.derivation {
            Some(bloom_broker_api::DerivationRef::Bip39Multicurve { path, .. }) => {
                Some(path.clone())
            }
            _ => None,
        };
        let owner = if account.evm_fingerprint.as_deref() == Some(parent_fingerprint.as_str()) {
            owner("evm", &parent_fingerprint, parent_path)
        } else {
            owner("solana", &parent_fingerprint, parent_path)
        };
        let installed_mount = self.installed_mount_for(state);
        // Routes are meaningful only for the package the session was scoped
        // to: a mount name that now resolves to a different package says
        // nothing about this session's routes.
        let routes = installed_mount.as_deref().and_then(|mount| {
            self.runner
                .load_petal_route_index(mount)
                .ok()
                .map(|index| index.routes)
        });
        let expires_at_ms = state.authority_expires_at_ms;
        let signing_authority = self.session_authority(state);
        let routes_known = routes.is_some();
        let eligible_exact_routes = match (signing_authority, &routes) {
            ("stopped" | "expired", Some(routes)) => routes
                .iter()
                .filter_map(|route| {
                    let intent = route.install_metadata.sign_intent.as_deref()?;
                    state
                        .scope
                        .allowed_operation_classes
                        .iter()
                        .any(|class| class.as_str() == intent)
                        .then(|| route.route_id.clone())
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        let delegated = match &state.public_key {
            Some(public) => serde_json::json!({
                "key_ref": public.key_ref,
                "addresses": public.addresses,
            }),
            None => serde_json::Value::Null,
        };
        let approvals = state
            .reusable_approval_id
            .as_ref()
            .map(|id| vec![serde_json::json!(id.as_str())])
            .unwrap_or_default();
        let stop = state.stopped.as_ref().map(|record| {
            serde_json::json!({
                "at_ms": record.at_ms,
                "operation_id": record.operation_id.as_str(),
                "complete": record.complete,
                "approvals": record.approvals.iter().map(|status| serde_json::json!({
                    "approval_id": status.approval_id.as_str(),
                    "state": format!("{:?}", status.state),
                })).collect::<Vec<_>>(),
            })
        });
        let document = serde_json::json!({
            "schema": "bloom.session.v1",
            "petal": Self::rendered_mount(state),
            "key_slot": state.key_slot,
            "package_hash": state.scope.package_hash.as_str(),
            "installed_package_hash": installed_mount
                .and_then(|mount| self.runner.resolve_petal_mount(&mount).ok()),
            "owner": owner,
            "delegated": delegated,
            "scope_digest": state.scope_digest.as_str(),
            "operation_classes": state.scope.allowed_operation_classes
                .iter()
                .map(|class| class.as_str())
                .collect::<Vec<_>>(),
            "allowed_routes": state.scope.allowed_routes,
            "expires_at_ms": expires_at_ms,
            "approvals": approvals,
            "signing_authority": signing_authority,
            "freshness": account.freshness,
            "eligible_exact_routes": eligible_exact_routes,
            "routes_known": routes_known,
            "stop": stop,
        });
        AccountSessionEntry {
            petal_mount: Self::rendered_mount(state),
            key_slot: state.key_slot.clone(),
            document: serde_json::to_vec_pretty(&document).unwrap_or_else(|_| {
                b"{}
"
                .to_vec()
            }),
            stoppable: state.public_key.is_some(),
        }
    }
}

#[async_trait::async_trait]
impl AccountPetalMount for AccountPetals {
    fn sessions(
        &self,
        account: &AccountPetalContext,
    ) -> Result<Vec<AccountSessionEntry>, bloom_vfs::handler::HandlerError> {
        Ok(self
            .states_for(account)
            .iter()
            .map(|(_, state)| self.session_entry(account, state))
            .collect())
    }

    fn installed_package(&self, petal: &str) -> Option<String> {
        self.runner
            .store()
            .resolve_petal_owner(petal)
            .ok()
            .flatten()
    }

    fn package_confirms_outbox(&self, package_hash: &str) -> Option<bool> {
        self.runner.package_confirms_outbox(package_hash).ok()
    }

    async fn stop_session(
        &self,
        account: &AccountPetalContext,
        mount: &str,
        slot: &str,
    ) -> Result<(), bloom_vfs::handler::HandlerError> {
        let mut matching = self
            .states_for(account)
            .into_iter()
            .filter(|(_, state)| Self::rendered_mount(state) == mount && state.key_slot == *slot);
        let (path, state) = matching.next().ok_or_else(|| {
            bloom_vfs::handler::HandlerError::not_found(format!("sessions/{mount}/{slot}"))
        })?;
        if matching.next().is_some() {
            return Err(bloom_vfs::handler::HandlerError::invalid(
                "ambiguous session slot",
            ));
        }
        let Some(public) = &state.public_key else {
            return Err(bloom_vfs::handler::HandlerError::invalid(
                "session has no delegated key to stop",
            ));
        };
        if state.stopped.as_ref().is_some_and(|record| record.complete) {
            // Idempotent: the journaled operation already completed for
            // every approval this key had.
            return Ok(());
        }
        let broker = self.broker.as_ref().ok_or_else(|| {
            bloom_vfs::handler::HandlerError::backend(
                "Broker edge is unavailable to stop a session",
            )
        })?;
        let operation_hash = petal_scoped_identity(
            "bloom-session-stop/v1",
            &account.wallet,
            &state.scope.lineage_id,
            slot,
            (account.number > 0).then_some(&public.key_ref),
        )
        .map_err(|error| bloom_vfs::handler::HandlerError::invalid(error.to_string()))?;
        let operation_id = bloom_broker_api::OperationId::from_bytes(*operation_hash.as_bytes());
        let statuses = broker
            .revoke_approvals_for_key(bloom_broker_api::RevokeForKeyRequest {
                operation_id: operation_id.clone(),
                wallet_id: state.scope.wallet_id.clone(),
                key_ref: public.key_ref.clone(),
                reason: format!("owner stopped petal session {slot}"),
            })
            .await
            .map_err(|error| {
                bloom_vfs::handler::HandlerError::backend(format!(
                    "sealed_approval.revoke_for_key: {}: {}",
                    error.code.as_str(),
                    error.message
                ))
            })?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let complete = statuses.iter().all(Self::terminal);
        let mut next = state.clone();
        next.stopped = Some(SessionStopRecord {
            at_ms: now_ms,
            operation_id,
            approvals: statuses,
            complete,
        });
        DaemonPetalHost::write_petal_key_state(&path, &next)
            .map_err(|error| bloom_vfs::handler::HandlerError::backend(error.to_string()))?;
        if !complete {
            let non_terminal = next
                .stopped
                .as_ref()
                .map(|record| {
                    record
                        .approvals
                        .iter()
                        .filter(|status| !Self::terminal(status))
                        .map(|status| status.approval_id.as_str())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            return Err(bloom_vfs::handler::HandlerError::backend(format!(
                "approvals are not terminal yet: {}",
                non_terminal.join(", ")
            )));
        }
        Ok(())
    }
}

/// What a Petal's use of `wallet` does with its eligibility: go on when the
/// policy allows it, wait on a policy change, or fail with
/// [`eligibility_host_error`].
fn petal_eligibility_outcome(
    wallet: &str,
    eligibility: Result<bloom_machine_client::PetalEligibility, bloom_vfs::HandlerError>,
) -> Result<Option<bloom_machine_client::PendingPolicyUpdate>, HostError> {
    match eligibility.map_err(|error| eligibility_host_error(wallet, error))? {
        bloom_machine_client::PetalEligibility::Allowed(_) => Ok(None),
        bloom_machine_client::PetalEligibility::AwaitingPolicyApproval(pending) => {
            Ok(Some(pending))
        }
        // Not produced here: this request is proposed at any version.
        bloom_machine_client::PetalEligibility::ChangedSinceCreation(_) => Err(HostError::Denied(
            "wallet policy does not allow this Petal package".into(),
        )),
    }
}

/// The error a Petal gets when its wallet's policy could not be made to allow
/// it. What clears up on a retry goes back as a backend error whose message
/// the Petal shows the agent whole: a wait for the Petals chosen during
/// setup, or another command holding the wallet's policy for a moment. A
/// denial would reach the agent only as a refusal, and some Petals answer it
/// by asking the owner instead. Anything else is a denial.
fn eligibility_host_error(wallet: &str, error: bloom_vfs::HandlerError) -> HostError {
    if let Some(message) = bloom_vfs::handlers::wallets::default_policy_waiting_message(&error) {
        warn!(wallet = %wallet, reason = %message, "petal.default_policy_waiting");
        return HostError::Backend(message.to_owned());
    }
    if bloom_vfs::handlers::wallets::is_policy_coordination_busy(&error) {
        warn!(wallet = %wallet, reason = %error, "petal.policy_coordination_busy");
        return HostError::Backend(format!(
            "{}: another command is changing this wallet's policy; retry this operation in a few seconds",
            bloom_vfs::handlers::wallets::POLICY_COORDINATION_BUSY
        ));
    }
    HostError::Denied(error.to_string())
}

/// A wallet's setup resolved against the Petals installed now: what its
/// default policy allows. Machine's first Petal proposal and `bloom wallet
/// default-policy` both read a setup through [`chosen_petals`], so which
/// Petals count, and what each allows, is decided in one place.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ChosenPetals {
    /// Each chosen, installed Petal.
    pub installed: Vec<ChosenPetal>,
    /// The destinations every installed Petal's transactions need.
    pub destinations: Vec<bloom_broker_api::PolicyDestination>,
    /// Chosen Petals with no installed package, so not proposed: one may
    /// still be installing after Machine started, or have failed to.
    pub not_installed: Vec<String>,
}

/// A chosen Petal and the package installed for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenPetal {
    pub name: String,
    /// The installed package's hash, as the Petal store names it.
    pub hash: String,
    pub package: bloom_broker_api::Digest32,
}

/// Resolve a wallet's setup against `store`: each chosen Petal that is
/// installed, with its package, and the destinations it needs. A chosen
/// Petal that is not installed is listed in `not_installed`, so a proposal
/// waits for it rather than leave it out of the policy for good. Only the
/// Petals setup offers ([`bloom_proto::config::SETUP_PETALS`]) count. One
/// whose owner record cannot be read, or holds an invalid package hash,
/// fails the whole setup, so nothing is proposed.
pub fn chosen_petals(
    store: &PetalStore,
    chosen: &bloom_proto::config::WalletSetup,
) -> Result<ChosenPetals, HandlerError> {
    let mut petals = ChosenPetals::default();
    for name in chosen.petals.keys() {
        // Setup never offers these, so a config naming one, as only a hand
        // edit or a Petal since dropped from the catalog can, allows nothing
        // more; no release installs it, so waiting for it would never end.
        if !bloom_proto::config::SETUP_PETALS.contains(&name.as_str()) {
            warn!(petal = %name, "default_policy.petal_not_in_setup_ignored");
            continue;
        }
        let installed = store.resolve_petal_owner(name).map_err(|error| {
            warn!(petal = %name, %error, "petal.default_policy_owner_unreadable");
            HandlerError::backend(format!("read the installed {name} Petal: {error}"))
        })?;
        let Some(hash) = installed else {
            petals.not_installed.push(name.clone());
            continue;
        };
        let package = bloom_broker_api::Digest32::new(hash.clone()).map_err(|error| {
            HandlerError::backend(format!(
                "the installed {name} Petal has an invalid package hash: {error}"
            ))
        })?;
        petals
            .destinations
            .extend(default_policy_destinations(name));
        petals.installed.push(ChosenPetal {
            name: name.clone(),
            hash,
            package,
        });
    }
    Ok(petals)
}

/// What a wallet's first Petal proposal also allows, from its setup: the
/// packages and destinations [`chosen_petals`] resolves.
fn default_policy_setup(
    store: &PetalStore,
    chosen: &bloom_proto::config::WalletSetup,
) -> Result<bloom_vfs::handlers::DefaultPolicySetup, HandlerError> {
    let chosen = chosen_petals(store, chosen)?;
    Ok(bloom_vfs::handlers::DefaultPolicySetup {
        packages: chosen
            .installed
            .into_iter()
            .map(|petal| petal.package)
            .collect(),
        destinations: chosen.destinations,
        not_installed: chosen.not_installed,
    })
}

/// [`default_policy_setup`] for `wallet`, from the config on disk now, not a
/// copy taken when Machine started, so a setup saved since is the one
/// proposed. A config that cannot be read stops the proposal.
fn saved_default_policy_setup(
    store: &PetalStore,
    config_path: &std::path::Path,
    wallet: &str,
) -> Result<bloom_vfs::handlers::DefaultPolicySetup, bloom_vfs::HandlerError> {
    let config = Config::load(config_path).map_err(|error| {
        bloom_vfs::HandlerError::backend(format!(
            "read {wallet}'s setup before proposing its policy: {error}"
        ))
    })?;
    default_policy_setup(store, config.setup.wallet(wallet))
}

/// The fixed contracts a chosen Petal transacts with, as Broker policy
/// destinations. The table lives in Bloom's source, never in config, and a
/// test checks every entry is a valid destination, so none is dropped here.
pub fn default_policy_destinations(name: &str) -> Vec<bloom_broker_api::PolicyDestination> {
    bloom_proto::petal_destinations::for_petal(name)
        .iter()
        .filter_map(|destination| {
            Some(bloom_broker_api::PolicyDestination {
                chain: bloom_broker_api::Token::new(destination.chain.to_owned()).ok()?,
                destination: destination.destination.to_owned(),
            })
        })
        .collect()
}

/// All wired-up state the daemon owns. Cheap to clone (everything is
/// behind Arc/clone-safe inner types).
#[derive(Clone)]
pub struct Daemon {
    deployment_locks: Arc<deployment::DeploymentLocks>,
    pub home: HomeDir,
    pub config: Config,
    pub chains: ChainRegistry,
    pub tx_engine: TxEngine,
    pub home_write_permit: Option<Arc<HomeWritePermit>>,
    pub address_book: Arc<AddressBook>,
    pub audit: Arc<AuditLog>,
    /// The single authenticated Machine→Broker edge attached to `audit`.
    /// Command handlers must reuse this client rather than reopening the
    /// Machine journal and creating a second, stale in-memory head.
    pub machine_broker: Option<MachineBrokerClient>,
    pub wallet_projections: Arc<dyn WalletProjectionReader>,
    wallets: Arc<WalletsHandler>,
    pub vfs: Vfs,
    pub petals: PetalRunner,
    pub watch_registry: Arc<WatchRegistry>,
    pub watch_executor: Arc<WatchExecutor>,
    /// Update checker for newer GitHub releases. Construction loads its
    /// cached snapshot without making a network request; the 5-minute
    /// refresher starts only with [`Self::spawn_background_tasks`].
    pub update_checker: Arc<bloom_update::UpdateChecker>,
    /// Shutdown handles for spawned mempool subscription tasks. Dropping
    /// these signals each task to exit at its next iteration.
    pub mempool_shutdown: Arc<parking_lot::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>,
    /// Sessions an install must not strand, keyed by the installed package
    /// hash they scope to. Consumed by the install IPC command's guard.
    pub active_session_slots: Option<ipc::ActiveSessionSlots>,
    /// Shutdown handles for the bump scanner and the backends probe task.
    /// Sent on shutdown; safe even when no scanner / probe was spawned.
    pub bump_shutdown: Arc<parking_lot::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>,
    pub probe_shutdown: Arc<parking_lot::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>,
    /// Shutdown handle for the update-checker background refresher.
    /// `Daemon::shutdown` drains this alongside the other
    /// background-task shutdown channels.
    pub update_shutdown: Arc<parking_lot::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>>,
    /// Shared one-shot latch preventing duplicate audited boot refreshes when
    /// background task startup is requested more than once.
    pub wallet_projection_refresh_started: Arc<AtomicBool>,
    /// Read-only Solana clients by chain name. Read surfaces and the
    /// reconciler use this directly; the expiry sweeper uses it to prove a
    /// staged blockhash is genuinely past its validity window before
    /// terminalizing an entry.
    pub solana_chains: bloom_solana::SolanaChainRegistry,
}

/// Regular `*.json` records directly under a Petal ceremony projection root.
///
/// Symlinks are skipped for the same reason the mounted handlers refuse to
/// follow them: the projection roots are owner-readable, and a link planted
/// there must not redirect a Machine rewrite outside the cache.
fn ceremony_projection_records(root: &Path) -> Result<Vec<PathBuf>, DaemonError> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(DaemonError::Audit(format!(
                "list Petal ceremony projections {}: {error}",
                root.display()
            )));
        }
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| {
                DaemonError::Audit(format!(
                    "read Petal ceremony projection entry in {}: {error}",
                    root.display()
                ))
            })?
            .path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        if !std::fs::symlink_metadata(&path)
            .map(|metadata| metadata.file_type().is_file())
            .unwrap_or(false)
        {
            continue;
        }
        records.push(path);
    }
    records.sort();
    Ok(records)
}

/// Only a refusal proves no signature exists; a Petal may rebuild after
/// `Denied` but must keep its payload after `Backend`. The unknown outcome
/// carries no Broker text: Petal SDKs classify host errors by words such as
/// "denied" or "invalid", and it must never read as a refusal.
fn exact_signing_host_error(error: bloom_vfs::ExactSigningError) -> HostError {
    match error {
        bloom_vfs::ExactSigningError::Refused(reason) => HostError::Denied(reason),
        bloom_vfs::ExactSigningError::OutcomeUnknown(_) => {
            HostError::Backend("signing outcome unknown; it may already be signed".into())
        }
    }
}

/// Stop every durable Petal ceremony projection from advertising an owner
/// ceremony staged before this process started.
///
/// See [`PETAL_CEREMONY_INVALIDATED_STATUS`]. Records that already advertise
/// nothing — a derived key that succeeded, a payload already signed — are
/// authoritative Machine state and are left exactly as they are. A record this
/// build cannot parse is reported and left alone rather than deleted: Machine
/// must not destroy owner-visible state it does not understand.
fn invalidate_stale_ceremony_projections(cache_dir: &Path) -> Result<usize, DaemonError> {
    let mut invalidated = 0usize;

    for path in ceremony_projection_records(&cache_dir.join("petal-key-requests"))? {
        let state = match DaemonPetalHost::read_petal_key_state(&path) {
            Ok(Some(state)) => state,
            Ok(None) => continue,
            Err(error) => {
                let _ = error;
                warn!(
                    error_kind = "key_projection",
                    "petal.key_projection_unreadable"
                );
                continue;
            }
        };
        if state.schema != PETAL_KEY_STATE_SCHEMA || state.ceremony_url.is_none() {
            continue;
        }
        // `reusable_approval_id` is deliberately preserved: it names a durable
        // Broker approval, not the lost ceremony session, so the next Petal
        // key call can reconcile it and adopt an approval the owner completed.
        // Only when Broker no longer has it does that call stage a fresh one.
        let invalidated_state = PetalKeyRequestState {
            status: PETAL_CEREMONY_INVALIDATED_STATUS.into(),
            ceremony_url: None,
            ..state
        };
        DaemonPetalHost::write_petal_key_state(&path, &invalidated_state).map_err(|error| {
            DaemonError::Audit(format!(
                "invalidate Petal key projection {}: {error}",
                path.display()
            ))
        })?;
        invalidated += 1;
    }

    for path in ceremony_projection_records(&cache_dir.join("petal-signing-requests"))? {
        // A record that cannot be read is reported and skipped for the same
        // reason an unparseable one is: an owner-visible projection Machine
        // cannot interpret must not take the whole daemon down at startup.
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = error;
                warn!(
                    error_kind = "signing_projection",
                    "petal.signing_projection_unreadable"
                );
                continue;
            }
        };
        let projection: PetalSigningRequestProjection = match serde_json::from_slice(&bytes) {
            Ok(projection) => projection,
            Err(error) => {
                let _ = error;
                warn!(
                    error_kind = "signing_projection",
                    "petal.signing_projection_unreadable"
                );
                continue;
            }
        };
        if projection.schema != PETAL_SIGNING_STATE_SCHEMA || projection.ceremony_url.is_none() {
            continue;
        }
        // `approval_id` is deliberately preserved: the mounted handler
        // reconciles this record against Broker on every read, so a Broker
        // that did survive can restore the projection to an actionable state
        // with a URL it still resolves.
        let invalidated_projection = PetalSigningRequestProjection {
            status: PETAL_CEREMONY_INVALIDATED_STATUS.into(),
            ceremony_url: None,
            ceremony_expires_at_ms: None,
            ..projection
        };
        DaemonPetalHost::write_petal_signing_projection(&path, &invalidated_projection).map_err(
            |error| {
                DaemonError::Audit(format!(
                    "invalidate Petal signing projection {}: {error}",
                    path.display()
                ))
            },
        )?;
        invalidated += 1;
    }

    Ok(invalidated)
}

impl Daemon {
    /// Build the narrow Machine-local batch execution service used by the CLI
    /// IPC endpoint. No custody, approval verifier, or private signing object
    /// is captured; final bytes can only flow through `TxEngine`'s configured
    /// Broker batch route.
    pub fn batch_confirmation_service(
        &self,
    ) -> Result<Arc<dyn ipc::BatchConfirmationService>, String> {
        let home_write_permit = self.home_write_permit.clone().ok_or_else(|| {
            "batch confirmation is unavailable without the Machine home write permit".to_owned()
        })?;
        let service: Arc<dyn ipc::BatchConfirmationService> =
            Arc::new(CanonicalBatchConfirmation {
                tx_engine: self.tx_engine.clone(),
                home_write_permit,
                chains: self.chains.clone(),
                wallet_projections: self.wallet_projections.clone(),
                wallets: self.wallets.clone(),
                audit: self.audit.clone(),
            });
        // The same service backs `wallets/<wallet>/<n>/confirm-batch`, so a
        // mount and MCP reach what `bloom wallet confirm-batch` does. Weak:
        // the service holds the handler.
        let weak = Arc::downgrade(&service);
        self.wallets
            .set_batch_confirm(Arc::new(move |wallet, account, txs, text| {
                let service = weak.upgrade();
                Box::pin(async move {
                    let service = service
                        .ok_or_else(|| "batch confirmation service has stopped".to_owned())?;
                    let request = ipc::BatchConfirmIpcRequest {
                        wallet,
                        account,
                        txs,
                        text,
                    };
                    service.confirm_batch(request).await
                })
            }));
        Ok(service)
    }

    /// Build a fully-wired daemon from the home directory, materialising
    /// any missing subdirs as needed.
    #[cfg(any(test, debug_assertions, feature = "unsigned-audit-test-seam"))]
    pub fn from_home(home: HomeDir) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, None, None, None)
    }

    /// Build a daemon with a held home write permit. VFS write surfaces use
    /// this permit for TxEngine mutations; callers that omit it get a daemon
    /// suitable for reads/tests but not outbox writes.
    #[cfg(any(test, debug_assertions, feature = "unsigned-audit-test-seam"))]
    pub fn from_home_with_permit(
        home: HomeDir,
        permit: Arc<HomeWritePermit>,
    ) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, Some(permit), None, None)
    }

    /// Explicit key-free developer composition used by the debug CLI when an
    /// installed triad is absent. Release builds do not compile this entry
    /// point. It has no Broker client, signing path, custody path, legacy
    /// keystore, or legacy approval store.
    #[cfg(debug_assertions)]
    pub fn from_home_without_broker_for_debug(home: HomeDir) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, None, None, None)
    }

    /// Write-permitted counterpart to [`Self::from_home_without_broker_for_debug`]
    /// for Machine-owned state such as Petal installation and unsigned staging.
    #[cfg(debug_assertions)]
    pub fn from_home_with_permit_without_broker_for_debug(
        home: HomeDir,
        permit: Arc<HomeWritePermit>,
    ) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, Some(permit), None, None)
    }

    /// Build a Machine daemon whose signing and custody authority is provided
    /// exclusively by the Broker service boundary.
    pub fn from_home_with_broker(
        home: HomeDir,
        broker: MachineBrokerClient,
        provenance_catalog: bloom_broker_api::ProvenanceCatalog,
    ) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, None, Some(broker), Some(provenance_catalog))
    }

    pub fn from_home_with_permit_and_broker(
        home: HomeDir,
        permit: Arc<HomeWritePermit>,
        broker: MachineBrokerClient,
        provenance_catalog: bloom_broker_api::ProvenanceCatalog,
    ) -> Result<Self, DaemonError> {
        Self::from_home_inner(home, Some(permit), Some(broker), Some(provenance_catalog))
    }

    fn from_home_inner(
        home: HomeDir,
        home_write_permit: Option<Arc<HomeWritePermit>>,
        broker: Option<MachineBrokerClient>,
        provenance_catalog: Option<bloom_broker_api::ProvenanceCatalog>,
    ) -> Result<Self, DaemonError> {
        home.ensure()?;

        // Before anything can serve or scan these projections, retire the
        // ceremonies a previous run left advertised.
        let invalidated = invalidate_stale_ceremony_projections(&home.cache_dir())?;
        if invalidated > 0 {
            warn!(
                count = invalidated,
                status = PETAL_CEREMONY_INVALIDATED_STATUS,
                "petal.ceremony_projections_invalidated_on_start"
            );
        }
        let config_path = home.config_path();
        let config_existed = config_path.exists();
        let config = Config::load_or_init(&config_path)?;
        if config_existed {
            debug!(path = %config_path.display(), chains = config.chains.len(), default_chain = %config.default_chain, "config.loaded");
        } else {
            debug!(path = %config_path.display(), "config.initialised_default");
        }

        let mut clients: Vec<ChainClient> = Vec::new();
        for spec in config.chains.values() {
            match ChainClient::new(spec.clone()) {
                Ok(c) => clients.push(c),
                Err(error) => {
                    let _ = error;
                    warn!(chain = %spec.name, error_kind = "chain_configuration", "daemon.chain_skipped")
                }
            }
        }
        let chains = ChainRegistry::default();
        for c in clients {
            chains.add(c);
        }
        let paid_http_rpc_resolver: Arc<dyn PaidHttpChainRpcResolver> =
            Arc::new(ConfigPaidHttpRpcResolver::from_config(&config));
        let wallet_projections: Arc<dyn WalletProjectionReader> = Arc::new(
            CachedWalletProjectionReader::new(
                broker.clone(),
                FileProjectionStore::new(home.cache_dir().join("wallet-projections.json")),
            )
            .map_err(|error| {
                DaemonError::Audit(format!("Machine wallet projection cache: {error}"))
            })?
            .with_max_age(config.wallet_projection_max_age),
        );
        // Build per-chain mempool indexes + handlers from [mempool.<chain>]
        // config. Each entry creates an LRU index, a VFS handler, and
        // spawns a long-lived subscription task. Handles are kept in
        // `mempool_shutdown` and signaled when the daemon's
        // BackgroundTasks is dropped.
        let mut mempool_indexes: std::collections::BTreeMap<
            String,
            Arc<bloom_mempool::PendingTxIndex>,
        > = Default::default();
        let mut mempool_handlers: std::collections::BTreeMap<
            String,
            Arc<bloom_vfs::handlers::MempoolHandler>,
        > = Default::default();
        let mut mempool_shutdown: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();

        for (chain_name, mc) in &config.mempool {
            // Skip chains not in the registry — we warn but don't fail
            // because a stale config entry shouldn't tank daemon boot.
            if chains.get(chain_name).is_none() {
                warn!(chain = %chain_name, "daemon.mempool_skipped: chain not configured");
                continue;
            }

            // Resolve the provider before allocating any state, so an
            // unknown provider id doesn't leave a half-mounted handler.
            //
            // `generic_eth_subscribe` exists at the crate level but isn't
            // enabled here: it's hash-only, and without tx-body enrichment
            // via `eth_getTransactionByHash` (a follow-up) it would push
            // zeroed `from/nonce/fees/input` records into the index,
            // breaking by-address filtering and nonce-conflict detection.
            // The defensive `delivers_bodies()` check below would refuse
            // it anyway; refusing here at the match keeps the failure
            // mode obvious from the config surface.
            let provider: Arc<dyn bloom_mempool::MempoolProvider> = match mc.provider.as_str() {
                "alchemy" => Arc::new(bloom_mempool::providers::alchemy::AlchemyProvider::new(
                    mc.ws_url.clone(),
                )),
                other => {
                    warn!(
                        chain = %chain_name,
                        provider = %other,
                        "daemon.mempool_skipped: unknown or unsupported provider \
                         (only \"alchemy\" is currently enabled at the daemon layer; \
                         hash-only providers like generic_eth_subscribe are pending \
                         tx-body enrichment)"
                    );
                    continue;
                }
            };

            // Defence in depth: even though the match above only admits
            // body-delivering providers today, this guards against a
            // future provider being added to the match without honouring
            // the `delivers_bodies()` contract. A hash-only provider
            // would push zeroed records into the index and break
            // by-address filtering and nonce-conflict detection.
            if !provider.delivers_bodies() {
                warn!(
                    chain = %chain_name,
                    provider = %mc.provider,
                    "daemon.mempool_skipped: provider does not deliver full tx bodies; \
                     by-address index and nonce-conflict detection would be broken. \
                     Configure a body-delivering provider (e.g. \"alchemy\")."
                );
                continue;
            }

            // Clamp max_index_size = 0 → 1 so PendingTxIndex::new never
            // asserts. A zero value in config is almost certainly a mistake.
            let size = mc.max_index_size.max(1);
            if size != mc.max_index_size {
                warn!(
                    chain = %chain_name,
                    configured = mc.max_index_size,
                    "daemon.mempool_max_index_size_clamped_to_1"
                );
            }
            let idx = bloom_mempool::PendingTxIndex::new(size);
            let handler = Arc::new(bloom_vfs::handlers::MempoolHandler::new(
                chain_name.clone(),
                mc.provider.clone(),
                idx.clone(),
            ));
            mempool_indexes.insert(chain_name.clone(), idx.clone());
            mempool_handlers.insert(chain_name.clone(), handler.clone());

            // Spawning the stream needs a tokio runtime; mirror the
            // watch-executor pattern and only spawn when one is current.
            if tokio::runtime::Handle::try_current().is_ok() {
                let sink: Arc<dyn bloom_mempool::stream::MempoolSink> = handler.clone();
                let shutdown = bloom_mempool::stream::spawn(chain_name.clone(), provider, sink);
                mempool_shutdown.push(shutdown);
                debug!(chain = %chain_name, provider = %mc.provider, "daemon.mempool_spawned");
            } else {
                debug!(chain = %chain_name, "daemon.mempool_spawn_deferred: no tokio runtime");
            }
        }

        // The central outbox's idempotent identity map is Machine state, not
        // approval state. Keep it in a schema that cannot carry grants,
        // challenges, credentials, or signing secrets.
        let operation_index: Arc<dyn OperationIndex> = Arc::new(FileOperationIndex::new(
            home.root().join("operations/index.json"),
        ));
        let central = CentralOutbox::new(home.root().join("central_outbox"));
        let projection: Arc<dyn CentralOutboxProjection> =
            Arc::new(EvmOutboxProjection::new(central, operation_index.clone()));
        let outbox = Outbox::new_with_projection(home.outbox_dir(), projection)
            .map_err(|e| DaemonError::Outbox(e.to_string()))?;
        let mut tx_engine = TxEngine::new(outbox, config.stage_ttl.as_millis());
        match (&broker, &provenance_catalog) {
            (Some(broker), Some(catalog)) => {
                tx_engine = tx_engine
                    .with_triad_signing(broker.clone(), catalog.clone())
                    .map_err(|error| DaemonError::Audit(error.to_string()))?;
            }
            (None, None) => {}
            _ => {
                return Err(DaemonError::Audit(
                    "Broker client and installer provenance catalog must be configured together"
                        .into(),
                ));
            }
        }
        let exact_payload_signer = match (&broker, &provenance_catalog) {
            (Some(broker), Some(catalog)) => Some(BrokerExactPayloadSigner::new(
                broker.clone(),
                catalog.clone(),
            )),
            (None, None) => None,
            _ => unreachable!("Broker/catalog pairing validated above"),
        };
        // Wire ENS resolver into TxEngine when a mainnet-style chain is
        // configured. We pick the first chain with id 1 / 11155111 / 5 /
        // 17000 (the ENS canonical-registry chains) for resolution.
        let ens_client = pick_ens_client(&chains);
        if let Some(c) = ens_client.clone() {
            debug!("daemon.ens_resolver_wired");
            tx_engine = tx_engine.with_resolver(Arc::new(ens_resolver::EnsAdapter::new(c)) as _);
        } else {
            debug!("daemon.ens_resolver_skipped: no ENS-capable chain configured");
        }

        // Solana chains: construct a transfer engine per configured Solana
        // cluster, dispatching the same `chains/<chain>/outbox/...` route
        // family as EVM. The engine needs the Broker + provenance catalog
        // (the exact-signing seam); without them, Solana chains are not routed.
        let mut solana_engines: std::collections::BTreeMap<
            String,
            Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        > = std::collections::BTreeMap::new();
        // Mirrors EVM's `chains` registry: fed alongside `solana_engines` so
        // the reconciler spawned below (and anything else that needs a
        // read-only handle per Solana chain) doesn't have to reach back
        // through an engine to get one.
        let solana_chain_registry = bloom_solana::SolanaChainRegistry::new();
        // Read-only surfaces (balances, chain status) need only a valid
        // client, so every configured chain that builds enters the registry
        // even when custody is unavailable. Staging additionally needs the
        // Broker and the provenance catalog — the exact-signing seam — so a
        // transfer engine is built only when both are present. Keeping these
        // independent is what lets `status/chains/<chain>` and wallet balance
        // reads work on a daemon that cannot sign.
        for (name, spec) in &config.solana_chains {
            let client = match bloom_solana::SolanaClient::build(spec) {
                Ok(client) => client,
                Err(bloom_solana::SolanaRpcError::Invalid(error)) => {
                    return Err(DaemonError::SolanaConfig(error));
                }
                Err(e) => {
                    warn!(chain = %name, error = %e, "daemon.solana_chain_degraded");
                    continue;
                }
            };
            solana_chain_registry.add(client.clone());
            let (Some(broker), Some(catalog)) = (&broker, &provenance_catalog) else {
                debug!(chain = %name, "daemon.solana_reads_only");
                continue;
            };
            let signer = match bloom_solana_tx::signing::SolanaTransferSigner::from_catalog(
                broker.clone(),
                catalog,
            ) {
                Ok(signer) => signer,
                Err(e) => {
                    warn!(chain = %name, error = %e, "daemon.solana_signer_skipped");
                    continue;
                }
            };
            let outbox = bloom_solana_tx::outbox::SolanaOutbox::new(home.solana_outbox_dir())
                .map_err(|e| DaemonError::Outbox(e.to_string()))?;
            let engine = bloom_solana_tx::engine::SolanaTransferEngine::new(
                outbox,
                client,
                signer,
                name.clone(),
            );
            solana_engines.insert(name.clone(), Arc::new(engine));
        }
        // `solana_engines` itself is moved into the wallets handler below;
        // capture whether there's anything to reconcile before that happens.
        let has_solana_chains = !solana_engines.is_empty();

        let address_book_path = home.root().join("addressbook.toml");
        let address_book = match AddressBook::load(&address_book_path) {
            Ok(b) => {
                debug!(path = %address_book_path.display(), entries = b.entries.len(), "addressbook.loaded");
                b
            }
            Err(e) => {
                let _ = e;
                debug!(
                    error_kind = "address_book_load",
                    "addressbook.load_failed_using_empty"
                );
                AddressBook::default()
            }
        };
        let address_book_arc = Arc::new(address_book.clone());

        let audit_arc = match broker.as_ref() {
            Some(client) if client.local_application_identity().is_some() => {
                attach_machine_authority_journal(&home, client)
            }
            _ => {
                #[cfg(any(test, debug_assertions, feature = "unsigned-audit-test-seam"))]
                {
                    // Explicit nonproduction seam. Release builds do not
                    // compile an unsigned Machine journal constructor.
                    AuditLog::open(home.audit_path())
                        .map(Arc::new)
                        .map_err(|error| DaemonError::Audit(error.to_string()))
                }
                #[cfg(not(any(test, debug_assertions, feature = "unsigned-audit-test-seam")))]
                {
                    return Err(DaemonError::Audit(
                        "production Machine construction requires an authenticated application identity"
                            .to_owned(),
                    ));
                }
            }
        }?;
        let path_cache = Arc::new(PathCache::new());

        let watch_registry = Arc::new(
            WatchRegistry::new(home.watch_dir()).map_err(|e| DaemonError::Watch(e.to_string()))?,
        );
        let watch_executor = Arc::new(
            WatchExecutor::new(chains.clone(), watch_registry.clone(), home.clone())
                .with_audit(audit_arc.clone()),
        );

        let etherscan = config
            .etherscan
            .as_ref()
            .map(|c| match url::Url::parse(&c.api_url) {
                Ok(url) => {
                    debug!(api_url = %url, "daemon.etherscan_configured");
                    EtherscanClient::with_base_url(c.api_key.clone(), url)
                }
                Err(e) => {
                    let _ = e;
                    warn!(
                        error_kind = "etherscan_configuration",
                        "daemon.etherscan_url_invalid_using_default"
                    );
                    EtherscanClient::new(c.api_key.clone())
                }
            });
        if etherscan.is_none() {
            debug!("daemon.etherscan_skipped: no [etherscan] config");
        }
        let etherscan_arc = etherscan.map(Arc::new);

        let prices = PricesClient::new();

        // Wire the prices client into the policy USD-cap path. The trait
        // lives in bloom-tx; the adapter is in this crate so bloom-tx
        // doesn't pull reqwest+rustls.
        let price_oracle: DynPriceOracle =
            Arc::new(price_oracle::PricesOracle::new(prices.clone()));
        tx_engine = tx_engine.with_price_oracle(price_oracle.clone());

        // Wire mempool indexes into TxEngine (drives nonce-conflict
        // checks + cancel.tx targeting). Done before private-RPC
        // registration so any future ordering invariants hold.
        for (chain_name, idx) in &mempool_indexes {
            tx_engine.set_mempool_index(chain_name.clone(), idx.clone());
        }

        // Build per-chain private RPC providers from [private_rpc.<chain>].
        // We also stash each successfully-registered provider so the
        // backends probe task can call `health()` on them every 60s
        // and publish results into the StatusHandler.
        let mut private_rpc_probes: Vec<(String, Arc<dyn bloom_mempool::PrivateRpcProvider>)> =
            Vec::new();
        for (chain_name, rc) in &config.private_rpc {
            let Some(client) = chains.get(chain_name) else {
                warn!(chain = %chain_name, "daemon.private_rpc_skipped: chain not configured");
                continue;
            };
            let chain_id = client.spec().chain_id;
            if let Some(url) = &rc.mev_blocker_url {
                match bloom_mempool::providers::mev_blocker::MevBlockerProvider::new(url.clone()) {
                    Ok(p) => {
                        let arc_p: Arc<dyn bloom_mempool::PrivateRpcProvider> = Arc::new(p);
                        if let Err(e) = tx_engine.register_private_rpc(chain_id, arc_p.clone()) {
                            let _ = e;
                            warn!(chain = %chain_name, error_kind = "private_rpc_registration", "daemon.private_rpc_register_failed");
                        } else {
                            debug!(chain = %chain_name, provider = "mev_blocker", "daemon.private_rpc_registered");
                            private_rpc_probes.push((chain_name.clone(), arc_p));
                        }
                    }
                    Err(e) => {
                        let _ = e;
                        warn!(chain = %chain_name, error_kind = "private_rpc_configuration", "daemon.mev_blocker_init_failed")
                    }
                }
            }
            if let Some(url) = &rc.flashbots_url {
                match bloom_mempool::providers::flashbots::FlashbotsProvider::new(url.clone()) {
                    Ok(p) => {
                        let arc_p: Arc<dyn bloom_mempool::PrivateRpcProvider> = Arc::new(p);
                        if let Err(e) = tx_engine.register_private_rpc(chain_id, arc_p.clone()) {
                            let _ = e;
                            warn!(chain = %chain_name, error_kind = "private_rpc_registration", "daemon.private_rpc_register_failed");
                        } else {
                            debug!(chain = %chain_name, provider = "flashbots", "daemon.private_rpc_registered");
                            private_rpc_probes.push((chain_name.clone(), arc_p));
                        }
                    }
                    Err(e) => {
                        let _ = e;
                        warn!(chain = %chain_name, error_kind = "private_rpc_configuration", "daemon.flashbots_init_failed")
                    }
                }
            }
        }

        // Build the tiered revert decoder once and share it across every
        // handler that needs to attribute revert returndata. Builtin
        // decoders (Solidity Error/Panic) are always installed; the
        // Etherscan-driven ABI decoder is layered on top when an
        // Etherscan client is configured. Stages 4 and 5 (Openchain,
        // Heimdall) plug in by appending more decoders here.
        let mut decoder_chain = DecoderChain::new().with(boxed(BuiltinDecoder));
        debug!("revert.decoder.builtin_pushed");
        if let Some(es) = etherscan_arc.clone() {
            let abi_source: Arc<dyn AbiSource> = Arc::new(EtherscanAbiSource::new(es));
            decoder_chain = decoder_chain.with(boxed(EtherscanAbiDecoder::new(abi_source)));
            debug!("revert.decoder.etherscan_pushed");
        } else {
            debug!("revert.decoder.etherscan_skipped: no etherscan client");
        }
        decoder_chain = decoder_chain.with(boxed(OpenchainDecoder::default()));
        debug!("revert.decoder.openchain_pushed");
        #[cfg(feature = "bytecode-decompile")]
        {
            let bytecode_source: Arc<dyn bloom_revert::BytecodeSource> = Arc::new(
                bloom_revert::ChainRegistryBytecodeSource::new(chains.clone()),
            );
            let cache_dir = home.cache_dir().join("heimdall");
            decoder_chain = decoder_chain.with(boxed(
                bloom_revert::HeimdallDecompileDecoder::new(bytecode_source)
                    .with_cache_dir(cache_dir),
            ));
            debug!(cache_dir = %home.cache_dir().join("heimdall").display(), "revert.decoder.heimdall_pushed");
        }
        #[cfg(not(feature = "bytecode-decompile"))]
        debug!("revert.decoder.heimdall_skipped: feature 'bytecode-decompile' off");
        let decoder_chain = Arc::new(decoder_chain);

        // Seed initial mempool backend statuses from the handlers we just
        // built. Subsequent live updates come from the probe task below.
        let mut initial_mempool_statuses: std::collections::BTreeMap<String, MempoolBackendStatus> =
            std::collections::BTreeMap::new();
        for (chain_name, handler) in &mempool_handlers {
            initial_mempool_statuses.insert(
                chain_name.clone(),
                MempoolBackendStatus {
                    provider: handler.provider_id().to_string(),
                    subscribed: handler.is_subscribed(),
                    fallback_to: None,
                },
            );
        }

        // Construct the update checker here (before StatusHandler) so
        // the handler can wire its snapshot producer. Construction only
        // loads the on-disk cache; the network refresher is started by
        // `spawn_background_tasks` for long-lived daemon processes.
        let update_checker: Arc<bloom_update::UpdateChecker> = Arc::new(
            bloom_update::UpdateChecker::new(env!("CARGO_PKG_VERSION"), home.cache_dir())
                .map_err(|e| DaemonError::Audit(format!("update checker init: {e}")))?,
        );
        let update_checker_for_vfs = update_checker.clone();

        let status_handler = Arc::new(
            StatusHandler::with_backends(
                chains.clone(),
                tx_engine.clone(),
                audit_arc.clone(),
                Some(prices.clone()),
                Some(home.cache_dir().join("etherscan")),
                config
                    .etherscan
                    .as_ref()
                    .map(|c| !c.api_key.is_empty())
                    .unwrap_or(false),
                config.backends,
                home.root().to_path_buf(),
                SystemTime::now(),
                env!("CARGO_PKG_VERSION"),
                wallet_projections.clone(),
            )
            .with_ceremony_broker(broker.clone())
            .with_solana_chains(solana_chain_registry.clone())
            .with_mempool_statuses(initial_mempool_statuses)
            .with_update_snapshot_fn(Arc::new(move || {
                // Always produce a snapshot. The VFS renders the
                // fields that depend on a successful refresh
                // (latest, available, behind_by, release_url,
                // checked_at) as empty / "unknown" / 0 when the
                // in-memory snapshot is in the `Unknown` state
                // (e.g. fresh daemon, no cache file yet). The
                // `installed` field is always populated because it
                // is baked into the binary at compile time.
                //
                // `bloom_vfs::handlers::status::UpdateAvailable` is a
                // re-export of `bloom_update::UpdateAvailable`, so the
                // `available()` verdict passes through without a
                // three-arm match.
                let s = update_checker_for_vfs.snapshot();
                let available = s.available();
                let behind_by = s.behind_by();
                let bloom_update::UpdateSnapshot {
                    installed,
                    latest,
                    release_url,
                    checked_at,
                    status: _,
                    error_reason: _,
                } = s;
                Some(bloom_vfs::handlers::status::UpdateSnapshot {
                    installed,
                    latest,
                    available,
                    behind_by,
                    checked_at,
                    release_url,
                })
            })),
        );

        // Build the petals runtime: content-addressed store under
        // `~/.bloom/petals/store`, name registry under
        // `~/.bloom/petals/registry`, and a wasmtime engine. Petal
        // packages are exposed under `petals/`.
        let petals_root = home.root().join("petals");
        let petal_store = PetalStore::open(petals_root.join("store"))
            .map_err(|e| DaemonError::Audit(format!("petals store: {e}")))?;

        // A wallet's first Petal proposal also allows every installed Petal
        // its setup chose.
        let default_policy_packages: bloom_vfs::handlers::DefaultPolicyPackages = {
            // Read from disk on each call, not from the copy Machine loaded at
            // startup, and installed hashes resolved on each call too, so a
            // Petal update is picked up without a restart. A config that
            // cannot be read stops the proposal.
            let config_path = home.config_path();
            let store = petal_store.clone();
            Arc::new(move |wallet: &str| saved_default_policy_setup(&store, &config_path, wallet))
        };
        let wallets_handler = Arc::new(
            WalletsHandler::new(
                chains.clone(),
                tx_engine.clone(),
                address_book.clone(),
                wallet_projections.clone(),
                home.root().join("machine-policy-projections"),
            )
            .with_passkey_names_path(home.root().join("passkey-names.json"))
            .with_broker(broker.clone())
            .with_home_write_permit_opt(home_write_permit.clone())
            .with_mempool_indexes(mempool_indexes.clone())
            .with_solana(solana_engines)
            .with_solana_reads(solana_chain_registry.clone())
            .with_default_policy_packages(default_policy_packages),
        );
        let petal_registry = Arc::new(
            NameRegistry::open(petals_root.join("registry"))
                .map_err(|e| DaemonError::Audit(format!("petals registry: {e}")))?,
        );
        let petal_vm = PetalVm::new().map_err(|e| DaemonError::Audit(format!("petals vm: {e}")))?;
        let petals = PetalRunner::new(petal_store.clone(), petal_registry.clone(), petal_vm)
            .with_provenance_catalog(provenance_catalog.clone());
        let petal_vfs_host = Arc::new(LateVfsHost::new());
        let petal_app_host = DaemonPetalHost::new(petal_vfs_host.clone(), audit_arc.clone())
            .with_broker(broker.clone())
            .with_petal_runner(petals.clone())
            .with_wallets(wallets_handler.clone())
            .with_provenance_catalog(provenance_catalog.clone())
            .with_petal_key_state_root(home.cache_dir().join("petal-key-requests"))
            .with_petal_signing_state_root(home.cache_dir().join("petal-signing-requests"))
            .with_tx_outbox(PetalTxOutbox {
                tx_engine: tx_engine.clone(),
                chains: chains.clone(),
                wallet_projections: wallet_projections.clone(),
                address_book: address_book_arc.clone(),
                write_permit: home_write_permit.clone(),
            });
        let petal_app_host = Arc::new(petal_app_host);
        let petal_router = Arc::new(
            PetalRouter::new(petals.clone(), petal_app_host)
                .with_audit(audit_arc.clone())
                .with_runtime_petals(config.petals.runtime.clone())
                .map_err(|e| DaemonError::Audit(format!("petals runtime configuration: {e}")))?,
        );
        // Exactly one wallets handler exists and is mounted: the account
        // session seam (sessions and stop over the key-state files and the
        // Broker edge) is attached to it after both are built, rather than
        // cloning a second instance the Petal host would not see.
        let account_petals = Arc::new(AccountPetals {
            runner: petals.clone(),
            key_state_root: home.cache_dir().join("petal-key-requests"),
            broker: broker.clone(),
        });
        let active_session_slots: ipc::ActiveSessionSlots = {
            let guard = AccountPetals {
                runner: petals.clone(),
                key_state_root: home.cache_dir().join("petal-key-requests"),
                broker: None,
            };
            Arc::new(move |package_hash: &str| guard.active_session_slots(package_hash))
        };
        wallets_handler.set_account_petals(account_petals);
        debug!(root = %petals_root.display(), "daemon.petals_initialised");
        let petals_for_docs = petals.clone();
        let petals_doc_renderer: Arc<dyn Fn() -> Vec<u8> + Send + Sync> =
            Arc::new(move || render_installed_petals_doc(&petals_for_docs));

        // The central outbox handler is shared: `/outbox` serves it, and the
        // views pages read staged and recorded operations back through its own
        // trait so a page cannot drift from what `/outbox` reports.
        let central_outbox_handler = Arc::new(OutboxHandler::new(CentralOutbox::new(
            home.root().join("central_outbox"),
        )));
        // Cloned before the prices mount consumes the client.
        let views_prices = prices.clone();

        let petal_signing_requests = Arc::new(PetalSigningRequestsHandler::new(
            home.cache_dir().join("petal-signing-requests"),
            broker.clone(),
        ));
        let mut vfs_builder = Vfs::builder()
            .mount(
                "petal-key-requests",
                Arc::new(
                    PetalKeyRequestsHandler::new(home.cache_dir().join("petal-key-requests"))
                        .with_broker(broker.clone()),
                ) as _,
            )
            .mount(
                "petal-signing-requests",
                petal_signing_requests.clone() as _,
            )
            .mount("petals", petal_router as _)
            .mount(
                "chains",
                Arc::new(
                    ChainsHandler::new(chains.clone())
                        .with_etherscan(etherscan_arc.clone())
                        .with_ens(ens_client.clone())
                        .with_backends(config.backends)
                        .with_mempool_handlers(mempool_handlers.clone())
                        .with_revert_decoder(decoder_chain.clone()),
                ) as _,
            );

        vfs_builder = vfs_builder
            .mount("wallets", wallets_handler.clone() as _)
            .mount("tools", Arc::new(ToolsHandler::new()) as _)
            .mount(
                "requests",
                Arc::new(
                    RequestsHandler::new_projected(
                        home.root().to_path_buf(),
                        config.default_wallet.clone(),
                        wallet_projections.clone(),
                    )
                    .with_operation_index(operation_index.clone())
                    .with_exact_signer(exact_payload_signer.clone())
                    .with_paid_http_rpc_resolver(paid_http_rpc_resolver.clone()),
                ) as _,
            )
            .mount("status", status_handler.clone() as _)
            .mount(
                "docs",
                Arc::new(DocsHandler::new().with_petals_renderer(petals_doc_renderer)) as _,
            )
            .mount(
                "simulate",
                Arc::new(SimulateHandler::new(
                    chains.clone(),
                    address_book_arc.clone(),
                )) as _,
            )
            .mount(
                "watch",
                Arc::new(WatchHandler::new(
                    watch_registry.clone(),
                    watch_executor.clone(),
                    home.clone(),
                )) as _,
            )
            .mount("ens", Arc::new(EnsHandler::new(ens_client.clone())) as _)
            .mount("prices", Arc::new(PricesHandler::new(prices)) as _)
            // views/ — read-only HTML pages a person opens in a browser from
            // the mount. Observation only: it holds the public wallet
            // projection and the chain registry, and no write surface.
            .mount(
                "views",
                Arc::new(
                    ViewsHandler::new(
                        wallet_projections.clone(),
                        chains.clone(),
                        views_prices,
                        central_outbox_handler.clone(),
                    )
                    .with_address_book(address_book_arc.clone())
                    .with_solana_reads(solana_chain_registry.clone()),
                ) as _,
            )
            .mount("outbox", central_outbox_handler.clone() as _)
            .mount(
                "addressbook",
                Arc::new(
                    AddressBookHandler::open(&address_book_path)
                        .map_err(|e| DaemonError::Audit(e.to_string()))?,
                ) as _,
            );

        // /next.md — brutally-scoped next-action aggregator for agents.
        // Answers: what wallets need attention, what confirms are pending,
        // what risk data is stale.
        let next_wallet_projections = wallet_projections.clone();
        let next_wallet_tree = wallets_handler.clone();
        vfs_builder = vfs_builder.with_root_dynamic_async("next.md", move || {
            let projections = next_wallet_projections.clone();
            let wallet_tree = next_wallet_tree.clone();
            let petal_signing = petal_signing_requests.clone();
            async move {
                let packages = wallet_tree.clone();
                let installed = move |petal: &str| packages.installed_petal_package(petal);
                render_next_actions(
                    projections.as_ref(),
                    wallet_tree.as_ref(),
                    Some(petal_signing.as_ref()),
                    &installed,
                )
                .await
            }
        });

        let vfs = vfs_builder
            .with_audit(audit_arc.clone())
            .with_cache(path_cache)
            .build();
        petal_vfs_host.set(Arc::new(vfs.clone()));

        // Start the watch executor so any pre-existing specs on disk are
        // sampled and any new ones registered by the WatchHandler get
        // picked up on the next tick. Idempotent so repeat boots are safe.
        //
        // `tokio::spawn` (used internally by `start`) requires an active
        // runtime; the daemon may be constructed from a synchronous test
        // helper, so we only attempt to start if a runtime is currently
        // installed. Production paths (`#[tokio::main]` in the CLI, the
        // mount serve loop) always have one.
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Err(e) = watch_executor.start() {
                let _ = e;
                warn!(error_kind = "watch_executor", "watch.executor.start_failed");
            }
        } else {
            warn!("watch.executor.skipped: no tokio runtime; call Daemon::start_workers later");
        }

        // Spawn the bump scanner if any chain has a mempool index. The
        // scanner walks the outbox every 30s and emits `bump.tx` /
        // `cancel.tx` / `bump_advice.json` artefacts next to stuck txs.
        //
        // The canonical Broker policy has no Machine-local bump tuning.
        // Resolve wallet existence from the public projection and use the
        // scanner's explicit defaults; never reopen Machine-local policy state.
        let mut bump_shutdown: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
        if !mempool_indexes.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
            let shared_indexes: bloom_tx::bump_scanner::MempoolIndexes =
                Arc::new(parking_lot::RwLock::new(mempool_indexes.clone()));
            let basefee: Arc<dyn bloom_tx::bump_scanner::BasefeeProvider> =
                Arc::new(ChainBasefeeProvider {
                    chains: chains.clone(),
                });
            let cfg = bloom_tx::bump_scanner::BumpScannerConfig::default();
            let default_stuck_after = cfg.stuck_after;
            let default_overrun = cfg.basefee_overrun_pct;
            let projections_for_lookup = wallet_projections.clone();
            let wallet_policy: bloom_tx::bump_scanner::WalletPolicyLookup =
                Arc::new(move |wallet: &str| {
                    let projections = match projections_for_lookup.cached_wallets() {
                        Ok(projections) => projections,
                        Err(_) => {
                            return bloom_tx::bump_scanner::WalletPolicyProjection::Unavailable;
                        }
                    };
                    let Some(projection) = projections
                        .iter()
                        .find(|projection| projection.wallet.wallet_id.as_str() == wallet)
                    else {
                        return bloom_tx::bump_scanner::WalletPolicyProjection::Unknown;
                    };
                    // The canonical Broker policy intentionally has no
                    // Machine-local bump tuning, so authenticated projections
                    // use the scanner defaults while preserving freshness.
                    match projection.freshness {
                        bloom_machine_client::ProjectionFreshness::Fresh => {
                            bloom_tx::bump_scanner::WalletPolicyProjection::Current(
                                default_stuck_after,
                                default_overrun,
                            )
                        }
                        bloom_machine_client::ProjectionFreshness::Stale => {
                            bloom_tx::bump_scanner::WalletPolicyProjection::Stale(
                                default_stuck_after,
                                default_overrun,
                            )
                        }
                    }
                });
            let scanner = Arc::new(
                bloom_tx::bump_scanner::BumpScanner::new(
                    tx_engine.outbox.clone(),
                    shared_indexes,
                    basefee,
                    cfg,
                )
                .with_wallet_policy(wallet_policy)
                .with_audit(audit_arc.clone()),
            );
            let shutdown = scanner.spawn();
            bump_shutdown.push(shutdown);
            debug!("daemon.bump_scanner_spawned");
        }

        // Spawn the receipt reconciler: every ~15s it walks sent/ entries and
        // records each broadcast tx's mined outcome (success/reverted) as a
        // `receipt.json` sibling. The same-chain dependency gate and the bump
        // scanner read it. Runs regardless of mempool config.
        if tokio::runtime::Handle::try_current().is_ok() {
            let reconciler = Arc::new(bloom_tx::reconcile::Reconciler::new(
                tx_engine.outbox.clone(),
                chains.clone(),
                audit_arc.clone(),
            ));
            bump_shutdown.push(reconciler.spawn());
            debug!("daemon.reconciler_spawned");
        }

        // Spawn the Solana receipt reconciler, mirroring the EVM one above:
        // without this, a broadcast Solana transfer moves to `sent/` and
        // nothing ever polls `getSignatureStatuses` or writes `receipt.json`
        // for it — it stays "unconfirmed" from Bloom's perspective even
        // after it finalizes on-chain. Only spawned when at least one
        // Solana chain was actually admitted (mirrors the bump scanner's
        // `!mempool_indexes.is_empty()` gate above).
        if has_solana_chains && tokio::runtime::Handle::try_current().is_ok() {
            let solana_outbox =
                bloom_solana_tx::outbox::SolanaOutbox::new(home.solana_outbox_dir())
                    .map_err(|e| DaemonError::Outbox(e.to_string()))?;
            let solana_reconciler = Arc::new(bloom_solana_tx::reconcile::SolanaReconciler::new(
                solana_outbox,
                solana_chain_registry.clone(),
                audit_arc.clone(),
            ));
            bump_shutdown.push(solana_reconciler.spawn());
            debug!("daemon.solana_reconciler_spawned");
        }

        // Spawn the backends probe task. Every 60s it:
        //   * refreshes `status/backends/mempool` from the live handler state
        //   * calls `health()` on each registered private RPC and writes the
        //     result into `status/backends/private_rpc`.
        let mut probe_shutdown: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
        let probe_needed = !mempool_handlers.is_empty() || !private_rpc_probes.is_empty();
        if probe_needed && tokio::runtime::Handle::try_current().is_ok() {
            let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
            probe_shutdown.push(tx);
            let status_for_probe = status_handler.clone();
            let mempool_handlers_for_probe = mempool_handlers.clone();
            let probes = private_rpc_probes.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // `tokio::time::interval` fires its first `tick()` immediately;
                // consume that initial tick here so the loop body's "do work
                // then await tick" structure doesn't double-fire at boot
                // (probe → immediate-tick-returns → probe again).
                // The first iteration of the loop below still runs the probe
                // at boot — we just don't queue an immediate second pass.
                ticker.tick().await;
                loop {
                    // Refresh mempool snapshot from handler state.
                    let mut mempool_map: std::collections::BTreeMap<String, MempoolBackendStatus> =
                        std::collections::BTreeMap::new();
                    for (chain_name, h) in &mempool_handlers_for_probe {
                        mempool_map.insert(
                            chain_name.clone(),
                            MempoolBackendStatus {
                                provider: h.provider_id().to_string(),
                                subscribed: h.is_subscribed(),
                                fallback_to: None,
                            },
                        );
                    }
                    status_for_probe.replace_mempool_statuses(mempool_map);

                    // Probe private RPC health.
                    let mut health_map: std::collections::BTreeMap<
                        (String, String),
                        PrivateRpcBackendStatus,
                    > = std::collections::BTreeMap::new();
                    for (chain, provider) in &probes {
                        let probed_at = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let status = match provider.health().await {
                            Ok(bloom_mempool::HealthStatus::Healthy) => "healthy".to_string(),
                            Ok(bloom_mempool::HealthStatus::Degraded) => "degraded".to_string(),
                            Ok(bloom_mempool::HealthStatus::Unhealthy) => "unhealthy".to_string(),
                            Err(_) => "unhealthy".to_string(),
                        };
                        health_map.insert(
                            (chain.clone(), provider.id().to_string()),
                            PrivateRpcBackendStatus {
                                last_status: status,
                                last_probed_at: probed_at,
                            },
                        );
                    }
                    status_for_probe.replace_private_rpc_healths(health_map);

                    tokio::select! {
                        _ = &mut rx => return,
                        _ = ticker.tick() => {}
                    }
                }
            });
            debug!("daemon.backends_probe_spawned");
        }

        // `debug!`, not `info!`: the CLI builds a daemon in-process for
        // every `vfs cat`/`ls`, so at default verbosity this line would
        // print before each value and clutter agent/visual output.
        debug!(
            home = %home.root().display(),
            chains = ?config.chains.keys().collect::<Vec<_>>(),
            etherscan = etherscan_arc.is_some(),
            ens_resolver = ens_client.is_some(),
            heimdall = cfg!(feature = "bytecode-decompile"),
            "daemon.built"
        );

        Ok(Self {
            deployment_locks: Arc::new(deployment::DeploymentLocks::default()),
            home,
            config,
            chains,
            tx_engine,
            home_write_permit,
            address_book: address_book_arc,
            audit: audit_arc,
            machine_broker: broker,
            wallet_projections,
            wallets: wallets_handler,
            vfs,
            petals,
            watch_registry,
            watch_executor,
            update_checker,
            mempool_shutdown: Arc::new(parking_lot::Mutex::new(mempool_shutdown)),
            bump_shutdown: Arc::new(parking_lot::Mutex::new(bump_shutdown)),
            probe_shutdown: Arc::new(parking_lot::Mutex::new(probe_shutdown)),
            update_shutdown: Arc::new(parking_lot::Mutex::new(Vec::new())),
            wallet_projection_refresh_started: Arc::new(AtomicBool::new(false)),
            solana_chains: solana_chain_registry,
            active_session_slots: Some(active_session_slots),
        })
    }

    /// Return the daemon's single authenticated Machine→Broker edge.
    /// Clones share its transport ordering gate and attached audit provider;
    /// callers must not construct a second edge over the same Machine journal.
    pub fn broker_client(&self) -> Option<MachineBrokerClient> {
        self.machine_broker.clone()
    }

    /// Propose every package in `packages` and every destination in
    /// `destinations` together through the wallet's existing policy
    /// operation. `Allowed` means the policy allows all of them. Only the
    /// policy wallet creation installed is added to: once it has changed,
    /// nothing is proposed.
    pub async fn ensure_default_policy(
        &self,
        wallet: &str,
        packages: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<bloom_machine_client::PetalEligibility, bloom_vfs::HandlerError> {
        self.wallets
            .ensure_petal_packages_allowed(wallet, packages, destinations)
            .await
    }

    /// `wallet`'s policy once its retained proposals are reconciled, so a
    /// change the owner approved meanwhile commits: the change still waiting
    /// for the owner, or the current policy. The waiting change is this
    /// request's own only when it adds nothing else. Proposes nothing.
    pub async fn reconciled_wallet_policy(
        &self,
        wallet: &str,
        packages: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<bloom_vfs::handlers::ReconciledPolicy, bloom_vfs::HandlerError> {
        self.wallets
            .reconciled_policy(wallet, packages, destinations)
            .await
    }

    /// Idempotent: ensure background workers are running. Already
    /// invoked by [`from_home`] when a tokio runtime is available; call
    /// this after entering an async context if construction happened
    /// outside one.
    pub fn start_workers(&self) {
        if let Err(e) = self.watch_executor.start() {
            let _ = e;
            warn!(error_kind = "watch_executor", "watch.executor.start_failed");
        }
    }

    /// Stop background workers cleanly. Signals all spawned mempool
    /// subscription tasks, the bump scanner, the backends probe, and
    /// the update-checker refresher, then shuts down the watch
    /// executor's polling task. Safe to call multiple times.
    pub async fn shutdown(&self) {
        for s in self.mempool_shutdown.lock().drain(..) {
            let _ = s.send(());
        }
        for s in self.bump_shutdown.lock().drain(..) {
            let _ = s.send(());
        }
        for s in self.probe_shutdown.lock().drain(..) {
            let _ = s.send(());
        }
        for s in self.update_shutdown.lock().drain(..) {
            let _ = s.send(());
        }
        self.watch_executor.stop().await;
    }

    /// Convenience for the default home dir (`~/.bloom`).
    #[cfg(any(test, debug_assertions, feature = "unsigned-audit-test-seam"))]
    pub fn from_default_home() -> Result<Self, DaemonError> {
        let home = HomeDir::resolve("~/.bloom")?;
        Self::from_home(home)
    }

    /// Spawn long-lived background tasks: the update checker and the
    /// outbox expiry sweeper that runs every 60s and moves any pending
    /// entry past its `expires_ms` into `failed/` (fix #3). Caller keeps
    /// the returned [`BackgroundTasks`] alive; dropping it triggers
    /// graceful shutdown of the sweeper.
    ///
    /// Safe to call multiple times — each call spawns a fresh sweeper and
    /// returns its own handle, while the update refresher starts at most
    /// once per daemon. Short-lived CLI commands generally don't need
    /// these tasks; this is primarily for `bloom serve` and the in-process
    /// daemon used by integration tests.
    pub fn spawn_background_tasks(&self) -> BackgroundTasks {
        // Refresh public wallet projections only for a long-lived daemon.
        // The refresh is deliberately best-effort: cached projections and
        // Broker-independent VFS routes remain available while Broker is down.
        let projection_refresh = self
            .wallet_projection_refresh_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| {
                spawn_wallet_projection_refresh(self.wallet_projections.clone(), self.audit.clone())
            });

        // Only long-lived daemons poll GitHub. Most CLI commands construct
        // an in-process Daemon, so starting this in `from_home` would turn
        // every `vfs cat`/`ls` invocation into an immediate API request.
        let mut update_shutdown = self.update_shutdown.lock();
        if update_shutdown.is_empty() && !bloom_update::automatic_checks_disabled() {
            update_shutdown.push(Arc::clone(&self.update_checker).spawn_background());
            debug!("daemon.update_checker_spawned");
        } else if update_shutdown.is_empty() {
            debug!(
                env = bloom_update::DISABLE_AUTO_CHECK_ENV,
                "daemon.update_checker_disabled"
            );
        }
        drop(update_shutdown);

        let outbox = self.tx_engine.outbox.clone();
        let audit = self.audit.clone();
        // Solana staged transfers live in their own outbox root (same
        // directory tree, disjoint chain subdirectories) — `bloom_tx::Outbox`
        // above only ever walks EVM's. Best-effort construct a handle to it
        // here too, so a real (non-zero, see Fix D's `stage()` change)
        // Solana expiry actually gets swept instead of only ever being
        // computed and never acted on.
        let solana_outbox =
            match bloom_solana_tx::outbox::SolanaOutbox::new(self.home.solana_outbox_dir()) {
                Ok(o) => Some(o),
                Err(e) => {
                    warn!(error = %e, "daemon.solana_outbox_sweep_unavailable");
                    None
                }
            };
        // The sweep terminalizes entries from blockhash liveness, so it needs
        // the same read registry the reconciler uses.
        let solana_chains = self.solana_chains.clone();
        let (tx, mut rx) = watch::channel(false);
        let interval = Duration::from_secs(60);
        let background_span = tracing::Span::current();
        let handle = tokio::spawn(async move {
            // Once per start: an older Bloom may have moved possibly signed
            // entries to failed/; mark them so nobody retries them blindly.
            let marking = outbox.clone();
            match tokio::task::spawn_blocking(move || marking.mark_possibly_signed_failed()).await {
                Ok(Ok(marked)) => {
                    for entry in marked {
                        let staged = entry.staged;
                        warn!(id = %staged.id, wallet = %staged.wallet, chain = %staged.chain, nonce = staged.nonce, "outbox.failed_entry_signing_unknown");
                    }
                }
                Ok(Err(error)) => warn!(%error, "outbox.signing_unknown_scan_failed"),
                Err(error) => warn!(%error, "outbox.signing_unknown_scan_failed"),
            }
            // Tick at `interval`, but exit promptly when the cancel
            // channel flips. We use `tokio::select!` so a long sleep
            // doesn't delay shutdown.
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_millis())
                            .unwrap_or(0);
                        // The sweep waits for the outbox lifecycle file lock;
                        // keep that wait off the async worker.
                        let (sweep_outbox, sweep_audit) = (outbox.clone(), audit.clone());
                        let swept = tokio::task::spawn_blocking(move || {
                            run_expiry_sweep_once(&sweep_outbox, &sweep_audit, now_ms)
                        })
                        .await
                        .unwrap_or_else(|error| Err(error.to_string()));
                        match swept {
                            Ok(0) => tracing::trace!("outbox.sweep_expired.empty"),
                            Ok(n) => info!(swept = n, "outbox.sweep_expired"),
                            Err(error) => {
                                let _ = error;
                                warn!(error_kind = "expiry_sweep", "outbox.sweep_expired_failed")
                            },
                        }
                        if let Some(solana_outbox) = &solana_outbox {
                            let live_heights = solana_sweep_heights(&solana_chains).await;
                            let mut observed = std::collections::HashSet::new();
                            match solana_outbox.expired_pending(now_ms, &live_heights) {
                                Ok(entries) => for entry in entries {
                                    let Ok(Some(signature)) = solana_outbox.recorded_signature(&entry) else {
                                        continue;
                                    };
                                    let Some(client) = solana_chains.get(&entry.staged.chain) else {
                                        continue;
                                    };
                                    // Each probe searches transaction history. Only an
                                    // observation counts; absence never retires a signature.
                                    let probes = client.probe_signature_status_all_endpoints(&signature).await;
                                    if probes.iter().any(|probe| matches!(&probe.status, Ok(Some(_)))) {
                                        observed.insert((entry.staged.chain, signature));
                                    }
                                },
                                Err(error) => warn!(error = %error, "solana_outbox.sweep_signature_scan_failed"),
                            }
                            match run_solana_expiry_sweep_once(solana_outbox, &audit, now_ms, &live_heights, &observed) {
                                Ok(0) => tracing::trace!("solana_outbox.sweep_expired.empty"),
                                Ok(n) => info!(swept = n, "solana_outbox.sweep_expired"),
                                Err(e) => warn!(error = %e, "solana_outbox.sweep_expired_failed"),
                            }
                        }
                    }
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }.instrument(background_span));
        BackgroundTasks {
            cancel: tx,
            handle: Some(handle),
            projection_refresh,
        }
    }

    /// Mount this daemon's [`Vfs`] over NFS at `path`.
    ///
    /// Only available with `--features mount` on this crate (which in
    /// turn enables `bloom-mount/mount`). Requires that `path` exists
    /// and is an empty directory; the platform mount command is
    /// invoked synchronously, so on Linux the kernel NFS client must
    /// be available (`nfs-common` package).
    ///
    /// Returns a handle whose `unmount` runs the platform `umount`
    /// command and aborts the embedded server. Drop also triggers a
    /// best-effort cleanup so a panicked test doesn't leak a mount.
    #[cfg(feature = "mount")]
    pub async fn mount(
        &self,
        path: &std::path::Path,
    ) -> Result<bloom_mount::NfsMountHandle, bloom_mount::MountError> {
        bloom_mount::serve_nfs_with(self.vfs.clone(), configured_mount(&self.config, path)?).await
    }

    /// Mount through the installer-authorized fstab entry. This path uses a
    /// fixed loopback listener and delegates only the exact predeclared mount
    /// to the operating system's mount helper.
    #[cfg(feature = "mount")]
    pub async fn mount_from_fstab(
        &self,
        path: &std::path::Path,
        nfs_listen: std::net::SocketAddr,
    ) -> Result<bloom_mount::NfsMountHandle, bloom_mount::MountError> {
        bloom_mount::serve_nfs_from_fstab(
            self.vfs.clone(),
            bloom_mount::MountConfig {
                mount_path: path.to_path_buf(),
                nfs_listen,
                readonly: false,
            },
        )
        .await
    }
}

#[cfg(feature = "mount")]
fn configured_mount(
    config: &Config,
    path: &std::path::Path,
) -> Result<bloom_mount::MountConfig, bloom_mount::MountError> {
    let nfs_listen = config.nfs_listen_addr.parse().map_err(|error| {
        bloom_mount::MountError::Config(format!(
            "invalid nfs_listen_addr '{}': {error}",
            config.nfs_listen_addr
        ))
    })?;
    Ok(bloom_mount::MountConfig {
        mount_path: path.to_path_buf(),
        nfs_listen,
        readonly: false,
    })
}

/// The installed package hash of a Petal by name, and whether that package
/// confirms its own outbox entries.
type InstalledPetals = dyn Fn(&str) -> Option<(String, bool)> + Send + Sync;

async fn render_next_actions(
    projections: &dyn WalletProjectionReader,
    wallet_tree: &dyn Handler,
    petal_signing: Option<&PetalSigningRequestsHandler>,
    installed: &InstalledPetals,
) -> Vec<u8> {
    render_next_actions_with_timeout(
        projections,
        wallet_tree,
        petal_signing,
        installed,
        WALLET_PROJECTION_LIVE_TIMEOUT,
    )
    .await
}

/// Renders `/next.md`. `wallet_tree` is the handler mounted at `wallets/`.
async fn render_next_actions_with_timeout(
    projections: &dyn WalletProjectionReader,
    wallet_tree: &dyn Handler,
    petal_signing: Option<&PetalSigningRequestsHandler>,
    installed: &InstalledPetals,
    live_timeout: Duration,
) -> Vec<u8> {
    let mut md = String::from("# Next Actions\n\n");
    let live = tokio::time::timeout(live_timeout, projections.list_wallets()).await;
    let (wallets, wallet_projection_unavailable) = match live {
        Ok(Ok(wallets)) => (wallets, false),
        Ok(Err(_)) => (Vec::new(), true),
        Err(_) => match projections.cached_wallets() {
            Ok(wallets) => (wallets, false),
            Err(_) => (Vec::new(), true),
        },
    };

    if wallet_projection_unavailable {
        md.push_str("## Wallet Projections Unavailable\n\n");
        md.push_str(
            "Broker is offline and no cached public wallet projection is available. Authority operations remain fail-closed.\n\n",
        );
    }

    // Stale public projections remain readable but never authorize.
    let stale_wallets: Vec<String> = wallets
        .iter()
        .filter(|projection| {
            projection.freshness == bloom_machine_client::ProjectionFreshness::Stale
        })
        .map(|projection| projection.wallet.wallet_id.as_str().to_owned())
        .collect();
    if !stale_wallets.is_empty() {
        md.push_str("## Stale Wallet Projections\n\n");
        for wallet in &stale_wallets {
            md.push_str(&format!(
                "- `{wallet}`: cached public data is **stale**; signing and custody still require Broker\n"
            ));
        }
        md.push('\n');
    }

    if wallet_projection_unavailable {
        md.push_str("Outboxes and policy updates were not checked.\n");
    } else {
        let wallet_ids: Vec<String> = wallets
            .iter()
            .map(|projection| projection.wallet.wallet_id.as_str().to_owned())
            .collect();
        md.push_str(
            &render_pending_actions(
                wallet_tree,
                petal_signing,
                installed,
                &wallet_ids,
                live_timeout,
            )
            .await,
        );
        md.push_str(&render_wallet_paths(wallet_tree, &wallet_ids, live_timeout).await);
    }
    md.into_bytes()
}

struct HeldNow {
    balances: Vec<(String, String)>,
    errors: std::collections::BTreeMap<String, String>,
}

/// The account's nonzero balances and per-chain read errors from
/// `holdings.json`, or `None` when `holdings.json` cannot be read in time.
async fn held_now(
    tree: &dyn Handler,
    wallet: &str,
    account: &str,
    limit: Duration,
) -> Option<HeldNow> {
    let path = VfsPath::parse(&format!("/{wallet}/{account}/holdings.json")).ok()?;
    // Kept just above `holdings.json`'s 5 s per-chain cap so one slow chain
    // lands in `errors` instead of aborting the whole read.
    let read = tokio::time::timeout(limit.min(Duration::from_secs(6)), tree.read(&path)).await;
    let holdings: serde_json::Value = serde_json::from_slice(&read.ok()?.ok()?).ok()?;
    let balances = holdings["holdings"]
        .as_array()?
        .iter()
        .filter(|h| h["raw"].as_str() != Some("0"))
        .filter_map(|h| {
            Some((
                h["chain"].as_str()?.to_owned(),
                h["display"].as_str()?.to_owned(),
            ))
        })
        .collect();
    let errors = holdings
        .get("errors")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(chain, reason)| Some((chain.clone(), reason.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    Some(HeldNow { balances, errors })
}

/// The account's EVM and/or Solana addresses, read from `address.evm` and
/// `address.sol` so a reader of `next.md` never needs a separate read.
async fn account_addresses(
    tree: &dyn Handler,
    wallet: &str,
    account: &str,
    limit: Duration,
) -> Vec<String> {
    let cap = limit.min(Duration::from_secs(2));
    let mut out = Vec::new();
    for file in ["address.evm", "address.sol"] {
        if let Ok(path) = VfsPath::parse(&format!("/{wallet}/{account}/{file}"))
            && let Ok(Ok(bytes)) = tokio::time::timeout(cap, tree.read(&path)).await
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

/// Where each account's balances and outboxes are, so a reader of `next.md`
/// has real paths, addresses and balances without listing the tree first.
async fn render_wallet_paths(
    wallet_tree: &dyn Handler,
    wallet_ids: &[String],
    live_timeout: Duration,
) -> String {
    const SHOWN: usize = 8;
    let names = |path: String| async move {
        let path = VfsPath::parse(&path).ok()?;
        let listed = tokio::time::timeout(live_timeout, wallet_tree.list(&path)).await;
        Some(
            listed
                .ok()?
                .ok()?
                .into_iter()
                .filter(|entry| entry.kind == bloom_vfs::handler::EntryKind::Dir)
                .map(|entry| entry.name)
                .collect::<Vec<_>>(),
        )
    };
    let mut lines = String::new();
    let more = |hidden: usize, what: &str| match hidden {
        0 => String::new(),
        n => format!("- and {n} more; list `{what}`\n"),
    };
    // Rows first, then every account's balances and addresses at once: each
    // read is capped, so one slow chain costs the whole render that cap, not
    // a multiple of it.
    let mut rows = Vec::new();
    for wallet in wallet_ids.iter().take(SHOWN) {
        let accounts: Vec<String> = names(format!("/{wallet}"))
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|name| name.parse::<u32>().is_ok())
            .collect();
        for account in accounts.iter().take(SHOWN) {
            let chains = names(format!("/{wallet}/{account}/chains"))
                .await
                .unwrap_or_default();
            if !chains.is_empty() {
                rows.push((wallet, account.clone(), Some(chains)));
            }
        }
        let hidden = more(
            accounts.len().saturating_sub(SHOWN),
            &format!("wallets/{wallet}/"),
        );
        if !hidden.is_empty() {
            rows.push((wallet, hidden, None));
        }
    }
    let held = futures::future::join_all(rows.iter().map(|(wallet, account, chains)| async move {
        match chains {
            Some(_) => {
                let (h, addrs) = tokio::join!(
                    held_now(wallet_tree, wallet, account, live_timeout),
                    account_addresses(wallet_tree, wallet, account, live_timeout),
                );
                (h, addrs)
            }
            None => (None, Vec::new()),
        }
    }))
    .await;
    let mut shown_policy_wallet: Option<&str> = None;
    for ((wallet, account, chains), (held, addrs)) in rows.iter().zip(held) {
        let Some(chains) = chains else {
            lines.push_str(account);
            continue;
        };
        let show_policy = shown_policy_wallet != Some(wallet.as_str());
        shown_policy_wallet = Some(wallet.as_str());
        let root = format!("wallets/{wallet}/{account}");
        let addr_part = if addrs.is_empty() {
            String::new()
        } else {
            format!(" `{}`", addrs.join("`, `"))
        };
        let Some(held) = held else {
            if show_policy {
                lines.push_str(&format!(
                    "- `{wallet}` account `{account}`{addr_part}: policy `wallets/{wallet}/policy.json`; balances `{root}/holdings.json`; send `{root}/chains/<chain>/outbox/send.tx` on {}\n",
                    chains.join(", ")
                ));
            } else {
                lines.push_str(&format!(
                    "- `{wallet}` account `{account}`{addr_part}: balances `{root}/holdings.json`; send `{root}/chains/<chain>/outbox/send.tx` on {}\n",
                    chains.join(", ")
                ));
            }
            continue;
        };
        // Each funded chain with its balances and direct send.tx path, so the
        // agent can act without listing the tree or outbox first.
        if show_policy {
            lines.push_str(&format!(
                "- `{wallet}` account `{account}`{addr_part} (policy `wallets/{wallet}/policy.json`, balances `{root}/holdings.json`):\n"
            ));
        } else {
            lines.push_str(&format!(
                "- `{wallet}` account `{account}`{addr_part} (balances `{root}/holdings.json`):\n"
            ));
        }
        let mut funded = Vec::new();
        let mut failed = Vec::new();
        let mut empty = Vec::new();
        for chain in chains {
            if held.balances.iter().any(|(on, _)| on == chain) {
                funded.push(chain);
            } else if let Some(reason) = held.errors.get(chain) {
                failed.push((chain.as_str(), reason.as_str()));
            } else {
                empty.push(chain.as_str());
            }
        }
        for chain in funded {
            let mut here: Vec<&str> = held
                .balances
                .iter()
                .filter(|(on, _)| on == chain)
                .map(|(_, display)| display.as_str())
                .collect();
            if let Some(reason) = held.errors.get(chain) {
                here.push(reason.as_str());
            }
            lines.push_str(&format!(
                "  - {chain}: {}; send `{root}/chains/{chain}/outbox/send.tx`\n",
                here.join(", ")
            ));
        }
        for (chain, reason) in failed {
            let reason = if reason.is_empty() {
                "could not read"
            } else {
                reason
            };
            lines.push_str(&format!(
                "  - {chain}: {reason}; send `{root}/chains/{chain}/outbox/send.tx`\n",
            ));
        }
        if !empty.is_empty() {
            lines.push_str(&format!(
                "  - nothing held on {}; send `{root}/chains/<chain>/outbox/send.tx`\n",
                empty.join(", ")
            ));
        }
    }
    lines.push_str(&more(wallet_ids.len().saturating_sub(SHOWN), "wallets/"));
    if lines.is_empty() {
        String::new()
    } else {
        format!("\n## Wallets\n\n{lines}")
    }
}

/// Child directories of `wallets/<path>`. A missing path has none; any other
/// failure goes to `unreadable`, so next.md never reports it as empty.
async fn wallet_dirs(tree: &dyn Handler, path: &str, unreadable: &mut Vec<String>) -> Vec<String> {
    let listed = match VfsPath::parse(path) {
        Ok(parsed) => tree.list(&parsed).await,
        Err(error) => Err(HandlerError::invalid(error.to_string())),
    };
    match listed {
        Ok(entries) => entries
            .into_iter()
            .filter(|entry| entry.kind == EntryKind::Dir)
            .map(|entry| entry.name)
            .collect(),
        Err(HandlerError::NotFound(_)) => Vec::new(),
        Err(error) => {
            unreadable.push(format!("- `wallets/{path}/` could not be read: {error}\n"));
            Vec::new()
        }
    }
}

/// The Petal that staged `entry`, from the `execution_origin` in its
/// `intent.json`, and whether it can still confirm it. Solana and directly
/// staged entries have none.
async fn staging_petal(
    tree: &dyn Handler,
    installed: &InstalledPetals,
    entry: &str,
) -> Option<(String, bool)> {
    let path = VfsPath::parse(&format!("{entry}/intent.json")).ok()?;
    let intent: serde_json::Value = serde_json::from_slice(&tree.read(&path).await.ok()?).ok()?;
    let origin = serde_json::from_value(intent["execution_origin"].clone()).ok()?;
    bloom_vfs::handlers::outbox::staging_petal(&origin, installed)
}

/// One line for a pending outbox entry. `ceremony_url` is an owner
/// capability, so it stays in the challenge file.
async fn outbox_entry_line(tree: &dyn Handler, installed: &InstalledPetals, entry: &str) -> String {
    let read = match VfsPath::parse(&format!("{entry}/approval_challenge.json")) {
        Ok(path) => tree.read(&path).await,
        Err(error) => Err(HandlerError::invalid(error.to_string())),
    };
    let challenge: serde_json::Value = match read {
        Err(HandlerError::NotFound(_)) => {
            let confirm = match staging_petal(tree, installed, entry).await {
                Some((petal, false)) => {
                    return format!(
                        "- `wallets/{entry}/`: staged, not confirmed. {}\n",
                        bloom_vfs::handlers::outbox::restage_through(&petal)
                    );
                }
                Some((petal, true)) => format!(
                    "confirm {}",
                    bloom_vfs::handlers::outbox::through_staging_petal(&petal)
                ),
                None => "write `confirm` to its `confirm`".into(),
            };
            return format!(
                "- `wallets/{entry}/`: staged, not confirmed. Review its `plan.md`; {confirm} only if the owner still wants it, or write `cancel` to its `confirm` to discard it.\n"
            );
        }
        Err(error) => {
            return format!(
                "- `wallets/{entry}/`: its `approval_challenge.json` could not be read: {error}\n"
            );
        }
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
    };
    let field = |name: &str| challenge.get(name).and_then(|value| value.as_str());
    let retry_body = match challenge.get("retry_body") {
        Some(serde_json::Value::String(body)) => body.clone(),
        None | Some(serde_json::Value::Null) => "confirm".into(),
        Some(body) => body.to_string(),
    };
    // A Petal-staged entry retries through its Petal, which `next` names.
    let retry = match field("staged_by") {
        Some(_) => String::new(),
        None => format!(
            " `retry_path`: `{}`; `retry_body`: `{retry_body}`.",
            field("retry_path").unwrap_or("its `confirm`")
        ),
    };
    format!(
        "- `wallets/{entry}/`: owner approval `{}`. {}{retry} `ceremony_url` is in its `approval_challenge.json`.\n",
        field("state").unwrap_or("unknown"),
        field("next").unwrap_or(""),
    )
}

/// Lists each wallet's pending outbox entries and policy updates by walking
/// the `wallets/` routes an agent would list, then the Petal signing requests
/// that await the owner. A listing can omit an entry it cannot read, so the
/// empty case reports what was listed, not an all-clear.
async fn render_pending_actions(
    tree: &dyn Handler,
    petal_signing: Option<&PetalSigningRequestsHandler>,
    installed: &InstalledPetals,
    wallets: &[String],
    timeout: Duration,
) -> String {
    let (mut outbox, mut policy, mut unreadable) = (Vec::new(), Vec::new(), Vec::new());
    let mut signing = Vec::new();
    let scan = async {
        for wallet in wallets {
            let updates = format!("{wallet}/policy-updates/pending");
            for id in wallet_dirs(tree, &updates, &mut unreadable).await {
                // Reading `status.json` reconciles a cancelled, expired or
                // failed ceremony out of `pending/`.
                let read = match VfsPath::parse(&format!("{updates}/{id}/status.json")) {
                    Ok(path) => tree.read(&path).await,
                    Err(error) => Err(HandlerError::invalid(error.to_string())),
                };
                match read.map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes)) {
                    Ok(Ok(status)) if status["state"] != "pending" => {}
                    Ok(Ok(_)) => policy.push(format!(
                        "- `wallets/{updates}/{id}/`: awaits the owner's approval. Read its `status.json`.\n"
                    )),
                    Ok(Err(error)) => unreadable.push(format!(
                        "- `wallets/{updates}/{id}/status.json` could not be parsed: {error}\n"
                    )),
                    Err(HandlerError::NotFound(_)) => {}
                    Err(error) => unreadable.push(format!(
                        "- `wallets/{updates}/{id}/status.json` could not be read: {error}\n"
                    )),
                }
            }
            for account in wallet_dirs(tree, wallet, &mut unreadable).await {
                if account.parse::<u32>().is_err() {
                    continue;
                }
                let chains = format!("{wallet}/{account}/chains");
                for chain in wallet_dirs(tree, &chains, &mut unreadable).await {
                    let pending = format!("{chains}/{chain}/outbox/pending");
                    for id in wallet_dirs(tree, &pending, &mut unreadable).await {
                        outbox.push(
                            outbox_entry_line(tree, installed, &format!("{pending}/{id}")).await,
                        );
                    }
                }
            }
        }
        // `ceremony_url` is an owner capability, so it stays in the record.
        let awaiting = match petal_signing {
            Some(requests) => requests.awaiting_owner().await,
            None => Ok(Vec::new()),
        };
        match awaiting {
            Ok(requests) => {
                for (name, request) in requests {
                    match request {
                        Ok(request) if request.status == "awaiting_owner_approval" => {
                            signing.push(format!(
                                "- `petal-signing-requests/{name}`: `{}` on wallet `{}` awaits the owner's approval. `ceremony_url` is in that file.\n",
                                request.operation_class, request.wallet,
                            ));
                        }
                        Ok(_) => {}
                        Err(error) => unreadable.push(format!(
                            "- `petal-signing-requests/{name}` could not be read: {error}\n"
                        )),
                    }
                }
            }
            Err(error) => unreadable.push(format!(
                "- `petal-signing-requests/` could not be read: {error}\n"
            )),
        }
    };
    if tokio::time::timeout(timeout, scan).await.is_err() {
        unreadable.push(format!(
            "- The check stopped after {}s; list `outbox/pending/` and `policy-updates/pending/` directly.\n",
            timeout.as_secs_f32()
        ));
    }
    let mut md = String::new();
    for (title, lines) in [
        ("Pending Outbox Entries", outbox),
        ("Pending Policy Updates", policy),
        ("Pending Petal Signing Requests", signing),
        ("Not Checked", unreadable),
    ] {
        if !lines.is_empty() {
            md.push_str(&format!("## {title}\n\n{}\n", lines.concat()));
        }
    }
    if md.is_empty() {
        md.push_str(
            "No outbox entry, policy update or Petal signing request is listed as pending.\n",
        );
    }
    md
}

fn run_expiry_sweep_once(
    outbox: &bloom_tx::outbox::Outbox,
    audit: &AuditLog,
    now_ms: u128,
) -> Result<usize, String> {
    // A sweep with nothing to expire changes nothing, so an idle tick is not
    // journaled; otherwise every tick would grow the audit journal forever.
    if outbox
        .expired_pending(now_ms)
        .map_err(|error| error.to_string())?
        .is_empty()
    {
        return Ok(0);
    }
    let intent = serde_json::json!({
        "operation": "tx.outbox.sweep_expired",
        "cutoff_ms": now_ms.to_string(),
        "scope": "all_pending_machine_outbox_entries",
    });
    let operation_id =
        bloom_tools::sha256_hex(&serde_jcs::to_vec(&intent).map_err(|error| error.to_string())?);
    let correlation_id = format!("{operation_id}:{}", audit.sequence() + 1);
    audit
        .append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.intent".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "operation_id": operation_id,
                "correlation_id": correlation_id,
                "details": intent,
            }),
            prev: String::new(),
            digest: String::new(),
        })
        .map_err(|error| format!("Machine audit unavailable before expiry sweep: {error}"))?;
    let swept = outbox.sweep_expired(now_ms);
    let result = match &swept {
        Ok(count) => serde_json::json!({"outcome": "completed", "swept": count}),
        Err(error) => serde_json::json!({"outcome": "error", "error": error.to_string()}),
    };
    audit
        .append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.result".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "operation": "tx.outbox.sweep_expired",
                "correlation_id": correlation_id,
                "result": result,
            }),
            prev: String::new(),
            digest: String::new(),
        })
        .map_err(|error| format!("Machine audit unavailable after expiry sweep: {error}"))?;
    swept.map_err(|error| error.to_string())
}

/// Live heights for the expiry sweep: a Solana entry may only be terminally
/// expired when every configured endpoint has finalized past the blockhash
/// window. Chains where any endpoint lags or cannot answer report their
/// lowest height or none, so their entries are retained this tick rather
/// than judged by the wall estimate.
async fn solana_sweep_heights(
    chains: &bloom_solana::SolanaChainRegistry,
) -> std::collections::HashMap<String, u64> {
    let mut live_heights = std::collections::HashMap::new();
    for name in chains.list_names() {
        let Some(client) = chains.get(&name) else {
            continue;
        };
        match client.finalized_block_height_all_endpoints().await {
            Ok(height) => {
                live_heights.insert(name, height);
            }
            Err(error) => {
                warn!(chain = %name, error = %error, "solana_outbox.sweep_height_unavailable")
            }
        }
    }
    live_heights
}

/// Solana sibling of [`run_expiry_sweep_once`]: same audit-wrapped shape,
/// over `bloom_solana_tx::outbox::SolanaOutbox` instead of EVM's
/// `bloom_tx::outbox::Outbox` (Fix D, PLAN-SOLANA-PR-FIXES.md).
fn run_solana_expiry_sweep_once(
    outbox: &bloom_solana_tx::outbox::SolanaOutbox,
    audit: &AuditLog,
    now_ms: u128,
    live_block_heights: &std::collections::HashMap<String, u64>,
    observed: &std::collections::HashSet<(String, String)>,
) -> Result<usize, String> {
    // As for EVM: an idle tick changes nothing and is not journaled.
    if outbox
        .sweep_targets(now_ms, live_block_heights, observed)
        .map_err(|error| error.to_string())?
        .is_empty()
    {
        return Ok(0);
    }
    let intent = serde_json::json!({
        "operation": "solana_tx.outbox.sweep_expired",
        "cutoff_ms": now_ms.to_string(),
        "live_block_heights": live_block_heights.len(),
        "scope": "all_pending_machine_solana_outbox_entries",
    });
    let operation_id =
        bloom_tools::sha256_hex(&serde_jcs::to_vec(&intent).map_err(|error| error.to_string())?);
    let correlation_id = format!("{operation_id}:{}", audit.sequence() + 1);
    audit
        .append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.intent".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "operation_id": operation_id,
                "correlation_id": correlation_id,
                "details": intent,
            }),
            prev: String::new(),
            digest: String::new(),
        })
        .map_err(|error| {
            format!("Machine audit unavailable before Solana expiry sweep: {error}")
        })?;
    let swept = outbox.sweep_expired_with_statuses(now_ms, live_block_heights, observed);
    let result = match &swept {
        Ok(count) => serde_json::json!({"outcome": "completed", "swept": count}),
        Err(error) => serde_json::json!({"outcome": "error", "error": error.to_string()}),
    };
    audit
        .append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.result".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "operation": "solana_tx.outbox.sweep_expired",
                "correlation_id": correlation_id,
                "result": result,
            }),
            prev: String::new(),
            digest: String::new(),
        })
        .map_err(|error| format!("Machine audit unavailable after Solana expiry sweep: {error}"))?;
    swept.map_err(|error| error.to_string())
}

fn spawn_wallet_projection_refresh(
    projections: Arc<dyn WalletProjectionReader>,
    audit: Arc<AuditLog>,
) -> JoinHandle<()> {
    let background_span = tracing::Span::current();
    tokio::spawn(
        async move {
            if let Err(error) = refresh_wallet_projections_once(projections.as_ref(), &audit).await
            {
                let _ = error;
                warn!(
                    error_kind = "wallet_projection_refresh",
                    "Machine wallet projection refresh failed"
                );
            }
        }
        .instrument(background_span),
    )
}

struct WalletProjectionRefreshAudit<'a> {
    audit: &'a AuditLog,
    correlation_id: String,
    finished: bool,
}

impl WalletProjectionRefreshAudit<'_> {
    fn append_result(&self, result: serde_json::Value) -> Result<(), String> {
        self.audit
            .append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.result".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({
                    "operation": "machine.wallet_projection.boot_refresh",
                    "correlation_id": self.correlation_id,
                    "result": result,
                }),
                prev: String::new(),
                digest: String::new(),
            })
            .map(|_| ())
            .map_err(|error| format!("Machine audit unavailable after wallet refresh: {error}"))
    }

    fn finish(mut self, result: serde_json::Value) -> Result<(), String> {
        // A failed durable result append must remain visible as degradation;
        // do not let Drop disguise it with a second write attempt.
        self.finished = true;
        self.append_result(result)
    }
}

impl Drop for WalletProjectionRefreshAudit<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let result = serde_json::json!({
            "outcome": "cancelled",
            "error": "wallet projection refresh was cancelled before completion",
        });
        if let Err(error) = self.append_result(result) {
            let _ = error;
            warn!(
                error_kind = "projection_cancellation_audit",
                "Machine wallet projection cancellation audit failed"
            );
        }
    }
}

async fn refresh_wallet_projections_once(
    projections: &dyn WalletProjectionReader,
    audit: &AuditLog,
) -> Result<(), String> {
    refresh_wallet_projections_once_with_timeout(projections, audit, WALLET_PROJECTION_LIVE_TIMEOUT)
        .await
}

async fn refresh_wallet_projections_once_with_timeout(
    projections: &dyn WalletProjectionReader,
    audit: &AuditLog,
    live_timeout: Duration,
) -> Result<(), String> {
    let operation_id = bloom_tools::sha256_hex(b"machine.wallet_projection.boot_refresh/v1");
    let correlation_id = format!("{operation_id}:{}", audit.sequence() + 1);
    audit
        .append(AuditRecord {
            ts_ms: 0,
            kind: "machine.effect.intent".into(),
            wallet: None,
            chain: None,
            data: serde_json::json!({
                "operation_id": operation_id,
                "correlation_id": correlation_id,
                "details": {
                    "operation": "machine.wallet_projection.boot_refresh",
                    "broker_method": "wallet.list_public",
                    "projection": "wallet-projections.json",
                },
            }),
            prev: String::new(),
            digest: String::new(),
        })
        .map_err(|error| format!("Machine audit unavailable before wallet refresh: {error}"))?;
    let refresh_audit = WalletProjectionRefreshAudit {
        audit,
        correlation_id,
        finished: false,
    };
    let refreshed = match tokio::time::timeout(live_timeout, projections.list_wallets()).await {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(_) => Err(format!(
            "wallet projection live refresh exceeded {}ms",
            live_timeout.as_millis()
        )),
    };
    let result = match &refreshed {
        Ok(wallets) => serde_json::json!({
            "outcome": "refreshed",
            "wallet_count": wallets.len(),
        }),
        Err(error) => serde_json::json!({
            "outcome": "error",
            "error": error.to_string(),
        }),
    };
    refresh_audit.finish(result)?;
    refreshed.map(|_| ())
}

/// Handle to background tasks owned by a running [`Daemon`]. Drop to
/// signal shutdown; the spawned tasks read the watch and exit at the
/// next tick. Holding this past daemon lifetime keeps the sweeper alive.
pub struct BackgroundTasks {
    cancel: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
    projection_refresh: Option<JoinHandle<()>>,
}

impl BackgroundTasks {
    /// Trigger graceful shutdown and wait for the sweeper task to exit.
    pub async fn shutdown(mut self) {
        let _ = self.cancel.send(true);
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
        if let Some(h) = self.projection_refresh.take() {
            let _ = h.await;
        }
    }
}

impl Drop for BackgroundTasks {
    fn drop(&mut self) {
        // Best-effort fire-and-forget cancel. If the runtime is still up
        // the task will see the flip and exit; if the runtime is being
        // torn down, abort the join handle to avoid a leak.
        let _ = self.cancel.send(true);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        // An audited projection refresh may already have written its intent.
        // Detach it instead of aborting so it can still append the matching
        // result while the runtime remains alive. Long-lived callers must use
        // `shutdown` to await completion before tearing the runtime down.
        let _ = self.projection_refresh.take();
    }
}

/// Pick an ENS-capable chain client from the registry. Prefers chain id 1
/// (mainnet); falls back to Sepolia / Goerli / Holesky.
/// Adapter that reads the current basefee for a chain via the
/// registered RPC pool. Used by the bump scanner's stuck-tx trigger.
struct ChainBasefeeProvider {
    chains: ChainRegistry,
}

#[async_trait::async_trait]
impl bloom_tx::bump_scanner::BasefeeProvider for ChainBasefeeProvider {
    async fn basefee_wei(&self, chain: &str) -> Option<u128> {
        let client = self.chains.get(chain)?;
        let fh = client.fee_history(1).await.ok()?;
        fh.base_fee_per_gas.last().copied()
    }
}

#[derive(Debug, Clone)]
struct ConfigPaidHttpRpcResolver {
    by_chain_id: std::collections::BTreeMap<u64, Vec<String>>,
}

impl ConfigPaidHttpRpcResolver {
    fn from_config(config: &Config) -> Self {
        let by_chain_id = config
            .chains
            .values()
            .filter_map(|spec| {
                let urls = http_rpc_urls(spec);
                (!urls.is_empty()).then_some((spec.chain_id, urls))
            })
            .collect();
        Self { by_chain_id }
    }
}

impl PaidHttpChainRpcResolver for ConfigPaidHttpRpcResolver {
    fn http_rpc_urls_for_chain_id(&self, chain_id: u64) -> Vec<String> {
        self.by_chain_id.get(&chain_id).cloned().unwrap_or_default()
    }
}

fn http_rpc_urls(spec: &ChainSpec) -> Vec<String> {
    let mut endpoints = spec.endpoints();
    endpoints.sort_by_key(|endpoint| std::cmp::Reverse(endpoint.weight));
    endpoints
        .into_iter()
        .map(|endpoint| endpoint.url)
        .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
        .collect()
}

fn pick_ens_client(chains: &ChainRegistry) -> Option<EnsClient> {
    for name in chains.list_names() {
        let Some(c) = chains.get(&name) else {
            continue;
        };
        let id = c.spec().chain_id;
        if matches!(id, 1 | 5 | 11155111 | 17000) {
            debug!(chain = %name, chain_id = id, "ens.picker.matched");
            return Some(EnsClient::mainnet(c));
        }
    }
    debug!("ens.picker.no_match: no chain with id 1/5/11155111/17000 configured");
    None
}

fn render_installed_petals_doc(petals: &PetalRunner) -> Vec<u8> {
    match petals.installed_petal_discovery() {
        Ok(installed) => render_petal_discovery_markdown(&installed),
        Err(error) => {
            let _ = error;
            warn!(
                error_kind = "petal_docs_render",
                "daemon.petals_docs_render_failed"
            );
            format!(
                "# Installed Petals\n\n\
                 Bloom could not read the installed Petal manifests: `{error}`\n"
            )
            .into_bytes()
        }
    }
}

fn render_petal_discovery_markdown(installed: &[bloom_petals::package::PetalDiscovery]) -> Vec<u8> {
    let mut markdown = String::from(
        "# Installed Petals\n\n\
         This file is generated from the immutable `petal.toml` manifests of \
         the Petals installed in this Bloom home.\n\n",
    );
    if installed.is_empty() {
        markdown.push_str("No Petals are currently installed.\n");
        return markdown.into_bytes();
    }

    for petal in installed {
        let summary = petal
            .summary
            .as_deref()
            .map(|summary| summary.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|summary| !summary.is_empty())
            .unwrap_or_else(|| "No consent summary was declared.".to_string());
        let capabilities = if petal.capabilities.is_empty() {
            "none".to_string()
        } else {
            petal
                .capabilities
                .iter()
                .map(|capability| format!("`{capability}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        markdown.push_str(&format!(
            "## `{name}`\n\n\
             - Directory: `petals/{name}/`\n\
             - Summary: {summary}\n\
             - Declared capabilities: {capabilities}\n\
             - Package documentation: `petals/{name}/README.md`\n\n",
            name = petal.name,
        ));
    }
    markdown.into_bytes()
}

#[cfg(test)]
mod tests {
    #[test]
    fn http_audit_target_omits_credentials_and_path() {
        let target = super::audit_http_target(
            "https://user:password@example.com/path-secret?key=query-secret",
        );
        assert_eq!(
            target,
            serde_json::json!({"scheme":"https", "host":"example.com", "port":null})
        );
        assert_eq!(
            super::audit_http_target("invalid-secret"),
            serde_json::json!({"invalid":true})
        );
    }

    use super::*;
    use bloom_broker_api::{MachineBrokerRequest, MachineBrokerResponse, MachineBrokerService};
    use bloom_vfs::VfsPath;
    use bloom_vfs::handler::Entry;
    use bloom_vfs::handler::Handler;

    #[test]
    fn safe_petal_review_mapping_rejects_class_substitution() {
        let petal_review_payload = |operation, claim, action| {
            super::petal_review_payload(
                operation,
                claim,
                action,
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                b"transaction",
            )
        };
        let safe = bloom_broker_api::SAFE_CONFIRM_OPERATION_CLASS;
        let envelope = b"safe review".as_slice();
        assert_eq!(
            petal_review_payload(safe, safe, Some(envelope)).unwrap(),
            Some(envelope)
        );
        assert!(matches!(
            petal_review_payload(safe, safe, None),
            Err(HostError::Invalid(message)) if message.contains("requires a review envelope")
        ));
        assert_eq!(
            petal_review_payload("transaction.confirm", "transaction.confirm", Some(envelope))
                .unwrap(),
            None
        );
        for (operation, claim) in [(safe, "transaction.confirm"), ("transaction.confirm", safe)] {
            assert!(matches!(
                petal_review_payload(operation, claim, Some(envelope)),
                Err(HostError::Invalid(message)) if message.contains("does not match")
            ));
        }
    }

    #[test]
    fn message_review_mapping_keeps_full_envelopes_and_refuses_downgrades() {
        let petal_review_payload = |operation, claim, action| {
            super::petal_review_payload(
                operation,
                claim,
                action,
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                b"message",
            )
        };
        let envelope =
            br#"{"schema":"bloom.message.review.v1","kind":"personal","message":"exact text"}"#
                .as_slice();
        for class in bloom_broker_api::MESSAGE_REVIEW_OPERATION_CLASSES {
            assert_eq!(
                petal_review_payload(class, class, Some(envelope)).unwrap(),
                Some(envelope)
            );
            assert!(petal_review_payload(class, class, None).is_err());
            assert!(petal_review_payload(class, class, Some(b"raw action")).is_err());
            assert!(petal_review_payload(class, "another.class", Some(envelope)).is_err());
        }
        assert_eq!(
            petal_review_payload("custom.message", "custom.message", Some(envelope)).unwrap(),
            Some(envelope)
        );
        assert_eq!(
            petal_review_payload("custom.message", "custom.message", Some(b"legacy action"))
                .unwrap(),
            None
        );
    }

    #[test]
    fn unlisted_signed_messages_require_review_envelopes() {
        use bloom_broker_api::CryptoSuite::*;
        let envelope = br#"{"schema":"bloom.message.review.v1"}"#.as_slice();
        for preimage in [
            b"\x19\x01typed data".as_slice(),
            b"\x19Ethereum Signed Message",
            b"\x19",
        ] {
            for action in [None, Some(b"legacy action".as_slice())] {
                assert!(matches!(
                    petal_review_payload("custom.message", "custom.message", action,
                        Secp256k1Keccak256Recoverable, preimage),
                    Err(HostError::Invalid(message)) if message.contains("requires a message review envelope")
                ));
            }
            assert_eq!(
                petal_review_payload(
                    "custom.message",
                    "custom.message",
                    Some(envelope),
                    Secp256k1Keccak256Recoverable,
                    preimage
                )
                .unwrap(),
                Some(envelope)
            );
            for suite in [Ed25519Message, Secp256k1Sha256Recoverable] {
                assert_eq!(
                    petal_review_payload("custom.message", "custom.message", None, suite, preimage)
                        .unwrap(),
                    None
                );
            }
        }
    }

    #[cfg(feature = "mount")]
    #[test]
    fn mount_uses_the_configured_nfs_listener() {
        let mut config = Config::local_default();
        config.nfs_listen_addr = "127.0.0.1:23456".to_owned();
        let mount = configured_mount(&config, std::path::Path::new("/tmp/bloom-mount")).unwrap();
        assert_eq!(mount.nfs_listen, "127.0.0.1:23456".parse().unwrap());

        config.nfs_listen_addr = "not-a-socket".to_owned();
        assert!(configured_mount(&config, std::path::Path::new("/tmp/bloom-mount")).is_err());
    }

    /// USDC on Ethereum: in the curated registry, so the classifier will look
    /// at a call addressed to it on mainnet.
    const KNOWN_TOKEN: &str = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
    /// Not in the registry: a contract Bloom knows nothing about.
    const UNKNOWN_CONTRACT: &str = "0x0000000000000000000000000000000000000010";
    const MAINNET: u64 = 1;
    const ANVIL: u64 = 31337;

    fn petal_evm_request(to: &str, value_wei: &str, data_hex: String) -> EvmTransactionRequest {
        EvmTransactionRequest {
            wallet: "alice".into(),
            chain: "anvil".into(),
            to: to.into(),
            value_wei: value_wei.into(),
            data_hex,
            nonce: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            context: None,
        }
    }

    fn classify(
        request: &EvmTransactionRequest,
        value: U256,
    ) -> Result<Option<(Address, U256)>, HostError> {
        decode_petal_erc20_transfer(
            request,
            MAINNET,
            MAINNET,
            request.to.parse().unwrap(),
            value,
        )
    }

    fn canonical_transfer(recipient: Address, amount: u64) -> Vec<u8> {
        IERC20::transferCall {
            to: recipient,
            amount: U256::from(amount),
        }
        .abi_encode()
    }

    fn hex0x(bytes: &[u8]) -> String {
        format!("0x{}", hex::encode(bytes))
    }

    /// The registry is read by chain and the signature is for the id the node
    /// reports. When the two disagree a transfer stays generic, even to a
    /// token curated for the configured chain, rather than being typed for
    /// one chain and signed for another.
    #[test]
    fn a_node_reporting_another_chain_leaves_a_curated_transfer_generic() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&canonical_transfer(recipient, 1)));
        let to: Address = KNOWN_TOKEN.parse().unwrap();
        let classify = |spec: u64, reported: u64| {
            decode_petal_erc20_transfer(&request, spec, reported, to, U256::ZERO).unwrap()
        };
        assert!(classify(MAINNET, MAINNET).is_some(), "agreeing ids: typed");
        assert!(
            classify(ANVIL, 1).is_none(),
            "node says mainnet, config says anvil"
        );
        assert!(
            classify(1, ANVIL).is_none(),
            "node says anvil, config says mainnet"
        );
        // Curated on the reported chain but not the configured one is still
        // a disagreement, not a lookup on the reported chain.
        assert!(classify(8453, 1).is_none());
    }

    /// Chain id 31337 does not prove a node forked mainnet: any code can sit at
    /// mainnet USDC's address on a local Anvil. With both ids agreeing on
    /// 31337 the call still stays generic, and it is not validated either,
    /// because Bloom will not rebuild it.
    #[test]
    fn a_local_anvil_does_not_borrow_mainnet_tokens() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let to: Address = KNOWN_TOKEN.parse().unwrap();
        let mut calldata = canonical_transfer(recipient, 1);
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&calldata));
        assert_eq!(
            decode_petal_erc20_transfer(&request, ANVIL, ANVIL, to, U256::ZERO).unwrap(),
            None
        );
        calldata[4] = 1;
        let dirty = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&calldata));
        assert_eq!(
            decode_petal_erc20_transfer(&dirty, ANVIL, ANVIL, to, U256::ZERO).unwrap(),
            None
        );
    }

    #[test]
    fn petal_erc20_transfer_is_decoded_only_from_the_exact_canonical_shape() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let calldata = canonical_transfer(recipient, 42);
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&calldata));
        assert_eq!(
            classify(&request, U256::ZERO).unwrap(),
            Some((recipient, U256::from(42_u64)))
        );

        let mut trailing = calldata;
        trailing.push(0);
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&trailing));
        assert!(matches!(
            classify(&request, U256::ZERO),
            Err(HostError::Invalid(_))
        ));
    }

    /// The token ignores trailing calldata and runs the transfer anyway. Left
    /// generic, the padded call would be checked against the token contract
    /// instead of its recipient, so one byte would sidestep the recipient rule
    /// the canonical call meets. Under the `transfer` selector, a registered
    /// token gets the exact shape or a refusal, never a generic call.
    #[test]
    fn a_registered_token_transfer_of_any_other_length_is_refused_not_left_generic() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let canonical = canonical_transfer(recipient, 42);
        let mut longer = canonical.clone();
        longer.extend_from_slice(&[0; 32]);
        for calldata in [
            [canonical.as_slice(), &[0]].concat(),
            longer,
            canonical[..67].to_vec(),
            IERC20::transferCall::SELECTOR.to_vec(),
        ] {
            let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&calldata));
            assert!(
                matches!(classify(&request, U256::ZERO), Err(HostError::Invalid(_))),
                "{} bytes under the transfer selector must be refused",
                calldata.len()
            );
        }

        // Another selector on the same token is not a transfer: it stays
        // generic, bytes intact.
        let approve = IERC20::approveCall {
            spender: recipient,
            amount: U256::from(42_u64),
        }
        .abi_encode();
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&approve));
        assert_eq!(classify(&request, U256::ZERO).unwrap(), None);

        // An unregistered contract is never rebuilt, so its length is its own.
        let request = petal_evm_request(
            UNKNOWN_CONTRACT,
            "0",
            hex0x(&[canonical.as_slice(), &[0]].concat()),
        );
        assert_eq!(classify(&request, U256::ZERO).unwrap(), None);
    }

    /// The selector and ABI shape say what a call looks like, not what the
    /// contract does with it. A contract Bloom has never heard of can answer
    /// `decimals()` and `symbol()` and run anything at all under 0xa9059cbb,
    /// so it gets no typed treatment: the call stays generic, bytes intact,
    /// and reaches the owner as the opaque contract call it is.
    #[test]
    fn a_transfer_shaped_call_to_an_unknown_contract_stays_generic() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let calldata = canonical_transfer(recipient, 42);
        let request = petal_evm_request(UNKNOWN_CONTRACT, "0", hex0x(&calldata));
        assert_eq!(
            classify(&request, U256::ZERO).unwrap(),
            None,
            "a canonical transfer to an unregistered contract must not be promoted"
        );
    }

    /// Bloom refuses only what it would otherwise rewrite. The same dirty
    /// padding is an error on a known token, where Bloom rebuilds the call,
    /// and nothing at all on an unknown contract, where it does not.
    #[test]
    fn an_unknown_contract_is_not_validated_because_it_is_not_rebuilt() {
        let mut calldata = canonical_transfer(
            "0x0000000000000000000000000000000000000020"
                .parse()
                .unwrap(),
            42,
        );
        calldata[4] = 1;
        let data_hex = hex0x(&calldata);

        let unknown = petal_evm_request(UNKNOWN_CONTRACT, "0", data_hex.clone());
        assert_eq!(
            classify(&unknown, U256::ZERO).unwrap(),
            None,
            "generic, not an error: the bytes are forwarded untouched"
        );

        let known = petal_evm_request(KNOWN_TOKEN, "0", data_hex);
        assert!(
            matches!(classify(&known, U256::ZERO), Err(HostError::Invalid(_))),
            "the same bytes are refused where Bloom would rebuild them"
        );
    }

    /// The registry is matched by address bytes, so the spelling a Petal uses
    /// for the token contract does not decide whether it is recognized.
    #[test]
    fn a_known_token_is_recognized_in_any_address_case() {
        let recipient: Address = "0x0000000000000000000000000000000000000020"
            .parse()
            .unwrap();
        let calldata = canonical_transfer(recipient, 7);
        for spelling in [
            KNOWN_TOKEN.to_string(),
            KNOWN_TOKEN.to_ascii_uppercase().replacen("0X", "0x", 1),
            bloom_proto::checksum_address(&KNOWN_TOKEN.parse().unwrap()),
        ] {
            let request = petal_evm_request(&spelling, "0", hex0x(&calldata));
            assert_eq!(
                classify(&request, U256::ZERO).unwrap(),
                Some((recipient, U256::from(7_u64))),
                "{spelling}"
            );
        }
    }

    /// `abi_decode` accepts a dirty address word and silently zeroes the
    /// padding, so the engine would rebuild different bytes than the Petal
    /// handed over. Refuse the call instead.
    #[test]
    fn noncanonical_address_padding_is_refused_rather_than_rewritten() {
        let mut calldata = canonical_transfer(
            "0x0000000000000000000000000000000000000020"
                .parse()
                .unwrap(),
            42,
        );
        // First byte of the address word, which canonical encoding leaves zero.
        calldata[4] = 1;
        let request = petal_evm_request(KNOWN_TOKEN, "0", hex0x(&calldata));
        let error =
            classify(&request, U256::ZERO).expect_err("dirty address padding must not decode");
        assert!(
            matches!(error, HostError::Invalid(_)),
            "expected an invalid-payload refusal, got {error:?}"
        );
    }

    #[test]
    fn value_bearing_transfer_shaped_calls_remain_generic() {
        let calldata = canonical_transfer(Address::ZERO, 1);
        let request = petal_evm_request(KNOWN_TOKEN, "1", hex0x(&calldata));
        assert_eq!(classify(&request, U256::from(1_u64)).unwrap(), None);
    }

    /// A wait for the Petals chosen during setup reaches the Petal whole, as a
    /// backend error free of the words a Petal reads as a refusal or a bad
    /// request, so the agent sees what to wait for; anything else is denied.
    #[test]
    fn a_wait_for_chosen_petals_reaches_the_agent_whole() {
        let waiting =
            bloom_vfs::handlers::wallets::default_policy_waiting(&["hyperliquid".to_owned()]);
        let Err(HostError::Backend(message)) = petal_eligibility_outcome("main", Err(waiting))
        else {
            panic!("the wait must not be a denial");
        };
        assert!(message.starts_with("DEFAULT_POLICY_WAITING: "), "{message}");
        assert!(message.contains("hyperliquid"), "{message}");
        assert!(message.contains("`docs/petals.md`"), "{message}");
        assert!(
            message.contains("[setup.wallets.<wallet>.petals]"),
            "{message}"
        );
        let lower = message.to_ascii_lowercase();
        for word in ["denied", "permission", "invalid", "not found"] {
            assert!(!lower.contains(word), "{word}: {message}");
        }
        assert!(matches!(
            eligibility_host_error("main", bloom_vfs::HandlerError::backend("broker refused")),
            HostError::Denied(_)
        ));
        // Another command holding the wallet's policy is a retry, not a refusal.
        let busy = bloom_vfs::HandlerError::backend(format!(
            "{}; retry: Resource temporarily unavailable (os error 35)",
            bloom_vfs::handlers::wallets::POLICY_COORDINATION_BUSY
        ));
        let Err(HostError::Backend(message)) =
            petal_eligibility_outcome("denied-wallet", Err(busy))
        else {
            panic!("a busy policy must not be a denial");
        };
        assert!(message.contains("retry this operation"), "{message}");
        let lower = message.to_ascii_lowercase();
        for word in ["denied", "permission", "invalid", "not found"] {
            assert!(!lower.contains(word), "{word}: {message}");
        }
    }

    /// One chosen Petal whose owner record cannot be read fails the whole
    /// default-policy setup, rather than leaving that Petal out of the first
    /// proposal. A chosen Petal that is not installed is named, so the
    /// proposal waits for it; a name setup never offers is ignored, since
    /// nothing would ever install it.
    #[test]
    fn default_policy_setup_fails_when_an_owner_record_is_unreadable() {
        let temp = tempfile::tempdir().unwrap();
        let store = PetalStore::open(temp.path()).unwrap();
        let mut chosen = bloom_proto::config::WalletSetup::default();
        for name in ["hyperliquid", "polymarket", "safe", "tolly", "Hyperliquid"] {
            chosen.petals.insert(name.to_owned(), Default::default());
        }

        let setup = default_policy_setup(&store, &chosen).unwrap();
        assert!(setup.packages.is_empty(), "nothing is installed yet");
        // Missing chosen Petals are named, so a Petal's use waits for them;
        // Safe, which setup never offers, a Petal no release installs, and a
        // misspelt name are ignored though a config names them.
        assert_eq!(setup.not_installed, ["hyperliquid", "polymarket"]);

        // Installed: each package is proposed, with the destinations its
        // transactions need: none for Hyperliquid, `petal:polymarket` on
        // Polygon for Polymarket.
        std::fs::create_dir_all(temp.path().join("owners")).unwrap();
        let install = |name: &str, hash: &str| {
            std::fs::create_dir_all(store.package_path(hash).unwrap()).unwrap();
            std::fs::write(
                temp.path().join("owners").join(format!("{name}.json")),
                serde_json::json!({"name": name, "hash": hash}).to_string(),
            )
            .unwrap();
        };
        install("hyperliquid", &"ab".repeat(32));
        let setup = default_policy_setup(&store, &chosen).unwrap();
        assert_eq!(setup.not_installed, ["polymarket"]);
        assert_eq!(
            setup.packages,
            [bloom_broker_api::Digest32::new("ab".repeat(32)).unwrap()]
        );
        assert!(setup.destinations.is_empty());
        install("polymarket", &"cd".repeat(32));
        let setup = default_policy_setup(&store, &chosen).unwrap();
        assert!(setup.not_installed.is_empty());
        assert_eq!(setup.packages.len(), 2);
        // `bloom wallet default-policy` reads the same resolution, with each
        // Petal's name and store hash, to find its earlier releases.
        let chosen_now = chosen_petals(&store, &chosen).unwrap();
        assert_eq!(
            chosen_now
                .installed
                .iter()
                .map(|petal| (petal.name.as_str(), petal.hash.clone()))
                .collect::<Vec<_>>(),
            [
                ("hyperliquid", "ab".repeat(32)),
                ("polymarket", "cd".repeat(32))
            ]
        );
        assert_eq!(
            chosen_now
                .installed
                .into_iter()
                .map(|petal| petal.package)
                .collect::<Vec<_>>(),
            setup.packages
        );
        assert_eq!(
            setup.destinations,
            default_policy_destinations("polymarket")
        );
        assert!(
            setup
                .destinations
                .contains(&bloom_broker_api::PolicyDestination {
                    chain: bloom_broker_api::Token::new("polygon").unwrap(),
                    destination: "petal:polymarket".into(),
                })
        );
        // Every catalog destination is a valid one, so none is dropped.
        for name in bloom_proto::config::SETUP_PETALS {
            assert_eq!(
                default_policy_destinations(name).len(),
                bloom_proto::petal_destinations::for_petal(name).len(),
                "{name}"
            );
        }

        std::fs::write(temp.path().join("owners/polymarket.json"), b"not json").unwrap();
        let error = default_policy_setup(&store, &chosen).unwrap_err();
        assert!(error.to_string().contains("polymarket"), "{error}");
        // A wallet without a setup proposes nothing beyond its request.
        assert_eq!(
            default_policy_setup(&store, &Default::default()).unwrap(),
            bloom_vfs::handlers::DefaultPolicySetup::default()
        );
    }

    /// A wallet's first proposal reads its setup from the config on disk each
    /// time, so a setup saved after Machine started is the one proposed, and
    /// an unreadable config stops the proposal.
    #[test]
    fn the_first_proposal_reads_the_saved_setup_each_time() {
        let temp = tempfile::tempdir().unwrap();
        let store = PetalStore::open(temp.path().join("store")).unwrap();
        let path = temp.path().join("config.toml");
        let mut config = Config::local_default();
        config.save(&path).unwrap();
        assert_eq!(
            saved_default_policy_setup(&store, &path, "trading").unwrap(),
            bloom_vfs::handlers::DefaultPolicySetup::default()
        );
        config
            .setup
            .wallet_mut("trading")
            .petals
            .insert("hyperliquid".into(), Default::default());
        config.save(&path).unwrap();
        let setup = saved_default_policy_setup(&store, &path, "trading").unwrap();
        assert_eq!(setup.not_installed, ["hyperliquid"]);
        assert_eq!(
            saved_default_policy_setup(&store, &path, "main").unwrap(),
            bloom_vfs::handlers::DefaultPolicySetup::default(),
            "another wallet's setup is not main's"
        );
        std::fs::write(&path, "not toml").unwrap();
        assert!(saved_default_policy_setup(&store, &path, "trading").is_err());
    }

    #[test]
    fn batch_approval_requirement_preserves_owner_launch_fields() {
        let value = batch_confirmation_result_json(Err(TxEngineError::ApprovalRequired(
            bloom_tx::tx_engine::ApprovalRequirement {
                action_id: "transaction-batch:operation".into(),
                ceremony_url: "http://localhost:18734/ceremony/owner-secret".into(),
                expires_ms: 42_000,
                reason: "exact batch approval required".into(),
            },
        )))
        .unwrap();
        assert_eq!(value["status"], "awaiting_ceremony");
        assert_eq!(
            value["ceremony_url"],
            "http://localhost:18734/ceremony/owner-secret"
        );
        assert_eq!(value["ceremony_expires_at"], 42_000);
        assert!(value.get("operation_id").is_none());
        assert!(value.get("signer_receipt_digest").is_none());
    }

    struct GuestWalletProjectionFixture {
        wrote: std::sync::atomic::AtomicBool,
    }

    struct ProjectionRefreshFixture {
        calls: std::sync::atomic::AtomicUsize,
    }

    struct BlockingProjectionRefreshFixture {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
        completed: std::sync::atomic::AtomicBool,
    }

    struct NeverCompletingProjectionRefreshFixture {
        cached_calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl WalletProjectionReader for ProjectionRefreshFixture {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        }

        async fn get_wallet(
            &self,
            _wallet_id: &bloom_broker_api::Token,
        ) -> Result<bloom_machine_client::WalletProjection, bloom_broker_api::ProtocolError>
        {
            Err(bloom_broker_api::ProtocolError::new(
                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                "fixture has no wallet",
            ))
        }

        fn cached_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            Ok(Vec::new())
        }
    }

    #[async_trait::async_trait]
    impl WalletProjectionReader for BlockingProjectionRefreshFixture {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            self.started.notify_one();
            self.release.notified().await;
            self.completed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        }

        async fn get_wallet(
            &self,
            _wallet_id: &bloom_broker_api::Token,
        ) -> Result<bloom_machine_client::WalletProjection, bloom_broker_api::ProtocolError>
        {
            Err(bloom_broker_api::ProtocolError::new(
                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                "fixture has no wallet",
            ))
        }

        fn cached_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            Ok(Vec::new())
        }
    }

    #[async_trait::async_trait]
    impl WalletProjectionReader for NeverCompletingProjectionRefreshFixture {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            futures::future::pending().await
        }

        async fn get_wallet(
            &self,
            _wallet_id: &bloom_broker_api::Token,
        ) -> Result<bloom_machine_client::WalletProjection, bloom_broker_api::ProtocolError>
        {
            futures::future::pending().await
        }

        fn cached_wallets(
            &self,
        ) -> Result<Vec<bloom_machine_client::WalletProjection>, bloom_broker_api::ProtocolError>
        {
            self.cached_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    /// A `wallets/` tree: directory listings, file bodies, and one path
    /// whose listing fails.
    #[derive(Default)]
    struct WalletTreeFixture {
        dirs: std::collections::HashMap<&'static str, Vec<&'static str>>,
        files: std::collections::HashMap<&'static str, &'static str>,
        broken: Option<&'static str>,
        /// How long each file read takes, like a slow chain RPC.
        read_delay: Duration,
    }

    #[async_trait::async_trait]
    impl Handler for WalletTreeFixture {
        async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
            Err(HandlerError::not_found(path.to_string_path()))
        }

        async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            let key = path.segments().join("/");
            if self.broken == Some(key.as_str()) {
                return Err(HandlerError::backend("disk unreadable"));
            }
            let names = self
                .dirs
                .get(key.as_str())
                .ok_or_else(|| HandlerError::not_found(key.clone()))?;
            Ok(names.iter().map(|name| Entry::dir(name)).collect())
        }

        async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            tokio::time::sleep(self.read_delay).await;
            let key = path.segments().join("/");
            self.files
                .get(key.as_str())
                .map(|body| body.as_bytes().to_vec())
                .ok_or_else(|| HandlerError::not_found(key))
        }
    }

    /// The path list is capped, and says so instead of hiding the rest.
    #[tokio::test]
    async fn next_md_names_the_accounts_it_leaves_out() {
        let tree = WalletTreeFixture {
            dirs: [
                (
                    "alice",
                    vec!["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"],
                ),
                ("alice/0/chains", vec!["base"]),
            ]
            .into(),
            ..Default::default()
        };
        let text = render_wallet_paths(&tree, &["alice".to_owned()], Duration::from_secs(1)).await;
        assert!(text.contains("`alice` account `0`"), "{text}");
        assert!(text.contains("and 2 more; list `wallets/alice/`"), "{text}");
    }

    /// An account's line carries its nonzero balances, so a reader need not
    /// open holdings.json before acting.
    #[tokio::test]
    async fn next_md_shows_what_each_account_holds() {
        let tree = WalletTreeFixture {
            dirs: [("alice", vec!["0"]), ("alice/0/chains", vec!["arc", "base", "solana"])].into(),
            files: [
                (
                    "alice/0/holdings.json",
                    r#"{"holdings":[{"chain":"base","raw":"15","display":"1.5 ETH"},{"chain":"base","raw":"0","display":"0 USDC"}]}"#,
                ),
                ("alice/0/address.evm", "0x1111111111111111111111111111111111111111\n"),
            ]
            .into(),
            ..Default::default()
        };
        let text = render_wallet_paths(&tree, &["alice".to_owned()], Duration::from_secs(1)).await;
        assert_eq!(
            text,
            "\n## Wallets\n\n- `alice` account `0` `0x1111111111111111111111111111111111111111` (policy `wallets/alice/policy.json`, balances `wallets/alice/0/holdings.json`):\n  \
             - base: 1.5 ETH; send `wallets/alice/0/chains/base/outbox/send.tx`\n  \
             - nothing held on arc, solana; send `wallets/alice/0/chains/<chain>/outbox/send.tx`\n"
        );
    }

    /// Chains that failed to read in `holdings.json` are reported as unread,
    /// never as empty.
    #[tokio::test]
    async fn next_md_reports_failed_chains_instead_of_nothing_held() {
        let tree = WalletTreeFixture {
            dirs: [("alice", vec!["0"]), ("alice/0/chains", vec!["arc", "base", "solana"])].into(),
            files: [(
                "alice/0/holdings.json",
                r#"{"holdings":[{"chain":"base","raw":"15","display":"1.5 ETH"}],"errors":{"arc":"could not read ETH","base":"could not read DAI"}}"#,
            )]
            .into(),
            ..Default::default()
        };
        let text = render_wallet_paths(&tree, &["alice".to_owned()], Duration::from_secs(1)).await;
        assert_eq!(
            text,
            "\n## Wallets\n\n- `alice` account `0` (policy `wallets/alice/policy.json`, balances `wallets/alice/0/holdings.json`):\n  \
             - base: 1.5 ETH, could not read DAI; send `wallets/alice/0/chains/base/outbox/send.tx`\n  \
             - arc: could not read ETH; send `wallets/alice/0/chains/arc/outbox/send.tx`\n  \
             - nothing held on solana; send `wallets/alice/0/chains/<chain>/outbox/send.tx`\n"
        );
    }

    /// AGENTS.md ends with this render, so slow chains must not add up:
    /// every account's balances are read at once.
    #[tokio::test]
    async fn next_md_reads_every_accounts_balances_at_once() {
        let tree = WalletTreeFixture {
            dirs: [
                ("alice", vec!["0", "1", "2", "3"]),
                ("alice/0/chains", vec!["base"]),
                ("alice/1/chains", vec!["base"]),
                ("alice/2/chains", vec!["base"]),
                ("alice/3/chains", vec!["base"]),
            ]
            .into(),
            read_delay: Duration::from_millis(600),
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let text = render_wallet_paths(&tree, &["alice".to_owned()], Duration::from_secs(10)).await;
        assert!(text.contains("`alice` account `3`"), "{text}");
        // One read at a time would take 2.4 s.
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
    }

    fn alice_tree() -> WalletTreeFixture {
        WalletTreeFixture {
            dirs: [
                ("alice", vec!["0", "policy-updates"]),
                ("alice/0/chains", vec!["base", "ethereum"]),
                ("alice/0/chains/base/outbox/pending", vec!["tx-staged", "tx-approval", "tx-petal", "tx-petal-staged", "tx-petal-stale"]),
                (
                    "alice/policy-updates/pending",
                    vec!["policy-update-1", "policy-update-expired"],
                ),
            ]
            .into(),
            files: [
                (
                    "alice/policy-updates/pending/policy-update-1/status.json",
                    r#"{"state":"pending"}"#,
                ),
                // Its status read reconciled the expired ceremony out of pending.
                (
                    "alice/policy-updates/pending/policy-update-expired/status.json",
                    r#"{"state":"failed"}"#,
                ),
                (
                "alice/0/chains/base/outbox/pending/tx-approval/approval_challenge.json",
                r#"{"state":"awaiting_ceremony","next":"Give ceremony_url to the owner.","ceremony_url":"http://127.0.0.1:18734/c#secret","retry_path":"wallets/alice/0/chains/base/outbox/pending/tx-approval/confirm"}"#,
                ),
                (
                    "alice/0/chains/base/outbox/pending/tx-petal-staged/intent.json",
                    r#"{"id":"tx-petal-staged","execution_origin":{"petal_id":"petal:pendle","petal_digest":"aa","petal_version":"v1-package","route_id":"r000003"}}"#,
                ),
                // Staged by a `pendle` package that has since been upgraded.
                (
                    "alice/0/chains/base/outbox/pending/tx-petal-stale/intent.json",
                    r#"{"id":"tx-petal-stale","execution_origin":{"petal_id":"petal:pendle","petal_digest":"bb","petal_version":"v1-package","route_id":"r000003"}}"#,
                ),
                (
                "alice/0/chains/base/outbox/pending/tx-petal/approval_challenge.json",
                r#"{"state":"active","next":"The owner approved. Now retry through the Petal that staged this entry (petals/pendle/; see its README) to sign and broadcast.","staged_by":"petals/pendle/"}"#,
                ),
            ]
            .into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn next_actions_lists_pending_entries_and_approvals() {
        let pendle = |petal: &str| (petal == "pendle").then(|| ("aa".to_owned(), true));
        let md = render_pending_actions(
            &alice_tree(),
            None,
            &pendle,
            &["alice".into()],
            Duration::from_secs(5),
        )
        .await;

        assert!(
            md.contains(
                "`wallets/alice/0/chains/base/outbox/pending/tx-staged/`: staged, not confirmed"
            ),
            "{md}"
        );
        assert!(md.contains("`wallets/alice/0/chains/base/outbox/pending/tx-approval/`: owner approval `awaiting_ceremony`"), "{md}");
        assert!(md.contains("`retry_path`: `wallets/alice/0/chains/base/outbox/pending/tx-approval/confirm`; `retry_body`: `confirm`"), "{md}");
        let petal = md
            .lines()
            .find(|line| line.contains("pending/tx-petal/"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(
            petal.contains("(petals/pendle/; see its README)"),
            "{petal}"
        );
        assert!(
            !petal.contains("retry_path") && !petal.contains("`confirm`"),
            "{petal}"
        );
        // Before any approval, the first confirm also goes through the Petal.
        let staged = md
            .lines()
            .find(|line| line.contains("pending/tx-petal-staged/"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(
            staged.contains("confirm through the Petal that staged this entry (petals/pendle/"),
            "{staged}"
        );
        assert!(!staged.contains("write `confirm`"), "{staged}");
        // An upgraded Petal cannot confirm what its old package staged.
        let stale = md
            .lines()
            .find(|line| line.contains("pending/tx-petal-stale/"))
            .unwrap_or_else(|| panic!("{md}"));
        assert!(
            stale.contains("petals/pendle/ can no longer confirm this entry")
                && stale.contains("Write `cancel`")
                && !stale.contains("confirm through"),
            "{stale}"
        );
        assert!(md.contains("pending/tx-staged/`: staged, not confirmed. Review its `plan.md`; write `confirm` to its `confirm`"), "{md}");
        assert!(
            md.contains("`wallets/alice/policy-updates/pending/policy-update-1/`"),
            "{md}"
        );
        assert!(!md.contains("policy-update-expired"), "{md}");
        assert!(
            !md.contains("secret"),
            "the ceremony URL stays in the challenge file: {md}"
        );
        assert!(
            !md.contains(
                "No outbox entry, policy update or Petal signing request is listed as pending"
            ),
            "{md}"
        );
    }

    #[tokio::test]
    async fn next_actions_reports_unreadable_outbox_instead_of_nothing_pending() {
        let mut tree = alice_tree();
        tree.dirs.remove("alice/0/chains/base/outbox/pending");
        tree.dirs.remove("alice/policy-updates/pending");
        assert!(
            render_pending_actions(
                &tree,
                None,
                &|_| None,
                &["alice".into()],
                Duration::from_secs(5)
            )
            .await
            .contains(
                "No outbox entry, policy update or Petal signing request is listed as pending"
            )
        );

        tree.broken = Some("alice/0/chains/ethereum/outbox/pending");
        let md = render_pending_actions(
            &tree,
            None,
            &|_| None,
            &["alice".into()],
            Duration::from_secs(5),
        )
        .await;
        assert!(md.contains("## Not Checked"), "{md}");
        assert!(
            md.contains("`wallets/alice/0/chains/ethereum/outbox/pending/` could not be read: "),
            "{md}"
        );
        assert!(
            !md.contains(
                "No outbox entry, policy update or Petal signing request is listed as pending"
            ),
            "{md}"
        );
    }

    #[tokio::test]
    async fn next_actions_lists_petal_signing_requests_awaiting_the_owner() {
        let directory = tempfile::tempdir().unwrap();
        let record = |id: &str, status: &str, expires: Option<u64>| {
            std::fs::write(
                directory.path().join(format!("{id}.json")),
                serde_json::to_vec(&PetalSigningRequestProjection {
                    schema: PETAL_SIGNING_STATE_SCHEMA.into(),
                    request_id: id.into(),
                    package_hash: "11".repeat(32),
                    route_id: "onboard/begin".into(),
                    wallet: "primary".into(),
                    operation_class: "order.place".into(),
                    payload_digest: "22".repeat(32),
                    approval_id: Some("33".repeat(32)),
                    status: status.into(),
                    ceremony_url: None,
                    ceremony_expires_at_ms: expires,
                })
                .unwrap(),
            )
            .unwrap();
        };
        let (waiting, settled, expired) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
        record(&waiting, "awaiting_owner_approval", Some(u64::MAX));
        record(&settled, "signed", None);
        record(&expired, "awaiting_owner_approval", Some(1));
        let broker = Arc::new(PetalExactBrokerFixture::new());
        let requests = PetalSigningRequestsHandler::new(
            directory.path().to_path_buf(),
            Some(MachineBrokerClient::new(broker.clone())),
        );
        let tree = WalletTreeFixture::default();
        let render = || {
            render_pending_actions(
                &tree,
                Some(&requests),
                &|_| None,
                &[],
                Duration::from_secs(5),
            )
        };

        let md = render().await;
        assert!(
            md.contains(&format!(
                "## Pending Petal Signing Requests\n\n- `petal-signing-requests/{waiting}.json`: `order.place` on wallet `primary` awaits the owner's approval. `ceremony_url` is in that file.\n"
            )),
            "{md}"
        );
        assert!(!md.contains(&settled) && !md.contains(&expired), "{md}");
        assert!(
            !md.contains("ceremony/"),
            "the link stays in the record: {md}"
        );
        assert_eq!(
            broker.requests.lock().unwrap().len(),
            1,
            "settled and expired records cost no Broker call"
        );

        // The owner approved: the request no longer waits.
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            render().await,
            "No outbox entry, policy update or Petal signing request is listed as pending.\n"
        );

        // A request that cannot be checked is reported, not dropped.
        record(&waiting, "awaiting_owner_approval", Some(u64::MAX));
        let offline = PetalSigningRequestsHandler::new(directory.path().to_path_buf(), None);
        let md = render_pending_actions(
            &tree,
            Some(&offline),
            &|_| None,
            &[],
            Duration::from_secs(5),
        )
        .await;
        assert!(
            md.contains(&format!(
                "## Not Checked\n\n- `petal-signing-requests/{waiting}.json` could not be read: "
            )),
            "{md}"
        );
    }

    #[tokio::test]
    async fn next_actions_refreshes_wallet_projections_before_rendering() {
        let projections = ProjectionRefreshFixture {
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let rendered =
            render_next_actions(&projections, &WalletTreeFixture::default(), None, &|_| None).await;

        assert_eq!(
            projections.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "/next.md must explicitly request the current wallet projection"
        );
        assert!(
            String::from_utf8(rendered)
                .unwrap()
                .starts_with("# Next Actions\n")
        );
    }

    #[tokio::test]
    async fn next_actions_timeout_falls_back_to_cached_projections() {
        let projections = NeverCompletingProjectionRefreshFixture {
            cached_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let rendered = render_next_actions_with_timeout(
            &projections,
            &WalletTreeFixture::default(),
            None,
            &|_| None,
            Duration::from_millis(10),
        )
        .await;

        assert_eq!(
            projections
                .cached_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(String::from_utf8(rendered).unwrap().contains(
            "No outbox entry, policy update or Petal signing request is listed as pending"
        ));
    }

    #[async_trait::async_trait]
    impl Handler for GuestWalletProjectionFixture {
        async fn lookup(&self, path: &VfsPath) -> Result<Entry, bloom_vfs::handler::HandlerError> {
            Ok(Entry::file(
                path.segments().last().map(String::as_str).unwrap_or(""),
            ))
        }

        async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, bloom_vfs::handler::HandlerError> {
            if path.segments().last().map(String::as_str) == Some("address.evm") {
                Ok(b"0x0000000000000000000000000000000000000001\n".to_vec())
            } else {
                Ok(b"owner-only-launch-token".to_vec())
            }
        }

        async fn list(
            &self,
            _path: &VfsPath,
        ) -> Result<Vec<Entry>, bloom_vfs::handler::HandlerError> {
            Ok(vec![Entry::file("address.evm")])
        }

        async fn write(
            &self,
            _path: &VfsPath,
            _data: &[u8],
        ) -> Result<(), bloom_vfs::handler::HandlerError> {
            self.wrote.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    struct PetalKeyBrokerFixture {
        completed: std::sync::atomic::AtomicBool,
        approval_active: std::sync::atomic::AtomicBool,
        ceremony_state: std::sync::Mutex<bloom_broker_api::CeremonyState>,
        prepares: std::sync::atomic::AtomicUsize,
        parent: bloom_broker_api::KeyRef,
        child: bloom_broker_api::KeyRef,
    }

    struct PetalExactBrokerFixture {
        active: std::sync::atomic::AtomicBool,
        requests: std::sync::Mutex<Vec<MachineBrokerRequest>>,
        root: bloom_broker_api::KeyRef,
    }

    impl PetalExactBrokerFixture {
        fn new() -> Self {
            Self {
                active: std::sync::atomic::AtomicBool::new(false),
                requests: std::sync::Mutex::new(Vec::new()),
                root: bloom_broker_api::KeyRef {
                    backend: bloom_broker_api::Token::new("local").unwrap(),
                    backend_instance: bloom_broker_api::Token::new("primary").unwrap(),
                    locator: "wallet/primary/root".into(),
                    key_spec: bloom_broker_api::KeySpec::Secp256k1,
                    public_key_fingerprint: bloom_broker_api::Digest32::from_bytes([0x31; 32]),
                    derivation: None,
                },
            }
        }
    }

    impl MachineBrokerService for PetalExactBrokerFixture {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request.clone());
                match request {
                    MachineBrokerRequest::WalletGetPublic(request) => Ok(
                        MachineBrokerResponse::WalletGetPublic(bloom_broker_api::WalletPublic {
                            wallet_id: request.wallet_id,
                            wallet_kind: bloom_broker_api::Token::new("local").unwrap(),
                            root_key_ref: Some(self.root.clone()),
                            key_refs: vec![self.root.clone()],
                            policy_version: bloom_broker_api::DecimalU64::new(1),
                            policy_digest: bloom_broker_api::Digest32::from_bytes([0x32; 32]),
                            wallet_revocation_epoch: bloom_broker_api::DecimalU64::new(0),
                        }),
                    ),
                    MachineBrokerRequest::KeyGetPublic(request) => {
                        assert_eq!(request.key_ref, self.root);
                        Ok(MachineBrokerResponse::KeyGetPublic(
                            bloom_broker_api::KeyPublic {
                                key_ref: self.root.clone(),
                                role: bloom_broker_api::KeyRole::WalletRoot,
                                canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(
                                    &[0x02; 33],
                                ),
                                addresses: vec![
                                    "0x0000000000000000000000000000000000000001".into(),
                                ],
                                supported_crypto_suites: vec![
                                    bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable,
                                    bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                                ],
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalPrepare(request) => {
                        Ok(MachineBrokerResponse::SealedApprovalPrepare(
                            bloom_broker_api::SealedApprovalPrepareResponse {
                                approval_id: request.terms.approval_id()?,
                                state: bloom_broker_api::ApprovalPrepareState::AwaitingCeremony,
                                ceremony_url: "http://localhost:18734/ceremony/exact-owner-secret"
                                    .into(),
                                ceremony_expires_at_ms: request.terms.expires_at_ms,
                                review_manifest_digest: bloom_broker_api::Digest32::from_bytes(
                                    [0x33; 32],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalStatus(request) => {
                        let active = self.active.load(std::sync::atomic::Ordering::SeqCst);
                        Ok(MachineBrokerResponse::SealedApprovalStatus(
                            bloom_broker_api::ApprovalPublicStatus {
                                approval_id: request.id,
                                wallet_id: bloom_broker_api::Token::new("primary").unwrap(),
                                state: if active {
                                    bloom_broker_api::ApprovalLifecycleState::Active
                                } else {
                                    bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
                                },
                                effective_claim_assurance: None,
                                ceremony_url: (!active).then(|| {
                                    "http://localhost:18734/ceremony/exact-owner-secret".into()
                                }),
                                ceremony_expires_at_ms: (!active)
                                    .then(|| bloom_broker_api::DecimalU64::new(u64::MAX)),
                            },
                        ))
                    }
                    MachineBrokerRequest::SigningSign(request) => {
                        if !self.active.load(std::sync::atomic::Ordering::SeqCst) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ApprovalNotFound,
                                "approval is not active",
                            ));
                        }
                        Ok(MachineBrokerResponse::SigningSign(
                            bloom_broker_api::SigningResult {
                                operation_id: request.operation_id,
                                operation_digest: request.operation_digest,
                                signatures: vec![bloom_broker_api::NormalizedSignature {
                                    crypto_suite: request.crypto_suite,
                                    bytes: bloom_broker_api::Base64UrlBytes::from_bytes(
                                        &[0x34; 65],
                                    ),
                                }],
                                signer_receipt_digest: bloom_broker_api::Digest32::from_bytes(
                                    [0x35; 32],
                                ),
                                broker_receipt_digest: bloom_broker_api::Digest32::from_bytes(
                                    [0x36; 32],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::SigningSignBatch(request) => {
                        if !self.active.load(std::sync::atomic::Ordering::SeqCst) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ApprovalNotFound,
                                "approval is not active",
                            ));
                        }
                        let count = match &request.payloads {
                            bloom_broker_api::SigningPayloads::Batch { children } => children.len(),
                            bloom_broker_api::SigningPayloads::Single { .. } => 1,
                        };
                        Ok(MachineBrokerResponse::SigningSignBatch(
                            bloom_broker_api::SigningResult {
                                operation_id: request.operation_id,
                                operation_digest: request.operation_digest,
                                signatures: (0..count)
                                    .map(|index| bloom_broker_api::NormalizedSignature {
                                        crypto_suite: request.crypto_suite,
                                        bytes: bloom_broker_api::Base64UrlBytes::from_bytes(
                                            &[0x40 + index as u8; 65],
                                        ),
                                    })
                                    .collect(),
                                signer_receipt_digest: bloom_broker_api::Digest32::from_bytes(
                                    [0x35; 32],
                                ),
                                broker_receipt_digest: bloom_broker_api::Digest32::from_bytes(
                                    [0x36; 32],
                                ),
                            },
                        ))
                    }
                    other => panic!("unexpected exact Petal Broker request: {other:?}"),
                }
            })
        }
    }

    impl PetalKeyBrokerFixture {
        fn new() -> Self {
            let key_ref = |locator: &str, fingerprint: u8| bloom_broker_api::KeyRef {
                backend: bloom_broker_api::Token::new("local").unwrap(),
                backend_instance: bloom_broker_api::Token::new("default").unwrap(),
                locator: locator.into(),
                key_spec: bloom_broker_api::KeySpec::Secp256k1,
                public_key_fingerprint: bloom_broker_api::Digest32::from_bytes([fingerprint; 32]),
                derivation: None,
            };
            let mut child = key_ref("wallet/primary/petals/7", 2);
            child.derivation = Some(bloom_broker_api::DerivationRef::Bip32Secp256k1 {
                root_key_id: bloom_broker_api::Token::new("primary-root").unwrap(),
                path: "m/44'/60'/0'/18734/7".into(),
            });
            Self {
                completed: std::sync::atomic::AtomicBool::new(false),
                approval_active: std::sync::atomic::AtomicBool::new(false),
                ceremony_state: std::sync::Mutex::new(
                    bloom_broker_api::CeremonyState::AwaitingUser,
                ),
                prepares: std::sync::atomic::AtomicUsize::new(0),
                parent: key_ref("wallet/primary/root", 1),
                child,
            }
        }
    }

    impl MachineBrokerService for PetalKeyBrokerFixture {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                match request {
                    MachineBrokerRequest::WalletGetPublic(request) => {
                        Ok(MachineBrokerResponse::WalletGetPublic(
                            bloom_broker_api::WalletPublic {
                                wallet_id: request.wallet_id,
                                wallet_kind: bloom_broker_api::Token::new("local").unwrap(),
                                root_key_ref: Some(self.parent.clone()),
                                // A previously derived Petal child is also in the public
                                // projection. It must never make root selection ambiguous.
                                key_refs: vec![self.parent.clone(), self.child.clone()],
                                policy_version: bloom_broker_api::DecimalU64::new(1),
                                policy_digest: bloom_broker_api::Digest32::from_bytes([3; 32]),
                                wallet_revocation_epoch: bloom_broker_api::DecimalU64::new(0),
                            },
                        ))
                    }
                    MachineBrokerRequest::KeyDerivePrepare(request) => {
                        self.prepares
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        request.validate_petal_key_scope_binding()?;
                        Ok(MachineBrokerResponse::KeyDerivePrepare(
                            bloom_broker_api::CustodyPrepareResponse {
                                ceremony_kind: bloom_broker_api::CeremonyKind::KeyDerive,
                                custody_operation_id: request.custody_operation_id,
                                state: bloom_broker_api::CustodyPrepareState::AwaitingUser,
                                ceremony_url: "http://127.0.0.1:18734/ceremony/owner-only".into(),
                                ceremony_expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
                                signer_contribution_digest: bloom_broker_api::Digest32::from_bytes(
                                    [4; 32],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::CustodyResult(request) => {
                        if !self.completed.load(std::sync::atomic::Ordering::SeqCst) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ApprovalNotFound,
                                "custody result not found",
                            ));
                        }
                        Ok(MachineBrokerResponse::CustodyResult(
                            bloom_broker_api::CustodyResult {
                                surface: Some(bloom_broker_api::CeremonySurfaceRef {
                                    surface_id: bloom_broker_api::Token::new("local").unwrap(),
                                    identity_digest: bloom_broker_api::Digest32::from_bytes(
                                        [0; 32],
                                    ),
                                }),
                                credential_authority_generation: Some(
                                    bloom_broker_api::DecimalU64::new(0),
                                ),
                                ceremony_kind: bloom_broker_api::CeremonyKind::KeyDerive,
                                custody_operation_id: request.operation_id,
                                public_status: bloom_broker_api::CeremonyState::Succeeded,
                                wallet_id: Some(bloom_broker_api::Token::new("primary").unwrap()),
                                public_key_refs: vec![self.child.clone()],
                                credential_summaries: Vec::new(),
                                initial_policy: None,
                                receipt_digest: bloom_broker_api::Digest32::from_bytes([5; 32]),
                                encrypted_browser_result: None,
                                signer_key_id: bloom_broker_api::Token::new("signer").unwrap(),
                                signer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(
                                    &[6; 64],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::KeyGetPublic(request)
                        if request.key_ref == self.child =>
                    {
                        Ok(MachineBrokerResponse::KeyGetPublic(
                            bloom_broker_api::KeyPublic {
                                key_ref: self.child.clone(),
                                role: bloom_broker_api::KeyRole::Derived,
                                canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(
                                    &[7; 33],
                                ),
                                addresses: vec![
                                    "0x1111111111111111111111111111111111111111".into(),
                                ],
                                supported_crypto_suites: vec![
                                    bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                                    // Public key capability may be broader than this
                                    // Petal's immutable scope. Signer enforces the
                                    // narrower scope independently on every use.
                                    bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable,
                                ],
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalPrepare(request) => {
                        let bloom_broker_api::ApprovalSelector::Petal { route_grants, .. } =
                            &request.terms.selector
                        else {
                            panic!("derived key must prepare a Petal approval")
                        };
                        assert_eq!(route_grants.len(), 1);
                        assert_eq!(route_grants[0].route, "r000007");
                        let approval_id = request.terms.approval_id()?;
                        Ok(MachineBrokerResponse::SealedApprovalPrepare(
                            bloom_broker_api::SealedApprovalPrepareResponse {
                                approval_id,
                                state: bloom_broker_api::ApprovalPrepareState::AwaitingCeremony,
                                ceremony_url: "http://127.0.0.1:18734/ceremony/reusable-owner-only"
                                    .into(),
                                ceremony_expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
                                review_manifest_digest: bloom_broker_api::Digest32::from_bytes(
                                    [8; 32],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalStatus(request) => {
                        let active = self
                            .approval_active
                            .load(std::sync::atomic::Ordering::SeqCst);
                        Ok(MachineBrokerResponse::SealedApprovalStatus(
                            bloom_broker_api::ApprovalPublicStatus {
                                approval_id: request.id,
                                wallet_id: bloom_broker_api::Token::new("primary").unwrap(),
                                state: if active {
                                    bloom_broker_api::ApprovalLifecycleState::Active
                                } else {
                                    bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
                                },
                                effective_claim_assurance: Some(
                                    bloom_broker_api::ClaimAssuranceLevel::MachineAsserted,
                                ),
                                ceremony_url: None,
                                ceremony_expires_at_ms: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::CeremonyStatus(request) => {
                        let state = *self.ceremony_state.lock().unwrap();
                        Ok(MachineBrokerResponse::CeremonyStatus(
                            bloom_broker_api::CeremonyPublicStatus {
                                ceremony_id: bloom_broker_api::Digest32::from_bytes([8; 32]),
                                ceremony_kind: bloom_broker_api::CeremonyKind::KeyDerive,
                                operation_id: bloom_broker_api::OperationId::new(
                                    request.id.as_str().to_owned(),
                                )?,
                                state,
                                ceremony_url: (state
                                    == bloom_broker_api::CeremonyState::AwaitingUser)
                                    .then(|| "http://127.0.0.1:18734/ceremony/owner-only".into()),
                                expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
                                receipt_digest: None,
                            },
                        ))
                    }
                    other => panic!("unexpected Petal key Broker request: {other:?}"),
                }
            })
        }
    }

    #[test]
    fn approval_error_display_text_cannot_trigger_ceremony_routing() {
        let error = bloom_tx::TxEngineError::ApprovalServiceUnavailable(
            "Sealed Approval is mentioned, but no ceremony can recover this".into(),
        );
        assert!(!matches!(
            error,
            bloom_tx::TxEngineError::ApprovalRequired(_)
        ));

        let requirement = bloom_tx::ApprovalRequirement {
            action_id: "action-1".into(),
            ceremony_url: "http://127.0.0.1/approve/action-1".into(),
            expires_ms: 123,
            reason: "wording is irrelevant".into(),
        };
        assert!(matches!(
            bloom_tx::TxEngineError::ApprovalRequired(requirement),
            bloom_tx::TxEngineError::ApprovalRequired(_)
        ));
    }

    #[tokio::test]
    async fn petal_http_audit_intent_failure_prevents_network_dispatch_and_latches() {
        let directory = tempfile::tempdir().unwrap();
        let audit = Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap());
        let host = DaemonPetalHost::new(Arc::new(LateVfsHost::new()), audit.clone());
        audit.fail_next_write_for_test();
        let error = host
            .http_fetch(
                bloom_petals::HttpRequest {
                    method: "GET".into(),
                    url: "http://127.0.0.1:9/must-not-dispatch".into(),
                    headers: Vec::new(),
                    body: Vec::new(),
                },
                bloom_petals::NetPolicy::deny_all(),
                1024,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Machine audit unavailable"));
        assert_eq!(audit.count().unwrap(), 0);
        assert!(audit.mutation_degradation().is_some());
    }

    #[tokio::test]
    async fn denied_petal_network_attempt_has_exact_intent_and_error_result() {
        let directory = tempfile::tempdir().unwrap();
        let audit = Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap());
        let host = DaemonPetalHost::new(Arc::new(LateVfsHost::new()), audit.clone());
        let error = host
            .http_fetch(
                bloom_petals::HttpRequest {
                    method: "POST".into(),
                    url: "https://example.invalid/orders?secret=redacted".into(),
                    headers: Vec::new(),
                    body: b"exact-payload".to_vec(),
                },
                bloom_petals::NetPolicy::deny_all(),
                1024,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, HostError::Denied(_)));
        let records = audit.tail(2).unwrap();
        assert_eq!(records[0].kind, "machine.effect.intent");
        assert_eq!(records[0].data["operation"], "petal.http_fetch");
        assert_eq!(records[0].data["method"], "POST");
        assert_eq!(records[0].data["payload_size"], 13);
        assert_eq!(records[1].kind, "machine.effect.result");
        assert_eq!(records[1].data["outcome"], "denied");
        assert_eq!(
            records[0].data["correlation_id"],
            records[1].data["correlation_id"]
        );
        assert!(audit.pending_effect_correlations().unwrap().is_empty());
    }

    #[test]
    fn installed_petal_markdown_exposes_mount_summary_and_capabilities() {
        let markdown = render_petal_discovery_markdown(&[bloom_petals::package::PetalDiscovery {
            name: "enso".into(),
            summary: Some("Request routes,\n simulate, and stage swap transactions.".into()),
            capabilities: vec!["bloom:chain".into(), "bloom:tx.outbox".into()],
        }]);
        let markdown = String::from_utf8(markdown).unwrap();
        assert!(markdown.contains("## `enso`"));
        assert!(markdown.contains("`petals/enso/`"));
        assert!(markdown.contains("Request routes, simulate, and stage swap transactions."));
        assert!(markdown.contains("`bloom:chain`, `bloom:tx.outbox`"));
        assert!(markdown.contains("`petals/enso/README.md`"));
    }

    #[test]
    fn production_background_effect_inventory_has_explicit_audit_or_non_authority_rationale() {
        assert_eq!(BACKGROUND_EFFECT_AUDIT_MATRIX.len(), 10);
        for (effect, treatment) in BACKGROUND_EFFECT_AUDIT_MATRIX {
            assert!(!effect.is_empty());
            assert!(
                treatment.contains("signed intent/result")
                    || treatment.contains("non-authorizing")
                    || treatment.contains("cannot authorize")
                    || treatment.contains("cannot select or authorize")
                    || treatment.contains("never installs"),
                "background effect {effect} lacks an explicit §20 treatment: {treatment}"
            );
        }

        // Keep this tied to the actual production launch sites. Adding a new
        // background route without extending this list makes the release test
        // fail rather than silently relying on a hand-maintained prose table.
        let daemon = include_str!("lib.rs");
        let rpc = include_str!("../../bloom-rpc/src/transport.rs");
        let watch = include_str!("../../bloom-watch/src/executor.rs");
        let update = include_str!("../../bloom-update/src/checker.rs");
        let routes = [
            (
                daemon,
                "spawn_wallet_projection_refresh(",
                "Broker wallet projection boot refresh",
            ),
            (
                daemon,
                "bloom_mempool::stream::spawn",
                "mempool subscription cache",
            ),
            (
                daemon,
                "scanner.spawn()",
                "basefee bump advisory input/output",
            ),
            (
                daemon,
                "reconciler.spawn()",
                "tx receipt/trace reconciliation",
            ),
            (
                daemon,
                "run_expiry_sweep_once(",
                "expired outbox durable state moves",
            ),
            (
                daemon,
                "provider.health().await",
                "private RPC health probe",
            ),
            (
                daemon,
                "watch_executor.start()",
                "watch polling and durable live/history rotation",
            ),
            (daemon, ".spawn_background()", "update checker"),
            (
                rpc,
                "spawn_probe_loop(",
                "bloom-rpc endpoint health probe loop",
            ),
            (
                watch,
                "watch.poll_and_project",
                "watch polling and durable live/history rotation",
            ),
            (update, "tokio::spawn(async move", "update checker"),
        ];
        for (source, launch, effect) in routes {
            assert!(
                source.contains(launch),
                "expected production background launch route disappeared: {launch}"
            );
            assert!(
                BACKGROUND_EFFECT_AUDIT_MATRIX
                    .iter()
                    .any(|(listed, _)| *listed == effect),
                "production background launch {launch} is missing inventory row {effect}"
            );
        }
    }

    #[test]
    fn builds_from_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::at(dir.path());
        let d = Daemon::from_home(home).unwrap();
        assert!(!d.config.chains.is_empty());
        assert!(d.vfs.handler("tools").is_some());
        assert!(d.vfs.handler("wallets").is_some());
        assert!(d.vfs.handler("chains").is_some());
        assert!(d.vfs.handler("simulate").is_some());
        assert!(d.vfs.handler("watch").is_some());
        assert!(d.vfs.handler("prices").is_some());
        assert!(d.vfs.handler("addressbook").is_some());
        assert!(d.vfs.handler("ens").is_some());
        assert!(d.vfs.handler("petals").is_some());
        assert!(d.vfs.handler("views").is_some());
        assert!(
            d.vfs.handler("hyperliquid").is_none(),
            "native Hyperliquid must not be mounted; use petals/hyperliquid"
        );
        assert!(
            d.vfs.handler("polymarket").is_none(),
            "native Polymarket must not be mounted; use petals/polymarket"
        );
    }

    #[tokio::test]
    async fn petal_key_host_reconciles_retry_and_fails_closed_on_changed_or_tampered_state() {
        let dir = tempfile::tempdir().unwrap();
        let audit = Arc::new(AuditLog::open(dir.path().join("audit.jsonl")).unwrap());
        let fixture = Arc::new(PetalKeyBrokerFixture::new());
        let provenance_record = bloom_broker_api::ProvenanceRecord {
            subject: bloom_broker_api::ProvenanceSubject::Petal {
                package_hash: bloom_broker_api::Digest32::from_bytes([0xaa; 32]),
                route: "r000007".into(),
            },
            publisher: bloom_broker_api::Token::new("fixture-publisher").unwrap(),
            petal_lineage: Some(bloom_broker_api::PetalLineageMembership {
                lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                release_sequence: bloom_broker_api::DecimalU64::new(1),
                predecessor_package_hashes: vec![],
                controller_key_id: bloom_broker_api::Token::new("fixture-controller").unwrap(),
                controller_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[0x44; 64]),
                active: true,
            }),
            operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                operation_class: bloom_broker_api::Token::new("exchange-agent").unwrap(),
                fee_asset: None,
            }],
            installer_key_id: bloom_broker_api::Token::new("fixture-installer").unwrap(),
            installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[0x55; 64]),
        };
        let expected_provenance_digest = provenance_record.digest().unwrap();
        let host = DaemonPetalHost::new(Arc::new(LateVfsHost::new()), audit)
            .with_broker(Some(MachineBrokerClient::new(fixture.clone())))
            .with_provenance_catalog(Some(bloom_broker_api::ProvenanceCatalog {
                schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
                records: vec![provenance_record],
            }))
            .with_petal_key_state_root(dir.path().join("petal-key-requests"));
        let context = PetalRouteContext {
            petal_root: "exchange".into(),
            package_hash: "aa".repeat(32),
            route_id: "r000007".into(),
            op: "write".into(),
            path: "orders/new".into(),
            params: vec![
                ("bloom.wallet".into(), "primary".into()),
                ("bloom.account".into(), "0".into()),
            ],
            actor: None,
        };
        let request = bloom_petals::PetalKeyRequest {
            wallet_id: "primary".into(),
            key_slot: "desk-a".into(),
            allowed_routes: vec!["r000007".into()],
            allowed_operation_classes: vec!["exchange-agent".into()],
            allowed_crypto_suites: vec!["secp256k1-keccak256-recoverable".into()],
            maximum_lifetime_ms: 60_000,
            context: Some(context.clone()),
        };

        let pending = host.petal_key_request(request.clone()).await.unwrap();
        let pending_json = serde_json::to_value(&pending).unwrap();
        assert_eq!(pending_json["state"], "pending");
        assert!(pending_json.get("ceremony_url").is_none());
        assert_eq!(
            fixture.prepares.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            host.petal_key_request(request.clone()).await.unwrap(),
            pending
        );
        assert_eq!(
            fixture.prepares.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an exact retry must reconcile the original custody operation"
        );

        let mut changed = request.clone();
        changed.allowed_operation_classes = vec!["payment-key".into()];
        let changed_error = host.petal_key_request(changed).await.unwrap_err();
        assert!(changed_error.to_string().contains("different terms"));

        let state_path = host
            .petal_key_state_path(
                "primary",
                "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &request.key_slot,
            )
            .unwrap();
        let owner_status: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(
            owner_status["ceremony_url"],
            "http://127.0.0.1:18734/ceremony/owner-only"
        );
        assert_eq!(owner_status["status"], "awaiting_user");
        assert_eq!(
            owner_status["provenance_digest"],
            expected_provenance_digest.as_str()
        );
        let owner_vfs = Vfs::builder()
            .mount(
                "petal-key-requests",
                Arc::new(PetalKeyRequestsHandler::new(
                    dir.path().join("petal-key-requests"),
                )),
            )
            .build();
        let mounted_path = VfsPath::parse(&format!(
            "petal-key-requests/{}",
            state_path.file_name().unwrap().to_str().unwrap()
        ))
        .unwrap();
        let mounted_status: serde_json::Value =
            serde_json::from_slice(&owner_vfs.read(&mounted_path).await.unwrap()).unwrap();
        assert_eq!(mounted_status["ceremony_url"], owner_status["ceremony_url"]);

        fixture
            .completed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let reusable_pending = host.petal_key_request(request.clone()).await.unwrap();
        assert_eq!(
            serde_json::to_value(&reusable_pending).unwrap()["state"],
            "pending"
        );
        let approval_owner_status: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(approval_owner_status["status"], "awaiting_user");
        assert_eq!(
            approval_owner_status["ceremony_url"],
            "http://127.0.0.1:18734/ceremony/reusable-owner-only"
        );
        assert!(approval_owner_status["reusable_approval_id"].is_string());
        let authority_expiry = approval_owner_status["authority_expires_at_ms"]
            .as_u64()
            .unwrap();
        assert!(authority_expiry > now_ms_for_fixture());

        fixture
            .approval_active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let ready = host.petal_key_request(request.clone()).await.unwrap();
        let ready_json = serde_json::to_value(&ready).unwrap();
        assert_eq!(ready_json["state"], "ready");
        assert!(ready_json.get("ceremony_url").is_none());
        assert!(ready_json.get("private_key").is_none());
        let completed_owner_status: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(completed_owner_status["status"], "succeeded");
        assert!(completed_owner_status["ceremony_url"].is_null());
        assert_eq!(
            completed_owner_status["authority_expires_at_ms"],
            authority_expiry
        );
        // A delayed or repeated poll cannot extend the accepted terms.
        host.petal_key_request(request.clone()).await.unwrap();
        let polled = DaemonPetalHost::read_petal_key_state(&state_path)
            .unwrap()
            .unwrap();
        assert_eq!(polled.authority_expires_at_ms, Some(authority_expiry));

        let mut tampered: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        tampered["scope"]["key_slot"] = serde_json::json!("other-slot");
        std::fs::write(&state_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let tamper_error = host.petal_key_request(request).await.unwrap_err();
        assert!(tamper_error.to_string().contains("different terms"));
    }

    #[tokio::test]
    async fn petal_key_request_terminal_keyderive_failure_updates_record_and_drops_ceremony_url() {
        for (terminal_state, expected_status, reconcile_via_vfs) in [
            (bloom_broker_api::CeremonyState::Failed, "failed", false),
            (
                bloom_broker_api::CeremonyState::Cancelled,
                "cancelled",
                true,
            ),
            (bloom_broker_api::CeremonyState::Expired, "expired", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let audit = Arc::new(
                bloom_proto::audit::AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
            );
            let fixture = Arc::new(PetalKeyBrokerFixture::new());
            let provenance_record = bloom_broker_api::ProvenanceRecord {
                subject: bloom_broker_api::ProvenanceSubject::Petal {
                    package_hash: bloom_broker_api::Digest32::new("aa".repeat(32)).unwrap(),
                    route: "r000007".into(),
                },
                publisher: bloom_broker_api::Token::new("bloom-official").unwrap(),
                petal_lineage: Some(bloom_broker_api::PetalLineageMembership {
                    lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    release_sequence: bloom_broker_api::DecimalU64::new(1),
                    predecessor_package_hashes: vec![],
                    controller_key_id: bloom_broker_api::Token::new("fixture-controller").unwrap(),
                    controller_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[0x44; 64]),
                    active: true,
                }),
                operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                    operation_class: bloom_broker_api::Token::new("exchange-agent").unwrap(),
                    fee_asset: None,
                }],
                installer_key_id: bloom_broker_api::Token::new("installer").unwrap(),
                installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[9; 64]),
            };
            let broker = MachineBrokerClient::new(fixture.clone());
            let host = DaemonPetalHost::new(Arc::new(LateVfsHost::new()), audit)
                .with_broker(Some(broker.clone()))
                .with_provenance_catalog(Some(bloom_broker_api::ProvenanceCatalog {
                    schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
                    records: vec![provenance_record],
                }))
                .with_petal_key_state_root(dir.path().join("petal-key-requests"));
            let request = bloom_petals::PetalKeyRequest {
                wallet_id: "primary".into(),
                key_slot: "desk-a".into(),
                allowed_routes: vec!["r000007".into()],
                allowed_operation_classes: vec!["exchange-agent".into()],
                allowed_crypto_suites: vec!["secp256k1-keccak256-recoverable".into()],
                maximum_lifetime_ms: 60_000,
                context: Some(PetalRouteContext {
                    petal_root: "exchange".into(),
                    package_hash: "aa".repeat(32),
                    route_id: "r000007".into(),
                    op: "write".into(),
                    path: "orders/new".into(),
                    params: vec![
                        ("bloom.wallet".into(), "primary".into()),
                        ("bloom.account".into(), "0".into()),
                    ],
                    actor: None,
                }),
            };

            let pending = host.petal_key_request(request.clone()).await.unwrap();
            assert_eq!(serde_json::to_value(&pending).unwrap()["state"], "pending");
            let state_path = host
                .petal_key_state_path(
                    "primary",
                    "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    &request.key_slot,
                )
                .unwrap();
            let before: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            assert_eq!(before["status"], "awaiting_user");
            assert!(before["ceremony_url"].is_string());

            // Broker moves the KeyDerive ceremony to a terminal failure state.
            *fixture.ceremony_state.lock().unwrap() = terminal_state;

            if reconcile_via_vfs {
                let owner_vfs = Vfs::builder()
                    .mount(
                        "petal-key-requests",
                        Arc::new(
                            PetalKeyRequestsHandler::new(dir.path().join("petal-key-requests"))
                                .with_broker(Some(broker.clone())),
                        ),
                    )
                    .build();
                let mounted_path = VfsPath::parse(&format!(
                    "petal-key-requests/{}",
                    state_path.file_name().unwrap().to_str().unwrap()
                ))
                .unwrap();
                let mounted: serde_json::Value =
                    serde_json::from_slice(&owner_vfs.read(&mounted_path).await.unwrap()).unwrap();
                assert_eq!(mounted["status"], expected_status);
                assert!(mounted["ceremony_url"].is_null());
                // Reading through the VFS handler must remain strictly read-only on disk.
                let on_disk: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
                assert_eq!(on_disk["status"], "awaiting_user");
                // Calling the host persists the terminal state.
                let err = host.petal_key_request(request.clone()).await.unwrap_err();
                assert!(
                    matches!(err, HostError::Denied(_)),
                    "terminal KeyDerive failure must be denied: {err:?}"
                );
            } else {
                let err = host.petal_key_request(request.clone()).await.unwrap_err();
                assert!(
                    matches!(err, HostError::Denied(_)),
                    "terminal KeyDerive failure must be denied: {err:?}"
                );
            }

            // Persisted record must immediately show the terminal status with
            // ceremony_url dropped (no restart required).
            let after: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            assert_eq!(after["status"], expected_status);
            assert!(
                after["ceremony_url"].is_null(),
                "terminal KeyDerive failure must drop ceremony_url: {after}"
            );

            // A follow-up petal_key_request must report the terminal state
            // rather than "different terms".
            let follow_up = host.petal_key_request(request).await.unwrap_err();
            assert!(
                follow_up.to_string().contains(expected_status),
                "follow-up should report terminal state {expected_status}, got {follow_up}"
            );
        }
    }

    #[tokio::test]
    async fn exact_petal_approval_is_owner_only_and_retries_the_frozen_payload_after_activation() {
        let directory = tempfile::tempdir().unwrap();
        let state_root = directory.path().join("petal-signing-requests");
        let broker = Arc::new(PetalExactBrokerFixture::new());
        let machine_broker = MachineBrokerClient::new(broker.clone());
        let late_vfs = Arc::new(LateVfsHost::new());
        let owner_vfs = Arc::new(
            Vfs::builder()
                .mount(
                    "petal-signing-requests",
                    Arc::new(PetalSigningRequestsHandler::new(
                        state_root.clone(),
                        Some(machine_broker.clone()),
                    )),
                )
                .build(),
        );
        late_vfs.set(owner_vfs.clone());
        let subject = bloom_broker_api::ProvenanceSubject::Petal {
            package_hash: bloom_broker_api::Digest32::from_bytes([0xbb; 32]),
            route: "r000009".into(),
        };
        let host = DaemonPetalHost::new(
            late_vfs,
            Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap()),
        )
        .with_broker(Some(machine_broker))
        .with_provenance_catalog(Some(bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![bloom_broker_api::ProvenanceRecord {
                petal_lineage: None,
                subject: subject.clone(),
                publisher: bloom_broker_api::Token::new("fixture-publisher").unwrap(),
                operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                    operation_class: bloom_broker_api::Token::new("order.place").unwrap(),
                    fee_asset: None,
                }],
                installer_key_id: bloom_broker_api::Token::new("fixture-installer").unwrap(),
                installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[0x55; 64]),
            }],
        }))
        .with_petal_signing_state_root(state_root.clone());
        let context = PetalRouteContext {
            petal_root: "exchange".into(),
            package_hash: "bb".repeat(32),
            route_id: "r000009".into(),
            op: "write".into(),
            path: "orders/new".into(),
            params: vec![
                ("bloom.wallet".into(), "primary".into()),
                ("bloom.account".into(), "0".into()),
            ],
            actor: None,
        };
        let payload = b"exact owner order".to_vec();
        let payload_digest =
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&payload).into());
        let claim_payload_digest = {
            let mut digest = sha2::Sha256::new();
            digest.update(b"bloom.petal.payload-batch.v1\0");
            digest.update(1_u64.to_be_bytes());
            digest.update((payload.len() as u64).to_be_bytes());
            digest.update(&payload);
            bloom_broker_api::Digest32::from_bytes(digest.finalize().into())
        };
        let claim = bloom_broker_api::PetalUseClaim {
            package_hash: bloom_broker_api::Digest32::from_bytes([0xbb; 32]),
            route: context.route_id.clone(),
            operation_class: bloom_broker_api::Token::new("order.place").unwrap(),
            crypto_suite: bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable,
            payload_digest: claim_payload_digest,
            ordered_hashes: vec![payload_digest.clone()],
            declared_debits: Vec::new(),
            declared_destinations: Vec::new(),
            declared_fee: bloom_broker_api::DeclaredFee::None,
            nonce: bloom_broker_api::RequestNonce::from_bytes([0x37; 16]),
            claim_assurance: bloom_broker_api::ClaimAssurance::MachineAsserted,
        };
        let mut request = PayloadSignRequest {
            wallet: "primary".into(),
            preimage: payload.clone(),
            claimed_hash: payload_digest.to_bytes(),
            signature_algorithm: "secp256k1-sha256-recoverable".into(),
            operation_class: "order.place".into(),
            petal_use_claim_jcs: serde_jcs::to_vec(&claim).unwrap(),
            claim_assurance_evidence: Some(b"fixture-assurance".to_vec()),
            approval_hint: None,
            action: Some(b"place BTC order".to_vec()),
            advisory: None,
            selector: bloom_broker_api::PetalSignSelector::Exact,
            key_ref: None,
            context: Some(context),
        };

        let mut malformed_wallet = request.clone();
        malformed_wallet.wallet = "0x0000000000000000000000000000000000000001".into();
        let error = host
            .sign_payload_outcome(malformed_wallet)
            .await
            .unwrap_err();
        assert!(matches!(error, HostError::Invalid(_)));
        assert!(error.to_string().contains("wallet"));

        let SignOutcome::ApprovalPending(pending) =
            host.sign_payload_outcome(request.clone()).await.unwrap()
        else {
            panic!("first exact attempt must return a safe pending result");
        };
        assert!(!pending.action_id.contains("ceremony"));
        assert!(!pending.action_id.contains("exact-owner-secret"));
        let record = format!("{}.json", pending.action_id);
        let owner_path = VfsPath::parse(&format!("petal-signing-requests/{record}")).unwrap();
        let awaiting: PetalSigningRequestProjection =
            serde_json::from_slice(&owner_vfs.read(&owner_path).await.unwrap()).unwrap();
        assert_eq!(awaiting.status, "awaiting_owner_approval");
        assert_eq!(
            awaiting.ceremony_url.as_deref(),
            Some("http://localhost:18734/ceremony/exact-owner-secret")
        );
        assert_ne!(pending.action_id, awaiting.approval_id.as_deref().unwrap());
        let guest_error = host
            .vfs_read(&format!("petal-signing-requests/{record}"))
            .await
            .unwrap_err();
        assert!(matches!(guest_error, HostError::Denied(_)));

        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        request.approval_hint = Some(pending.action_id);
        let active: PetalSigningRequestProjection =
            serde_json::from_slice(&owner_vfs.read(&owner_path).await.unwrap()).unwrap();
        assert_eq!(active.status, "approved_retry_required");
        assert!(active.ceremony_url.is_none());

        let signed = host.sign_payload_outcome(request).await.unwrap();
        assert_eq!(signed, SignOutcome::Signature(vec![0x34; 65]));
        let completed: PetalSigningRequestProjection =
            serde_json::from_slice(&owner_vfs.read(&owner_path).await.unwrap()).unwrap();
        assert_eq!(completed.status, "signed");
        assert!(completed.ceremony_url.is_none());
        assert!(completed.approval_id.is_none());

        let requests = broker.requests.lock().unwrap();
        let prepared = requests.iter().find_map(|request| match request {
            MachineBrokerRequest::SealedApprovalPrepare(request) => Some(request),
            _ => None,
        });
        let signed = requests.iter().find_map(|request| match request {
            MachineBrokerRequest::SigningSign(request) => Some(request),
            _ => None,
        });
        let (prepared, signed) = (prepared.unwrap(), signed.unwrap());
        assert_eq!(
            prepared.terms.selector,
            bloom_broker_api::ApprovalSelector::Exact {
                ordered_payload_digests: vec![payload_digest.clone()],
                ordered_hashes: vec![payload_digest],
            }
        );
        assert_eq!(
            signed.payloads,
            bloom_broker_api::SigningPayloads::Single {
                payload: bloom_broker_api::Base64UrlBytes::from_bytes(&payload),
            }
        );
        assert_eq!(
            signed.crypto_suite,
            bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable
        );
    }

    #[tokio::test]
    async fn exact_petal_batch_is_atomic_and_rejects_an_old_hint_after_reorder() {
        petal_batch_approval(false).await;
    }

    #[tokio::test]
    async fn reusable_polymarket_order_steps_up_to_exact_and_binds_review_on_retry() {
        petal_batch_approval(true).await;
    }

    async fn petal_batch_approval(reviewed: bool) {
        let class = if reviewed {
            "polymarket.order.poly1271"
        } else {
            "order.batch"
        };
        let suite = if reviewed {
            bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable
        } else {
            bloom_broker_api::CryptoSuite::Secp256k1Sha256Recoverable
        };
        let directory = tempfile::tempdir().unwrap();
        let state_root = directory.path().join("petal-signing-requests");
        let broker = Arc::new(PetalExactBrokerFixture::new());
        let machine_broker = MachineBrokerClient::new(broker.clone());
        let host = DaemonPetalHost::new(
            Arc::new(LateVfsHost::new()),
            Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap()),
        )
        .with_broker(Some(machine_broker))
        .with_provenance_catalog(Some(bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![bloom_broker_api::ProvenanceRecord {
                petal_lineage: None,
                subject: bloom_broker_api::ProvenanceSubject::Petal {
                    package_hash: bloom_broker_api::Digest32::from_bytes([0xbb; 32]),
                    route: "r000010".into(),
                },
                publisher: bloom_broker_api::Token::new("fixture-publisher").unwrap(),
                operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                    operation_class: bloom_broker_api::Token::new(class).unwrap(),
                    fee_asset: None,
                }],
                installer_key_id: bloom_broker_api::Token::new("fixture-installer").unwrap(),
                installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[0x55; 64]),
            }],
        }))
        .with_petal_signing_state_root(state_root);
        let context = PetalRouteContext {
            petal_root: "exchange".into(),
            package_hash: "bb".repeat(32),
            route_id: "r000010".into(),
            op: "write".into(),
            path: "orders/batch".into(),
            params: vec![
                ("bloom.wallet".into(), "primary".into()),
                ("bloom.account".into(), "0".into()),
            ],
            actor: None,
        };
        let preimages = if reviewed {
            vec![b"\x19\x01order".to_vec()]
        } else {
            vec![b"first exact payload".to_vec(), b"second".to_vec()]
        };
        let hashes = preimages
            .iter()
            .map(|payload| {
                bloom_broker_api::Digest32::from_bytes(if reviewed {
                    alloy::primitives::keccak256(payload).into()
                } else {
                    sha2::Sha256::digest(payload).into()
                })
            })
            .collect::<Vec<_>>();
        let batch_digest = |payloads: &[Vec<u8>]| {
            let mut digest = sha2::Sha256::new();
            digest.update(b"bloom.petal.payload-batch.v1\0");
            digest.update((payloads.len() as u64).to_be_bytes());
            for payload in payloads {
                digest.update((payload.len() as u64).to_be_bytes());
                digest.update(payload);
            }
            bloom_broker_api::Digest32::from_bytes(digest.finalize().into())
        };
        let claim = bloom_broker_api::PetalUseClaim {
            package_hash: bloom_broker_api::Digest32::from_bytes([0xbb; 32]),
            route: context.route_id.clone(),
            operation_class: bloom_broker_api::Token::new(class).unwrap(),
            crypto_suite: suite,
            payload_digest: batch_digest(&preimages),
            ordered_hashes: hashes.clone(),
            declared_debits: Vec::new(),
            declared_destinations: Vec::new(),
            declared_fee: bloom_broker_api::DeclaredFee::None,
            nonce: bloom_broker_api::RequestNonce::from_bytes([0x48; 16]),
            claim_assurance: bloom_broker_api::ClaimAssurance::MachineAsserted,
        };
        let mut request = PayloadBatchSignRequest {
            wallet: "primary".into(),
            payloads: preimages
                .iter()
                .zip(&hashes)
                .map(|(preimage, hash)| bloom_petals::PayloadSignItem {
                    preimage: preimage.clone(),
                    claimed_hash: hash.to_bytes(),
                })
                .collect(),
            signature_algorithm: if reviewed {
                "secp256k1-keccak256-recoverable"
            } else {
                "secp256k1-sha256-recoverable"
            }
            .into(),
            operation_class: class.into(),
            petal_use_claim_jcs: serde_jcs::to_vec(&claim).unwrap(),
            claim_assurance_evidence: None,
            approval_hint: None,
            action: Some(if reviewed {
                br#"[{"order":"original"}]"#.to_vec()
            } else {
                b"two exact orders".to_vec()
            }),
            advisory: None,
            selector: if reviewed {
                bloom_broker_api::PetalSignSelector::Reusable
            } else {
                bloom_broker_api::PetalSignSelector::Exact
            },
            key_ref: None,
            context: Some(context),
        };

        let PayloadBatchSignOutcome::ApprovalPending(pending) = host
            .sign_payload_batch_outcome(request.clone())
            .await
            .unwrap()
        else {
            panic!("first batch attempt must return a safe pending result");
        };
        assert!(!pending.action_id.contains("ceremony"));
        request.approval_hint = Some(pending.action_id.clone());
        if reviewed {
            let mut old_scope = request.clone();
            old_scope.approval_hint = Some("old-reusable-approval".into());
            assert!(
                host.sign_payload_batch_outcome(old_scope)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("approval artifact does not match")
            );
            let mut missing = request.clone();
            missing.action = None;
            assert!(
                host.sign_payload_batch_outcome(missing)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("complete prepared record")
            );
            let mut changed = request.clone();
            changed.action = Some(br#"[{"order":"changed"}]"#.to_vec());
            assert!(
                host.sign_payload_batch_outcome(changed)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("persisted operation identity")
            );
            let mut wrong_hash = request.clone();
            wrong_hash.payloads[0].preimage.push(0);
            assert!(
                host.sign_payload_batch_outcome(wrong_hash)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("claimed hashes")
            );
            let requests = broker.requests.lock().unwrap();
            let prepared = requests
                .iter()
                .find_map(|request| match request {
                    MachineBrokerRequest::SealedApprovalPrepare(request) => Some(request),
                    _ => None,
                })
                .unwrap();
            assert!(matches!(
                prepared.terms.selector,
                bloom_broker_api::ApprovalSelector::Exact { .. }
            ));
            assert_eq!(
                prepared.message_review_payloads[0].decode(),
                request.action.clone().unwrap()
            );
            assert!(
                !requests
                    .iter()
                    .any(|request| matches!(request, MachineBrokerRequest::SigningSignBatch(_)))
            );
        } else {
            let mut reordered = request.clone();
            reordered.payloads.swap(0, 1);
            let reordered_preimages = reordered
                .payloads
                .iter()
                .map(|item| item.preimage.clone())
                .collect::<Vec<_>>();
            let mut reordered_claim = claim;
            reordered_claim.payload_digest = batch_digest(&reordered_preimages);
            reordered_claim.ordered_hashes.reverse();
            reordered.petal_use_claim_jcs = serde_jcs::to_vec(&reordered_claim).unwrap();
            let error = host
                .sign_payload_batch_outcome(reordered)
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("approval artifact does not match")
            );
        }

        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let PayloadBatchSignOutcome::Signatures(signatures) =
            host.sign_payload_batch_outcome(request).await.unwrap()
        else {
            panic!("approved retry must return the complete signature batch");
        };
        assert_eq!(
            signatures,
            if reviewed {
                vec![vec![0x40; 65]]
            } else {
                vec![vec![0x40; 65], vec![0x41; 65]]
            }
        );
        let requests = broker.requests.lock().unwrap();
        let signed = requests.iter().find_map(|request| match request {
            MachineBrokerRequest::SigningSignBatch(request) => Some(request),
            _ => None,
        });
        let bloom_broker_api::SigningPayloads::Batch { children } = &signed.unwrap().payloads
        else {
            panic!("Petal batch must use signing.sign_batch");
        };
        assert_eq!(
            children,
            &preimages
                .iter()
                .map(|payload| bloom_broker_api::Base64UrlBytes::from_bytes(payload))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn petal_guest_vfs_cannot_reach_owner_only_key_ceremony_projection() {
        let directory = tempfile::tempdir().unwrap();
        let state_root = directory.path().join("petal-key-requests");
        std::fs::create_dir_all(&state_root).unwrap();
        let record = format!("{}.json", "ab".repeat(32));
        let owner_record = br#"{"status":"awaiting_user","ceremony_url":"http://127.0.0.1:18734/ceremony/secret"}"#;
        std::fs::write(state_root.join(&record), owner_record).unwrap();

        let owner_vfs = Arc::new(
            Vfs::builder()
                .mount(
                    "petal-key-requests",
                    Arc::new(PetalKeyRequestsHandler::new(state_root)),
                )
                .build(),
        );
        let owner_path = VfsPath::parse(&format!("petal-key-requests/{record}")).unwrap();
        assert_eq!(owner_vfs.read(&owner_path).await.unwrap(), owner_record);

        let late_vfs = Arc::new(LateVfsHost::new());
        late_vfs.set(owner_vfs);
        let audit = Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap());
        let guest = DaemonPetalHost::new(late_vfs, audit);

        let operations = [
            guest.vfs_lookup("petal-key-requests").await.map(|_| ()),
            guest.vfs_list("petal-key-requests").await.map(|_| ()),
            guest
                .vfs_read(&format!("petal-key-requests/{record}"))
                .await
                .map(|_| ()),
            guest
                .vfs_write(&format!("petal-key-requests/{record}"), b"replace")
                .await,
            guest
                .vfs_read(&format!("public/../petal-key-requests/{record}"))
                .await
                .map(|_| ()),
        ];
        for result in operations {
            assert!(
                matches!(result, Err(HostError::Denied(ref message)) if message.contains("owner-only"))
            );
        }
        assert_eq!(
            std::fs::read(directory.path().join("petal-key-requests").join(record)).unwrap(),
            owner_record,
            "denied guest write must not modify the owner projection"
        );
    }

    #[tokio::test]
    async fn petal_guest_vfs_denies_normalized_owner_wallet_ceremony_projections() {
        let directory = tempfile::tempdir().unwrap();
        let wallet_projection = Arc::new(GuestWalletProjectionFixture {
            wrote: std::sync::atomic::AtomicBool::new(false),
        });
        let owner_vfs = Arc::new(
            Vfs::builder()
                .mount("wallets", wallet_projection.clone())
                .build(),
        );
        let owner_secret = owner_vfs
            .read(&VfsPath::parse("wallets/alice/sealed-approvals/new.json").unwrap())
            .await
            .unwrap();
        assert_eq!(owner_secret, b"owner-only-launch-token");

        let late_vfs = Arc::new(LateVfsHost::new());
        late_vfs.set(owner_vfs);
        let audit = Arc::new(AuditLog::open(directory.path().join("audit.jsonl")).unwrap());
        let guest = DaemonPetalHost::new(late_vfs, audit);
        let protected = vec![
            "wallets/new".to_string(),
            "wallets/registrations".to_string(),
            "wallets/recover".to_string(),
            "wallets/recoveries".to_string(),
            "wallets/recoveries/alice/status.json".to_string(),
            "wallets/recoveries/alice/result.json".to_string(),
            "wallets/recoveries/alice/cancel".to_string(),
            format!("wallets/registrations/{}/status.json", "22".repeat(32)),
            format!("wallets/registrations/{}/result.json", "22".repeat(32)),
            format!("wallets/registrations/{}/cancel", "22".repeat(32)),
            "wallets/alice/sealed-approvals/new.json".to_string(),
            format!("wallets/alice/sealed-approvals/{}/renew", "11".repeat(32)),
            "wallets/alice/policy-updates/latest/approval_challenge.json".to_string(),
            "wallets/alice/policy-updates/latest/status.json".to_string(),
            "wallets/alice/policy-updates/pending/policy-update-abc/approval_challenge.json"
                .to_string(),
            "wallets/alice/policy-updates/pending/policy-update-abc/status.json".to_string(),
            "public/../wallets/alice/sealed-approvals/new.json".to_string(),
            "wallets/alice/adjacent/../policy-updates/latest/status.json".to_string(),
        ];
        for path in &protected {
            let operations = [
                guest.vfs_lookup(path).await.map(|_| ()),
                guest.vfs_list(path).await.map(|_| ()),
                guest.vfs_read(path).await.map(|_| ()),
                guest.vfs_write(path, b"replace").await,
            ];
            for result in operations {
                assert!(
                    matches!(result, Err(HostError::Denied(ref message)) if message.contains("owner-only")),
                    "guest operation unexpectedly reached owner projection {path}: {result:?}"
                );
            }
        }
        assert!(
            !wallet_projection
                .wrote
                .load(std::sync::atomic::Ordering::SeqCst),
            "normalized denied writes must never reach WalletsHandler"
        );

        let adjacent = guest.vfs_read("wallets/alice/0/address.evm").await.unwrap();
        assert_eq!(adjacent, b"0x0000000000000000000000000000000000000001\n");
        assert!(
            guest
                .vfs_lookup("wallets/alice/0/address.evm")
                .await
                .is_ok()
        );
        assert!(guest.vfs_list("wallets/alice").await.is_ok());
    }

    #[test]
    fn daemon_petal_host_derives_evm_origin_only_from_trusted_route_context() {
        let context = PetalRouteContext {
            petal_root: "polymarket".into(),
            package_hash: "a".repeat(64),
            route_id: "r000001".into(),
            op: "write".into(),
            path: "/fund/alice/one/confirm".into(),
            params: vec![("id".into(), "one".into())],
            actor: Some("agent-1".into()),
        };
        let origin = DaemonPetalHost::petal_execution_origin(&context).unwrap();
        assert_eq!(origin.petal_id, "petal:polymarket");
        assert_eq!(origin.petal_digest, "a".repeat(64));
        assert_eq!(origin.petal_version, "v1-package");
        assert_eq!(origin.route_id.as_deref(), Some("r000001"));

        for mutate in ["operation", "path"] {
            let mut changed = context.clone();
            match mutate {
                "operation" => changed.op = "read".into(),
                "path" => changed.path = "/fund/alice/two/confirm".into(),
                _ => unreachable!(),
            }
            assert_eq!(
                DaemonPetalHost::petal_execution_origin(&changed).unwrap(),
                origin,
                "{mutate} must remain within the package-scoped EVM execution origin"
            );
        }

        let mut root = context.clone();
        root.path.clear();
        assert_eq!(
            DaemonPetalHost::petal_execution_origin(&root).unwrap(),
            origin
        );

        let mut invalid = context;
        invalid.package_hash = "not-a-digest".into();
        assert!(DaemonPetalHost::petal_execution_origin(&invalid).is_err());
    }

    fn test_petal_host(daemon: &Daemon) -> DaemonPetalHost {
        DaemonPetalHost::new(Arc::new(LateVfsHost::new()), daemon.audit.clone()).with_tx_outbox(
            PetalTxOutbox {
                tx_engine: daemon.tx_engine.clone(),
                chains: daemon.chains.clone(),
                wallet_projections: daemon.wallet_projections.clone(),
                address_book: daemon.address_book.clone(),
                write_permit: daemon.home_write_permit.clone(),
            },
        )
    }

    #[tokio::test]
    async fn daemon_petal_chain_read_requires_context_and_rejects_unsafe_rpc_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::from_home(HomeDir::at(dir.path())).unwrap();
        let host = test_petal_host(&daemon);
        let context = PetalRouteContext {
            petal_root: "reader".into(),
            package_hash: "a".repeat(64),
            route_id: "r000001".into(),
            op: "read".into(),
            path: "/balance.json".into(),
            params: vec![],
            actor: None,
        };
        let chain_name = daemon.chains.list_names().into_iter().next().unwrap();

        let missing_context = host
            .chain_read(ChainRequest {
                chain: chain_name.clone(),
                method: "eth_chainId".into(),
                params_json: "[]".into(),
                context: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(missing_context, HostError::Denied(_)));

        for (method, params) in [
            ("eth_sendRawTransaction", "[]"),
            ("eth_chainId", "[1]"),
            (
                "eth_getBalance",
                r#"["0x0000000000000000000000000000000000000001","pending"]"#,
            ),
            (
                "eth_getCode",
                r#"["0x0000000000000000000000000000000000000001","pending"]"#,
            ),
            (
                "eth_call",
                r#"[{"to":"0x0000000000000000000000000000000000000001","stateOverride":{}},"latest"]"#,
            ),
        ] {
            let error = host
                .chain_read(ChainRequest {
                    chain: chain_name.clone(),
                    method: method.into(),
                    params_json: params.into(),
                    context: Some(context.clone()),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(error, HostError::Denied(_) | HostError::Invalid(_)),
                "unexpected {method} result: {error}"
            );
        }

        assert!(parse_petal_hex_bytes("0x70a08231", "data").is_ok());
        assert!(parse_petal_hex_bytes("70a08231", "data").is_err());
        assert!(parse_petal_hex_quantity("0x0", "value").is_ok());
        assert!(parse_petal_hex_quantity("0", "value").is_err());
    }

    #[tokio::test]
    async fn daemon_petal_chain_read_returns_receipt_object_and_null() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hash = format!("0x{}", "ab".repeat(32));
        let block = format!("0x{}", "cd".repeat(32));
        let to = format!("0x{}", "22".repeat(20));
        let log = serde_json::json!({
            "address": to, "topics": [format!("0x{}", "33".repeat(32))], "data": "0x1234",
            "logIndex": "0x0", "transactionIndex": "0x0", "transactionHash": hash,
            "blockHash": block, "blockNumber": "0x1", "removed": false
        });
        let receipt = serde_json::json!({
            "transactionHash": hash, "transactionIndex": "0x0", "blockHash": block,
            "blockNumber": "0x1", "from": format!("0x{}", "11".repeat(20)), "to": to,
            "cumulativeGasUsed": "0x5208", "gasUsed": "0x5208", "effectiveGasPrice": "0x1",
            "contractAddress": null, "status": "0x1", "type": "0x2",
            "logsBloom": format!("0x{}", "00".repeat(256)), "logs": [log]
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let rpc = tokio::spawn(async move {
            for result in [receipt, serde_json::Value::Null] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let request: serde_json::Value = loop {
                    let mut chunk = [0; 4096];
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&chunk[..count]);
                    if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n")
                        && let Ok(request) = serde_json::from_slice(&bytes[end + 4..])
                    {
                        break request;
                    }
                };
                assert_eq!(request["method"], "eth_getTransactionReceipt");
                let body =
                    serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                        .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut spec = bloom_proto::ChainSpec::anvil_default();
        spec.rpc_urls = vec![format!("http://{address}")];
        let chain = ChainClient::new(spec).unwrap();
        let method = "eth_getTransactionReceipt";

        let bad = daemon_petal_chain_read(&chain, method, r#"["not-a-hash"]"#).await;
        assert!(matches!(bad, Err(HostError::Invalid(_))), "{bad:?}");

        let params = serde_json::json!([hash]).to_string();
        let found: serde_json::Value = serde_json::from_str(
            &daemon_petal_chain_read(&chain, method, &params)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(found["logs"], serde_json::json!([log]));
        let missing = daemon_petal_chain_read(&chain, method, &params)
            .await
            .unwrap();
        assert_eq!(missing, "null");
        rpc.await.unwrap();
    }

    #[tokio::test]
    async fn daemon_petal_outbox_inspection_is_read_only_and_origin_bound() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host =
            test_petal_host(&daemon).with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let context = PetalRouteContext {
            petal_root: "funding".into(),
            package_hash: "b".repeat(64),
            route_id: "r000002".into(),
            op: "read".into(),
            path: "/fund/w/0/one/status.json".into(),
            params: vec![
                ("bloom.wallet".into(), "w".into()),
                ("bloom.account".into(), "0".into()),
            ],
            actor: Some("agent-1".into()),
        };
        let tx_hash = format!("0x{}", "ab".repeat(32));
        let staged = bloom_proto::StagedTx {
            id: "petal-inspect".into(),
            wallet: "w".into(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: broker.child(true, 0).address.clone(),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21_000,
            max_fee_per_gas: Some("100".into()),
            max_priority_fee_per_gas: Some("10".into()),
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 1,
            expires_ms: u128::MAX,
            status: bloom_proto::TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::Unknown,
            tx_hash: Some(tx_hash.clone()),
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: Some(DaemonPetalHost::petal_execution_origin(&context).unwrap()),
        };
        let request = EvmTransactionRequest {
            wallet: "w".into(),
            chain: "anvil".into(),
            to: staged.to.clone().unwrap(),
            value_wei: staged.value_wei.clone(),
            data_hex: staged.data_hex.clone(),
            nonce: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            context: Some(context.clone()),
        };
        let origin = staged.resolved_execution_origin();
        assert!(petal_pending_request_matches(
            &staged,
            &request,
            &origin,
            staged.from.parse().unwrap(),
            staged.to.as_deref().unwrap().parse().unwrap(),
            staged.value_wei.parse().unwrap(),
        ));
        assert!(
            !petal_pending_request_matches(
                &staged,
                &request,
                &origin,
                "0x0000000000000000000000000000000000000003"
                    .parse()
                    .unwrap(),
                staged.to.as_deref().unwrap().parse().unwrap(),
                staged.value_wei.parse().unwrap(),
            ),
            "the same request from another account must not reuse this outbox"
        );
        // Reuse is scoped like confirm: another route of the same package
        // finds the entry rather than staging a duplicate at the next nonce,
        // while another digest or another Petal does not.
        let mut other_route = origin.clone();
        other_route.route_id = Some("r000099".into());
        assert!(
            petal_pending_request_matches(
                &staged,
                &request,
                &other_route,
                staged.from.parse().unwrap(),
                staged.to.as_deref().unwrap().parse().unwrap(),
                staged.value_wei.parse().unwrap(),
            ),
            "another route of the same package must reuse this outbox"
        );
        let mut other_digest = origin.clone();
        other_digest.petal_digest = "c".repeat(64);
        let mut other_petal = origin.clone();
        other_petal.petal_id = "other".into();
        for foreign in [other_digest, other_petal] {
            assert!(
                !petal_pending_request_matches(
                    &staged,
                    &request,
                    &foreign,
                    staged.from.parse().unwrap(),
                    staged.to.as_deref().unwrap().parse().unwrap(),
                    staged.value_wei.parse().unwrap(),
                ),
                "another package must not reuse this outbox: {foreign:?}"
            );
        }
        let mut equivalent_fee_request = request.clone();
        equivalent_fee_request.max_fee_per_gas = Some("00100".into());
        equivalent_fee_request.max_priority_fee_per_gas = Some("00010".into());
        assert!(petal_pending_request_matches(
            &staged,
            &equivalent_fee_request,
            &origin,
            staged.from.parse().unwrap(),
            staged.to.as_deref().unwrap().parse().unwrap(),
            staged.value_wei.parse().unwrap(),
        ));
        let mut changed_request = request;
        changed_request.data_hex = "0x00".into();
        assert!(!petal_pending_request_matches(
            &staged,
            &changed_request,
            &origin,
            staged.from.parse().unwrap(),
            staged.to.as_deref().unwrap().parse().unwrap(),
            staged.value_wei.parse().unwrap(),
        ));
        let entry_dir = daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "# plan")
            .unwrap();
        let receipt = bloom_tx::outbox::MinedReceipt {
            outcome: "success".into(),
            tx_hash: tx_hash.clone(),
            block_number: Some(42),
            contract_address: None,
            revert_reason: None,
        };
        daemon
            .tx_engine
            .outbox
            .write_artefact(
                &entry_dir,
                bloom_tx::outbox::RECEIPT_FILE,
                &serde_json::to_vec(&receipt).unwrap(),
            )
            .unwrap();

        let inspection = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                staged.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert_eq!(inspection.state, "success");
        assert_eq!(inspection.tx_hash.as_deref(), Some(tx_hash.as_str()));
        assert!(
            inspection
                .receipt_json
                .unwrap()
                .contains("\"block_number\":42")
        );

        // A different route of the same package (a status route reconciling
        // what the execute route staged) may inspect.
        let mut other_route = context.clone();
        other_route.path = "/fund/w/0/two/status".into();
        other_route.route_id = "r000099".into();
        host.evm_tx_inspect(
            "w".into(),
            "anvil".into(),
            staged.id.clone(),
            Some(other_route),
        )
        .await
        .unwrap();

        // A broadcast whose RPC reply was lost has no hash in intent.json;
        // inspection reports the hash recorded in its attempt marker.
        let mut unacknowledged = staged.clone();
        unacknowledged.id = "petal-inspect-lost-reply".into();
        unacknowledged.tx_hash = None;
        daemon
            .tx_engine
            .outbox
            .write_pending(&unacknowledged, "# plan")
            .unwrap();
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "anvil", &unacknowledged.id)
            .unwrap();
        daemon
            .tx_engine
            .outbox
            .write_broadcast_attempt(
                &entry,
                bloom_tx::outbox::BroadcastAttemptKind::Confirm,
                &bloom_tx::outbox::BroadcastAttempt {
                    schema: "bloom.broadcast_attempted.v1".into(),
                    tx_hash: tx_hash.clone(),
                    raw_tx_blake3: String::new(),
                    raw_tx_path: "raw_tx".into(),
                    from: unacknowledged.from.clone(),
                    to: unacknowledged.to.clone(),
                    nonce: unacknowledged.nonce,
                    chain_id: unacknowledged.chain_id,
                    created_ms: 1,
                    transport: bloom_tx::outbox::BroadcastTransport::PublicRpc,
                    private_provider: None,
                },
            )
            .unwrap();
        let inspection = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                unacknowledged.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert_eq!(inspection.state, "pending");
        assert_eq!(inspection.tx_hash.as_deref(), Some(tx_hash.as_str()));

        // A dispatched cancellation is reported, not hidden behind the
        // unchanged status; the hash stays the original transaction's.
        daemon
            .tx_engine
            .outbox
            .write_artefact(
                &entry.dir,
                bloom_tx::outbox::SIGNING_STATE_FILE,
                br#"{"sign_dispatched":true,"action_id":"31337:petal-inspect-lost-reply:cancel"}"#,
            )
            .unwrap();
        let inspection = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                unacknowledged.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert_eq!(inspection.state, "cancelling");
        assert_eq!(inspection.tx_hash.as_deref(), Some(tx_hash.as_str()));

        // An entry an older Bloom moved to failed/ although it may be signed
        // is not reported as a retryable failure.
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "anvil", &unacknowledged.id)
            .unwrap();
        daemon
            .tx_engine
            .outbox
            .transition(&entry, bloom_tx::outbox::OutboxState::Failed)
            .unwrap();
        assert_eq!(
            daemon
                .tx_engine
                .outbox
                .mark_possibly_signed_failed()
                .unwrap()
                .len(),
            1
        );
        let inspection = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                unacknowledged.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert_eq!(inspection.state, "signing_unknown");
        assert_eq!(inspection.tx_hash.as_deref(), Some(tx_hash.as_str()));

        let mut other_app = context.clone();
        other_app.petal_root = "other".into();
        let denied = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                staged.id.clone(),
                Some(other_app),
            )
            .await
            .unwrap_err();
        assert!(matches!(denied, HostError::Denied(_)));

        // A legacy hard-policy refusal moved to failed/ without persisting its
        // status. Outbox reads report it failed, so a Petal can retry, and
        // inspection does not rewrite it.
        let mut legacy = staged.clone();
        legacy.id = "legacy-refusal".into();
        legacy.policy_checks = vec![bloom_proto::policy::PolicyCheck::hard(
            "recipient",
            bloom_proto::policy::PolicyOutcome::Deny,
            "Safe is not an allowed destination",
        )];
        daemon
            .tx_engine
            .outbox
            .write_pending(&legacy, "plan")
            .unwrap();
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "anvil", &legacy.id)
            .unwrap();
        daemon
            .tx_engine
            .outbox
            .transition(&entry, bloom_tx::outbox::OutboxState::Failed)
            .unwrap();
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "anvil", &legacy.id)
            .unwrap();
        let intent = std::fs::read(entry.dir.join("intent.json")).unwrap();
        let inspection = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                legacy.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert_eq!(inspection.state, "failed");
        assert_eq!(
            std::fs::read(entry.dir.join("intent.json")).unwrap(),
            intent,
            "inspection must be read-only"
        );

        let mut other_context = context;
        other_context.package_hash = "c".repeat(64);
        let denied = host
            .evm_tx_inspect("w".into(), "anvil".into(), staged.id, Some(other_context))
            .await
            .unwrap_err();
        assert!(matches!(denied, HostError::Denied(_)));
    }

    /// A pre-existing watch spec on disk should be loaded into the
    /// registry and the executor should start polling it on boot. We
    /// register an event-style spec (which keys off block number) and
    /// rely on the executor's tick loop creating the per-watch directory
    /// — the easiest deterministic signal in a no-network test. We
    /// can't actually hit RPC here, so we verify the executor is
    /// running and the registry exposes the seeded spec; the live-file
    /// content path is exercised in `crates/bloom-watch/tests/`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_executor_starts_with_preexisting_spec() {
        use bloom_watch::{WatchKind, WatchSpec};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::at(dir.path());
        home.ensure().unwrap();

        // Seed a spec on disk *before* daemon construction.
        let registry = Arc::new(WatchRegistry::new(home.watch_dir()).unwrap());
        registry
            .add(WatchSpec {
                id: "w-0001".into(),
                wallet: "alice".into(),
                created_ms: 1,
                kind: WatchKind::Block {
                    chain: "anvil".into(),
                },
                note: None,
            })
            .unwrap();
        drop(registry);

        let d = Daemon::from_home(home.clone()).unwrap();
        // The handler picks up specs scanned at registry construction time.
        let entries = d
            .vfs
            .list(&VfsPath::parse("/watch").unwrap())
            .await
            .unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"w-0001"),
            "expected pre-seeded spec to appear: {names:?}"
        );

        // Drive a tick directly to prove the executor's loop logic is
        // wired (the auto-spawned task may not hit RPC in this offline
        // test environment, but tick_once fails silently on missing
        // chain). After the tick the executor should still be running;
        // shutdown should stop it cleanly.
        let mut state = bloom_watch::executor::ExecutorState::default();
        let _ = d.watch_executor.tick_once(&mut state).await;
        // shutdown is idempotent and should complete promptly.
        tokio::time::timeout(Duration::from_secs(2), d.shutdown())
            .await
            .expect("shutdown timed out");
    }

    /// A minimal loopback JSON-RPC stub answering just enough Solana RPC
    /// methods to exercise a real daemon boot: `getGenesisHash` and
    /// `getSignatureStatuses` (so the spawned reconciler can mine whatever
    /// signature it asks about — this stub answers "finalized" for any of
    /// them, since the caller controls which signature is actually staged).
    async fn spawn_solana_node_stub(genesis_hash: String) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let genesis_hash = genesis_hash.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let req_body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                    let method = serde_json::from_str::<serde_json::Value>(req_body)
                        .ok()
                        .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(String::from))
                        .unwrap_or_default();
                    let body = match method.as_str() {
                        "getGenesisHash" => {
                            format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{genesis_hash}"}}"#)
                        }
                        "getSignatureStatuses" => r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":5},"value":[{"slot":5,"confirmations":null,"err":null,"confirmationStatus":"finalized"}]}}"#.to_string(),
                        _ => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#.to_string(),
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}/")
    }

    struct DaemonTestBroker;
    impl bloom_broker_api::MachineBrokerService for DaemonTestBroker {
        fn dispatch<'a>(
            &'a self,
            request: bloom_broker_api::MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse> {
            Box::pin(async move {
                Err(bloom_broker_api::ProtocolError::new(
                    bloom_broker_api::ProtocolErrorCode::UnknownMethod,
                    format!("unhandled {request:?}"),
                ))
            })
        }
    }

    /// A provenance catalog authorizing both the EVM triad-signing seam
    /// (`transaction.confirm`, required unconditionally whenever a broker +
    /// catalog are supplied — see `from_home_inner`) and the Solana one
    /// (`solana.transfer.confirm`), so `from_home_with_permit_and_broker`
    /// actually reaches the Solana engine/reconciler construction path.
    fn solana_and_evm_catalog() -> bloom_broker_api::ProvenanceCatalog {
        bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![
                bloom_broker_api::ProvenanceRecord {
                    subject: bloom_broker_api::ProvenanceSubject::System {
                        component_id: bloom_broker_api::Token::new("bloom-machine").unwrap(),
                        operation_class: bloom_broker_api::Token::new("transaction.confirm")
                            .unwrap(),
                    },
                    publisher: bloom_broker_api::Token::new("bloom-installer").unwrap(),
                    petal_lineage: None,
                    operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                        operation_class: bloom_broker_api::Token::new("transaction.confirm")
                            .unwrap(),
                        fee_asset: Some(bloom_broker_api::ProvenanceFeeAsset {
                            chain: bloom_broker_api::Token::new("ethereum").unwrap(),
                            asset: "native".into(),
                        }),
                    }],
                    installer_key_id: bloom_broker_api::Token::new("installer-key").unwrap(),
                    installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[11; 64]),
                },
                bloom_broker_api::ProvenanceRecord {
                    subject: bloom_broker_api::ProvenanceSubject::System {
                        component_id: bloom_broker_api::Token::new("bloom-machine").unwrap(),
                        operation_class: bloom_broker_api::Token::new("solana.transfer.confirm")
                            .unwrap(),
                    },
                    publisher: bloom_broker_api::Token::new("bloom-installer").unwrap(),
                    petal_lineage: None,
                    operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                        operation_class: bloom_broker_api::Token::new("solana.native-transfer")
                            .unwrap(),
                        fee_asset: Some(bloom_broker_api::ProvenanceFeeAsset {
                            chain: bloom_broker_api::Token::new("solana").unwrap(),
                            asset: "native".into(),
                        }),
                    }],
                    installer_key_id: bloom_broker_api::Token::new("installer-key").unwrap(),
                    installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[11; 64]),
                },
            ],
        }
    }

    // Fix B (PLAN-SOLANA-PR-FIXES.md): SolanaReconciler is built and
    // unit-tested in `bloom-solana-tx` but was never constructed or spawned
    // by `bloom-daemon` — a broadcast Solana transfer's `receipt.json` never
    // populated. This is a daemon-level test, not a direct
    // `SolanaReconciler` invocation: it boots a real `Daemon` and asserts on
    // the effect the *running daemon* produces on disk.
    #[tokio::test(flavor = "multi_thread")]
    async fn daemon_spawns_solana_reconciler_and_it_populates_receipt_json() {
        // A real 32-byte base58 genesis hash: config validation rejects a
        // broadcast-enabled pin that cannot decode to 32 bytes.
        let genesis_hash = bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH.to_string();
        let signature = "sig-0001".to_string();
        let rpc_endpoint = spawn_solana_node_stub(genesis_hash.clone()).await;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = HomeDir::at(tmp.path());
        home.ensure().unwrap();
        let config_toml = format!(
            r#"
default_chain = "ethereum"

[chains.ethereum]
name = "ethereum"
chain_id = 31337
rpc_urls = ["http://127.0.0.1:1"]
native_symbol = "ETH"
native_decimals = 18

[solana_chains.solana-devnet]
name = "solana-devnet"
expected_genesis_base58 = "{genesis_hash}"
[[solana_chains.solana-devnet.endpoints]]
url = "{rpc_endpoint}"
weight = 100
"#
        );
        std::fs::write(home.config_path(), config_toml).unwrap();

        // Seed a broadcast-but-unreconciled entry directly in the outbox
        // the daemon's Solana engine (and reconciler) will be constructed
        // over — written *before* boot so it's already there for the
        // reconciler's first tick (which, per `tokio::time::interval`
        // semantics, fires immediately on spawn, not after the interval).
        let outbox = bloom_solana_tx::outbox::SolanaOutbox::new(home.solana_outbox_dir()).unwrap();
        let staged = bloom_solana_tx::types::StagedSolanaTransfer {
            id: "0001-00001".into(),
            wallet: "alice".into(),
            chain: "solana-devnet".into(),
            fee_payer: "FEEPAYER111111111111111111111111111111111".into(),
            account_fingerprint: None,
            account_derivation_path: None,
            destination: "DEST111111111111111111111111111111111111111".into(),
            lamports: 1_000_000,
            fee_lamports: 5_000,
            genesis_hash,
            blockhash: "BLOCKHASH111111111111111111111111111111111111".into(),
            last_valid_block_height: 100,
            message_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"m"),
            payload_digest_hex: "ab".repeat(32),
            signature: None,
            created_ms: 1,
            expires_ms: 0,
            status: bloom_solana_tx::types::SolanaTxStatus::Pending,
        };
        outbox.write_pending(&staged, "plan").unwrap();
        let entry = outbox
            .record_signature("alice", "solana-devnet", &staged.id, &signature)
            .unwrap();
        outbox
            .write_broadcast_attempt(&entry, &signature, b"raw", 1)
            .unwrap();
        outbox
            .transition(&entry, bloom_solana_tx::outbox::SolanaOutboxState::Sent)
            .unwrap();

        let permit = Arc::new(HomeWritePermit::acquire(&home).unwrap());
        let broker = MachineBrokerClient::new(Arc::new(DaemonTestBroker));
        let daemon = Daemon::from_home_with_permit_and_broker(
            home.clone(),
            permit,
            broker,
            solana_and_evm_catalog(),
        )
        .expect("daemon boots");

        let receipt_path = home
            .solana_outbox_dir()
            .join("alice")
            .join("solana-devnet")
            .join("sent")
            .join(&staged.id)
            .join("receipt.json");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !receipt_path.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            receipt_path.exists(),
            "the running daemon's spawned SolanaReconciler must write receipt.json \
             for a broadcast, unreconciled transfer — not just a directly-invoked one"
        );
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(receipt["outcome"], "success");
        assert_eq!(receipt["signature"], signature);

        tokio::time::timeout(Duration::from_secs(2), daemon.shutdown())
            .await
            .expect("shutdown timed out");
    }

    #[test]
    fn daemon_boots_without_mempool_config() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = HomeDir::at(tmp.path());
        let daemon = Daemon::from_home(home).expect("daemon boots");
        assert!(daemon.config.mempool.is_empty());
        assert!(daemon.config.private_rpc.is_empty());
    }

    #[tokio::test]
    async fn daemon_skips_mempool_for_unknown_chain() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = HomeDir::at(tmp.path());
        home.ensure().unwrap();
        // Write a config with a mempool entry pointing at a chain not in [chains.*]
        let config_toml = r#"
default_chain = "ethereum"
[chains.ethereum]
name = "ethereum"
chain_id = 1
rpc_urls = ["http://127.0.0.1:8545"]
native_symbol = "ETH"
native_decimals = 18

[mempool.bogus_chain]
provider = "alchemy"
ws_url = "wss://example.invalid"
"#;
        std::fs::write(home.config_path(), config_toml).unwrap();
        // The chain has no real RPC; daemon still boots because chain
        // creation is best-effort (see existing chain_skipped path).
        let daemon = Daemon::from_home(home).expect("daemon boots");
        // Confirm the config was actually parsed with the bogus_chain entry
        // (so we know the skip path was exercised, not just absent).
        assert!(
            daemon.config.mempool.contains_key("bogus_chain"),
            "expected bogus_chain in parsed config"
        );
        // No mempool shutdown handle: the bogus chain was skipped because
        // it doesn't appear in [chains.*].
        assert!(daemon.mempool_shutdown.lock().is_empty());
    }

    /// Register an unreachable EVM chain: every validation branch below
    /// answers before any upstream use, so a regression that starts
    /// dialling fails loudly (connection refused) instead of hanging.
    fn deployment_validation_chain(daemon: &Daemon) {
        let spec = ChainSpec {
            name: "anvil".into(),
            chain_id: 31337,
            rpc_urls: vec!["http://127.0.0.1:1".into()],
            rpc_endpoints: Vec::new(),
            etherscan_api_url: None,
            display_name: None,
            native_symbol: "ETH".into(),
            native_decimals: 18,
            legacy_tx: false,
            op_stack: false,
        };
        daemon.chains.add(ChainClient::new(spec).unwrap());
    }

    fn deployment_daemon() -> (tempfile::TempDir, Daemon) {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::from_home(HomeDir::at(dir.path())).unwrap();
        deployment_validation_chain(&daemon);
        (dir, daemon)
    }

    #[tokio::test]
    async fn deployment_rpc_rejects_bad_names_and_unknown_chains() {
        let (_dir, daemon) = deployment_daemon();
        for (wallet, chain) in [
            ("", "anvil"),
            ("alice", ""),
            ("alice/with-slash", "anvil"),
            ("alice", "anvil!"),
        ] {
            let reply = daemon
                .deployment_rpc(wallet, chain, "bloom_deploymentList", serde_json::json!([]))
                .await;
            assert_eq!(
                reply["error"]["code"],
                serde_json::json!(-32602),
                "{wallet}/{chain}: {reply}"
            );
        }
        let reply = daemon
            .deployment_rpc(
                "alice",
                "nope",
                "bloom_deploymentList",
                serde_json::json!([]),
            )
            .await;
        assert_eq!(reply["error"]["message"], "unknown chain");
    }

    #[tokio::test]
    async fn deployment_rpc_validates_params_and_ids_without_a_node() {
        let (_dir, daemon) = deployment_daemon();
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentList",
                serde_json::json!({}),
            )
            .await;
        assert_eq!(reply["error"]["message"], "params must be an array");
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentList",
                serde_json::json!([]),
            )
            .await;
        assert_eq!(reply["result"], serde_json::json!([]));
        for params in [
            serde_json::json!(["nope"]),
            serde_json::json!(["deploy-abc"]),
        ] {
            let reply = daemon
                .deployment_rpc("alice", "anvil", "bloom_deploymentStatus", params)
                .await;
            assert_eq!(
                reply["error"]["message"], "invalid deployment ID",
                "{reply}"
            );
        }
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentStatus",
                serde_json::json!([42]),
            )
            .await;
        assert_eq!(reply["error"]["message"], "expected deployment ID");
        let missing = format!("deploy-{}", "ab".repeat(32));
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentStatus",
                serde_json::json!([missing]),
            )
            .await;
        assert_eq!(reply["error"]["message"], "deployment not found");
    }

    #[tokio::test]
    async fn deployment_status_rejects_a_foreign_chain_id() {
        let (_dir, daemon) = deployment_daemon();
        let id = format!("deploy-{}", "cd".repeat(32));
        let staged = bloom_proto::StagedTx {
            id: id.clone(),
            wallet: "alice".into(),
            chain: "anvil".into(),
            chain_id: 1,
            from: "0x0000000000000000000000000000000000000001".into(),
            to: None,
            value_wei: "0".into(),
            data_hex: "0x60006000f3".into(),
            gas_limit: 21_000,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 1,
            expires_ms: 0,
            status: bloom_proto::TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::ContractCreation,
            tx_hash: None,
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        };
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "plan")
            .unwrap();
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentStatus",
                serde_json::json!([id]),
            )
            .await;
        assert_eq!(
            reply["error"]["message"],
            "deployment belongs to a different chain ID than the current profile"
        );
    }

    #[tokio::test]
    async fn deployment_list_reports_a_restaged_id_once() {
        let (_dir, daemon) = deployment_daemon();
        let id = format!("deploy-{}", "ef".repeat(32));
        let staged = bloom_proto::StagedTx {
            id: id.clone(),
            wallet: "alice".into(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: "0x0000000000000000000000000000000000000001".into(),
            to: None,
            value_wei: "0".into(),
            data_hex: "0x60006000f3".into(),
            gas_limit: 21_000,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 1,
            expires_ms: 0,
            status: bloom_proto::TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::ContractCreation,
            tx_hash: None,
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        };
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "plan")
            .unwrap();
        // The same id restaged after failure: a fresh pending row plus the
        // quarantined failed row. List must still show it once.
        let entry = daemon
            .tx_engine
            .outbox
            .read_in_state(
                "alice",
                "anvil",
                &id,
                bloom_tx::outbox::OutboxState::Pending,
            )
            .unwrap();
        daemon
            .tx_engine
            .outbox
            .transition(&entry, bloom_tx::outbox::OutboxState::Failed)
            .unwrap();
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "plan")
            .unwrap();
        let reply = daemon
            .deployment_rpc(
                "alice",
                "anvil",
                "bloom_deploymentList",
                serde_json::json!([]),
            )
            .await;
        assert_eq!(reply["result"], serde_json::json!([id]));
    }

    /// Boots a daemon with one valid mempool chain and verifies that the
    /// bump scanner and backends probe tasks were both spawned (their
    /// shutdown senders are non-empty), and that the StatusHandler's
    /// `status/backends/mempool` reads back a non-empty snapshot.
    #[tokio::test]
    async fn daemon_wires_bump_scanner_and_backends_probe_for_mempool_chain() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = HomeDir::at(tmp.path());
        home.ensure().unwrap();
        let config_toml = r#"
default_chain = "ethereum"
[chains.ethereum]
name = "ethereum"
chain_id = 1
rpc_urls = ["http://127.0.0.1:8545"]
native_symbol = "ETH"
native_decimals = 18

[mempool.ethereum]
provider = "alchemy"
ws_url = "wss://example.invalid"
"#;
        std::fs::write(home.config_path(), config_toml).unwrap();
        let daemon = Daemon::from_home(home).expect("daemon boots");

        assert!(
            !daemon.bump_shutdown.lock().is_empty(),
            "bump scanner should be spawned when at least one mempool chain is configured"
        );
        assert!(
            !daemon.probe_shutdown.lock().is_empty(),
            "backends probe should be spawned when at least one mempool chain is configured"
        );

        let path = bloom_vfs::VfsPath::parse("status/backends/mempool").unwrap();
        let body = daemon
            .vfs
            .read(&path)
            .await
            .expect("status/backends/mempool readable");
        let s = std::str::from_utf8(&body).unwrap();
        assert!(
            s.contains("ethereum") && s.contains("alchemy"),
            "expected mempool snapshot to mention ethereum + alchemy; got: {s}"
        );

        tokio::time::timeout(Duration::from_secs(2), daemon.shutdown())
            .await
            .expect("shutdown timed out");
    }

    #[tokio::test]
    async fn daemon_construction_does_not_start_update_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::from_home(HomeDir::at(dir.path())).unwrap();

        assert!(
            daemon.update_shutdown.lock().is_empty(),
            "short-lived daemon construction must not start the GitHub update refresher"
        );
    }

    #[test]
    fn daemon_construction_does_not_launch_wallet_projection_refresh() {
        let source = include_str!("lib.rs");
        let constructor_start = source.find("fn from_home_inner(").unwrap();
        let constructor_end = source[constructor_start..]
            .find("\n    pub fn start_workers")
            .map(|offset| constructor_start + offset)
            .unwrap();
        let constructor = &source[constructor_start..constructor_end];

        assert!(
            !constructor.contains("spawn_wallet_projection_refresh("),
            "short-lived daemon construction must not contact Broker to refresh wallet projections"
        );
    }

    #[tokio::test]
    async fn long_lived_background_tasks_launch_wallet_projection_refresh() {
        let directory = tempfile::tempdir().unwrap();
        let mut daemon = Daemon::from_home(HomeDir::at(directory.path())).unwrap();
        let projections = Arc::new(ProjectionRefreshFixture {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        daemon.wallet_projections = projections.clone();

        let tasks = daemon.spawn_background_tasks();
        tokio::time::timeout(Duration::from_secs(2), async {
            while projections.calls.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("long-lived daemon did not launch wallet projection refresh");
        assert_eq!(
            projections.calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        tasks.shutdown().await;
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn background_task_shutdown_awaits_wallet_projection_refresh() {
        let directory = tempfile::tempdir().unwrap();
        let mut daemon = Daemon::from_home(HomeDir::at(directory.path())).unwrap();
        let projections = Arc::new(BlockingProjectionRefreshFixture {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            completed: std::sync::atomic::AtomicBool::new(false),
        });
        daemon.wallet_projections = projections.clone();

        let tasks = daemon.spawn_background_tasks();
        projections.started.notified().await;
        let mut shutdown = tokio::spawn(tasks.shutdown());
        tokio::task::yield_now().await;
        assert!(
            !shutdown.is_finished(),
            "graceful shutdown returned while the audited projection refresh was in flight"
        );

        projections.release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), &mut shutdown)
            .await
            .expect("graceful shutdown did not await the projection refresh")
            .unwrap();
        assert!(
            projections
                .completed
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn repeated_background_startup_coalesces_wallet_projection_refresh() {
        let directory = tempfile::tempdir().unwrap();
        let mut daemon = Daemon::from_home(HomeDir::at(directory.path())).unwrap();
        let projections = Arc::new(ProjectionRefreshFixture {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        daemon.wallet_projections = projections.clone();

        let first = daemon.spawn_background_tasks();
        let second = daemon.spawn_background_tasks();
        tokio::time::timeout(Duration::from_secs(2), async {
            while projections.calls.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("long-lived daemon did not launch wallet projection refresh");
        tokio::task::yield_now().await;
        assert_eq!(
            projections.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "repeated background startup must not duplicate the audited boot refresh"
        );

        second.shutdown().await;
        first.shutdown().await;
        daemon.shutdown().await;
    }

    /// Fix #3: the spawned sweeper drops expired pending entries into
    /// `failed/` on its own. We don't wait for the natural 60s tick;
    /// instead the test calls `outbox.sweep_expired` itself to keep
    /// runtime short, but verifies that `spawn_background_tasks` returns
    /// a guard that cleans up cleanly when shut down.
    #[tokio::test]
    async fn sweep_background_task_handles_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::at(dir.path());
        let d = Daemon::from_home(home).unwrap();
        let tasks = d.spawn_background_tasks();
        assert_eq!(
            d.update_shutdown.lock().len(),
            1,
            "long-lived background tasks should start one update refresher"
        );
        // Seed an already-expired pending entry; the foreground call
        // exercises the same code the spawned task runs.
        let staged = bloom_proto::StagedTx {
            id: "0001-test".into(),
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
            expires_ms: 1,
            status: bloom_proto::TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::Unknown,
            tx_hash: None,
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        };
        d.tx_engine.outbox.write_pending(&staged, "p").unwrap();
        let n = run_expiry_sweep_once(&d.tx_engine.outbox, &d.audit, 2).unwrap();
        assert_eq!(n, 1);
        let records = d.audit.tail(2).unwrap();
        assert_eq!(records[0].kind, "machine.effect.intent");
        assert_eq!(
            records[0].data["details"]["operation"],
            "tx.outbox.sweep_expired"
        );
        assert_eq!(records[1].kind, "machine.effect.result");
        assert_eq!(records[1].data["result"]["swept"], 1);

        // Shutdown completes promptly.
        tokio::time::timeout(std::time::Duration::from_secs(2), tasks.shutdown())
            .await
            .expect("background task did not honour shutdown signal");
    }

    #[tokio::test]
    async fn idle_expiry_sweeps_leave_the_audit_journal_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::at(dir.path());
        let d = Daemon::from_home(home.clone()).unwrap();
        let solana_outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(home.solana_outbox_dir()).unwrap();
        let before = d.audit.count().unwrap();
        for now_ms in [1_u128, 2, 3] {
            assert_eq!(
                run_expiry_sweep_once(&d.tx_engine.outbox, &d.audit, now_ms).unwrap(),
                0
            );
            assert_eq!(
                run_solana_expiry_sweep_once(
                    &solana_outbox,
                    &d.audit,
                    now_ms,
                    &std::collections::HashMap::new(),
                    &std::collections::HashSet::new(),
                )
                .unwrap(),
                0
            );
        }
        assert_eq!(
            d.audit.count().unwrap(),
            before,
            "idle sweeps must not append records"
        );
        assert!(d.audit.pending_effect_correlations().unwrap().is_empty());
    }

    // Fix D (PLAN-SOLANA-PR-FIXES.md): the periodic sweep task only ever
    // knew about the EVM outbox — `solana_engines`' outbox root was never
    // passed to it at all, so even a correctly-set Solana expiry wouldn't
    // get swept. Same pattern as `sweep_background_task_handles_shutdown`
    // above: call the sweep function directly rather than waiting on the
    // real 60s tick, but exercise the exact outbox root
    // `spawn_background_tasks` itself constructs (`home.outbox_dir()`).
    /// A loopback Solana RPC answering `getBlockHeight` with `height`, or
    /// failing every request when `height` is `None`.
    async fn spawn_solana_height_stub(height: Option<u64>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _ = socket.read(&mut [0u8; 8192]).await;
                let body = match height {
                    Some(h) => format!(r#"{{"jsonrpc":"2.0","id":1,"result":{h}}}"#),
                    None => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"down"}}"#
                        .to_string(),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        format!("http://{addr}/")
    }

    /// Every configured endpoint must be past the window before the sweep
    /// may retire even an unsigned entry.
    #[tokio::test]
    async fn solana_sweep_height_requires_every_endpoint() {
        let fast = spawn_solana_height_stub(Some(200)).await;
        for slow in [Some(50), None] {
            let slow = spawn_solana_height_stub(slow).await;
            let registry = bloom_solana::SolanaChainRegistry::new();
            registry.add(
                bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
                    name: "solana-devnet".into(),
                    endpoints: [&fast, &slow]
                        .map(|url| bloom_solana::EndpointSpec {
                            url: url.to_string(),
                            weight: 100,
                            cu_per_sec: None,
                            max_rps: None,
                            http_only: false,
                        })
                        .to_vec(),
                    expected_genesis_base58: None,
                })
                .unwrap(),
            );
            let heights = solana_sweep_heights(&registry).await;
            assert!(heights.get("solana-devnet").is_none_or(|h| *h <= 50));
        }
    }

    #[tokio::test]
    async fn solana_sweep_reaps_an_expired_staged_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::at(dir.path());
        let d = Daemon::from_home(home.clone()).unwrap();

        let solana_outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(home.solana_outbox_dir()).unwrap();
        let staged = bloom_solana_tx::types::StagedSolanaTransfer {
            id: "0001-test".into(),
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
            last_valid_block_height: 100,
            message_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"m"),
            payload_digest_hex: "ab".repeat(32),
            signature: None,
            created_ms: 0,
            expires_ms: 1,
            status: bloom_solana_tx::types::SolanaTxStatus::Pending,
        };
        solana_outbox.write_pending(&staged, "plan").unwrap();

        let n = run_solana_expiry_sweep_once(
            &solana_outbox,
            &d.audit,
            2,
            &std::collections::HashMap::from([("solana-devnet".to_string(), 101_u64)]),
            &std::collections::HashSet::new(),
        )
        .unwrap();
        assert_eq!(n, 1, "an abandoned, expired Solana stage must be reaped");
        let records = d.audit.tail(2).unwrap();
        assert_eq!(records[0].kind, "machine.effect.intent");
        assert_eq!(
            records[0].data["details"]["operation"],
            "solana_tx.outbox.sweep_expired"
        );
        assert_eq!(records[1].kind, "machine.effect.result");
        assert_eq!(records[1].data["result"]["swept"], 1);

        solana_outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &staged.id,
                bloom_solana_tx::outbox::SolanaOutboxState::Failed,
            )
            .expect("swept entry moves to failed");
    }

    #[test]
    fn expiry_sweep_audit_prewrite_failure_prevents_durable_move() {
        let dir = tempfile::tempdir().unwrap();
        let d = Daemon::from_home(HomeDir::at(dir.path())).unwrap();
        let staged = bloom_proto::StagedTx {
            id: "0001-audit-failure".into(),
            wallet: "alice".into(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: "0x0000000000000000000000000000000000000001".into(),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21_000,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms: 0,
            expires_ms: 1,
            status: bloom_proto::TxStatus::Pending,
            action_kind: bloom_proto::TxActionKind::Unknown,
            tx_hash: None,
            token: None,
            nft: None,
            usd_value: None,
            valuation: None,
            depends_on: None,
            action_id: None,
            execution_origin: None,
        };
        d.tx_engine.outbox.write_pending(&staged, "p").unwrap();
        d.audit.fail_next_write_for_test();
        assert!(run_expiry_sweep_once(&d.tx_engine.outbox, &d.audit, 2).is_err());
        let entry = d
            .tx_engine
            .outbox
            .read("alice", "anvil", "0001-audit-failure")
            .unwrap();
        assert_eq!(entry.state, bloom_tx::outbox::OutboxState::Pending);
        assert!(d.audit.mutation_degradation().is_some());
    }

    #[tokio::test]
    async fn wallet_projection_boot_refresh_prewrite_failure_prevents_broker_read() {
        let directory = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(directory.path().join("audit.jsonl")).unwrap();
        let projections = ProjectionRefreshFixture {
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        audit.fail_next_write_for_test();
        assert!(
            refresh_wallet_projections_once(&projections, &audit)
                .await
                .is_err()
        );
        assert_eq!(
            projections.calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(audit.mutation_degradation().is_some());
    }

    #[tokio::test]
    async fn wallet_projection_boot_refresh_result_loss_latches_on_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let audit = AuditLog::open(&path).unwrap();
        let projections = ProjectionRefreshFixture {
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        audit.fail_after_writes_for_test(1);
        assert!(
            refresh_wallet_projections_once(&projections, &audit)
                .await
                .is_err()
        );
        assert_eq!(
            projections.calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        drop(audit);
        let restarted = AuditLog::open(&path).unwrap();
        assert!(restarted.mutation_degradation().is_some());
        assert_eq!(restarted.pending_effect_correlations().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cancelled_wallet_projection_refresh_closes_its_audit_correlation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let audit = Arc::new(AuditLog::open(&path).unwrap());
        let projections = Arc::new(BlockingProjectionRefreshFixture {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            completed: std::sync::atomic::AtomicBool::new(false),
        });

        let refresh = spawn_wallet_projection_refresh(projections.clone(), audit.clone());
        projections.started.notified().await;
        refresh.abort();
        assert!(refresh.await.unwrap_err().is_cancelled());
        drop(audit);

        let restarted = AuditLog::open(&path).unwrap();
        assert!(
            restarted.pending_effect_correlations().unwrap().is_empty(),
            "cancelling an in-flight refresh must append a terminal audit result"
        );
    }

    #[tokio::test]
    async fn wallet_projection_boot_refresh_timeout_closes_its_audit_correlation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let audit = AuditLog::open(&path).unwrap();
        let projections = NeverCompletingProjectionRefreshFixture {
            cached_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        assert!(
            refresh_wallet_projections_once_with_timeout(
                &projections,
                &audit,
                Duration::from_millis(10),
            )
            .await
            .is_err()
        );
        drop(audit);

        let restarted = AuditLog::open(&path).unwrap();
        assert!(restarted.pending_effect_correlations().unwrap().is_empty());
    }

    // ----- numbered-account Petal isolation -----

    /// One derived child of wallet "w": its KeyRef, published projection
    /// fields, and the bytes its fingerprint is taken over.
    struct AccountChild {
        key_ref: bloom_broker_api::KeyRef,
        path: String,
        profile: bloom_broker_api::DerivationProfile,
        spki: Vec<u8>,
        suites: Vec<bloom_broker_api::CryptoSuite>,
        address: String,
    }

    fn account_child(seed: u8, number: u32, evm: bool) -> AccountChild {
        use sha2::Digest as _;
        let (path, key_spec, profile, suites, spki, address) = if evm {
            let mut spki = vec![0x02];
            spki.extend(std::iter::repeat_n(seed, 32));
            (
                format!("m/44'/60'/0'/0/{number}"),
                bloom_broker_api::KeySpec::Secp256k1,
                bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                vec![bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable],
                spki,
                format!("0x{:040x}", u64::from(seed)),
            )
        } else {
            let mut spki = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            spki.extend(std::iter::repeat_n(seed, 32));
            (
                format!("m/44'/501'/{number}'/0'"),
                bloom_broker_api::KeySpec::Ed25519,
                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                vec![bloom_broker_api::CryptoSuite::Ed25519Message],
                spki,
                bs58_number(seed),
            )
        };
        let fingerprint =
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into());
        AccountChild {
            key_ref: bloom_broker_api::KeyRef {
                backend: bloom_broker_api::Token::new("local").unwrap(),
                backend_instance: bloom_broker_api::Token::new("iso").unwrap(),
                locator: format!(
                    "wallet/derived/{}-{number}",
                    if evm { "evm" } else { "solana" }
                ),
                key_spec,
                public_key_fingerprint: fingerprint,
                derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                    wallet_seed_ref: bloom_broker_api::Token::new("w-seed").unwrap(),
                    profile,
                    path: path.clone(),
                }),
            },
            path,
            profile,
            spki,
            suites,
            address,
        }
    }

    fn bs58_number(seed: u8) -> String {
        // The fixture Broker projects the address belonging to the same raw
        // Ed25519 public-key bytes carried by the account SPKI.
        bs58::encode([seed; 32]).into_string()
    }

    fn derived_account_public(child: &AccountChild) -> bloom_broker_api::DerivedAccountPublic {
        bloom_broker_api::DerivedAccountPublic {
            key_ref: child.key_ref.clone(),
            wallet_seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
            derivation_profile: child.profile,
            path: child.path.clone(),
            canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&child.spki),
            public_key_encoding: if child
                .key_ref
                .key_spec
                .eq(&bloom_broker_api::KeySpec::Ed25519)
            {
                bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer
            } else {
                bloom_broker_api::PublicKeyEncoding::Secp256k1SpkiDer
            },
            public_key_fingerprint: child.key_ref.public_key_fingerprint.clone(),
            supported_crypto_suites: child.suites.clone(),
            chain_projections: vec![bloom_broker_api::ChainAccountProjection {
                chain_family: bloom_broker_api::Token::new(
                    if child
                        .key_ref
                        .key_spec
                        .eq(&bloom_broker_api::KeySpec::Ed25519)
                    {
                        "solana"
                    } else {
                        "evm"
                    },
                )
                .unwrap(),
                caip2: if child
                    .key_ref
                    .key_spec
                    .eq(&bloom_broker_api::KeySpec::Ed25519)
                {
                    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into()
                } else {
                    "eip155:1".into()
                },
                caip10: child.address.clone(),
                address: child.address.clone(),
                address_encoding: if child
                    .key_ref
                    .key_spec
                    .eq(&bloom_broker_api::KeySpec::Ed25519)
                {
                    bloom_broker_api::AddressEncoding::Base58
                } else {
                    bloom_broker_api::AddressEncoding::Hex0x
                },
            }],
            lifecycle: bloom_broker_api::AccountLifecycleState::Active,
        }
    }

    /// A Broker fixture exposing one BIP-39 wallet "w" with EVM and Solana
    /// children at numbers 0 and 1, and a recording signing edge.
    struct TwoFamilyAccountBroker {
        children: Vec<AccountChild>,
        sign_calls: parking_lot::Mutex<Vec<bloom_broker_api::KeyRef>>,
        /// What `sealed_approval.revoke_for_key` reports, and the requests
        /// it received.
        revoke_results: parking_lot::Mutex<Option<Vec<bloom_broker_api::ApprovalPublicStatus>>>,
        revoke_requests: parking_lot::Mutex<Vec<bloom_broker_api::RevokeForKeyRequest>>,
        /// Keys whose approvals were revoked: the signing edge refuses them
        /// naming the revoked approval.
        revoked: parking_lot::Mutex<Vec<(bloom_broker_api::KeyRef, String)>>,
        /// Optional status returned by `sealed_approval.status`.
        approval_status: parking_lot::Mutex<Option<bloom_broker_api::ApprovalLifecycleState>>,
    }

    impl TwoFamilyAccountBroker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                children: vec![
                    account_child(1, 0, true),
                    account_child(2, 0, false),
                    account_child(3, 1, true),
                    account_child(4, 1, false),
                ],
                sign_calls: parking_lot::Mutex::new(Vec::new()),
                revoke_results: parking_lot::Mutex::new(None),
                revoke_requests: parking_lot::Mutex::new(Vec::new()),
                revoked: parking_lot::Mutex::new(Vec::new()),
                approval_status: parking_lot::Mutex::new(None),
            })
        }

        fn child(&self, evm: bool, number: u32) -> &AccountChild {
            self.children
                .iter()
                .find(|child| child.key_spec_is_ed25519() != evm && child.path_number() == number)
                .unwrap()
        }

        fn wallet_public(&self) -> bloom_broker_api::WalletPublic {
            let policy = self.policy();
            bloom_broker_api::WalletPublic {
                wallet_id: bloom_broker_api::Token::new("w").unwrap(),
                wallet_kind: bloom_broker_api::Token::new("local").unwrap(),
                root_key_ref: None,
                key_refs: self.children.iter().map(|c| c.key_ref.clone()).collect(),
                policy_version: bloom_broker_api::DecimalU64::new(1),
                policy_digest: policy.policy_digest,
                wallet_revocation_epoch: bloom_broker_api::DecimalU64::new(0),
            }
        }

        fn policy(&self) -> bloom_broker_api::SignedPolicySnapshot {
            let canonical = serde_json::to_vec(&bloom_broker_api::CanonicalWalletPolicy {
                clear_signing: None,
                wallet_id: bloom_broker_api::Token::new("w").unwrap(),
                maximum_approval_lifetime_ms: 3_600_000,
                allowed_petal_packages: Vec::new(),
                allowed_destinations: Vec::new(),
                required_verifiers: Vec::new(),
            })
            .unwrap();
            bloom_broker_api::SignedPolicySnapshot {
                wallet_id: bloom_broker_api::Token::new("w").unwrap(),
                version: bloom_broker_api::DecimalU64::new(1),
                canonical_policy: bloom_broker_api::Base64UrlBytes::from_bytes(&canonical),
                policy_digest: bloom_broker_api::Digest32::from_bytes(
                    sha2::Sha256::digest(&canonical).into(),
                ),
                policy_signing_key_id: bloom_broker_api::Token::new("iso-policy").unwrap(),
                policy_verifying_key: bloom_broker_api::Base64UrlBytes::from_bytes(&[12; 32]),
                signer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[13; 64]),
            }
        }

        fn accounts(&self) -> bloom_broker_api::WalletAccountsPublic {
            bloom_broker_api::WalletAccountsPublic {
                wallet_id: bloom_broker_api::Token::new("w").unwrap(),
                seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                accounts: self.children.iter().map(derived_account_public).collect(),
            }
        }

        fn key_public(&self, child: &AccountChild) -> bloom_broker_api::KeyPublic {
            bloom_broker_api::KeyPublic {
                key_ref: child.key_ref.clone(),
                role: bloom_broker_api::KeyRole::Derived,
                canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&child.spki),
                addresses: vec![child.address.clone()],
                supported_crypto_suites: child.suites.clone(),
            }
        }

        fn signing_result(
            &self,
            request: &bloom_broker_api::MachineSignRequest,
        ) -> bloom_broker_api::SigningResult {
            let width = match request.crypto_suite.signature_encoding() {
                bloom_broker_api::SignatureEncoding::Secp256k1Recoverable65 => 65,
                bloom_broker_api::SignatureEncoding::Ed25519Raw64 => 64,
            };
            let count = match &request.payloads {
                bloom_broker_api::SigningPayloads::Single { .. } => 1,
                bloom_broker_api::SigningPayloads::Batch { children } => children.len(),
            };
            self.sign_calls.lock().push(request.key_ref.clone());
            bloom_broker_api::SigningResult {
                operation_id: request.operation_id.clone(),
                operation_digest: request.operation_digest.clone(),
                signatures: std::iter::repeat_n(
                    bloom_broker_api::NormalizedSignature {
                        crypto_suite: request.crypto_suite,
                        bytes: bloom_broker_api::Base64UrlBytes::from_bytes(&vec![7_u8; width]),
                    },
                    count,
                )
                .collect(),
                signer_receipt_digest: bloom_broker_api::Digest32::from_bytes([9; 32]),
                broker_receipt_digest: bloom_broker_api::Digest32::from_bytes([10; 32]),
            }
        }
    }

    impl AccountChild {
        fn fingerprint_hex(&self) -> &str {
            self.key_ref.public_key_fingerprint.as_str()
        }

        fn key_spec_is_ed25519(&self) -> bool {
            matches!(self.key_ref.key_spec, bloom_broker_api::KeySpec::Ed25519)
        }

        fn path_number(&self) -> u32 {
            if self.key_spec_is_ed25519() {
                // m/44'/501'/<n>'/0'
                self.path
                    .split('/')
                    .nth(3)
                    .and_then(|segment| segment.trim_end_matches('\'').parse().ok())
            } else {
                // m/44'/60'/0'/0/<n>
                self.path
                    .rsplit('/')
                    .next()
                    .and_then(|last| last.parse().ok())
            }
            .expect("fixture paths encode their account number")
        }
    }

    /// A stable per-key approval id so a revoked approval can be named.
    fn approval_status_for_key(
        request: &bloom_broker_api::RevokeForKeyRequest,
    ) -> bloom_broker_api::ApprovalPublicStatus {
        use sha2::Digest as _;
        bloom_broker_api::ApprovalPublicStatus {
            approval_id: bloom_broker_api::Digest32::from_bytes(
                sha2::Sha256::digest(format!("approval\0{}", request.key_ref.locator).as_bytes())
                    .into(),
            ),
            wallet_id: request.wallet_id.clone(),
            state: bloom_broker_api::ApprovalLifecycleState::Revoked,
            effective_claim_assurance: None,
            ceremony_url: None,
            ceremony_expires_at_ms: None,
        }
    }

    impl bloom_broker_api::MachineBrokerService for TwoFamilyAccountBroker {
        fn dispatch<'a>(
            &'a self,
            request: bloom_broker_api::MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse> {
            Box::pin(async move {
                use bloom_broker_api::{
                    CredentialPublic, MachineBrokerResponse, ProtocolError, ProtocolErrorCode,
                };
                match request {
                    MachineBrokerRequest::WalletListPublic(_) => {
                        Ok(MachineBrokerResponse::WalletListPublic(vec![
                            self.wallet_public(),
                        ]))
                    }
                    MachineBrokerRequest::WalletGetPublic(_) => {
                        Ok(MachineBrokerResponse::WalletGetPublic(self.wallet_public()))
                    }
                    MachineBrokerRequest::KeyListPublic(_) => {
                        Ok(MachineBrokerResponse::KeyListPublic(
                            self.children.iter().map(|c| self.key_public(c)).collect(),
                        ))
                    }
                    MachineBrokerRequest::KeyGetPublic(r) => {
                        if r.key_ref == session_key_public().key_ref {
                            return Ok(MachineBrokerResponse::KeyGetPublic(session_key_public()));
                        }
                        let child = self
                            .children
                            .iter()
                            .find(|c| c.key_ref == r.key_ref)
                            .ok_or_else(|| {
                                ProtocolError::new(
                                    ProtocolErrorCode::KeyrefMismatch,
                                    "key is not a child of this wallet",
                                )
                            })?;
                        Ok(MachineBrokerResponse::KeyGetPublic(self.key_public(child)))
                    }
                    MachineBrokerRequest::CredentialListPublic(_) => {
                        Ok(MachineBrokerResponse::CredentialListPublic(Vec::<
                            CredentialPublic,
                        >::new(
                        )))
                    }
                    MachineBrokerRequest::PolicyRead(_) => {
                        Ok(MachineBrokerResponse::PolicyRead(self.policy()))
                    }
                    MachineBrokerRequest::WalletAccounts(_) => {
                        Ok(MachineBrokerResponse::WalletAccounts(self.accounts()))
                    }
                    MachineBrokerRequest::SigningSign(r) => {
                        if let Some((_, approval_id)) = self
                            .revoked
                            .lock()
                            .iter()
                            .find(|(key, _)| *key == r.key_ref)
                        {
                            return Err(ProtocolError::new(
                                ProtocolErrorCode::ApprovalNotFound,
                                format!("approval {approval_id} was revoked"),
                            ));
                        }
                        Ok(MachineBrokerResponse::SigningSign(self.signing_result(&r)))
                    }
                    MachineBrokerRequest::SealedApprovalRevokeForKey(r) => {
                        let statuses = self
                            .revoke_results
                            .lock()
                            .clone()
                            .unwrap_or_else(|| vec![approval_status_for_key(&r)]);
                        for status in &statuses {
                            if matches!(
                                status.state,
                                bloom_broker_api::ApprovalLifecycleState::Revoked
                                    | bloom_broker_api::ApprovalLifecycleState::Failed
                                    | bloom_broker_api::ApprovalLifecycleState::Exhausted
                                    | bloom_broker_api::ApprovalLifecycleState::Expired
                                    | bloom_broker_api::ApprovalLifecycleState::Cancelled
                                    | bloom_broker_api::ApprovalLifecycleState::Orphaned
                            ) {
                                self.revoked.lock().push((
                                    r.key_ref.clone(),
                                    status.approval_id.as_str().to_owned(),
                                ));
                            }
                        }
                        self.revoke_requests.lock().push(r);
                        Ok(MachineBrokerResponse::SealedApprovalRevokeForKey(statuses))
                    }
                    MachineBrokerRequest::SigningSignBatch(r) => Ok(
                        MachineBrokerResponse::SigningSignBatch(self.signing_result(&r)),
                    ),
                    MachineBrokerRequest::SealedApprovalPrepare(r) => {
                        Ok(MachineBrokerResponse::SealedApprovalPrepare(
                            bloom_broker_api::SealedApprovalPrepareResponse {
                                approval_id: r.terms.approval_id()?,
                                state: bloom_broker_api::ApprovalPrepareState::AwaitingCeremony,
                                ceremony_url: "http://localhost:18734/ceremony/test-petal-decline"
                                    .into(),
                                ceremony_expires_at_ms: r.terms.expires_at_ms,
                                review_manifest_digest: bloom_broker_api::Digest32::from_bytes(
                                    [8; 32],
                                ),
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalStatus(r) => {
                        let state = self
                            .approval_status
                            .lock()
                            .unwrap_or(bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony);
                        Ok(MachineBrokerResponse::SealedApprovalStatus(
                            bloom_broker_api::ApprovalPublicStatus {
                                approval_id: r.id,
                                wallet_id: bloom_broker_api::Token::new("w").unwrap(),
                                state,
                                effective_claim_assurance: None,
                                ceremony_url: None,
                                ceremony_expires_at_ms: None,
                            },
                        ))
                    }
                    other => Err(ProtocolError::new(
                        ProtocolErrorCode::UnknownMethod,
                        format!("unhandled {other:?}"),
                    )),
                }
            })
        }
    }

    fn write_isolation_package_file(root: &std::path::Path, name: &str, bytes: &[u8]) {
        use std::io::Write as _;
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(bytes).unwrap();
    }

    /// Install two Petals with public and explicit numbered-account routes
    /// into the daemon home before the daemon is built. Returns the echo
    /// package hash so tests can build session states against an installed
    /// package.
    fn install_isolation_petals(home: &bloom_proto::HomeDir) -> String {
        let root = home.root().join("petals");
        let store = bloom_petals::PetalStore::open(root.join("store")).unwrap();
        let registry = Arc::new(bloom_petals::NameRegistry::open(root.join("registry")).unwrap());
        let mut echo_hash = String::new();

        for mount in ["echo", "plain"] {
            let package = root.join(format!("{mount}-package"));
            write_isolation_package_file(
                &package,
                "petal.toml",
                format!(
                    r#"schema = "bloom.petal.package.v1"
name = "{mount}"

[consent]
summary = "Isolation fixture."

[caps]
allowed = ["bloom:vfs.read"]
"#
                )
                .as_bytes(),
            );
            write_isolation_package_file(&package, "README.md", b"# fixture");
            write_isolation_package_file(&package, "AGENTS.md", b"# fixture agents");
            write_isolation_package_file(
                &package,
                &format!("petal/{mount}/message.txt.wasm"),
                include_bytes!("../../bloom-petals/tests/fixtures/route_component_no_imports.wasm"),
            );
            write_isolation_package_file(
                &package,
                &format!("petal/{mount}/intents/[wallet]/[index]/message.txt.wasm"),
                include_bytes!("../../bloom-petals/tests/fixtures/route_component_no_imports.wasm"),
            );
            let (installed, _, _) = store.install_petal_package_dir(&package).unwrap();
            if mount == "echo" {
                echo_hash = installed.hash;
            }
        }
        let _ = registry;
        echo_hash
    }

    fn account_route_context(
        wallet: &str,
        number: Option<u32>,
        fingerprint: Option<&str>,
    ) -> PetalRouteContext {
        let mut params = Vec::new();
        if let Some(number) = number {
            params.push(("bloom.wallet".to_owned(), wallet.to_owned()));
            params.push(("bloom.account".to_owned(), number.to_string()));
        }
        if let Some(fingerprint) = fingerprint {
            params.push((
                "bloom.owner_key_fingerprint".to_owned(),
                fingerprint.to_owned(),
            ));
        }
        PetalRouteContext {
            petal_root: "echo".into(),
            package_hash: "ab".repeat(32),
            route_id: "r000001".into(),
            op: "read".into(),
            path: "/message.txt".into(),
            params,
            actor: None,
        }
    }

    fn isolation_claim_jcs(preimages: &[&[u8]], suite: bloom_broker_api::CryptoSuite) -> Vec<u8> {
        use sha2::Digest as _;
        let mut batch = sha2::Sha256::new();
        batch.update(b"bloom.petal.payload-batch.v1\0");
        batch.update((preimages.len() as u64).to_be_bytes());
        for preimage in preimages {
            batch.update((preimage.len() as u64).to_be_bytes());
            batch.update(preimage);
        }
        let ordered = preimages
            .iter()
            .map(|preimage| match suite {
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable => {
                    bloom_broker_api::Digest32::from_bytes(
                        alloy::primitives::keccak256(preimage).into(),
                    )
                }
                _ => bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(preimage).into()),
            })
            .collect::<Vec<_>>();
        let claim = bloom_broker_api::PetalUseClaim {
            package_hash: bloom_broker_api::Digest32::new("ab".repeat(32)).unwrap(),
            route: "r000001".into(),
            operation_class: bloom_broker_api::Token::new("test.intent").unwrap(),
            crypto_suite: suite,
            payload_digest: bloom_broker_api::Digest32::from_bytes(batch.finalize().into()),
            ordered_hashes: ordered,
            declared_debits: Vec::new(),
            declared_destinations: Vec::new(),
            declared_fee: bloom_broker_api::DeclaredFee::None,
            nonce: bloom_broker_api::RequestNonce::new("9".repeat(32)).unwrap(),
            claim_assurance: bloom_broker_api::ClaimAssurance::MachineAsserted,
        };
        serde_jcs::to_vec(&claim).unwrap()
    }

    fn isolation_sign_request(
        context: PetalRouteContext,
        key_ref: Option<bloom_broker_api::KeyRef>,
    ) -> bloom_petals::PayloadSignRequest {
        let preimage = b"isolation-preimage";
        bloom_petals::PayloadSignRequest {
            wallet: "w".into(),
            preimage: preimage.to_vec(),
            claimed_hash: alloy::primitives::keccak256(preimage).into(),
            signature_algorithm: "secp256k1-keccak256-recoverable".into(),
            operation_class: "test.intent".into(),
            petal_use_claim_jcs: isolation_claim_jcs(
                &[preimage],
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
            ),
            claim_assurance_evidence: None,
            approval_hint: Some("c".repeat(64)),
            action: None,
            advisory: None,
            selector: bloom_broker_api::PetalSignSelector::Reusable,
            key_ref,
            context: Some(context),
        }
    }

    fn isolation_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    async fn isolation_daemon_at(dir: &tempfile::TempDir) -> (Daemon, Arc<TwoFamilyAccountBroker>) {
        let home = bloom_proto::HomeDir::at(dir.path());
        home.ensure().unwrap();
        install_isolation_petals(&home);
        let broker = TwoFamilyAccountBroker::new();
        let daemon = Daemon::from_home_with_permit_and_broker(
            home,
            Arc::new(
                bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(dir.path()))
                    .unwrap(),
            ),
            MachineBrokerClient::new(broker.clone()),
            solana_and_evm_catalog(),
        )
        .unwrap();
        (daemon, broker)
    }

    async fn isolation_daemon() -> (tempfile::TempDir, Daemon, Arc<TwoFamilyAccountBroker>) {
        let dir = isolation_dir();
        let (daemon, broker) = isolation_daemon_at(&dir).await;
        (dir, daemon, broker)
    }

    fn isolation_host(daemon: &Daemon, broker: Arc<TwoFamilyAccountBroker>) -> DaemonPetalHost {
        DaemonPetalHost::new(Arc::new(LateVfsHost::new()), daemon.audit.clone())
            .with_broker(Some(MachineBrokerClient::new(broker)))
            .with_petal_key_state_root(daemon.home.cache_dir().join("petal-key-requests"))
    }

    /// 1. Alternating the owner key between accounts gives each account its
    ///    own durable signing identity, and returning to an account reuses
    ///    its identity.
    #[tokio::test]
    async fn alternating_accounts_have_distinct_durable_signing_requests() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host = isolation_host(&daemon, broker.clone())
            .with_petal_signing_state_root(daemon.home.cache_dir().join("signing"));
        let context =
            account_route_context("w", Some(0), Some(broker.child(true, 0).fingerprint_hex()));
        let mut identities = Vec::new();
        for number in [0, 1, 0] {
            let key = &broker.child(true, number).key_ref;
            let exact = host
                .petal_signing_paths(
                    &context,
                    "w",
                    "test.intent",
                    &[1; 32],
                    b"same claim",
                    Some(key),
                )
                .unwrap();
            let reusable = host
                .petal_reusable_signing_paths(&context, "w", "test.intent", 1, Some(key), None)
                .unwrap();
            identities.push((exact, reusable));
        }
        assert_ne!(identities[0], identities[1]);
        assert_eq!(identities[0], identities[2]);
        let mut changed_locator = broker.child(true, 0).key_ref.clone();
        changed_locator.locator.push_str("/different");
        assert_ne!(
            identities[0].1,
            host.petal_reusable_signing_paths(
                &context,
                "w",
                "test.intent",
                1,
                Some(&changed_locator),
                None
            )
            .unwrap()
        );
    }

    #[tokio::test]
    async fn solana_review_identity_excludes_blockhash_and_replaces_unreviewed_grants() {
        let (_dir, daemon, _) = isolation_daemon().await;
        let host = test_petal_host(&daemon)
            .with_petal_signing_state_root(daemon.home.cache_dir().join("signing"));
        let context = account_route_context("w", Some(0), None);
        let payload = hex::decode(bloom_broker_api::solana_vectors::MESSAGE_HEX).unwrap();
        let binding = bloom_broker_api::solana_message_binding(&payload).unwrap();
        let original = host
            .petal_reusable_signing_paths(&context, "w", "pumpfun.buy", 1, None, Some(&binding))
            .unwrap();
        let old = host
            .petal_reusable_signing_paths(&context, "w", "pumpfun.buy", 1, None, None)
            .unwrap();
        assert_ne!(original, old, "old opaque grants must not be reused");
        // The frozen fixture has three static accounts and one-byte count.
        let mut fresh = payload.clone();
        fresh[100..132].fill(0x55);
        let fresh_binding = bloom_broker_api::solana_message_binding(&fresh).unwrap();
        assert_eq!(binding, fresh_binding);
        assert_eq!(
            original,
            host.petal_reusable_signing_paths(
                &context,
                "w",
                "pumpfun.buy",
                1,
                None,
                Some(&fresh_binding)
            )
            .unwrap()
        );
        let mut altered = payload;
        *altered.last_mut().unwrap() ^= 1;
        let altered_binding = bloom_broker_api::solana_message_binding(&altered).unwrap();
        assert_ne!(
            original,
            host.petal_reusable_signing_paths(
                &context,
                "w",
                "pumpfun.buy",
                1,
                None,
                Some(&altered_binding)
            )
            .unwrap()
        );
    }

    #[tokio::test]
    async fn numbered_petal_outbox_inspection_and_confirmation_reject_another_sender() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host =
            test_petal_host(&daemon).with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let mut context = account_route_context("w", Some(0), None);
        let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
            "id": "scoped-outbox", "wallet": "w", "chain": "anvil", "chain_id": 31337,
            "from": broker.child(true, 0).address, "to": broker.child(true, 1).address,
            "value_wei": "0", "data_hex": "0x", "gas_limit": 21000,
            "nonce": 0, "policy_checks": [], "created_ms": 1,
            "expires_ms": 99999999999999u64, "status": "pending",
            "execution_origin": DaemonPetalHost::petal_execution_origin(&context).unwrap(),
        }))
        .unwrap();
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "# scoped fixture")
            .unwrap();
        host.evm_tx_inspect(
            "w".into(),
            "anvil".into(),
            staged.id.clone(),
            Some(context.clone()),
        )
        .await
        .unwrap();
        context.params = vec![
            ("bloom.wallet".into(), "w".into()),
            ("bloom.account".into(), "1".into()),
        ];
        let error = host
            .evm_tx_inspect(
                "w".into(),
                "anvil".into(),
                staged.id.clone(),
                Some(context.clone()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("another account")),
            "{error}"
        );
        let error = host
            .evm_tx_confirm("w".into(), "anvil".into(), staged.id, false, Some(context))
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("another account")),
            "{error}"
        );
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// A hard policy denial ends a Petal-staged entry exactly as it ends one
    /// staged directly: the confirm through its Petal fails, the entry moves
    /// to `failed/` with its deny, and nothing is signed or left to retry.
    #[tokio::test]
    async fn petal_confirm_of_a_hard_denied_entry_fails_it_without_signing() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host =
            test_petal_host(&daemon).with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let context = account_route_context("w", Some(0), None);
        let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
            "id": "denied-outbox", "wallet": "w", "chain": "ethereum", "chain_id": 1,
            "from": broker.child(true, 0).address, "to": broker.child(true, 1).address,
            "value_wei": "0", "data_hex": "0x", "gas_limit": 21000, "nonce": 0,
            "policy_checks": [{"rule": "destinations.allow", "outcome": "deny", "message": "not on allowlist"}],
            "created_ms": 1, "expires_ms": 99999999999999u64, "status": "pending",
            "execution_origin": DaemonPetalHost::petal_execution_origin(&context).unwrap(),
        }))
        .unwrap();
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "# denied fixture")
            .unwrap();
        let error = host
            .evm_tx_confirm(
                "w".into(),
                "ethereum".into(),
                staged.id.clone(),
                false,
                Some(context),
            )
            .await
            .unwrap_err();
        // The refusal names the check that denied it, so the agent reading it
        // knows the destination is the cause, not only that policy refused.
        assert_eq!(
            error.to_string(),
            "backend: confirm EVM outbox: policy denied: destinations.allow: not on allowlist"
        );
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "ethereum", &staged.id)
            .unwrap();
        assert_eq!(entry.state, bloom_tx::outbox::OutboxState::Failed);
        let checks = std::fs::read_to_string(entry.dir.join("policy_check.json")).unwrap();
        assert!(checks.contains("\"deny\""), "{checks}");
        assert!(broker.sign_calls.lock().is_empty());

        // With no deny, an unacknowledged warning is what refuses, and the
        // refusal names it the same way. The entry stays pending for a retry
        // that acknowledges it.
        let mut warned = staged;
        warned.id = "warned-outbox".into();
        warned.policy_checks = vec![bloom_proto::policy::PolicyCheck::soft(
            "caps.require_confirm_above_usd",
            bloom_proto::policy::PolicyOutcome::Warn,
            "usd 12.00 > soft 10.00",
        )];
        daemon
            .tx_engine
            .outbox
            .write_pending(&warned, "# warned fixture")
            .unwrap();
        let error = host
            .evm_tx_confirm(
                "w".into(),
                "ethereum".into(),
                warned.id.clone(),
                false,
                Some(account_route_context("w", Some(0), None)),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "backend: confirm EVM outbox: policy denied: \
             caps.require_confirm_above_usd: usd 12.00 > soft 10.00"
        );
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "ethereum", &warned.id)
            .unwrap();
        assert_eq!(entry.state, bloom_tx::outbox::OutboxState::Pending);
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// An owner-declined Petal confirm fails with `HostError::Denied` keeping
    /// the `"approval denied:"` prefix that downstream Petals match on, moves
    /// the entry to `failed/`, and never signs.
    #[tokio::test]
    async fn petal_confirm_of_a_declined_entry_fails_with_approval_denied_prefix() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rpc_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let _ = socket.read(&mut buf).await;
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        let (_dir, daemon, broker) = isolation_daemon().await;
        daemon.chains.add(
            ChainClient::new(ChainSpec {
                name: "anvil".into(),
                chain_id: 31337,
                rpc_urls: vec![format!("http://{addr}/")],
                rpc_endpoints: Vec::new(),
                etherscan_api_url: None,
                display_name: None,
                native_symbol: "ETH".into(),
                native_decimals: 18,
                legacy_tx: false,
                op_stack: false,
            })
            .unwrap(),
        );
        let host =
            test_petal_host(&daemon).with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let context = account_route_context("w", Some(0), None);
        let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
            "id": "declined-outbox", "wallet": "w", "chain": "anvil", "chain_id": 31337,
            "from": broker.child(true, 0).address, "to": broker.child(true, 1).address,
            "value_wei": "0", "data_hex": "0x", "gas_limit": 21000, "nonce": 0,
            "policy_checks": [],
            "created_ms": 1, "expires_ms": 99999999999999u64, "status": "pending",
            "execution_origin": DaemonPetalHost::petal_execution_origin(&context).unwrap(),
        }))
        .unwrap();
        daemon
            .tx_engine
            .outbox
            .write_pending(&staged, "# declined fixture")
            .unwrap();
        // First confirm prepares the approval ceremony.
        let prepared = host
            .evm_tx_confirm(
                "w".into(),
                "anvil".into(),
                staged.id.clone(),
                false,
                Some(context.clone()),
            )
            .await
            .unwrap();
        assert!(prepared.approval_required.is_some());

        // Owner declines the ceremony; second confirm must report Denied with
        // the stable "approval denied:" prefix and move the entry to failed/.
        *broker.approval_status.lock() = Some(bloom_broker_api::ApprovalLifecycleState::Cancelled);
        let error = host
            .evm_tx_confirm(
                "w".into(),
                "anvil".into(),
                staged.id.clone(),
                false,
                Some(context),
            )
            .await
            .unwrap_err();
        rpc_task.abort();
        assert!(
            matches!(error, HostError::Denied(ref msg) if msg.contains("approval denied:")),
            "expected HostError::Denied with 'approval denied:', got: {error}"
        );
        assert!(error.to_string().contains("approval denied:"), "{error}");
        let entry = daemon
            .tx_engine
            .outbox
            .read("w", "anvil", &staged.id)
            .unwrap();
        assert_eq!(entry.state, bloom_tx::outbox::OutboxState::Failed);
        assert!(broker.sign_calls.lock().is_empty());
    }

    #[tokio::test]
    async fn identical_petal_evm_stage_requests_reuse_only_the_selected_account_pending_entry() {
        // A default chain: a local Anvil node is opt-in. Reusing the staged
        // entry never reaches the chain's RPC endpoint.
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host =
            test_petal_host(&daemon).with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let to = broker.child(true, 0).address.clone();

        for number in [0, 1] {
            let context = account_route_context("w", Some(number), None);
            let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
                "id": format!("account-{number}-pending"),
                "wallet": "w", "chain": "ethereum", "chain_id": 1,
                "from": broker.child(true, number).address, "to": to,
                "value_wei": "0", "data_hex": "0x", "gas_limit": 21000,
                "nonce": 0, "policy_checks": [], "created_ms": 1,
                "expires_ms": 99999999999999u64, "status": "pending",
                "execution_origin": DaemonPetalHost::petal_execution_origin(&context).unwrap(),
            }))
            .unwrap();
            daemon
                .tx_engine
                .outbox
                .write_pending(&staged, "# scoped fixture")
                .unwrap();
        }

        for number in [0, 1, 0] {
            let outcome = host
                .evm_tx_stage(EvmTransactionRequest {
                    wallet: "w".into(),
                    chain: "ethereum".into(),
                    to: to.clone(),
                    value_wei: "0".into(),
                    data_hex: "0x".into(),
                    nonce: None,
                    max_fee_per_gas: None,
                    max_priority_fee_per_gas: None,
                    context: Some(account_route_context("w", Some(number), None)),
                })
                .await
                .unwrap();
            assert_eq!(outcome.outbox_id, format!("account-{number}-pending"));
        }
        assert_eq!(
            daemon
                .tx_engine
                .outbox
                .list("w", "ethereum", OutboxState::Pending)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn numbered_session_identities_bind_exact_key_and_preserve_account_zero() {
        let broker = TwoFamilyAccountBroker::new();
        let domain = "bloom-petal-key-custody-operation/v2";
        let legacy = petal_scoped_identity(domain, "w", "lineage", "slot", None).unwrap();
        assert_eq!(
            legacy,
            blake3::hash(b"bloom-petal-key-custody-operation/v2\0w\0lineage\0slot")
        );
        let first = &broker.child(true, 1).key_ref;
        let second = &broker.child(false, 1).key_ref;
        let id = petal_scoped_identity(domain, "w", "lineage", "slot", Some(first)).unwrap();
        assert_ne!(legacy, id);
        assert_eq!(
            id,
            petal_scoped_identity(domain, "w", "lineage", "slot", Some(first)).unwrap()
        );
        assert_ne!(
            id,
            petal_scoped_identity(domain, "w", "lineage", "slot", Some(second)).unwrap()
        );
        let mut rebound = first.clone();
        rebound.locator.push_str("/other");
        assert_ne!(
            id,
            petal_scoped_identity(domain, "w", "lineage", "slot", Some(&rebound)).unwrap()
        );
        assert_eq!(owner_account_number(first), Some(1));
        assert_eq!(owner_account_number(second), Some(1));
    }

    /// A route context naming account 1 resolves the owner to account 1's
    /// family key.
    #[tokio::test]
    async fn account_one_route_context_resolves_account_one_owner() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let evm1 = broker.child(true, 1);

        let host = isolation_host(&daemon, broker.clone());
        let outcome = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", Some(1), Some(evm1.fingerprint_hex())),
                None,
            ))
            .await
            .unwrap();
        assert!(matches!(outcome, SignOutcome::Signature(_)));
        let calls = broker.sign_calls.lock();
        assert_eq!(calls.as_slice(), std::slice::from_ref(&evm1.key_ref));
    }

    /// 2. A route under account 1 cannot ask the host to sign with
    ///    account 0's key.
    #[tokio::test]
    async fn account_one_signing_with_account_zero_key_is_denied() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let evm1 = broker.child(true, 1);
        let evm0 = broker.child(true, 0);
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", Some(1), Some(evm1.fingerprint_hex())),
                Some(evm0.key_ref.clone()),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("owner")),
            "{error}"
        );
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// 3. A key from another wallet is not the mounted account's owner.
    #[tokio::test]
    async fn account_one_signing_with_a_foreign_wallet_key_is_denied() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let evm1 = broker.child(true, 1);
        let mut foreign = broker.child(true, 0).key_ref.clone();
        foreign.locator = "other-wallet/root".into();
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", Some(1), Some(evm1.fingerprint_hex())),
                Some(foreign),
            ))
            .await
            .unwrap_err();
        assert!(matches!(error, HostError::Denied(_)));
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// 4. A fingerprint from the wrong family never selects for the
    ///    requested suite.
    #[tokio::test]
    async fn wrong_family_fingerprint_cannot_select_for_the_requested_suite() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let sol1 = broker.child(false, 1);
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", Some(1), Some(sol1.fingerprint_hex())),
                None,
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("signing family")),
            "{error}"
        );
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// 5. A batch with one mismatched leg is denied whole, before signing.
    #[tokio::test]
    async fn a_batch_with_one_mismatched_leg_is_denied_whole() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let evm1 = broker.child(true, 1);
        let preimages: Vec<Vec<u8>> = vec![b"leg-one".to_vec(), b"leg-two".to_vec()];
        let mut claimed = [
            alloy::primitives::keccak256(&preimages[0]).into(),
            alloy::primitives::keccak256(&preimages[1]).into(),
        ];
        claimed[1] = [0xff; 32];
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_batch_outcome(bloom_petals::PayloadBatchSignRequest {
                wallet: "w".into(),
                payloads: preimages
                    .iter()
                    .zip(claimed)
                    .map(|(preimage, hash)| bloom_petals::PayloadSignItem {
                        preimage: preimage.clone(),
                        claimed_hash: hash,
                    })
                    .collect(),
                signature_algorithm: "secp256k1-keccak256-recoverable".into(),
                operation_class: "test.intent".into(),
                petal_use_claim_jcs: isolation_claim_jcs(
                    &[&preimages[0], &preimages[1]],
                    bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
                ),
                claim_assurance_evidence: None,
                approval_hint: Some("c".repeat(64)),
                action: None,
                advisory: None,
                selector: bloom_broker_api::PetalSignSelector::Reusable,
                key_ref: None,
                context: Some(account_route_context(
                    "w",
                    Some(1),
                    Some(evm1.fingerprint_hex()),
                )),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("claimed hashes")),
            "{error}"
        );
        assert!(broker.sign_calls.lock().is_empty());
    }

    /// 6. Caller-supplied identity never wins: a body wallet that differs
    ///    from the mounted account is rejected, and the daemon's runner
    ///    refuses any caller context using the reserved `bloom.` prefix.
    #[tokio::test]
    async fn caller_supplied_identity_is_rejected() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let evm1 = broker.child(true, 1);
        let host = isolation_host(&daemon, broker.clone());
        let mut request = isolation_sign_request(
            account_route_context("w", Some(1), Some(evm1.fingerprint_hex())),
            None,
        );
        request.wallet = "other".into();
        let error = host.sign_payload_outcome(request).await.unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("wallet differs")),
            "{error}"
        );
        assert!(broker.sign_calls.lock().is_empty());

        let error = daemon
            .petals
            .dispatch_petal_route_with_trusted_params(
                "echo",
                bloom_petals::DispatchRequest {
                    op: bloom_petals::DispatchOp::Read,
                    path: "message.txt".into(),
                    body: Vec::new(),
                    ctx: vec![("bloom.account".into(), "1".into())],
                },
                Arc::new(bloom_petals::DenyHost),
                None,
                bloom_petals::RunOptions::default(),
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, bloom_petals::PetalError::InvalidWasm(message) if message.contains("reserved bloom.")),
            "{error:?}"
        );
    }

    /// 7. Installed Petals are served only from the
    ///    root `petals/` mount: no numbered account lists, resolves, or
    ///    dispatches a `petals/` subtree, while `sessions/` stays mounted.
    #[tokio::test]
    async fn installed_petals_are_served_only_from_the_root_mount() {
        let (_dir, daemon, _broker) = isolation_daemon().await;
        for number in [0, 1] {
            let account = VfsPath::parse(&format!("/wallets/w/{number}")).unwrap();
            let names: Vec<String> = daemon
                .vfs
                .list(&account)
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            assert!(!names.iter().any(|name| name == "petals"), "{names:?}");
            assert!(names.iter().any(|name| name == "sessions"), "{names:?}");
            for mount in ["echo", "plain"] {
                for path in [
                    format!("/wallets/w/{number}/petals"),
                    format!("/wallets/w/{number}/petals/{mount}"),
                    format!("/wallets/w/{number}/petals/{mount}/message.txt"),
                ] {
                    let path = VfsPath::parse(&path).unwrap();
                    assert!(
                        matches!(
                            daemon.vfs.lookup(&path).await,
                            Err(bloom_vfs::handler::HandlerError::NotFound(_))
                        ),
                        "lookup {path}"
                    );
                    assert!(daemon.vfs.read(&path).await.is_err(), "read {path}");
                }
            }
        }
        for mount in ["echo", "plain"] {
            let legacy = VfsPath::parse(&format!("/petals/{mount}/message.txt")).unwrap();
            assert_eq!(daemon.vfs.read(&legacy).await.unwrap(), b"component");
            let scoped = daemon
                .vfs
                .read(&VfsPath::parse(&format!("/petals/{mount}/intents/w/0/message.txt")).unwrap())
                .await
                .unwrap();
            assert_eq!(scoped, b"component", "{mount}");
        }
        assert!(
            daemon
                .vfs
                .read(&VfsPath::parse("/petals/echo/intents/w/1/message.txt").unwrap())
                .await
                .is_ok()
        );
        assert!(
            daemon
                .vfs
                .read(&VfsPath::parse("/petals/plain/intents/w/1/message.txt").unwrap())
                .await
                .is_ok()
        );
    }

    /// Public routes never acquire account-zero signing authority from the body.
    #[tokio::test]
    async fn unscoped_petal_dispatch_cannot_select_account_zero() {
        let (_dir, daemon, broker) = isolation_daemon().await;
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", None, None),
                None,
            ))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("explicit wallet/index"));
        assert!(broker.sign_calls.lock().is_empty());
    }

    // ----- sessions inventory and core stop -----

    fn session_key_public() -> bloom_broker_api::KeyPublic {
        use sha2::Digest as _;
        let spki = vec![
            0x02, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            7, 7, 7, 7, 7,
        ];
        bloom_broker_api::KeyPublic {
            key_ref: bloom_broker_api::KeyRef {
                backend: bloom_broker_api::Token::new("local").unwrap(),
                backend_instance: bloom_broker_api::Token::new("iso").unwrap(),
                locator: "wallet/derived/session-main".into(),
                key_spec: bloom_broker_api::KeySpec::Secp256k1,
                public_key_fingerprint: bloom_broker_api::Digest32::from_bytes(
                    sha2::Sha256::digest(&spki).into(),
                ),
                derivation: None,
            },
            role: bloom_broker_api::KeyRole::Derived,
            canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&spki),
            addresses: vec!["0x0000000000000000000000000000000000000007".into()],
            supported_crypto_suites: vec![
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
            ],
        }
    }

    /// One succeeded session state under the daemon's key-state root,
    /// delegated from the given parent (an account family key).
    #[allow(clippy::too_many_arguments)]
    fn write_session_state(
        home: &bloom_proto::HomeDir,
        wallet: &str,
        lineage: &str,
        slot: &str,
        parent: &AccountChild,
        petal_mount: Option<&str>,
        package_hash: &str,
        requested_at_ms: u64,
    ) {
        let public = session_key_public();
        let scope = bloom_broker_api::PetalKeyScope {
            wallet_id: bloom_broker_api::Token::new(wallet).unwrap(),
            parent_key_ref: parent.key_ref.clone(),
            package_hash: bloom_broker_api::Digest32::new(package_hash.to_owned()).unwrap(),
            route: "r000001".into(),
            lineage_id: lineage.into(),
            key_slot: bloom_broker_api::Token::new(slot).unwrap(),
            allowed_routes: vec!["r000001".into()],
            allowed_operation_classes: vec![bloom_broker_api::Token::new("test.intent").unwrap()],
            allowed_crypto_suites: vec![
                bloom_broker_api::CryptoSuite::Secp256k1Keccak256Recoverable,
            ],
            maximum_lifetime_ms: bloom_broker_api::DecimalU64::new(3_600_000),
            custody_operation_id: bloom_broker_api::OperationId::from_bytes([3; 32]),
        };
        let state = PetalKeyRequestState {
            schema: PETAL_KEY_STATE_SCHEMA.into(),
            key_slot: slot.into(),
            scope: scope.clone(),
            scope_digest: scope.digest().expect("fixture scope digest must compute"),
            provenance_digest: None,
            status: "succeeded".into(),
            ceremony_url: None,
            ceremony_expires_at_ms: bloom_broker_api::DecimalU64::new(0),
            public_key: Some(public),
            reusable_approval_id: Some(bloom_broker_api::Digest32::from_bytes([4; 32])),
            petal_mount: petal_mount.map(str::to_owned),
            requested_at_ms,
            succeeded_at_ms: Some(requested_at_ms + 1),
            authority_expires_at_ms: Some(requested_at_ms.saturating_add(3_600_001)),
            stopped: None,
        };
        let identity = blake3::hash(
            format!("bloom-petal-key-request-state/v3\0{wallet}\0{lineage}\0{slot}").as_bytes(),
        );
        let path = home
            .cache_dir()
            .join("petal-key-requests")
            .join(format!("{}.json", identity.to_hex()));
        DaemonPetalHost::write_petal_key_state(&path, &state).unwrap();
    }

    fn now_ms_for_fixture() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    async fn session_json(daemon: &Daemon, path: &str) -> serde_json::Value {
        let bytes = daemon
            .vfs
            .read(&VfsPath::parse(path).unwrap())
            .await
            .unwrap_or_else(|error| panic!("read {path}: {error}"));
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn sessions_mount_lists_reads_and_stops_through_the_numbered_tree() {
        let dir = isolation_dir();
        let (daemon, broker) = isolation_daemon_at(&dir).await;
        let echo_hash = install_isolation_petals(&bloom_proto::HomeDir::at(dir.path()));
        let evm1 = broker.child(true, 1);
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "main",
            evm1,
            Some("echo"),
            &echo_hash,
            now_ms_for_fixture() - 2_000,
        );

        // Listing and reading never call Broker: the fixture would record
        // nothing but wallet/account reads, and no signing happens.
        let mounts = daemon
            .vfs
            .list(&VfsPath::parse("/wallets/w/1/sessions").unwrap())
            .await
            .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].name, "echo");
        let slots = daemon
            .vfs
            .list(&VfsPath::parse("/wallets/w/1/sessions/echo").unwrap())
            .await
            .unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].name, "main");

        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert_eq!(session["schema"], "bloom.session.v1");
        assert_eq!(session["signing_authority"], "active");
        assert_eq!(session["owner"]["family"], "evm");
        assert_eq!(session["owner"]["fingerprint"], evm1.fingerprint_hex());
        assert_eq!(
            session["delegated"]["key_ref"]["locator"],
            "wallet/derived/session-main"
        );
        assert_eq!(session["routes_known"], true);
        assert!(session["stop"].is_null());
        assert!(broker.sign_calls.lock().is_empty());

        // Stop: the fixture reports both approvals terminal.
        daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap();
        {
            let requests = broker.revoke_requests.lock();
            assert_eq!(requests.len(), 1, "one journaled revoke request");
            assert_eq!(requests[0].wallet_id.as_str(), "w");
            assert_eq!(requests[0].key_ref.locator, "wallet/derived/session-main");
            let expected_operation = petal_scoped_identity(
                "bloom-session-stop/v1",
                "w",
                "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "main",
                Some(&session_key_public().key_ref),
            )
            .unwrap();
            assert_eq!(
                requests[0].operation_id.as_str(),
                expected_operation.to_hex().as_str()
            );
        }

        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert_eq!(session["signing_authority"], "stopped");
        assert_eq!(session["stop"]["complete"], true);

        // Idempotent: a second stop write returns Ok and changes nothing.
        daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap();
        assert_eq!(broker.revoke_requests.lock().len(), 1);

        // Signing with the stopped session key is refused by the Broker
        // with the revoked approval id (the real Signer rejection is proven
        // in bloom-broker #58 / bloom-signer #40 tests).
        let host = isolation_host(&daemon, broker.clone());
        let error = host
            .sign_payload_outcome(isolation_sign_request(
                account_route_context("w", Some(1), Some(evm1.fingerprint_hex())),
                Some(session_key_public().key_ref),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, HostError::Denied(ref message) if message.contains("revoked")),
            "{error}"
        );

        // A fresh process reading the same home still sees the session
        // stopped: the state is durable, and the session seam is rebuilt
        // from it alone. (The full daemon graph keeps the home write
        // permit alive through the VFS/host cycle in-process, so the
        // restart is exercised at the seam a fresh daemon constructs.)
        drop(daemon);
        let home = bloom_proto::HomeDir::at(dir.path());
        let runner = bloom_petals::PetalRunner::new(
            bloom_petals::PetalStore::open(home.root().join("petals/store")).unwrap(),
            Arc::new(
                bloom_petals::NameRegistry::open(home.root().join("petals/registry")).unwrap(),
            ),
            bloom_petals::PetalVm::new().unwrap(),
        );
        let restarted = AccountPetals {
            runner,
            key_state_root: home.cache_dir().join("petal-key-requests"),
            broker: Some(MachineBrokerClient::new(broker.clone())),
        };
        let sessions = restarted
            .sessions(&AccountPetalContext {
                wallet: "w".into(),
                number: 1,
                evm_fingerprint: Some(evm1.fingerprint_hex().to_owned()),
                solana_fingerprint: None,
                freshness: bloom_machine_client::ProjectionFreshness::Fresh,
            })
            .unwrap();
        let document: serde_json::Value = serde_json::from_slice(&sessions[0].document).unwrap();
        assert_eq!(document["signing_authority"], "stopped");
    }

    #[tokio::test]
    async fn a_partial_revocation_leaves_authority_active_and_names_the_approval() {
        let dir = isolation_dir();
        let (daemon, broker) = isolation_daemon_at(&dir).await;
        let echo_hash = install_isolation_petals(&bloom_proto::HomeDir::at(dir.path()));
        let evm1 = broker.child(true, 1);
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "main",
            evm1,
            Some("echo"),
            &echo_hash,
            now_ms_for_fixture() - 2_000,
        );

        let revoke_all = bloom_broker_api::RevokeForKeyRequest {
            operation_id: bloom_broker_api::OperationId::from_bytes([1; 32]),
            wallet_id: bloom_broker_api::Token::new("w").unwrap(),
            key_ref: session_key_public().key_ref,
            reason: String::new(),
        };
        let mut statuses = vec![approval_status_for_key(&revoke_all)];
        statuses[0].state = bloom_broker_api::ApprovalLifecycleState::Active;
        *broker.revoke_results.lock() = Some(statuses.clone());

        let error = daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("not terminal"), "{message}");
        assert!(
            message.contains(statuses[0].approval_id.as_str()),
            "the error must name the still-active approval: {message}"
        );

        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert_eq!(
            session["signing_authority"], "active",
            "a partial stop leaves the authority unchanged"
        );
        assert_eq!(session["stop"]["complete"], false);

        // A retry after the approval completed stops the session.
        *broker.revoke_results.lock() = None;
        daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap();
        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert_eq!(session["signing_authority"], "stopped");
    }

    #[tokio::test]
    async fn unpolled_sessions_guard_ipc_mutations_and_use_fixed_authority_expiry() {
        let (dir, daemon, broker) = isolation_daemon().await;
        let home = bloom_proto::HomeDir::at(dir.path());
        let hash = daemon.petals.resolve_petal_mount("echo").unwrap();
        write_session_state(
            &home,
            "w",
            "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "main",
            broker.child(true, 1),
            Some("echo"),
            &hash,
            now_ms_for_fixture(),
        );
        let root = home.cache_dir().join("petal-key-requests");
        let (path, mut state) = DaemonPetalHost::petal_key_states_from_root(Some(&root), None)
            .pop()
            .unwrap();
        // Broker may already have activated this approval; the Petal has
        // not retried, so Machine's durable observation remains pending.
        state.status = "awaiting_user".into();
        state.ceremony_url = Some("http://broker/approved-but-unpolled".into());
        state.succeeded_at_ms = None;
        DaemonPetalHost::write_petal_key_state(&path, &state).unwrap();
        let ready = Arc::new(tokio::sync::Notify::new());
        let ready_callback = ready.clone();
        let server = Arc::new(
            ipc::IpcServer::new(Vfs::builder().build(), "test", vec![])
                .with_petals(daemon.petals.clone())
                .with_active_session_slots(daemon.active_session_slots.clone())
                .with_ready_callback(Arc::new(move || ready_callback.notify_one())),
        );
        let socket = dir.path().join("review.sock");
        let serving = server.clone();
        let serve_path = socket.clone();
        let task = tokio::spawn(async move { serving.serve(&serve_path).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), ready.notified())
            .await
            .unwrap();
        let client = ipc::IpcClient::new(&socket);
        let error = client
            .call("petals.uninstall", serde_json::json!({"hash": "echo"}))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("sessions/echo/main"), "{error}");
        let error = client
            .call(
                "petals.install",
                serde_json::json!({"path": home.root().join("petals/echo-package")}),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("sessions/echo/main"), "{error}");
        assert_eq!(daemon.petals.resolve_petal_mount("echo").unwrap(), hash);

        // Polling timestamps cannot keep an expired approval apparently active.
        state.status = "succeeded".into();
        state.ceremony_url = None;
        state.succeeded_at_ms = Some(now_ms_for_fixture());
        state.authority_expires_at_ms = Some(1);
        DaemonPetalHost::write_petal_key_state(&path, &state).unwrap();
        let doc = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert_eq!(doc["signing_authority"], "expired");
        assert_eq!(doc["expires_at_ms"], 1);
        assert!(daemon.active_session_slots.as_ref().unwrap()(&hash).is_empty());
        // Legacy records carry no trustworthy expiry. Never invent one.
        state.authority_expires_at_ms = None;
        DaemonPetalHost::write_petal_key_state(&path, &state).unwrap();
        let doc = session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await;
        assert!(doc["expires_at_ms"].is_null());
        assert!(!daemon.active_session_slots.as_ref().unwrap()(&hash).is_empty());
        state.status = "awaiting_user".into();
        DaemonPetalHost::write_petal_key_state(&path, &state).unwrap();
        client
            .call(
                "petals.uninstall",
                serde_json::json!({"hash": "echo", "force": true}),
            )
            .await
            .unwrap();
        assert_eq!(
            session_json(&daemon, "/wallets/w/1/sessions/echo/main/session.json").await["signing_authority"],
            "package_replaced"
        );
        server.trigger_shutdown();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_install_guard_names_live_sessions_and_replacement_restores_them() {
        let dir = isolation_dir();
        let (daemon, broker) = isolation_daemon_at(&dir).await;
        let echo_hash = install_isolation_petals(&bloom_proto::HomeDir::at(dir.path()));
        let evm1 = broker.child(true, 1);
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "main",
            evm1,
            Some("echo"),
            &echo_hash,
            now_ms_for_fixture() - 2_000,
        );

        // The daemon's guard names exactly the mounted session slot.
        let slots = daemon
            .active_session_slots
            .as_ref()
            .expect("guard is populated")(&echo_hash);
        assert_eq!(
            slots,
            vec!["wallets/w/1/sessions/echo/main".to_owned()],
            "{slots:?}"
        );

        // After the session stops, the same package installs unforced.
        daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap();
        let slots = daemon
            .active_session_slots
            .as_ref()
            .expect("guard is populated")(&echo_hash);
        assert!(slots.is_empty(), "{slots:?}");

        // Uninstalling the package strands a live session (a stopped one
        // stays stopped), and reinstalling the same hash restores it. This
        // calls the runner directly, below the `petals.uninstall` guard that
        // refuses exactly this without `--force`; the guard's own coverage is
        // `ipc::tests::petals_uninstall_refuses_to_strand_active_sessions_until_forced`.
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "second",
            evm1,
            Some("echo"),
            &echo_hash,
            now_ms_for_fixture() - 2_000,
        );
        let slots = daemon
            .active_session_slots
            .as_ref()
            .expect("guard is populated")(&echo_hash);
        assert_eq!(
            slots,
            vec!["wallets/w/1/sessions/echo/second".to_owned()],
            "{slots:?}"
        );
        assert!(daemon.petals.uninstall("echo").unwrap());
        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/second/session.json").await;
        assert_eq!(session["signing_authority"], "package_replaced");
        let slots = daemon
            .active_session_slots
            .as_ref()
            .expect("guard is populated")(&echo_hash);
        assert!(slots.is_empty(), "{slots:?}");
        let (reinstalled, _, _) = daemon
            .petals
            .store()
            .install_petal_package_dir(
                bloom_proto::HomeDir::at(dir.path())
                    .root()
                    .join("petals/echo-package"),
            )
            .unwrap();
        assert_eq!(reinstalled.hash, echo_hash);
        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/second/session.json").await;
        assert_eq!(
            session["signing_authority"], "active",
            "reinstalling the scoped hash restores the authority"
        );
    }

    #[tokio::test]
    async fn sessions_of_another_account_or_a_replaced_package_are_truthful() {
        let dir = isolation_dir();
        let (daemon, broker) = isolation_daemon_at(&dir).await;
        let echo_hash = install_isolation_petals(&bloom_proto::HomeDir::at(dir.path()));
        let evm0 = broker.child(true, 0);
        // A session whose parent is account 0's key: not visible under 1.
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "main",
            evm0,
            Some("echo"),
            &echo_hash,
            now_ms_for_fixture() - 2_000,
        );
        let one = daemon
            .vfs
            .list(&VfsPath::parse("/wallets/w/1/sessions").unwrap())
            .await
            .unwrap();
        assert!(one.is_empty(), "account 1 must not list account 0 sessions");
        let error = daemon
            .vfs
            .write(
                &VfsPath::parse("/wallets/w/1/sessions/echo/main/stop").unwrap(),
                b"y\n",
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not found"), "{error}");
        let zero = daemon
            .vfs
            .list(&VfsPath::parse("/wallets/w/0/sessions").unwrap())
            .await
            .unwrap();
        assert_eq!(zero.len(), 1, "account 0 lists its own session");
        assert!(broker.revoke_requests.lock().is_empty());

        // A session whose package is no longer installed reads as replaced.
        let evm1 = broker.child(true, 1);
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "orphan",
            evm1,
            Some("echo"),
            &"dd".repeat(32),
            now_ms_for_fixture() - 2_000,
        );
        let session = session_json(&daemon, "/wallets/w/1/sessions/echo/orphan/session.json").await;
        assert_eq!(session["signing_authority"], "package_replaced");
        assert_eq!(session["routes_known"], false);
        assert_eq!(
            session["eligible_exact_routes"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(0),
            0
        );

        // A state without a recorded mount renders under unknown-<hash>.
        write_session_state(
            &bloom_proto::HomeDir::at(dir.path()),
            "w",
            "pln1_cccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "anon",
            evm1,
            None,
            &"ee".repeat(32),
            now_ms_for_fixture() - 2_000,
        );
        let mounts = daemon
            .vfs
            .list(&VfsPath::parse("/wallets/w/1/sessions").unwrap())
            .await
            .unwrap();
        let names: Vec<&str> = mounts.iter().map(|entry| entry.name.as_str()).collect();
        assert!(
            names.contains(&"unknown-eeeeeeeeeeee"),
            "an unmounted session renders under unknown-<hash prefix>: {names:?}"
        );
    }

    #[tokio::test]
    async fn petal_http_transport_errors_name_method_host_and_cause_but_no_url_data() {
        // A closed port: Linux and macOS both refuse the connect at once.
        // (A bound socket that never listens times out on macOS instead.)
        let port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!(
            "http://fixture-user:fixture-password@127.0.0.1:{port}/fixture-path-token?key=fixture-query-token"
        );
        let original = reqwest::Client::new().get(&url).send().await.unwrap_err();
        let message = petal_http_transport_error("send", "GET", &url, original).to_string();
        for value in [
            "fixture-user",
            "fixture-password",
            "fixture-path-token",
            "fixture-query-token",
        ] {
            assert!(!message.contains(value), "URL data leaked: {message}");
        }
        assert!(
            message.contains("http_fetch send: GET 127.0.0.1: "),
            "method and host were dropped: {message}"
        );
        assert!(
            message.contains("tcp connect error"),
            "transport cause was dropped: {message}"
        );
    }
}
