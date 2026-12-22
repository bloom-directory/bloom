//! `wallets/<wallet>/...` — managed wallets and the outbox write surface.
//!
//! This handler wires public wallet projections, chain access, and the
//! transaction engine. Reads expose wallet metadata and, under a numbered
//! account, per-chain balance/nonce; writes go through the account's outbox
//! stage-confirm flow.
//!
//! Paths handled:
//! - `wallets/`                                                     — list wallets
//! - `wallets/new`                                                  — write a wallet name to prepare registration
//! - `wallets/registrations/<petname>/status.json`                 — public registration projection
//! - `wallets/registrations/<petname>/result.json`                 — completed registration result
//! - `wallets/registrations/<petname>/cancel`                       — write `y`, `yes`, or `cancel` before acceptance
//! - `wallets/recover`                                              — write a wallet name to prepare browser-only recovery
//! - `wallets/recoveries/<petname>/{status.json,result.json,cancel}` — recovery lifecycle
//! - `wallets/<wallet>/kind`                                        — wallet kind token
//! - `wallets/<wallet>/projection.json`                             — authenticated wallet projection
//! - `wallets/<wallet>/accounts.json`                               — derived accounts, each with its number
//! - `wallets/<wallet>/new`                                         — write `{request_id}` to create an account
//! - `wallets/<wallet>/policy.json`                                 — canonical triad policy
//! - `wallets/<wallet>/policy-updates/*`                            — staged policy-update lifecycle
//! - `wallets/<wallet>/sealed-approvals/*`                          — Broker approval lifecycle
//! - `wallets/<wallet>/<n>/account.json`                            — numbered account: both families' keys
//! - `wallets/<wallet>/<n>/address.evm`                             — the account's EVM address (checksummed), if it has an EVM key
//! - `wallets/<wallet>/<n>/address.evm.qr.{svg,png}`                — scannable QR images of that address
//! - `wallets/<wallet>/<n>/address.sol`                             — the account's Solana address, if it has a Solana key
//! - `wallets/<wallet>/<n>/address.sol.qr.{svg,png}`                — scannable QR images of that address
//! - `wallets/<wallet>/<n>/public_key`                              — canonical public key hex (EVM key, else Solana)
//! - `wallets/<wallet>/<n>/holdings.json`                           — non-zero native and major-token balances on every chain
//! - `wallets/<wallet>/<n>/chains/<chain>/holdings.json`            — non-zero native and major-token balances on one chain
//! - `wallets/<wallet>/<n>/chains/<chain>/{balance,balance.raw,balance.json}` — native balance of account n
//! - `wallets/<wallet>/<n>/chains/<evm-chain>/nonce`
//! - `wallets/<wallet>/<n>/chains/<evm-chain>/{pending_external.jsonl,nonce_conflicts.json}` — mempool views of account n's address
//! - `wallets/<wallet>/<n>/chains/<solana-chain>/address`
//! - `wallets/<wallet>/<n>/chains/<chain>/outbox/new.tx`            — write to stage from account n
//! - `wallets/<wallet>/<n>/chains/<chain>/outbox/pending/<id>/<file>` — read staged
//! - `wallets/<wallet>/<n>/chains/<chain>/outbox/pending/<id>/confirm` — write to broadcast
//! - `wallets/<wallet>/<n>/chains/<chain>/outbox/sent/<id>/<file>`  — read sent
//! - `wallets/<wallet>/<n>/chains/<chain>/outbox/failed/<id>/<file>` — read failed
//! - `wallets/<wallet>/<n>/sessions/<petal>/<slot>/{session.json,stop}` — delegated Petal sessions
//!
//! Key files and chain views exist only under a numbered account; the wallet
//! directory has no `chains/`. Installed Petals are mounted only at the VFS
//! root (`petals/`), never under a wallet.

use sha2::Digest as _;
use std::path::Path;
use std::sync::Arc;

/// `wallets/<wallet>/<n>/...`: the numbered account view.
mod accounts;
/// `wallets/<wallet>/passkeys/...`: passkeys, nicknames and enrollment.
mod passkeys;
use accounts::accounts_json_with_numbers as render_accounts_json;

pub use accounts::{
    ACCOUNT_KEY_FILES, accounts_json_with_numbers, derivation_path_number, parse_account_segment,
};

/// Control entries `/wallets` lists beside the wallets, and whether each is a
/// directory. The root listing is built from this table, so no wallet may
/// take these names and wallet inventories skip exactly these.
pub const WALLET_CONTROL_ENTRIES: [(&str, bool); 4] = [
    ("new", false),
    ("registrations", true),
    ("recover", false),
    ("recoveries", true),
];

/// Whether `name` is one of `WALLET_CONTROL_ENTRIES` rather than a wallet.
pub fn is_wallet_control_entry(name: &str) -> bool {
    WALLET_CONTROL_ENTRIES
        .iter()
        .any(|(entry, _)| *entry == name)
}

use async_trait::async_trait;
use bloom_broker_api::ProtocolErrorCode;
use bloom_evm::ChainRegistry;
use bloom_machine_client::WalletProjection;
use bloom_machine_client::{MachineBrokerClient, WalletProjectionReader};
use bloom_proto::{AddressBook, HomeWritePermit, Policy, RawIntent};
use bloom_tx::{
    intent_parser,
    outbox::{OutboxError, OutboxState, SigningEvidence},
    tx_engine::{TxEngine, TxEngineError},
};
use qrcode::QrCode;
use qrcode::render::svg;
use qrcode::types::Color as QrColor;

use crate::handler::{Entry, Handler, HandlerError};
use crate::path::VfsPath;

const APPROVAL_CHALLENGE_FILE: &str = "approval_challenge.json";
const WALLET_POLICY_SURFACE: &str = "wallet-policy";
/// Lifecycle states for a staged wallet-policy update, mirroring the
/// `/outbox/{pending,sent,failed}` stage/confirm structure. A policy update is
/// `pending` while it carries an unconsumed challenge, `confirmed` once the
/// approved policy is installed, or `failed` if the staged baseline changed
/// before the approved retry landed.
const POLICY_UPDATE_STATES: &[&str] = &["pending", "confirmed", "failed"];

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TriadPolicyUpdateProjection {
    schema: String,
    wallet_id: bloom_broker_api::Token,
    operation_id: bloom_broker_api::OperationId,
    baseline_version: bloom_broker_api::DecimalU64,
    baseline_digest: bloom_broker_api::Digest32,
    proposed_policy_digest: bloom_broker_api::Digest32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proposed_canonical_policy: Option<bloom_broker_api::Base64UrlBytes>,
    authority_diff_digest: bloom_broker_api::Digest32,
    assurance_level: bloom_broker_api::Token,
    review_manifest_digest: Option<bloom_broker_api::Digest32>,
    ceremony_state: bloom_broker_api::CeremonyState,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: Option<bloom_broker_api::DecimalU64>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovalCeremonyProjection {
    schema: String,
    wallet_id: bloom_broker_api::Token,
    operation_id: bloom_broker_api::OperationId,
    source_approval_id: Option<bloom_broker_api::Digest32>,
    response: bloom_broker_api::SealedApprovalPrepareResponse,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WalletRegistrationProjection {
    schema: String,
    requested_name: String,
    #[serde(default)]
    surface_selection: bloom_broker_api::CeremonySurfaceSelection,
    operation_id: bloom_broker_api::OperationId,
    ceremony_kind: bloom_broker_api::CeremonyKind,
    ceremony_state: bloom_broker_api::CeremonyState,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: Option<bloom_broker_api::DecimalU64>,
    signer_contribution_digest: bloom_broker_api::Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WalletRecoveryProjection {
    schema: String,
    requested_name: String,
    #[serde(default)]
    surface_selection: bloom_broker_api::CeremonySurfaceSelection,
    operation_id: bloom_broker_api::OperationId,
    ceremony_kind: bloom_broker_api::CeremonyKind,
    ceremony_state: bloom_broker_api::CeremonyState,
    ceremony_url: Option<String>,
    ceremony_expires_at_ms: Option<bloom_broker_api::DecimalU64>,
    signer_contribution_digest: bloom_broker_api::Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WalletRecoveryIntent {
    schema: String,
    requested_name: String,
    surface_selection: bloom_broker_api::CeremonySurfaceSelection,
    operation_id: bloom_broker_api::OperationId,
}

impl TriadPolicyUpdateProjection {
    fn retained_policy_bytes(&self) -> Result<Vec<u8>, HandlerError> {
        use sha2::Digest as _;
        let bytes = self.proposed_canonical_policy.as_ref().ok_or_else(|| {
            HandlerError::backend("pending policy projection has no retained proposal; explicit policy restaging is required")
        })?.decode();
        let policy: bloom_broker_api::CanonicalWalletPolicy = serde_json::from_slice(&bytes)
            .map_err(|error| HandlerError::backend(format!("invalid retained policy: {error}")))?;
        if bytes.len() > 1024 * 1024
            || policy.wallet_id != self.wallet_id
            || bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&bytes).into())
                != self.proposed_policy_digest
            || serde_jcs::to_vec(&policy).map_err(err_be)? != bytes
        {
            return Err(HandlerError::backend(
                "retained policy has invalid wallet, digest, or canonical bytes",
            ));
        }
        Ok(bytes)
    }

    /// View a pending policy change. `required` and `destinations` are what
    /// the caller asked to be allowed; a change that does not carry all of
    /// them is somebody else's, and must never be presented as the caller's
    /// own. A change with the packages but not their
    /// destinations would leave those Petals' outbox transactions denied after
    /// it commits.
    fn pending_view(
        &self,
        required: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        self.pending_view_where(|proposed| includes(proposed, required, destinations))
    }

    /// View a pending policy change as [`Self::pending_view`] does, but as
    /// the caller's own only when it is `current` with nothing but the
    /// request added: see [`adds_only`].
    fn pending_view_only(
        &self,
        current: &bloom_broker_api::CanonicalWalletPolicy,
        required: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        self.pending_view_where(|proposed| {
            includes(proposed, required, destinations)
                && adds_only(current, proposed, required, destinations)
        })
    }

    /// View a pending policy change, which is the caller's own when
    /// `is_requested` holds for the policy it proposes.
    fn pending_view_where(
        &self,
        is_requested: impl FnOnce(&bloom_broker_api::CanonicalWalletPolicy) -> bool,
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        let proposed: bloom_broker_api::CanonicalWalletPolicy =
            serde_json::from_slice(&self.retained_policy_bytes()?).map_err(err_be)?;
        let prepare = if self.ceremony_state == bloom_broker_api::CeremonyState::AwaitingUser {
            Some(bloom_broker_api::PolicyUpdatePrepareResponse {
                operation_id: self.operation_id.clone(),
                ceremony_kind: bloom_broker_api::CeremonyKind::PolicyUpdate,
                ceremony_url: self
                    .ceremony_url
                    .clone()
                    .ok_or_else(|| HandlerError::backend("policy ceremony omitted URL"))?,
                ceremony_expires_at_ms: self
                    .ceremony_expires_at_ms
                    .clone()
                    .ok_or_else(|| HandlerError::backend("policy ceremony omitted expiry"))?,
                review_manifest_digest: self.review_manifest_digest.clone().ok_or_else(|| {
                    HandlerError::backend("policy ceremony omitted review digest")
                })?,
            })
        } else {
            None
        };
        let wallet = &self.wallet_id;
        let operation = &self.operation_id;
        Ok(
            bloom_machine_client::PetalEligibility::AwaitingPolicyApproval(
                bloom_machine_client::PendingPolicyUpdate {
                    operation_id: self.operation_id.clone(),
                    ceremony_state: self.ceremony_state,
                    prepare,
                    status_path: format!(
                        "/wallets/{wallet}/policy-updates/pending/{operation}/status.json"
                    ),
                    challenge_path: format!(
                        "/wallets/{wallet}/policy-updates/pending/{operation}/{APPROVAL_CHALLENGE_FILE}"
                    ),
                    includes_requested: is_requested(&proposed),
                },
            ),
        )
    }

    fn request(&self, proposed_canonical_policy: &[u8]) -> bloom_broker_api::PolicyUpdateRequest {
        bloom_broker_api::PolicyUpdateRequest {
            operation_id: self.operation_id.clone(),
            wallet_id: self.wallet_id.clone(),
            baseline_version: self.baseline_version.clone(),
            baseline_digest: self.baseline_digest.clone(),
            proposed_canonical_policy: bloom_broker_api::Base64UrlBytes::from_bytes(
                proposed_canonical_policy,
            ),
            proposed_policy_digest: self.proposed_policy_digest.clone(),
            authority_diff_digest: self.authority_diff_digest.clone(),
            assurance_level: self.assurance_level.clone(),
        }
    }

    fn adopt_prepare(
        &mut self,
        prepared: bloom_broker_api::PolicyUpdatePrepareResponse,
    ) -> Result<(), HandlerError> {
        if prepared.operation_id != self.operation_id
            || prepared.ceremony_kind != bloom_broker_api::CeremonyKind::PolicyUpdate
            || prepared.ceremony_url.trim().is_empty()
            || prepared.ceremony_expires_at_ms.get() <= now_ms_u64()
        {
            return Err(HandlerError::backend(
                "Broker policy prepare returned invalid identity, kind, URL, or expiry",
            ));
        }
        self.review_manifest_digest = Some(prepared.review_manifest_digest);
        self.ceremony_state = bloom_broker_api::CeremonyState::AwaitingUser;
        self.ceremony_url = Some(prepared.ceremony_url);
        self.ceremony_expires_at_ms = Some(prepared.ceremony_expires_at_ms);
        Ok(())
    }
}

/// Account identity supplied only after resolving the authenticated inventory.
#[derive(Clone, Debug)]
pub struct AccountPetalContext {
    pub wallet: String,
    pub number: u32,
    pub evm_fingerprint: Option<String>,
    pub solana_fingerprint: Option<String>,
    /// Freshness of the wallet projection the account view rendered from;
    /// session documents repeat it so a reader knows how current the
    /// inventory behind them is.
    pub freshness: bloom_machine_client::ProjectionFreshness,
}

/// One delegated-key session mounted under `wallets/<w>/<n>/sessions/`.
/// `document` is the rendered `session.json`; `stoppable` is set when a
/// delegated key exists for the mounted `stop` control.
#[derive(Clone, Debug)]
pub struct AccountSessionEntry {
    pub petal_mount: String,
    pub key_slot: String,
    pub document: Vec<u8>,
    pub stoppable: bool,
}

/// Keeps the VFS independent of the Petal runtime which depends on this crate.
/// The daemon implements the seam that serves `wallets/<w>/<n>/sessions/`:
/// the session inventory and stop over the local key-state files. Installed
/// Petals themselves are mounted only at the VFS root, never per account.
#[async_trait]
pub trait AccountPetalMount: Send + Sync {
    /// Sessions whose delegating parent is one of the account's family keys.
    /// Serves listing, stat, and `session.json` reads; never calls Broker.
    fn sessions(
        &self,
        account: &AccountPetalContext,
    ) -> Result<Vec<AccountSessionEntry>, HandlerError>;

    /// Idempotent, Broker-backed stop for one session. `mount` is the
    /// session's rendered mount name (including the `unknown-…` form).
    async fn stop_session(
        &self,
        account: &AccountPetalContext,
        mount: &str,
        slot: &str,
    ) -> Result<(), HandlerError>;

    /// The installed package hash of the Petal named `petal`, if any.
    fn installed_package(&self, petal: &str) -> Option<String>;

    /// Whether the package with this hash confirms the outbox entries it
    /// stages itself. None when the package cannot be read.
    fn package_confirms_outbox(&self, package_hash: &str) -> Option<bool>;
}
/// What a request does once the wallet's policy has changed since wallet
/// creation. A named type rather than a `bool`, so another flag passed in the
/// same position does not compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterPolicyChange {
    /// Report what the policy lacks and propose nothing: the default policy,
    /// so nothing the owner removed is proposed again.
    Report,
    /// Propose it: a Petal's own use, which asks only for its package.
    Propose,
}

/// When a policy change already waiting for the owner counts as the
/// caller's own request.
#[derive(Debug, Clone, Copy)]
enum WaitingMatch {
    /// It carries everything asked for, so its one ceremony covers the
    /// request, whatever else it changes: a Petal's own use waits on it.
    Includes,
    /// It is the current policy with only the request added: a default
    /// policy is described to the owner as what it allows, so a change
    /// carrying anything more is not one.
    Only,
}

/// What a wallet's first Petal policy proposal also allows: the Petals chosen
/// during setup and the fixed contracts they transact with. Both are empty
/// for wallets without a setup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultPolicySetup {
    pub packages: Vec<bloom_broker_api::Digest32>,
    pub destinations: Vec<bloom_broker_api::PolicyDestination>,
    /// Chosen Petals with no installed package. While any is missing, a
    /// Petal's use proposes nothing on the policy wallet creation installed,
    /// so the owner never approves part of the setup: the first change
    /// committed ends the setup's own proposals.
    pub not_installed: Vec<String>,
}

/// A wallet's policy once its retained proposals are reconciled, read
/// without proposing anything.
#[derive(Debug, Clone)]
pub enum ReconciledPolicy {
    /// A change still waits for the owner, viewed against the request.
    Awaiting {
        pending: Box<bloom_machine_client::PendingPolicyUpdate>,
    },
    /// No change waits: the verified current policy, including any change
    /// the owner approved meanwhile.
    Current(bloom_broker_api::SignedPolicySnapshot),
}

/// Whether `proposed` carries every package and destination asked for.
fn includes(
    proposed: &bloom_broker_api::CanonicalWalletPolicy,
    required: &[bloom_broker_api::Digest32],
    destinations: &[bloom_broker_api::PolicyDestination],
) -> bool {
    required
        .iter()
        .all(|package| proposed.allowed_petal_packages.contains(package))
        && destinations
            .iter()
            .all(|destination| proposed.allowed_destinations.contains(destination))
}

/// Whether `proposed` is `current` with nothing but a default-policy request
/// added: it keeps everything `current` allows, adds only packages from
/// `required` and destinations from `destinations`, changes nothing else, and
/// adds something. A change that also carries anything more, such as an
/// agent's proposal of the default policy plus a destination of its own, is
/// somebody else's, and so is one that changes nothing, so neither is ever
/// presented to the owner as the default policy.
fn adds_only(
    current: &bloom_broker_api::CanonicalWalletPolicy,
    proposed: &bloom_broker_api::CanonicalWalletPolicy,
    required: &[bloom_broker_api::Digest32],
    destinations: &[bloom_broker_api::PolicyDestination],
) -> bool {
    let packages_only = current
        .allowed_petal_packages
        .iter()
        .all(|package| proposed.allowed_petal_packages.contains(package))
        && proposed.allowed_petal_packages.iter().all(|package| {
            current.allowed_petal_packages.contains(package) || required.contains(package)
        });
    let destinations_only = current
        .allowed_destinations
        .iter()
        .all(|destination| proposed.allowed_destinations.contains(destination))
        && proposed.allowed_destinations.iter().all(|destination| {
            current.allowed_destinations.contains(destination) || destinations.contains(destination)
        });
    proposed != current
        && packages_only
        && destinations_only
        && proposed.maximum_approval_lifetime_ms == current.maximum_approval_lifetime_ms
        && proposed.wallet_id == current.wallet_id
        && proposed.required_verifiers == current.required_verifiers
        && proposed.clear_signing == current.clear_signing
}

/// The version of the restrictive policy wallet creation installs. Every
/// committed change increments it, so only a policy at this version is still
/// the one creation installed. An empty package list is not the same fact:
/// the owner may have removed every Petal on purpose.
pub const CREATION_POLICY_VERSION: u64 = 1;

/// Where a wallet's policy stands once its retained proposals are reconciled.
enum PolicyBaseline {
    /// A proposal still waits for the owner.
    Awaiting(TriadPolicyUpdateProjection),
    /// No proposal waits: the verified current policy.
    Current(
        bloom_broker_api::SignedPolicySnapshot,
        bloom_broker_api::CanonicalWalletPolicy,
    ),
}

/// Reads a wallet's [`DefaultPolicySetup`]. A failure, such as an unreadable
/// Petal owner record, stops the first proposal rather than letting it leave
/// a chosen Petal out: once that proposal commits, later ones add only the
/// requested package, so nothing would put the missing Petal back.
pub type DefaultPolicyPackages =
    Arc<dyn Fn(&str) -> Result<DefaultPolicySetup, HandlerError> + Send + Sync>;

/// Confirms a batch: wallet, account, ordered `chain:id` references and the
/// confirmation text. Returns the batch status document.
pub type BatchConfirm = Arc<
    dyn Fn(
            String,
            u32,
            Vec<String>,
            String,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<serde_json::Value, bloom_tx::tx_engine::BatchConfirmError>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

/// Batch status documents per wallet and account, oldest first: every batch
/// still waiting for the owner, then the latest, which `confirm-batch` shows.
type BatchResults = std::collections::HashMap<(String, u32), Vec<Vec<u8>>>;

#[derive(Clone)]
pub struct WalletsHandler {
    pub chains: ChainRegistry,
    pub tx_engine: TxEngine,
    pub address_book: Arc<AddressBook>,
    pub home_write_permit: Option<Arc<HomeWritePermit>>,
    pub mempool_indexes:
        Arc<std::collections::BTreeMap<String, Arc<bloom_mempool::PendingTxIndex>>>,
    /// Authenticated production authority edge. When absent, custody and
    /// policy mutations fail closed outside tests.
    pub broker: Option<MachineBrokerClient>,
    /// Key-free authenticated wallet view. Production public reads require it;
    /// the legacy keystore is never a fallback projection source.
    pub wallet_projections: Option<Arc<dyn WalletProjectionReader>>,
    /// Machine-owned workflow projections; never a Broker or Signer state root.
    policy_projection_root: std::path::PathBuf,
    /// Serializes name-keyed recovery intents across handler clones.
    recovery_prepare_lock: Arc<tokio::sync::Mutex<()>>,
    /// Durable Machine-only passkey nicknames, keyed by full credential ID.
    /// Defaults beside the workflow projections when not configured.
    passkey_names_path: Option<std::path::PathBuf>,
    /// Serializes nickname read-modify-write across handler clones.
    passkey_names_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes passkey enrollment prepare and cancel across handler
    /// clones, so concurrent writes to `passkeys/new` start one enrollment.
    passkey_enrollment_lock: Arc<tokio::sync::Mutex<()>>,
    /// Solana transfer engines keyed by chain name, dispatching the same
    /// `chains/<chain>/outbox/...` route family as EVM for Solana chains.
    solana: Option<
        Arc<std::collections::BTreeMap<String, Arc<bloom_solana_tx::engine::SolanaTransferEngine>>>,
    >,
    /// Read-only Solana clients keyed by chain name. Deliberately separate
    /// from `solana`: balances and chain reads need only a working RPC
    /// client, while staging needs the whole signing seam. A chain present
    /// here but absent from `solana` is readable but cannot stage.
    solana_reads: Option<bloom_solana::SolanaChainRegistry>,
    /// Late-bound: the Petal runtime is built after this handler because its
    /// host needs this handler, so there is exactly one of each and the
    /// session seam is attached once both exist.
    account_petals: Arc<parking_lot::RwLock<Option<Arc<dyn AccountPetalMount>>>>,
    /// Setup choices proposed together with a wallet's first Petal package.
    default_policy_packages: Option<DefaultPolicyPackages>,
    /// Sends several staged entries under one owner approval. Set by the
    /// daemon once its batch service exists; `confirm-batch` is refused until
    /// then.
    batch_confirm: Arc<parking_lot::RwLock<Option<BatchConfirm>>>,
    /// `confirm-batch` results per wallet and account: the last is read back
    /// from the same file, and each batch waiting for the owner is kept so
    /// its entries' confirms continue it.
    batch_results: Arc<parking_lot::Mutex<BatchResults>>,
    /// Solana approvals this handler is watching, keyed by entry and approval
    /// id, so one ceremony gets one completer however often it is confirmed.
    solana_completers: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    /// The router this handler is mounted in, and its mount prefix. Bloom's
    /// own confirm of an approved Solana entry is written through it, so it
    /// is journalled and gated like any caller's write.
    router: Arc<parking_lot::RwLock<Option<(String, crate::router::WeakVfs)>>>,
}

impl WalletsHandler {
    pub fn new(
        chains: ChainRegistry,
        tx_engine: TxEngine,
        address_book: AddressBook,
        wallet_projections: Arc<dyn WalletProjectionReader>,
        policy_projection_root: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            chains,
            tx_engine,
            address_book: Arc::new(address_book),
            home_write_permit: None,
            mempool_indexes: Arc::new(std::collections::BTreeMap::new()),
            broker: None,
            wallet_projections: Some(wallet_projections),
            policy_projection_root: policy_projection_root.into(),
            recovery_prepare_lock: Arc::new(tokio::sync::Mutex::new(())),
            passkey_names_path: None,
            passkey_names_lock: Arc::new(tokio::sync::Mutex::new(())),
            passkey_enrollment_lock: Arc::new(tokio::sync::Mutex::new(())),
            solana: None,
            solana_reads: None,
            account_petals: Arc::new(parking_lot::RwLock::new(None)),
            default_policy_packages: None,
            batch_confirm: Arc::new(parking_lot::RwLock::new(None)),
            batch_results: Arc::new(parking_lot::Mutex::new(Default::default())),
            solana_completers: Arc::new(parking_lot::Mutex::new(Default::default())),
            router: Arc::new(parking_lot::RwLock::new(None)),
        }
    }

    pub fn with_default_policy_packages(mut self, packages: DefaultPolicyPackages) -> Self {
        self.default_policy_packages = Some(packages);
        self
    }

    /// Attach the session seam that serves `wallets/<w>/<n>/sessions/`.
    pub fn set_batch_confirm(&self, confirm: BatchConfirm) {
        *self.batch_confirm.write() = Some(confirm);
    }

    pub fn set_account_petals(&self, petals: Arc<dyn AccountPetalMount>) {
        *self.account_petals.write() = Some(petals);
    }

    /// The installed package hash of the Petal named `petal`, and whether it
    /// confirms its own outbox entries (assumed when unreadable); none before
    /// the Petal runtime is attached.
    pub fn installed_petal_package(&self, petal: &str) -> Option<(String, bool)> {
        let petals = self.account_petals.read().clone()?;
        let hash = petals.installed_package(petal)?;
        let confirms = petals.package_confirms_outbox(&hash).unwrap_or(true);
        Some((hash, confirms))
    }

    /// Attach the Solana transfer engines (keyed by chain name). When set,
    /// `chains/<chain>/outbox/...` dispatches Solana chains through their own
    /// engine instead of the EVM `TxEngine`.
    pub fn with_solana(
        mut self,
        engines: std::collections::BTreeMap<
            String,
            Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        >,
    ) -> Self {
        self.solana = Some(Arc::new(engines));
        self
    }

    /// Attach the read-only Solana client registry. Independent of
    /// [`Self::with_solana`]: chain listing and balance reads resolve
    /// through this, so they keep working when no transfer engine could be
    /// built (no Broker edge, or no provenance catalog).
    pub fn with_solana_reads(mut self, chains: bloom_solana::SolanaChainRegistry) -> Self {
        self.solana_reads = Some(chains);
        self
    }

    /// A read-only client for `chain`, if one is configured.
    fn solana_client(&self, chain: &str) -> Option<bloom_solana::SolanaClient> {
        self.solana_reads
            .as_ref()
            .and_then(|chains| chains.get(chain))
    }

    /// Whether `chain` is a Solana chain at all — readable, stageable, or
    /// both. Dispatch keys off this rather than the engine map so a
    /// reads-only chain still routes to the Solana handlers instead of
    /// falling through to the EVM path and reporting an unknown chain.
    fn is_solana_chain(&self, chain: &str) -> bool {
        self.solana_client(chain).is_some() || self.solana_engine(chain).is_some()
    }

    /// Every Solana chain name this handler can serve reads for.
    fn solana_chain_names(&self) -> Vec<String> {
        self.solana_reads
            .as_ref()
            .map(|chains| chains.list_names())
            .unwrap_or_default()
    }

    fn solana_engine(
        &self,
        chain: &str,
    ) -> Option<Arc<bloom_solana_tx::engine::SolanaTransferEngine>> {
        self.solana
            .as_ref()
            .and_then(|engines| engines.get(chain).cloned())
    }

    pub fn with_projection_reader(mut self, projections: Arc<dyn WalletProjectionReader>) -> Self {
        self.wallet_projections = Some(projections);
        self
    }

    /// Keep passkey nicknames in a durable file outside the projection cache.
    pub fn with_passkey_names_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.passkey_names_path = Some(path.into());
        self
    }

    pub fn with_broker(mut self, broker: Option<MachineBrokerClient>) -> Self {
        self.broker = broker;
        self
    }

    pub fn with_home_write_permit(mut self, permit: Arc<HomeWritePermit>) -> Self {
        self.home_write_permit = Some(permit);
        self
    }

    pub fn with_home_write_permit_opt(mut self, permit: Option<Arc<HomeWritePermit>>) -> Self {
        self.home_write_permit = permit;
        self
    }

    pub fn with_mempool_indexes(
        mut self,
        indexes: std::collections::BTreeMap<String, Arc<bloom_mempool::PendingTxIndex>>,
    ) -> Self {
        self.mempool_indexes = Arc::new(indexes);
        self
    }

    async fn wallet_projection(&self, wallet: &str) -> Result<WalletProjection, HandlerError> {
        self.wallet_projection_with_refresh(wallet, true).await
    }

    async fn wallet_projection_navigation(
        &self,
        wallet: &str,
    ) -> Result<WalletProjection, HandlerError> {
        self.wallet_projection_with_refresh(wallet, false).await
    }

    async fn wallet_projection_with_refresh(
        &self,
        wallet: &str,
        live: bool,
    ) -> Result<WalletProjection, HandlerError> {
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let projections = self.wallet_projections.as_ref().ok_or_else(|| {
            HandlerError::backend(
                "SERVICE_UNAVAILABLE: Machine wallet projection reader is not configured",
            )
        })?;
        let result = if live {
            projections.get_wallet(&wallet_id).await
        } else {
            projections.get_wallet_navigation(&wallet_id).await
        };
        Self::map_wallet_projection(wallet, result)
    }

    async fn wallet_projection_authority(
        &self,
        wallet: &str,
    ) -> Result<WalletProjection, HandlerError> {
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let projections = self.wallet_projections.as_ref().ok_or_else(|| {
            HandlerError::backend(
                "SERVICE_UNAVAILABLE: Machine wallet projection reader is not configured",
            )
        })?;
        Self::map_wallet_projection(wallet, projections.get_wallet_authority(&wallet_id).await)
    }

    fn map_wallet_projection(
        wallet: &str,
        result: Result<WalletProjection, bloom_broker_api::ProtocolError>,
    ) -> Result<WalletProjection, HandlerError> {
        result.map_err(|error| {
            // A wallet that is not registered is absent, not broken. The
            // projection reader reports it as an invalid request; to a
            // filesystem client that must be ENOENT, or `ls` of a mistyped
            // wallet name looks like the machine is failing.
            let absent = error.code == ProtocolErrorCode::BackendInvalidRequest
                && (error.message == format!("wallet {wallet} not found")
                    || error.message == format!("wallet {wallet} was deleted"));
            if absent {
                HandlerError::not_found(wallet.to_owned())
            } else {
                HandlerError::backend(error.to_string())
            }
        })
    }

    async fn wallet_projection_list(&self) -> Result<Vec<WalletProjection>, HandlerError> {
        let Some(projections) = &self.wallet_projections else {
            return Ok(Vec::new());
        };
        match projections.list_wallets_navigation().await {
            Ok(wallets) => Ok(wallets),
            // Root directory enumeration is navigation, not an authority
            // decision. Prefer a previously authenticated cache when the live
            // edge is unavailable, and keep `new`/`registrations` reachable
            // even if no safe cached projection remains.
            Err(error) if error.code == ProtocolErrorCode::ServiceUnavailable => {
                match projections.cached_wallets() {
                    Ok(wallets) => Ok(wallets),
                    Err(cache_error)
                        if cache_error.code == ProtocolErrorCode::ServiceUnavailable =>
                    {
                        Ok(Vec::new())
                    }
                    Err(cache_error) => Err(HandlerError::backend(cache_error.to_string())),
                }
            }
            Err(error) => Err(HandlerError::backend(error.to_string())),
        }
    }

    async fn planning_wallet_inputs(
        &self,
        wallet: &str,
        chain: &str,
    ) -> Result<(alloy::primitives::Address, Policy), HandlerError> {
        let projection = self.wallet_projection(wallet).await?;
        let address = projection
            .primary_address()
            .map_err(err_be)?
            .parse()
            .map_err(|error| HandlerError::invalid(format!("wallet address: {error}")))?;
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::invalid(format!("chain '{chain}' is not configured")))?;
        let policy = crate::advisory_exact_evm_policy(&projection, chain, client.spec().chain_id)
            .map_err(err_be)?;
        Ok((address, policy))
    }

    fn write_permit(&self) -> Result<&HomeWritePermit, HandlerError> {
        self.home_write_permit.as_deref().ok_or_else(|| {
            HandlerError::backend(
                "wallet write surface is not attached to a home write permit; refusing mutation",
            )
        })
    }

    fn broker(&self) -> Result<&MachineBrokerClient, HandlerError> {
        self.broker.as_ref().ok_or_else(|| {
            HandlerError::backend(
                "Broker approval authority is unavailable; refusing Sealed Approval operation",
            )
        })
    }

    fn custody_broker(&self) -> Result<&MachineBrokerClient, HandlerError> {
        self.broker.as_ref().ok_or_else(|| {
            HandlerError::backend("custody requires the authenticated Machine-to-Broker edge")
        })
    }

    fn registration_root(&self) -> std::path::PathBuf {
        self.policy_projection_root.join("registrations")
    }

    fn registration_path(&self, requested_name: &str) -> std::path::PathBuf {
        self.registration_root()
            .join(format!("{requested_name}.json"))
    }

    fn registration_records(
        &self,
    ) -> Result<Vec<(std::path::PathBuf, WalletRegistrationProjection)>, HandlerError> {
        let root = self.registration_root();
        let mut records = Vec::new();
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(records),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let projection: WalletRegistrationProjection = read_json(&path)?;
            let stem = path
                .file_stem()
                .and_then(|value| value.to_str())
                .ok_or_else(|| {
                    HandlerError::backend("registration projection filename is invalid")
                })?;
            if projection.schema != "bloom.machine-wallet-registration-projection.1"
                || projection.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
                || Self::wallet_id(&projection.requested_name).is_err()
                || (stem != projection.requested_name && stem != projection.operation_id.as_str())
            {
                return Err(HandlerError::backend(
                    "Machine wallet registration projection identity is invalid",
                ));
            }
            if let Some(existing_index) = records.iter().position(
                |(_, existing): &(std::path::PathBuf, WalletRegistrationProjection)| {
                    existing.requested_name == projection.requested_name
                },
            ) {
                let canonical_path = self.registration_path(&projection.requested_name);
                let (existing_path, existing_projection) = &records[existing_index];
                if existing_projection != &projection
                    || existing_projection.operation_id != projection.operation_id
                    || (existing_path != &canonical_path && path != canonical_path)
                {
                    return Err(HandlerError::backend(
                        "multiple wallet registration projections claim the same petname",
                    ));
                }
                let legacy_path = if path == canonical_path {
                    let legacy = existing_path.clone();
                    records[existing_index] = (path, projection);
                    legacy
                } else {
                    path
                };
                if let Err(error) = std::fs::remove_file(&legacy_path) {
                    tracing::warn!(
                        path = %legacy_path.display(),
                        %error,
                        "wallet_registration.legacy_duplicate_cleanup_failed"
                    );
                }
                continue;
            }
            records.push((path, projection));
        }
        Ok(records)
    }

    fn registration_names(&self) -> Result<Vec<String>, HandlerError> {
        let mut names = self
            .registration_records()?
            .into_iter()
            .map(|(_, projection)| projection.requested_name)
            .collect::<Vec<_>>();
        names.sort();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(HandlerError::backend(
                "multiple wallet registration projections claim the same petname",
            ));
        }
        Ok(names)
    }

    fn registration_record(
        &self,
        requested_name: &str,
    ) -> Result<(std::path::PathBuf, WalletRegistrationProjection), HandlerError> {
        Self::wallet_id(requested_name)?;
        let mut matches = self
            .registration_records()?
            .into_iter()
            .filter(|(_, projection)| projection.requested_name == requested_name);
        let record = matches.next().ok_or_else(|| {
            HandlerError::not_found(format!("wallet registration {requested_name:?}"))
        })?;
        if matches.next().is_some() {
            return Err(HandlerError::backend(
                "multiple wallet registration projections claim the same petname",
            ));
        }
        Ok(record)
    }

    fn registration_result_ready(projection: &WalletRegistrationProjection) -> bool {
        projection.ceremony_state == bloom_broker_api::CeremonyState::Completed
    }

    fn registration_status_entry(
        projection: &WalletRegistrationProjection,
    ) -> Result<Entry, HandlerError> {
        let size = serde_json::to_vec_pretty(projection)
            .map_err(|error| HandlerError::backend(error.to_string()))?
            .len()
            .saturating_add(1);
        Ok(Entry::file("status.json").with_size(size as u64))
    }

    async fn prepare_wallet_registration(&self, data: &[u8]) -> Result<(), HandlerError> {
        use sha2::Digest as _;

        const PROJECTION_SCHEMA: &str = "bloom.machine-wallet-registration-projection.1";
        const MAX_REQUEST_BYTES: usize = 4096;
        if data.len() > MAX_REQUEST_BYTES {
            return Err(HandlerError::invalid("wallet name is too large"));
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RegistrationRequest {
            name: String,
            #[serde(default)]
            surface_selection: bloom_broker_api::CeremonySurfaceSelection,
        }
        let text = std::str::from_utf8(data)
            .map_err(|_| HandlerError::invalid("wallet request must be valid UTF-8"))?
            .trim();
        let request = if text.starts_with('{') {
            serde_json::from_str::<RegistrationRequest>(text)
                .map_err(|_| HandlerError::invalid("invalid wallet registration request"))?
        } else {
            RegistrationRequest {
                name: text.to_owned(),
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            }
        };
        let requested_name = request.name.as_str();
        if is_wallet_control_entry(requested_name)
            || requested_name.is_empty()
            || requested_name.len() > 64
            || !requested_name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            return Err(HandlerError::invalid(
                "wallet name must be 1-64 ASCII alphanumeric, '-' or '_' characters",
            ));
        }
        let wallet_id = bloom_broker_api::Token::new(requested_name.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let mut existing_records = self
            .registration_records()?
            .into_iter()
            .filter(|(_, existing)| existing.requested_name == requested_name);
        let existing = existing_records.next();
        if existing_records.next().is_some() {
            return Err(HandlerError::backend(
                "multiple wallet registration projections claim the same petname",
            ));
        }
        if let Some((_, projection)) = &existing
            && projection.ceremony_state == bloom_broker_api::CeremonyState::AwaitingUser
        {
            if projection.surface_selection != request.surface_selection {
                return Err(HandlerError::invalid(
                    "a live registration already uses a different surface; cancel it before changing surface",
                ));
            }
            // A shell retry (or an NFS client replaying a committed write) must
            // not allocate a second Broker operation for the same live
            // registration. Refreshing also proves that the retained launch is
            // still actionable before reporting the retry as successful.
            let refreshed = self.registration_projection(requested_name).await?;
            if refreshed.ceremony_state == bloom_broker_api::CeremonyState::AwaitingUser {
                return Ok(());
            }
        }
        let registration_path = self.registration_path(requested_name);
        let legacy_registration_path = existing
            .map(|(path, _)| path)
            .filter(|path| path != &registration_path);

        let mut operation_bytes = [0_u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut operation_bytes);
        let operation_id = bloom_broker_api::OperationId::from_bytes(operation_bytes);
        let reviewed_terms = serde_jcs::to_vec(&serde_json::json!({
            "ceremony_kind": bloom_broker_api::CeremonyKind::WalletRegistration,
            "wallet_id": wallet_id,
        }))
        .map_err(|error| HandlerError::invalid(format!("canonicalize registration: {error}")))?;
        let prepared = self
            .custody_broker()?
            .prepare_custody(
                bloom_machine_client::CustodyPrepareMethod::WalletRegistration,
                bloom_broker_api::CustodyPrepareRequest {
                    surface_selection: request.surface_selection,
                    ceremony_kind: bloom_broker_api::CeremonyKind::WalletRegistration,
                    custody_operation_id: operation_id.clone(),
                    wallet_id: Some(wallet_id),
                    key_ref: None,
                    exact_terms_digest: bloom_broker_api::Digest32::from_bytes(
                        sha2::Sha256::digest(reviewed_terms).into(),
                    ),
                    expected_input_class: bloom_broker_api::Token::new("passkey-prf")
                        .map_err(|error| HandlerError::invalid(error.to_string()))?,
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                    account_terms: None,
                },
            )
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if prepared.custody_operation_id != operation_id
            || prepared.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
            || prepared.ceremony_url.trim().is_empty()
            || prepared.ceremony_expires_at_ms.get() <= now_ms_u64()
        {
            return Err(HandlerError::backend(
                "Broker returned an invalid wallet registration prepare response",
            ));
        }
        let projection = WalletRegistrationProjection {
            schema: PROJECTION_SCHEMA.into(),
            requested_name: requested_name.to_owned(),
            surface_selection: request.surface_selection,
            operation_id,
            ceremony_kind: prepared.ceremony_kind,
            ceremony_state: bloom_broker_api::CeremonyState::AwaitingUser,
            ceremony_url: Some(prepared.ceremony_url),
            ceremony_expires_at_ms: Some(prepared.ceremony_expires_at_ms),
            signer_contribution_digest: prepared.signer_contribution_digest,
        };
        write_atomic_json(&registration_path, &projection)?;
        if let Some(legacy_path) = legacy_registration_path {
            std::fs::remove_file(legacy_path)?;
        }
        Ok(())
    }

    async fn registration_projection(
        &self,
        requested_name: &str,
    ) -> Result<WalletRegistrationProjection, HandlerError> {
        let (path, mut projection) = self.registration_record(requested_name)?;
        if matches!(
            projection.ceremony_state,
            bloom_broker_api::CeremonyState::Completed
                | bloom_broker_api::CeremonyState::Succeeded
                | bloom_broker_api::CeremonyState::Cancelled
                | bloom_broker_api::CeremonyState::Expired
                | bloom_broker_api::CeremonyState::Failed
        ) {
            return Ok(projection);
        }
        let local_launch_expired = projection
            .ceremony_expires_at_ms
            .as_ref()
            .is_some_and(|expires_at| expires_at.get() <= now_ms_u64());
        let status = match self
            .custody_broker()?
            .ceremony_status(projection.operation_id.clone())
            .await
        {
            Ok(status) => status,
            Err(error)
                if local_launch_expired && error.code == ProtocolErrorCode::ServiceUnavailable =>
            {
                // Never infer a terminal result from the launch deadline. The
                // owner may have completed at the boundary while Broker was
                // becoming unavailable. Remove only the stale bearer URL and
                // retain the operation for a later authoritative retry.
                projection.ceremony_url = None;
                projection.ceremony_expires_at_ms = None;
                write_atomic_json(&path, &projection)?;
                return Err(HandlerError::backend(error.to_string()));
            }
            Err(error) => return Err(HandlerError::backend(error.to_string())),
        };
        if status.operation_id != projection.operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
        {
            return Err(HandlerError::backend(
                "Broker returned a mismatched wallet registration status",
            ));
        }
        projection.ceremony_state = status.state;
        if status.state == bloom_broker_api::CeremonyState::AwaitingUser {
            if status.expires_at_ms.get() <= now_ms_u64() {
                return Err(HandlerError::backend(
                    "Broker returned an expired wallet registration ceremony",
                ));
            }
            if status
                .ceremony_url
                .as_ref()
                .is_some_and(|url| url.trim().is_empty())
            {
                return Err(HandlerError::backend(
                    "Broker returned an empty wallet registration ceremony URL",
                ));
            }
            // A remote fragment capability is single-use. After the Browser
            // exchanges it, Broker still owns an AWAITING_USER ceremony but
            // correctly omits the now-spent URL. Clear our cached copy rather
            // than resurrecting a bearer capability or inventing failure.
            projection.ceremony_url = status.ceremony_url;
            projection.ceremony_expires_at_ms = Some(status.expires_at_ms);
        } else {
            projection.ceremony_url = None;
            projection.ceremony_expires_at_ms = None;
        }
        write_atomic_json(&path, &projection)?;
        Ok(projection)
    }

    async fn cancel_wallet_registration(&self, requested_name: &str) -> Result<(), HandlerError> {
        let projection = self.registration_projection(requested_name).await?;
        let operation_id = projection.operation_id.clone();
        if projection.ceremony_state != bloom_broker_api::CeremonyState::AwaitingUser {
            return Err(HandlerError::invalid(
                "wallet registration is no longer cancellable",
            ));
        }
        let status = self
            .custody_broker()?
            .cancel_ceremony(operation_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if status.operation_id != operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
            || status.state != bloom_broker_api::CeremonyState::Cancelled
        {
            return Err(HandlerError::backend(
                "Broker did not confirm wallet registration cancellation",
            ));
        }
        let _ = self.registration_projection(requested_name).await?;
        Ok(())
    }

    async fn wallet_registration_result_json(
        &self,
        requested_name: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        let projection = self.registration_projection(requested_name).await?;
        let operation_id = projection.operation_id;
        let result = self
            .custody_broker()?
            .custody_result(bloom_broker_api::OperationRequest {
                operation_id: operation_id.clone(),
            })
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if result.custody_operation_id != operation_id
            || result.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
        {
            return Err(HandlerError::backend(
                "Broker returned a mismatched wallet registration result",
            ));
        }
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "ceremony_kind": result.ceremony_kind,
            "operation_id": result.custody_operation_id,
            "status": result.public_status,
            "wallet_id": result.wallet_id,
            "public_key_refs": result.public_key_refs,
            "credential_summaries": result.credential_summaries,
                "surface": result.surface,
                "credential_authority_generation": result.credential_authority_generation,
            "initial_policy": result.initial_policy,
            "receipt_digest": result.receipt_digest,
            "signer_key_id": result.signer_key_id,
            "signer_signature": result.signer_signature,
        }))
        .map_err(|error| HandlerError::backend(error.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn recovery_root(&self) -> std::path::PathBuf {
        self.policy_projection_root.join("recoveries")
    }

    fn recovery_path(&self, requested_name: &str) -> std::path::PathBuf {
        self.recovery_root().join(format!("{requested_name}.json"))
    }

    fn recovery_intent_path(&self, requested_name: &str) -> std::path::PathBuf {
        self.recovery_root()
            .join("intents")
            .join(format!("{requested_name}.json"))
    }

    fn recovery_records(
        &self,
    ) -> Result<Vec<(std::path::PathBuf, WalletRecoveryProjection)>, HandlerError> {
        let root = self.recovery_root();
        let mut records = Vec::new();
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(records),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let projection: WalletRecoveryProjection = read_json(&path)?;
            let stem = path
                .file_stem()
                .and_then(|value| value.to_str())
                .ok_or_else(|| HandlerError::backend("recovery projection filename is invalid"))?;
            if projection.schema != "bloom.machine-wallet-recovery-projection.1"
                || projection.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRecovery
                || Self::wallet_id(&projection.requested_name).is_err()
                || stem != projection.requested_name
            {
                return Err(HandlerError::backend(
                    "Machine wallet recovery projection identity is invalid",
                ));
            }
            if records.iter().any(
                |(_, existing): &(std::path::PathBuf, WalletRecoveryProjection)| {
                    existing.requested_name == projection.requested_name
                },
            ) {
                return Err(HandlerError::backend(
                    "multiple wallet recovery projections claim the same petname",
                ));
            }
            records.push((path, projection));
        }
        Ok(records)
    }

    fn recovery_names(&self) -> Result<Vec<String>, HandlerError> {
        let mut names = self
            .recovery_records()?
            .into_iter()
            .map(|(_, projection)| projection.requested_name)
            .collect::<Vec<_>>();
        names.sort();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(HandlerError::backend(
                "multiple wallet recovery projections claim the same petname",
            ));
        }
        Ok(names)
    }

    fn recovery_record(
        &self,
        requested_name: &str,
    ) -> Result<(std::path::PathBuf, WalletRecoveryProjection), HandlerError> {
        Self::wallet_id(requested_name)?;
        let mut matches = self
            .recovery_records()?
            .into_iter()
            .filter(|(_, projection)| projection.requested_name == requested_name);
        let record = matches.next().ok_or_else(|| {
            HandlerError::not_found(format!("wallet recovery {requested_name:?}"))
        })?;
        if matches.next().is_some() {
            return Err(HandlerError::backend(
                "multiple wallet recovery projections claim the same petname",
            ));
        }
        Ok(record)
    }

    fn recovery_result_ready(projection: &WalletRecoveryProjection) -> bool {
        Some(projection.ceremony_state)
            == bloom_broker_api::CeremonyKind::WalletRecovery.successful_terminal_state()
    }

    fn recovery_terminal(state: bloom_broker_api::CeremonyState) -> bool {
        matches!(
            state,
            bloom_broker_api::CeremonyState::Completed
                | bloom_broker_api::CeremonyState::Succeeded
                | bloom_broker_api::CeremonyState::Cancelled
                | bloom_broker_api::CeremonyState::Expired
                | bloom_broker_api::CeremonyState::Failed
        )
    }

    fn recovery_status_entry(projection: &WalletRecoveryProjection) -> Result<Entry, HandlerError> {
        let size = serde_json::to_vec_pretty(projection)
            .map_err(|error| HandlerError::backend(error.to_string()))?
            .len()
            .saturating_add(1);
        Ok(Entry::file("status.json").with_size(size as u64))
    }

    async fn prepare_wallet_recovery(&self, data: &[u8]) -> Result<(), HandlerError> {
        use sha2::Digest as _;

        let _prepare_guard = self.recovery_prepare_lock.lock().await;

        const PROJECTION_SCHEMA: &str = "bloom.machine-wallet-recovery-projection.1";
        const MAX_REQUEST_BYTES: usize = 4096;
        if data.len() > MAX_REQUEST_BYTES {
            return Err(HandlerError::invalid("wallet name is too large"));
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RecoveryRequest {
            name: String,
            #[serde(default)]
            surface_selection: bloom_broker_api::CeremonySurfaceSelection,
        }
        let text = std::str::from_utf8(data)
            .map_err(|_| HandlerError::invalid("wallet request must be valid UTF-8"))?
            .trim();
        let request = if text.starts_with('{') {
            serde_json::from_str::<RecoveryRequest>(text)
                .map_err(|_| HandlerError::invalid("invalid wallet recovery request"))?
        } else {
            RecoveryRequest {
                name: text.to_owned(),
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            }
        };
        let requested_name = request.name.as_str();
        if is_wallet_control_entry(requested_name)
            || requested_name.is_empty()
            || requested_name.len() > 64
            || !requested_name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            return Err(HandlerError::invalid(
                "wallet name must be 1-64 ASCII alphanumeric, '-' or '_' characters",
            ));
        }
        let wallet_id = bloom_broker_api::Token::new(requested_name.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let mut existing_records = self
            .recovery_records()?
            .into_iter()
            .filter(|(_, existing)| existing.requested_name == requested_name);
        let existing = existing_records.next();
        if existing_records.next().is_some() {
            return Err(HandlerError::backend(
                "multiple wallet recovery projections claim the same petname",
            ));
        }
        if let Some((_, projection)) = &existing
            && !Self::recovery_terminal(projection.ceremony_state)
        {
            if projection.surface_selection != request.surface_selection {
                return Err(HandlerError::invalid(
                    "a live recovery already uses a different surface; cancel it before changing surface",
                ));
            }
            // A shell retry (or an NFS client replaying a committed write) must
            // not allocate a second Broker operation for the same live
            // recovery. Refreshing also proves that the retained launch is
            // still actionable before reporting the retry as successful.
            let refreshed = self.recovery_projection_unlocked(requested_name).await?;
            if !Self::recovery_terminal(refreshed.ceremony_state) {
                return Ok(());
            }
        }
        let recovery_path = self.recovery_path(requested_name);
        let intent_path = self.recovery_intent_path(requested_name);
        let retained_intent = match std::fs::read(&intent_path) {
            Ok(bytes) => {
                let intent: WalletRecoveryIntent = serde_json::from_slice(&bytes)
                    .map_err(|error| HandlerError::backend(format!("recovery intent: {error}")))?;
                if intent.schema != "bloom.machine-wallet-recovery-intent.1"
                    || intent.requested_name != requested_name
                {
                    return Err(HandlerError::backend("recovery intent identity is invalid"));
                }
                Some(intent)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        // A previous response may have been persisted before intent cleanup.
        // In that case the projection is authoritative about the old attempt.
        let retained_intent = match (retained_intent, &existing) {
            (Some(intent), Some((_, projection)))
                if intent.operation_id == projection.operation_id =>
            {
                std::fs::remove_file(&intent_path)?;
                None
            }
            (intent, _) => intent,
        };
        let reused_intent = retained_intent.is_some();
        let intent = if let Some(mut intent) = retained_intent {
            if intent.surface_selection != request.surface_selection {
                // No projection exists for this intent, so Broker never
                // confirmed it. Retrying on the requested surface keeps the
                // same operation ID: a surface Broker refused outright (for
                // example remote while the hosted relay is pending) can be
                // replaced, while an operation Signer did accept on the old
                // surface rejects the retry instead of gaining a second one.
                intent.surface_selection = request.surface_selection;
                write_atomic_json(&intent_path, &intent)?;
            }
            intent
        } else {
            let mut operation_bytes = [0_u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut operation_bytes);
            let intent = WalletRecoveryIntent {
                schema: "bloom.machine-wallet-recovery-intent.1".into(),
                requested_name: requested_name.to_owned(),
                surface_selection: request.surface_selection,
                operation_id: bloom_broker_api::OperationId::from_bytes(operation_bytes),
            };
            write_atomic_json(&intent_path, &intent)?;
            intent
        };
        let operation_id = intent.operation_id.clone();
        let reviewed_terms = serde_jcs::to_vec(&serde_json::json!({
            "ceremony_kind": bloom_broker_api::CeremonyKind::WalletRecovery,
            "wallet_id": wallet_id,
            "operation_id": operation_id,
        }))
        .map_err(|error| HandlerError::invalid(format!("canonicalize recovery: {error}")))?;
        let prepared = self
            .custody_broker()?
            .prepare_custody(
                bloom_machine_client::CustodyPrepareMethod::Recovery,
                bloom_broker_api::CustodyPrepareRequest {
                    surface_selection: request.surface_selection,
                    ceremony_kind: bloom_broker_api::CeremonyKind::WalletRecovery,
                    custody_operation_id: operation_id.clone(),
                    wallet_id: Some(wallet_id),
                    key_ref: None,
                    exact_terms_digest: bloom_broker_api::Digest32::from_bytes(
                        sha2::Sha256::digest(reviewed_terms).into(),
                    ),
                    expected_input_class: bloom_broker_api::Token::new("recovery-factor-v1")
                        .map_err(|error| HandlerError::invalid(error.to_string()))?,
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                    account_terms: None,
                },
            )
            .await;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                if reused_intent
                    && let Ok(status) = self
                        .custody_broker()?
                        .ceremony_status(operation_id.clone())
                        .await
                    && status.operation_id == operation_id
                    && status.ceremony_kind == bloom_broker_api::CeremonyKind::WalletRecovery
                    && matches!(
                        status.state,
                        bloom_broker_api::CeremonyState::Expired
                            | bloom_broker_api::CeremonyState::Cancelled
                    )
                {
                    std::fs::remove_file(&intent_path)?;
                    return Err(HandlerError::invalid(
                        "the pending recovery expired or was cancelled; write the wallet name again for a fresh ceremony",
                    ));
                }
                return Err(HandlerError::backend(error.to_string()));
            }
        };
        if prepared.custody_operation_id != operation_id
            || prepared.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRecovery
            || prepared.ceremony_url.trim().is_empty()
            || prepared.ceremony_expires_at_ms.get() <= now_ms_u64()
        {
            return Err(HandlerError::backend(
                "Broker returned an invalid wallet recovery prepare response",
            ));
        }
        let projection = WalletRecoveryProjection {
            schema: PROJECTION_SCHEMA.into(),
            requested_name: requested_name.to_owned(),
            surface_selection: request.surface_selection,
            operation_id,
            ceremony_kind: prepared.ceremony_kind,
            ceremony_state: bloom_broker_api::CeremonyState::AwaitingUser,
            ceremony_url: Some(prepared.ceremony_url),
            ceremony_expires_at_ms: Some(prepared.ceremony_expires_at_ms),
            signer_contribution_digest: prepared.signer_contribution_digest,
        };
        write_atomic_json(&recovery_path, &projection)?;
        std::fs::remove_file(&intent_path)?;
        Ok(())
    }

    async fn recovery_projection(
        &self,
        requested_name: &str,
    ) -> Result<WalletRecoveryProjection, HandlerError> {
        let _prepare_guard = self.recovery_prepare_lock.lock().await;
        self.recovery_projection_unlocked(requested_name).await
    }

    async fn recovery_projection_unlocked(
        &self,
        requested_name: &str,
    ) -> Result<WalletRecoveryProjection, HandlerError> {
        let (path, mut projection) = self.recovery_record(requested_name)?;
        if Self::recovery_terminal(projection.ceremony_state) {
            return Ok(projection);
        }
        let local_launch_expired = projection
            .ceremony_expires_at_ms
            .as_ref()
            .is_some_and(|expires_at| expires_at.get() <= now_ms_u64());
        let status = match self
            .custody_broker()?
            .ceremony_status(projection.operation_id.clone())
            .await
        {
            Ok(status) => status,
            Err(error)
                if local_launch_expired && error.code == ProtocolErrorCode::ServiceUnavailable =>
            {
                // Never infer a terminal result from the launch deadline. The
                // owner may have completed at the boundary while Broker was
                // becoming unavailable. Remove only the stale bearer URL and
                // retain the operation for a later authoritative retry.
                projection.ceremony_url = None;
                projection.ceremony_expires_at_ms = None;
                write_atomic_json(&path, &projection)?;
                return Err(HandlerError::backend(error.to_string()));
            }
            Err(error) => return Err(HandlerError::backend(error.to_string())),
        };
        if status.operation_id != projection.operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRecovery
        {
            return Err(HandlerError::backend(
                "Broker returned a mismatched wallet recovery status",
            ));
        }
        projection.ceremony_state = status.state;
        if status.state == bloom_broker_api::CeremonyState::AwaitingUser {
            if status.expires_at_ms.get() <= now_ms_u64() {
                return Err(HandlerError::backend(
                    "Broker returned an expired wallet recovery ceremony",
                ));
            }
            if status
                .ceremony_url
                .as_ref()
                .is_some_and(|url| url.trim().is_empty())
            {
                return Err(HandlerError::backend(
                    "Broker returned an empty wallet recovery ceremony URL",
                ));
            }
            // A remote fragment capability is single-use. After the Browser
            // exchanges it, Broker still owns an AWAITING_USER ceremony but
            // correctly omits the now-spent URL. Clear our cached copy rather
            // than resurrecting a bearer capability or inventing failure.
            projection.ceremony_url = status.ceremony_url;
            projection.ceremony_expires_at_ms = Some(status.expires_at_ms);
        } else {
            projection.ceremony_url = None;
            projection.ceremony_expires_at_ms = None;
        }
        write_atomic_json(&path, &projection)?;
        Ok(projection)
    }

    async fn cancel_wallet_recovery(&self, requested_name: &str) -> Result<(), HandlerError> {
        let _prepare_guard = self.recovery_prepare_lock.lock().await;
        let projection = self.recovery_projection_unlocked(requested_name).await?;
        let operation_id = projection.operation_id.clone();
        if projection.ceremony_state != bloom_broker_api::CeremonyState::AwaitingUser {
            return Err(HandlerError::invalid(
                "wallet recovery is no longer cancellable",
            ));
        }
        let status = self
            .custody_broker()?
            .cancel_ceremony(operation_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if status.operation_id != operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRecovery
            || status.state != bloom_broker_api::CeremonyState::Cancelled
        {
            return Err(HandlerError::backend(
                "Broker did not confirm wallet recovery cancellation",
            ));
        }
        let _ = self.recovery_projection_unlocked(requested_name).await?;
        Ok(())
    }

    async fn wallet_recovery_result_json(
        &self,
        requested_name: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        let _prepare_guard = self.recovery_prepare_lock.lock().await;
        let projection = self.recovery_projection_unlocked(requested_name).await?;
        if !Self::recovery_result_ready(&projection) {
            return Err(HandlerError::not_found(format!(
                "wallet recovery result for {requested_name}"
            )));
        }
        let operation_id = projection.operation_id;
        let result = self
            .custody_broker()?
            .custody_result(bloom_broker_api::OperationRequest {
                operation_id: operation_id.clone(),
            })
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if result.custody_operation_id != operation_id
            || result.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRecovery
            || result
                .wallet_id
                .as_ref()
                .map(|wallet_id| wallet_id.as_str())
                != Some(requested_name)
            || Some(result.public_status)
                != bloom_broker_api::CeremonyKind::WalletRecovery.successful_terminal_state()
        {
            return Err(HandlerError::backend(
                "Broker returned a mismatched wallet recovery result",
            ));
        }
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "ceremony_kind": result.ceremony_kind,
            "operation_id": result.custody_operation_id,
            "status": result.public_status,
            "wallet_id": result.wallet_id,
            "public_key_refs": result.public_key_refs,
            "credential_summaries": result.credential_summaries,
                "surface": result.surface,
                "credential_authority_generation": result.credential_authority_generation,
            "initial_policy": result.initial_policy,
            "receipt_digest": result.receipt_digest,
            "signer_key_id": result.signer_key_id,
            "signer_signature": result.signer_signature,
        }))
        .map_err(|error| HandlerError::backend(error.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn approval_id(value: &str) -> Result<bloom_broker_api::Digest32, HandlerError> {
        bloom_broker_api::Digest32::new(value.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))
    }

    fn wallet_id(value: &str) -> Result<bloom_broker_api::Token, HandlerError> {
        bloom_broker_api::Token::new(value.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))
    }

    fn approval_projection_path(
        &self,
        wallet: &str,
        source_approval_id: Option<&str>,
    ) -> std::path::PathBuf {
        let root = self
            .policy_projection_root
            .join(wallet)
            .join("sealed-approvals");
        match source_approval_id {
            Some(approval_id) => root.join(approval_id).join("renew.json"),
            None => root.join("new.json"),
        }
    }

    fn store_approval_ceremony_projection(
        &self,
        wallet: &str,
        operation_id: bloom_broker_api::OperationId,
        source_approval_id: Option<bloom_broker_api::Digest32>,
        response: bloom_broker_api::SealedApprovalPrepareResponse,
    ) -> Result<(), HandlerError> {
        let path = self
            .approval_projection_path(wallet, source_approval_id.as_ref().map(|id| id.as_str()));
        write_atomic_json(
            &path,
            &ApprovalCeremonyProjection {
                schema: "bloom.machine-approval-ceremony-projection.1".into(),
                wallet_id: Self::wallet_id(wallet)?,
                operation_id,
                source_approval_id,
                response,
            },
        )
    }

    async fn approval_ceremony_projection_json(
        &self,
        wallet: &str,
        source_approval_id: Option<&str>,
    ) -> Result<Option<Vec<u8>>, HandlerError> {
        let path = self.approval_projection_path(wallet, source_approval_id);
        if !path.is_file() {
            return Ok(None);
        }
        let projection: ApprovalCeremonyProjection = read_json(&path)?;
        let expected_source = source_approval_id.map(Self::approval_id).transpose()?;
        if projection.schema != "bloom.machine-approval-ceremony-projection.1"
            || projection.wallet_id != Self::wallet_id(wallet)?
            || projection.source_approval_id != expected_source
        {
            return Err(HandlerError::backend(
                "Machine Sealed Approval ceremony projection identity is invalid",
            ));
        }
        let ceremony = self
            .broker()?
            .ceremony_status(projection.operation_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if ceremony.operation_id != projection.operation_id
            || ceremony.ceremony_kind != bloom_broker_api::CeremonyKind::SealedApproval
        {
            return Err(HandlerError::backend(
                "Broker returned a mismatched Sealed Approval ceremony projection",
            ));
        }
        if ceremony.state != bloom_broker_api::CeremonyState::AwaitingUser {
            if matches!(
                ceremony.state,
                bloom_broker_api::CeremonyState::Completed
                    | bloom_broker_api::CeremonyState::Succeeded
                    | bloom_broker_api::CeremonyState::Cancelled
                    | bloom_broker_api::CeremonyState::Expired
                    | bloom_broker_api::CeremonyState::Failed
            ) {
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(None);
        }
        if ceremony.ceremony_url.as_deref() != Some(projection.response.ceremony_url.as_str())
            || ceremony.expires_at_ms != projection.response.ceremony_expires_at_ms
        {
            return Err(HandlerError::backend(
                "Broker ceremony status does not match the persisted Sealed Approval launch projection",
            ));
        }
        let status = self
            .approval_status_for_wallet(wallet, projection.response.approval_id.as_str())
            .await?;
        if !matches!(
            status.state,
            bloom_broker_api::ApprovalLifecycleState::Prepared
                | bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
        ) {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            return Ok(None);
        }
        let mut out = serde_json::to_vec_pretty(&projection.response).map_err(err_be)?;
        out.push(b'\n');
        Ok(Some(out))
    }

    async fn approval_status_for_wallet(
        &self,
        wallet: &str,
        approval_id: &str,
    ) -> Result<bloom_broker_api::ApprovalPublicStatus, HandlerError> {
        let wallet_id = Self::wallet_id(wallet)?;
        let status = self
            .broker()?
            .approval_status(Self::approval_id(approval_id)?)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if status.wallet_id != wallet_id {
            return Err(HandlerError::not_found(format!(
                "Sealed Approval {approval_id:?} for wallet {wallet:?}"
            )));
        }
        Ok(status)
    }

    async fn sealed_approvals_active_json(&self, wallet: &str) -> Result<Vec<u8>, HandlerError> {
        let statuses = self.approval_list_for_wallet(wallet).await?;
        let mut out = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "bloom.sealed_approvals.active.v1",
            "wallet_id": wallet,
            "approvals": statuses,
        }))
        .map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    async fn approval_list_for_wallet(
        &self,
        wallet: &str,
    ) -> Result<Vec<bloom_broker_api::ApprovalPublicStatus>, HandlerError> {
        let wallet_id = Self::wallet_id(wallet)?;
        let mut statuses = self
            .broker()?
            .list_approvals(wallet_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if statuses.iter().any(|status| status.wallet_id != wallet_id) {
            return Err(HandlerError::backend(
                "Broker returned a cross-wallet Sealed Approval projection",
            ));
        }
        statuses.sort_by(|left, right| left.approval_id.cmp(&right.approval_id));
        if statuses
            .windows(2)
            .any(|pair| pair[0].approval_id == pair[1].approval_id)
        {
            return Err(HandlerError::backend(
                "Broker returned duplicate Sealed Approval projections",
            ));
        }
        Ok(statuses)
    }

    async fn sealed_approval_status_json(
        &self,
        wallet: &str,
        approval_id: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        let status = self.approval_status_for_wallet(wallet, approval_id).await?;
        let mut out = serde_json::to_vec_pretty(&status).map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    async fn sealed_approval_limits_json(
        &self,
        wallet: &str,
        approval_id: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        self.approval_status_for_wallet(wallet, approval_id).await?;
        let state = self
            .broker()?
            .approval_limit_state(Self::approval_id(approval_id)?)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        let mut out = serde_json::to_vec_pretty(&state).map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    async fn prepare_sealed_approval(&self, wallet: &str, data: &[u8]) -> Result<(), HandlerError> {
        let request: bloom_broker_api::ApprovalPrepareRequest = serde_json::from_slice(data)
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        if request.terms.wallet_id != Self::wallet_id(wallet)? {
            return Err(HandlerError::invalid(
                "Sealed Approval terms wallet does not match mounted wallet path",
            ));
        }
        let expected_approval_id = request
            .terms
            .approval_id()
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let approval_expires_at_ms = request.terms.expires_at_ms.clone();
        let operation_id = request.operation_id.clone();
        let response = self
            .broker()?
            .prepare_approval(request)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if response.approval_id != expected_approval_id
            || response.ceremony_expires_at_ms.get() > approval_expires_at_ms.get()
        {
            return Err(HandlerError::backend(
                "Broker Sealed Approval prepare response is not bound to the immutable request",
            ));
        }
        self.store_approval_ceremony_projection(wallet, operation_id, None, response)?;
        Ok(())
    }

    async fn renew_sealed_approval(
        &self,
        wallet: &str,
        approval_id: &str,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        let request: bloom_broker_api::ApprovalRenewRequest = serde_json::from_slice(data)
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let path_id = Self::approval_id(approval_id)?;
        if request.old_approval_id != path_id
            || request.replacement_terms.wallet_id != Self::wallet_id(wallet)?
        {
            return Err(HandlerError::invalid(
                "Sealed Approval renewal identity does not match mounted path",
            ));
        }
        let expected_approval_id = request
            .replacement_terms
            .approval_id()
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let approval_expires_at_ms = request.replacement_terms.expires_at_ms.clone();
        let operation_id = request.operation_id.clone();
        let response = self
            .broker()?
            .renew_approval(request)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if response.approval_id != expected_approval_id
            || response.ceremony_expires_at_ms.get() > approval_expires_at_ms.get()
        {
            return Err(HandlerError::backend(
                "Broker Sealed Approval renew response is not bound to the immutable replacement terms",
            ));
        }
        self.store_approval_ceremony_projection(wallet, operation_id, Some(path_id), response)?;
        Ok(())
    }

    async fn revoke_sealed_approval(
        &self,
        wallet: &str,
        approval_id: &str,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        let request: bloom_broker_api::RevokeRequest = serde_json::from_slice(data)
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        if request.wallet_id != Self::wallet_id(wallet)?
            || request.approval_id != Self::approval_id(approval_id)?
        {
            return Err(HandlerError::invalid(
                "Sealed Approval revocation identity does not match mounted path",
            ));
        }
        self.broker()?
            .revoke_approval(request)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        Ok(())
    }

    async fn revoke_all_sealed_approvals(
        &self,
        wallet: &str,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        let request: bloom_broker_api::WalletOperationRequest = serde_json::from_slice(data)
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        if request.wallet_id != Self::wallet_id(wallet)? {
            return Err(HandlerError::invalid(
                "Sealed Approval revoke_all wallet does not match mounted path",
            ));
        }
        self.broker()?
            .revoke_all_approvals(request)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        Ok(())
    }

    async fn read_triad_wallet_policy(&self, wallet: &str) -> Result<Vec<u8>, HandlerError> {
        use sha2::Digest as _;

        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let snapshot = self.wallet_projection(wallet).await?.policy;
        let canonical = snapshot.canonical_policy.decode();
        if snapshot.wallet_id != wallet_id
            || bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&canonical).into())
                != snapshot.policy_digest
        {
            return Err(HandlerError::backend(
                "Broker policy projection has invalid wallet or digest binding",
            ));
        }
        let policy: bloom_broker_api::CanonicalWalletPolicy = serde_json::from_slice(&canonical)
            .map_err(|error| HandlerError::backend(format!("parse Broker policy: {error}")))?;
        if policy.wallet_id != wallet_id
            || serde_jcs::to_vec(&policy)
                .map_err(|error| HandlerError::backend(error.to_string()))?
                != canonical
        {
            return Err(HandlerError::backend(
                "Broker policy projection is not canonical",
            ));
        }
        Ok(canonical)
    }

    async fn reconcile_triad_policy_projection(
        &self,
        wallet: &str,
        state: &str,
        operation_id: &str,
    ) -> Result<String, HandlerError> {
        if state != "pending" {
            return Ok(state.to_owned());
        }
        let _lock = self.lock_wallet_policy_update(wallet)?;
        let broker = self.broker.as_ref().ok_or_else(|| {
            HandlerError::backend(
                "SERVICE_UNAVAILABLE: policy projection requires the authenticated Broker edge",
            )
        })?;
        let projection_path = self
            .policy_update_action_dir(wallet, state, operation_id)
            .join(APPROVAL_CHALLENGE_FILE);
        let mut projection: TriadPolicyUpdateProjection = read_json(&projection_path)?;
        if projection.schema != "bloom.machine-policy-update-projection.1"
            || projection.wallet_id.as_str() != wallet
            || projection.operation_id.as_str() != operation_id
        {
            return Err(HandlerError::backend(
                "policy projection identity or schema is invalid",
            ));
        }
        let status = match broker
            .ceremony_status(projection.operation_id.clone())
            .await
        {
            Ok(status) => status,
            Err(error)
                if error.code == bloom_broker_api::ProtocolErrorCode::ApprovalNotFound
                    && projection.review_manifest_digest.is_none() =>
            {
                // Reads expose preparation state without dispatching a mutation.
                // The eligibility coordinator (or an exact write retry) resends
                // the retained proposal with this same operation ID.
                projection.ceremony_url = None;
                projection.ceremony_expires_at_ms = None;
                write_atomic_json(&projection_path, &projection)?;
                return Ok("pending".into());
            }
            Err(error) => return Err(HandlerError::backend(error.to_string())),
        };
        if status.operation_id != projection.operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::PolicyUpdate
        {
            return Err(HandlerError::backend(
                "Broker policy ceremony status changed operation identity or kind",
            ));
        }
        projection.ceremony_state = status.state;
        if status.state == bloom_broker_api::CeremonyState::AwaitingUser {
            projection.ceremony_url = Some(status.ceremony_url.ok_or_else(|| {
                HandlerError::backend(
                    "awaiting Broker policy ceremony omitted its owner-visible URL",
                )
            })?);
            projection.ceremony_expires_at_ms = Some(status.expires_at_ms);
        } else {
            projection.ceremony_url = None;
            projection.ceremony_expires_at_ms = None;
        }
        write_atomic_json(&projection_path, &projection)?;
        match status.state {
            bloom_broker_api::CeremonyState::Cancelled
            | bloom_broker_api::CeremonyState::Expired
            | bloom_broker_api::CeremonyState::Failed => {
                self.policy_update_transition(wallet, operation_id, "pending", "failed")?;
                Ok("failed".into())
            }
            bloom_broker_api::CeremonyState::Completed => Err(HandlerError::backend(
                "policy_update ceremony reported the wallet-registration-only COMPLETED state",
            )),
            _ => Ok("pending".into()),
        }
    }

    /// Drive exact-package eligibility for the selected wallet through its existing
    /// policy operation. Callers must supply a registered hash and retain their own
    /// Petal operation identity; an Allowed result never signs or submits anything.
    pub async fn ensure_petal_eligibility(
        &self,
        wallet: &str,
        package_hash: &bloom_broker_api::Digest32,
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        // A wallet's first proposal also allows the Petals chosen during setup,
        // so the owner approves one policy rather than one per Petal. "First"
        // is the Broker policy version, not the package list: once the owner
        // has committed any change, later proposals add only the requested
        // package, so a Petal the owner removed is never proposed again behind
        // another. The setup is read only when that first proposal is made.
        self.ensure_policy_allows(
            wallet,
            std::slice::from_ref(package_hash),
            std::slice::from_ref(package_hash),
            &[],
            self.default_policy_packages.as_ref(),
            AfterPolicyChange::Propose,
            WaitingMatch::Includes,
        )
        .await
    }

    /// Drive a wallet's default policy: propose every package and destination
    /// together through the existing policy operation. `Allowed` means the
    /// policy allows all of them. Only the policy wallet creation installed
    /// is added to: once any change has been committed, nothing is proposed,
    /// so a Petal or destination the owner removed is reported as
    /// `ChangedSinceCreation` instead of being proposed again.
    pub async fn ensure_petal_packages_allowed(
        &self,
        wallet: &str,
        packages: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        if packages.is_empty() {
            return Err(HandlerError::invalid("no packages to allow"));
        }
        self.ensure_policy_allows(
            wallet,
            packages,
            packages,
            destinations,
            None,
            AfterPolicyChange::Report,
            WaitingMatch::Only,
        )
        .await
    }

    /// Reconcile `wallet`'s retained policy proposals, committing one the
    /// owner approved, and report the change still waiting for the owner, or
    /// else the current policy. The waiting change is the request's own only
    /// when it is the current policy with nothing added but `required` and
    /// `destinations`. Unlike
    /// [`Self::ensure_petal_packages_allowed`], this never proposes anything,
    /// whatever the policy's version.
    pub async fn reconciled_policy(
        &self,
        wallet: &str,
        required: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
    ) -> Result<ReconciledPolicy, HandlerError> {
        self.write_permit()?;
        let _lock = self.lock_wallet_policy_update(wallet)?;
        match self.reconcile_policy_updates_locked(wallet).await? {
            PolicyBaseline::Awaiting(projection) => {
                // Whether the waiting change is the request's own is judged
                // against the current policy, so a failed read is reported,
                // never guessed.
                let (_, current) = self.current_policy_locked(wallet).await?;
                match projection.pending_view_only(&current, required, destinations)? {
                    bloom_machine_client::PetalEligibility::AwaitingPolicyApproval(pending) => {
                        Ok(ReconciledPolicy::Awaiting {
                            pending: Box::new(pending),
                        })
                    }
                    _ => Err(HandlerError::backend(
                        "a pending policy change was not viewed as pending",
                    )),
                }
            }
            PolicyBaseline::Current(current, _) => Ok(ReconciledPolicy::Current(current)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn ensure_policy_allows(
        &self,
        wallet: &str,
        required: &[bloom_broker_api::Digest32],
        additions: &[bloom_broker_api::Digest32],
        destinations: &[bloom_broker_api::PolicyDestination],
        // Reads what is added only while the policy is still the one wallet
        // creation installed and does not allow the request, so one ceremony
        // makes every chosen Petal usable instead of gating each one. If it
        // cannot be read, nothing is proposed while that is the case.
        first_proposal: Option<&DefaultPolicyPackages>,
        // Whether to propose the request once the policy is no longer the one
        // wallet creation installed.
        after_change: AfterPolicyChange,
        // When a change already waiting for the owner is this request.
        waiting: WaitingMatch,
    ) -> Result<bloom_machine_client::PetalEligibility, HandlerError> {
        use bloom_machine_client::{
            PetalEligibility, policy_with_destinations, policy_with_packages,
        };

        self.write_permit()?;
        let _lock = self.lock_wallet_policy_update(wallet)?;
        let allows = |policy: &bloom_broker_api::CanonicalWalletPolicy| {
            required
                .iter()
                .all(|package| policy.allowed_petal_packages.contains(package))
                && destinations
                    .iter()
                    .all(|destination| policy.allowed_destinations.contains(destination))
        };
        let (current, policy) = match self.reconcile_policy_updates_locked(wallet).await? {
            PolicyBaseline::Awaiting(projection) => {
                // Broker keeps one live ceremony per wallet, so while the
                // waiting change's ceremony is open, any approval this request
                // needs would be refused: point at that ceremony. Otherwise,
                // as while the owner's approval is being verified, the
                // committed policy is still the wallet's, and a request it
                // already allows proceeds. If it cannot be read, the waiting
                // change is reported as before.
                let verifying =
                    projection.ceremony_state != bloom_broker_api::CeremonyState::AwaitingUser;
                let current = match waiting {
                    // Whether the waiting change is this request's own is
                    // judged against the current policy, so a failed read is
                    // reported, never guessed.
                    WaitingMatch::Only => Some(self.current_policy_locked(wallet).await?),
                    WaitingMatch::Includes if verifying => {
                        self.current_policy_locked(wallet).await.ok()
                    }
                    WaitingMatch::Includes => None,
                };
                if verifying
                    && let Some((current, policy)) = &current
                    && allows(policy)
                {
                    return Ok(PetalEligibility::Allowed(current.clone()));
                }
                return match (waiting, &current) {
                    (WaitingMatch::Only, Some((_, policy))) => {
                        projection.pending_view_only(policy, required, destinations)
                    }
                    _ => projection.pending_view(required, destinations),
                };
            }
            PolicyBaseline::Current(current, policy) => (current, policy),
        };
        if allows(&policy) {
            return Ok(PetalEligibility::Allowed(current));
        }
        let creation_policy = current.version.get() == CREATION_POLICY_VERSION;
        if !creation_policy && after_change == AfterPolicyChange::Report {
            return Ok(PetalEligibility::ChangedSinceCreation(current));
        }
        let mut additions = additions.to_vec();
        // Kept apart from `destinations`, which stays what the caller asked
        // for so a pending change is judged against the request alone.
        let mut proposed_destinations = destinations.to_vec();
        if creation_policy {
            let first_proposal = first_proposal
                .map_or_else(|| Ok(DefaultPolicySetup::default()), |read| read(wallet))
                .map_err(|error| {
                HandlerError::backend(format!(
                    "the Petals chosen during setup could not be read, so no policy was proposed for wallet {wallet}: {error}"
                ))
            })?;
            // The first committed change ends setup's proposals, so one made
            // while a chosen Petal is missing would leave that Petal out for
            // good: wait for it, as the default policy itself does.
            if !first_proposal.not_installed.is_empty() {
                return Err(default_policy_waiting(&first_proposal.not_installed));
            }
            additions.extend_from_slice(&first_proposal.packages);
            proposed_destinations.extend_from_slice(&first_proposal.destinations);
        }
        let proposed = policy_with_destinations(
            &policy_with_packages(&policy, &additions),
            &proposed_destinations,
        );
        self.propose_policy_locked(wallet, &proposed, &current)
            .await?
            .pending_view(required, destinations)
    }

    /// Reconcile a wallet's retained policy proposals, then read and verify
    /// its current policy. The caller holds the wallet's policy lock.
    async fn reconcile_policy_updates_locked(
        &self,
        wallet: &str,
    ) -> Result<PolicyBaseline, HandlerError> {
        self.broker()?;
        // Reconcile retained proposals before choosing a baseline. In particular,
        // unrelated pending consent must never be overwritten or silently rebased.
        for operation_id in self.policy_update_action_ids(wallet, "pending") {
            let path = self
                .policy_update_action_dir(wallet, "pending", &operation_id)
                .join(APPROVAL_CHALLENGE_FILE);
            let projection: TriadPolicyUpdateProjection = read_json(&path)?;
            let proposed_bytes = projection.retained_policy_bytes()?;
            // Broker owns a ceremony's expiry: it retires an expired one when
            // asked its status, and resuming then moves it out of `pending`.
            let resumed = self
                .resume_wallet_policy_update(wallet, &operation_id, &proposed_bytes)
                .await;
            match resumed {
                Ok(()) => continue,
                Err(HandlerError::PermissionDenied) => {
                    return Ok(PolicyBaseline::Awaiting(read_json(&path)?));
                }
                // A cancelled, expired, or failed ceremony has left `pending`;
                // propose again from the current policy.
                Err(_)
                    if !self
                        .policy_update_action_dir(wallet, "pending", &operation_id)
                        .is_dir() =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let (current, policy) = self.current_policy_locked(wallet).await?;
        Ok(PolicyBaseline::Current(current, policy))
    }

    /// Read and verify `wallet`'s current policy from Broker. The caller
    /// holds the wallet's policy lock.
    async fn current_policy_locked(
        &self,
        wallet: &str,
    ) -> Result<
        (
            bloom_broker_api::SignedPolicySnapshot,
            bloom_broker_api::CanonicalWalletPolicy,
        ),
        HandlerError,
    > {
        use sha2::Digest as _;

        let broker = self.broker()?;
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let current = broker
            .policy(wallet_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        let bytes = current.canonical_policy.decode();
        let policy: bloom_broker_api::CanonicalWalletPolicy =
            serde_json::from_slice(&bytes).map_err(err_be)?;
        if current.wallet_id != wallet_id
            || policy.wallet_id != wallet_id
            || bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&bytes).into())
                != current.policy_digest
            || serde_jcs::to_vec(&policy).map_err(err_be)? != bytes
        {
            return Err(HandlerError::backend(
                "Broker eligibility policy has invalid wallet, digest, or canonical bytes",
            ));
        }
        Ok((current, policy))
    }

    /// Propose `proposed` against `current` and return the pending change it
    /// opened, which waits for the owner. The caller holds the wallet's
    /// policy lock.
    async fn propose_policy_locked(
        &self,
        wallet: &str,
        proposed: &bloom_broker_api::CanonicalWalletPolicy,
        current: &bloom_broker_api::SignedPolicySnapshot,
    ) -> Result<TriadPolicyUpdateProjection, HandlerError> {
        let proposed_bytes = serde_jcs::to_vec(proposed).map_err(err_be)?;
        match self
            .write_wallet_policy_update_locked(wallet, &proposed_bytes, Some(current))
            .await
        {
            Err(HandlerError::PermissionDenied) => {
                let operation_id =
                    self.policy_update_latest_pending_id(wallet)
                        .ok_or_else(|| {
                            HandlerError::backend("prepared policy operation was not persisted")
                        })?;
                read_json(
                    self.policy_update_action_dir(wallet, "pending", &operation_id)
                        .join(APPROVAL_CHALLENGE_FILE),
                )
            }
            Err(error) => Err(error),
            Ok(()) => Err(HandlerError::backend(
                "fresh policy proposal unexpectedly committed without owner consent",
            )),
        }
    }

    /// Gate an explicit caller operation without treating policy completion as submission.
    pub async fn require_petal_eligibility(
        &self,
        wallet: &str,
        package_hash: &bloom_broker_api::Digest32,
    ) -> Result<(), HandlerError> {
        match self.ensure_petal_eligibility(wallet, package_hash).await? {
            bloom_machine_client::PetalEligibility::Allowed(_) => Ok(()),
            // Not produced here: this request is proposed at any version.
            bloom_machine_client::PetalEligibility::ChangedSinceCreation(_) => Err(
                HandlerError::backend("wallet policy does not allow this Petal package"),
            ),
            bloom_machine_client::PetalEligibility::AwaitingPolicyApproval(pending) => {
                let ceremony = pending
                    .prepare
                    .as_ref()
                    .map(|prepare| prepare.ceremony_url.as_str())
                    .unwrap_or(&pending.status_path);
                Err(HandlerError::backend(if pending.includes_requested {
                    format!(
                        "POLICY_APPROVAL_REQUIRED: complete the owner ceremony at {ceremony} then retry this operation; status: {}",
                        pending.status_path,
                    )
                } else {
                    // Somebody else's change, which may even remove this
                    // Petal: approving it does not allow this operation, but
                    // Broker opens one ceremony per wallet at a time, so it
                    // must finish first.
                    format!(
                        "POLICY_APPROVAL_REQUIRED: another policy change for wallet {wallet} is waiting for the owner at {ceremony}; it does not allow this operation, but Broker opens one ceremony per wallet at a time, so the owner must approve or refuse it first, then retry this operation; status: {}",
                        pending.status_path,
                    )
                }))
            }
        }
    }

    /// The persisted producing route, not the caller's follow-up route, owns an outbox item.
    pub async fn require_outbox_petal_eligibility(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<(), HandlerError> {
        self.require_outbox_petal_eligibility_for_action(wallet, chain, id, false)
            .await
    }

    /// The Petal that must confirm `entry`, as `petals/<name>/`, and whether
    /// it still can: a pending, unsigned entry that a Petal staged, unless
    /// that Petal only stages (Safe, for one). A Petal that confirms its own
    /// entries rechecks its quote and venue when it confirms; the entry's own
    /// `confirm` would skip those checks. None when that `confirm` sends it,
    /// including an entry that may already be signed, so it can recover.
    fn confirming_petal(&self, entry: &bloom_tx::outbox::OutboxEntry) -> Option<(String, bool)> {
        let outbox = &self.tx_engine.outbox;
        if entry.state != OutboxState::Pending
            || outbox.possibly_signed(entry, &outbox.batch_index())
        {
            return None;
        }
        crate::handlers::outbox::staging_petal(entry.staged.execution_origin.as_ref()?, &|petal| {
            self.installed_petal_package(petal)
        })
    }

    /// Refuse a direct `confirm` or `replace` of an entry that a Petal must
    /// confirm (see [`Self::confirming_petal`]).
    fn require_direct_confirm_allowed(
        &self,
        wallet: &str,
        account: u32,
        chain: &str,
        id: &str,
    ) -> Result<(), HandlerError> {
        let entry = self
            .tx_engine
            .outbox
            .read(wallet, chain, id)
            .map_err(err_be)?;
        match self.confirming_petal(&entry) {
            Some((petal, can_confirm)) => Err(HandlerError::Refused(
                crate::handlers::outbox::confirm_through(
                    &petal,
                    can_confirm,
                    &format!(
                        "wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{id}/confirm"
                    ),
                ),
            )),
            None => Ok(()),
        }
    }

    async fn require_outbox_petal_eligibility_for_action(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        signs_sent_transaction: bool,
    ) -> Result<(), HandlerError> {
        let entry = self
            .tx_engine
            .outbox
            .read(wallet, chain, id)
            .map_err(err_be)?;
        // Confirm recovery is read-only; cancel/replace of Sent requires a new signature.
        if entry.state != OutboxState::Pending
            && !(entry.state == OutboxState::Sent && signs_sent_transaction)
        {
            return Ok(());
        }
        let Some(origin) = entry.staged.execution_origin.as_ref() else {
            return Ok(());
        };
        if origin == &bloom_proto::plan::ExecutionOrigin::default() {
            return Ok(());
        }
        origin
            .route_id
            .as_ref()
            .filter(|route| !route.is_empty())
            .ok_or_else(|| {
                HandlerError::invalid(
                    "Petal outbox has no trusted producing route; restage the transaction",
                )
            })?;
        let package_hash =
            bloom_broker_api::Digest32::new(origin.petal_digest.clone()).map_err(err_be)?;
        self.require_petal_eligibility(wallet, &package_hash).await
    }
    fn lock_wallet_policy_update(&self, wallet: &str) -> Result<std::fs::File, HandlerError> {
        // This public coordinator receives a wallet directly, without VfsPath parsing.
        bloom_broker_api::Token::new(wallet.to_owned()).map_err(err_be)?;
        let mut components = Path::new(wallet).components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(HandlerError::invalid(
                "wallet must name one wallet path component",
            ));
        }
        let directory = self.policy_updates_dir(wallet);
        std::fs::create_dir_all(&directory)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(".coordinator.lock"))?;
        fs2::FileExt::try_lock_exclusive(&file).map_err(|error| {
            HandlerError::backend(format!("{POLICY_COORDINATION_BUSY}; retry: {error}"))
        })?;
        Ok(file)
    }

    async fn resume_wallet_policy_update(
        &self,
        wallet: &str,
        operation_id: &str,
        proposed_bytes: &[u8],
    ) -> Result<(), HandlerError> {
        use sha2::Digest as _;
        let broker = self.broker()?;
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let proposed_policy_digest =
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(proposed_bytes).into());
        let action_dir = self.policy_update_action_dir(wallet, "pending", operation_id);
        let projection_path = action_dir.join(APPROVAL_CHALLENGE_FILE);
        let mut projection: TriadPolicyUpdateProjection = read_json(&projection_path)?;
        if projection.schema != "bloom.machine-policy-update-projection.1"
            || projection.wallet_id != wallet_id
            || projection.operation_id.as_str() != operation_id
            || projection.proposed_policy_digest != proposed_policy_digest
        {
            return Err(HandlerError::invalid(
                "pending policy ceremony is bound to different canonical policy bytes",
            ));
        }
        if projection.retained_policy_bytes()? != proposed_bytes {
            return Err(HandlerError::invalid(
                "pending policy proposal bytes changed",
            ));
        }
        let status = if projection.review_manifest_digest.is_none() {
            // The pre-prepare journal can survive a lost Broker response.
            // Repeat the exact idempotent prepare so Machine recovers the
            // review digest and URL that ceremony.status does not expose.
            let prepared = broker
                .validate_policy_update(projection.request(proposed_bytes))
                .await
                .map_err(|error| self.policy_prepare_refused(wallet, operation_id, error))?;
            projection.adopt_prepare(prepared)?;
            write_atomic_json(&projection_path, &projection)?;
            return Err(HandlerError::PermissionDenied);
        } else {
            broker
                .ceremony_status(projection.operation_id.clone())
                .await
                .map_err(|error| HandlerError::backend(error.to_string()))?
        };
        if status.operation_id != projection.operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::PolicyUpdate
        {
            return Err(HandlerError::backend(
                "Broker policy ceremony status changed operation identity or kind",
            ));
        }
        projection.ceremony_state = status.state;
        if status.state == bloom_broker_api::CeremonyState::AwaitingUser {
            projection.ceremony_url = Some(status.ceremony_url.ok_or_else(|| {
                HandlerError::backend(
                    "awaiting Broker policy ceremony omitted its owner-visible URL",
                )
            })?);
            projection.ceremony_expires_at_ms = Some(status.expires_at_ms);
        } else {
            projection.ceremony_url = None;
            projection.ceremony_expires_at_ms = None;
        }
        write_atomic_json(&projection_path, &projection)?;

        match status.state {
            bloom_broker_api::CeremonyState::Succeeded => {
                let receipt = broker
                    .custody_result(bloom_broker_api::OperationRequest {
                        operation_id: projection.operation_id.clone(),
                    })
                    .await
                    .map_err(|error| HandlerError::backend(error.to_string()))?;
                if receipt.custody_operation_id != projection.operation_id
                    || receipt.ceremony_kind != bloom_broker_api::CeremonyKind::PolicyUpdate
                    || receipt.public_status != bloom_broker_api::CeremonyState::Succeeded
                    || receipt.wallet_id.as_ref() != Some(&wallet_id)
                    || status.receipt_digest.as_ref() != Some(&receipt.receipt_digest)
                {
                    return Err(HandlerError::backend(
                        "policy commit requires the matching completed policy_update receipt",
                    ));
                }
                let commit = broker
                    .commit_policy_update(bloom_broker_api::PolicyCommitUpdateRequest {
                        operation_id: projection.operation_id.clone(),
                        ceremony_receipt: receipt,
                    })
                    .await
                    .map_err(|error| HandlerError::backend(error.to_string()))?;
                if commit.operation_id != projection.operation_id
                    || commit.wallet_id != wallet_id
                    || commit.previous_version != projection.baseline_version
                    || commit.committed.wallet_id != wallet_id
                    || commit.committed.version.get()
                        != projection.baseline_version.get().saturating_add(1)
                    || commit.committed.policy_digest != proposed_policy_digest
                    || commit.committed.canonical_policy.decode() != proposed_bytes
                    || commit.authority_diff_digest != projection.authority_diff_digest
                {
                    return Err(HandlerError::backend(
                        "Broker policy commit receipt conflicts with the VFS projection",
                    ));
                }
                projection.ceremony_url = None;
                projection.ceremony_expires_at_ms = None;
                write_atomic_json(&projection_path, &projection)?;
                self.policy_update_transition(
                    wallet,
                    projection.operation_id.as_str(),
                    "pending",
                    "confirmed",
                )?;
                // Staging reads the cached wallet projection. Observe the new
                // policy now, or a stage in the next second keeps the old
                // verdict and its entry is refused at confirm (bloom#354).
                // If that read fails, drop the cached observation so the next
                // stage observes Broker rather than the superseded policy.
                if let Err(error) = self.wallet_projection_authority(wallet).await {
                    tracing::warn!(wallet, %error, "policy committed; wallet refresh failed");
                    if let Some(projections) = &self.wallet_projections {
                        projections
                            .invalidate_wallet(&wallet_id)
                            .map_err(|error| HandlerError::backend(error.to_string()))?;
                    }
                }
                Ok(())
            }
            bloom_broker_api::CeremonyState::Cancelled
            | bloom_broker_api::CeremonyState::Expired
            | bloom_broker_api::CeremonyState::Failed => {
                projection.ceremony_url = None;
                projection.ceremony_expires_at_ms = None;
                write_atomic_json(&projection_path, &projection)?;
                self.policy_update_transition(
                    wallet,
                    projection.operation_id.as_str(),
                    "pending",
                    "failed",
                )?;
                let status_file = format!(
                    "wallets/{wallet}/policy-updates/failed/{}/status.json",
                    projection.operation_id.as_str()
                );
                // Retired without committing; refuse so the caller does not
                // mistake retirement for an installed policy. Say "declined"
                // only when the owner cancelled.
                let message = match status.state {
                    bloom_broker_api::CeremonyState::Cancelled => format!(
                        "policy not changed: the update is cancelled (declined); see {status_file}. Only write the policy again if the owner asks to retry."
                    ),
                    bloom_broker_api::CeremonyState::Expired => format!(
                        "policy not changed: the approval expired; see {status_file}. Write the policy again to request a new approval."
                    ),
                    bloom_broker_api::CeremonyState::Failed => format!(
                        "policy not changed: the update failed; see {status_file}. Write the policy again to retry."
                    ),
                    _ => unreachable!(),
                };
                Err(HandlerError::Refused(message))
            }
            bloom_broker_api::CeremonyState::Completed => Err(HandlerError::backend(
                "policy_update ceremony reported the wallet-registration-only COMPLETED state",
            )),
            _ => Err(HandlerError::PermissionDenied),
        }
    }

    async fn write_wallet_policy_update(
        &self,
        wallet: &str,
        _path: &str,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        let _lock = self.lock_wallet_policy_update(wallet)?;
        let merged = self.with_added_destinations(wallet, data).await?;
        self.write_wallet_policy_update_locked(wallet, merged.as_deref().unwrap_or(data), None)
            .await
    }

    /// `{"add_destinations":[{"chain":..,"destination":..}]}` proposes the
    /// current policy plus those destinations, so adding a payee needs no
    /// read and edit of the whole policy. Anything else is a full policy and
    /// is left as written. The same write repeated proposes the same bytes
    /// while the policy is unchanged, as the approval wait requires.
    async fn with_added_destinations(
        &self,
        wallet: &str,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>, HandlerError> {
        let Ok(serde_json::Value::Object(body)) = serde_json::from_slice(data) else {
            return Ok(None);
        };
        let Some(added) = body.get("add_destinations").filter(|_| body.len() == 1) else {
            return Ok(None);
        };
        let added = added.as_array().ok_or_else(|| {
            HandlerError::invalid(
                r#"add_destinations takes a list: [{"chain":"ethereum","destination":"0x..."}]"#,
            )
        })?;
        let mut policy: serde_json::Value =
            serde_json::from_slice(&self.read_triad_wallet_policy(wallet).await?)
                .map_err(|error| HandlerError::backend(format!("parse policy: {error}")))?;
        let destinations = policy["allowed_destinations"]
            .as_array_mut()
            .ok_or_else(|| HandlerError::backend("policy has no allowed_destinations"))?;
        // An address is the same destination in any letter case.
        let key = |d: &serde_json::Value| {
            let field = |name: &str| d[name].as_str().map(str::to_ascii_lowercase);
            (field("chain"), field("destination"))
        };
        for destination in added {
            if !destinations
                .iter()
                .any(|held| key(held) == key(destination))
            {
                destinations.push(destination.clone());
            }
        }
        serde_json::to_vec(&policy)
            .map(Some)
            .map_err(|error| HandlerError::backend(error.to_string()))
    }

    async fn write_wallet_policy_update_locked(
        &self,
        wallet: &str,
        data: &[u8],
        expected_baseline: Option<&bloom_broker_api::SignedPolicySnapshot>,
    ) -> Result<(), HandlerError> {
        use sha2::Digest as _;

        const MAX_POLICY_BYTES: usize = 1024 * 1024;
        if data.len() > MAX_POLICY_BYTES {
            return Err(HandlerError::invalid(format!(
                "canonical policy exceeds {MAX_POLICY_BYTES} bytes"
            )));
        }
        let broker = self.broker.as_ref().ok_or_else(|| {
            HandlerError::backend(
                "SERVICE_UNAVAILABLE: policy update requires the authenticated Broker edge",
            )
        })?;
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let proposed: bloom_broker_api::CanonicalWalletPolicy = serde_json::from_slice(data)
            .map_err(|error| {
                HandlerError::invalid(format!(
                    "triad policy writes require canonical policy JSON: {error}"
                ))
            })?;
        if proposed.wallet_id != wallet_id {
            return Err(HandlerError::invalid(
                "proposed policy wallet_id does not match the VFS wallet",
            ));
        }
        let proposed_bytes = serde_jcs::to_vec(&proposed)
            .map_err(|error| HandlerError::invalid(format!("canonicalize policy: {error}")))?;
        let proposed_policy_digest =
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&proposed_bytes).into());
        let pending = self.policy_update_action_ids(wallet, "pending");
        if pending.len() > 1 {
            return Err(HandlerError::invalid(
                "multiple pending wallet policy operations require reconciliation before another write",
            ));
        }
        if let Some(operation_id) = pending.first() {
            return self
                .resume_wallet_policy_update(wallet, operation_id, &proposed_bytes)
                .await;
        }

        let baseline = broker
            .policy(wallet_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if baseline.wallet_id != wallet_id {
            return Err(HandlerError::backend(
                "Broker policy baseline names another wallet",
            ));
        }
        if expected_baseline.is_some_and(|expected| {
            expected.version != baseline.version || expected.policy_digest != baseline.policy_digest
        }) {
            return Err(HandlerError::backend(
                "POLICY_BASELINE_STALE: wallet policy changed before staging the package addition; retry from current policy",
            ));
        }
        let baseline_bytes = baseline.canonical_policy.decode();
        if bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&baseline_bytes).into())
            != baseline.policy_digest
        {
            return Err(HandlerError::backend(
                "Broker policy baseline digest does not match its canonical bytes",
            ));
        }
        let baseline_policy: bloom_broker_api::CanonicalWalletPolicy =
            serde_json::from_slice(&baseline_bytes)
                .map_err(|error| HandlerError::backend(format!("parse Broker policy: {error}")))?;
        if baseline_policy.wallet_id != wallet_id
            || serde_jcs::to_vec(&baseline_policy)
                .map_err(|error| HandlerError::backend(error.to_string()))?
                != baseline_bytes
        {
            return Err(HandlerError::backend(
                "Broker policy baseline is noncanonical or names another wallet",
            ));
        }
        // Rewriting the current policy changes nothing, so there is nothing
        // to approve. Staging it anyway would open a passkey ceremony that
        // holds the wallet's only live ceremony slot until it expires,
        // refusing every other approval for the wallet in the meantime.
        if proposed_policy_digest == baseline.policy_digest {
            return Ok(());
        }
        let authority_diff_digest =
            bloom_machine_client::claimed_policy_authority_diff_digest(&baseline_policy, &proposed)
                .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let mut operation_bytes = [0_u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut operation_bytes);
        let operation_id = bloom_broker_api::OperationId::from_bytes(operation_bytes);
        let mut projection = TriadPolicyUpdateProjection {
            schema: "bloom.machine-policy-update-projection.1".into(),
            wallet_id,
            operation_id: operation_id.clone(),
            baseline_version: baseline.version,
            baseline_digest: baseline.policy_digest,
            proposed_policy_digest,
            proposed_canonical_policy: Some(bloom_broker_api::Base64UrlBytes::from_bytes(
                &proposed_bytes,
            )),
            authority_diff_digest,
            assurance_level: bloom_broker_api::Token::new("user_verified")
                .map_err(|error| HandlerError::invalid(error.to_string()))?,
            review_manifest_digest: None,
            ceremony_state: bloom_broker_api::CeremonyState::Prepared,
            ceremony_url: None,
            ceremony_expires_at_ms: None,
        };
        let action_dir = self.policy_update_action_dir(wallet, "pending", operation_id.as_str());
        std::fs::create_dir_all(&action_dir)?;
        let projection_path = action_dir.join(APPROVAL_CHALLENGE_FILE);
        write_atomic_json(&projection_path, &projection)?;
        let prepared = broker
            .validate_policy_update(projection.request(&proposed_bytes))
            .await
            .map_err(|error| self.policy_prepare_refused(wallet, operation_id.as_str(), error))?;
        projection.adopt_prepare(prepared)?;
        write_atomic_json(&projection_path, &projection)?;
        Err(HandlerError::PermissionDenied)
    }

    async fn cancel_wallet_policy_update(
        &self,
        wallet: &str,
        operation_id: &str,
    ) -> Result<(), HandlerError> {
        validate_policy_action_id(operation_id)?;
        let projection_path = self
            .policy_update_action_dir(wallet, "pending", operation_id)
            .join(APPROVAL_CHALLENGE_FILE);
        let mut projection: TriadPolicyUpdateProjection = read_json(&projection_path)?;
        if projection.schema != "bloom.machine-policy-update-projection.1"
            || projection.wallet_id.as_str() != wallet
            || projection.operation_id.as_str() != operation_id
        {
            return Err(HandlerError::backend(
                "policy projection identity or schema is invalid",
            ));
        }
        let status = self
            .broker
            .as_ref()
            .ok_or_else(|| {
                HandlerError::backend(
                    "SERVICE_UNAVAILABLE: policy cancellation requires the authenticated Broker edge",
                )
            })?
            .cancel_ceremony(projection.operation_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if status.operation_id != projection.operation_id
            || status.ceremony_kind != bloom_broker_api::CeremonyKind::PolicyUpdate
            || status.state != bloom_broker_api::CeremonyState::Cancelled
        {
            return Err(HandlerError::backend(
                "Broker did not confirm policy update cancellation",
            ));
        }
        projection.ceremony_state = status.state;
        projection.ceremony_url = None;
        projection.ceremony_expires_at_ms = None;
        write_atomic_json(&projection_path, &projection)?;
        self.policy_update_transition(wallet, operation_id, "pending", "failed")?;
        Ok(())
    }

    /// The existing policy projection retains the exact canonical proposal for
    /// completion recovery. The root holds one subdirectory per
    /// lifecycle state (`pending`, `confirmed`, `failed`), matching the
    /// `/outbox/{pending,sent,failed}` stage/confirm structure.
    fn policy_updates_dir(&self, wallet: &str) -> std::path::PathBuf {
        self.policy_projection_root
            .join(wallet)
            .join("policy-updates")
    }

    fn policy_update_state_dir(&self, wallet: &str, state: &str) -> std::path::PathBuf {
        self.policy_updates_dir(wallet).join(state)
    }

    fn policy_update_action_dir(
        &self,
        wallet: &str,
        state: &str,
        action_id: &str,
    ) -> std::path::PathBuf {
        self.policy_update_state_dir(wallet, state).join(action_id)
    }

    /// A definitive prepare refusal means the Broker opened no ceremony, so
    /// the pending proposal has nothing to approve or cancel. Left in
    /// `pending/` it would block every later policy write; move it to
    /// `failed/` and return the Broker's reason.
    fn policy_prepare_refused(
        &self,
        wallet: &str,
        operation_id: &str,
        error: bloom_broker_api::ProtocolError,
    ) -> HandlerError {
        if error.code != ProtocolErrorCode::ServiceUnavailable
            && let Err(io) =
                self.policy_update_transition(wallet, operation_id, "pending", "failed")
        {
            return HandlerError::from(io);
        }
        HandlerError::backend(error.to_string())
    }

    /// Atomically move Machine's workflow projection between lifecycle states.
    /// The Broker/Signer receipt remains authoritative.
    fn policy_update_transition(
        &self,
        wallet: &str,
        action_id: &str,
        from: &str,
        to: &str,
    ) -> std::io::Result<()> {
        let from_dir = self.policy_update_action_dir(wallet, from, action_id);
        let to_dir = self.policy_update_action_dir(wallet, to, action_id);
        if !from_dir.exists() {
            return Ok(());
        }
        if let Err(error) = std::fs::create_dir_all(self.policy_update_state_dir(wallet, to)) {
            tracing::warn!(
                wallet = wallet,
                action_id = action_id,
                from = from,
                to = to,
                error = %error,
                "policy_update.transition_directory_failed"
            );
            return Err(error);
        }
        std::fs::rename(&from_dir, &to_dir).map_err(|e| {
            tracing::warn!(
                wallet = wallet,
                action_id = action_id,
                from = from,
                to = to,
                error = %e,
                "policy_update.transition_failed"
            );
            e
        })
    }

    /// Sorted list of action ids currently in a given lifecycle state.
    fn policy_update_action_ids(&self, wallet: &str, state: &str) -> Vec<String> {
        let mut ids = Vec::new();
        let dir = self.policy_update_state_dir(wallet, state);
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if ent.file_type().map(|t| t.is_dir()).unwrap_or(false)
                    && let Some(name) = ent.file_name().to_str()
                {
                    ids.push(name.to_string());
                }
            }
        }
        ids.sort();
        ids
    }

    /// The most recently staged pending action id, keyed off the challenge
    /// file's mtime so later artefact writes (e.g. an approval landing) do not
    /// reshuffle the ordering. Mirrors `OutboxHandler::latest_pending_action_id`.
    fn policy_update_latest_pending_id(&self, wallet: &str) -> Option<String> {
        let pending = self.policy_update_state_dir(wallet, "pending");
        let rd = std::fs::read_dir(&pending).ok()?;
        let mut entries: Vec<_> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let challenge = e.path().join(APPROVAL_CHALLENGE_FILE);
                std::fs::metadata(&challenge)
                    .and_then(|m| m.modified())
                    .ok()
                    .map(|mtime| (mtime, e.file_name()))
            })
            .collect();
        // Newest mtime first; lexicographic action id ascending as a stable
        // tie-breaker (same convention as the outbox latest ordering).
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        entries
            .first()
            .map(|(_, name)| name.to_string_lossy().into_owned())
    }

    fn policy_update_latest_target(&self, wallet: &str) -> Option<String> {
        self.policy_update_latest_pending_id(wallet)
            .map(|id| format!("pending/{id}"))
    }

    /// Raw approval challenge JSON for a staged policy update, surfaced through
    /// the mount so an agent can discover the ceremony (including `ceremony_url`)
    /// without reading `BLOOM_HOME`. Contains the bounded proposal and challenge
    /// metadata, with no signatures, grants, or key material.
    fn read_policy_update_challenge(
        &self,
        wallet: &str,
        state: &str,
        action_id: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        validate_policy_action_id(action_id)?;
        let path = self
            .policy_update_action_dir(wallet, state, action_id)
            .join(APPROVAL_CHALLENGE_FILE);
        if !path.exists() {
            return Err(HandlerError::not_found(format!(
                "policy-updates/{state}/{action_id}/{APPROVAL_CHALLENGE_FILE}"
            )));
        }
        Ok(std::fs::read(&path)?)
    }

    /// Human/agent-facing status view for a policy update. The lifecycle folder
    /// (`pending`/`confirmed`/`failed`) and Broker-authenticated projection are
    /// authoritative. Within `pending`, the Broker ceremony state distinguishes
    /// a completed ceremony ready for commit from one still awaiting custody.
    /// Exposes `ceremony_url` and the exact retry path; never exposes the completed
    /// ceremony receipt or Broker validation receipt.
    fn policy_update_status_json(
        &self,
        wallet: &str,
        state: &str,
        action_id: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        validate_policy_action_id(action_id)?;
        let action_dir = self.policy_update_action_dir(wallet, state, action_id);
        if !action_dir.is_dir() {
            return Err(HandlerError::not_found(format!(
                "policy-updates/{state}/{action_id}"
            )));
        }
        let challenge_path = action_dir.join(APPROVAL_CHALLENGE_FILE);
        let triad_projection: Option<TriadPolicyUpdateProjection> = if challenge_path.exists() {
            let projection: TriadPolicyUpdateProjection =
                read_json(&challenge_path).map_err(|_| {
                    HandlerError::backend(
                        "legacy or malformed Machine policy-update projection is not authoritative",
                    )
                })?;
            if projection.schema != "bloom.machine-policy-update-projection.1" {
                return Err(HandlerError::backend(
                    "legacy or malformed Machine policy-update projection is not authoritative",
                ));
            }
            Some(projection)
        } else {
            None
        };
        let (status, next_step) = match state {
            "confirmed" => (
                "confirmed",
                "policy installed by Signer compare-and-swap; this projection is audit history",
            ),
            "failed" => (
                "failed",
                "Broker ceremony failed or the staged baseline changed; restage the policy update",
            ),
            _ if triad_projection.as_ref().is_some_and(|projection| {
                projection.ceremony_state == bloom_broker_api::CeremonyState::Succeeded
            }) =>
            {
                (
                    "ready_to_commit",
                    "resume the selected-wallet Petal operation to commit, or re-write the exact same canonical policy JSON",
                )
            }
            _ if triad_projection.as_ref().is_some_and(|projection| {
                projection.review_manifest_digest.is_none() && projection.ceremony_url.is_none()
            }) =>
            {
                (
                    "prepare_pending",
                    "resume the selected-wallet Petal operation or re-write the exact same policy JSON to reconcile the same operation ID",
                )
            }
            _ if triad_projection.is_some() => (
                "awaiting_custody",
                "complete the Broker policy_update ceremony, then resume the selected-wallet Petal operation or re-write the exact same policy JSON",
            ),
            _ => {
                return Err(HandlerError::backend(
                    "policy-update projection has no Broker ceremony state",
                ));
            }
        };
        let ceremony_url = triad_projection
            .as_ref()
            .and_then(|projection| projection.ceremony_url.clone());
        let expiry_ms = triad_projection.as_ref().and_then(|projection| {
            projection
                .ceremony_expires_at_ms
                .as_ref()
                .map(bloom_broker_api::DecimalU64::get)
        });
        let body = serde_json::json!({
            "schema": "bloom.wallet_policy_update_view.v1",
            "wallet": wallet,
            "action_id": action_id,
            "surface": WALLET_POLICY_SURFACE,
            "state": state,
            "status": status,
            "write_path": policy_update_vfs_write_path(wallet),
            "installation_target": policy_update_vfs_write_path(wallet),
            "challenge_path": format!("/wallets/{wallet}/policy-updates/{state}/{action_id}/{APPROVAL_CHALLENGE_FILE}"),
            "assurance": null,
            "ceremony_kind": triad_projection.as_ref().map(|_| "policy_update"),
            "ceremony_state": triad_projection.as_ref().map(|p| p.ceremony_state),
            "review_manifest_digest": triad_projection.as_ref().map(|p| p.review_manifest_digest.clone()),
            "ceremony_url": ceremony_url,
            "expiry_ms": expiry_ms,
            "next_step": next_step,
        });
        let mut out = serde_json::to_vec_pretty(&body).map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    /// The wallet-wide entries beside the numbered accounts. Anything that
    /// names one key (address, public key, QR images, chain views) lives
    /// under `<n>/`.
    fn wallet_dir_entries() -> Vec<Entry> {
        vec![
            Entry::file("kind"),
            Entry::file("projection.json"),
            Entry::file("accounts.json"),
            Entry::writable_file("new"),
            Entry::writable_file("policy.json"),
            Entry::dir("sealed-approvals"),
            Entry::dir("policy-updates"),
            Entry::dir("passkeys"),
        ]
    }
}

fn err_be(e: impl std::fmt::Display) -> HandlerError {
    HandlerError::backend(e.to_string())
}

fn solana_sign_approval_error(
    state: bloom_broker_api::ApprovalLifecycleState,
    outbox_path: &str,
    id: &str,
) -> Option<HandlerError> {
    use bloom_broker_api::ApprovalLifecycleState as S;
    match state {
        S::Prepared | S::AwaitingCeremony => Some(approval_pending(outbox_path, id)),
        // Approval is already active: surface the real signer failure instead
        // of hiding it behind "approval pending".
        S::Active => None,
        S::Cancelled => Some(HandlerError::Refused("owner approval was cancelled".into())),
        // Its approval binds the blockhash, so the transfer is staged again
        // rather than asked for again.
        S::Expired => Some(HandlerError::Denied(format!(
            "owner approval expired; nothing was sent — write y to {outbox_path}/pending/{id}/restage to stage it again, then confirm the replacement"
        ))),
        S::Revoked => Some(HandlerError::Refused("owner approval was revoked".into())),
        S::Failed => Some(HandlerError::Refused("owner approval failed".into())),
        S::Orphaned => Some(HandlerError::Refused("owner approval was orphaned".into())),
        // Single-use approval was consumed; a concurrent confirm may be
        // broadcasting or a prior sign may have failed before broadcast.
        // Never report an uncertain outcome as a clean refusal.
        S::Exhausted => Some(HandlerError::backend(format!(
            "owner approval was already used; transfer outcome is unknown — check {outbox_path}/sent/{id} and {outbox_path}/pending/{id} before retrying or restaging"
        ))),
    }
}

/// The refusal for a write waiting on owner approval, naming the entry's
/// public challenge. It never carries the ceremony link: errors are logged.
fn approval_pending(outbox: &str, id: &str) -> HandlerError {
    HandlerError::ApprovalPending(format!("{outbox}/pending/{id}/{APPROVAL_CHALLENGE_FILE}"))
}

/// Render the newest pending entry as a `pending/<id>` symlink target.
///
/// Ties on `created_ms` break toward the greater id: outbox ids come from a
/// monotonically increasing allocation counter, so within one millisecond the
/// greater id is the later staging. Newest first, deterministically.
fn newest_pending_target(mut pending: Vec<(u128, String)>) -> Option<String> {
    pending.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| outbox_id_order(&b.1).cmp(&outbox_id_order(&a.1)))
    });
    pending
        .into_iter()
        .next()
        .map(|(_, id)| format!("pending/{id}"))
}

/// Allocation order of an outbox id. The counter before the `-` is padded to
/// four digits only, so past 9,999 it must be compared as a number.
fn outbox_id_order(id: &str) -> (u64, &str) {
    let counter = id.split('-').next().and_then(|n| n.parse().ok());
    (counter.unwrap_or(0), id)
}

/// Outbox failures, keeping "it is not there" apart from "it broke".
///
/// `err_be` flattened every `OutboxError` into `Backend`, which mounts render
/// as `EIO`. A client reads `EIO` as a server fault worth retrying; `ENOENT` is
/// a fact it can act on. That is the difference between an agent concluding
/// "the transfer is gone, I am done" and an agent retrying against a path that
/// will never exist -- which is what happened in the wallet benchmark, where
/// agents that had correctly discarded the denied transfers could not tell,
/// and went on to discard the rest.
///
/// `StateMismatch` maps to `NotFound` deliberately: the caller named an id in a
/// state it is not in, so the path it asked for does not exist. It lives
/// somewhere else, which is what a lookup should report.
fn outbox_err(e: OutboxError) -> HandlerError {
    match e {
        OutboxError::NotFound(what) => HandlerError::not_found(what),
        OutboxError::StateMismatch { id, .. } => HandlerError::not_found(id),
        OutboxError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            HandlerError::not_found(io.to_string())
        }
        other => err_be(other),
    }
}

/// Reject a policy-update action id that could escape its state directory
/// (path traversal, the `latest` sentinel, or NUL). Real ids are
/// `policy-update-<blake3-hex>`, so this is defense-in-depth.
fn validate_policy_action_id(id: &str) -> Result<(), HandlerError> {
    if !bloom_proto::is_valid_action_id(id) {
        return Err(HandlerError::invalid(format!("invalid action id: {id}")));
    }
    Ok(())
}

/// Start of the error a policy writer gets while another command holds the
/// wallet's policy lock. Waiting commands poll again instead of failing.
pub const POLICY_COORDINATION_BUSY: &str = "wallet policy coordination busy";

/// Prefix of the error a Petal's use gets while the wallet still has the
/// policy creation installed and a Petal chosen during setup is not installed:
/// no policy is proposed until it is, so the owner approves the whole setup
/// at once.
pub const DEFAULT_POLICY_WAITING: &str = "DEFAULT_POLICY_WAITING";

/// The error a Petal's use gets while the wallet still has the policy wallet
/// creation installed and the Petals its setup chose named in
/// `not_installed` are missing. It is read by agents through the Petal, so
/// it avoids the words a Petal reads as a refusal, a missing route or a bad
/// request ("denied", "permission", "invalid", "not found"). It names only
/// setup's own Petals, never the wallet, whose name the owner chose and
/// could contain one of them.
pub fn default_policy_waiting(not_installed: &[String]) -> HandlerError {
    let names = not_installed.join(", ");
    let (verb, them, stays) = if not_installed.len() == 1 {
        ("is", "it", "it stays")
    } else {
        ("are", "them", "one stays")
    };
    HandlerError::backend(format!(
        "{DEFAULT_POLICY_WAITING}: this wallet's setup chose {names}, which {verb} not installed yet. Its first policy change allows every chosen Petal at once, so nothing was proposed. Retry once `docs/petals.md` lists {them}; Bloom installs its catalog Petals as it starts. If {stays} missing, tell the owner to restart Bloom, or to leave {them} out of `[setup.wallets.<wallet>.petals]` in Bloom's config"
    ))
}

/// The message of a [`default_policy_waiting`] error, which a Petal must show
/// as it is rather than as a refusal.
pub fn default_policy_waiting_message(error: &HandlerError) -> Option<&str> {
    match error {
        HandlerError::Backend(message) if message.starts_with(DEFAULT_POLICY_WAITING) => {
            Some(message)
        }
        _ => None,
    }
}

/// Whether `error` says another command holds the wallet's policy lock, so
/// the same operation succeeds once it finishes.
pub fn is_policy_coordination_busy(error: &HandlerError) -> bool {
    matches!(error, HandlerError::Backend(message) if message.starts_with(POLICY_COORDINATION_BUSY))
}

fn tx_open_err(e: TxEngineError) -> HandlerError {
    match e {
        TxEngineError::ApprovalRequired(_) => HandlerError::PermissionDenied,
        TxEngineError::PolicyDenied(_) | TxEngineError::ApprovalDenied(_) => {
            HandlerError::Refused(e.to_string())
        }
        TxEngineError::DependencyNotSatisfied { .. }
        | TxEngineError::SimulationReverted { .. }
        | TxEngineError::SimulationFailed { .. }
        | TxEngineError::NonceGap { .. }
        // What the body said, not a Bloom failure.
        | TxEngineError::Address(_)
        | TxEngineError::Amount(_)
        | TxEngineError::Call(_)
        | TxEngineError::Data(_) => HandlerError::invalid(e.to_string()),
        other => err_be(other),
    }
}

fn render_address_qr_svg(address: &str) -> Result<Vec<u8>, HandlerError> {
    let code = QrCode::new(address.as_bytes())
        .map_err(|e| HandlerError::backend(format!("qr svg encode: {e}")))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(256, 256)
        .quiet_zone(true)
        .build()
        .into_bytes())
}

fn render_address_qr_png(address: &str) -> Result<Vec<u8>, HandlerError> {
    let code = QrCode::new(address.as_bytes())
        .map_err(|e| HandlerError::backend(format!("qr png encode: {e}")))?;
    let module_width = code.width();
    let quiet_modules = 4usize;
    let total_modules = module_width + quiet_modules * 2;
    let scale = 256usize.div_ceil(total_modules).max(1);
    let pixels = total_modules * scale;
    let row_len = 1 + pixels;
    let mut raw = Vec::with_capacity(row_len * pixels);
    for y in 0..pixels {
        raw.push(0); // PNG filter type 0.
        let module_y = y / scale;
        for x in 0..pixels {
            let module_x = x / scale;
            let dark = module_x >= quiet_modules
                && module_x < quiet_modules + module_width
                && module_y >= quiet_modules
                && module_y < quiet_modules + module_width
                && code[(module_x - quiet_modules, module_y - quiet_modules)] == QrColor::Dark;
            raw.push(if dark { 0 } else { 255 });
        }
    }

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(pixels as u32).to_be_bytes());
    ihdr.extend_from_slice(&(pixels as u32).to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(0); // grayscale
    ihdr.push(0); // deflate
    ihdr.push(0); // adaptive filtering
    ihdr.push(0); // no interlace
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    let compressed = zlib_store(&raw);
    push_png_chunk(&mut png, b"IDAT", &compressed);
    push_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(kind.len() + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 65_535 * 5 + 8);
    out.extend_from_slice(&[0x78, 0x01]);
    for (i, chunk) in data.chunks(65_535).enumerate() {
        let final_block = i == data.len().saturating_sub(1) / 65_535;
        out.push(if final_block { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn now_ms_u64() -> u64 {
    now_ms().min(u128::from(u64::MAX)) as u64
}

fn policy_update_vfs_write_path(wallet: &str) -> String {
    format!("/wallets/{wallet}/policy.json")
}

fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<(), HandlerError> {
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| HandlerError::backend("atomic write target has no file name"))?;
    let mut nonce = [0_u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", hex::encode(nonce)));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Why the last `confirm` of an outbox entry was refused. A mount reports a
/// refusal only as an errno, so the reason is kept beside the entry, at
/// `outbox/pending/<id>/last_error.json`.
const CONFIRM_ERROR_FILE: &str = "last_error.json";

fn clear_confirm_error(entry_dir: &Path) {
    let _ = std::fs::remove_file(entry_dir.join(CONFIRM_ERROR_FILE));
}

/// Best effort, and never recreates an entry directory that has moved on:
/// the temporary file is created inside the existing directory only.
/// How to reconcile an entry that `cancel` kept because it may be signed.
fn possibly_signed_next(error: &TxEngineError, account: u32, chain: &str) -> Option<String> {
    let TxEngineError::Outbox(OutboxError::PossiblySigned {
        wallet,
        id,
        tx_hash,
        evidence,
        ..
    }) = error
    else {
        return None;
    };
    Some(match (tx_hash, evidence) {
        (Some(_), _) => "This entry may already be signed or broadcast, so `cancel` kept it. Do not reuse its nonce. Reconcile it by its recorded hash first; if it is still unmined, replace it with `bloom wallet cancel`, which needs its own owner approval.".to_owned(),
        (None, SigningEvidence::Entry) => "A signing request for this entry may have reached the Broker without its reply being recorded, so `cancel` kept the entry; no transaction hash is recorded yet. Do not reuse its nonce. Write the same confirm again: Bloom asks the Broker for the recorded signing operation's result and broadcasts or reconciles it. If it is still unmined afterwards, replace it with `bloom wallet cancel`, which needs its own owner approval.".to_owned(),
        (None, SigningEvidence::Cancel) => format!(
            "A cancellation of this entry may have been signed without its reply being recorded, so `cancel` kept the entry; no transaction hash is recorded yet. Do not reuse its nonce. Writing confirm here cannot reconcile a cancellation. Run `bloom wallet cancel {wallet} {chain} {id} --account {account}` again: Bloom asks the Broker for the recorded cancellation's result and broadcasts or reconciles it."
        ),
        (None, SigningEvidence::Batch { ordered_refs }) => format!(
            "A batch signing request covering this entry may have reached the Broker without its reply being recorded, so `cancel` kept the entry. Do not reuse its nonce. Writing confirm here cannot reconcile a batch. Run `bloom wallet confirm-batch {wallet} --account {account} {}` with the refs in exactly this order: Bloom asks the Broker for that batch's result and broadcasts or reconciles each entry.",
            ordered_refs.join(" ")
        ),
        (None, SigningEvidence::UnreadableBatch) => "Bloom could not read a batch signing record, and that record could cover any entry, so `cancel` kept this one. Confirm still works. An operator must repair the record named by `outbox.batch_state_unreadable` in the Machine log, or remove it only after the Broker shows that batch never signed; then write cancel again.".to_owned(),
    })
}

/// `possibly_signed` is the guidance from [`possibly_signed_next`], if any.
fn record_confirm_error(
    entry_dir: &Path,
    wallet: &str,
    id: &str,
    error: &HandlerError,
    possibly_signed: Option<String>,
) {
    let message = error.to_string();
    let (kind, next) = if let Some(next) = possibly_signed {
        ("possibly_signed", next)
    } else if message.contains("not allowed by the wallet policy")
        || message.contains("allows no Solana")
    {
        (
            "destination_not_allowed",
            format!(
                "The wallet policy does not allow this destination, so the Broker would refuse the approval and the owner was not asked. Have the owner add it to allowed_destinations in wallets/{wallet}/policy.json, then write confirm again."
            ),
        )
    } else if message.contains("POLICY_APPROVAL_REQUIRED") {
        (
            "policy_approval_required",
            format!(
                "The wallet policy does not yet allow the Petal that staged this transaction, or another policy change must finish first. Give the owner the ceremony link in error (pending updates are under wallets/{wallet}/policy-updates/pending/); once they have approved or refused it, write confirm again."
            ),
        )
    } else {
        (
            "refused",
            "Read this entry before retrying: if it is still pending, resolve the cause in error and write confirm again.".to_owned(),
        )
    };
    record_confirm_error_with_kind(entry_dir, id, kind, &message, next);
}

fn record_confirm_error_with_kind(
    entry_dir: &Path,
    id: &str,
    kind: &str,
    message: &str,
    next: String,
) {
    use std::io::Write as _;

    let record = serde_json::json!({
        "schema": "bloom.outbox-confirm-error/1",
        "tx_id": id,
        "at_ms": now_ms_u128() as u64,
        "kind": kind,
        "error": message,
        "next": next,
    });
    let Ok(bytes) = serde_json::to_vec_pretty(&record) else {
        return;
    };
    let mut nonce = [0_u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let tmp = entry_dir.join(format!(".{CONFIRM_ERROR_FILE}.tmp-{}", hex::encode(nonce)));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, entry_dir.join(CONFIRM_ERROR_FILE))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn format_utc_rfc3339_ms(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Withdraw the ceremony Broker prepared for `entry` under `approval_id`,
/// whose challenge could not be written, unless the entry, still pending,
/// already advertises that same approval from an earlier confirm: the owner
/// can still approve it there.
async fn withdraw_unless_advertised(
    engine: &bloom_solana_tx::engine::SolanaTransferEngine,
    entry: &bloom_solana_tx::outbox::SolanaOutboxEntry,
    approval_id: &str,
) {
    if !engine.outbox().advertises_approval(entry, approval_id) {
        engine.withdraw_ceremony(&entry.staged).await;
    }
}

/// A staging or restage error: Bloom's refusal of the request as written is
/// the caller's to fix (invalid input), and so is a chain whose endpoint
/// answers as another cluster, which no retry passes until its
/// configuration changes; a refusal time clears says to wait (would block);
/// any other failure of the cluster, Broker or storage may pass on a retry
/// (backend). One refusal stays invalid though time clears it: a
/// transfer identical to one already dispatched, which waiting out the
/// blockhash would let Bloom pay a second time, so it is never retried as is.
fn solana_stage_err(error: bloom_solana_tx::engine::EngineError) -> HandlerError {
    solana_stage_err_in("", error)
}

/// [`solana_stage_err`], its message after `context`.
fn solana_stage_err_in(context: &str, error: bloom_solana_tx::engine::EngineError) -> HandlerError {
    let why = format!("{context}{error}");
    use bloom_solana_tx::engine::EngineError;
    match error {
        EngineError::Invalid(_) => HandlerError::invalid(why),
        // The cluster no longer matches the one the entry was staged on;
        // the chain's pin may be right, so this is not the operator's to fix.
        EngineError::GenesisChanged { .. } => HandlerError::invalid(why),
        EngineError::Chain(bloom_solana::SolanaRpcError::GenesisMismatch { .. }) => {
            HandlerError::invalid(format!("{why}. {SOLANA_WRONG_CLUSTER}"))
        }
        EngineError::NotYet(_) => solana_not_yet(why),
        _ => HandlerError::backend(why),
    }
}

/// What a refusal of a chain answering as another cluster tells the caller:
/// the request is not at fault, and only the operator can clear it.
const SOLANA_WRONG_CLUSTER: &str = "Nothing new was staged. An RPC endpoint of this chain answers as \
     another cluster than the genesis the chain is pinned to, so no change to the transfer and \
     no retry passes. Ask the operator to correct the chain's `endpoints` or its \
     `expected_genesis_base58` in Bloom's config";

/// A Solana refusal that only time clears: the same request later may pass.
/// The CLI reports it as a conflict, not an internal failure.
fn solana_not_yet(why: String) -> HandlerError {
    HandlerError::Io(std::io::Error::new(std::io::ErrorKind::WouldBlock, why))
}

/// An engine error from signing or broadcasting a Solana entry, as a
/// confirm reports it. One that no retry can fix (the staged blockhash
/// expired, or the cluster is not the one the entry was staged on) is a
/// refusal by rule, so whoever retries, Bloom's own approval watch among
/// them, tells it from a transient failure by its type and not its wording.
fn solana_confirm_err(error: &bloom_solana_tx::engine::EngineError) -> HandlerError {
    if error.is_permanent() {
        HandlerError::Refused(error.to_string())
    } else {
        HandlerError::backend(error.to_string())
    }
}

/// Whether Broker's refusal to sign may be about the approval's own state
/// (unknown, expired, revoked, or not active yet), which only that state
/// can explain. Broker refuses a sign under an approval still awaiting the
/// owner as `APPROVAL_INACTIVE`, which it reports as `CLAIM_INVALID`; that
/// code also carries other authorization denials, which this cannot tell
/// apart, so they are treated alike and only ever softened toward
/// "do not stage it again". Bloom's own checks of Broker's answer are not
/// Broker's refusal.
fn refused_for_approval_state(error: &bloom_solana_tx::engine::EngineError) -> bool {
    use bloom_broker_api::ProtocolErrorCode as Code;
    matches!(
        error,
        bloom_solana_tx::engine::EngineError::Signer(
            bloom_solana_tx::signing::SolanaSignError::Broker(refusal)
        ) if matches!(
            refusal.code,
            Code::ApprovalNotFound
                | Code::ApprovalExpired
                | Code::ApprovalRevoked
                | Code::ClaimInvalid
        )
    )
}

/// A failure confirming the entry an inline restage staged in place of
/// `retired`, saying which entry the caller must confirm from now on. An
/// approval still pending already names the replacement's challenge.
fn naming_the_replacement(error: HandlerError, retired: &str, replacement: &str) -> HandlerError {
    let context = |message: String| {
        format!(
            "{retired} expired before the owner was asked and was staged again as {replacement}; \
             confirming {replacement} failed: {message}; write confirm to pending/{replacement}/, \
             not to {retired}"
        )
    };
    match error {
        HandlerError::Backend(message) => HandlerError::Backend(context(message)),
        HandlerError::Invalid(message) => HandlerError::Invalid(context(message)),
        HandlerError::Refused(message) => HandlerError::Refused(context(message)),
        HandlerError::Denied(message) => HandlerError::Denied(context(message)),
        HandlerError::NotFound(message) => HandlerError::NotFound(context(message)),
        other => other,
    }
}

/// Whether a confirm failed for a reason no retry can fix; see
/// [`solana_confirm_err`]. Only a backend or I/O failure (Broker or the RPC
/// briefly unavailable) may pass, and an approval still pending is a wait.
/// Anything else, such as an account that no longer resolves or input Bloom
/// rejects, fails the same way on every try, so Bloom's watch stops on it
/// instead of retrying until its deadline.
fn is_permanent_solana_confirm_error(error: &HandlerError) -> bool {
    !matches!(
        error,
        HandlerError::Backend(_) | HandlerError::Io(_) | HandlerError::ApprovalPending(_)
    )
}

fn write_atomic_json(path: &Path, value: &impl serde::Serialize) -> Result<(), HandlerError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| HandlerError::backend(error.to_string()))?;
    write_atomic_file(path, &bytes)
}

fn read_json<T: for<'de> serde::Deserialize<'de>>(
    path: impl AsRef<Path>,
) -> Result<T, HandlerError> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| HandlerError::backend(e.to_string()))
}

/// Parse a state segment (`pending` / `sent` / `failed`) into an
/// [`OutboxState`], rejecting anything else as NotFound.
fn parse_state_seg(s: &str) -> Result<OutboxState, HandlerError> {
    OutboxState::parse(s).ok_or_else(|| {
        HandlerError::not_found(if s == "latest" {
            "outbox/latest: nothing is staged here yet".to_owned()
        } else {
            format!("outbox state '{s}'")
        })
    })
}

fn solana_state(s: &str) -> Option<bloom_solana_tx::outbox::SolanaOutboxState> {
    bloom_solana_tx::outbox::SolanaOutboxState::parse(s)
}

/// The public read-only artifacts a Solana outbox entry may expose.
///
/// Single source of truth for both the visibility check and the directory
/// listing: a name present in one but not the other is exactly the
/// listing/lookup drift this consolidates away. State-dependent controls
/// (`confirm`, `cancel`, `restage`) are deliberately not here.
const PUBLIC_SOLANA_OUTBOX_ARTIFACTS: &[&str] = &[
    "intent.json",
    "plan.md",
    "simulation.json",
    "receipt.json",
    "broadcast_attempted.json",
    bloom_solana_tx::outbox::SUBMISSION_FILE,
    bloom_solana_tx::outbox::BROADCAST_ERROR_FILE,
    "approval_challenge.json",
    "restage_advice.json",
    "restage.md",
    bloom_solana_tx::types::UNRESOLVED_FILE,
    bloom_solana_tx::types::CONFIRMATION_FILE,
    CONFIRM_ERROR_FILE,
];

/// A Solana child account as projected by the Broker.
///
/// Constructed from `DerivedAccountPublic` alone — no chain access — so
/// listing and `stat` never fan out RPC calls.
#[derive(Clone, Debug)]
struct SolanaAccount {
    /// Raw Ed25519 public key: the fee payer / transfer source.
    pubkey: [u8; 32],
    /// Base58 account address.
    address: String,
    /// Full canonical lowercase hex fingerprint — the `accounts/` path name.
    fingerprint: String,
    /// BIP-44/SLIP-10 derivation path this child was allocated at.
    derivation_path: String,
    key_ref: bloom_broker_api::KeyRef,
}

/// A Broker projection that contradicts itself. Distinct from a transport
/// failure: the edge answered, but the answer is not internally consistent,
/// so nothing downstream may rely on the identity it describes.
fn integrity(detail: &str) -> HandlerError {
    HandlerError::backend(format!(
        "Broker wallet.accounts projection is inconsistent: {detail}"
    ))
}

/// The Broker-projected address for this account's derivation family.
///
/// Addresses are authority data: the Machine may validate and consume them,
/// but it must not manufacture one from `canonical_public_key` when the
/// Broker did not project one. Multiple network projections are acceptable
/// only when they agree on the family's network-independent address.
fn projected_family_address(
    account: &bloom_broker_api::DerivedAccountPublic,
) -> Result<Option<&str>, HandlerError> {
    let (family, expected_encoding) = match account.derivation_profile {
        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
            ("evm", bloom_broker_api::AddressEncoding::Hex0x)
        }
        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
            ("solana", bloom_broker_api::AddressEncoding::Base58)
        }
    };
    // The derivation profile defines the account family. `chain_family` is
    // Broker-owned routing metadata and may name a custom compatible family,
    // so it must not decide whether this account has an address.
    let mut projections = account.chain_projections.iter();
    let Some(first) = projections.next() else {
        return Ok(None);
    };
    if first.address_encoding != expected_encoding {
        return Err(integrity(&format!(
            "{family} chain projection uses the wrong address encoding"
        )));
    }
    for projection in projections {
        if projection.address_encoding != expected_encoding {
            return Err(integrity(&format!(
                "{family} chain projection uses the wrong address encoding"
            )));
        }
        let agrees = match account.derivation_profile {
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
                projection.address.eq_ignore_ascii_case(&first.address)
            }
            bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
                projection.address == first.address
            }
        };
        if !agrees {
            return Err(integrity(&format!(
                "{family} chain projections disagree on the account address"
            )));
        }
    }
    match account.derivation_profile {
        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
            first
                .address
                .parse::<alloy::primitives::Address>()
                .map_err(|error| integrity(&format!("invalid projected EVM address: {error}")))?;
        }
        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
            let bytes = bs58::decode(&first.address).into_vec().map_err(|error| {
                integrity(&format!("invalid projected Solana address: {error}"))
            })?;
            if bytes.len() != 32 {
                return Err(integrity("projected Solana address is not 32 bytes"));
            }
        }
    }
    Ok(Some(first.address.as_str()))
}

/// The child's canonical BIP-39 Solana derivation path, from its `KeyRef`.
///
/// Deliberately read from the `KeyRef` rather than the projection's `path`
/// string: the `KeyRef` is what staging pins, so sourcing both from one place
/// keeps a balance read and a transfer bound to the same account identity.
fn derivation_path(key_ref: &bloom_broker_api::KeyRef) -> Result<String, HandlerError> {
    match key_ref.derivation.as_ref() {
        Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
            profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            path,
            ..
        }) => Ok(path.clone()),
        _ => Err(HandlerError::backend(
            "Solana child must carry its canonical BIP-39 derivation path",
        )),
    }
}

impl SolanaAccount {
    /// Canonical Ed25519 SPKI DER prefix. A Solana child's
    /// `canonical_public_key` is this followed by the raw 32-byte key.
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    fn from_projection(
        account: &bloom_broker_api::DerivedAccountPublic,
    ) -> Result<Self, HandlerError> {
        if account.derivation_profile
            != bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1
        {
            return Err(integrity(
                "account is not a bip44-solana-slip10-ed25519-v1 child",
            ));
        }
        if account.key_ref.key_spec != bloom_broker_api::KeySpec::Ed25519
            || account.public_key_encoding != bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer
        {
            return Err(HandlerError::backend(
                "Solana child must use canonical Ed25519 SPKI DER",
            ));
        }
        let spki = account.canonical_public_key.decode();
        if spki.len() != 44 || spki[..Self::ED25519_SPKI_PREFIX.len()] != Self::ED25519_SPKI_PREFIX
        {
            return Err(HandlerError::backend(
                "Solana child public key is not canonical Ed25519 SPKI DER",
            ));
        }

        // Defence in depth: the Broker checks this too, but the Machine must
        // not take a projected identity on trust. `fingerprint = SHA-256(spki)`.
        let computed: [u8; 32] = sha2::Sha256::digest(&spki).into();
        if bloom_broker_api::Digest32::from_bytes(computed) != account.public_key_fingerprint {
            return Err(integrity(
                "account fingerprint does not match its canonical public key",
            ));
        }

        // The KeyRef derivation is authoritative because it is what signing
        // pins. The projection's `path` is redundant, so a disagreement is a
        // projection-integrity fault — never a reason to prefer one silently.
        let derivation_path = derivation_path(&account.key_ref)?;
        if account.path != derivation_path {
            return Err(integrity(&format!(
                "account path '{}' disagrees with its KeyRef derivation path '{}'",
                account.path, derivation_path
            )));
        }

        let mut pubkey = [0_u8; 32];
        pubkey.copy_from_slice(&spki[Self::ED25519_SPKI_PREFIX.len()..]);
        let address = projected_family_address(account)?
            .ok_or_else(|| HandlerError::not_found("Solana child has no Broker-projected address"))?
            .to_owned();
        let projected_pubkey: [u8; 32] = bs58::decode(&address)
            .into_vec()
            .map_err(|error| integrity(&format!("invalid projected Solana address: {error}")))?
            .try_into()
            .map_err(|_| integrity("projected Solana address is not 32 bytes"))?;
        if projected_pubkey != pubkey {
            return Err(integrity(
                "projected Solana address does not identify its canonical public key",
            ));
        }

        Ok(Self {
            address,
            pubkey,
            fingerprint: account
                .key_ref
                .public_key_fingerprint
                .as_str()
                .to_ascii_lowercase(),
            derivation_path,
            key_ref: account.key_ref.clone(),
        })
    }
}

fn is_public_solana_outbox_artifact(name: &str) -> bool {
    PUBLIC_SOLANA_OUTBOX_ARTIFACTS.contains(&name)
}

/// How often Bloom asks the Broker whether a watched Solana approval is
/// active. Half a second keeps the time from approval to broadcast well under
/// the blockhash window while each poll stays an ordinary audited request.
const SOLANA_APPROVAL_POLL: std::time::Duration = std::time::Duration::from_millis(500);
/// Slack past the ceremony's expiry before a completer gives up. The
/// ceremony ends at Bloom's estimate of the blockhash expiry, which errs
/// short, and Broker refuses a sign after it. So the slack helps only a
/// transfer already signed whose send failed for a reason that may pass:
/// its blockhash can outlast the estimate by several seconds, and the watch
/// keeps trying through them; broadcast re-checks the live height, so a
/// dead blockhash ends it. An approval that expired unapproved ends the
/// watch at its next poll, whatever this says.
const SOLANA_COMPLETER_GRACE_MS: u128 = 15_000;

/// The key of a running approval watch in `WalletsHandler::solana_completers`.
fn solana_completer_key(wallet: &str, chain: &str, id: &str, approval_id: &str) -> String {
    format!("{wallet}\0{chain}\0{id}\0{approval_id}")
}

/// A running approval watch's entry in `WalletsHandler::solana_completers`,
/// removed when the watch's task ends, returns, panics or is dropped.
struct SolanaWatchRegistration {
    completers: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    key: String,
}

impl Drop for SolanaWatchRegistration {
    fn drop(&mut self) {
        self.completers.lock().remove(&self.key);
    }
}

/// What one Solana `confirm` achieved.
enum SolanaConfirm {
    /// The owner's ceremony was prepared and the challenge written beside
    /// entry `id`; Bloom finishes the confirm itself once the approval is
    /// active. `id` is the replacement's when the confirmed entry had expired
    /// unsigned and was staged again.
    ApprovalRequired { id: String },
    /// The ceremony prepared earlier is still waiting for the owner.
    AwaitingApproval,
    /// Signed and submitted; the entry is in `sent/`.
    Sent,
}

/// The Solana account a `wallets/<w>/<n>/` path fixes: the child's full
/// lowercase hex fingerprint and its base58 address.
#[derive(Clone, Copy)]
struct SolanaSender<'a> {
    fingerprint: &'a str,
    address: Option<&'a str>,
}

/// A staged Solana transfer belongs to the account whose key it pinned.
/// Entries staged before fingerprints were pinned belong to the key whose
/// address paid the fee.
fn solana_entry_belongs(
    staged: &bloom_solana_tx::types::StagedSolanaTransfer,
    sender: &SolanaSender<'_>,
) -> bool {
    match staged.account_fingerprint.as_deref() {
        Some(fingerprint) => fingerprint == sender.fingerprint,
        None => sender
            .address
            .is_some_and(|address| staged.fee_payer == address),
    }
}

fn solana_outbox_err(e: bloom_solana_tx::outbox::OutboxError) -> HandlerError {
    match e {
        bloom_solana_tx::outbox::OutboxError::NotFound(id) => HandlerError::not_found(id),
        other => HandlerError::backend(other.to_string()),
    }
}

fn now_ms_u128() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn open_regular_outbox_artifact(dir: &Path, fname: &str) -> Result<std::fs::File, HandlerError> {
    let path = dir.join(fname);
    let descriptor = rustix::fs::open(
        &path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| {
        if matches!(error, rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) {
            HandlerError::not_found(fname)
        } else {
            HandlerError::Io(std::io::Error::from_raw_os_error(error.raw_os_error()))
        }
    })?;
    let file = std::fs::File::from(descriptor);
    if !file.metadata()?.file_type().is_file() {
        return Err(HandlerError::not_found(fname));
    }
    Ok(file)
}

fn first_confirm_line(confirm_text: &str) -> &str {
    confirm_text.lines().next().unwrap_or(confirm_text).trim()
}

#[async_trait]
impl Handler for WalletsHandler {
    fn attach_router(&self, prefix: &str, router: crate::router::WeakVfs) {
        *self.router.write() = Some((prefix.to_owned(), router));
    }

    async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
        let r = self.lookup_inner(path).await;
        if let Err(e) = &r {
            tracing::debug!(
                path = %path.to_string_path(),
                error = %e,
                "wallets.lookup_err"
            );
        }
        r
    }

    async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        let r = self.read_inner(path).await;
        if let Err(e) = &r {
            tracing::debug!(
                path = %path.to_string_path(),
                error = %e,
                "wallets.read_err"
            );
        }
        r
    }

    async fn write(&self, path: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
        let r = self.write_inner(path, data).await;
        if let Err(e) = &r {
            tracing::debug!(
                path = %path.to_string_path(),
                bytes = data.len(),
                error = %e,
                "wallets.write_err"
            );
        }
        r
    }

    fn is_async_write_command(&self, path: &VfsPath) -> bool {
        let segs = path.segments();
        matches!(segs, [_, leaf] if leaf == "policy.json")
    }

    /// A Solana cancel moves the pending entry and signs nothing; an EVM
    /// cancel signs a same-nonce replacement. The family comes from the
    /// configured chain registries, as dispatch does, so an EVM chain an
    /// operator named `solana-*` is not mistaken for Solana.
    fn is_local_outbox_cancel(&self, path: &VfsPath) -> bool {
        matches!(
            path.segments(),
            [_wallet, _account, chains, chain, outbox, pending, _id, cancel]
                if chains == "chains"
                    && outbox == "outbox"
                    && pending == "pending"
                    && cancel == "cancel"
                    && self.is_solana_chain(chain)
        )
    }

    /// Command sinks whose read only explains what to write:
    /// `<w>/<n>/chains/<c>/outbox/{send.tx,new.tx}`.
    fn is_write_sink(&self, path: &VfsPath) -> bool {
        matches!(path.segments(), [_, _, chains, _, outbox, leaf]
            if chains == "chains" && outbox == "outbox" && (leaf == "new.tx" || leaf == "send.tx"))
    }

    async fn prepare_write_open(&self, path: &VfsPath) -> Result<(), HandlerError> {
        let r = match pending_outbox_control(path.segments()) {
            Some(PendingOutboxControl {
                wallet,
                account,
                chain,
                id,
                control: "confirm.override",
            }) => {
                // The override write-open must not prepare anything for
                // another account's entry: a numbered outbox is its own
                // account's.
                let family = self.account_evm_family(wallet, account, chain).await?;
                let address = family.address().ok_or_else(|| {
                    HandlerError::not_found(format!(
                        "account has no Broker-projected address for chain '{chain}'"
                    ))
                })?;
                self.require_staged_by(wallet, chain, id, address, false)?;
                let (_, policy) = self.planning_wallet_inputs(wallet, chain).await?;
                let client = self
                    .chains
                    .get(chain)
                    .ok_or_else(|| HandlerError::not_found(format!("chain '{}'", chain)))?;
                self.tx_engine
                    .prepare_confirm_write_open(
                        self.write_permit()?,
                        wallet,
                        chain,
                        id,
                        &client,
                        &policy,
                        true,
                    )
                    .await
                    .map_err(tx_open_err)
            }
            _ => Ok(()),
        };
        if let Err(e) = &r {
            tracing::debug!(
                path = %path.to_string_path(),
                error = %e,
                "wallets.prepare_write_open_err"
            );
        }
        r
    }

    async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        let r = self.list_inner(path).await;
        if let Err(e) = &r {
            tracing::debug!(
                path = %path.to_string_path(),
                error = %e,
                "wallets.list_err"
            );
        }
        r
    }

    fn cache_ttl(&self, path: &VfsPath) -> Option<std::time::Duration> {
        // Chain leaves exist only under a numbered account.
        match path.segments() {
            [_, number, leaf]
                if parse_account_segment(number).is_some() && leaf == "holdings.json" =>
            {
                Some(super::balances::LIVE_BALANCE_TTL)
            }
            [_, number, s, _, leaf]
                if parse_account_segment(number).is_some()
                    && s == "chains"
                    && matches!(
                        leaf.as_str(),
                        "balance" | "balance.raw" | "balance.json" | "holdings.json" | "nonce"
                    ) =>
            {
                Some(super::balances::LIVE_BALANCE_TTL)
            }
            _ => None,
        }
    }

    /// Defense-in-depth gate against the mount layer rendering at
    /// GETATTR. Sign / outbox-control paths are write-only sinks (mode
    /// 0o644) so the mount-side mode-bit check already skips them, but
    /// we declare them side-effecting here too so any future caller
    /// that bypasses the mode check still cannot trigger a sign or
    /// broadcast just by stat'ing.
    fn is_read_side_effecting(&self, path: &VfsPath) -> bool {
        // An expired entry's `failed/<id>/restage` is a write-only sink too;
        // rendering it fails NotFound and GETATTR reports the route missing.
        is_failed_outbox_restage(path.segments())
            || pending_outbox_control(path.segments()).is_some_and(|target| {
                matches!(
                    target.control,
                    "confirm" | "confirm.override" | "replace" | "cancel" | "restage"
                )
            })
    }
}

/// A write sink under a pending outbox entry of a numbered account.
struct PendingOutboxControl<'a> {
    wallet: &'a str,
    account: u32,
    chain: &'a str,
    id: &'a str,
    control: &'a str,
}

/// Match `<w>/<n>/chains/<c>/outbox/failed/<id>/restage`.
fn is_failed_outbox_restage(segs: &[String]) -> bool {
    matches!(
        segs,
        [_wallet, _number, chains, _chain, outbox, failed, _id, restage]
            if chains == "chains"
                && outbox == "outbox"
                && failed == "failed"
                && restage == "restage"
    )
}

/// Match `<w>/<n>/chains/<c>/outbox/pending/<id>/<control>`.
fn pending_outbox_control(segs: &[String]) -> Option<PendingOutboxControl<'_>> {
    match segs {
        [wallet, number, chains, chain, outbox, pending, id, control]
            if chains == "chains" && outbox == "outbox" && pending == "pending" =>
        {
            Some(PendingOutboxControl {
                wallet,
                account: parse_account_segment(number)?,
                chain,
                id,
                control,
            })
        }
        _ => None,
    }
}

impl WalletsHandler {
    async fn lookup_inner(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
        let segs = path.segments();
        if segs.is_empty() {
            return Ok(Entry::dir(""));
        }
        if segs.len() == 1 && segs[0] == "new" {
            return Ok(Entry::writable_file("new"));
        }
        if segs.len() == 1 && segs[0] == "recover" {
            return Ok(Entry::writable_file("recover"));
        }
        if segs[0] == "recoveries" {
            return match segs {
                [_] => Ok(Entry::dir("recoveries")),
                [_, requested_name] => {
                    let _ = self.recovery_record(requested_name)?;
                    Ok(Entry::dir(requested_name))
                }
                [_, requested_name, leaf] if leaf == "status.json" => {
                    let (_, projection) = self.recovery_record(requested_name)?;
                    Self::recovery_status_entry(&projection)
                }
                [_, requested_name, leaf] if leaf == "result.json" => {
                    let projection = self.recovery_projection(requested_name).await?;
                    if Self::recovery_result_ready(&projection) {
                        Ok(Entry::file(leaf))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                [_, requested_name, leaf] if leaf == "cancel" => {
                    let _ = self.recovery_record(requested_name)?;
                    Ok(Entry::writable_file("cancel"))
                }
                _ => Err(HandlerError::not_found(path.to_string_path())),
            };
        }
        if segs[0] == "registrations" {
            return match segs {
                [_] => Ok(Entry::dir("registrations")),
                [_, requested_name] => {
                    let _ = self.registration_record(requested_name)?;
                    Ok(Entry::dir(requested_name))
                }
                [_, requested_name, leaf] if leaf == "status.json" => {
                    let (_, projection) = self.registration_record(requested_name)?;
                    Self::registration_status_entry(&projection)
                }
                [_, requested_name, leaf] if leaf == "result.json" => {
                    let projection = self.registration_projection(requested_name).await?;
                    if Self::registration_result_ready(&projection) {
                        Ok(Entry::file(leaf))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                [_, requested_name, leaf] if leaf == "cancel" => {
                    let _ = self.registration_record(requested_name)?;
                    Ok(Entry::writable_file("cancel"))
                }
                _ => Err(HandlerError::not_found(path.to_string_path())),
            };
        }
        let wallet = &segs[0];
        // Lookup and listing are navigation: reuse a recent observation.
        let projection = self.wallet_projection_navigation(wallet).await?;
        if segs.len() == 1 {
            return Ok(Entry::dir(wallet));
        }
        if segs[1] == "passkeys" {
            return self.lookup_passkeys(wallet, &projection, &segs[2..]).await;
        }
        if let Some(number) = parse_account_segment(&segs[1]) {
            return self.lookup_account(wallet, number, &segs[2..]).await;
        }
        match segs[1].as_str() {
            "kind" | "projection.json" | "accounts.json" => Ok(Entry::file(&segs[1])),
            "new" => Ok(Entry::writable_file("new")),
            "policy.json" => Ok(Entry::writable_file("policy.json")),
            "sealed-approvals" => match segs.len() {
                2 => Ok(Entry::dir("sealed-approvals")),
                3 if segs[2] == "new.json" => Ok(Entry::writable_file("new.json")),
                3 if segs[2] == "active.json" => Ok(Entry::file("active.json")),
                3 if segs[2] == "revoke_all" => Ok(Entry::writable_file("revoke_all")),
                3 => {
                    self.approval_status_for_wallet(wallet, &segs[2]).await?;
                    Ok(Entry::dir(&segs[2]))
                }
                4 if segs[3] == "status.json" => {
                    self.approval_status_for_wallet(wallet, &segs[2]).await?;
                    Ok(Entry::file("status.json"))
                }
                4 if segs[3] == "limits.json" => {
                    self.approval_status_for_wallet(wallet, &segs[2]).await?;
                    Ok(Entry::file("limits.json"))
                }
                4 if matches!(segs[3].as_str(), "renew" | "revoke") => {
                    self.approval_status_for_wallet(wallet, &segs[2]).await?;
                    Ok(Entry::writable_file(&segs[3]))
                }
                _ => Err(HandlerError::not_found(path.to_string_path())),
            },
            "policy-updates" => match segs.len() {
                2 => Ok(Entry::dir("policy-updates")),
                3 if POLICY_UPDATE_STATES.contains(&segs[2].as_str()) => Ok(Entry::dir(&segs[2])),
                3 if segs[2] == "latest" => {
                    let target = self
                        .policy_update_latest_target(wallet)
                        .ok_or_else(|| HandlerError::not_found("policy-updates/latest"))?;
                    Ok(Entry::symlink("latest", &target))
                }
                4 if segs[2] == "latest"
                    && matches!(segs[3].as_str(), "status.json" | APPROVAL_CHALLENGE_FILE) =>
                {
                    let action_id = self
                        .policy_update_latest_pending_id(wallet)
                        .ok_or_else(|| HandlerError::not_found("policy-updates/latest"))?;
                    let dir = self.policy_update_action_dir(wallet, "pending", &action_id);
                    // status.json is derived from the action dir, not persisted;
                    // the challenge is a real file.
                    let present = if segs[3] == "status.json" {
                        dir.is_dir()
                    } else {
                        dir.join(&segs[3]).is_file()
                    };
                    if present {
                        Ok(Entry::file(&segs[3]))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                4 if POLICY_UPDATE_STATES.contains(&segs[2].as_str()) => {
                    validate_policy_action_id(&segs[3])?;
                    let dir = self.policy_update_action_dir(wallet, &segs[2], &segs[3]);
                    if dir.is_dir() {
                        Ok(Entry::dir(&segs[3]))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                5 if POLICY_UPDATE_STATES.contains(&segs[2].as_str())
                    && segs[4] == "status.json" =>
                {
                    validate_policy_action_id(&segs[3])?;
                    let dir = self.policy_update_action_dir(wallet, &segs[2], &segs[3]);
                    if dir.is_dir() {
                        Ok(Entry::file("status.json"))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                5 if POLICY_UPDATE_STATES.contains(&segs[2].as_str())
                    && segs[4] == APPROVAL_CHALLENGE_FILE =>
                {
                    validate_policy_action_id(&segs[3])?;
                    let fpath = self
                        .policy_update_action_dir(wallet, &segs[2], &segs[3])
                        .join(APPROVAL_CHALLENGE_FILE);
                    if fpath.is_file() {
                        Ok(Entry::file(APPROVAL_CHALLENGE_FILE))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                5 if segs[2] == "pending" && segs[4] == "cancel" => {
                    validate_policy_action_id(&segs[3])?;
                    let dir = self.policy_update_action_dir(wallet, "pending", &segs[3]);
                    if dir.is_dir() {
                        Ok(Entry::writable_file("cancel"))
                    } else {
                        Err(HandlerError::not_found(path.to_string_path()))
                    }
                }
                _ => Err(HandlerError::not_found(path.to_string_path())),
            },
            _ => Err(HandlerError::not_found(path.to_string_path())),
        }
    }

    async fn read_inner(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        let segs = path.segments();
        if segs.is_empty() {
            return Err(HandlerError::NotAFile(path.to_string_path()));
        }
        if segs.len() == 1 && segs[0] == "new" {
            return Ok(b"Write a wallet name matching [A-Za-z0-9_-]{1,64}.\n".to_vec());
        }
        if segs.len() == 1 && segs[0] == "recover" {
            return Ok(b"Write the wallet name to start browser-only recovery.\n".to_vec());
        }
        if segs.len() == 1 && segs[0] != "registrations" && segs[0] != "recoveries" {
            // Reading a wallet directory is EISDIR, but only if the wallet is
            // there. Answering "is a directory" for a name that does not exist
            // tells the caller the opposite of the truth.
            self.wallet_projection(&segs[0]).await?;
            return Err(HandlerError::NotAFile(path.to_string_path()));
        }
        if segs[0] == "registrations" {
            return match segs {
                [_, requested_name, leaf] if leaf == "status.json" => {
                    let projection = self.registration_projection(requested_name).await?;
                    let mut bytes = serde_json::to_vec_pretty(&projection)
                        .map_err(|error| HandlerError::backend(error.to_string()))?;
                    bytes.push(b'\n');
                    Ok(bytes)
                }
                [_, requested_name, leaf] if leaf == "result.json" => {
                    let projection = self.registration_projection(requested_name).await?;
                    if !Self::registration_result_ready(&projection) {
                        return Err(HandlerError::not_found(path.to_string_path()));
                    }
                    self.wallet_registration_result_json(requested_name).await
                }
                _ => Err(HandlerError::NotAFile(path.to_string_path())),
            };
        }
        if segs[0] == "recoveries" {
            return match segs {
                [_, requested_name, leaf] if leaf == "status.json" => {
                    let projection = self.recovery_projection(requested_name).await?;
                    let mut bytes = serde_json::to_vec_pretty(&projection)
                        .map_err(|error| HandlerError::backend(error.to_string()))?;
                    bytes.push(b'\n');
                    Ok(bytes)
                }
                [_, requested_name, leaf] if leaf == "result.json" => {
                    let projection = self.recovery_projection(requested_name).await?;
                    if !Self::recovery_result_ready(&projection) {
                        return Err(HandlerError::not_found(path.to_string_path()));
                    }
                    self.wallet_recovery_result_json(requested_name).await
                }
                _ => Err(HandlerError::NotAFile(path.to_string_path())),
            };
        }
        let wallet = &segs[0];
        if let Some(number) = segs
            .get(1)
            .and_then(|segment| parse_account_segment(segment))
        {
            return self.read_account(wallet, number, &segs[2..]).await;
        }
        if segs.get(1).map(String::as_str) == Some("passkeys") {
            return self.read_passkeys(wallet, &segs[2..]).await;
        }
        match segs.get(1).map(|s| s.as_str()).unwrap_or("") {
            "accounts.json" => {
                // The cached, authenticated inventory; freshness rides on the
                // projection, and this read carries no authority side effect.
                let projection = self.wallet_projection(wallet).await?;
                render_accounts_json(
                    &projection.accounts,
                    projection.accounts_unavailable.as_deref(),
                )
            }
            "new" => self.account_creation_status(wallet).await,
            "kind" => {
                let projection = self.wallet_projection(wallet).await?;
                Ok(format!("{}\n", projection.wallet.wallet_kind.as_str()).into_bytes())
            }
            "projection.json" => {
                let projection = self.wallet_projection(wallet).await?;
                let mut out = serde_json::to_vec_pretty(&projection).map_err(err_be)?;
                out.push(b'\n');
                Ok(out)
            }
            "policy.json" => self.read_triad_wallet_policy(wallet).await,
            "sealed-approvals" if segs.len() == 3 && segs[2] == "new.json" => {
                match self
                    .approval_ceremony_projection_json(wallet, None)
                    .await?
                {
                    Some(projection) => Ok(projection),
                    None => Ok(b"{\"schema\":\"bloom.approval_prepare_request.v1\",\"write\":\"complete ApprovalPrepareRequest JSON\"}\n".to_vec()),
                }
            }
            "sealed-approvals" if segs.len() == 3 && segs[2] == "active.json" => {
                self.sealed_approvals_active_json(wallet).await
            }
            "sealed-approvals" if segs.len() == 4 && segs[3] == "status.json" => {
                self.sealed_approval_status_json(wallet, &segs[2]).await
            }
            "sealed-approvals" if segs.len() == 4 && segs[3] == "limits.json" => {
                self.sealed_approval_limits_json(wallet, &segs[2]).await
            }
            "sealed-approvals" if segs.len() == 4 && segs[3] == "renew" => {
                self.approval_status_for_wallet(wallet, &segs[2]).await?;
                match self
                    .approval_ceremony_projection_json(wallet, Some(&segs[2]))
                    .await?
                {
                    Some(projection) => Ok(projection),
                    None => Ok(b"{\"schema\":\"bloom.approval_renew_request.v1\",\"write\":\"complete ApprovalRenewRequest JSON\"}\n".to_vec()),
                }
            }
            "policy-updates" if segs.len() == 4 && segs[2] == "latest" => {
                let action_id = self
                    .policy_update_latest_pending_id(wallet)
                    .ok_or_else(|| HandlerError::not_found("policy-updates/latest"))?;
                let state = self
                    .reconcile_triad_policy_projection(wallet, "pending", &action_id)
                    .await?;
                match segs[3].as_str() {
                    "approval_challenge.json" => {
                        self.read_policy_update_challenge(wallet, &state, &action_id)
                    }
                    "status.json" => self.policy_update_status_json(wallet, &state, &action_id),
                    _ => Err(HandlerError::NotAFile(path.to_string_path())),
                }
            }
            "policy-updates"
                if segs.len() == 5
                    && POLICY_UPDATE_STATES.contains(&segs[2].as_str())
                    && segs[4] == "approval_challenge.json" =>
            {
                validate_policy_action_id(&segs[3])?;
                let state = self
                    .reconcile_triad_policy_projection(wallet, &segs[2], &segs[3])
                    .await?;
                self.read_policy_update_challenge(wallet, &state, &segs[3])
            }
            "policy-updates"
                if segs.len() == 5
                    && POLICY_UPDATE_STATES.contains(&segs[2].as_str())
                    && segs[4] == "status.json" =>
            {
                validate_policy_action_id(&segs[3])?;
                let state = self
                    .reconcile_triad_policy_projection(wallet, &segs[2], &segs[3])
                    .await?;
                self.policy_update_status_json(wallet, &state, &segs[3])
            }
            _ => Err(HandlerError::NotAFile(path.to_string_path())),
        }
    }

    async fn write_inner(&self, path: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
        let segs = path.segments();
        if segs.is_empty() {
            return Err(HandlerError::PermissionDenied);
        }
        if segs.len() == 1 && segs[0] == "new" {
            self.write_permit()?;
            return self.prepare_wallet_registration(data).await;
        }
        if segs.len() == 1 && segs[0] == "recover" {
            self.write_permit()?;
            return self.prepare_wallet_recovery(data).await;
        }
        if segs[0] == "recoveries" {
            if let [_, requested_name, leaf] = segs
                && leaf == "cancel"
            {
                self.write_permit()?;
                let confirmation = std::str::from_utf8(data)
                    .map_err(|_| {
                        HandlerError::invalid("recovery cancellation requires UTF-8 confirmation")
                    })?
                    .trim();
                if !confirmation.eq_ignore_ascii_case("y")
                    && !confirmation.eq_ignore_ascii_case("yes")
                    && !confirmation.eq_ignore_ascii_case("cancel")
                {
                    return Err(HandlerError::invalid(
                        "recovery cancellation accepts only `y`, `yes`, or `cancel`",
                    ));
                }
                return self.cancel_wallet_recovery(requested_name).await;
            }
            return Err(HandlerError::PermissionDenied);
        }
        if segs[0] == "registrations" {
            if let [_, requested_name, leaf] = segs
                && leaf == "cancel"
            {
                self.write_permit()?;
                let confirmation = std::str::from_utf8(data)
                    .map_err(|_| {
                        HandlerError::invalid(
                            "registration cancellation requires UTF-8 confirmation",
                        )
                    })?
                    .trim();
                if !confirmation.eq_ignore_ascii_case("y")
                    && !confirmation.eq_ignore_ascii_case("yes")
                    && !confirmation.eq_ignore_ascii_case("cancel")
                {
                    return Err(HandlerError::invalid(
                        "registration cancellation accepts only `y`, `yes`, or `cancel`",
                    ));
                }
                return self.cancel_wallet_registration(requested_name).await;
            }
            return Err(HandlerError::PermissionDenied);
        }
        let wallet = &segs[0];
        if let Some(number) = segs
            .get(1)
            .and_then(|segment| parse_account_segment(segment))
        {
            // Policy is set per wallet; say where instead of a bare denial.
            if segs.len() == 3 && segs[2] == "policy.json" {
                return Err(HandlerError::invalid(format!(
                    "policy belongs to the wallet, not an account: write `wallets/{wallet}/policy.json`"
                )));
            }
            return self.write_account(wallet, number, &segs[2..], data).await;
        }
        if segs.get(1).map(String::as_str) == Some("passkeys") {
            return self.write_passkeys(wallet, &segs[2..], data).await;
        }
        if segs.len() == 2 && segs[1] == "policy.json" {
            self.write_permit()?;
            return self
                .write_wallet_policy_update(wallet, &path.to_string_path(), data)
                .await;
        }
        if segs.len() == 2 && segs[1] == "new" {
            self.write_permit()?;
            return self.create_account(wallet, data).await;
        }
        if segs.len() == 5
            && segs[1] == "policy-updates"
            && segs[2] == "pending"
            && segs[4] == "cancel"
        {
            self.write_permit()?;
            let confirmation = std::str::from_utf8(data)
                .map_err(|_| {
                    HandlerError::invalid("policy cancellation requires UTF-8 confirmation")
                })?
                .trim();
            if !confirmation.eq_ignore_ascii_case("cancel") {
                return Err(HandlerError::invalid(
                    "policy cancellation accepts only `cancel`",
                ));
            }
            return self.cancel_wallet_policy_update(wallet, &segs[3]).await;
        }
        if segs.len() == 3 && segs[1] == "sealed-approvals" && segs[2] == "new.json" {
            self.write_permit()?;
            return self.prepare_sealed_approval(wallet, data).await;
        }
        if segs.len() == 4 && segs[1] == "sealed-approvals" && segs[3] == "renew" {
            self.write_permit()?;
            return self.renew_sealed_approval(wallet, &segs[2], data).await;
        }
        if segs.len() == 4 && segs[1] == "sealed-approvals" && segs[3] == "revoke" {
            self.write_permit()?;
            return self.revoke_sealed_approval(wallet, &segs[2], data).await;
        }
        if segs.len() == 3 && segs[1] == "sealed-approvals" && segs[2] == "revoke_all" {
            self.write_permit()?;
            return self.revoke_all_sealed_approvals(wallet, data).await;
        }
        Err(HandlerError::PermissionDenied)
    }

    async fn list_inner(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        let segs = path.segments();
        if segs.is_empty() {
            let mut out: Vec<Entry> = self
                .wallet_projection_list()
                .await?
                .into_iter()
                .map(|projection| Entry::dir(projection.wallet.wallet_id.as_str()))
                .collect();
            out.extend(WALLET_CONTROL_ENTRIES.iter().map(|(name, is_dir)| {
                if *is_dir {
                    Entry::dir(name)
                } else {
                    Entry::writable_file(name)
                }
            }));
            return Ok(out);
        }
        if segs[0] == "recoveries" {
            return match segs {
                [_] => Ok(self
                    .recovery_names()?
                    .into_iter()
                    .map(|name| Entry::dir(&name))
                    .collect()),
                [_, requested_name] => {
                    let (_, projection) = self.recovery_record(requested_name)?;
                    let mut entries = vec![
                        Self::recovery_status_entry(&projection)?,
                        Entry::writable_file("cancel"),
                    ];
                    if Self::recovery_result_ready(&projection) {
                        entries.push(Entry::file("result.json"));
                    }
                    Ok(entries)
                }
                _ => Err(HandlerError::NotADir(path.to_string_path())),
            };
        }
        if segs[0] == "registrations" {
            return match segs {
                [_] => Ok(self
                    .registration_names()?
                    .into_iter()
                    .map(|name| Entry::dir(&name))
                    .collect()),
                [_, requested_name] => {
                    // Directory enumeration and GETATTR must remain local:
                    // shells issue them implicitly for `cd` and `ls`, and a
                    // stale or unavailable Broker is not a filesystem error.
                    let (_, projection) = self.registration_record(requested_name)?;
                    let mut entries = vec![
                        Self::registration_status_entry(&projection)?,
                        Entry::writable_file("cancel"),
                    ];
                    if Self::registration_result_ready(&projection) {
                        entries.push(Entry::file("result.json"));
                    }
                    Ok(entries)
                }
                _ => Err(HandlerError::NotADir(path.to_string_path())),
            };
        }
        let wallet = &segs[0];
        // Lookup and listing are navigation: reuse a recent observation.
        let projection = self.wallet_projection_navigation(wallet).await?;
        if let Some(number) = segs
            .get(1)
            .and_then(|segment| parse_account_segment(segment))
        {
            return self.list_account(wallet, number, &segs[2..]).await;
        }
        if segs.get(1).map(String::as_str) == Some("passkeys") {
            return self.list_passkeys(wallet, &projection, &segs[2..]).await;
        }
        match segs.len() {
            1 => {
                let mut entries = Self::wallet_dir_entries();
                entries.extend(self.account_number_entries(wallet).await?);
                Ok(entries)
            }
            2 if segs[1] == "sealed-approvals" => {
                let mut entries = vec![
                    Entry::writable_file("new.json"),
                    Entry::file("active.json"),
                    Entry::writable_file("revoke_all"),
                ];
                entries.extend(
                    self.approval_list_for_wallet(wallet)
                        .await?
                        .into_iter()
                        .map(|status| Entry::dir(status.approval_id.as_str())),
                );
                Ok(entries)
            }
            3 if segs[1] == "sealed-approvals" => {
                self.approval_status_for_wallet(wallet, &segs[2]).await?;
                Ok(vec![
                    Entry::file("status.json"),
                    Entry::file("limits.json"),
                    Entry::writable_file("renew"),
                    Entry::writable_file("revoke"),
                ])
            }
            2 if segs[1] == "policy-updates" => {
                let mut entries: Vec<Entry> =
                    POLICY_UPDATE_STATES.iter().map(|s| Entry::dir(s)).collect();
                if let Some(target) = self.policy_update_latest_target(wallet) {
                    entries.push(Entry::symlink("latest", &target));
                }
                Ok(entries)
            }
            3 if segs[1] == "policy-updates"
                && POLICY_UPDATE_STATES.contains(&segs[2].as_str()) =>
            {
                Ok(self
                    .policy_update_action_ids(wallet, &segs[2])
                    .iter()
                    .map(|id| Entry::dir(id))
                    .collect())
            }
            4 if segs[1] == "policy-updates"
                && POLICY_UPDATE_STATES.contains(&segs[2].as_str()) =>
            {
                validate_policy_action_id(&segs[3])?;
                let dir = self.policy_update_action_dir(wallet, &segs[2], &segs[3]);
                if !dir.is_dir() {
                    return Err(HandlerError::not_found(path.to_string_path()));
                }
                let mut out = Vec::new();
                if dir.join(APPROVAL_CHALLENGE_FILE).exists() {
                    out.push(Entry::file("approval_challenge.json"));
                }
                out.push(Entry::file("status.json"));
                if segs[2] == "pending" {
                    out.push(Entry::writable_file("cancel"));
                }
                Ok(out)
            }
            _ => Err(HandlerError::NotADir(path.to_string_path())),
        }
    }
}

impl WalletsHandler {
    /// Read a Solana account's lamport balance. The one place in the Solana
    /// read surface that touches the chain.
    async fn solana_balance(&self, chain: &str, address: &str) -> Result<u64, HandlerError> {
        self.solana_client(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?
            .get_balance(address)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))
    }

    /// The four leaves published under an account directory.
    const SOLANA_ACCOUNT_LEAVES: [&'static str; 4] =
        ["address", "balance", "balance.raw", "balance.json"];

    fn solana_balance_bytes(
        leaf: &str,
        chain: &str,
        account: &SolanaAccount,
        lamports: u64,
    ) -> Vec<u8> {
        match leaf {
            "balance.raw" => super::balances::raw_line(alloy::primitives::U256::from(lamports)),
            "balance" => super::balances::display_line(
                alloy::primitives::U256::from(lamports),
                super::balances::SOL_DECIMALS,
                super::balances::SOL_SYMBOL,
            ),
            _ => super::balances::solana_balance_json(
                chain,
                &account.address,
                &account.fingerprint,
                &account.derivation_path,
                lamports,
            ),
        }
    }

    /// Refuse a Solana destination the wallet policy does not allow, before
    /// anything is staged or the owner is asked. Advisory and fail-closed:
    /// Broker enforces the same list when it signs, so this only moves the
    /// refusal earlier (bloom#287). A navigation projection serves an
    /// unsigned stage; a confirm about to ask the owner reads live.
    async fn solana_destination_preflight(
        &self,
        wallet: &str,
        destination: &str,
        unsigned_stage: bool,
    ) -> Result<(), HandlerError> {
        let projection = if unsigned_stage {
            self.wallet_projection_navigation(wallet).await?
        } else {
            self.wallet_projection(wallet).await?
        };
        let preflight =
            crate::planning::advisory_solana_destinations(&projection).map_err(err_be)?;
        let Some(reason) =
            preflight
                .verdict(destination)
                .refusal_for_stage(destination, wallet, unsigned_stage)
        else {
            return Ok(());
        };
        // The cached projection may predate a policy change the owner just
        // approved. Before refusing on its word alone, look once at the live
        // one; if that cannot be read, the cached refusal stands.
        if unsigned_stage
            && let Ok(live) = self.wallet_projection(wallet).await
            && let Ok(preflight) = crate::planning::advisory_solana_destinations(&live)
            && preflight
                .verdict(destination)
                .refusal_for_stage(destination, wallet, unsigned_stage)
                .is_none()
        {
            return Ok(());
        }
        Err(HandlerError::invalid(reason))
    }

    /// Resolve the exact active Solana derived child to transact with, from
    /// the Broker's `wallet.accounts` projection.
    ///
    /// `selector` is a public-key fingerprint, or a unique prefix of one. It
    /// is required whenever the wallet has more than one active Solana child:
    /// projection order is not a selection criterion, and silently taking the
    /// first would spend from an account the user never named.
    ///
    /// Staging and balance reads both resolve through here, so a balance is
    /// always read from the same child a transfer would spend from.
    async fn resolve_solana_child(
        &self,
        wallet: &str,
        selector: Option<&str>,
        unsigned_stage: bool,
    ) -> Result<SolanaAccount, HandlerError> {
        // Resolve through the cached authenticated inventory like the
        // numbered tree does, so reads and staging carry no live Broker
        // side effect. A stale-marked projection is re-observed live
        // before anything spends from it, because the cache may predate a
        // retirement or a new sibling.
        let projection = if unsigned_stage {
            self.wallet_projection_navigation(wallet).await?
        } else {
            self.wallet_projection(wallet).await?
        };
        let mut accounts = projection
            .account_inventory()
            .map_err(err_be)?
            .accounts
            .clone();
        if !unsigned_stage
            && projection.freshness == bloom_machine_client::ProjectionFreshness::Stale
        {
            let broker = self.broker.as_ref().ok_or_else(|| {
                HandlerError::backend(
                    "the cached Solana account inventory is stale and the Broker edge is \
                     unavailable to refresh it",
                )
            })?;
            accounts = broker
                .wallet_accounts(
                    bloom_broker_api::Token::new(wallet.to_owned())
                        .map_err(|error| HandlerError::invalid(error.to_string()))?,
                )
                .await
                .map_err(|_| {
                    HandlerError::backend(
                        "the cached Solana account inventory is stale and a fresh Broker \
                         observation failed",
                    )
                })?
                .accounts;
        }
        let active = bloom_solana_tx::account::active_accounts(
            &accounts,
            bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
        );
        // Staging always names a fingerprint (the outbox pins the path's
        // account). `None` reaches here only for an entry staged before
        // fingerprints were pinned, which belongs to the canonical initial
        // child.
        let resolved = match selector {
            Some(_) => bloom_solana_tx::account::select(wallet, &active, selector),
            None => match bloom_solana_tx::account::canonical_initial(
                &active,
                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            ) {
                Some(account) => Ok(account),
                None => bloom_solana_tx::account::select(wallet, &active, None),
            },
        };
        let account = resolved.map_err(|error| match error {
            bloom_solana_tx::AccountSelectionError::None { .. }
            | bloom_solana_tx::AccountSelectionError::NoMatch { .. } => {
                HandlerError::not_found(error.to_string())
            }
            other => HandlerError::invalid(other.to_string()),
        })?;
        SolanaAccount::from_projection(account)
    }

    /// The Solana outbox write surface. `pinned` is the account the path
    /// fixes (`wallets/<w>/<n>/`): every new stage spends from it, an intent
    /// naming any other account is refused, and the pending controls act
    /// only on entries it staged. `account` is the mounted number, so an
    /// approval challenge points back at the surface the confirm came
    /// through.
    #[allow(clippy::too_many_arguments)]
    async fn write_solana_outbox(
        &self,
        wallet: &str,
        chain: &str,
        rest: &[String],
        data: &[u8],
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        pinned: SolanaSender<'_>,
        account: u32,
    ) -> Result<(), HandlerError> {
        let require_pinned = |staged: &bloom_solana_tx::types::StagedSolanaTransfer,
                              id: &str|
         -> Result<(), HandlerError> {
            if solana_entry_belongs(staged, &pinned) {
                Ok(())
            } else {
                Err(HandlerError::not_found(format!("outbox/{}/{id}", rest[0])))
            }
        };
        match rest {
            // outbox/new.tx — stage a native transfer. outbox/send.tx —
            // stage it and confirm it in the same write, as on EVM.
            [s] if s == "new.tx" || s == "send.tx" => {
                self.write_permit()?;
                let mut intent: bloom_solana_tx::SolanaTransferIntent =
                    serde_json::from_slice(data).map_err(|e| {
                        HandlerError::invalid(format!(
                            "invalid Solana intent: {e} (expected JSON like {{\"destination\":\"<base58>\",\"lamports\":250000000}}, plus \"test_network\":true on any cluster but mainnet-beta, and never on it)"
                        ))
                    })?;
                if let Some(named) = intent.account_fingerprint.as_deref()
                    && !pinned.fingerprint.starts_with(&named.to_ascii_lowercase())
                {
                    return Err(HandlerError::invalid(format!(
                        "intent names account {named}, but this path stages from {}",
                        pinned.fingerprint
                    )));
                }
                intent.account_fingerprint = Some(pinned.fingerprint.to_owned());
                let destination = intent.destination_bytes().map_err(HandlerError::invalid)?;
                let child = self
                    .resolve_solana_child(wallet, intent.account_fingerprint.as_deref(), true)
                    .await?;
                // A transfer to the paying account compiles to two account
                // keys, and the Broker's transfer verifier refuses that
                // layout after the owner has approved it. Refuse it here.
                if destination == child.pubkey {
                    return Err(HandlerError::invalid(format!(
                        "destination {} is this account's own address; a Solana transfer to \
                         itself has an account layout the Broker refuses, so nothing was \
                         staged. Pay a different account.",
                        intent.destination
                    )));
                }
                // Mainnet and test clusters never share an intent: the body
                // says which it is for, and the cluster's genesis must agree.
                // Checked before the policy, so a body on the wrong cluster
                // is never sent to ask the owner for a policy change.
                engine
                    .require_network(intent.test_network)
                    .await
                    .map_err(solana_stage_err)?;
                // A destination the policy does not allow would be refused by
                // the Broker after the owner approved; refuse it here, before
                // anything is staged or anyone is asked.
                self.solana_destination_preflight(wallet, &intent.destination, true)
                    .await?;
                let staged = engine
                    .stage(
                        wallet,
                        &child.pubkey,
                        // Pin the full fingerprint, never the user's prefix:
                        // a prefix could later resolve to a different child.
                        bloom_solana_tx::engine::SolanaAccountPin {
                            fingerprint: Some(child.fingerprint.clone()),
                            derivation_path: Some(child.derivation_path.clone()),
                        },
                        &destination,
                        intent.lamports,
                        intent.test_network,
                        now_ms_u128(),
                    )
                    .await
                    .map_err(solana_stage_err)?;
                tracing::info!(wallet, chain, id = %staged.id, "solana_outbox.staged");
                if s == "send.tx" {
                    let confirm = ["pending".to_owned(), staged.id, "confirm".to_owned()];
                    return Box::pin(self.write_solana_outbox(
                        wallet, chain, &confirm, b"y", engine, pinned, account,
                    ))
                    .await;
                }
                Ok(())
            }
            // outbox/pending/<id>/confirm — sign (ceremony) then broadcast.
            [state, id, fname] if state == "pending" && fname == "confirm" => {
                self.write_permit()?;
                let confirm_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 confirm content"))?
                    .trim();
                if confirm_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "confirm requires non-empty content (e.g. 'y')",
                    ));
                }
                let entry = match self.solana_pending_entry(engine, wallet, chain, id, &pinned) {
                    Ok(entry) => entry,
                    // Bloom moved the entry to `sent/` already, on the owner's
                    // approval or through a confirm that got there first.
                    // This confirm asked for exactly that send, so it gets
                    // that send's answer: success only once the transaction
                    // was submitted. `cancel` of a sent entry stays refused,
                    // with where the entry went.
                    Err(error) => {
                        if !confirm_text.eq_ignore_ascii_case("cancel")
                            && self.solana_sent_entry_belongs(engine, wallet, chain, id, &pinned)
                        {
                            return self
                                .solana_sent_answer(engine, wallet, id)
                                .await
                                .map(|_| ());
                        }
                        return Err(error);
                    }
                };
                // As on EVM, `cancel` written to confirm discards the entry
                // instead of signing it.
                if confirm_text.eq_ignore_ascii_case("cancel") {
                    return engine
                        .cancel(wallet, id)
                        .await
                        .map_err(|e| HandlerError::backend(e.to_string()));
                }
                match self
                    .confirm_solana_entry(wallet, chain, account, engine, entry, true)
                    .await?
                {
                    SolanaConfirm::ApprovalRequired { id } => Err(approval_pending(
                        &format!("wallets/{wallet}/{account}/chains/{chain}/outbox"),
                        &id,
                    )),
                    SolanaConfirm::AwaitingApproval => Err(approval_pending(
                        &format!("wallets/{wallet}/{account}/chains/{chain}/outbox"),
                        id,
                    )),
                    SolanaConfirm::Sent => Ok(()),
                }
            }
            // outbox/sent/<id>/confirm — a late confirm through `latest/`,
            // which follows the entry into `sent/` once Bloom sends it. It
            // answers with that send's outcome and sends nothing.
            [state, id, fname] if state == "sent" && fname == "confirm" => {
                self.write_permit()?;
                let confirm_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 confirm content"))?
                    .trim();
                if confirm_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "confirm requires non-empty content (e.g. 'y')",
                    ));
                }
                if !self.solana_sent_entry_belongs(engine, wallet, chain, id, &pinned) {
                    return Err(HandlerError::not_found(format!("outbox/sent/{id}")));
                }
                if confirm_text.eq_ignore_ascii_case("cancel") {
                    return Err(HandlerError::invalid(format!(
                        "sent/{id}: Bloom already sent this transfer, so it cannot be cancelled"
                    )));
                }
                self.solana_sent_answer(engine, wallet, id)
                    .await
                    .map(|_| ())
            }
            // outbox/pending/<id>/cancel — legal until a durable broadcast
            // attempt exists. The engine serializes it against broadcast so
            // a successful cancel can never race an on-chain submission.
            [state, id, fname] if state == "pending" && fname == "cancel" => {
                self.write_permit()?;
                // Looked up first: an entry that already left `pending/` has
                // no `cancel` to open, so a mount creates one with an empty
                // write, and that write must say where the entry went.
                self.solana_pending_entry(engine, wallet, chain, id, &pinned)?;
                // A mount creates the sink with an empty write before the
                // body arrives; only the body may discard the entry.
                let cancel_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 cancel content"))?
                    .trim();
                if cancel_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "cancel requires non-empty content (e.g. 'y')",
                    ));
                }
                engine
                    .cancel(wallet, id)
                    .await
                    .map_err(|e| HandlerError::backend(e.to_string()))?;
                Ok(())
            }
            // outbox/{pending,failed}/<id>/restage — preserve the economic
            // intent but replace an expired message with a fresh blockhash
            // and approval. The sweeper moves stale entries to `failed`, so
            // recovery must remain reachable from that terminal projection.
            [state, id, fname]
                if matches!(state.as_str(), "pending" | "failed") && fname == "restage" =>
            {
                self.write_permit()?;
                let restage_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 restage content"))?
                    .trim();
                if restage_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "restage requires non-empty content (e.g. 'y')",
                    ));
                }
                // A restage rebuilds the message for the same account, so it
                // reads the pinned fingerprint from the expired entry rather
                // than resolving the wallet's children afresh.
                //
                // The sweeper moves stale entries to `failed`, so the pin has
                // to be readable from either projection. Reading only
                // `pending` here would make the engine's own failed-entry path
                // unreachable and would report a state error for exactly the
                // recovery case this sink exists to serve. Which states may
                // actually be restaged stays the engine's decision.
                let (expired, _) = engine
                    .outbox()
                    .read_restageable(wallet, chain, id)
                    .map_err(solana_outbox_err)?;
                require_pinned(&expired.staged, id)?;
                // While its approval can still send this entry, restaging it
                // would retire a transfer the owner may approve, then ask
                // them again for its replacement. Past its last valid block,
                // no approval can send it; a height that cannot be read
                // proves nothing, so the refusal stands.
                if expired.state == bloom_solana_tx::outbox::SolanaOutboxState::Pending
                    && let Some(open_until) = self
                        .solana_approval_open_until(wallet, engine, &expired)
                        .await
                    && !engine.blockhash_passed(&expired).await.unwrap_or(false)
                {
                    return Err(solana_not_yet(format!(
                        "pending/{id}: its approval can still send it until {}: Bloom sends \
                         it if the owner approves. Restage it once the cluster passes block \
                         height {}, if it was not sent",
                        format_utc_rfc3339_ms(open_until),
                        expired.staged.last_valid_block_height
                    )));
                }
                // A chain re-pinned to another cluster is refused before the
                // policy, so the caller is told the cluster changed rather
                // than to ask the owner for a policy change.
                engine
                    .require_cluster(&expired.staged)
                    .await
                    .map_err(solana_stage_err)?;
                // Staging checks the destination against the policy; the
                // policy may have changed since, so a restage checks again
                // rather than stage what Broker would refuse.
                self.solana_destination_preflight(wallet, &expired.staged.destination, true)
                    .await?;
                let child = self
                    .resolve_solana_child(
                        wallet,
                        expired.staged.account_fingerprint.as_deref(),
                        false,
                    )
                    .await?;
                let replacement = engine
                    .restage_expired(wallet, id, &child.pubkey, now_ms_u128())
                    .await
                    .map_err(solana_stage_err)?;
                tracing::info!(
                    wallet,
                    chain,
                    expired_id = id,
                    replacement_id = %replacement.id,
                    "solana_outbox.restaged"
                );
                Ok(())
            }
            _ => Err(HandlerError::PermissionDenied),
        }
    }

    /// The pending Solana entry a `pending/<id>/…` control names, fenced to
    /// `pinned`. An entry that already left `pending/` (sent by Bloom once the
    /// owner approved, cancelled, or swept) is reported where it now is, so
    /// the caller reads its result instead of guessing what a bare "not
    /// found" means. Another account's entry is not found here.
    fn solana_pending_entry(
        &self,
        engine: &bloom_solana_tx::engine::SolanaTransferEngine,
        wallet: &str,
        chain: &str,
        id: &str,
        pinned: &SolanaSender<'_>,
    ) -> Result<bloom_solana_tx::outbox::SolanaOutboxEntry, HandlerError> {
        let not_found = || HandlerError::not_found(format!("outbox/pending/{id}"));
        let entry = match engine.outbox().read_in_state(
            wallet,
            chain,
            id,
            bloom_solana_tx::outbox::SolanaOutboxState::Pending,
        ) {
            Ok(entry) => entry,
            Err(bloom_solana_tx::outbox::OutboxError::StateMismatch { .. }) => {
                let moved = engine
                    .outbox()
                    .read(wallet, chain, id)
                    .map_err(solana_outbox_err)?;
                if !solana_entry_belongs(&moved.staged, pinned) {
                    return Err(not_found());
                }
                return Err(HandlerError::not_found(format!(
                    "pending/{id}: it is no longer pending; its result is in `{}/{id}/`",
                    moved.state.dirname()
                )));
            }
            Err(error) => return Err(solana_outbox_err(error)),
        };
        if !solana_entry_belongs(&entry.staged, pinned) {
            return Err(not_found());
        }
        Ok(entry)
    }

    /// Whether `id` is in `sent/` and was staged by `pinned`.
    fn solana_sent_entry_belongs(
        &self,
        engine: &bloom_solana_tx::engine::SolanaTransferEngine,
        wallet: &str,
        chain: &str,
        id: &str,
        pinned: &SolanaSender<'_>,
    ) -> bool {
        engine
            .outbox()
            .read_in_state(
                wallet,
                chain,
                id,
                bloom_solana_tx::outbox::SolanaOutboxState::Sent,
            )
            .is_ok_and(|entry| solana_entry_belongs(&entry.staged, pinned))
    }

    /// The answer to a confirm of an entry another confirm moved to `sent/`.
    ///
    /// An entry moves to `sent/` before its transaction is simulated and
    /// submitted, so being there is not success. This waits for a broadcast
    /// still running, then succeeds only if the transaction was submitted.
    async fn solana_sent_answer(
        &self,
        engine: &bloom_solana_tx::engine::SolanaTransferEngine,
        wallet: &str,
        id: &str,
    ) -> Result<SolanaConfirm, HandlerError> {
        use bloom_solana_tx::engine::SolanaSentOutcome as Outcome;
        let broadcast_error = bloom_solana_tx::outbox::BROADCAST_ERROR_FILE;
        match engine
            .sent_outcome(wallet, id)
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?
        {
            Outcome::Submitted => Ok(SolanaConfirm::Sent),
            Outcome::FailedOnChain { error } => Err(HandlerError::backend(format!(
                "sent/{id}: this transfer landed but failed on chain ({error}): the fee was paid and nothing was transferred. It is final, so staging it again sends a new transfer. See `sent/{id}/receipt.json`."
            ))),
            Outcome::NotSubmitted {
                error,
                valid_until_block_height,
            } => Err(HandlerError::backend(format!(
                "sent/{id}: Bloom did not submit this transfer: {error}. It is signed and stays valid until block height {valid_until_block_height}, so do not stage it again before then: Bloom looks it up by signature and records receipt.json if it lands, or unresolved.md once it can no longer land. See `sent/{id}/{broadcast_error}`."
            ))),
            Outcome::Unresolved => Err(HandlerError::backend(format!(
                "sent/{id}: no configured RPC reports this transfer and its blockhash has expired, so it can no longer land. It may have landed unseen: look up its signature before paying again. See `sent/{id}/{}`.",
                bloom_solana_tx::types::UNRESOLVED_FILE
            ))),
            Outcome::Unknown { error } => {
                let cause = error.map(|error| format!(" ({error})")).unwrap_or_default();
                Err(HandlerError::backend(format!(
                    "sent/{id}: this transfer may have been submitted{cause}. Do not stage it again: Bloom looks it up by signature and records the result in `sent/{id}/`."
                )))
            }
        }
    }

    /// The answer to a confirm whose entry left `pending/` while it ran.
    async fn solana_moved_answer(
        &self,
        engine: &bloom_solana_tx::engine::SolanaTransferEngine,
        wallet: &str,
        id: &str,
        actual: &str,
    ) -> Result<SolanaConfirm, HandlerError> {
        if actual == bloom_solana_tx::outbox::SolanaOutboxState::Sent.dirname() {
            tracing::info!(wallet, id, "solana_outbox.sent_by_other_confirm");
            return self.solana_sent_answer(engine, wallet, id).await;
        }
        // Cancelled or swept meanwhile: say where the entry went, as a late
        // confirm is told.
        Err(HandlerError::not_found(format!(
            "pending/{id}: it is no longer pending; its result is in `{actual}/{id}/`"
        )))
    }

    /// Sign a pending Solana entry through the Broker and broadcast it, or
    /// prepare the owner's ceremony and arrange for Bloom itself to finish
    /// the confirm the moment the approval is active. A refusal is also
    /// recorded beside the entry, because a mount reports it only as an
    /// errno and a completer has no caller at all.
    async fn confirm_solana_entry(
        &self,
        wallet: &str,
        chain: &str,
        account: u32,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        entry: bloom_solana_tx::outbox::SolanaOutboxEntry,
        allow_inline_restage: bool,
    ) -> Result<SolanaConfirm, HandlerError> {
        let entry_dir = entry.dir.clone();
        let id = entry.staged.id.clone();
        clear_confirm_error(&entry_dir);
        let outcome = self
            .sign_and_broadcast_solana_entry(
                wallet,
                chain,
                account,
                engine,
                &entry,
                allow_inline_restage,
            )
            .await;
        match outcome {
            Ok(ok) => Ok(ok),
            Err(error) => {
                if entry_dir.is_dir() {
                    let until = if is_permanent_solana_confirm_error(&error) {
                        None
                    } else {
                        self.solana_still_trying_until(engine, wallet, chain, &id, &entry_dir)
                            .await
                    };
                    if let Some(until) = until {
                        let guidance = format!(
                            "not sent yet; Bloom is still trying until {until}; do not stage it again; write cancel to stop it"
                        );
                        // The record keeps the failure and the guidance
                        // apart, so a watch that later gives up can restate
                        // the failure without the promise.
                        record_confirm_error_with_kind(
                            &entry_dir,
                            &id,
                            "retrying",
                            &error.to_string(),
                            guidance.clone(),
                        );
                        // The watch may have ended after the check above and
                        // taken back its promise before this record landed.
                        // It releases its registration before doing that, so
                        // one no longer registered now means this record is
                        // the last word: replace it with the plain one below.
                        if self.solana_challenge_watched(wallet, chain, &id, &entry_dir) {
                            let wrapped = match error {
                                HandlerError::Backend(message) => {
                                    HandlerError::Backend(format!("{message}; {guidance}"))
                                }
                                other => HandlerError::backend(format!("{other}; {guidance}")),
                            };
                            return Err(wrapped);
                        }
                    }
                    if !matches!(error, HandlerError::Backend(_) | HandlerError::Io(_)) {
                        record_confirm_error(&entry_dir, wallet, &id, &error, None);
                    } else {
                        // A backend or I/O failure (Broker, RPC or disk,
                        // never a refusal or an invalid entry), the kinds a
                        // watch retries, with no watch retrying it: a
                        // Machine restart ended the watch, or no approval was
                        // asked for yet. It may pass.
                        record_confirm_error_with_kind(
                            &entry_dir,
                            &id,
                            "transient",
                            &error.to_string(),
                            "Nothing was sent. The failure may pass: write confirm again shortly."
                                .to_owned(),
                        );
                    }
                }
                Err(error)
            }
        }
    }

    /// Whether a completer is watching the approval named in the entry's
    /// `approval_challenge.json`.
    fn solana_challenge_watched(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        entry_dir: &Path,
    ) -> bool {
        std::fs::read(entry_dir.join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|challenge| challenge["approval_id"].as_str().map(str::to_owned))
            .is_some_and(|approval_id| {
                self.solana_approval_watched(wallet, chain, id, &approval_id)
            })
    }

    /// Until when the approval named in the entry's `approval_challenge.json`
    /// may still send the entry, if it may: while its page waits for the
    /// owner, and once approved, for as long as Bloom's watch keeps trying
    /// to send. A status that cannot be read counts as approved, and so does
    /// a used-up approval whose signature Bloom recorded but has not sent.
    async fn solana_approval_open_until(
        &self,
        wallet: &str,
        engine: &bloom_solana_tx::engine::SolanaTransferEngine,
        entry: &bloom_solana_tx::outbox::SolanaOutboxEntry,
    ) -> Option<u64> {
        use bloom_broker_api::ApprovalLifecycleState as S;
        let challenge = std::fs::read(
            entry
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE),
        )
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())?;
        let approval_id = challenge.get("approval_id")?.as_str()?;
        let expiry_ms = challenge.get("expiry_ms")?.as_u64()?;
        let signed = || {
            engine
                .outbox()
                .recorded_signature(entry)
                .ok()
                .flatten()
                .is_some()
        };
        let until = match self
            .approval_status_for_wallet(wallet, approval_id)
            .await
            .map(|status| status.state)
        {
            Ok(S::Prepared | S::AwaitingCeremony) => expiry_ms,
            Ok(S::Active) | Err(_) => expiry_ms.saturating_add(SOLANA_COMPLETER_GRACE_MS as u64),
            Ok(S::Exhausted) if signed() => {
                expiry_ms.saturating_add(SOLANA_COMPLETER_GRACE_MS as u64)
            }
            Ok(_) => return None,
        };
        (until > now_ms_u128() as u64).then_some(until)
    }

    /// When Bloom's own watch stops trying to send the entry, if it is
    /// still trying: a watch runs for the ceremony the challenge names, and
    /// Broker does not report that approval unable to sign. A declined,
    /// expired or revoked approval, or one used up with no signature
    /// recorded, ends the watch at its next poll, so a confirm must not say
    /// otherwise. A status that cannot be read ends nothing: the watch
    /// keeps polling through it and may still send, so the confirm keeps
    /// warning against staging the transfer again.
    async fn solana_still_trying_until(
        &self,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        wallet: &str,
        chain: &str,
        id: &str,
        entry_dir: &Path,
    ) -> Option<String> {
        use bloom_broker_api::ApprovalLifecycleState as S;
        let challenge =
            std::fs::read(entry_dir.join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())?;
        let approval_id = challenge.get("approval_id")?.as_str()?;
        if !self.solana_approval_watched(wallet, chain, id, approval_id) {
            return None;
        }
        let state = self
            .approval_status_for_wallet(wallet, approval_id)
            .await
            .map(|status| status.state);
        let can_sign = match state {
            Err(_) | Ok(S::Active) => true,
            Ok(S::Exhausted) => engine
                .outbox()
                .read_in_state(
                    wallet,
                    chain,
                    id,
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending,
                )
                .ok()
                .and_then(|entry| engine.outbox().recorded_signature(&entry).ok().flatten())
                .is_some(),
            _ => false,
        };
        if !can_sign {
            return None;
        }
        let expiry_ms = challenge.get("expiry_ms")?.as_u64()?;
        let deadline_ms = expiry_ms.saturating_add(SOLANA_COMPLETER_GRACE_MS as u64);
        // The status read can be slow. A watch that ended meanwhile, or a
        // deadline already past, would make the promise empty, and no
        // watch is left to take it back.
        if deadline_ms <= now_ms_u128() as u64
            || !self.solana_approval_watched(wallet, chain, id, approval_id)
        {
            return None;
        }
        Some(format_utc_rfc3339_ms(deadline_ms))
    }

    /// `allow_inline_restage` lets an entry whose blockhash expired before any
    /// ceremony be staged again and confirmed in the same write; the
    /// replacement itself is confirmed with it off, so a node whose height
    /// runs ahead of its blockhashes cannot make this loop.
    async fn sign_and_broadcast_solana_entry(
        &self,
        wallet: &str,
        chain: &str,
        account: u32,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        entry: &bloom_solana_tx::outbox::SolanaOutboxEntry,
        allow_inline_restage: bool,
    ) -> Result<SolanaConfirm, HandlerError> {
        let now = now_ms_u128();
        let id = entry.staged.id.as_str();
        // Re-select the exact account this transfer was staged against.
        // Resolving the wallet's children again would let a second active
        // child sign a message staged for the first.
        let child = self
            .resolve_solana_child(wallet, entry.staged.account_fingerprint.as_deref(), false)
            .await?;
        // Durable approval state: a prior `ApprovalRequired` stored the
        // approval id in the public challenge; a retry reuses it.
        let challenge = std::fs::read(
            entry
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE),
        )
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        // The ceremony the challenge names, to watch again: its approval id
        // and when it closes.
        let watched_ceremony = challenge.as_ref().and_then(|v| {
            Some((
                v.get("approval_id")?.as_str()?.to_owned(),
                v.get("expiry_ms")?.as_u64()?,
            ))
        });
        let approval_id = challenge
            .as_ref()
            .and_then(|v| {
                v.get("approval_id")
                    .and_then(|id| id.as_str())
                    .and_then(|s| bloom_broker_api::Digest32::new(s.to_owned()).ok())
            })
            // Compatibility for pending entries produced by earlier unshipped
            // Solana heads. New entries use the public challenge as their
            // canonical resume projection.
            .or_else(|| {
                std::fs::read(entry.dir.join("approval.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .and_then(|v| {
                        v.get("approval_id")
                            .and_then(|id| id.as_str())
                            .and_then(|s| bloom_broker_api::Digest32::new(s.to_owned()).ok())
                    })
            });
        // About to ask the owner: the policy may have changed since staging,
        // and an approval the Broker will refuse costs them a wasted ceremony.
        // An approval already in hand is Broker's judgement; it is not
        // second-guessed from a projection.
        if approval_id.is_none() {
            self.solana_destination_preflight(wallet, &entry.staged.destination, false)
                .await?;
        }
        let never_asked = approval_id.is_none();
        let resumed = approval_id.clone();
        let mut retried_active = false;
        let outcome = loop {
            let error = match engine
                .sign(
                    wallet,
                    id,
                    &child.pubkey,
                    Some(child.key_ref.clone()),
                    approval_id.clone(),
                    now,
                )
                .await
            {
                Ok(signed) => break signed,
                // The blockhash expired before anyone was asked: no approval,
                // no signature, no broadcast. The same transfer is staged
                // again with a fresh blockhash and the owner is asked for
                // that one, instead of the agent being told to do exactly
                // that by hand. Once a ceremony, signature or broadcast
                // marker exists this never runs: the entry is left for the
                // operator, as before.
                Err(bloom_solana_tx::engine::EngineError::BlockhashExpired { .. })
                    if never_asked
                        && allow_inline_restage
                        && engine
                            .outbox()
                            .recorded_signature(entry)
                            .map_err(solana_outbox_err)?
                            .is_none()
                        && !entry
                            .dir
                            .join(bloom_solana_tx::outbox::BROADCAST_ATTEMPT_FILE)
                            .exists() =>
                {
                    let replacement = engine
                        .restage_expired(wallet, id, &child.pubkey, now)
                        .await
                        .map_err(|error| {
                            solana_stage_err_in(
                                "the staged blockhash expired before the owner was asked, and \
                                 staging the transfer again failed: ",
                                error,
                            )
                        })?;
                    tracing::info!(
                        wallet,
                        chain,
                        expired_id = id,
                        replacement_id = %replacement.id,
                        "solana_outbox.restaged_before_ceremony"
                    );
                    let pinned = SolanaSender {
                        fingerprint: replacement
                            .account_fingerprint
                            .as_deref()
                            .unwrap_or_default(),
                        address: Some(&replacement.fee_payer),
                    };
                    let replacement_id = replacement.id.clone();
                    let replacement =
                        self.solana_pending_entry(engine, wallet, chain, &replacement.id, &pinned)?;
                    // This entry is retired; a failure confirming its
                    // replacement must name the entry to confirm next, or
                    // the caller sees only that this one is gone.
                    return Box::pin(self.confirm_solana_entry(
                        wallet,
                        chain,
                        account,
                        engine,
                        replacement,
                        false,
                    ))
                    .await
                    .map_err(|error| naming_the_replacement(error, id, &replacement_id));
                }
                // Another confirm (Bloom's own, on the owner's approval) sent
                // or moved the entry while this one waited for its lock.
                Err(bloom_solana_tx::engine::EngineError::Outbox(
                    bloom_solana_tx::outbox::OutboxError::StateMismatch { actual, .. },
                )) => return self.solana_moved_answer(engine, wallet, id, actual).await,
                Err(error) => error,
            };
            // Only Broker's refusal of an approval already asked for can be a
            // wait or a race: an expired blockhash fails however the approval
            // stands.
            let broker_refused = resumed.is_some()
                && matches!(
                    error,
                    bloom_solana_tx::engine::EngineError::Signer(
                        bloom_solana_tx::signing::SolanaSignError::Broker(_)
                    )
                );
            let status = match &resumed {
                Some(approval) if broker_refused => self
                    .approval_status_for_wallet(wallet, approval.as_str())
                    .await
                    .ok()
                    .map(|status| (approval, status.state)),
                _ => None,
            };
            use bloom_broker_api::ApprovalLifecycleState as S;
            match status {
                // A repeated confirm while the owner has not yet approved:
                // Broker refuses to sign under an approval that is not
                // active. That is a wait, not a failure.
                Some((approval, S::Prepared | S::AwaitingCeremony)) => {
                    // The challenge promises that Bloom sends on approval.
                    // A Machine restart ended the watch that keeps that
                    // promise; this confirm starts it again. One already
                    // running for this approval makes this a no-op.
                    if let Some((watched, expiry)) = &watched_ceremony
                        && watched == approval.as_str()
                    {
                        self.spawn_solana_approval_completer(
                            engine,
                            wallet,
                            chain,
                            account,
                            &entry.staged,
                            approval.as_str(),
                            *expiry,
                        );
                    }
                    return Ok(SolanaConfirm::AwaitingApproval);
                }
                // Anything else may be a race, not a refusal: the owner
                // approved after Broker refused (`Active`), Bloom's own
                // confirm then signed under it (`Exhausted`), or the status
                // could not be read. Reporting the refusal would tell the
                // caller the transfer failed while it is being sent, so sign
                // once more. That is safe: a recorded signature is returned
                // without asking Broker again, an entry that moved on is
                // answered from its outcome, and a real refusal repeats.
                _ if broker_refused && !retried_active => {
                    retried_active = true;
                    continue;
                }
                // Broker used the approval, refuses another sign under it,
                // and could not report the operation's result, yet Bloom
                // holds no signature (`sign` returns a recorded one before
                // asking Broker). The answer to the sign was lost: Broker
                // may hold a valid signature. That is not a refusal; the
                // next confirm asks Broker for the operation again, and
                // Bloom's watch makes that confirm once.
                Some((_, S::Exhausted)) if broker_refused && refused_for_approval_state(&error) => {
                    return Err(HandlerError::backend(format!(
                        "{error}; Broker used this approval, but Bloom holds no signature from it: the answer may have been lost, and Broker may still hold the signature. Write confirm again shortly to recover it; do not stage the transfer again"
                    )));
                }
                // Broker refused because of the approval's state, and that
                // state could not be read: the refusal may be only that the
                // owner has not approved yet, and Bloom's watch may still
                // send. Not a refusal that stands. A refusal for any other
                // reason (a policy limit, say) stands however the approval
                // reads, and goes on to the arm below.
                None if broker_refused && refused_for_approval_state(&error) => {
                    return Err(HandlerError::backend(format!(
                        "{error}; Broker's approval status could not be read, so this may only mean the owner has not approved yet"
                    )));
                }
                // The approval itself ended (declined, expired, revoked):
                // say that, not Broker's code.
                Some((_, state)) if broker_refused => {
                    let outbox_path = format!("wallets/{wallet}/{account}/chains/{chain}/outbox");
                    return Err(solana_sign_approval_error(state, &outbox_path, id)
                        .unwrap_or_else(|| solana_confirm_err(&error)));
                }
                _ => return Err(solana_confirm_err(&error)),
            }
        };
        match outcome {
            bloom_solana_tx::signing::SolanaSignOutcome::ApprovalRequired {
                approval_id,
                ceremony_url,
                ceremony_expires_at_ms,
            } => {
                let outbox_path = format!("wallets/{wallet}/{account}/chains/{chain}/outbox");
                let challenge = serde_json::to_vec_pretty(&serde_json::json!({
                    "schema": "bloom.solana-approval-challenge/1",
                    "action_id": entry.staged.id,
                    "tx_id": entry.staged.id,
                    "wallet": wallet,
                    "chain": chain,
                    "approval_id": approval_id.as_str(),
                    "ceremony_url": ceremony_url,
                    "expiry_ms": ceremony_expires_at_ms,
                    "account_fingerprint": entry.staged.account_fingerprint,
                    "fee_payer": entry.staged.fee_payer,
                    "destination": entry.staged.destination,
                    "lamports": entry.staged.lamports,
                    "fee_lamports": entry.staged.fee_lamports,
                    "plan_path": format!("{outbox_path}/pending/{id}/plan.md"),
                    "retry_path": format!("{outbox_path}/pending/{id}/confirm"),
                    // Bloom signs and sends as soon as the owner approves;
                    // the retry path is a way to wait, not a required step.
                    "sends_on_approval": true,
                }))
                .map_err(|error| HandlerError::backend(error.to_string()))?;
                // A cancel that lands between Broker's prepare and this write
                // finds no challenge, so it cannot withdraw the ceremony; nor
                // can anyone after a write that fails for another reason.
                // Withdraw it here, or the owner keeps a live link for a
                // transfer nothing will send; unless an earlier confirm's
                // challenge still advertises this same ceremony, as a repeat
                // confirm gets back, which the owner can still approve.
                if let Err(error) = engine.outbox().write_approval_challenge(entry, &challenge) {
                    withdraw_unless_advertised(engine, entry, approval_id.as_str()).await;
                    return Err(solana_outbox_err(error));
                }
                self.spawn_solana_approval_completer(
                    engine,
                    wallet,
                    chain,
                    account,
                    &entry.staged,
                    approval_id.as_str(),
                    ceremony_expires_at_ms,
                );
                Ok(SolanaConfirm::ApprovalRequired { id: id.to_owned() })
            }
            bloom_solana_tx::signing::SolanaSignOutcome::Signed { .. } => {
                match engine.broadcast(wallet, id, now).await {
                    Ok(_) => {
                        engine
                            .outbox()
                            .clear_approval_challenge(entry)
                            .map_err(solana_outbox_err)?;
                        tracing::info!(wallet, chain, id, "solana_outbox.broadcast");
                        Ok(SolanaConfirm::Sent)
                    }
                    // Another confirm of the same entry (Bloom's own, on the
                    // owner's approval, or a second agent) took the
                    // broadcast between this one's sign and broadcast, or
                    // the entry was cancelled or swept meanwhile.
                    Err(bloom_solana_tx::engine::EngineError::Outbox(
                        bloom_solana_tx::outbox::OutboxError::StateMismatch { actual, .. },
                    )) => {
                        engine
                            .outbox()
                            .clear_approval_challenge(entry)
                            .map_err(solana_outbox_err)?;
                        self.solana_moved_answer(engine, wallet, id, actual).await
                    }
                    // A failure after the entry moved to `sent/` is recorded
                    // there by the engine, in `broadcast_error.json` (and the
                    // transition already cleared `approval_challenge.json`).
                    // The signed transaction may land, so this confirm
                    // answers as a later one would: with whether anything was
                    // submitted and not to stage it again, never with the bare
                    // RPC error, which reads like a clean refusal. A failure
                    // before the move leaves the entry in `pending/` with its
                    // challenge intact so the approval watcher retries.
                    Err(error) => {
                        if engine
                            .outbox()
                            .read_in_state(
                                wallet,
                                chain,
                                id,
                                bloom_solana_tx::outbox::SolanaOutboxState::Sent,
                            )
                            .is_ok()
                        {
                            return self.solana_sent_answer(engine, wallet, id).await;
                        }
                        Err(solana_confirm_err(&error))
                    }
                }
            }
        }
    }

    /// Whether a completer in this Machine is watching `approval_id` for the
    /// entry. The watch is in-memory, so after a restart none is until a
    /// confirm starts it again.
    pub(super) fn solana_approval_watched(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        approval_id: &str,
    ) -> bool {
        self.solana_completers
            .lock()
            .contains(&solana_completer_key(wallet, chain, id, approval_id))
    }

    /// Watch one Solana approval and confirm its entry the moment the Broker
    /// reports it active.
    ///
    /// Two clocks run here, and they end together. The message the owner
    /// approves is valid for about 150 blocks: roughly a minute on
    /// mainnet-beta, about 36 s on devnet. The ceremony closes when that
    /// blockhash is estimated to expire, and never after 90 s. The
    /// signing and broadcast that follow the owner's approval therefore
    /// cannot wait for an agent to notice the approval and write `confirm`
    /// again: by then the blockhash has often expired, and the owner is asked
    /// to approve the same transfer a second time. Bloom finishes the confirm
    /// itself, within one poll of the approval turning active, from the same
    /// code path a repeated `confirm` would run. Nothing here signs without
    /// that approval, and a repeated `confirm` meanwhile is harmless: signing
    /// is idempotent under the entry's lock.
    ///
    /// The completer stops when the ceremony ends, when the approval reaches
    /// a terminal state, when the entry leaves `pending/`, or when a later
    /// confirm replaced the ceremony it watches. It is in-memory state: a
    /// Machine restart ends every watch. A confirm of the entry while its
    /// approval still awaits the owner starts the watch again; one written
    /// after the owner approved signs and sends directly.
    #[allow(clippy::too_many_arguments)]
    fn spawn_solana_approval_completer(
        &self,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        wallet: &str,
        chain: &str,
        account: u32,
        staged: &bloom_solana_tx::types::StagedSolanaTransfer,
        approval_id: &str,
        ceremony_expires_at_ms: u64,
    ) {
        // Outside a Tokio runtime there is no one to run the watch; the
        // repeated `confirm` path still works as before.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // The ceremony's expiry, which is Bloom's estimate of the blockhash
        // expiry, plus the grace that covers the estimate falling short.
        let now = now_ms_u128();
        let deadline_ms =
            u128::from(ceremony_expires_at_ms).saturating_add(SOLANA_COMPLETER_GRACE_MS);
        if deadline_ms <= now {
            return;
        }
        let key = solana_completer_key(wallet, chain, &staged.id, approval_id);
        if !self.solana_completers.lock().insert(key.clone()) {
            return;
        }
        let remaining = (deadline_ms - now).min(u128::from(u64::MAX)) as u64;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(remaining);
        tracing::debug!(
            wallet,
            chain,
            id = %staged.id,
            approval_id,
            "solana_outbox.approval_watch_started"
        );
        let handler = self.clone();
        let engine = engine.clone();
        let wallet = wallet.to_owned();
        let chain = chain.to_owned();
        let id = staged.id.clone();
        let approval_id = approval_id.to_owned();
        // The key is released however the task ends, so a watch that
        // panicked or was dropped with its runtime neither keeps the
        // challenge promising a send nor blocks a confirm from re-arming it.
        let registration = SolanaWatchRegistration {
            completers: self.solana_completers.clone(),
            key,
        };
        runtime.spawn(async move {
            handler
                .complete_solana_approval(
                    &engine,
                    &wallet,
                    &chain,
                    account,
                    &id,
                    &approval_id,
                    deadline,
                    registration,
                )
                .await;
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_solana_approval(
        &self,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        wallet: &str,
        chain: &str,
        account: u32,
        id: &str,
        approval_id: &str,
        deadline: tokio::time::Instant,
        registration: SolanaWatchRegistration,
    ) {
        let reason = self
            .watch_solana_approval(engine, wallet, chain, account, id, approval_id, deadline)
            .await;
        // Unregister first: a confirm that records "retrying" after this
        // checks the watch again and replaces its own record, and one that
        // recorded before it is rewritten below. Either way none survives.
        drop(registration);
        let Some(reason) = reason else {
            return;
        };
        // A confirm that failed while this watch was retrying said "Bloom is
        // still trying". Once the watch has given up, that would leave an
        // agent waiting on nothing.
        let Ok(entry) = engine.outbox().read_in_state(
            wallet,
            chain,
            id,
            bloom_solana_tx::outbox::SolanaOutboxState::Pending,
        ) else {
            return;
        };
        let Some(last) = std::fs::read(entry.dir.join(CONFIRM_ERROR_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        else {
            return;
        };
        if last["kind"] != "retrying" {
            return;
        }
        let failure = last["error"].as_str().unwrap_or_default();
        // `error` of a `retrying` record is the bare failure; the promise to
        // keep trying is in its `next`, which this record replaces.
        record_confirm_error_with_kind(
            &entry.dir,
            id,
            "stopped",
            &format!("Bloom stopped trying to send this transfer: {reason}. Its last failure: {failure}"),
            "Nothing was sent. Write confirm again to see where the transfer stands now, or write cancel to discard it.".to_owned(),
        );
    }

    /// The watch itself. Returns why it ended without settling the entry
    /// (the window closed, the approval can no longer sign), or `None` when
    /// its own confirm decided the outcome or the entry moved on.
    #[allow(clippy::too_many_arguments)]
    async fn watch_solana_approval(
        &self,
        engine: &Arc<bloom_solana_tx::engine::SolanaTransferEngine>,
        wallet: &str,
        chain: &str,
        account: u32,
        id: &str,
        approval_id: &str,
        deadline: tokio::time::Instant,
    ) -> Option<String> {
        use bloom_broker_api::ApprovalLifecycleState as S;
        let mut recovery_tried = false;
        loop {
            tokio::time::sleep(SOLANA_APPROVAL_POLL).await;
            if tokio::time::Instant::now() >= deadline {
                tracing::info!(
                    wallet,
                    chain,
                    id,
                    reason = "ceremony or blockhash window closed",
                    "solana_outbox.approval_watch_ended"
                );
                return Some("its approval window closed".to_owned());
            }
            // The entry left `pending/` (sent by a repeated confirm, cancelled
            // or swept): nothing left to complete.
            let Ok(entry) = engine.outbox().read_in_state(
                wallet,
                chain,
                id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            ) else {
                return None;
            };
            // The challenge beside the entry names the ceremony being
            // watched. A later confirm that prepared a new one started its
            // own completer; this one must not sign under the old approval.
            let watched = std::fs::read(
                entry
                    .dir
                    .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE),
            )
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|challenge| challenge["approval_id"].as_str().map(str::to_owned));
            if watched.as_deref() != Some(approval_id) {
                return None;
            }
            let Ok(status) = self.approval_status_for_wallet(wallet, approval_id).await else {
                // Broker unreachable for the moment: the deadline bounds this.
                continue;
            };
            let has_recorded_sig = matches!(status.state, S::Exhausted)
                && engine
                    .outbox()
                    .recorded_signature(&entry)
                    .ok()
                    .flatten()
                    .is_some();
            match status.state {
                S::Prepared | S::AwaitingCeremony => continue,
                S::Active => {}
                S::Exhausted if has_recorded_sig => {}
                // Broker used the approval, yet Bloom holds no signature: the
                // sign's answer was lost. A confirm asks Broker again by the
                // transfer's operation id, which returns the signature it
                // made rather than signing anew, so Bloom writes that confirm
                // once, as an agent would. A refusal stops the watch.
                S::Exhausted if !recovery_tried => recovery_tried = true,
                state => {
                    tracing::info!(
                        wallet,
                        chain,
                        id,
                        state = ?state,
                        "solana_outbox.approval_watch_ended"
                    );
                    return Some(format!(
                        "its approval is {}",
                        format!("{state:?}").to_lowercase()
                    ));
                }
            }
            // The confirm an agent would write, written through the
            // router so it is journalled as a Machine effect and
            // refused while the journal is unavailable, like theirs.
            let router = self.router.read().clone();
            let Some((prefix, router)) =
                router.and_then(|(prefix, router)| Some((prefix, router.upgrade()?)))
            else {
                tracing::warn!(wallet, chain, id, "solana_outbox.send_on_approval_unrouted");
                return Some("Bloom could not route its own confirm".to_owned());
            };
            let Ok(confirm) = VfsPath::parse(&format!(
                "/{prefix}/{wallet}/{account}/chains/{chain}/outbox/pending/{id}/confirm"
            )) else {
                return None;
            };
            match router.write(&confirm, b"y").await {
                Ok(()) => {
                    tracing::info!(wallet, chain, id, "solana_outbox.sent_on_approval");
                }
                Err(HandlerError::ApprovalPending(_)) => {
                    tracing::warn!(
                        wallet,
                        chain,
                        id,
                        "solana_outbox.send_on_approval_needs_new_ceremony"
                    );
                }
                Err(error) if is_permanent_solana_confirm_error(&error) => {
                    tracing::warn!(
                        wallet,
                        chain,
                        id,
                        error = %error,
                        "solana_outbox.send_on_approval_permanent_failure"
                    );
                }
                // A transient failure that left the entry in `pending/` (an
                // RPC or Broker error before the move to `sent/`) is tried
                // again on the next poll. The loop's checks bound that: it
                // stops once the entry leaves `pending/`, the approval is no
                // longer active (unless a signature is already recorded), a
                // newer ceremony replaced it, or the deadline passes, so a
                // broadcast is never repeated.
                Err(error) => {
                    tracing::warn!(
                        wallet,
                        chain,
                        id,
                        error = %error,
                        "solana_outbox.send_on_approval_failed"
                    );
                    continue;
                }
            }
            return None;
        }
    }

    /// A pending entry (or, with `sent_ok`, a sent one) is actionable only
    /// when the path's account key staged it (`wallets/<w>/<n>/`); another
    /// account's entry is not found.
    fn require_staged_by(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        sender: &str,
        sent_ok: bool,
    ) -> Result<(), HandlerError> {
        let outbox = &self.tx_engine.outbox;
        // Cancel also acts on a broadcast entry, which the engine moves to
        // `sent/`; it is still addressed through `pending/`.
        let entry = match outbox.read_in_state(wallet, chain, id, OutboxState::Pending) {
            Err(OutboxError::StateMismatch { actual: "sent", .. }) if sent_ok => {
                outbox.read_in_state(wallet, chain, id, OutboxState::Sent)
            }
            other => other,
        }
        .map_err(outbox_err)?;
        if !entry.staged.from.eq_ignore_ascii_case(sender) {
            return Err(HandlerError::not_found(format!("outbox/pending/{id}")));
        }
        Ok(())
    }

    /// Stage `body` for `from` on `chain` and return the new entry's id.
    pub(super) async fn stage_from(
        &self,
        wallet: &str,
        chain: &str,
        from: alloy::primitives::Address,
        policy: &Policy,
        body: &str,
    ) -> Result<String, HandlerError> {
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{}'", chain)))?;
        let intent: RawIntent =
            intent_parser::parse(body).map_err(|e| HandlerError::invalid(e.to_string()))?;
        let staged = self
            .tx_engine
            .stage(
                self.write_permit()?,
                wallet,
                from,
                intent,
                &client,
                policy,
                Some(&self.address_book),
            )
            .await
            .map_err(tx_open_err)?;
        tracing::info!(wallet, chain, id = %staged.id, "outbox.staged");
        Ok(staged.id)
    }

    /// The EVM outbox write surface for one explicit sender. `from` is the
    /// address every new stage is built for; the key that later signs is
    /// resolved from that address by the transaction engine, so a stage from
    /// account 1 can never be signed by account 0. The pending controls are
    /// fenced to the same sender, so there is no unfenced outbox write.
    /// `account` is the mounted number a pending-approval error points back at.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn write_outbox_from(
        &self,
        wallet: &str,
        chain: &str,
        from: alloy::primitives::Address,
        policy: &Policy,
        rest: &[String],
        data: &[u8],
        account: u32,
    ) -> Result<(), HandlerError> {
        let scope = from.to_string();
        let outbox = format!("wallets/{wallet}/{account}/chains/{chain}/outbox");
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{}'", chain)))?;
        match rest {
            // outbox/new.tx — stage
            [s] if s == "new.tx" => {
                let body = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 intent"))?;
                self.stage_from(wallet, chain, from, policy, body)
                    .await
                    .map(drop)
            }
            // outbox/pending/<id>/confirm — broadcast
            [state, id, fname]
                if state == "pending" && (fname == "confirm" || fname == "confirm.override") =>
            {
                self.require_staged_by(wallet, chain, id, &scope, false)?;
                // Fix #9: confirm must have non-empty content. Quietly
                // accepting an empty body (the old behaviour) made every
                // empty `> confirm` a footgun that broadcast a tx.
                let confirm_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 confirm content"))?
                    .trim();
                if confirm_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "confirm requires non-empty content (e.g. 'y' or override token)",
                    ));
                }
                if confirm_text.eq_ignore_ascii_case("cancel") {
                    // Check the permit before clearing the last refusal, so a
                    // refused write leaves its recovery guidance in place.
                    let permit = self.write_permit()?;
                    let entry_dir = self
                        .tx_engine
                        .outbox
                        .read(wallet, chain, id)
                        .map_err(err_be)?
                        .dir;
                    clear_confirm_error(&entry_dir);
                    return self
                        .tx_engine
                        .discard_unsigned(permit, wallet, chain, id)
                        .await
                        .map_err(|error| {
                            let next = possibly_signed_next(&error, account, chain);
                            let error = err_be(error);
                            record_confirm_error(&entry_dir, wallet, id, &error, next);
                            error
                        });
                }
                let confirm_text = if fname == "confirm.override" {
                    policy.override_sentinel()
                } else {
                    first_confirm_line(confirm_text)
                };
                // A refusal is final, so it neither replaces nor records
                // recovery guidance.
                self.require_direct_confirm_allowed(wallet, account, chain, id)?;
                let entry_dir = self
                    .tx_engine
                    .outbox
                    .read(wallet, chain, id)
                    .map_err(err_be)?
                    .dir;
                clear_confirm_error(&entry_dir);
                let result = async {
                    self.require_outbox_petal_eligibility(wallet, chain, id)
                        .await?;
                    self.tx_engine
                        .confirm(
                            self.write_permit()?,
                            wallet,
                            chain,
                            id,
                            &client,
                            policy,
                            confirm_text,
                        )
                        .await
                        .map_err(|e| match e {
                            TxEngineError::ApprovalRequired(_) => approval_pending(&outbox, id),
                            // A policy warning stays a failure: it names `override`.
                            TxEngineError::ApprovalDenied(_) => {
                                HandlerError::Refused(e.to_string())
                            }
                            other => err_be(other),
                        })
                }
                .await;
                match result {
                    Ok(_staged) => Ok(()),
                    // A pending owner approval has its own projection,
                    // approval_challenge.json; anything else is recorded.
                    Err(error @ HandlerError::ApprovalPending(_)) => Err(error),
                    Err(error) => {
                        // A decline moved the entry to `failed/`: record the
                        // reason where it is now, so a mount can read it.
                        let entry_dir = self
                            .tx_engine
                            .outbox
                            .read(wallet, chain, id)
                            .map_or(entry_dir, |entry| entry.dir);
                        record_confirm_error(&entry_dir, wallet, id, &error, None);
                        Err(error)
                    }
                }
            }
            // outbox/pending/<id>/cancel — fire a self-send replacement.
            // Same content rules as confirm (fix #9 / #10).
            [state, id, fname] if state == "pending" && fname == "cancel" => {
                self.require_staged_by(wallet, chain, id, &scope, true)?;
                let cancel_text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 cancel content"))?
                    .trim();
                if cancel_text.is_empty() {
                    return Err(HandlerError::invalid(
                        "cancel requires non-empty content (e.g. 'y' or override token)",
                    ));
                }
                self.require_outbox_petal_eligibility_for_action(wallet, chain, id, true)
                    .await?;
                match self
                    .tx_engine
                    .cancel(self.write_permit()?, wallet, chain, id, &client, 10, policy)
                    .await
                {
                    Ok(_) => Ok(()),
                    // The cancellation waits on the owner; its challenge is
                    // projected wherever the entry now is (usually `sent/`).
                    Err(TxEngineError::ApprovalRequired(_)) => {
                        let state = self
                            .tx_engine
                            .outbox
                            .read(wallet, chain, id)
                            .map_or("pending", |entry| entry.state.dirname());
                        Err(HandlerError::ApprovalPending(format!(
                            "{outbox}/{state}/{id}/{APPROVAL_CHALLENGE_FILE}"
                        )))
                    }
                    Err(e @ TxEngineError::ApprovalDenied(_)) => {
                        Err(HandlerError::Refused(e.to_string()))
                    }
                    Err(other) => Err(err_be(other)),
                }
            }
            // outbox/pending/<id>/replace accepts only an exact EIP-1559 fee
            // pair. Any other body is refused before anything is recorded.
            [state, id, fname] if state == "pending" && fname == "replace" => {
                self.require_staged_by(wallet, chain, id, &scope, false)?;
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct FeeRepair {
                    max_fee_per_gas: String,
                    max_priority_fee_per_gas: String,
                }
                let request: FeeRepair =
                    serde_json::from_slice(data).map_err(|_| HandlerError::PermissionDenied)?;
                let fees = bloom_tx::Eip1559FeeOverrides::from_decimal_pair(
                    Some(&request.max_fee_per_gas),
                    Some(&request.max_priority_fee_per_gas),
                    client.spec().legacy_tx,
                )
                .map_err(err_be)?
                .expect("complete fee pair");
                self.require_direct_confirm_allowed(wallet, account, chain, id)?;
                self.require_outbox_petal_eligibility_for_action(wallet, chain, id, true)
                    .await?;
                self.tx_engine
                    .replace_fees(
                        self.write_permit()?,
                        wallet,
                        chain,
                        id,
                        &client,
                        fees,
                        policy,
                    )
                    .await
                    .map(|_| ())
                    .map_err(|error| match error {
                        TxEngineError::ApprovalRequired(_) => approval_pending(&outbox, id),
                        TxEngineError::ApprovalDenied(_) => {
                            HandlerError::Refused(error.to_string())
                        }
                        other => err_be(other),
                    })
            }
            _ => Err(HandlerError::PermissionDenied),
        }
    }
}
#[cfg(test)]
mod tests {
    /// A simulation the node refused to run is an invalid request, as a
    /// revert is: the agent must fix the endpoint or the request, and
    /// nothing was sent.
    #[test]
    fn a_failed_simulation_is_an_invalid_request() {
        use super::{HandlerError, TxEngineError, tx_open_err};

        for error in [
            TxEngineError::SimulationReverted {
                reason: "Too little received".into(),
            },
            TxEngineError::SimulationFailed {
                reason: "error code -32000: invalid project id".into(),
            },
        ] {
            let shown = error.to_string();
            match tx_open_err(error) {
                HandlerError::Invalid(message) => assert_eq!(message, shown),
                other => panic!("expected an invalid request, got {other:?}"),
            }
        }
    }

    /// A waiting change is a default-policy request's own only when it is the
    /// current policy with nothing but the request added: every other
    /// difference, in any field, makes it somebody else's.
    #[test]
    fn only_the_request_added_to_the_current_policy_is_its_own() {
        use super::adds_only;
        use bloom_broker_api::{CanonicalWalletPolicy, Digest32, PolicyDestination, Token};

        let destination = |address: &str| PolicyDestination {
            chain: Token::new("ethereum").unwrap(),
            destination: address.into(),
        };
        let kept = Digest32::from_bytes([1; 32]);
        let asked = Digest32::from_bytes([2; 32]);
        let current = CanonicalWalletPolicy {
            wallet_id: Token::new("main").unwrap(),
            maximum_approval_lifetime_ms: 60_000,
            allowed_petal_packages: vec![kept.clone()],
            allowed_destinations: vec![destination("0x01")],
            required_verifiers: Vec::new(),
            clear_signing: None,
        };
        let asked_destinations = [destination("0x02")];
        let own = |proposed: &CanonicalWalletPolicy| {
            adds_only(
                &current,
                proposed,
                std::slice::from_ref(&asked),
                &asked_destinations,
            )
        };
        let mut request = current.clone();
        request.allowed_petal_packages.push(asked.clone());
        request.allowed_destinations.push(destination("0x02"));
        assert!(own(&request));
        assert!(
            !own(&current),
            "a change that adds nothing is not the request"
        );

        let mut more = request.clone();
        more.allowed_petal_packages
            .push(Digest32::from_bytes([9; 32]));
        assert!(!own(&more), "another package");
        let mut more = request.clone();
        more.allowed_destinations.push(destination("0xdead"));
        assert!(!own(&more), "another destination");
        let mut removed = request.clone();
        removed
            .allowed_petal_packages
            .retain(|package| package != &kept);
        assert!(!own(&removed), "a package removed");
        let mut removed = request.clone();
        removed.allowed_destinations.remove(0);
        assert!(!own(&removed), "a destination removed");

        let mut longer = request.clone();
        longer.maximum_approval_lifetime_ms = u64::MAX;
        assert!(!own(&longer), "a lifetime nobody asked for");

        let mut other = request.clone();
        other.wallet_id = Token::new("other").unwrap();
        assert!(!own(&other), "another wallet");
        let mut other = request.clone();
        other
            .required_verifiers
            .push(bloom_broker_api::RequiredVerifier {
                verifier_id: Token::new("human").unwrap(),
                verifier_digest: Digest32::from_bytes([4; 32]),
            });
        assert!(!own(&other), "a verifier");
        let mut other = request.clone();
        other.clear_signing = Some(bloom_broker_api::LegacyClearSigningPolicy {
            catalog_id: Token::new("bloom").unwrap(),
            trusted_keys: Vec::new(),
            signature_threshold: 1,
            maximum_observation_age_ms: 60_000,
            opaque_exact_allowed: false,
            unlimited_allowance_allowed: false,
            verifier: bloom_broker_api::RequiredVerifier {
                verifier_id: Token::new("clear-signing").unwrap(),
                verifier_digest: Digest32::from_bytes([5; 32]),
            },
        });
        assert!(!own(&other), "clear-signing rules");
    }

    use super::*;
    use alloy::primitives::Address;
    use bloom_broker_api::{
        ActivationMode, ApprovalLifecycleState, ApprovalLimitState, ApprovalLimits,
        ApprovalPrepareRequest, ApprovalPrepareState, ApprovalPublicStatus, ApprovalRenewRequest,
        ApprovalSelector, ApprovalSubject, Base64UrlBytes, CanonicalWalletPolicy, CeremonyKind,
        CeremonyPublicStatus, CeremonyState, CredentialPublic, CryptoSuite, CustodyPrepareResponse,
        CustodyPrepareState, CustodyResult, DecimalU64, Digest32, KeyPublic, KeyRef, KeySpec,
        MachineBrokerRequest, MachineBrokerResponse, MachineBrokerService, OperationId,
        ProtocolError, ProtocolErrorCode, RequestNonce, RevocationState, RevokeRequest,
        SealedApprovalPrepareResponse, SealedApprovalTerms, ServiceFuture, SignedPolicySnapshot,
        Token, WalletAccountsPublic, WalletOperationRequest, WalletPublic, WalletSeedProfile,
    };
    use bloom_machine_client::{ProjectionFreshness, ProjectionVerification};
    use bloom_proto::AddressBook;

    /// A policy denial reads as `operation not permitted` and names its rule,
    /// whether it refuses the stage or the confirm.
    #[test]
    fn a_policy_denial_is_refused_with_its_rule() {
        let refused = tx_open_err(TxEngineError::PolicyDenied(
            "allowlists.recipients: 0xdead is not on the allowlist".into(),
        ));
        assert!(matches!(refused, HandlerError::Refused(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "operation not permitted: policy denied: allowlists.recipients: 0xdead is not on the allowlist"
        );
        let declined = tx_open_err(TxEngineError::ApprovalDenied(
            "the owner declined this request, or Bloom cancelled its approval; the staged transaction was discarded".into(),
        ));
        assert!(matches!(declined, HandlerError::Refused(_)), "{declined:?}");
        assert!(
            declined.to_string().contains("operation not permitted")
                && declined.to_string().contains("the owner declined"),
            "{declined}"
        );
    }
    use bloom_tx::outbox::Outbox;
    use bloom_tx::tx_engine::TxEngine;
    use std::sync::Mutex;

    #[test]
    fn wallet_directory_excludes_retired_policy_toml_surface() {
        let entries = WalletsHandler::wallet_dir_entries();
        assert!(entries.iter().any(|entry| entry.name == "policy.json"));
        assert!(!entries.iter().any(|entry| entry.name == "policy.toml"));
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        handler: WalletsHandler,
        wallet_name: String,
        wallet_addr: Address,
    }

    struct ApprovalBroker {
        requests: Mutex<Vec<MachineBrokerRequest>>,
        statuses: Mutex<Vec<ApprovalPublicStatus>>,
        ceremony_state: Mutex<CeremonyState>,
        ceremony_projection_mismatch: Mutex<bool>,
        prepare_id_mismatch: Mutex<bool>,
        prepare_response: SealedApprovalPrepareResponse,
        renew_response: SealedApprovalPrepareResponse,
    }

    struct RegistrationBroker {
        requests: Mutex<Vec<MachineBrokerRequest>>,
        state: Mutex<CeremonyState>,
        omit_ceremony_url: Mutex<bool>,
        status_error: Mutex<Option<ProtocolErrorCode>>,
        lose_recovery_prepare_response_once: Mutex<bool>,
        pause_status_once: Mutex<bool>,
        status_entered: tokio::sync::Notify,
        status_release: tokio::sync::Notify,
    }

    struct WalletAccountsBroker;

    impl MachineBrokerService for WalletAccountsBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                match request {
                    MachineBrokerRequest::WalletAccounts(request) => Ok(
                        MachineBrokerResponse::WalletAccounts(WalletAccountsPublic {
                            wallet_id: request.wallet_id,
                            seed_profile: WalletSeedProfile::Bip39MulticurveV1,
                            accounts: Vec::new(),
                        }),
                    ),
                    other => Err(ProtocolError::new(
                        ProtocolErrorCode::BackendUnsupported,
                        format!("unexpected request in wallet-accounts fixture: {other:?}"),
                    )),
                }
            })
        }
    }

    impl MachineBrokerService for RegistrationBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request.clone());
                let is_recovery = self
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|request| matches!(request, MachineBrokerRequest::RecoveryPrepare(_)));
                let kind = if is_recovery {
                    CeremonyKind::WalletRecovery
                } else {
                    CeremonyKind::WalletRegistration
                };
                let url = if is_recovery {
                    "https://recovery.example/ceremony/#cap=test"
                } else {
                    "http://localhost:18734/ceremony/registration-secret"
                };
                match request {
                    MachineBrokerRequest::WalletRegistrationPrepare(request) => Ok(
                        MachineBrokerResponse::WalletRegistrationPrepare(CustodyPrepareResponse {
                            ceremony_kind: CeremonyKind::WalletRegistration,
                            custody_operation_id: request.custody_operation_id,
                            state: CustodyPrepareState::AwaitingUser,
                            ceremony_url: "http://localhost:18734/ceremony/registration-secret"
                                .into(),
                            ceremony_expires_at_ms: DecimalU64::new(u64::MAX),
                            signer_contribution_digest: digest(61),
                        }),
                    ),
                    MachineBrokerRequest::RecoveryPrepare(request) => {
                        if std::mem::take(
                            &mut *self.lose_recovery_prepare_response_once.lock().unwrap(),
                        ) {
                            return Err(ProtocolError::new(
                                ProtocolErrorCode::ServiceUnavailable,
                                "recovery response lost after dispatch",
                            ));
                        }
                        Ok(MachineBrokerResponse::RecoveryPrepare(
                            CustodyPrepareResponse {
                                ceremony_kind: CeremonyKind::WalletRecovery,
                                custody_operation_id: request.custody_operation_id,
                                state: CustodyPrepareState::AwaitingUser,
                                ceremony_url: url.into(),
                                ceremony_expires_at_ms: DecimalU64::new(u64::MAX),
                                signer_contribution_digest: digest(61),
                            },
                        ))
                    }
                    MachineBrokerRequest::CeremonyStatus(request) => {
                        if let Some(code) = *self.status_error.lock().unwrap() {
                            return Err(ProtocolError::new(
                                code,
                                "registration status unavailable",
                            ));
                        }
                        let state = *self.state.lock().unwrap();
                        let omit_ceremony_url = *self.omit_ceremony_url.lock().unwrap();
                        if std::mem::take(&mut *self.pause_status_once.lock().unwrap()) {
                            self.status_entered.notify_one();
                            self.status_release.notified().await;
                        }
                        Ok(MachineBrokerResponse::CeremonyStatus(
                            CeremonyPublicStatus {
                                ceremony_id: digest(62),
                                ceremony_kind: kind,
                                operation_id: OperationId::new(request.id.as_str().to_owned())?,
                                state,
                                expires_at_ms: DecimalU64::new(u64::MAX),
                                ceremony_url: (state == CeremonyState::AwaitingUser
                                    && !omit_ceremony_url)
                                    .then(|| url.into()),
                                receipt_digest: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::CeremonyCancel(request) => {
                        *self.state.lock().unwrap() = CeremonyState::Cancelled;
                        Ok(MachineBrokerResponse::CeremonyCancel(
                            CeremonyPublicStatus {
                                ceremony_id: digest(62),
                                ceremony_kind: kind,
                                operation_id: OperationId::new(request.id.as_str().to_owned())?,
                                state: CeremonyState::Cancelled,
                                expires_at_ms: DecimalU64::new(u64::MAX),
                                ceremony_url: None,
                                receipt_digest: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::CustodyResult(request) => {
                        Ok(MachineBrokerResponse::CustodyResult(CustodyResult {
                            surface: Some(bloom_broker_api::CeremonySurfaceRef {
                                surface_id: bloom_broker_api::Token::new("local").unwrap(),
                                identity_digest: bloom_broker_api::Digest32::from_bytes([0; 32]),
                            }),
                            credential_authority_generation: Some(
                                bloom_broker_api::DecimalU64::new(0),
                            ),
                            ceremony_kind: kind,
                            custody_operation_id: request.operation_id,
                            public_status: *self.state.lock().unwrap(),
                            wallet_id: Some(token(if is_recovery { "lost" } else { "main" })),
                            public_key_refs: Vec::new(),
                            credential_summaries: Vec::new(),
                            initial_policy: None,
                            receipt_digest: digest(63),
                            encrypted_browser_result: None,
                            signer_key_id: token("signer-key"),
                            signer_signature: Base64UrlBytes::from_bytes(&[64; 64]),
                        }))
                    }
                    _ => Err(ProtocolError::new(
                        ProtocolErrorCode::UnknownMethod,
                        "unexpected registration request",
                    )),
                }
            })
        }
    }

    #[derive(Clone)]
    struct StaticProjection(WalletProjection);

    struct UnavailableProjection;

    struct NavigationOnlyProjection(WalletProjection);

    #[async_trait]
    impl WalletProjectionReader for NavigationOnlyProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }

        async fn get_wallet_authority(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "live account authority unavailable",
            ))
        }

        async fn get_wallet(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Ok(self.0.clone())
        }

        async fn get_wallet_navigation(
            &self,
            wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            if self.0.wallet.wallet_id == *wallet_id {
                Ok(self.0.clone())
            } else {
                Err(ProtocolError::new(
                    ProtocolErrorCode::BackendInvalidRequest,
                    format!("wallet {} not found", wallet_id.as_str()),
                ))
            }
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }
    }

    struct FailedProjection {
        code: ProtocolErrorCode,
        message: &'static str,
    }

    struct IntegrityFailureProjection(Arc<dyn WalletProjectionReader>);

    #[async_trait]
    impl WalletProjectionReader for IntegrityFailureProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "wallet projection identity is invalid",
            ))
        }

        async fn get_wallet(
            &self,
            wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            self.0.get_wallet(wallet_id).await
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            self.0.cached_wallets()
        }
    }

    #[async_trait]
    impl WalletProjectionReader for UnavailableProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "wallet projection edge unavailable",
            ))
        }

        async fn get_wallet(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "wallet projection edge unavailable",
            ))
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "wallet projection cache unavailable",
            ))
        }
    }

    #[async_trait]
    impl WalletProjectionReader for FailedProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(self.code, self.message))
        }

        async fn get_wallet(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(self.code, self.message))
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Err(ProtocolError::new(self.code, self.message))
        }
    }

    #[async_trait]
    impl WalletProjectionReader for StaticProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }

        async fn get_wallet(
            &self,
            wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            if self.0.wallet.wallet_id == *wallet_id {
                Ok(self.0.clone())
            } else {
                Err(ProtocolError::new(
                    ProtocolErrorCode::BackendInvalidRequest,
                    format!("wallet {} not found", wallet_id.as_str()),
                ))
            }
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }
    }

    /// Counts live authority reads so a test can tell a refresh happened.
    struct CountingProjection(WalletProjection, std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl WalletProjectionReader for CountingProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }

        async fn get_wallet(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Ok(self.0.clone())
        }

        async fn get_wallet_authority(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.0.clone())
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.clone()])
        }
    }

    fn static_projection_value(address: Address) -> WalletProjection {
        let wallet_id = token("alice");
        let key_ref = KeyRef {
            backend: token("local"),
            backend_instance: token("primary"),
            locator: "alice/root".into(),
            key_spec: KeySpec::Secp256k1,
            public_key_fingerprint: digest(70),
            derivation: None,
        };
        let canonical = serde_jcs::to_vec(&CanonicalWalletPolicy {
            clear_signing: None,
            wallet_id: wallet_id.clone(),
            maximum_approval_lifetime_ms: 300_000,
            allowed_petal_packages: Vec::new(),
            allowed_destinations: Vec::new(),
            required_verifiers: Vec::new(),
        })
        .unwrap();
        let policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&canonical).into());
        WalletProjection {
            wallet: WalletPublic {
                wallet_id: wallet_id.clone(),
                wallet_kind: token("local"),
                root_key_ref: Some(key_ref.clone()),
                key_refs: vec![key_ref.clone()],
                policy_version: DecimalU64::new(1),
                policy_digest: policy_digest.clone(),
                wallet_revocation_epoch: DecimalU64::new(0),
            },
            keys: vec![KeyPublic {
                key_ref,
                role: bloom_broker_api::KeyRole::WalletRoot,
                canonical_public_key: Base64UrlBytes::from_bytes(&[3; 33]),
                addresses: vec![format!("{address:#x}")],
                supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            }],
            credentials: Vec::<CredentialPublic>::new(),
            policy: SignedPolicySnapshot {
                wallet_id,
                version: DecimalU64::new(1),
                canonical_policy: Base64UrlBytes::from_bytes(&canonical),
                policy_digest,
                policy_signing_key_id: token("policy-key"),
                policy_verifying_key: Base64UrlBytes::from_bytes(&[4; 32]),
                signer_signature: Base64UrlBytes::from_bytes(&[5; 64]),
            },
            source_protocol: "bloom.machine-broker.v1".into(),
            response_digest: digest(71),
            observed_at_ms: 1,
            freshness: ProjectionFreshness::Fresh,
            accounts: bloom_machine_client::empty_wallet_accounts(
                bloom_broker_api::Token::new("alice").unwrap(),
            ),
            accounts_unavailable: None,
            verification: ProjectionVerification::AuthenticatedBroker,
        }
    }

    fn static_projection(address: Address) -> Arc<dyn WalletProjectionReader> {
        Arc::new(StaticProjection(static_projection_value(address)))
    }

    /// A BIP-39 projection: no signable root; the canonical initial EVM child
    /// `m/44'/60'/0'/0/0` is the primary key. The projection carries the
    /// wallet's cached account inventory, which is what the numbered tree
    /// renders from.
    fn bip39_projection(
        address: Address,
        accounts: Vec<bloom_broker_api::DerivedAccountPublic>,
    ) -> Arc<dyn WalletProjectionReader> {
        Arc::new(StaticProjection(bip39_projection_value(address, accounts)))
    }

    fn bip39_projection_value(
        address: Address,
        accounts: Vec<bloom_broker_api::DerivedAccountPublic>,
    ) -> WalletProjection {
        let wallet_id = token("alice");
        let key_ref = KeyRef {
            backend: token("local"),
            backend_instance: token("alice"),
            locator: "alice/evm-0".into(),
            key_spec: KeySpec::Secp256k1,
            public_key_fingerprint: digest(72),
            derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref: token("alice"),
                profile: bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                path: "m/44'/60'/0'/0/0".into(),
            }),
        };
        let canonical = serde_jcs::to_vec(&CanonicalWalletPolicy {
            clear_signing: None,
            wallet_id: wallet_id.clone(),
            maximum_approval_lifetime_ms: 300_000,
            allowed_petal_packages: Vec::new(),
            // The Solana destination the staging tests pay. Machine refuses
            // any other before staging, as Broker would at signing.
            allowed_destinations: vec![bloom_broker_api::PolicyDestination {
                chain: token("solana"),
                destination: bs58::encode([0xbbu8; 32]).into_string(),
            }],
            required_verifiers: Vec::new(),
        })
        .unwrap();
        let policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&canonical).into());
        WalletProjection {
            wallet: WalletPublic {
                wallet_id: wallet_id.clone(),
                wallet_kind: token("local"),
                root_key_ref: None,
                key_refs: vec![key_ref.clone()],
                policy_version: DecimalU64::new(1),
                policy_digest: policy_digest.clone(),
                wallet_revocation_epoch: DecimalU64::new(0),
            },
            keys: vec![KeyPublic {
                key_ref,
                role: bloom_broker_api::KeyRole::Derived,
                canonical_public_key: Base64UrlBytes::from_bytes(&[3; 33]),
                addresses: vec![format!("{address:#x}")],
                supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            }],
            credentials: Vec::<CredentialPublic>::new(),
            policy: SignedPolicySnapshot {
                wallet_id,
                version: DecimalU64::new(1),
                canonical_policy: Base64UrlBytes::from_bytes(&canonical),
                policy_digest,
                policy_signing_key_id: token("policy-key"),
                policy_verifying_key: Base64UrlBytes::from_bytes(&[4; 32]),
                signer_signature: Base64UrlBytes::from_bytes(&[5; 64]),
            },
            source_protocol: "bloom.machine-broker.v1".into(),
            response_digest: digest(73),
            observed_at_ms: 1,
            freshness: ProjectionFreshness::Fresh,
            accounts: bloom_broker_api::WalletAccountsPublic {
                wallet_id: bloom_broker_api::Token::new("alice").unwrap(),
                seed_profile: WalletSeedProfile::Bip39MulticurveV1,
                accounts,
            },
            accounts_unavailable: None,
            verification: ProjectionVerification::AuthenticatedBroker,
        }
    }

    /// One derived child as `wallet.accounts` projects it.
    fn derived_account(
        profile: bloom_broker_api::DerivationProfile,
        path: &str,
        seed: u8,
        address: &str,
    ) -> bloom_broker_api::DerivedAccountPublic {
        use bloom_broker_api::DerivationProfile as Profile;
        let (key_spec, encoding, spki, chain_family, caip2, address_encoding) = match profile {
            Profile::Bip44EvmSecp256k1V1 => (
                KeySpec::Secp256k1,
                bloom_broker_api::PublicKeyEncoding::Secp256k1SpkiDer,
                vec![seed; 88],
                "evm",
                "eip155:31337",
                bloom_broker_api::AddressEncoding::Hex0x,
            ),
            Profile::Bip44SolanaSlip10Ed25519V1 => {
                let mut spki = vec![
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                ];
                spki.extend_from_slice(&[seed; 32]);
                (
                    KeySpec::Ed25519,
                    bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
                    spki,
                    "solana",
                    "solana:test",
                    bloom_broker_api::AddressEncoding::Base58,
                )
            }
        };
        let fingerprint = Digest32::from_bytes(sha2::Sha256::digest(&spki).into());
        bloom_broker_api::DerivedAccountPublic {
            key_ref: KeyRef {
                backend: token("local"),
                backend_instance: token("alice"),
                locator: path.to_owned(),
                key_spec,
                public_key_fingerprint: fingerprint.clone(),
                derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                    wallet_seed_ref: token("alice"),
                    profile,
                    path: path.to_owned(),
                }),
            },
            wallet_seed_profile: WalletSeedProfile::Bip39MulticurveV1,
            derivation_profile: profile,
            path: path.to_owned(),
            canonical_public_key: Base64UrlBytes::from_bytes(&spki),
            public_key_encoding: encoding,
            public_key_fingerprint: fingerprint,
            supported_crypto_suites: profile.frozen_crypto_suites().to_vec(),
            chain_projections: vec![bloom_broker_api::ChainAccountProjection {
                chain_family: token(chain_family),
                caip2: caip2.into(),
                caip10: format!("{caip2}:{address}"),
                address: address.to_owned(),
                address_encoding,
            }],
            lifecycle: bloom_broker_api::AccountLifecycleState::Active,
        }
    }

    /// A Broker fake answering `wallet.accounts` with a fixed account list.
    struct AccountsBroker {
        accounts: Vec<bloom_broker_api::DerivedAccountPublic>,
    }

    impl MachineBrokerService for AccountsBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                match request {
                    MachineBrokerRequest::WalletAccounts(request) => Ok(
                        MachineBrokerResponse::WalletAccounts(WalletAccountsPublic {
                            wallet_id: request.wallet_id,
                            seed_profile: WalletSeedProfile::Bip39MulticurveV1,
                            accounts: self.accounts.clone(),
                        }),
                    ),
                    other => Err(ProtocolError::new(
                        ProtocolErrorCode::BackendUnsupported,
                        format!("unexpected request in accounts fixture: {other:?}"),
                    )),
                }
            })
        }
    }

    /// A Broker stub for account creation: prepares the multi-family
    /// ceremony, reports its status, and answers the completed receipt.
    struct CreationBroker {
        prepared: std::sync::Mutex<Option<bloom_broker_api::CustodyPrepareRequest>>,
        state: std::sync::Mutex<bloom_broker_api::CeremonyState>,
    }
    impl MachineBrokerService for CreationBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                match request {
                    MachineBrokerRequest::AccountAllocatePrepare(request) => {
                        *self.prepared.lock().unwrap() = Some(request.clone());
                        Ok(MachineBrokerResponse::AccountAllocatePrepare(
                            bloom_broker_api::CustodyPrepareResponse {
                                ceremony_kind: request.ceremony_kind,
                                custody_operation_id: request.custody_operation_id.clone(),
                                state: bloom_broker_api::CustodyPrepareState::AwaitingUser,
                                ceremony_url: "https://broker.test/ceremony/abc".into(),
                                ceremony_expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
                                signer_contribution_digest: digest(80),
                            },
                        ))
                    }
                    MachineBrokerRequest::CeremonyStatus(_) => {
                        let state = *self.state.lock().unwrap();
                        Ok(MachineBrokerResponse::CeremonyStatus(
                            bloom_broker_api::CeremonyPublicStatus {
                                ceremony_id: digest(81),
                                ceremony_kind: bloom_broker_api::CeremonyKind::AccountAllocate,
                                operation_id: bloom_broker_api::OperationId::from_bytes([9; 32]),
                                state,
                                expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
                                ceremony_url: Some("https://broker.test/ceremony/abc".into()),
                                receipt_digest: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::CustodyResult(_) => {
                        let evm = derived_account(
                            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                            "m/44'/60'/0'/0/2",
                            0x31,
                            "0x0000000000000000000000000000000000000042",
                        );
                        let solana = derived_account(
                            bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                            "m/44'/501'/2'/0'",
                            0x32,
                            &bs58::encode([0x32; 32]).into_string(),
                        );
                        let mut key_refs = Vec::new();
                        for account in [evm, solana] {
                            let mut key = account.key_ref.clone();
                            key.derivation =
                                Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                                    wallet_seed_ref: token("alice"),
                                    profile: account.derivation_profile,
                                    path: account.path.clone(),
                                });
                            key_refs.push(key);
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
                                ceremony_kind: bloom_broker_api::CeremonyKind::AccountAllocate,
                                custody_operation_id: bloom_broker_api::OperationId::from_bytes(
                                    [9; 32],
                                ),
                                public_status: bloom_broker_api::CeremonyState::Succeeded,
                                wallet_id: Some(token("alice")),
                                public_key_refs: key_refs,
                                credential_summaries: Vec::new(),
                                initial_policy: None,
                                receipt_digest: digest(82),
                                encrypted_browser_result: None,
                                signer_key_id: token("ceremony-key"),
                                signer_signature: Base64UrlBytes::from_bytes(&[6; 64]),
                            },
                        ))
                    }
                    other => Err(ProtocolError::new(
                        ProtocolErrorCode::BackendUnsupported,
                        format!("unexpected request in creation fixture: {other:?}"),
                    )),
                }
            })
        }
    }

    #[tokio::test]
    async fn account_creation_never_uses_a_display_only_policy() {
        let f = make_handler();
        let service = Arc::new(CreationBroker {
            prepared: std::sync::Mutex::new(None),
            state: std::sync::Mutex::new(bloom_broker_api::CeremonyState::AwaitingUser),
        });
        let mut handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(service.clone())));
        handler.wallet_projections = Some(Arc::new(NavigationOnlyProjection(
            bip39_projection_value(f.wallet_addr, vec![]),
        )));
        let error = handler
            .write(
                &vfs(format!("/{}/new", f.wallet_name)),
                br#"{"request_id":"fresh-policy"}"#,
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("live account authority unavailable"),
            "{error}"
        );
        assert!(service.prepared.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn account_creation_terminal_results_require_a_new_request_id() {
        use bloom_broker_api::CeremonyState;
        for (terminal, name) in [
            (CeremonyState::Failed, "failed"),
            (CeremonyState::Expired, "expired"),
            (CeremonyState::Cancelled, "cancelled"),
        ] {
            let f = make_handler();
            let service = Arc::new(CreationBroker {
                prepared: std::sync::Mutex::new(None),
                state: std::sync::Mutex::new(CeremonyState::AwaitingUser),
            });
            let mut handler = f
                .handler
                .with_broker(Some(MachineBrokerClient::new(service.clone())));
            handler.wallet_projections = Some(bip39_projection(f.wallet_addr, vec![]));
            let path = vfs(format!("/{}/new", f.wallet_name));
            handler
                .write(&path, br#"{"request_id":"first"}"#)
                .await
                .unwrap();
            let first_id = service
                .prepared
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .custody_operation_id
                .clone();
            *service.state.lock().unwrap() = terminal;
            let read = handler.read(&path).await.unwrap();
            let status: serde_json::Value = serde_json::from_slice(&read).unwrap();
            assert_eq!(status["requests"][0]["state"], name);
            assert!(status["requests"][0]["ceremony_url"].is_null());
            assert!(
                status["requests"][0]["retry"]
                    .as_str()
                    .unwrap()
                    .contains("new request_id")
            );
            // Terminal outcomes are durable, even when the remote status changes.
            *service.state.lock().unwrap() = CeremonyState::Succeeded;
            handler
                .write(&path, br#"{"request_id":"first"}"#)
                .await
                .unwrap();
            assert_eq!(handler.read(&path).await.unwrap(), read);
            assert_eq!(
                service
                    .prepared
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .custody_operation_id,
                first_id
            );
            handler
                .write(&path, br#"{"request_id":"second"}"#)
                .await
                .unwrap();
            assert_ne!(
                service
                    .prepared
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .custody_operation_id,
                first_id
            );
        }
    }

    #[tokio::test]
    async fn wallets_new_starts_one_multi_family_ceremony_and_reports_the_numbered_result() {
        use bloom_broker_api::DerivationProfile as Profile;
        let f = make_handler();
        let evm0 = bloom_proto::checksum_address(&f.wallet_addr);
        let accounts = vec![derived_account(
            Profile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &evm0,
        )];
        let shared_service = Arc::new(CreationBroker {
            prepared: std::sync::Mutex::new(None),
            state: std::sync::Mutex::new(bloom_broker_api::CeremonyState::AwaitingUser),
        });
        let broker = MachineBrokerClient::new(shared_service.clone());
        let mut handler = f.handler.with_broker(Some(broker));
        let projection = Arc::new(CountingProjection(
            bip39_projection_value(f.wallet_addr, accounts),
            Default::default(),
        ));
        handler.wallet_projections = Some(projection.clone());
        let authority_reads = || projection.1.load(std::sync::atomic::Ordering::SeqCst);
        let w = &f.wallet_name;

        // The write starts one ceremony and stores a pending request.
        handler
            .write(
                &vfs(format!("/{w}/new")),
                br#"{"request_id":"create-trading"}"#,
            )
            .await
            .unwrap();

        // Reading `new` while the ceremony is pending reports it truthfully.
        let status: serde_json::Value =
            serde_json::from_slice(&handler.read(&vfs(format!("/{w}/new"))).await.unwrap())
                .unwrap();
        assert_eq!(status["requests"][0]["state"], "pending");
        assert_eq!(status["requests"][0]["number"], serde_json::Value::Null);
        assert_eq!(
            status["requests"][0]["ceremony_url"],
            "https://broker.test/ceremony/abc"
        );

        // Family selection is no longer part of the request surface.
        let error = handler
            .write(
                &vfs(format!("/{w}/new")),
                br#"{"request_id":"create-trading","families":["solana"]}"#,
            )
            .await
            .unwrap_err();
        assert!(format!("{error:?}").contains("unknown field"), "{error:?}");

        // Once Signer commits, the same read derives the number from the
        // returned paths.
        *shared_service.state.lock().unwrap() = bloom_broker_api::CeremonyState::Succeeded;

        let reads_before = authority_reads();
        let status: serde_json::Value =
            serde_json::from_slice(&handler.read(&vfs(format!("/{w}/new"))).await.unwrap())
                .unwrap();
        assert_eq!(status["requests"][0]["state"], "created");
        assert_eq!(status["requests"][0]["number"], 2);
        assert_eq!(status["requests"][0]["already_created"], true);
        // Reporting the account refreshes the wallet projection, so a
        // navigation read straight after it cannot reuse a pre-ceremony view.
        assert_eq!(authority_reads(), reads_before + 1);

        // The prepared request carried the multi-family list and terms.
        let prepared = shared_service.prepared.lock().unwrap().clone().unwrap();
        assert_eq!(prepared.derivation_requests.len(), 2);
        let terms = prepared.account_terms.unwrap();
        assert_eq!(terms.derivations.len(), 2);

        // A retry with the same request id returns the same account without
        // allocating again.
        handler
            .write(
                &vfs(format!("/{w}/new")),
                br#"{"request_id":"create-trading"}"#,
            )
            .await
            .unwrap();
        let status: serde_json::Value =
            serde_json::from_slice(&handler.read(&vfs(format!("/{w}/new"))).await.unwrap())
                .unwrap();
        assert_eq!(status["requests"].as_array().unwrap().len(), 1);
        assert_eq!(status["requests"][0]["number"], 2);
    }
    fn vfs(path: String) -> VfsPath {
        VfsPath::parse(&path).unwrap()
    }

    #[tokio::test]
    async fn numbered_accounts_are_listed_read_and_scoped_to_their_keys() {
        use bloom_broker_api::DerivationProfile as Profile;
        let f = make_handler_with_chain(true);
        // Staged from account 0's key before the handler is rebuilt; the
        // outbox lives on disk, so the rebuilt handler sees it.
        seed_pending_with_created_ms(&f, "from-account-zero", 1_000);
        let evm0 = bloom_proto::checksum_address(&f.wallet_addr);
        let evm1 = bloom_proto::checksum_address(&Address::repeat_byte(0x22));
        let accounts = vec![
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0x10,
                &evm0,
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/0'/0'",
                0x20,
                &bs58::encode([0x20; 32]).into_string(),
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/1'/0'",
                0x21,
                &bs58::encode([0x21; 32]).into_string(),
            ),
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/1",
                0x11,
                &evm1,
            ),
        ];
        let broker = MachineBrokerClient::new(Arc::new(AccountsBroker {
            accounts: accounts.clone(),
        }));
        let mut handler = f.handler.with_broker(Some(broker));
        handler.wallet_projections = Some(bip39_projection(f.wallet_addr, accounts));
        let w = &f.wallet_name;

        // The wallet lists its numbers, and only its numbers.
        let names: Vec<String> = handler
            .list(&vfs(format!("/{w}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(names.contains(&"0".to_string()), "{names:?}");
        assert!(names.contains(&"1".to_string()), "{names:?}");
        assert!(!names.contains(&"2".to_string()), "{names:?}");
        handler.lookup(&vfs(format!("/{w}/1"))).await.unwrap();
        for absent in ["2", "01", "1a"] {
            assert!(
                matches!(
                    handler.lookup(&vfs(format!("/{w}/{absent}"))).await,
                    Err(HandlerError::NotFound(_))
                ),
                "{absent} must not resolve"
            );
        }

        // account.json carries both families with their paths and addresses.
        let one: serde_json::Value = serde_json::from_slice(
            &handler
                .read(&vfs(format!("/{w}/1/account.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(one["number"], 1);
        assert_eq!(one["evm"]["state"], "active");
        assert_eq!(one["evm"]["address"], evm1);
        assert_eq!(one["evm"]["path"], "m/44'/60'/0'/0/1");
        assert_eq!(one["solana"]["state"], "active");
        assert_eq!(
            one["solana"]["address"],
            bs58::encode([0x21; 32]).into_string()
        );
        assert_eq!(one["freshness"], "fresh");

        // accounts.json names each entry's number.
        let all: serde_json::Value = serde_json::from_slice(
            &handler
                .read(&vfs(format!("/{w}/accounts.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        let numbers: Vec<u64> = all["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["number"].as_u64().unwrap())
            .collect();
        assert_eq!(numbers, [0, 0, 1, 1]);

        // Chains under an account are the wallet's chains, re-rooted.
        let chains: Vec<String> = handler
            .list(&vfs(format!("/{w}/1/chains")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(chains.contains(&"anvil".to_string()), "{chains:?}");
        let leaves: Vec<String> = handler
            .list(&vfs(format!("/{w}/1/chains/anvil")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(leaves.contains(&"balance".to_string()) && leaves.contains(&"outbox".to_string()));

        // The pending entry staged from account 0's key is visible only there.
        let pending = |number: u32| vfs(format!("/{w}/{number}/chains/anvil/outbox/pending"));
        let zero_pending: Vec<String> = handler
            .list(&pending(0))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(zero_pending, ["from-account-zero"]);
        assert!(handler.list(&pending(1)).await.unwrap().is_empty());
        handler
            .lookup(&vfs(format!(
                "/{w}/0/chains/anvil/outbox/pending/from-account-zero"
            )))
            .await
            .unwrap();
        assert!(matches!(
            handler
                .lookup(&vfs(format!(
                    "/{w}/1/chains/anvil/outbox/pending/from-account-zero"
                )))
                .await,
            Err(HandlerError::NotFound(_))
        ));

        // Each account offers its own new.tx and, for its pending entries,
        // the writable controls.
        let new_tx = handler
            .lookup(&vfs(format!("/{w}/1/chains/anvil/outbox/new.tx")))
            .await
            .unwrap();
        assert_eq!(new_tx.mode, 0o644);
        let mismatch = handler
            .write(
                &vfs(format!("/{w}/1/chains/anvil/outbox/new.tx")),
                &serde_json::to_vec(&serde_json::json!({
                    "to": "0x0000000000000000000000000000000000000002",
                    "value": "0",
                    "account_fingerprint": "10".repeat(32),
                }))
                .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            mismatch.to_string().contains("intent names account"),
            "{mismatch:?}"
        );
        let controls: Vec<String> = handler
            .list(&vfs(format!(
                "/{w}/0/chains/anvil/outbox/pending/from-account-zero"
            )))
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.mode == 0o644)
            .map(|entry| entry.name)
            .collect();
        assert_eq!(
            controls,
            ["confirm", "confirm.override", "replace", "cancel"]
        );

        // Account 1 cannot act on an entry account 0 staged: the pending
        // controls fence on the staged sender before anything else runs.
        let confirm = |number: u32| {
            vfs(format!(
                "/{w}/{number}/chains/anvil/outbox/pending/from-account-zero/confirm"
            ))
        };
        assert!(matches!(
            handler.write(&confirm(1), b"y").await,
            Err(HandlerError::NotFound(_))
        ));
        // Account 0 passes the fence and reaches the engine, which fails on
        // this test's dead RPC endpoint rather than on the path.
        let through = handler.write(&confirm(0), b"y").await.unwrap_err();
        assert!(
            !matches!(
                through,
                HandlerError::NotFound(_) | HandlerError::Unsupported(_)
            ),
            "{through:?}"
        );
        // A stage under account 1 is built for account 1's address; here it
        // fails at the same dead endpoint, not at the path.
        let staged = handler
            .write(
                &vfs(format!("/{w}/1/chains/anvil/outbox/new.tx")),
                b"to = \"0x0000000000000000000000000000000000000002\"\nvalue = \"0\"\n",
            )
            .await
            .unwrap_err();
        assert!(
            !matches!(
                staged,
                HandlerError::NotFound(_) | HandlerError::Unsupported(_)
            ),
            "{staged:?}"
        );
    }

    /// A Solana entry seeded straight into the outbox under the given
    /// account identity, optionally moved to Failed (with Expired status,
    /// as the sweeper leaves swept entries).
    fn seed_solana_entry(
        outbox: &bloom_solana_tx::outbox::SolanaOutbox,
        id: &str,
        fingerprint: &str,
        address: &str,
        failed_expired: bool,
    ) {
        let staged = bloom_solana_tx::types::StagedSolanaTransfer {
            id: id.into(),
            wallet: "alice".into(),
            chain: "solana-devnet".into(),
            fee_payer: address.into(),
            account_fingerprint: Some(fingerprint.into()),
            account_derivation_path: Some("m/44'/501'/0'/0'".into()),
            destination: "DEST111111111111111111111111111111111111111".into(),
            lamports: 1_000_000,
            fee_lamports: 5_000,
            genesis_hash: "GENESIS111111111111111111111111111111111111".into(),
            blockhash: "BLOCKHASH111111111111111111111111111111111111".into(),
            last_valid_block_height: 100,
            message_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"m"),
            payload_digest_hex: "ab".repeat(32),
            signature: None,
            created_ms: 1,
            expires_ms: if failed_expired { 1 } else { 0 },
            status: if failed_expired {
                bloom_solana_tx::types::SolanaTxStatus::Expired
            } else {
                bloom_solana_tx::types::SolanaTxStatus::Pending
            },
        };
        outbox.write_pending(&staged, "plan").unwrap();
        if failed_expired {
            let entry = outbox
                .read_in_state(
                    "alice",
                    "solana-devnet",
                    id,
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending,
                )
                .unwrap();
            outbox
                .transition(&entry, bloom_solana_tx::outbox::SolanaOutboxState::Failed)
                .unwrap();
        }
    }

    /// Two BIP-39 accounts (0 and 1, both families) for the account fence
    /// tests. Account 0's EVM key is the fixture wallet address, so
    /// `seed_pending` entries belong to account 0.
    fn two_account_projection(f: &Fixture) -> (Arc<dyn WalletProjectionReader>, String, String) {
        use bloom_broker_api::DerivationProfile as Profile;
        let evm0 = bloom_proto::checksum_address(&f.wallet_addr);
        let evm1 = bloom_proto::checksum_address(&Address::repeat_byte(0x22));
        let accounts = vec![
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0x10,
                &evm0,
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/0'/0'",
                0x20,
                &bs58::encode([0x20u8; 32]).into_string(),
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/1'/0'",
                0x21,
                &bs58::encode([0x21u8; 32]).into_string(),
            ),
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/1",
                0x11,
                &evm1,
            ),
        ];
        (bip39_projection(f.wallet_addr, accounts), evm0, evm1)
    }

    /// Seed an EVM pending entry staged by an explicit sender address.
    fn seed_pending_from(f: &Fixture, id: &str, from: &str, created_ms: u128) {
        let mut staged = bloom_proto::StagedTx {
            id: id.into(),
            wallet: f.wallet_name.clone(),
            chain: "anvil".into(),
            chain_id: 31337,
            from: from.into(),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21000,
            max_fee_per_gas: Some("100".into()),
            max_priority_fee_per_gas: Some("10".into()),
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms,
            // Far in the future so expiry never trips during tests.
            expires_ms: u128::MAX,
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
        if from != bloom_proto::checksum_address(&f.wallet_addr) {
            staged.nonce = 7; // another sender's nonce space
        }
        f.handler
            .tx_engine
            .outbox
            .write_pending(&staged, "p")
            .unwrap();
    }

    /// The wallet contract (`docs/architecture/Wallet.md`): an account's
    /// outbox shows only the entries its key staged, so another account's
    /// pending entry is invisible under account 0 — list, lookup, and
    /// artifact reads all miss — while account 0's own entries behave
    /// normally.
    #[tokio::test]
    async fn account_zero_outbox_shows_only_its_own_evm_entries() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, evm1) = two_account_projection(&f);
        seed_pending_with_created_ms(&f, "from-account-zero", 1_000);
        seed_pending_from(&f, "from-account-one", &evm1, 2_000);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        let w = &f.wallet_name;

        let pending: Vec<String> = handler
            .list(&vfs(format!("/{w}/0/chains/anvil/outbox/pending")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(pending, ["from-account-zero"], "{pending:?}");

        // Lookup and reads of account 1's entry miss under account 0, for
        // the entry and its artifacts.
        for path in [
            format!("/{w}/0/chains/anvil/outbox/pending/from-account-one"),
            format!("/{w}/0/chains/anvil/outbox/pending/from-account-one/plan.md"),
        ] {
            assert!(
                matches!(
                    handler.lookup(&vfs(path.clone())).await,
                    Err(HandlerError::NotFound(_))
                ),
                "{path} must not resolve"
            );
        }
        // Reads miss too: the artifact read is NotFound (fenced), and a
        // read aimed at the entry directory itself is a type error.
        assert!(matches!(
            handler
                .read(&vfs(format!(
                    "/{w}/0/chains/anvil/outbox/pending/from-account-one/plan.md"
                )))
                .await,
            Err(HandlerError::NotFound(_))
        ));
        assert!(matches!(
            handler
                .read(&vfs(format!(
                    "/{w}/0/chains/anvil/outbox/pending/from-account-one"
                )))
                .await,
            Err(HandlerError::NotAFile(_))
        ));
        assert!(
            handler
                .list(&vfs(format!(
                    "/{w}/0/chains/anvil/outbox/pending/from-account-one"
                )))
                .await
                .is_err()
        );

        // Account 0's own entry resolves and reads.
        let entry = handler
            .lookup(&vfs(format!(
                "/{w}/0/chains/anvil/outbox/pending/from-account-zero"
            )))
            .await
            .unwrap();
        assert_eq!(entry.name, "from-account-zero");
        let plan = handler
            .read(&vfs(format!(
                "/{w}/0/chains/anvil/outbox/pending/from-account-zero/plan.md"
            )))
            .await
            .unwrap();
        assert_eq!(plan, b"p");

        // Account 1's own view shows its entry.
        let one: Vec<String> = handler
            .list(&vfs(format!("/{w}/1/chains/anvil/outbox/pending")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(one, ["from-account-one"]);
    }

    #[test]
    fn possibly_signed_recovery_commands_name_the_account() {
        for (evidence, command) in [
            (
                SigningEvidence::Cancel,
                "bloom wallet cancel w base tx-1 --account 3",
            ),
            (
                SigningEvidence::Batch {
                    ordered_refs: vec!["base:tx-1".into()],
                },
                "bloom wallet confirm-batch w --account 3 base:tx-1",
            ),
        ] {
            let error = TxEngineError::Outbox(OutboxError::PossiblySigned {
                wallet: "w".into(),
                id: "tx-1".into(),
                tx_hash: None,
                evidence,
            });
            let next = possibly_signed_next(&error, 3, "base").unwrap();
            assert!(next.contains(command), "{next}");
        }
    }

    /// Installed Petals: name, package hash, and whether it confirms its own
    /// outbox entries.
    struct ConfirmingPackages(Vec<(&'static str, String, bool)>);

    #[async_trait]
    impl AccountPetalMount for ConfirmingPackages {
        fn sessions(
            &self,
            _: &AccountPetalContext,
        ) -> Result<Vec<AccountSessionEntry>, HandlerError> {
            Ok(Vec::new())
        }
        async fn stop_session(
            &self,
            _: &AccountPetalContext,
            _: &str,
            _: &str,
        ) -> Result<(), HandlerError> {
            Ok(())
        }
        fn installed_package(&self, petal: &str) -> Option<String> {
            self.0
                .iter()
                .find(|(name, ..)| *name == petal)
                .map(|(_, hash, _)| hash.clone())
        }
        fn package_confirms_outbox(&self, package_hash: &str) -> Option<bool> {
            self.0
                .iter()
                .find(|(_, hash, _)| hash == package_hash)
                .map(|(.., confirms)| *confirms)
        }
    }

    /// A Petal that confirms its own entries rechecks its quote when it
    /// does; a direct confirm of its entry would skip that check. A Petal
    /// that only stages leaves the direct confirm to its agent.
    #[tokio::test]
    async fn direct_confirm_is_refused_only_for_self_confirming_petals() {
        let f = cancel_fixture();
        let w = &f.wallet_name;
        let seed = |id: &str, petal: &str, digest: &str| {
            let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
                "id": id, "wallet": w, "chain": "anvil", "chain_id": 31337,
                "from": bloom_proto::checksum_address(&f.wallet_addr),
                "to": "0x0000000000000000000000000000000000000002",
                "value_wei": "0", "data_hex": "0x", "gas_limit": 21000,
                "max_fee_per_gas": "100", "max_priority_fee_per_gas": "10",
                "nonce": 0, "policy_checks": [], "created_ms": 1,
                "expires_ms": 99999999999999u64, "status": "pending",
                "execution_origin": {
                    "petal_id": format!("petal:{petal}"), "petal_digest": digest,
                    "petal_version": "v1-package", "route_id": "r000001"
                }
            }))
            .unwrap();
            f.handler
                .tx_engine
                .outbox
                .write_pending(&staged, "# Plan\n\n## Confirm\nWrite `y` to `confirm`.\n")
                .unwrap();
        };
        let pendle = "ab".repeat(32);
        seed("0001-pendle", "pendle", &pendle);
        seed("0002-safe", "safe", &"cd".repeat(32));
        // Staged by an older Safe package before upgrade; Safe only stages.
        seed("0005-old-safe", "safe", &"12".repeat(32));
        // Staged by a Pendle package that an upgrade has since removed.
        seed("0003-old-pendle", "pendle", &"ef".repeat(32));
        // Its signing request was dispatched, so only a confirm can recover it.
        seed("0004-signing", "pendle", &pendle);
        let signing = f
            .handler
            .tx_engine
            .outbox
            .read(w, "anvil", "0004-signing")
            .unwrap();
        std::fs::write(
            signing.dir.join(bloom_tx::outbox::SIGNING_STATE_FILE),
            br#"{"sign_dispatched":true,"action_id":"31337:0004-signing:confirm"}"#,
        )
        .unwrap();
        f.handler
            .set_account_petals(Arc::new(ConfirmingPackages(vec![
                ("pendle", pendle.clone(), true),
                ("safe", "cd".repeat(32), false),
            ])));
        let control =
            |id: &str, file: &str| vfs(format!("/{w}/0/chains/anvil/outbox/pending/{id}/{file}"));
        let plan = async |id: &str| {
            String::from_utf8(f.handler.read(&control(id, "plan.md")).await.unwrap()).unwrap()
        };

        let fees = br#"{"max_fee_per_gas":"1000","max_priority_fee_per_gas":"100"}"#;
        for (id, file, body, says) in [
            ("0001-pendle", "confirm", &b"y"[..], "confirms it itself"),
            (
                "0001-pendle",
                "confirm.override",
                b"y",
                "confirms it itself",
            ),
            ("0001-pendle", "replace", fees, "confirms it itself"),
            ("0003-old-pendle", "confirm", b"y", "can no longer confirm"),
        ] {
            let refused = f.handler.write(&control(id, file), body).await.unwrap_err();
            // The batch service admits a child through the same fence.
            let batch = f
                .handler
                .require_outbox_account(w, 0, "anvil", id)
                .await
                .unwrap_err();
            let full = format!("wallets/{w}/0/chains/anvil/outbox/pending/{id}/confirm");
            for refused in [refused, batch] {
                assert!(
                    matches!(&refused, HandlerError::Refused(reason)
                        if reason.contains(says)
                            && reason.contains("petals/pendle/")
                            && reason.contains(&full)),
                    "{id}/{file}: {refused:?}"
                );
            }
            let entry = f.handler.tx_engine.outbox.read(w, "anvil", id).unwrap();
            assert!(
                !entry.dir.join(CONFIRM_ERROR_FILE).exists(),
                "a refusal records no retry guidance"
            );
            // Its plan names the Petal instead of the refused write.
            let plan = plan(id).await;
            assert!(plan.contains(says) && !plan.contains("Write `y`"), "{plan}");
        }
        for id in ["0002-safe", "0005-old-safe", "0004-signing"] {
            assert!(plan(id).await.contains("Write `y` to `confirm`."));
            f.handler
                .require_outbox_account(w, 0, "anvil", id)
                .await
                .unwrap();
            let allowed = f.handler.write(&control(id, "confirm"), b"y").await;
            assert!(
                !matches!(allowed, Err(HandlerError::Refused(_))),
                "{id} keeps the direct confirm: {allowed:?}"
            );
        }
        f.handler
            .write(&control("0001-pendle", "confirm"), b"cancel")
            .await
            .unwrap();
        assert!(
            f.handler
                .tx_engine
                .outbox
                .read(w, "anvil", "0001-pendle")
                .is_ok_and(|entry| entry.state != OutboxState::Pending),
            "cancel discards the self-confirming Petal's entry"
        );
    }

    #[tokio::test]
    async fn batch_account_fence_checks_sender_and_allows_sent_recovery() {
        let f = make_handler_with_chain(true);
        let (projection, _, evm1) = two_account_projection(&f);
        seed_pending_from(&f, "from-account-one", &evm1, 2_000);
        let handler = f.handler.clone().with_projection_reader(projection);
        let w = &f.wallet_name;
        for sent in [false, true] {
            if sent {
                let entry = handler
                    .tx_engine
                    .outbox
                    .read(w, "anvil", "from-account-one")
                    .unwrap();
                handler
                    .tx_engine
                    .outbox
                    .transition(&entry, OutboxState::Sent)
                    .unwrap();
            }
            handler
                .require_outbox_account(w, 1, "anvil", "from-account-one")
                .await
                .unwrap();
            assert!(matches!(
                handler
                    .require_outbox_account(w, 0, "anvil", "from-account-one")
                    .await,
                Err(HandlerError::NotFound(_))
            ));
        }
    }

    /// The S4 regression: a write under account 0 to `confirm`,
    /// `confirm.override`, `replace`, or `cancel` on another account's
    /// entry returns NotFound and issues no Broker request of any kind —
    /// the old code returned a denial-shaped error while preparing the
    /// approval that later settled that transfer. `prepare_write_open` on
    /// the override sink is fenced by the same rule. Account 0's own entry
    /// still reaches the Broker signing route (which the recording fake
    /// refuses), proving both that the fence is account-scoped and that the
    /// empty request log for account 1 is observed, not vacuous.
    #[tokio::test]
    async fn account_zero_controls_cannot_touch_account_one_evm_entries() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, evm1) = two_account_projection(&f);
        seed_pending_from(
            &f,
            "from-account-zero",
            &bloom_proto::checksum_address(&f.wallet_addr),
            1_000,
        );
        seed_pending_from(&f, "from-account-one", &evm1, 2_000);
        let broker = approval_broker(Vec::new());
        // The engine checks the write permit against the outbox's home, so
        // the permit covers the directory the seeded outbox lives in.
        let mut handler = f.handler.clone().with_home_write_permit(Arc::new(
            HomeWritePermit::acquire(&bloom_proto::HomeDir::at(f._tmp.path())).unwrap(),
        ));
        handler.wallet_projections = Some(projection);
        handler.broker = Some(MachineBrokerClient::new(broker.clone()));
        // Route EVM confirms through the production Machine→Broker signing
        // path so the recorder sees any approval a control would prepare.
        handler.tx_engine =
            TxEngine::new(Outbox::new(f._tmp.path().join("outbox")).unwrap(), 60_000)
                .with_triad_signing(
                    MachineBrokerClient::new(broker.clone()),
                    bloom_broker_api::ProvenanceCatalog {
                        schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
                        records: vec![bloom_broker_api::ProvenanceRecord {
                            subject: bloom_broker_api::ProvenanceSubject::System {
                                component_id: bloom_broker_api::Token::new("bloom-machine")
                                    .unwrap(),
                                operation_class: bloom_broker_api::Token::new(
                                    "transaction.confirm",
                                )
                                .unwrap(),
                            },
                            publisher: bloom_broker_api::Token::new("bloom-installer").unwrap(),
                            petal_lineage: None,
                            operation_classes: vec![bloom_broker_api::ProvenanceOperationClass {
                                operation_class: bloom_broker_api::Token::new(
                                    "transaction.confirm",
                                )
                                .unwrap(),
                                fee_asset: Some(bloom_broker_api::ProvenanceFeeAsset {
                                    chain: bloom_broker_api::Token::new("ethereum").unwrap(),
                                    asset: "native".into(),
                                }),
                            }],
                            installer_key_id: bloom_broker_api::Token::new("installer-key")
                                .unwrap(),
                            installer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(
                                &[11; 64],
                            ),
                        }],
                    },
                )
                .unwrap();
        let w = &f.wallet_name;

        for control in ["confirm", "confirm.override", "replace", "cancel"] {
            let path = vfs(format!(
                "/{w}/0/chains/anvil/outbox/pending/from-account-one/{control}"
            ));
            let body: &[u8] = if control == "replace" {
                br#"to = "0x0000000000000000000000000000000000000002"
value = "0""#
            } else {
                b"y"
            };
            let result = handler.write(&path, body).await;
            assert!(
                matches!(result, Err(HandlerError::NotFound(_))),
                "{control} on another account's entry must be NotFound, got {result:?}"
            );
            // The override write-open is the approval-preparing half of
            // confirm.override; it must miss the same way.
            if control == "confirm.override" {
                let opened = handler
                    .prepare_write_open(&vfs(format!(
                        "/{w}/0/chains/anvil/outbox/pending/from-account-one/confirm.override"
                    )))
                    .await;
                assert!(
                    matches!(opened, Err(HandlerError::NotFound(_))),
                    "write-open on another account's entry must be NotFound, got {opened:?}"
                );
            }
        }
        assert!(
            broker.requests.lock().unwrap().is_empty(),
            "no Broker request may be issued for another account's entry: {:?}",
            broker.requests.lock().unwrap()
        );

        // Account 0's own entry passes the fence and reaches the engine.
        let own = handler
            .write(
                &vfs(format!(
                    "/{w}/0/chains/anvil/outbox/pending/from-account-zero/confirm"
                )),
                b"y",
            )
            .await
            .unwrap_err();
        assert!(
            !matches!(own, HandlerError::NotFound(_)),
            "account 0's own confirm must not be fenced off: {own:?}"
        );
        // The recorder is live: the same control on account 0's own entry
        // enters the Machine→Broker signing route (this fake refuses its
        // first call), so the empty log above is a real observation.
        assert!(
            !broker.requests.lock().unwrap().is_empty(),
            "account 0's own confirm must reach the Broker signing route: {own:?}"
        );
    }

    /// `latest` is scoped: another account's newer pending entry never
    /// pulls account 0's `latest`, which stays on account 0's newest (or
    /// disappears when account 0 has none). Account 1 resolves its own
    /// newest.
    #[tokio::test]
    async fn outbox_latest_is_scoped_to_its_account() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, evm1) = two_account_projection(&f);
        let w = &f.wallet_name;

        // Only account 1 has a pending entry: account 0 has no latest.
        seed_pending_from(&f, "from-account-one", &evm1, 9_000);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection.clone());
        assert!(
            !handler
                .list(&vfs(format!("/{w}/0/chains/anvil/outbox")))
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.name == "latest"),
            "another account's entry must not advertise account 0's latest"
        );
        assert!(matches!(
            handler
                .lookup(&vfs(format!("/{w}/0/chains/anvil/outbox/latest")))
                .await,
            Err(HandlerError::NotFound(_))
        ));

        // Account 0's older entry becomes visible: account 0's latest
        // points at it even though account 1's is newer.
        seed_pending_from(
            &f,
            "from-account-zero",
            &bloom_proto::checksum_address(&f.wallet_addr),
            1_000,
        );
        let listed = handler
            .list(&vfs(format!("/{w}/0/chains/anvil/outbox")))
            .await
            .unwrap();
        assert_eq!(
            listed
                .iter()
                .find(|entry| entry.name == "latest")
                .and_then(|entry| entry.link_target.as_deref()),
            Some("pending/from-account-zero"),
            "{listed:?}"
        );
        assert_eq!(
            handler
                .lookup(&vfs(format!("/{w}/0/chains/anvil/outbox/latest")))
                .await
                .unwrap()
                .link_target
                .as_deref(),
            Some("pending/from-account-zero")
        );

        // Account 1 resolves its own newest.
        assert_eq!(
            handler
                .lookup(&vfs(format!("/{w}/1/chains/anvil/outbox/latest")))
                .await
                .unwrap()
                .link_target
                .as_deref(),
            Some("pending/from-account-one")
        );
    }

    /// A Solana outbox shows only its account's entries: another account's
    /// pending entry is invisible, its controls miss, and `restage` on a
    /// Failed+Expired entry is advertised exactly for the entries the
    /// account can see.
    #[tokio::test]
    async fn solana_outbox_is_scoped_to_its_account() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        // Account fingerprints as the fixture projects them.
        use sha2::Digest as _;
        let fp0 = {
            let mut spki = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            spki.extend_from_slice(&[0x20; 32]);
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into())
                .as_str()
                .to_owned()
        };
        let fp1 = {
            let mut spki = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            spki.extend_from_slice(&[0x21; 32]);
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into())
                .as_str()
                .to_owned()
        };
        let (engine, outbox) = solana_engine_fixture(&f._tmp);
        let sol0 = bs58::encode([0x20; 32]).into_string();
        let sol1 = bs58::encode([0x21; 32]).into_string();
        seed_solana_entry(&outbox, "sol-zero", &fp0, &sol0, false);
        seed_solana_entry(&outbox, "sol-one", &fp1, &sol1, false);
        seed_solana_entry(&outbox, "sol-zero-expired", &fp0, &sol0, true);
        seed_solana_entry(&outbox, "sol-one-expired", &fp1, &sol1, true);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        handler.broker = Some(MachineBrokerClient::new(Arc::new(StubBroker)));
        handler = handler.with_solana(std::collections::BTreeMap::from([(
            "solana-devnet".to_string(),
            std::sync::Arc::new(engine),
        )]));
        let w = &f.wallet_name;

        // Its sinks read as its README, whose body the Solana parser takes.
        for sink in ["send.tx", "new.tx"] {
            let text = handler
                .read(&vfs(format!("/{w}/0/chains/solana-devnet/outbox/{sink}")))
                .await
                .unwrap();
            assert_eq!(text, include_bytes!("../docs/outbox-solana.md"));
        }

        // Account 0 lists only its own entries, in both states.
        let pending: Vec<String> = handler
            .list(&vfs(format!("/{w}/0/chains/solana-devnet/outbox/pending")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(pending, ["sol-zero"], "{pending:?}");
        let failed: Vec<String> = handler
            .list(&vfs(format!("/{w}/0/chains/solana-devnet/outbox/failed")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(failed, ["sol-zero-expired"], "{failed:?}");

        // Another account's entries miss lookups and controls under
        // account 0, including the restage recovery sink.
        for path in [
            format!("/{w}/0/chains/solana-devnet/outbox/pending/sol-one"),
            format!("/{w}/0/chains/solana-devnet/outbox/pending/sol-one/confirm"),
            format!("/{w}/0/chains/solana-devnet/outbox/pending/sol-one/cancel"),
            format!("/{w}/0/chains/solana-devnet/outbox/failed/sol-one-expired/restage"),
        ] {
            let result = handler.lookup(&vfs(path.clone())).await;
            assert!(
                matches!(result, Err(HandlerError::NotFound(_))),
                "{path} must not resolve under account 0, got {result:?}"
            );
        }
        assert!(matches!(
            handler
                .write(
                    &vfs(format!(
                        "/{w}/0/chains/solana-devnet/outbox/pending/sol-one/confirm"
                    )),
                    b"y",
                )
                .await,
            Err(HandlerError::NotFound(_))
        ));
        assert!(matches!(
            handler
                .write(
                    &vfs(format!(
                        "/{w}/0/chains/solana-devnet/outbox/failed/sol-one-expired/restage"
                    )),
                    b"y",
                )
                .await,
            Err(HandlerError::NotFound(_))
        ));

        // Each account's expired entry advertises restage under its own
        // account.
        let one_failed: Vec<String> = handler
            .list(&vfs(format!("/{w}/1/chains/solana-devnet/outbox/failed")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(one_failed, ["sol-one-expired"], "{one_failed:?}");
        for path in [
            format!("/{w}/0/chains/solana-devnet/outbox/failed/sol-zero-expired"),
            format!("/{w}/1/chains/solana-devnet/outbox/failed/sol-one-expired"),
        ] {
            let names: Vec<String> = handler
                .list(&vfs(path.clone()))
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            assert!(
                names.contains(&"restage".to_string()),
                "{path} must advertise restage: {names:?}"
            );
            // What the listing advertises must resolve, or a mounted
            // `echo y > …/restage` dies at lookup before reaching the sink.
            let sink = handler
                .lookup(&vfs(format!("{path}/restage")))
                .await
                .unwrap();
            assert_eq!(sink.mode, 0o644, "{path}/restage must be writable");
        }

        // `cancel` written to confirm discards the entry; it never signs.
        handler
            .write(
                &vfs(format!(
                    "/{w}/0/chains/solana-devnet/outbox/pending/sol-zero/confirm"
                )),
                b"cancel\n",
            )
            .await
            .unwrap();
        let names = |state: &'static str| {
            let handler = handler.clone();
            async move {
                handler
                    .list(&vfs(format!("/{w}/0/chains/solana-devnet/outbox/{state}")))
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect::<Vec<String>>()
            }
        };
        assert!(names("pending").await.is_empty());
        assert!(names("failed").await.contains(&"sol-zero".to_string()));
    }

    /// A crash after the move to `failed/` but before the intent rewrite
    /// leaves `pending` on disk. The mounted `intent.json` must report the
    /// same `expired` status the outbox uses to offer `restage`.
    #[tokio::test]
    async fn interrupted_solana_failure_serves_the_projected_status() {
        use bloom_solana_tx::outbox::SolanaOutboxState;
        use bloom_solana_tx::types::{SolanaTxStatus, StagedSolanaTransfer};
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        use sha2::Digest as _;
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0x20; 32]);
        let fp0 = bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into())
            .as_str()
            .to_owned();
        let (engine, outbox) = solana_engine_fixture(&f._tmp);
        seed_solana_entry(
            &outbox,
            "sol-crash",
            &fp0,
            &bs58::encode([0x20; 32]).into_string(),
            false,
        );
        let mut entry = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "sol-crash",
                SolanaOutboxState::Pending,
            )
            .unwrap();
        entry.staged.status = SolanaTxStatus::Expired;
        // Move without the follow-up rewrite_intent, as a crash would.
        let failed_dir = outbox
            .transition(&entry, SolanaOutboxState::Failed)
            .unwrap();
        let on_disk: StagedSolanaTransfer =
            serde_json::from_slice(&std::fs::read(failed_dir.join("intent.json")).unwrap())
                .unwrap();
        assert_eq!(on_disk.status, SolanaTxStatus::Pending);

        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        handler.broker = Some(MachineBrokerClient::new(Arc::new(StubBroker)));
        handler = handler.with_solana(std::collections::BTreeMap::from([(
            "solana-devnet".to_string(),
            std::sync::Arc::new(engine),
        )]));
        let w = &f.wallet_name;
        let served: StagedSolanaTransfer = serde_json::from_slice(
            &handler
                .read(&vfs(format!(
                    "/{w}/0/chains/solana-devnet/outbox/failed/sol-crash/intent.json"
                )))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(served.status, SolanaTxStatus::Expired);
        assert_eq!(served.signature, None);
    }

    /// GETATTR must never render an expired entry's write-only `restage`
    /// sink: the read fails NotFound and mounted agents see it as missing.
    #[test]
    fn failed_restage_sink_is_never_rendered() {
        let f = make_handler_with_chain(true);
        let w = &f.wallet_name;
        for chain in ["anvil", "solana-local"] {
            let p = vfs(format!("/{w}/0/chains/{chain}/outbox/failed/e1/restage"));
            assert!(f.handler.is_read_side_effecting(&p), "{chain}");
            assert!(!f.handler.is_async_write_command(&p), "{chain}");
        }
        let doc = vfs(format!("/{w}/0/chains/anvil/outbox/failed/e1/restage.md"));
        assert!(!f.handler.is_read_side_effecting(&doc));
    }

    /// Account 0's Solana `new.tx` is pinned to account 0: a body
    /// fingerprint naming another account is refused and nothing stages.
    #[tokio::test]
    async fn solana_new_tx_refuses_another_accounts_fingerprint() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        use sha2::Digest as _;
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0x21; 32]);
        let fp1 = bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into())
            .as_str()
            .to_owned();
        let (engine, outbox) = solana_engine_fixture(&f._tmp);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        handler = handler.with_solana(std::collections::BTreeMap::from([(
            "solana-devnet".to_string(),
            std::sync::Arc::new(engine),
        )]));
        let w = &f.wallet_name;

        let error = handler
            .write(
                &vfs(format!("/{w}/0/chains/solana-devnet/outbox/new.tx")),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000u64, "test_network": true,
                    "account_fingerprint": fp1,
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("intent names account"),
            "{error:?}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty(),
            "nothing may stage under account 0"
        );
    }

    /// Hole 3: with account 0's Solana key retired and account 1 active,
    /// staging under account 0 must fail — never fall back to the lone
    /// active child. Account 0's history stays visible through its retired
    /// key's fence; only spending fails.
    #[tokio::test]
    async fn retired_account_zero_solana_never_falls_back_to_account_one() {
        let f = make_handler_with_chain(true);
        use bloom_broker_api::DerivationProfile as Profile;
        let mut accounts = vec![
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0x10,
                &bloom_proto::checksum_address(&f.wallet_addr),
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/0'/0'",
                0x20,
                &bs58::encode([0x20u8; 32]).into_string(),
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/1'/0'",
                0x21,
                &bs58::encode([0x21u8; 32]).into_string(),
            ),
        ];
        accounts[1].lifecycle = bloom_broker_api::AccountLifecycleState::Retired;
        let projection = bip39_projection(f.wallet_addr, accounts);
        let (engine, outbox) = solana_engine_fixture(&f._tmp);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        handler = handler.with_solana(std::collections::BTreeMap::from([(
            "solana-devnet".to_string(),
            std::sync::Arc::new(engine),
        )]));
        let w = &f.wallet_name;

        let error = handler
            .write(
                &vfs(format!("/{w}/0/chains/solana-devnet/outbox/new.tx")),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000u64, "test_network": true,
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, HandlerError::NotFound(_)),
            "staging must fail without an active account-0 Solana key: {error:?}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty(),
            "nothing may stage, least of all from account 1"
        );

        // Account 1's key was never used: its entry list is empty and its
        // address never appears as a fee payer anywhere.
        let one_pending = handler
            .list(&vfs(format!("/{w}/1/chains/solana-devnet/outbox/pending")))
            .await
            .unwrap();
        assert!(one_pending.is_empty());
    }

    /// Hole 4: the nonce-conflict view is account 0's, so another
    /// account's outbox nonce never mixes into it.
    #[tokio::test]
    async fn nonce_conflicts_ignores_account_one_outbox_entries() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, evm1) = two_account_projection(&f);
        seed_pending_from(&f, "from-account-one", &evm1, 1_000);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        let w = &f.wallet_name;

        let body = handler
            .read(&vfs(format!("/{w}/0/chains/anvil/nonce_conflicts.json")))
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value["outbox_pending_nonces"],
            serde_json::json!([]),
            "another account's outbox nonce must not appear at wallet level"
        );

        // Account 0's own nonce still shows.
        seed_pending_with_created_ms(&f, "from-account-zero", 2_000);
        let body = handler
            .read(&vfs(format!("/{w}/0/chains/anvil/nonce_conflicts.json")))
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["outbox_pending_nonces"], serde_json::json!([0]));
    }

    /// Seed an EVM sent entry staged by `from` at `nonce` with `tx_hash`.
    fn seed_sent_from(f: &Fixture, id: &str, from: &str, nonce: u64, tx_hash: &str) {
        seed_pending_from(f, id, from, 1_000);
        let outbox = &f.handler.tx_engine.outbox;
        let mut entry = outbox
            .read_in_state(&f.wallet_name, "anvil", id, OutboxState::Pending)
            .unwrap();
        entry.staged.nonce = nonce;
        entry.staged.tx_hash = Some(tx_hash.into());
        std::fs::write(
            entry.dir.join("intent.json"),
            serde_json::to_vec_pretty(&entry.staged).unwrap(),
        )
        .unwrap();
        outbox.transition(&entry, OutboxState::Sent).unwrap();
    }

    /// A mempool tx from `from` at `nonce`, hashed `[hash_byte; 32]`.
    fn mempool_tx(hash_byte: u8, from: Address, nonce: u64) -> bloom_mempool::PendingTx {
        bloom_mempool::PendingTx {
            hash: alloy::primitives::B256::repeat_byte(hash_byte),
            from,
            to: None,
            nonce,
            value: alloy::primitives::U256::ZERO,
            gas_limit: 21_000,
            fees: bloom_mempool::TxFees::Legacy { gas_price: 1 },
            input: alloy::primitives::Bytes::new(),
            observed_at: std::time::SystemTime::now(),
        }
    }

    /// PR #283 follow-on: `pending_external.jsonl` and `nonce_conflicts.json`
    /// live under every numbered account, each reading that account's EVM
    /// address from the mempool and that account's own outbox entries only.
    /// Account 1's sent tx seen in the mempool is its own, not external; a
    /// foreign tx at its other sent nonce is external and a conflict; and
    /// neither account's entries reach the other.
    #[tokio::test]
    async fn mempool_views_follow_the_indexed_accounts_evm_key() {
        let f = make_handler_with_chain(true);
        let (projection, evm0, evm1) = two_account_projection(&f);
        let addr0 = f.wallet_addr;
        let addr1 = Address::repeat_byte(0x22);
        let hash = |byte| format!("{:?}", alloy::primitives::B256::repeat_byte(byte));
        let (foreign_hash, own_hash) = (hash(0x02), hash(0x04));
        seed_pending_with_created_ms(&f, "from-account-zero", 2_000);
        seed_sent_from(&f, "account-one-seen", &evm1, 7, &hash(0x03));
        seed_sent_from(&f, "account-one-displaced", &evm1, 8, &own_hash);

        // The index holds one tx per (from, nonce).
        let index = bloom_mempool::PendingTxIndex::new(8);
        index.insert(mempool_tx(0x01, addr0, 0));
        index.insert(mempool_tx(0x03, addr1, 7));
        index.insert(mempool_tx(0x02, addr1, 8));
        let mut handler = f
            .handler
            .clone()
            .with_mempool_indexes(std::collections::BTreeMap::from([(
                "anvil".to_string(),
                index,
            )]));
        handler.wallet_projections = Some(projection);
        let w = &f.wallet_name;

        for (account, address, expected) in
            [(0, addr0, hash(0x01)), (1, addr1, foreign_hash.clone())]
        {
            let chain_dir = vfs(format!("/{w}/{account}/chains/anvil"));
            let names: Vec<String> = handler
                .list(&chain_dir)
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            for leaf in ["pending_external.jsonl", "nonce_conflicts.json"] {
                assert!(
                    names.iter().any(|name| name == leaf),
                    "account {account} must list {leaf}: {names:?}"
                );
                let entry = handler
                    .lookup(&vfs(format!("/{w}/{account}/chains/anvil/{leaf}")))
                    .await
                    .unwrap();
                assert_eq!(entry.mode, 0o444, "{leaf} is read-only");
            }

            let body = handler
                .read(&vfs(format!(
                    "/{w}/{account}/chains/anvil/pending_external.jsonl"
                )))
                .await
                .unwrap();
            let txs: Vec<serde_json::Value> = body
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();
            assert_eq!(txs.len(), 1, "account {account}: {txs:?}");
            assert_eq!(txs[0]["hash"], serde_json::json!(expected));
            assert_eq!(
                txs[0]["from"].as_str().unwrap().to_lowercase(),
                format!("{address:?}").to_lowercase()
            );
        }

        for (account, expected) in [
            (
                0,
                serde_json::json!({
                    "address": evm0,
                    "observed_nonces": [0],
                    "outbox_pending_nonces": [0],
                    "outbox_sent_nonces": [],
                    "conflicts": [],
                }),
            ),
            (
                1,
                serde_json::json!({
                    "address": evm1,
                    "observed_nonces": [7, 8],
                    "outbox_pending_nonces": [],
                    "outbox_sent_nonces": [7, 8],
                    "conflicts": [{
                        "nonce": 8,
                        "mempool_hash": foreign_hash,
                        "outbox_hash": own_hash,
                    }],
                }),
            ),
        ] {
            let body = handler
                .read(&vfs(format!(
                    "/{w}/{account}/chains/anvil/nonce_conflicts.json"
                )))
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value, expected, "account {account}");
        }
    }

    /// The mempool views exist only under a numbered account's EVM chain:
    /// the wallet root has no `chains/` alias and no bare leaves, and a
    /// Solana chain never routes them through the account's EVM key.
    #[tokio::test]
    async fn mempool_views_are_absent_at_wallet_root_and_on_solana_chains() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        let (engine, _outbox) = solana_engine_fixture(&f._tmp);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        handler = handler.with_solana(std::collections::BTreeMap::from([(
            "solana-devnet".to_string(),
            std::sync::Arc::new(engine),
        )]));
        let w = &f.wallet_name;

        let root: Vec<String> = handler
            .list(&vfs(format!("/{w}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        for leaf in ["pending_external.jsonl", "nonce_conflicts.json"] {
            assert!(
                !root.iter().any(|name| name == leaf),
                "wallet root must not list {leaf}: {root:?}"
            );
            for path in [
                format!("/{w}/{leaf}"),
                format!("/{w}/chains/anvil/{leaf}"),
                format!("/{w}/0/chains/solana-devnet/{leaf}"),
            ] {
                assert!(
                    matches!(
                        handler.lookup(&vfs(path.clone())).await,
                        Err(HandlerError::NotFound(_))
                    ),
                    "{path} must not resolve"
                );
                assert!(
                    handler.read(&vfs(path.clone())).await.is_err(),
                    "{path} must not read"
                );
            }
        }
        let solana: Vec<String> = handler
            .list(&vfs(format!("/{w}/0/chains/solana-devnet")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(
            !solana
                .iter()
                .any(|name| name == "pending_external.jsonl" || name == "nonce_conflicts.json"),
            "a Solana chain has no EVM mempool views: {solana:?}"
        );
    }

    /// A rootless wallet whose inventory is `accounts_unavailable` has no
    /// numbered tree, and chains live nowhere else: there is no wallet-root
    /// `chains/` fallback to read or stage through, so nothing is exposed
    /// and nothing stages.
    #[tokio::test]
    async fn accounts_unavailable_wallet_has_no_chain_views() {
        let f = make_handler_with_chain(true);
        let foreign = bloom_proto::checksum_address(&Address::repeat_byte(0x22));
        seed_pending_from(&f, "from-unknown-account", &foreign, 1_000);
        let mut projection = bip39_projection_value(f.wallet_addr, Vec::new());
        projection.accounts_unavailable = Some("wallet accounts projection unavailable".into());
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(Arc::new(StaticProjection(projection)));
        let w = &f.wallet_name;

        for path in [
            format!("/{w}/chains/anvil/outbox/pending"),
            format!("/{w}/0/chains/anvil/outbox/pending"),
        ] {
            assert!(
                matches!(
                    handler.lookup(&vfs(path.clone())).await,
                    Err(HandlerError::NotFound(_))
                ),
                "{path} must not resolve"
            );
        }

        let error = handler
            .write(
                &vfs(format!("/{w}/0/chains/anvil/outbox/new.tx")),
                br#"to = "0x0000000000000000000000000000000000000002"
value = "0""#,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, HandlerError::NotFound(_)), "{error:?}");
        assert_eq!(
            f.handler
                .tx_engine
                .outbox
                .list(w, "anvil", OutboxState::Pending)
                .unwrap(),
            ["from-unknown-account"],
            "nothing may stage"
        );
    }

    /// Legacy BIP-32 custody reports `accounts_unavailable`, but the wallet
    /// has a root, and the root is account 0. Account 0's outbox keeps
    /// staging and controlling from the root, fenced to it.
    #[tokio::test]
    async fn root_key_wallet_with_unavailable_inventory_keeps_its_root_outbox() {
        let f = make_handler_with_chain(true);
        let own = bloom_proto::checksum_address(&f.wallet_addr);
        let foreign = bloom_proto::checksum_address(&Address::repeat_byte(0x22));
        seed_pending_from(&f, "from-root", &own, 1_000);
        seed_pending_from(&f, "from-unknown-account", &foreign, 2_000);
        let mut projection = static_projection_value(f.wallet_addr);
        projection.accounts_unavailable =
            Some("BACKEND_UNSUPPORTED: wallet uses legacy BIP-32 custody".into());
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(Arc::new(StaticProjection(projection)));
        let w = &f.wallet_name;

        let pending: Vec<String> = handler
            .list(&vfs(format!("/{w}/0/chains/anvil/outbox/pending")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(pending, ["from-root"], "{pending:?}");

        let staged = handler
            .write(
                &vfs(format!("/{w}/0/chains/anvil/outbox/new.tx")),
                br#"to = "0x0000000000000000000000000000000000000002"
value = "0""#,
            )
            .await;
        if let Err(error) = &staged {
            assert!(
                !error
                    .to_string()
                    .contains("account inventory is unavailable")
                    && !matches!(error, HandlerError::NotFound(_)),
                "the root must still stage: {error:?}"
            );
        }
        assert!(matches!(
            handler
                .write(
                    &vfs(format!(
                        "/{w}/0/chains/anvil/outbox/pending/from-unknown-account/cancel"
                    )),
                    b"y",
                )
                .await,
            Err(HandlerError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn a_legacy_wallet_is_account_zero() {
        let f = make_handler();
        let w = &f.wallet_name;
        let names: Vec<String> = f
            .handler
            .list(&vfs(format!("/{w}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(names.contains(&"0".to_string()), "{names:?}");
        assert!(!names.contains(&"1".to_string()), "{names:?}");
        let zero: serde_json::Value = serde_json::from_slice(
            &f.handler
                .read(&vfs(format!("/{w}/0/account.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(zero["number"], 0);
        assert_eq!(zero["evm"]["state"], "active");
        assert!(zero["evm"]["path"].is_null());
        assert_eq!(zero["solana"]["state"], "missing");
        assert!(matches!(
            f.handler.lookup(&vfs(format!("/{w}/1"))).await,
            Err(HandlerError::NotFound(_))
        ));
    }

    impl MachineBrokerService for ApprovalBroker {
        fn dispatch<'a>(
            &'a self,
            request: MachineBrokerRequest,
        ) -> ServiceFuture<'a, MachineBrokerResponse> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request.clone());
                match request {
                    MachineBrokerRequest::SealedApprovalPrepare(_) => {
                        let mut response = self.prepare_response.clone();
                        if *self.prepare_id_mismatch.lock().unwrap() {
                            response.approval_id = digest(99);
                        }
                        Ok(MachineBrokerResponse::SealedApprovalPrepare(response))
                    }
                    MachineBrokerRequest::SealedApprovalRenew(_) => Ok(
                        MachineBrokerResponse::SealedApprovalRenew(self.renew_response.clone()),
                    ),
                    MachineBrokerRequest::SealedApprovalList(request) => {
                        Ok(MachineBrokerResponse::SealedApprovalList(
                            self.statuses
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|status| status.wallet_id == request.wallet_id)
                                .cloned()
                                .collect(),
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalStatus(request) => self
                        .statuses
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|status| status.approval_id == request.id)
                        .cloned()
                        .map(MachineBrokerResponse::SealedApprovalStatus)
                        .ok_or_else(|| {
                            ProtocolError::new(
                                ProtocolErrorCode::ApprovalNotFound,
                                "approval not found",
                            )
                        }),
                    MachineBrokerRequest::CeremonyStatus(request) => {
                        let renewal =
                            request.id.as_str() == OperationId::from_bytes([40; 32]).as_str();
                        let mismatch = *self.ceremony_projection_mismatch.lock().unwrap();
                        let state = *self.ceremony_state.lock().unwrap();
                        let expected_url = if renewal {
                            "http://localhost:18734/ceremony/renew-exact"
                        } else {
                            "http://localhost:18734/ceremony/prepare-exact"
                        };
                        let ceremony_url = (state == CeremonyState::AwaitingUser).then(|| {
                            if mismatch {
                                "http://localhost:18734/ceremony/mismatch".into()
                            } else {
                                expected_url.into()
                            }
                        });
                        Ok(MachineBrokerResponse::CeremonyStatus(
                            CeremonyPublicStatus {
                                ceremony_id: digest(98),
                                ceremony_kind: CeremonyKind::SealedApproval,
                                operation_id: OperationId::new(request.id.as_str().to_owned())?,
                                state,
                                expires_at_ms: DecimalU64::new(60_000),
                                ceremony_url,
                                receipt_digest: None,
                            },
                        ))
                    }
                    MachineBrokerRequest::SealedApprovalLimitState(request) => Ok(
                        MachineBrokerResponse::SealedApprovalLimitState(ApprovalLimitState {
                            approval_id: request.id,
                            committed_operations: DecimalU64::new(1),
                            reserved_operations: DecimalU64::new(2),
                            quarantined_operations: DecimalU64::new(3),
                            committed_signatures: DecimalU64::new(4),
                            reserved_signatures: DecimalU64::new(5),
                            quarantined_signatures: DecimalU64::new(6),
                        }),
                    ),
                    MachineBrokerRequest::SealedApprovalRevoke(request) => Ok(
                        MachineBrokerResponse::SealedApprovalRevoke(ApprovalPublicStatus {
                            approval_id: request.approval_id,
                            wallet_id: request.wallet_id,
                            state: ApprovalLifecycleState::Revoked,
                            effective_claim_assurance: None,
                            ceremony_url: None,
                            ceremony_expires_at_ms: None,
                        }),
                    ),
                    MachineBrokerRequest::SealedApprovalRevokeAll(request) => Ok(
                        MachineBrokerResponse::SealedApprovalRevokeAll(RevocationState {
                            wallet_id: request.wallet_id,
                            wallet_revocation_epoch: DecimalU64::new(2),
                            wallet_tombstone: None,
                            approval_tombstone_digest: digest(33),
                            approval_tombstone_count: DecimalU64::new(1),
                            observed_at_ms: DecimalU64::new(4),
                            issuer_service_id: token("bloom-broker"),
                            key_id: token("broker-key"),
                            signature: Base64UrlBytes::from_bytes(&[1, 2, 3]),
                        }),
                    ),
                    _ => Err(ProtocolError::new(
                        ProtocolErrorCode::UnknownMethod,
                        "unexpected request",
                    )),
                }
            })
        }
    }

    fn make_handler() -> Fixture {
        make_handler_with_chain(false)
    }

    fn token(value: &str) -> Token {
        Token::new(value).unwrap()
    }

    fn digest(byte: u8) -> Digest32 {
        Digest32::from_bytes([byte; 32])
    }

    fn approval_status(
        approval_id: Digest32,
        wallet: &str,
        state: ApprovalLifecycleState,
    ) -> ApprovalPublicStatus {
        ApprovalPublicStatus {
            approval_id,
            wallet_id: token(wallet),
            state,
            effective_claim_assurance: None,
            ceremony_url: None,
            ceremony_expires_at_ms: None,
        }
    }

    fn approval_terms(wallet: &str, renewal_of: Option<Digest32>) -> SealedApprovalTerms {
        SealedApprovalTerms {
            subject: ApprovalSubject::Cli {
                client_id: token("bloom-cli"),
                command_class: token("vfs.test"),
            },
            wallet_id: token(wallet),
            key_ref: KeyRef {
                backend: token("local"),
                backend_instance: token("primary"),
                locator: "wallet/root".into(),
                key_spec: KeySpec::Secp256k1,
                public_key_fingerprint: digest(20),
                derivation: None,
            },
            allowed_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            selector: ApprovalSelector::Exact {
                ordered_payload_digests: vec![digest(21)],
                ordered_hashes: vec![digest(22)],
            },
            limits: ApprovalLimits {
                max_operations: DecimalU64::new(1),
                max_signatures: DecimalU64::new(1),
                operation_rate_limits: vec![],
                signature_rate_limits: vec![],
                value_limits: vec![],
            },
            activation_mode: ActivationMode::BootBound,
            wallet_revocation_epoch: DecimalU64::new(1),
            policy_version: DecimalU64::new(1),
            policy_digest: digest(23),
            provenance_digest: digest(24),
            request_nonce: RequestNonce::from_bytes([25; 16]),
            issued_at_ms: DecimalU64::new(1_000),
            not_before_ms: DecimalU64::new(1_000),
            expires_at_ms: DecimalU64::new(61_000),
            renewal_of,
        }
    }

    fn prepare_approval_id() -> Digest32 {
        approval_terms("alice", None).approval_id().unwrap()
    }

    fn renew_approval_id() -> Digest32 {
        approval_terms("alice", Some(digest(1)))
            .approval_id()
            .unwrap()
    }

    fn approval_broker(statuses: Vec<ApprovalPublicStatus>) -> Arc<ApprovalBroker> {
        let prepare_id = prepare_approval_id();
        let renew_id = renew_approval_id();
        Arc::new(ApprovalBroker {
            requests: Mutex::new(Vec::new()),
            statuses: Mutex::new(statuses),
            ceremony_state: Mutex::new(CeremonyState::AwaitingUser),
            ceremony_projection_mismatch: Mutex::new(false),
            prepare_id_mismatch: Mutex::new(false),
            prepare_response: SealedApprovalPrepareResponse {
                approval_id: prepare_id,
                state: ApprovalPrepareState::AwaitingCeremony,
                ceremony_url: "http://localhost:18734/ceremony/prepare-exact".into(),
                ceremony_expires_at_ms: DecimalU64::new(60_000),
                review_manifest_digest: digest(11),
            },
            renew_response: SealedApprovalPrepareResponse {
                approval_id: renew_id,
                state: ApprovalPrepareState::AwaitingCeremony,
                ceremony_url: "http://localhost:18734/ceremony/renew-exact".into(),
                ceremony_expires_at_ms: DecimalU64::new(60_000),
                review_manifest_digest: digest(13),
            },
        })
    }

    /// Build a wallet fixture; when `with_chain` is true a stub `anvil`
    /// chain is registered (RPC URL is unreachable, so any test that
    /// triggers an actual broadcast will surface as an RPC error rather
    /// than silently succeeding). Outbox-state tests don't need the chain
    /// to be reachable.
    fn make_handler_with_chain(with_chain: bool) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let outbox_root = tmp.path().join("outbox");
        let wallet_addr = Address::repeat_byte(0x11);
        let chains = ChainRegistry::new();
        if with_chain {
            let spec = bloom_proto::ChainSpec {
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
            chains.add(bloom_evm::ChainClient::new(spec).unwrap());
        }
        let outbox = Outbox::new(&outbox_root).unwrap();
        let tx_engine = TxEngine::new(outbox, 60_000);
        let address_book = AddressBook::default();
        let home = bloom_proto::HomeDir::at(tmp.path().join("home"));
        let permit = Arc::new(HomeWritePermit::acquire(&home).unwrap());
        let handler = WalletsHandler::new(
            chains,
            tx_engine,
            address_book,
            static_projection(wallet_addr),
            tmp.path().join("machine-policy-projections"),
        )
        .with_home_write_permit(permit);
        Fixture {
            _tmp: tmp,
            handler,
            wallet_name: "alice".to_string(),
            wallet_addr,
        }
    }

    /// A stub Broker service: the Solana outbox read path never reaches it,
    /// so every method is a catch-all error.
    struct StubBroker;

    #[tokio::test]
    async fn policy_json_preserves_legacy_authority_until_explicit_removal_review() {
        struct PolicyBroker {
            baseline: SignedPolicySnapshot,
            prepared: Mutex<Option<bloom_broker_api::PolicyUpdateRequest>>,
        }
        impl bloom_broker_api::MachineBrokerService for PolicyBroker {
            fn dispatch<'a>(
                &'a self,
                request: MachineBrokerRequest,
            ) -> bloom_broker_api::ServiceFuture<'a, MachineBrokerResponse> {
                Box::pin(async move {
                    match request {
                        MachineBrokerRequest::PolicyRead(_) => {
                            Ok(MachineBrokerResponse::PolicyRead(self.baseline.clone()))
                        }
                        MachineBrokerRequest::PolicyValidateUpdate(request) => {
                            *self.prepared.lock().unwrap() = Some(request.clone());
                            Ok(MachineBrokerResponse::PolicyValidateUpdate(
                                bloom_broker_api::PolicyUpdatePrepareResponse {
                                    operation_id: request.operation_id,
                                    ceremony_kind: bloom_broker_api::CeremonyKind::PolicyUpdate,
                                    ceremony_url: "https://example.invalid/legacy-removal-review"
                                        .into(),
                                    ceremony_expires_at_ms: DecimalU64::new(u64::MAX),
                                    review_manifest_digest: digest(90),
                                },
                            ))
                        }
                        other => panic!("unexpected policy request: {other:?}"),
                    }
                })
            }
        }
        let f = make_handler();
        let mut vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../bloom-machine-client/tests/fixtures/legacy-policy-removal.json"
        ))
        .unwrap();
        for field in ["current", "proposed"] {
            vector[field]["wallet_id"] = serde_json::json!(f.wallet_name);
        }
        let current: CanonicalWalletPolicy =
            serde_json::from_value(vector["current"].clone()).unwrap();
        let proposed: CanonicalWalletPolicy =
            serde_json::from_value(vector["proposed"].clone()).unwrap();
        let bytes = serde_jcs::to_vec(&current).unwrap();
        let mut projection = static_projection_value(f.wallet_addr);
        projection.policy.canonical_policy = Base64UrlBytes::from_bytes(&bytes);
        projection.policy.policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&bytes).into());
        let broker = Arc::new(PolicyBroker {
            baseline: projection.policy.clone(),
            prepared: Mutex::new(None),
        });
        let home = bloom_proto::HomeDir::at(f._tmp.path());
        let handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())))
            .with_projection_reader(Arc::new(StaticProjection(projection)))
            .with_home_write_permit(Arc::new(HomeWritePermit::acquire(&home).unwrap()));
        let path = VfsPath::parse(&format!("/{}/policy.json", f.wallet_name)).unwrap();
        assert_eq!(handler.read(&path).await.unwrap(), bytes);
        let proposed_bytes = serde_jcs::to_vec(&proposed).unwrap();
        assert!(matches!(
            handler.write(&path, &proposed_bytes).await,
            Err(HandlerError::PermissionDenied)
        ));
        let prepared = broker.prepared.lock().unwrap().clone().unwrap();
        assert_eq!(prepared.proposed_canonical_policy.decode(), proposed_bytes);
        assert_eq!(
            prepared.authority_diff_digest.as_str(),
            "65f348e08a8ded736ad13843456a1afbaacf16bf5518147b1d7d900f703e7401"
        );
        assert_eq!(
            handler.read(&path).await.unwrap(),
            bytes,
            "staging must not remove signed policy authority"
        );
    }

    /// A policy written at an account's path names the wallet's path instead
    /// of a bare denial, which reads as a refusal of the change itself.
    #[tokio::test]
    async fn a_policy_written_to_an_account_names_the_wallet_path() {
        let f = make_handler();
        let path = VfsPath::parse(&format!("/{}/0/policy.json", f.wallet_name)).unwrap();
        let error = f.handler.write(&path, b"{}").await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("write `wallets/{}/policy.json`", f.wallet_name)),
            "{error}"
        );
    }

    /// `add_destinations` proposes the current policy plus the new payees,
    /// once each, whatever their letter case.
    #[tokio::test]
    async fn adding_a_destination_proposes_the_current_policy_plus_it() {
        struct PolicyBroker {
            baseline: SignedPolicySnapshot,
            prepared: Mutex<Option<bloom_broker_api::PolicyUpdateRequest>>,
        }
        impl bloom_broker_api::MachineBrokerService for PolicyBroker {
            fn dispatch<'a>(
                &'a self,
                request: MachineBrokerRequest,
            ) -> bloom_broker_api::ServiceFuture<'a, MachineBrokerResponse> {
                Box::pin(async move {
                    match request {
                        MachineBrokerRequest::PolicyRead(_) => {
                            Ok(MachineBrokerResponse::PolicyRead(self.baseline.clone()))
                        }
                        MachineBrokerRequest::PolicyValidateUpdate(request) => {
                            *self.prepared.lock().unwrap() = Some(request.clone());
                            Ok(MachineBrokerResponse::PolicyValidateUpdate(
                                bloom_broker_api::PolicyUpdatePrepareResponse {
                                    operation_id: request.operation_id,
                                    ceremony_kind: bloom_broker_api::CeremonyKind::PolicyUpdate,
                                    ceremony_url: "https://example.invalid/add".into(),
                                    ceremony_expires_at_ms: DecimalU64::new(u64::MAX),
                                    review_manifest_digest: digest(90),
                                },
                            ))
                        }
                        other => panic!("unexpected policy request: {other:?}"),
                    }
                })
            }
        }
        let f = make_handler();
        let mut current: serde_json::Value = serde_json::from_str(include_str!(
            "../../../bloom-machine-client/tests/fixtures/legacy-policy-removal.json"
        ))
        .unwrap();
        let mut current = current["current"].take();
        current["wallet_id"] = serde_json::json!(f.wallet_name);
        let held = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
        current["allowed_destinations"] =
            serde_json::json!([{"chain": "ethereum", "destination": held}]);
        let current: CanonicalWalletPolicy = serde_json::from_value(current).unwrap();
        let bytes = serde_jcs::to_vec(&current).unwrap();
        let mut projection = static_projection_value(f.wallet_addr);
        projection.policy.canonical_policy = Base64UrlBytes::from_bytes(&bytes);
        projection.policy.policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&bytes).into());
        let broker = Arc::new(PolicyBroker {
            baseline: projection.policy.clone(),
            prepared: Mutex::new(None),
        });
        let home = bloom_proto::HomeDir::at(f._tmp.path());
        let handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())))
            .with_projection_reader(Arc::new(StaticProjection(projection)))
            .with_home_write_permit(Arc::new(HomeWritePermit::acquire(&home).unwrap()));
        let path = VfsPath::parse(&format!("/{}/policy.json", f.wallet_name)).unwrap();
        let new = "0x54179eb54D8d25B633c825149AB37ac23ab0F101";
        let body = serde_json::json!({"add_destinations": [
            {"chain": "ethereum", "destination": new},
            {"chain": "ethereum", "destination": held.to_ascii_lowercase()},
        ]});
        assert!(matches!(
            handler.write(&path, body.to_string().as_bytes()).await,
            Err(HandlerError::PermissionDenied)
        ));
        let prepared = broker.prepared.lock().unwrap().clone().unwrap();
        let mut expected = current.clone();
        let mut value = serde_json::to_value(&expected).unwrap();
        value["allowed_destinations"] = serde_json::json!([
            {"chain": "ethereum", "destination": held},
            {"chain": "ethereum", "destination": new},
        ]);
        expected = serde_json::from_value(value).unwrap();
        assert_eq!(
            prepared.proposed_canonical_policy.decode(),
            serde_jcs::to_vec(&expected).unwrap()
        );
        let refused = handler.write(&path, br#"{"add_destinations":"0x1"}"#).await;
        assert!(
            refused.unwrap_err().to_string().contains("takes a list"),
            "a wrong shape names the right one"
        );
    }

    #[tokio::test]
    async fn declined_or_expired_policy_update_during_write_refuses_and_allows_reask() {
        use bloom_broker_api::{CeremonyKind, CeremonyPublicStatus, CeremonyState};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RacingPolicyBroker {
            baseline: SignedPolicySnapshot,
            status_calls: AtomicUsize,
            terminal: CeremonyState,
            retire_on_call: usize,
            prepares: AtomicUsize,
        }
        impl bloom_broker_api::MachineBrokerService for RacingPolicyBroker {
            fn dispatch<'a>(
                &'a self,
                request: MachineBrokerRequest,
            ) -> bloom_broker_api::ServiceFuture<'a, MachineBrokerResponse> {
                Box::pin(async move {
                    match request {
                        MachineBrokerRequest::PolicyRead(_) => {
                            Ok(MachineBrokerResponse::PolicyRead(self.baseline.clone()))
                        }
                        MachineBrokerRequest::PolicyValidateUpdate(request) => {
                            let n = self.prepares.fetch_add(1, Ordering::SeqCst) + 1;
                            Ok(MachineBrokerResponse::PolicyValidateUpdate(
                                bloom_broker_api::PolicyUpdatePrepareResponse {
                                    operation_id: request.operation_id,
                                    ceremony_kind: CeremonyKind::PolicyUpdate,
                                    ceremony_url: format!("https://example.invalid/policy-{n}"),
                                    ceremony_expires_at_ms: DecimalU64::new(u64::MAX),
                                    review_manifest_digest: digest(90),
                                },
                            ))
                        }
                        MachineBrokerRequest::CeremonyStatus(request) => {
                            let call = self.status_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let state = if call == self.retire_on_call {
                                self.terminal
                            } else {
                                CeremonyState::AwaitingUser
                            };
                            Ok(MachineBrokerResponse::CeremonyStatus(
                                CeremonyPublicStatus {
                                    ceremony_id: digest(91),
                                    ceremony_kind: CeremonyKind::PolicyUpdate,
                                    operation_id: OperationId::new(request.id.as_str().to_owned())?,
                                    state,
                                    expires_at_ms: DecimalU64::new(u64::MAX),
                                    ceremony_url: (state == CeremonyState::AwaitingUser)
                                        .then(|| "https://example.invalid/policy".into()),
                                    receipt_digest: None,
                                },
                            ))
                        }
                        other => panic!("unexpected policy request: {other:?}"),
                    }
                })
            }
        }

        for (terminal, expected_state) in [
            (CeremonyState::Cancelled, "cancelled"),
            (CeremonyState::Expired, "expired"),
        ] {
            let f = make_handler();
            let mut vector: serde_json::Value = serde_json::from_str(include_str!(
                "../../../bloom-machine-client/tests/fixtures/legacy-policy-removal.json"
            ))
            .unwrap();
            for field in ["current", "proposed"] {
                vector[field]["wallet_id"] = serde_json::json!(f.wallet_name);
            }
            let current: CanonicalWalletPolicy =
                serde_json::from_value(vector["current"].clone()).unwrap();
            let proposed: CanonicalWalletPolicy =
                serde_json::from_value(vector["proposed"].clone()).unwrap();
            let current_bytes = serde_jcs::to_vec(&current).unwrap();
            let proposed_bytes = serde_jcs::to_vec(&proposed).unwrap();
            let mut projection = static_projection_value(f.wallet_addr);
            projection.policy.canonical_policy = Base64UrlBytes::from_bytes(&current_bytes);
            projection.policy.policy_digest =
                Digest32::from_bytes(sha2::Sha256::digest(&current_bytes).into());
            // Call 1: post-write `latest/status.json` on write 1 (AwaitingUser)
            // Call 2: pre-write `before` read on write 2 (AwaitingUser)
            // Call 3: `resume_wallet_policy_update` inside `vfs.write` on write 2 (terminal)
            let broker = Arc::new(RacingPolicyBroker {
                baseline: projection.policy.clone(),
                status_calls: AtomicUsize::new(0),
                terminal,
                retire_on_call: 3,
                prepares: AtomicUsize::new(0),
            });
            let home = bloom_proto::HomeDir::at(f._tmp.path());
            let handler = f
                .handler
                .with_broker(Some(MachineBrokerClient::new(broker.clone())))
                .with_projection_reader(Arc::new(StaticProjection(projection)))
                .with_home_write_permit(Arc::new(HomeWritePermit::acquire(&home).unwrap()));
            let vfs = crate::Vfs::builder()
                .mount("wallets", Arc::new(handler))
                .build();
            let path = VfsPath::parse(&format!("/wallets/{}/policy.json", f.wallet_name)).unwrap();
            let wait = std::time::Duration::from_secs(5);

            // First write opens the ceremony and returns its approval link.
            let Err(crate::owner_wait::WriteError::Approval(first)) =
                crate::owner_wait::write(&vfs, &path, &proposed_bytes, wait, &|| false, true).await
            else {
                panic!("first write should ask for approval");
            };
            assert!(first.contains("https://example.invalid/policy"), "{first}");

            // Second write hits the race: `before` saw AwaitingUser, then Broker
            // reports Cancelled/Expired during `vfs.write` -> must refuse, not Ok(()).
            let Err(crate::owner_wait::WriteError::Handler(HandlerError::Refused(refused))) =
                crate::owner_wait::write(&vfs, &path, &proposed_bytes, wait, &|| false, true).await
            else {
                panic!(
                    "retiring a {expected_state} policy update during write must return Refused"
                );
            };
            assert!(refused.contains(expected_state), "{refused}");
            assert!(
                refused.contains(&format!("wallets/{}/policy-updates/failed/", f.wallet_name)),
                "{refused}"
            );
            if matches!(terminal, bloom_broker_api::CeremonyState::Cancelled) {
                assert!(
                    refused.contains("Only write the policy again if the owner asks to retry."),
                    "{refused}"
                );
            } else {
                assert!(
                    !refused.contains("Only write the policy again if the owner asks to retry."),
                    "{refused}"
                );
                assert!(refused.contains("Write the policy again"), "{refused}");
            }
            assert_eq!(broker.prepares.load(Ordering::SeqCst), 1);

            // Writing the same policy a third time opens a fresh approval.
            let Err(crate::owner_wait::WriteError::Approval(third)) =
                crate::owner_wait::write(&vfs, &path, &proposed_bytes, wait, &|| false, true).await
            else {
                panic!("third write after refusal should open a new approval");
            };
            assert!(third.contains("https://example.invalid/policy"), "{third}");
            assert_eq!(broker.prepares.load(Ordering::SeqCst), 2);
        }
    }

    impl bloom_broker_api::MachineBrokerService for StubBroker {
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

    /// A BIP-39 projection whose account 0 holds both families: the
    /// canonical EVM child at the fixture's address and the given Solana
    /// child. Account 0's EVM and Solana outboxes fence to these keys.
    fn bip39_projection_with_solana_account0(
        evm_address: Address,
        child_pubkey: &[u8; 32],
    ) -> (Arc<dyn WalletProjectionReader>, String, String) {
        let mut solana = solana_child_accounts(child_pubkey).accounts.remove(0);
        let address = bs58::encode(child_pubkey).into_string();
        solana.chain_projections = vec![bloom_broker_api::ChainAccountProjection {
            chain_family: token("solana"),
            caip2: "solana:test".into(),
            caip10: format!("solana:test:{address}"),
            address: address.clone(),
            address_encoding: bloom_broker_api::AddressEncoding::Base58,
        }];
        let evm0 = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &bloom_proto::checksum_address(&evm_address),
        );
        let fingerprint = solana.public_key_fingerprint.as_str().to_owned();
        (
            bip39_projection(evm_address, vec![evm0, solana]),
            address,
            fingerprint,
        )
    }

    /// A Broker fixture that reports one active Solana derived child, so the
    /// write path can resolve the fee payer.
    struct SolanaChildBroker {
        child_pubkey: [u8; 32],
    }
    fn solana_child_accounts(child_pubkey: &[u8; 32]) -> bloom_broker_api::WalletAccountsPublic {
        let mut child_spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        child_spki.extend_from_slice(child_pubkey);
        let child_key_ref = bloom_broker_api::KeyRef {
            backend: bloom_broker_api::Token::new("local").unwrap(),
            backend_instance: bloom_broker_api::Token::new("primary").unwrap(),
            locator: "wallet/derived/solana-0".into(),
            key_spec: bloom_broker_api::KeySpec::Ed25519,
            public_key_fingerprint: bloom_broker_api::Digest32::from_bytes(
                sha2::Sha256::digest(&child_spki).into(),
            ),
            derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref: bloom_broker_api::Token::new("wallet-seed").unwrap(),
                profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                path: "m/44'/501'/0'/0'".into(),
            }),
        };
        let address = bs58::encode(child_pubkey).into_string();
        bloom_broker_api::WalletAccountsPublic {
            wallet_id: token("alice"),
            seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
            accounts: vec![bloom_broker_api::DerivedAccountPublic {
                key_ref: child_key_ref,
                wallet_seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                derivation_profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                path: "m/44'/501'/0'/0'".into(),
                canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&child_spki),
                public_key_encoding: bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
                public_key_fingerprint: bloom_broker_api::Digest32::from_bytes(
                    sha2::Sha256::digest(&child_spki).into(),
                ),
                supported_crypto_suites: vec![bloom_broker_api::CryptoSuite::Ed25519Message],
                chain_projections: vec![bloom_broker_api::ChainAccountProjection {
                    chain_family: token("solana"),
                    caip2: "solana:test".into(),
                    caip10: format!("solana:test:{address}"),
                    address,
                    address_encoding: bloom_broker_api::AddressEncoding::Base58,
                }],
                lifecycle: bloom_broker_api::AccountLifecycleState::Active,
            }],
        }
    }

    impl bloom_broker_api::MachineBrokerService for SolanaChildBroker {
        fn dispatch<'a>(
            &'a self,
            request: bloom_broker_api::MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse> {
            Box::pin(async move {
                match request {
                    bloom_broker_api::MachineBrokerRequest::WalletAccounts(
                        bloom_broker_api::WalletRequest { wallet_id },
                    ) => {
                        let mut child_spki = vec![
                            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                        ];
                        child_spki.extend_from_slice(&self.child_pubkey);
                        let address = bs58::encode(self.child_pubkey).into_string();
                        let child_key_ref = bloom_broker_api::KeyRef {
                            backend: bloom_broker_api::Token::new("local").unwrap(),
                            backend_instance: bloom_broker_api::Token::new("primary").unwrap(),
                            locator: "wallet/derived/solana-0".into(),
                            key_spec: bloom_broker_api::KeySpec::Ed25519,
                            public_key_fingerprint: bloom_broker_api::Digest32::from_bytes(
                                sha2::Sha256::digest(&child_spki).into(),
                            ),
                            derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                                wallet_seed_ref: bloom_broker_api::Token::new("wallet-seed")
                                    .unwrap(),
                                profile:
                                    bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                                path: "m/44'/501'/0'/0'".into(),
                            }),
                        };
                        Ok(bloom_broker_api::MachineBrokerResponse::WalletAccounts(
                            bloom_broker_api::WalletAccountsPublic {
                                wallet_id,
                                seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                                accounts: vec![bloom_broker_api::DerivedAccountPublic {
                                    key_ref: child_key_ref,
                                    wallet_seed_profile:
                                        bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                                    derivation_profile:
                                        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                                    path: "m/44'/501'/0'/0'".into(),
                                    canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(
                                        &child_spki,
                                    ),
                                    public_key_encoding:
                                        bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
                                    public_key_fingerprint: bloom_broker_api::Digest32::from_bytes(
                                        sha2::Sha256::digest(&child_spki).into(),
                                    ),
                                    supported_crypto_suites: vec![
                                        bloom_broker_api::CryptoSuite::Ed25519Message,
                                    ],
                                    chain_projections: vec![
                                        bloom_broker_api::ChainAccountProjection {
                                            chain_family: token("solana"),
                                            caip2: "solana:test".into(),
                                            caip10: format!("solana:test:{address}"),
                                            address,
                                            address_encoding:
                                                bloom_broker_api::AddressEncoding::Base58,
                                        },
                                    ],
                                    lifecycle: bloom_broker_api::AccountLifecycleState::Active,
                                }],
                            },
                        ))
                    }
                    other => Err(bloom_broker_api::ProtocolError::new(
                        bloom_broker_api::ProtocolErrorCode::UnknownMethod,
                        format!("unhandled {other:?}"),
                    )),
                }
            })
        }
    }

    /// A stub Solana node answering getLatestBlockhash, so `stage` can fetch a
    /// recent blockhash without a real cluster.
    async fn spawn_solana_node() -> String {
        spawn_solana_node_with(false).await
    }

    /// A stub node; with `simulation_fails`, every simulation reports an
    /// instruction error.
    fn take_one(counter: &std::sync::atomic::AtomicUsize) -> bool {
        let mut current = counter.load(std::sync::atomic::Ordering::SeqCst);
        while let Some(next) = current.checked_sub(1) {
            match counter.compare_exchange(
                current,
                next,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
        false
    }

    async fn spawn_solana_node_with(simulation_fails: bool) -> String {
        spawn_solana_node_with_failures(
            simulation_fails,
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
        )
        .await
    }

    /// At this height the stub, like a lagging endpoint, has no fee quote;
    /// the newer blockhash it offers past 100 is still valid here.
    const UNQUOTED_FEE_HEIGHT: u64 = 300;

    /// `block_height` is what `getBlockHeight` answers; the blockhash served
    /// up to height 100 is valid to height 100, and a newer one after that.
    /// No signature is ever reported, so once a test moves the height past
    /// 100 the reconciler finds a sent transfer unresolved.
    async fn spawn_solana_node_with_failures(
        simulation_fails: bool,
        transient_genesis_failures: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        block_height: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let transient_genesis_failures = transient_genesis_failures.clone();
                let block_height = block_height.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                    let request_json = serde_json::from_str::<serde_json::Value>(body)
                        .unwrap_or(serde_json::Value::Null);
                    let method = request_json["method"].as_str().unwrap_or_default();
                    if method == "getGenesisHash" && take_one(&transient_genesis_failures) {
                        let payload = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"transient genesis hash error"}}"#;
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                        return;
                    }
                    let result = match method {
                        "getGenesisHash" => r#""test-genesis""#.to_string(),
                        // Once the height passes 100 the cluster offers a
                        // newer blockhash, so a restage can go through.
                        "getLatestBlockhash" => {
                            let passed =
                                block_height.load(std::sync::atomic::Ordering::SeqCst) > 100;
                            let (byte, last_valid) = if passed { (0x43u8, 400) } else { (0x42, 100) };
                            let blockhash = bs58::encode([byte; 32]).into_string();
                            format!(
                                r#"{{"context":{{"slot":1}},"value":{{"blockhash":"{blockhash}","lastValidBlockHeight":{last_valid}}}}}"#
                            )
                        }
                        "getBlockHeight" => block_height
                            .load(std::sync::atomic::Ordering::SeqCst)
                            .to_string(),
                        "getSignatureStatuses" => {
                            r#"{"context":{"slot":1},"value":[null]}"#.to_string()
                        }
                        "getBalance" => r#"{"context":{"slot":1},"value":1500000000}"#.to_string(),
                        "getFeeForMessage"
                            if block_height.load(std::sync::atomic::Ordering::SeqCst)
                                == UNQUOTED_FEE_HEIGHT =>
                        {
                            r#"{"context":{"slot":1},"value":null}"#.to_string()
                        }
                        "getFeeForMessage" => r#"{"context":{"slot":1},"value":5000}"#.to_string(),
                        "simulateTransaction" if simulation_fails => {
                            r#"{"context":{"slot":1},"value":{"err":{"InstructionError":[0,"InsufficientFunds"]},"logs":[],"unitsConsumed":150}}"#
                                .to_string()
                        }
                        "simulateTransaction" => {
                            r#"{"context":{"slot":1},"value":{"err":null,"logs":[],"unitsConsumed":150}}"#
                                .to_string()
                        }
                        // Echo the submitted transaction's own signature, as
                        // a node does.
                        "sendTransaction" => {
                            let tx = base64::Engine::decode(
                                &base64::engine::general_purpose::STANDARD,
                                request_json["params"][0].as_str().unwrap_or_default(),
                            )
                            .unwrap_or_default();
                            let signature = tx
                                .get(1..65)
                                .map(|bytes| bs58::encode(bytes).into_string())
                                .unwrap_or_default();
                            serde_json::to_string(&signature).unwrap()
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

    fn solana_engine_fixture(
        tmp: &tempfile::TempDir,
    ) -> (
        bloom_solana_tx::engine::SolanaTransferEngine,
        bloom_solana_tx::outbox::SolanaOutbox,
    ) {
        let outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(tmp.path().join("solana-outbox")).unwrap();
        // A dead endpoint: the read path never touches the client.
        let client = bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
            name: "solana-devnet".into(),
            endpoints: vec![bloom_solana::EndpointSpec {
                url: "http://127.0.0.1:1".into(),
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some("test-genesis".into()),
        })
        .unwrap();
        let broker =
            bloom_machine_client::MachineBrokerClient::new(std::sync::Arc::new(StubBroker));
        let catalog = bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![bloom_broker_api::ProvenanceRecord {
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
            }],
        };
        let signer =
            bloom_solana_tx::signing::SolanaTransferSigner::from_catalog(broker, &catalog).unwrap();
        let engine = bloom_solana_tx::engine::SolanaTransferEngine::new(
            outbox.clone(),
            client,
            signer,
            "solana-devnet",
        );
        (engine, outbox)
    }

    #[tokio::test]
    async fn solana_new_tx_stages_cached_child_but_confirm_requires_authority() {
        let f = make_handler_with_chain(true);
        let node = spawn_solana_node().await;
        let child_pubkey = [0xccu8; 32];
        let broker = std::sync::Arc::new(SolanaChildBroker { child_pubkey });

        let tmp = tempfile::tempdir().unwrap();
        let outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(tmp.path().join("solana-outbox")).unwrap();
        let client = bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
            name: "solana-devnet".into(),
            endpoints: vec![bloom_solana::EndpointSpec {
                url: node,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some("test-genesis".into()),
        })
        .unwrap();
        let catalog = bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![bloom_broker_api::ProvenanceRecord {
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
            }],
        };
        let signer = bloom_solana_tx::signing::SolanaTransferSigner::from_catalog(
            bloom_machine_client::MachineBrokerClient::new(broker.clone()),
            &catalog,
        )
        .unwrap();
        let engine = bloom_solana_tx::engine::SolanaTransferEngine::new(
            outbox.clone(),
            client,
            signer,
            "solana-devnet",
        );

        // The fixture wallet must carry account 0's Solana family to stage
        // through account 0.
        let (projection, _sol0_address, _sol0_fingerprint) =
            bip39_projection_with_solana_account0(f.wallet_addr, &child_pubkey);
        let mut cached = projection
            .get_wallet_navigation(&token("alice"))
            .await
            .unwrap();
        cached.freshness = bloom_machine_client::ProjectionFreshness::Stale;
        let handler = f
            .handler
            .with_projection_reader(Arc::new(NavigationOnlyProjection(cached)))
            .with_broker(Some(bloom_machine_client::MachineBrokerClient::new(broker)))
            .with_solana(std::collections::BTreeMap::from([(
                "solana-devnet".to_string(),
                std::sync::Arc::new(engine),
            )]));

        // Write a native-transfer intent to new.tx: the write path resolves
        // the derived Solana child as fee payer and stages the message.
        let destination = bs58::encode([0xbbu8; 32]).into_string();
        let intent = serde_json::json!({ "destination": destination, "lamports": 1_000_000, "test_network": true });
        let mismatched = serde_json::json!({
            "destination": destination, "lamports": 1_000_000, "test_network": true, "account_fingerprint": "ffff"
        });
        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap(),
                &serde_json::to_vec(&mismatched).unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, HandlerError::Invalid(_)));
        handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap(),
                serde_json::to_vec(&intent).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let listed = handler
            .list(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending").unwrap())
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        // `send.tx` also confirms, so without live authority it is refused
        // before anything is staged.
        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/send.tx").unwrap(),
                serde_json::to_vec(&intent).unwrap().as_slice(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HandlerError::Backend(message) if message.contains("authority unavailable")),
            "{error:?}"
        );
        let pending = handler
            .list(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending").unwrap())
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        let error = handler
            .write(
                &VfsPath::parse(&format!(
                    "/alice/0/chains/solana-devnet/outbox/pending/{}/confirm",
                    listed[0].name
                ))
                .unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HandlerError::Backend(message) if message.contains("authority unavailable")),
            "{error:?}"
        );
        let intent_bytes = handler
            .read(
                &VfsPath::parse(&format!(
                    "/alice/0/chains/solana-devnet/outbox/pending/{}/intent.json",
                    listed[0].name
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        let staged: serde_json::Value = serde_json::from_slice(&intent_bytes).unwrap();
        assert_eq!(staged["lamports"], 1_000_000);
        assert_eq!(staged["destination"], destination);
        assert_eq!(
            staged["fee_payer"],
            bs58::encode(child_pubkey).into_string(),
            "the staged fee payer must be the resolved derived Solana child"
        );
    }

    /// A chain id resolves to its chain's name only while one configured
    /// chain has it: a fork shares its network's id, and guessing between
    /// them could send on the wrong one.
    #[tokio::test]
    async fn a_chain_id_shared_by_two_chains_names_neither() {
        let f = make_handler_with_chain(true);
        let by_id = VfsPath::parse(&format!("/{}/0/chains/31337", f.wallet_name)).unwrap();
        let entry = f.handler.lookup(&by_id).await.unwrap();
        assert_eq!(entry.link_target.as_deref(), Some("anvil"), "{entry:?}");
        let mut fork = f.handler.chains.get("anvil").unwrap().spec().clone();
        fork.name = "anvil-fork".into();
        f.handler
            .chains
            .add(bloom_evm::ChainClient::new(fork).unwrap());
        assert!(matches!(
            f.handler.lookup(&by_id).await,
            Err(HandlerError::NotFound(_))
        ));
    }

    /// A Broker fixture for the whole confirm path: one active Solana child
    /// backed by a real Ed25519 key, a ceremony that is prepared on the first
    /// confirm, an approval the test turns active, and a signer that counts
    /// its requests.
    struct SolanaApprovingBroker {
        signing_key: ed25519_dalek::SigningKey,
        active: std::sync::atomic::AtomicBool,
        signs: std::sync::atomic::AtomicUsize,
        /// The owner approves right after Broker refuses a sign: the race
        /// between a repeated confirm and the ceremony.
        approve_on_refusal: std::sync::atomic::AtomicBool,
        /// An active approval reads as `Exhausted`, as it does once Bloom's
        /// own confirm has signed under it.
        active_reads_exhausted: std::sync::atomic::AtomicBool,
        /// Signs under an active approval that fail, as an overloaded
        /// Broker does, before one succeeds.
        transient_sign_failures: std::sync::atomic::AtomicUsize,
        /// Every sign under an active approval is refused for a reason that
        /// stands: a policy value limit.
        permanent_refusal: std::sync::atomic::AtomicBool,
        /// Every `signing.sign` request, refused or not.
        sign_attempts: std::sync::atomic::AtomicUsize,
        /// The owner declined the ceremony.
        declined: std::sync::atomic::AtomicBool,
        /// Approval status reads that fail, as they do while Broker is
        /// briefly unavailable.
        status_failures: std::sync::atomic::AtomicUsize,
        /// Broker answers a sign with a signature by another key, which
        /// Bloom's own check of the answer rejects.
        bad_signature: std::sync::atomic::AtomicBool,
        /// Preparing a ceremony fails, as it does while Broker is briefly
        /// unavailable.
        prepare_fails: std::sync::atomic::AtomicBool,
        /// The operation id of every ceremony prepared, and of every one
        /// Bloom asked Broker to cancel.
        prepared_operations: parking_lot::Mutex<Vec<String>>,
        cancelled_ceremonies: parking_lot::Mutex<Vec<String>>,
        /// The next sign's answer is lost: Broker signs and keeps the
        /// result, and the caller gets an error instead.
        lose_next_answer: std::sync::atomic::AtomicBool,
        /// The result Broker kept for a lost answer. While it is kept the
        /// approval reads `Exhausted`, a new sign under it is refused as a
        /// replay, and `operation.status` returns it.
        retained: std::sync::Mutex<Option<bloom_broker_api::SigningResult>>,
        /// `operation.status` fails while set, as it does while Broker is
        /// briefly unavailable.
        hold_operation_status: std::sync::atomic::AtomicBool,
    }

    impl SolanaApprovingBroker {
        fn new() -> Self {
            Self {
                signing_key: ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]),
                active: std::sync::atomic::AtomicBool::new(false),
                signs: std::sync::atomic::AtomicUsize::new(0),
                approve_on_refusal: std::sync::atomic::AtomicBool::new(false),
                active_reads_exhausted: std::sync::atomic::AtomicBool::new(false),
                transient_sign_failures: std::sync::atomic::AtomicUsize::new(0),
                permanent_refusal: std::sync::atomic::AtomicBool::new(false),
                sign_attempts: std::sync::atomic::AtomicUsize::new(0),
                declined: std::sync::atomic::AtomicBool::new(false),
                status_failures: std::sync::atomic::AtomicUsize::new(0),
                bad_signature: std::sync::atomic::AtomicBool::new(false),
                prepare_fails: std::sync::atomic::AtomicBool::new(false),
                prepared_operations: parking_lot::Mutex::new(Vec::new()),
                cancelled_ceremonies: parking_lot::Mutex::new(Vec::new()),
                lose_next_answer: std::sync::atomic::AtomicBool::new(false),
                retained: std::sync::Mutex::new(None),
                hold_operation_status: std::sync::atomic::AtomicBool::new(false),
            }
        }
        fn pubkey(&self) -> [u8; 32] {
            self.signing_key.verifying_key().to_bytes()
        }
        fn active(&self) -> bool {
            self.active.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl bloom_broker_api::MachineBrokerService for SolanaApprovingBroker {
        fn dispatch<'a>(
            &'a self,
            request: bloom_broker_api::MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse> {
            use bloom_broker_api::{MachineBrokerRequest as Req, MachineBrokerResponse as Resp};
            Box::pin(async move {
                let accounts = solana_child_accounts(&self.pubkey());
                let child = accounts.accounts[0].clone();
                let url = "http://localhost:18734/ceremony/solana".to_string();
                match request {
                    Req::WalletAccounts(_) => Ok(Resp::WalletAccounts(accounts)),
                    Req::WalletGetPublic(bloom_broker_api::WalletRequest { wallet_id }) => {
                        Ok(Resp::WalletGetPublic(bloom_broker_api::WalletPublic {
                            wallet_id,
                            wallet_kind: token("local"),
                            root_key_ref: None,
                            key_refs: vec![child.key_ref],
                            policy_version: bloom_broker_api::DecimalU64::new(1),
                            policy_digest: bloom_broker_api::Digest32::from_bytes([1; 32]),
                            wallet_revocation_epoch: bloom_broker_api::DecimalU64::new(1),
                        }))
                    }
                    Req::KeyGetPublic(bloom_broker_api::KeyRequest { key_ref }) => {
                        Ok(Resp::KeyGetPublic(bloom_broker_api::KeyPublic {
                            role: bloom_broker_api::KeyRole::Derived,
                            key_ref,
                            canonical_public_key: child.canonical_public_key,
                            addresses: vec![bs58::encode(self.pubkey()).into_string()],
                            supported_crypto_suites: vec![
                                bloom_broker_api::CryptoSuite::Ed25519Message,
                            ],
                        }))
                    }
                    Req::SealedApprovalPrepare(_)
                        if self.prepare_fails.load(std::sync::atomic::Ordering::SeqCst) =>
                    {
                        Err(bloom_broker_api::ProtocolError::new(
                            bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                            "try again shortly",
                        ))
                    }
                    Req::CeremonyCancel(bloom_broker_api::IdRequest { id }) => {
                        self.cancelled_ceremonies
                            .lock()
                            .push(id.as_str().to_owned());
                        // Bloom's cancel is best-effort and ignores the answer.
                        Err(bloom_broker_api::ProtocolError::new(
                            bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                            "not modelled",
                        ))
                    }
                    Req::SealedApprovalPrepare(bloom_broker_api::ApprovalPrepareRequest {
                        terms,
                        operation_id,
                        ..
                    }) => Ok(Resp::SealedApprovalPrepare({
                        self.prepared_operations
                            .lock()
                            .push(operation_id.as_str().to_owned());
                        bloom_broker_api::SealedApprovalPrepareResponse {
                            approval_id: terms.approval_id()?,
                            state: bloom_broker_api::ApprovalPrepareState::AwaitingCeremony,
                            ceremony_url: url,
                            ceremony_expires_at_ms: terms.expires_at_ms,
                            review_manifest_digest: bloom_broker_api::Digest32::from_bytes([9; 32]),
                        }
                    })),
                    Req::SealedApprovalStatus(_) if take_one(&self.status_failures) => {
                        Err(bloom_broker_api::ProtocolError::new(
                            bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                            "try again shortly",
                        ))
                    }
                    Req::SealedApprovalStatus(request) => {
                        let active = self.active();
                        Ok(Resp::SealedApprovalStatus(
                            bloom_broker_api::ApprovalPublicStatus {
                                approval_id: request.id,
                                wallet_id: token("alice"),
                                state: if self.declined.load(std::sync::atomic::Ordering::SeqCst) {
                                    bloom_broker_api::ApprovalLifecycleState::Cancelled
                                } else if active
                                    && (self
                                        .active_reads_exhausted
                                        .load(std::sync::atomic::Ordering::SeqCst)
                                        || self.retained.lock().unwrap().is_some())
                                {
                                    bloom_broker_api::ApprovalLifecycleState::Exhausted
                                } else if active {
                                    bloom_broker_api::ApprovalLifecycleState::Active
                                } else {
                                    bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
                                },
                                effective_claim_assurance: None,
                                ceremony_url: (!active).then_some(url),
                                ceremony_expires_at_ms: (!active)
                                    .then(|| bloom_broker_api::DecimalU64::new(u64::MAX)),
                            },
                        ))
                    }
                    Req::SigningSign(request) => {
                        self.sign_attempts
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if !self.active() {
                            if self
                                .approve_on_refusal
                                .load(std::sync::atomic::Ordering::SeqCst)
                            {
                                self.active.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            // What Broker answers: its authorization denies
                            // `APPROVAL_INACTIVE`, reported as `CLAIM_INVALID`.
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ClaimInvalid,
                                "approval is not active",
                            ));
                        }
                        if self
                            .permanent_refusal
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::LimitExceededValue,
                                "lifetime value limit exceeded",
                            ));
                        }
                        if take_one(&self.transient_sign_failures) {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                                "try again shortly",
                            ));
                        }
                        if self.retained.lock().unwrap().is_some() {
                            // The approval's single use is spent.
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ClaimInvalid,
                                "approval already used",
                            ));
                        }
                        self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let bloom_broker_api::SigningPayloads::Single { payload } =
                            &request.payloads
                        else {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::MalformedFrame,
                                "expected a single payload",
                            ));
                        };
                        use ed25519_dalek::Signer as _;
                        let signature =
                            if self.bad_signature.load(std::sync::atomic::Ordering::SeqCst) {
                                ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])
                                    .sign(payload.decode().as_slice())
                            } else {
                                self.signing_key.sign(payload.decode().as_slice())
                            };
                        let result = bloom_broker_api::SigningResult {
                            operation_id: request.operation_id,
                            operation_digest: request.operation_digest,
                            signatures: vec![bloom_broker_api::NormalizedSignature {
                                crypto_suite: bloom_broker_api::CryptoSuite::Ed25519Message,
                                bytes: bloom_broker_api::Base64UrlBytes::from_bytes(
                                    &signature.to_bytes(),
                                ),
                            }],
                            signer_receipt_digest: bloom_broker_api::Digest32::from_bytes([90; 32]),
                            broker_receipt_digest: bloom_broker_api::Digest32::from_bytes([91; 32]),
                        };
                        if self
                            .lose_next_answer
                            .swap(false, std::sync::atomic::Ordering::SeqCst)
                        {
                            *self.retained.lock().unwrap() = Some(result);
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                                "connection reset before the answer",
                            ));
                        }
                        Ok(Resp::SigningSign(result))
                    }
                    Req::OperationStatus(bloom_broker_api::OperationRequest { operation_id }) => {
                        if self
                            .hold_operation_status
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                                "try again shortly",
                            ));
                        }
                        let retained = self.retained.lock().unwrap().clone();
                        match retained {
                            Some(result) if result.operation_id == operation_id => Ok(
                                Resp::OperationStatus(bloom_broker_api::OperationPublicStatus {
                                    operation_id,
                                    operation_digest: result.operation_digest.clone(),
                                    state: bloom_broker_api::OperationState::Committed,
                                    result: Some(result),
                                    error: None,
                                }),
                            ),
                            _ => Err(bloom_broker_api::ProtocolError::new(
                                bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
                                "no such operation",
                            )),
                        }
                    }
                    other => Err(bloom_broker_api::ProtocolError::new(
                        bloom_broker_api::ProtocolErrorCode::UnknownMethod,
                        format!("unhandled {other:?}"),
                    )),
                }
            })
        }
    }

    /// The installer record that authorizes the native Solana transfer.
    fn solana_native_catalog() -> bloom_broker_api::ProvenanceCatalog {
        bloom_broker_api::ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![bloom_broker_api::ProvenanceRecord {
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
            }],
        }
    }

    /// Bloom finishes a Solana confirm itself: once the Broker reports the
    /// approval active, the entry is signed and broadcast without a second
    /// write, the owner's approval is used exactly once, and a confirm that
    /// arrives afterwards is told where the entry went.
    /// A wallet handler with a Solana engine, mounted at `wallets` in a router
    /// with an audit journal, and one staged transfer.
    struct SolanaCompleterFixture {
        _tmp: tempfile::TempDir,
        _solana_tmp: tempfile::TempDir,
        handler: WalletsHandler,
        broker: std::sync::Arc<SolanaApprovingBroker>,
        transient_genesis_failures: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        block_height: std::sync::Arc<std::sync::atomic::AtomicU64>,
        chains: bloom_solana::SolanaChainRegistry,
        outbox: bloom_solana_tx::outbox::SolanaOutbox,
        // Kept alive: the handler holds the router only weakly.
        _vfs: crate::router::Vfs,
        audit: std::sync::Arc<bloom_proto::audit::AuditLog>,
        id: String,
    }

    async fn solana_completer_fixture(simulation_fails: bool) -> SolanaCompleterFixture {
        let Fixture {
            _tmp,
            handler,
            wallet_addr,
            ..
        } = make_handler_with_chain(true);
        let f = (handler, wallet_addr);
        let transient_genesis_failures =
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let block_height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_failures(
            simulation_fails,
            transient_genesis_failures.clone(),
            block_height.clone(),
        )
        .await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let child_pubkey = broker.pubkey();

        let solana_tmp = tempfile::tempdir().unwrap();
        let outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(solana_tmp.path().join("solana-outbox"))
                .unwrap();
        let client = bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
            name: "solana-devnet".into(),
            endpoints: vec![bloom_solana::EndpointSpec {
                url: node,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some("test-genesis".into()),
        })
        .unwrap();
        let chains = bloom_solana::SolanaChainRegistry::new();
        chains.add(client.clone());
        let signer = bloom_solana_tx::signing::SolanaTransferSigner::from_catalog(
            bloom_machine_client::MachineBrokerClient::new(broker.clone()),
            &solana_native_catalog(),
        )
        .unwrap();
        let engine = bloom_solana_tx::engine::SolanaTransferEngine::new(
            outbox.clone(),
            client,
            signer,
            "solana-devnet",
        );
        // A confirm selects its account from the fresh authority projection,
        // so the fixture reader serves the wallet in full.
        let (projection, _, _) = bip39_projection_with_solana_account0(f.1, &child_pubkey);
        let handler =
            f.0.with_projection_reader(projection)
                .with_broker(Some(bloom_machine_client::MachineBrokerClient::new(
                    broker.clone(),
                )))
                .with_solana(std::collections::BTreeMap::from([(
                    "solana-devnet".to_string(),
                    std::sync::Arc::new(engine),
                )]));

        let audit = std::sync::Arc::new(
            bloom_proto::audit::AuditLog::open(solana_tmp.path().join("audit.jsonl")).unwrap(),
        );
        let vfs = crate::router::Vfs::builder()
            .mount("wallets", std::sync::Arc::new(handler.clone()))
            .with_audit(audit.clone())
            .build();

        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let destination = bs58::encode([0xbbu8; 32]).into_string();
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": destination, "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let id = handler
            .list(&VfsPath::parse(&format!("{outbox_path}/pending")).unwrap())
            .await
            .unwrap()
            .remove(0)
            .name;
        SolanaCompleterFixture {
            _tmp,
            _solana_tmp: solana_tmp,
            handler,
            broker,
            transient_genesis_failures,
            block_height,
            chains,
            outbox,
            _vfs: vfs,
            audit,
            id,
        }
    }

    /// Wait for Bloom's own confirm to move `id` to `sent/` and finish.
    ///
    /// The budget is a count of polls, not a wall-clock deadline, so a short
    /// stall of the CI runner does not spend it while Bloom's watch, on this
    /// same runtime, never got to run. A stall longer than the watch's own
    /// window (about 35 s here) still fails the test.
    async fn await_solana_sent(
        outbox: &bloom_solana_tx::outbox::SolanaOutbox,
        id: &str,
        finished: &str,
    ) -> bloom_solana_tx::outbox::SolanaOutboxEntry {
        for _ in 0..100 {
            if let Ok(sent) = outbox.read_in_state(
                "alice",
                "solana-devnet",
                id,
                bloom_solana_tx::outbox::SolanaOutboxState::Sent,
            ) && sent.dir.join(finished).exists()
            {
                return sent;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("Bloom must send the approved transfer without a second confirm")
    }

    /// While the owner can still approve an entry, restage refuses: it would
    /// retire a transfer the owner may approve, then ask them again for its
    /// replacement. Once the owner declines, restage is the engine's call.
    #[tokio::test]
    async fn solana_restage_waits_while_the_approval_can_still_send() {
        let SolanaCompleterFixture {
            handler,
            broker,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let restage = VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap();
        assert!(matches!(
            handler.write(&confirm, b"y").await,
            Err(HandlerError::ApprovalPending(_))
        ));

        // Both refusals clear with time, not a different request: wait.
        let waits = |error: &HandlerError, says: &str| {
            matches!(error, HandlerError::Io(io)
                if io.kind() == std::io::ErrorKind::WouldBlock && io.to_string().contains(says))
        };
        let waiting = handler.write(&restage, b"y").await.unwrap_err();
        assert!(waits(&waiting, "can still send it until"), "{waiting:?}");

        broker
            .declined
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let declined = handler.write(&restage, b"y").await.unwrap_err();
        assert!(
            waits(&declined, "remains valid")
                && !declined.to_string().contains("can still send it"),
            "{declined:?}"
        );
    }

    /// Past the entry's last valid block no approval can send it, so an
    /// approval still open on the clock does not hold the restage back.
    #[tokio::test]
    async fn solana_restage_proceeds_once_the_blockhash_has_passed() {
        let SolanaCompleterFixture {
            handler,
            block_height,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let restage = VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap();
        assert!(matches!(
            handler.write(&confirm, b"y").await,
            Err(HandlerError::ApprovalPending(_))
        ));
        // The stub's blockhash is valid through block 100.
        block_height.store(101, std::sync::atomic::Ordering::SeqCst);
        handler
            .write(&restage, b"y")
            .await
            .expect("the restage goes through once the blockhash has passed");
        let advice = handler
            .read(
                &VfsPath::parse(&format!("{outbox_path}/failed/{id}/restage_advice.json")).unwrap(),
            )
            .await
            .expect("the retired entry names its replacement");
        let advice: serde_json::Value = serde_json::from_slice(&advice).unwrap();
        let replacement = advice["replacement_id"].as_str().expect("{advice}");
        handler
            .read(&VfsPath::parse(&format!("{outbox_path}/pending/{replacement}/plan.md")).unwrap())
            .await
            .expect("the replacement is pending");
    }

    /// A restage an endpoint cannot quote a fee for fails as a backend error
    /// the caller may retry, not as invalid input, and replaces nothing.
    #[tokio::test]
    async fn a_restage_without_a_fee_quote_is_a_backend_failure() {
        let SolanaCompleterFixture {
            handler,
            block_height,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let restage = VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap();
        assert!(matches!(
            handler.write(&confirm, b"y").await,
            Err(HandlerError::ApprovalPending(_))
        ));
        block_height.store(UNQUOTED_FEE_HEIGHT, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&restage, b"y").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::Backend(why) if why.contains("could not quote")),
            "{error:?}"
        );
        handler
            .read(&VfsPath::parse(&format!("{outbox_path}/pending/{id}/plan.md")).unwrap())
            .await
            .expect("the entry stays pending");
    }

    /// A transfer staged on a test cluster says in its plan, which the
    /// staging reply repeats, that it moves valueless test SOL.
    #[tokio::test]
    async fn a_solana_plan_on_a_test_cluster_says_it_is_no_payment() {
        let SolanaCompleterFixture {
            handler,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let plan = handler
            .read(
                &VfsPath::parse(&format!(
                    "/alice/0/chains/solana-devnet/outbox/pending/{id}/plan.md"
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        let plan = String::from_utf8(plan).unwrap();
        assert!(
            plan.starts_with(
                "solana-devnet moves test SOL with no value: this is a rehearsal, not a payment.\n"
            ),
            "{plan}"
        );
    }

    /// An approval used up by a sign whose signature Bloom recorded but has
    /// not sent still sends the entry: Bloom's watch keeps broadcasting it.
    #[tokio::test]
    async fn solana_restage_waits_while_a_signed_entry_is_still_sending() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            transient_genesis_failures,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let restage = VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap();
        assert!(matches!(
            handler.write(&confirm, b"y").await,
            Err(HandlerError::ApprovalPending(_))
        ));
        // Bloom has recorded the entry's signature, and every broadcast
        // fails before it reaches the cluster, so the entry stays pending
        // with its approval used while the watch keeps trying.
        transient_genesis_failures.store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        let staged = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap()
            .staged;
        let message = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &staged.message_b64,
        )
        .unwrap();
        let signature = {
            use ed25519_dalek::Signer as _;
            broker.signing_key.sign(&message).to_bytes()
        };
        outbox
            .record_signature(
                "alice",
                "solana-devnet",
                &id,
                &bs58::encode(signature).into_string(),
            )
            .unwrap();
        broker
            .active_reads_exhausted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // The watch reaches the broadcast: the signature verified.
        let mut reached = false;
        for _ in 0..200 {
            if transient_genesis_failures.load(std::sync::atomic::Ordering::SeqCst) < usize::MAX {
                reached = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            reached,
            "Bloom's watch must be trying to broadcast the signed entry"
        );
        let waiting = handler.write(&restage, b"y").await.unwrap_err().to_string();
        assert!(waiting.contains("can still send it until"), "{waiting}");
    }

    #[tokio::test]
    async fn solana_confirm_is_completed_by_bloom_once_the_owner_approves() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            audit,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();

        // The first confirm prepares the ceremony and returns its challenge,
        // which says Bloom will send on approval.
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        let challenge: serde_json::Value = serde_json::from_slice(
            &handler
                .read(
                    &VfsPath::parse(&format!(
                        "{outbox_path}/pending/{id}/approval_challenge.json"
                    ))
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(challenge["sends_on_approval"], true);
        assert_eq!(challenge["state"], "awaiting_ceremony");
        assert!(
            challenge["next"]
                .as_str()
                .unwrap()
                .contains("Bloom signs and sends this transfer itself"),
            "{}",
            challenge["next"]
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Confirming again before the owner approves is a wait, not a
        // failure: Broker refuses to sign under the inactive approval, and
        // the confirm says the approval is still pending.
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);

        // The owner approves. Nothing more is written: Bloom signs and sends.
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let sent = await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(
            broker.signs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the approval is used exactly once"
        );
        assert!(
            sent.dir
                .join(bloom_solana_tx::outbox::BROADCAST_ATTEMPT_FILE)
                .exists()
        );
        assert!(
            !sent
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE)
                .exists(),
            "a used ceremony is not advertised"
        );
        let listed = handler
            .list(&VfsPath::parse(&format!("{outbox_path}/sent")).unwrap())
            .await
            .unwrap();
        assert!(listed.iter().any(|entry| entry.name == id), "{listed:?}");

        // Bloom's confirm went through the router, so it is journalled as a
        // Machine effect like an agent's write.
        let journalled = format!("/wallets{outbox_path}/pending/{id}/confirm");
        let records = audit.tail(100).unwrap();
        let intent = records
            .iter()
            .find(|record| {
                record.kind == "machine.effect.intent" && record.data["path"] == journalled
            })
            .unwrap_or_else(|| panic!("no journalled confirm in {records:?}"));
        let result = records
            .iter()
            .find(|record| {
                record.kind == "machine.effect.result"
                    && record.data["details"]["correlation_id"]
                        == intent.data["details"]["correlation_id"]
            })
            .expect("the confirm's result is journalled");
        assert_eq!(result.data["details"]["outcome"], "ok");

        // A confirm written after that asked for what already happened: it
        // is answered as the send, and signs nothing more. A mount sees a
        // successful write, not ENOENT.
        handler.write(&confirm, b"y").await.unwrap();
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Cancelling a sent entry is still refused, with where it went.
        let error = handler.write(&confirm, b"cancel").await.unwrap_err();
        assert!(
            matches!(
                &error,
                HandlerError::NotFound(message)
                    if message.contains("no longer pending") && message.contains("sent/")
            ),
            "{error:?}"
        );
        let cancel = VfsPath::parse(&format!("{outbox_path}/pending/{id}/cancel")).unwrap();
        let error = handler.write(&cancel, b"y").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::NotFound(message) if message.contains("sent/")),
            "{error:?}"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// `spawn_solana_node` whose `getBlockHeight` answer a test can move,
    /// with `getLatestBlockhash` valid for 150 blocks from it, so a staged
    /// entry can be made to expire.
    async fn spawn_solana_node_with_height(
        height: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let height = height.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                    let request_json = serde_json::from_str::<serde_json::Value>(body)
                        .unwrap_or(serde_json::Value::Null);
                    let current = height.load(std::sync::atomic::Ordering::SeqCst);
                    let result = match request_json["method"].as_str().unwrap_or_default() {
                        "getGenesisHash" => r#""test-genesis""#.to_string(),
                        // A new height is a new blockhash, as on a cluster, so
                        // a restaged message differs from the expired one.
                        "getLatestBlockhash" => {
                            let mut bytes = [0x42u8; 32];
                            bytes[..8].copy_from_slice(&current.to_be_bytes());
                            let blockhash = bs58::encode(bytes).into_string();
                            format!(
                                r#"{{"context":{{"slot":{current}}},"value":{{"blockhash":"{blockhash}","lastValidBlockHeight":{}}}}}"#,
                                current + 150
                            )
                        }
                        "getBlockHeight" => current.to_string(),
                        "getFeeForMessage" => r#"{"context":{"slot":1},"value":5000}"#.to_string(),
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

    /// A confirm that would restage an expired entry inline on a chain that
    /// now identifies as another cluster refuses as invalid, as an explicit
    /// restage does: no retry of the same entry can succeed.
    #[tokio::test]
    async fn an_inline_restage_on_a_repinned_chain_is_refused_as_invalid() {
        let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_height(height.clone()).await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let entry = outbox.read("alice", "solana-devnet", &id).unwrap();
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.dir.join("intent.json")).unwrap()).unwrap();
        record["genesis_hash"] = "earlier-genesis".into();
        std::fs::write(
            entry.dir.join("intent.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        height.store(200, std::sync::atomic::Ordering::SeqCst);
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(why) if why.contains("was staged on earlier-genesis")),
            "{error:?}"
        );
        assert_eq!(
            outbox.list("alice", "solana-devnet", pending).unwrap(),
            vec![id]
        );
    }

    /// A confirm of an entry whose blockhash expired before any ceremony was
    /// prepared stages the same transfer again and asks the owner for the
    /// replacement, instead of telling the agent to do exactly that by hand.
    #[tokio::test]
    async fn confirm_before_any_ceremony_restages_an_expired_blockhash_inline() {
        let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_height(height.clone()).await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let expired_id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);

        // The cluster moves past the staged window before anyone confirms.
        height.store(200, std::sync::atomic::Ordering::SeqCst);
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{expired_id}/confirm")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        let HandlerError::ApprovalPending(challenge) = &error else {
            panic!("the replacement's ceremony must be what the confirm answers with: {error:?}");
        };
        let replacement_id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        assert_ne!(replacement_id, expired_id);
        assert!(
            challenge.contains(&format!("/pending/{replacement_id}/")),
            "{challenge}"
        );
        let expired = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &expired_id,
                bloom_solana_tx::outbox::SolanaOutboxState::Failed,
            )
            .unwrap();
        assert_eq!(
            expired.staged.status,
            bloom_solana_tx::SolanaTxStatus::Expired
        );
        let advice: serde_json::Value = serde_json::from_slice(
            &std::fs::read(expired.dir.join("restage_advice.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(advice["replacement_id"], replacement_id);
        let replacement = outbox
            .read_in_state("alice", "solana-devnet", &replacement_id, pending)
            .unwrap();
        assert_eq!(replacement.staged.last_valid_block_height, 350);
        assert!(
            replacement
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE)
                .exists(),
            "the owner is asked for the replacement"
        );
        assert_eq!(
            broker.signs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a ceremony was prepared; nothing was signed"
        );
    }

    /// The inline restage retired the entry the caller confirmed. If asking
    /// the owner for its replacement then fails, the error names the
    /// replacement, so the caller confirms that instead of staging the
    /// transfer a third time.
    #[tokio::test]
    async fn a_failed_confirm_of_an_inline_replacement_names_it() {
        let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_height(height.clone()).await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let expired_id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        height.store(200, std::sync::atomic::Ordering::SeqCst);
        broker
            .prepare_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{expired_id}/confirm")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        let replacement_id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        assert_ne!(replacement_id, expired_id);
        let message = error.to_string();
        assert!(
            message.contains(&format!("staged again as {replacement_id}"))
                && message.contains(&format!("write confirm to pending/{replacement_id}/")),
            "{message}"
        );
    }

    /// A restage checks the destination against the policy as staging does:
    /// the policy may have dropped it since, and Broker would refuse it.
    #[tokio::test]
    async fn a_restage_rechecks_the_destination() {
        let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_height(height.clone()).await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (fixed, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let value = fixed.get_wallet(&token("alice")).await.unwrap();
        let swappable = Arc::new(SwappableProjection(parking_lot::RwLock::new(value.clone())));
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(swappable.clone(), node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        height.store(200, std::sync::atomic::Ordering::SeqCst);
        *swappable.0.write() = with_solana_destinations(value, &[[0xccu8; 32]]);
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(message) if message.contains("not allowed by the wallet policy")),
            "{error:?}"
        );
        assert_eq!(
            outbox.list("alice", "solana-devnet", pending).unwrap(),
            vec![id],
            "nothing is staged in its place"
        );
    }

    /// Once a ceremony exists for an entry, an expired blockhash is reported
    /// and recorded, never restaged behind the owner's back: the approval
    /// they may be completing names those bytes.
    #[tokio::test]
    async fn confirm_after_a_ceremony_never_restages_inline() {
        let height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1));
        let node = spawn_solana_node_with_height(height.clone()).await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        // The first confirm prepares the ceremony while the blockhash is live.
        assert!(matches!(
            handler.write(&confirm, b"y").await.unwrap_err(),
            HandlerError::ApprovalPending(_)
        ));

        height.store(200, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        // An expired blockhash is a refusal by rule: no retry can send it.
        assert!(
            matches!(&error, HandlerError::Refused(message) if message.contains("restage the transfer")),
            "{error:?}"
        );
        assert_eq!(
            outbox.list("alice", "solana-devnet", pending).unwrap(),
            vec![id.clone()],
            "the entry stays where the owner's ceremony names it"
        );
        let entry = outbox
            .read_in_state("alice", "solana-devnet", &id, pending)
            .unwrap();
        assert!(entry.dir.join(CONFIRM_ERROR_FILE).exists());
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Cancel from a mount or IPC: the `cancel` sink discards an unsigned
    /// entry locally on a body, and never on the empty write a mount makes
    /// when it creates the file.
    #[tokio::test]
    async fn solana_cancel_sink_needs_a_body_and_discards_locally() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let cancel = VfsPath::parse(&format!("{outbox_path}/pending/{id}/cancel")).unwrap();

        let error = handler.write(&cancel, b"").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(message) if message.contains("non-empty")),
            "{error:?}"
        );
        assert_eq!(
            outbox.list("alice", "solana-devnet", pending).unwrap(),
            vec![id.clone()]
        );

        handler.write(&cancel, b"y\n").await.unwrap();
        let cancelled = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Failed,
            )
            .unwrap();
        assert_eq!(
            cancelled.staged.status,
            bloom_solana_tx::SolanaTxStatus::Cancelled
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Once the entry has left `pending/`, its `cancel` is not listed, so
        // a mount creates it with an empty write: that write says where the
        // entry went, not that the body was empty.
        let error = handler.write(&cancel, b"").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::NotFound(message)
                if message.contains("no longer pending") && message.contains(&format!("failed/{id}/"))),
            "{error:?}"
        );
    }

    /// A cancel written after Bloom sent the entry, as a mount writes it (an
    /// empty create, then the body), is told the entry is in `sent/`, and
    /// cancels nothing.
    #[tokio::test]
    async fn a_cancel_after_the_send_says_where_the_entry_went() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let id = outbox
            .list(
                "alice",
                "solana-devnet",
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap()
            .remove(0);
        // Bloom sent it.
        let entry = outbox.read("alice", "solana-devnet", &id).unwrap();
        let signature = bs58::encode([7u8; 64]).into_string();
        outbox
            .write_broadcast_attempt(&entry, &signature, b"raw", 1)
            .unwrap();
        outbox
            .transition(&entry, bloom_solana_tx::outbox::SolanaOutboxState::Sent)
            .unwrap();

        let cancel = VfsPath::parse(&format!("{outbox_path}/pending/{id}/cancel")).unwrap();
        for body in [&b""[..], b"y"] {
            let error = handler.write(&cancel, body).await.unwrap_err();
            assert!(
                matches!(&error, HandlerError::NotFound(message)
                    if message.contains("no longer pending") && message.contains(&format!("sent/{id}/"))),
                "{body:?}: {error:?}"
            );
        }
        assert_eq!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Sent
                )
                .unwrap(),
            vec![id]
        );
    }

    /// Cancelling an entry whose owner was asked also withdraws that request
    /// from Broker, by the operation id the ceremony was prepared under, so
    /// the owner is not left holding a live approval for a discarded
    /// transfer. Nothing is signed.
    #[tokio::test]
    async fn a_solana_cancel_withdraws_its_ceremony() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        let prepared = broker.prepared_operations.lock().clone();
        assert_eq!(prepared.len(), 1, "{prepared:?}");

        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{id}/cancel")).unwrap(),
                b"y",
            )
            .await
            .unwrap();
        assert_eq!(*broker.cancelled_ceremonies.lock(), prepared);
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A ceremony whose challenge cannot be recorded is withdrawn: nothing
    /// could find it to cancel it later, and nothing would send on it. A
    /// cancel landing between Broker's prepare and the challenge write is
    /// one such case; an entry directory that refuses the write is another.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_solana_ceremony_whose_challenge_is_not_recorded_is_withdrawn() {
        use std::os::unix::fs::PermissionsExt as _;
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let dir = outbox
            .read_in_state("alice", "solana-devnet", &id, pending)
            .unwrap()
            .dir;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let error = handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap(),
                b"y",
            )
            .await
            .unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            !matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        let prepared = broker.prepared_operations.lock().clone();
        assert_eq!(prepared.len(), 1, "{prepared:?}");
        assert_eq!(*broker.cancelled_ceremonies.lock(), prepared);
    }

    /// A ceremony whose challenge write failed is withdrawn, unless the
    /// pending entry already advertises that same approval: a repeat confirm
    /// gets the same ceremony back from Broker, and its link still works.
    #[tokio::test]
    async fn an_unrecorded_ceremony_is_kept_only_while_its_entry_advertises_it() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        let entry = outbox
            .read_in_state("alice", "solana-devnet", &id, pending)
            .unwrap();
        let engine = handler.solana_engine("solana-devnet").unwrap();
        outbox
            .write_approval_challenge(&entry, br#"{"approval_id":"ap-live"}"#)
            .unwrap();

        // The same approval is still advertised: kept.
        withdraw_unless_advertised(&engine, &entry, "ap-live").await;
        assert!(broker.cancelled_ceremonies.lock().is_empty());
        // Another approval is not: withdrawn.
        withdraw_unless_advertised(&engine, &entry, "ap-other").await;
        assert_eq!(broker.cancelled_ceremonies.lock().len(), 1);
        // A cancel moved the entry: nothing advertises it any more.
        engine.cancel("alice", &id).await.unwrap();
        broker.cancelled_ceremonies.lock().clear();
        withdraw_unless_advertised(&engine, &entry, "ap-live").await;
        assert_eq!(broker.cancelled_ceremonies.lock().len(), 1);
    }

    /// A Solana handler over a stub node, approving Broker and the account-0
    /// projection, ready to stage; shared by the destination preflight tests.
    fn solana_handler_with_projection(
        projection: Arc<dyn WalletProjectionReader>,
        node: String,
        broker: std::sync::Arc<SolanaApprovingBroker>,
    ) -> (
        WalletsHandler,
        bloom_solana_tx::outbox::SolanaOutbox,
        tempfile::TempDir,
    ) {
        solana_handler_on_cluster(projection, node, broker, "test-genesis")
    }

    /// As [`solana_handler_with_projection`], its chain pinned to `genesis`.
    fn solana_handler_on_cluster(
        projection: Arc<dyn WalletProjectionReader>,
        node: String,
        broker: std::sync::Arc<SolanaApprovingBroker>,
        genesis: &str,
    ) -> (
        WalletsHandler,
        bloom_solana_tx::outbox::SolanaOutbox,
        tempfile::TempDir,
    ) {
        let f = make_handler_with_chain(true);
        let tmp = tempfile::tempdir().unwrap();
        let outbox =
            bloom_solana_tx::outbox::SolanaOutbox::new(tmp.path().join("solana-outbox")).unwrap();
        let client = bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
            name: "solana-devnet".into(),
            endpoints: vec![bloom_solana::EndpointSpec {
                url: node,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            }],
            expected_genesis_base58: Some(genesis.into()),
        })
        .unwrap();
        let signer = bloom_solana_tx::signing::SolanaTransferSigner::from_catalog(
            bloom_machine_client::MachineBrokerClient::new(broker.clone()),
            &solana_native_catalog(),
        )
        .unwrap();
        let engine = bloom_solana_tx::engine::SolanaTransferEngine::new(
            outbox.clone(),
            client,
            signer,
            "solana-devnet",
        );
        let handler = f
            .handler
            .with_projection_reader(projection)
            .with_broker(Some(bloom_machine_client::MachineBrokerClient::new(broker)))
            .with_solana(std::collections::BTreeMap::from([(
                "solana-devnet".to_string(),
                std::sync::Arc::new(engine),
            )]));
        (handler, outbox, tmp)
    }

    /// A projection whose policy a test can replace between writes.
    struct SwappableProjection(parking_lot::RwLock<WalletProjection>);

    #[async_trait]
    impl WalletProjectionReader for SwappableProjection {
        async fn list_wallets(
            &self,
        ) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.read().clone()])
        }

        async fn get_wallet(
            &self,
            _wallet_id: &Token,
        ) -> Result<WalletProjection, bloom_broker_api::ProtocolError> {
            Ok(self.0.read().clone())
        }

        fn cached_wallets(&self) -> Result<Vec<WalletProjection>, bloom_broker_api::ProtocolError> {
            Ok(vec![self.0.read().clone()])
        }
    }

    /// The same projection with its policy's Solana destinations replaced.
    fn with_solana_destinations(
        mut projection: WalletProjection,
        destinations: &[[u8; 32]],
    ) -> WalletProjection {
        let mut canonical: CanonicalWalletPolicy =
            serde_json::from_slice(&projection.policy.canonical_policy.decode()).unwrap();
        canonical.allowed_destinations = destinations
            .iter()
            .map(|destination| bloom_broker_api::PolicyDestination {
                chain: token("solana"),
                destination: bs58::encode(destination).into_string(),
            })
            .collect();
        let bytes = serde_jcs::to_vec(&canonical).unwrap();
        projection.policy.policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&bytes).into());
        projection.policy.canonical_policy = Base64UrlBytes::from_bytes(&bytes);
        projection
    }

    /// A destination the wallet policy does not allow is refused when it is
    /// staged, with the reason and the fix, so the owner is never asked to
    /// approve a transfer the Broker would refuse (bloom#287).
    #[tokio::test]
    async fn solana_new_tx_refuses_a_destination_the_policy_does_not_allow() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let allowed = bs58::encode([0xbbu8; 32]).into_string();
        let unlisted = bs58::encode([0xeeu8; 32]).into_string();
        let new_tx = VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap();

        let error = handler
            .write(
                &new_tx,
                serde_json::to_vec(&serde_json::json!({
                    "destination": unlisted, "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        let HandlerError::Invalid(message) = &error else {
            panic!("{error:?}");
        };
        assert!(
            message.contains("not allowed by the wallet policy")
                && message.contains(&unlisted)
                && message.contains(&allowed)
                && message.contains("wallets/alice/policy.json"),
            "{message}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty(),
            "nothing is staged for a refused destination"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);

        // The allowed destination stages as before.
        handler
            .write(
                &new_tx,
                serde_json::to_vec(&serde_json::json!({
                    "destination": allowed, "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
    }

    /// A transfer to the paying account itself is refused at staging: the
    /// Broker's transfer verifier rejects its two-account layout, which on
    /// devnet cost the owner an approval that could never sign.
    #[tokio::test]
    async fn solana_new_tx_refuses_a_transfer_to_the_paying_account() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let self_key = broker.pubkey();
        let (fixed, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &self_key);
        // The policy allows the account's own address, as the owner did live.
        let value = with_solana_destinations(
            fixed.get_wallet(&token("alice")).await.unwrap(),
            &[self_key],
        );
        let projection = Arc::new(SwappableProjection(parking_lot::RwLock::new(value)));
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());
        let self_address = bs58::encode(self_key).into_string();

        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": self_address, "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        let HandlerError::Invalid(message) = &error else {
            panic!("{error:?}");
        };
        assert!(
            message.contains("own address") && message.contains(&self_address),
            "{message}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty(),
            "nothing is staged for a self-transfer"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A body for a test cluster must say so: without `test_network`,
    /// nothing is staged and the Broker is never asked.
    #[tokio::test]
    async fn solana_new_tx_on_a_test_cluster_requires_the_test_network_flag() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(projection, node, broker.clone());

        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/send.tx").unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000,
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        let HandlerError::Invalid(message) = &error else {
            panic!("{error:?}");
        };
        assert!(
            message.contains("solana-devnet is a test network")
                && message.contains("\"test_network\":true"),
            "{message}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty(),
            "nothing is staged without the flag"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A body that says `test_network` is refused on a mainnet-beta cluster,
    /// whatever the chain is called: nothing is staged, and the policy is
    /// never consulted for a destination the body did not mean to pay.
    #[tokio::test]
    async fn solana_new_tx_on_mainnet_refuses_the_test_network_flag() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let _ = socket.read(&mut [0u8; 8192]).await;
                    let payload = format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":"{}"}}"#,
                        bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH
                    );
                    let _ = socket
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                                payload.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) = solana_handler_on_cluster(
            projection,
            node,
            broker.clone(),
            bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH,
        );

        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/send.tx").unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    // Not on the policy's list: the network is refused first.
                    "destination": bs58::encode([0xeeu8; 32]).into_string(),
                    "lamports": 1_000_000,
                    "test_network": true,
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        let HandlerError::Invalid(message) = &error else {
            panic!("{error:?}");
        };
        assert!(
            message.contains("is Solana mainnet, where SOL is real money"),
            "{message}"
        );
        assert!(
            outbox
                .list(
                    "alice",
                    "solana-devnet",
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A chain whose endpoint answers as another cluster stays refused until
    /// its configuration changes, so staging and restage report it as the
    /// caller's to fix, never as a failure a retry may pass.
    #[test]
    fn a_chain_answering_as_another_cluster_is_not_retryable_to_stage() {
        use bloom_solana_tx::engine::EngineError;
        let mismatch = EngineError::Chain(bloom_solana::SolanaRpcError::GenesisMismatch {
            chain: "solana-devnet".into(),
            expected: "devnet-genesis".into(),
            observed: "testnet-genesis".into(),
        });
        assert!(
            matches!(solana_stage_err(mismatch), HandlerError::Invalid(message)
                if message.contains("observed testnet-genesis")
                    && message.contains("Nothing new was staged")
                    && message.contains("Ask the operator")),
        );
        let changed = EngineError::GenesisChanged {
            observed: "testnet-genesis".into(),
            staged: "devnet-genesis".into(),
        };
        assert!(matches!(
            solana_stage_err(changed),
            HandlerError::Invalid(message) if !message.contains("Ask the operator")
        ));
        let unreachable = EngineError::Chain(bloom_solana::SolanaRpcError::Decode("x".into()));
        assert!(matches!(
            solana_stage_err(unreachable),
            HandlerError::Backend(_)
        ));
    }

    /// A `new.tx` on a chain whose endpoint answers as another cluster than
    /// its pin is refused as the operator's to fix, with nothing staged and
    /// Broker never asked.
    #[tokio::test]
    async fn a_new_tx_on_a_chain_answering_as_another_cluster_says_who_fixes_it() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (projection, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let (handler, outbox, _tmp) =
            solana_handler_on_cluster(projection, node, broker.clone(), "pinned-genesis");
        let error = handler
            .write(
                &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(message)
                if message.contains("expected pinned-genesis, observed test-genesis")
                    && message.contains("Nothing new was staged")
                    && message.contains("Ask the operator")),
            "{error:?}"
        );
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        assert!(
            outbox
                .list("alice", "solana-devnet", pending)
                .unwrap_or_default()
                .is_empty()
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A restage on a chain re-pinned to another cluster is told the cluster
    /// changed, before any policy check: a policy change could not make it
    /// restage, so the caller is never sent to ask the owner for one.
    #[tokio::test]
    async fn a_restage_on_a_repinned_chain_says_so_before_the_policy() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (fixed, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let value = fixed.get_wallet(&token("alice")).await.unwrap();
        let swappable = Arc::new(SwappableProjection(parking_lot::RwLock::new(value.clone())));
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(swappable.clone(), node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let pending = bloom_solana_tx::outbox::SolanaOutboxState::Pending;
        let id = outbox
            .list("alice", "solana-devnet", pending)
            .unwrap()
            .remove(0);
        // Staged on a cluster the chain no longer identifies as, and the
        // owner has since removed the destination from the policy.
        let entry = outbox.read("alice", "solana-devnet", &id).unwrap();
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.dir.join("intent.json")).unwrap()).unwrap();
        record["genesis_hash"] = "earlier-genesis".into();
        std::fs::write(
            entry.dir.join("intent.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        *swappable.0.write() = with_solana_destinations(value, &[[0xccu8; 32]]);

        let restage = VfsPath::parse(&format!("{outbox_path}/pending/{id}/restage")).unwrap();
        let error = handler.write(&restage, b"y").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(message)
                if message.contains("was staged on earlier-genesis")),
            "{error:?}"
        );
        assert_eq!(
            outbox.list("alice", "solana-devnet", pending).unwrap(),
            vec![id]
        );
    }

    /// The policy can change between staging and the confirm that asks the
    /// owner. The confirm re-checks it before preparing a ceremony, records
    /// the refusal beside the entry, and asks the Broker for nothing.
    #[tokio::test]
    async fn solana_confirm_rechecks_the_destination_before_a_ceremony() {
        let node = spawn_solana_node().await;
        let broker = std::sync::Arc::new(SolanaApprovingBroker::new());
        let (fixed, _, _) =
            bip39_projection_with_solana_account0(Address::repeat_byte(0x11), &broker.pubkey());
        let value = fixed.get_wallet(&token("alice")).await.unwrap();
        let swappable = Arc::new(SwappableProjection(parking_lot::RwLock::new(value.clone())));
        let (handler, outbox, _tmp) =
            solana_handler_with_projection(swappable.clone(), node, broker.clone());
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        handler
            .write(
                &VfsPath::parse(&format!("{outbox_path}/new.tx")).unwrap(),
                serde_json::to_vec(&serde_json::json!({
                    "destination": bs58::encode([0xbbu8; 32]).into_string(),
                    "lamports": 1_000_000, "test_network": true
                }))
                .unwrap()
                .as_slice(),
            )
            .await
            .unwrap();
        let id = outbox
            .list(
                "alice",
                "solana-devnet",
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap()
            .remove(0);

        // The owner removes the destination from the policy before anyone
        // confirms.
        *swappable.0.write() = with_solana_destinations(value, &[[0xccu8; 32]]);
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(&error, HandlerError::Invalid(message) if message.contains("not allowed by the wallet policy")),
            "{error:?}"
        );
        let entry = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        assert!(
            !entry
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE)
                .exists(),
            "no ceremony is prepared for a destination the Broker would refuse"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
        let last_error: serde_json::Value = serde_json::from_slice(
            &handler
                .read(
                    &VfsPath::parse(&format!("{outbox_path}/pending/{id}/{CONFIRM_ERROR_FILE}"))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(last_error["kind"], "destination_not_allowed");
        assert!(
            last_error["next"]
                .as_str()
                .unwrap()
                .contains("wallets/alice/policy.json")
        );
    }

    /// A Machine restart ends the watch. Until a confirm starts it again, the
    /// challenge must not promise that Bloom sends on approval; once one
    /// does, the restarted watch alone sends the owner's approval. The first
    /// confirm runs on a runtime that is then dropped, so its watch is gone
    /// as it would be after a restart, not merely unregistered.
    #[test]
    fn a_confirm_awaiting_approval_restarts_the_watch_a_restart_ended() {
        let main = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = main.block_on(solana_completer_fixture(false));
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let challenge_path = VfsPath::parse(&format!(
            "{outbox_path}/pending/{id}/approval_challenge.json"
        ))
        .unwrap();
        {
            let before_restart = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let error = before_restart
                .block_on(handler.write(&confirm, b"y"))
                .unwrap_err();
            assert!(
                matches!(error, HandlerError::ApprovalPending(_)),
                "{error:?}"
            );
            drop(before_restart);
        }
        // The watch ended with its runtime and released its registration on
        // its own: nothing keeps the challenge promising a send.
        assert!(
            handler.solana_completers.lock().is_empty(),
            "a dropped watch must not stay registered"
        );
        main.block_on(async {
            let read_challenge = || async {
                serde_json::from_slice::<serde_json::Value>(
                    &handler.read(&challenge_path).await.unwrap(),
                )
                .unwrap()
            };
            let unwatched = read_challenge().await;
            assert_eq!(unwatched["sends_on_approval"], false, "{unwatched}");
            assert!(
                unwatched["next"]
                    .as_str()
                    .unwrap()
                    .contains("Write retry_body to retry_path"),
                "{}",
                unwatched["next"]
            );

            let error = handler.write(&confirm, b"y").await.unwrap_err();
            assert!(
                matches!(error, HandlerError::ApprovalPending(_)),
                "{error:?}"
            );
            let watched = read_challenge().await;
            assert_eq!(watched["sends_on_approval"], true, "{watched}");
            assert!(
                watched["next"]
                    .as_str()
                    .unwrap()
                    .contains("Bloom signs and sends this transfer itself"),
                "{}",
                watched["next"]
            );

            broker
                .active
                .store(true, std::sync::atomic::Ordering::SeqCst);
            await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
            assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        });
    }

    /// A repeated confirm reaches Broker just before the owner approves:
    /// Broker refuses, and by the status read the approval is active. The
    /// confirm signs again under it instead of reporting a failure for a
    /// transfer Bloom's own confirm would then send.
    #[tokio::test]
    async fn a_confirm_racing_the_owners_approval_sends_instead_of_failing() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        broker
            .approve_on_refusal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        handler
            .write(&confirm, b"y")
            .await
            .expect("the confirm sends once the approval is active");
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(
            broker.signs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the approval is used exactly once"
        );
    }

    /// The same race, slower: by the time the repeated confirm reads the
    /// approval's status after Broker's refusal, Bloom's own confirm has
    /// already signed under it, so it reads `Exhausted`. That is a send in
    /// progress, not a refusal, and the confirm answers with its outcome.
    #[tokio::test]
    async fn a_confirm_that_reads_its_approval_used_answers_with_the_send() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        broker
            .active_reads_exhausted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .approve_on_refusal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        handler
            .write(&confirm, b"y")
            .await
            .expect("a used approval is a send in progress, not a refusal");
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Broker used the approval but Bloom never received the signature: the
    /// sign's answer was lost, and while Bloom's first confirm ran Broker
    /// could not report the operation that would have recovered it. The
    /// approval then reads `Exhausted` with nothing recorded. Bloom's watch asks Broker once more; Broker refuses
    /// a second sign but returns the signature it made, and Bloom sends it,
    /// instead of handing the agent a recovery it would have to race the
    /// blockhash for. Broker signs once.
    #[tokio::test]
    async fn the_watch_recovers_a_signature_broker_made_but_bloom_lost() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        broker
            .lose_next_answer
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .hold_operation_status
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let entry_dir = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap()
            .dir;
        let last_error = entry_dir.join("last_error.json");
        assert!(!last_error.exists());
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Bloom's first confirm fails with nothing recorded; only then can
        // Broker report the operation, so any recovery is the watch's.
        // Polls, not a deadline, as in `await_solana_sent`.
        for _ in 0..500 {
            if last_error.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(last_error.exists(), "the first confirm fails");
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        broker
            .hold_operation_status
            .store(false, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(broker.retained.lock().unwrap().is_some());
        assert!(
            broker
                .sign_attempts
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2,
            "the watch asked Broker again after the lost answer"
        );
    }

    /// A confirm written after Bloom sent the entry answers with the send
    /// and sends nothing, whichever path it takes: `pending/<id>/confirm`
    /// (which a mount must still find), or `latest/confirm`, which follows
    /// the entry into `sent/<id>/confirm`.
    #[tokio::test]
    async fn a_late_confirm_answers_with_the_send_on_every_path() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let sent = VfsPath::parse(&format!("{outbox_path}/sent/{id}/confirm")).unwrap();
        let error = handler.write(&pending, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        assert!(
            handler.lookup(&sent).await.is_err(),
            "nothing is in sent/ before the send"
        );
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;

        let latest = handler
            .lookup(&VfsPath::parse(&format!("{outbox_path}/latest")).unwrap())
            .await
            .unwrap();
        assert_eq!(
            latest.link_target.as_deref(),
            Some(format!("sent/{id}").as_str())
        );
        for path in [&pending, &sent] {
            let found = handler.lookup(path).await.unwrap();
            assert_eq!(found.kind, crate::handler::EntryKind::File, "{path}");
            handler
                .write(path, b"y")
                .await
                .unwrap_or_else(|error| panic!("{path}: {error:?}"));
        }
        let error = handler.write(&sent, b"cancel").await.unwrap_err();
        assert!(error.to_string().contains("cannot be cancelled"), "{error}");
        assert_eq!(
            broker.signs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a late confirm sends nothing more"
        );
        // Another state's confirm is still not a file.
        assert!(
            handler
                .lookup(&VfsPath::parse(&format!("{outbox_path}/failed/{id}/confirm")).unwrap())
                .await
                .is_err()
        );
    }

    /// A finalized receipt decides a late confirm's answer: a transfer that
    /// landed but failed on chain is reported as failed, not as sent.
    #[tokio::test]
    async fn a_late_confirm_of_a_transfer_that_failed_on_chain_says_so() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&pending, b"y").await.unwrap_err();
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let sent = await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        std::fs::write(
            sent.dir.join("receipt.json"),
            serde_json::to_vec(&serde_json::json!({
                "outcome": "failed",
                "signature": "sig",
                "err": {"InstructionError": [0, {"Custom": 1}]},
                "confirmation_status": "finalized",
            }))
            .unwrap(),
        )
        .unwrap();
        let error = handler.write(&pending, b"y").await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("landed but failed on chain") && message.contains("InstructionError"),
            "{message}"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Bloom's own confirm tries again when sending failed before the entry
    /// left `pending/` (here Broker refused to sign for a moment), instead
    /// of leaving an approved transfer unsent.
    #[tokio::test]
    async fn bloom_retries_a_send_on_approval_that_failed_before_the_send() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&pending, b"y").await.unwrap_err();
        // Both signs of Bloom's first confirm fail: the confirm itself
        // signs again once, so only the watch's next try can succeed.
        broker
            .transient_sign_failures
            .store(2, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(
            broker
                .transient_sign_failures
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// When signing succeeds but preflight broadcast fails before the entry
    /// leaves `pending/`, the approval challenge stays in place so the
    /// watcher retries and finishes the send without signing again (even if
    /// Broker reports the single-use approval `EXHAUSTED`).
    #[tokio::test]
    async fn bloom_retries_a_transient_broadcast_failure_before_sent() {
        let SolanaCompleterFixture {
            handler,
            broker,
            transient_genesis_failures,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&pending, b"y").await.unwrap_err();
        // Two failures: the agent's confirm below takes one, and Bloom's own
        // first attempt takes the other, so only its retry can send.
        transient_genesis_failures.store(2, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let first_err = handler
            .write(&pending, b"y")
            .await
            .expect_err("first confirm must fail when getGenesisHash fails during broadcast");
        assert!(
            first_err
                .to_string()
                .contains("not sent yet; Bloom is still trying until"),
            "{first_err}"
        );
        assert!(
            first_err
                .to_string()
                .contains("do not stage it again; write cancel to stop it"),
            "{first_err}"
        );
        let pending_entry = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .expect("entry must remain pending after preflight broadcast failure");
        let last_error: serde_json::Value = serde_json::from_slice(
            &std::fs::read(pending_entry.dir.join(CONFIRM_ERROR_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(last_error["kind"], "retrying");
        assert!(
            last_error["next"]
                .as_str()
                .unwrap_or_default()
                .contains("not sent yet; Bloom is still trying until"),
            "{last_error}"
        );
        // Simulate Broker marking the single-use approval EXHAUSTED once signed.
        broker
            .active_reads_exhausted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let sent = await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(
            transient_genesis_failures.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            broker.signs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the retry reuses the recorded signature instead of signing again"
        );
        assert!(
            !sent
                .dir
                .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE)
                .exists(),
            "the approval challenge is cleared once the entry moves to sent/"
        );
    }

    /// The confirm that itself signs and broadcasts, when the broadcast
    /// fails after the entry moved to `sent/`, answers as a later confirm
    /// does: the transfer is signed and may land, so do not stage it again.
    /// The bare RPC error would read like a clean refusal.
    #[tokio::test]
    async fn the_confirm_whose_broadcast_fails_after_the_move_warns_against_restaging() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(true).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );
        // The owner approves just as this confirm reaches Broker, so this
        // confirm signs and broadcasts, before Bloom's watch polls again.
        broker
            .approve_on_refusal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("did not submit")
                && message.contains("simulation failed")
                && message.contains("do not stage it again before then"),
            "{message}"
        );
        let sent =
            await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::BROADCAST_ERROR_FILE).await;
        assert!(
            !sent
                .dir
                .join(bloom_solana_tx::outbox::SUBMISSION_FILE)
                .exists()
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Once the reconciler marks a submitted transfer unresolved, a late
    /// confirm no longer reports it as sent.
    #[tokio::test]
    async fn a_late_confirm_of_an_unresolved_transfer_says_so() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            block_height,
            chains,
            audit,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&pending, b"y").await.unwrap_err();
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let sent = await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        handler.write(&pending, b"y").await.expect("submitted");
        // No RPC reports the signature, and the blockhash window closes: the
        // reconciler marks the transfer unresolved and leaves submitted.json.
        block_height.store(200, std::sync::atomic::Ordering::SeqCst);
        bloom_solana_tx::reconcile::SolanaReconciler::new(outbox.clone(), chains, audit)
            .tick()
            .await;
        assert!(
            sent.dir
                .join(bloom_solana_tx::types::UNRESOLVED_FILE)
                .is_file()
        );
        assert!(
            sent.dir
                .join(bloom_solana_tx::outbox::SUBMISSION_FILE)
                .is_file()
        );
        let error = handler.write(&pending, b"y").await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("can no longer land") && message.contains("unresolved.md"),
            "{message}"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// `latest/confirm` from IPC or MCP: the handler refuses the linked
    /// name, which IPC answers by following `latest` (as a kernel mount does
    /// itself) to `sent/<id>/confirm`. Through the router with the real
    /// handler, that late confirm answers with the send and sends nothing.
    #[tokio::test]
    async fn a_late_confirm_through_latest_reaches_the_sent_entry() {
        let SolanaCompleterFixture {
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs: vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/wallets/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = vfs.write(&pending, b"y").await.unwrap_err();
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;

        let linked = VfsPath::parse(&format!("{outbox_path}/latest/confirm")).unwrap();
        let refused = vfs.write(&linked, b"y").await.unwrap_err();
        assert!(
            matches!(
                refused,
                HandlerError::PermissionDenied | HandlerError::NotFound(_)
            ),
            "IPC follows the link only after this refusal: {refused:?}"
        );
        let latest = vfs
            .lookup(&VfsPath::parse(&format!("{outbox_path}/latest")).unwrap())
            .await
            .unwrap();
        let target = latest.link_target.expect("latest is a link");
        assert_eq!(target, format!("sent/{id}"));
        let followed = VfsPath::parse(&format!("{outbox_path}/{target}/confirm")).unwrap();
        assert_eq!(
            vfs.lookup(&followed).await.unwrap().kind,
            crate::handler::EntryKind::File
        );
        vfs.write(&followed, b"y")
            .await
            .expect("a late confirm answers with the send");
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Bloom's own confirm is a journalled write: while the journal refuses
    /// mutations, the owner's approval sends nothing.
    #[tokio::test]
    async fn bloom_sends_nothing_while_the_journal_refuses_mutations() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            audit,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let pending = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&pending, b"y").await.unwrap_err();
        audit.latch_mutations("test: journal unavailable");
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Several polls of the watch, each refused before the handler.
        tokio::time::sleep(SOLANA_APPROVAL_POLL * 4).await;
        assert!(
            outbox
                .read_in_state(
                    "alice",
                    "solana-devnet",
                    &id,
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending,
                )
                .is_ok(),
            "the entry stays pending"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// An expired blockhash is a refusal by rule, typed so that Bloom's own
    /// watch stops instead of retrying it until its deadline.
    #[test]
    fn a_permanent_engine_error_is_classified_by_type() {
        use bloom_solana_tx::engine::EngineError;
        let expired = EngineError::BlockhashExpired {
            last_valid_block_height: 100,
            current: 101,
        };
        assert!(is_permanent_solana_confirm_error(&solana_confirm_err(
            &expired
        )));
        let changed = EngineError::GenesisChanged {
            observed: "a".into(),
            staged: "b".into(),
        };
        assert!(is_permanent_solana_confirm_error(&solana_confirm_err(
            &changed
        )));
        // Broker's refusal is judged by the retry contract it carries, not
        // its wording: one it says to retry is retried even if it mentions
        // an expired blockhash, and a policy limit stands.
        let broker = |code, message: &str| {
            EngineError::Signer(bloom_solana_tx::signing::SolanaSignError::Broker(
                bloom_broker_api::ProtocolError::new(code, message),
            ))
        };
        let unavailable = broker(
            bloom_broker_api::ProtocolErrorCode::ServiceUnavailable,
            "staged blockhash expired?",
        );
        assert!(!is_permanent_solana_confirm_error(&solana_confirm_err(
            &unavailable
        )));
        let limited = broker(
            bloom_broker_api::ProtocolErrorCode::LimitExceededValue,
            "try again shortly",
        );
        assert!(is_permanent_solana_confirm_error(&solana_confirm_err(
            &limited
        )));
        // Bloom's own checks fail the same way on every try.
        let invalid = EngineError::Invalid("recorded signature does not verify".into());
        assert!(is_permanent_solana_confirm_error(&solana_confirm_err(
            &invalid
        )));
        // So does anything the handler rejects before signing, such as an
        // account that no longer resolves; only a backend or I/O failure may
        // pass, and an approval still pending is a wait.
        for stands in [
            HandlerError::invalid("account 0 is ambiguous"),
            HandlerError::not_found("pending/sol-1"),
            HandlerError::PermissionDenied,
        ] {
            assert!(is_permanent_solana_confirm_error(&stands), "{stands:?}");
        }
        for passes in [
            HandlerError::backend("Broker unavailable"),
            HandlerError::Io(std::io::Error::other("disk busy")),
            HandlerError::ApprovalPending("pending/sol-1/approval_challenge.json".into()),
        ] {
            assert!(!is_permanent_solana_confirm_error(&passes), "{passes:?}");
        }
        // How Broker refuses a sign before the owner approves: only the
        // approval's state explains it, unlike a policy limit or Bloom's own
        // check.
        let inactive = broker(
            bloom_broker_api::ProtocolErrorCode::ClaimInvalid,
            "approval is not active",
        );
        assert!(refused_for_approval_state(&inactive));
        assert!(!refused_for_approval_state(&limited));
        assert!(!refused_for_approval_state(&EngineError::Signer(
            "Broker returned a signature that does not verify over the raw message".into()
        )));
    }

    /// Broker refuses every sign under the owner's active approval for a
    /// reason that stands (a policy value limit). Bloom's watch stops at the
    /// first refusal instead of asking again every poll until its deadline,
    /// and the entry says it was refused, not that Bloom is still trying.
    #[tokio::test]
    async fn bloom_stops_on_a_broker_refusal_that_stands() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .permanent_refusal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(SOLANA_APPROVAL_POLL * 6).await;
        assert!(
            handler.solana_completers.lock().is_empty(),
            "the watch stops on a refusal that stands"
        );
        // The first confirm only prepared the ceremony. Bloom's own confirm
        // signs, is refused, signs once more to rule out a race, and stops.
        assert_eq!(
            broker
                .sign_attempts
                .load(std::sync::atomic::Ordering::SeqCst),
            2,
            "Bloom's sign and its one repeat, and nothing after"
        );
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        let last_error: serde_json::Value =
            serde_json::from_slice(&std::fs::read(pending.dir.join(CONFIRM_ERROR_FILE)).unwrap())
                .unwrap();
        assert_eq!(last_error["kind"], "refused", "{last_error}");
        assert!(
            last_error["error"]
                .as_str()
                .unwrap()
                .contains("LIMIT_EXCEEDED_VALUE"),
            "{last_error}"
        );
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(matches!(error, HandlerError::Refused(_)), "{error:?}");
        assert!(!error.to_string().contains("still trying"), "{error}");
    }

    /// The owner declined, and Broker's answer to the sign is one it says
    /// to retry (here it is briefly unavailable). The approval can no longer
    /// sign, so the confirm must not say that Bloom is still trying, and
    /// the watch ends.
    #[tokio::test]
    async fn a_declined_approval_is_not_reported_as_retrying() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .transient_sign_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .declined
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(!error.to_string().contains("still trying"), "{error}");
        tokio::time::sleep(SOLANA_APPROVAL_POLL * 3).await;
        assert!(handler.solana_completers.lock().is_empty());
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        let last_error: serde_json::Value =
            serde_json::from_slice(&std::fs::read(pending.dir.join(CONFIRM_ERROR_FILE)).unwrap())
                .unwrap();
        assert_ne!(last_error["kind"], "retrying", "{last_error}");
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// `last_error.json` of a pending entry. Bloom's own confirm clears it
    /// as it starts and records it again as it fails, so a read between the
    /// two waits for the record instead of failing.
    async fn read_solana_confirm_error(
        outbox: &bloom_solana_tx::outbox::SolanaOutbox,
        id: &str,
    ) -> serde_json::Value {
        for _ in 0..100 {
            let record = outbox
                .read_in_state(
                    "alice",
                    "solana-devnet",
                    id,
                    bloom_solana_tx::outbox::SolanaOutboxState::Pending,
                )
                .ok()
                .and_then(|entry| std::fs::read(entry.dir.join(CONFIRM_ERROR_FILE)).ok())
                .and_then(|bytes| serde_json::from_slice(&bytes).ok());
            if let Some(record) = record {
                return record;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("pending/{id} has no readable {CONFIRM_ERROR_FILE}");
    }

    /// The owner approved, and then Broker is briefly unavailable: signing
    /// fails and the approval's status cannot be read. Bloom's watch keeps
    /// polling through that and sends once Broker answers, so the agent's
    /// confirm meanwhile must warn against staging the transfer again, not
    /// report a refusal.
    #[tokio::test]
    async fn a_broker_outage_keeps_the_warning_against_paying_twice() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        broker
            .transient_sign_failures
            .store(2, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(matches!(error, HandlerError::Backend(_)), "{error:?}");
        assert!(error.to_string().contains("still trying"), "{error}");
        assert!(
            error.to_string().contains("do not stage it again"),
            "{error}"
        );
        assert!(!error.to_string().contains("backend: backend"), "{error}");
        let record = read_solana_confirm_error(&outbox, &id).await;
        assert_eq!(record["kind"], "retrying", "{record}");
        // Broker answers again, and Bloom sends without the agent.
        broker
            .status_failures
            .store(0, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Broker's approval status cannot be read, but its refusal to sign is a
    /// policy limit, which stands however the approval reads. The confirm
    /// is refused, not told that Bloom is still trying.
    #[tokio::test]
    async fn an_unreadable_status_does_not_soften_a_refusal_that_stands() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        broker
            .permanent_refusal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(matches!(error, HandlerError::Refused(_)), "{error:?}");
        assert!(
            error.to_string().contains("LIMIT_EXCEEDED_VALUE"),
            "{error}"
        );
        assert!(!error.to_string().contains("still trying"), "{error}");
        assert_eq!(
            read_solana_confirm_error(&outbox, &id).await["kind"],
            "refused"
        );
    }

    /// Broker answers with a signature Bloom's own check rejects, while the
    /// approval's status cannot be read. That is Bloom's verdict on the
    /// answer, not Broker's refusal, so it stands: nothing is recorded or
    /// sent, and the confirm does not say Bloom is still trying.
    #[tokio::test]
    async fn a_signature_bloom_rejects_is_not_a_refusal_to_wait_out() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        broker
            .bad_signature
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(matches!(error, HandlerError::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("does not verify"), "{error}");
        assert!(!error.to_string().contains("still trying"), "{error}");
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        assert!(
            outbox.recorded_signature(&pending).unwrap().is_none(),
            "a rejected signature is never recorded"
        );
    }

    /// A promise to keep trying names when Bloom stops. Once that moment has
    /// passed, no confirm makes the promise: nothing is left to keep it.
    #[tokio::test]
    async fn bloom_promises_nothing_past_its_watch_deadline() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        let engine = handler.solana_engine("solana-devnet").unwrap();
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        let path = pending
            .dir
            .join(bloom_solana_tx::outbox::APPROVAL_CHALLENGE_FILE);
        let mut challenge: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(
            handler
                .solana_still_trying_until(&engine, "alice", "solana-devnet", &id, &pending.dir)
                .await
                .is_some(),
            "the watch runs and its deadline is ahead"
        );
        challenge["expiry_ms"] = serde_json::json!(1);
        std::fs::write(&path, serde_json::to_vec(&challenge).unwrap()).unwrap();
        assert!(
            handler
                .solana_still_trying_until(&engine, "alice", "solana-devnet", &id, &pending.dir)
                .await
                .is_none(),
            "a deadline already past promises nothing"
        );
    }

    /// No watch is running (a Machine restart ended it), and a confirm fails
    /// because Broker refuses for the approval's state while that state
    /// cannot be read. The confirm says the failure may pass and why, and
    /// the entry records it as transient, not refused.
    #[tokio::test]
    async fn a_failure_that_may_pass_is_recorded_as_transient() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        // What a restart leaves: no watch registered for the approval.
        handler.solana_completers.lock().clear();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(matches!(error, HandlerError::Backend(_)), "{error:?}");
        assert!(
            error
                .to_string()
                .contains("approval status could not be read"),
            "{error}"
        );
        assert!(!error.to_string().contains("still trying"), "{error}");
        let record = read_solana_confirm_error(&outbox, &id).await;
        assert_eq!(record["kind"], "transient", "{record}");
        assert!(
            record["next"].as_str().unwrap().contains("may pass"),
            "{record}"
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A repeated confirm while the owner has not approved yet, and Broker's
    /// approval status cannot be read. Broker's refusal to sign then says
    /// nothing about whether the owner will approve, and Bloom's watch is
    /// still waiting to send, so the confirm is not refused.
    #[tokio::test]
    async fn an_unreadable_status_does_not_turn_a_wait_into_a_refusal() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .status_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(!matches!(error, HandlerError::Refused(_)), "{error:?}");
        assert!(
            error.to_string().contains("do not stage it again"),
            "{error}"
        );
        broker
            .status_failures
            .store(0, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Bloom was retrying a send that failed for a moment, and said so;
    /// then the owner's approval ended. The entry no longer says Bloom is
    /// still trying once the watch has stopped.
    #[tokio::test]
    async fn a_retrying_note_does_not_outlive_the_watch() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .transient_sign_failures
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(error.to_string().contains("still trying"), "{error}");
        assert_eq!(
            read_solana_confirm_error(&outbox, &id).await["kind"],
            "retrying"
        );
        broker
            .declined
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(SOLANA_APPROVAL_POLL * 3).await;
        assert!(handler.solana_completers.lock().is_empty());
        let settled = read_solana_confirm_error(&outbox, &id).await;
        assert_eq!(settled["kind"], "stopped", "{settled}");
        let said = settled["error"].as_str().unwrap();
        assert!(said.contains("its approval is cancelled"), "{settled}");
        assert!(said.contains("SERVICE_UNAVAILABLE"), "{settled}");
        // Nothing in the record still promises a send.
        assert!(!settled.to_string().contains("still trying"), "{settled}");
        assert!(!settled.to_string().contains("do not stage"), "{settled}");
        assert!(!said.contains("backend: backend"), "{settled}");
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A mount resolves a path one component at a time. After Bloom sends
    /// the entry, `pending/<id>` must still resolve, as well as the
    /// `confirm` in it, or a late confirm through it never arrives; listed,
    /// it holds only that `confirm`.
    #[tokio::test]
    async fn a_sent_entrys_pending_directory_still_resolves_for_a_late_confirm() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(false).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let dir = VfsPath::parse(&format!("{outbox_path}/pending/{id}")).unwrap();
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let _ = handler.write(&confirm, b"y").await.unwrap_err();
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::SUBMISSION_FILE).await;
        let entry = handler.lookup(&dir).await.unwrap();
        assert_eq!(entry.kind, crate::handler::EntryKind::Dir, "{entry:?}");
        assert!(handler.lookup(&confirm).await.is_ok());
        let names: Vec<String> = handler
            .list(&dir)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(names, ["confirm"]);
        handler.write(&confirm, b"y").await.unwrap();
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // An id that was never staged is still not found.
        let unknown =
            VfsPath::parse(&format!("{outbox_path}/pending/{}", "0".repeat(id.len()))).unwrap();
        assert!(handler.lookup(&unknown).await.is_err());
    }

    #[tokio::test]
    async fn solana_confirm_after_a_failed_simulation_is_not_reported_as_sent() {
        let SolanaCompleterFixture {
            handler,
            broker,
            outbox,
            id,
            audit: _audit,
            _tmp,
            _solana_tmp,
            _vfs,
            ..
        } = solana_completer_fixture(true).await;
        let outbox_path = "/alice/0/chains/solana-devnet/outbox";
        let confirm = VfsPath::parse(&format!("{outbox_path}/pending/{id}/confirm")).unwrap();
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(error, HandlerError::ApprovalPending(_)),
            "{error:?}"
        );

        // The owner approves; Bloom signs, then its simulation fails. The
        // entry is in `sent/`, but nothing was submitted.
        broker
            .active
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let sent =
            await_solana_sent(&outbox, &id, bloom_solana_tx::outbox::BROADCAST_ERROR_FILE).await;
        assert!(
            !sent
                .dir
                .join(bloom_solana_tx::outbox::SUBMISSION_FILE)
                .exists()
        );
        let recorded: serde_json::Value = serde_json::from_slice(
            &handler
                .read(
                    &VfsPath::parse(&format!(
                        "{outbox_path}/sent/{id}/{}",
                        bloom_solana_tx::outbox::BROADCAST_ERROR_FILE
                    ))
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(recorded["submitted"], false);

        // A confirm written now must not report a send that never happened.
        let error = handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            matches!(
                &error,
                HandlerError::Backend(message)
                    if message.contains("did not submit") && message.contains("simulation failed")
            ),
            "{error:?}"
        );
        // Simulation gave the signed bytes to an RPC, so the transaction can
        // still land: the answer must not invite a replacement before its
        // blockhash expires, which could pay twice.
        assert!(
            error
                .to_string()
                .contains("do not stage it again before then")
                && !error.to_string().contains("Nothing was sent"),
            "{error}"
        );
        assert!(
            recorded["next"]
                .as_str()
                .unwrap()
                .contains("Do not stage it again before then"),
            "{}",
            recorded["next"]
        );
        assert_eq!(broker.signs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn solana_chain_outbox_dispatches_through_the_solana_engine() {
        let f = make_handler_with_chain(true);
        let solana_tmp = tempfile::tempdir().unwrap();
        let (engine, outbox) = solana_engine_fixture(&solana_tmp);
        // The fixture wallet carries account 0's Solana family and the
        // staged entry belongs to it. An entry from another account must stay
        // invisible here; that fence is asserted below.
        let child_pubkey = [0xccu8; 32];
        let (projection, sol0_address, sol0_fingerprint) =
            bip39_projection_with_solana_account0(f.wallet_addr, &child_pubkey);
        let staged = bloom_solana_tx::types::StagedSolanaTransfer {
            id: "0001-00001".into(),
            wallet: "alice".into(),
            chain: "solana-devnet".into(),
            fee_payer: sol0_address.clone(),
            account_fingerprint: Some(sol0_fingerprint.clone()),
            account_derivation_path: Some("m/44'/501'/0'/0'".into()),
            destination: "DEST111111111111111111111111111111111111111".into(),
            lamports: 1_000_000,
            fee_lamports: 5_000,
            genesis_hash: "GENESIS111111111111111111111111111111111111".into(),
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
        outbox
            .record_signature(
                "alice",
                "solana-devnet",
                &staged.id,
                &bs58::encode([7u8; 64]).into_string(),
            )
            .unwrap();
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                &staged.id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        outbox
            .write_approval(&pending, b"secret approval evidence")
            .unwrap();
        outbox
            .write_approval_challenge(
                &pending,
                br#"{"schema":"bloom.solana-approval-challenge/1","approval_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ceremony_url":"http://localhost:18734/ceremony/owner","expiry_ms":999999}"#,
            )
            .unwrap();
        std::fs::write(pending.dir.join("raw_tx"), b"secret signed transaction").unwrap();

        // An entry another account staged is invisible under account 0.
        let foreign = bloom_solana_tx::types::StagedSolanaTransfer {
            id: "0002-00002".into(),
            wallet: "alice".into(),
            chain: "solana-devnet".into(),
            fee_payer: "FEEPAYER222222222222222222222222222222222".into(),
            account_fingerprint: Some("ff".repeat(32)),
            account_derivation_path: Some("m/44'/501'/1'/0'".into()),
            ..staged.clone()
        };
        outbox.write_pending(&foreign, "plan").unwrap();

        let handler = f.handler.with_projection_reader(projection).with_solana(
            std::collections::BTreeMap::from([(
                "solana-devnet".to_string(),
                std::sync::Arc::new(engine),
            )]),
        );

        let new_tx = handler
            .lookup(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/new.tx").unwrap())
            .await
            .unwrap();
        assert_eq!(new_tx.mode, 0o644);
        let pending_listed = handler
            .list(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending").unwrap())
            .await
            .unwrap();
        assert_eq!(
            pending_listed
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["0001-00001"],
            "another account's pending entry must not appear under account 0"
        );
        assert!(matches!(
            handler
                .lookup(
                    &VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending/0002-00002",)
                        .unwrap()
                )
                .await,
            Err(HandlerError::NotFound(_))
        ));
        let outbox_entries = handler
            .list(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox").unwrap())
            .await
            .unwrap();
        assert!(outbox_entries.iter().any(|entry| entry.name == "send.tx"));
        assert!(outbox_entries.iter().any(|entry| entry.name == "new.tx"));
        assert_eq!(
            outbox_entries
                .iter()
                .find(|entry| entry.name == "latest")
                .and_then(|entry| entry.link_target.as_deref()),
            Some("pending/0001-00001")
        );
        assert_eq!(
            handler
                .lookup(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/latest").unwrap())
                .await
                .unwrap()
                .link_target
                .as_deref(),
            Some("pending/0001-00001")
        );

        // The Solana chain's outbox routes through the Solana engine, not the
        // EVM one: the intent is Solana-typed and read from the Solana outbox.
        let intent = handler
            .read(
                &VfsPath::parse(
                    "/alice/0/chains/solana-devnet/outbox/pending/0001-00001/intent.json",
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&intent).unwrap();
        assert_eq!(parsed["lamports"], 1_000_000);
        assert_eq!(parsed["chain"], "solana-devnet");

        let action_dir =
            VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending/0001-00001").unwrap();
        let action_entries = handler.list(&action_dir).await.unwrap();
        assert!(
            action_entries
                .iter()
                .any(|entry| entry.name == "approval_challenge.json")
        );
        let challenge_path = VfsPath::parse(
            "/alice/0/chains/solana-devnet/outbox/pending/0001-00001/approval_challenge.json",
        )
        .unwrap();
        handler.lookup(&challenge_path).await.unwrap();
        let challenge = handler.read(&challenge_path).await.unwrap();
        let challenge: serde_json::Value = serde_json::from_slice(&challenge).unwrap();
        assert_eq!(
            challenge["ceremony_url"],
            "http://localhost:18734/ceremony/owner"
        );

        // The host outbox may contain signing and approval material needed
        // for crash recovery, but none of it is part of the wallet VFS. Only
        // explicitly public, sanitized artifacts are addressable there.
        for private_artifact in [".signature", "approval.json", "raw_tx"] {
            let path = VfsPath::parse(&format!(
                "/alice/0/chains/solana-devnet/outbox/pending/0001-00001/{private_artifact}"
            ))
            .unwrap();
            assert!(handler.lookup(&path).await.is_err());
            assert!(handler.read(&path).await.is_err());
        }

        for control in ["confirm", "cancel", "restage"] {
            assert!(
                handler
                    .lookup(
                        &VfsPath::parse(&format!(
                            "/alice/0/chains/solana-devnet/outbox/pending/0001-00001/{control}"
                        ))
                        .unwrap()
                    )
                    .await
                    .is_ok()
            );
        }

        let listed = handler
            .list(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/pending").unwrap())
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "0001-00001");

        // The EVM chain is untouched: anvil still resolves through the EVM
        // registry (a Solana chain name does not shadow it).
        assert!(
            handler
                .lookup(&VfsPath::parse("/alice/0/chains/anvil/outbox").unwrap())
                .await
                .is_ok()
        );
        // An unknown Solana chain is still routed to the EVM registry and
        // NotFound there.
        assert!(
            handler
                .lookup(&VfsPath::parse("/alice/0/chains/solana-mainnet/outbox").unwrap())
                .await
                .is_err()
        );

        // Once the entry is sent, `latest` follows it to the receipt.
        let engine = handler.solana_engine("solana-devnet").unwrap();
        let outbox = engine.outbox();
        let sent = bloom_solana_tx::outbox::SolanaOutboxState::Sent;
        let pending = outbox
            .read_in_state(
                "alice",
                "solana-devnet",
                "0001-00001",
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .unwrap();
        outbox.transition(&pending, sent).unwrap();
        assert_eq!(
            handler
                .lookup(&VfsPath::parse("/alice/0/chains/solana-devnet/outbox/latest").unwrap())
                .await
                .unwrap()
                .link_target
                .as_deref(),
            Some("sent/0001-00001")
        );
    }

    // Account chain listings must enumerate both the EVM registry and native
    // Solana chains.
    #[tokio::test]
    async fn chains_listing_includes_both_evm_and_solana_chains() {
        let f = make_handler_with_chain(true);
        let solana_tmp = tempfile::tempdir().unwrap();
        let (engine, _outbox) = solana_engine_fixture(&solana_tmp);
        let (projection, _, _) = bip39_projection_with_solana_account0(f.wallet_addr, &[0xcc; 32]);
        let handler = f.handler.with_projection_reader(projection).with_solana(
            std::collections::BTreeMap::from([(
                "solana-devnet".to_string(),
                std::sync::Arc::new(engine),
            )]),
        );

        let listed = handler
            .list(&VfsPath::parse("/alice/0/chains").unwrap())
            .await
            .unwrap();
        let names: std::collections::BTreeSet<&str> =
            listed.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains("anvil"), "EVM chain must still be listed");
        assert!(
            names.contains("solana-devnet"),
            "Solana chain must be listed alongside EVM ones, not just reachable by direct path"
        );
        assert!(
            handler
                .lookup(&VfsPath::parse("/alice/0/chains/solana-devnet").unwrap())
                .await
                .is_ok(),
            "every advertised Solana chain directory must resolve through lookup"
        );
    }

    #[tokio::test]
    async fn balance_cache_ttl_covers_wallet_native_balance_leaves() {
        let f = make_handler_with_chain(true);
        for leaf in ["balance", "balance.raw", "balance.json", "nonce"] {
            let p = VfsPath::parse(&format!("/alice/0/chains/anvil/{leaf}")).unwrap();
            assert_eq!(
                f.handler.cache_ttl(&p),
                Some(super::super::balances::LIVE_BALANCE_TTL),
                "leaf {leaf}"
            );
        }
        let outbox = VfsPath::parse("/alice/0/chains/anvil/outbox").unwrap();
        assert_eq!(f.handler.cache_ttl(&outbox), None);
    }

    /// Write a synthetic staged tx directly into the outbox so the tests
    /// that drive confirm/replace/cancel don't have to spin up a chain.
    fn seed_pending(f: &Fixture, id: &str) {
        seed_pending_with_created_ms(f, id, 0);
    }

    fn seed_pending_with_created_ms(f: &Fixture, id: &str, created_ms: u128) {
        seed_pending_on(f, "anvil", 31337, id, created_ms);
    }

    fn seed_pending_on(f: &Fixture, chain: &str, chain_id: u64, id: &str, created_ms: u128) {
        let staged = bloom_proto::StagedTx {
            id: id.into(),
            wallet: f.wallet_name.clone(),
            chain: chain.into(),
            chain_id,
            from: bloom_proto::checksum_address(&f.wallet_addr),
            to: Some("0x0000000000000000000000000000000000000002".into()),
            value_wei: "0".into(),
            data_hex: "0x".into(),
            gas_limit: 21000,
            max_fee_per_gas: Some("100".into()),
            max_priority_fee_per_gas: Some("10".into()),
            gas_price: None,
            nonce: 0,
            policy_checks: vec![],
            created_ms,
            // Far in the future so expiry never trips during tests.
            expires_ms: u128::MAX,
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
        f.handler
            .tx_engine
            .outbox
            .write_pending(&staged, "p")
            .unwrap();
    }

    #[tokio::test]
    async fn legacy_wallet_sign_surface_is_absent() {
        let f = make_handler();
        let directory = VfsPath::parse(&format!("/{}/sign", f.wallet_name)).unwrap();
        assert!(matches!(
            f.handler.lookup(&directory).await,
            Err(HandlerError::NotFound(_))
        ));
        let path = VfsPath::parse(&format!("/{}/sign/hash", f.wallet_name)).unwrap();
        assert!(matches!(
            f.handler.write(&path, b"not a signing oracle").await,
            Err(HandlerError::PermissionDenied)
        ));
        assert!(!f._tmp.path().join("keystore").exists());
    }

    #[tokio::test]
    async fn direct_machine_wallet_creation_is_removed_for_every_legacy_body() {
        let f = make_handler();
        let path = VfsPath::parse("/new").unwrap();
        let error = f.handler.write(&path, b"alice").await.unwrap_err();
        assert!(matches!(&error, HandlerError::Backend(_)));
        assert!(
            error
                .to_string()
                .contains("custody requires the authenticated Machine-to-Broker edge"),
            "unexpected missing-Broker error: {error}"
        );
        for body in [
            &b"name = \"bob\"\nkind = \"local\"\npassphrase = \"secret\"\n"[..],
            b"name = \"observer\"\nkind = \"watch\"\naddress = \"0x0000000000000000000000000000000000000001\"\n",
            b"name = \"imported\"\nkind = \"import\"\nprivate_key = \"secret\"\n",
        ] {
            let error = f.handler.write(&path, body).await.unwrap_err();
            assert!(
                matches!(error, HandlerError::Invalid(_) | HandlerError::Unsupported(_)),
                "unexpected direct wallet creation result: {error:?}"
            );
        }
        assert!(!f._tmp.path().join("keystore").exists());
    }

    #[tokio::test]
    async fn list_root_includes_new() {
        let f = make_handler();
        let p = VfsPath::parse("/").unwrap();
        let entries = f.handler.list(&p).await.unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"alice"));
        assert!(names.contains(&"new"));
        assert!(names.contains(&"registrations"));
        assert!(names.contains(&"recover"));
        assert!(names.contains(&"recoveries"));
    }

    #[tokio::test]
    async fn wallet_root_controls_remain_accessible_when_projection_reader_is_unavailable() {
        let mut f = make_handler();
        f.handler.wallet_projections = Some(Arc::new(UnavailableProjection));
        let entries = f.handler.list(&VfsPath::parse("/").unwrap()).await.unwrap();
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["new", "registrations", "recover", "recoveries"]);
    }

    #[tokio::test]
    async fn wallet_root_does_not_mask_projection_integrity_failures_with_cached_wallets() {
        let mut f = make_handler();
        let cached = f.handler.wallet_projections.take().unwrap();
        f.handler.wallet_projections = Some(Arc::new(IntegrityFailureProjection(cached)));
        let error = f
            .handler
            .list(&VfsPath::parse("/").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(error, HandlerError::Backend(_)));
        assert!(
            error
                .to_string()
                .contains("wallet projection identity is invalid")
        );
    }

    #[tokio::test]
    async fn recovery_starts_without_wallet_inventory_and_retains_the_operation() {
        let mut fixture = make_handler();
        fixture.handler.wallet_projections = Some(Arc::new(UnavailableProjection));
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let root = fixture
            .handler
            .list(&VfsPath::parse("/").unwrap())
            .await
            .unwrap();
        assert!(root.iter().any(|entry| entry.name == "recover"));
        assert!(root.iter().any(|entry| entry.name == "recoveries"));
        let recover = VfsPath::parse("/recover").unwrap();
        for body in [
            br#"{"name":"lost","recovery_secret":"forbidden"}"#.as_slice(),
            b"lost other",
            b"",
        ] {
            assert!(matches!(
                fixture.handler.write(&recover, body).await,
                Err(HandlerError::Invalid(_))
            ));
        }
        *broker.lose_recovery_prepare_response_once.lock().unwrap() = true;
        assert!(fixture.handler.write(&recover, b"lost\n").await.is_err());
        let intent_path = fixture.handler.recovery_intent_path("lost");
        let pending: WalletRecoveryIntent = read_json(&intent_path).unwrap();
        assert!(!fixture.handler.recovery_path("lost").exists());
        fixture.handler = fixture.handler.clone();
        fixture.handler.write(&recover, b"lost\n").await.unwrap();
        assert!(!intent_path.exists());
        let attempted_ids: Vec<_> = broker
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter_map(|request| match request {
                MachineBrokerRequest::RecoveryPrepare(request) => {
                    Some(request.custody_operation_id.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            attempted_ids,
            [pending.operation_id.clone(), pending.operation_id]
        );
        let status_path = VfsPath::parse("/recoveries/lost/status.json").unwrap();
        let initial: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(initial["requested_name"], "lost");
        assert_eq!(initial["ceremony_kind"], "wallet_recovery");
        assert_eq!(initial["ceremony_state"], "AWAITING_USER");
        assert_eq!(
            initial["ceremony_url"],
            "https://recovery.example/ceremony/#cap=test"
        );
        let first_operation = initial["operation_id"].clone();
        let preparations = || {
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| matches!(request, MachineBrokerRequest::RecoveryPrepare(_)))
                .count()
        };
        assert_eq!(preparations(), 2);
        let (first_retry, second_retry) = tokio::join!(
            fixture.handler.write(&recover, b"lost"),
            fixture.handler.write(&recover, b"lost")
        );
        first_retry.unwrap();
        second_retry.unwrap();
        assert_eq!(preparations(), 2);
        *broker.omit_ceremony_url.lock().unwrap() = true;
        let consumed: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert!(consumed["ceremony_url"].is_null());
        assert_eq!(consumed["operation_id"], first_operation);
        for pending_state in [
            CeremonyState::WalletCommitted,
            CeremonyState::AwaitingRecoveryAck,
        ] {
            *broker.state.lock().unwrap() = pending_state;
            let pending_status: serde_json::Value =
                serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
            assert_eq!(pending_status["operation_id"], first_operation);
            assert_eq!(
                pending_status["ceremony_state"],
                serde_json::to_value(pending_state).unwrap()
            );
            fixture.handler.write(&recover, b"lost").await.unwrap();
            assert_eq!(
                preparations(),
                2,
                "pending recovery must reuse its operation"
            );
            assert!(matches!(
                fixture
                    .handler
                    .read(&VfsPath::parse("/recoveries/lost/result.json").unwrap())
                    .await,
                Err(HandlerError::NotFound(_))
            ));
        }
        *broker.state.lock().unwrap() = CeremonyState::AwaitingUser;
        assert!(
            fixture
                .handler
                .lookup(&VfsPath::parse("/recoveries/lost/cancel").unwrap())
                .await
                .is_ok()
        );
        fixture
            .handler
            .write(
                &VfsPath::parse("/recoveries/lost/cancel").unwrap(),
                b"cancel\n",
            )
            .await
            .unwrap();
        let cancelled: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(cancelled["ceremony_state"], "CANCELLED");
        *broker.state.lock().unwrap() = CeremonyState::AwaitingUser;
        fixture.handler.write(&recover, b"lost").await.unwrap();
        assert_eq!(preparations(), 3);
        let refreshed: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_ne!(refreshed["operation_id"], first_operation);
        *broker.state.lock().unwrap() = CeremonyState::Expired;
        let expired: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(expired["ceremony_state"], "EXPIRED");
        *broker.state.lock().unwrap() = CeremonyState::AwaitingUser;
        fixture.handler.write(&recover, b"lost").await.unwrap();
        assert_eq!(preparations(), 4);
        let after_expiry: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_ne!(after_expiry["operation_id"], refreshed["operation_id"]);
        *broker.state.lock().unwrap() = CeremonyState::Succeeded;
        let completed: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(completed["ceremony_state"], "SUCCEEDED");
        let result: serde_json::Value = serde_json::from_slice(
            &fixture
                .handler
                .read(&VfsPath::parse("/recoveries/lost/result.json").unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(result["ceremony_kind"], "wallet_recovery");
        assert_eq!(result["operation_id"], completed["operation_id"]);
        assert!(result.get("encrypted_browser_result").is_none());
    }

    #[tokio::test]
    async fn expired_ambiguous_recovery_intent_can_be_replaced() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(true),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let recover = VfsPath::parse("/recover").unwrap();
        assert!(fixture.handler.write(&recover, b"lost").await.is_err());
        let old_intent: WalletRecoveryIntent =
            read_json(fixture.handler.recovery_intent_path("lost")).unwrap();
        *broker.state.lock().unwrap() = CeremonyState::Expired;
        *broker.lose_recovery_prepare_response_once.lock().unwrap() = true;
        assert!(matches!(
            fixture.handler.write(&recover, b"lost").await,
            Err(HandlerError::Invalid(_))
        ));
        assert!(!fixture.handler.recovery_intent_path("lost").exists());
        *broker.state.lock().unwrap() = CeremonyState::AwaitingUser;
        fixture.handler.write(&recover, b"lost").await.unwrap();
        let new_projection = fixture.handler.recovery_record("lost").unwrap().1;
        assert_ne!(new_projection.operation_id, old_intent.operation_id);
    }

    #[tokio::test]
    async fn refused_recovery_surface_can_be_retried_on_another_with_the_same_operation() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(Some(ProtocolErrorCode::ApprovalNotFound)),
            lose_recovery_prepare_response_once: Mutex::new(true),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let recover = VfsPath::parse("/recover").unwrap();
        // Broker refuses the remote surface; the intent stays, because a
        // failed prepare cannot prove Signer holds no operation.
        assert!(
            fixture
                .handler
                .write(
                    &recover,
                    br#"{"name":"ghost","surface_selection":"remote"}"#
                )
                .await
                .is_err()
        );
        let intent: WalletRecoveryIntent =
            read_json(fixture.handler.recovery_intent_path("ghost")).unwrap();
        // The advised local retry is accepted and reuses that operation ID.
        fixture
            .handler
            .write(&recover, br#"{"name":"ghost","surface_selection":"local"}"#)
            .await
            .unwrap();
        let projection = fixture.handler.recovery_record("ghost").unwrap().1;
        assert_eq!(projection.operation_id, intent.operation_id);
        assert_eq!(
            projection.surface_selection,
            bloom_broker_api::CeremonySurfaceSelection::Local
        );
        let prepares = broker
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter_map(|request| match request {
                MachineBrokerRequest::RecoveryPrepare(request) => Some((
                    request.custody_operation_id.clone(),
                    request.surface_selection,
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            prepares,
            vec![
                (
                    intent.operation_id.clone(),
                    bloom_broker_api::CeremonySurfaceSelection::Remote
                ),
                (
                    intent.operation_id,
                    bloom_broker_api::CeremonySurfaceSelection::Local
                ),
            ]
        );
    }

    #[tokio::test]
    async fn delayed_recovery_status_cannot_overwrite_a_new_operation() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let recover = VfsPath::parse("/recover").unwrap();
        fixture.handler.write(&recover, b"lost").await.unwrap();
        let old_id = fixture
            .handler
            .recovery_record("lost")
            .unwrap()
            .1
            .operation_id;
        *broker.pause_status_once.lock().unwrap() = true;
        let entered = broker.status_entered.notified();
        let status_handler = fixture.handler.clone();
        let status_task = tokio::spawn(async move {
            status_handler
                .read(&VfsPath::parse("/recoveries/lost/status.json").unwrap())
                .await
        });
        entered.await;
        *broker.state.lock().unwrap() = CeremonyState::Expired;
        let prepare_handler = fixture.handler.clone();
        let mut prepare_task = tokio::spawn(async move {
            prepare_handler
                .write(&VfsPath::parse("/recover").unwrap(), b"lost")
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut prepare_task)
                .await
                .is_err(),
            "a prepare must wait for the older status reconciliation"
        );
        broker.status_release.notify_one();
        status_task.await.unwrap().unwrap();
        prepare_task.await.unwrap().unwrap();
        let latest = fixture.handler.recovery_record("lost").unwrap().1;
        assert_ne!(latest.operation_id, old_id);
        assert_eq!(latest.ceremony_state, CeremonyState::AwaitingUser);
    }

    #[tokio::test]
    async fn mounted_registration_local_selection_is_forwarded_and_retry_bound() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let new = VfsPath::parse("/new").unwrap();
        let request = br#"{"name":"main","surface_selection":"local"}"#;
        fixture.handler.write(&new, request).await.unwrap();
        fixture.handler.write(&new, request).await.unwrap();
        assert!(fixture.handler.write(&new, b"main").await.is_err());
        for invalid in [
            br#"{"name":"other","surface_selection":"https://foreign.test"}"#.as_slice(),
            br#"{"name":"other","surface_selection":"local","origin":"https://foreign.test"}"#,
        ] {
            assert!(fixture.handler.write(&new, invalid).await.is_err());
        }
        let requests = broker.requests.lock().unwrap();
        let preparations: Vec<_> = requests
            .iter()
            .filter_map(|request| match request {
                MachineBrokerRequest::WalletRegistrationPrepare(request) => Some(request),
                _ => None,
            })
            .collect();
        assert_eq!(preparations.len(), 1);
        assert_eq!(
            preparations[0].surface_selection,
            bloom_broker_api::CeremonySurfaceSelection::Local
        );
    }

    #[tokio::test]
    async fn mounted_registration_accepts_a_trimmed_plain_name() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));

        let new = VfsPath::parse("/new").unwrap();
        fixture.handler.write(&new, b" \nmain\t\n").await.unwrap();

        assert_eq!(
            fixture.handler.read(&new).await.unwrap(),
            b"Write a wallet name matching [A-Za-z0-9_-]{1,64}.\n"
        );

        let petnamed_projection_path = fixture.handler.registration_path("main");
        assert!(petnamed_projection_path.is_file());
        let persisted: WalletRegistrationProjection = read_json(&petnamed_projection_path).unwrap();
        let legacy_operation_path = fixture
            .handler
            .registration_path(persisted.operation_id.as_str());
        std::fs::rename(&petnamed_projection_path, &legacy_operation_path).unwrap();

        let registrations = fixture
            .handler
            .list(&VfsPath::parse("/registrations").unwrap())
            .await
            .unwrap();
        assert_eq!(registrations.len(), 1);
        assert_eq!(registrations[0].name, "main");
        assert!(
            fixture
                .handler
                .lookup(
                    &VfsPath::parse(&format!(
                        "/registrations/{}/status.json",
                        persisted.operation_id
                    ))
                    .unwrap()
                )
                .await
                .is_err()
        );
        let status_path = VfsPath::parse("/registrations/main/status.json").unwrap();
        let status: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(status["requested_name"], "main");
        assert_eq!(
            status["ceremony_url"],
            "http://localhost:18734/ceremony/registration-secret"
        );
        let registration_wallet_id =
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .find_map(|request| match request {
                    MachineBrokerRequest::WalletRegistrationPrepare(request) => {
                        request.wallet_id.clone()
                    }
                    _ => None,
                });
        assert_eq!(registration_wallet_id.as_ref(), Some(&token("main")));

        let metadata_request_count = broker.requests.lock().unwrap().len();
        fixture
            .handler
            .lookup(&VfsPath::parse("/registrations/main").unwrap())
            .await
            .unwrap();
        fixture
            .handler
            .lookup(&VfsPath::parse("/registrations/main/status.json").unwrap())
            .await
            .unwrap();
        fixture
            .handler
            .lookup(&VfsPath::parse("/registrations/main/cancel").unwrap())
            .await
            .unwrap();
        let pending_entries = fixture
            .handler
            .list(&VfsPath::parse("/registrations/main").unwrap())
            .await
            .unwrap();
        assert_eq!(
            pending_entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["status.json", "cancel"]
        );
        assert_eq!(
            broker.requests.lock().unwrap().len(),
            metadata_request_count,
            "registration directory metadata must not contact the Broker"
        );
        assert!(matches!(
            fixture
                .handler
                .lookup(&VfsPath::parse("/registrations/main/result.json").unwrap())
                .await,
            Err(HandlerError::NotFound(_))
        ));
        assert!(matches!(
            fixture
                .handler
                .read(&VfsPath::parse("/registrations/main/result.json").unwrap())
                .await,
            Err(HandlerError::NotFound(_))
        ));

        let prepare_count = broker
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| matches!(request, MachineBrokerRequest::WalletRegistrationPrepare(_)))
            .count();
        fixture.handler.write(&new, b"main\n").await.unwrap();
        assert_eq!(
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| {
                    matches!(request, MachineBrokerRequest::WalletRegistrationPrepare(_))
                })
                .count(),
            prepare_count,
            "retrying a live registration must reuse its Broker operation"
        );

        *broker.omit_ceremony_url.lock().unwrap() = true;
        let consumed: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(consumed["ceremony_state"], "AWAITING_USER");
        assert!(consumed["ceremony_url"].is_null());
        assert_eq!(consumed["operation_id"], persisted.operation_id.as_str());
        assert_eq!(consumed["ceremony_expires_at_ms"], u64::MAX.to_string());
        let (_, retained) = fixture.handler.registration_record("main").unwrap();
        assert!(
            retained.ceremony_url.is_none(),
            "spent capability must be cleared durably"
        );
        assert_eq!(retained.operation_id, persisted.operation_id);
        assert_eq!(
            retained.ceremony_expires_at_ms,
            persisted.ceremony_expires_at_ms
        );

        assert!(matches!(
            fixture
                .handler
                .write(&VfsPath::parse("/registrations/main/cancel").unwrap(), b"",)
                .await,
            Err(HandlerError::Invalid(_))
        ));
        assert!(matches!(
            fixture
                .handler
                .write(
                    &VfsPath::parse("/registrations/main/cancel").unwrap(),
                    b"maybe\n",
                )
                .await,
            Err(HandlerError::Invalid(_))
        ));

        fixture
            .handler
            .write(
                &VfsPath::parse("/registrations/main/cancel").unwrap(),
                b"y\n",
            )
            .await
            .unwrap();
        let terminal: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(terminal["ceremony_state"], "CANCELLED");
        assert!(terminal["ceremony_url"].is_null());
        assert!(matches!(
            fixture
                .handler
                .read(&VfsPath::parse("/registrations/main/result.json").unwrap())
                .await,
            Err(HandlerError::NotFound(_))
        ));

        let (projection_path, mut completion_projection) =
            fixture.handler.registration_record("main").unwrap();
        completion_projection.ceremony_state = CeremonyState::AwaitingUser;
        completion_projection.ceremony_url =
            Some("http://localhost:18734/ceremony/registration-secret".into());
        completion_projection.ceremony_expires_at_ms = Some(DecimalU64::new(1));
        write_atomic_json(&projection_path, &completion_projection).unwrap();
        *broker.state.lock().unwrap() = CeremonyState::Completed;
        let _: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        let completed_entries = fixture
            .handler
            .list(&VfsPath::parse("/registrations/main").unwrap())
            .await
            .unwrap();
        assert!(
            completed_entries
                .iter()
                .any(|entry| entry.name == "result.json")
        );
        let result = fixture
            .handler
            .read(&VfsPath::parse("/registrations/main/result.json").unwrap())
            .await
            .unwrap();
        assert!(
            !String::from_utf8(result)
                .unwrap()
                .contains("encrypted_browser_result")
        );
        assert!(
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| matches!(
                    request,
                    MachineBrokerRequest::WalletRegistrationPrepare(_)
                ))
        );

        let (projection_path, mut expired_projection) =
            fixture.handler.registration_record("main").unwrap();
        expired_projection.ceremony_state = CeremonyState::AwaitingUser;
        expired_projection.ceremony_url = Some("http://localhost:18734/ceremony/expired".into());
        expired_projection.ceremony_expires_at_ms = Some(DecimalU64::new(1));
        write_atomic_json(&projection_path, &expired_projection).unwrap();
        *broker.state.lock().unwrap() = CeremonyState::Expired;
        let requests_before_expiry_reconciliation = broker.requests.lock().unwrap().len();

        let expired: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(expired["ceremony_state"], "EXPIRED");
        assert!(expired["ceremony_url"].is_null());
        assert_eq!(
            broker.requests.lock().unwrap().len(),
            requests_before_expiry_reconciliation + 1,
            "local expiry must reconcile with Broker before becoming terminal"
        );
        let expired_again: serde_json::Value =
            serde_json::from_slice(&fixture.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(expired_again["ceremony_state"], "EXPIRED");
        assert_eq!(
            broker.requests.lock().unwrap().len(),
            requests_before_expiry_reconciliation + 1,
            "persisted terminal status must not be refreshed from the Broker"
        );
    }

    #[tokio::test]
    async fn mounted_registration_rejects_invalid_names_without_calling_broker() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let new = VfsPath::parse("/new").unwrap();

        for body in [
            &b" \n\t"[..],
            b"main/sub",
            br#"{"schema":"bloom.wallet-registration-request.1","requested_name":"main"}"#,
            &[0xff],
            &[b'a'; 65],
        ] {
            assert!(
                matches!(
                    fixture.handler.write(&new, body).await,
                    Err(HandlerError::Invalid(_))
                ),
                "unexpected registration result for {body:?}"
            );
            assert!(
                broker.requests.lock().unwrap().is_empty(),
                "invalid registration reached Broker for {body:?}"
            );
        }
    }

    #[tokio::test]
    async fn identical_canonical_and_legacy_registration_records_recover_after_crash() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        fixture
            .handler
            .write(&VfsPath::parse("/new").unwrap(), b"main")
            .await
            .unwrap();

        let canonical = fixture.handler.registration_path("main");
        let projection: WalletRegistrationProjection = read_json(&canonical).unwrap();
        let legacy = fixture
            .handler
            .registration_path(projection.operation_id.as_str());
        std::fs::copy(&canonical, &legacy).unwrap();

        let entries = fixture
            .handler
            .list(&VfsPath::parse("/registrations").unwrap())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "main");
        assert!(canonical.is_file());
        assert!(!legacy.exists());
        assert_eq!(
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| matches!(
                    request,
                    MachineBrokerRequest::WalletRegistrationPrepare(_)
                ))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn expired_registration_clears_stale_url_but_stays_retryable_when_broker_is_unavailable()
    {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        fixture
            .handler
            .write(&VfsPath::parse("/new").unwrap(), b"main")
            .await
            .unwrap();
        let (path, mut projection) = fixture.handler.registration_record("main").unwrap();
        projection.ceremony_expires_at_ms = Some(DecimalU64::new(1));
        write_atomic_json(&path, &projection).unwrap();
        *broker.status_error.lock().unwrap() = Some(ProtocolErrorCode::ServiceUnavailable);

        let error = fixture
            .handler
            .read(&VfsPath::parse("/registrations/main/status.json").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(error, HandlerError::Backend(_)));
        let retained: WalletRegistrationProjection = read_json(&path).unwrap();
        assert_eq!(retained.ceremony_state, CeremonyState::AwaitingUser);
        assert!(retained.ceremony_url.is_none());
        assert!(retained.ceremony_expires_at_ms.is_none());
    }

    #[tokio::test]
    async fn mounted_registration_accepts_a_64_character_name() {
        let mut fixture = make_handler();
        let broker = Arc::new(RegistrationBroker {
            requests: Mutex::new(Vec::new()),
            state: Mutex::new(CeremonyState::AwaitingUser),
            omit_ceremony_url: Mutex::new(false),
            status_error: Mutex::new(None),
            lose_recovery_prepare_response_once: Mutex::new(false),
            pause_status_once: Mutex::new(false),
            status_entered: tokio::sync::Notify::new(),
            status_release: tokio::sync::Notify::new(),
        });
        fixture.handler = fixture
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let name = "a".repeat(64);

        fixture
            .handler
            .write(&VfsPath::parse("/new").unwrap(), name.as_bytes())
            .await
            .unwrap();

        let requests = broker.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let MachineBrokerRequest::WalletRegistrationPrepare(request) = &requests[0] else {
            panic!("expected wallet registration prepare request")
        };
        assert_eq!(request.wallet_id.as_ref(), Some(&token(&name)));
    }

    /// bloom#285: a cancel of a broadcast entry that waits on the owner is
    /// readable at `sent/<id>/approval_challenge.json`, the path the cancel
    /// write's approval-pending error names.
    #[tokio::test]
    async fn a_waiting_cancel_of_a_sent_entry_is_projected_from_sent() {
        let mut f = make_handler_with_chain(true);
        let w = f.wallet_name.clone();
        let approval = digest(22);
        let mut waiting = approval_status(
            approval.clone(),
            &w,
            ApprovalLifecycleState::AwaitingCeremony,
        );
        waiting.ceremony_url = Some("https://relay.test/ceremony/#cap=cancel".into());
        waiting.ceremony_expires_at_ms = Some(DecimalU64::new(60_000));
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(approval_broker(vec![
                waiting,
            ]))));
        seed_pending(&f, "sent-cancel");
        let outbox = &f.handler.tx_engine.outbox;
        let pending = outbox
            .read_in_state(&w, "anvil", "sent-cancel", OutboxState::Pending)
            .unwrap();
        let sent_dir = outbox.transition(&pending, OutboxState::Sent).unwrap();
        std::fs::write(
            sent_dir.join("ceremony.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.machine-evm-signing.1",
                "action_id": "31337:sent-cancel:cancel",
                "approval_id": approval.as_str(),
                "ceremony_url": "https://relay.test/ceremony/#cap=cancel",
                "ceremony_expires_at_ms": "60000",
                "sign_dispatched": false,
            }))
            .unwrap(),
        )
        .unwrap();
        let dir = format!("/{w}/0/chains/anvil/outbox/sent/sent-cancel");
        let names: Vec<String> = f
            .handler
            .list(&vfs(dir.clone()))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(
            names.contains(&"approval_challenge.json".to_string()),
            "{names:?}"
        );
        let challenge: serde_json::Value = serde_json::from_slice(
            &f.handler
                .read(&vfs(format!("{dir}/approval_challenge.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(challenge["state"], "awaiting_ceremony");
        assert_eq!(
            challenge["ceremony_url"],
            "https://relay.test/ceremony/#cap=cancel"
        );
        assert!(challenge.get("retry_path").is_none(), "{challenge}");
        let next = challenge["next"].as_str().unwrap();
        assert!(
            next.contains(&format!(
                "run `bloom wallet cancel {w} anvil sent-cancel --account 0` again"
            )),
            "{next}"
        );
        assert!(!next.contains("retry_path"), "{next}");
        assert_eq!(challenge["value_wei"], "0");
    }

    #[tokio::test]
    async fn evm_approval_challenge_is_public_and_tracks_the_live_approval() {
        let mut f = make_handler_with_chain(true);
        let w = f.wallet_name.clone();
        let approval = digest(21);
        // Broker reports the unopened ceremony link while the approval waits.
        let mut waiting = approval_status(
            approval.clone(),
            &w,
            ApprovalLifecycleState::AwaitingCeremony,
        );
        waiting.ceremony_url = Some("https://relay.test/ceremony/#cap=abc".into());
        waiting.ceremony_expires_at_ms = Some(DecimalU64::new(60_000));
        let broker = approval_broker(vec![waiting]);
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        seed_pending(&f, "needs-approval");
        let entry = f
            .handler
            .tx_engine
            .outbox
            .read_in_state(&w, "anvil", "needs-approval", OutboxState::Pending)
            .unwrap();
        // The transaction engine's private signing state, as a confirm
        // write leaves it after requesting an owner approval.
        std::fs::write(
            entry.dir.join("ceremony.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.machine-evm-signing.1",
                "action_id": "evm-abc",
                "approval_id": approval.as_str(),
                "ceremony_url": "https://relay.test/ceremony/#cap=abc",
                "ceremony_expires_at_ms": "60000",
                "signing_operation_id": "private-operation",
                "request_nonce": "private-nonce",
                "sign_dispatched": false,
            }))
            .unwrap(),
        )
        .unwrap();
        let dir = format!("/{w}/0/chains/anvil/outbox/pending/needs-approval");

        let names: Vec<String> = f
            .handler
            .list(&vfs(dir.clone()))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(
            names.contains(&"approval_challenge.json".to_string()),
            "{names:?}"
        );
        assert!(!names.contains(&"ceremony.json".to_string()), "{names:?}");
        for private in ["ceremony.json", ".ceremony.json.1.tmp"] {
            assert!(matches!(
                f.handler.lookup(&vfs(format!("{dir}/{private}"))).await,
                Err(HandlerError::NotFound(_))
            ));
            assert!(matches!(
                f.handler.read(&vfs(format!("{dir}/{private}"))).await,
                Err(HandlerError::NotFound(_))
            ));
        }

        let read_challenge = || async {
            serde_json::from_slice::<serde_json::Value>(
                &f.handler
                    .read(&vfs(format!("{dir}/approval_challenge.json")))
                    .await
                    .unwrap(),
            )
            .unwrap()
        };
        let waiting = read_challenge().await;
        assert_eq!(waiting["schema"], "bloom.evm-approval-challenge/1");
        assert_eq!(waiting["state"], "awaiting_ceremony");
        assert_eq!(waiting["tx_id"], "needs-approval");
        assert_eq!(waiting["approval_id"], approval.as_str());
        assert_eq!(
            waiting["ceremony_url"],
            "https://relay.test/ceremony/#cap=abc"
        );
        assert_eq!(waiting["expiry_ms"], 60_000);
        // The plan carries the same link, so a caller that only got an error
        // code from its write (a mount) finds it in one read.
        let plan = f.handler.read(&vfs(format!("{dir}/plan.md"))).await;
        let plan = String::from_utf8(plan.unwrap()).unwrap();
        assert!(
            plan.contains("https://relay.test/ceremony/#cap=abc"),
            "{plan}"
        );
        assert_eq!(
            waiting["retry_path"],
            format!("wallets/{w}/0/chains/anvil/outbox/pending/needs-approval/confirm")
        );
        assert!(waiting.get("signing_operation_id").is_none());
        assert!(waiting.get("request_nonce").is_none());

        // The owner approves on their phone. Nothing is written to the
        // outbox, yet the next read reports it and withdraws the link.
        broker.statuses.lock().unwrap()[0].state = ApprovalLifecycleState::Active;
        let approved = read_challenge().await;
        assert_eq!(approved["state"], "active");
        assert!(approved["ceremony_url"].is_null());
        assert!(
            approved["next"]
                .as_str()
                .unwrap()
                .contains("Now write retry_body to retry_path"),
            "{approved}"
        );

        // A Solana-shaped challenge gains the same live state.
        let solana = f
            .handler
            .live_approval_challenge(
                &w,
                serde_json::json!({
                    "schema": "bloom.solana-approval-challenge/1",
                    "approval_id": approval.as_str(),
                    "ceremony_url": "https://relay.test/ceremony/#cap=abc",
                }),
            )
            .await
            .unwrap();
        let solana: serde_json::Value = serde_json::from_slice(&solana).unwrap();
        assert_eq!(solana["state"], "active");
        assert!(solana["ceremony_url"].is_null());

        // An entry that never needed owner approval projects no challenge.
        seed_pending(&f, "no-approval");
        let plain = format!("/{w}/0/chains/anvil/outbox/pending/no-approval");
        assert!(matches!(
            f.handler
                .lookup(&vfs(format!("{plain}/approval_challenge.json")))
                .await,
            Err(HandlerError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn sealed_approval_vfs_is_broker_backed_sorted_and_wallet_scoped() {
        let mut f = make_handler();
        let first = digest(1);
        let second = digest(2);
        let broker = approval_broker(vec![
            approval_status(
                second.clone(),
                "alice",
                ApprovalLifecycleState::AwaitingCeremony,
            ),
            approval_status(first.clone(), "alice", ApprovalLifecycleState::Active),
            approval_status(digest(3), "bob", ApprovalLifecycleState::Active),
        ]);
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));

        let wallet_entries = f
            .handler
            .list(&VfsPath::parse("/alice").unwrap())
            .await
            .unwrap();
        assert!(
            wallet_entries
                .iter()
                .any(|entry| entry.name == "sealed-approvals")
        );
        assert!(
            !wallet_entries
                .iter()
                .any(|entry| entry.name == concat!("policy-", "session"))
        );
        assert!(matches!(
            f.handler
                .lookup(&VfsPath::parse(concat!("/alice/policy-", "session")).unwrap())
                .await,
            Err(HandlerError::NotFound(_))
        ));

        let entries = f
            .handler
            .list(&VfsPath::parse("/alice/sealed-approvals").unwrap())
            .await
            .unwrap();
        let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(&names[..3], &["new.json", "active.json", "revoke_all"]);
        assert_eq!(&names[3..], &[first.as_str(), second.as_str()]);

        let active = f
            .handler
            .read(&VfsPath::parse("/alice/sealed-approvals/active.json").unwrap())
            .await
            .unwrap();
        let active: serde_json::Value = serde_json::from_slice(&active).unwrap();
        assert_eq!(active["approvals"][0]["approval_id"], first.as_str());
        assert_eq!(active["approvals"][1]["approval_id"], second.as_str());

        let status_path = VfsPath::parse(&format!(
            "/alice/sealed-approvals/{}/status.json",
            first.as_str()
        ))
        .unwrap();
        let returned: ApprovalPublicStatus =
            serde_json::from_slice(&f.handler.read(&status_path).await.unwrap()).unwrap();
        assert_eq!(returned.approval_id, first);

        let limits_path = VfsPath::parse(&format!(
            "/alice/sealed-approvals/{}/limits.json",
            second.as_str()
        ))
        .unwrap();
        let limits: ApprovalLimitState =
            serde_json::from_slice(&f.handler.read(&limits_path).await.unwrap()).unwrap();
        assert_eq!(limits.reserved_signatures, DecimalU64::new(5));

        let cross_wallet = VfsPath::parse(&format!(
            "/alice/sealed-approvals/{}/status.json",
            digest(3).as_str()
        ))
        .unwrap();
        assert!(matches!(
            f.handler.read(&cross_wallet).await,
            Err(HandlerError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn sealed_approval_vfs_fails_closed_without_broker() {
        let f = make_handler();
        let error = f
            .handler
            .read(&VfsPath::parse("/alice/sealed-approvals/active.json").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(error, HandlerError::Backend(message) if message.contains("Broker")));
    }

    #[tokio::test]
    async fn approval_prepare_projection_preserves_exact_ceremony_and_reconciles_terminal_state() {
        let mut f = make_handler();
        let broker = approval_broker(vec![approval_status(
            prepare_approval_id(),
            "alice",
            ApprovalLifecycleState::AwaitingCeremony,
        )]);
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let request = ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            operation_id: OperationId::from_bytes([30; 32]),
            terms: approval_terms("alice", None),
            canonical_plan_facts_digest: digest(31),
            petal_use_claim: None,
            system_use_claim: None,
        };
        let path = VfsPath::parse("/alice/sealed-approvals/new.json").unwrap();
        f.handler
            .write(&path, &serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();

        let projected: SealedApprovalPrepareResponse =
            serde_json::from_slice(&f.handler.read(&path).await.unwrap()).unwrap();
        assert_eq!(projected, broker.prepare_response);

        let restarted = f.handler.clone();
        let after_restart: SealedApprovalPrepareResponse =
            serde_json::from_slice(&restarted.read(&path).await.unwrap()).unwrap();
        assert_eq!(after_restart, broker.prepare_response);

        broker.statuses.lock().unwrap()[0].state = ApprovalLifecycleState::Active;
        *broker.ceremony_state.lock().unwrap() = CeremonyState::Succeeded;
        let terminal = restarted.read(&path).await.unwrap();
        let terminal = String::from_utf8(terminal).unwrap();
        assert!(!terminal.contains("ceremony_url"));
        assert!(!restarted.approval_projection_path("alice", None).exists());
    }

    #[tokio::test]
    async fn approval_prepare_projection_hides_every_failed_terminal_launch_token() {
        for terminal_state in [
            CeremonyState::Cancelled,
            CeremonyState::Expired,
            CeremonyState::Failed,
        ] {
            let mut f = make_handler();
            let broker = approval_broker(vec![approval_status(
                prepare_approval_id(),
                "alice",
                ApprovalLifecycleState::AwaitingCeremony,
            )]);
            f.handler = f
                .handler
                .with_broker(Some(MachineBrokerClient::new(broker.clone())));
            let request = ApprovalPrepareRequest {
                evm_reported_token: None,
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                evm_review_payloads: Vec::new(),
                safe_review_payloads: Vec::new(),
                message_review_payloads: Vec::new(),
                operation_id: OperationId::from_bytes([30; 32]),
                terms: approval_terms("alice", None),
                canonical_plan_facts_digest: digest(31),
                petal_use_claim: None,
                system_use_claim: None,
            };
            let path = VfsPath::parse("/alice/sealed-approvals/new.json").unwrap();
            f.handler
                .write(&path, &serde_json::to_vec(&request).unwrap())
                .await
                .unwrap();
            *broker.ceremony_state.lock().unwrap() = terminal_state;

            let terminal = String::from_utf8(f.handler.read(&path).await.unwrap()).unwrap();
            assert!(!terminal.contains("ceremony_url"));
            assert!(!f.handler.approval_projection_path("alice", None).exists());
        }
    }

    #[tokio::test]
    async fn approval_prepare_projection_fails_closed_on_ceremony_url_or_expiry_mismatch() {
        let mut f = make_handler();
        let broker = approval_broker(vec![approval_status(
            prepare_approval_id(),
            "alice",
            ApprovalLifecycleState::AwaitingCeremony,
        )]);
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let request = ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            operation_id: OperationId::from_bytes([30; 32]),
            terms: approval_terms("alice", None),
            canonical_plan_facts_digest: digest(31),
            petal_use_claim: None,
            system_use_claim: None,
        };
        let path = VfsPath::parse("/alice/sealed-approvals/new.json").unwrap();
        f.handler
            .write(&path, &serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        *broker.ceremony_projection_mismatch.lock().unwrap() = true;

        let error = f.handler.read(&path).await.unwrap_err();
        assert!(matches!(
            error,
            HandlerError::Backend(message) if message.contains("does not match")
        ));
        assert!(f.handler.approval_projection_path("alice", None).exists());
    }

    #[tokio::test]
    async fn approval_prepare_rejects_mismatched_broker_approval_id_before_projection() {
        let mut f = make_handler();
        let broker = approval_broker(vec![]);
        *broker.prepare_id_mismatch.lock().unwrap() = true;
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker)));
        let request = ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            operation_id: OperationId::from_bytes([30; 32]),
            terms: approval_terms("alice", None),
            canonical_plan_facts_digest: digest(31),
            petal_use_claim: None,
            system_use_claim: None,
        };
        let path = VfsPath::parse("/alice/sealed-approvals/new.json").unwrap();

        let error = f
            .handler
            .write(&path, &serde_json::to_vec(&request).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            HandlerError::Backend(message)
                if message.contains("different sealed_approval.prepare terms")
        ));
        assert!(!f.handler.approval_projection_path("alice", None).exists());
    }

    #[tokio::test]
    async fn approval_renew_projection_is_owner_readable_and_mutations_keep_exact_identity() {
        let mut f = make_handler();
        let old_id = digest(1);
        let broker = approval_broker(vec![
            approval_status(old_id.clone(), "alice", ApprovalLifecycleState::Active),
            approval_status(
                renew_approval_id(),
                "alice",
                ApprovalLifecycleState::AwaitingCeremony,
            ),
        ]);
        f.handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(broker.clone())));
        let renewal = ApprovalRenewRequest {
            operation_id: OperationId::from_bytes([40; 32]),
            old_approval_id: old_id.clone(),
            replacement_terms: approval_terms("alice", Some(old_id.clone())),
        };
        let renew_path = VfsPath::parse(&format!(
            "/alice/sealed-approvals/{}/renew",
            old_id.as_str()
        ))
        .unwrap();
        let initial: serde_json::Value =
            serde_json::from_slice(&f.handler.read(&renew_path).await.unwrap()).unwrap();
        assert_eq!(initial["schema"], "bloom.approval_renew_request.v1");
        assert!(
            !f.handler
                .approval_projection_path("alice", Some(old_id.as_str()))
                .exists()
        );
        f.handler
            .write(&renew_path, &serde_json::to_vec(&renewal).unwrap())
            .await
            .unwrap();
        let projected: SealedApprovalPrepareResponse =
            serde_json::from_slice(&f.handler.read(&renew_path).await.unwrap()).unwrap();
        assert_eq!(projected, broker.renew_response);

        let mismatched = RevokeRequest {
            operation_id: OperationId::from_bytes([41; 32]),
            approval_id: old_id,
            wallet_id: token("bob"),
            reason: "wrong wallet".into(),
        };
        let revoke_path =
            VfsPath::parse(&renew_path.to_string_path().replace("renew", "revoke")).unwrap();
        let before = broker.requests.lock().unwrap().len();
        assert!(matches!(
            f.handler
                .write(&revoke_path, &serde_json::to_vec(&mismatched).unwrap())
                .await,
            Err(HandlerError::Invalid(_))
        ));
        assert_eq!(broker.requests.lock().unwrap().len(), before);

        let revoke_all = WalletOperationRequest {
            operation_id: OperationId::from_bytes([42; 32]),
            wallet_id: token("alice"),
        };
        f.handler
            .write(
                &VfsPath::parse("/alice/sealed-approvals/revoke_all").unwrap(),
                &serde_json::to_vec(&revoke_all).unwrap(),
            )
            .await
            .unwrap();
        assert!(broker.requests.lock().unwrap().iter().any(|request| {
            request == &MachineBrokerRequest::SealedApprovalRevokeAll(revoke_all.clone())
        }));
    }

    /// The family address files of one account, as it lists them.
    async fn listed_address_files(handler: &WalletsHandler, w: &str, number: u32) -> Vec<String> {
        handler
            .list(&vfs(format!("/{w}/{number}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .filter(|name| name.starts_with("address"))
            .collect()
    }

    /// Neither the removed account-level `addresses.json` nor a
    /// family-less `address` alias exists under an account: not listed,
    /// not resolvable, not readable.
    async fn assert_no_generic_address_files(handler: &WalletsHandler, w: &str, number: u32) {
        let names: Vec<String> = handler
            .list(&vfs(format!("/{w}/{number}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        for leaf in [
            "address",
            "address.qr.svg",
            "address.qr.png",
            "addresses.json",
        ] {
            assert!(!names.iter().any(|name| name == leaf), "{leaf}: {names:?}");
            let path = vfs(format!("/{w}/{number}/{leaf}"));
            assert!(
                matches!(handler.lookup(&path).await, Err(HandlerError::NotFound(_))),
                "lookup {path}"
            );
            assert!(
                matches!(handler.read(&path).await, Err(HandlerError::NotAFile(_))),
                "read {path}"
            );
        }
    }

    #[tokio::test]
    async fn address_files_require_broker_projections_for_both_families() {
        let f = make_handler_with_chain(true);
        let w = f.wallet_name.clone();
        let mut evm = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &bloom_proto::checksum_address(&f.wallet_addr),
        );
        evm.chain_projections.clear();
        let mut solana = solana_projection([0xcc_u8; 32]);
        solana.chain_projections.clear();
        let mut handler = f.handler;
        handler.wallet_projections = Some(bip39_projection(f.wallet_addr, vec![evm, solana]));

        assert_no_family_address_files(&handler, &w, 0, "evm").await;
        assert_no_family_address_files(&handler, &w, 0, "sol").await;
        let account: serde_json::Value = serde_json::from_slice(
            &handler
                .read(&vfs(format!("/{w}/0/account.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(account["evm"]["address"].is_null());
        assert!(account["solana"]["address"].is_null());
        handler
            .read(&vfs(format!("/{w}/0/public_key")))
            .await
            .expect("the Broker-projected public key remains visible");
        assert!(
            handler
                .list(&vfs(format!("/{w}/0/chains")))
                .await
                .unwrap()
                .is_empty(),
            "an account without projected addresses must not advertise chain views"
        );
    }

    #[tokio::test]
    async fn duplicate_account_family_entries_are_integrity_faults_in_either_order() {
        let f = make_handler_with_chain(true);
        let evm_address = bloom_proto::checksum_address(&f.wallet_addr);
        let evm = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &evm_address,
        );
        let mut duplicate_evm = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x11,
            &Address::repeat_byte(0x22).to_string(),
        );
        duplicate_evm.key_ref.locator = "wallet/derived/duplicate-evm-0".into();

        let solana = solana_projection([0x20; 32]);
        let mut duplicate_solana = solana_projection([0x21; 32]);
        duplicate_solana.key_ref.locator = "wallet/derived/duplicate-solana-0".into();

        for (family, first, second) in [
            ("EVM", evm, duplicate_evm),
            ("Solana", solana, duplicate_solana),
        ] {
            for accounts in [
                vec![first.clone(), second.clone()],
                vec![second.clone(), first.clone()],
            ] {
                let collection = bloom_broker_api::WalletAccountsPublic {
                    wallet_id: token("alice"),
                    seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
                    accounts: accounts.clone(),
                };
                collection
                    .validate()
                    .expect("duplicate account numbers are valid Broker wire shape");
                let mut handler = f.handler.clone();
                handler.wallet_projections = Some(bip39_projection(f.wallet_addr, accounts));
                match handler.account_view(&f.wallet_name, 0).await {
                    Err(HandlerError::Backend(message)) => assert!(
                        message.contains(&format!("duplicate {family} entries for account 0")),
                        "{message}"
                    ),
                    _ => panic!("duplicate {family} entries must fail regardless of list order"),
                }
            }
        }
    }

    /// A family's address files under an account: each resolves as a file,
    /// the text file reads the address, and the QR images are documents.
    async fn assert_family_address_files(
        handler: &WalletsHandler,
        w: &str,
        number: u32,
        family: &str,
        address: &str,
    ) {
        for leaf in [
            format!("address.{family}"),
            format!("address.{family}.qr.svg"),
            format!("address.{family}.qr.png"),
        ] {
            let entry = handler
                .lookup(&vfs(format!("/{w}/{number}/{leaf}")))
                .await
                .unwrap_or_else(|error| panic!("{number}/{leaf}: {error:?}"));
            assert_eq!(entry.name, leaf);
            assert_eq!(entry.kind, crate::handler::EntryKind::File);
        }
        let text = handler
            .read(&vfs(format!("/{w}/{number}/address.{family}")))
            .await
            .unwrap();
        assert_eq!(text, format!("{address}\n").into_bytes());
        let svg = handler
            .read(&vfs(format!("/{w}/{number}/address.{family}.qr.svg")))
            .await
            .unwrap();
        assert!(String::from_utf8(svg).unwrap().contains("<svg"));
        let png = handler
            .read(&vfs(format!("/{w}/{number}/address.{family}.qr.png")))
            .await
            .unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    /// A family's address files do not exist for an account that holds no
    /// key of that family: not listed, not resolvable, not readable.
    async fn assert_no_family_address_files(
        handler: &WalletsHandler,
        w: &str,
        number: u32,
        family: &str,
    ) {
        let names = listed_address_files(handler, w, number).await;
        for leaf in [
            format!("address.{family}"),
            format!("address.{family}.qr.svg"),
            format!("address.{family}.qr.png"),
        ] {
            assert!(!names.contains(&leaf), "{leaf}: {names:?}");
            let path = vfs(format!("/{w}/{number}/{leaf}"));
            assert!(
                matches!(handler.lookup(&path).await, Err(HandlerError::NotFound(_))),
                "lookup {path}"
            );
            assert!(
                matches!(handler.read(&path).await, Err(HandlerError::NotFound(_))),
                "read {path}"
            );
        }
    }

    /// An EVM-only account (a Secp256k1 root) presents exactly the EVM
    /// address files, and no Solana or family-less ones.
    #[tokio::test]
    async fn evm_only_account_presents_only_evm_address_files() {
        let f = make_handler();
        let w = &f.wallet_name;
        assert_eq!(
            listed_address_files(&f.handler, w, 0).await,
            ["address.evm", "address.evm.qr.png", "address.evm.qr.svg"]
        );
        let evm = bloom_proto::checksum_address(&f.wallet_addr);
        assert_family_address_files(&f.handler, w, 0, "evm", &evm).await;
        assert_no_family_address_files(&f.handler, w, 0, "sol").await;
        assert_no_generic_address_files(&f.handler, w, 0).await;
    }

    /// Address files follow the families each account holds: account 0
    /// has both families and presents both sets; account 1 holds only a
    /// Solana key and presents only the Solana set. `public_key` stays the
    /// display key, so it is account 1's Solana key.
    #[tokio::test]
    async fn address_files_follow_the_families_each_account_holds() {
        use bloom_broker_api::DerivationProfile as Profile;
        let f = make_handler();
        let evm0 = bloom_proto::checksum_address(&f.wallet_addr);
        let sol0 = bs58::encode([0x20u8; 32]).into_string();
        let sol1 = bs58::encode([0x21u8; 32]).into_string();
        let solana1 = derived_account(
            Profile::Bip44SolanaSlip10Ed25519V1,
            "m/44'/501'/1'/0'",
            0x21,
            &sol1,
        );
        let solana1_key = solana1.canonical_public_key.decode();
        let accounts = vec![
            derived_account(
                Profile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0x10,
                &evm0,
            ),
            derived_account(
                Profile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/0'/0'",
                0x20,
                &sol0,
            ),
            solana1,
        ];
        let mut handler = f.handler;
        handler.wallet_projections = Some(bip39_projection(f.wallet_addr, accounts));
        let w = &f.wallet_name;

        assert_eq!(
            listed_address_files(&handler, w, 0).await,
            [
                "address.evm",
                "address.evm.qr.png",
                "address.evm.qr.svg",
                "address.sol",
                "address.sol.qr.png",
                "address.sol.qr.svg",
            ]
        );
        assert_family_address_files(&handler, w, 0, "evm", &evm0).await;
        assert_family_address_files(&handler, w, 0, "sol", &sol0).await;
        assert_no_generic_address_files(&handler, w, 0).await;

        assert_eq!(
            listed_address_files(&handler, w, 1).await,
            ["address.sol", "address.sol.qr.png", "address.sol.qr.svg"]
        );
        assert_family_address_files(&handler, w, 1, "sol", &sol1).await;
        assert_no_family_address_files(&handler, w, 1, "evm").await;
        assert_no_generic_address_files(&handler, w, 1).await;
        assert_eq!(
            handler
                .read(&vfs(format!("/{w}/1/public_key")))
                .await
                .unwrap(),
            format!("0x{}\n", hex::encode(solana1_key)).into_bytes()
        );

        // account.json stays the structured record of every family, with
        // the key refs, fingerprints, paths and lifecycle behind the
        // address files.
        let one: serde_json::Value = serde_json::from_slice(
            &handler
                .read(&vfs(format!("/{w}/1/account.json")))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(one["evm"]["state"], "missing");
        assert_eq!(one["solana"]["state"], "active");
        assert_eq!(one["solana"]["address"], sol1);
        assert_eq!(one["solana"]["path"], "m/44'/501'/1'/0'");
        assert!(one["solana"]["public_key_fingerprint"].is_string());
        assert!(one["solana"]["key_ref"].is_object());

        // Everything either account lists resolves with the same kind.
        for number in [0, 1] {
            for entry in handler.list(&vfs(format!("/{w}/{number}"))).await.unwrap() {
                let path = vfs(format!("/{w}/{number}/{}", entry.name));
                let resolved = handler
                    .lookup(&path)
                    .await
                    .unwrap_or_else(|error| panic!("{path} is listed but {error:?}"));
                assert_eq!(resolved.kind, entry.kind, "{path}");
            }
        }
    }

    /// The wallet directory holds the numbered accounts and wallet-wide
    /// state; nothing that names one key is exposed above `<n>/`.
    #[tokio::test]
    async fn wallet_dir_exposes_no_account_scoped_key_files() {
        let f = make_handler();
        let w = &f.wallet_name;
        let names: Vec<String> = f
            .handler
            .list(&vfs(format!("/{w}")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(names.contains(&"0".to_string()), "{names:?}");
        for leaf in ACCOUNT_KEY_FILES {
            assert!(!names.iter().any(|name| name == leaf), "{leaf}: {names:?}");
            let path = vfs(format!("/{w}/{leaf}"));
            assert!(
                matches!(
                    f.handler.lookup(&path).await,
                    Err(HandlerError::NotFound(_))
                ),
                "lookup {leaf}"
            );
            assert!(
                matches!(f.handler.read(&path).await, Err(HandlerError::NotAFile(_))),
                "read {leaf}"
            );
        }
        // The same files resolve and read under account 0.
        let owner = bloom_proto::checksum_address(&f.wallet_addr);
        assert_eq!(
            f.handler
                .read(&vfs(format!("/{w}/0/address.evm")))
                .await
                .unwrap(),
            format!("{owner}\n").into_bytes()
        );
        let public_key = f
            .handler
            .read(&vfs(format!("/{w}/0/public_key")))
            .await
            .unwrap();
        assert!(public_key.starts_with(b"0x") && public_key.ends_with(b"\n"));
    }

    /// Every entry a wallet or account directory advertises resolves
    /// through lookup with the same kind, so `ls` and `stat` agree.
    #[tokio::test]
    async fn listed_wallet_and_account_entries_resolve_through_lookup() {
        let f = make_handler();
        let w = &f.wallet_name;
        for dir in [format!("/{w}"), format!("/{w}/0")] {
            for entry in f.handler.list(&vfs(dir.clone())).await.unwrap() {
                let path = vfs(format!("{dir}/{}", entry.name));
                let resolved = f
                    .handler
                    .lookup(&path)
                    .await
                    .unwrap_or_else(|error| panic!("{path} is listed but {error:?}"));
                assert_eq!(resolved.kind, entry.kind, "{path}");
            }
        }
    }

    /// Installed Petals are mounted only at the VFS root; an account never
    /// lists, resolves, reads, or accepts writes for a `petals/` subtree.
    #[tokio::test]
    async fn petals_are_not_mounted_under_numbered_accounts() {
        let f = make_handler();
        let w = &f.wallet_name;
        let names: Vec<String> = f
            .handler
            .list(&vfs(format!("/{w}/0")))
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(!names.contains(&"petals".to_string()), "{names:?}");
        for path in [
            format!("/{w}/0/petals"),
            format!("/{w}/0/petals/echo"),
            format!("/{w}/0/petals/echo/message.txt"),
        ] {
            assert!(
                matches!(
                    f.handler.lookup(&vfs(path.clone())).await,
                    Err(HandlerError::NotFound(_))
                ),
                "lookup {path}"
            );
            assert!(
                matches!(
                    f.handler.list(&vfs(path.clone())).await,
                    Err(HandlerError::NotADir(_))
                ),
                "list {path}"
            );
            assert!(
                matches!(
                    f.handler.read(&vfs(path.clone())).await,
                    Err(HandlerError::NotAFile(_))
                ),
                "read {path}"
            );
            assert!(
                matches!(
                    f.handler.write(&vfs(path.clone()), b"x").await,
                    Err(HandlerError::PermissionDenied)
                ),
                "write {path}"
            );
        }
    }

    /// `sessions/` is listed unconditionally under an account, so it must
    /// resolve as a directory even before any session exists.
    #[tokio::test]
    async fn account_sessions_directory_resolves_without_sessions() {
        let f = make_handler();
        let w = &f.wallet_name;
        let entry = f
            .handler
            .lookup(&vfs(format!("/{w}/0/sessions")))
            .await
            .unwrap();
        assert_eq!(entry.kind, crate::handler::EntryKind::Dir);
        assert!(
            f.handler
                .list(&vfs(format!("/{w}/0/sessions")))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn indexed_outbox_read_preserves_projection_faults() {
        let f = make_handler_with_chain(true);
        let mut evm = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &bloom_proto::checksum_address(&f.wallet_addr),
        );
        evm.chain_projections[0].address_encoding = bloom_broker_api::AddressEncoding::Base58;
        let mut handler = f.handler;
        handler.wallet_projections = Some(bip39_projection(f.wallet_addr, vec![evm]));

        match handler
            .list(&vfs(format!("/{}/0/chains/anvil/outbox", f.wallet_name)))
            .await
        {
            Err(HandlerError::Backend(message)) => assert!(
                message.contains("wrong address encoding"),
                "projection fault was not preserved: {message}"
            ),
            _ => panic!("a projection fault must not become an empty outbox scope"),
        }
    }

    #[tokio::test]
    async fn address_qr_svg_is_scannable_svg_document() {
        let f = make_handler();
        let path = VfsPath::parse(&format!("/{}/0/address.evm.qr.svg", f.wallet_name)).unwrap();
        let body = f.handler.read(&path).await.unwrap();
        let svg = String::from_utf8(body).unwrap();
        assert!(svg.contains("<svg"), "{svg}");
        assert!(svg.contains("</svg>"), "{svg}");
        assert!(
            svg.contains("width=\"") && svg.contains("height=\""),
            "{svg}"
        );
    }

    #[tokio::test]
    async fn address_qr_png_is_png_document() {
        let f = make_handler();
        let path = VfsPath::parse(&format!("/{}/0/address.evm.qr.png", f.wallet_name)).unwrap();
        let body = f.handler.read(&path).await.unwrap();
        assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(
            body.windows(4).any(|w| w == b"IHDR") && body.windows(4).any(|w| w == b"IDAT"),
            "PNG chunks missing"
        );
        assert!(body.len() > 1024, "PNG too small to contain a QR image");
    }

    #[tokio::test]
    async fn legacy_sign_directory_is_not_listed() {
        let f = make_handler();
        let p = VfsPath::parse(&format!("/{}/sign", f.wallet_name)).unwrap();
        assert!(matches!(
            f.handler.list(&p).await,
            Err(HandlerError::NotADir(_))
        ));
    }

    /// Fix #8: reading `outbox/sent/<pending-id>/intent.json` must
    /// NotFound, even though the id exists in `pending`. Before the fix
    /// the read silently followed the id wherever it lived.
    #[tokio::test]
    async fn outbox_read_honours_state_segment() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/sent/0001-test/intent.json",
            f.wallet_name
        ))
        .unwrap();
        let r = f.handler.read(&p).await;
        assert!(r.is_err(), "expected NotFound but got {r:?}");
    }

    /// Fix #8: listing `outbox/sent/<pending-id>/` must NotFound when
    /// the entry isn't actually in `sent`.
    #[tokio::test]
    async fn outbox_list_honours_state_segment() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/sent/0001-test",
            f.wallet_name
        ))
        .unwrap();
        let r = f.handler.list(&p).await;
        assert!(r.is_err(), "expected NotFound, got {r:?}");
    }

    #[tokio::test]
    async fn outbox_listing_advertises_new_tx_as_writable() {
        let f = make_handler_with_chain(true);
        let p = VfsPath::parse(&format!("/{}/0/chains/anvil/outbox", f.wallet_name)).unwrap();

        let entries = f.handler.list(&p).await.unwrap();
        let new_tx = entries.iter().find(|entry| entry.name == "new.tx").unwrap();

        assert_eq!(new_tx.mode, 0o644);
    }

    /// `confirm-batch` is written with the entries and read for the result,
    /// so a mount reaches what `bloom wallet confirm-batch` does.
    #[tokio::test]
    async fn confirm_batch_is_written_with_entries_and_read_for_the_result() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-first");
        seed_pending(&f, "0002-second");
        let path = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        let account = vfs(format!("/{}/0", f.wallet_name));
        let listed = f.handler.list(&account).await.unwrap();
        assert!(listed.iter().any(|entry| entry.name == "confirm-batch"));
        let help = String::from_utf8(f.handler.read(&path).await.unwrap()).unwrap();
        assert!(help.contains("chain:id"), "{help}");

        // Without the daemon's batch service the write is refused.
        let unavailable = f.handler.write(&path, b"anvil:0001-first").await;
        assert!(matches!(unavailable, Err(HandlerError::Unsupported(_))));

        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let calls = seen.clone();
        f.handler.set_batch_confirm(Arc::new(move |_wallet, _account, txs, _text| {
            let first = calls.lock().is_empty();
            calls.lock().push(txs);
            Box::pin(async move {
                Ok(if first {
                    serde_json::json!({"status": "awaiting_ceremony", "ceremony_url": "http://localhost:1/c/x"})
                } else {
                    serde_json::json!({"status": "succeeded", "transactions": []})
                })
            })
        }));

        // The owner has to approve: the write is denied and the file holds the link.
        let pending = f
            .handler
            .write(&path, b"anvil:0001-first anvil:0002-second\n")
            .await;
        assert!(
            matches!(pending, Err(HandlerError::ApprovalPending(_))),
            "{pending:?}"
        );
        let status = String::from_utf8(f.handler.read(&path).await.unwrap()).unwrap();
        assert!(status.contains("http://localhost:1/c/x"), "{status}");
        assert_eq!(
            f.handler.lookup(&path).await.unwrap().size,
            status.len() as u64
        );
        // `y` after approval repeats the waiting batch, which sends.
        f.handler.write(&path, b"y\n").await.unwrap();
        let status = String::from_utf8(f.handler.read(&path).await.unwrap()).unwrap();
        assert!(status.contains("succeeded"), "{status}");
        // A batch that is over is not asked for again.
        let over = f.handler.write(&path, b"y").await.unwrap_err();
        assert!(over.to_string().contains("no batch is waiting"), "{over}");
        // Explicit references keep their order.
        f.handler
            .write(&path, b"anvil:0002-second anvil:0001-first")
            .await
            .unwrap();
        let both = vec![
            "anvil:0001-first".to_owned(),
            "anvil:0002-second".to_owned(),
        ];
        let reversed: Vec<String> = both.iter().rev().cloned().collect();
        assert_eq!(*seen.lock(), [both.clone(), both, reversed]);
        assert!(f.handler.write(&path, b"not-a-reference").await.is_err());
    }

    /// `latest/confirm` continues a batch: an entry the owner was asked for
    /// as part of a batch is confirmed with that batch, not alone.
    #[tokio::test]
    async fn confirming_an_entry_of_an_awaited_batch_confirms_the_batch() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-first");
        seed_pending(&f, "0002-second");
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let calls = seen.clone();
        f.handler
            .set_batch_confirm(Arc::new(move |_wallet, _account, txs, _text| {
                calls.lock().push(txs);
                Box::pin(async move { Ok(serde_json::json!({"status": "awaiting_ceremony"})) })
            }));
        let batch = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        assert!(f.handler.write(&batch, b"anvil:0001-first").await.is_err());
        // A Machine restart while the owner approves: the batch is read back
        // from disk, so the entry still continues it.
        f.handler.batch_results.lock().clear();
        let status = String::from_utf8(f.handler.read(&batch).await.unwrap()).unwrap();
        assert!(status.contains("awaiting_ceremony"), "{status}");
        f.handler.batch_results.lock().clear();
        let confirm = |id: &str| {
            vfs(format!(
                "/{}/0/chains/anvil/outbox/pending/{id}/confirm",
                f.wallet_name
            ))
        };
        let again = f.handler.write(&confirm("0001-first"), b"y\n").await;
        assert!(
            matches!(again, Err(HandlerError::ApprovalPending(_))),
            "{again:?}"
        );
        let batched = seen.lock().clone();
        assert_eq!(batched, vec![vec!["anvil:0001-first".to_owned()]; 2]);
        // An entry outside that batch is confirmed on its own.
        let _ = f.handler.write(&confirm("0002-second"), b"y").await;
        assert_eq!(seen.lock().len(), 2);
        // A second batch started while the first waits does not take its
        // place: each entry still continues its own batch.
        seed_pending(&f, "0003-third");
        assert!(f.handler.write(&batch, b"anvil:0003-third").await.is_err());
        let _ = f.handler.write(&confirm("0001-first"), b"y").await;
        let _ = f.handler.write(&confirm("0003-third"), b"y").await;
        let one = |id: &str| vec![format!("anvil:{id}")];
        assert_eq!(
            seen.lock()[2..],
            [one("0003-third"), one("0001-first"), one("0003-third")]
        );
    }

    /// `cancel` written to one entry of an awaited batch discards the whole
    /// batch, so no entry is left holding a nonce; others stay pending.
    #[tokio::test]
    async fn cancelling_an_entry_of_an_awaited_batch_cancels_the_batch() {
        let f = cancel_fixture();
        for id in ["0001-first", "0002-second", "0003-other"] {
            seed_pending(&f, id);
        }
        f.handler
            .set_batch_confirm(Arc::new(move |_wallet, _account, _txs, _text| {
                Box::pin(async move { Ok(serde_json::json!({"status": "awaiting_ceremony"})) })
            }));
        let batch = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        let _ = f
            .handler
            .write(&batch, b"anvil:0001-first anvil:0002-second")
            .await;
        let confirm = vfs(format!(
            "/{}/0/chains/anvil/outbox/pending/0002-second/confirm",
            f.wallet_name
        ));
        f.handler.write(&confirm, b"cancel\n").await.unwrap();
        let pending = f
            .handler
            .tx_engine
            .outbox
            .list(&f.wallet_name, "anvil", OutboxState::Pending)
            .unwrap();
        assert_eq!(pending, ["0001-test", "0003-other"]);
    }

    /// A batch spanning two chains is cancelled on both: an entry left on
    /// the other chain would hold its nonce.
    #[tokio::test]
    async fn cancelling_a_batch_cancels_its_entries_on_every_chain() {
        let f = cancel_fixture();
        f.handler.chains.add(
            bloom_evm::ChainClient::new(bloom_proto::ChainSpec {
                name: "base".into(),
                chain_id: 8453,
                rpc_urls: vec!["http://127.0.0.1:1".into()],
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
        seed_pending(&f, "0002-anvil");
        seed_pending_on(&f, "base", 8453, "0003-base", 0);
        f.handler
            .set_batch_confirm(Arc::new(move |_wallet, _account, _txs, _text| {
                Box::pin(async move { Ok(serde_json::json!({"status": "awaiting_ceremony"})) })
            }));
        let batch = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        let _ = f
            .handler
            .write(&batch, b"anvil:0002-anvil base:0003-base")
            .await;
        let confirm = vfs(format!(
            "/{}/0/chains/anvil/outbox/pending/0002-anvil/confirm",
            f.wallet_name
        ));
        f.handler.write(&confirm, b"cancel").await.unwrap();
        let outbox = &f.handler.tx_engine.outbox;
        assert_eq!(
            outbox
                .list(&f.wallet_name, "anvil", OutboxState::Pending)
                .unwrap(),
            ["0001-test"]
        );
        assert!(
            outbox
                .list(&f.wallet_name, "base", OutboxState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn confirm_batch_owner_decline_is_refused_not_backend() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0002-declined");
        let batch = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        let confirm_failing_with = |error: fn() -> TxEngineError| {
            f.handler
                .set_batch_confirm(Arc::new(move |_wallet, _account, _txs, _text| {
                    Box::pin(async move { Err(error().into()) })
                }));
            f.handler.write(&batch, b"anvil:0002-declined")
        };
        let err = confirm_failing_with(|| {
            TxEngineError::ApprovalDenied("the owner declined this request".into())
        })
        .await
        .unwrap_err();
        assert!(matches!(err, HandlerError::Refused(_)), "{err:?}");
        assert!(
            err.to_string().contains("operation not permitted")
                && err.to_string().contains("the owner declined"),
            "{err}"
        );
        // A policy warning is not final: `override` accepts it.
        let err = confirm_failing_with(|| {
            TxEngineError::PolicyDenied("x (a warning; write `override` to confirm)".into())
        })
        .await
        .unwrap_err();
        assert!(matches!(err, HandlerError::Backend(_)), "{err:?}");
    }

    /// The plan of an entry asked for with others names them all, and a
    /// control written to an entry that already left `pending` says where
    /// it went.
    #[tokio::test]
    async fn a_batched_plan_names_its_batch_and_a_moved_entry_its_place() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-first");
        seed_pending(&f, "0002-second");
        f.handler
            .set_batch_confirm(Arc::new(move |_wallet, _account, _txs, _text| {
                Box::pin(async move {
                    Ok(serde_json::json!({"status": "awaiting_ceremony", "ceremony_url": "https://relay.test/c"}))
                })
            }));
        let batch = vfs(format!("/{}/0/confirm-batch", f.wallet_name));
        let _ = f
            .handler
            .write(&batch, b"anvil:0001-first anvil:0002-second")
            .await;
        let outbox = format!("/{}/0/chains/anvil/outbox", f.wallet_name);
        let plan = f
            .handler
            .read(&vfs(format!("{outbox}/pending/0002-second/plan.md")))
            .await
            .unwrap();
        let plan = String::from_utf8(plan).unwrap();
        assert!(
            plan.contains("one of 2 entries") && plan.contains("0001-first, 0002-second"),
            "{plan}"
        );
        assert!(plan.contains("https://relay.test/c"), "{plan}");

        let outbox_store = &f.handler.tx_engine.outbox;
        let first = outbox_store
            .read_in_state(&f.wallet_name, "anvil", "0001-first", OutboxState::Pending)
            .unwrap();
        outbox_store.transition(&first, OutboxState::Sent).unwrap();
        let moved = f
            .handler
            .write(&vfs(format!("{outbox}/pending/0001-first/confirm")), b"y")
            .await
            .unwrap_err();
        assert!(moved.to_string().contains("sent/0001-first/"), "{moved}");

        // The batch is over once an entry left `pending`: its file says so,
        // and the other entry is no longer confirmed as part of it.
        let status = String::from_utf8(f.handler.read(&batch).await.unwrap()).unwrap();
        assert!(status.contains("\"ended\""), "{status}");
        let repeat = f.handler.write(&batch, b"y").await.unwrap_err();
        assert!(
            repeat.to_string().contains("no batch is waiting"),
            "{repeat}"
        );
        let plan = f
            .handler
            .read(&vfs(format!("{outbox}/pending/0002-second/plan.md")))
            .await
            .unwrap();
        assert!(
            !String::from_utf8(plan)
                .unwrap()
                .contains("one of 2 entries")
        );
    }

    /// Several bodies in one `send.tx` write are all checked before any is
    /// staged, so a mistake in a later line leaves nothing to duplicate.
    #[tokio::test]
    async fn a_multi_body_send_with_a_bad_line_stages_nothing() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        let to = "0x0000000000000000000000000000000000000002";
        let body = format!(
            "{{\"kind\":\"send\",\"to\":\"{to}\",\"value\":\"1 wei\"}}\n{{\"kind\":\"approve\",\"token\":\"{to}\",\"amount\":\"1\"}}\n"
        );
        let send = vfs(format!("/{}/0/chains/anvil/outbox/send.tx", f.wallet_name));
        let error = handler.write(&send, body.as_bytes()).await.unwrap_err();
        assert!(
            error.to_string().contains("approve needs spender")
                && error.to_string().contains("nothing was staged"),
            "{error}"
        );
        let pending = handler
            .tx_engine
            .outbox
            .list(&f.wallet_name, "anvil", OutboxState::Pending)
            .unwrap();
        assert!(pending.is_empty(), "{pending:?}");
    }

    /// A line refused while staging is named, and the lines staged before it
    /// are discarded, so the fix is made to that line and the write repeated.
    #[tokio::test]
    async fn a_batch_line_refused_while_staging_is_named() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        let to = "0x0000000000000000000000000000000000000002";
        let body = format!(
            "{{\"kind\":\"send\",\"to\":\"{to}\",\"value\":\"1 wei\"}}\n{{\"kind\":\"raw\",\"to\":\"{to}\",\"data\":\"0xabc\",\"value\":\"0\"}}\n"
        );
        let send = vfs(format!("/{}/0/chains/anvil/outbox/send.tx", f.wallet_name));
        let error = handler.write(&send, body.as_bytes()).await.unwrap_err();
        let error = error.to_string();
        assert!(
            error.contains("line 2 of 2: ")
                && error.contains("two digits per byte")
                && error.ends_with("nothing was staged"),
            "{error}"
        );
        let pending = handler
            .tx_engine
            .outbox
            .list(&f.wallet_name, "anvil", OutboxState::Pending)
            .unwrap();
        assert!(pending.is_empty(), "{pending:?}");
    }

    /// `send.tx` is refused before staging when any body names another
    /// account, or when there are more bodies than one approval covers.
    #[tokio::test]
    async fn send_tx_refuses_another_account_and_oversized_batches_before_staging() {
        let f = make_handler_with_chain(true);
        let (projection, _evm0, _evm1) = two_account_projection(&f);
        let mut handler = f.handler.clone();
        handler.wallet_projections = Some(projection);
        let send = vfs(format!("/{}/1/chains/anvil/outbox/send.tx", f.wallet_name));
        let to = "0x0000000000000000000000000000000000000002";
        let line = format!("{{\"kind\":\"send\",\"to\":\"{to}\",\"value\":\"1 wei\"}}");
        let other = format!(
            "{{\"kind\":\"send\",\"to\":\"{to}\",\"value\":\"1 wei\",\"account_fingerprint\":\"{}\"}}",
            "10".repeat(32)
        );
        for (body, refusal) in [
            (format!("{line}\n{other}\n"), "intent names account"),
            (format!("{line}\n").repeat(33), "at most 32"),
        ] {
            let error = handler.write(&send, body.as_bytes()).await.unwrap_err();
            assert!(
                error.to_string().contains(refusal)
                    && error.to_string().contains("nothing was staged"),
                "{error}"
            );
        }
        let pending = handler
            .tx_engine
            .outbox
            .list(&f.wallet_name, "anvil", OutboxState::Pending)
            .unwrap();
        assert!(pending.is_empty(), "{pending:?}");
    }

    /// A request usually names a chain by id; `chains/<id>` links to its name.
    #[tokio::test]
    async fn a_chain_is_reachable_by_its_numeric_id() {
        let f = make_handler_with_chain(true);
        let id = f.handler.chains.get("anvil").unwrap().spec().chain_id;
        let path = vfs(format!("/{}/0/chains/{id}", f.wallet_name));
        let entry = f.handler.lookup(&path).await.unwrap();
        assert_eq!(entry.link_target.as_deref(), Some("anvil"));
        let unknown = vfs(format!("/{}/0/chains/999999999", f.wallet_name));
        assert!(f.handler.lookup(&unknown).await.is_err());
    }

    /// The outbox carries its own instructions, sized so a mount serves them.
    #[tokio::test]
    async fn outbox_readme_says_how_to_stage_and_confirm() {
        let f = make_handler_with_chain(true);
        let root = format!("/{}/0/chains/anvil/outbox", f.wallet_name);
        let listed = f
            .handler
            .list(&VfsPath::parse(&root).unwrap())
            .await
            .unwrap();
        let readme = listed
            .iter()
            .find(|entry| entry.name == "README.md")
            .unwrap();
        let path = VfsPath::parse(&format!("{root}/README.md")).unwrap();
        let text = String::from_utf8(f.handler.read(&path).await.unwrap()).unwrap();
        assert_eq!(readme.size, text.len() as u64);
        assert_eq!(f.handler.lookup(&path).await.unwrap().size, readme.size);
        // `send.tx` (stage and ask the owner in one write) sits beside `new.tx`.
        assert!(listed.iter().any(|entry| entry.name == "send.tx"));
        let send = VfsPath::parse(&format!("{root}/send.tx")).unwrap();
        assert_eq!(f.handler.lookup(&send).await.unwrap().name, "send.tx");
        // Reading either sink gives this README; a mount reports them empty.
        let new_tx = VfsPath::parse(&format!("{root}/new.tx")).unwrap();
        for sink in [&send, &new_tx] {
            assert_eq!(f.handler.read(sink).await.unwrap(), text.as_bytes());
            assert!(f.handler.is_write_sink(sink));
        }
        assert!(!f.handler.is_write_sink(&path));
        // `wallets/new` and `wallets/recover` are not write sinks, so `cat` on
        // a mount still prints their help.
        assert!(!f.handler.is_write_sink(&VfsPath::parse("/new").unwrap()));
        assert!(
            !f.handler
                .is_write_sink(&VfsPath::parse("/recover").unwrap())
        );
        assert!(
            !f.handler
                .is_write_sink(&VfsPath::parse(&format!("/{}/new", f.wallet_name)).unwrap())
        );
        for word in [
            "`send.tx`",
            "`new.tx`",
            "`latest/`",
            "`latest/plan.md`",
            "`latest/confirm`",
            "receipt.json",
        ] {
            assert!(text.contains(word), "{word} missing from {text}");
        }
        // A control written to the outbox itself says where it belongs.
        let stray = VfsPath::parse(&format!("{root}/confirm")).unwrap();
        let error = f.handler.write(&stray, b"y").await.unwrap_err();
        assert!(error.to_string().contains("latest/confirm"), "{error}");
    }

    #[tokio::test]
    async fn outbox_latest_is_advertised_and_resolves_the_pending_identity() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-pending");
        let root = VfsPath::parse(&format!("/{}/0/chains/anvil/outbox", f.wallet_name)).unwrap();

        let listed = f.handler.list(&root).await.unwrap();
        let latest = listed.iter().find(|entry| entry.name == "latest").unwrap();
        assert_eq!(latest.link_target.as_deref(), Some("pending/0001-pending"));

        let latest_path =
            VfsPath::parse(&format!("/{}/0/chains/anvil/outbox/latest", f.wallet_name)).unwrap();
        assert_eq!(
            f.handler
                .lookup(&latest_path)
                .await
                .unwrap()
                .link_target
                .as_deref(),
            Some("pending/0001-pending")
        );
    }

    #[tokio::test]
    async fn outbox_latest_prefers_the_newest_staging_and_breaks_ties_by_allocation() {
        let f = make_handler_with_chain(true);
        // Same millisecond: ids are allocated from an increasing counter, so
        // the greater id is the later staging and must own `latest`.
        seed_pending_with_created_ms(&f, "0001-older", 5_000);
        seed_pending_with_created_ms(&f, "0002-newer", 5_000);
        // And a later millisecond still wins regardless of id.
        seed_pending_with_created_ms(&f, "0003-newest", 9_000);

        let root = VfsPath::parse(&format!("/{}/0/chains/anvil/outbox", f.wallet_name)).unwrap();
        let listed = f.handler.list(&root).await.unwrap();
        let latest = listed.iter().find(|entry| entry.name == "latest").unwrap();
        assert_eq!(latest.link_target.as_deref(), Some("pending/0003-newest"));

        // Remove the newest entry and the tie-break decides, deterministically
        // toward the later allocation.
        let entry = f
            .handler
            .tx_engine
            .outbox
            .read_in_state(&f.wallet_name, "anvil", "0003-newest", OutboxState::Pending)
            .unwrap();
        f.handler
            .tx_engine
            .outbox
            .transition(&entry, OutboxState::Failed)
            .unwrap();
        // The entry staged last was refused: `latest` follows it, so the
        // path it was staged through still leads to its outcome.
        let listed = f.handler.list(&root).await.unwrap();
        let latest = listed.iter().find(|entry| entry.name == "latest").unwrap();
        assert_eq!(latest.link_target.as_deref(), Some("failed/0003-newest"));

        // The id counter restarts with the Machine: an old entry with a
        // greater id is not newer than one staged since.
        let latest = || async {
            let listed = f.handler.list(&root).await.unwrap();
            let latest = listed.into_iter().find(|entry| entry.name == "latest");
            latest.unwrap().link_target.unwrap()
        };
        seed_pending_with_created_ms(&f, "0042-before-restart", 1_000);
        let outbox = &f.handler.tx_engine.outbox;
        let old = outbox
            .read_in_state(
                &f.wallet_name,
                "anvil",
                "0042-before-restart",
                OutboxState::Pending,
            )
            .unwrap();
        outbox.transition(&old, OutboxState::Sent).unwrap();
        assert_eq!(latest().await, "failed/0003-newest");
        seed_pending_with_created_ms(&f, "0001-after-restart", 20_000);
        assert_eq!(latest().await, "pending/0001-after-restart");
    }

    #[test]
    fn outbox_ids_order_by_their_counter_past_four_digits() {
        assert!(outbox_id_order("10000-00001") > outbox_id_order("9999-99999"));
        assert!(outbox_id_order("0002-00001") > outbox_id_order("0001-99999"));
        assert_eq!(
            newest_pending_target(vec![(5, "9999-00001".into()), (5, "10000-00001".into())]),
            Some("pending/10000-00001".into())
        );
    }

    #[tokio::test]
    async fn outbox_latest_fails_closed_when_the_newest_pending_entry_is_unreadable() {
        let f = make_handler_with_chain(true);
        seed_pending_with_created_ms(&f, "0001-older", 5_000);
        seed_pending_with_created_ms(&f, "0002-newer", 9_000);
        // Corrupt the newest entry's intent: an agent following `latest` as
        // the advertised atomic identity must not be silently redirected to
        // the older transfer.
        let dir = f
            ._tmp
            .path()
            .join("outbox")
            .join(&f.wallet_name)
            .join("anvil")
            .join("pending")
            .join("0002-newer");
        std::fs::write(dir.join("intent.json"), b"{ not json").unwrap();

        let root = VfsPath::parse(&format!("/{}/0/chains/anvil/outbox", f.wallet_name)).unwrap();
        assert!(
            f.handler.list(&root).await.is_err(),
            "an unreadable newest pending entry must surface, not fall back to an older transfer"
        );
    }

    #[tokio::test]
    async fn outbox_latest_skips_entries_that_left_pending_mid_listing() {
        let f = make_handler_with_chain(true);
        seed_pending_with_created_ms(&f, "0001-pending", 5_000);
        seed_pending_with_created_ms(&f, "0003-moved", 9_000);
        let outbox = f
            ._tmp
            .path()
            .join("outbox")
            .join(&f.wallet_name)
            .join("anvil");
        // A confirm renames the entry into `sent` after the listing saw it
        // (StateMismatch on read); a cancel removes one outright (NotFound).
        // Neither is a pending candidate any more, and neither may break the
        // listing. The sent entry was staged last, so `latest` follows it.
        std::fs::create_dir_all(outbox.join("sent")).unwrap();
        std::fs::rename(
            outbox.join("pending").join("0003-moved"),
            outbox.join("sent").join("0003-moved"),
        )
        .unwrap();
        std::fs::create_dir(outbox.join("pending").join("0003-moved")).unwrap();
        std::fs::create_dir(outbox.join("pending").join("0002-vanished")).unwrap();

        let root = VfsPath::parse(&format!("/{}/0/chains/anvil/outbox", f.wallet_name)).unwrap();
        let latest = f
            .handler
            .list(&root)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "latest")
            .expect("latest is advertised");
        assert_eq!(latest.link_target.as_deref(), Some("sent/0003-moved"));
    }

    #[tokio::test]
    async fn outbox_lookup_rejects_absent_artifacts_but_preserves_virtual_sinks() {
        let f = make_handler_with_chain(true);
        for (state_name, state, id) in [
            ("pending", OutboxState::Pending, "0001-pending"),
            ("sent", OutboxState::Sent, "0002-sent"),
            ("failed", OutboxState::Failed, "0003-failed"),
        ] {
            seed_pending(&f, id);
            let entry = f
                .handler
                .tx_engine
                .outbox
                .read_in_state(&f.wallet_name, "anvil", id, OutboxState::Pending)
                .unwrap();
            std::fs::write(entry.dir.join("runtime-result-42.json"), state_name).unwrap();
            if state != OutboxState::Pending {
                f.handler
                    .tx_engine
                    .outbox
                    .transition(&entry, state)
                    .unwrap();
            }

            let real_suffix = format!("{state_name}/{id}/runtime-result-42.json");
            let real = VfsPath::parse(&format!(
                "/{}/0/chains/anvil/outbox/{real_suffix}",
                f.wallet_name
            ))
            .unwrap();
            let metadata = f.handler.lookup(&real).await.unwrap();
            assert_eq!(metadata.kind, crate::handler::EntryKind::File);
            assert_eq!(metadata.mode, 0o444);
            assert_eq!(f.handler.read(&real).await.unwrap(), state_name.as_bytes());

            let absent = VfsPath::parse(&format!(
                "/{}/0/chains/anvil/outbox/{state_name}/{id}/does-not-exist.json",
                f.wallet_name
            ))
            .unwrap();
            assert!(matches!(
                f.handler.lookup(&absent).await,
                Err(HandlerError::NotFound(_))
            ));
            assert!(matches!(
                f.handler.read(&absent).await,
                Err(HandlerError::NotFound(_))
            ));
        }

        let new_tx =
            VfsPath::parse(&format!("/{}/0/chains/anvil/outbox/new.tx", f.wallet_name)).unwrap();
        let metadata = f.handler.lookup(&new_tx).await.unwrap();
        assert_eq!(metadata.kind, crate::handler::EntryKind::File);
        assert_eq!(metadata.mode, 0o644);

        for control in ["confirm", "confirm.override", "replace", "cancel"] {
            let path = VfsPath::parse(&format!(
                "/{}/0/chains/anvil/outbox/pending/0001-pending/{control}",
                f.wallet_name
            ))
            .unwrap();
            let metadata = f.handler.lookup(&path).await.unwrap();
            assert_eq!(metadata.kind, crate::handler::EntryKind::File);
            assert_eq!(metadata.mode, 0o644);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn outbox_lookup_and_read_reject_non_regular_artifacts() {
        use std::os::unix::fs::symlink;

        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let entry = f
            .handler
            .tx_engine
            .outbox
            .read_in_state(&f.wallet_name, "anvil", "0001-test", OutboxState::Pending)
            .unwrap();
        std::fs::create_dir(entry.dir.join("artifact-dir")).unwrap();
        let outside = f._tmp.path().join("outside-secret.json");
        std::fs::write(&outside, b"secret").unwrap();
        symlink(&outside, entry.dir.join("artifact-link.json")).unwrap();

        for artifact in ["artifact-dir", "artifact-link.json"] {
            let path = VfsPath::parse(&format!(
                "/{}/0/chains/anvil/outbox/pending/0001-test/{artifact}",
                f.wallet_name
            ))
            .unwrap();
            assert!(matches!(
                f.handler.lookup(&path).await,
                Err(HandlerError::NotFound(_))
            ));
            assert!(matches!(
                f.handler.read(&path).await,
                Err(HandlerError::NotFound(_))
            ));
        }

        let directory = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test",
            f.wallet_name
        ))
        .unwrap();
        let entries = f.handler.list(&directory).await.unwrap();
        assert!(!entries.iter().any(|entry| entry.name == "artifact-dir"));
        assert!(
            !entries
                .iter()
                .any(|entry| entry.name == "artifact-link.json")
        );

        let intent = entries
            .iter()
            .find(|entry| entry.name == "intent.json")
            .unwrap();
        assert_eq!(intent.kind, crate::handler::EntryKind::File);
        assert_eq!(intent.mode, 0o444);
        for control in ["confirm", "confirm.override", "replace", "cancel"] {
            let metadata = entries.iter().find(|entry| entry.name == control).unwrap();
            assert_eq!(metadata.kind, crate::handler::EntryKind::File);
            assert_eq!(metadata.mode, 0o644);
        }
    }

    #[cfg(unix)]
    #[test]
    fn opened_outbox_artifact_is_pinned_across_path_replacement() {
        use std::io::Read as _;
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let artifact = directory.path().join("result.json");
        let displaced = directory.path().join("result.original.json");
        let outside = directory.path().join("outside-secret.json");
        std::fs::write(&artifact, b"original").unwrap();
        std::fs::write(&outside, b"secret").unwrap();

        let mut opened = open_regular_outbox_artifact(directory.path(), "result.json").unwrap();
        std::fs::rename(&artifact, &displaced).unwrap();
        symlink(&outside, &artifact).unwrap();

        let mut bytes = Vec::new();
        opened.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"original");
        assert!(matches!(
            open_regular_outbox_artifact(directory.path(), "result.json"),
            Err(HandlerError::NotFound(_))
        ));
    }

    /// Fix #9: writing an empty body to `pending/<id>/confirm` must
    /// surface as Invalid rather than broadcasting.
    #[tokio::test]
    async fn confirm_empty_body_rejected() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test/confirm",
            f.wallet_name
        ))
        .unwrap();
        let r = f.handler.write(&p, b"").await;
        assert!(matches!(r, Err(HandlerError::Invalid(_))), "got: {r:?}");
        // Whitespace-only is also rejected.
        let r = f.handler.write(&p, b"   \n\t").await;
        assert!(matches!(r, Err(HandlerError::Invalid(_))), "got: {r:?}");
    }

    /// A refused confirm reaches a mount only as an errno, so its reason is
    /// kept beside the entry; the next attempt starts from a clean slate.
    #[tokio::test]
    async fn refused_confirm_is_recorded_beside_the_entry() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let dir = format!("/{}/0/chains/anvil/outbox/pending/0001-test", f.wallet_name);
        let confirm = VfsPath::parse(&format!("{dir}/confirm")).unwrap();
        let error = f.handler.write(&confirm, b"y").await.unwrap_err();
        assert!(
            !matches!(error, HandlerError::PermissionDenied),
            "{error:?}"
        );

        let names: Vec<String> = f
            .handler
            .list(&VfsPath::parse(&dir).unwrap())
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(
            names.iter().any(|name| name == CONFIRM_ERROR_FILE),
            "{names:?}"
        );
        let record: serde_json::Value = serde_json::from_slice(
            &f.handler
                .read(&VfsPath::parse(&format!("{dir}/{CONFIRM_ERROR_FILE}")).unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(record["schema"], "bloom.outbox-confirm-error/1");
        assert_eq!(record["tx_id"], "0001-test");
        assert_eq!(record["kind"], "refused");
        assert_eq!(record["error"], error.to_string());

        let entry_dir = f
            .handler
            .tx_engine
            .outbox
            .read(&f.wallet_name, "anvil", "0001-test")
            .unwrap()
            .dir;
        clear_confirm_error(&entry_dir);
        assert!(!entry_dir.join(CONFIRM_ERROR_FILE).exists());
    }

    #[test]
    fn confirm_error_record_names_policy_approval_and_never_recreates_an_entry() {
        let directory = tempfile::tempdir().unwrap();
        record_confirm_error(
            directory.path(),
            "alice",
            "0001-test",
            &HandlerError::backend(
                "POLICY_APPROVAL_REQUIRED: complete the owner ceremony at https://example.invalid/c then retry this operation; status: /wallets/alice/policy-updates/pending/x/status.json",
            ),
            None,
        );
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.path().join(CONFIRM_ERROR_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(record["kind"], "policy_approval_required");
        assert!(
            record["next"]
                .as_str()
                .unwrap()
                .contains("wallets/alice/policy-updates/pending/")
        );
        assert!(
            record["error"]
                .as_str()
                .unwrap()
                .contains("https://example.invalid/c")
        );
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .flatten()
            .map(|item| item.file_name())
            .collect();
        assert_eq!(leftovers.len(), 1, "{leftovers:?}");

        let moved = directory.path().join("moved-to-sent");
        record_confirm_error(
            &moved,
            "alice",
            "0001-test",
            &HandlerError::backend("late"),
            None,
        );
        assert!(!moved.exists());
    }

    /// A handler whose write permit matches its outbox home, with one
    /// pending entry `0001-test`.
    fn cancel_fixture() -> Fixture {
        let mut f = make_handler_with_chain(true);
        f.handler.home_write_permit = Some(Arc::new(
            HomeWritePermit::acquire(&bloom_proto::HomeDir::at(f._tmp.path())).unwrap(),
        ));
        seed_pending(&f, "0001-test");
        f
    }

    fn write_cancel_path(f: &Fixture, control: &str) -> VfsPath {
        VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test/{control}",
            f.wallet_name
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn confirm_cancel_discards_pending_locally() {
        let f = cancel_fixture();
        f.handler
            .write(&write_cancel_path(&f, "confirm"), b"cancel")
            .await
            .unwrap();

        let entry = f
            .handler
            .tx_engine
            .outbox
            .read(&f.wallet_name, "anvil", "0001-test")
            .unwrap();
        assert_eq!(entry.state, OutboxState::Failed);
        assert!(!entry.dir.join("broadcast_attempted.json").exists());
        assert!(!entry.dir.join("raw_tx").exists());
    }

    /// `cancel` written to `confirm` only discards an entry that is provably
    /// unsigned: any hash, broadcast attempt, signed raw bytes, or signing
    /// request (single or batch, or unreadable state) keeps it, because the
    /// transaction may still land and its nonce must not be reused.
    #[tokio::test]
    async fn confirm_cancel_preserves_possible_signatures() {
        let ceremony = |sign_dispatched: bool, action_id: &str| {
            let digest = "11".repeat(32);
            serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.machine-evm-signing.1", "action_id": action_id,
                "payload_digest": digest, "claimed_hash": digest,
                "provenance_digest": digest, "canonical_plan_facts_digest": digest,
                "approval_operation_id": "22".repeat(32), "signing_operation_id": "33".repeat(32),
                "request_nonce": "11".repeat(16), "issued_at_ms": "1", "expires_at_ms": "2",
                "approval_id": digest, "sign_dispatched": sign_dispatched
            }))
            .unwrap()
        };
        let attempt = |entry: &bloom_tx::outbox::OutboxEntry| {
            serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.broadcast_attempted.v1", "tx_hash": "0xsigned",
                "raw_tx_blake3": "digest", "raw_tx_path": "raw_tx",
                "from": entry.staged.from, "to": null, "nonce": 0,
                "chain_id": 31337, "created_ms": 0, "transport": "public_rpc"
            }))
            .unwrap()
        };
        let markers = [
            "none",
            "approved",
            "hash",
            "broadcast_attempted.json",
            "replacement_broadcast_attempted.json",
            "cancel_broadcast_attempted.json",
            "raw_tx",
            "replacement_raw_tx",
            "cancel_raw_tx",
            "dispatched",
            "cancel_dispatched",
            "malformed",
            "batch",
            "unreadable_batch",
        ];
        for marker in markers {
            for control in ["confirm", "confirm.override"] {
                let f = cancel_fixture();
                let outbox = &f.handler.tx_engine.outbox;
                let entry = outbox.read(&f.wallet_name, "anvil", "0001-test").unwrap();
                match marker {
                    "none" => {}
                    "approved" => {
                        std::fs::write(entry.dir.join("ceremony.json"), ceremony(false, "test"))
                            .unwrap()
                    }
                    "hash" => {
                        let mut staged = entry.staged.clone();
                        staged.tx_hash = Some(format!("0x{}", "11".repeat(32)));
                        std::fs::write(
                            entry.dir.join("intent.json"),
                            serde_json::to_vec(&staged).unwrap(),
                        )
                        .unwrap();
                    }
                    "dispatched" => {
                        std::fs::write(entry.dir.join("ceremony.json"), ceremony(true, "test"))
                            .unwrap()
                    }
                    "cancel_dispatched" => std::fs::write(
                        entry.dir.join("ceremony.json"),
                        ceremony(true, "31337:0001-test:cancel"),
                    )
                    .unwrap(),
                    "malformed" => {
                        std::fs::write(entry.dir.join("ceremony.json"), b"invalid").unwrap()
                    }
                    "batch" => {
                        let batch = outbox.root().join(".batch-signing/digest");
                        std::fs::create_dir_all(&batch).unwrap();
                        std::fs::write(
                            batch.join("ceremony.json"),
                            serde_json::to_vec(&serde_json::json!({
                                "wallet": f.wallet_name, "sign_dispatched": true,
                                "ordered_refs": [{"chain": "anvil", "id": "0001-test"}]
                            }))
                            .unwrap(),
                        )
                        .unwrap();
                    }
                    "unreadable_batch" => {
                        let batch = outbox.root().join(".batch-signing/unreadable");
                        std::fs::create_dir_all(&batch).unwrap();
                        std::fs::write(batch.join("ceremony.json"), b"invalid").unwrap();
                    }
                    name if name.ends_with(".json") => {
                        std::fs::write(entry.dir.join(name), attempt(&entry)).unwrap()
                    }
                    raw => std::fs::write(entry.dir.join(raw), b"signed").unwrap(),
                }
                let result = f
                    .handler
                    .write(&write_cancel_path(&f, control), b"cancel")
                    .await;
                let retained = outbox.read(&f.wallet_name, "anvil", "0001-test").unwrap();
                if matches!(marker, "none" | "approved") {
                    result.unwrap();
                    assert_eq!(retained.state, OutboxState::Failed, "{marker}/{control}");
                    assert!(retained.dir.join("cancel.txt").exists());
                    continue;
                }
                let error = result.unwrap_err();
                assert_eq!(retained.state, OutboxState::Pending, "{marker}/{control}");
                assert!(!retained.dir.join("cancel.txt").exists());
                assert!(
                    error.to_string().contains("cannot discard"),
                    "{marker}: {error}"
                );
                let record: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(retained.dir.join(CONFIRM_ERROR_FILE)).unwrap(),
                )
                .unwrap();
                assert_eq!(record["kind"], "possibly_signed", "{marker}");
                let next = record["next"].as_str().unwrap();
                if marker == "unreadable_batch" {
                    // No signing operation of this entry's own is recorded, so
                    // retrying confirm cannot reconcile it; an operator must.
                    assert!(
                        next.contains("could not read a batch signing record"),
                        "{next}"
                    );
                    assert!(!next.contains("Write the same confirm again"), "{next}");
                    continue;
                }
                if marker == "batch" {
                    // Single confirm reads only the entry's own state; only
                    // the exact ordered batch reconciles a batch signature.
                    let command = format!(
                        "bloom wallet confirm-batch {} --account 0 anvil:0001-test",
                        f.wallet_name
                    );
                    assert!(next.contains(&command), "{next}");
                    assert!(!next.contains("Write the same confirm again"), "{next}");
                    continue;
                }
                if matches!(marker, "cancel_raw_tx" | "cancel_dispatched") {
                    // The cancellation holds the evidence; only rerunning it
                    // reconciles it, and confirm would refuse.
                    let command = format!(
                        "bloom wallet cancel {} anvil 0001-test --account 0",
                        f.wallet_name
                    );
                    assert!(next.contains(&command), "{marker}: {next}");
                    assert!(!next.contains("Write the same confirm again"), "{next}");
                    continue;
                }
                assert!(next.contains("bloom wallet cancel"), "{marker}: {next}");
                // Without a recorded hash, the next step is to reconcile the
                // recorded signing operation, not to use a hash.
                let hashless = !matches!(marker, "hash") && !marker.ends_with(".json");
                assert_eq!(
                    next.contains("Write the same confirm again"),
                    hashless,
                    "{marker}: {next}"
                );
                assert_eq!(
                    next.contains("recorded hash"),
                    !hashless,
                    "{marker}: {next}"
                );
            }
        }
    }

    /// A `cancel` the write permit refuses changes nothing, including the
    /// recovery guidance from the last refusal.
    #[tokio::test]
    async fn refused_confirm_cancel_preserves_last_error() {
        let mut f = cancel_fixture();
        let entry = f
            .handler
            .tx_engine
            .outbox
            .read(&f.wallet_name, "anvil", "0001-test")
            .unwrap();
        std::fs::write(
            entry.dir.join(CONFIRM_ERROR_FILE),
            b"{\"kind\":\"possibly_signed\"}",
        )
        .unwrap();
        f.handler.home_write_permit = None;
        f.handler
            .write(&write_cancel_path(&f, "confirm"), b"cancel")
            .await
            .unwrap_err();
        assert_eq!(
            std::fs::read(entry.dir.join(CONFIRM_ERROR_FILE)).unwrap(),
            b"{\"kind\":\"possibly_signed\"}"
        );
        assert!(entry.dir.join("intent.json").exists());
    }

    #[tokio::test]
    async fn confirm_and_override_cancel_preserve_possible_signatures() {
        for marker in ["hash", "broadcast", "dispatched", "malformed"] {
            for control in ["confirm", "confirm.override"] {
                let mut f = make_handler_with_chain(true);
                f.handler.home_write_permit = Some(Arc::new(
                    HomeWritePermit::acquire(&bloom_proto::HomeDir::at(f._tmp.path())).unwrap(),
                ));
                seed_pending(&f, "0001-test");
                let entry = f
                    .handler
                    .tx_engine
                    .outbox
                    .read(&f.wallet_name, "anvil", "0001-test")
                    .unwrap();
                match marker {
                    "hash" => {
                        let mut staged = entry.staged.clone();
                        staged.tx_hash = Some(format!("0x{}", "11".repeat(32)));
                        std::fs::write(
                            entry.dir.join("intent.json"),
                            serde_json::to_vec(&staged).unwrap(),
                        )
                        .unwrap();
                    }
                    "broadcast" => {
                        std::fs::write(
                            entry.dir.join("broadcast_attempted.json"),
                            serde_json::to_vec(&serde_json::json!({
                                "schema": "bloom.broadcast_attempted.v1", "tx_hash": "signed",
                                "raw_tx_blake3": "digest", "raw_tx_path": "raw_tx",
                                "from": entry.staged.from, "to": null, "nonce": 0,
                                "chain_id": 31337, "created_ms": 0, "transport": "public_rpc"
                            }))
                            .unwrap(),
                        )
                        .unwrap();
                    }
                    "dispatched" => {
                        let digest = "11".repeat(32);
                        std::fs::write(entry.dir.join("ceremony.json"), serde_json::to_vec(&serde_json::json!({
                            "schema": "bloom.machine-evm-signing.1", "action_id": "test",
                            "payload_digest": digest, "claimed_hash": digest,
                            "provenance_digest": digest, "canonical_plan_facts_digest": digest,
                            "approval_operation_id": digest, "signing_operation_id": digest,
                            "request_nonce": "11".repeat(16), "issued_at_ms": "1", "expires_at_ms": "2",
                            "sign_dispatched": true
                        })).unwrap()).unwrap();
                    }
                    _ => std::fs::write(entry.dir.join("ceremony.json"), b"invalid").unwrap(),
                }
                let path = VfsPath::parse(&format!(
                    "/{}/0/chains/anvil/outbox/pending/0001-test/{control}",
                    f.wallet_name
                ))
                .unwrap();
                let error = f.handler.write(&path, b"cancel").await.unwrap_err();
                if marker != "malformed" {
                    assert!(
                        error.to_string().contains("cannot discard"),
                        "{marker}: {error}"
                    );
                }
                let retained = f
                    .handler
                    .tx_engine
                    .outbox
                    .read(&f.wallet_name, "anvil", "0001-test")
                    .unwrap();
                assert_eq!(retained.state, OutboxState::Pending, "{marker}/{control}");
                assert!(!retained.dir.join("cancel.txt").exists());
            }
        }
    }

    #[tokio::test]
    async fn normal_confirm_open_preserves_body_control_semantics() {
        let f = make_handler_with_chain(true);
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/not-yet-staged/confirm",
            f.wallet_name
        ))
        .unwrap();

        // OPEN cannot know whether the later body is `cancel`, a legacy
        // override sentinel, or an ordinary confirmation. It must therefore
        // allow the write through to write_inner, which owns those semantics.
        f.handler.prepare_write_open(&p).await.unwrap();
    }

    #[test]
    fn confirm_text_uses_first_line_only() {
        assert_eq!(first_confirm_line("y\nreview_hash=abc123\n"), "y");
        assert_eq!(first_confirm_line("override"), "override");
    }

    /// Fix #2 + #10: writing `outbox/sent/<id>/confirm` is not a valid
    /// route and must not rebroadcast. (Also covers the path-routing
    /// half of fix #2 — the engine layer is covered in tx_engine tests.)
    #[tokio::test]
    async fn confirm_path_only_valid_for_pending() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        // Move id to sent so it's no longer pending.
        let entry = f
            .handler
            .tx_engine
            .outbox
            .read(&f.wallet_name, "anvil", "0001-test")
            .unwrap();
        f.handler
            .tx_engine
            .outbox
            .transition(&entry, OutboxState::Sent)
            .unwrap();
        // Path that points at sent — must be permission denied (no route).
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/sent/0001-test/confirm",
            f.wallet_name
        ))
        .unwrap();
        let r = f.handler.write(&p, b"y").await;
        assert!(
            matches!(r, Err(HandlerError::PermissionDenied)),
            "got: {r:?}"
        );
        // Path under pending/<id> still resolves but the engine rejects
        // because the id isn't actually pending.
        let p2 = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test/confirm",
            f.wallet_name
        ))
        .unwrap();
        let r2 = f.handler.write(&p2, b"y").await;
        assert!(r2.is_err(), "expected error from engine, got {r2:?}");
    }

    /// Fix #10: cancel route exists, demands a non-empty body, and
    /// rejects non-pending ids.
    #[tokio::test]
    async fn cancel_route_demands_body() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test/cancel",
            f.wallet_name
        ))
        .unwrap();
        let r = f.handler.write(&p, b"").await;
        assert!(matches!(r, Err(HandlerError::Invalid(_))), "got: {r:?}");
    }

    /// A broadcast entry is in `sent/` but its cancel control is still
    /// `pending/<id>/cancel`; the sender fence still hides another account's entry. Replace is refused,
    /// because its approval is not projected for a sent entry.
    #[tokio::test]
    async fn cancel_reaches_a_sent_entry_of_the_same_sender() {
        let f = make_handler_with_chain(true);
        let w = f.wallet_name.clone();
        let hash = format!("{:?}", alloy::primitives::B256::repeat_byte(1));
        let mine = bloom_proto::checksum_address(&f.wallet_addr);
        seed_sent_from(&f, "mine", &mine, 0, &hash);
        seed_sent_from(
            &f,
            "theirs",
            &format!("{:?}", Address::repeat_byte(0xaa)),
            0,
            &hash,
        );
        let path = |id: &str, control: &str| {
            vfs(format!("/{w}/0/chains/anvil/outbox/pending/{id}/{control}"))
        };
        let cancel = f.handler.write(&path("mine", "cancel"), b"y").await;
        assert!(
            !matches!(cancel, Err(HandlerError::NotFound(_))),
            "cancel of my sent entry: {cancel:?}"
        );
        let theirs = f.handler.write(&path("theirs", "cancel"), b"y").await;
        assert!(
            matches!(theirs, Err(HandlerError::NotFound(_))),
            "cancel of another account's sent entry: {theirs:?}"
        );
        let fees = br#"{"max_fee_per_gas":"200","max_priority_fee_per_gas":"20"}"#;
        let replace = f.handler.write(&path("mine", "replace"), fees).await;
        assert!(
            matches!(replace, Err(HandlerError::NotFound(_))),
            "replace of a sent entry: {replace:?}"
        );
    }

    /// `replace` accepts only the exact fee pair; every other body is
    /// permission denied and records nothing.
    #[tokio::test]
    async fn replace_refuses_any_body_but_the_fee_pair() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test/replace",
            f.wallet_name
        ))
        .unwrap();
        for body in [
            &b""[..],
            br#"{"max_fee_per_gas":"60000000000"}"#,
            br#"{"max_fee_per_gas":"6","max_priority_fee_per_gas":"3","to":"0x00"}"#,
            br#"to = "0x0000000000000000000000000000000000000002""#,
        ] {
            let r = f.handler.write(&p, body).await;
            assert!(
                matches!(r, Err(HandlerError::PermissionDenied)),
                "got: {r:?}"
            );
        }
        fn replacement_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    replacement_files(&path, out);
                } else if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("replacement")
                {
                    out.push(path);
                }
            }
        }
        let mut recorded = Vec::new();
        replacement_files(f._tmp.path(), &mut recorded);
        assert!(recorded.is_empty(), "{recorded:?}");
    }

    /// Fix #10: list of `pending/<id>/` advertises the writable control
    /// files (confirm, replace, cancel) even before they've been written.
    #[tokio::test]
    async fn list_pending_advertises_control_files() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-test");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/0001-test",
            f.wallet_name
        ))
        .unwrap();
        let entries = f.handler.list(&p).await.unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"confirm"), "names={names:?}");
        assert!(names.contains(&"replace"), "names={names:?}");
        assert!(names.contains(&"cancel"), "names={names:?}");
    }

    #[tokio::test]
    async fn list_pending_returns_seeded_ids() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-21699");
        let p =
            VfsPath::parse(&format!("/{}/0/chains/anvil/outbox/pending", f.wallet_name)).unwrap();
        let entries = f.handler.list(&p).await.unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"0001-21699"), "names={names:?}");
    }

    #[tokio::test]
    async fn pending_external_includes_index_txs_for_wallet_address() {
        let f = make_handler_with_chain(true);
        use alloy::primitives::{B256, Bytes, U256};
        use bloom_mempool::{PendingTx, PendingTxIndex, TxFees};

        let idx = PendingTxIndex::new(8);
        let mut other = [0u8; 20];
        other[0] = 9;
        let other_addr = Address::from(other);

        let mut h1 = [0u8; 32];
        h1[0] = 1;
        idx.insert(PendingTx {
            hash: B256::from(h1),
            from: f.wallet_addr,
            to: None,
            nonce: 0,
            value: U256::ZERO,
            gas_limit: 21_000,
            fees: TxFees::Legacy { gas_price: 1 },
            input: Bytes::new(),
            observed_at: std::time::SystemTime::now(),
        });
        let mut h2 = [0u8; 32];
        h2[0] = 2;
        idx.insert(PendingTx {
            hash: B256::from(h2),
            from: other_addr,
            to: None,
            nonce: 0,
            value: U256::ZERO,
            gas_limit: 21_000,
            fees: TxFees::Legacy { gas_price: 1 },
            input: Bytes::new(),
            observed_at: std::time::SystemTime::now(),
        });

        let mut map = std::collections::BTreeMap::new();
        map.insert("anvil".to_string(), idx);
        let handler = f.handler.clone().with_mempool_indexes(map);

        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/pending_external.jsonl",
            f.wallet_name
        ))
        .unwrap();
        let body = handler.read(&p).await.unwrap();
        let lines: Vec<&[u8]> = body
            .split(|c| *c == b'\n')
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(lines.len(), 1, "only the wallet's own tx should appear");
    }

    #[tokio::test]
    async fn nonce_conflicts_reports_observed_nonces_for_wallet_address() {
        let f = make_handler_with_chain(true);
        use alloy::primitives::{B256, Bytes, U256};
        use bloom_mempool::{PendingTx, PendingTxIndex, TxFees};

        let idx = PendingTxIndex::new(8);
        for (hash_b, nonce) in [(1u8, 3u64), (2u8, 5u64)] {
            let mut h = [0u8; 32];
            h[0] = hash_b;
            idx.insert(PendingTx {
                hash: B256::from(h),
                from: f.wallet_addr,
                to: None,
                nonce,
                value: U256::ZERO,
                gas_limit: 21_000,
                fees: TxFees::Legacy { gas_price: 1 },
                input: Bytes::new(),
                observed_at: std::time::SystemTime::now(),
            });
        }
        let mut map = std::collections::BTreeMap::new();
        map.insert("anvil".to_string(), idx);
        let handler = f.handler.clone().with_mempool_indexes(map);

        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/nonce_conflicts.json",
            f.wallet_name
        ))
        .unwrap();
        let body = handler.read(&p).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["observed_nonces"], serde_json::json!([3, 5]));
        // checksum address is non-empty hex
        assert!(v["address"].as_str().unwrap().starts_with("0x"));
    }

    #[tokio::test]
    async fn local_wallet_passkey_properties() {
        let f = make_handler();

        // kind reads "local"
        let bytes = f
            .handler
            .read(&VfsPath::parse("/alice/kind").unwrap())
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&bytes).trim(), "local");

        // unlock-passkey resolves to NotFound
        let r = f
            .handler
            .lookup(&VfsPath::parse("/alice/unlock-passkey").unwrap())
            .await;
        assert!(matches!(r, Err(HandlerError::NotFound(_))), "got {r:?}");

        // Direct Machine unlock writes are fail-closed for every wallet kind.
        let r = f
            .handler
            .write(&VfsPath::parse("/alice/unlock-passkey").unwrap(), b"unlock")
            .await;
        assert!(
            matches!(r, Err(HandlerError::PermissionDenied)),
            "got {r:?}"
        );

        // listing does NOT contain unlock-passkey
        let entries = f
            .handler
            .list(&VfsPath::parse("/alice").unwrap())
            .await
            .unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(!names.contains(&"unlock-passkey"), "names={names:?}");
    }

    /// The staged challenge is discoverable and readable through the mount:
    /// `policy-updates/` lists the action, its `approval_challenge.json` carries
    /// a `ceremony_url`, `status.json` renders the retry guidance, and none of it
    /// leaks the signed approval or any secret material.

    #[tokio::test]
    async fn pending_external_returns_empty_when_no_index_for_chain() {
        let f = make_handler_with_chain(true);
        // Don't install any mempool index.
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/pending_external.jsonl",
            f.wallet_name
        ))
        .unwrap();
        let body = f.handler.read(&p).await.unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn wallet_entries_are_listed_looked_up_and_accounts_are_read_consistently() {
        let f = make_handler();
        let handler = f
            .handler
            .with_broker(Some(MachineBrokerClient::new(Arc::new(
                WalletAccountsBroker,
            ))));
        let wallet_dir = VfsPath::parse(&format!("/{}", f.wallet_name)).unwrap();
        let listed = handler.list(&wallet_dir).await.unwrap();
        let names = listed
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>();
        assert!(names.iter().any(|name| name == "accounts.json"));
        assert!(
            !names.iter().any(|name| name == "chains"),
            "wallet root must not advertise the removed chains alias: {names:?}"
        );
        let removed_chains = VfsPath::parse(&format!("/{}/chains", f.wallet_name)).unwrap();
        assert!(
            matches!(
                handler.lookup(&removed_chains).await,
                Err(HandlerError::NotFound(_))
            ),
            "wallet-root chains must be absent; use /{}/0/chains instead",
            f.wallet_name
        );

        for name in &names {
            let path = VfsPath::parse(&format!("/{}/{}", f.wallet_name, name)).unwrap();
            handler.lookup(&path).await.unwrap_or_else(|error| {
                panic!("listed entry {name:?} does not resolve through lookup: {error:?}")
            });
        }

        let accounts = VfsPath::parse(&format!("/{}/accounts.json", f.wallet_name)).unwrap();
        let body = handler.read(&accounts).await.unwrap();
        let parsed: WalletAccountsPublic = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.wallet_id.as_str(), f.wallet_name);
        assert!(parsed.accounts.is_empty());
    }

    #[tokio::test]
    async fn unsigned_account_stage_uses_cache_but_authority_paths_stay_live() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let rpc = tokio::spawn(async move {
            let mut requests = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                requests.spawn(async move {
                    let request: serde_json::Value = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        async {
                            let mut bytes = Vec::new();
                            let mut chunk = [0; 1024];
                            loop {
                                let len = socket.read(&mut chunk).await.unwrap();
                                assert!(len > 0, "staging RPC ended before its JSON body");
                                bytes.extend_from_slice(&chunk[..len]);
                                assert!(bytes.len() <= 8192, "oversized staging RPC");
                                if let Some((_, body)) = std::str::from_utf8(&bytes).unwrap().split_once("\r\n\r\n")
                                    && let Ok(request) = serde_json::from_str(body)
                                {
                                    break request;
                                }
                            }
                        },
                    ).await.expect("staging RPC body deadline");
                    let zero = format!("0x{}", "00".repeat(32));
                    let result = match request["method"].as_str().unwrap() {
                        "eth_chainId" => serde_json::json!("0x7a69"),
                        "eth_getBlockByNumber" => serde_json::json!({
                            "number":"0x1", "hash":zero, "parentHash":zero,
                            "sha3Uncles":zero, "logsBloom":format!("0x{}", "00".repeat(256)),
                            "transactionsRoot":zero,"stateRoot":zero,"receiptsRoot":zero,
                            "miner":format!("0x{}", "00".repeat(20)),"difficulty":"0x0",
                            "totalDifficulty":"0x0","extraData":"0x","size":"0x0",
                            "gasLimit":"0x100000","gasUsed":"0x0","timestamp":"0x1",
                            "uncles":[],"transactions":[],"mixHash":zero,
                            "nonce":"0x0000000000000000","baseFeePerGas":"0x1"
                        }),
                        "eth_getTransactionCount" => serde_json::json!("0x0"),
                        "eth_getCode" => serde_json::json!("0x"),
                        "eth_getBalance" => serde_json::json!("0xde0b6b3a7640000"),
                        "eth_estimateGas" => serde_json::json!("0x5208"),
                        "eth_gasPrice" => serde_json::json!("0x1"),
                        method => panic!("unexpected staging RPC {method}"),
                    };
                    let body =
                        serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":result})
                            .to_string();
                    socket.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                });
            }
        });
        for derived in [false, true] {
            let mut f = make_handler_with_chain(false);
            let home = bloom_proto::HomeDir::at(f._tmp.path());
            f.handler = f
                .handler
                .with_home_write_permit(Arc::new(HomeWritePermit::acquire(&home).unwrap()));
            let spec = bloom_proto::ChainSpec {
                name: "anvil".into(),
                chain_id: 31337,
                rpc_urls: vec![endpoint.clone()],
                rpc_endpoints: Vec::new(),
                etherscan_api_url: None,
                display_name: None,
                native_symbol: "ETH".into(),
                native_decimals: 18,
                legacy_tx: false,
                op_stack: false,
            };
            f.handler
                .chains
                .add(bloom_evm::ChainClient::new(spec).unwrap());
            let mut projection = if derived {
                bip39_projection_value(
                    f.wallet_addr,
                    vec![derived_account(
                        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                        "m/44'/60'/0'/0/1",
                        72,
                        &format!("{:#x}", f.wallet_addr),
                    )],
                )
            } else {
                static_projection_value(f.wallet_addr)
            };
            let number = if derived { 1 } else { 0 };
            let mut policy: CanonicalWalletPolicy =
                serde_json::from_slice(&projection.policy.canonical_policy.decode()).unwrap();
            policy
                .allowed_destinations
                .push(bloom_broker_api::PolicyDestination {
                    chain: token("anvil"),
                    destination: format!("{:#x}", f.wallet_addr),
                });
            let canonical = serde_jcs::to_vec(&policy).unwrap();
            let policy_digest = Digest32::from_bytes(sha2::Sha256::digest(&canonical).into());
            projection.policy.canonical_policy = Base64UrlBytes::from_bytes(&canonical);
            projection.policy.policy_digest = policy_digest.clone();
            projection.wallet.policy_digest = policy_digest;
            projection.freshness = bloom_machine_client::ProjectionFreshness::Stale;
            let mut restored = projection.clone();
            f.handler = f
                .handler
                .with_projection_reader(Arc::new(NavigationOnlyProjection(projection)));
            let root = format!("/alice/{number}");
            let stage_path = VfsPath::parse(&format!("{root}/chains/anvil/outbox/new.tx")).unwrap();
            let error = f
                .handler
                .write(&stage_path, br#"{"account_fingerprint":"ffff"}"#)
                .await
                .unwrap_err();
            assert!(matches!(error, HandlerError::Invalid(_)));
            assert!(
                f.handler
                    .tx_engine
                    .outbox
                    .list("alice", "anvil", OutboxState::Pending)
                    .unwrap()
                    .is_empty()
            );
            f.handler
                .write(
                    &VfsPath::parse(&format!("{root}/chains/anvil/outbox/new.tx")).unwrap(),
                    format!(
                        "send 0.000000000000000001 eth to {:#x} on anvil",
                        f.wallet_addr
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let entries = f
                .handler
                .tx_engine
                .outbox
                .list("alice", "anvil", OutboxState::Pending)
                .unwrap();
            assert_eq!(entries.len(), 1);
            let staged = f
                .handler
                .tx_engine
                .outbox
                .read("alice", "anvil", &entries[0])
                .unwrap();
            assert_eq!(
                staged.staged.from,
                bloom_proto::checksum_address(&f.wallet_addr)
            );
            for suffix in [
                format!("chains/anvil/outbox/pending/{}/confirm", entries[0]),
                "chains/anvil/outbox/new.tx/extra".into(),
                "sessions/enso/router/stop".into(),
            ] {
                let error = f
                    .handler
                    .write(&VfsPath::parse(&format!("{root}/{suffix}")).unwrap(), b"y")
                    .await
                    .unwrap_err();
                assert!(
                    matches!(&error, HandlerError::Backend(message) if message.contains("authority unavailable")),
                    "{error:?}"
                );
            }
            let error = f
                .handler
                .read(&VfsPath::parse(&format!("{root}/account.json")).unwrap())
                .await
                .unwrap_err();
            assert!(
                matches!(&error, HandlerError::Backend(message) if message.contains("authority unavailable")),
                "{error:?}"
            );
            // Restoring authority must not let a cached sender spend as its
            // replacement.
            restored.freshness = bloom_machine_client::ProjectionFreshness::Fresh;
            if derived {
                restored.accounts.accounts[0].chain_projections[0].address =
                    format!("{:#x}", Address::repeat_byte(0x22));
            } else {
                restored.keys[0].addresses[0] = format!("{:#x}", Address::repeat_byte(0x22));
            }
            f.handler = f
                .handler
                .with_projection_reader(Arc::new(StaticProjection(restored)));
            let error = f
                .handler
                .write(
                    &VfsPath::parse(&format!(
                        "{root}/chains/anvil/outbox/pending/{}/confirm",
                        entries[0]
                    ))
                    .unwrap(),
                    b"y",
                )
                .await
                .unwrap_err();
            assert!(matches!(error, HandlerError::NotFound(_)), "{error:?}");
        }
        rpc.abort();
    }

    #[tokio::test]
    async fn account_context_read_requires_live_authority_after_navigation() {
        let f = make_handler();
        let handler = f
            .handler
            .with_projection_reader(Arc::new(NavigationOnlyProjection(static_projection_value(
                f.wallet_addr,
            ))));
        let path = VfsPath::parse(&format!("/{}/0/account.json", f.wallet_name)).unwrap();
        handler.lookup(&path).await.unwrap();
        let error = handler.read(&path).await.unwrap_err();
        assert!(
            matches!(error, HandlerError::Backend(_)),
            "Petal account context must not use the navigation snapshot: {error:?}"
        );
    }

    #[tokio::test]
    async fn stale_account_projection_cannot_become_trusted_petal_context() {
        let f = make_handler();
        for derived in [false, true] {
            let mut projection = if derived {
                let profile = bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1;
                bip39_projection_value(
                    f.wallet_addr,
                    vec![derived_account(
                        profile,
                        "m/44'/60'/0'/0/0",
                        72,
                        &format!("{:#x}", f.wallet_addr),
                    )],
                )
            } else {
                static_projection_value(f.wallet_addr)
            };
            projection.freshness = bloom_machine_client::ProjectionFreshness::Stale;
            let handler = make_handler()
                .handler
                .with_projection_reader(Arc::new(StaticProjection(projection)));
            let account = VfsPath::parse("/alice/0/account.json").unwrap();
            handler.lookup(&account).await.unwrap();
            assert!(
                handler
                    .list(&VfsPath::parse("/alice/0").unwrap())
                    .await
                    .unwrap()
                    .iter()
                    .any(|entry| entry.name == "account.json")
            );
            handler
                .read(&VfsPath::parse("/alice/0/address.evm").unwrap())
                .await
                .unwrap();
            let error = handler.read(&account).await.unwrap_err();
            assert!(
                matches!(&error, HandlerError::Backend(message) if message.contains("fresh Broker wallet projection")),
                "{error:?}"
            );
            // The same boundary guards account writes, including session stop.
            let error = handler
                .write(
                    &VfsPath::parse("/alice/0/sessions/enso/router/stop").unwrap(),
                    b"y",
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&error, HandlerError::Backend(message) if message.contains("fresh Broker wallet projection")),
                "{error:?}"
            );
        }
    }

    /// A wallet the Broker refused to characterise (the retired-out legacy
    /// shape: no root key, no derived keys) still mounts. Its numbered tree
    /// is empty and `accounts.json` names the refusal instead of presenting
    /// an empty inventory as fact.
    #[tokio::test]
    async fn a_wallet_without_an_account_inventory_mounts_and_names_the_reason() {
        let f = make_handler();
        let mut projection = static_projection_value(f.wallet_addr);
        projection.wallet.root_key_ref = None;
        projection.wallet.key_refs.clear();
        projection.keys.clear();
        projection.accounts_unavailable = Some(
            "BACKEND_UNSUPPORTED: wallet projection carries neither a root key nor any \
             derived key, so its seed profile cannot be established"
                .into(),
        );
        let handler = f
            .handler
            .with_projection_reader(Arc::new(StaticProjection(projection)));

        let wallet_dir = VfsPath::parse(&format!("/{}", f.wallet_name)).unwrap();
        let listed = handler.list(&wallet_dir).await.unwrap();
        let names = listed
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>();
        assert!(names.iter().any(|name| name == "accounts.json"));
        assert!(
            names.iter().all(|name| name.parse::<u32>().is_err()),
            "an unprojectable wallet has no numbered accounts: {names:?}"
        );

        let accounts = VfsPath::parse(&format!("/{}/accounts.json", f.wallet_name)).unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&handler.read(&accounts).await.unwrap()).unwrap();
        assert_eq!(body["wallet_id"], serde_json::json!(f.wallet_name));
        assert_eq!(body["accounts"], serde_json::json!([]));
        assert!(
            body["accounts_unavailable"]
                .as_str()
                .unwrap()
                .starts_with("BACKEND_UNSUPPORTED: "),
            "{body}"
        );
    }

    /// The registry split's whole point: a Solana chain with a working RPC
    /// client but no transfer engine (no Broker edge, or no provenance
    /// catalog) must still be visible and enterable, while every staging
    /// surface stays closed. Before the split the chain was invisible,
    /// because listing and dispatch both keyed off the engine map.
    #[tokio::test]
    async fn solana_chains_are_readable_without_a_transfer_engine() {
        let f = make_handler();
        // Note: no `.with_solana(..)` — there is no engine for this chain.
        let handler = solana_reads_handler(&f, spawn_solana_node().await, &[0xaa]);
        let w = &f.wallet_name;

        // The chain is listed alongside EVM chains...
        let chains = handler
            .list(&VfsPath::parse(&format!("/{w}/0/chains")).unwrap())
            .await
            .unwrap();
        assert!(
            chains.iter().any(|e| e.name == "solana-devnet"),
            "reads-only Solana chain should be listed, got {:?}",
            chains.iter().map(|e| &e.name).collect::<Vec<_>>()
        );

        // ...and its directory resolves...
        let chain_dir = VfsPath::parse(&format!("/{w}/0/chains/solana-devnet")).unwrap();
        handler.lookup(&chain_dir).await.unwrap();

        // ...but advertises no outbox, because it cannot stage.
        let entries = handler.list(&chain_dir).await.unwrap();
        assert!(
            !entries.iter().any(|e| e.name == "outbox"),
            "reads-only chain must not advertise outbox, got {:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );

        // Nor does the unadvertised outbox resolve by name.
        for path in ["outbox", "outbox/pending"] {
            let outbox = VfsPath::parse(&format!("/{w}/0/chains/solana-devnet/{path}")).unwrap();
            assert!(
                matches!(
                    handler.lookup(&outbox).await,
                    Err(HandlerError::NotFound(_))
                ),
                "reads-only chain must not resolve {path}"
            );
        }

        // Staging surfaces stay closed rather than falling through to EVM.
        let new_tx = VfsPath::parse(&format!("/{w}/0/chains/solana-devnet/outbox/new.tx")).unwrap();
        assert!(matches!(
            handler.lookup(&new_tx).await,
            Err(HandlerError::NotFound(_))
        ));
        let intent = serde_json::json!({
            "destination": bs58::encode([0xbbu8; 32]).into_string(),
            "lamports": 1_000_000, "test_network": true,
        });
        assert!(
            matches!(
                handler
                    .write(&new_tx, serde_json::to_vec(&intent).unwrap().as_slice())
                    .await,
                Err(HandlerError::NotFound(_))
            ),
            "staging on a reads-only chain must not reach the EVM outbox"
        );
    }

    /// A valid Solana child projection, as the Broker would emit it.
    fn solana_projection(pubkey: [u8; 32]) -> bloom_broker_api::DerivedAccountPublic {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&pubkey);
        let fingerprint =
            bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&spki).into());
        let address = bs58::encode(pubkey).into_string();
        bloom_broker_api::DerivedAccountPublic {
            key_ref: bloom_broker_api::KeyRef {
                backend: bloom_broker_api::Token::new("local").unwrap(),
                backend_instance: bloom_broker_api::Token::new("primary").unwrap(),
                locator: "wallet/derived/solana-0".into(),
                key_spec: bloom_broker_api::KeySpec::Ed25519,
                public_key_fingerprint: fingerprint.clone(),
                derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                    wallet_seed_ref: bloom_broker_api::Token::new("wallet-seed").unwrap(),
                    profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                    path: "m/44'/501'/0'/0'".into(),
                }),
            },
            wallet_seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
            derivation_profile: bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            path: "m/44'/501'/0'/0'".into(),
            canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&spki),
            public_key_encoding: bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
            public_key_fingerprint: fingerprint,
            supported_crypto_suites: vec![bloom_broker_api::CryptoSuite::Ed25519Message],
            chain_projections: vec![bloom_broker_api::ChainAccountProjection {
                chain_family: bloom_broker_api::Token::new("solana").unwrap(),
                caip2: "solana:test".into(),
                caip10: format!("solana:test:{address}"),
                address,
                address_encoding: bloom_broker_api::AddressEncoding::Base58,
            }],
            lifecycle: bloom_broker_api::AccountLifecycleState::Active,
        }
    }

    /// The resolver is the Machine's trust boundary over a Broker-supplied
    /// identity: a projection that contradicts itself must be refused, not
    /// silently reconciled by preferring one field over another.
    #[test]
    fn inconsistent_account_projections_are_refused() {
        let pubkey = [0xcc_u8; 32];
        assert!(
            SolanaAccount::from_projection(&solana_projection(pubkey)).is_ok(),
            "baseline projection should resolve"
        );

        // The account profile, not a hard-coded routing token, identifies
        // the address family. Custom Broker chain families remain usable.
        let mut custom_solana_family = solana_projection(pubkey);
        custom_solana_family.chain_projections[0].chain_family =
            bloom_broker_api::Token::new("svm").unwrap();
        let solana_address = bs58::encode(pubkey).into_string();
        assert_eq!(
            projected_family_address(&custom_solana_family).unwrap(),
            Some(solana_address.as_str())
        );
        assert!(SolanaAccount::from_projection(&custom_solana_family).is_ok());

        let evm_address = Address::repeat_byte(0x11).to_string();
        let mut custom_evm_family = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &evm_address,
        );
        custom_evm_family.chain_projections[0].chain_family =
            bloom_broker_api::Token::new("ethereum").unwrap();
        assert_eq!(
            projected_family_address(&custom_evm_family).unwrap(),
            Some(evm_address.as_str())
        );

        let mut missing = solana_projection(pubkey);
        missing.chain_projections.clear();
        assert!(matches!(
            SolanaAccount::from_projection(&missing),
            Err(HandlerError::NotFound(_))
        ));

        // path recorded on the projection disagrees with the signing KeyRef
        let mut a = solana_projection(pubkey);
        a.path = "m/44'/501'/1'/0'".into();
        expect_integrity(&a, "disagrees with its KeyRef derivation path");

        // fingerprint does not commit to the canonical public key
        let mut a = solana_projection(pubkey);
        a.public_key_fingerprint = bloom_broker_api::Digest32::from_bytes([0xab; 32]);
        expect_integrity(&a, "does not match its canonical public key");

        // wrong derivation profile for a Solana child
        let mut a = solana_projection(pubkey);
        a.derivation_profile = bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1;
        expect_integrity(&a, "not a bip44-solana-slip10-ed25519-v1 child");

        // a projected base58 address that is not this account's address
        let mut a = solana_projection(pubkey);
        a.chain_projections = vec![bloom_broker_api::ChainAccountProjection {
            chain_family: bloom_broker_api::Token::new("solana").unwrap(),
            caip2: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into(),
            caip10: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:11111111111111111111111111111111"
                .into(),
            address: bs58::encode([0x11_u8; 32]).into_string(),
            address_encoding: bloom_broker_api::AddressEncoding::Base58,
        }];
        expect_integrity(&a, "does not identify its canonical public key");

        // EVM follows the same Broker-owned rule: network projections for
        // one key may vary in CAIP-2, but never in account address.
        let first = Address::repeat_byte(0x11);
        let second = Address::repeat_byte(0x22);
        let mut evm = derived_account(
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
            0x10,
            &first.to_string(),
        );
        evm.chain_projections
            .push(bloom_broker_api::ChainAccountProjection {
                chain_family: bloom_broker_api::Token::new("evm").unwrap(),
                caip2: "eip155:1".into(),
                caip10: format!("eip155:1:{second}"),
                address: second.to_string(),
                address_encoding: bloom_broker_api::AddressEncoding::Hex0x,
            });
        assert!(
            matches!(projected_family_address(&evm), Err(HandlerError::Backend(message)) if message.contains("projections disagree"))
        );

        // wrong key spec / non-canonical encoding
        let mut a = solana_projection(pubkey);
        a.key_ref.key_spec = bloom_broker_api::KeySpec::Secp256k1;
        assert!(SolanaAccount::from_projection(&a).is_err());

        // truncated SPKI is not canonical
        let mut a = solana_projection(pubkey);
        a.canonical_public_key = bloom_broker_api::Base64UrlBytes::from_bytes(&[0x30, 0x2a]);
        assert!(SolanaAccount::from_projection(&a).is_err());

        // a child with no derivation cannot be pinned by signing
        let mut a = solana_projection(pubkey);
        a.key_ref.derivation = None;
        assert!(SolanaAccount::from_projection(&a).is_err());
    }

    fn expect_integrity(account: &bloom_broker_api::DerivedAccountPublic, needle: &str) {
        match SolanaAccount::from_projection(account) {
            Err(HandlerError::Backend(msg)) => assert!(
                msg.contains(needle),
                "expected an integrity error mentioning {needle:?}, got {msg:?}"
            ),
            other => panic!("expected a projection-integrity error, got {other:?}"),
        }
    }

    /// A reads-only `solana-devnet` registry against `node`.
    fn solana_read_registry(node: String) -> bloom_solana::SolanaChainRegistry {
        solana_read_registry_for(&[("solana-devnet", Some("test-genesis"))], node)
    }

    /// A registry of Solana chains, each `(name, pinned genesis)`, all served
    /// by `node`.
    fn solana_read_registry_for(
        chains: &[(&str, Option<&str>)],
        node: String,
    ) -> bloom_solana::SolanaChainRegistry {
        let registry = bloom_solana::SolanaChainRegistry::new();
        for (name, genesis) in chains {
            registry.add(
                bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
                    name: (*name).into(),
                    endpoints: vec![bloom_solana::EndpointSpec {
                        url: node.clone(),
                        weight: 100,
                        cu_per_sec: None,
                        max_rps: None,
                        http_only: false,
                    }],
                    expected_genesis_base58: genesis.map(str::to_owned),
                })
                .unwrap(),
            );
        }
        registry
    }

    /// The write lanes forward a cancel unguarded only when it signs nothing.
    /// That is decided by the configured chain registry, so a Solana cluster
    /// with any name qualifies and an unconfigured `solana-*` name (an
    /// operator's EVM chain, say) does not.
    #[test]
    fn only_a_configured_solana_chains_cancel_is_local() {
        let f = make_handler();
        let registry = bloom_solana::SolanaChainRegistry::new();
        registry.add(
            bloom_solana::SolanaClient::build(&bloom_solana::SolanaSpec {
                name: "my-cluster".into(),
                endpoints: vec![bloom_solana::EndpointSpec {
                    url: "http://127.0.0.1:9".into(),
                    weight: 100,
                    cu_per_sec: None,
                    max_rps: None,
                    http_only: true,
                }],
                expected_genesis_base58: Some("test-genesis".into()),
            })
            .unwrap(),
        );
        let handler = f.handler.clone().with_solana_reads(registry);
        let local = |path: &str| handler.is_local_outbox_cancel(&VfsPath::parse(path).unwrap());
        assert!(local("/w/0/chains/my-cluster/outbox/pending/sol-1/cancel"));
        for path in [
            "/w/0/chains/solana-lookalike/outbox/pending/tx-1/cancel",
            "/w/0/chains/bitcoin/outbox/pending/btc-1/cancel",
            "/w/0/chains/base/outbox/pending/tx-1/cancel",
            "/w/0/chains/my-cluster/outbox/pending/sol-1/confirm",
            "/w/0/chains/my-cluster/outbox/pending/sol-1/replace",
            "/w/0/chains/my-cluster/outbox/failed/sol-1/cancel",
        ] {
            assert!(!local(path), "{path}");
        }
    }

    /// A reads-only Solana handler over a BIP-39 wallet whose account `n`
    /// holds the Solana child with public key `[seeds[n]; 32]`.
    fn solana_reads_handler(f: &Fixture, node: String, seeds: &[u8]) -> WalletsHandler {
        let accounts = seeds
            .iter()
            .enumerate()
            .map(|(number, seed)| {
                derived_account(
                    bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                    &format!("m/44'/501'/{number}'/0'"),
                    *seed,
                    &bs58::encode([*seed; 32]).into_string(),
                )
            })
            .collect();
        f.handler
            .clone()
            .with_projection_reader(bip39_projection(f.wallet_addr, accounts))
            .with_solana_reads(solana_read_registry(node))
    }

    /// Listing and stat must resolve from the cached projection alone.
    /// Proven structurally: the chain endpoint here is a closed port, so
    /// anything that reached the chain would fail. Only reading a balance
    /// may.
    #[tokio::test]
    async fn solana_account_listing_and_lookup_never_touch_the_chain() {
        let f = make_handler();
        // A port nothing is listening on.
        let handler = solana_reads_handler(&f, "http://127.0.0.1:1".into(), &[0xaa, 0xbb]);
        let w = &f.wallet_name;

        for number in [0, 1] {
            let chain = format!("/{w}/{number}/chains/solana-devnet");
            let names: Vec<String> = handler
                .list(&vfs(chain.clone()))
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            assert_eq!(
                names,
                [
                    "address",
                    "balance",
                    "balance.raw",
                    "balance.json",
                    "holdings.json"
                ]
            );
            for leaf in &names {
                handler
                    .lookup(&vfs(format!("{chain}/{leaf}")))
                    .await
                    .unwrap_or_else(|e| {
                        panic!("lookup of {leaf} should not need the chain: {e:?}")
                    });
            }
        }

        // `address` is projection-only, so it reads with the chain down.
        let addr = handler
            .read(&vfs(format!("/{w}/1/chains/solana-devnet/address")))
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8(addr).unwrap().trim(),
            bs58::encode([0xbb_u8; 32]).into_string()
        );

        // A balance read is the one operation that needs the chain.
        assert!(
            handler
                .read(&vfs(format!("/{w}/0/chains/solana-devnet/balance")))
                .await
                .is_err(),
            "balance must actually consult the chain"
        );
    }

    /// Solana balances are per account: `<n>/chains/<chain>/balance*` reads
    /// account `n`'s child, and no wallet-root alias picks one on the
    /// caller's behalf.
    #[tokio::test]
    async fn solana_balances_read_through_each_numbered_account() {
        let f = make_handler();
        let handler = solana_reads_handler(&f, spawn_solana_node().await, &[0xaa, 0xbb]);
        let w = &f.wallet_name;

        let body = handler
            .read(&vfs(format!("/{w}/0/chains/solana-devnet/balance")))
            .await
            .unwrap();
        assert_eq!(String::from_utf8(body).unwrap(), "1.5 SOL\n");
        for (number, seed) in [(0_u32, 0xaa_u8), (1, 0xbb)] {
            let json = handler
                .read(&vfs(format!(
                    "/{w}/{number}/chains/solana-devnet/balance.json"
                )))
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(v["schema"], "bloom.solana_native_balance.v1");
            assert_eq!(v["raw"], "1500000000", "raw must stay a string");
            assert_eq!(v["formatted"], "1.5");
            assert_eq!(v["decimals"], 9);
            assert_eq!(v["account_address"], bs58::encode([seed; 32]).into_string());
            assert_eq!(v["derivation_path"], format!("m/44'/501'/{number}'/0'"));
        }

        assert!(
            matches!(
                handler
                    .lookup(&vfs(format!("/{w}/chains/solana-devnet/balance")))
                    .await,
                Err(HandlerError::NotFound(_))
            ),
            "wallet-root chains must be absent"
        );
    }

    /// An EVM node for chain id 1 holding no ETH and 2.5 USDC, whose DAI
    /// `balanceOf` fails. Returns its URL and a count of requests served.
    async fn spawn_usdc_only_evm_node() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        spawn_holdings_node(
            1,
            0,
            |symbol| match symbol {
                "USDC" => Some(2_500_000),
                "DAI" => None,
                _ => Some(0),
            },
            std::time::Duration::ZERO,
        )
        .await
    }

    /// An EVM node for `chain_id` whose native balance is `native` and whose
    /// holdings-token balances come from `held` by symbol (`None` reverts).
    /// Every balance read waits `delay`. Returns its URL and a request count.
    async fn spawn_holdings_node(
        chain_id: u64,
        native: u64,
        held: fn(&str) -> Option<u64>,
        delay: std::time::Duration,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        spawn_holdings_node_with(chain_id, native, held, Arc::new(move |_| delay), false).await
    }

    type HoldingsDelay = dyn Fn(Option<&str>) -> std::time::Duration + Send + Sync;

    /// `delay` gets the token symbol a call reads, or `None` for other calls.
    /// With `multicall`, the node answers Multicall3 `aggregate3`; without
    /// it, Multicall3 has no code there and answers at once.
    async fn spawn_holdings_node_with(
        chain_id: u64,
        native: u64,
        held: fn(&str) -> Option<u64>,
        delay: Arc<HoldingsDelay>,
        multicall: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tokens: Arc<Vec<(String, Option<u64>, String)>> = Arc::new(
            accounts::holdings_tokens(chain_id)
                .into_iter()
                .map(|(address, symbol, _)| (format!("{address:#x}"), held(&symbol), symbol))
                .collect(),
        );
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = served.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let tokens = tokens.clone();
                let delay = delay.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let mut chunk = [0; 4096];
                    let request: serde_json::Value = loop {
                        let len = socket.read(&mut chunk).await.unwrap_or(0);
                        if len == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..len]);
                        if let Some((_, body)) =
                            String::from_utf8_lossy(&bytes).split_once("\r\n\r\n")
                            && let Ok(request) = serde_json::from_str(body)
                        {
                            break request;
                        }
                    };
                    let word = |value: u64| format!("0x{value:064x}");
                    let to = request["params"][0]["to"].as_str().unwrap_or_default();
                    let method = request["method"].as_str().unwrap_or_default();
                    let token = tokens.iter().find(|(a, ..)| a.eq_ignore_ascii_case(to));
                    let multicall3 =
                        to.eq_ignore_ascii_case(&format!("{:#x}", bloom_evm::MULTICALL3));
                    if multicall3 && !multicall {
                        let body =
                            serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":"0x"})
                                .to_string();
                        let _ = socket.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                        return;
                    }
                    if method != "eth_chainId" {
                        tokio::time::sleep(delay(token.map(|(.., symbol)| symbol.as_str()))).await;
                    }
                    let result = match method {
                        "eth_chainId" => serde_json::json!(format!("{chain_id:#x}")),
                        "eth_getBalance" => serde_json::json!(format!("{native:#x}")),
                        "eth_call" if multicall3 => {
                            use alloy::sol_types::SolCall;
                            use bloom_evm::IMulticall3::{Call3Result, aggregate3Call};
                            let params = &request["params"][0];
                            let input = params["input"].as_str().or(params["data"].as_str());
                            let input = hex::decode(input.unwrap().trim_start_matches("0x"));
                            let calls = aggregate3Call::abi_decode(&input.unwrap()).unwrap().calls;
                            let results: Vec<Call3Result> = calls
                                .iter()
                                .map(|call| {
                                    let target = format!("{:#x}", call.target);
                                    let held = tokens
                                        .iter()
                                        .find(|(a, ..)| a.eq_ignore_ascii_case(&target))
                                        .and_then(|(_, held, _)| *held);
                                    Call3Result {
                                        success: held.is_some(),
                                        returnData: held
                                            .map(|value| {
                                                alloy::primitives::U256::from(value)
                                                    .to_be_bytes::<32>()
                                                    .to_vec()
                                            })
                                            .unwrap_or_default()
                                            .into(),
                                    }
                                })
                                .collect();
                            serde_json::json!(format!(
                                "0x{}",
                                hex::encode(aggregate3Call::abi_encode_returns(&results))
                            ))
                        }
                        "eth_call" if token.is_some_and(|(_, held, _)| held.is_none()) => {
                            let body = serde_json::json!({"jsonrpc":"2.0","id":request["id"],
                                "error":{"code":3,"message":"execution reverted"}})
                            .to_string();
                            let _ = socket.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                            return;
                        }
                        "eth_call" => {
                            serde_json::json!(word(
                                token.and_then(|(_, held, _)| *held).unwrap_or(0)
                            ))
                        }
                        method => panic!("unexpected holdings RPC {method}"),
                    };
                    let body =
                        serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":result})
                            .to_string();
                    let _ = socket.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        (endpoint, served)
    }

    /// `<n>/holdings.json` reads every chain the account lists: zero
    /// balances are left out, known tokens are included, and a chain that
    /// cannot be reached is recorded under `errors` instead of failing the
    /// whole read.
    #[tokio::test]
    async fn holdings_list_nonzero_balances_and_record_unreachable_chains() {
        let f = make_handler();
        let chain = |name: &str, chain_id: u64, url: String| {
            bloom_evm::ChainClient::new(bloom_proto::ChainSpec {
                name: name.into(),
                chain_id,
                rpc_urls: vec![url],
                rpc_endpoints: Vec::new(),
                etherscan_api_url: None,
                display_name: None,
                native_symbol: "ETH".into(),
                native_decimals: 18,
                legacy_tx: false,
                op_stack: false,
            })
            .unwrap()
        };
        let (ethereum, served) = spawn_usdc_only_evm_node().await;
        f.handler.chains.add(chain("ethereum", 1, ethereum));
        f.handler
            .chains
            .add(chain("arc", 5042002, "http://127.0.0.1:1".into()));
        let accounts = vec![
            derived_account(
                bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0xaa,
                &format!("{:#x}", f.wallet_addr),
            ),
            derived_account(
                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/0'/0'",
                0xbb,
                &bs58::encode([0xbb_u8; 32]).into_string(),
            ),
        ];
        let handler = f
            .handler
            .clone()
            .with_projection_reader(bip39_projection(f.wallet_addr, accounts))
            .with_solana_reads(solana_read_registry(spawn_solana_node().await));
        let w = &f.wallet_name;

        // Listing the account and looking the file up (what `ls -l` asks
        // the handler for) read no chain.
        let listed = handler.list(&vfs(format!("/{w}/0"))).await.unwrap();
        assert!(listed.iter().any(|entry| entry.name == "holdings.json"));
        handler
            .lookup(&vfs(format!("/{w}/0/holdings.json")))
            .await
            .unwrap();
        for chain in ["ethereum", "solana-devnet"] {
            let chain_listed = handler
                .list(&vfs(format!("/{w}/0/chains/{chain}")))
                .await
                .unwrap();
            assert!(
                chain_listed
                    .iter()
                    .any(|entry| entry.name == "holdings.json"),
                "{chain} listing must include holdings.json"
            );
            handler
                .lookup(&vfs(format!("/{w}/0/chains/{chain}/holdings.json")))
                .await
                .unwrap();
        }
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 0);
        let body = handler
            .read(&vfs(format!("/{w}/0/holdings.json")))
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let held: Vec<(&str, &str, &str)> = v["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                (
                    h["chain"].as_str().unwrap(),
                    h["symbol"].as_str().unwrap(),
                    h["display"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            held,
            [
                ("ethereum", "USDC", "2.5 USDC"),
                ("solana-devnet", "SOL", "1.5 SOL"),
            ],
            "zero ETH and zero tokens must be omitted: {v}"
        );
        // The unreachable chain names its unread native asset; the failed DAI
        // read keeps the rest of ethereum's holdings.
        let errors = v["errors"].as_object().unwrap();
        assert_eq!(
            errors.keys().collect::<Vec<_>>(),
            ["arc", "ethereum"],
            "{v}"
        );
        assert_eq!(errors["arc"], "could not read ETH", "{v}");
        assert_eq!(errors["ethereum"], "could not read DAI", "{v}");
    }

    fn holdings_chain(name: &str, chain_id: u64, url: String) -> bloom_evm::ChainClient {
        bloom_evm::ChainClient::new(bloom_proto::ChainSpec {
            name: name.into(),
            chain_id,
            rpc_urls: vec![url],
            rpc_endpoints: Vec::new(),
            etherscan_api_url: None,
            display_name: None,
            native_symbol: "ETH".into(),
            native_decimals: 18,
            legacy_tx: false,
            op_stack: false,
        })
        .unwrap()
    }

    async fn read_holdings(f: &Fixture) -> serde_json::Value {
        let handler = f.handler.clone().with_projection_reader(bip39_projection(
            f.wallet_addr,
            vec![derived_account(
                bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
                "m/44'/60'/0'/0/0",
                0xaa,
                &format!("{:#x}", f.wallet_addr),
            )],
        ));
        let body = handler
            .read(&vfs(format!("/{}/0/holdings.json", f.wallet_name)))
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// The token reads hold at most `HOLDINGS_CONCURRENCY` calls in flight
    /// and stop at the chain deadline: rows read by then are kept and the
    /// rest are named, rather than the whole chain being dropped.
    #[tokio::test]
    async fn slow_holdings_keep_completed_rows_and_name_the_rest() {
        let f = make_handler();
        // 2 s per read: native at 2 s, four tokens at 4 s, the rest past 5 s.
        let (url, _) =
            spawn_holdings_node(1, 1, |_| Some(1), std::time::Duration::from_secs(2)).await;
        f.handler.chains.add(holdings_chain("ethereum", 1, url));
        let tokens = accounts::holdings_tokens(1);
        assert!(tokens.len() > 4, "{} tokens", tokens.len());
        let v = read_holdings(&f).await;
        let symbols: Vec<&str> = v["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["symbol"].as_str().unwrap())
            .collect();
        let read: Vec<&str> = tokens[..4].iter().map(|(_, s, _)| s.as_str()).collect();
        assert_eq!(symbols, [&["ETH"][..], &read].concat(), "{v}");
        let unread: Vec<&str> = tokens[4..].iter().map(|(_, s, _)| s.as_str()).collect();
        assert_eq!(
            v["errors"]["ethereum"],
            format!("timed out; could not read {}", unread.join(", ")),
            "{v}"
        );
    }

    /// A slow first token must not hide later tokens that finished in time.
    #[tokio::test]
    async fn a_slow_token_does_not_hide_later_completed_tokens() {
        let f = make_handler();
        let tokens = accounts::holdings_tokens(1);
        let slow = tokens[0].1.clone();
        let delay = Arc::new(move |symbol: Option<&str>| {
            if symbol == Some(slow.as_str()) {
                std::time::Duration::from_secs(30)
            } else {
                std::time::Duration::ZERO
            }
        });
        let (url, _) = spawn_holdings_node_with(1, 1, |_| Some(1), delay, false).await;
        f.handler.chains.add(holdings_chain("ethereum", 1, url));
        let v = read_holdings(&f).await;
        let symbols: Vec<&str> = v["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["symbol"].as_str().unwrap())
            .collect();
        let rest: Vec<&str> = tokens[1..].iter().map(|(_, s, _)| s.as_str()).collect();
        assert_eq!(symbols, [&["ETH"][..], &rest].concat(), "{v}");
        assert_eq!(
            v["errors"]["ethereum"],
            format!("timed out; could not read {}", tokens[0].1),
            "{v}"
        );
    }

    /// With Multicall3, a chain costs one native read and one token batch,
    /// not one request per token, and a failed token in the batch is named.
    #[tokio::test]
    async fn holdings_read_tokens_in_one_multicall_request() {
        let f = make_handler();
        let tokens = accounts::holdings_tokens(1);
        assert!(tokens.iter().any(|(_, s, _)| s == "USDC"), "{tokens:?}");
        let (url, served) = spawn_holdings_node_with(
            1,
            1,
            |symbol| (symbol != "USDC").then_some(1),
            Arc::new(|_| std::time::Duration::ZERO),
            true,
        )
        .await;
        f.handler.chains.add(holdings_chain("ethereum", 1, url));
        let before = served.load(std::sync::atomic::Ordering::SeqCst);
        let v = read_holdings(&f).await;
        let symbols: Vec<&str> = v["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["symbol"].as_str().unwrap())
            .collect();
        let rest: Vec<&str> = tokens
            .iter()
            .map(|(_, s, _)| s.as_str())
            .filter(|s| *s != "USDC")
            .collect();
        assert_eq!(symbols, [&["ETH"][..], &rest].concat(), "{v}");
        assert_eq!(v["errors"]["ethereum"], "could not read USDC", "{v}");
        // eth_chainId, eth_getBalance and one aggregate3.
        let requests = served.load(std::sync::atomic::Ordering::SeqCst) - before;
        assert!(requests <= 3, "{requests} requests");
    }

    /// Tempo has no native token: holdings skip the native read rather than
    /// failing the chain, and still list its token balances.
    #[tokio::test]
    async fn tempo_holdings_list_tokens_without_a_native_row() {
        let tempo = bloom_proto::chain::TEMPO_MAINNET_CHAIN_ID;
        let tokens = accounts::holdings_tokens(tempo);
        assert!(
            tokens.iter().any(|(_, symbol, _)| symbol == "pathUSD"),
            "{tokens:?}"
        );
        let f = make_handler();
        // eth_getBalance would answer a nonzero placeholder if it were read.
        let (url, _) =
            spawn_holdings_node(tempo, u64::MAX, |_| Some(3_000_000), Default::default()).await;
        f.handler.chains.add(holdings_chain("tempo", tempo, url));
        let v = read_holdings(&f).await;
        let symbols: Vec<&str> = v["holdings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["symbol"].as_str().unwrap())
            .collect();
        let expected: Vec<&str> = tokens.iter().map(|(_, s, _)| s.as_str()).collect();
        assert_eq!(symbols, expected, "{v}");
        assert!(v["errors"].as_object().unwrap().is_empty(), "{v}");
    }

    /// A chain with nothing Bloom knows to read reports that instead of
    /// looking checked and empty.
    #[tokio::test]
    async fn holdings_name_a_chain_with_nothing_to_read() {
        let testnet = bloom_proto::chain::TEMPO_MODERATO_CHAIN_ID;
        assert!(accounts::holdings_tokens(testnet).is_empty());
        let f = make_handler();
        let (url, _) = spawn_holdings_node(testnet, u64::MAX, |_| None, Default::default()).await;
        f.handler
            .chains
            .add(holdings_chain("tempo-testnet", testnet, url));
        let v = read_holdings(&f).await;
        assert!(v["holdings"].as_array().unwrap().is_empty(), "{v}");
        assert!(
            v["errors"]["tempo-testnet"]
                .as_str()
                .unwrap()
                .contains("no balances checked"),
            "{v}"
        );
        let listed = f
            .handler
            .list(&vfs(format!("/{}/0/chains/tempo-testnet", f.wallet_name)))
            .await
            .unwrap();
        assert!(
            !listed.iter().any(|entry| entry.name == "holdings.json"),
            "chain with nothing to read must not list holdings.json: {listed:?}"
        );
        assert!(matches!(
            f.handler
                .lookup(&vfs(format!(
                    "/{}/0/chains/tempo-testnet/holdings.json",
                    f.wallet_name
                )))
                .await,
            Err(HandlerError::NotFound(_))
        ));
        assert!(matches!(
            f.handler
                .read(&vfs(format!(
                    "/{}/0/chains/tempo-testnet/holdings.json",
                    f.wallet_name
                )))
                .await,
            Err(HandlerError::NotFound(_))
        ));
    }

    /// Test SOL is marked by the cluster the chain is pinned to, not by its
    /// name: a devnet called anything is marked, and mainnet-beta never is.
    /// An unpinned chain has only its name to go by.
    #[tokio::test]
    async fn solana_holdings_mark_test_sol_by_genesis_not_name() {
        let f = make_handler();
        let node = spawn_solana_node().await;
        let mut handler = solana_reads_handler(&f, node.clone(), &[0xaa]);
        handler = handler.with_solana_reads(solana_read_registry_for(
            &[
                (
                    "solana-mainnet",
                    Some(bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH),
                ),
                (
                    "solana-rehearsal",
                    Some(bloom_proto::chain::SOLANA_DEVNET_GENESIS_HASH),
                ),
                ("solana-unpinned", None),
                ("solana-unpinned-devnet", None),
            ],
            node,
        ));
        let w = &f.wallet_name;
        for (chain, marked) in [
            ("solana-mainnet", false),
            ("solana-rehearsal", true),
            ("solana-unpinned", false),
            ("solana-unpinned-devnet", true),
        ] {
            let body = handler
                .read(&vfs(format!("/{w}/0/chains/{chain}/holdings.json")))
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let row = &v["holdings"][0];
            assert_eq!(row["symbol"], "SOL", "{v}");
            assert_eq!(row["test_network"] == true, marked, "{chain}: {v}");
        }
    }

    #[tokio::test]
    async fn solana_chain_holdings_reports_rpc_failure_in_errors_field() {
        let f = make_handler();
        // Port 1 refuses connections immediately, exercising the Solana RPC error path.
        let handler = solana_reads_handler(&f, "http://127.0.0.1:1".into(), &[0xaa]);
        let w = &f.wallet_name;

        let body = handler
            .read(&vfs(format!("/{w}/0/chains/solana-devnet/holdings.json")))
            .await
            .expect("Solana RPC failure should surface in errors instead of returning Err");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["holdings"], serde_json::json!([]));
        assert!(
            v["errors"]["solana-devnet"]
                .as_str()
                .unwrap_or("")
                .contains("SOL"),
            "expected SOL in errors.solana-devnet: {v}"
        );
    }

    // ---- errno semantics -------------------------------------------------
    // A client cannot act on an error it cannot read. "No such file" is a fact
    // it can use; "input/output error" is a fault worth retrying. Mounts render
    // NotFound as ENOENT and Backend as EIO, so the variant here decides what
    // an agent believes about the world.
    //
    // In the 2026-09-06 wallet benchmark, agents that had correctly discarded
    // the policy-denied transfers could not tell: the transfer leaves pending/,
    // and every way of checking returned EIO. Two of them responded by
    // discarding everything.

    #[tokio::test]
    async fn a_missing_action_id_is_not_found_not_a_backend_fault() {
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-real");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/pending/NOPE/confirm",
            f.wallet_name
        ))
        .unwrap();
        assert!(
            matches!(f.handler.lookup(&p).await, Err(HandlerError::NotFound(_))),
            "lookup: {:?}",
            f.handler.lookup(&p).await.err()
        );
        assert!(
            matches!(f.handler.read(&p).await, Err(HandlerError::NotFound(_))),
            "read: {:?}",
            f.handler.read(&p).await.err()
        );
    }

    #[tokio::test]
    async fn an_id_in_the_wrong_state_is_not_found_at_the_path_asked_for() {
        // It exists, elsewhere. The path named does not, which is what a
        // lookup reports -- not that the machine is broken.
        let f = make_handler_with_chain(true);
        seed_pending(&f, "0001-real");
        let p = VfsPath::parse(&format!(
            "/{}/0/chains/anvil/outbox/sent/0001-real/intent.json",
            f.wallet_name
        ))
        .unwrap();
        assert!(
            matches!(f.handler.lookup(&p).await, Err(HandlerError::NotFound(_))),
            "lookup: {:?}",
            f.handler.lookup(&p).await.err()
        );
    }

    #[tokio::test]
    async fn an_unregistered_wallet_is_not_found() {
        let f = make_handler_with_chain(true);
        for path in ["/nosuchwallet", "/nosuchwallet/0/address.evm"] {
            let p = VfsPath::parse(path).unwrap();
            assert!(
                matches!(f.handler.lookup(&p).await, Err(HandlerError::NotFound(_))),
                "lookup {path}: {:?}",
                f.handler.lookup(&p).await.err()
            );
            assert!(
                matches!(f.handler.read(&p).await, Err(HandlerError::NotFound(_))),
                "read {path}: {:?}",
                f.handler.read(&p).await.err()
            );
        }
    }

    /// Solana chains are read through an account's Solana key, and there is
    /// no `accounts/` directory to pick another: an account without one has
    /// no Solana chain view, and the error names the account.
    #[tokio::test]
    async fn an_account_without_a_solana_key_has_no_solana_chain_view() {
        let f = make_handler();
        // The legacy EVM root is account 0 and holds no Solana key.
        let handler = f
            .handler
            .clone()
            .with_solana_reads(solana_read_registry("http://127.0.0.1:1".into()));
        let w = &f.wallet_name;

        for rest in ["", "/accounts", "/balance"] {
            let p = vfs(format!("/{w}/0/chains/solana-devnet{rest}"));
            assert!(
                matches!(handler.lookup(&p).await, Err(HandlerError::NotFound(_))),
                "{rest} must not resolve"
            );
        }
        let error = handler
            .read(&vfs(format!("/{w}/0/chains/solana-devnet/balance")))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("account 0 has no Solana key"),
            "{error:?}"
        );
    }

    /// An RPC outage must degrade only what genuinely needs the chain. The
    /// projection-derived surface keeps working, which is what makes the
    /// wallet inspectable while a cluster is unreachable.
    #[tokio::test]
    async fn rpc_outage_leaves_the_projection_surface_readable() {
        let f = make_handler();
        let handler = solana_reads_handler(&f, "http://127.0.0.1:1".into(), &[0xaa]);
        let w = &f.wallet_name;

        // Listing, stat and address all resolve from the cached projection.
        handler
            .list(&vfs(format!("/{w}/0/chains/solana-devnet")))
            .await
            .unwrap();
        let addr = handler
            .read(&vfs(format!("/{w}/0/chains/solana-devnet/address")))
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8(addr).unwrap().trim(),
            bs58::encode([0xaa_u8; 32]).into_string()
        );

        // Only the balance read fails, and it fails as a backend error
        // rather than pretending the account does not exist.
        let err = handler
            .read(&vfs(format!("/{w}/0/chains/solana-devnet/balance")))
            .await
            .unwrap_err();
        assert!(
            matches!(err, HandlerError::Backend(_)),
            "an unreachable cluster is a backend failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_deleted_wallet_is_not_found() {
        let mut f = make_handler_with_chain(true);
        f.handler.wallet_projections = Some(Arc::new(FailedProjection {
            code: ProtocolErrorCode::BackendInvalidRequest,
            message: "wallet alice was deleted",
        }));
        let p = VfsPath::parse("/alice").unwrap();
        assert!(matches!(
            f.handler.read(&p).await,
            Err(HandlerError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn an_unrelated_not_found_fault_remains_a_backend_error() {
        let mut f = make_handler_with_chain(true);
        f.handler.wallet_projections = Some(Arc::new(FailedProjection {
            code: ProtocolErrorCode::BackendInvalidRequest,
            message: "key not found",
        }));
        let p = VfsPath::parse("/alice").unwrap();
        assert!(matches!(
            f.handler.read(&p).await,
            Err(HandlerError::Backend(_))
        ));
    }

    #[tokio::test]
    async fn a_registered_wallet_root_is_a_directory_not_a_file() {
        let f = make_handler_with_chain(true);
        let p = VfsPath::parse(&format!("/{}", f.wallet_name)).unwrap();
        assert!(matches!(
            f.handler.read(&p).await,
            Err(HandlerError::NotAFile(_))
        ));
    }

    #[tokio::test]
    async fn retired_capabilities_directory_is_not_exposed() {
        let f = make_handler_with_chain(true);
        let wallet = VfsPath::parse(&format!("/{}", f.wallet_name)).unwrap();
        let entries = f.handler.list(&wallet).await.unwrap();
        assert!(entries.iter().all(|entry| entry.name != "capabilities"));
        let path = VfsPath::parse(&format!("/{}/capabilities", f.wallet_name)).unwrap();
        assert!(matches!(
            f.handler.lookup(&path).await,
            Err(HandlerError::NotFound(_))
        ));
        assert!(matches!(
            f.handler.list(&path).await,
            Err(HandlerError::NotADir(_))
        ));
    }

    mod passkeys_tests {
        use super::*;
        use bloom_broker_api::{
            CeremonyCrossSurfacePrepareResponse, CeremonyPublicStatus, CeremonySurfaceRef,
            CeremonySurfaceSelection, CredentialPublic, CredentialState, OperationId,
        };

        const LAPTOP_MS: u64 = 1_789_466_400_000; // 2026-09-15T10:00:00Z
        const PHONE_MS: u64 = 1_790_242_200_000; // 2026-09-24T09:30:00Z
        const TABLET_MS: u64 = 1_790_275_500_000; // 2026-09-24T18:45:00Z

        fn credential(id: u8, surface: Option<&str>, created_at_ms: u64) -> CredentialPublic {
            CredentialPublic {
                credential_id: Base64UrlBytes::from_bytes(&[id; 32]),
                wallet_id: token("alice"),
                surface: surface.map(|surface| CeremonySurfaceRef {
                    surface_id: token(surface),
                    identity_digest: digest(90),
                }),
                created_at_ms: DecimalU64::new(created_at_ms),
                state: CredentialState::Active,
            }
        }

        fn passkey_handler(
            credentials: Vec<CredentialPublic>,
        ) -> (tempfile::TempDir, WalletsHandler) {
            let tmp = tempfile::tempdir().unwrap();
            let mut projection = static_projection_value(Address::repeat_byte(0x11));
            projection.credentials = credentials;
            let home = bloom_proto::HomeDir::at(tmp.path().join("home"));
            let permit = Arc::new(HomeWritePermit::acquire(&home).unwrap());
            let handler = WalletsHandler::new(
                ChainRegistry::new(),
                TxEngine::new(Outbox::new(tmp.path().join("outbox")).unwrap(), 60_000),
                AddressBook::default(),
                Arc::new(StaticProjection(projection)),
                tmp.path().join("machine-policy-projections"),
            )
            .with_home_write_permit(permit);
            (tmp, handler)
        }

        fn path(value: &str) -> VfsPath {
            VfsPath::parse(value).unwrap()
        }

        async fn text(handler: &WalletsHandler, value: &str) -> String {
            String::from_utf8(handler.read(&path(value)).await.unwrap()).unwrap()
        }

        async fn names(handler: &WalletsHandler, value: &str) -> Vec<String> {
            let mut names: Vec<String> = handler
                .list(&path(value))
                .await
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            names.sort();
            names
        }

        #[tokio::test]
        async fn passkeys_are_listed_by_date_and_surface_with_machine_nicknames() {
            let laptop = credential(1, None, LAPTOP_MS);
            let phone = credential(2, Some("remote"), PHONE_MS);
            let tablet = credential(3, Some("remote"), TABLET_MS);
            let (tmp, handler) = passkey_handler(vec![laptop.clone(), phone.clone(), tablet]);

            assert!(
                names(&handler, "/alice")
                    .await
                    .contains(&"passkeys".to_owned())
            );
            let listed = names(&handler, "/alice/passkeys").await;
            let dirs: Vec<&String> = listed
                .iter()
                .filter(|name| name.starts_with("2026-"))
                .collect();
            assert_eq!(dirs.len(), 3);
            assert!(dirs[0].starts_with("2026-09-15-local-"));
            assert!(dirs[1].starts_with("2026-09-24-remote-"));
            assert!(dirs[2].starts_with("2026-09-24-remote-"));
            assert!(
                dirs.iter()
                    .all(|dir| dir.rsplit('-').next().unwrap().len() == 12)
            );
            for fixed in ["by-name", "enrollments", "new"] {
                assert!(
                    listed.contains(&fixed.to_owned()),
                    "{fixed} missing: {listed:?}"
                );
            }
            assert!(!listed.contains(&"latest".to_owned()));

            let laptop_dir = format!("/alice/passkeys/{}", dirs[0]);
            let mut phone_dir = None;
            for dir in &dirs[1..] {
                let dir = format!("/alice/passkeys/{dir}");
                if text(&handler, &format!("{dir}/credential_id")).await
                    == format!("{}\n", phone.credential_id.encoded())
                {
                    phone_dir = Some(dir);
                }
            }
            let phone_dir = phone_dir.expect("phone passkey is listed");
            assert_eq!(
                text(&handler, &format!("{laptop_dir}/surface")).await,
                "local\n"
            );
            assert_eq!(
                text(&handler, &format!("{laptop_dir}/created")).await,
                "2026-09-15T10:00:00Z\n"
            );
            assert_eq!(
                text(&handler, &format!("{laptop_dir}/state")).await,
                "active\n"
            );
            assert_eq!(
                text(&handler, &format!("{laptop_dir}/credential_id")).await,
                format!("{}\n", laptop.credential_id.encoded())
            );
            assert_eq!(text(&handler, &format!("{laptop_dir}/name")).await, "");

            handler
                .write(&path(&format!("{phone_dir}/name")), b"iPhone\n")
                .await
                .unwrap();
            assert_eq!(
                text(&handler, &format!("{phone_dir}/name")).await,
                "iPhone\n"
            );
            let link = handler
                .lookup(&path("/alice/passkeys/by-name/iPhone"))
                .await
                .unwrap();
            assert_eq!(
                link.link_target.as_deref(),
                Some(format!("../{}", phone_dir.rsplit('/').next().unwrap()).as_str())
            );
            // Nicknames are keyed by the full credential ID, never the display name.
            let stored: serde_json::Value = serde_json::from_slice(
                &std::fs::read(
                    tmp.path()
                        .join("machine-policy-projections/passkey-names.json"),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(stored["names"][phone.credential_id.encoded()], "iPhone");

            let duplicate = handler
                .write(&path(&format!("{laptop_dir}/name")), b"iPhone")
                .await
                .unwrap_err();
            assert!(
                matches!(duplicate, HandlerError::Invalid(_)),
                "{duplicate:?}"
            );
            for invalid in [".hidden", "a/b", "tab\there"] {
                assert!(
                    handler
                        .write(&path(&format!("{laptop_dir}/name")), invalid.as_bytes())
                        .await
                        .is_err(),
                    "{invalid:?} accepted"
                );
            }
            handler
                .write(&path(&format!("{phone_dir}/name")), b"")
                .await
                .unwrap();
            assert!(names(&handler, "/alice/passkeys/by-name").await.is_empty());
            assert!(matches!(
                handler
                    .lookup(&path("/alice/passkeys/2026-01-01-local-0000"))
                    .await,
                Err(HandlerError::NotFound(_))
            ));
        }

        #[test]
        fn passkey_names_are_fixed_length_and_never_change_when_another_is_added() {
            use sha2::Digest as _;
            let with_id = |bytes: Vec<u8>| CredentialPublic {
                credential_id: Base64UrlBytes::from_bytes(&bytes),
                ..credential(0, Some("remote"), PHONE_MS)
            };
            let dir_names = |credentials: &[CredentialPublic]| {
                super::super::passkeys::tests_support::dir_names(credentials)
            };
            // Two credentials that collided under the old 4-hex suffix.
            let mut seen = std::collections::BTreeMap::new();
            let (first, second) = (0_u16..=u16::MAX)
                .find_map(|n| {
                    let bytes = n.to_be_bytes().to_vec();
                    let prefix = hex::encode(sha2::Sha256::digest(&bytes))[..4].to_owned();
                    seen.insert(prefix, bytes.clone())
                        .map(|other| (other, bytes))
                })
                .expect("a 4-hex prefix collision exists");
            let alone = dir_names(&[with_id(first.clone())]);
            let together = dir_names(&[with_id(first), with_id(second)]);
            let suffix = |name: &String| name.rsplit('-').next().unwrap().len();
            assert_eq!(
                alone[0], together[0],
                "adding a passkey renamed an existing one"
            );
            assert_ne!(together[0], together[1]);
            assert!(
                together
                    .iter()
                    .all(|name| name.starts_with("2026-09-24-remote-"))
            );
            assert!(
                together.iter().all(|name| suffix(name) == 12),
                "{together:?}"
            );
        }

        struct PasskeyBroker {
            requests: Mutex<Vec<MachineBrokerRequest>>,
            state: Mutex<CeremonyState>,
            url_spent: Mutex<bool>,
            /// Refuse prepare as Broker does when no passkey could approve.
            refuse: Mutex<bool>,
            /// Operations Broker accepted; status and cancel know only these.
            accepted: Mutex<std::collections::HashSet<String>>,
            /// Fail the next prepare: `true` after accepting it (the response
            /// is lost), `false` before it reaches Broker.
            prepare_fault: Mutex<Option<bool>>,
            /// Refuse the next prepare with this code before accepting it.
            prepare_refusal: Mutex<Option<ProtocolErrorCode>>,
        }

        impl bloom_broker_api::MachineBrokerService for PasskeyBroker {
            fn dispatch<'a>(
                &'a self,
                request: MachineBrokerRequest,
            ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse>
            {
                Box::pin(async move {
                    self.requests.lock().unwrap().push(request.clone());
                    let status =
                        |operation_id: OperationId, state: CeremonyState| CeremonyPublicStatus {
                            ceremony_id: digest(91),
                            ceremony_kind: bloom_broker_api::CeremonyKind::CredentialAdd,
                            operation_id,
                            state,
                            expires_at_ms: DecimalU64::new(u64::MAX),
                            ceremony_url: (state == CeremonyState::AwaitingUser
                                && !*self.url_spent.lock().unwrap())
                            .then(|| "https://relay.test/ceremony/#cap=abc".to_owned()),
                            receipt_digest: None,
                        };
                    match request {
                        MachineBrokerRequest::CredentialCrossSurfacePrepare(_)
                            if *self.refuse.lock().unwrap() =>
                        {
                            Err(ProtocolError::new(
                                ProtocolErrorCode::ApprovalNotFound,
                                "wallet alice has no active passkey that can approve adding another",
                            ))
                        }
                        MachineBrokerRequest::CredentialCrossSurfacePrepare(request) => {
                            // A real Broker call suspends, letting concurrent
                            // writers interleave as they would in production.
                            tokio::task::yield_now().await;
                            if let Some(code) = self.prepare_refusal.lock().unwrap().take() {
                                return Err(ProtocolError::new(code, "Broker refused the prepare"));
                            }
                            let fault = self.prepare_fault.lock().unwrap().take();
                            if fault == Some(false) {
                                return Err(ProtocolError::new(
                                    ProtocolErrorCode::ServiceUnavailable,
                                    "Broker unreachable",
                                ));
                            }
                            self.accepted
                                .lock()
                                .unwrap()
                                .insert(request.operation_id.as_str().to_owned());
                            if fault == Some(true) {
                                *self.state.lock().unwrap() = CeremonyState::AwaitingUser;
                                *self.url_spent.lock().unwrap() = false;
                                return Err(ProtocolError::new(
                                    ProtocolErrorCode::ServiceUnavailable,
                                    "prepare response lost after Broker accepted it",
                                ));
                            }
                            *self.state.lock().unwrap() = CeremonyState::AwaitingUser;
                            *self.url_spent.lock().unwrap() = false;
                            Ok(bloom_broker_api::MachineBrokerResponse::CredentialCrossSurfacePrepare(
                                CeremonyCrossSurfacePrepareResponse {
                                    operation_id: request.operation_id,
                                    ceremony_id: digest(91),
                                    state: CeremonyState::AwaitingUser,
                                    destination_url: "https://relay.test/ceremony/#cap=abc".into(),
                                    expires_at_ms: DecimalU64::new(u64::MAX),
                                },
                            ))
                        }
                        MachineBrokerRequest::CeremonyStatus(request)
                        | MachineBrokerRequest::CeremonyCancel(request)
                            if !self.accepted.lock().unwrap().contains(request.id.as_str()) =>
                        {
                            Err(ProtocolError::new(
                                ProtocolErrorCode::ApprovalNotFound,
                                "ceremony not found",
                            ))
                        }
                        MachineBrokerRequest::CeremonyStatus(request) => {
                            let operation_id = OperationId::new(request.id.as_str().to_owned())?;
                            let state = *self.state.lock().unwrap();
                            Ok(bloom_broker_api::MachineBrokerResponse::CeremonyStatus(
                                status(operation_id, state),
                            ))
                        }
                        MachineBrokerRequest::CeremonyCancel(request) => {
                            let operation_id = OperationId::new(request.id.as_str().to_owned())?;
                            *self.state.lock().unwrap() = CeremonyState::Cancelled;
                            Ok(bloom_broker_api::MachineBrokerResponse::CeremonyCancel(
                                status(operation_id, CeremonyState::Cancelled),
                            ))
                        }
                        other => Err(ProtocolError::new(
                            ProtocolErrorCode::UnknownMethod,
                            format!("unexpected {other:?}"),
                        )),
                    }
                })
            }
        }

        fn prepared_operations(broker: &PasskeyBroker) -> Vec<String> {
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|request| match request {
                    MachineBrokerRequest::CredentialCrossSurfacePrepare(request) => {
                        Some(request.operation_id.as_str().to_owned())
                    }
                    _ => None,
                })
                .collect()
        }

        fn faulty_passkey_broker(fault: bool) -> Arc<PasskeyBroker> {
            Arc::new(PasskeyBroker {
                requests: Mutex::new(Vec::new()),
                state: Mutex::new(CeremonyState::AwaitingUser),
                url_spent: Mutex::new(false),
                refuse: Mutex::new(false),
                accepted: Mutex::new(Default::default()),
                prepare_fault: Mutex::new(Some(fault)),
                prepare_refusal: Mutex::new(None),
            })
        }

        async fn read_text(handler: &WalletsHandler, at: &str) -> String {
            String::from_utf8(handler.read(&path(at)).await.unwrap()).unwrap()
        }

        #[tokio::test]
        async fn a_lost_enrollment_prepare_response_is_resumed_with_the_same_operation() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = faulty_passkey_broker(true);
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));

            // Broker accepts, but its response never arrives.
            assert!(
                handler
                    .write(&path("/alice/passkeys/new"), b"remote")
                    .await
                    .is_err()
            );
            // The enrollment is listed and its status comes from Broker, which
            // holds it, rather than staying an unknown orphan.
            let operation = prepared_operations(&broker)[0].clone();
            let at = |leaf: &str| format!("/alice/passkeys/enrollments/{operation}/{leaf}");
            assert_eq!(read_text(&handler, &at("status")).await, "awaiting_user\n");
            // A retry resumes the same operation: Broker sees no second one.
            handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap();
            let operations = prepared_operations(&broker);
            assert_eq!(operations.len(), 1, "{operations:?}");
            let entries = handler
                .list(&path("/alice/passkeys/enrollments"))
                .await
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, operations[0]);
            assert_eq!(
                read_text(&handler, &at("url")).await,
                "https://relay.test/ceremony/#cap=abc\n"
            );
        }

        #[tokio::test]
        async fn an_enrollment_broker_never_saw_is_shown_preparing_and_cancels_locally() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = faulty_passkey_broker(false);
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));

            assert!(
                handler
                    .write(&path("/alice/passkeys/new"), b"remote")
                    .await
                    .is_err()
            );
            let operation = handler
                .list(&path("/alice/passkeys/enrollments"))
                .await
                .unwrap()[0]
                .name
                .clone();
            let at = |leaf: &str| format!("/alice/passkeys/enrollments/{operation}/{leaf}");
            assert_eq!(read_text(&handler, &at("status")).await, "preparing\n");
            assert!(matches!(
                handler.read(&path(&at("url"))).await,
                Err(HandlerError::NotFound(_))
            ));
            handler
                .write(
                    &path(&format!("/alice/passkeys/enrollments/{operation}/cancel")),
                    b"cancel",
                )
                .await
                .unwrap();
            assert_eq!(read_text(&handler, &at("status")).await, "cancelled\n");
            // A fresh write then starts a new enrollment.
            handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap();
            let operations = prepared_operations(&broker);
            assert_eq!(operations.len(), 2);
            assert_ne!(operations[0], operations[1]);
        }

        fn healthy_passkey_broker() -> Arc<PasskeyBroker> {
            Arc::new(PasskeyBroker {
                requests: Mutex::new(Vec::new()),
                state: Mutex::new(CeremonyState::AwaitingUser),
                url_spent: Mutex::new(false),
                refuse: Mutex::new(false),
                accepted: Mutex::new(Default::default()),
                prepare_fault: Mutex::new(None),
                prepare_refusal: Mutex::new(None),
            })
        }

        #[tokio::test]
        async fn a_refused_enrollment_prepare_leaves_no_record_and_keeps_latest() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = healthy_passkey_broker();
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));

            handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap();
            let waiting = latest_operation(&handler).await;
            // Broker refuses the next one outright, creating nothing: there is
            // nothing to resume or cancel, so no `preparing` record remains.
            *broker.prepare_refusal.lock().unwrap() = Some(ProtocolErrorCode::CeremonyRateLimited);
            assert!(matches!(
                handler.write(&path("/alice/passkeys/new"), b"local").await,
                Err(HandlerError::Backend(_))
            ));
            let entries = handler
                .list(&path("/alice/passkeys/enrollments"))
                .await
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, waiting);
            assert_eq!(latest_operation(&handler).await, waiting);
            // Once Broker allows it, the same write starts the enrollment.
            handler
                .write(&path("/alice/passkeys/new"), b"local")
                .await
                .unwrap();
            assert_ne!(latest_operation(&handler).await, waiting);
            assert_eq!(prepared_operations(&broker).len(), 3);
        }

        async fn latest_operation(handler: &WalletsHandler) -> String {
            handler
                .lookup(&path("/alice/passkeys/latest"))
                .await
                .unwrap()
                .link_target
                .unwrap()
                .strip_prefix("enrollments/")
                .unwrap()
                .to_owned()
        }

        #[tokio::test]
        async fn latest_follows_the_enrollment_a_write_reused() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = healthy_passkey_broker();
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));
            handler
                .write(&path("/alice/passkeys/new"), b"local")
                .await
                .unwrap();
            let local = latest_operation(&handler).await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap();
            let remote = latest_operation(&handler).await;
            assert_ne!(local, remote);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            // Asking for local again reuses the older local enrollment, and
            // `latest` now names it rather than the newer remote one.
            handler
                .write(&path("/alice/passkeys/new"), b"local")
                .await
                .unwrap();
            assert_eq!(prepared_operations(&broker).len(), 2);
            assert_eq!(latest_operation(&handler).await, local);
        }

        #[tokio::test]
        async fn concurrent_writes_to_new_start_one_enrollment() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = healthy_passkey_broker();
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));
            let new = path("/alice/passkeys/new");
            let (first, second) = tokio::join!(
                handler.write(&new, b"remote"),
                handler.write(&new, b"remote"),
            );
            first.unwrap();
            second.unwrap();
            assert_eq!(prepared_operations(&broker).len(), 1);
        }

        #[tokio::test]
        async fn a_lost_enrollment_is_cancelled_on_broker() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = faulty_passkey_broker(true);
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));
            assert!(
                handler
                    .write(&path("/alice/passkeys/new"), b"remote")
                    .await
                    .is_err()
            );
            let operation = prepared_operations(&broker)[0].clone();
            handler
                .write(
                    &path(&format!("/alice/passkeys/enrollments/{operation}/cancel")),
                    b"cancel",
                )
                .await
                .unwrap();
            assert_eq!(*broker.state.lock().unwrap(), CeremonyState::Cancelled);
            assert!(
                broker
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|request| matches!(request, MachineBrokerRequest::CeremonyCancel(_)))
            );
        }

        fn prepares(broker: &PasskeyBroker) -> Vec<CeremonySurfaceSelection> {
            broker
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|request| match request {
                    MachineBrokerRequest::CredentialCrossSurfacePrepare(request) => {
                        assert_eq!(request.wallet_id, token("alice"));
                        Some(request.destination)
                    }
                    _ => None,
                })
                .collect()
        }

        #[tokio::test]
        async fn enrollment_starts_from_new_and_is_followed_through_latest() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = Arc::new(PasskeyBroker {
                requests: Mutex::new(Vec::new()),
                state: Mutex::new(CeremonyState::AwaitingUser),
                url_spent: Mutex::new(false),
                refuse: Mutex::new(false),
                accepted: Mutex::new(Default::default()),
                prepare_fault: Mutex::new(None),
                prepare_refusal: Mutex::new(None),
            });
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));

            let refused = handler
                .write(&path("/alice/passkeys/new"), b"phone")
                .await
                .unwrap_err();
            assert!(matches!(refused, HandlerError::Invalid(_)));
            assert!(prepares(&broker).is_empty());

            handler
                .write(&path("/alice/passkeys/new"), b"remote\n")
                .await
                .unwrap();
            // A retried write reuses the live enrollment instead of starting another.
            handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap();
            assert_eq!(prepares(&broker), vec![CeremonySurfaceSelection::Remote]);

            let latest = handler
                .lookup(&path("/alice/passkeys/latest"))
                .await
                .unwrap();
            let target = latest.link_target.unwrap();
            let operation = target.strip_prefix("enrollments/").unwrap().to_owned();
            assert_eq!(
                names(&handler, "/alice/passkeys/enrollments").await,
                vec![operation.clone()]
            );
            let dir = format!("/alice/passkeys/enrollments/{operation}");
            assert_eq!(
                text(&handler, &format!("{dir}/url")).await,
                "https://relay.test/ceremony/#cap=abc\n"
            );
            assert_eq!(
                text(&handler, &format!("{dir}/status")).await,
                "awaiting_user\n"
            );

            // Once the browser uses the one-time link, the URL disappears.
            *broker.url_spent.lock().unwrap() = true;
            assert!(matches!(
                handler.read(&path(&format!("{dir}/url"))).await,
                Err(HandlerError::NotFound(_))
            ));
            assert_eq!(
                text(&handler, &format!("{dir}/status")).await,
                "awaiting_user\n"
            );

            handler
                .write(&path(&format!("{dir}/cancel")), b"\n")
                .await
                .unwrap();
            assert_eq!(
                text(&handler, &format!("{dir}/status")).await,
                "cancelled\n"
            );
            let status: serde_json::Value = serde_json::from_slice(
                &handler
                    .read(&path(&format!("{dir}/status.json")))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(status["ceremony_state"], "CANCELLED");
            assert!(
                handler
                    .write(&path(&format!("{dir}/cancel")), b"")
                    .await
                    .is_err()
            );

            // A finished enrollment no longer blocks a new one.
            handler
                .write(&path("/alice/passkeys/new"), b"local")
                .await
                .unwrap();
            assert_eq!(
                prepares(&broker),
                vec![
                    CeremonySurfaceSelection::Remote,
                    CeremonySurfaceSelection::Local
                ]
            );
            assert_eq!(
                names(&handler, "/alice/passkeys/enrollments").await.len(),
                2
            );
        }

        #[tokio::test]
        async fn default_enrollment_reports_an_already_registered_device_and_refusals() {
            let (_tmp, handler) = passkey_handler(vec![credential(1, None, LAPTOP_MS)]);
            let broker = Arc::new(PasskeyBroker {
                requests: Mutex::new(Vec::new()),
                state: Mutex::new(CeremonyState::AwaitingUser),
                url_spent: Mutex::new(false),
                refuse: Mutex::new(false),
                accepted: Mutex::new(Default::default()),
                prepare_fault: Mutex::new(None),
                prepare_refusal: Mutex::new(None),
            });
            let handler = handler.with_broker(Some(MachineBrokerClient::new(broker.clone())));

            // An empty write asks Broker for its default surface and records
            // the one it chose.
            handler
                .write(&path("/alice/passkeys/new"), b"\n")
                .await
                .unwrap();
            assert_eq!(prepares(&broker), vec![CeremonySurfaceSelection::Default]);
            let target = handler
                .lookup(&path("/alice/passkeys/latest"))
                .await
                .unwrap()
                .link_target
                .unwrap();
            let dir = format!("/alice/passkeys/{target}");
            let status: serde_json::Value = serde_json::from_slice(
                &handler
                    .read(&path(&format!("{dir}/status.json")))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(status["destination"], "remote");

            // The new device already held a wallet passkey: a final state
            // that neither blocks nor is cancellable.
            *broker.state.lock().unwrap() = CeremonyState::AlreadyRegistered;
            assert_eq!(
                text(&handler, &format!("{dir}/status")).await,
                "already_registered\n"
            );
            assert!(
                handler
                    .write(&path(&format!("{dir}/cancel")), b"")
                    .await
                    .is_err()
            );

            // With no passkey able to approve, Broker refuses before any link
            // exists, and the write says so as a gate rather than a fault.
            *broker.refuse.lock().unwrap() = true;
            let refused = handler
                .write(&path("/alice/passkeys/new"), b"remote")
                .await
                .unwrap_err();
            assert!(
                matches!(refused, HandlerError::OperationNotPermitted),
                "{refused:?}"
            );
            assert_eq!(
                names(&handler, "/alice/passkeys/enrollments").await.len(),
                1
            );
        }
    }

    #[test]
    fn solana_sign_approval_error_treats_exhausted_as_uncertain_not_refused() {
        use bloom_broker_api::ApprovalLifecycleState as S;
        let outbox = "wallets/w/0/chains/solana/outbox";
        let id = "0001-00001";

        let exhausted = solana_sign_approval_error(S::Exhausted, outbox, id).unwrap();
        assert!(
            matches!(exhausted, HandlerError::Backend(_)),
            "Exhausted must not map to Refused: {exhausted:?}"
        );
        let msg = exhausted.to_string();
        assert!(msg.contains("outcome is unknown"), "{msg}");
        assert!(msg.contains(&format!("{outbox}/sent/{id}")), "{msg}");
        assert!(msg.contains(&format!("{outbox}/pending/{id}")), "{msg}");

        for pending in [S::Prepared, S::AwaitingCeremony] {
            assert!(matches!(
                solana_sign_approval_error(pending, outbox, id),
                Some(HandlerError::ApprovalPending(_))
            ));
        }
        assert!(
            solana_sign_approval_error(S::Active, outbox, id).is_none(),
            "Active approval must surface the real signer error"
        );
        let expired = solana_sign_approval_error(S::Expired, outbox, id).unwrap();
        assert!(
            matches!(expired, HandlerError::Denied(_)),
            "Expired must not map to final Refused: {expired:?}"
        );
        let expired_msg = expired.to_string();
        assert!(expired_msg.contains("expired"), "{expired_msg}");
        assert!(expired_msg.contains("nothing was sent"), "{expired_msg}");
        assert!(
            expired_msg.contains(&format!("{outbox}/pending/{id}/restage")),
            "{expired_msg}"
        );
        for refused in [S::Cancelled, S::Revoked, S::Failed, S::Orphaned] {
            assert!(matches!(
                solana_sign_approval_error(refused, outbox, id),
                Some(HandlerError::Refused(_))
            ));
        }
    }
}
