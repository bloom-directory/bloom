//! `bloom` — key-free Bloom Machine CLI and runtime.
//!
//! Machine owns reads, staging, simulation, broadcast, and public projections.
//! Every production custody, approval, and signing operation crosses its
//! authenticated Broker edge; Signer alone owns wallet key material.

#![forbid(unsafe_code)]

mod commands {
    pub mod qr;
}
mod browser_onboarding;
mod default_policy;
mod deploy;
mod github_source;
mod macos_runtime;
mod persona_onboarding;
mod petal_provisioning;
mod pf_monitor;
mod session_sentinel;
mod triad_enrollment;
mod triad_relay_setup;

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A non-failure exit code a command wants `main` to return.
///
/// `run` reports success or an error, but some commands finish correctly
/// without the thing the caller was waiting for having happened -- a confirm
/// whose approval ceremony is still open, or a self-update that asks to be
/// re-run. A script needs to tell those from a completed action, and both are
/// wrong to report as a failure.
static EXIT_CODE_OVERRIDE: AtomicI32 = AtomicI32::new(0);

/// `bloom wallet confirm` ran, and the transaction is not signed or broadcast:
/// an owner still has to complete the ceremony. Distinct from 0 (broadcast
/// recorded, or cancel accepted) and from 1 (the command failed).
const EXIT_APPROVAL_PENDING: i32 = 3;

/// `bloom wallet confirm` ran and no broadcast result is recorded yet, so the
/// outcome is genuinely unknown rather than pending on a person.
const EXIT_RESULT_UNKNOWN: i32 = 4;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bloom_daemon::Daemon;
use bloom_daemon::ipc::{
    IpcCallResult, IpcClient, IpcClientError, IpcOutputEvent, IpcOutputStream, IpcProtocolRange,
    IpcServer, MachineCeremonyAction, MachineCommand, MachineCommandFuture, MachineCommandOutput,
    MachineCommandService, MachineCustodyKind, MachineError, MachineErrorKind,
    MachineOperationAction, default_socket_path,
};
#[cfg(test)]
use bloom_proto::AuditIdentity;
use bloom_proto::{AuditLog, HomeDir, HomeError, HomeWritePermit};
use bloom_service_observability::{LogOutput, SecureLogFile};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use tracing::{Instrument as _, debug, info, trace, warn};

#[cfg(target_os = "linux")]
const DEFAULT_MOUNT_PATH: &str = "/bloom";
#[cfg(target_os = "macos")]
const DEFAULT_MOUNT_PATH: &str = "/Volumes/bloom";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const DEFAULT_MOUNT_PATH: &str = "/bloom";

const ALPHA_DISCLOSURE: &str = "⚠️  Bloom is experimental, unaudited alpha software. Do not use with funds you cannot afford to lose. Review every generated transaction plan before signing.";
#[derive(Debug, Clone)]
struct ResolvedEndpoint {
    socket: PathBuf,
    display: String,
}

impl ResolvedEndpoint {
    fn default_for_home(home: &HomeDir) -> Self {
        let socket = default_socket_path(home.root());
        Self {
            display: format!("unix:{}", socket.display()),
            socket,
        }
    }

    fn explicit(raw: &str) -> Result<Self> {
        let path = parse_unix_endpoint(raw)?;
        Ok(Self {
            display: format!("unix:{}", path.display()),
            socket: path,
        })
    }

    fn explicit_socket(path: PathBuf) -> Self {
        Self {
            display: format!("unix:{}", path.display()),
            socket: path,
        }
    }
}

fn parse_unix_endpoint(raw: &str) -> Result<PathBuf> {
    if let Some(rest) = raw.strip_prefix("unix:") {
        if rest.is_empty() {
            anyhow::bail!("empty unix endpoint path");
        }
        Ok(PathBuf::from(rest))
    } else if raw.starts_with("tcp:") || raw.starts_with("fd:") || raw == "stdio" {
        anyhow::bail!("unsupported Bloom endpoint '{raw}' (only unix:/path is implemented)");
    } else {
        Ok(PathBuf::from(raw))
    }
}

fn resolve_client_endpoint(
    home: &HomeDir,
    connect: Option<&str>,
    ipc_socket: Option<&Path>,
) -> Result<ResolvedEndpoint> {
    if let Some(raw) = connect {
        return ResolvedEndpoint::explicit(raw);
    }
    if let Some(path) = ipc_socket {
        return Ok(ResolvedEndpoint::explicit_socket(path.to_path_buf()));
    }
    Ok(ResolvedEndpoint::default_for_home(home))
}

fn resolve_server_endpoint(home: &HomeDir, endpoint: Option<&str>) -> Result<ResolvedEndpoint> {
    if let Some(raw) = endpoint {
        return ResolvedEndpoint::explicit(raw);
    }
    Ok(ResolvedEndpoint::default_for_home(home))
}

fn validate_wallet_name(name: &str) -> Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name.chars().all(
                |character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            ),
        "wallet name must be 1-64 ASCII alphanumeric, '-' or '_' characters"
    );
    Ok(())
}

fn configured_raw_broker_client_with_activation(
    allow_activating: bool,
) -> Result<bloom_machine_client::MachineBrokerClient> {
    let installed = installed_macos_triad_paths_with_activation(allow_activating)?;
    let broker_socket = std::env::var_os("BLOOM_BROKER_SOCKET")
        .map(std::path::PathBuf::from)
        .or_else(|| installed.as_ref().map(|paths| paths.broker_socket.clone()))
        .unwrap_or_else(|| std::path::PathBuf::from("/var/run/bloom/broker.sock"));
    let machine_identity = std::env::var_os("BLOOM_MACHINE_IDENTITY")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            installed
                .as_ref()
                .map(|paths| paths.machine_identity.clone())
        })
        .unwrap_or_else(|| std::path::PathBuf::from("/var/run/bloom/machine-identity.json"));
    let edge_manifest = std::env::var_os("BLOOM_EDGE_MANIFEST")
        .map(std::path::PathBuf::from)
        .or_else(|| installed.as_ref().map(|paths| paths.edge_manifest.clone()))
        .unwrap_or_else(|| std::path::PathBuf::from("/etc/bloom/edge-manifest.json"));
    #[cfg(feature = "triad-dev-harness")]
    let client = match std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT") {
        Some(root) => bloom_machine_client::MachineBrokerClient::connect_unix_from_developer_files(
            root,
            broker_socket.clone(),
            machine_identity.clone(),
            edge_manifest.clone(),
        ),
        None => bloom_machine_client::MachineBrokerClient::connect_unix_from_files(
            broker_socket.clone(),
            machine_identity.clone(),
            edge_manifest.clone(),
        ),
    };
    #[cfg(not(feature = "triad-dev-harness"))]
    let client = bloom_machine_client::MachineBrokerClient::connect_unix_from_files(
        broker_socket,
        machine_identity,
        edge_manifest,
    );
    client.context("load authenticated Machine-to-Broker edge")
}

async fn installed_triad_health_check(
    client: &bloom_machine_client::MachineBrokerClient,
    expected_build: &str,
) -> Result<()> {
    use bloom_broker_api::{
        Digest32, Empty, MachineBrokerRequest, MachineBrokerResponse, ReadinessState,
    };

    let expected_build =
        Digest32::new(expected_build.to_owned()).context("parse expected release digest")?;
    let installed = installed_macos_triad_paths_with_activation(true)
        .ok()
        .flatten();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.request(MachineBrokerRequest::BrokerReadiness(Empty {})),
    )
    .await
    .context("authenticated Broker readiness timed out")
    .map_err(|error| enrich_broker_startup_failure(error, installed.as_ref()))?
    .context("request authenticated Broker readiness")
    .map_err(|error| enrich_broker_startup_failure(error, installed.as_ref()))?;
    let readiness = match response {
        MachineBrokerResponse::BrokerReadiness(readiness) => readiness,
        _ => bail!("Broker returned the wrong response to broker.readiness"),
    };
    if readiness.service_id.as_str() != "bloom-broker"
        || readiness.build_digest != expected_build
        || readiness.state != ReadinessState::Ready
    {
        bail!(
            "Broker/Signer triad is not ready on the exact installed build: service_id={}, observed_build={}, expected_build={}, state={:?}, conditions={}",
            readiness.service_id,
            readiness.build_digest,
            expected_build,
            readiness.state,
            serde_json::to_string(&readiness.conditions)
                .unwrap_or_else(|_| "[\"unreportable\"]".into())
        );
    }
    Ok(())
}

fn configured_broker_connection(
    _home: &HomeDir,
) -> Result<(
    bloom_machine_client::MachineBrokerClient,
    bloom_broker_api::ProvenanceCatalog,
)> {
    let allow_activating = std::env::var_os("BLOOM_ACTIVATION_HEALTH_ONLY").as_deref()
        == Some(std::ffi::OsStr::new("1"));
    // Daemon construction attaches this raw authenticated client to the exact
    // AuditLog instance it owns before any RPC can be dispatched.
    let broker = configured_raw_broker_client_with_activation(allow_activating)?;
    let installed = installed_macos_triad_paths_with_activation(allow_activating)?;
    let provenance_catalog = std::env::var_os("BLOOM_PROVENANCE_CATALOG")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            installed
                .as_ref()
                .map(|paths| paths.provenance_catalog.clone())
        })
        .unwrap_or_else(|| std::path::PathBuf::from("/etc/bloom/provenance-catalog.json"));
    #[cfg(feature = "triad-dev-harness")]
    let catalog = match std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT") {
        Some(root) => {
            bloom_machine_client::load_developer_provenance_catalog(root, &provenance_catalog)
        }
        None => bloom_machine_client::load_provenance_catalog(&provenance_catalog),
    }
    .context("load installer-owned provenance catalog")?;
    #[cfg(not(feature = "triad-dev-harness"))]
    let catalog = bloom_machine_client::load_provenance_catalog(provenance_catalog)
        .context("load installer-owned provenance catalog")?;
    Ok((broker, catalog))
}

#[derive(Clone)]
struct InstalledMacosTriadPaths {
    enrollment_state: String,
    broker_socket: PathBuf,
    machine_identity: PathBuf,
    edge_manifest: PathBuf,
    provenance_catalog: PathBuf,
    startup_status: PathBuf,
    broker_uid: u32,
    machine_broker_gid: u32,
}

fn installed_macos_triad_paths() -> Result<Option<InstalledMacosTriadPaths>> {
    installed_macos_triad_paths_with_activation(false)
}

#[cfg(any(target_os = "macos", test))]
fn enrollment_state_is_usable(state: &str, allow_activating: bool) -> bool {
    state == "active" || (allow_activating && state == "activating")
}

fn installed_macos_triad_paths_with_activation(
    allow_activating: bool,
) -> Result<Option<InstalledMacosTriadPaths>> {
    #[cfg(not(target_os = "macos"))]
    let _ = allow_activating;

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt as _;

        let uid = rustix::process::geteuid().as_raw();
        let enrollment = PathBuf::from(format!(
            "/Library/Application Support/BloomTriad/enrollments/{uid}.json"
        ));
        let metadata = match std::fs::symlink_metadata(&enrollment) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect installed Bloom enrollment"),
        };
        if !metadata.file_type().is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            bail!("installed Bloom enrollment has unsafe ownership or type");
        }
        let enrollment_value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&enrollment)?)
                .context("decode installed Bloom enrollment")?;
        if enrollment_value
            .get("schema")
            .and_then(serde_json::Value::as_str)
            != Some("bloom.macos-enrollment.1")
            || enrollment_value
                .get("login_uid")
                .and_then(serde_json::Value::as_u64)
                != Some(u64::from(uid))
        {
            bail!("installed Bloom enrollment identity does not match this login");
        }
        let state = enrollment_value
            .get("state")
            .and_then(serde_json::Value::as_str)
            .context("installed Bloom enrollment has no state")?;
        if !enrollment_state_is_usable(state, allow_activating) {
            bail!("installed Bloom enrollment is not active");
        }
        let broker_uid = u32::try_from(
            enrollment_value
                .get("broker_uid")
                .and_then(serde_json::Value::as_u64)
                .context("installed Bloom enrollment has no Broker UID")?,
        )
        .context("installed Bloom Broker UID is outside the platform range")?;
        let machine_broker_gid = u32::try_from(
            enrollment_value
                .get("machine_broker_gid")
                .and_then(serde_json::Value::as_u64)
                .context("installed Bloom enrollment has no Machine-Broker GID")?,
        )
        .context("installed Bloom Machine-Broker GID is outside the platform range")?;
        let config = PathBuf::from(format!(
            "/Library/Application Support/BloomTriad/config/{uid}"
        ));
        Ok(Some(InstalledMacosTriadPaths {
            enrollment_state: state.to_owned(),
            broker_socket: PathBuf::from(format!(
                "/private/var/run/bloom/{uid}/machine-broker/broker.sock"
            )),
            machine_identity: config.join("machine/identity.json"),
            edge_manifest: config.join("edge-manifest.json"),
            provenance_catalog: config.join("provenance-catalog.json"),
            startup_status: PathBuf::from(format!(
                "/private/var/run/bloom/{uid}/status/broker-startup.json"
            )),
            broker_uid,
            machine_broker_gid,
        }))
    }
    #[cfg(not(target_os = "macos"))]
    Ok(None)
}

fn enrich_broker_startup_failure(
    error: anyhow::Error,
    installed: Option<&InstalledMacosTriadPaths>,
) -> anyhow::Error {
    let Some(diagnostic) = installed.and_then(read_broker_startup_failure) else {
        return error;
    };
    anyhow::anyhow!("{diagnostic}; authenticated Broker readiness failed: {error:#}")
}

fn read_broker_startup_failure(paths: &InstalledMacosTriadPaths) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::symlink_metadata(&paths.startup_status).ok()?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != paths.broker_uid
        || metadata.gid() != paths.machine_broker_gid
        || metadata.mode() & 0o777 != 0o640
        || metadata.nlink() != 1
        || metadata.len() > 1024
    {
        return None;
    }
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&paths.startup_status).ok()?).ok()?;
    if value.as_object().map(serde_json::Map::len) != Some(6)
        || value.get("schema").and_then(serde_json::Value::as_str) != Some("bloom.broker-startup.1")
        || value.get("state").and_then(serde_json::Value::as_str) != Some("fatal")
        || value
            .get("observed_at_ms")
            .and_then(serde_json::Value::as_u64)
            .is_none()
    {
        return None;
    }
    let incident = value.get("incident").and_then(serde_json::Value::as_str)?;
    let address = value.get("address").and_then(serde_json::Value::as_str)?;
    let expected_message = match (incident, address) {
        ("ceremony_listeners_unavailable", "localhost:18734") => {
            "could not acquire both ceremony loopback listeners; see Broker service logs"
        }
        ("another_login_session", "127.0.0.1:18734") => {
            "another login session owns the Bloom ceremony listener"
        }
        ("foreign_or_unverifiable_process", "127.0.0.1:18734") => {
            "a foreign or unverifiable process owns the Bloom ceremony listener"
        }
        _ => return None,
    };
    if value.get("message").and_then(serde_json::Value::as_str) != Some(expected_message) {
        return None;
    }
    Some(format!("Bloom Broker startup failed: {expected_message}"))
}

#[cfg(test)]
mod broker_startup_failure_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    fn installed_paths(startup_status: PathBuf) -> InstalledMacosTriadPaths {
        let metadata = std::fs::symlink_metadata(
            startup_status
                .parent()
                .expect("startup status has a parent"),
        )
        .expect("status parent metadata");
        InstalledMacosTriadPaths {
            enrollment_state: "active".to_owned(),
            broker_socket: PathBuf::new(),
            machine_identity: PathBuf::new(),
            edge_manifest: PathBuf::new(),
            provenance_catalog: PathBuf::new(),
            startup_status,
            broker_uid: metadata.uid(),
            machine_broker_gid: metadata.gid(),
        }
    }

    #[test]
    fn machine_reports_only_an_exact_authenticated_startup_diagnostic() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("broker-startup.json");
        std::fs::write(
            &path,
            br#"{"schema":"bloom.broker-startup.1","state":"fatal","incident":"another_login_session","address":"127.0.0.1:18734","message":"another login session owns the Bloom ceremony listener","observed_at_ms":1}"#,
        )
        .expect("write startup diagnostic");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .expect("set startup diagnostic permissions");
        let installed = installed_paths(path.clone());

        assert_eq!(
            read_broker_startup_failure(&installed).as_deref(),
            Some(
                "Bloom Broker startup failed: another login session owns the Bloom ceremony listener"
            )
        );

        let mut failure = serde_json::json!({
            "schema": "bloom.broker-startup.1", "state": "fatal",
            "incident": "ceremony_listeners_unavailable", "address": "localhost:18734",
            "message": "could not acquire both ceremony loopback listeners; see Broker service logs",
            "observed_at_ms": 1
        });
        std::fs::write(&path, serde_json::to_vec(&failure).unwrap()).unwrap();
        assert_eq!(
            read_broker_startup_failure(&installed).as_deref(),
            Some(
                "Bloom Broker startup failed: could not acquire both ceremony loopback listeners; see Broker service logs"
            )
        );
        for address in ["127.0.0.1:18734", "[::1]:18734", "attacker.invalid:18734"] {
            failure["address"] = address.into();
            std::fs::write(&path, serde_json::to_vec(&failure).unwrap()).unwrap();
            assert!(read_broker_startup_failure(&installed).is_none());
        }
        failure["address"] = "localhost:18734".into();
        std::fs::write(&path, serde_json::to_vec(&failure).unwrap()).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("weaken startup diagnostic permissions");
        assert!(read_broker_startup_failure(&installed).is_none());
    }
}

fn build_write_daemon(home: HomeDir) -> Result<(Arc<HomeWritePermit>, Daemon)> {
    let permit = Arc::new(HomeWritePermit::acquire(&home)?);
    // Loading the authenticated edge is local and does not connect to Broker.
    // Production Machine must retain that application identity even while the
    // Broker process is down so its own audit journal never falls back to an
    // unsigned/best-effort mode.
    let daemon = match configured_broker_connection(&home) {
        Ok((broker, catalog)) => {
            Daemon::from_home_with_permit_and_broker(home, permit.clone(), broker, catalog)
                .context("build daemon")?
        }
        Err(error) => {
            #[cfg(debug_assertions)]
            {
                let _ = error;
                debug!(
                    error_kind = "broker_edge_unavailable",
                    "authenticated Broker edge absent; using key-free debug Machine composition"
                );
                Daemon::from_home_with_permit_without_broker_for_debug(home, permit.clone())
                    .context("build key-free debug daemon")?
            }
            #[cfg(not(debug_assertions))]
            {
                return Err(error).context("load authenticated Machine identity and Broker edge");
            }
        }
    };
    Ok((permit, daemon))
}

fn machine_audit_status(audit: &AuditLog) -> serde_json::Value {
    let (pending, pending_read_error) = match audit.pending_effect_correlations() {
        Ok(pending) => (pending, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    let degradation = audit
        .mutation_degradation()
        .or_else(|| pending_read_error.clone());
    let first_pending = pending.first().cloned();
    serde_json::json!({
        "service_id": "bloom-machine",
        "sequence": audit.sequence(),
        "head": audit.head_hash(),
        "mutation_degradation": degradation,
        "pending_effect_correlation": first_pending,
        "pending_effect_correlations": pending,
        "pending_effect_read_error": pending_read_error,
        "required_confirmation": first_pending.as_ref().map(|correlation| {
            serde_json::json!({
                "committed": format!("RECONCILE MACHINE AUDIT {correlation} AS COMMITTED"),
                "aborted": format!("RECONCILE MACHINE AUDIT {correlation} AS ABORTED"),
            })
        }),
    })
}

fn machine_audit_status_output(audit: &AuditLog) -> Result<String> {
    Ok(serde_json::to_string_pretty(&machine_audit_status(audit))?)
}

fn execute_audit_command(command: &AuditCmd, audit: &AuditLog) -> Result<String> {
    match command {
        AuditCmd::Status => machine_audit_status_output(audit),
        AuditCmd::Reconcile {
            correlation_id,
            outcome,
            confirm,
        } => Ok(serde_json::to_string_pretty(
            &audit.reconcile_pending_effect(correlation_id, outcome, confirm)?,
        )?),
    }
}

#[cfg(test)]
fn open_machine_audit_with_history(
    home: &HomeDir,
    identity: bloom_triad_local_transport::LocalIdentity,
    history_path: &Path,
) -> Result<AuditLog> {
    let (history, history_error) = match AuditLog::load_root_trusted_history(history_path) {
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
        &history,
    )
    .context("open signed Machine audit journal")?;
    if let Some(reason) = history_error {
        audit.latch_mutations(reason);
    }
    Ok(audit)
}

#[derive(Clone, Copy)]
enum CustodyInputShape {
    Bip39Mnemonic,
    RawPrivateKey,
    Named(&'static str),
}

impl CustodyInputShape {
    const fn expected_input_class(self) -> &'static str {
        match self {
            Self::Bip39Mnemonic => "bip39-mnemonic",
            Self::RawPrivateKey => "raw-wallet-import",
            Self::Named(value) => value,
        }
    }

    const fn wallet_seed_profile(self) -> Option<bloom_broker_api::WalletSeedProfile> {
        match self {
            Self::Bip39Mnemonic => Some(bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1),
            Self::RawPrivateKey => {
                Some(bloom_broker_api::WalletSeedProfile::ImportedSecp256k1Scalar)
            }
            Self::Named(_) => None,
        }
    }
}
// Keep all public custody bindings explicit at this shared launch seam.
#[allow(clippy::too_many_arguments)]
async fn launch_custody_ceremony(
    daemon: &Daemon,
    requested_name: &str,
    method: bloom_machine_client::CustodyPrepareMethod,
    ceremony_kind: bloom_broker_api::CeremonyKind,
    wallet_id: Option<bloom_broker_api::Token>,
    input: CustodyInputShape,
    legacy_migration: Option<LegacyMigrationLaunch>,
    local: bool,
) -> Result<String> {
    use rand::RngCore as _;
    use sha2::Digest as _;

    let home = &daemon.home;
    let client = daemon.machine_broker.as_ref().ok_or_else(|| {
        machine_error(
            MachineErrorKind::Unavailable,
            "custody requires the daemon-owned authenticated Broker edge",
        )
    })?;

    validate_wallet_name(requested_name).map_err(|error| {
        machine_error(
            MachineErrorKind::InvalidParams,
            format!("requested wallet name must be a safe single path segment: {error:#}"),
        )
    })?;
    let requested_wallet_id =
        bloom_broker_api::Token::new(requested_name.to_owned()).map_err(|error| {
            machine_error(
                MachineErrorKind::InvalidParams,
                format!("requested wallet name must be a protocol token: {error}"),
            )
        })?;
    let workflow = if legacy_migration.is_some() {
        "credential_migration"
    } else {
        match ceremony_kind {
            bloom_broker_api::CeremonyKind::WalletImport => "wallet_import",
            bloom_broker_api::CeremonyKind::CredentialReplace => "credential_rebind",
            bloom_broker_api::CeremonyKind::WalletDelete => "wallet_delete",
            _ => "wallet_custody",
        }
    };
    let (operation_id, exact_terms_digest, legacy_passkey_migration) =
        if let Some(migration) = &legacy_migration {
            (
                migration.operation_id.clone(),
                migration.exact_terms_digest.clone(),
                Some(migration.public_terms.clone()),
            )
        } else {
            let mut operation_bytes = [0_u8; 32];
            rand::thread_rng().fill_bytes(&mut operation_bytes);
            let operation_id = bloom_broker_api::OperationId::from_bytes(operation_bytes);
            let effective_wallet_id = wallet_id
                .clone()
                .unwrap_or_else(|| requested_wallet_id.clone());
            let reviewed_terms = serde_jcs::to_vec(&serde_json::json!({
                "ceremony_kind": ceremony_kind,
                "wallet_id": effective_wallet_id,
            }))
            .context("canonicalize custody launch terms")?;
            (
                operation_id,
                bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(reviewed_terms).into()),
                None,
            )
        };
    if let Some(migration) = &legacy_migration {
        daemon
            .wallet_projections
            .begin_legacy_migration(
                &migration.operation_id,
                &migration.public_terms.wallet_name,
                &migration.exact_terms_digest,
            )
            .await
            .map_err(anyhow::Error::new)
            .context("record pending legacy migration")?;
    }
    let response = client
        .prepare_custody(
            method,
            bloom_broker_api::CustodyPrepareRequest {
                surface_selection: if local {
                    bloom_broker_api::CeremonySurfaceSelection::Local
                } else {
                    bloom_broker_api::CeremonySurfaceSelection::Default
                },
                ceremony_kind,
                custody_operation_id: operation_id,
                wallet_id: legacy_passkey_migration
                    .is_none()
                    .then_some(requested_wallet_id)
                    .or(wallet_id),
                key_ref: None,
                exact_terms_digest,
                expected_input_class: bloom_broker_api::Token::new(input.expected_input_class())
                    .context("custody input class")?,
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration,
                wallet_seed_profile: input.wallet_seed_profile(),
                derivation_requests: Vec::new(),
                account_terms: None,
            },
        )
        .await
        .map_err(anyhow::Error::new)
        .context("prepare Broker custody ceremony")?;
    let prepared_operation_id = response.custody_operation_id.as_str().to_owned();
    emit_remote_preparation(workflow, Some(&prepared_operation_id));
    let local_result = (|| {
        let projection = bloom_machine_client::CeremonyProjection::from_custody_prepare(
            &response,
            current_unix_ms(),
        )
        .map_err(anyhow::Error::new)
        .context("construct Machine custody projection")?;
        let projection_path = persist_ceremony_projection(home, &projection)?;
        Ok(format!(
            "operation_id: {}\nceremony_kind: {:?}\nceremony_url: {}\nceremony_expires_at_ms: {}\nprojection: {}\n",
            response.custody_operation_id,
            response.ceremony_kind,
            response.ceremony_url,
            response.ceremony_expires_at_ms.get(),
            projection_path.display(),
        ))
    })();
    finish_remote_preparation(workflow, Some(&prepared_operation_id), local_result)
}

async fn launch_account_retirement(
    daemon: &Daemon,
    wallet_id: &bloom_broker_api::Token,
    fingerprint: &str,
) -> Result<String> {
    use bloom_broker_api::{AccountLifecycleState, AccountTerms};
    use rand::RngCore as _;

    let projection = daemon
        .wallet_projections
        .get_wallet(wallet_id)
        .await
        .map_err(machine_wallet_lookup_error)?;
    let client = daemon.broker_client().ok_or_else(|| {
        machine_error(
            MachineErrorKind::Unavailable,
            "custody requires the authenticated Machine-to-Broker edge",
        )
    })?;
    let accounts = client
        .wallet_accounts(wallet_id.clone())
        .await
        .map_err(machine_wallet_lookup_error)?;
    let account = accounts
        .accounts
        .into_iter()
        .find(|account| {
            account.lifecycle == AccountLifecycleState::Active
                && account.public_key_fingerprint.as_str() == fingerprint
        })
        .ok_or_else(|| {
            machine_error(
                MachineErrorKind::InvalidParams,
                format!(
                    "wallet '{}' has no active derived account with fingerprint '{fingerprint}'",
                    wallet_id.as_str()
                ),
            )
        })?;

    let mut operation_bytes = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut operation_bytes);
    let operation_id = bloom_broker_api::OperationId::from_bytes(operation_bytes);
    let expires_at_ms = current_unix_ms().saturating_add(30 * 60 * 1_000);
    let terms = AccountTerms {
        schema: bloom_broker_api::Token::new("bloom.account_terms.v1")
            .map_err(|error| machine_error(MachineErrorKind::InvalidParams, error.to_string()))?,
        wallet_id: wallet_id.clone(),
        seed_profile: accounts.seed_profile,
        derivations: Vec::new(),
        retire_key_fingerprint: Some(account.public_key_fingerprint.clone()),
        path_template: account.derivation_profile.path_template().to_owned(),
        key_spec: account.derivation_profile.key_spec(),
        allowed_crypto_suites: account.derivation_profile.frozen_crypto_suites().to_vec(),
        policy_version: projection.wallet.policy_version.clone(),
        revocation_epoch: projection.wallet.wallet_revocation_epoch.clone(),
        replay_id: operation_id.clone(),
        expires_at_ms: bloom_broker_api::DecimalU64::new(expires_at_ms),
        audit_purpose: bloom_broker_api::Token::new("retire-derived-account")
            .map_err(|error| machine_error(MachineErrorKind::InvalidParams, error.to_string()))?,
    };
    let exact_terms_digest = terms.request_digest().map_err(anyhow::Error::new)?;
    let response = client
        .account_retire(bloom_broker_api::CustodyPrepareRequest {
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            ceremony_kind: bloom_broker_api::CeremonyKind::AccountRetire,
            custody_operation_id: operation_id,
            wallet_id: Some(wallet_id.clone()),
            key_ref: Some(account.key_ref),
            exact_terms_digest,
            expected_input_class: bloom_broker_api::Token::new("generic-custody-v1")
                .context("custody input class")?,
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: Vec::new(),
            account_terms: Some(terms),
        })
        .await
        .map_err(anyhow::Error::new)
        .context("prepare Broker account retirement ceremony")?;
    let projection = bloom_machine_client::CeremonyProjection::from_custody_prepare(
        &response,
        current_unix_ms(),
    )
    .map_err(anyhow::Error::new)
    .context("construct Machine custody projection")?;
    let projection_path = persist_ceremony_projection(&daemon.home, &projection)?;
    Ok(format!(
        "operation_id: {}\nceremony_kind: {:?}\nceremony_url: {}\nceremony_expires_at_ms: {}\nprojection: {}\n",
        response.custody_operation_id,
        response.ceremony_kind,
        response.ceremony_url,
        response.ceremony_expires_at_ms.get(),
        projection_path.display(),
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletRegistrationLaunchProjection {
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

/// Starts a passkey enrollment through `/wallets/<name>/passkeys/new`, the
/// same path the mount uses, so a CLI-started enrollment is listed under
/// `enrollments/`, cancellable there, durable before Broker is asked, and
/// reused by a retry instead of starting another.
async fn launch_passkey_enrollment_via_vfs(
    vfs: &bloom_vfs::Vfs,
    name: &str,
    local: bool,
    remote: bool,
) -> Result<String> {
    validate_wallet_name(name).context("wallet name must be a safe path segment")?;
    let surface: &[u8] = if local {
        b"local"
    } else if remote {
        b"remote"
    } else {
        b""
    };
    let passkeys = format!("/wallets/{name}/passkeys");
    bloom_vfs::Handler::write(
        vfs,
        &bloom_vfs::VfsPath::parse(&format!("{passkeys}/new"))?,
        surface,
    )
    .await?;
    let read_status = |operation: String| {
        let path = format!("{passkeys}/enrollments/{operation}/status.json");
        async move {
            let projection: serde_json::Value = serde_json::from_slice(
                &bloom_vfs::Handler::read(vfs, &bloom_vfs::VfsPath::parse(&path)?).await?,
            )
            .context("decode mounted passkey enrollment projection")?;
            anyhow::Ok((operation, path, projection))
        }
    };
    let latest = bloom_vfs::Handler::lookup(
        vfs,
        &bloom_vfs::VfsPath::parse(&format!("{passkeys}/latest"))?,
    )
    .await?;
    let latest = latest
        .link_target
        .as_deref()
        .and_then(|target| target.strip_prefix("enrollments/"))
        .ok_or_else(|| {
            machine_error(
                MachineErrorKind::Internal,
                "mounted passkey enrollment did not link its latest enrollment",
            )
        })?
        .to_owned();
    let wanted = std::str::from_utf8(surface).unwrap_or_default();
    let matches = |projection: &serde_json::Value| {
        wanted.is_empty()
            || projection
                .get("destination")
                .and_then(serde_json::Value::as_str)
                == Some(wanted)
    };
    let mut selected = read_status(latest).await?;
    // Another writer may have selected a different surface after this write;
    // report the live enrollment on the surface this command asked for.
    if !matches(&selected.2) {
        let entries = bloom_vfs::Handler::list(
            vfs,
            &bloom_vfs::VfsPath::parse(&format!("{passkeys}/enrollments"))?,
        )
        .await?;
        let mut found = None;
        for entry in entries {
            let candidate = read_status(entry.name).await?;
            if matches(&candidate.2)
                && candidate
                    .2
                    .get("ceremony_state")
                    .and_then(serde_json::Value::as_str)
                    == Some("AWAITING_USER")
                && candidate
                    .2
                    .get("ceremony_url")
                    .is_some_and(|url| url.is_string())
            {
                found = Some(candidate);
                break;
            }
        }
        selected = found.ok_or_else(|| {
            machine_error(
                MachineErrorKind::Internal,
                "no live passkey enrollment on the requested surface; read passkeys/enrollments",
            )
        })?;
    }
    let (operation, projection_path, projection) = selected;
    let field = |key: &str| projection.get(key).and_then(serde_json::Value::as_str);
    let ceremony_url = field("ceremony_url").ok_or_else(|| {
        machine_error(
            MachineErrorKind::Internal,
            "mounted passkey enrollment has no live link; read its status",
        )
    })?;
    let expires = projection
        .get("ceremony_expires_at_ms")
        .and_then(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .or_else(|| value.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_default();
    emit_remote_preparation("credential_add", Some(&operation));
    Ok(format!(
        "operation_id: {operation}\nceremony_url: {ceremony_url}\nceremony_expires_at_ms: {expires}\nprojection: {projection_path}\n",
    ))
}

async fn launch_wallet_registration_via_vfs(
    vfs: &bloom_vfs::Vfs,
    requested_name: &str,
    local: bool,
) -> Result<String> {
    validate_wallet_name(requested_name).map_err(|error| {
        machine_error(
            MachineErrorKind::InvalidParams,
            format!("requested wallet name must be a safe single path segment: {error:#}"),
        )
    })?;
    let write_path = bloom_vfs::VfsPath::parse("/wallets/new")?;
    let request = if local {
        serde_json::to_vec(
            &serde_json::json!({"name": requested_name, "surface_selection": "local"}),
        )?
    } else {
        requested_name.as_bytes().to_vec()
    };
    bloom_vfs::Handler::write(vfs, &write_path, &request).await?;

    let projection_path = format!("/wallets/registrations/{requested_name}/status.json");
    let projection_path_parsed = bloom_vfs::VfsPath::parse(&projection_path)?;
    let projection: WalletRegistrationLaunchProjection =
        serde_json::from_slice(&bloom_vfs::Handler::read(vfs, &projection_path_parsed).await?)
            .context("decode mounted wallet registration projection")?;
    let _ = &projection.signer_contribution_digest;
    if (projection.surface_selection == bloom_broker_api::CeremonySurfaceSelection::Local) != local
        || projection.schema != "bloom.machine-wallet-registration-projection.1"
        || projection.requested_name != requested_name
        || projection.ceremony_kind != bloom_broker_api::CeremonyKind::WalletRegistration
        || projection.ceremony_state != bloom_broker_api::CeremonyState::AwaitingUser
    {
        return Err(machine_error(
            MachineErrorKind::Internal,
            "mounted wallet registration returned a mismatched or non-actionable projection",
        )
        .into());
    }
    let ceremony_url = projection.ceremony_url.ok_or_else(|| {
        machine_error(
            MachineErrorKind::Internal,
            "mounted wallet registration omitted its ceremony URL",
        )
    })?;
    let ceremony_expires_at_ms = projection.ceremony_expires_at_ms.ok_or_else(|| {
        machine_error(
            MachineErrorKind::Internal,
            "mounted wallet registration omitted its ceremony expiry",
        )
    })?;
    Ok(format!(
        "operation_id: {}\nceremony_kind: {:?}\nceremony_url: {}\nceremony_expires_at_ms: {}\nprojection: {}\n",
        projection.operation_id,
        projection.ceremony_kind,
        ceremony_url,
        ceremony_expires_at_ms.get(),
        projection_path,
    ))
}

#[derive(Clone)]
struct LegacyMigrationLaunch {
    operation_id: bloom_broker_api::OperationId,
    exact_terms_digest: bloom_broker_api::Digest32,
    public_terms: bloom_broker_api::LegacyPasskeyMigrationPublic,
}

#[derive(Clone)]
struct DaemonMachineCommands {
    home: HomeDir,
    endpoint: ResolvedEndpoint,
    daemon: Daemon,
}

#[derive(Clone)]
struct ActivationHealthMachineCommands {
    broker: bloom_machine_client::MachineBrokerClient,
}

impl MachineCommandService for ActivationHealthMachineCommands {
    fn execute(&self, command: MachineCommand) -> MachineCommandFuture<'_> {
        Box::pin(async move {
            let MachineCommand::TriadHealth { expected_build } = command else {
                return Err(machine_error(
                    MachineErrorKind::PermissionDenied,
                    "activation health endpoint only accepts triad health checks",
                ));
            };
            installed_triad_health_check(&self.broker, &expected_build)
                .await
                .map_err(machine_error_from_anyhow)?;
            Ok(MachineCommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            })
        })
    }
}

fn activation_health_only() -> Result<bool> {
    if std::env::var_os("BLOOM_ACTIVATION_HEALTH_ONLY").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return Ok(false);
    }
    Ok(installed_macos_triad_paths_with_activation(true)?
        .is_some_and(|installed| installed.enrollment_state == "activating"))
}

async fn serve_activation_health(home: &HomeDir, endpoint: Option<&str>) -> Result<()> {
    let endpoint = resolve_server_endpoint(home, endpoint).context("resolve serve endpoint")?;
    let socket = endpoint.socket;
    let broker = configured_raw_broker_client_with_activation(true)?;
    let _audit = bloom_daemon::attach_machine_authority_journal(home, &broker)
        .context("attach authenticated Machine authority journal")?;
    let server = IpcServer::new(bloom_vfs::Vfs::new(), env!("CARGO_PKG_VERSION"), vec![])
        .with_machine_commands(Arc::new(ActivationHealthMachineCommands { broker }))
        .activation_health_only()
        .with_ready_callback(Arc::new(emit_machine_ready));
    let shutdown_server = server.clone();
    let shutdown = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm =
                signal(SignalKind::terminate()).expect("SIGTERM handler registration failed");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        shutdown_server.trigger_shutdown();
    });
    let result = server.serve(&socket).await.context("ipc serve");
    shutdown.abort();
    result
}

impl MachineCommandService for DaemonMachineCommands {
    fn execute(&self, command: MachineCommand) -> MachineCommandFuture<'_> {
        Box::pin(async move {
            let (workflow, operation_id, class) = machine_command_event_fields(&command);
            match class {
                MachineCommandEventClass::DurableMutation => {
                    emit_machine_mutation(workflow, operation_id.as_deref(), "started");
                }
                MachineCommandEventClass::Prepared | MachineCommandEventClass::RemotePrepared => {
                    info!(
                        event = "machine.workflow_transition",
                        workflow,
                        operation_id = operation_id.as_deref().unwrap_or(""),
                        state = "started"
                    )
                }
                MachineCommandEventClass::Read => {}
            }
            let continue_wallet = match &command {
                MachineCommand::WalletCustody {
                    name,
                    kind: MachineCustodyKind::New,
                    ..
                } => Some(name.clone()),
                _ => None,
            };
            let mut result = execute_machine_command(&self.home, &self.daemon, command).await;
            if let (Some(wallet), Ok(output)) = (continue_wallet, &mut result)
                && output.exit_code == 0
                && browser_onboarding::attach_wallet_continue(
                    self.home.clone(),
                    self.endpoint.clone(),
                    wallet,
                    &mut output.stdout,
                )
                .await
                .is_err()
            {
                // Creation already succeeded. A UI-link failure must not invite
                // the caller to repeat the wallet registration operation.
                output
                    .stderr
                    .push_str("Continue setup with `bloom onboard`.\n");
            }
            match class {
                MachineCommandEventClass::DurableMutation => {
                    emit_machine_mutation_rejection_if_needed(
                        workflow,
                        operation_id.as_deref(),
                        &result,
                    );
                }
                MachineCommandEventClass::Prepared => info!(
                    event = "machine.workflow_transition",
                    workflow,
                    operation_id = operation_id.as_deref().unwrap_or(""),
                    state = if result.is_ok() {
                        "prepared"
                    } else {
                        "rejected"
                    }
                ),
                MachineCommandEventClass::RemotePrepared => {
                    emit_machine_preparation_rejection_if_needed(
                        workflow,
                        operation_id.as_deref(),
                        &result,
                    );
                }
                MachineCommandEventClass::Read => debug!(
                    event = "machine.command_outcome",
                    workflow,
                    operation_id = operation_id.as_deref().unwrap_or(""),
                    outcome = if result.is_ok() { "read" } else { "rejected" }
                ),
            }
            result.map_err(machine_error_from_anyhow)
        })
    }
}

fn emit_machine_preparation_rejection_if_needed<T>(
    workflow: &str,
    operation_id: Option<&str>,
    result: &Result<T>,
) {
    let Some(error) = result.as_ref().err() else {
        return;
    };
    if !error.is::<RemotePreparationCompleted>() {
        info!(
            event = "machine.workflow_transition",
            workflow,
            operation_id = operation_id.unwrap_or(""),
            state = "rejected"
        );
    }
}

fn emit_machine_mutation_rejection_if_needed<T>(
    workflow: &str,
    operation_id: Option<&str>,
    result: &Result<T>,
) {
    let Some(error) = result.as_ref().err() else {
        return;
    };
    let remote_commit_recorded = error.is::<RemoteMutationCommitted>();
    if !remote_commit_recorded {
        emit_machine_mutation(workflow, operation_id, "rejected");
    }
}

fn emit_machine_mutation(workflow: &str, operation_id: Option<&str>, state: &str) {
    info!(
        event = "machine.durable_mutation",
        workflow,
        operation_id = operation_id.unwrap_or(""),
        state
    );
}

fn emit_machine_ready() {
    info!(event = "service.ready", listener_kind = "unix");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MachineCommandEventClass {
    Read,
    Prepared,
    RemotePrepared,
    DurableMutation,
}

fn machine_command_event_fields(
    command: &MachineCommand,
) -> (&'static str, Option<String>, MachineCommandEventClass) {
    match command {
        MachineCommand::AuditReconcile { correlation_id, .. } => (
            "audit_reconcile",
            Some(correlation_id.clone()),
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::WalletCustody { kind, .. } => (
            match kind {
                MachineCustodyKind::New => "wallet_registration",
                MachineCustodyKind::Import => "wallet_import",
                MachineCustodyKind::ImportRawPrivateKey => "wallet_import_raw_private_key",
                MachineCustodyKind::Rebind => "credential_rebind",
                MachineCustodyKind::Delete => "wallet_delete",
            },
            None,
            if matches!(kind, MachineCustodyKind::New) {
                MachineCommandEventClass::Prepared
            } else {
                MachineCommandEventClass::RemotePrepared
            },
        ),
        MachineCommand::WalletAddPasskey { .. } => (
            "credential_add",
            None,
            MachineCommandEventClass::RemotePrepared,
        ),
        MachineCommand::WalletMigrate { .. } => (
            "credential_migration",
            None,
            MachineCommandEventClass::RemotePrepared,
        ),
        MachineCommand::WalletPolicyPrepare { .. } => {
            ("policy_update", None, MachineCommandEventClass::Prepared)
        }
        MachineCommand::WalletPolicyCommit { operation_id } => (
            "policy_update",
            Some(operation_id.clone()),
            MachineCommandEventClass::DurableMutation,
        ),
        // A waiting command's poll after its ceremony is announced proposes
        // nothing, so it is logged as a read, not every two seconds.
        MachineCommand::WalletDefaultPolicy { observe_only, .. } => (
            "default_policy",
            None,
            if *observe_only {
                MachineCommandEventClass::Read
            } else {
                MachineCommandEventClass::Prepared
            },
        ),
        MachineCommand::OnboardingSetup { .. } => (
            "onboarding_setup",
            None,
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::OnboardingPetals => {
            ("onboarding_petals", None, MachineCommandEventClass::Read)
        }
        MachineCommand::PersonaPreferencesSet { .. } => (
            "persona_preferences_set",
            None,
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::PersonaSessionPrepare { proposal } => (
            "persona_session_prepare",
            Some(proposal.prepare_operation_id.as_str().to_owned()),
            MachineCommandEventClass::Prepared,
        ),
        MachineCommand::PersonaSessionActivateConfigured { .. } => (
            "persona_session_activate",
            None,
            MachineCommandEventClass::Prepared,
        ),
        MachineCommand::PersonaSessions { .. } => {
            ("persona_sessions", None, MachineCommandEventClass::Read)
        }
        MachineCommand::PersonaSessionsRearm { .. } => (
            "persona_sessions_rearm",
            None,
            MachineCommandEventClass::Prepared,
        ),
        MachineCommand::PersonaSessionsStop { .. } => (
            "persona_sessions_stop",
            None,
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::WalletOutboxCancel { id, .. } => (
            "wallet_outbox_cancel",
            Some(id.clone()),
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::WalletOutboxReplace { id, .. } => (
            "wallet_outbox_replace",
            Some(id.clone()),
            MachineCommandEventClass::DurableMutation,
        ),
        MachineCommand::Ceremony {
            action,
            operation_id,
        } => (
            "ceremony",
            Some(operation_id.clone()),
            if matches!(action, MachineCeremonyAction::Cancel) {
                MachineCommandEventClass::DurableMutation
            } else {
                MachineCommandEventClass::Read
            },
        ),
        MachineCommand::Operation {
            action,
            operation_id,
        } => (
            "operation",
            Some(operation_id.clone()),
            if matches!(action, MachineOperationAction::Cancel) {
                MachineCommandEventClass::DurableMutation
            } else {
                MachineCommandEventClass::Read
            },
        ),
        _ => ("read", None, MachineCommandEventClass::Read),
    }
}

fn machine_error_from_anyhow(error: anyhow::Error) -> MachineError {
    let message = format!("{error:#}");
    for cause in error.chain() {
        if let Some(error) = cause.downcast_ref::<MachineError>() {
            return MachineError::new(error.kind, error.code.clone(), message);
        }
        if let Some(error) = cause.downcast_ref::<bloom_broker_api::ProtocolError>() {
            return machine_error_from_protocol(error, message);
        }
        if let Some(error) = cause.downcast_ref::<bloom_vfs::HandlerError>() {
            return machine_error_from_handler(error, message);
        }
        if cause.downcast_ref::<bloom_vfs::path::PathError>().is_some() {
            return machine_error(MachineErrorKind::InvalidParams, message);
        }
        if let Some(error) = cause.downcast_ref::<std::io::Error>() {
            return machine_error_from_io(error, message);
        }
    }
    machine_error(MachineErrorKind::Internal, message)
}

fn machine_error_from_protocol(
    error: &bloom_broker_api::ProtocolError,
    message: String,
) -> MachineError {
    use bloom_broker_api::ProtocolErrorCode as Code;
    let kind = match error.code {
        Code::MalformedFrame
        | Code::LimitExceededFrame
        | Code::UnknownField
        | Code::UnknownMethod
        | Code::UnsupportedVersion
        | Code::BackendInvalidRequest => MachineErrorKind::InvalidParams,
        Code::ApprovalNotFound => MachineErrorKind::NotFound,
        Code::OperationIdConflict | Code::PolicyBaselineStale | Code::CeremonyReplay => {
            MachineErrorKind::Conflict
        }
        Code::ServiceUnavailable
        | Code::AssuranceUnavailable
        | Code::ClockUntrusted
        | Code::ClockRollback
        | Code::BackendUnsupported => MachineErrorKind::Unavailable,
        Code::AmbiguousProviderEffect => MachineErrorKind::Internal,
        Code::UnauthenticatedPeer
        | Code::AssetUnsupported
        | Code::EffectsUnsupported
        | Code::PoolInactive
        | Code::ApprovalExpired
        | Code::ApprovalRevoked
        | Code::ApprovalRearmRequired
        | Code::RevocationEpochUnreconciled
        | Code::SelectorMismatch
        | Code::SuiteNotAllowed
        | Code::KeyrefMismatch
        | Code::LimitExceededOperations
        | Code::LimitExceededSignatures
        | Code::LimitExceededValue
        | Code::LimitExceededRate
        | Code::SignerRateBackstopDenied
        | Code::ClaimInvalid
        | Code::ProvenanceMismatch
        | Code::CeremonyRateLimited
        | Code::CeremonyKindMismatch
        | Code::QuotaExceeded => MachineErrorKind::PermissionDenied,
    };
    machine_error(kind, message)
}

fn machine_wallet_lookup_error(error: bloom_broker_api::ProtocolError) -> MachineError {
    use bloom_broker_api::ProtocolErrorCode as Code;
    let message = error.to_string();
    match error.code {
        // The projection reader currently uses BackendInvalidRequest for a
        // well-formed wallet identifier absent from the authoritative list.
        // At this operation boundary that is a missing resource, not malformed
        // command input.
        Code::BackendInvalidRequest => machine_error(MachineErrorKind::NotFound, message),
        _ => machine_error_from_protocol(&error, message),
    }
}

fn machine_error_from_handler(error: &bloom_vfs::HandlerError, message: String) -> MachineError {
    let kind = match error {
        bloom_vfs::HandlerError::NotFound(_) => MachineErrorKind::NotFound,
        bloom_vfs::HandlerError::PermissionDenied
        | bloom_vfs::HandlerError::Denied(_)
        | bloom_vfs::HandlerError::OperationNotPermitted
        | bloom_vfs::HandlerError::Refused(_)
        | bloom_vfs::HandlerError::ApprovalPending(_) => MachineErrorKind::PermissionDenied,
        bloom_vfs::HandlerError::Invalid(_)
        | bloom_vfs::HandlerError::NotADir(_)
        | bloom_vfs::HandlerError::NotAFile(_)
        | bloom_vfs::HandlerError::Unsupported(_) => MachineErrorKind::InvalidParams,
        bloom_vfs::HandlerError::Backend(_) => MachineErrorKind::Internal,
        bloom_vfs::HandlerError::Io(error) => return machine_error_from_io(error, message),
    };
    machine_error(kind, message)
}

fn machine_error_from_io(error: &std::io::Error, message: String) -> MachineError {
    let kind = match error.kind() {
        std::io::ErrorKind::NotFound => MachineErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => MachineErrorKind::PermissionDenied,
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::WouldBlock => {
            MachineErrorKind::Conflict
        }
        std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::NotConnected
        | std::io::ErrorKind::TimedOut
        | std::io::ErrorKind::BrokenPipe => MachineErrorKind::Unavailable,
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
            MachineErrorKind::InvalidParams
        }
        _ => MachineErrorKind::Internal,
    };
    machine_error(kind, message)
}

fn machine_error(kind: MachineErrorKind, message: impl Into<String>) -> MachineError {
    let code = match kind {
        MachineErrorKind::InvalidParams => "INVALID_ARGUMENT",
        MachineErrorKind::PermissionDenied => "PERMISSION_DENIED",
        MachineErrorKind::Unavailable => "UNAVAILABLE",
        MachineErrorKind::Conflict => "CONFLICT",
        MachineErrorKind::NotFound => "NOT_FOUND",
        MachineErrorKind::Internal => "INTERNAL",
    };
    MachineError::new(kind, code, message)
}

async fn execute_machine_command(
    home: &HomeDir,
    daemon: &Daemon,
    command: MachineCommand,
) -> Result<MachineCommandOutput> {
    if !matches!(&command, MachineCommand::TriadHealth { .. }) {
        let _ = installed_macos_triad_paths()?;
    }
    let machine_broker = || {
        daemon.machine_broker.as_ref().ok_or_else(|| {
            machine_error(
                MachineErrorKind::Unavailable,
                "Machine command requires the daemon-owned authenticated Broker edge",
            )
        })
    };
    let output = match command {
        MachineCommand::TriadHealth { expected_build } => {
            installed_triad_health_check(machine_broker()?, &expected_build).await?;
            String::new()
        }
        MachineCommand::Status => {
            let wallets = match daemon.wallet_projections.list_wallets().await {
                Ok(wallets) => Some(wallets),
                Err(error)
                    if error.code == bloom_broker_api::ProtocolErrorCode::ServiceUnavailable =>
                {
                    None
                }
                Err(error) => return Err(error.into()),
            };
            let mut output = format!(
                "version: {}\nhome: {}\nchains: {:?}\ndefault_chain: {}\ndefault_wallet: {}\ntry: bloom vfs ls /\n",
                env!("CARGO_PKG_VERSION"),
                home.root().display(),
                daemon.chains.list_names(),
                daemon.config.default_chain,
                daemon.config.default_wallet.as_deref().unwrap_or("<none>"),
            );
            match wallets {
                Some(wallets) if wallets.is_empty() => output.push_str("no wallets yet — create one with bloom wallet new main\n"),
                Some(_) => output.push_str("deposit: bloom wallet address <wallet> --qr\nagent workflow: browse the mounted VFS or use bloom vfs cat/ls/write\n"),
                None => output.push_str("wallets: unavailable (Broker offline and no cached public projection)\n"),
            }
            let mut stderr = String::new();
            let checker =
                bloom_update::UpdateChecker::new(env!("CARGO_PKG_VERSION"), home.cache_dir())?;
            if let Some(snapshot) = checker.quick_check_cached() {
                let latest = snapshot.latest.as_deref().unwrap_or("?");
                let available = match snapshot.available() {
                    bloom_update::UpdateAvailable::OutOfDate => "out_of_date",
                    bloom_update::UpdateAvailable::UpToDate => "up_to_date",
                    bloom_update::UpdateAvailable::Unknown => "unknown",
                };
                output.push_str(&format!(
                    "latest_release: {latest}\nupdate_available: {available}\n"
                ));
                if matches!(
                    snapshot.available(),
                    bloom_update::UpdateAvailable::OutOfDate
                ) {
                    let latest_display = latest.strip_prefix('v').unwrap_or(latest);
                    stderr.push_str(&format!(
                        "hint: bloom v{latest_display} is available (you have v{}); see /status/update\n",
                        env!("CARGO_PKG_VERSION")
                    ));
                }
            }
            return Ok(MachineCommandOutput {
                stdout: output,
                stderr,
                exit_code: 0,
            });
        }
        MachineCommand::AuditStatus => {
            format!("{}\n", machine_audit_status_output(daemon.audit.as_ref())?)
        }
        MachineCommand::AuditReconcile {
            correlation_id,
            outcome,
            confirm,
        } => {
            let output = execute_audit_command(
                &AuditCmd::Reconcile {
                    correlation_id: correlation_id.clone(),
                    outcome,
                    confirm,
                },
                daemon.audit.as_ref(),
            )?;
            emit_machine_mutation("audit_reconcile", Some(&correlation_id), "committed");
            format!("{output}\n")
        }
        MachineCommand::DeploymentRpc {
            wallet,
            chain,
            method,
            params,
        } => serde_json::to_string(
            &daemon
                .deployment_rpc(&wallet, &chain, &method, params)
                .await,
        )?,
        MachineCommand::WalletList => {
            let mut output = String::new();
            for projection in daemon.wallet_projections.list_wallets().await? {
                output.push_str(&format!(
                    "{}\t{}\t{}\n",
                    projection.wallet.wallet_id,
                    projection.primary_address()?,
                    projection.wallet.wallet_kind
                ));
            }
            output
        }
        MachineCommand::WalletProjection { name } => {
            let wallet_id = bloom_broker_api::Token::new(name)?;
            let projection = daemon
                .wallet_projections
                .get_wallet(&wallet_id)
                .await
                .map_err(machine_wallet_lookup_error)?;
            format!("{}\n", serde_json::to_string_pretty(&projection)?)
        }
        MachineCommand::WalletAccounts { name } => {
            let wallet_id = bloom_broker_api::Token::new(name)?;
            let client = daemon.broker_client().ok_or_else(|| {
                machine_error(
                    MachineErrorKind::Unavailable,
                    "wallet accounts requires the authenticated Machine-to-Broker edge",
                )
            })?;
            let accounts = client
                .wallet_accounts(wallet_id)
                .await
                .map_err(machine_wallet_lookup_error)?;
            // Each row carries the number its path encodes, so a reader
            // never re-derives the mapping; paths outside the default
            // mapping print `null`.
            String::from_utf8(bloom_vfs::handlers::accounts_json_with_numbers(
                &accounts, None,
            )?)?
        }
        MachineCommand::WalletAccountRetire { name, fingerprint } => {
            let wallet_id = bloom_broker_api::Token::new(name)?;
            launch_account_retirement(daemon, &wallet_id, &fingerprint).await?
        }
        MachineCommand::WalletAddress {
            name,
            profile,
            fingerprint,
        } => {
            let wallet_id = bloom_broker_api::Token::new(name)?;
            if let Some(profile) = profile {
                let derivation_profile = match profile.as_str() {
                    "evm" | "bip44-evm-secp256k1-v1" => {
                        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
                    }
                    "solana" | "bip44-solana-slip10-ed25519-v1" => {
                        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1
                    }
                    other => {
                        return Err(machine_error(
                            MachineErrorKind::InvalidParams,
                            format!(
                                "unknown wallet address profile '{other}'; expected evm or solana"
                            ),
                        )
                        .into());
                    }
                };
                let client = daemon.broker_client().ok_or_else(|| {
                    machine_error(
                        MachineErrorKind::Unavailable,
                        "wallet address requires the authenticated Machine-to-Broker edge",
                    )
                })?;
                let accounts = client
                    .wallet_accounts(wallet_id.clone())
                    .await
                    .map_err(machine_wallet_lookup_error)?;
                let active = bloom_solana_tx::account::active_accounts(
                    &accounts.accounts,
                    derivation_profile,
                );
                let account = bloom_solana_tx::account::select(
                    wallet_id.as_str(),
                    &active,
                    fingerprint.as_deref(),
                )
                .map_err(|error| match error {
                    bloom_solana_tx::AccountSelectionError::None { .. } => machine_error(
                        MachineErrorKind::NotFound,
                        format!(
                            "wallet '{}' has no active {profile} account; only BIP-39 wallets have derived accounts",
                            wallet_id.as_str(),
                        ),
                    ),
                    bloom_solana_tx::AccountSelectionError::NoMatch { .. } => {
                        machine_error(MachineErrorKind::NotFound, error.to_string())
                    }
                    other => machine_error(MachineErrorKind::InvalidParams, other.to_string()),
                })?;
                let projection = account.chain_projections.first().ok_or_else(|| {
                    machine_error(
                        MachineErrorKind::NotFound,
                        format!(
                            "wallet '{}' has an active {profile} key but Broker returned no chain address projection",
                            wallet_id.as_str()
                        ),
                    )
                })?;
                projection.address.clone()
            } else {
                let projection = daemon
                    .wallet_projections
                    .get_wallet(&wallet_id)
                    .await
                    .map_err(machine_wallet_lookup_error)?;
                let address: alloy::primitives::Address = projection.primary_address()?.parse()?;
                bloom_proto::checksum_address(&address)
            }
        }
        MachineCommand::WalletUnlock { name } => {
            return Err(machine_error(
                MachineErrorKind::PermissionDenied,
                format!(
                    "wallet unlock for '{}' is fail-closed: §17.1 defines wallet.unlock_prepare but §13.1 has no wallet_unlock ceremony_kind",
                    name
                ),
            )
            .into());
        }
        MachineCommand::WalletCustody { name, kind, local } => {
            validate_wallet_name(&name).map_err(|error| {
                machine_error(
                    MachineErrorKind::InvalidParams,
                    format!("requested wallet name must be a safe single path segment: {error:#}"),
                )
            })?;
            // `/wallets` lists control entries under these names, so a wallet
            // created with one would be hidden. Registration refuses them in
            // the VFS; import creates a wallet here.
            if matches!(
                kind,
                MachineCustodyKind::Import | MachineCustodyKind::ImportRawPrivateKey
            ) && bloom_vfs::handlers::wallets::is_wallet_control_entry(name.as_str())
            {
                return Err(machine_error(
                    MachineErrorKind::InvalidParams,
                    format!("'{name}' is reserved for a /wallets control entry; choose another wallet name"),
                )
                .into());
            }
            if kind == MachineCustodyKind::New {
                launch_wallet_registration_via_vfs(&daemon.vfs, &name, local).await?
            } else {
                let (method, ceremony_kind, wallet_id, input) = match kind {
                    MachineCustodyKind::New => {
                        unreachable!("wallet registration uses the VFS adapter")
                    }
                    MachineCustodyKind::Import => (
                        bloom_machine_client::CustodyPrepareMethod::WalletImport,
                        bloom_broker_api::CeremonyKind::WalletImport,
                        None,
                        CustodyInputShape::Bip39Mnemonic,
                    ),
                    MachineCustodyKind::ImportRawPrivateKey => (
                        bloom_machine_client::CustodyPrepareMethod::WalletImport,
                        bloom_broker_api::CeremonyKind::WalletImport,
                        None,
                        CustodyInputShape::RawPrivateKey,
                    ),
                    MachineCustodyKind::Rebind => (
                        bloom_machine_client::CustodyPrepareMethod::CredentialReplace,
                        bloom_broker_api::CeremonyKind::CredentialReplace,
                        Some(bloom_broker_api::Token::new(name.clone())?),
                        CustodyInputShape::Named("credential-prf"),
                    ),
                    MachineCustodyKind::Delete => (
                        bloom_machine_client::CustodyPrepareMethod::WalletDelete,
                        bloom_broker_api::CeremonyKind::WalletDelete,
                        Some(bloom_broker_api::Token::new(name.clone())?),
                        CustodyInputShape::Named("none"),
                    ),
                };
                launch_custody_ceremony(
                    daemon,
                    &name,
                    method,
                    ceremony_kind,
                    wallet_id,
                    input,
                    None,
                    local,
                )
                .await?
            }
        }
        MachineCommand::WalletAddPasskey {
            name,
            local,
            remote,
        } => launch_passkey_enrollment_via_vfs(&daemon.vfs, &name, local, remote).await?,
        MachineCommand::WalletMigrate { receipt } => {
            let receipt: LegacyMigrationReceiptFile =
                serde_json::from_value(serde_json::to_value(receipt)?)?;
            let (name, migration) = receipt.into_launch()?;
            launch_custody_ceremony(
                daemon,
                &name,
                bloom_machine_client::CustodyPrepareMethod::WalletImport,
                bloom_broker_api::CeremonyKind::WalletImport,
                None,
                CustodyInputShape::Named("legacy_passkey_v1_prf"),
                Some(migration),
                true,
            )
            .await?
        }
        MachineCommand::WalletPolicyPrepare {
            name,
            policy,
            assurance_level,
        } => {
            prepare_policy_update(home, machine_broker()?, &name, &policy, &assurance_level).await?
        }
        MachineCommand::WalletPolicyCommit { operation_id } => {
            commit_policy_update(home, machine_broker()?, operation_id).await?
        }
        MachineCommand::WalletDefaultPolicy { name, observe_only } => {
            validate_wallet_name(&name).map_err(|error| {
                machine_error(
                    MachineErrorKind::InvalidParams,
                    format!("wallet name must be a safe single path segment: {error:#}"),
                )
            })?;
            let status = default_policy::advance_default_policy(
                daemon,
                &name,
                default_policy::DefaultPolicyMode::of_command(observe_only),
            )
            .await?;
            // A waiting command's polls are logged as reads, but the one that
            // settles its ceremony, by committing an approved change or
            // finding it ended, is a transition worth an info line.
            if observe_only && let Some(state) = default_policy::settled_state(&status) {
                info!(
                    event = "machine.workflow_transition",
                    workflow = "default_policy",
                    operation_id = "",
                    state
                );
            }
            format!("{}\n", serde_json::to_string(&status)?)
        }
        MachineCommand::OnboardingPetals => {
            let display = persona_onboarding::onboarding_display_data(daemon)?;
            let catalog = default_policy::onboarding_petals(daemon)?
                .into_iter()
                .map(|id| serde_json::json!({"label":default_policy::petal_label(&id),"id":id}))
                .collect::<Vec<_>>();
            format!(
                "{}\n",
                serde_json::to_string(
                    &serde_json::json!({"catalog":catalog,"display_data":display})
                )?
            )
        }
        MachineCommand::OnboardingSetup {
            wallet,
            preset,
            petals,
        } => {
            let result = apply_browser_setup(daemon, &wallet, preset, &petals).await?;
            format!("{}\n", serde_json::to_string(&result)?)
        }
        MachineCommand::PersonaPreferencesSet { wallet, preset } => {
            let _transition = default_policy::PERSONA_TRANSITION.lock().await;
            validate_wallet_name(&wallet)?;
            daemon
                .wallet_projections
                .get_wallet(&bloom_broker_api::Token::new(wallet.clone())?)
                .await?;
            let earlier = bloom_proto::Config::load(&daemon.home.config_path())?.persona;
            let mut preview = earlier.clone();
            default_policy::select_persona(&mut preview, Some(preset))?;
            if earlier != preview || preset == bloom_proto::persona::PersonaPreset::Custodian {
                daemon
                    .stop_persona_sessions(&wallet, "owner changed persona profile")
                    .await?;
            }
            let profile = default_policy::save_persona_preferences(&daemon.home, preset)?;
            format!(
                "{}\nnext: bloom wallet persona activate {} --account 0\n",
                default_policy::persona_message(Some(&profile)),
                wallet
            )
        }
        MachineCommand::PersonaSessionPrepare { proposal } => {
            let _transition = default_policy::PERSONA_TRANSITION.lock().await;
            let status = daemon.prepare_persona_session(*proposal).await?;
            format!("{}\n", serde_json::to_string(&status)?)
        }
        MachineCommand::PersonaSessionActivateConfigured {
            wallet,
            account,
            selection,
        } => {
            let _transition = default_policy::PERSONA_TRANSITION.lock().await;
            validate_wallet_name(&wallet)?;
            let configured = bloom_proto::Config::load(&daemon.home.config_path())?.persona;
            let Some(profile) = configured else {
                return Ok(MachineCommandOutput {
                    stdout: "persona_sessions: legacy choices retained; select a persona explicitly to propose authority changes\n".into(),
                    stderr: String::new(), exit_code: 0,
                });
            };
            if profile.preset == bloom_proto::persona::PersonaPreset::Custodian {
                let wallet = bloom_broker_api::Token::new(wallet)?;
                daemon
                    .stop_persona_sessions(wallet.as_str(), "institutional selected")
                    .await?;
                "persona_sessions: stopped; institutional retains transaction approvals\n".into()
            } else {
                let proposals = match selection {
                    Some(selection) => {
                        persona_onboarding::compile_selection(daemon, &wallet, selection).await?
                    }
                    None => persona_onboarding::compile_proposals(daemon, &wallet, account).await?,
                };
                let mut statuses = Vec::new();
                for proposal in proposals {
                    let status = daemon.prepare_persona_session(proposal).await?;
                    let active =
                        status.authority.state == bloom_broker_api::ApprovalLifecycleState::Active;
                    statuses.push(status);
                    // Broker has one owner ceremony slot per wallet. Return its
                    // current URL before preparing another scope; retries resume.
                    if !active {
                        break;
                    }
                }
                format!("{}\n", serde_json::to_string(&statuses)?)
            }
        }
        MachineCommand::PersonaSessions { wallet } => {
            let wallet = bloom_broker_api::Token::new(wallet)?;
            format!(
                "{}\n",
                serde_json::to_string(&daemon.persona_sessions(wallet.as_str()).await?)?
            )
        }
        MachineCommand::PersonaSessionsRearm { wallet, approval } => {
            let _transition = default_policy::PERSONA_TRANSITION.lock().await;
            let wallet = bloom_broker_api::Token::new(wallet)?;
            let approval = approval.map(bloom_broker_api::Digest32::new).transpose()?;
            let status = daemon
                .broker_client()
                .context("Broker unavailable")?
                .rearm_persona_session(
                    &wallet,
                    approval.as_ref(),
                    bloom_broker_api::OperationId::from_bytes(rand::random()),
                )
                .await?;
            format!("{}\n", serde_json::to_string(&status)?)
        }
        MachineCommand::PersonaSessionsStop { wallet, reason } => {
            let _transition = default_policy::PERSONA_TRANSITION.lock().await;
            let wallet = bloom_broker_api::Token::new(wallet)?;
            daemon
                .stop_persona_sessions(wallet.as_str(), &reason)
                .await?;
            "persona_sessions: stopped\n".into()
        }
        MachineCommand::WalletOutboxCancel {
            wallet,
            account,
            chain,
            id,
            text,
        } => {
            let cancel = || {
                execute_wallet_outbox_action(
                    &daemon.vfs,
                    &wallet,
                    account,
                    &chain,
                    &id,
                    "cancel",
                    text.as_bytes(),
                )
            };
            let mut result = cancel().await;
            if let Err(error) = &result
                && let Some(bloom_vfs::HandlerError::ApprovalPending(challenge)) =
                    error.downcast_ref::<bloom_vfs::HandlerError>()
            {
                match pending_cancel_step(approval_challenge(&daemon.vfs, challenge).await) {
                    // The cancellation is prepared and waits on the owner;
                    // this is not a failure. Exit 3, as `wallet confirm` does.
                    PendingCancelStep::Wait(url, expires_at_ms) => {
                        return Ok(MachineCommandOutput {
                            stdout: approval_pending_text(
                                &url,
                                expires_at_ms,
                                None,
                                "re-run this cancel after the owner approves",
                            ),
                            stderr: String::new(),
                            exit_code: EXIT_APPROVAL_PENDING,
                        });
                    }
                    // The owner approved after the write and before the
                    // read, so the link is gone: send the cancel now.
                    PendingCancelStep::Retry => result = cancel().await,
                    PendingCancelStep::Fail => {}
                }
            }
            result?;
            emit_machine_mutation("wallet_outbox_cancel", Some(&id), "committed");
            format!("cancel submitted for {id}\n")
        }
        MachineCommand::WalletOutboxReplace {
            wallet,
            account,
            chain,
            id,
            intent,
        } => {
            execute_wallet_outbox_action(
                &daemon.vfs,
                &wallet,
                account,
                &chain,
                &id,
                "replace",
                intent.as_bytes(),
            )
            .await?;
            emit_machine_mutation("wallet_outbox_replace", Some(&id), "committed");
            format!("replacement submitted for {id}\n")
        }
        MachineCommand::Ceremony {
            action,
            operation_id,
        } => {
            let command = match action {
                MachineCeremonyAction::Status => CeremonyCmd::Status {
                    operation_id: operation_id.clone(),
                },
                MachineCeremonyAction::Cancel => CeremonyCmd::Cancel {
                    operation_id: operation_id.clone(),
                },
                MachineCeremonyAction::Result => CeremonyCmd::Result {
                    operation_id: operation_id.clone(),
                },
            };
            handle_ceremony(home, machine_broker()?, command).await?
        }
        MachineCommand::Operation {
            action,
            operation_id,
        } => {
            let command = match action {
                MachineOperationAction::Status => OperationCmd::Status {
                    operation_id: operation_id.clone(),
                },
                MachineOperationAction::Cancel => OperationCmd::Cancel {
                    operation_id: operation_id.clone(),
                },
            };
            handle_operation(machine_broker()?, command).await?
        }
        MachineCommand::UpdateStatus => handle_update(home, UpdateCmd::Status).await?.0,
        MachineCommand::UpdateCheck => {
            let (output, code) = handle_update(home, UpdateCmd::Check).await?;
            return Ok(MachineCommandOutput {
                stdout: output,
                stderr: String::new(),
                exit_code: code,
            });
        }
        MachineCommand::Completions { shell } => {
            let shell: Shell = shell
                .parse()
                .map_err(|_| machine_error(MachineErrorKind::InvalidParams, "invalid shell"))?;
            let mut bytes = Vec::new();
            generate(shell, &mut Cli::command(), "bloom", &mut bytes);
            String::from_utf8(bytes)?
        }
    };
    Ok(MachineCommandOutput {
        stdout: output,
        stderr: String::new(),
        exit_code: 0,
    })
}

async fn execute_wallet_outbox_action(
    vfs: &bloom_vfs::Vfs,
    wallet: &str,
    account: u32,
    chain: &str,
    id: &str,
    action: &str,
    body: &[u8],
) -> Result<()> {
    if account >= (1_u32 << 31) {
        return Err(machine_error(
            MachineErrorKind::InvalidParams,
            "account must be between 0 and 2147483647",
        )
        .into());
    }
    for (label, value) in [("wallet", wallet), ("chain", chain), ("id", id)] {
        if value.is_empty()
            || value == "."
            || value == ".."
            || value
                .chars()
                .any(|character| matches!(character, '/' | '\\' | '\0'))
        {
            return Err(machine_error(
                MachineErrorKind::InvalidParams,
                format!("invalid wallet outbox {label}"),
            )
            .into());
        }
    }
    let path = bloom_vfs::VfsPath::parse(&format!(
        "/wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{id}/{action}"
    ))?;
    bloom_vfs::Handler::write(vfs, &path, body).await?;
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyMigrationReceiptFile {
    schema: String,
    operation_id: bloom_broker_api::OperationId,
    wallet_name: bloom_broker_api::Token,
    address: String,
    public_key_fingerprint: bloom_broker_api::Digest32,
    credential_id_fingerprint: bloom_broker_api::Digest32,
    legacy_format_version: u8,
    bundle_digest: bloom_broker_api::Digest32,
    policy_mode: String,
    exact_terms_digest: bloom_broker_api::Digest32,
}

impl LegacyMigrationReceiptFile {
    fn into_launch(self) -> Result<(String, LegacyMigrationLaunch)> {
        let public_terms = bloom_broker_api::LegacyPasskeyMigrationPublic {
            schema: bloom_broker_api::Token::new(self.schema)
                .context("legacy migration receipt schema")?,
            wallet_name: self.wallet_name.clone(),
            address: self.address,
            public_key_fingerprint: self.public_key_fingerprint,
            credential_id_fingerprint: self.credential_id_fingerprint,
            legacy_format_version: self.legacy_format_version,
            bundle_digest: self.bundle_digest,
            policy_mode: bloom_broker_api::Token::new(self.policy_mode)
                .context("legacy migration receipt policy mode")?,
        };
        let computed = public_terms
            .terms_digest(&self.operation_id)
            .map_err(anyhow::Error::new)
            .context("validate legacy migration receipt terms")?;
        if computed != self.exact_terms_digest {
            anyhow::bail!("legacy migration receipt terms digest does not match its contents");
        }
        Ok((
            self.wallet_name.as_str().to_owned(),
            LegacyMigrationLaunch {
                operation_id: self.operation_id,
                exact_terms_digest: self.exact_terms_digest,
                public_terms,
            },
        ))
    }
}

const MAX_POLICY_DOCUMENT_BYTES: u64 = 1024 * 1024;

async fn prepare_policy_update(
    home: &HomeDir,
    client: &bloom_machine_client::MachineBrokerClient,
    requested_name: &str,
    input: &[u8],
    assurance_level: &str,
) -> Result<String> {
    use rand::RngCore as _;
    use sha2::Digest as _;

    validate_wallet_name(requested_name).map_err(|error| {
        machine_error(
            MachineErrorKind::InvalidParams,
            format!("wallet name must be a safe single path segment: {error:#}"),
        )
    })?;
    let wallet_id = bloom_broker_api::Token::new(requested_name.to_owned())
        .context("wallet name must be a protocol token")?;
    let assurance_level = bloom_broker_api::Token::new(assurance_level.to_owned())
        .context("assurance level must be a protocol token")?;
    if input.len() as u64 > MAX_POLICY_DOCUMENT_BYTES {
        return Err(machine_error(
            MachineErrorKind::InvalidParams,
            format!(
                "proposed policy must be a regular file no larger than {MAX_POLICY_DOCUMENT_BYTES} bytes"
            ),
        )
        .into());
    }
    let proposed: bloom_broker_api::CanonicalWalletPolicy =
        serde_json::from_slice(input).map_err(|error| {
            machine_error(
                MachineErrorKind::InvalidParams,
                format!("parse proposed policy as canonical policy JSON: {error}"),
            )
        })?;
    if proposed.wallet_id != wallet_id {
        return Err(machine_error(
            MachineErrorKind::InvalidParams,
            "proposed policy wallet_id does not match requested wallet",
        )
        .into());
    }
    let proposed_bytes =
        serde_jcs::to_vec(&proposed).context("canonicalize proposed policy document")?;

    let baseline = client
        .policy(wallet_id.clone())
        .await
        .map_err(anyhow::Error::new)
        .context("read Signer-authenticated policy baseline from Broker")?;
    let baseline_bytes = baseline.canonical_policy.decode();
    anyhow::ensure!(
        bloom_broker_api::Digest32::from_bytes(sha2::Sha256::digest(&baseline_bytes).into())
            == baseline.policy_digest,
        "Broker policy baseline digest does not match its canonical bytes"
    );
    let baseline_policy: bloom_broker_api::CanonicalWalletPolicy =
        serde_json::from_slice(&baseline_bytes).context("parse Broker policy baseline")?;
    anyhow::ensure!(
        serde_jcs::to_vec(&baseline_policy).context("canonicalize Broker policy baseline")?
            == baseline_bytes,
        "Broker policy baseline is not canonical"
    );
    anyhow::ensure!(
        baseline_policy.wallet_id == wallet_id,
        "Broker policy baseline names another wallet"
    );

    let authority_diff_digest =
        bloom_machine_client::claimed_policy_authority_diff_digest(&baseline_policy, &proposed)
            .map_err(anyhow::Error::new)
            .context("digest claimed policy authority diff")?;
    let mut operation_bytes = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut operation_bytes);
    let operation_id = bloom_broker_api::OperationId::from_bytes(operation_bytes);
    info!(
        event = "machine.policy_update.transition",
        operation_id = operation_id.as_str(),
        wallet_id = wallet_id.as_str(),
        baseline_version = baseline.version.get(),
        state = "validation_requested"
    );
    let request = bloom_broker_api::PolicyUpdateRequest {
        operation_id,
        wallet_id,
        baseline_version: baseline.version,
        baseline_digest: baseline.policy_digest,
        proposed_canonical_policy: bloom_broker_api::Base64UrlBytes::from_bytes(&proposed_bytes),
        proposed_policy_digest: bloom_broker_api::Digest32::from_bytes(
            sha2::Sha256::digest(&proposed_bytes).into(),
        ),
        authority_diff_digest,
        assurance_level,
    };
    let response = client
        .validate_policy_update(request)
        .await
        .map_err(anyhow::Error::new)
        .context("validate policy update and prepare Broker-originated custody ceremony")?;
    info!(
        event = "machine.policy_update.transition",
        operation_id = response.operation_id.as_str(),
        wallet_id = requested_name,
        state = "ceremony_prepared"
    );
    let projection =
        bloom_machine_client::CeremonyProjection::from_policy_prepare(&response, current_unix_ms())
            .map_err(anyhow::Error::new)
            .context("construct Machine policy-update projection")?;
    let projection_path = persist_ceremony_projection(home, &projection)?;
    Ok(format!(
        "operation_id: {}\nceremony_kind: {:?}\nreview_manifest_digest: {}\nceremony_url: {}\nceremony_expires_at_ms: {}\nprojection: {}\n",
        response.operation_id,
        response.ceremony_kind,
        response.review_manifest_digest,
        response.ceremony_url,
        response.ceremony_expires_at_ms.get(),
        projection_path.display(),
    ))
}

async fn commit_policy_update(
    home: &HomeDir,
    client: &bloom_machine_client::MachineBrokerClient,
    operation_id: String,
) -> Result<String> {
    let operation_id = bloom_broker_api::OperationId::new(operation_id)
        .context("operation ID must be 64 lowercase hexadecimal characters")?;
    info!(
        event = "machine.policy_update.transition",
        operation_id = operation_id.as_str(),
        state = "commit_requested"
    );
    let ceremony_receipt = client
        .custody_result(bloom_broker_api::OperationRequest {
            operation_id: operation_id.clone(),
        })
        .await
        .map_err(anyhow::Error::new)
        .context("retrieve completed policy-update ceremony receipt")?;
    anyhow::ensure!(
        is_completed_policy_update_receipt(&ceremony_receipt, &operation_id),
        "policy commit requires the matching completed policy_update ceremony receipt"
    );

    let receipt = policy_commit_remote_result(
        operation_id.as_str(),
        client
            .commit_policy_update(bloom_broker_api::PolicyCommitUpdateRequest {
                operation_id: operation_id.clone(),
                ceremony_receipt,
            })
            .await,
    )
    .map_err(anyhow::Error::new)
    .context("commit policy update through Broker and Signer compare-and-swap")?;
    info!(
        event = "machine.policy_update.transition",
        operation_id = operation_id.as_str(),
        policy_version = receipt.committed.version.get(),
        state = "committed"
    );

    let local_result = async {
        anyhow::ensure!(
            receipt.operation_id == operation_id,
            "Broker policy commit receipt operation identity mismatch"
        );

        if let Ok(status) = client.ceremony_status(operation_id.clone()).await {
            let now_ms = current_unix_ms();
            let mut projection = match load_ceremony_projection(home, &operation_id)? {
                Some(mut projection) => {
                    projection
                        .reconcile_custody(&status, now_ms)
                        .map_err(anyhow::Error::new)
                        .context("reconcile committed policy-update projection")?;
                    projection
                }
                None => {
                    bloom_machine_client::CeremonyProjection::from_custody_status(&status, now_ms)
                        .map_err(anyhow::Error::new)
                        .context("rebuild committed policy-update projection")?
                }
            };
            projection.expire_launch_secret(now_ms);
            persist_ceremony_projection(home, &projection)?;
        }

        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&receipt).context("encode policy commit receipt")?
        ))
    }
    .await;
    finish_policy_commit_local_result(operation_id.as_str(), local_result)
}

fn policy_commit_remote_result<T, E>(operation_id: &str, result: Result<T, E>) -> Result<T, E> {
    if result.is_ok() {
        emit_machine_mutation("policy_update", Some(operation_id), "committed");
    }
    result
}

fn finish_policy_commit_local_result<T>(operation_id: &str, result: Result<T>) -> Result<T> {
    if result.is_err() {
        warn!(
            event = "machine.local_post_commit_failed",
            workflow = "policy_update",
            operation_id,
            remote_state = "committed",
            error_kind = "local_processing"
        );
    }
    result.context(RemoteMutationCommitted)
}

fn is_completed_policy_update_receipt(
    receipt: &bloom_broker_api::CustodyResult,
    operation_id: &bloom_broker_api::OperationId,
) -> bool {
    receipt.custody_operation_id == *operation_id
        && receipt.ceremony_kind == bloom_broker_api::CeremonyKind::PolicyUpdate
        && receipt.public_status == bloom_broker_api::CeremonyState::Succeeded
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn ceremony_projection_path(home: &HomeDir, operation_id: &str) -> PathBuf {
    home.root()
        .join("triad")
        .join("ceremonies")
        .join(format!("{operation_id}.json"))
}

fn persist_ceremony_projection(
    home: &HomeDir,
    projection: &bloom_machine_client::CeremonyProjection,
) -> Result<PathBuf> {
    use std::io::Write as _;

    let operation_id = projection
        .operation_id()
        .context("custody projection is missing operation identity")?;
    let path = ceremony_projection_path(home, operation_id.as_str());
    let parent = path.parent().context("ceremony projection parent")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("protect {}", parent.display()))?;
    }
    let mut suffix = [0_u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut suffix);
    let temp_path = parent.join(format!(
        ".{}.{}.tmp",
        operation_id.as_str(),
        hex::encode(suffix)
    ));
    let bytes = serde_json::to_vec_pretty(projection).context("encode ceremony projection")?;
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp_path)
        .with_context(|| format!("create {}", temp_path.display()))?;
    file.write_all(&bytes)
        .with_context(|| format!("write {}", temp_path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync {}", temp_path.display()))?;
    std::fs::rename(&temp_path, &path).with_context(|| format!("publish {}", path.display()))?;
    Ok(path)
}

fn load_ceremony_projection(
    home: &HomeDir,
    operation_id: &bloom_broker_api::OperationId,
) -> Result<Option<bloom_machine_client::CeremonyProjection>> {
    let path = ceremony_projection_path(home, operation_id.as_str());
    match std::fs::read(&path) {
        Ok(bytes) => {
            let projection = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            Ok(Some(projection))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

async fn handle_ceremony(
    home: &HomeDir,
    client: &bloom_machine_client::MachineBrokerClient,
    command: CeremonyCmd,
) -> Result<String> {
    let (operation_id, action) = match command {
        CeremonyCmd::Surfaces => {
            let status = client.ceremony_surfaces().await?;
            warn_ceremony_repair(&serde_json::to_vec(
                &bloom_machine_client::ceremony_repair(&status),
            )?);
            return Ok(format!("{}\n", serde_json::to_string_pretty(&status)?));
        }
        CeremonyCmd::Status { operation_id } => (operation_id, "status"),
        CeremonyCmd::Cancel { operation_id } => (operation_id, "cancel"),
        CeremonyCmd::Result { operation_id } => (operation_id, "result"),
    };
    let operation_id = bloom_broker_api::OperationId::new(operation_id)
        .context("operation ID must be 64 lowercase hexadecimal characters")?;
    if action == "result" {
        let result = client
            .custody_result(bloom_broker_api::OperationRequest {
                operation_id: operation_id.clone(),
            })
            .await
            .map_err(anyhow::Error::new)
            .context("retrieve Broker custody result")?;
        anyhow::ensure!(
            result.custody_operation_id == operation_id,
            "Broker custody result operation identity mismatch"
        );
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "ceremony_kind": result.ceremony_kind,
                "operation_id": result.custody_operation_id,
                "state": result.public_status,
                "wallet_id": result.wallet_id,
                "public_key_refs": result.public_key_refs,
                "credential_summaries": result.credential_summaries,
                "surface": result.surface,
                "credential_authority_generation": result.credential_authority_generation,
                "receipt_digest": result.receipt_digest,
                "has_encrypted_browser_result": result.encrypted_browser_result.is_some(),
            }))
            .context("encode public custody result")?
        ));
    }

    let status = if action == "cancel" {
        ceremony_cancel_remote_result(
            operation_id.as_str(),
            client.cancel_ceremony(operation_id.clone()).await,
        )
        .map_err(anyhow::Error::new)
        .context("cancel Broker ceremony")?
    } else {
        client
            .ceremony_status(operation_id.clone())
            .await
            .map_err(anyhow::Error::new)
            .context("read Broker ceremony status")?
    };
    let local_result = (|| -> Result<String> {
        anyhow::ensure!(
            status.operation_id == operation_id,
            "Broker ceremony status operation identity mismatch"
        );
        let now_ms = current_unix_ms();
        let mut projection = match load_ceremony_projection(home, &operation_id)? {
            Some(mut projection) => {
                projection
                    .reconcile_custody(&status, now_ms)
                    .map_err(anyhow::Error::new)
                    .context("reconcile durable Machine ceremony projection")?;
                projection
            }
            None => bloom_machine_client::CeremonyProjection::from_custody_status(&status, now_ms)
                .map_err(anyhow::Error::new)
                .context("rebuild Machine ceremony projection from Broker")?,
        };
        projection.expire_launch_secret(now_ms);
        let path = persist_ceremony_projection(home, &projection)?;
        Ok(format!(
            "{}\nprojection: {}\n",
            serde_json::to_string_pretty(&projection).context("encode ceremony projection")?,
            path.display(),
        ))
    })();
    if action == "cancel" {
        return finish_ceremony_cancel_projection(operation_id.as_str(), local_result);
    }
    local_result
}

#[derive(Debug)]
struct RemoteMutationCommitted;

impl std::fmt::Display for RemoteMutationCommitted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("remote mutation committed before local processing completed")
    }
}

impl std::error::Error for RemoteMutationCommitted {}

#[derive(Debug)]
struct RemotePreparationCompleted;

impl std::fmt::Display for RemotePreparationCompleted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("remote preparation completed before local processing")
    }
}

impl std::error::Error for RemotePreparationCompleted {}

fn emit_remote_preparation(workflow: &str, operation_id: Option<&str>) {
    info!(
        event = "machine.workflow_transition",
        workflow,
        operation_id = operation_id.unwrap_or(""),
        state = "prepared"
    );
}

fn finish_remote_preparation<T>(
    workflow: &str,
    operation_id: Option<&str>,
    result: Result<T>,
) -> Result<T> {
    if result.is_err() {
        warn!(
            event = "machine.local_post_prepare_failed",
            workflow,
            operation_id = operation_id.unwrap_or(""),
            remote_state = "prepared",
            error_kind = "local_processing"
        );
    }
    result.context(RemotePreparationCompleted)
}

fn finish_ceremony_cancel_projection<T>(operation_id: &str, result: Result<T>) -> Result<T> {
    if result.is_err() {
        emit_ceremony_local_projection_failure(operation_id);
    }
    result.context(RemoteMutationCommitted)
}

fn ceremony_cancel_remote_result<T, E>(operation_id: &str, result: Result<T, E>) -> Result<T, E> {
    if result.is_ok() {
        emit_machine_mutation("ceremony", Some(operation_id), "committed");
    }
    result
}

fn emit_ceremony_local_projection_failure(operation_id: &str) {
    warn!(
        event = "machine.local_projection_update_failed",
        workflow = "ceremony",
        operation_id,
        remote_state = "committed",
        error_kind = "local_projection"
    );
}

async fn handle_operation(
    client: &bloom_machine_client::MachineBrokerClient,
    command: OperationCmd,
) -> Result<String> {
    let (raw_operation_id, cancel) = match command {
        OperationCmd::Status { operation_id } => (operation_id, false),
        OperationCmd::Cancel { operation_id } => (operation_id, true),
    };
    let operation_id = bloom_broker_api::OperationId::new(raw_operation_id)
        .context("operation ID must be 64 lowercase hexadecimal characters")?;
    let status = if cancel {
        operation_cancel_remote_result(
            operation_id.as_str(),
            client.cancel_operation(operation_id.clone()).await,
        )
        .map_err(anyhow::Error::new)
        .context("cancel Broker operation before downstream acceptance")?
    } else {
        client
            .operation_status(operation_id.clone())
            .await
            .map_err(anyhow::Error::new)
            .context("read Broker operation status")?
    };
    let local_result = (|| {
        anyhow::ensure!(
            status.operation_id == operation_id,
            "Broker operation status identity mismatch"
        );
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&status).context("encode Broker operation status")?
        ))
    })();
    if cancel {
        finish_operation_cancel_local_result(operation_id.as_str(), local_result)
    } else {
        local_result
    }
}

fn operation_cancel_remote_result<T, E>(operation_id: &str, result: Result<T, E>) -> Result<T, E> {
    if result.is_ok() {
        emit_machine_mutation("operation", Some(operation_id), "committed");
    }
    result
}

fn finish_operation_cancel_local_result<T>(operation_id: &str, result: Result<T>) -> Result<T> {
    if result.is_err() {
        warn!(
            event = "machine.local_post_commit_failed",
            workflow = "operation",
            operation_id,
            remote_state = "committed",
            error_kind = "local_processing"
        );
    }
    result.context(RemoteMutationCommitted)
}

#[derive(Parser, Debug)]
#[command(
    name = "bloom",
    disable_version_flag = true,
    arg_required_else_help = true,
    about = "Bloom — an agentic EVM and Solana wallet as a virtual filesystem",
    long_about = "Bloom mounts an agentic EVM and Solana wallet as a directory for agents. EXPERIMENTAL / UNAUDITED ALPHA: do not use with funds you cannot afford to lose, and review every generated transaction plan before signing. Read balances, contracts, ENS, prices, and chain status with cat/ls; stage wallet actions by writing intents into an outbox; confirm only after reviewing the generated plan. New agents should read https://bloom.directory/SKILL.md. Packaged Linux installs maintain ~/bloom through bloom-machine.service; source and standalone setups run bloom serve --mount ~/bloom. Use bloom vfs only as a fallback when mounting is unavailable."
)]
struct Cli {
    /// Show CLI, daemon, and negotiated IPC protocol versions.
    #[arg(long)]
    version: bool,

    /// Override home directory (default: ~/.bloom).
    #[arg(long, env = "BLOOM_HOME")]
    home: Option<PathBuf>,

    /// Connect to an explicit Bloom IPC endpoint.
    ///
    /// Currently only Unix socket endpoints are supported:
    /// `unix:/path/to/bloom.sock`. A bare path is accepted as a
    /// compatibility shorthand.
    #[arg(long, value_name = "ENDPOINT")]
    connect: Option<String>,

    /// Compatibility alias for `--connect unix:<path>`.
    #[arg(long, value_name = "PATH")]
    ipc_socket: Option<PathBuf>,

    /// Suppress daemon/diagnostic logs on stderr (values still print on
    /// stdout). `RUST_LOG` overrides this when set.
    #[arg(long, short, global = true)]
    quiet: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::enum_variant_names)]
enum InitInternal {
    #[cfg(feature = "triad-dev-harness")]
    #[command(name = "triad-render-developer-enrollment", hide = true)]
    DeveloperEnrollment {
        template_dir: PathBuf,
        output_dir: PathBuf,
        release_digest: String,
    },
    #[cfg(feature = "triad-dev-harness")]
    #[command(name = "triad-install-developer-relay-trust", hide = true)]
    InstallDeveloperRelayTrust {
        control_ca: PathBuf,
        receipt_keys: PathBuf,
        config_dir: PathBuf,
        /// Pins earlier signed releases installed; packaged pins only.
        #[arg(long)]
        superseded: Option<PathBuf>,
    },
    #[cfg(feature = "triad-dev-harness")]
    #[command(name = "triad-refresh-developer-provenance-catalog", hide = true)]
    RefreshDeveloperProvenanceCatalog {
        template: PathBuf,
        config_dir: PathBuf,
    },
    #[cfg(feature = "triad-dev-harness")]
    #[command(name = "triad-enroll-developer-petal-provenance", hide = true)]
    EnrollDeveloperPetalProvenance {
        config_dir: PathBuf,
        petal_dir: PathBuf,
    },
    #[command(name = "triad-render-macos-enrollment", hide = true)]
    MacosEnrollment {
        template_dir: PathBuf,
        output_dir: PathBuf,
        login_uid: u32,
        broker_uid: u32,
        signer_uid: u32,
        session_socket_gid: u32,
        release_digest: String,
    },
    #[command(name = "triad-render-linux-enrollment", hide = true)]
    LinuxEnrollment {
        template_dir: PathBuf,
        output_dir: PathBuf,
        login_uid: u32,
        broker_uid: u32,
        signer_uid: u32,
        session_socket_gid: u32,
        release_digest: String,
    },
    #[command(name = "triad-refresh-provenance-catalog", hide = true)]
    RefreshProvenanceCatalog {
        template: PathBuf,
        installer_identity: PathBuf,
        output: PathBuf,
    },
    #[command(name = "triad-install-relay-trust", hide = true)]
    InstallRelayTrust {
        template_dir: PathBuf,
        config_dir: PathBuf,
        signer_uid: u32,
    },
    #[command(name = "triad-render-macos-identity-rotation", hide = true)]
    MacosIdentityRotation {
        current_identity: PathBuf,
        replacement_identity: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum ServeInternal {
    #[command(name = "triad-health-check", hide = true)]
    TriadHealthCheck { expected_build: String },
    #[command(name = "triad-pf-monitor-once", hide = true)]
    TriadPfMonitorOnce,
    #[command(name = "triad-pf-monitor", hide = true)]
    TriadPfMonitor,
    #[command(name = "session-sentinel", hide = true)]
    SessionSentinel,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Deploy EVM contracts through Foundry or Hardhat using a Bloom wallet.
    Deploy(deploy::DeployArgs),
    /// Show daemon status (chains configured, version, uptime).
    Status,
    /// Inspect or explicitly reconcile the Machine-owned audit journal.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// VFS path operations (no NFS mount required).
    #[command(subcommand)]
    Vfs(VfsCmd),
    /// Model Context Protocol proxy over the VFS command surface
    /// (disabled by default).
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Wallet management.
    #[command(subcommand)]
    Wallet(WalletCmd),
    /// Inspect or cancel a Broker-owned custody ceremony by operation ID.
    #[command(subcommand)]
    Ceremony(CeremonyCmd),
    /// Inspect or cancel a Broker operation before downstream acceptance.
    #[command(subcommand)]
    Operation(OperationCmd),
    /// Paid/free HTTP requests via the `/requests` VFS surface.
    #[command(subcommand)]
    Request(RequestCmd),
    /// Run the daemon as a long-lived process.
    Serve {
        /// IPC endpoint to bind.
        ///
        /// Currently only Unix socket endpoints are supported:
        /// `unix:/path/to/bloom.sock`. A bare path is accepted as a
        /// compatibility shorthand.
        #[arg(long, value_name = "ENDPOINT")]
        endpoint: Option<String>,

        /// Mount the VFS for the lifetime of the daemon.
        ///
        /// With no PATH, defaults to /bloom on Linux and /Volumes/bloom on macOS.
        #[arg(
            long,
            value_name = "PATH",
            num_args = 0..=1,
            default_missing_value = DEFAULT_MOUNT_PATH
        )]
        mount: Option<PathBuf>,

        /// Mount at the login user's ~/bloom directory.
        #[arg(long, hide = true, conflicts_with = "mount")]
        mount_home: bool,

        /// Fixed loopback listener used by the packaged fstab mount.
        #[arg(long, env = "BLOOM_NFS_LISTEN", value_name = "ADDRESS", hide = true)]
        mount_nfs_listen: Option<SocketAddr>,

        /// Resolve the mount solely from the installer's exact fstab entry.
        #[arg(long, env = "BLOOM_MOUNT_FROM_FSTAB", hide = true)]
        mount_from_fstab: bool,

        #[command(subcommand)]
        internal: Option<ServeInternal>,
    },
    /// Talk to a running `bloom serve` over its UDS JSON-RPC socket.
    #[command(subcommand)]
    Ipc(IpcCmd),
    /// Manage wasm petals: install, app, list, uninstall.
    #[command(subcommand, visible_alias = "petal")]
    Petals(PetalsCmd),
    /// Check for newer bloom releases on GitHub and inspect the
    /// current update-checker state.
    #[command(subcommand)]
    Update(UpdateCmd),
    /// Open persona configuration for an existing Bloom wallet.
    Onboard {
        /// Print the local URL without opening the default browser.
        #[arg(long)]
        no_open: bool,
        /// Skip the automatic welcome once persona and setup choices are saved.
        #[arg(long)]
        if_needed: bool,
    },
    /// Initialise ~/.bloom with default config + dirs.
    Init {
        /// Use terminal/scripted setup instead of browser onboarding.
        #[arg(long)]
        no_browser: bool,
        /// Explicit onboarding suggestion; saving it does not activate authority.
        #[arg(long, value_parser = persona_cli_values())]
        persona: Option<String>,
        #[command(subcommand)]
        internal: Option<InitInternal>,
    },

    /// Print a shell completion script.
    Completions { shell: Shell },
}

fn persona_cli_values() -> clap::builder::PossibleValuesParser {
    use clap::builder::PossibleValue;
    clap::builder::PossibleValuesParser::new([
        PossibleValue::new("institutional").alias("custodian"),
        PossibleValue::new("trader"),
        PossibleValue::new("degen"),
    ])
}

#[derive(Subcommand, Debug)]
enum PersonaCmd {
    /// Save reviewed suggestions; authority changes still require activation.
    Set {
        wallet: String,
        #[arg(value_parser = persona_cli_values())]
        preset: String,
    },
    /// Unlock an unchanged standing permission without resetting token usage.
    Rearm {
        wallet: String,
        #[arg(long)]
        approval: Option<String>,
    },
    /// Compile exact scope from fresh authority and prepare owner activation.
    Activate {
        wallet: String,
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Explicit reviewed frozen terms. For scope compilation use --selection.
        #[arg(long, conflicts_with = "selection")]
        proposal: Option<PathBuf>,
        /// Public member scopes, token identities and exact token allowances.
        #[arg(long)]
        selection: Option<PathBuf>,
    },
    /// List scopes, expiry and remaining authority from Broker.
    Status { wallet: String },
    /// Revoke persona sessions for a wallet.
    Stop {
        wallet: String,
        #[arg(long, default_value = "owner paused persona")]
        reason: String,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// Print signed-journal health without performing a mutation.
    Status,
    /// Close an unmatched durable intent without redispatching its effect.
    Reconcile {
        correlation_id: String,
        #[arg(long, value_parser = ["committed", "aborted"])]
        outcome: String,
        /// Exact confirmation printed by `bloom audit status`.
        #[arg(long)]
        confirm: String,
    },
}

#[derive(Subcommand, Debug)]
enum IpcCmd {
    /// Send a raw JSON-RPC call. `params` is a JSON literal (default: null).
    Call {
        method: String,
        #[arg(long)]
        params: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum CeremonyCmd {
    /// Print public desired and effective ceremony exposure, without changing it.
    Surfaces,
    /// Refresh and print the durable Machine projection from Broker status.
    Status { operation_id: String },
    /// Cancel a ceremony before its atomic commit marker.
    Cancel { operation_id: String },
    /// Retrieve the signed public custody result. Encrypted Browser output is
    /// never printed by Machine.
    Result { operation_id: String },
}

#[derive(Subcommand, Debug)]
enum OperationCmd {
    /// Read the Broker's durable public operation state.
    Status { operation_id: String },
    /// Cancel only if Broker proves no downstream/backend acceptance occurred.
    Cancel { operation_id: String },
}

#[derive(Subcommand, Debug)]
enum VfsCmd {
    /// `cat /bloom/<path>...` — read files via the VFS.
    Cat {
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// `ls /bloom/<path>...` — list directories via the VFS.
    Ls {
        #[arg(default_value = "/")]
        paths: Vec<String>,
    },
    /// `stat /bloom/<path>` — inspect VFS metadata without a kernel mount.
    Stat { path: String },
    /// Write data to a writable VFS path. Reads from stdin if no data is given.
    Write {
        path: String,
        /// The data, as a second argument.
        #[arg(conflicts_with = "data")]
        body: Option<String>,
        #[arg(long)]
        data: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum McpCmd {
    /// Serve MCP over stdio for one client, proxying `lookup`/`read`/`write`/
    /// `write_with_lookup`/`list` to the daemon.
    ///
    /// Refuses to start unless `[mcp] enabled = true` in the Bloom config.
    /// There is no network listener: an MCP client spawns this as a child
    /// process and owns its lifetime.
    Serve,
    /// Report whether the MCP proxy is enabled, and how to enable it.
    Status,
}

#[derive(Subcommand, Debug)]
enum PetalsCmd {
    /// Install a Petal package directory, `.petal.tar`, `.petal.tar.gz`, or trusted GitHub source repository.
    Install {
        /// Path to a package directory, `.petal.tar`, `.petal.tar.gz`, or trusted GitHub source repository URL.
        path: String,
        /// Git tag, branch, or commit SHA to install from a GitHub source repository.
        #[arg(long = "ref", value_name = "TAG_OR_SHA")]
        ref_: Option<String>,
        /// Replace the package even while it still has active sessions; they
        /// then read `package_replaced` and only Exact recovery remains.
        #[arg(long)]
        force: bool,
    },
    /// Validate a Petal package directory and optionally emit a deterministic `.petal.tar`.
    Build {
        /// Package directory containing petal.toml, README.md, AGENTS.md, and petal/<name>/.
        package_dir: String,
        /// Write a deterministic `.petal.tar` archive.
        #[arg(long, value_name = "ARCHIVE")]
        out: Option<String>,
    },
    /// List installed petals.
    Ls,
    /// Remove an installed petal (and any petname pointing at it).
    Uninstall {
        /// Content hash of the petal to remove: full 64-char hex, a
        /// unique prefix of at least 12 chars (as printed by `ls`),
        /// a Petal name, or a petname.
        target: String,
        /// Remove the package even while sessions scoped to it are still
        /// active. Their `session.json` then reads `package_replaced`;
        /// `stop` still revokes them.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
enum PetalAppCmd {
    /// Validate a v2 package directory and optionally emit a deterministic `.petal.tar`.
    Build {
        /// Package directory containing petal.toml, README.md, AGENTS.md, and app/<name>/.
        package_dir: String,
        /// Write a deterministic `.petal.tar` archive.
        #[arg(long, value_name = "ARCHIVE")]
        out: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum RequestCmd {
    /// Create a request from one-line, TOML, or HTTP-message-like input.
    New {
        /// Request text, e.g. `GET https://example.com/data`.
        request: String,
        /// Paying wallet. If omitted, config.default_wallet or the only wallet is used.
        #[arg(long)]
        wallet: Option<String>,
        /// Stage/probe only; never spends or signs.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show the staged payment plan for an id or `latest`.
    Plan { id: String },
    /// Confirm a pending paid request.
    Confirm {
        id: String,
        /// Confirmation text: `y`/`yes`/`confirm`, or the wallet's policy override
        /// sentinel to bypass soft limits. Defaults to `confirm`.
        #[arg(long, default_value = "confirm")]
        text: String,
    },
    /// Print response body for an id or `latest`.
    Body { id: String },
    /// Print receipt JSON for an id or `latest`.
    Receipt { id: String },
}

/// Subcommands for `bloom update`.
#[derive(Subcommand, Debug)]
enum UpdateCmd {
    /// Force a refresh against GitHub and print the result as JSON.
    /// Exits 0 if up to date, 1 if behind, 2 if unknown/error.
    Check,
    /// Print the cached snapshot without making a network call.
    Status,
}

fn wallet_import_kind(raw_private_key: bool) -> MachineCustodyKind {
    if raw_private_key {
        MachineCustodyKind::ImportRawPrivateKey
    } else {
        MachineCustodyKind::Import
    }
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum PasskeyDestination {
    Local,
    Remote,
}

#[derive(Subcommand, Debug)]
enum WalletCmd {
    /// Add a passkey on another device, approved by a passkey the wallet
    /// already has.
    AddPasskey {
        name: String,
        /// Surface for the new passkey. Defaults to remote (the hosted relay)
        /// when it is available, otherwise this host's browser.
        #[arg(long, value_enum)]
        to: Option<PasskeyDestination>,
    },
    /// Start a Broker-hosted wallet registration ceremony.
    New {
        name: String,
        /// Use a browser on the Bloom host instead of the default surface.
        #[arg(long)]
        local: bool,
        /// Print the ceremony link and exit, without waiting for the wallet
        /// and its default policy. For `main`, run `bloom wallet
        /// default-policy main` once the wallet exists.
        #[arg(long)]
        no_wait: bool,
    },
    /// Start a Broker-hosted BIP-39 mnemonic import ceremony. The recovery
    /// phrase is entered only in the browser and never crosses Machine.
    Import {
        name: String,
        /// Import a raw secp256k1 private key instead of a BIP-39 mnemonic.
        /// The key is still entered only in the ceremony browser.
        #[arg(long)]
        raw_private_key: bool,
        /// Use the canonical localhost ceremony surface.
        #[arg(long)]
        local: bool,
        /// Print the ceremony link and exit, without waiting for the wallet
        /// and its default policy. For `main`, run `bloom wallet
        /// default-policy main` once the wallet exists.
        #[arg(long)]
        no_wait: bool,
    },
    /// Approve the default policy for a wallet: one policy ceremony that allows
    /// the Petals chosen during setup. `new` and `import` run it for `main`.
    DefaultPolicy { name: String },
    /// Activate, inspect or stop owner-approved persona sessions.
    #[command(subcommand)]
    Persona(PersonaCmd),
    /// Convert a staged v1 passkey wallet into Signer-owned Triad custody.
    /// The receipt contains public binding data only; Machine never opens the
    /// legacy wallet directory.
    MigratePasskey { receipt: PathBuf },
    /// List configured wallets.
    List,
    /// Print the authenticated, key-free Broker projection for a wallet.
    /// This contains public keys, public credential descriptors, and the
    /// signed policy snapshot; it never contains custody material.
    Projection { name: String },
    /// Print the wallet's derived-account projection (BIP-39 `wallet.accounts`).
    Accounts { name: String },
    /// Retire one active derived account by its public-key fingerprint.
    AccountRetire {
        name: String,
        #[arg(long)]
        fingerprint: String,
    },
    /// Print a wallet's deposit address. Default output is the bare checksummed
    /// address (one line, scriptable); `--qr` adds a scannable QR block above it,
    /// and `--qr-out <path>` writes a scannable SVG of the address to a file.
    Address {
        name: String,
        /// Address family. `solana` prints the active BIP-44/SLIP-10 Ed25519
        /// account; omit it for the wallet's legacy primary EVM address.
        #[arg(long, value_parser = ["evm", "solana"])]
        profile: Option<String>,
        /// Which derived account to print, named by its public-key
        /// fingerprint or a unique prefix of one. Required once the wallet
        /// has more than one active account for the profile.
        #[arg(long, value_name = "HEX")]
        fingerprint: Option<String>,
        #[arg(long)]
        qr: bool,
        /// Write a scannable SVG QR of the deposit address to this path.
        #[arg(long, value_name = "PATH")]
        qr_out: Option<PathBuf>,
    },
    /// Request wallet re-arming. This is currently fail-closed because the
    /// normative ceremony-kind inventory has no wallet-unlock kind.
    Unlock { name: String },
    /// Stage a tx by writing an intent file. Convenience for the
    /// outbox flow.
    Stage {
        wallet: String,
        chain: String,
        /// Account index used for staging and the atomic action-ID lookup.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2_147_483_647))]
        account: u32,
        /// Intent body (JSON, TOML, or shell-style). If omitted, read
        /// from stdin.
        #[arg(long)]
        intent: Option<String>,
        /// Also confirm the entry: prints the owner's approval link, or the
        /// broadcast when no approval is needed.
        #[arg(long)]
        confirm: bool,
    },
    /// Submit confirmation of a staged transaction through the Machine VFS.
    ///
    /// Exit codes: 0 the broadcast is recorded, or a cancel was accepted;
    /// 3 an owner still has to complete the approval ceremony, so nothing is
    /// signed; 4 confirmed with no broadcast result recorded yet; 1 the
    /// command failed. A script must not read 0 as "the transaction went out"
    /// without checking which.
    Confirm {
        wallet: String,
        chain: String,
        id: String,
        /// Account used when staging; use the same value on every retry.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2_147_483_647))]
        account: u32,
        /// Confirmation text (default "y"; "override" bypasses soft
        /// policy warnings).
        #[arg(long, default_value = "y")]
        text: String,
    },
    /// Discard an unsigned pending tx locally, or replace a broadcast tx
    /// with an approved same-nonce self-send.
    Cancel {
        wallet: String,
        chain: String,
        id: String,
        /// Account used when staging.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2_147_483_647))]
        account: u32,
        /// Confirmation text. Must be non-empty.
        #[arg(long, default_value = "y")]
        text: String,
    },
    /// Repair the fees of a pending EIP-1559 tx the node refused, keeping its
    /// nonce and call.
    Replace {
        wallet: String,
        chain: String,
        id: String,
        /// Account used when staging.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2_147_483_647))]
        account: u32,
        /// Exactly `{"max_fee_per_gas":"<wei>","max_priority_fee_per_gas":"<wei>"}`;
        /// any other body is refused. If omitted, read stdin.
        #[arg(long)]
        intent: Option<String>,
    },
    /// Sign an ordered batch atomically, then broadcast each transaction in order.
    ///
    /// Each TX is `chain:id`, for example `base:0001-abc`.
    ConfirmBatch {
        wallet: String,
        /// Account used when staging every transaction in this batch.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=2_147_483_647))]
        account: u32,
        /// Staged tx references in the exact order to broadcast.
        txs: Vec<String>,
        /// Confirmation text for each tx.
        #[arg(long, default_value = "y")]
        text: String,
    },
    /// Validate a proposed policy and prepare its Broker-originated review
    /// ceremony. The input is JSON and is canonicalized before submission.
    UpdatePolicy {
        name: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "user_verified")]
        assurance_level: String,
    },
    /// Commit a policy update using its completed policy_update ceremony
    /// receipt. This never provides a direct commit path.
    CommitPolicy { operation_id: String },
    /// Replace a wallet credential through a Broker-originated custody
    /// ceremony. Signer authenticates the current credential, registers the
    /// replacement, and updates its credential registry without exposing key
    /// material to Machine. The wallet address does not change.
    ///
    /// Use this to rotate authenticators (e.g. new YubiKey or new device)
    /// without moving funds. Ceremony status and public results are projected
    /// from Broker.
    RebindPasskey {
        name: String,
        #[arg(long)]
        local: bool,
    },
    /// Permanently delete a wallet through a Broker-originated custody
    /// ceremony. Signer deletes custody state after owner authorization;
    /// Machine removes only its public projection. This cannot be undone.
    Delete { name: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if unenrolled_packaged_macos_machine(&cli) {
        return ExitCode::SUCCESS;
    }

    let role = long_running_role(&cli);
    if let Some(role) = role {
        let output = match std::env::var("BLOOM_LOG_OUTPUT").as_deref() {
            Ok("json-stderr") => Ok(LogOutput::JsonStderr),
            Ok("json-file-home") if role == "machine" => machine_log_output(&cli),
            _ => Ok(LogOutput::Interactive),
        };
        if let Err(error) = output.and_then(|output| {
            bloom_service_observability::init(role, env!("CARGO_PKG_VERSION"), output)
                .map_err(anyhow::Error::from)
        }) {
            let _ = error;
            eprintln!("Bloom service logging initialization failed");
            return ExitCode::FAILURE;
        }
        if matches!(role, "session-sentinel" | "containment-monitor") {
            native_lifecycle(role, "startup");
        }
    } else {
        // Interactive commands retain the existing human-readable stderr and
        // quiet behavior. Service startup uses the shared initializer above.
        let default_level = if cli.quiet { "error" } else { "info" };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level)),
            )
            .with_target(false)
            .with_writer(std::io::stderr)
            .try_init();
    }

    match run(cli).await {
        Ok(()) => {
            let code = EXIT_CODE_OVERRIDE.load(std::sync::atomic::Ordering::SeqCst);
            if code != 0 {
                return ExitCode::from(code as u8);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if let Some(role) = role {
                tracing::error!(
                    event = "service.fatal_exit",
                    service_role = role,
                    error_kind = "runtime",
                    error = %format!("{e:#}")
                );
                if matches!(role, "session-sentinel" | "containment-monitor") {
                    native_lifecycle(role, "fatal_exit");
                }
            }
            if role.is_some() {
                eprintln!("Bloom service exited after a runtime failure");
            } else {
                eprintln!("error: {:#}", e);
            }
            ExitCode::FAILURE
        }
    }
}

fn unenrolled_packaged_macos_machine(cli: &Cli) -> bool {
    #[cfg(target_os = "macos")]
    {
        let packaged_root =
            std::path::Path::new("/Library/Application Support/BloomTriad/enrollments");
        if !matches!(
            cli.cmd.as_ref(),
            Some(Cmd::Serve {
                mount_home: true,
                internal: None,
                ..
            })
        ) || std::env::var_os("BLOOM_ENROLLMENT_ROOT").as_deref()
            != Some(packaged_root.as_os_str())
        {
            return false;
        }
        let uid = rustix::process::geteuid().as_raw();
        matches!(
            std::fs::symlink_metadata(packaged_root.join(format!("{uid}.json"))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cli;
        false
    }
}

fn long_running_role(cli: &Cli) -> Option<&'static str> {
    match cli.cmd.as_ref()? {
        Cmd::Serve { internal: None, .. } => Some("machine"),
        Cmd::Serve {
            internal: Some(ServeInternal::TriadPfMonitor),
            ..
        } => Some("containment-monitor"),
        Cmd::Serve {
            internal: Some(ServeInternal::SessionSentinel),
            ..
        } => Some("session-sentinel"),
        _ => None,
    }
}

fn structured_service_output() -> bool {
    matches!(
        std::env::var("BLOOM_LOG_OUTPUT").as_deref(),
        Ok("json-stderr" | "json-file-home")
    )
}

/// Ask for, and save, the default wallet's Petal choices the first time setup
/// runs. A setup already marked complete is left as the owner saved it.
fn record_first_setup(
    config: &mut bloom_proto::Config,
    config_path: &Path,
    machine_running: bool,
) -> Result<()> {
    if config.setup.complete {
        return Ok(());
    }
    if !structured_service_output() && default_policy::interactive_setup_available() {
        default_policy::run_setup_menu(
            config.setup.main_mut(),
            &mut std::io::stdin().lock(),
            &mut std::io::stdout(),
        )?;
    } else {
        default_policy::accept_setup_suggestions(config.setup.main_mut());
        println!(
            "{}",
            default_policy::chosen_without_asking(config.setup.main())
        );
    }
    config.setup.complete = true;
    // Only `[setup]` is written: the rest of the owner's config, comments
    // included, stays as they wrote it. A config Bloom cannot write, such as
    // one the owner made read-only, does not stop the Petals installing:
    // without the choices saved, no default policy is proposed, and the owner
    // is told what to add.
    // A running Machine reads `[setup]` from disk for every proposal, so it
    // must never see the file half written.
    let saved = if machine_running {
        config.save_setup_atomically(config_path)
    } else {
        config.save_setup(config_path)
    };
    if let Err(error) = saved {
        let setup = config.setup_toml().unwrap_or_default();
        eprintln!(
            "warning: could not save setup's choices to {}: {error}\n\
             Bloom still installs its Petals, but proposes no default policy until \
             the config has:\n\n{setup}",
            config_path.display()
        );
    }
    Ok(())
}

/// How long `bloom init` waits for a starting Machine to write its config.
const MACHINE_CONFIG_WAIT: Duration = Duration::from_secs(30);

/// Load the config a running Machine owns. On first startup Machine holds the
/// home before it creates `config.toml`, so a missing file is retried until
/// `wait` runs out. Machine creates the file whole (`Config::load_or_init`),
/// so any other error, a parse error included, is the config's and returned
/// at once.
fn wait_for_machine_config(path: &Path, wait: Duration) -> Result<bloom_proto::Config> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        let error = match bloom_proto::Config::load(path) {
            Ok(config) => return Ok(config),
            Err(bloom_proto::ConfigError::Io(error))
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                anyhow::Error::new(error).context("Machine has not written its config yet")
            }
            Err(error) => return Err(error.into()),
        };
        if std::time::Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `bloom init` while a running Machine holds the home. Only setup's choices
/// are recorded; Machine installs the catalog Petals and reads `[setup]` from
/// disk when it proposes the default policy, so no restart is needed.
fn init_beside_running_machine(home: &HomeDir) -> Result<()> {
    let config_path = home.config_path();
    let mut config = wait_for_machine_config(&config_path, MACHINE_CONFIG_WAIT)
        .with_context(|| format!("read {} for setup", config_path.display()))?;
    record_first_setup(&mut config, &config_path, true)?;
    println!("home: {}", home.root().display());
    println!("config: {}", config_path.display());
    println!("machine: running; it installs Bloom's catalog Petals itself");
    println!("next: bloom petals ls, then bloom wallet new main");
    println!("then: bloom wallet address main --qr");
    println!("fallback: bloom vfs cat /docs/README.md");
    println!("agent setup: https://bloom.directory/SKILL.md");
    Ok(())
}

fn machine_log_output(cli: &Cli) -> Result<LogOutput> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let home = match &cli.home {
        Some(path) => HomeDir::at(path),
        None => HomeDir::resolve("~/.bloom").context("resolve Machine home for logging")?,
    };
    let log_dir = home.root().join("logs");
    std::fs::create_dir_all(&log_dir)
        .with_context(|| format!("create Machine log directory at {}", log_dir.display()))?;
    std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o700))?;
    let log_path = log_dir.join("machine.jsonl");
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&log_path)
        .with_context(|| format!("open Machine log at {}", log_path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let metadata = file.metadata()?;
    Ok(LogOutput::JsonFile(
        SecureLogFile::new(&log_path, metadata.uid(), metadata.gid()).with_mode(0o600),
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn native_lifecycle(category: &str, event: &str) {
    oslog::OsLog::new("com.bloom.triad", category).default(event);
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn native_lifecycle(_category: &str, _event: &str) {}

pub(crate) async fn termination_signal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).context("register SIGTERM handler")?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.context("wait for Ctrl-C"),
        _ = sigterm.recv() => Ok(()),
    }
}

/// Calls the configured daemon endpoint. A missing daemon is always an error:
/// `init` and `serve` are the only CLI commands allowed to execute without the
/// long-running Machine process.
async fn try_ipc(
    client: &IpcClient,
    endpoint: &ResolvedEndpoint,
    method: &str,
    params: serde_json::Value,
) -> std::io::Result<serde_json::Value> {
    match client.call(method, params).await {
        Ok(v) => Ok(v),
        Err(error) => Err(map_ipc_client_error(endpoint, error)),
    }
}

async fn try_ipc_streaming<F>(
    client: &IpcClient,
    endpoint: &ResolvedEndpoint,
    method: &str,
    params: serde_json::Value,
    on_output: F,
) -> std::io::Result<IpcCallResult>
where
    F: FnMut(IpcOutputEvent) -> std::io::Result<()>,
{
    client
        .call_streaming(method, params, on_output)
        .await
        .map_err(|error| map_ipc_client_error(endpoint, error))
}

fn map_ipc_client_error(endpoint: &ResolvedEndpoint, error: IpcClientError) -> std::io::Error {
    match error {
        IpcClientError::Rpc(error) => std::io::Error::other(error),
        IpcClientError::Transport(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::io::Error::new(
                e.kind(),
                format!(
                    "Bloom daemon endpoint {} is not available: {e}; start it with 'bloom serve'",
                    endpoint.display
                ),
            )
        }
        IpcClientError::Transport(e) if is_endpoint_permission_denial(&e) => {
            endpoint_connection_error(&endpoint.display, e)
        }
        IpcClientError::Transport(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            std::io::Error::other(format!(
                "Bloom daemon endpoint {} is not responding: {e}; start it with 'bloom serve'",
                endpoint.display,
            ))
        }
        IpcClientError::Transport(e) => endpoint_connection_error(&endpoint.display, e),
        IpcClientError::Protocol(message) => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Bloom daemon endpoint {} returned {message}",
                endpoint.display
            ),
        ),
        IpcClientError::EndpointSecurity(message) => std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Bloom daemon endpoint {} is insecure: {message}",
                endpoint.display
            ),
        ),
        error @ IpcClientError::Incompatible { .. } => std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "Bloom daemon endpoint {} rejected: {error}",
                endpoint.display
            ),
        ),
    }
}

fn is_endpoint_permission_denial(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1)
}

fn endpoint_connection_error(endpoint: &str, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        error.kind(),
        format!("Bloom daemon endpoint {endpoint} failed: {error}; start it with 'bloom serve'"),
    )
}

fn system_time_to_unix_ms(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn unix_ms_to_system_time(ms: u128) -> SystemTime {
    let ms = ms.min(u64::MAX as u128) as u64;
    UNIX_EPOCH + std::time::Duration::from_millis(ms)
}

fn print_vfs_stat(
    path: &str,
    name: &str,
    kind: &str,
    mode: u32,
    size: u64,
    link_target: Option<&str>,
    modified: Option<SystemTime>,
) {
    let (modified, modified_source) = match modified {
        Some(t) => (t, "artifact"),
        None => (SystemTime::now(), "synthetic_now"),
    };
    let modified_ms = system_time_to_unix_ms(modified);
    println!("path: {path}");
    println!("name: {name}");
    println!("kind: {kind}");
    println!("mode: {:04o}", mode & 0o7777);
    println!("size: {size}");
    println!("modified_ms: {modified_ms}");
    println!("modified: {}", humantime::format_rfc3339(modified));
    println!("modified_source: {modified_source}");
    if let Some(target) = link_target {
        println!("link_target: {target}");
    }
}

fn print_vfs_stat_json(path: &str, entry: &serde_json::Value) -> Result<()> {
    let name = entry
        .get("name")
        .and_then(|v| v.as_str())
        .context("ipc lookup: missing name")?;
    let kind = entry
        .get("kind")
        .and_then(|v| v.as_str())
        .context("ipc lookup: missing kind")?;
    let mode = entry
        .get("mode")
        .and_then(|v| v.as_u64())
        .context("ipc lookup: missing mode")? as u32;
    let size = entry
        .get("size")
        .and_then(|v| v.as_u64())
        .context("ipc lookup: missing size")?;
    let link_target = entry.get("link_target").and_then(|v| v.as_str());
    let modified = entry
        .get("modified_ms")
        .and_then(|v| v.as_u64())
        .map(|ms| unix_ms_to_system_time(ms as u128));
    print_vfs_stat(path, name, kind, mode, size, link_target, modified);
    Ok(())
}

enum ConfirmProjection {
    Ceremony {
        url: String,
        expires_at_ms: u128,
        /// A Petal-staged entry's retry step; its raw confirm never sends.
        petal_next: Option<String>,
    },
    Broadcast {
        tx_hash: String,
    },
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Read what a wallet confirm achieved from the durable outbox entry: a
/// pending approval ceremony (with its URL) or an already-broadcast
/// transaction hash. Returns None when neither projection is readable.
async fn confirm_projection(
    endpoint: &ResolvedEndpoint,
    wallet: &str,
    account: u32,
    chain: &str,
    id: &str,
) -> Option<ConfirmProjection> {
    // The public approval challenge carries the live ceremony link; the
    // entry's private signing state (`ceremony.json`) is not mounted.
    let challenge_path = format!(
        "/wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{id}/approval_challenge.json"
    );
    if let Ok(bytes) = ipc_read(endpoint, &challenge_path).await {
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if let Some((url, expires_at_ms)) = live_ceremony(&value) {
            let petal_next = value
                .get("staged_by")
                .is_some_and(serde_json::Value::is_string)
                .then(|| value.get("next").and_then(serde_json::Value::as_str))
                .flatten()
                .map(str::to_string);
            return Some(ConfirmProjection::Ceremony {
                url,
                expires_at_ms,
                petal_next,
            });
        }
    }
    let sent_path =
        format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/sent/{id}/intent.json");
    if let Ok(bytes) = ipc_read(endpoint, &sent_path).await {
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if let Some(tx_hash) = value.get("tx_hash").and_then(serde_json::Value::as_str)
            && !tx_hash.trim().is_empty()
        {
            return Some(ConfirmProjection::Broadcast {
                tx_hash: tx_hash.to_string(),
            });
        }
    }
    None
}

const IPC_ERR_NOT_FOUND: i32 = -32004;
const IPC_ERR_PERMISSION_DENIED: i32 = -32007;

/// Like [`try_ipc`] but preserves the JSON-RPC error code so callers can
/// distinguish expected states (approval pending, already broadcast) from
/// unrelated backend failures.
async fn try_ipc_coded(
    client: &IpcClient,
    endpoint: &ResolvedEndpoint,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, (i32, std::io::Error)> {
    match client.call(method, params).await {
        Ok(value) => Ok(value),
        Err(error) => {
            let code = match &error {
                IpcClientError::Rpc(rpc) => rpc.rpc_code,
                _ => 0,
            };
            Err((code, map_ipc_client_error(endpoint, error)))
        }
    }
}

fn print_approval_pending(url: &str, expires_at_ms: u128, petal_next: Option<&str>, retry: &str) {
    print!(
        "{}",
        approval_pending_text(
            url,
            expires_at_ms,
            petal_next,
            &format!("{retry} (waits for the owner's approval, then sends)")
        )
    );
}

fn approval_pending_text(
    url: &str,
    expires_at_ms: u128,
    petal_next: Option<&str>,
    next: &str,
) -> String {
    let remaining = expires_at_ms.saturating_sub(unix_now_ms()) / 1000;
    match petal_next {
        Some(petal_next) => {
            format!("Approval required: {url} (expires in {remaining}s)\n{petal_next}\n")
        }
        None => format!("Approval required: {url} (expires in {remaining}s)\nNext: {next}\n"),
    }
}

/// A projected `approval_challenge.json`, if it can be read.
async fn approval_challenge(vfs: &bloom_vfs::Vfs, path: &str) -> Option<serde_json::Value> {
    let path = bloom_vfs::VfsPath::parse(&format!("/{}", path.trim_start_matches('/'))).ok()?;
    let bytes = bloom_vfs::Handler::read(vfs, &path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// What a cancel that came back approval-pending does next.
#[derive(Debug, PartialEq)]
enum PendingCancelStep {
    /// The ceremony is open: give the caller its link and exit 3.
    Wait(String, u128),
    /// The owner already approved: send the cancel again.
    Retry,
    /// The ceremony ended without approval, or cannot be read: report the error.
    Fail,
}

fn pending_cancel_step(challenge: Option<serde_json::Value>) -> PendingCancelStep {
    let Some(challenge) = challenge else {
        return PendingCancelStep::Fail;
    };
    if let Some((url, expires_at_ms)) = live_ceremony(&challenge) {
        return PendingCancelStep::Wait(url, expires_at_ms);
    }
    if challenge.get("state").and_then(serde_json::Value::as_str) == Some("active") {
        return PendingCancelStep::Retry;
    }
    PendingCancelStep::Fail
}

/// The ceremony link and expiry of an `approval_challenge.json` whose
/// ceremony has not expired.
fn live_ceremony(challenge: &serde_json::Value) -> Option<(String, u128)> {
    let url = challenge.get("ceremony_url")?.as_str()?;
    let expires_at_ms = challenge.get("expiry_ms").and_then(|field| {
        field
            .as_u64()
            .or_else(|| field.as_str().and_then(|text| text.parse().ok()))
    })?;
    let expires_at_ms = u128::from(expires_at_ms);
    (!url.trim().is_empty() && expires_at_ms > unix_now_ms())
        .then(|| (url.to_string(), expires_at_ms))
}

/// Print the mined result, waiting a few seconds for it, so the caller need
/// not read `sent/<id>/receipt.json` separately. On a chain that has not mined
/// the transaction by then, say where the receipt will appear. A reverted
/// transaction is an error, so confirm does not exit 0 for it.
async fn print_receipt(
    endpoint: &ResolvedEndpoint,
    wallet: &str,
    account: u32,
    chain: &str,
    id: &str,
) -> Result<()> {
    let path = format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/sent/{id}/receipt.json");
    // The Machine's read already waits for a receipt that is due, so bound
    // the two waits together by the clock, not by a count of reads; a read
    // still running at the deadline is abandoned.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Ok(Ok(bytes)) = tokio::time::timeout_at(deadline, ipc_read(endpoint, &path)).await {
            println!("Receipt: {}", String::from_utf8_lossy(&bytes).trim_end());
            let reverted = serde_json::from_slice::<serde_json::Value>(&bytes)
                .is_ok_and(|receipt| receipt["outcome"] == "reverted");
            anyhow::ensure!(!reverted, "the transaction was mined but reverted");
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep_until(
            deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(250)),
        )
        .await;
    }
    println!("Receipt: not mined yet; read {}", &path[1..]);
    Ok(())
}

fn confirm_context_note(projection: &ConfirmProjection) -> Option<String> {
    match projection {
        ConfirmProjection::Ceremony { url, .. } => Some(format!(
            "an unexpired approval ceremony exists at {url}; it belongs to this entry"
        )),
        ConfirmProjection::Broadcast { tx_hash } => Some(format!(
            "this entry was already broadcast as {tx_hash}; the failed request may be a repeat"
        )),
    }
}

async fn ipc_read(endpoint: &ResolvedEndpoint, path: &str) -> Result<Vec<u8>> {
    let mut streamed = Vec::new();
    let reply = try_ipc_streaming(
        &IpcClient::new(&endpoint.socket),
        endpoint,
        "read",
        serde_json::json!({ "path": path }),
        |event| match event.stream {
            IpcOutputStream::Data => {
                streamed.extend_from_slice(&event.bytes);
                Ok(())
            }
            IpcOutputStream::Stdout | IpcOutputStream::Stderr => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC read returned command output",
            )),
        },
    )
    .await
    .with_context(|| format!("ipc read {path} via {}", endpoint.display))?;
    let result = reply.result;
    if result.get("streamed").and_then(serde_json::Value::as_bool) == Some(true) {
        let expected = result
            .get("len")
            .and_then(serde_json::Value::as_u64)
            .context("ipc read: streamed response is missing len")?;
        anyhow::ensure!(
            streamed.len() as u64 == expected,
            "ipc read: streamed byte count mismatch (expected {expected}, received {})",
            streamed.len()
        );
        return Ok(streamed);
    }
    anyhow::ensure!(streamed.is_empty(), "ipc read: unexpected streamed data");
    let encoded = result
        .get("bytes_b64")
        .and_then(|value| value.as_str())
        .context("ipc read: missing bytes_b64")?;
    B64.decode(encoded).context("ipc read: bad base64")
}

/// Prints a ceremony repair (see `/status/ceremonies-repair.json`) to stderr.
fn warn_ceremony_repair(bytes: &[u8]) {
    let Ok(report) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return;
    };
    let repair = &report["repair"];
    if let (Some(summary), Some(command)) = (repair["summary"].as_str(), repair["command"].as_str())
    {
        eprintln!("warning: {summary}\nRepair on this computer: {command}");
    }
}

async fn ipc_read_to_stdout(endpoint: &ResolvedEndpoint, path: &str, context: &str) -> Result<()> {
    let bytes = ipc_read(endpoint, path)
        .await
        .with_context(|| context.to_owned())?;
    std::io::Write::write_all(&mut std::io::stdout(), &bytes)?;
    Ok(())
}

fn browser_setup_choices_saved(home: &HomeDir) -> Result<bool> {
    if !home.config_path().exists() {
        return Ok(false);
    }
    let config = bloom_proto::Config::load(&home.config_path())?;
    Ok(config.setup.complete && config.persona.is_some())
}

async fn configure_browser_setup(
    _home: &HomeDir,
    endpoint: &ResolvedEndpoint,
    wallet: &str,
    request: browser_onboarding::SetupRequest,
) -> Result<serde_json::Value> {
    let output = machine_command(
        endpoint,
        MachineCommand::OnboardingSetup {
            wallet: wallet.to_owned(),
            preset: request.persona,
            petals: request.petals,
        },
    )
    .await
    .context("persona setup requires your existing running Bloom installation")?;
    anyhow::ensure!(output.exit_code == 0, "{}", output.stderr);
    serde_json::from_str(output.stdout.trim()).context("decode persona setup result")
}

async fn apply_browser_setup(
    daemon: &Daemon,
    wallet: &str,
    preset: bloom_proto::persona::PersonaPreset,
    chosen_petals: &[String],
) -> Result<serde_json::Value> {
    let _transition = default_policy::PERSONA_TRANSITION.lock().await;
    validate_wallet_name(wallet)?;
    let wallets = daemon.wallet_projections.list_wallets().await?;
    anyhow::ensure!(
        wallets
            .iter()
            .any(|entry| entry.wallet.wallet_id.as_str() == wallet),
        "selected Bloom wallet is no longer available"
    );
    let mut config = bloom_proto::Config::load(&daemon.home.config_path())?;
    let previous = config.clone();
    default_policy::select_persona(&mut config.persona, Some(preset))?;
    let allowed = default_policy::onboarding_petals(daemon)?;
    anyhow::ensure!(
        chosen_petals.len() <= allowed.len(),
        "too many selected Petals"
    );
    let mut unique = std::collections::BTreeSet::new();
    for name in chosen_petals {
        anyhow::ensure!(
            allowed.contains(name) && unique.insert(name),
            "unknown or repeated setup Petal"
        );
    }
    // Setup records only which Petals the wallet's default policy allows, so
    // the browser's choice replaces the wallet's list. A persona change never
    // silently widens authority: live persona sessions stop below.
    config.setup.wallet_mut(wallet).petals = chosen_petals
        .iter()
        .map(|name| {
            (
                name.clone(),
                bloom_proto::config::PetalSetupConfig::default(),
            )
        })
        .collect();
    config.setup.complete = true;
    config.validate()?;
    if previous.persona != config.persona || previous.setup.wallets != config.setup.wallets {
        for projection in &wallets {
            daemon
                .stop_persona_sessions(
                    projection.wallet.wallet_id.as_str(),
                    "owner changed persona preferences",
                )
                .await?;
        }
    }
    // Persona setup changes suggestions and approval scopes only. Existing
    // wallet custody and packages stay with their normal lifecycle; no
    // first-wallet provisioning is replayed. Only `[persona]` and `[setup]`
    // are written, so the rest of the owner's config stays as they wrote it.
    let config_path = daemon.home.config_path();
    config.save_persona(&config_path)?;
    config.save_setup(&config_path)?;
    let petals: Vec<&String> = config.setup.wallet(wallet).petals.keys().collect();
    Ok(
        serde_json::json!({"setup_complete":true,"wallet":wallet,"persona":config.persona,"petals":petals}),
    )
}

async fn machine_command(
    endpoint: &ResolvedEndpoint,
    command: MachineCommand,
) -> Result<MachineCommandOutput> {
    let result = try_ipc(
        &IpcClient::new(&endpoint.socket),
        endpoint,
        "machine.execute",
        serde_json::to_value(command)?,
    )
    .await?;
    serde_json::from_value(result).context("decode daemon Machine command response")
}

async fn call_machine_command(endpoint: &ResolvedEndpoint, command: MachineCommand) -> Result<()> {
    let output = machine_command(endpoint, command).await?;
    print_machine_command_output(&output)
}

fn print_machine_command_output(output: &MachineCommandOutput) -> Result<()> {
    std::io::Write::write_all(&mut std::io::stdout(), output.stdout.as_bytes())?;
    std::io::Write::write_all(&mut std::io::stderr(), output.stderr.as_bytes())?;
    if output.exit_code != 0 {
        EXIT_CODE_OVERRIDE.store(output.exit_code, std::sync::atomic::Ordering::SeqCst);
    }
    Ok(())
}

/// Read the MCP gate without initialising or migrating anything. A home that
/// has never been initialised reads as the disabled default, so `bloom mcp
/// serve` cannot start by creating its own permission.
fn mcp_config(home: &HomeDir) -> Result<(bloom_proto::McpConfig, PathBuf)> {
    let path = home.config_path();
    if !path.exists() {
        return Ok((bloom_proto::McpConfig::default(), path));
    }
    let config = bloom_proto::Config::load(&path)
        .with_context(|| format!("load Bloom config from {}", path.display()))?;
    Ok((config.mcp, path))
}

async fn run_mcp(home: &HomeDir, endpoint: &ResolvedEndpoint, command: McpCmd) -> Result<()> {
    let (config, config_path) = mcp_config(home)?;
    let tools = bloom_mcp::TOOLS
        .iter()
        .map(|tool| tool.name)
        .collect::<Vec<_>>()
        .join(", ");
    match command {
        McpCmd::Status => {
            println!("enabled: {}", config.enabled);
            println!("config: {}", config_path.display());
            println!("transport: stdio");
            println!("endpoint: {}", endpoint.display);
            println!("protocol: {}", bloom_mcp::PROTOCOL_VERSION);
            println!("tools: {tools}");
            if !config.enabled {
                println!(
                    "enable: set `enabled = true` under `[mcp]` in {}",
                    config_path.display()
                );
            }
            Ok(())
        }
        McpCmd::Serve => {
            // The gate runs before any client bytes are read and before the
            // daemon socket is touched.
            bloom_mcp::ensure_enabled(&config, &config_path)?;
            debug!(endpoint = %endpoint.display, "cli.mcp.serve.stdio");
            let commands = Arc::new(bloom_mcp::IpcVfsCommands::new(endpoint.socket.clone()));
            bloom_mcp::McpServer::new(commands, env!("CARGO_PKG_VERSION"))
                .serve_stdio()
                .await
                .context("serve MCP over stdio")
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    anyhow::ensure!(
        !cli.version || cli.cmd.is_none(),
        "--version cannot be combined with a command"
    );
    let lifecycle_command = match cli.cmd.as_ref() {
        Some(Cmd::Init { .. }) => true,
        Some(Cmd::Serve {
            internal: Some(ServeInternal::TriadHealthCheck { .. }),
            ..
        }) => false,
        Some(Cmd::Serve { .. }) => true,
        _ => false,
    };
    let is_long_running = long_running_role(&cli).is_some();
    let (connect, ipc_socket) = if lifecycle_command {
        (None, None)
    } else if cli.connect.is_some() {
        (cli.connect, None)
    } else if cli.ipc_socket.is_some() {
        (None, cli.ipc_socket)
    } else if let Ok(endpoint) = std::env::var("BLOOM_RPC_ENDPOINT") {
        (Some(endpoint), None)
    } else {
        (
            None,
            std::env::var_os("BLOOM_IPC_SOCKET").map(PathBuf::from),
        )
    };
    let home = match cli.home {
        Some(p) => {
            debug!(path = %p.display(), "cli.home.override");
            HomeDir::at(p)
        }
        None => HomeDir::resolve("~/.bloom").context("resolving home dir")?,
    };
    let client_endpoint = if lifecycle_command {
        ResolvedEndpoint::default_for_home(&home)
    } else {
        resolve_client_endpoint(&home, connect.as_deref(), ipc_socket.as_deref())
            .context("resolve Bloom endpoint")?
    };
    if !is_long_running {
        trace!(cmd = ?cli.cmd, home = %home.root().display(), "cli.dispatch");
    }

    if cli.version {
        let client_protocol = IpcProtocolRange::supported();
        // Build every line before writing: the daemon round trip must not sit
        // between writes, or a reader that closes early (`| head -1`) turns
        // the next write into a broken-pipe panic.
        let mut out = format!("bloom {}\n", env!("CARGO_PKG_VERSION"));
        match IpcClient::new(&client_endpoint.socket)
            .call_with_protocol("version", serde_json::Value::Null)
            .await
        {
            Ok(reply) => {
                let daemon_version = reply
                    .result
                    .as_str()
                    .context("daemon version response is not a string")?;
                out.push_str(&format!(
                    "bloom-daemon {daemon_version}\n\
                     bloom-ipc {} (compatible; cli {}, daemon {})\n",
                    reply.negotiated_protocol, client_protocol, reply.daemon_protocol
                ));
            }
            Err(IpcClientError::Transport(_)) => {
                out.push_str(&format!(
                    "bloom-daemon unavailable\nbloom-ipc {client_protocol} (not negotiated)\n"
                ));
            }
            Err(IpcClientError::Incompatible { client, daemon }) => {
                out.push_str(&format!(
                    "bloom-daemon incompatible\n\
                     bloom-ipc incompatible (cli {client}, daemon {daemon})\n"
                ));
            }
            Err(error) => {
                out.push_str(&format!(
                    "bloom-daemon incompatible\n\
                     bloom-ipc {client_protocol} (not negotiated: {error})\n"
                ));
            }
        }
        write_ignoring_closed_reader(std::io::stdout().lock(), &out)
            .context("write version to stdout")?;
        return Ok(());
    }

    match cli.cmd.context("a command is required")? {
        Cmd::Onboard { no_open, if_needed } => {
            if if_needed && browser_setup_choices_saved(&home)? {
                return Ok(());
            }
            browser_onboarding::run(home, client_endpoint, no_open).await
        }
        Cmd::Init {
            no_browser,
            internal,
            persona,
        } => {
            if let Some(internal) = internal {
                return match internal {
                    #[cfg(feature = "triad-dev-harness")]
                    InitInternal::DeveloperEnrollment {
                        template_dir,
                        output_dir,
                        release_digest,
                    } => {
                        triad_enrollment::run_developer(&template_dir, &output_dir, release_digest)
                            .context("Bloom developer triad enrollment generation failed")
                    }
                    #[cfg(feature = "triad-dev-harness")]
                    InitInternal::InstallDeveloperRelayTrust {
                        control_ca,
                        receipt_keys,
                        config_dir,
                        superseded,
                    } => triad_relay_setup::run_developer(
                        &control_ca,
                        &receipt_keys,
                        superseded.as_deref(),
                        &config_dir,
                    )
                    .context("Bloom developer relay trust adoption failed"),
                    #[cfg(feature = "triad-dev-harness")]
                    InitInternal::RefreshDeveloperProvenanceCatalog {
                        template,
                        config_dir,
                    } => triad_enrollment::run_developer_provenance_refresh(&template, &config_dir)
                        .context("Bloom developer provenance catalog refresh failed"),
                    #[cfg(feature = "triad-dev-harness")]
                    InitInternal::EnrollDeveloperPetalProvenance {
                        config_dir,
                        petal_dir,
                    } => triad_enrollment::run_developer_petal_provenance(&config_dir, &petal_dir)
                        .context("Bloom developer Petal provenance enrollment failed"),
                    InitInternal::MacosEnrollment {
                        template_dir,
                        output_dir,
                        login_uid,
                        broker_uid,
                        signer_uid,
                        session_socket_gid,
                        release_digest,
                    } => triad_enrollment::run(
                        template_dir,
                        output_dir,
                        login_uid,
                        broker_uid,
                        signer_uid,
                        session_socket_gid,
                        release_digest,
                    )
                    .context("Bloom macOS enrollment generation failed"),
                    InitInternal::LinuxEnrollment {
                        template_dir,
                        output_dir,
                        login_uid,
                        broker_uid,
                        signer_uid,
                        session_socket_gid,
                        release_digest,
                    } => triad_enrollment::run_linux(
                        template_dir,
                        output_dir,
                        login_uid,
                        broker_uid,
                        signer_uid,
                        session_socket_gid,
                        release_digest,
                    )
                    .context("Bloom Linux enrollment generation failed"),
                    InitInternal::InstallRelayTrust {
                        template_dir,
                        config_dir,
                        signer_uid,
                    } => triad_relay_setup::run(&template_dir, &config_dir, signer_uid),
                    InitInternal::RefreshProvenanceCatalog {
                        template,
                        installer_identity,
                        output,
                    } => triad_enrollment::run_provenance_refresh(
                        &template,
                        &installer_identity,
                        &output,
                    )
                    .context("Bloom provenance catalog refresh failed"),
                    InitInternal::MacosIdentityRotation {
                        current_identity,
                        replacement_identity,
                    } => triad_enrollment::run_identity_rotation(
                        &current_identity,
                        &replacement_identity,
                    )
                    .context("Bloom macOS identity rotation generation failed"),
                };
            }
            if !no_browser && persona.is_none() && !structured_service_output() {
                return browser_onboarding::run(home, client_endpoint, false).await;
            }
            if !structured_service_output() {
                eprintln!("{ALPHA_DISCLOSURE}");
            }
            let (_home_permit, mut d) = match build_write_daemon(home.clone()) {
                Ok(built) => built,
                // A running Machine holds the home: packaged installs start it
                // before the owner runs `bloom init`. Setup only edits
                // `[setup]`, which Machine reads from disk when it proposes a
                // policy, and Machine installs the catalog Petals itself.
                Err(error)
                    if matches!(
                        error.downcast_ref::<HomeError>(),
                        Some(HomeError::WriteLockHeld { .. })
                    ) =>
                {
                    return init_beside_running_machine(&home);
                }
                Err(error) => return Err(error.context("init daemon")),
            };
            // Building the daemon writes a default config when none exists, and
            // `bloom serve` does the same, so the file's presence says nothing
            // about setup. The marker is saved only together with the choices.
            let first_setup = !d.config.setup.complete;
            let previous_persona = d.config.persona.clone();
            default_policy::select_persona(
                &mut d.config.persona,
                persona
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(anyhow::Error::msg)?,
            )?;
            if persona.is_none() && first_setup && d.config.persona.is_none() {
                if !no_browser
                    && !structured_service_output()
                    && default_policy::interactive_setup_available()
                {
                    default_policy::run_persona_menu(
                        &mut d.config.persona,
                        &mut std::io::stdin().lock(),
                        &mut std::io::stdout(),
                    )?;
                } else {
                    d.config.persona = Some(bloom_proto::persona::PersonaConfig::default());
                }
            }
            if persona.is_some()
                && previous_persona.is_some()
                && previous_persona != d.config.persona
            {
                d.stop_persona_sessions(
                    bloom_proto::config::DEFAULT_POLICY_WALLET,
                    "owner changed persona during init",
                )
                .await?;
            }
            if first_setup {
                if !no_browser
                    && !structured_service_output()
                    && default_policy::interactive_setup_available()
                {
                    default_policy::run_setup_menu(
                        d.config.setup.main_mut(),
                        &mut std::io::stdin().lock(),
                        &mut std::io::stdout(),
                    )?;
                } else {
                    default_policy::accept_setup_suggestions(d.config.setup.main_mut());
                    println!(
                        "{}",
                        default_policy::chosen_without_asking(d.config.setup.main())
                    );
                }
                d.config.setup.complete = true;
                // Only `[setup]` is written: the rest of the owner's config,
                // comments included, stays as they wrote it. A config Bloom
                // cannot write, such as one the owner made read-only, does
                // not stop the Petals installing: without the choices saved,
                // no default policy is proposed, and the owner is told what
                // to add.
                let config_path = d.home.config_path();
                if let Err(error) = d.config.save_setup(&config_path) {
                    let setup = d.config.setup_toml().unwrap_or_default();
                    eprintln!(
                        "warning: could not save setup's choices to {}: {error}\n\
                         Bloom still installs its Petals, but proposes no default policy until \
                         the config has:\n\n{setup}",
                        config_path.display()
                    );
                }
            }
            // `[persona]` is saved on its own, like `[setup]`, so the rest of
            // the owner's config stays as they wrote it. Like `[setup]`, a
            // config Bloom cannot write does not stop the Petals installing.
            if let Err(error) = d.config.save_persona(&d.home.config_path()) {
                eprintln!(
                    "warning: could not save the persona choice to {}: {error}",
                    d.home.config_path().display()
                );
            }
            let preinstalled = github_source::ensure_preinstalled_petals(&home, &d)
                .context("provision canonical pre-installed Petals")?;
            println!("home: {}", d.home.root().display());
            println!("config: {}", d.home.config_path().display());
            println!("chains: {:?}", d.chains.list_names());
            println!("preinstalled_petals: {preinstalled:?}");
            println!(
                "{}",
                default_policy::persona_message(d.config.persona.as_ref())
            );
            println!("next: bloom wallet new main");
            if d.config.persona.as_ref().is_some_and(|persona| {
                persona.preset != bloom_proto::persona::PersonaPreset::Custodian
            }) {
                println!(
                    "after wallet and policy approval: bloom wallet persona activate main --account 0; approve each proposed scope, then repeat until all are active"
                );
            }
            println!("then: bloom wallet address main --qr");
            println!("packaged Linux mount: systemctl --user status bloom-machine.service");
            println!("standalone mount: mkdir -p ~/bloom && bloom serve --mount ~/bloom");
            println!("fallback: bloom vfs cat /docs/README.md");
            println!("agent setup: https://bloom.directory/SKILL.md");
            Ok(())
        }
        Cmd::Deploy(args) => deploy::run(client_endpoint, args).await,
        Cmd::Status => call_machine_command(&client_endpoint, MachineCommand::Status).await,
        Cmd::Audit(command) => {
            let command = match command {
                AuditCmd::Status => MachineCommand::AuditStatus,
                AuditCmd::Reconcile {
                    correlation_id,
                    outcome,
                    confirm,
                } => MachineCommand::AuditReconcile {
                    correlation_id,
                    outcome,
                    confirm,
                },
            };
            call_machine_command(&client_endpoint, command).await
        }
        // Like `cat a b` and `ls a b`: every path is tried, a failure is
        // reported and the rest still print, and the exit code says one failed.
        Cmd::Vfs(VfsCmd::Cat { paths }) => {
            let client = IpcClient::new(&client_endpoint.socket);
            let mut failed = None;
            for path in &paths {
                let read = async {
                    let res = try_ipc(
                        &client,
                        &client_endpoint,
                        "read",
                        serde_json::json!({ "path": path }),
                    )
                    .await
                    .with_context(|| format!("ipc read via {}", client_endpoint.display))?;
                    let b64 = res
                        .get("bytes_b64")
                        .and_then(|v| v.as_str())
                        .context("ipc read: missing bytes_b64")?;
                    let bytes = B64.decode(b64).context("ipc read: bad base64")?;
                    std::io::Write::write_all(&mut std::io::stdout(), &bytes)?;
                    anyhow::Ok(())
                };
                if let Err(error) = read.await {
                    if paths.len() == 1 {
                        return Err(error);
                    }
                    eprintln!("error: {path}: {error:#}");
                    failed = Some(path);
                }
            }
            debug!(endpoint = %client_endpoint.display, "cli.vfs.cat.via_ipc");
            match failed {
                Some(path) => bail!("could not read {path}"),
                None => Ok(()),
            }
        }
        Cmd::Vfs(VfsCmd::Ls { paths }) => {
            let client = IpcClient::new(&client_endpoint.socket);
            let mut failed = None;
            for path in &paths {
                let list = async {
                    let res = try_ipc(
                        &client,
                        &client_endpoint,
                        "list",
                        serde_json::json!({ "path": path }),
                    )
                    .await
                    .with_context(|| format!("ipc list via {}", client_endpoint.display))?;
                    let arr = res.as_array().context("ipc list: expected array")?;
                    if paths.len() > 1 {
                        println!("{path}:");
                    }
                    for e in arr {
                        let name = e.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                        let kind = match e.get("kind").and_then(|v| v.as_str()).unwrap_or("file") {
                            "dir" => "Dir",
                            "symlink" => "Symlink",
                            _ => "File",
                        };
                        println!("{}\t{}", name, kind);
                    }
                    anyhow::Ok(())
                };
                if let Err(error) = list.await {
                    if paths.len() == 1 {
                        return Err(error);
                    }
                    eprintln!("error: {path}: {error:#}");
                    failed = Some(path);
                }
            }
            debug!(endpoint = %client_endpoint.display, "cli.vfs.ls.via_ipc");
            match failed {
                Some(path) => bail!("could not list {path}"),
                None => Ok(()),
            }
        }
        Cmd::Vfs(VfsCmd::Stat { path }) => {
            let client = IpcClient::new(&client_endpoint.socket);
            let res = try_ipc(
                &client,
                &client_endpoint,
                "lookup",
                serde_json::json!({ "path": path }),
            )
            .await
            .with_context(|| format!("ipc lookup via {}", client_endpoint.display))?;
            debug!(endpoint = %client_endpoint.display, "cli.vfs.stat.via_ipc");
            print_vfs_stat_json(&path, &res)?;
            Ok(())
        }
        Cmd::Vfs(VfsCmd::Write { path, body, data }) => {
            let body = match data.or(body) {
                Some(s) => s.into_bytes(),
                None => {
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)?;
                    buf
                }
            };
            let params = serde_json::json!({ "path": path, "bytes_b64": B64.encode(&body) });
            if let ["wallets", wallet, "policy.json"] = path
                .trim_matches('/')
                .split('/')
                .collect::<Vec<_>>()
                .as_slice()
            {
                return write_policy(&client_endpoint, wallet, params).await;
            }
            let client = IpcClient::new(&client_endpoint.socket);
            let written = match try_ipc_coded(&client, &client_endpoint, "write", params).await {
                Ok(written) => written,
                Err((IPC_ERR_PERMISSION_DENIED, error)) => {
                    if let Some((url, waits)) = petal_approval_pending(&error.to_string()) {
                        match url {
                            Some(url) => println!("Approval required: {url}"),
                            None => println!("Approval required (pending owner approval)."),
                        }
                        if waits {
                            println!(
                                "Next: the same write again (waits for the owner's approval, then sends)"
                            );
                        } else {
                            println!(
                                "Next: tell the owner; once they approve, run the same write again"
                            );
                        }
                        EXIT_CODE_OVERRIDE
                            .store(EXIT_APPROVAL_PENDING, std::sync::atomic::Ordering::SeqCst);
                        return Ok(());
                    }
                    return Err(anyhow::Error::new(error)
                        .context(format!("ipc write via {}", client_endpoint.display)));
                }
                Err((_, error)) => {
                    return Err(anyhow::Error::new(error)
                        .context(format!("ipc write via {}", client_endpoint.display)));
                }
            };
            // A confirm that sent answers with its receipts; a new.tx
            // write, with what it staged.
            if let Some(report) = ["sent", "staged"]
                .into_iter()
                .find_map(|key| written.get(key).and_then(serde_json::Value::as_str))
            {
                println!("{report}");
            }
            // A send.tx that staged did what it was asked: exit 0, so an
            // agent's shell does not report the stage as a failed command.
            if let Some(text) = written["approval_pending"]["text"].as_str() {
                println!("{text}");
            }
            debug!(endpoint = %client_endpoint.display, "cli.vfs.write.via_ipc");
            Ok(())
        }
        Cmd::Mcp(command) => run_mcp(&home, &client_endpoint, command).await,
        Cmd::Request(RequestCmd::New {
            request,
            wallet,
            dry_run,
        }) => {
            let body = request_body_with_wallet(request, wallet.as_deref());
            let path = if dry_run {
                "/requests/new.dry-run"
            } else {
                "/requests/new"
            };
            let client = IpcClient::new(&client_endpoint.socket);
            try_ipc(
                &client,
                &client_endpoint,
                "write_with_lookup",
                serde_json::json!({
                    "path": path,
                    "bytes_b64": B64.encode(body.as_bytes()),
                    "projection_path": "/requests/latest",
                }),
            )
            .await
            .with_context(|| format!("ipc request new via {}", client_endpoint.display))
            .and_then(|entry| {
                let target = entry
                    .get("link_target")
                    .and_then(serde_json::Value::as_str)
                    .context("ipc request new: latest projection is missing link_target")?;
                println!("request: {target}");
                Ok(entry)
            })?;
            debug!(endpoint = %client_endpoint.display, "cli.request.new.via_ipc");
            if dry_run {
                println!("dry_run: true (unpaid probe/staging only; no spend/signing)");
            }
            Ok(())
        }
        Cmd::Request(RequestCmd::Plan { id }) => {
            ipc_read_to_stdout(
                &client_endpoint,
                &format!("/requests/{id}/plan.md"),
                "request plan",
            )
            .await?;
            Ok(())
        }
        Cmd::Request(RequestCmd::Confirm { id, text }) => {
            let path = format!("/requests/{id}/confirm");
            let body = text.into_bytes();
            let client = IpcClient::new(&client_endpoint.socket);
            // Confirmation uses the ordinary Machine VFS lane. Any signing
            // requirement must be satisfied through Broker; the CLI never
            // accepts an unlock secret or hosts a ceremony.
            let confirm_params = serde_json::json!({
                "path": path,
                "bytes_b64": B64.encode(&body),
            });
            try_ipc(&client, &client_endpoint, "write", confirm_params)
                .await
                .with_context(|| format!("ipc request confirm via {}", client_endpoint.display))?;
            debug!(endpoint = %client_endpoint.display, "cli.request.confirm.via_ipc");
            Ok(())
        }
        Cmd::Request(RequestCmd::Body { id }) => {
            ipc_read_to_stdout(
                &client_endpoint,
                &format!("/requests/{id}/response/body"),
                "request body",
            )
            .await?;
            Ok(())
        }
        Cmd::Request(RequestCmd::Receipt { id }) => {
            ipc_read_to_stdout(
                &client_endpoint,
                &format!("/requests/{id}/receipt.json"),
                "request receipt",
            )
            .await?;
            Ok(())
        }
        Cmd::Wallet(WalletCmd::New {
            name,
            local,
            no_wait,
        }) => {
            default_policy::create_wallet_then_default_policy(
                &client_endpoint,
                name,
                MachineCustodyKind::New,
                local,
                no_wait,
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Import {
            name,
            raw_private_key,
            local,
            no_wait,
        }) => {
            default_policy::create_wallet_then_default_policy(
                &client_endpoint,
                name,
                wallet_import_kind(raw_private_key),
                local,
                no_wait,
            )
            .await
        }
        Cmd::Wallet(WalletCmd::DefaultPolicy { name }) => {
            // Wait out a policy lock another command holds; a ceremony this
            // command opens extends the deadline to its own expiry.
            default_policy::wait_for_default_policy(
                &client_endpoint,
                &name,
                current_unix_ms().saturating_add(default_policy::POLICY_LOCK_GRACE_MS),
            )
            .await
        }
        Cmd::Wallet(WalletCmd::MigratePasskey { receipt }) => {
            use std::io::Read as _;

            let descriptor = rustix::fs::open(
                &receipt,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("open migration receipt {}", receipt.display()))?;
            let mut file = std::fs::File::from(descriptor);
            let metadata = file
                .metadata()
                .with_context(|| format!("inspect migration receipt {}", receipt.display()))?;
            if !metadata.file_type().is_file() || metadata.len() > 64 * 1024 {
                anyhow::bail!("migration receipt must be a regular file no larger than 64 KiB");
            }
            let mut encoded = Vec::with_capacity(metadata.len() as usize);
            (&mut file)
                .take(64 * 1024 + 1)
                .read_to_end(&mut encoded)
                .with_context(|| format!("read migration receipt {}", receipt.display()))?;
            if encoded.len() > 64 * 1024 {
                anyhow::bail!("migration receipt exceeds 64 KiB");
            }
            let receipt: LegacyMigrationReceiptFile =
                serde_json::from_slice(&encoded).context("parse legacy migration receipt")?;
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletMigrate {
                    receipt: serde_json::from_value(serde_json::to_value(receipt)?)?,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Persona(PersonaCmd::Set { wallet, preset })) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::PersonaPreferencesSet {
                    wallet,
                    preset: preset.parse().map_err(anyhow::Error::msg)?,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Persona(PersonaCmd::Activate {
            wallet,
            account,
            proposal,
            selection,
        })) => {
            if let Some(path) = proposal {
                let mut file =
                    std::fs::File::open(&path).context("open reviewed persona proposal")?;
                if !file.metadata()?.is_file() {
                    anyhow::bail!("persona proposal must be a regular file");
                }
                let mut bytes = Vec::new();
                (&mut file).take(262_145).read_to_end(&mut bytes)?;
                if bytes.len() > 262_144 {
                    anyhow::bail!("persona proposal exceeds 256 KiB");
                }
                let proposal: bloom_machine_client::PersonaSessionProposal =
                    serde_json::from_slice(&bytes)
                        .context("decode reviewed frozen persona proposal")?;
                if proposal.terms.wallet_id.as_str() != wallet || proposal.account != account {
                    anyhow::bail!("proposal wallet/account differs from the selected route");
                }
                return call_machine_command(
                    &client_endpoint,
                    MachineCommand::PersonaSessionPrepare {
                        proposal: Box::new(proposal),
                    },
                )
                .await;
            }
            let selection = selection
                .map(|path| -> anyhow::Result<_> {
                    let mut file = std::fs::File::open(path).context("open session selection")?;
                    if !file.metadata()?.is_file() {
                        anyhow::bail!("session selection must be a regular file");
                    }
                    let mut bytes = Vec::new();
                    (&mut file).take(262_145).read_to_end(&mut bytes)?;
                    if bytes.len() > 262_144 {
                        anyhow::bail!("session selection exceeds 256 KiB");
                    }
                    Ok(serde_json::from_slice::<
                        bloom_machine_client::PersonaSessionSelection,
                    >(&bytes)?)
                })
                .transpose()?;
            println!(
                "persona coverage: independent token allowances per Petal/account, with recurring rolling windows. Allowances add together across Petals and accounts. They limit signed volume; cancelling signed orders does not refund usage, and open orders are not limited by the window. Separate venue limits may be lower. Approve each returned scope once; repeated activation resumes existing authority. Unsupported actions retain owner approval."
            );
            call_machine_command(
                &client_endpoint,
                MachineCommand::PersonaSessionActivateConfigured {
                    wallet,
                    account,
                    selection,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Persona(PersonaCmd::Rearm { wallet, approval })) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::PersonaSessionsRearm { wallet, approval },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Persona(PersonaCmd::Status { wallet })) => {
            call_machine_command(&client_endpoint, MachineCommand::PersonaSessions { wallet }).await
        }
        Cmd::Wallet(WalletCmd::Persona(PersonaCmd::Stop { wallet, reason })) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::PersonaSessionsStop { wallet, reason },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::List) => {
            call_machine_command(&client_endpoint, MachineCommand::WalletList).await
        }
        Cmd::Wallet(WalletCmd::Projection { name }) => {
            call_machine_command(&client_endpoint, MachineCommand::WalletProjection { name }).await
        }
        Cmd::Wallet(WalletCmd::Accounts { name }) => {
            call_machine_command(&client_endpoint, MachineCommand::WalletAccounts { name }).await
        }
        Cmd::Wallet(WalletCmd::AccountRetire { name, fingerprint }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletAccountRetire { name, fingerprint },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Address {
            name,
            profile,
            fingerprint,
            qr,
            qr_out,
        }) => {
            let result = machine_command(
                &client_endpoint,
                MachineCommand::WalletAddress {
                    name,
                    profile,
                    fingerprint,
                },
            )
            .await?;
            let address = result.stdout;
            if let Some(path) = qr_out {
                match commands::qr::render_qr_svg(&address) {
                    Some(svg) => {
                        std::fs::write(&path, svg)
                            .with_context(|| format!("write QR SVG to {}", path.display()))?;
                        eprintln!("wrote deposit QR SVG: {}", path.display());
                    }
                    None => anyhow::bail!("address too large to encode as a QR code"),
                }
            }
            if qr && let Some(code) = commands::qr::render_qr(&address) {
                println!("{code}");
            }
            println!("{address}");
            Ok(())
        }
        Cmd::Wallet(WalletCmd::Unlock { name }) => {
            call_machine_command(&client_endpoint, MachineCommand::WalletUnlock { name }).await
        }
        Cmd::Wallet(WalletCmd::UpdatePolicy {
            name,
            file,
            assurance_level,
        }) => {
            let metadata = std::fs::metadata(&file)
                .with_context(|| format!("inspect proposed policy {}", file.display()))?;
            anyhow::ensure!(
                metadata.is_file() && metadata.len() <= MAX_POLICY_DOCUMENT_BYTES,
                "proposed policy must be a regular file no larger than {MAX_POLICY_DOCUMENT_BYTES} bytes"
            );
            let policy = std::fs::read(&file)
                .with_context(|| format!("read proposed policy {}", file.display()))?;
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletPolicyPrepare {
                    name,
                    policy,
                    assurance_level,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::CommitPolicy { operation_id }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletPolicyCommit { operation_id },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::AddPasskey { name, to }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletAddPasskey {
                    name,
                    local: matches!(to, Some(PasskeyDestination::Local)),
                    remote: matches!(to, Some(PasskeyDestination::Remote)),
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::RebindPasskey { name, local }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletCustody {
                    name,
                    kind: MachineCustodyKind::Rebind,
                    local,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Delete { name }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletCustody {
                    name,
                    kind: MachineCustodyKind::Delete,
                    local: false,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Stage {
            wallet,
            chain,
            account,
            intent,
            confirm,
        }) => {
            let body = match intent {
                Some(s) => s,
                None => {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                    buf
                }
            };
            let path = format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/new.tx");
            let client = IpcClient::new(&client_endpoint.socket);
            let projection = try_ipc(
                &client,
                &client_endpoint,
                "write_with_lookup",
                serde_json::json!({
                    "path": path,
                    "bytes_b64": B64.encode(body.as_bytes()),
                    "projection_path": format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/latest"),
                }),
            )
            .await
            .with_context(|| format!("ipc wallet stage via {}", client_endpoint.display))?;
            debug!(endpoint = %client_endpoint.display, "cli.wallet.stage.via_ipc");
            let target = projection
                .get("link_target")
                .and_then(serde_json::Value::as_str)
                .context("ipc wallet stage: latest projection is missing link_target")?;
            let id = target
                .strip_prefix("pending/")
                .context("ipc wallet stage: invalid latest target")?;
            println!("{id}");
            // stdout stays the bare id for scripts. The review an agent would
            // otherwise fetch with three more reads goes to stderr.
            let entry = format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{id}");
            // The plan's last section explains the confirm file; the command
            // printed below replaces it.
            match ipc_read(&client_endpoint, &format!("{entry}/plan.md")).await {
                Ok(bytes) => {
                    let plan = String::from_utf8_lossy(&bytes);
                    let plan = plan.split("\n## Confirm").next().unwrap_or_default();
                    eprintln!("{}", plan.trim_end());
                }
                Err(_) => eprintln!("plan not available; read {}/plan.md", &entry[1..]),
            }
            // The plan lists each policy result. The full check is worth its
            // lines only when something did not pass.
            match ipc_read(&client_endpoint, &format!("{entry}/policy_check.json")).await {
                Ok(bytes) => {
                    let passed = serde_json::from_slice::<Vec<serde_json::Value>>(&bytes)
                        .is_ok_and(|checks| checks.iter().all(|check| check["outcome"] == "pass"));
                    if !passed {
                        eprintln!(
                            "--- policy_check.json\n{}",
                            String::from_utf8_lossy(&bytes).trim_end()
                        );
                    }
                }
                Err(_) => eprintln!(
                    "policy check not available; read {}/policy_check.json",
                    &entry[1..]
                ),
            }
            if confirm {
                return wallet_confirm(
                    &client_endpoint,
                    wallet,
                    chain,
                    id.to_owned(),
                    account,
                    "y".into(),
                )
                .await;
            }
            eprintln!(
                "Next: bloom wallet confirm {wallet} {chain} {id}{}",
                account_flag(account)
            );
            Ok(())
        }
        Cmd::Wallet(WalletCmd::Confirm {
            wallet,
            chain,
            id,
            account,
            text,
        }) => wallet_confirm(&client_endpoint, wallet, chain, id, account, text).await,
        Cmd::Wallet(WalletCmd::Cancel {
            wallet,
            account,
            chain,
            id,
            text,
        }) => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletOutboxCancel {
                    wallet,
                    account,
                    chain,
                    id,
                    text,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::Replace {
            wallet,
            account,
            chain,
            id,
            intent,
        }) => {
            let body = match intent {
                Some(s) => s,
                None => {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                    buf
                }
            };
            call_machine_command(
                &client_endpoint,
                MachineCommand::WalletOutboxReplace {
                    wallet,
                    account,
                    chain,
                    id,
                    intent: body,
                },
            )
            .await
        }
        Cmd::Wallet(WalletCmd::ConfirmBatch {
            wallet,
            account,
            txs,
            text,
        }) => {
            if txs.is_empty() {
                bail!("confirm-batch needs at least one tx ref like base:0001-abc");
            }
            for tx in &txs {
                let _ = parse_batch_tx_ref(tx)?;
            }
            let request = bloom_daemon::ipc::BatchConfirmIpcRequest {
                wallet,
                account,
                txs,
                text,
            };
            let client = IpcClient::new(&client_endpoint.socket);
            let result = try_ipc(
                &client,
                &client_endpoint,
                "confirm_batch",
                serde_json::to_value(&request)?,
            )
            .await
            .with_context(|| format!("ipc wallet confirm-batch via {}", client_endpoint.display))?;
            debug!(endpoint = %client_endpoint.display, "cli.wallet.confirm_batch.via_ipc");
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        Cmd::Ceremony(CeremonyCmd::Surfaces) => {
            ipc_read_to_stdout(
                &client_endpoint,
                "/status/ceremonies.json",
                "ceremony surfaces",
            )
            .await?;
            // Advisory: stdout stays Broker's projection; an older daemon
            // without the repair file simply prints nothing extra.
            if let Ok(bytes) = ipc_read(&client_endpoint, "/status/ceremonies-repair.json").await {
                warn_ceremony_repair(&bytes);
            }
            Ok(())
        }
        Cmd::Ceremony(command) => {
            let (action, operation_id) = match command {
                CeremonyCmd::Surfaces => unreachable!("handled above"),
                CeremonyCmd::Status { operation_id } => {
                    (MachineCeremonyAction::Status, operation_id)
                }
                CeremonyCmd::Cancel { operation_id } => {
                    (MachineCeremonyAction::Cancel, operation_id)
                }
                CeremonyCmd::Result { operation_id } => {
                    (MachineCeremonyAction::Result, operation_id)
                }
            };
            call_machine_command(
                &client_endpoint,
                MachineCommand::Ceremony {
                    action,
                    operation_id,
                },
            )
            .await
        }
        Cmd::Operation(command) => {
            let (action, operation_id) = match command {
                OperationCmd::Status { operation_id } => {
                    (MachineOperationAction::Status, operation_id)
                }
                OperationCmd::Cancel { operation_id } => {
                    (MachineOperationAction::Cancel, operation_id)
                }
            };
            call_machine_command(
                &client_endpoint,
                MachineCommand::Operation {
                    action,
                    operation_id,
                },
            )
            .await
        }
        Cmd::Serve {
            endpoint,
            mut mount,
            mount_home,
            mount_nfs_listen,
            mount_from_fstab,
            internal,
        } => {
            if let Some(internal) = internal {
                return match internal {
                    ServeInternal::TriadHealthCheck { expected_build } => machine_command(
                        &client_endpoint,
                        MachineCommand::TriadHealth { expected_build },
                    )
                    .await
                    .map(|_| ())
                    .context("Bloom triad health check failed"),
                    ServeInternal::TriadPfMonitorOnce => {
                        pf_monitor::run_once().context("Bloom session lifecycle monitor failed")
                    }
                    ServeInternal::TriadPfMonitor => pf_monitor::run()
                        .await
                        .context("Bloom session lifecycle monitor failed"),
                    ServeInternal::SessionSentinel => session_sentinel::run()
                        .await
                        .context("Bloom session sentinel failed"),
                };
            }
            if !structured_service_output() {
                eprintln!("{ALPHA_DISCLOSURE}");
            }
            if activation_health_only()? {
                return serve_activation_health(&home, endpoint.as_deref()).await;
            }
            if mount_home {
                let login_home = home
                    .root()
                    .parent()
                    .context("resolve login home from Bloom home")?;
                let login_mount = login_home.join("bloom");
                std::fs::create_dir_all(&login_mount).with_context(|| {
                    format!(
                        "create login user's Bloom mount at {}",
                        login_mount.display()
                    )
                })?;
                mount = Some(login_mount);
            }
            let (_home_permit, d) = build_write_daemon(home.clone())?;
            let mount_handle =
                mount_bloom(&d, mount.as_deref(), mount_nfs_listen, mount_from_fstab).await?;
            let chains: Vec<String> = d.chains.list_names();
            if !structured_service_output() {
                println!(
                    "bloom serve: home={} chains={:?}",
                    d.home.root().display(),
                    chains
                );
                if let Some(mount_path) = mount.as_deref() {
                    println!("mount: {}", mount_path.display());
                }
            }
            let endpoint = resolve_server_endpoint(&d.home, endpoint.as_deref())
                .context("resolve serve endpoint")?;
            let socket = endpoint.socket.clone();
            if !structured_service_output() {
                println!("ipc endpoint: {}", endpoint.display);
                println!("ipc socket: {}", socket.display());
            }
            let release_digest = std::env::var("BLOOM_RELEASE_DIGEST").ok();
            info!(
                event = "service.identity_loaded",
                service_id = "bloom-machine",
                enrolled_login_uid = rustix::process::geteuid().as_raw(),
                release_digest = release_digest.as_deref()
            );
            let service_span = bloom_service_observability::service_span(
                "machine",
                env!("CARGO_PKG_VERSION"),
                "bloom-machine",
                Some(rustix::process::geteuid().as_raw()),
                release_digest.as_deref(),
            );
            info!(
                event = "service.configuration_loaded",
                chain_count = chains.len(),
                listener_kind = "unix",
                mount_enabled = mount.is_some()
            );
            let server = IpcServer::new(d.vfs.clone(), env!("CARGO_PKG_VERSION"), chains)
                .with_browser_opener(Arc::new(bloom_vfs::owner_wait::open_in_default_browser))
                .with_petals(d.petals.clone())
                .with_active_session_slots(d.active_session_slots.clone())
                .with_petal_runtime_endpoints(
                    d.config
                        .petals
                        .runtime
                        .iter()
                        .map(|(name, runtime)| (name.clone(), runtime.endpoints.clone()))
                        .collect(),
                )
                .with_petal_source_installer(Arc::new(CanonicalPetalSourceInstaller {
                    home: home.clone(),
                    daemon: d.clone(),
                }))
                .with_batch_confirmation(
                    d.batch_confirmation_service().map_err(anyhow::Error::msg)?,
                )
                .with_machine_commands(Arc::new(DaemonMachineCommands {
                    home: home.clone(),
                    endpoint: endpoint.clone(),
                    daemon: d.clone(),
                }));
            let provisioning_context = server.petal_operation_context();
            let provisioning = Arc::new(std::sync::Mutex::new(None));
            let ready_provisioning = provisioning.clone();
            let ready_context = provisioning_context.clone();
            let ready_daemon = d.clone();
            let server = server.with_ready_callback(Arc::new(move || {
                emit_machine_ready();
                let daemon = ready_daemon.clone();
                let context = ready_context.clone();
                *ready_provisioning.lock().expect("provisioning handle") =
                    Some(tokio::task::spawn_blocking(move || {
                        // Machine is already serving, so a Petal's code can be
                        // running when its update would activate, and a
                        // download can fail. Those installs are tried again
                        // rather than left out.
                        petal_provisioning::provision_and_retry(&daemon, &context)
                    }));
            }));
            // Start audited and durable background effects only after every
            // fallible serve setup step has succeeded. The handle is shut
            // down and awaited before the runtime can return.
            let sweeper = {
                let _entered = service_span.enter();
                d.spawn_background_tasks()
            };
            let server2 = server.clone();
            // Trigger graceful shutdown on Ctrl-C or SIGTERM.
            let shutdown_span = service_span.clone();
            let shutdown = tokio::spawn(
                async move {
                    #[cfg(unix)]
                    {
                        use tokio::signal::unix::{SignalKind, signal};
                        let mut sigterm = signal(SignalKind::terminate())
                            .expect("SIGTERM handler registration failed");
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => info!("cli.serve.ctrl_c_received"),
                            _ = sigterm.recv() => info!("cli.serve.sigterm_received"),
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = tokio::signal::ctrl_c().await;
                        info!("cli.serve.ctrl_c_received");
                    }
                    server2.trigger_shutdown();
                }
                .instrument(shutdown_span),
            );
            let serve_result = async { server.serve(&socket).await }
                .instrument(service_span.clone())
                .await
                .context("ipc serve");
            shutdown.abort();
            provisioning_context.cancel();
            let provisioning_task = provisioning.lock().expect("provisioning handle").take();
            if let Some(task) = provisioning_task
                && let Err(error) = task.await
            {
                warn!(%error, "petal.provisioning_worker_failed");
            }
            // Stop the outbox expiry sweeper (fix #3) and any other
            // daemon-owned workers (watch executor, etc., fix #6).
            let unmount_result = async {
                let result = unmount_bloom(mount_handle).await;
                sweeper.shutdown().await;
                d.shutdown().await;
                result
            }
            .instrument(service_span.clone())
            .await;
            serve_result?;
            unmount_result?;
            service_span.in_scope(|| {
                info!(event = "service.shutdown", "cli.serve.shutdown_complete");
            });
            if !structured_service_output() {
                println!("shutting down");
            }
            Ok(())
        }
        Cmd::Update(cmd) => {
            let command = match cmd {
                UpdateCmd::Status => MachineCommand::UpdateStatus,
                UpdateCmd::Check => MachineCommand::UpdateCheck,
            };
            call_machine_command(&client_endpoint, command).await
        }
        Cmd::Petals(cmd) => run_petals(&client_endpoint, cmd).await,

        Cmd::Completions { shell } => {
            call_machine_command(
                &client_endpoint,
                MachineCommand::Completions {
                    shell: shell.to_string(),
                },
            )
            .await
        }
        Cmd::Ipc(IpcCmd::Call { method, params }) => {
            let endpoint = client_endpoint;
            if !endpoint.socket.exists() {
                debug!(endpoint = %endpoint.display, "cli.ipc.call.no_socket: daemon may not be running");
            }
            let client = IpcClient::new(&endpoint.socket);
            let v: serde_json::Value = match params {
                Some(s) => serde_json::from_str(&s).context("parse params JSON")?,
                None => serde_json::Value::Null,
            };
            debug!(%method, endpoint = %endpoint.display, "cli.ipc.call");
            let result = try_ipc(&client, &endpoint, &method, v).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
    }
}

#[derive(Clone)]
struct CanonicalPetalSourceInstaller {
    home: HomeDir,
    daemon: Daemon,
}

impl bloom_daemon::ipc::PetalSourceInstallService for CanonicalPetalSourceInstaller {
    fn install_source(
        &self,
        params: serde_json::Value,
        context: bloom_daemon::ipc::IpcOperationContext,
    ) -> Result<serde_json::Value, String> {
        let path = params
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "missing 'path'".to_owned())?;
        let requested_ref = params.get("ref").and_then(serde_json::Value::as_str);
        let repo = github_source::parse_github_install_url(path)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                "trusted source installer requires a GitHub repository URL".to_owned()
            })?;
        let installed = match github_source::install_github_source_streaming(
            &self.home,
            &self.daemon,
            &repo,
            requested_ref,
            &context,
        ) {
            Ok(installed) => installed,
            Err(error) => {
                if let Some(failure) = github_source::source_install_failure(&error) {
                    return Ok(serde_json::json!({
                        "progress_lines": failure.progress,
                        "build_stdout_b64": B64.encode(&failure.stdout),
                        "build_stderr_b64": B64.encode(&failure.stderr),
                        "completion_progress_lines": failure.completion_progress,
                        "operation_error": failure.message,
                    }));
                }
                return Err(format!("{error:#}"));
            }
        };
        let selected = installed
            .provenance
            .selected_tag
            .as_deref()
            .unwrap_or(&installed.provenance.requested_ref);
        Ok(serde_json::json!({
            "hash": installed.result.hash,
            "mode": "petal",
            "size": installed.result.size,
            "already_present": installed.result.already_present,
            "petal_mount": installed.meta.petal.as_ref().map(|petal| format!("petals/{}/", petal.name)),
            "routes": installed.index.routes.len(),
            "source": format!("{}/{}@{}", installed.provenance.owner, installed.provenance.repo, selected),
            "resolved_commit": installed.provenance.resolved_commit,
            "progress_lines": installed.progress,
            "build_stdout_b64": B64.encode(&installed.build_stdout),
            "build_stderr_b64": B64.encode(&installed.build_stderr),
            "completion_progress_lines": installed.completion_progress,
            "consent_lines": petal_consent_lines(&installed.consent),
        }))
    }
}

fn required_petal_string<'a>(value: &'a serde_json::Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("ipc petals response: missing {field}"))
}

fn required_petal_u64(value: &serde_json::Value, field: &str) -> Result<u64> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .with_context(|| format!("ipc petals response: missing {field}"))
}

fn print_ipc_lines(value: &serde_json::Value, field: &str) -> Result<()> {
    for line in value
        .get(field)
        .and_then(serde_json::Value::as_array)
        .with_context(|| format!("ipc petals response: missing {field}"))?
    {
        println!(
            "{}",
            line.as_str()
                .with_context(|| format!("ipc petals response: non-string {field}"))?
        );
    }
    Ok(())
}

fn print_ipc_captured_build_output(value: &serde_json::Value) -> Result<()> {
    if let Some(stdout) = value
        .get("build_stdout_b64")
        .and_then(serde_json::Value::as_str)
    {
        let bytes = B64.decode(stdout).context("decode captured build stdout")?;
        std::io::Write::write_all(&mut std::io::stdout(), &bytes)?;
        std::io::Write::flush(&mut std::io::stdout())?;
    }
    if let Some(stderr) = value
        .get("build_stderr_b64")
        .and_then(serde_json::Value::as_str)
    {
        let bytes = B64.decode(stderr).context("decode captured build stderr")?;
        std::io::Write::write_all(&mut std::io::stderr(), &bytes)?;
        std::io::Write::flush(&mut std::io::stderr())?;
    }
    Ok(())
}

fn write_ipc_output_event(event: IpcOutputEvent) -> std::io::Result<()> {
    match event.stream {
        IpcOutputStream::Stdout => {
            std::io::Write::write_all(&mut std::io::stdout(), &event.bytes)?;
            std::io::Write::flush(&mut std::io::stdout())
        }
        IpcOutputStream::Stderr => {
            std::io::Write::write_all(&mut std::io::stderr(), &event.bytes)?;
            std::io::Write::flush(&mut std::io::stderr())
        }
        IpcOutputStream::Data => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "command emitted an unexpected IPC data stream",
        )),
    }
}

fn absolute_cli_path(path: &str) -> Result<PathBuf> {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()
            .context("resolve CLI working directory")?
            .join(path))
    }
}

fn validate_petal_archive_output(package_dir: &str, out: &str) -> Result<()> {
    let package_dir = std::fs::canonicalize(package_dir)
        .with_context(|| format!("resolve Petal package directory {package_dir}"))?;
    let out_path = Path::new(out);
    let parent = out_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output = std::fs::canonicalize(parent)
        .with_context(|| format!("resolve Petal archive parent {}", parent.display()))?
        .join(
            out_path
                .file_name()
                .context("Petal archive path has no file name")?,
        );
    anyhow::ensure!(
        !output.starts_with(package_dir),
        "--out must be outside the package directory so archives are not packaged into future builds"
    );
    Ok(())
}

async fn run_petals(endpoint: &ResolvedEndpoint, cmd: PetalsCmd) -> Result<()> {
    let client = IpcClient::new(&endpoint.socket);
    match cmd {
        PetalsCmd::Install { path, ref_, force } => {
            let params = if path.contains("://") || path.starts_with("git@github.com:") {
                serde_json::json!({ "path": path, "ref": ref_, "force": force })
            } else {
                anyhow::ensure!(
                    ref_.is_none(),
                    "--ref is only supported for trusted GitHub source installs"
                );
                let local = absolute_cli_path(&path)?;
                serde_json::json!({ "path": local, "ref": null, "force": force })
            };
            let reply = try_ipc_streaming(
                &client,
                endpoint,
                "petals.install",
                params,
                write_ipc_output_event,
            )
            .await
            .with_context(|| format!("ipc petals install via {}", endpoint.display))?;
            let result = reply.result;
            if reply.output_events == 0 && result.get("progress_lines").is_some() {
                print_ipc_lines(&result, "progress_lines")?;
            }
            if reply.output_events == 0 {
                print_ipc_captured_build_output(&result)?;
            }
            if reply.output_events == 0 && result.get("completion_progress_lines").is_some() {
                print_ipc_lines(&result, "completion_progress_lines")?;
            }
            if let Some(error) = result
                .get("operation_error")
                .and_then(serde_json::Value::as_str)
            {
                bail!("{error}");
            }
            println!("hash: {}", required_petal_string(&result, "hash")?);
            println!("mode: petal");
            println!("size: {} bytes", required_petal_u64(&result, "size")?);
            if result["already_present"].as_bool() == Some(true) {
                println!("note: already installed");
            }
            if let Some(mount) = result["petal_mount"].as_str() {
                println!("petal_mount: {mount}");
            }
            println!("routes: {}", required_petal_u64(&result, "routes")?);
            if let Some(source) = result["source"].as_str() {
                println!("source: {source}");
            }
            if let Some(commit) = result["resolved_commit"].as_str() {
                println!("resolved_commit: {commit}");
            }
            print_ipc_lines(&result, "consent_lines")?;
            Ok(())
        }
        PetalsCmd::Build { package_dir, out } => {
            if let Some(out) = out.as_deref() {
                validate_petal_archive_output(&package_dir, out)?;
            }
            let rpc_package_dir = absolute_cli_path(&package_dir)?;
            let rpc_out = out.as_deref().map(absolute_cli_path).transpose()?;
            let result = try_ipc(
                &client,
                endpoint,
                "petals.build",
                serde_json::json!({ "package_dir": rpc_package_dir, "out": rpc_out }),
            )
            .await
            .with_context(|| format!("ipc petals build via {}", endpoint.display))?;
            for field in ["hash", "contract", "wit_digest", "petal_mount", "routes"] {
                let value = result
                    .get(field)
                    .context("ipc petals build: missing response field")?;
                println!(
                    "{field}: {}",
                    value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned)
                );
            }
            println!("artifacts: {package_dir}/artifacts");
            print_ipc_lines(&result, "consent_lines")?;
            if let Some(archive) = out {
                println!("archive: {archive}");
            }
            Ok(())
        }
        PetalsCmd::Ls => {
            let result = try_ipc(&client, endpoint, "petals.list", serde_json::Value::Null)
                .await
                .with_context(|| format!("ipc petals list via {}", endpoint.display))?;
            let entries = result
                .as_array()
                .context("ipc petals list: expected array")?;
            if entries.is_empty() {
                println!("(no petals installed)");
                return Ok(());
            }
            for entry in entries {
                let hash = required_petal_string(entry, "hash")?;
                let app = entry["petal_mount"]
                    .as_str()
                    .map(|mount| format!("  app={mount}"))
                    .unwrap_or_default();
                let source = entry["source"]
                    .as_object()
                    .map_or_else(String::new, |source| {
                        let selected = source
                            .get("selected_tag")
                            .and_then(|v| v.as_str())
                            .or_else(|| source.get("requested_ref").and_then(|v| v.as_str()))
                            .unwrap_or("?");
                        format!(
                            "  source={}/{}@{}",
                            source.get("owner").and_then(|v| v.as_str()).unwrap_or("?"),
                            source.get("repo").and_then(|v| v.as_str()).unwrap_or("?"),
                            selected
                        )
                    });
                println!(
                    "{}  {:<7}  {:>7}  caps=[]  name=-{}{}",
                    &hash[..bloom_petals::store::HASH_PREFIX_LEN.min(hash.len())],
                    "app",
                    required_petal_u64(entry, "size")?,
                    app,
                    source
                );
            }
            Ok(())
        }
        PetalsCmd::Uninstall { target, force } => {
            let result = try_ipc(
                &client,
                endpoint,
                "petals.uninstall",
                serde_json::json!({ "hash": target, "force": force }),
            )
            .await
            .with_context(|| format!("ipc petals uninstall via {}", endpoint.display))?;
            let removed = result["removed"]
                .as_bool()
                .context("ipc petals uninstall: missing removed")?;
            if removed {
                println!("removed {target}");
            } else {
                println!("not installed: {target}");
            }
            Ok(())
        }
    }
}

fn petal_consent_lines(summary: &bloom_petals::package::PetalConsentSummary) -> Vec<String> {
    let mut lines = vec!["consent:".to_owned()];
    if let Some(package_summary) = &summary.package_summary {
        lines.push(format!("  summary: {package_summary}"));
    }
    lines.push(format!("  docs: {}", summary.docs.join(", ")));
    if !summary.capabilities.is_empty() {
        lines.push(format!(
            "  capabilities: {}",
            summary.capabilities.join(", ")
        ));
    }
    if !summary.network.is_empty() {
        lines.push("  network:".to_owned());
        for rule in &summary.network {
            lines.push(format_petal_consent_net_rule(rule));
        }
    }
    if !summary.sign_intents.is_empty() {
        lines.push(format!(
            "  signing_intents: {}",
            summary.sign_intents.join(", ")
        ));
    }
    if !summary.store_namespaces.is_empty() {
        lines.push("  private_store:".to_owned());
        for ns in &summary.store_namespaces {
            let visibility = if ns.secret { "secret" } else { "private" };
            lines.push(format!("    - {} {}", ns.namespace, visibility));
        }
    }
    if !summary.store_shared_keys.is_empty() {
        lines.push(format!(
            "  shared_store_keys: {}",
            summary.store_shared_keys.join(", ")
        ));
    }
    if !summary.routes.is_empty() {
        lines.push("  routes:".to_owned());
        for route in &summary.routes {
            let ops = route
                .ops
                .iter()
                .map(|op| format!("{op:?}").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(",");
            let mut flags = Vec::new();
            if route.side_effecting_read {
                flags.push("side_effecting_read".to_string());
            }
            if route.write_async {
                flags.push("write_async".to_string());
            }
            if let Some(ttl) = route.cache_ttl_ms {
                flags.push(format!("cache_ttl_ms={ttl}"));
            }
            let caps = if route.required_caps.is_empty() {
                "-".to_string()
            } else {
                route.required_caps.join(",")
            };
            if flags.is_empty() {
                lines.push(format!(
                    "    - {} ops=[{}] caps=[{}]",
                    route.path, ops, caps
                ));
            } else {
                lines.push(format!(
                    "    - {} ops=[{}] caps=[{}] flags=[{}]",
                    route.path,
                    ops,
                    caps,
                    flags.join(",")
                ));
            }
        }
    }
    lines
}

fn format_petal_consent_net_rule(rule: &bloom_petals::package::PetalConsentNetRule) -> String {
    let binding = rule
        .binding
        .as_deref()
        .map(|binding| format!(" binding={binding}"))
        .unwrap_or_default();
    let effective = rule
        .effective_origin
        .as_deref()
        .map(|origin| format!(" effective_origin={origin}"))
        .unwrap_or_default();
    format!(
        "    - declared_host={}{}{} methods=[{}] paths=[{}]",
        rule.host,
        binding,
        effective,
        rule.methods.join(","),
        rule.paths.join(",")
    )
}

#[cfg(feature = "mount")]
async fn mount_bloom(
    daemon: &Daemon,
    mount: Option<&std::path::Path>,
    nfs_listen: Option<SocketAddr>,
    from_fstab: bool,
) -> Result<Option<bloom_mount::NfsMountHandle>> {
    match mount {
        Some(path) => {
            let handle = if from_fstab {
                let listen = nfs_listen.context(
                    "BLOOM_NFS_LISTEN is required when BLOOM_MOUNT_FROM_FSTAB is enabled",
                )?;
                daemon.mount_from_fstab(path, listen).await
            } else if let Some(listen) = nfs_listen {
                bloom_mount::serve_nfs_with(
                    daemon.vfs.clone(),
                    bloom_mount::MountConfig {
                        mount_path: path.to_path_buf(),
                        nfs_listen: listen,
                        readonly: false,
                    },
                )
                .await
            } else {
                daemon.mount(path).await
            };
            handle
                .map(Some)
                .with_context(|| format!("mount bloom vfs at {}", path.display()))
        }
        None => Ok(None),
    }
}

fn request_body_with_wallet(mut request: String, wallet: Option<&str>) -> String {
    let Some(wallet) = wallet else {
        return request;
    };
    if let Ok(mut value) = request.parse::<toml::Value>()
        && value.get("url").is_some()
        && let Some(table) = value.as_table_mut()
    {
        table.insert("wallet".into(), toml::Value::String(wallet.to_string()));
        return toml::to_string_pretty(&value).unwrap_or_else(|_| {
            let mut fallback = request.clone();
            fallback.push('\n');
            fallback.push_str(&format!("wallet = \"{wallet}\""));
            fallback
        });
    }
    let Some(first_newline) = request.find('\n') else {
        request.push(' ');
        request.push_str(&format!("wallet={wallet}"));
        return request;
    };
    request.insert_str(first_newline, &format!(" wallet={wallet}"));
    request
}

fn account_flag(account: u32) -> String {
    if account == 0 {
        String::new()
    } else {
        format!(" --account {account}")
    }
}

/// Confirm a staged entry and print the approval link, or the broadcast hash
/// and receipt.
async fn wallet_confirm(
    client_endpoint: &ResolvedEndpoint,
    wallet: String,
    chain: String,
    id: String,
    account: u32,
    text: String,
) -> Result<()> {
    let path = format!("/wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{id}/confirm");
    let is_cancel = text.trim().eq_ignore_ascii_case("cancel");
    // The retry repeats the text: a bare `y` would refuse warnings the
    // owner was asked to override.
    let text_flag = match text.as_str() {
        "y" => String::new(),
        _ => format!(" --text '{}'", text.replace('\'', r"'\''")),
    };
    let retry = format!(
        "bloom wallet confirm {wallet} {chain} {id}{}{text_flag}",
        account_flag(account)
    );
    let body = text.into_bytes();
    let client = IpcClient::new(&client_endpoint.socket);
    let outcome = try_ipc_coded(
        &client,
        client_endpoint,
        "write",
        serde_json::json!({
            "path": path,
            "bytes_b64": B64.encode(&body),
        }),
    )
    .await;
    debug!(endpoint = %client_endpoint.display, "cli.wallet.confirm.via_ipc");
    // The write's RPC status alone misleads: an approval ceremony
    // surfaces as "permission denied" and a repeat after broadcast as
    // "not found". Only those two expected outcomes are translated
    // into the durable entry's truth; every other failure surfaces,
    // with the entry's projection offered as context only.
    let projection = confirm_projection(client_endpoint, &wallet, account, &chain, &id).await;
    match (outcome, &projection) {
        (
            Err((code, _)),
            Some(ConfirmProjection::Ceremony {
                url,
                expires_at_ms,
                petal_next,
            }),
        ) if code == IPC_ERR_PERMISSION_DENIED => {
            print_approval_pending(url, *expires_at_ms, petal_next.as_deref(), &retry);
            // Nothing is signed or broadcast yet, so exit 0 would tell
            // a script the transaction went out.
            EXIT_CODE_OVERRIDE.store(EXIT_APPROVAL_PENDING, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        (Err((code, _)), Some(ConfirmProjection::Broadcast { tx_hash }))
            if code == IPC_ERR_NOT_FOUND && !is_cancel =>
        {
            println!("Already broadcast: {tx_hash}");
            println!("Entry: wallets/{wallet}/{account}/chains/{chain}/outbox/sent/{id}");
            print_receipt(client_endpoint, &wallet, account, &chain, &id).await
        }
        (Err((_, error)), Some(context)) => {
            if let Some(note) = confirm_context_note(context) {
                eprintln!("Note: {note}");
            }
            Err(anyhow::Error::new(error).context(format!(
                "ipc wallet confirm via {}",
                client_endpoint.display
            )))
        }
        (Err((_, error)), None) => Err(anyhow::Error::new(error).context(format!(
            "ipc wallet confirm via {}",
            client_endpoint.display
        ))),
        (
            Ok(_),
            Some(ConfirmProjection::Ceremony {
                url,
                expires_at_ms,
                petal_next,
            }),
        ) => {
            print_approval_pending(url, *expires_at_ms, petal_next.as_deref(), &retry);
            EXIT_CODE_OVERRIDE.store(EXIT_APPROVAL_PENDING, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        (Ok(_), Some(ConfirmProjection::Broadcast { tx_hash })) => {
            anyhow::ensure!(
                !is_cancel,
                "entry already broadcast; use wallet cancel for an on-chain replacement"
            );
            println!("Broadcast: {tx_hash}");
            println!("Entry: wallets/{wallet}/{account}/chains/{chain}/outbox/sent/{id}");
            print_receipt(client_endpoint, &wallet, account, &chain, &id).await
        }
        (Ok(_), None) => {
            if is_cancel {
                println!("Discarded entry {id}.");
            } else {
                println!(
                    "Confirmed; no broadcast result recorded yet. Inspect wallets/{wallet}/{account}/chains/{chain}/outbox/"
                );
                // An accepted cancel is done; an unrecorded broadcast
                // is not, and a script must be able to tell.
                EXIT_CODE_OVERRIDE.store(EXIT_RESULT_UNKNOWN, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }
    }
}

/// The wallet's most recent policy update, from its status file.
async fn policy_update(endpoint: &ResolvedEndpoint, wallet: &str) -> Option<serde_json::Value> {
    let path = format!("/wallets/{wallet}/policy-updates/latest/status.json");
    serde_json::from_slice(&ipc_read(endpoint, &path).await.ok()?).ok()
}

fn matching_awaiting_policy_update(
    code: i32,
    error_message: &str,
    update: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    update.filter(|update| {
        if code != IPC_ERR_PERMISSION_DENIED || update["status"] != "awaiting_custody" {
            return false;
        }
        let Some(url) = update["ceremony_url"].as_str().filter(|s| !s.is_empty()) else {
            return false;
        };
        error_message.contains(url)
    })
}

/// Write a wallet policy. A policy change needs the owner's approval: print
/// the ceremony link the Machine answers with. A repeat of the same write
/// waits there for the owner and installs the policy only if they approved.
async fn write_policy(
    endpoint: &ResolvedEndpoint,
    wallet: &str,
    params: serde_json::Value,
) -> Result<()> {
    let client = IpcClient::new(&endpoint.socket);
    // Say what changed, so the caller need not read the policy back.
    let added: Vec<(String, String)> = params["bytes_b64"]
        .as_str()
        .and_then(|body| B64.decode(body).ok())
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
        .and_then(|body| body["add_destinations"].as_array().cloned())
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            Some((
                entry["destination"].as_str()?.to_ascii_lowercase(),
                entry["chain"].as_str()?.to_owned(),
            ))
        })
        .collect();
    // The Machine answers a first write with the link and makes a repeat
    // wait for the owner; this only words the answer for a terminal.
    let (code, error) = match try_ipc_coded(&client, endpoint, "write", params).await {
        Ok(_) if added.is_empty() => {
            println!("Policy updated.");
            return Ok(());
        }
        // The Machine answers Ok only once the policy is installed, so it
        // holds every added destination. A decline or expiry is an Err.
        Ok(_) => {
            let named: Vec<_> = added
                .iter()
                .map(|(destination, chain)| format!("{destination} on {chain}"))
                .collect();
            println!("Policy updated: sends to {} are allowed.", named.join(", "));
            return Ok(());
        }
        Err(denied) => denied,
    };
    let error_message = error.to_string();
    let update = if code == IPC_ERR_PERMISSION_DENIED {
        matching_awaiting_policy_update(code, &error_message, policy_update(endpoint, wallet).await)
    } else {
        None
    };
    let Some(update) = update else {
        return Err(
            anyhow::Error::new(error).context(format!("ipc write via {}", endpoint.display))
        );
    };
    let url = update["ceremony_url"].as_str().unwrap_or_default();
    let remaining = u128::from(update["expiry_ms"].as_u64().unwrap_or_default())
        .saturating_sub(unix_now_ms())
        / 1000;
    println!("Approval required: {url} (expires in {remaining}s)");
    println!(
        "Next: the same write again (waits for the owner's approval, then installs the policy)"
    );
    EXIT_CODE_OVERRIDE.store(EXIT_APPROVAL_PENDING, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

fn parse_batch_tx_ref(s: &str) -> Result<(String, String)> {
    let (chain, id) = s
        .split_once(':')
        .with_context(|| format!("tx ref '{s}' must be chain:id"))?;
    let chain = chain.trim();
    let id = id.trim();
    if chain.is_empty() || id.is_empty() {
        bail!("tx ref '{s}' must include non-empty chain and id");
    }
    Ok((chain.to_string(), id.to_string()))
}

async fn handle_update(home: &HomeDir, cmd: UpdateCmd) -> Result<(String, i32)> {
    match cmd {
        UpdateCmd::Status => {
            let installed = env!("CARGO_PKG_VERSION");
            let snap = bloom_update::read_cache_only(installed, &home.cache_dir());
            let json = serde_json::to_string_pretty(&snap).context("serialise update snapshot")?;
            Ok((format!("{json}\n"), 0))
        }
        UpdateCmd::Check => {
            // An explicit check needs only a checker; avoid constructing
            // the full daemon and its unrelated VFS/transaction services.
            let checker =
                bloom_update::UpdateChecker::new(env!("CARGO_PKG_VERSION"), home.cache_dir())
                    .context("build update checker")?;
            let snap = checker.refresh().await;
            let json = serde_json::to_string_pretty(&snap).context("serialise update snapshot")?;
            let code = match snap.available() {
                bloom_update::UpdateAvailable::OutOfDate => 1,
                bloom_update::UpdateAvailable::UpToDate => 0,
                bloom_update::UpdateAvailable::Unknown => 2,
            };
            Ok((format!("{json}\n"), code))
        }
    }
}

#[cfg(not(feature = "mount"))]
async fn mount_bloom(
    daemon: &Daemon,
    mount: Option<&std::path::Path>,
    _nfs_listen: Option<std::net::SocketAddr>,
    _mount_from_fstab: bool,
) -> Result<Option<()>> {
    let _ = daemon;
    match mount {
        Some(path) => anyhow::bail!(
            "mount support is not enabled in this build; rebuild with --features mount (release binaries are built with --all-features): {}",
            path.display()
        ),
        None => Ok(None),
    }
}

#[cfg(feature = "mount")]
async fn unmount_bloom(handle: Option<bloom_mount::NfsMountHandle>) -> Result<()> {
    if let Some(handle) = handle {
        bloom_mount::MountHandle::unmount(&handle)
            .await
            .context("unmount bloom vfs")?;
    }
    Ok(())
}

#[cfg(not(feature = "mount"))]
async fn unmount_bloom(handle: Option<()>) -> Result<()> {
    let _ = handle;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use clap::Parser as _;

    #[test]
    fn persona_cli_rejects_retired_usd_flags_and_exposes_lifecycle() {
        assert!(Cli::try_parse_from(["bloom", "init", "--persona-daily-usd", "500"]).is_err());
        for preset in ["institutional", "custodian"] {
            assert!(Cli::try_parse_from(["bloom", "init", "--persona", preset]).is_ok());
            assert!(
                Cli::try_parse_from(["bloom", "wallet", "persona", "set", "main", preset]).is_ok()
            );
        }
        assert!(Cli::try_parse_from(["bloom", "init", "--persona", "trader",]).is_ok());
        assert!(
            Cli::try_parse_from([
                "bloom",
                "wallet",
                "persona",
                "activate",
                "main",
                "--account",
                "0"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["bloom", "wallet", "persona", "status", "main"]).is_ok());
        assert!(Cli::try_parse_from(["bloom", "wallet", "persona", "stop", "main"]).is_ok());
    }
    use tracing::info;
    use tracing_subscriber::prelude::*;

    use super::{
        CeremonyCmd, Cli, Cmd, CustodyInputShape, LegacyMigrationReceiptFile,
        MachineCommandEventClass, PendingCancelStep, WalletCmd, ceremony_cancel_remote_result,
        ceremony_projection_path, commit_policy_update, emit_machine_mutation,
        emit_machine_mutation_rejection_if_needed, emit_machine_preparation_rejection_if_needed,
        emit_machine_ready, emit_remote_preparation, endpoint_connection_error,
        enrollment_state_is_usable, execute_audit_command, execute_wallet_outbox_action,
        finish_ceremony_cancel_projection, finish_operation_cancel_local_result,
        finish_policy_commit_local_result, finish_remote_preparation,
        format_petal_consent_net_rule, handle_ceremony, is_completed_policy_update_receipt,
        launch_passkey_enrollment_via_vfs, launch_wallet_registration_via_vfs,
        load_ceremony_projection, long_running_role, machine_command_event_fields,
        machine_error_from_anyhow, machine_wallet_lookup_error, open_machine_audit_with_history,
        operation_cancel_remote_result, pending_cancel_step, persist_ceremony_projection,
        policy_commit_remote_result, request_body_with_wallet, wallet_import_kind,
    };
    use super::{approval_pending_text, live_ceremony, unix_now_ms};
    use bloom_daemon::ipc::{
        MachineCeremonyAction, MachineCommand, MachineCustodyKind, MachineOperationAction,
    };

    struct UnreachableBroker;

    impl bloom_broker_api::MachineBrokerService for UnreachableBroker {
        fn dispatch<'a>(
            &'a self,
            _request: bloom_broker_api::MachineBrokerRequest,
        ) -> bloom_broker_api::ServiceFuture<'a, bloom_broker_api::MachineBrokerResponse> {
            Box::pin(async { panic!("invalid-input test must not dispatch to Broker") })
        }
    }

    fn unreachable_broker_client() -> bloom_machine_client::MachineBrokerClient {
        bloom_machine_client::MachineBrokerClient::new(std::sync::Arc::new(UnreachableBroker))
    }

    #[derive(Default)]
    struct RecordingOutboxHandler(Mutex<Vec<(String, Vec<u8>)>>);

    #[derive(Default)]
    struct RecordingRegistrationHandler(Mutex<Vec<(String, Vec<u8>)>>);

    #[async_trait]
    impl bloom_vfs::Handler for RecordingRegistrationHandler {
        async fn lookup(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<bloom_vfs::Entry, bloom_vfs::HandlerError> {
            match path.segments() {
                [name] if name == "new" => Ok(bloom_vfs::Entry::writable_file("new")),
                [_, _, leaf] if leaf == "status.json" => Ok(bloom_vfs::Entry::file("status.json")),
                _ => Err(bloom_vfs::HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn read(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<Vec<u8>, bloom_vfs::HandlerError> {
            if path.to_string_path() != "/registrations/gavin/status.json" {
                return Err(bloom_vfs::HandlerError::NotFound(path.to_string_path()));
            }
            Ok(serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.machine-wallet-registration-projection.1",
                "requested_name": "gavin",
                "operation_id": "11".repeat(32),
                "ceremony_kind": "wallet_registration",
                "ceremony_state": "AWAITING_USER",
                "ceremony_url": "http://localhost:18734/ceremony/test-token",
                "ceremony_expires_at_ms": u64::MAX.to_string(),
                "signer_contribution_digest": "22".repeat(32),
            }))
            .unwrap())
        }

        async fn write(
            &self,
            path: &bloom_vfs::VfsPath,
            data: &[u8],
        ) -> Result<(), bloom_vfs::HandlerError> {
            self.0
                .lock()
                .unwrap()
                .push((path.to_string_path(), data.to_vec()));
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingPasskeyHandler(Mutex<Vec<(String, Vec<u8>)>>);

    #[async_trait]
    impl bloom_vfs::Handler for RecordingPasskeyHandler {
        async fn lookup(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<bloom_vfs::Entry, bloom_vfs::HandlerError> {
            match path.to_string_path().as_str() {
                "/main/passkeys/new" => Ok(bloom_vfs::Entry::writable_file("new")),
                "/main/passkeys/latest" => Ok(bloom_vfs::Entry::symlink(
                    "latest",
                    &format!("enrollments/{}", "33".repeat(32)),
                )),
                _ => Err(bloom_vfs::HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn list(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<Vec<bloom_vfs::Entry>, bloom_vfs::HandlerError> {
            if path.to_string_path() != "/main/passkeys/enrollments" {
                return Err(bloom_vfs::HandlerError::NotFound(path.to_string_path()));
            }
            Ok(vec![
                bloom_vfs::Entry::dir(&"33".repeat(32)),
                bloom_vfs::Entry::dir(&"44".repeat(32)),
            ])
        }

        async fn read(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<Vec<u8>, bloom_vfs::HandlerError> {
            // `latest` names the remote enrollment; a live local one exists too.
            let (operation, destination, url) = match path.to_string_path() {
                p if p == format!("/main/passkeys/enrollments/{}/status.json", "33".repeat(32)) => {
                    (
                        "33".repeat(32),
                        "remote",
                        "https://relay.test/ceremony/#cap=abc",
                    )
                }
                p if p == format!("/main/passkeys/enrollments/{}/status.json", "44".repeat(32)) => {
                    (
                        "44".repeat(32),
                        "local",
                        "http://localhost:18734/ceremony/local",
                    )
                }
                other => return Err(bloom_vfs::HandlerError::NotFound(other)),
            };
            Ok(serde_json::to_vec(&serde_json::json!({
                "schema": "bloom.machine-passkey-enrollment.1",
                "wallet": "main",
                "destination": destination,
                "operation_id": operation,
                "ceremony_state": "AWAITING_USER",
                "ceremony_url": url,
                "ceremony_expires_at_ms": "1800000000000",
                "created_at_ms": 1,
            }))
            .unwrap())
        }

        async fn write(
            &self,
            path: &bloom_vfs::VfsPath,
            data: &[u8],
        ) -> Result<(), bloom_vfs::HandlerError> {
            self.0
                .lock()
                .unwrap()
                .push((path.to_string_path(), data.to_vec()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn wallet_add_passkey_starts_the_mounted_enrollment() {
        let handler = std::sync::Arc::new(RecordingPasskeyHandler::default());
        let vfs = bloom_vfs::Vfs::builder()
            .mount("wallets", handler.clone())
            .build();
        for (local, remote, surface, operation, url) in [
            (
                false,
                true,
                b"remote".as_slice(),
                "33",
                "https://relay.test/ceremony/#cap=abc",
            ),
            (
                false,
                false,
                b"".as_slice(),
                "33",
                "https://relay.test/ceremony/#cap=abc",
            ),
            // `latest` names the remote one, but --local reports the live
            // local enrollment rather than another surface's link.
            (
                true,
                false,
                b"local".as_slice(),
                "44",
                "http://localhost:18734/ceremony/local",
            ),
        ] {
            handler.0.lock().unwrap().clear();
            let output = launch_passkey_enrollment_via_vfs(&vfs, "main", local, remote)
                .await
                .unwrap();
            assert_eq!(
                *handler.0.lock().unwrap(),
                vec![("/main/passkeys/new".into(), surface.to_vec())]
            );
            let operation = operation.repeat(32);
            assert!(
                output.contains(&format!("operation_id: {operation}\n")),
                "{output}"
            );
            assert!(
                output.contains(&format!("ceremony_url: {url}\n")),
                "{output}"
            );
            assert!(output.contains("ceremony_expires_at_ms: 1800000000000\n"));
            assert!(output.contains(&format!(
                "projection: /wallets/main/passkeys/enrollments/{operation}/status.json\n"
            )));
        }
    }

    #[tokio::test]
    async fn wallet_new_machine_command_uses_the_mounted_registration_projection() {
        let handler = std::sync::Arc::new(RecordingRegistrationHandler::default());
        let vfs = bloom_vfs::Vfs::builder()
            .mount("wallets", handler.clone())
            .build();

        let output = launch_wallet_registration_via_vfs(&vfs, "gavin", false)
            .await
            .unwrap();

        assert_eq!(
            *handler.0.lock().unwrap(),
            vec![("/new".into(), b"gavin".to_vec())]
        );
        assert!(output.contains("operation_id: "));
        assert!(output.contains("ceremony_url: http://localhost:18734/ceremony/test-token\n"));
        assert!(output.contains("projection: /wallets/registrations/gavin/status.json\n"));
    }

    #[async_trait]
    impl bloom_vfs::Handler for RecordingOutboxHandler {
        async fn lookup(
            &self,
            path: &bloom_vfs::VfsPath,
        ) -> Result<bloom_vfs::Entry, bloom_vfs::HandlerError> {
            Ok(bloom_vfs::Entry::writable_file(
                path.segments().last().map(String::as_str).unwrap_or(""),
            ))
        }

        async fn write(
            &self,
            path: &bloom_vfs::VfsPath,
            data: &[u8],
        ) -> Result<(), bloom_vfs::HandlerError> {
            self.0
                .lock()
                .unwrap()
                .push((path.to_string_path(), data.to_vec()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn daemon_owned_wallet_outbox_actions_use_the_canonical_vfs_handler() {
        let handler = std::sync::Arc::new(RecordingOutboxHandler::default());
        let vfs = bloom_vfs::Vfs::builder()
            .mount("wallets", handler.clone())
            .build();

        execute_wallet_outbox_action(&vfs, "alice", 7, "base", "tx-1", "cancel", b"approve")
            .await
            .unwrap();
        execute_wallet_outbox_action(
            &vfs,
            "alice",
            7,
            "base",
            "tx-1",
            "replace",
            b"replacement intent",
        )
        .await
        .unwrap();

        assert_eq!(
            *handler.0.lock().unwrap(),
            vec![
                (
                    "/alice/7/chains/base/outbox/pending/tx-1/cancel".into(),
                    b"approve".to_vec(),
                ),
                (
                    "/alice/7/chains/base/outbox/pending/tx-1/replace".into(),
                    b"replacement intent".to_vec(),
                ),
            ]
        );
    }

    #[tokio::test]
    async fn daemon_owned_wallet_outbox_actions_reject_path_shaping_params() {
        let vfs = bloom_vfs::Vfs::new();
        let error = execute_wallet_outbox_action(
            &vfs,
            "alice",
            1_u32 << 31,
            "base",
            "tx-1",
            "cancel",
            b"approve",
        )
        .await
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<bloom_daemon::ipc::MachineError>()
                .unwrap()
                .kind,
            bloom_daemon::ipc::MachineErrorKind::InvalidParams,
        );
        for invalid in ["bad/segment", "bad\\segment", "bad\0segment"] {
            for (wallet, chain, id) in [
                (invalid, "base", "tx-1"),
                ("alice", invalid, "tx-1"),
                ("alice", "base", invalid),
            ] {
                let error =
                    execute_wallet_outbox_action(&vfs, wallet, 0, chain, id, "cancel", b"approve")
                        .await
                        .unwrap_err();
                let error = error
                    .downcast_ref::<bloom_daemon::ipc::MachineError>()
                    .unwrap();
                assert_eq!(
                    error.kind,
                    bloom_daemon::ipc::MachineErrorKind::InvalidParams,
                    "{wallet:?} {chain:?} {id:?}"
                );
                assert_eq!(error.code, "INVALID_ARGUMENT");
            }
        }
    }

    #[test]
    fn machine_error_mapping_uses_concrete_causes_not_context_words() {
        use bloom_broker_api::ProtocolErrorCode as Code;
        use bloom_daemon::ipc::MachineErrorKind as Kind;

        let cases = [
            (Code::MalformedFrame, Kind::InvalidParams),
            (Code::UnauthenticatedPeer, Kind::PermissionDenied),
            (Code::OperationIdConflict, Kind::Conflict),
            (Code::ServiceUnavailable, Kind::Unavailable),
        ];
        for (code, expected) in cases {
            let source = bloom_broker_api::ProtocolError::new(code, "typed cause");
            let mapped = machine_error_from_anyhow(anyhow::Error::new(source));
            assert_eq!(mapped.kind, expected, "{code:?}");
        }

        let missing = machine_wallet_lookup_error(bloom_broker_api::ProtocolError::new(
            Code::BackendInvalidRequest,
            "wallet absent",
        ));
        assert_eq!(missing.kind, Kind::NotFound);

        let refused = machine_error_from_anyhow(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Broker socket refused",
        )));
        assert_eq!(refused.kind, Kind::Unavailable);

        let misleading = anyhow::Error::new(bloom_broker_api::ProtocolError::new(
            Code::ServiceUnavailable,
            "Broker socket refused",
        ))
        .context("permission denied and invalid words in outer context");
        assert_eq!(
            machine_error_from_anyhow(misleading).kind,
            Kind::Unavailable
        );

        let unexpected = machine_error_from_anyhow(anyhow::anyhow!("unexpected failure"));
        assert_eq!(unexpected.kind, Kind::Internal);

        let invalid_path = machine_error_from_anyhow(anyhow::Error::new(
            bloom_vfs::path::PathError::InvalidSegment("bad\\segment".into()),
        ));
        assert_eq!(invalid_path.kind, Kind::InvalidParams);
        assert_eq!(invalid_path.code, "INVALID_ARGUMENT");
    }

    #[test]
    fn legacy_migration_receipt_is_digest_bound_and_cli_is_explicit() {
        let operation_id = bloom_broker_api::OperationId::from_bytes([81; 32]);
        let public = bloom_broker_api::LegacyPasskeyMigrationPublic {
            schema: bloom_broker_api::Token::new("bloom.legacy_passkey_migration_receipt.v1")
                .unwrap(),
            wallet_name: bloom_broker_api::Token::new("wallet").unwrap(),
            address: "0x1111111111111111111111111111111111111111".into(),
            public_key_fingerprint: bloom_broker_api::Digest32::from_bytes([82; 32]),
            credential_id_fingerprint: bloom_broker_api::Digest32::from_bytes([83; 32]),
            legacy_format_version: 1,
            bundle_digest: bloom_broker_api::Digest32::from_bytes([84; 32]),
            policy_mode: bloom_broker_api::Token::new("restrictive_current_policy").unwrap(),
        };
        let exact_terms_digest = public.terms_digest(&operation_id).unwrap();
        let receipt = LegacyMigrationReceiptFile {
            schema: public.schema.as_str().into(),
            operation_id: operation_id.clone(),
            wallet_name: public.wallet_name.clone(),
            address: public.address.clone(),
            public_key_fingerprint: public.public_key_fingerprint.clone(),
            credential_id_fingerprint: public.credential_id_fingerprint.clone(),
            legacy_format_version: public.legacy_format_version,
            bundle_digest: public.bundle_digest.clone(),
            policy_mode: public.policy_mode.as_str().into(),
            exact_terms_digest,
        };
        let (wallet_name, launch) = receipt.into_launch().unwrap();
        assert_eq!(wallet_name, "wallet");
        assert_eq!(launch.operation_id, operation_id);

        let tampered = LegacyMigrationReceiptFile {
            schema: public.schema.as_str().into(),
            operation_id: launch.operation_id,
            wallet_name: public.wallet_name,
            address: public.address,
            public_key_fingerprint: public.public_key_fingerprint,
            credential_id_fingerprint: public.credential_id_fingerprint,
            legacy_format_version: 2,
            bundle_digest: public.bundle_digest,
            policy_mode: public.policy_mode.as_str().into(),
            exact_terms_digest: launch.exact_terms_digest,
        };
        assert!(tampered.into_launch().is_err());

        let cli =
            Cli::try_parse_from(["bloom", "wallet", "migrate-passkey", "receipt.json"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Some(Cmd::Wallet(WalletCmd::MigratePasskey { receipt }))
                if receipt.as_os_str() == "receipt.json"
        ));
    }

    #[test]
    fn wallet_commands_accept_only_bounded_local_surface_selection() {
        let new = Cli::try_parse_from(["bloom", "wallet", "new", "main", "--local"]).unwrap();
        assert!(matches!(
            new.cmd,
            Some(Cmd::Wallet(WalletCmd::New { local: true, .. }))
        ));
        assert!(matches!(
            Cli::try_parse_from(["bloom", "wallet", "new", "main", "--no-wait"])
                .unwrap()
                .cmd,
            Some(Cmd::Wallet(WalletCmd::New { no_wait: true, .. }))
        ));
        let import = Cli::try_parse_from(["bloom", "wallet", "import", "main", "--local"]).unwrap();
        assert!(matches!(
            import.cmd,
            Some(Cmd::Wallet(WalletCmd::Import { local: true, .. }))
        ));
        assert!(
            Cli::try_parse_from([
                "bloom",
                "wallet",
                "new",
                "main",
                "--origin",
                "https://foreign.test"
            ])
            .is_err()
        );
    }

    #[test]
    fn passkey_add_defaults_its_destination_and_bounds_explicit_ones() {
        for destination in ["local", "remote"] {
            assert!(
                Cli::try_parse_from([
                    "bloom",
                    "wallet",
                    "add-passkey",
                    "main",
                    "--to",
                    destination,
                ])
                .is_ok()
            );
        }
        assert!(Cli::try_parse_from(["bloom", "wallet", "add-passkey", "main"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "bloom",
                "wallet",
                "add-passkey",
                "main",
                "--to",
                "https://foreign.test",
            ])
            .is_err()
        );
    }

    #[test]
    fn wallet_import_defaults_to_bip39_and_raw_key_migration_is_explicit() {
        let default = Cli::try_parse_from(["bloom", "wallet", "import", "recovered"]).unwrap();
        assert!(matches!(
            default.cmd,
            Some(Cmd::Wallet(WalletCmd::Import {
                name,
                raw_private_key: false,
                local: false,
                no_wait: false,
            })) if name == "recovered"
        ));
        assert_eq!(
            wallet_import_kind(false),
            bloom_daemon::ipc::MachineCustodyKind::Import
        );
        assert_eq!(
            CustodyInputShape::Bip39Mnemonic.wallet_seed_profile(),
            Some(bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1)
        );
        assert_eq!(
            CustodyInputShape::Bip39Mnemonic.expected_input_class(),
            "bip39-mnemonic"
        );

        let raw = Cli::try_parse_from([
            "bloom",
            "wallet",
            "import",
            "legacy-local",
            "--raw-private-key",
        ])
        .unwrap();
        assert!(matches!(
            raw.cmd,
            Some(Cmd::Wallet(WalletCmd::Import {
                name,
                raw_private_key: true,
                local: false,
                no_wait: false,
            })) if name == "legacy-local"
        ));
        assert_eq!(
            wallet_import_kind(true),
            bloom_daemon::ipc::MachineCustodyKind::ImportRawPrivateKey
        );
        assert_eq!(
            CustodyInputShape::RawPrivateKey.wallet_seed_profile(),
            Some(bloom_broker_api::WalletSeedProfile::ImportedSecp256k1Scalar)
        );
        assert_eq!(
            CustodyInputShape::RawPrivateKey.expected_input_class(),
            "raw-wallet-import"
        );
    }

    #[test]
    fn activating_enrollment_is_usable_only_for_installer_health() {
        assert!(enrollment_state_is_usable("active", false));
        assert!(enrollment_state_is_usable("active", true));
        assert!(enrollment_state_is_usable("activating", true));
        assert!(!enrollment_state_is_usable("activating", false));
        assert!(!enrollment_state_is_usable("pending", true));
    }

    #[test]
    fn audit_status_reports_malformed_evidence_as_degradation() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let home = bloom_proto::HomeDir::at(temp.path());
        let path = home.audit_path();
        let identity = bloom_triad_local_transport::LocalIdentity {
            service_id: bloom_broker_api::Token::new("bloom-machine").unwrap(),
            boot_epoch: bloom_broker_api::BootEpoch::from_bytes([7; 16]),
            application_key_id: bloom_broker_api::Token::new("machine-app").unwrap(),
            signing_key: std::sync::Arc::new(ed25519_dalek::SigningKey::from_bytes(&[7; 32])),
        };
        let audit = open_machine_audit_with_history(
            &home,
            identity,
            &temp.path().join("missing-packaging-history.json"),
        )
        .unwrap();
        audit
            .append(bloom_proto::AuditRecord {
                ts_ms: 0,
                kind: "test.valid".into(),
                wallet: None,
                chain: None,
                data: serde_json::json!({}),
                prev: String::new(),
                digest: String::new(),
            })
            .unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "not-json-evidence").unwrap();
        file.sync_all().unwrap();

        let cli = Cli::try_parse_from(["bloom", "audit", "status"]).unwrap();
        let Some(Cmd::Audit(command)) = cli.cmd else {
            panic!("audit status must parse to the audit command handler");
        };
        let output = execute_audit_command(&command, &audit).unwrap();
        let status: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert!(status["mutation_degradation"].is_string());
        assert!(status["pending_effect_read_error"].is_string());
        assert_eq!(status["pending_effect_correlations"], serde_json::json!([]));
    }

    #[test]
    fn petal_consent_network_line_includes_named_binding() {
        let line = format_petal_consent_net_rule(&bloom_petals::package::PetalConsentNetRule {
            binding: Some("clob".into()),
            host: "clob.polymarket.com".into(),
            effective_origin: Some("https://clob.internal.example".into()),
            methods: vec!["POST".into()],
            paths: vec!["/order".into()],
        });
        assert_eq!(
            line,
            "    - declared_host=clob.polymarket.com binding=clob effective_origin=https://clob.internal.example methods=[POST] paths=[/order]"
        );
    }

    #[test]
    fn request_wallet_injection_preserves_http_message_body() {
        let input = concat!(
            "POST https://api.example.com/data\n",
            "content-type: application/json\n",
            "\n",
            "{\"ok\":true}"
        )
        .to_string();
        let output = request_body_with_wallet(input, Some("gavin"));
        assert!(output.starts_with("POST https://api.example.com/data wallet=gavin\n"));
        assert!(output.ends_with("\n\n{\"ok\":true}"));
    }

    #[test]
    fn custody_projection_persists_atomically_and_without_secret_world_access() {
        let temp = tempfile::tempdir().unwrap();
        let home = bloom_proto::HomeDir::at(temp.path());
        let operation_id = bloom_broker_api::OperationId::from_bytes([61; 32]);
        let status = bloom_broker_api::CeremonyPublicStatus {
            ceremony_id: bloom_broker_api::Digest32::from_bytes([62; 32]),
            ceremony_kind: bloom_broker_api::CeremonyKind::WalletImport,
            operation_id: operation_id.clone(),
            state: bloom_broker_api::CeremonyState::AwaitingUser,
            expires_at_ms: bloom_broker_api::DecimalU64::new(u64::MAX),
            ceremony_url: Some("http://localhost:18734/ceremony/owner-readable-secret".into()),
            receipt_digest: None,
        };
        let projection =
            bloom_machine_client::CeremonyProjection::from_custody_status(&status, 1).unwrap();
        let path = persist_ceremony_projection(&home, &projection).unwrap();
        assert_eq!(path, ceremony_projection_path(&home, operation_id.as_str()));
        assert_eq!(
            load_ceremony_projection(&home, &operation_id)
                .unwrap()
                .unwrap(),
            projection
        );
        assert!(
            std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn ac26_every_custody_kind_exposes_launch_data_only_while_awaiting() {
        use bloom_broker_api::{
            CeremonyKind, CeremonyPublicStatus, CeremonyState, CustodyPrepareResponse, DecimalU64,
            Digest32, OperationId,
        };

        let custody_kinds = [
            CeremonyKind::WalletRegistration,
            CeremonyKind::WalletImport,
            CeremonyKind::WalletExport,
            CeremonyKind::WalletDelete,
            CeremonyKind::WalletRecovery,
            CeremonyKind::CredentialAdd,
            CeremonyKind::CredentialReplace,
            CeremonyKind::CredentialRemove,
            CeremonyKind::BackendEnrollment,
            CeremonyKind::KeyDerive,
            CeremonyKind::PolicyUpdate,
        ];
        let non_actionable_states = [
            CeremonyState::Prepared,
            CeremonyState::Verifying,
            CeremonyState::WalletCommitted,
            CeremonyState::AwaitingRecoveryAck,
            CeremonyState::Completed,
            CeremonyState::ApprovingRootChange,
            CeremonyState::CreatingCredential,
            CeremonyState::Committing,
            CeremonyState::Succeeded,
            CeremonyState::Cancelled,
            CeremonyState::Expired,
            CeremonyState::Failed,
        ];

        for (ordinal, kind) in custody_kinds.into_iter().enumerate() {
            let operation_id = OperationId::from_bytes([ordinal as u8 + 1; 32]);
            let expected_url = format!(
                "https://abcdefghijklmnopqrstuvwxyz.relay.bloom.directory/ceremony#ac26-{}",
                operation_id.as_str()
            );
            let prepared = CustodyPrepareResponse {
                ceremony_kind: kind,
                custody_operation_id: operation_id.clone(),
                state: bloom_broker_api::CustodyPrepareState::AwaitingUser,
                ceremony_url: expected_url.clone(),
                ceremony_expires_at_ms: DecimalU64::new(10_000),
                signer_contribution_digest: Digest32::from_bytes([ordinal as u8 + 32; 32]),
            };
            let awaiting =
                bloom_machine_client::CeremonyProjection::from_custody_prepare(&prepared, 1_000)
                    .unwrap();
            assert_eq!(
                awaiting.ceremony_url(),
                Some(expected_url.as_str()),
                "{kind:?}"
            );
            assert_eq!(awaiting.expires_at_ms(), Some(10_000), "{kind:?}");
            let awaiting_json = serde_json::to_value(&awaiting).unwrap();
            assert_eq!(awaiting_json["ceremony_url"], expected_url, "{kind:?}");
            assert_eq!(awaiting_json["ceremony_expires_at_ms"], "10000", "{kind:?}");

            for state in non_actionable_states {
                let mut projection = awaiting.clone();
                projection
                    .reconcile_custody(
                        &CeremonyPublicStatus {
                            ceremony_id: Digest32::from_bytes([ordinal as u8 + 64; 32]),
                            ceremony_kind: kind,
                            operation_id: operation_id.clone(),
                            state,
                            expires_at_ms: DecimalU64::new(10_000),
                            // A compromised Broker must not make a non-actionable
                            // state owner-actionable by retaining a launch URL.
                            ceremony_url: Some(expected_url.clone()),
                            receipt_digest: matches!(
                                state,
                                CeremonyState::Completed | CeremonyState::Succeeded
                            )
                            .then(|| Digest32::from_bytes([ordinal as u8 + 96; 32])),
                        },
                        2_000,
                    )
                    .unwrap();
                assert_eq!(projection.ceremony_url(), None, "{kind:?} {state:?}");
                assert_eq!(projection.expires_at_ms(), None, "{kind:?} {state:?}");
                let persisted = serde_json::to_value(&projection).unwrap();
                assert!(persisted["ceremony_url"].is_null(), "{kind:?} {state:?}");
                assert!(
                    persisted["ceremony_expires_at_ms"].is_null(),
                    "{kind:?} {state:?}"
                );
            }
        }
    }

    #[test]
    fn policy_cli_exposes_prepare_and_receipt_only_commit() {
        let prepared = Cli::try_parse_from([
            "bloom",
            "wallet",
            "update-policy",
            "wallet",
            "--file",
            "proposed.json",
        ])
        .unwrap();
        assert!(matches!(
            prepared.cmd,
            Some(Cmd::Wallet(WalletCmd::UpdatePolicy {
                name,
                file,
                assurance_level,
            })) if name == "wallet"
                && file.as_os_str() == "proposed.json"
                && assurance_level == "user_verified"
        ));

        let committed =
            Cli::try_parse_from(["bloom", "wallet", "commit-policy", &"ab".repeat(32)]).unwrap();
        assert!(matches!(
            committed.cmd,
            Some(Cmd::Wallet(WalletCmd::CommitPolicy { .. }))
        ));
        assert!(
            Cli::try_parse_from(["bloom", "wallet", "update-policy", "wallet"]).is_err(),
            "prepare must require explicit proposed bytes"
        );
        assert!(
            Cli::try_parse_from(["bloom", "wallet", "sign-policy", "wallet"]).is_err(),
            "the legacy direct policy-signing path must stay removed"
        );
    }

    #[test]
    fn only_long_running_modes_use_service_observability() {
        let machine = Cli::try_parse_from(["bloom", "serve"]).unwrap();
        assert_eq!(long_running_role(&machine), Some("machine"));
        let installed_machine = Cli::try_parse_from(["bloom", "serve", "--mount-home"]).unwrap();
        assert!(matches!(
            installed_machine.cmd,
            Some(Cmd::Serve {
                mount: None,
                mount_home: true,
                ..
            })
        ));
        let session = Cli::try_parse_from(["bloom", "serve", "session-sentinel"]).unwrap();
        assert_eq!(long_running_role(&session), Some("session-sentinel"));
        let containment = Cli::try_parse_from(["bloom", "serve", "triad-pf-monitor"]).unwrap();
        assert_eq!(long_running_role(&containment), Some("containment-monitor"));
        let status = Cli::try_parse_from(["bloom", "status"]).unwrap();
        assert_eq!(long_running_role(&status), None);
    }

    #[test]
    fn machine_events_keep_metadata_and_omit_policy_marker_secret() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_writer(capture.clone()),
        );
        let marker = "BLOOM_MARKER_POLICY_SECRET_7f82";
        let operation_id = "ab".repeat(32);
        let command = MachineCommand::WalletPolicyPrepare {
            name: "main".into(),
            policy: marker.as_bytes().to_vec(),
            assurance_level: "user_verified".into(),
        };
        tracing::subscriber::with_default(subscriber, || {
            let service = bloom_service_observability::service_span(
                "machine",
                "1.2.3",
                "bloom-machine",
                Some(501),
                Some("cdcd"),
            );
            let _entered = service.enter();
            emit_machine_ready();
            let (workflow, _, class) = machine_command_event_fields(&command);
            assert_eq!(class, MachineCommandEventClass::Prepared);
            info!(
                event = "machine.workflow_transition",
                workflow,
                operation_id = operation_id.as_str(),
                state = "prepared"
            );
        });
        let output = capture.text();
        assert!(!output.contains(marker));
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "service.ready"
                && event["spans"].as_array().is_some_and(|spans| {
                    spans.iter().any(|span| {
                        span["service_id"] == "bloom-machine" && span["enrolled_login_uid"] == 501
                    })
                })
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.workflow_transition"
                && event["fields"]["operation_id"] == operation_id
                && event["fields"]["workflow"] == "policy_update"
                && event["fields"]["state"] == "prepared"
        }));
        for command in [
            MachineCommand::Ceremony {
                action: MachineCeremonyAction::Status,
                operation_id: operation_id.clone(),
            },
            MachineCommand::Ceremony {
                action: MachineCeremonyAction::Result,
                operation_id: operation_id.clone(),
            },
            MachineCommand::Operation {
                action: MachineOperationAction::Status,
                operation_id,
            },
        ] {
            assert_eq!(
                machine_command_event_fields(&command).2,
                MachineCommandEventClass::Read
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ceremony_cancel_pre_remote_failure_closes_started_mutation() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let operation_id = "not-an-operation-id";
        let temp = tempfile::tempdir().unwrap();
        let home = bloom_proto::HomeDir::at(temp.path());
        let broker = unreachable_broker_client();
        let _guard = tracing::subscriber::set_default(subscriber);
        emit_machine_mutation("ceremony", Some(operation_id), "started");
        let result = handle_ceremony(
            &home,
            &broker,
            CeremonyCmd::Cancel {
                operation_id: operation_id.into(),
            },
        )
        .await;
        assert!(result.is_err());
        emit_machine_mutation_rejection_if_needed("ceremony", Some(operation_id), &result);
        drop(_guard);

        let events = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let states = events
            .iter()
            .filter(|event| event["fields"]["event"] == "machine.durable_mutation")
            .map(|event| event["fields"]["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "rejected"]);
    }

    #[test]
    fn ceremony_cancel_keeps_remote_commit_when_local_projection_fails() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let operation_id = "ef".repeat(32);
        tracing::subscriber::with_default(subscriber, || {
            emit_machine_mutation("ceremony", Some(&operation_id), "started");
            ceremony_cancel_remote_result::<_, ()>(&operation_id, Ok(())).unwrap();
            let result = finish_ceremony_cancel_projection::<()>(
                &operation_id,
                Err(anyhow::anyhow!("local projection failed")),
            );
            emit_machine_mutation_rejection_if_needed("ceremony", Some(&operation_id), &result);
        });
        let events = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.durable_mutation"
                && event["fields"]["state"] == "committed"
                && event["fields"]["operation_id"] == operation_id
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.local_projection_update_failed"
                && event["fields"]["remote_state"] == "committed"
        }));
        let states = events
            .iter()
            .filter(|event| event["fields"]["event"] == "machine.durable_mutation")
            .map(|event| event["fields"]["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "committed"]);
        assert!(
            !events
                .iter()
                .any(|event| event["fields"]["state"] == "rejected")
        );
    }

    #[test]
    fn operation_cancel_keeps_remote_commit_when_local_processing_fails() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let operation_id = "de".repeat(32);
        let marker_secret = "MARKER_OPERATION_FORMAT_FAILURE_DO_NOT_LOG";
        tracing::subscriber::with_default(subscriber, || {
            emit_machine_mutation("operation", Some(&operation_id), "started");
            operation_cancel_remote_result::<_, ()>(&operation_id, Ok(())).unwrap();
            let result = finish_operation_cancel_local_result::<()>(
                &operation_id,
                Err(anyhow::anyhow!(marker_secret)),
            );
            emit_machine_mutation_rejection_if_needed("operation", Some(&operation_id), &result);
        });

        let output = capture.text();
        assert!(!output.contains(marker_secret));
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let states = events
            .iter()
            .filter(|event| event["fields"]["event"] == "machine.durable_mutation")
            .map(|event| event["fields"]["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "committed"]);
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.local_post_commit_failed"
                && event["fields"]["workflow"] == "operation"
                && event["fields"]["remote_state"] == "committed"
        }));
    }

    #[test]
    fn custody_prepare_keeps_remote_transition_when_local_processing_fails() {
        assert_eq!(
            machine_command_event_fields(&MachineCommand::WalletCustody {
                name: "wallet".into(),
                kind: MachineCustodyKind::Import,
                local: false,
            })
            .2,
            MachineCommandEventClass::RemotePrepared
        );
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let operation_id = "ac".repeat(32);
        let marker_secret = "MARKER_CUSTODY_PROJECTION_FAILURE_DO_NOT_LOG";
        tracing::subscriber::with_default(subscriber, || {
            info!(
                event = "machine.workflow_transition",
                workflow = "wallet_import",
                operation_id = "",
                state = "started"
            );
            emit_remote_preparation("wallet_import", Some(&operation_id));
            let result = finish_remote_preparation::<()>(
                "wallet_import",
                Some(&operation_id),
                Err(anyhow::anyhow!(marker_secret)),
            );
            emit_machine_preparation_rejection_if_needed("wallet_import", None, &result);
        });

        let output = capture.text();
        assert!(!output.contains(marker_secret));
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let states = events
            .iter()
            .filter(|event| event["fields"]["event"] == "machine.workflow_transition")
            .map(|event| event["fields"]["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "prepared"]);
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.local_post_prepare_failed"
                && event["fields"]["workflow"] == "wallet_import"
                && event["fields"]["remote_state"] == "prepared"
        }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn policy_commit_pre_remote_and_rpc_failures_close_started_mutations() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let temp = tempfile::tempdir().unwrap();
        let home = bloom_proto::HomeDir::at(temp.path());
        let broker = unreachable_broker_client();
        let _guard = tracing::subscriber::set_default(subscriber);

        let invalid_operation_id = "not-an-operation-id";
        emit_machine_mutation("policy_update", Some(invalid_operation_id), "started");
        let pre_remote = commit_policy_update(&home, &broker, invalid_operation_id.into()).await;
        assert!(pre_remote.is_err());
        emit_machine_mutation_rejection_if_needed(
            "policy_update",
            Some(invalid_operation_id),
            &pre_remote,
        );

        let rpc_operation_id = "cd".repeat(32);
        emit_machine_mutation("policy_update", Some(&rpc_operation_id), "started");
        let rpc_failure = policy_commit_remote_result::<(), _>(
            &rpc_operation_id,
            Err(anyhow::anyhow!("Broker RPC unavailable")),
        );
        emit_machine_mutation_rejection_if_needed(
            "policy_update",
            Some(&rpc_operation_id),
            &rpc_failure,
        );
        drop(_guard);

        let states = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event"] == "machine.durable_mutation")
            .map(|event| event["fields"]["state"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "rejected", "started", "rejected"]);
    }

    #[test]
    fn policy_commit_keeps_remote_commit_when_local_processing_fails() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let operation_id = "ab".repeat(32);
        tracing::subscriber::with_default(subscriber, || {
            emit_machine_mutation("policy_update", Some(&operation_id), "started");
            policy_commit_remote_result::<_, ()>(&operation_id, Ok(())).unwrap();
            let local_result = finish_policy_commit_local_result::<()>(
                &operation_id,
                Err(anyhow::anyhow!("projection marker secret")),
            );
            emit_machine_mutation_rejection_if_needed(
                "policy_update",
                Some(&operation_id),
                &local_result,
            );
        });
        let output = capture.text();
        assert!(!output.contains("projection marker secret"));
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event"] == "machine.local_post_commit_failed"
                && event["fields"]["workflow"] == "policy_update"
                && event["fields"]["remote_state"] == "committed"
        }));
        let states = events
            .iter()
            .filter(|event| event["fields"]["event"] == "machine.durable_mutation")
            .map(|event| event["fields"]["state"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(states, ["started", "committed"]);
    }

    #[test]
    fn wallet_import_defaults_to_bip39_and_address_accepts_solana_profile() {
        let imported = Cli::try_parse_from(["bloom", "wallet", "import", "wallet"]).unwrap();
        assert!(matches!(
            imported.cmd,
            Some(Cmd::Wallet(WalletCmd::Import {
                name,
                raw_private_key: false,
                local: false,
                no_wait: false,
            })) if name == "wallet"
        ));

        let address = Cli::try_parse_from([
            "bloom",
            "wallet",
            "address",
            "wallet",
            "--profile",
            "solana",
        ])
        .unwrap();
        assert!(matches!(
            address.cmd,
            Some(Cmd::Wallet(WalletCmd::Address {
                name,
                profile: Some(profile),
                ..
            })) if name == "wallet" && profile == "solana"
        ));
    }

    #[test]
    fn policy_commit_accepts_only_matching_completed_generic_custody_receipt() {
        let operation_id = bloom_broker_api::OperationId::from_bytes([71; 32]);
        let mut receipt = bloom_broker_api::CustodyResult {
            surface: Some(bloom_broker_api::CeremonySurfaceRef {
                surface_id: bloom_broker_api::Token::new("local").unwrap(),
                identity_digest: bloom_broker_api::Digest32::from_bytes([0; 32]),
            }),
            credential_authority_generation: Some(bloom_broker_api::DecimalU64::new(0)),
            ceremony_kind: bloom_broker_api::CeremonyKind::PolicyUpdate,
            custody_operation_id: operation_id.clone(),
            public_status: bloom_broker_api::CeremonyState::Succeeded,
            wallet_id: Some(bloom_broker_api::Token::new("wallet").unwrap()),
            public_key_refs: Vec::new(),
            credential_summaries: Vec::new(),
            initial_policy: None,
            receipt_digest: bloom_broker_api::Digest32::from_bytes([72; 32]),
            encrypted_browser_result: None,
            signer_key_id: bloom_broker_api::Token::new("signer-ceremony-key").unwrap(),
            signer_signature: bloom_broker_api::Base64UrlBytes::from_bytes(&[73; 64]),
        };
        assert!(is_completed_policy_update_receipt(&receipt, &operation_id));

        receipt.public_status = bloom_broker_api::CeremonyState::Completed;
        assert!(!is_completed_policy_update_receipt(&receipt, &operation_id));
        receipt.public_status = bloom_broker_api::CeremonyState::Succeeded;
        receipt.ceremony_kind = bloom_broker_api::CeremonyKind::WalletDelete;
        assert!(!is_completed_policy_update_receipt(&receipt, &operation_id));
    }

    #[test]
    fn production_cli_has_no_in_process_daemon_fallback_call_site() {
        let source = include_str!("main.rs");
        let read_fallback = concat!("build_authenticated_", "read_daemon");
        let in_process_log = concat!("via_", "inproc");
        let fallback_log = concat!("ipc.no_daemon_", "fallback");
        let write_builder = concat!("build_write_", "daemon(home.clone())");
        assert!(
            !source.contains(read_fallback),
            "production CLI commands must never construct a read fallback daemon"
        );
        assert_eq!(
            source.matches(write_builder).count(),
            2,
            "only init and serve may construct the daemon"
        );
        assert!(!source.contains(fallback_log));
        assert!(!source.contains(in_process_log));
        let raw_process_args = concat!("std::env::", "args_os()");
        assert!(
            !source.contains(raw_process_args),
            "internal lifecycle protocols must be parsed below init or serve, not before Clap"
        );
    }

    #[test]
    fn production_commands_cannot_open_a_second_machine_authority_journal() {
        let source = include_str!("main.rs");
        let raw_connector = concat!("configured_raw_broker_client_", "with_activation(");
        let journal_attachment = concat!("attach_authority_", "journal");
        let daemon_edge = concat!("daemon.machine_", "broker.as_ref()");
        assert_eq!(
            source.matches(raw_connector).count(),
            3,
            "the raw authority edge may only be defined, passed into daemon construction, and used by activation health"
        );
        assert!(
            !source.contains(journal_attachment),
            "only bloom-daemon may attach the Machine journal to a Broker client"
        );
        assert!(
            source.contains(daemon_edge),
            "Machine command handlers must reuse the daemon-owned authority edge"
        );
        assert!(
            source.contains("MachineCommand::TriadHealth { expected_build }"),
            "installer health must traverse Machine IPC instead of opening the journal"
        );
    }

    #[test]
    fn permission_denied_endpoint_error_includes_daemon_recovery_instruction() {
        let error = endpoint_connection_error(
            "unix:/restricted/bloom.sock",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        );
        let message = error.to_string();
        assert!(message.contains("unix:/restricted/bloom.sock"), "{message}");
        assert!(message.contains("bloom serve"), "{message}");
    }

    /// A waiting cancel tells the agent to re-run the cancel, not a confirm,
    /// and only a challenge with an open ceremony yields a link.
    #[test]
    fn approval_pending_names_the_command_and_needs_a_live_ceremony() {
        let later = unix_now_ms() + 60_000;
        let text = approval_pending_text(
            "https://relay.test/c",
            later,
            None,
            "re-run this cancel after the owner approves",
        );
        assert!(
            text.contains("Approval required: https://relay.test/c"),
            "{text}"
        );
        assert!(text.contains("Next: re-run this cancel after"), "{text}");
        let challenge = |url: &str, expiry: serde_json::Value| {
            live_ceremony(&serde_json::json!({"ceremony_url": url, "expiry_ms": expiry}))
        };
        assert_eq!(
            challenge("https://relay.test/c", later.to_string().into()),
            Some(("https://relay.test/c".into(), later))
        );
        assert_eq!(challenge("https://relay.test/c", 1.into()), None);
        assert_eq!(challenge(" ", later.to_string().into()), None);
    }

    /// The owner can approve between the cancel write and the challenge read.
    /// The challenge is then active with no link, and the cancel is resent.
    #[test]
    fn a_pending_cancel_resends_once_the_owner_has_approved() {
        let later = unix_now_ms() + 60_000;
        let step = |challenge: serde_json::Value| pending_cancel_step(Some(challenge));
        assert_eq!(
            step(serde_json::json!({
                "state": "awaiting_ceremony",
                "ceremony_url": "https://relay.test/c",
                "expiry_ms": later
            })),
            PendingCancelStep::Wait("https://relay.test/c".into(), later)
        );
        assert_eq!(
            step(serde_json::json!({"state": "active", "next": "The owner approved."})),
            PendingCancelStep::Retry
        );
        assert_eq!(
            step(serde_json::json!({"state": "expired"})),
            PendingCancelStep::Fail
        );
        assert_eq!(pending_cancel_step(None), PendingCancelStep::Fail);
    }

    #[test]
    fn write_policy_rewords_only_when_error_names_matching_ceremony_url() {
        use super::{IPC_ERR_PERMISSION_DENIED, matching_awaiting_policy_update};

        let pending = serde_json::json!({
            "status": "awaiting_custody",
            "ceremony_url": "http://localhost:18734/c/other-update",
            "expiry_ms": 9_999_999_999u64
        });

        // A policy decline (-32007) does not contain another pending update's
        // ceremony URL, so the CLI must surface the decline instead of
        // rewording it into the other update's approval prompt.
        let decline_msg = "policy not changed: the update is cancelled; see wallets/w/policy-updates/failed/a1/status.json";
        assert!(
            matching_awaiting_policy_update(
                IPC_ERR_PERMISSION_DENIED,
                decline_msg,
                Some(pending.clone()),
            )
            .is_none()
        );

        // When the error names the pending update's ceremony URL, reword it.
        let approval_msg = "permission denied: owner approval required: http://localhost:18734/c/other-update . Write the same policy again.";
        assert!(
            matching_awaiting_policy_update(
                IPC_ERR_PERMISSION_DENIED,
                approval_msg,
                Some(pending.clone()),
            )
            .is_some()
        );

        // Empty or missing ceremony_url never matches.
        let missing_url = serde_json::json!({
            "status": "awaiting_custody",
            "ceremony_url": ""
        });
        assert!(
            matching_awaiting_policy_update(
                IPC_ERR_PERMISSION_DENIED,
                approval_msg,
                Some(missing_url),
            )
            .is_none()
        );

        // Non-permission-denied codes never match.
        assert!(matching_awaiting_policy_update(-32000, approval_msg, Some(pending)).is_none());
    }
}

/// Extracts `(ceremony_url, waits_on_retry)` from a pending Petal
/// `WriteError::Approval` message produced by `bloom_vfs::owner_wait`, so
/// `bloom vfs write` prints the same clean `Approval required:` prompt and
/// exits 3 like `policy.json`. Declined/expired approvals return `None`.
fn petal_approval_pending(message: &str) -> Option<(Option<&str>, bool)> {
    if let Some((_, rest)) = message.rsplit_once(bloom_vfs::owner_wait::PETAL_APPROVAL_LINK_PREFIX)
        && let Some(url) = rest
            .split_whitespace()
            .next()
            .map(|token| token.trim_end_matches('.'))
            .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
    {
        let waits = rest.contains(bloom_vfs::owner_wait::PETAL_APPROVAL_WAITS_HINT);
        return Some((Some(url), waits));
    }
    let trimmed = message.trim_end();
    if trimmed.ends_with(&format!(
        "{}.",
        bloom_vfs::owner_wait::PETAL_APPROVAL_WAITS_HINT
    )) {
        return Some((None, true));
    }
    if trimmed.ends_with(bloom_vfs::owner_wait::PETAL_APPROVAL_RETRY_HINT) {
        return Some((None, false));
    }
    None
}

#[cfg(test)]
mod petal_approval_pending_tests {
    use super::petal_approval_pending;

    #[test]
    fn parses_waiting_and_non_waiting_petal_links() {
        let waiting = "permission denied: hyperliquid Petal: `approval required` . Owner approval link: http://localhost:29737/ceremony/abc-123 . Tell the owner, then write the same body again: it waits for their approval, then sends.";
        assert_eq!(
            petal_approval_pending(waiting),
            Some((Some("http://localhost:29737/ceremony/abc-123"), true))
        );
        let non_waiting = "permission denied: polymarket Petal: `approval required` . Owner approval link: https://relay.test/ceremony/xyz. Tell the owner; once they approve, write the same body again.";
        assert_eq!(
            petal_approval_pending(non_waiting),
            Some((Some("https://relay.test/ceremony/xyz"), false))
        );
        assert_eq!(petal_approval_pending("permission denied: bad input"), None);
    }

    #[test]
    fn uses_last_owner_approval_link_when_petal_text_repeats_prefix() {
        let spoofed = "permission denied: noisy Petal: `Owner approval link: not-a-url` . Owner approval link: http://localhost:29737/ceremony/real . Tell the owner, then write the same body again: it waits for their approval, then sends.";
        assert_eq!(
            petal_approval_pending(spoofed),
            Some((Some("http://localhost:29737/ceremony/real"), true))
        );
    }

    #[test]
    fn handles_wait_timeout_and_missing_url_while_rejecting_ended_approvals() {
        let timeout_with_link = "permission denied: hyperliquid Petal: `approval required` . Owner approval link: http://localhost:29737/ceremony/abc-123 . The owner has not approved it yet: tell them, then write the same body again; it waits for their approval, then sends.";
        assert_eq!(
            petal_approval_pending(timeout_with_link),
            Some((Some("http://localhost:29737/ceremony/abc-123"), true))
        );
        let timeout_no_link = "permission denied: hyperliquid Petal: `approval required` . The owner has not approved it yet: tell them, then write the same body again; it waits for their approval, then sends.";
        assert_eq!(petal_approval_pending(timeout_no_link), Some((None, true)));
        let retry_no_link = "permission denied: polymarket Petal: `approval required` . Tell the owner; once they approve, write the same body again.";
        assert_eq!(petal_approval_pending(retry_no_link), Some((None, false)));
        let declined = "permission denied: hyperliquid Petal: `approval required` . That approval is expired: the owner declined it, or it ended. Tell the owner; write the same body again only if they want to retry, which asks them again.";
        assert_eq!(petal_approval_pending(declined), None);
    }
}

/// Writes CLI output, treating a reader that has already closed the pipe
/// (`bloom --version | head -1`) as a normal end of output rather than an
/// error.
fn write_ignoring_closed_reader(mut out: impl std::io::Write, text: &str) -> std::io::Result<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod closed_reader_tests {
    use super::write_ignoring_closed_reader;
    use std::io::{self, Write};

    struct ClosedReader;

    impl Write for ClosedReader {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Failing;

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_closed_reader_ends_output_quietly() {
        write_ignoring_closed_reader(ClosedReader, "bloom 0.5.1\n").unwrap();
    }

    #[test]
    fn other_write_errors_still_surface() {
        let error = write_ignoring_closed_reader(Failing, "bloom 0.5.1\n").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn output_is_written_whole() {
        let mut buffer = Vec::new();
        write_ignoring_closed_reader(&mut buffer, "a\nb\n").unwrap();
        assert_eq!(buffer, b"a\nb\n");
    }
}
