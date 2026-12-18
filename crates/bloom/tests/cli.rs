//! Category: CLI-subprocess
//!
//! CLI smoke tests for the `bloom` binary.
//!
//! Each test allocates a fresh `tempfile::tempdir()` home and invokes the
//! built `bloom` binary via `assert_cmd::Command::cargo_bin`. Runtime command
//! tests either start a real `bloom serve` process or a focused in-process IPC
//! fixture; missing-endpoint tests prove there is no one-shot fallback.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};

use assert_cmd::Command;
use async_trait::async_trait;
use base64::Engine as _;
use bloom_broker_api::{
    Base64UrlBytes, CanonicalWalletPolicy, CryptoSuite, DecimalU64, Digest32, KeyPublic, KeyRef,
    KeyRole, KeySpec, SignedPolicySnapshot, Token, WalletPublic,
};
use bloom_machine_client::{ProjectionFreshness, ProjectionVerification, WalletProjection};
use bloom_vfs::{Entry, Handler, HandlerError, VfsPath};
use predicates::prelude::*;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

/// Build a Command for the `bloom` binary that always runs against a
/// hermetic temp home. Returns the tempdir handle so callers can keep it
/// alive (and pass it back into the same process for follow-up calls).
fn bloom_cmd(home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("bloom").expect("locate bloom binary");
    cmd.env("BLOOM_HOME", home);
    cmd.env(
        "BLOOM_ENROLLMENT_ROOT",
        home.join("config/test-enrollments"),
    );
    cmd.env("BLOOM_CONFIG_ROOT", home.join("config/test-triad-config"));
    cmd.env("BLOOM_RUNTIME_ROOT", home.join("run/test-triad-runtime"));
    cmd.env_remove("BLOOM_BROKER_SOCKET");
    cmd.env(
        "BLOOM_MACHINE_IDENTITY",
        home.join("config/test-missing-machine-identity.json"),
    );
    cmd.env(
        "BLOOM_EDGE_MANIFEST",
        home.join("config/test-missing-edge-manifest.json"),
    );
    cmd.env(
        "BLOOM_PROVENANCE_CATALOG",
        home.join("config/test-missing-provenance-catalog.json"),
    );
    cmd.env(
        "BLOOM_MACHINE_AUDIT_CHECKPOINT_DIR",
        home.join("cache/test-machine-audit-checkpoints"),
    );
    // Quiet logging keeps stdout/stderr predictable for assertions.
    cmd.env("RUST_LOG", "error");
    cmd
}

fn fresh_home() -> TempDir {
    #[cfg(target_os = "macos")]
    return tempfile::Builder::new()
        .prefix("bloom-cli-test-")
        .tempdir_in("/private/tmp")
        .expect("create temp home");
    #[cfg(not(target_os = "macos"))]
    tempfile::tempdir().expect("create temp home")
}

fn prepare_hermetic_machine_state(home: &Path) {
    let checkpoint_dir = home.join("cache/test-machine-audit-checkpoints");
    std::fs::create_dir_all(&checkpoint_dir)
        .expect("create hermetic Machine audit checkpoint directory");
    std::fs::set_permissions(&checkpoint_dir, std::fs::Permissions::from_mode(0o700))
        .expect("secure hermetic Machine audit checkpoint directory");
}

fn ipc_endpoint_accepting(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

struct RunningBloom(std::process::Child);

impl RunningBloom {
    fn start(home: &Path) -> Self {
        Self::start_with_automatic_update_checks(home, true)
    }

    fn start_without_automatic_update_checks(home: &Path) -> Self {
        Self::start_with_automatic_update_checks(home, false)
    }

    fn start_with_automatic_update_checks(home: &Path, automatic_update_checks: bool) -> Self {
        prepare_hermetic_machine_state(home);
        let home_dir = bloom_proto::HomeDir::at(home);
        let config = if home_dir.config_path().is_file() {
            bloom_proto::Config::load(&home_dir.config_path()).unwrap()
        } else {
            bloom_proto::Config::local_default()
        };
        config.save(&home_dir.config_path()).unwrap();
        let binary = Command::cargo_bin("bloom").expect("locate bloom binary");
        let mut command = std::process::Command::new(binary.get_program());
        // Exercise normal provisioning while keeping CLI fixtures offline.
        if std::env::var_os("BLOOM_RUN_NETWORK_TESTS").as_deref() != Some(std::ffi::OsStr::new("1"))
        {
            command
                .env("HTTPS_PROXY", "http://127.0.0.1:1")
                .env("https_proxy", "http://127.0.0.1:1")
                .env("NO_PROXY", "")
                .env("no_proxy", "");
        }

        command
            .env("BLOOM_HOME", home)
            .env(
                "BLOOM_ENROLLMENT_ROOT",
                home.join("config/test-enrollments"),
            )
            .env("BLOOM_CONFIG_ROOT", home.join("config/test-triad-config"))
            .env("BLOOM_RUNTIME_ROOT", home.join("run/test-triad-runtime"))
            .env_remove("BLOOM_BROKER_SOCKET")
            .env(
                "BLOOM_MACHINE_IDENTITY",
                home.join("config/test-missing-machine-identity.json"),
            )
            .env(
                "BLOOM_EDGE_MANIFEST",
                home.join("config/test-missing-edge-manifest.json"),
            )
            .env(
                "BLOOM_PROVENANCE_CATALOG",
                home.join("config/test-missing-provenance-catalog.json"),
            )
            .env(
                "BLOOM_MACHINE_AUDIT_CHECKPOINT_DIR",
                home.join("cache/test-machine-audit-checkpoints"),
            )
            .env("RUST_LOG", "error")
            .arg("serve")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        if !automatic_update_checks {
            command.env(bloom_update::DISABLE_AUTO_CHECK_ENV, "1");
        }
        let mut child = command.spawn().expect("start Bloom daemon for CLI test");
        let socket = bloom_daemon::ipc::default_socket_path(home);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if ipc_endpoint_accepting(&socket) {
                return Self(child);
            }
            if child.try_wait().expect("poll Bloom daemon").is_some() {
                let mut stderr = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                panic!(
                    "Bloom daemon exited before creating {}: {stderr}",
                    socket.display()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        panic!(
            "Bloom daemon did not accept connections at {} within 30 seconds: {stderr}",
            socket.display()
        );
    }
}

impl Drop for RunningBloom {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn every_non_lifecycle_command_family_requires_the_daemon_endpoint() {
    let home = fresh_home();
    let operation_id = "11".repeat(32);
    let commands: Vec<Vec<&str>> = vec![
        vec!["status"],
        vec!["audit", "status"],
        vec!["vfs", "ls", "/"],
        vec!["wallet", "unlock", "alice"],
        vec!["ceremony", "status", &operation_id],
        vec!["operation", "status", &operation_id],
        vec!["request", "plan", "latest"],
        vec!["ipc", "call", "version"],
        vec!["petals", "ls"],
        vec!["update", "status"],
        vec!["completions", "bash"],
    ];
    for args in commands {
        bloom_cmd(home.path())
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Bloom daemon endpoint"))
            .stderr(predicate::str::contains("bloom serve"))
            .stderr(predicate::str::contains("already open for writing").not());
    }
}

#[test]
fn version_reports_the_cli_when_the_daemon_is_unavailable() {
    let home = fresh_home();
    let expected = format!(
        "bloom {}\nbloom-daemon unavailable\nbloom-ipc {} (not negotiated)\n",
        env!("CARGO_PKG_VERSION"),
        bloom_daemon::ipc::IPC_PROTOCOL_CURRENT,
    );

    bloom_cmd(home.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq(expected));
}

#[test]
fn version_reports_cli_daemon_and_negotiated_ipc_versions() {
    let home = fresh_home();
    let (server, server_thread) = spawn_ipc_server(home.path(), bloom_vfs::Vfs::new());
    let protocol = bloom_daemon::ipc::IPC_PROTOCOL_CURRENT;
    let expected = format!(
        "bloom {}\nbloom-daemon ipc-test-version\nbloom-ipc {protocol} (compatible; cli {protocol}, daemon {protocol})\n",
        env!("CARGO_PKG_VERSION"),
    );

    bloom_cmd(home.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq(expected));

    stop_ipc_server(server, server_thread);
}

#[cfg(target_os = "macos")]
#[test]
fn global_session_agent_exits_successfully_for_an_unenrolled_login() {
    let root = tempfile::tempdir().expect("create isolated sentinel roots");
    let home = fresh_home();
    bloom_cmd(home.path())
        .args(["serve", "session-sentinel"])
        .env("BLOOM_ENROLLMENT_ROOT", root.path().join("enrollments"))
        .env("BLOOM_CONFIG_ROOT", root.path().join("config"))
        .env("BLOOM_RUNTIME_ROOT", root.path().join("runtime"))
        .assert()
        .success();
}

fn write_file(root: &Path, rel: &str, body: &[u8]) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).expect("create fixture parent");
    std::fs::write(path, body).expect("write fixture file");
}

fn write_demo_petal_package(root: &Path) {
    write_file(
        root,
        "petal.toml",
        br#"schema = "bloom.petal.package.v1"
name = "demo"

[consent]
summary = "Demo app used by CLI tests."
"#,
    );
    write_file(root, "README.md", b"# demo\n");
    write_file(root, "AGENTS.md", b"# demo agents\n");
    write_file(
        root,
        "petal/demo/hello.txt.wasm",
        include_bytes!("../../bloom-petals/tests/fixtures/route_component_no_imports.wasm"),
    );
}

/// Seed a pre-migration wallet solely as a read/staging fixture. Production
/// CLI custody commands must never call these keystore creation methods.
fn seed_legacy_wallet_fixture(home: &Path, name: &str) {
    // Deliberately malformed-but-present pre-triad state. The production CLI
    // must ignore the directory without linking the retired keystore parser.
    write_file(
        home,
        &format!("keystore/{name}/wallet.json"),
        b"legacy authority state must remain opaque",
    );
}

/// Seed the authenticated, key-free public projection cache that production
/// Machine uses while Broker is unavailable. This deliberately contains only
/// public key metadata and a Broker-authenticated policy snapshot.
fn seed_wallet_projection_fixture(home: &Path, name: &str) {
    #[derive(Serialize)]
    struct ProjectionDigestInput<'a> {
        schema: &'static str,
        wallet: &'a WalletPublic,
        keys: &'a [KeyPublic],
        credentials: &'a [bloom_broker_api::CredentialPublic],
        policy: &'a SignedPolicySnapshot,
    }

    let wallet_id = Token::new(name.to_owned()).expect("valid fixture wallet ID");
    let key_ref = KeyRef {
        backend: Token::new("local").unwrap(),
        backend_instance: Token::new("primary").unwrap(),
        locator: format!("{name}/root"),
        key_spec: KeySpec::Secp256k1,
        public_key_fingerprint: Digest32::from_bytes([3; 32]),
        derivation: None,
    };
    let canonical_policy = serde_jcs::to_vec(&CanonicalWalletPolicy {
        clear_signing: None,
        wallet_id: wallet_id.clone(),
        maximum_approval_lifetime_ms: 300_000,
        allowed_petal_packages: Vec::new(),
        allowed_destinations: Vec::new(),
        required_verifiers: Vec::new(),
    })
    .expect("canonicalize fixture policy");
    let policy_digest = Digest32::from_bytes(Sha256::digest(&canonical_policy).into());
    let wallet = WalletPublic {
        wallet_id: wallet_id.clone(),
        wallet_kind: Token::new("passkey").unwrap(),
        root_key_ref: Some(key_ref.clone()),
        key_refs: vec![key_ref.clone()],
        policy_version: DecimalU64::new(1),
        policy_digest: policy_digest.clone(),
        wallet_revocation_epoch: DecimalU64::new(0),
    };
    let keys = vec![KeyPublic {
        key_ref,
        role: KeyRole::WalletRoot,
        canonical_public_key: Base64UrlBytes::from_bytes(&[4; 33]),
        addresses: vec!["0x0000000000000000000000000000000000000001".into()],
        supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
    }];
    let credentials = Vec::new();
    let policy = SignedPolicySnapshot {
        wallet_id,
        version: DecimalU64::new(1),
        canonical_policy: Base64UrlBytes::from_bytes(&canonical_policy),
        policy_digest,
        policy_signing_key_id: Token::new("policy-key").unwrap(),
        policy_verifying_key: Base64UrlBytes::from_bytes(&[5; 32]),
        signer_signature: Base64UrlBytes::from_bytes(&[6; 64]),
    };
    let response_digest = Digest32::from_bytes(
        Sha256::digest(
            serde_jcs::to_vec(&ProjectionDigestInput {
                schema: "bloom.machine-wallet-projections.v1",
                wallet: &wallet,
                keys: &keys,
                credentials: &credentials,
                policy: &policy,
            })
            .expect("canonicalize fixture projection"),
        )
        .into(),
    );
    let projection = WalletProjection {
        wallet,
        keys,
        credentials,
        policy,
        accounts: bloom_machine_client::empty_wallet_accounts(
            bloom_broker_api::Token::new(name.to_owned()).expect("valid fixture wallet ID"),
        ),
        accounts_unavailable: None,
        source_protocol: "bloom.machine-broker.v1".into(),
        response_digest,
        observed_at_ms: 1,
        freshness: ProjectionFreshness::Fresh,
        verification: ProjectionVerification::AuthenticatedBroker,
    };
    write_file(
        home,
        "cache/wallet-projections.json",
        &serde_json::to_vec(&serde_json::json!({
            "schema": "bloom.machine-wallet-projections.v1",
            "wallets": {
                name: {
                    "state": "live",
                    "projection": projection,
                }
            }
        }))
        .expect("encode fixture projection cache"),
    );
}

#[derive(Default)]
struct RecordingWriteHandler {
    writes: Mutex<Vec<(String, Vec<u8>)>>,
}

impl RecordingWriteHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn writes(&self) -> Vec<(String, Vec<u8>)> {
        self.writes.lock().unwrap().clone()
    }
}

#[async_trait]
impl Handler for RecordingWriteHandler {
    async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
        if p.is_root() {
            return Ok(Entry::dir(""));
        }
        if p.segments()
            .last()
            .is_some_and(|segment| segment == "latest")
        {
            let sequence = self.writes.lock().unwrap().len();
            let target = if p.segments().iter().any(|segment| segment == "outbox") {
                format!("pending/tx-{sequence}")
            } else {
                format!("pending/request-{sequence}")
            };
            return Ok(Entry::symlink("latest", &target));
        }
        Ok(Entry::writable_file(
            p.segments().last().map(String::as_str).unwrap_or("write"),
        ))
    }

    async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        if p.is_root() {
            Ok(vec![])
        } else {
            Err(HandlerError::NotADir(p.to_string_path()))
        }
    }

    async fn write(&self, p: &VfsPath, data: &[u8]) -> Result<(), HandlerError> {
        self.writes
            .lock()
            .unwrap()
            .push((p.to_string_path(), data.to_vec()));
        Ok(())
    }
}

struct FixedStatHandler;

#[async_trait]
impl Handler for FixedStatHandler {
    async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
        if p.is_root() {
            return Ok(Entry::dir(""));
        }
        let mut entry = Entry::read_only_file("meta");
        entry.size = 42;
        Ok(entry.with_modified(UNIX_EPOCH + Duration::from_millis(1_700_000_000_123)))
    }

    async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        if p.is_root() {
            Ok(vec![Entry::read_only_file("meta").with_modified(
                UNIX_EPOCH + Duration::from_millis(1_700_000_000_123),
            )])
        } else {
            Err(HandlerError::NotADir(p.to_string_path()))
        }
    }
}

fn spawn_ipc_server(
    home: &Path,
    vfs: bloom_vfs::Vfs,
) -> (bloom_daemon::ipc::IpcServer, std::thread::JoinHandle<()>) {
    use bloom_daemon::ipc::{IpcServer, default_socket_path};

    let socket = default_socket_path(home);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let server = IpcServer::new(vfs, "ipc-test-version", vec!["ipc-chain".into()])
        // A repeated confirm waits this long for the owner; no test has one.
        .with_approval_wait(Duration::from_millis(200));
    let server_for_thread = server.clone();
    let socket_for_thread = socket.clone();
    let server_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            server_for_thread
                .serve(&socket_for_thread)
                .await
                .expect("ipc serve");
        });
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ipc_endpoint_accepting(&socket) {
        if std::time::Instant::now() >= deadline {
            panic!("ipc server never created socket at {}", socket.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    (server, server_thread)
}

struct FixedBatchConfirmation;

#[derive(Default)]
struct RecordingMachineCommands {
    commands: Mutex<Vec<bloom_daemon::ipc::MachineCommand>>,
}

impl RecordingMachineCommands {
    fn commands(&self) -> Vec<bloom_daemon::ipc::MachineCommand> {
        self.commands.lock().unwrap().clone()
    }
}

impl bloom_daemon::ipc::MachineCommandService for RecordingMachineCommands {
    fn execute(
        &self,
        command: bloom_daemon::ipc::MachineCommand,
    ) -> bloom_daemon::ipc::MachineCommandFuture<'_> {
        let stdout = match &command {
            bloom_daemon::ipc::MachineCommand::WalletOutboxCancel { id, .. } => {
                format!("cancel submitted for {id}\n")
            }
            bloom_daemon::ipc::MachineCommand::WalletOutboxReplace { id, .. } => {
                format!("replacement submitted for {id}\n")
            }
            bloom_daemon::ipc::MachineCommand::WalletOutboxRestage { id, .. } => {
                format!("restaged {id} as {id}-2\n")
            }
            _ => String::new(),
        };
        self.commands.lock().unwrap().push(command);
        Box::pin(async move {
            Ok(bloom_daemon::ipc::MachineCommandOutput {
                stdout,
                stderr: String::new(),
                exit_code: 0,
            })
        })
    }
}

impl bloom_daemon::ipc::BatchConfirmationService for FixedBatchConfirmation {
    fn confirm_batch<'a>(
        &'a self,
        request: bloom_daemon::ipc::BatchConfirmIpcRequest,
    ) -> bloom_daemon::ipc::BatchConfirmFuture<'a> {
        Box::pin(async move {
            Ok(serde_json::json!({
                "operation_id": "batch-operation-id",
                "signer_receipt_digest": "signer-receipt-digest",
                "broker_receipt_digest": "broker-receipt-digest",
                "wallet": request.wallet,
                "account": request.account,
                "txs": request.txs,
                "confirmation_text": request.text,
            }))
        })
    }
}

fn spawn_batch_ipc_server(
    home: &Path,
) -> (bloom_daemon::ipc::IpcServer, std::thread::JoinHandle<()>) {
    use bloom_daemon::ipc::{IpcServer, default_socket_path};

    let socket = default_socket_path(home);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let server = IpcServer::new(
        bloom_vfs::Vfs::builder().build(),
        "ipc-test-version",
        vec![],
    )
    .with_batch_confirmation(Arc::new(FixedBatchConfirmation));
    let server_for_thread = server.clone();
    let socket_for_thread = socket.clone();
    let server_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            server_for_thread
                .serve(&socket_for_thread)
                .await
                .expect("ipc serve");
        });
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ipc_endpoint_accepting(&socket) {
        assert!(
            std::time::Instant::now() < deadline,
            "batch IPC server never created socket at {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (server, server_thread)
}

fn spawn_machine_ipc_server(
    home: &Path,
    service: Arc<RecordingMachineCommands>,
) -> (bloom_daemon::ipc::IpcServer, std::thread::JoinHandle<()>) {
    use bloom_daemon::ipc::{IpcServer, default_socket_path};

    let socket = default_socket_path(home);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let server = IpcServer::new(bloom_vfs::Vfs::new(), "ipc-test-version", vec![])
        .with_machine_commands(service);
    let server_for_thread = server.clone();
    let socket_for_thread = socket.clone();
    let server_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            server_for_thread
                .serve(&socket_for_thread)
                .await
                .expect("ipc serve");
        });
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ipc_endpoint_accepting(&socket) {
        assert!(
            std::time::Instant::now() < deadline,
            "Machine IPC server never created socket at {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (server, server_thread)
}

fn spawn_petals_ipc_server(
    home: &Path,
) -> (bloom_daemon::ipc::IpcServer, std::thread::JoinHandle<()>) {
    use bloom_daemon::ipc::{IpcServer, default_socket_path};

    let socket = default_socket_path(home);
    let store = bloom_petals::PetalStore::open(home.join("petals/store")).unwrap();
    let registry =
        Arc::new(bloom_petals::NameRegistry::open(home.join("petals/registry")).unwrap());
    let runner =
        bloom_petals::PetalRunner::new(store, registry, bloom_petals::PetalVm::new().unwrap());
    let server = IpcServer::new(
        bloom_vfs::Vfs::builder().build(),
        "ipc-test-version",
        vec![],
    )
    .with_petals(runner)
    .with_petal_source_installer(Arc::new(TestPetalSourceInstaller));
    let server_for_thread = server.clone();
    let socket_for_thread = socket.clone();
    let server_thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                server_for_thread.serve(&socket_for_thread).await.unwrap();
            });
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ipc_endpoint_accepting(&socket) {
        assert!(
            std::time::Instant::now() < deadline,
            "Petal IPC server never created socket at {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (server, server_thread)
}

struct TestPetalSourceInstaller;

impl bloom_daemon::ipc::PetalSourceInstallService for TestPetalSourceInstaller {
    fn install_source(
        &self,
        params: serde_json::Value,
        _context: bloom_daemon::ipc::IpcOperationContext,
    ) -> Result<serde_json::Value, String> {
        let path = params["path"].as_str().unwrap_or_default();
        if path.contains("github.com/not-bloom/") {
            return Err("unsupported GitHub owner".to_owned());
        }
        if path.contains("/raw/") || path.ends_with(".wasm") {
            return Err("raw remote .wasm installs are not supported".to_owned());
        }
        if path == "https://github.com/bloom-directory/demo" {
            return Ok(serde_json::json!({
            "hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "mode": "petal",
            "size": 42,
            "already_present": false,
            "petal_mount": "petals/demo/",
            "routes": 1,
            "source": "bloom-directory/demo@v1.0.0",
            "resolved_commit": "0123456789abcdef",
                "progress_lines": [
                    "Resolving https://github.com/bloom-directory/demo",
                    "Selected tag: v1.0.0",
                    "Resolved commit: 0123456789abcdef",
                    "Building source package..."
                ],
                "build_stdout_b64": base64::engine::general_purpose::STANDARD.encode(b"{\"routes\": 95}\n"),
                "build_stderr_b64": base64::engine::general_purpose::STANDARD.encode(b"build warning\n"),
                "completion_progress_lines": ["Validating Petal package..."],
                "consent_lines": ["consent:", "  docs: README.md"]
            }));
        }
        if path == "https://github.com/bloom-directory/failing-demo" {
            let output = std::process::Command::new("sh")
                .args([
                    "-c",
                    "echo 'partial build output'; echo 'build exploded' >&2; exit 42",
                ])
                .output()
                .map_err(|error| error.to_string())?;
            return Ok(serde_json::json!({
                "progress_lines": [
                    "Resolving https://github.com/bloom-directory/failing-demo",
                    "Resolved commit: deadbeef",
                    "Building source package..."
                ],
                "build_stdout_b64": base64::engine::general_purpose::STANDARD.encode(&output.stdout),
                "build_stderr_b64": base64::engine::general_purpose::STANDARD.encode(&output.stderr),
                "operation_error": format!("build command failed: scripts/build.sh (status {})", output.status),
            }));
        }
        Err("network source installs are disabled in CLI tests".to_owned())
    }
}

fn stop_ipc_server(
    server: bloom_daemon::ipc::IpcServer,
    server_thread: std::thread::JoinHandle<()>,
) {
    server.trigger_shutdown();
    let join_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !server_thread.is_finished() {
        if std::time::Instant::now() >= join_deadline {
            panic!("ipc server thread did not exit after shutdown");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    server_thread.join().expect("ipc server thread panicked");
}

/// A `bloom serve` started by a test. Dropping it kills the daemon, so a test
/// that panics before [`stop_bloom_serve`] does not leave it running.
struct SpawnedServe(Option<std::process::Child>);

impl Drop for SpawnedServe {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_bloom_serve(home: &Path) -> SpawnedServe {
    prepare_hermetic_machine_state(home);
    let binary = Command::cargo_bin("bloom")
        .expect("locate bloom binary")
        .get_program()
        .to_owned();
    let child = std::process::Command::new(binary)
        .env("BLOOM_HOME", home)
        .env(
            "BLOOM_ENROLLMENT_ROOT",
            home.join("config/test-enrollments"),
        )
        .env("BLOOM_CONFIG_ROOT", home.join("config/test-triad-config"))
        .env("BLOOM_RUNTIME_ROOT", home.join("run/test-triad-runtime"))
        .env_remove("BLOOM_BROKER_SOCKET")
        .env(
            "BLOOM_MACHINE_IDENTITY",
            home.join("config/test-missing-machine-identity.json"),
        )
        .env(
            "BLOOM_EDGE_MANIFEST",
            home.join("config/test-missing-edge-manifest.json"),
        )
        .env(
            "BLOOM_PROVENANCE_CATALOG",
            home.join("config/test-missing-provenance-catalog.json"),
        )
        .env(
            "BLOOM_MACHINE_AUDIT_CHECKPOINT_DIR",
            home.join("cache/test-machine-audit-checkpoints"),
        )
        .env("RUST_LOG", "error")
        .arg("serve")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn bloom serve");
    // Guard it before waiting, so a daemon that never binds is still killed.
    let mut serve = SpawnedServe(Some(child));
    let child = serve.0.as_mut().expect("just spawned");
    let socket = bloom_daemon::ipc::default_socket_path(home);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ipc_endpoint_accepting(&socket) {
        if child.try_wait().unwrap().is_some() {
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            panic!(
                "bloom serve exited before binding {}: {stderr}",
                socket.display()
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bloom serve did not bind {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    serve
}

/// Stops a daemon through its shutdown RPC. Until it has exited, the guard
/// still owns it, so any panic here kills it on drop.
fn stop_bloom_serve(home: &Path, mut serve: SpawnedServe) {
    bloom_cmd(home)
        .args(["ipc", "call", "shutdown"])
        .assert()
        .success();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let child = serve.0.as_mut().expect("bloom serve already stopped");
        if child.try_wait().unwrap().is_some() {
            serve.0 = None;
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bloom serve did not stop after shutdown RPC"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn http_fixture(
    status: u16,
    headers: &[(&str, &str)],
    body: &'static [u8],
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP server");
    let addr = listener.local_addr().expect("mock server addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_thread = hits.clone();
    let header_lines = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect::<String>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            hits_for_thread.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf);
            let reason = if status == 402 {
                "Payment Required"
            } else {
                "OK"
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\n{header_lines}\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        }
    });
    (format!("http://{addr}/resource"), hits)
}

#[test]
fn help_lists_all_subcommands() {
    let home = fresh_home();
    bloom_cmd(home.path())
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("status"))
        .stdout(predicate::str::contains("vfs"))
        .stdout(predicate::str::contains("wallet"))
        .stdout(predicate::str::contains("request"))
        .stdout(predicate::str::contains("serve"))
        .stdout(predicate::str::contains("ipc"))
        .stdout(predicate::str::contains("petals"))
        .stdout(predicate::str::contains("init"))
        .stdout(predicate::str::contains("polymarket").not());
}

#[test]
fn init_ignores_legacy_preinstalled_opt_out() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    let mut config = toml::Value::try_from(bloom_proto::Config::local_default()).unwrap();
    config["petals"]
        .as_table_mut()
        .unwrap()
        .insert("preinstalled".into(), toml::Value::Array(vec![]));
    std::fs::write(
        home_dir.config_path(),
        toml::to_string_pretty(&config).unwrap(),
    )
    .unwrap();

    bloom_cmd(home.path())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("init")
        .assert()
        .failure()
        .stdout(predicate::str::contains(
            "preinstalled_petal: installing polymarket",
        ))
        .stderr(predicate::str::contains(
            "provision canonical pre-installed Petals",
        ));
}

/// Setup is recorded when it finishes, not inferred from the config file:
/// `bloom serve` writes a default config before any `bloom init`, and an
/// empty `[setup.petals]` is a valid choice rather than "never asked".
#[test]
fn init_runs_setup_once_even_when_the_config_already_exists() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    // What `bloom serve` leaves behind when it starts before any `bloom init`.
    bloom_proto::Config::local_default()
        .save(&home_dir.config_path())
        .unwrap();
    let init = |home: &Path| {
        bloom_cmd(home)
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .arg("init")
            .assert()
            // Setup is saved before Petal provisioning, which is offline here.
            .failure()
            .stderr(predicate::str::contains(
                "provision canonical pre-installed Petals",
            ));
    };

    init(home.path());
    let mut config = bloom_proto::Config::load(&home_dir.config_path()).unwrap();
    assert!(config.setup.complete);
    assert!(
        config.setup.main().petals.contains_key("hyperliquid"),
        "non-interactive setup records the catalog's suggestions: {:?}",
        config.setup.main().petals
    );

    // The owner's choice was "none of them"; a later run must keep it.
    config.setup.main_mut().petals.clear();
    config.save(&home_dir.config_path()).unwrap();
    init(home.path());
    let config = bloom_proto::Config::load(&home_dir.config_path()).unwrap();
    assert!(config.setup.complete);
    assert!(
        config.setup.main().petals.is_empty(),
        "{:?}",
        config.setup.main().petals
    );
}

/// On a home whose config predates setup, `bloom init` adds `[setup]` and
/// leaves the rest of the owner's config as they wrote it, comments included.
#[test]
fn init_keeps_an_existing_hand_edited_config() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    bloom_proto::Config::local_default()
        .save(&home_dir.config_path())
        .unwrap();
    let original = std::fs::read_to_string(home_dir.config_path()).unwrap();
    let edited = format!("# my RPC notes: keep this\n{original}");
    std::fs::write(home_dir.config_path(), &edited).unwrap();
    bloom_cmd(home.path())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("init")
        .assert()
        // Setup is saved before Petal provisioning, which is offline here.
        .failure();
    let after = std::fs::read_to_string(home_dir.config_path()).unwrap();
    assert!(after.starts_with(&edited), "{after}");
    let config = bloom_proto::Config::load(&home_dir.config_path()).unwrap();
    assert!(config.setup.complete);
}

/// A config the owner keeps read-only, here symlinked into a read-only
/// directory as a managed dotfiles setup would, is left alone: `bloom init`
/// says what to add, says what it chose without a terminal, and still goes on
/// to install the Petals.
#[cfg(unix)]
#[test]
fn init_with_a_read_only_config_still_installs_the_petals() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    let managed = home.path().join("managed");
    std::fs::create_dir_all(&managed).unwrap();
    let real = managed.join("config.toml");
    bloom_proto::Config::local_default().save(&real).unwrap();
    let original = std::fs::read_to_string(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::os::unix::fs::symlink(&real, home_dir.config_path()).unwrap();
    let output = bloom_cmd(home.path())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("init")
        .output()
        .unwrap();
    std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("main's default policy will allow"),
        "{stdout}"
    );
    assert!(
        stderr.contains("could not save setup's choices"),
        "{stderr}"
    );
    assert!(
        stderr.contains("[setup.wallets.main.petals.polymarket]"),
        "{stderr}"
    );
    // Provisioning, offline here, is still attempted.
    assert!(
        stderr.contains("provision canonical pre-installed Petals"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&real).unwrap(), original);
}

/// Choices recorded before setup finished, as by a run that stopped
/// part-way, are kept when `bloom init` runs setup again: a declined Petal
/// stays declined.
#[test]
fn init_setup_on_an_existing_config_keeps_earlier_choices() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    let mut config = bloom_proto::Config::local_default();
    config
        .setup
        .main_mut()
        .petals
        .insert("polymarket".into(), Default::default());
    assert!(!config.setup.complete);
    config.save(&home_dir.config_path()).unwrap();

    bloom_cmd(home.path())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("init")
        .assert()
        // Setup is saved before Petal provisioning, which is offline here.
        .failure()
        .stderr(predicate::str::contains(
            "provision canonical pre-installed Petals",
        ));

    let config = bloom_proto::Config::load(&home_dir.config_path()).unwrap();
    assert!(config.setup.complete);
    assert_eq!(
        config.setup.main().petals.keys().collect::<Vec<_>>(),
        ["polymarket"],
        "declined Petals were added back: {:?}",
        config.setup.main().petals
    );
}

#[test]
fn vfs_write_help_exposes_no_unlock_or_secret_flags() {
    let home = fresh_home();
    bloom_cmd(home.path())
        .args(["vfs", "write", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--unlock-wallet").not())
        .stdout(predicate::str::contains("--passphrase").not());
}

#[test]
fn wallet_help_lists_outbox_cancel_and_replace() {
    let home = fresh_home();
    bloom_cmd(home.path())
        .args(["wallet", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("cancel"))
        .stdout(predicate::str::contains("replace"))
        .stdout(predicate::str::contains("restage"))
        .stdout(predicate::str::contains("confirm"));
}

#[test]
fn status_prints_version_and_chain_summary() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .arg("status")
        .assert()
        .success()
        // Version line uses the package version; just assert the prefix.
        .stdout(predicate::str::contains("version: "))
        .stdout(predicate::str::contains("home: "))
        .stdout(predicate::str::contains("chains: "));
}

#[test]
fn vfs_ls_root_lists_top_level_handlers() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let assert = bloom_cmd(home.path())
        .args(["vfs", "ls", "/"])
        .assert()
        .success();
    let out = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    // The default daemon mounts these handlers; each appears as a Dir
    // entry. We don't assert on extras (defi is config-gated).
    for required in [
        "AGENTS.md",
        "CLAUDE.md",
        "chains",
        "status",
        "wallets",
        "tools",
        "requests",
        "docs",
    ] {
        assert!(
            out.lines().any(|l| l.starts_with(required)),
            "expected `{required}` in vfs ls /, got:\n{out}"
        );
    }
    assert!(
        !out.lines().any(|line| line.starts_with("polymarket\t")),
        "native polymarket handler must not be mounted:\n{out}"
    );
}

#[test]
fn vfs_cat_root_agent_guidance_returns_identical_content() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let agents = bloom_cmd(home.path())
        .args(["vfs", "cat", "/AGENTS.md"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let claude = bloom_cmd(home.path())
        .args(["vfs", "cat", "/CLAUDE.md"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_eq!(agents, claude);
    let text = String::from_utf8(agents).expect("guidance is utf-8");
    assert!(
        text.contains("`docs/`"),
        "guidance should point at the docs directory"
    );
    assert!(
        text.contains("outbox/") && text.contains("`send.tx`") && text.contains("confirm path"),
        "guidance should name the outbox files a transaction goes through"
    );
}

#[test]
fn docs_petals_discovers_installed_package_from_manifest() {
    let home = fresh_home();
    let package = home.path().join("demo-petal");
    write_demo_petal_package(&package);
    let (server, server_thread) = spawn_petals_ipc_server(home.path());
    bloom_cmd(home.path())
        .args(["petals", "install", package.to_str().unwrap()])
        .assert()
        .success();
    stop_ipc_server(server, server_thread);
    let _daemon = RunningBloom::start(home.path());

    bloom_cmd(home.path())
        .args(["petals", "ls"])
        .assert()
        .success()
        .stdout(predicate::str::contains("app=petals/demo/"));

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/docs/petals.md"])
        .assert()
        .success()
        .stdout(predicate::str::contains("## `demo`"))
        .stdout(predicate::str::contains("`petals/demo/`"))
        .stdout(predicate::str::contains("Demo app used by CLI tests."))
        .stdout(predicate::str::contains("Declared capabilities: none"))
        .stdout(predicate::str::contains("`petals/demo/README.md`"));
}

#[test]
fn petals_commands_route_through_ipc_while_home_write_lock_is_live() {
    let home = fresh_home();
    let package = home.path().join("demo-petal");
    let archive = home.path().join("demo.petal.tar");
    write_demo_petal_package(&package);
    write_file(&package, "artifacts/routes/stale.wasm", b"stale route");
    write_file(&package, "artifacts/build-manifest.json", b"stale manifest");
    write_file(&package, "artifacts/keep.txt", b"preserve me");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            package.join("artifacts/keep.txt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let keep_before = std::fs::metadata(package.join("artifacts/keep.txt")).unwrap();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit as the running daemon would");
    let (server, server_thread) = spawn_petals_ipc_server(home.path());

    bloom_cmd(home.path())
        .args(["petals", "install", package.to_str().unwrap()])
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("petal_mount: petals/demo/"));

    bloom_cmd(home.path())
        .args(["petals", "ls"])
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("app=petals/demo/"));

    bloom_cmd(home.path())
        .args([
            "petals",
            "build",
            package.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("archive:"));
    assert!(
        archive.is_file(),
        "daemon should write the requested archive"
    );
    assert_eq!(
        std::fs::read(package.join("artifacts/routes/r000001.wasm")).unwrap(),
        std::fs::read(package.join("petal/demo/hello.txt.wasm")).unwrap(),
        "daemon-generated route artifact must be materialized into the caller package"
    );
    assert!(
        !package.join("artifacts/routes/stale.wasm").exists(),
        "stale generated routes must be replaced"
    );
    assert_eq!(
        std::fs::read(package.join("artifacts/keep.txt")).unwrap(),
        b"preserve me",
        "unrelated artifact files must retain the builder's replacement semantics"
    );
    let keep_after = std::fs::metadata(package.join("artifacts/keep.txt")).unwrap();
    assert_eq!(
        keep_after.modified().unwrap(),
        keep_before.modified().unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        assert_eq!(keep_after.ino(), keep_before.ino());
        assert_eq!(keep_after.permissions().mode() & 0o777, 0o600);
    }

    bloom_cmd(home.path())
        .args(["petals", "uninstall", "demo"])
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("removed demo"));

    stop_ipc_server(server, server_thread);
}

#[test]
fn petals_commands_fail_against_an_explicit_missing_endpoint() {
    let home = fresh_home();
    let package = home.path().join("demo-petal");
    write_demo_petal_package(&package);
    let socket = home.path().join("run/missing-petals.sock");
    let endpoint = format!("unix:{}", socket.display());

    for args in [
        vec!["petals", "ls"],
        vec!["petals", "install", package.to_str().unwrap()],
        vec!["petals", "build", package.to_str().unwrap()],
        vec!["petals", "uninstall", "demo"],
    ] {
        bloom_cmd(home.path())
            .args(["--connect", &endpoint])
            .args(args)
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("ipc")
                    .and(predicate::str::contains(socket.display().to_string())),
            );
    }
}

#[cfg(unix)]
#[test]
fn petals_build_preserves_builder_symlink_rejection_semantics() {
    let home = fresh_home();
    let package = home.path().join("demo-petal");
    let outside = home.path().join("outside-artifacts");
    write_demo_petal_package(&package);
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("sentinel"), b"keep").unwrap();
    std::os::unix::fs::symlink(&outside, package.join("artifacts")).unwrap();
    let (server, server_thread) = spawn_petals_ipc_server(home.path());

    bloom_cmd(home.path())
        .args(["petals", "build", package.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("artifacts"));
    assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"keep");

    stop_ipc_server(server, server_thread);
}

#[test]
fn petals_relative_package_paths_are_resolved_from_the_cli_working_directory() {
    let home = fresh_home();
    let work = tempfile::tempdir().expect("create caller workdir");
    let package = work.path().join("demo-package");
    let archive = work.path().join("demo.petal.tar");
    write_demo_petal_package(&package);
    let (server, server_thread) = spawn_petals_ipc_server(home.path());

    bloom_cmd(home.path())
        .current_dir(work.path())
        .args(["petals", "build", "demo-package", "--out", "demo.petal.tar"])
        .assert()
        .success()
        .stdout(predicate::str::contains("archive: demo.petal.tar"));
    assert!(
        archive.is_file(),
        "relative --out must be written under the CLI working directory"
    );

    bloom_cmd(home.path())
        .current_dir(work.path())
        .args(["petals", "install", "demo.petal.tar"])
        .assert()
        .success()
        .stdout(predicate::str::contains("petal_mount: petals/demo/"));

    stop_ipc_server(server, server_thread);
}

#[test]
fn petals_source_install_prints_daemon_progress() {
    let home = fresh_home();
    let (server, server_thread) = spawn_petals_ipc_server(home.path());

    bloom_cmd(home.path())
        .args([
            "petals",
            "install",
            "https://github.com/bloom-directory/demo",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Resolving https://github.com/bloom-directory/demo",
        ))
        .stdout(predicate::str::contains("Selected tag: v1.0.0"))
        .stdout(predicate::str::contains(
            "Resolved commit: 0123456789abcdef",
        ))
        .stdout(predicate::str::contains("Building source package..."))
        .stdout(predicate::str::contains("{\"routes\": 95}"))
        .stderr(predicate::str::contains("build warning"))
        .stdout(predicate::str::contains("Validating Petal package..."));

    stop_ipc_server(server, server_thread);
}

#[test]
fn petals_source_build_failure_replays_output_before_returning_an_error() {
    let home = fresh_home();
    let (server, server_thread) = spawn_petals_ipc_server(home.path());

    let assert = bloom_cmd(home.path())
        .args([
            "petals",
            "install",
            "https://github.com/bloom-directory/failing-demo",
        ])
        .assert()
        .failure();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    let resolving = stdout
        .find("Resolving https://github.com/bloom-directory/failing-demo")
        .unwrap();
    let building = stdout.find("Building source package...").unwrap();
    let build_output = stdout.find("partial build output").unwrap();
    assert!(resolving < building && building < build_output, "{stdout}");
    let build_stderr = stderr.find("build exploded").unwrap();
    let final_error = stderr
        .find("build command failed: scripts/build.sh")
        .unwrap();
    assert!(build_stderr < final_error, "{stderr}");

    stop_ipc_server(server, server_thread);
}

#[test]
fn vfs_ls_status_lists_known_files() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let assert = bloom_cmd(home.path())
        .args(["vfs", "ls", "/status"])
        .assert()
        .success();
    let out = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    for required in ["version", "uptime", "started_at", "chains", "audit"] {
        assert!(
            out.lines().any(|l| l.starts_with(required)),
            "expected `{required}` in vfs ls /status, got:\n{out}"
        );
    }
}

#[test]
fn vfs_cat_status_version_returns_pkg_version() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let expected = format!("{}\n", env!("CARGO_PKG_VERSION"));
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/version"])
        .assert()
        .success()
        .stdout(predicate::eq(expected));
}

#[test]
fn vfs_stat_reports_metadata_without_mount() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let out = bloom_cmd(home.path())
        .args(["vfs", "stat", "/status/version"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("path: /status/version"), "{stdout}");
    assert!(stdout.contains("name: version"), "{stdout}");
    assert!(stdout.contains("kind: file"), "{stdout}");
    assert!(stdout.contains("mode: 0444"), "{stdout}");
    assert!(stdout.contains("size: 0"), "{stdout}");
    assert!(stdout.contains("modified_ms: "), "{stdout}");
    assert!(stdout.contains("modified: "), "{stdout}");
    assert!(
        stdout.contains("modified_source: synthetic_now"),
        "{stdout}"
    );
}

#[test]
fn vfs_stat_via_ipc_preserves_entry_modified_ms() {
    let home = fresh_home();
    let vfs = bloom_vfs::Vfs::builder()
        .mount("fixed", Arc::new(FixedStatHandler))
        .build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    let out = bloom_cmd(home.path())
        .args(["vfs", "stat", "/fixed/meta"])
        .assert()
        .success();

    stop_ipc_server(server, server_thread);

    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("path: /fixed/meta"), "{stdout}");
    assert!(stdout.contains("name: meta"), "{stdout}");
    assert!(stdout.contains("kind: file"), "{stdout}");
    assert!(stdout.contains("mode: 0444"), "{stdout}");
    assert!(stdout.contains("size: 42"), "{stdout}");
    assert!(stdout.contains("modified_ms: 1700000000123"), "{stdout}");
    assert!(stdout.contains("modified_source: artifact"), "{stdout}");
}

#[test]
fn vfs_default_missing_socket_fails_closed() {
    let home = fresh_home();
    let socket = home.path().join("run").join("bloom.sock");
    assert!(
        !socket.exists(),
        "fresh home should not have a daemon socket"
    );

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/version"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Bloom daemon endpoint"));
}

#[test]
fn vfs_ls_status_includes_update_subtree() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let out = bloom_cmd(home.path())
        .args(["vfs", "ls", "/status"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(
        stdout.contains("update"),
        "expected `update` in ls /status, got:\n{stdout}"
    );
}

#[test]
fn vfs_cat_status_update_installed_matches_pkg_version() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let expected = format!("{}\n", env!("CARGO_PKG_VERSION"));
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/installed"])
        .assert()
        .success()
        .stdout(predicate::eq(expected));
}

#[test]
fn vfs_cat_status_update_when_no_cache_reports_unknown() {
    let home = fresh_home();
    // This fixture asserts the empty-cache projection before any refresh.
    // Keep only this child daemon offline from automatic update checks.
    let _daemon = RunningBloom::start_without_automatic_update_checks(home.path());
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/available"])
        .assert()
        .success()
        .stdout(predicate::eq("unknown\n"));
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/latest"])
        .assert()
        .success()
        .stdout(predicate::eq("\n"));
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/behind_by"])
        .assert()
        .success()
        .stdout(predicate::eq("0\n"));
}

#[test]
fn vfs_cat_status_update_with_seed_cache_reports_behind() {
    let installed = env!("CARGO_PKG_VERSION");
    let major: u64 = installed.split('.').next().unwrap().parse().unwrap();
    let latest = format!("{}.0.0", major + 1);
    let home = fresh_home();
    let cache_dir = home.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    bloom_update::cache::write(
        &cache_dir,
        &bloom_update::UpdateSnapshot::ok(
            installed.into(),
            Some(latest.clone()),
            Some(format!(
                "https://github.com/bloom-directory/bloom/releases/tag/v{latest}"
            )),
        ),
    )
    .unwrap();
    // This fixture asserts the daemon's seeded-cache rendering, not GitHub
    // refresh behavior. Disable only this child process's automatic check so
    // a parallel startup refresh cannot replace the deterministic snapshot.
    let _daemon = RunningBloom::start_without_automatic_update_checks(home.path());
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/latest"])
        .assert()
        .success()
        .stdout(predicate::eq(format!("{latest}\n")));
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/status/update/available"])
        .assert()
        .success()
        .stdout(predicate::eq("out_of_date\n"));
    bloom_cmd(home.path())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "latest_release: {latest}"
        )))
        .stdout(predicate::str::contains("update_available: out_of_date"))
        .stderr(predicate::str::contains(format!(
            "hint: bloom v{latest} is available"
        )));
}

#[test]
fn bloom_update_status_prints_cached_snapshot() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args(["update", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"installed\""))
        .stdout(predicate::str::contains("\"status\""));
}

#[test]
fn vfs_explicit_missing_endpoint_fails_closed() {
    let home = fresh_home();
    let socket = home.path().join("run").join("missing.sock");
    let endpoint = format!("unix:{}", socket.display());

    bloom_cmd(home.path())
        .args(["--connect", &endpoint, "vfs", "cat", "/status/version"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("Bloom daemon endpoint")
                .and(predicate::str::contains(socket.display().to_string())),
        );
}

#[cfg(unix)]
#[test]
fn refused_endpoint_is_never_unlinked_by_a_client() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;

    let home = fresh_home();
    let socket = home.path().join("run/refused.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(listener);
    let endpoint = format!("unix:{}", socket.display());

    bloom_cmd(home.path())
        .args(["--connect", &endpoint, "vfs", "cat", "/status/version"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("not responding")
                .and(predicate::str::contains("start it with 'bloom serve'")),
        );

    assert!(
        std::fs::symlink_metadata(&socket).is_ok(),
        "a client must never unlink an endpoint during a daemon restart race"
    );
}

#[test]
fn vfs_legacy_ipc_socket_env_fails_closed() {
    let home = fresh_home();
    let socket = home.path().join("run").join("missing-legacy.sock");

    bloom_cmd(home.path())
        .env("BLOOM_IPC_SOCKET", &socket)
        .args(["vfs", "ls", "/"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("Bloom daemon endpoint")
                .and(predicate::str::contains(socket.display().to_string())),
        );
}

#[test]
fn rpc_endpoint_env_beats_legacy_ipc_socket_env() {
    let home = fresh_home();
    let rpc_socket = home.path().join("run").join("rpc-missing.sock");
    let legacy_socket = home.path().join("run").join("legacy-missing.sock");
    let rpc_endpoint = format!("unix:{}", rpc_socket.display());

    bloom_cmd(home.path())
        .env("BLOOM_RPC_ENDPOINT", rpc_endpoint)
        .env("BLOOM_IPC_SOCKET", &legacy_socket)
        .args(["vfs", "ls", "/"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(rpc_socket.display().to_string())
                .and(predicate::str::contains(legacy_socket.display().to_string()).not()),
        );
}

#[test]
fn connect_flag_beats_rpc_endpoint_env() {
    let home = fresh_home();
    let flag_socket = home.path().join("run").join("flag-missing.sock");
    let env_socket = home.path().join("run").join("env-missing.sock");
    let flag_endpoint = format!("unix:{}", flag_socket.display());
    let env_endpoint = format!("unix:{}", env_socket.display());

    bloom_cmd(home.path())
        .env("BLOOM_RPC_ENDPOINT", env_endpoint)
        .args(["--connect", &flag_endpoint, "vfs", "ls", "/"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(flag_socket.display().to_string())
                .and(predicate::str::contains(env_socket.display().to_string()).not()),
        );
}

#[test]
fn lifecycle_commands_ignore_invalid_client_endpoint_configuration() {
    let home = fresh_home();
    prepare_hermetic_machine_state(home.path());
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let config = bloom_proto::Config::local_default();
    config.save(&home_dir.config_path()).unwrap();
    bloom_cmd(home.path())
        .env("BLOOM_RPC_ENDPOINT", "tcp:invalid")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .arg("init")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "provision canonical pre-installed Petals",
        ));

    let binary = Command::cargo_bin("bloom").expect("locate bloom binary");
    let mut child = std::process::Command::new(binary.get_program())
        .env("BLOOM_HOME", home.path())
        .env(
            "BLOOM_ENROLLMENT_ROOT",
            home.path().join("config/test-enrollments"),
        )
        .env(
            "BLOOM_CONFIG_ROOT",
            home.path().join("config/test-triad-config"),
        )
        .env(
            "BLOOM_RUNTIME_ROOT",
            home.path().join("run/test-triad-runtime"),
        )
        .env_remove("BLOOM_BROKER_SOCKET")
        .env(
            "BLOOM_MACHINE_IDENTITY",
            home.path()
                .join("config/test-missing-machine-identity.json"),
        )
        .env(
            "BLOOM_EDGE_MANIFEST",
            home.path().join("config/test-missing-edge-manifest.json"),
        )
        .env(
            "BLOOM_PROVENANCE_CATALOG",
            home.path()
                .join("config/test-missing-provenance-catalog.json"),
        )
        .env(
            "BLOOM_MACHINE_AUDIT_CHECKPOINT_DIR",
            home.path().join("cache/test-machine-audit-checkpoints"),
        )
        .env("BLOOM_RPC_ENDPOINT", "tcp:invalid")
        .env("RUST_LOG", "error")
        .env(bloom_update::DISABLE_AUTO_CHECK_ENV, "1")
        .arg("serve")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start Bloom daemon with invalid client endpoint configuration");
    let socket = bloom_daemon::ipc::default_socket_path(home.path());
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline && !ipc_endpoint_accepting(&socket) {
        if child.try_wait().unwrap().is_some() {
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            panic!("lifecycle daemon exited before binding its socket: {stderr}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ipc_endpoint_accepting(&socket));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn triad_health_check_uses_the_configured_client_endpoint() {
    let home = fresh_home();
    let configured_socket = home.path().join("run").join("custom-machine.sock");
    let default_socket = bloom_daemon::ipc::default_socket_path(home.path());
    let endpoint = format!("unix:{}", configured_socket.display());

    bloom_cmd(home.path())
        .env("BLOOM_RPC_ENDPOINT", endpoint)
        .args(["serve", "triad-health-check", &"11".repeat(32)])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(configured_socket.display().to_string())
                .and(predicate::str::contains(default_socket.display().to_string()).not()),
        );
}

#[test]
fn ipc_socket_flag_beats_rpc_endpoint_env() {
    let home = fresh_home();
    let flag_socket = home.path().join("run").join("ipc-flag-missing.sock");
    let env_socket = home.path().join("run").join("env-missing.sock");
    let env_endpoint = format!("unix:{}", env_socket.display());

    bloom_cmd(home.path())
        .env("BLOOM_RPC_ENDPOINT", env_endpoint)
        .args([
            "--ipc-socket",
            flag_socket.to_str().unwrap(),
            "vfs",
            "ls",
            "/",
        ])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(flag_socket.display().to_string())
                .and(predicate::str::contains(env_socket.display().to_string()).not()),
        );
}

#[test]
fn serve_remains_available_with_unavailable_defaults_on_repeated_starts() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    home_dir.ensure().unwrap();
    let config = bloom_proto::Config::local_default();
    config.save(&home_dir.config_path()).unwrap();
    for _ in 0..2 {
        let daemon = spawn_bloom_serve(home.path());
        bloom_cmd(home.path())
            .args(["ipc", "call", "version"])
            .assert()
            .success();
        stop_bloom_serve(home.path(), daemon);
    }
}

#[test]
fn serve_refuses_when_home_write_lock_is_live() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let lock = home.path().join("run").join(".daemon.lock");

    let mut command = bloom_cmd(home.path());
    command.env("BLOOM_LOG_OUTPUT", "json-stderr").arg("serve");
    command.assert().failure().stderr(
        predicate::str::contains("Bloom service exited after a runtime failure")
            .and(predicate::str::contains("service.fatal_exit"))
            .and(predicate::str::contains(lock.display().to_string())),
    );
}

#[test]
fn init_records_setup_while_machine_holds_the_lock() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    // A packaged Machine writes its config, then holds the home, before the
    // owner first runs `bloom init`.
    let config_path = home_dir.config_path();
    bloom_proto::Config::load_or_init(&config_path).expect("write machine's config");
    let _permit = bloom_proto::HomeWritePermit::acquire(&home_dir).expect("hold home write permit");

    bloom_cmd(home.path())
        .arg("init")
        .write_stdin("")
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("machine: running"));

    let config = std::fs::read_to_string(&config_path).expect("read config");
    assert!(config.contains("complete = true"), "{config}");
    assert!(
        config.contains("[setup.wallets.main.petals.polymarket]"),
        "{config}"
    );
    assert!(
        !config.contains("[setup.wallets.main.petals.safe]"),
        "{config}"
    );
}

#[test]
fn init_waits_for_a_starting_machine_to_write_its_config() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    // On first startup Machine holds the home before it writes its config.
    let _permit = bloom_proto::HomeWritePermit::acquire(&home_dir).expect("hold home write permit");
    let config_path = home_dir.config_path();
    let machine = {
        let config_path = config_path.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(700));
            bloom_proto::Config::load_or_init(&config_path).expect("write machine's config");
        })
    };

    bloom_cmd(home.path())
        .arg("init")
        .write_stdin("")
        .assert()
        .success()
        .stdout(predicate::str::contains("machine: running"));
    machine.join().expect("machine thread");

    let config = std::fs::read_to_string(&config_path).expect("read config");
    assert!(config.contains("complete = true"), "{config}");
}

#[cfg(unix)]
#[test]
fn init_beside_running_machine_never_writes_the_config_in_place() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let config_path = home_dir.config_path();
    bloom_proto::Config::load_or_init(&config_path).expect("write machine's config");
    // A hard-linked config can only be written in place, where the running
    // Machine could read part of `[setup]`.
    std::fs::hard_link(&config_path, home.path().join("config-link.toml"))
        .expect("hard-link config");
    let written = std::fs::read_to_string(&config_path).expect("read config");
    let _permit = bloom_proto::HomeWritePermit::acquire(&home_dir).expect("hold home write permit");

    bloom_cmd(home.path())
        .arg("init")
        .write_stdin("")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("cannot be replaced in one step").and(
                predicate::str::contains("[setup.wallets.main.petals.polymarket]"),
            ),
        );
    assert_eq!(
        std::fs::read_to_string(&config_path).expect("read config"),
        written
    );
}

#[test]
fn init_beside_running_machine_keeps_earlier_setup() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let config_path = home_dir.config_path();
    bloom_proto::Config::load_or_init(&config_path).expect("write machine's config");
    let _permit = bloom_proto::HomeWritePermit::acquire(&home_dir).expect("hold home write permit");

    bloom_cmd(home.path())
        .arg("init")
        .write_stdin("")
        .assert()
        .success();
    let first = std::fs::read_to_string(&config_path).expect("read config");

    bloom_cmd(home.path())
        .arg("init")
        .write_stdin("")
        .assert()
        .success()
        .stdout(predicate::str::contains("machine: running"));
    assert_eq!(
        std::fs::read_to_string(&config_path).expect("read config"),
        first
    );
}

#[test]
fn chain_health_does_not_take_home_write_lock() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");

    bloom_cmd(home.path())
        .args(["chain", "health"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already open for writing").not());
}

#[test]
fn chain_ls_validators_does_not_take_home_write_lock() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");

    bloom_cmd(home.path())
        .args(["chain", "ls-validators"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already open for writing").not());
}

#[test]
fn request_new_routes_via_ipc_when_home_write_lock_is_live() {
    use bloom_vfs::Vfs;

    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let requests = RecordingWriteHandler::new();
    let vfs = Vfs::builder().mount("requests", requests.clone()).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "request",
            "new",
            "--dry-run",
            "--wallet",
            "alice",
            "GET https://example.com",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("already open for writing").not())
        .stdout(predicate::str::contains("request: pending/request-1"))
        .stdout(predicate::str::contains("dry_run: true"));

    stop_ipc_server(server, server_thread);
    let writes = requests.writes();
    assert_eq!(writes.len(), 1, "writes={writes:?}");
    assert_eq!(writes[0].0, "/new.dry-run");
    assert_eq!(
        String::from_utf8_lossy(&writes[0].1),
        "GET https://example.com wallet=alice"
    );
}

#[test]
fn concurrent_request_clients_receive_the_identity_from_their_own_atomic_write() {
    use bloom_vfs::Vfs;

    let home = fresh_home();
    let requests = RecordingWriteHandler::new();
    let vfs = Vfs::builder().mount("requests", requests).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);
    let home_path = home.path().to_path_buf();
    let clients = (0..2)
        .map(|index| {
            let home_path = home_path.clone();
            std::thread::spawn(move || {
                let output = bloom_cmd(&home_path)
                    .args([
                        "request",
                        "new",
                        &format!("GET https://example.com/{index}"),
                    ])
                    .output()
                    .expect("run concurrent request client");
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            })
        })
        .collect::<Vec<_>>();
    let mut outputs = clients
        .into_iter()
        .map(|client| client.join().expect("request client panicked"))
        .collect::<Vec<_>>();
    outputs.sort();
    assert_eq!(
        outputs,
        vec![
            "request: pending/request-1\n".to_owned(),
            "request: pending/request-2\n".to_owned(),
        ]
    );
    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_stage_routes_via_ipc_when_home_write_lock_is_live() {
    use bloom_vfs::Vfs;

    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let wallets = RecordingWriteHandler::new();
    let vfs = Vfs::builder().mount("wallets", wallets.clone()).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);
    let intent = "send 0.001 eth to 0x0000000000000000000000000000000000000000 on anvil";

    bloom_cmd(home.path())
        .args(["wallet", "stage", "alice", "anvil", "--intent", intent])
        .assert()
        .success()
        // stdout stays the bare id for scripts; the next step goes to stderr.
        .stdout(predicate::eq("tx-1\n"))
        .stderr(predicate::str::contains(
            "bloom wallet confirm alice anvil tx-1\n",
        ))
        .stderr(predicate::str::contains("already open for writing").not());

    bloom_cmd(home.path())
        .args([
            "wallet",
            "stage",
            "alice",
            "anvil",
            "--account",
            "7",
            "--intent",
            intent,
        ])
        .assert()
        .success()
        .stdout(predicate::eq("tx-2\n"))
        .stderr(predicate::str::contains(
            "bloom wallet confirm alice anvil tx-2 --account 7",
        ));

    // --confirm also writes the new entry's confirm file. This handler
    // records no broadcast, so the result is unknown (exit 4).
    bloom_cmd(home.path())
        .args([
            "wallet",
            "stage",
            "alice",
            "anvil",
            "--confirm",
            "--intent",
            intent,
        ])
        .assert()
        .code(4)
        .stdout(predicate::str::starts_with("tx-3\nConfirmed;"));

    stop_ipc_server(server, server_thread);
    let writes = wallets.writes();
    assert_eq!(writes.len(), 4, "writes={writes:?}");
    assert_eq!(
        writes[3].0,
        "/alice/0/chains/anvil/outbox/pending/tx-3/confirm"
    );
    assert_eq!(writes[3].1, b"y");
    assert_eq!(writes[2].0, "/alice/0/chains/anvil/outbox/new.tx");
    assert_eq!(writes[1].0, "/alice/7/chains/anvil/outbox/new.tx");
    assert_eq!(writes[0].0, "/alice/0/chains/anvil/outbox/new.tx");
    assert_eq!(String::from_utf8_lossy(&writes[0].1), intent);
}

#[test]
fn wallet_stage_without_daemon_fails_before_local_parsing() {
    let home = fresh_home();
    bloom_cmd(home.path())
        .args([
            "wallet",
            "stage",
            "alice",
            "anvil",
            "--intent",
            "not an intent",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Bloom daemon endpoint"))
        .stderr(predicate::str::contains("parse intent").not())
        .stderr(predicate::str::contains("already open for writing").not());
}

#[test]
fn wallet_list_ignores_legacy_keystore_without_a_broker_projection() {
    let home = fresh_home();
    seed_legacy_wallet_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args(["wallet", "list"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "Broker is unavailable and no cached wallet projection exists",
        ));
}

#[test]
fn wallet_projection_prints_only_the_authenticated_key_free_cache() {
    let home = fresh_home();
    seed_wallet_projection_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());
    let output = bloom_cmd(home.path())
        .args(["wallet", "projection", "alice"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let projection: WalletProjection = serde_json::from_slice(&output).unwrap();
    assert_eq!(projection.wallet.wallet_id.as_str(), "alice");
    assert_eq!(projection.keys.len(), 1);
    assert!(projection.credentials.is_empty());
    assert_eq!(
        projection.verification,
        ProjectionVerification::AuthenticatedBroker
    );
    assert_eq!(projection.freshness, ProjectionFreshness::Stale);
    assert!(!home.path().join("keystore").exists());
    assert!(!home.path().join("auth").exists());
}

#[test]
fn wallet_projection_ignores_a_legacy_keystore_record() {
    let home = fresh_home();
    seed_legacy_wallet_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args(["wallet", "projection", "alice"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("has no cached projection"));
}

#[test]
fn wallet_new_requires_broker_and_never_creates_machine_key_material() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args(["wallet", "new", "alice"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("custody requires the authenticated Machine-to-Broker edge")
                .and(predicate::str::contains("jsonrpc").not())
                .and(predicate::str::contains("\"code\"").not())
                .and(predicate::str::contains("ipc machine.execute").not()),
        );
    assert!(!home.path().join("keystore").join("alice").exists());
}

#[test]
fn machine_operation_errors_are_clean_and_preserve_cli_text() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args(["wallet", "unlock", "alice"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(
            predicate::str::contains("wallet unlock for 'alice' is fail-closed")
                .and(predicate::str::contains("jsonrpc").not())
                .and(predicate::str::contains("\"code\"").not())
                .and(predicate::str::contains("ipc machine.execute").not()),
        );
}

#[test]
fn raw_ipc_call_reports_invalid_machine_params_without_json_error_wrappers() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    bloom_cmd(home.path())
        .args([
            "ipc",
            "call",
            "machine.execute",
            "--params",
            r#"{"command":"status","extra":true}"#,
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(
            predicate::str::contains("invalid params: unknown fields")
                .and(predicate::str::contains("jsonrpc").not())
                .and(predicate::str::contains("\"code\"").not())
                .and(predicate::str::contains("ipc call to").not()),
        );
}

#[test]
fn wallet_import_accepts_no_machine_private_key_argument() {
    let home = fresh_home();
    bloom_cmd(home.path())
        .args(["wallet", "import", "alice", "deadbeef"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected argument 'deadbeef'"));
    assert!(!home.path().join("keystore").join("alice").exists());
}

#[test]
fn wallet_import_rejects_path_names_before_broker_contact() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    for name in ["../escape", "../../escape", "a/b", "..", "/etc/passwd"] {
        bloom_cmd(home.path())
            .args(["wallet", "import", name])
            .assert()
            .failure()
            .stderr(
                predicate::str::contains(
                    "requested wallet name must be a safe single path segment",
                )
                .and(predicate::str::contains("jsonrpc").not())
                .and(predicate::str::contains("\"code\"").not())
                .and(predicate::str::contains("ipc machine.execute").not()),
            );
    }
    assert!(!home.path().join("keystore").join("escape").exists());
}

#[test]
fn wallet_import_rejects_wallets_control_names_before_broker_contact() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    for name in ["new", "registrations", "recover", "recoveries"] {
        bloom_cmd(home.path())
            .args(["wallet", "import", name])
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("reserved for a /wallets control entry")
                    .and(predicate::str::contains("ipc machine.execute").not()),
            );
    }
}

#[test]
fn request_cli_dry_run_uses_vfs_lifecycle_and_body_receipt_helpers() {
    let home = fresh_home();
    seed_wallet_projection_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());

    let (url, hits) = http_fixture(200, &[("content-type", "text/plain")], b"cli-body\n");
    let new = bloom_cmd(home.path())
        .args(["request", "new", "--dry-run", &format!("GET {url}")])
        .assert()
        .success()
        .stdout(predicate::str::contains("request: sent/"))
        .stdout(predicate::str::contains("dry_run: true"))
        .get_output()
        .stdout
        .clone();
    let new = String::from_utf8(new).unwrap();
    let id = new
        .lines()
        .find_map(|line| line.strip_prefix("request: sent/"))
        .expect("request id in request new output")
        .trim()
        .to_string();

    bloom_cmd(home.path())
        .args(["request", "plan", "latest"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Dry run: true"));
    bloom_cmd(home.path())
        .args(["request", "body", &id])
        .assert()
        .success()
        .stdout(predicate::eq("cli-body\n"));
    bloom_cmd(home.path())
        .args(["request", "receipt", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"protocol\": \"free\""));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "read helpers must not re-issue HTTP"
    );
}

#[test]
fn status_without_broker_or_projection_reports_wallets_unavailable() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());
    let assert = bloom_cmd(home.path()).args(["status"]).assert().success();
    let out = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(
        out.contains("wallets: unavailable"),
        "status must not treat an unavailable projection as an empty wallet set:\n{out}"
    );
    assert!(
        !out.contains("no wallets yet"),
        "status must not falsely claim that no wallets exist:\n{out}"
    );
    assert!(
        !home.path().join("keystore").join("default").exists(),
        "public status must not create wallet key material"
    );
}

#[test]
fn wallet_address_ignores_legacy_keystore_without_a_broker_projection() {
    let home = fresh_home();
    seed_legacy_wallet_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());

    bloom_cmd(home.path())
        .args(["wallet", "address", "alice"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("has no cached projection"));

    bloom_cmd(home.path())
        .args(["wallet", "address", "alice", "--qr"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("has no cached projection"));
}

#[test]
fn wallet_address_qr_out_does_not_use_legacy_keystore() {
    let home = fresh_home();
    seed_legacy_wallet_fixture(home.path(), "alice");
    let _daemon = RunningBloom::start(home.path());
    let svg_path = home.path().join("deposit.svg");
    bloom_cmd(home.path())
        .args([
            "wallet",
            "address",
            "alice",
            "--qr-out",
            svg_path.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("has no cached projection"));
    assert!(!svg_path.exists());
}

/// Spin up an in-process `IpcServer` bound to the home's default socket
/// path, then invoke the CLI so its `vfs` subcommand routes through IPC.
/// Seeing data only this server can produce proves the command used the
/// configured IPC authority plane.
#[test]
fn vfs_routes_via_ipc_when_socket_exists() {
    use bloom_daemon::ipc::{IpcServer, default_socket_path};
    use bloom_vfs::{Entry, Handler, HandlerError, Vfs, VfsPath};

    struct SingleFileHandler {
        name: String,
        body: Vec<u8>,
    }

    impl SingleFileHandler {
        fn new(name: impl Into<String>, body: Vec<u8>) -> Self {
            Self {
                name: name.into(),
                body,
            }
        }
    }

    #[async_trait::async_trait]
    impl Handler for SingleFileHandler {
        async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
            match path
                .segments()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                [] => Ok(Entry::dir("probe")),
                [leaf] if *leaf == self.name => Ok(Entry::read_only_file(&self.name)),
                _ => Err(HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match path
                .segments()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
            {
                [leaf] if *leaf == self.name => Ok(self.body.clone()),
                [] => Err(HandlerError::NotAFile(path.to_string_path())),
                _ => Err(HandlerError::NotFound(path.to_string_path())),
            }
        }

        async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            if path.is_root() {
                Ok(vec![Entry::read_only_file(&self.name)])
            } else {
                Err(HandlerError::NotADir(path.to_string_path()))
            }
        }
    }

    // A trivial in-memory handler that the production daemon never mounts;
    // if the CLI's `vfs ls /probe` returns this entry, the request must
    // have gone through our test server.
    let probe = SingleFileHandler::new("marker", b"ipc-only-marker\n".to_vec());

    let home = fresh_home();
    let socket = default_socket_path(home.path());
    let vfs = Vfs::builder()
        .mount("probe", std::sync::Arc::new(probe))
        .build();

    // Build a Tokio runtime for the server in a dedicated thread; the
    // CLI subprocess provides its own runtime separately.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let server = IpcServer::new(vfs, "ipc-test-version", vec!["ipc-chain".into()])
        // A repeated confirm waits this long for the owner; no test has one.
        .with_approval_wait(Duration::from_millis(200));
    let server_for_thread = server.clone();
    let socket_for_thread = socket.clone();
    let server_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            server_for_thread
                .serve(&socket_for_thread)
                .await
                .expect("ipc serve");
        });
    });

    // Wait for the socket file to materialise (server binds before
    // accepting connections; this is the same pattern used by the daemon's
    // own ipc tests).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ipc_endpoint_accepting(&socket) {
        if std::time::Instant::now() >= deadline {
            panic!("ipc server never created socket at {}", socket.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // `vfs ls /probe` should hit the test server (which advertises the
    // bespoke marker entry); the production daemon doesn't mount `probe`,
    // so a positive match proves the IPC code path executed.
    let out = bloom_cmd(home.path())
        .args(["vfs", "ls", "/probe"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(
        stdout.lines().any(|l| l.starts_with("marker")),
        "expected `marker` entry from in-process IPC server; got:\n{stdout}"
    );

    // `vfs cat` exercises the IPC `read` method + base64 decode in the
    // CLI. Asserting on the unique payload also proves the daemon response is
    // the source of client output.
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/probe/marker"])
        .assert()
        .success()
        .stdout(predicate::eq("ipc-only-marker\n"));

    // Tear the server down cleanly. The serve loop awaits the shutdown
    // notify alongside `accept()`; triggering it breaks the loop on the
    // next select poll. Joining the thread guarantees the socket file is
    // removed (the server unlinks on shutdown), which keeps test
    // isolation tight even though the tempdir would also clean up.
    server.trigger_shutdown();
    let join_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !server_thread.is_finished() {
        if std::time::Instant::now() >= join_deadline {
            panic!("ipc server thread did not exit after shutdown");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    server_thread.join().expect("ipc server thread panicked");
}

/// The MCP proxy must be inert until an operator turns it on: a fresh home has
/// no config at all, and `mcp serve` has to refuse before it reads a single
/// client byte or touches the daemon socket.
#[test]
fn mcp_is_disabled_until_the_config_flag_is_set() {
    let home = fresh_home();
    assert!(
        !bloom_proto::HomeDir::at(home.path()).config_path().exists(),
        "this test starts from a home with no config at all"
    );

    bloom_cmd(home.path())
        .args(["mcp", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("enabled: false"))
        .stdout(predicate::str::contains("transport: stdio"))
        .stdout(predicate::str::contains("vfs_read"))
        .stdout(predicate::str::contains(
            "set `enabled = true` under `[mcp]`",
        ));

    // Even handed a complete, valid MCP session on stdin, a disabled server
    // must answer nothing and exit non-zero.
    let assertion = bloom_cmd(home.path())
        .args(["mcp", "serve"])
        .write_stdin(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n\
             {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        )
        .assert()
        .failure()
        .stderr(predicate::str::contains("disabled"));
    assert_eq!(
        assertion.get_output().stdout,
        b"",
        "a disabled MCP server must not emit protocol frames"
    );

    // An explicit `enabled = false` is still disabled.
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let mut config = bloom_proto::Config::local_default();
    config.mcp.enabled = false;
    config.save(&home_dir.config_path()).unwrap();
    bloom_cmd(home.path())
        .args(["mcp", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("enabled: false"));
}

/// With the flag set, `bloom mcp serve` speaks MCP on stdio and every tool call
/// lands on the same daemon IPC surface `bloom vfs` uses. The in-process server
/// mounts a subtree the production daemon never has, so a correct answer proves
/// the request really travelled the canonical path.
#[tokio::test]
async fn mcp_serve_proxies_vfs_commands_over_stdio_when_enabled() {
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let mut config = bloom_proto::Config::local_default();
    config.mcp.enabled = true;
    config.save(&home_dir.config_path()).unwrap();

    let handler = RecordingWriteHandler::new();
    let vfs = bloom_vfs::Vfs::builder()
        .mount("wallets", handler.clone())
        .build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    let session = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"cli-test","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vfs_write","arguments":{"path":"/wallets/alice/chains/base/outbox/pending/0001/confirm","text":"y"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vfs_read","arguments":{"path":"/absent-subtree/x"}}}"#,
    ]
    .join("\n")
        + "\n";

    // A stdio client keeps its input open while waiting for operations.
    // Closing it first now correctly discards undispatched work.
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let template = bloom_cmd(home.path());
    let mut command = tokio::process::Command::new(template.get_program());
    for (key, value) in template.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    let mut child = command
        .args(["mcp", "serve"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(session.as_bytes()).await.unwrap();
    let mut output = tokio::io::BufReader::new(child.stdout.take().unwrap());
    let mut responses = Vec::<serde_json::Value>::new();
    for _ in 0..4 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), output.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        responses.push(serde_json::from_str(&line).expect("each frame is one JSON document"));
    }
    input.shutdown().await.unwrap();
    drop(input);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );

    assert_eq!(responses.len(), 4, "the notification is not answered");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "bloom-vfs");
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-06-18");

    let tool_names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        [
            "vfs_list",
            "vfs_read",
            "vfs_stat",
            "vfs_write",
            "vfs_write_then_stat"
        ]
    );

    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["bytes_written"],
        1
    );

    // A daemon-side failure is reported as an MCP tool error carrying the
    // daemon's own JSON-RPC code.
    assert_eq!(responses[3]["result"]["isError"], true);
    assert_eq!(
        responses[3]["result"]["structuredContent"]["error"]["code"],
        -32004
    );

    stop_ipc_server(server, server_thread);

    let writes = handler.writes();
    assert_eq!(writes.len(), 1, "expected one VFS write, got {writes:?}");
    assert_eq!(
        writes[0].0,
        "/alice/chains/base/outbox/pending/0001/confirm"
    );
    assert_eq!(writes[0].1, b"y");
}

#[test]
fn wallet_confirm_uses_plain_ipc_write_when_socket_exists() {
    let home = fresh_home();
    let handler = RecordingWriteHandler::new();
    let vfs = bloom_vfs::Vfs::builder()
        .mount("wallets", handler.clone())
        .build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-deadbeef",
            "--account",
            "7",
            "--text",
            "y",
        ])
        .assert()
        // Confirmed, but no broadcast result is recorded yet, so the outcome
        // is unknown rather than done. Exit 0 would tell a script the
        // transaction went out.
        .code(4);

    stop_ipc_server(server, server_thread);

    let writes = handler.writes();
    assert_eq!(writes.len(), 1, "expected one VFS write, got {writes:?}");
    assert_eq!(
        writes[0].0,
        "/alice/7/chains/base/outbox/pending/0001-deadbeef/confirm"
    );
    assert_eq!(writes[0].1, b"y");
}

#[test]
fn wallet_confirm_reports_the_pending_ceremony_url() {
    let home = fresh_home();
    let expires = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 180_000) as u64;
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/7/chains/base/outbox/pending/0001-cafe/cafe.json".to_string(),
        Vec::new(),
    );
    files.insert(
        "/alice/7/chains/base/outbox/pending/0001-cafe/approval_challenge.json".to_string(),
        format!(
            "{{\"schema\":\"bloom.evm-approval-challenge/1\",\"state\":\"awaiting_ceremony\",\"ceremony_url\":\"http://localhost:18734/c/secret\",\"expiry_ms\":{expires}}}"
        )
        .into_bytes(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        ..ServingHandler::default()
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-cafe",
            "--account",
            "7",
            "--text",
            "y",
        ])
        .assert()
        // Nothing is signed or broadcast: an owner still has to complete the
        // ceremony. Distinct from 0 (broadcast recorded) and 1 (failed).
        .code(3)
        .stdout(predicate::str::contains(
            "Approval required: http://localhost:18734/c/secret",
        ))
        .stdout(predicate::str::contains(
            "Next: bloom wallet confirm alice base 0001-cafe --account 7 (waits",
        ));
    // A non-default text is repeated, quoted, so the retry still overrides.
    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-cafe",
            "--account",
            "7",
            "--text",
            "it's override",
        ])
        .assert()
        .code(3)
        .stdout(predicate::str::contains(
            r"Next: bloom wallet confirm alice base 0001-cafe --account 7 --text 'it'\''s override' (waits",
        ));

    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_confirm_points_a_petal_staged_entry_back_to_its_petal() {
    let home = fresh_home();
    let expires = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 180_000) as u64;
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/base/outbox/pending/0001-cafe/approval_challenge.json".to_string(),
        format!(
            "{{\"state\":\"awaiting_ceremony\",\"ceremony_url\":\"http://localhost:18734/c/secret\",\"expiry_ms\":{expires},\"staged_by\":\"petals/pendle/\",\"next\":\"After approving, retry through petals/pendle/ (see its README).\"}}"
        )
        .into_bytes(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        ..ServingHandler::default()
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    // Re-running this raw confirm is refused for a Petal entry, so the CLI
    // must give the Petal retry instead.
    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-cafe",
            "--text",
            "y",
        ])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("retry through petals/pendle/"))
        .stdout(predicate::str::contains("bloom wallet confirm").not());

    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_confirm_reports_an_already_broadcast_transaction_instead_of_not_found() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/base/outbox/sent/0001-beef/intent.json".to_string(),
        b"{\"tx_hash\":\"0xabc123\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/base/outbox/sent/0001-beef/receipt.json".to_string(),
        b"{\"outcome\":\"success\"}\n".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    // The write targets pending/<id>/confirm; a sent entry makes that path
    // not-found, which previously surfaced as a bare error.
    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-beef",
            "--text",
            "y",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Already broadcast: 0xabc123"))
        .stdout(predicate::str::contains("outbox/sent/0001-beef"))
        .stdout(predicate::str::contains(
            "Receipt: {\"outcome\":\"success\"}\n",
        ));

    stop_ipc_server(server, server_thread);
}

/// A Solana entry's public `intent.json` carries no `tx_hash`; its signature
/// lives in `broadcast_attempted.json`. Confirm reports it from there and
/// reads the finalized receipt.
#[test]
fn wallet_confirm_reports_a_solana_broadcast_by_its_signature() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0001/intent.json".to_string(),
        b"{\"status\":\"sent\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0001/broadcast_attempted.json".to_string(),
        b"{\"signature\":\"5SigSigSig\",\"explorer_url\":\"https://explorer.solana.com/tx/5SigSigSig?cluster=devnet\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0001/receipt.json".to_string(),
        b"{\"outcome\":\"success\",\"signature\":\"5SigSigSig\",\"confirmation_status\":\"finalized\"}\n".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Already broadcast: 5SigSigSig"))
        .stdout(predicate::str::contains(
            "Explorer: https://explorer.solana.com/tx/5SigSigSig?cluster=devnet",
        ))
        .stdout(predicate::str::contains("outbox/sent/sol-0001"))
        .stdout(predicate::str::contains(
            "\"confirmation_status\":\"finalized\"",
        ));

    stop_ipc_server(server, server_thread);
}

/// A Solana entry whose blockhash expired before the owner was asked is
/// staged again by the confirm itself. A repeat confirm of the retired entry
/// whose replacement has no approval open names the replacement and the
/// confirm that asks the owner, and fails: nothing waits on the owner, so
/// exit 3 (approval pending) would be wrong.
#[test]
fn wallet_confirm_reports_a_restaged_expired_entry() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Restaged as sol-0002"))
        .stdout(predicate::str::contains("Next:").not())
        .stderr(predicate::str::contains(
            "run `bloom wallet confirm alice solana-devnet sol-0002` to ask the owner",
        ));

    stop_ipc_server(server, server_thread);
}

/// A repeat confirm of the retired entry after the owner approved its
/// replacement neither fails nor sends the agent to ask the owner again:
/// Bloom is sending the replacement, and its result is not known yet.
#[test]
fn wallet_confirm_reports_an_approved_replacement_as_sending() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"active\",\"sends_on_approval\":true}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(4)
        .stdout(predicate::str::contains(
            "sol-0002, which replaced sol-0001, was approved, and Bloom is sending it",
        ))
        .stderr(predicate::str::contains("ask the owner").not());

    stop_ipc_server(server, server_thread);
}

/// A used-up approval of the replacement is no promise that Bloom is sending
/// it: with no signature to send, nothing is. The command points at the
/// replacement's own confirm, which reports what became of it.
#[test]
fn wallet_confirm_does_not_promise_a_send_for_a_used_approval() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"exhausted\",\"sends_on_approval\":true}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(4)
        .stdout(predicate::str::contains(
            "sol-0002, which replaced sol-0001, was approved; run `bloom wallet confirm alice solana-devnet sol-0002` for its result",
        ))
        .stdout(predicate::str::contains("Bloom is sending it").not());

    stop_ipc_server(server, server_thread);
}

/// Broker withdraws the replacement's link once the owner opens its page,
/// while their approval is still to come: a repeat confirm of the retired
/// entry reports a wait, not "ask the owner".
#[test]
fn wallet_confirm_waits_while_the_owner_has_the_replacements_page_open() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"awaiting_ceremony\",\"ceremony_url\":null}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::ApprovalPending(
            "wallets/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json"
                .into(),
        ),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains(
            "sol-0002, which replaced sol-0001, waits for the owner, who has its approval page open",
        ))
        .stderr(predicate::str::contains("ask the owner").not());

    stop_ipc_server(server, server_thread);
}

/// A repeat confirm of the retired entry answers "not found" whatever the
/// replacement's state; with the owner on the replacement's page it is still
/// a wait.
#[test]
fn wallet_confirm_repeat_waits_while_the_owner_has_the_replacements_page_open() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"awaiting_ceremony\",\"ceremony_url\":null}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains(
            "sol-0002, which replaced sol-0001, waits for the owner, who has its approval page open",
        ));

    stop_ipc_server(server, server_thread);
}

/// A replacement sent after the confirm read its state is reported as sent,
/// with its receipt, not as one with no approval open.
#[test]
fn wallet_confirm_reports_a_replacement_sent_in_the_meantime() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/intent.json".to_string(),
        b"{}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/receipt.json".to_string(),
        b"{\"outcome\":\"success\",\"signature\":\"5Sig\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "sol-0002, which replaced sol-0001, was sent.",
        ))
        .stdout(predicate::str::contains("\"outcome\":\"success\""));

    stop_ipc_server(server, server_thread);
}

/// An approved replacement with no watch running (Machine restarted, say)
/// sends nothing until it is confirmed: that is a step to take, so the
/// command fails and names it, rather than exit 4 sending a script to wait
/// for a result that will not come.
#[test]
fn wallet_confirm_fails_when_nothing_sends_an_approved_replacement() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"active\",\"sends_on_approval\":false}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "sol-0002, which replaced sol-0001, was approved, but nothing is sending it; run `bloom wallet confirm alice solana-devnet sol-0002` to send it",
        ));

    stop_ipc_server(server, server_thread);
}

/// The replacement's own blockhash can expire too: the command fails with
/// that, and hands on neither its link nor a wait.
#[test]
fn wallet_confirm_fails_when_the_replacements_blockhash_expired() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json".to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"ceremony_url\":\"https://approve.example/c/2\",\"expiry_ms\":32503680000000}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::Refused(
            "staged blockhash expired, or expires too soon to ask the owner: it is valid until block height 10, and the current block height is 11; restage the transfer".into(),
        ),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("approve.example").not())
        .stdout(predicate::str::contains("Restaged as sol-0002").not())
        .stderr(predicate::str::contains("staged blockhash expired"));

    stop_ipc_server(server, server_thread);
}

/// A confirm refused because the blockhash expired is no approval wait,
/// though the page's estimated close is still ahead: the command fails
/// without handing on a link that can no longer approve anything.
#[test]
fn wallet_confirm_fails_when_the_blockhash_expired_under_a_live_link() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/pending/sol-0001/approval_challenge.json"
            .to_string(),
        b"{\"schema\":\"bloom.solana-approval-challenge/1\",\"ceremony_url\":\"https://approve.example/c/1\",\"expiry_ms\":32503680000000}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::Refused(
            "staged blockhash expired, or expires too soon to ask the owner: it is valid until block height 10, and the current block height is 11; restage the transfer".into(),
        ),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("approve.example").not())
        .stderr(predicate::str::contains("staged blockhash expired"))
        .stderr(predicate::str::contains("approve.example").not());

    stop_ipc_server(server, server_thread);
}

/// The confirm named for the replacement repeats this confirm's body: a bare
/// `y` would refuse a warning the owner was asked to override.
#[test]
fn wallet_confirm_names_the_replacement_with_the_same_text() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "solana-devnet",
            "sol-0001",
            "--text",
            "override",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "run `bloom wallet confirm alice solana-devnet sol-0002 --text 'override'` to ask the owner",
        ));

    stop_ipc_server(server, server_thread);
}

/// An approval wait with no live link for the replacement cannot be shown to
/// the owner, so it is not reported as a wait the CLI can hand on: the
/// command fails with the error, which names the challenge to read.
#[test]
fn wallet_confirm_fails_when_the_replacement_has_no_live_link() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::ApprovalPending(
            "wallets/alice/0/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json"
                .into(),
        ),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Next:").not())
        .stderr(predicate::str::contains(
            "pending/sol-0002/approval_challenge.json",
        ));

    stop_ipc_server(server, server_thread);
}

/// Confirming the replacement opens its ceremony, so the CLI must print that
/// link: a confirm of the replacement would otherwise wait on an approval the
/// owner was never shown.
#[test]
fn wallet_confirm_gives_the_replacements_approval_link() {
    let home = fresh_home();
    let expires = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 90_000) as u64;
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/2/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/2/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json"
            .to_string(),
        format!(
            "{{\"schema\":\"bloom.solana-approval-challenge/1\",\"state\":\"awaiting_ceremony\",\"ceremony_url\":\"http://localhost:18734/c/replacement\",\"expiry_ms\":{expires}}}"
        )
        .into_bytes(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::ApprovalPending(
            "wallets/alice/2/chains/solana-devnet/outbox/pending/sol-0002/approval_challenge.json"
                .into(),
        ),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "solana-devnet",
            "sol-0001",
            "--account",
            "2",
        ])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("Restaged as sol-0002"))
        .stdout(predicate::str::contains(
            "Approval required: http://localhost:18734/c/replacement",
        ))
        .stdout(predicate::str::contains(
            "Next: bloom wallet confirm alice solana-devnet sol-0002 --account 2 (waits",
        ));

    stop_ipc_server(server, server_thread);
}

/// A repeat confirm of the retired entry, once its replacement went out,
/// answers with that send and its receipt, not "approval pending".
#[test]
fn wallet_confirm_of_a_retired_entry_reports_its_sent_replacement() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/broadcast_attempted.json".to_string(),
        b"{\"signature\":\"5SigSigSig\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/receipt.json".to_string(),
        b"{\"outcome\":\"success\",\"signature\":\"5SigSigSig\",\"confirmation_status\":\"finalized\"}\n".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("pending/sol-0001".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Restaged as sol-0002"))
        .stdout(predicate::str::contains("Already broadcast: 5SigSigSig"))
        .stdout(predicate::str::contains("outbox/sent/sol-0002"))
        .stdout(predicate::str::contains("Next:").not());

    stop_ipc_server(server, server_thread);
}

/// One whose replacement failed is a failure to report, not a wait.
#[test]
fn wallet_confirm_of_a_retired_entry_reports_its_failed_replacement() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0002/intent.json".to_string(),
        b"{\"status\":\"expired\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("pending/sol-0001".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "sol-0002, which replaced sol-0001, did not go out",
        ))
        .stderr(predicate::str::contains("outbox/failed/sol-0002/"));

    stop_ipc_server(server, server_thread);
}

/// If confirming the replacement failed for an unrelated reason (e.g. Broker or
/// RPC backend error), the error must propagate instead of being masked as
/// approval-pending restage guidance.
#[test]
fn wallet_confirm_surfaces_unrelated_failures_despite_restage_advice() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::Backend("broker unavailable for replacement".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Restaged as sol-0002").not())
        .stderr(predicate::str::contains(
            "broker unavailable for replacement",
        ))
        .stderr(predicate::str::contains("staged again as sol-0002"));

    stop_ipc_server(server, server_thread);
}

/// A refusal of the replacement (here, Broker policy) shares the IPC code of
/// an approval wait. With no ceremony open for the replacement it is a
/// refusal: the command fails with it, instead of exiting 3 and pointing at
/// a `Next:` confirm that waits for an approval nobody was asked for.
#[test]
fn wallet_confirm_reports_a_refused_replacement() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/failed/sol-0001/restage_advice.json".to_string(),
        b"{\"schema\":\"bloom.solana-restage-advice/1\",\"reason\":\"blockhash_expired\",\"replacement_id\":\"sol-0002\"}".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::Refused("policy refused the replacement".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0001"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Next:").not())
        .stdout(predicate::str::contains("Restaged as sol-0002").not())
        .stderr(predicate::str::contains("policy refused the replacement"))
        .stderr(predicate::str::contains("staged again as sol-0002"));

    stop_ipc_server(server, server_thread);
}

/// A Solana transfer that landed but failed reports `failed`, not
/// `reverted`; confirm must not exit 0 for it either.
#[test]
fn wallet_confirm_fails_on_a_failed_solana_receipt() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/broadcast_attempted.json".to_string(),
        b"{\"signature\":\"5BadBadBad\"}".to_vec(),
    );
    files.insert(
        "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/receipt.json".to_string(),
        b"{\"outcome\":\"failed\",\"signature\":\"5BadBadBad\",\"err\":{\"InstructionError\":[0,\"Custom\"]}}\n".to_vec(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::NotFound("state mismatch".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0002"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("Already broadcast: 5BadBadBad"))
        .stderr(predicate::str::contains("landed but failed"))
        .stderr(predicate::str::contains("InstructionError"));

    stop_ipc_server(server, server_thread);
}

/// A transfer staged on a Solana test cluster is said to be one before its
/// receipt, which would otherwise read like a payment; one staged on
/// mainnet-beta is not.
#[test]
fn wallet_confirm_says_a_devnet_transfer_is_no_payment() {
    for (genesis, marked) in [
        (bloom_proto::chain::SOLANA_DEVNET_GENESIS_HASH, true),
        (bloom_proto::SOLANA_MAINNET_BETA_GENESIS_HASH, false),
    ] {
        let home = fresh_home();
        let mut files = std::collections::HashMap::new();
        files.insert(
            "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/broadcast_attempted.json"
                .to_string(),
            b"{\"signature\":\"5Sig\"}".to_vec(),
        );
        files.insert(
            "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/intent.json".to_string(),
            format!("{{\"genesis_hash\":\"{genesis}\"}}").into_bytes(),
        );
        files.insert(
            "/alice/0/chains/solana-devnet/outbox/sent/sol-0002/receipt.json".to_string(),
            b"{\"outcome\":\"success\",\"signature\":\"5Sig\"}\n".to_vec(),
        );
        let handler = Arc::new(ServingHandler {
            files,
            write_error: HandlerError::NotFound("state mismatch".into()),
        });
        let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
        let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

        let notice = predicate::str::contains(
            "solana-devnet moves test SOL with no value: this is a rehearsal, not a payment.",
        );
        let assert = bloom_cmd(home.path())
            .args(["wallet", "confirm", "alice", "solana-devnet", "sol-0002"])
            .assert()
            .success();
        if marked {
            assert.stdout(notice);
        } else {
            assert.stdout(notice.not());
        }

        stop_ipc_server(server, server_thread);
    }
}

#[test]
fn wallet_confirm_surfaces_unrelated_failures_despite_an_existing_ceremony() {
    let home = fresh_home();
    let expires = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        + 180_000) as u64;
    let mut files = std::collections::HashMap::new();
    files.insert(
        "/alice/0/chains/base/outbox/pending/0001-feed/approval_challenge.json".to_string(),
        format!(
            "{{\"schema\":\"bloom.evm-approval-challenge/1\",\"state\":\"awaiting_ceremony\",\"ceremony_url\":\"http://localhost:18734/c/old\",\"expiry_ms\":{expires}}}"
        )
        .into_bytes(),
    );
    let handler = Arc::new(ServingHandler {
        files,
        write_error: HandlerError::Backend("node rejected fee fields".into()),
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    // The unexpired ceremony exists, but the write failed for an unrelated
    // reason: the failure must surface, not be masked as approval guidance.
    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-feed",
            "--text",
            "y",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("Approval required").not())
        .stderr(predicate::str::contains("node rejected fee fields"))
        .stderr(predicate::str::contains("http://localhost:18734/c/old"));

    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_confirm_not_found_without_a_sent_entry_still_fails() {
    let home = fresh_home();
    let handler = Arc::new(ServingHandler {
        write_error: HandlerError::NotFound("no such entry".into()),
        ..ServingHandler::default()
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm",
            "alice",
            "base",
            "0001-missing",
            "--text",
            "y",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no such entry"));

    stop_ipc_server(server, server_thread);
}

/// Serves a fixed in-memory file tree for readback assertions.
struct ServingHandler {
    files: std::collections::HashMap<String, Vec<u8>>,
    write_error: HandlerError,
}

impl Default for ServingHandler {
    fn default() -> Self {
        Self {
            files: std::collections::HashMap::new(),
            write_error: HandlerError::PermissionDenied,
        }
    }
}

#[async_trait]
impl Handler for ServingHandler {
    async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
        if p.is_root() {
            return Ok(Entry::dir(""));
        }
        if self.files.contains_key(&p.to_string_path()) {
            Ok(Entry::read_only_file(
                p.segments().last().map(String::as_str).unwrap_or("file"),
            ))
        } else {
            Err(HandlerError::not_found(p.to_string_path()))
        }
    }

    async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        if p.is_root() {
            Ok(vec![])
        } else {
            Err(HandlerError::NotADir(p.to_string_path()))
        }
    }

    async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        match self.files.get(&p.to_string_path()) {
            Some(bytes) => Ok(bytes.clone()),
            None => Err(HandlerError::not_found(p.to_string_path())),
        }
    }

    async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
        Err(match &self.write_error {
            HandlerError::NotFound(what) => HandlerError::NotFound(what.clone()),
            HandlerError::Backend(what) => HandlerError::Backend(what.clone()),
            HandlerError::ApprovalPending(what) => HandlerError::ApprovalPending(what.clone()),
            HandlerError::Refused(what) => HandlerError::Refused(what.clone()),
            HandlerError::OperationNotPermitted => HandlerError::OperationNotPermitted,
            _ => HandlerError::PermissionDenied,
        })
    }
}

/// A confirm refused while owner approval is pending names the challenge to
/// read over IPC; a hard denial still reads differently.
#[test]
fn vfs_write_names_the_approval_challenge_while_owner_approval_is_pending() {
    let outbox = "wallets/alice/0/chains/base/outbox/pending/0001-feed";
    for (error, expected) in [
        (
            HandlerError::ApprovalPending(format!("{outbox}/approval_challenge.json")),
            format!(
                "permission denied: owner approval pending; read {outbox}/approval_challenge.json"
            ),
        ),
        (
            HandlerError::OperationNotPermitted,
            "operation not permitted".to_owned(),
        ),
    ] {
        // A home per case: the confirm reads the entry after its write, and
        // the next server could find the first one's socket still closing.
        let home = fresh_home();
        let handler = Arc::new(ServingHandler {
            write_error: error,
            ..ServingHandler::default()
        });
        let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
        let (server, server_thread) = spawn_ipc_server(home.path(), vfs);
        bloom_cmd(home.path())
            .args(["vfs", "write", &format!("/{outbox}/confirm"), "--data", "y"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(expected))
            .stderr(predicate::str::contains("ceremony_url").not());
        stop_ipc_server(server, server_thread);
    }
}

/// `bloom vfs cat a b` and `bloom vfs ls a b` take several paths, as the
/// shell commands they stand in for do.
#[test]
fn vfs_cat_and_ls_take_several_paths() {
    let home = fresh_home();
    let mut files = std::collections::HashMap::new();
    files.insert("/a".to_string(), b"one\n".to_vec());
    files.insert("/b".to_string(), b"two\n".to_vec());
    let handler = Arc::new(ServingHandler {
        files,
        ..ServingHandler::default()
    });
    let vfs = bloom_vfs::Vfs::builder().mount("wallets", handler).build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/wallets/a", "/wallets/b"])
        .assert()
        .success()
        .stdout(predicate::eq("one\ntwo\n"));
    // One missing path is reported; the others still print.
    bloom_cmd(home.path())
        .args(["vfs", "cat", "/wallets/nope", "/wallets/b"])
        .assert()
        .failure()
        .stdout(predicate::eq("two\n"))
        .stderr(predicate::str::contains("/wallets/nope"));
    bloom_cmd(home.path())
        .args(["vfs", "ls", "/wallets", "/wallets"])
        .assert()
        .success()
        .stdout(predicate::str::contains("/wallets:").count(2));
    stop_ipc_server(server, server_thread);
}

/// Denies every policy write; the update's status appears with the first.
#[derive(Default)]
struct PolicyUpdateHandler {
    written: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Handler for PolicyUpdateHandler {
    async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
        Ok(Entry::read_only_file(
            p.segments().last().map(String::as_str).unwrap_or("file"),
        ))
    }

    async fn list(&self, p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        Err(HandlerError::NotADir(p.to_string_path()))
    }

    async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        if !self.written.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(HandlerError::not_found(p.to_string_path()));
        }
        Ok(br#"{"state":"pending","status":"awaiting_custody","action_id":"a1","ceremony_url":"http://localhost:18734/c/policy","expiry_ms":99999999999999}"#.to_vec())
    }

    async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
        self.written
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Err(HandlerError::PermissionDenied)
    }
}

/// A policy write that needs the owner's approval prints the ceremony link
/// rather than a bare "permission denied".
#[test]
fn vfs_write_of_a_policy_prints_the_approval_link() {
    let home = fresh_home();
    let vfs = bloom_vfs::Vfs::builder()
        .mount("wallets", Arc::new(PolicyUpdateHandler::default()))
        .build();
    let (server, server_thread) = spawn_ipc_server(home.path(), vfs);
    bloom_cmd(home.path())
        .args(["vfs", "write", "/wallets/alice/policy.json", "{}"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains(
            "Approval required: http://localhost:18734/c/policy",
        ))
        .stdout(predicate::str::contains("Next: the same write again"));
    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_cancel_uses_daemon_owned_machine_command_while_home_lock_is_live() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let commands = Arc::new(RecordingMachineCommands::default());
    let (server, server_thread) = spawn_machine_ipc_server(home.path(), commands.clone());

    bloom_cmd(home.path())
        .args([
            "wallet",
            "cancel",
            "alice",
            "base",
            "0001-deadbeef",
            "--text",
            "approve",
        ])
        .assert()
        .success()
        .stdout(predicate::eq("cancel submitted for 0001-deadbeef\n"))
        .stderr(predicate::str::contains("already open for writing").not());

    stop_ipc_server(server, server_thread);
    assert_eq!(
        serde_json::to_value(commands.commands()).unwrap(),
        serde_json::json!([{
            "command": "wallet_outbox_cancel",
            "wallet": "alice",
            "chain": "base",
            "id": "0001-deadbeef",
            "text": "approve"
        }])
    );
}

#[test]
fn wallet_restage_uses_daemon_owned_machine_command_while_home_lock_is_live() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let commands = Arc::new(RecordingMachineCommands::default());
    let (server, server_thread) = spawn_machine_ipc_server(home.path(), commands.clone());

    bloom_cmd(home.path())
        .args([
            "wallet",
            "restage",
            "alice",
            "solana-devnet",
            "sol-0001",
            "--account",
            "1",
        ])
        .assert()
        .success()
        .stdout(predicate::eq("restaged sol-0001 as sol-0001-2\n"))
        .stderr(predicate::str::contains("already open for writing").not());

    stop_ipc_server(server, server_thread);
    assert_eq!(
        serde_json::to_value(commands.commands()).unwrap(),
        serde_json::json!([{
            "command": "wallet_outbox_restage",
            "wallet": "alice",
            "account": 1,
            "chain": "solana-devnet",
            "id": "sol-0001",
            "text": "y"
        }])
    );
}

#[test]
fn wallet_replace_uses_daemon_owned_machine_command_while_home_lock_is_live() {
    let home = fresh_home();
    let _permit = bloom_proto::HomeWritePermit::acquire(&bloom_proto::HomeDir::at(home.path()))
        .expect("hold home write permit");
    let commands = Arc::new(RecordingMachineCommands::default());
    let (server, server_thread) = spawn_machine_ipc_server(home.path(), commands.clone());
    let intent = "send 0.002 eth to 0x0000000000000000000000000000000000000000 on base";

    bloom_cmd(home.path())
        .args([
            "wallet",
            "replace",
            "alice",
            "base",
            "0001-deadbeef",
            "--intent",
            intent,
        ])
        .assert()
        .success()
        .stdout(predicate::eq("replacement submitted for 0001-deadbeef\n"))
        .stderr(predicate::str::contains("already open for writing").not());

    stop_ipc_server(server, server_thread);
    assert_eq!(
        serde_json::to_value(commands.commands()).unwrap(),
        serde_json::json!([{
            "command": "wallet_outbox_replace",
            "wallet": "alice",
            "chain": "base",
            "id": "0001-deadbeef",
            "intent": intent
        }])
    );
}

#[test]
fn wallet_recovery_commands_preserve_selected_account() {
    let home = fresh_home();
    let commands = Arc::new(RecordingMachineCommands::default());
    let (server, server_thread) = spawn_machine_ipc_server(home.path(), commands.clone());
    for command in ["cancel", "replace"] {
        let mut cmd = bloom_cmd(home.path());
        cmd.args(["wallet", command, "alice", "base", "tx-1", "--account", "7"]);
        if command == "replace" {
            cmd.args([
                "--intent",
                r#"{"max_fee_per_gas":"100","max_priority_fee_per_gas":"1"}"#,
            ]);
        }
        cmd.assert().success();
    }
    stop_ipc_server(server, server_thread);
    let recorded = serde_json::to_value(commands.commands()).unwrap();
    assert_eq!(recorded.as_array().unwrap().len(), 2);
    for command in recorded.as_array().unwrap() {
        assert_eq!(command["account"], 7);
        assert_eq!(command["wallet"], "alice");
        assert_eq!(command["chain"], "base");
        assert_eq!(command["id"], "tx-1");
    }
}

#[test]
fn wallet_account_range_is_checked_before_ipc() {
    let home = fresh_home();
    for command in ["stage", "confirm", "cancel", "replace", "confirm-batch"] {
        for account in ["2147483648", "4294967295"] {
            let mut cmd = bloom_cmd(home.path());
            cmd.args(["wallet", command, "alice"]);
            if command == "confirm-batch" {
                cmd.arg("base:tx-1");
            } else {
                cmd.arg("base");
                if command != "stage" {
                    cmd.arg("tx-1");
                }
            }
            cmd.args(["--account", account])
                .assert()
                .code(2)
                .stderr(predicate::str::contains("invalid value"))
                .stderr(predicate::str::contains("2147483647"));
        }
    }
}

#[test]
fn wallet_outbox_machine_command_reports_invalid_path_params_cleanly() {
    let home = fresh_home();
    let _daemon = RunningBloom::start(home.path());

    for invalid_wallet in ["alice/other", "alice\\other"] {
        bloom_cmd(home.path())
            .args(["wallet", "cancel", invalid_wallet, "base", "0001-deadbeef"])
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(
                predicate::str::contains("invalid wallet outbox wallet")
                    .and(predicate::str::contains("jsonrpc").not())
                    .and(predicate::str::contains("ipc machine.execute").not()),
            );
    }

    bloom_cmd(home.path())
        .args([
            "ipc",
            "call",
            "machine.execute",
            "--params",
            r#"{"command":"wallet_outbox_cancel","wallet":"alice\u0000other","chain":"base","id":"0001-deadbeef","text":"approve"}"#,
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(
            predicate::str::contains("invalid wallet outbox wallet")
                .and(predicate::str::contains("jsonrpc").not())
                .and(predicate::str::contains("\"code\"").not()),
        );
}

#[test]
fn wallet_confirm_batch_uses_canonical_ipc_and_prints_authority_receipts() {
    let home = fresh_home();
    let (server, server_thread) = spawn_batch_ipc_server(home.path());

    bloom_cmd(home.path())
        .args([
            "wallet",
            "confirm-batch",
            "alice",
            "base:0001-deadbeef",
            "ethereum:0002-cafebabe",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("batch-operation-id"))
        .stdout(predicate::str::contains("signer-receipt-digest"))
        .stdout(predicate::str::contains("broker-receipt-digest"))
        .stdout(predicate::str::contains("\"confirmation_text\": \"y\""));

    stop_ipc_server(server, server_thread);
}

#[test]
fn wallet_confirm_batch_preserves_account_including_upper_boundary() {
    let home = fresh_home();
    let (server, server_thread) = spawn_batch_ipc_server(home.path());
    for account in ["7", "2147483647"] {
        bloom_cmd(home.path())
            .args([
                "wallet",
                "confirm-batch",
                "alice",
                "base:tx-1",
                "--account",
                account,
            ])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("\"account\": {account}")));
    }
    stop_ipc_server(server, server_thread);
}

#[test]
fn petal_cli_build_install_list_and_vfs_read_happy_path() {
    let home = fresh_home();
    let work = tempfile::tempdir().expect("create package workdir");
    let package = work.path().join("demo-package");
    let archive = work.path().join("demo.petal.tar");
    write_demo_petal_package(&package);

    let package_arg = package.to_str().unwrap();
    let archive_arg = archive.to_str().unwrap();
    let (server, server_thread) = spawn_petals_ipc_server(home.path());
    bloom_cmd(home.path())
        .args(["petals", "build", package_arg, "--out", archive_arg])
        .assert()
        .success()
        .stdout(predicate::str::contains("petal_mount: petals/demo/"))
        .stdout(predicate::str::contains("routes: 1"))
        .stdout(predicate::str::contains("archive: "));
    assert!(
        archive.is_file(),
        "build should write {}",
        archive.display()
    );

    bloom_cmd(home.path())
        .args(["petals", "install", archive_arg])
        .assert()
        .success()
        .stdout(predicate::str::contains("mode: petal"))
        .stdout(predicate::str::contains("petal_mount: petals/demo/"))
        .stdout(predicate::str::contains("routes: 1"));

    bloom_cmd(home.path())
        .args(["petals", "ls"])
        .assert()
        .success()
        .stdout(predicate::str::contains("app=petals/demo/"));

    stop_ipc_server(server, server_thread);
    let _daemon = RunningBloom::start(home.path());

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/petals/demo/hello.txt"])
        .assert()
        .success()
        .stdout(predicate::str::contains("component")); // Public routes stay unscoped.

    bloom_cmd(home.path())
        .args(["vfs", "ls", "/petals/demo"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hello.txt"));

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/petals/demo/README.md"])
        .assert()
        .success()
        .stdout(predicate::str::contains("# demo"));
}

#[test]
fn github_source_install_polymarket_dispatches_route_contract() {
    if std::env::var_os("BLOOM_RUN_NETWORK_TESTS").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    // Exercise source installation of the current pinned Polymarket release.
    let petal_ref = "b0352659abd53abbf186382803de63d1f8412a98";
    let home = fresh_home();
    let home_dir = bloom_proto::HomeDir::at(home.path());
    let config = bloom_proto::Config::local_default();
    config.save(&home_dir.config_path()).unwrap();

    bloom_cmd(home.path())
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("preinstalled_petals:"));

    let daemon = spawn_bloom_serve(home.path());

    bloom_cmd(home.path())
        .args([
            "petals",
            "install",
            "https://github.com/bloom-directory/bloom-petal-polymarket",
            "--ref",
            petal_ref,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Resolved commit: {petal_ref}"
        )))
        .stdout(predicate::str::contains("Building source package..."))
        .stdout(predicate::str::contains("Validating Petal package..."))
        .stdout(predicate::str::contains("\"routes\": 109"))
        .stdout(predicate::str::contains("routes: 109"));

    bloom_cmd(home.path())
        .args(["petals", "ls"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "source=bloom-directory/bloom-petal-polymarket@{petal_ref}"
        )));

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/petals/polymarket/meta/route-contract.json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "bloom.polymarket.petal-route-contract.v1",
        ));

    bloom_cmd(home.path())
        .args(["vfs", "ls", "/petals/polymarket"])
        .assert()
        .success()
        .stdout(predicate::str::contains("meta"));

    bloom_cmd(home.path())
        .args(["vfs", "cat", "/petals/polymarket/README.md"])
        .assert()
        .success()
        .stdout(predicate::str::contains("# Polymarket Petal"));

    stop_bloom_serve(home.path(), daemon);
}

#[test]
fn petals_install_rejects_untrusted_owner_and_raw_remote_wasm() {
    let home = fresh_home();
    let (server, server_thread) = spawn_petals_ipc_server(home.path());
    bloom_cmd(home.path())
        .args(["petals", "install", "https://github.com/not-bloom/petal"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unsupported GitHub owner"));

    bloom_cmd(home.path())
        .args([
            "petals",
            "install",
            "https://github.com/bloom-directory/petal/raw/main/route.wasm",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "raw remote .wasm installs are not supported",
        ));
    stop_ipc_server(server, server_thread);
}
