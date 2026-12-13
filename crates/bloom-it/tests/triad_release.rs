use sha2::{Digest as _, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::Command,
};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn release_script(name: &str) -> PathBuf {
    workspace().join("packaging/triad/release").join(name)
}

#[test]
fn linux_checkout_upgrade_provisions_existing_logins_and_preserves_custody() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let installer = release_script("install-linux.sh");
    let run = |uid: &str, user: &str| {
        let output = Command::new(&installer)
            .arg("install")
            .arg(&root)
            .args([uid, user])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run("1000", "alice");
    run("1001", "bob");
    for uid in ["1000", "1001"] {
        // Simulate an enrollment predating checkout. No credential content is read.
        let config = root.join(format!("etc/bloom/{uid}"));
        let environment = fs::read_to_string(config.join("machine.env")).unwrap();
        fs::write(
            config.join("machine.env"),
            environment
                .lines()
                .filter(|line| !line.starts_with("BLOOM_CHECKOUT_"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .unwrap();
        fs::remove_file(config.join("checkout.env")).unwrap();
        fs::write(
            root.join(format!("usr/lib/sysusers.d/bloom-{uid}.conf")),
            "# old principals only\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(format!("var/lib/bloom/{uid}/signer"))).unwrap();
        fs::write(
            root.join(format!("var/lib/bloom/{uid}/signer/custody-witness")),
            b"unchanged custody fixture",
        )
        .unwrap();
    }
    fs::write(payload.join("SHA256SUMS"), b"checkout upgrade payload\n").unwrap();
    run("1000", "alice");
    for uid in ["1000", "1001"] {
        let config = root.join(format!("etc/bloom/{uid}"));
        let environment = fs::read_to_string(config.join("machine.env")).unwrap();
        assert_eq!(
            environment
                .lines()
                .filter(|line| line.starts_with("BLOOM_CHECKOUT_SOCKET="))
                .count(),
            1
        );
        assert!(config.join("checkout.env").is_file());
        assert!(
            fs::read_to_string(root.join(format!("usr/lib/sysusers.d/bloom-{uid}.conf")))
                .unwrap()
                .contains(&format!("bloom-checkout-{uid}"))
        );
        assert_eq!(
            fs::read(root.join(format!("var/lib/bloom/{uid}/signer/custody-witness"))).unwrap(),
            b"unchanged custody fixture"
        );
    }
    // Repair stays idempotent rather than appending duplicate endpoints.
    run("1000", "alice");
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/1001/machine.env"))
            .unwrap()
            .matches("BLOOM_CHECKOUT_UID=")
            .count(),
        1
    );
}

#[test]
fn machine_production_surfaces_exclude_legacy_wallet_secret_inputs() {
    fn visit_source_files(root: &Path, files: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit_source_files(&path, files);
            } else if matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("rs" | "html")
            ) {
                files.push(path);
            }
        }
    }

    let root = workspace();
    let mut files = Vec::new();
    visit_source_files(&root.join("crates/bloom/src"), &mut files);
    visit_source_files(&root.join("crates/bloom-daemon/src"), &mut files);
    for relative in [
        "scripts/play.sh",
        "scripts/acceptance.sh",
        "tests/docker/lib.sh",
        "tests/docker/test_fork_mount.sh",
        "tests/docker/test_mempool_mock.sh",
        "tests/docker/docker-compose.yml",
    ] {
        let path = root.join(relative);
        if path.is_file() {
            files.push(path);
        }
    }

    let markers = [
        "passphrase",
        "BLOOM_PASSPHRASE",
        "BLOOM_TEST_WALLET_PASSPHRASE",
        "--allow-passphrase-wallet",
        "--passphrase-file",
        "--passphrase",
    ];
    let mut violations = Vec::new();
    for path in files {
        let source = fs::read_to_string(&path).unwrap();
        for marker in markers {
            if source.contains(marker) {
                violations.push(format!("{} contains {marker:?}", path.display()));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "legacy wallet-secret input resurfaced on a Machine production surface:\n{}",
        violations.join("\n")
    );
}

#[test]
fn release_compatibility_declares_each_edge_without_a_global_protocol_range() {
    fn is_legacy_global_protocol_key(line: &str) -> bool {
        let line = line.trim_start();
        ["protocol_major", "protocol_minor_min", "protocol_minor_max"]
            .into_iter()
            .any(|key| {
                line.strip_prefix(key)
                    .is_some_and(|tail| tail.trim_start().starts_with('='))
            })
    }

    let release = workspace().join("packaging/triad/release");
    let compatibility = fs::read_to_string(release.join("compatibility-v1.toml")).unwrap();
    let verifier = fs::read_to_string(release.join("verify-bundle.sh")).unwrap();
    // The declared ranges copy the API crates at the pinned revisions, so
    // compare against those constants rather than literals.
    for (edge, range, exact) in [
        ("machine_broker", bloom_broker_api::BROKER_API_RANGE, true),
        ("broker_signer", bloom_signer_api::SIGNER_API_RANGE, true),
        (
            "signer_control",
            bloom_signer_api::SIGNER_CONTROL_RANGE,
            false,
        ),
        (
            "session",
            bloom_service_activation::SESSION_PROTOCOL_RANGE,
            false,
        ),
    ] {
        let block = format!(
            "[protocols.{edge}]\nmajor = {}\nminor_min = {}\nminor_max = {}",
            range.major, range.minor_min, range.minor_max
        );
        assert!(compatibility.contains(&block), "missing {block}");
        assert_eq!(range.minor_min == range.minor_max, exact, "{edge}");
    }
    // This test runs from a nextest archive with no Cargo git cache. Inspect
    // only lockfile `source =` records; package dependency strings are
    // deliberately ignored because Cargo omits their commit fragment.
    let lockfile = fs::read_to_string(workspace().join("Cargo.lock")).unwrap();
    for (repository, key) in [
        ("bloom-broker", "broker_commit"),
        ("bloom-signer", "signer_commit"),
        ("bloom-service-runtime", "service_runtime_commit"),
    ] {
        let revision = compatibility
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key} = \"")))
            .and_then(|tail| tail.strip_suffix('"'))
            .unwrap_or_else(|| panic!("compatibility lacks {key}"));
        let prefix =
            format!("source = \"git+https://github.com/bloom-directory/{repository}.git?rev=");
        let locked = lockfile
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(|tail| {
                let (query, fragment) = tail
                    .strip_suffix('"')
                    .and_then(|value| value.split_once('#'))
                    .expect("git lockfile source must contain query and commit fragment");
                assert_eq!(query, fragment, "git lockfile source revision drifted");
                assert_eq!(query.len(), 40, "git lockfile source is not a full commit");
                assert!(query.bytes().all(|byte| byte.is_ascii_hexdigit()));
                query
            })
            .collect::<Vec<_>>();
        assert!(
            locked.contains(&revision),
            "{repository} lockfile sources must include {key} {revision}"
        );
        assert!(
            locked
                .iter()
                .all(|locked_revision| *locked_revision == revision),
            "{repository} lockfile contains an unreviewed source revision: {locked:?}"
        );
    }
    assert!(!compatibility.lines().any(is_legacy_global_protocol_key));
    assert!(is_legacy_global_protocol_key("  protocol_major = 1"));
    assert!(is_legacy_global_protocol_key("\tprotocol_minor_min = 0"));

    // The verifier holds a bundle to this reviewed record rather than to its
    // own copies of these values: every line must match except the built
    // Broker and Signer commits, which must match SOURCE_REVISIONS instead.
    assert!(verifier.contains("reviewed_compatibility=\"$script_dir/compatibility-v1.toml\""));
    assert!(verifier.contains("grep -Ev '^(broker|signer)_commit = '"));
    assert!(
        verifier.contains("bundle compatibility differs from the reviewed compatibility-v1.toml")
    );
    assert!(verifier.contains("bundle compatibility revision does not match SOURCE_REVISIONS"));
    assert!(verifier.contains("must not declare a global protocol range"));
    assert!(!verifier.contains("require_compat_value"));

    for revision in [
        "broker_commit",
        "signer_commit",
        "service_runtime_commit",
        "petal_contract_commit",
    ] {
        assert!(compatibility.contains(&format!("{revision} = \"")));
    }
    for (component, current, downgrade_floor) in
        [("machine", 3, 3), ("broker", 3, 3), ("signer", 2, 2)]
    {
        assert!(compatibility.contains(&format!(
            "[state.{component}]\ncurrent = {current}\ndowngrade_floor = {downgrade_floor}\nmigration_floor = 1"
        )));
    }
}

#[test]
fn production_provenance_catalog_has_no_retired_native_hyperliquid_authority() {
    let catalog = fs::read_to_string(
        workspace().join("packaging/triad/macos/config/provenance-catalog.unsigned.json"),
    )
    .unwrap();
    assert!(!catalog.contains("hyperliquid."));
}

/// Both installer templates must authorize native Solana transfers. The
/// daemon leaves every Solana chain read-only when the catalog it was
/// installed with lacks `solana.transfer.confirm`, and the developer launcher
/// renders the macOS template on every host, so a gap in the Linux template
/// is invisible outside a real Linux release install.
#[test]
fn every_installer_provenance_catalog_authorizes_native_solana_transfers() {
    for platform in ["linux", "macos"] {
        let path = workspace().join(format!(
            "packaging/triad/{platform}/config/provenance-catalog.unsigned.json"
        ));
        let catalog: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let record = catalog["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["subject"]["operation_class"] == "solana.transfer.confirm")
            .unwrap_or_else(|| panic!("{platform} catalog lacks solana.transfer.confirm"));
        assert_eq!(record["subject"]["kind"], "system");
        assert_eq!(record["subject"]["component_id"], "bloom-machine");
        assert_eq!(
            record["operation_classes"],
            serde_json::json!([{
                "operation_class": "solana.native-transfer",
                "fee_asset": {"chain": "solana", "asset": "native"}
            }])
        );
    }
}

#[test]
fn tag_release_builds_the_locked_triad_and_isolates_production_signing() {
    let workflow = fs::read_to_string(workspace().join(".github/workflows/release.yml")).unwrap();
    assert!(workflow.contains("repository: bloom-directory/bloom-broker"));
    assert!(workflow.contains("ref: ${{ needs.prepare.outputs.broker_sha }}"));
    assert!(workflow.contains("repository: bloom-directory/bloom-signer"));
    assert!(workflow.contains("ref: ${{ needs.prepare.outputs.signer_sha }}"));
    assert!(workflow.contains("packaging/triad/release.sh build linux"));
    assert!(workflow.contains("release.sh build linux-aarch64"));
    assert!(!workflow.contains("--platform-claim linux"));
    assert!(workflow.contains("environment: production-release"));
    assert!(workflow.contains("packaging/triad/release.sh sign linux"));
    assert!(workflow.contains("packaging/triad/release.sh sign linux-aarch64"));
    assert!(workflow.contains("packaging/triad/release.sh build macos"));
    assert!(workflow.contains("packaging/triad/release.sh sign macos"));
    assert!(!workflow.contains("triad-release-gate.sh"));
    assert!(!workflow.contains("verify-release-candidate.sh"));
    assert!(!workflow.contains("sign-release-candidate.sh"));
    assert!(workflow.contains("packaging/triad/release/bloom-release-v1.pub"));
    assert!(!workflow.contains("--prerelease"));
    assert!(!workflow.contains("prerelease=true"));
    assert!(workflow.contains("dry_run:"));
    assert!(workflow.contains("if: needs.prepare.outputs.dry_run != 'true'"));
    assert!(workflow.contains("release dry runs require workflow_dispatch"));
    assert!(workflow.contains(
        "sign:\n    name: Sign reviewed candidates\n    needs: [prepare, build, build-macos, build-linux-aarch64]\n    if: needs.prepare.outputs.dry_run != 'true'"
    ));
    assert!(!workflow.contains("--all-features"));
    assert!(!workflow.contains("--clobber"));
    assert!(workflow.contains("umask 077"));
    assert!(workflow.contains("unset RELEASE_SIGNING_KEY"));
    assert!(workflow.contains("published asset $name is immutable"));
    assert!(workflow.contains("production release runs must originate from the tagged commit"));
    assert!(workflow.contains("release contains unexpected assets"));
    assert!(workflow.contains("gh release view \"$TAG\" --json assets"));
    assert!(workflow.contains("grep -Fqx -- \"$name\" \"$existing/names\""));
    assert!(workflow.contains("gh release upload \"$TAG\" \"$asset\""));
    // Release notes are generated once in `prepare` and published by both
    // the create and retry paths, which keep maintainer-written text.
    assert!(workflow.contains("packaging/triad/release/release-notes.sh changes"));
    assert!(workflow.contains("select(.draft | not) | select(.prerelease | not)"));
    assert!(workflow.contains("name: release-notes"));
    assert_eq!(
        workflow
            .matches("packaging/triad/release/release-notes.sh splice")
            .count(),
        2
    );
    assert!(workflow.contains("--existing \"$existing_body\""));
    assert_eq!(
        workflow
            .matches("secrets.TRIAD_RELEASE_SIGNING_KEY")
            .count(),
        1,
        "the production key must be exposed to exactly one workflow step"
    );

    let proposal =
        fs::read_to_string(workspace().join(".github/workflows/propose-release.yml")).unwrap();
    assert!(proposal.contains("packaging/triad/release/compatibility-v1.toml"));
    assert!(proposal.contains("machine ="));
}

#[test]
fn linux_aarch64_release_candidate_uses_locked_sources() {
    let workflow = fs::read_to_string(workspace().join(".github/workflows/release.yml")).unwrap();
    // Both Linux build jobs compile in a 22.04 container (glibc 2.35).
    for job in ["build", "build-linux-aarch64"] {
        let header = format!("  {job}:");
        let container = if job == "build" {
            "    container: &linux-build-container"
        } else {
            "    container: *linux-build-container"
        };
        assert!(
            workflow
                .lines()
                .skip_while(|line| *line != header)
                .skip(1)
                .take_while(|line| line.is_empty() || line.starts_with("   "))
                .any(|line| line == container),
            "{job} must build in the 22.04 container"
        );
    }
    assert!(workflow.contains("      image: ubuntu:22.04@sha256:"));
    assert!(workflow.contains("https://snapshot.ubuntu.com/ubuntu/20261027T000000Z/"));
    assert!(workflow.contains("-o Dir::Etc::sourceparts=-"));
    assert!(workflow.contains("apt_snapshot install"));
    assert!(workflow.contains("rustup/archive/1.29.2/"));
    assert!(workflow.contains("sha256sum --check --strict"));
    assert!(!workflow.contains("https://sh.rustup.rs"));
    assert!(workflow.contains("uname -m | grep -Fx aarch64"));
    assert!(workflow.contains("ref: ${{ needs.prepare.outputs.release_sha }}"));
    assert!(workflow.contains("name: triad-linux-aarch64-candidate"));
    assert!(workflow.contains("signed/bloom-triad-linux-aarch64.tar.gz"));
}

#[test]
fn macos_release_candidate_matches_the_linux_candidate_contract() {
    let workflow = fs::read_to_string(workspace().join(".github/workflows/release.yml")).unwrap();
    assert!(workflow.contains("workflow_dispatch:"));
    assert!(workflow.contains("runs-on: macos-15"));
    assert!(workflow.contains("uname -m | grep -Fx arm64"));
    assert!(workflow.contains("packaging/triad/release.sh build macos"));
    assert!(!workflow.contains("triad-release-gate.sh"));
    assert!(workflow.contains("--output-dir \"$RUNNER_TEMP/candidate\""));
    assert!(workflow.contains("name: triad-macos-aarch64-candidate"));
    assert!(workflow.contains("bloom-triad-test-unclaimed.tar.gz*"));

    let installer = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    assert!(installer.contains("test-unclaimed bundle requires explicit candidate opt in"));
    assert!(installer.contains("${BLOOM_ALLOW_TEST_UNCLAIMED:-}"));
}

fn generate_ed25519_key(path: &Path) {
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

fn write_ed25519_public_key(private_key: &Path, public_key: &Path) {
    let output = Command::new(release_script("ssh-ed25519-public-key.sh"))
        .args([private_key, public_key])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn authenticate_installer_payload(payload: &Path, private_key: &Path) {
    write_ed25519_public_key(private_key, &payload.join("RELEASE_PUBLIC_KEY.pem"));
    let checksums = Command::new("bash")
        .args([
            "-c",
            "cd \"$1\" && find . -type f ! -name SHA256SUMS ! -name RELEASE_SIGNATURE -print | LC_ALL=C sort | xargs sha256sum > SHA256SUMS",
            "authenticate-installer-payload",
        ])
        .arg(payload)
        .output()
        .unwrap();
    assert!(
        checksums.status.success(),
        "{}",
        String::from_utf8_lossy(&checksums.stderr)
    );
    let signed = Command::new(release_script("ssh-ed25519-sign.sh"))
        .arg(private_key)
        .arg("bloom-release-payload-v1")
        .arg(payload.join("SHA256SUMS"))
        .arg(payload.join("RELEASE_SIGNATURE"))
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
}

fn make_staging(root: &Path) -> PathBuf {
    let staging = root.join("staging");
    fs::create_dir_all(staging.join("bin")).unwrap();
    for binary in [
        "bloom",
        "bloom-broker",
        "bloom-signer",
        "bloom-signer-migrate",
        "bloom-checkout",
    ] {
        let path = staging.join("bin").join(binary);
        let version = if binary == "bloom" || binary == "bloom-checkout" {
            env!("CARGO_PKG_VERSION")
        } else {
            "0.1.0"
        };
        let version_output = if binary == "bloom" {
            format!(
                "echo '{binary} {version}'\necho 'bloom-daemon unavailable'\necho 'bloom-ipc 1 (not negotiated)'"
            )
        } else {
            format!("echo '{binary} {version}'")
        };
        fs::write(&path, format!("#!/bin/sh\n{version_output}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(staging.join("PLATFORM_CLAIM"), b"test-unclaimed\n").unwrap();
    staging
}

/// The `current` state schema that `compatibility-v1.toml` declares for
/// `component`, read the way the installers' `compat_field` reads it.
fn declared_current_state(component: &str) -> u32 {
    let compatibility = fs::read_to_string(release_script("compatibility-v1.toml")).unwrap();
    let section = format!("[state.{component}]");
    compatibility
        .lines()
        .skip_while(|line| line.trim() != section)
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "current").then(|| value.trim().trim_matches('"').parse().unwrap())
        })
        .unwrap_or_else(|| panic!("compatibility-v1.toml declares no {section} current"))
}

fn make_installer_payload(root: &Path) -> PathBuf {
    let payload = make_staging(root);
    fs::write(payload.join("SHA256SUMS"), b"test payload\n").unwrap();
    let release_digest = hex::encode(Sha256::digest(b"test payload\n"));
    fs::copy(
        release_script("compatibility-v1.toml"),
        payload.join("compatibility-v1.toml"),
    )
    .unwrap();
    let macos = workspace().join("packaging/triad/macos");
    for relative in ["launchagents", "launchdaemons"] {
        let destination = payload.join("installer/macos").join(relative);
        fs::create_dir_all(&destination).unwrap();
        for entry in fs::read_dir(macos.join(relative)).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), destination.join(entry.file_name())).unwrap();
        }
    }
    let linux = workspace().join("packaging/triad/linux");
    for relative in [
        "config/edge-manifest.json.in",
        "config/broker.json.in",
        "config/signer.json.in",
        "config/provenance-catalog.unsigned.json",
        "bin/bloom",
        "bin/bloom-uninstall",
        "sysusers.d/bloom-login.conf.in",
        "tmpfiles.d/bloom-login.conf.in",
        "systemd/bloom-broker-ceremony@.socket",
        "systemd/bloom-broker-ceremony-ipv6@.socket",
        "systemd/bloom-session@.path",
        "systemd/bloom-broker@.service.in",
        "systemd/bloom-signer@.service.in",
        "systemd/bloom-checkout@.service.in",
        "systemd-user/bloom-session.service",
        "systemd-user/bloom-machine.service",
    ] {
        let destination = payload.join("installer/linux").join(relative);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(linux.join(relative), destination).unwrap();
    }
    let release_installer = payload.join("installer/release/install-linux.sh");
    fs::create_dir_all(release_installer.parent().unwrap()).unwrap();
    fs::copy(release_script("install-linux.sh"), release_installer).unwrap();
    fs::create_dir_all(payload.join("config")).unwrap();
    for config in [
        "edge-manifest.json",
        "broker.json",
        "signer.json",
        "machine-identity.json",
        "broker-identity.json",
        "signer-identity.json",
        "revoke-identity.json",
        "session-identity.json",
        "installer-identity.json",
        "provenance-catalog.json",
    ] {
        fs::write(payload.join("config").join(config), b"{}").unwrap();
    }
    for config in ["broker.json", "signer.json"] {
        fs::write(
            payload.join("config").join(config),
            format!(r#"{{"build_digest": "{release_digest}"}}"#),
        )
        .unwrap();
    }
    fs::write(
        payload.join("config/edge-manifest.json"),
        br#"{
  "machine_uid": @LOGIN_UID@,
  "broker_uid": @BLOOM_BROKER_UID@,
  "signer_uid": @BLOOM_SIGNER_UID@,
  "session_socket_gid": @SESSION_SOCKET_GID@
}"#,
    )
    .unwrap();
    payload
}

fn build(staging: &Path, output: &Path, key: &Path) -> std::process::Output {
    build_with_record(staging, output, key, |record| record)
}

/// Builds a fixture bundle whose compatibility record is the reviewed one with
/// fixture Broker/Signer commits, then passed through `edit`.
fn build_with_record(
    staging: &Path,
    output: &Path,
    key: &Path,
    edit: impl Fn(String) -> String,
) -> std::process::Output {
    let compatibility = PathBuf::from(format!("{}.compatibility.toml", output.display()));
    let compatibility_source = fs::read_to_string(release_script("compatibility-v1.toml")).unwrap();
    let fixture_compatibility = compatibility_source
        .lines()
        .map(|line| {
            if line.starts_with("broker_commit = ") {
                format!("broker_commit = \"{}\"", "22".repeat(20))
            } else if line.starts_with("signer_commit = ") {
                format!("signer_commit = \"{}\"", "33".repeat(20))
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&compatibility, edit(format!("{fixture_compatibility}\n"))).unwrap();
    Command::new(release_script("build-bundle.sh"))
        .args([staging.as_os_str(), output.as_os_str(), key.as_os_str()])
        .arg("1700000000")
        .env("BLOOM_MACHINE_SHA", "11".repeat(20))
        .env("BLOOM_BROKER_SHA", "22".repeat(20))
        .env("BLOOM_SIGNER_SHA", "33".repeat(20))
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_COMPATIBILITY_FILE", compatibility)
        .output()
        .unwrap()
}

#[test]
fn release_bundle_fails_closed_when_binary_format_scanner_fails() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    let key = directory.path().join("release-key");
    let archive = directory.path().join("bundle.tar.gz");
    generate_ed25519_key(&key);

    let tools = directory.path().join("scanner-failure-bin");
    fs::create_dir_all(&tools).unwrap();
    let file = tools.join("file");
    fs::write(&file, "#!/usr/bin/env bash\nexit 2\n").unwrap();
    let mut permissions = fs::metadata(&file).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&file, permissions).unwrap();
    let path = format!(
        "{}:{}",
        tools.display(),
        std::env::var("PATH").expect("PATH is set for release tooling")
    );

    let built = Command::new(release_script("build-bundle.sh"))
        .args([staging.as_os_str(), archive.as_os_str(), key.as_os_str()])
        .arg("1700000000")
        .env("BLOOM_MACHINE_SHA", "11".repeat(20))
        .env("BLOOM_BROKER_SHA", "22".repeat(20))
        .env("BLOOM_SIGNER_SHA", "33".repeat(20))
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        !built.status.success(),
        "a failed binary-format scanner must reject the release bundle"
    );
    assert!(
        String::from_utf8_lossy(&built.stderr)
            .contains("failed to inspect production binary format")
    );
}

#[test]
fn release_bundle_excludes_source_only_macos_w0_tooling() {
    let script = fs::read_to_string(release_script("build-bundle.sh")).unwrap();
    assert!(script.contains("macos_input"));
    assert!(script.contains("== \"w0\""));

    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    let key = directory.path().join("release-key");
    let archive = directory.path().join("bundle.tar.gz");
    generate_ed25519_key(&key);
    let built = build(&staging, &archive, &key);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let listed = Command::new("tar")
        .args(["-tzf"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(listed.status.success());
    let entries = String::from_utf8(listed.stdout).unwrap();
    assert!(entries.contains("bloom-triad/installer/macos/README.md"));
    assert!(
        !entries
            .lines()
            .any(|entry| entry.starts_with("bloom-triad/installer/macos/w0/")),
        "source-only W0 tooling entered the production bundle:\n{entries}"
    );
}

#[test]
fn release_bundle_rejects_triad_developer_harness_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    // This environment-variable name is intentionally present in every
    // dev-feature service binary: it selects the user-owned identity loader.
    // Put it in the executable fixture rather than an adjacent metadata file
    // so this test models the actual accidental-packaging failure mode.
    fs::write(
        staging.join("bin/bloom-broker"),
        b"#!/bin/sh\n# BLOOM_TRIAD_DEVELOPER_ROOT\necho bloom-broker 0.1.0\n",
    )
    .unwrap();
    let rejected = build(
        &staging,
        &directory.path().join("rejected.tar.gz"),
        &directory.path().join("unused-key"),
    );
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("forbidden production artifact marker: BLOOM_TRIAD_DEVELOPER_ROOT"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );

    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();
    assert!(!launcher.contains("--local-integration"));
    assert!(!launcher.contains("--features local-integration"));
}

#[test]
fn triad_developer_launcher_supports_vfs_only_mode() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(
        launcher.contains("[ -n \"$developer_root\" ] || die \"--developer-root is required\"")
            && !launcher.contains("[ -n \"$mount_dir\" ] || die"),
        "the developer launcher must not require --mount"
    );
    assert!(
        launcher.contains("machine_home=\"${developer_root}/state/machine\"")
            && launcher.contains("Machine home must be inside the developer root"),
        "the persistent developer identity must not be paired with a disposable Machine journal"
    );
    assert!(
        launcher.contains("Bloom is ready without a kernel mount")
            && launcher
                .contains("Source triad.env to put the selected debug bloom binary first on PATH;")
            && launcher.contains("then use bloom directly in that terminal:")
            && launcher.contains("bloom vfs ls /")
            && launcher.contains("bloom vfs cat /next.md"),
        "VFS-only startup must tell the developer how to use the running Machine"
    );
    assert!(
        launcher.contains("wait_for_machine_ipc")
            && launcher.contains("BLOOM_RPC_ENDPOINT=\"unix:${machine_socket}\"")
            && launcher.contains("\"$bloom_bin\" --home \"$machine_home\" vfs ls /"),
        "VFS-only readiness must actively probe the exact launched endpoint"
    );
    assert!(
        launcher.contains("machine socket path already exists"),
        "the launcher must reject stale or foreign socket paths before startup"
    );
}

#[test]
fn triad_developer_launcher_exports_its_machine_connection() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(
        launcher.contains("printf 'export BLOOM_RPC_ENDPOINT=%q\\n' \"unix:${machine_socket}\"")
            && launcher.contains("printf 'export BLOOM_BIN=%q\\n' \"$bloom_bin\""),
        "triad.env must select the launched Machine and exact bloom binary"
    );
}

#[test]
fn triad_developer_launcher_keeps_explicit_mounts_fail_closed() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(
        launcher.contains("if [ -n \"$mount_dir\" ]; then")
            && launcher.contains("machine_args+=(--mount \"$mount_dir\")"),
        "an explicitly requested mount must still be passed to bloom serve"
    );
    assert!(
        launcher.contains("Machine exited before its requested kernel mount became ready")
            && launcher.contains("restart without --mount and use bloom vfs commands"),
        "a requested mount must fail with an actionable VFS-only fallback"
    );
    assert!(
        !launcher.contains("command ls \"$mount_dir\""),
        "mount readiness must not issue an unbounded filesystem operation"
    );
    assert!(
        launcher.contains("[ \"$attempts\" -lt \"$socket_wait_attempts\" ] || {\n      if [ \"$label\" = machine ] && [ -n \"$mount_dir\" ]; then")
            && launcher.contains("die \"$label did not publish its socket\""),
        "a Machine socket timeout must retain the explicit-mount fallback hint"
    );
}

#[test]
fn triad_developer_launcher_supports_linux_without_weakening_root_boundary() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(launcher.contains("developer harness refuses root"));
    assert!(launcher.contains("Darwin|Linux)"));
    assert!(launcher.contains("Linux developer mounts require mount.nfs4"));
    assert!(launcher.contains("sudo -n -l -- \"$mount_nfs_bin\""));
    assert!(launcher.contains("sudo -n -l -- \"$umount_bin\" -l -f \"$mount_dir\""));
    assert!(launcher.contains("Linux developer mount privilege is not installed"));
    assert!(launcher.contains("packaging/triad/linux/config/${name}"));
    assert!(launcher.contains("export LC_ALL=C"));
    // Linux hands the Broker its ceremony listeners the way production
    // does, as named inherited sockets, but without a systemd manager.
    assert!(!launcher.contains("systemctl"));
    assert!(launcher.contains("command -v systemd-socket-activate"));
    assert!(launcher.contains("-l \"127.0.0.1:${ceremony_port}\" -l \"[::1]:${ceremony_port}\""));
    assert!(launcher.contains("--fdname=broker-ceremony-ipv4:broker-ceremony-ipv6"));
    assert!(launcher.contains("systemd-socket-activate did not report both ceremony listeners"));
    assert!(launcher.contains("BLOOM_SIGNER_SOCKET=\"$signer_socket\""));
    assert!(launcher.contains("BLOOM_BROKER_SOCKET=\"$broker_socket\""));
    assert!(launcher.contains("wait_for_socket \"$broker_control_socket\""));
    assert!(launcher.contains("export BLOOM_AUTHORITY_EDGE_HISTORY=\"$authority_edge_history\""));
    assert!(launcher.contains("BLOOM_TRIAD_DEV_SOCKET_TIMEOUT_SECONDS"));

    let linux_manifest =
        fs::read_to_string(workspace().join("packaging/triad/linux/config/edge-manifest.json.in"))
            .unwrap();
    assert!(linux_manifest.contains("\"trusted_time_source\": \"linux-system-clock\""));
    assert!(!linux_manifest.contains("macos-managed-timed"));
}

#[test]
fn triad_developer_launcher_accepts_explicit_prebuilt_petals() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(launcher.contains("BLOOM_TRIAD_DEV_BUILD_PETALS:-1"));
    assert!(launcher.contains("BLOOM_TRIAD_DEV_BUILD_PETALS must be 0 or 1"));
    assert!(launcher.contains("if [ \"$build_integration_petals\" -eq 1 ]; then"));
    assert!(launcher.contains("triad-enroll-developer-petal-provenance"));
    assert!(launcher.contains("machine_cli petals install"));
}

#[test]
fn triad_developer_launcher_can_leave_machine_developer_managed() {
    let launcher_path = workspace().join("scripts/triad-dev-launch.sh");
    let launcher = fs::read_to_string(&launcher_path).unwrap();

    assert!(launcher.contains("--services-only) services_only=1; shift ;;"));
    assert!(launcher.contains("if [ \"$services_only\" -eq 1 ]; then"));
    assert!(launcher.contains("Bloom triad services are ready; Machine is developer-managed."));
    assert!(
        launcher.contains("Source triad.env to put the selected debug bloom binary first on PATH;")
    );
    assert!(launcher.contains("then use bloom directly in that terminal:"));
    assert!(launcher.contains("supervise_services"));

    let directory = tempfile::tempdir().unwrap();
    let rejected = Command::new(launcher_path)
        .args([
            "--services-only",
            "--developer-root",
            directory.path().join("developer").to_str().unwrap(),
            "--machine-home",
            directory.path().join("machine").to_str().unwrap(),
            "--mount",
            directory.path().join("mount").to_str().unwrap(),
            "--machine-socket",
            directory.path().join("machine.sock").to_str().unwrap(),
            "--log-dir",
            directory.path().join("logs").to_str().unwrap(),
            "--ready-file",
            directory.path().join("ready").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("--services-only cannot be combined with --mount"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

#[test]
fn triad_developer_launcher_selects_ceremony_port_without_sibling_checkouts() {
    let launcher_path = workspace().join("scripts/triad-dev-launch.sh");

    fn launch(
        launcher: &Path,
        extra: &[&str],
        envs: &[(&str, &str)],
        root: &Path,
    ) -> std::process::Output {
        let mut command = Command::new("bash");
        command.arg(launcher);
        command.args([
            "--developer-root",
            root.join("developer").to_str().unwrap(),
            "--machine-socket",
            root.join("machine.sock").to_str().unwrap(),
            "--log-dir",
            root.join("logs").to_str().unwrap(),
            "--ready-file",
            root.join("ready").to_str().unwrap(),
            // Otherwise a host Chromium would make the launcher build Checkout.
            "--no-checkout",
        ]);
        for arg in extra {
            command.arg(arg);
        }
        // Isolate port selection and binary discovery from the ambient
        // developer shell; each case opts back in through `envs`.
        command.env_remove("BLOOM_TRIAD_DEV_CEREMONY_PORT");
        command.env_remove("BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT");
        command.env_remove("BLOOM_INTEGRATION_MACHINE_BIN");
        command.env_remove("BLOOM_INTEGRATION_BROKER_BIN");
        command.env_remove("BLOOM_INTEGRATION_SIGNER_BIN");
        for (key, value) in envs {
            command.env(key, value);
        }
        command.output().unwrap()
    }

    fn stderr(output: &std::process::Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    let overrides = [
        ("BLOOM_INTEGRATION_MACHINE_BIN", "/usr/bin/true"),
        ("BLOOM_INTEGRATION_BROKER_BIN", "/usr/bin/true"),
        ("BLOOM_INTEGRATION_SIGNER_BIN", "/usr/bin/true"),
    ];

    // Malformed flag and environment values fail during argument validation.
    // The oversized decimals would wrap in Bash arithmetic onto valid ports
    // (one wraps onto the custody port); they must be rejected textually.
    for extra in [
        vec!["--ceremony-port", "bogus"],
        vec!["--ceremony-port", "0"],
        vec!["--ceremony-port", "65536"],
        vec!["--ceremony-port", ""],
        vec!["--ceremony-port", "18446744073709580351"],
        vec!["--ceremony-port", "18446744073709570350"],
        vec!["--ceremony-port", "00018446744073709570350"],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let rejected = launch(&launcher_path, &extra, &overrides, directory.path());
        assert!(!rejected.status.success(), "extra args: {extra:?}");
        assert!(
            stderr(&rejected).contains("--ceremony-port")
                && stderr(&rejected).contains("1 through 65535"),
            "extra args {extra:?}: {}",
            stderr(&rejected)
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let rejected = launch(
        &launcher_path,
        &[],
        &[
            ("BLOOM_TRIAD_DEV_CEREMONY_PORT", "not-a-port"),
            ("BLOOM_INTEGRATION_MACHINE_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_BROKER_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_SIGNER_BIN", "/usr/bin/true"),
        ],
        directory.path(),
    );
    assert!(!rejected.status.success());
    assert!(
        stderr(&rejected).contains("BLOOM_TRIAD_DEV_CEREMONY_PORT")
            && stderr(&rejected).contains("1 through 65535"),
        "{}",
        stderr(&rejected)
    );

    // A malformed flag wins over a well-formed environment value.
    let directory = tempfile::tempdir().unwrap();
    let rejected = launch(
        &launcher_path,
        &["--ceremony-port", "bogus"],
        &[
            ("BLOOM_TRIAD_DEV_CEREMONY_PORT", "28735"),
            ("BLOOM_INTEGRATION_MACHINE_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_BROKER_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_SIGNER_BIN", "/usr/bin/true"),
        ],
        directory.path(),
    );
    assert!(!rejected.status.success());
    assert!(
        stderr(&rejected).contains("1 through 65535"),
        "{}",
        stderr(&rejected)
    );

    // With every binary supplied, a valid port passes sibling discovery even
    // when no sibling checkout exists. Copy the launcher to an isolated
    // directory so `../bloom-broker` and `../bloom-signer` cannot resolve.
    // The run proceeds past validation and discovery to config staging,
    // which fails there on the missing packaging templates: that later
    // checkpoint proves the earlier stages passed instead of merely
    // asserting which error did not appear.
    let directory = tempfile::tempdir().unwrap();
    let isolated = directory.path().join("isolated");
    fs::create_dir_all(&isolated).unwrap();
    let isolated_launcher = isolated.join("triad-dev-launch.sh");
    fs::copy(&launcher_path, &isolated_launcher).unwrap();
    fs::set_permissions(&isolated_launcher, fs::Permissions::from_mode(0o755)).unwrap();
    for extra in [
        vec!["--ceremony-port", "28735"],
        // Zero-padded input selects the same port.
        vec!["--ceremony-port", "0028735"],
    ] {
        let attempted = launch(&isolated_launcher, &extra, &overrides, &isolated);
        assert!(!attempted.status.success(), "extra args: {extra:?}");
        assert!(
            stderr(&attempted).contains("edge-manifest.json.in")
                && !stderr(&attempted).contains("sibling repository"),
            "extra args {extra:?}: {}",
            stderr(&attempted)
        );
    }

    // A valid flag wins over a malformed environment value and reaches the
    // same staging checkpoint.
    let directory = tempfile::tempdir().unwrap();
    let flag_wins = launch(
        &isolated_launcher,
        &["--ceremony-port", "28735"],
        &[
            ("BLOOM_TRIAD_DEV_CEREMONY_PORT", "bogus"),
            ("BLOOM_INTEGRATION_MACHINE_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_BROKER_BIN", "/usr/bin/true"),
            ("BLOOM_INTEGRATION_SIGNER_BIN", "/usr/bin/true"),
        ],
        directory.path(),
    );
    assert!(!flag_wins.status.success());
    assert!(
        stderr(&flag_wins).contains("edge-manifest.json.in")
            && !stderr(&flag_wins).contains("1 through 65535"),
        "{}",
        stderr(&flag_wins)
    );

    // The hosted-relay upstream port shares the ceremony port's parsing and
    // must never equal the selected ceremony port, whichever source set it.
    for (extra, envs) in [
        (vec!["--remote-upstream-port", "bogus"], vec![]),
        (vec!["--remote-upstream-port", "0"], vec![]),
        (vec!["--remote-upstream-port", "65536"], vec![]),
        (
            vec!["--remote-upstream-port", "18446744073709570350"],
            vec![],
        ),
        (
            vec![],
            vec![("BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT", "bogus")],
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let envs = overrides.iter().copied().chain(envs).collect::<Vec<_>>();
        let rejected = launch(&isolated_launcher, &extra, &envs, directory.path());
        assert!(!rejected.status.success(), "extra args: {extra:?}");
        assert!(
            stderr(&rejected).contains("--remote-upstream-port")
                && stderr(&rejected).contains("1 through 65535"),
            "extra args {extra:?}: {}",
            stderr(&rejected)
        );
    }
    for (extra, envs) in [
        (
            vec![
                "--ceremony-port",
                "28735",
                "--remote-upstream-port",
                "28735",
            ],
            vec![],
        ),
        (
            vec!["--ceremony-port", "28735"],
            vec![("BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT", "028735")],
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let envs = overrides.iter().copied().chain(envs).collect::<Vec<_>>();
        let rejected = launch(&isolated_launcher, &extra, &envs, directory.path());
        assert!(!rejected.status.success(), "extra args: {extra:?}");
        assert!(
            stderr(&rejected).contains("must differ from the ceremony port"),
            "extra args {extra:?}: {}",
            stderr(&rejected)
        );
    }
    // A valid distinct upstream reaches the same staging checkpoint, and a
    // valid flag wins over a malformed environment value.
    let directory = tempfile::tempdir().unwrap();
    let envs = overrides
        .iter()
        .copied()
        .chain([("BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT", "bogus")])
        .collect::<Vec<_>>();
    let attempted = launch(
        &isolated_launcher,
        &[
            "--ceremony-port",
            "28735",
            "--remote-upstream-port",
            "38735",
        ],
        &envs,
        directory.path(),
    );
    assert!(!attempted.status.success());
    assert!(
        stderr(&attempted).contains("edge-manifest.json.in")
            && !stderr(&attempted).contains("1 through 65535"),
        "{}",
        stderr(&attempted)
    );

    // Without overrides the sibling requirement still applies once a valid
    // port passes validation.
    let directory = tempfile::tempdir().unwrap();
    let missing = launch(
        &isolated_launcher,
        &["--ceremony-port", "28735"],
        &[],
        directory.path(),
    );
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("sibling repository"),
        "{}",
        stderr(&missing)
    );
}

#[test]
fn triad_developer_launcher_writes_remote_upstream_port_into_broker_config() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(launcher.contains("--argjson remote_upstream_port \"$remote_upstream_port\""));
    assert!(launcher.contains(".remote_upstream_port = $remote_upstream_port |"));
    assert!(launcher.contains(
        "printf 'export BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT=%q\\n' \"$remote_upstream_port\""
    ));
    // The custody pair keeps the installed upstream; other candidates derive
    // a distinct one so adjacent ceremony ports never share an upstream.
    assert!(
        launcher
            .contains("elif [ \"$ceremony_port\" -eq 18734 ]; then\n  remote_upstream_port=18735")
    );
    assert!(launcher.contains("remote_upstream_port=\"$((ceremony_port + 10000))\""));
}

#[test]
fn triad_developer_launcher_exports_debug_machine_on_path() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(launcher.contains("bloom_bin_dir=\"$(cd \"$(dirname \"$bloom_bin\")\" && pwd -P)\""));
    assert!(launcher.contains("printf 'export PATH=%q:\"$PATH\"\\n' \"$bloom_bin_dir\""));
}

#[test]
fn triad_developer_launcher_owns_only_its_service_processes() {
    let launcher = fs::read_to_string(workspace().join("scripts/triad-dev-launch.sh")).unwrap();

    assert!(launcher.contains("trap cleanup EXIT INT TERM HUP"));
    assert!(launcher.contains("trap '' INT TERM HUP"));
    assert!(
        launcher.contains(
            "for pid in \"$checkout_pid\" \"$machine_pid\" \"$broker_pid\" \"$signer_pid\" \"$session_pid\""
        )
    );
    assert!(launcher.contains("rm -f -- \"$ready_file\""));
    assert!(launcher.contains("rm -f -- \"$machine_socket\""));
    assert!(launcher.contains("die \"$label exited while supervising triad services\""));
}

#[test]
fn serve_starts_audited_projection_refresh_after_fallible_setup() {
    let source = fs::read_to_string(workspace().join("crates/bloom/src/main.rs")).unwrap();
    let serve_start = source
        .find("\n        Cmd::Serve {\n            endpoint,")
        .expect("serve command arm");
    let serve = &source[serve_start..];
    let mount = serve.find("let mount_handle =").unwrap();
    let endpoint = serve
        .find("let endpoint = resolve_server_endpoint")
        .unwrap();
    let server = serve.find("let server = IpcServer::new").unwrap();
    let background = serve.find("d.spawn_background_tasks()").unwrap();

    assert!(
        mount < background && endpoint < background && server < background,
        "audited background refresh must start only after fallible serve setup succeeds"
    );
}

#[test]
fn production_release_rejects_machine_audit_test_features() {
    let gate = fs::read_to_string(workspace().join("packaging/triad/release.sh"))
        .expect("read release entrypoint");
    let bundle = fs::read_to_string(workspace().join("packaging/triad/release/build-bundle.sh"))
        .expect("read bundle builder");
    for forbidden in ["unsigned-audit-test-seam", "audit-test-seam"] {
        assert!(gate.contains(forbidden));
        assert!(bundle.contains(forbidden));
    }
    assert!(gate.contains("forbidden production Machine feature resolved"));
    assert!(gate.contains("cargo tree"));
    assert!(gate.contains("-e normal,build,features"));
}

#[test]
fn release_bundle_rejects_legacy_machine_authority_files() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::create_dir_all(staging.join("machine/state/auth")).unwrap();
    fs::write(
        staging.join("machine/state/auth/auth.sqlite"),
        b"legacy authority",
    )
    .unwrap();

    let rejected = build(
        &staging,
        &directory.path().join("rejected.tar.gz"),
        &directory.path().join("unused-key"),
    );
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains(
            "forbidden production Machine artifact legacy authority file: machine/state/auth/auth.sqlite"
        ),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

#[test]
fn release_bundle_rejects_legacy_machine_authority_symbols_or_strings() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::write(
        staging.join("bin/bloom"),
        b"#!/bin/sh\n# KeystorePetalHost\necho bloom 0.1.3\n",
    )
    .unwrap();

    let rejected = build(
        &staging,
        &directory.path().join("rejected.tar.gz"),
        &directory.path().join("unused-key"),
    );
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("forbidden production Machine artifact marker: KeystorePetalHost"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

#[test]
fn release_bundle_allows_signer_authority_but_rejects_machine_owned_authority() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::write(
        staging.join("bin/bloom-signer"),
        b"#!/bin/sh\n# PrivateKeySigner is conforming Signer authority\necho bloom-signer 0.1.0\n",
    )
    .unwrap();
    let key = directory.path().join("release-key");
    generate_ed25519_key(&key);
    let allowed = build(&staging, &directory.path().join("allowed.tar.gz"), &key);
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    fs::create_dir_all(staging.join("machine/plugins")).unwrap();
    fs::write(
        staging.join("machine/plugins/authority.txt"),
        b"KeystorePetalHost\n",
    )
    .unwrap();
    let rejected = build(
        &staging,
        &directory.path().join("rejected-machine.tar.gz"),
        &key,
    );
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("forbidden production Machine artifact marker: KeystorePetalHost"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

#[test]
fn installed_acceptance_runs_the_packaged_machine_runtime_negative() {
    let w0 = workspace().join("tests/conformance/macos-unix-principals");
    let acceptance = fs::read_to_string(w0.join("run-installed-acceptance.sh")).unwrap();
    assert!(acceptance.contains("source cleanliness inspection failed"));
    assert!(acceptance.contains("if ! tracked_status=\"$("));
    assert!(acceptance.contains("run-packaged-machine-negative.sh"));
    assert!(
        acceptance.contains("installed payload unexpectedly has an alternate Machine executable")
    );

    let negative = fs::read_to_string(w0.join("run-packaged-machine-negative.sh")).unwrap();
    assert!(
        !negative.contains("ipc call write"),
        "MA-05 authority negatives must be driven only through the kernel mount"
    );
    for required in [
        "serve",
        "hostile-unix-listener",
        "BLOOM_BROKER_SOCKET",
        "default_chain = \"anvil\"",
        "[chains.anvil]",
        "rpc_urls = [",
        "$rpc_port",
        "BLOOM_MA05_LEGACY_AUTHORITY_POISON",
        "legacy-before.manifest",
        "/usr/bin/fs_usage -w -f pathname >",
        "bloom\\.[0-9]+",
        "machine.effect.intent",
        "machine.effect.result",
        "payload_sha256",
        "result_details.get(\"outcome\") == \"error\"",
        "audit status",
        "bloom-broker-debug-driver",
        "wallet_id=\"$(jq -r '.wallet_id // empty'",
        "[[ \"$wallet_id\" == \"ma05-cached\" ]]",
        "wallet projection \"$wallet_id\"",
        "wallet commit-policy",
        "authenticated-projection-cache.json",
        "chown \"$login_uid\" \"$runtime/machine\"",
        "machine_socket=\"$clean_home/run/bloom.sock\"",
        "system/com.bloom.signer.$login_uid",
        "/private/var/run/bloom/$login_uid/broker-signer/signer.sock",
        "launchctl bootout \"$signer_label\"",
        "launchctl bootstrap system \"$signer_plist\"",
        "signer_socket_dir_owner=\"$(stat -f '%u'",
        "signer_socket_dir_group=\"$(stat -f '%g'",
        "signer_socket_dir_mode=\"$(stat -f '%Lp'",
        "chmod 0711 \"$signer_socket_dir\"",
        "chown \"$signer_socket_dir_owner:$signer_socket_dir_group\"",
        "chmod \"$signer_socket_dir_mode\" \"$signer_socket_dir\"",
        "packaged production Machine service",
        "packaged Machine runtime negative failed at line",
        "lsof -nP -a -p",
        "-name auth",
        "-name auth.sqlite",
        "$clean_home/auth",
        "$clean_home/auth/challenges",
        "$clean_home/auth/grants",
        "for root in \"${legacy_poison_roots[@]}\"",
        "policy-session",
        "signer-cache",
        "did not preserve cached reads through its kernel mount",
        "did not expose a completed mounted simulation",
        "simulation did not return the deterministic fixture result",
        "did not identify the unavailable authenticated Broker edge",
        "accessed, migrated, or changed poisoned legacy authority state",
        "attempted to access poisoned legacy authority root",
        "connected directly to the hostile Signer sentinel",
    ] {
        assert!(
            negative.contains(required),
            "packaged runtime negative omits {required}"
        );
    }
    assert_eq!(
        negative.matches("ma05-cached").count(),
        2,
        "the requested wallet ID must be asserted at both registration input and Signer result"
    );
}

#[test]
fn tart_conformance_consumes_candidate_and_verified_source_bundles() {
    let w0 = workspace().join("tests/conformance/macos-unix-principals");
    let source = fs::read_to_string(w0.join("tart-run-guest.sh")).unwrap();
    assert!(source.contains("git clone --quiet \"$bundle\" \"$temporary\""));
    assert!(source.contains("git -C \"$temporary\" fsck --no-dangling"));
    assert!(source.contains("[[ ! -L \"$local_source_root\" ]]"));
    assert!(source.contains("for replacement_path in \"$temporary\" \"$target\""));
    assert!(!source.contains("readonly main_root=\"$shared_root/bloom\""));

    let runner = fs::read_to_string(w0.join("run-tart-local.sh")).unwrap();
    assert!(runner.contains("CANDIDATE_ARCHIVE"));
    assert!(runner.contains("verify-bundle.sh"));
    assert!(!runner.contains("tart-build-guest.sh"));
    assert!(!runner.contains("building W0 candidate"));
    assert!(runner.contains("git -C \"$repository_root\" bundle create"));
    assert!(runner.contains("git -C \"$repository_root\" bundle verify \"$temporary\""));
    assert!(runner.contains("git -C \"$repository_root\" bundle list-heads \"$temporary\""));
    assert!(runner.contains("$bundled_revision\" != \"$revision"));
    assert!(runner.contains("--dir=\"output:$local_output_root\""));
    assert!(!runner.contains("--dir=\"bloom:$main_root:ro\""));
    assert!(runner.contains("sleep 60"));
    assert!(runner.contains("if printf '%s\\n'"));
    assert!(runner.contains("'set -e'"));
    assert!(runner.contains("for _fork_probe in {1..200}"));
    assert!(runner.contains("\"admin@$guest_ip\" /bin/bash -s"));
    assert!(!runner.contains("/bin/bash -c"));

    let execution = fs::read_to_string(w0.join("tart-run-guest.sh")).unwrap();
    assert!(
        execution.contains("readonly local_source_root=\"$HOME/Library/Caches/bloom-w0-sources\"")
    );
    assert!(!execution.contains("readonly main_root=\"$shared_root/bloom\""));

    let acceptance = fs::read_to_string(w0.join("run-installed-acceptance.sh")).unwrap();
    assert_eq!(
        acceptance
            .matches("assert_source \"$main_root\" BLOOM_MACHINE_SHA")
            .count(),
        2,
        "installed acceptance must prove exact Machine source before and after tests"
    );
    assert_eq!(
        acceptance
            .matches("assert_source \"$broker_root\" BLOOM_BROKER_SHA")
            .count(),
        2,
        "installed acceptance must prove exact Broker source before and after tests"
    );
    assert_eq!(
        acceptance
            .matches("assert_source \"$signer_root\" BLOOM_SIGNER_SHA")
            .count(),
        2,
        "installed acceptance must prove exact Signer source before and after tests"
    );
}

fn macos_subject(payload: &Path) -> std::process::Output {
    Command::new(release_script("macos-conformance-subject.sh"))
        .arg(payload)
        .output()
        .unwrap()
}

fn stage_macos_install(installer: &Path, root: &Path, payload: &Path) -> std::process::Output {
    stage_macos_install_digest(installer, root, payload, &"11".repeat(32))
}

fn stage_macos_install_digest(
    installer: &Path,
    root: &Path,
    payload: &Path,
    digest: &str,
) -> std::process::Output {
    Command::new(installer)
        .args(["install"])
        .arg(root)
        .args(["501", "alice"])
        .arg(payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_MACOS_BROKER_UID", "250501")
        .env("BLOOM_MACOS_SIGNER_UID", "250502")
        .env("BLOOM_MACOS_BROKER_GID", "260499")
        .env("BLOOM_MACOS_SIGNER_GID", "260500")
        .env("BLOOM_MACOS_MACHINE_BROKER_GID", "260501")
        .env("BLOOM_MACOS_BROKER_SIGNER_GID", "260502")
        .env("BLOOM_MACOS_REVOKE_GID", "260503")
        .env("BLOOM_MACOS_LOG_GID", "260504")
        .env("BLOOM_RELEASE_DIGEST", digest)
        .env("BLOOM_HEALTH_TIMEOUT_SECONDS", "2")
        .output()
        .unwrap()
}

#[test]
fn acceptance_rerun_is_bound_to_the_verified_bundle_when_present() {
    let Some(bundle) = std::env::var_os("BLOOM_ACCEPTANCE_BUNDLE_ROOT") else {
        return;
    };
    let bundle = PathBuf::from(bundle);
    let expected_claim = if std::env::var("BLOOM_ALLOW_TEST_UNCLAIMED").as_deref() == Ok("true") {
        "test-unclaimed"
    } else if std::env::var("BLOOM_ALLOW_MACOS_UNIX_W0").as_deref() == Ok("true") {
        "macos-unix-principals-w0"
    } else if cfg!(target_os = "macos") {
        "macos-unix-principals"
    } else {
        "linux"
    };
    assert_eq!(
        fs::read_to_string(bundle.join("PLATFORM_CLAIM"))
            .unwrap()
            .trim(),
        expected_claim
    );
    for (binary, expected_version) in [
        ("bloom", format!("bloom {}", env!("CARGO_PKG_VERSION"))),
        ("bloom-broker", "bloom-broker 0.1.0".to_owned()),
        ("bloom-signer", "bloom-signer 0.1.0".to_owned()),
    ] {
        let output = Command::new(bundle.join("bin").join(binary))
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.lines().next().unwrap_or_default(), expected_version);
    }
}

#[test]
fn triad_bundle_is_reproducible_signed_and_self_verifying() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    let key = directory.path().join("release-key.pem");
    generate_ed25519_key(&key);
    let first = directory.path().join("first.tar.gz");
    let second = directory.path().join("second.tar.gz");
    let first_build = build(&staging, &first, &key);
    assert!(
        first_build.status.success(),
        "{}",
        String::from_utf8_lossy(&first_build.stderr)
    );
    let second_build = build(&staging, &second, &key);
    assert!(
        second_build.status.success(),
        "{}",
        String::from_utf8_lossy(&second_build.stderr)
    );
    assert_eq!(fs::read(&first).unwrap(), fs::read(&second).unwrap());

    for name in [
        "control-ca.pem",
        "receipt-public-keys.hex",
        "superseded-pins",
    ] {
        let packaged = Command::new("tar")
            .arg("-xOzf")
            .arg(&first)
            .arg(format!("bloom-triad/installer/relay/{name}"))
            .output()
            .unwrap();
        assert!(packaged.status.success());
        assert_eq!(
            packaged.stdout,
            fs::read(workspace().join("packaging/triad/relay").join(name)).unwrap()
        );
    }

    let compatibility = Command::new("tar")
        .args(["-xOzf"])
        .arg(&first)
        .arg("bloom-triad/compatibility-v1.toml")
        .output()
        .unwrap();
    assert!(compatibility.status.success());
    let compatibility = String::from_utf8(compatibility.stdout).unwrap();
    assert!(compatibility.contains(&format!("broker_commit = \"{}\"", "22".repeat(20))));
    assert!(compatibility.contains(&format!("signer_commit = \"{}\"", "33".repeat(20))));

    let checksum = PathBuf::from(format!("{}.sha256", first.display()));
    let signature = PathBuf::from(format!("{}.sig", first.display()));
    let public_key = PathBuf::from(format!("{}.pub", first.display()));
    let verified = Command::new(release_script("verify-bundle.sh"))
        .args([
            first.as_os_str(),
            checksum.as_os_str(),
            signature.as_os_str(),
            public_key.as_os_str(),
        ])
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );

    // The verifier shipped inside the bundle checks the record against the
    // reviewed copy packaged beside it, so offline verification works too.
    let extracted = directory.path().join("extracted");
    fs::create_dir_all(&extracted).unwrap();
    assert!(
        Command::new("tar")
            .arg("-xzf")
            .arg(&first)
            .arg("-C")
            .arg(&extracted)
            .status()
            .unwrap()
            .success()
    );
    let packaged_verifier = extracted.join("bloom-triad/installer/release/verify-bundle.sh");
    let verify_with = |verifier: &Path, bundle: &Path| {
        let checksum = PathBuf::from(format!("{}.sha256", bundle.display()));
        let signature = PathBuf::from(format!("{}.sig", bundle.display()));
        let public_key = PathBuf::from(format!("{}.pub", bundle.display()));
        Command::new(verifier)
            .args([
                bundle.as_os_str(),
                checksum.as_os_str(),
                signature.as_os_str(),
                public_key.as_os_str(),
            ])
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap()
    };
    let packaged = verify_with(&packaged_verifier, &first);
    assert!(
        packaged.status.success(),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );

    // A correctly signed bundle whose record departs from the reviewed one
    // (here a lowered Broker downgrade floor) fails both verifiers.
    let tampered = directory.path().join("tampered.tar.gz");
    let tampered_build = build_with_record(&staging, &tampered, &key, |record| {
        let tampered = record.replacen(
            "[state.broker]\ncurrent = 3\ndowngrade_floor = 3",
            "[state.broker]\ncurrent = 3\ndowngrade_floor = 2",
            1,
        );
        assert_ne!(
            tampered, record,
            "Broker downgrade-floor mutation did not apply"
        );
        tampered
    });
    assert!(
        tampered_build.status.success(),
        "{}",
        String::from_utf8_lossy(&tampered_build.stderr)
    );
    for verifier in [
        release_script("verify-bundle.sh"),
        packaged_verifier.clone(),
    ] {
        let refused = verify_with(&verifier, &tampered);
        assert!(
            !refused.status.success(),
            "{} accepted a tampered record",
            verifier.display()
        );
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("bundle compatibility differs from the reviewed compatibility-v1.toml"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
    }

    let wrong_namespace = Command::new(release_script("ssh-ed25519-verify.sh"))
        .arg(&public_key)
        .arg("bloom-release-payload-v1")
        .arg(&checksum)
        .arg(&signature)
        .output()
        .unwrap();
    assert!(
        !wrong_namespace.status.success(),
        "an archive signature must not verify in the payload namespace"
    );
}

#[test]
fn macos_conformance_subject_excludes_only_the_claim_and_signature_envelope() {
    let directory = tempfile::tempdir().unwrap();
    let payload = directory.path().join("payload");
    fs::create_dir_all(payload.join("installer/macos")).unwrap();
    fs::write(payload.join("bin"), b"machine-broker-signer").unwrap();
    fs::write(payload.join("installer/macos/profile"), b"uid-boundary").unwrap();
    fs::write(
        payload.join("PLATFORM_CLAIM"),
        b"macos-unix-principals-w0\n",
    )
    .unwrap();
    let baseline = macos_subject(&payload);
    assert!(
        baseline.status.success(),
        "{}",
        String::from_utf8_lossy(&baseline.stderr)
    );
    let baseline = String::from_utf8(baseline.stdout).unwrap();

    for (name, bytes) in [
        ("PLATFORM_CLAIM", b"macos-unix-principals\n".as_slice()),
        ("MACOS_CONFORMANCE_REPORT.json", b"report".as_slice()),
        ("MACOS_CONFORMANCE_REPORT.sig", b"signature".as_slice()),
        ("MACOS_CONFORMANCE_REPORT.pub", b"public-key".as_slice()),
        ("RELEASE_PUBLIC_KEY.pem", b"release-key".as_slice()),
        ("RELEASE_SIGNATURE", b"release-signature".as_slice()),
        ("SHA256SUMS", b"release-manifest".as_slice()),
    ] {
        fs::write(payload.join(name), bytes).unwrap();
    }
    let envelope_changed = macos_subject(&payload);
    assert!(envelope_changed.status.success());
    assert_eq!(
        baseline,
        String::from_utf8(envelope_changed.stdout).unwrap()
    );

    fs::write(payload.join("installer/macos/profile"), b"changed-boundary").unwrap();
    let security_input_changed = macos_subject(&payload);
    assert!(security_input_changed.status.success());
    assert_ne!(
        baseline,
        String::from_utf8(security_input_changed.stdout).unwrap()
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("profile", payload.join("installer/macos/substitution"))
            .unwrap();
        let substituted = macos_subject(&payload);
        assert!(!substituted.status.success());
        assert!(String::from_utf8_lossy(&substituted.stderr).contains("contains a symlink"));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_production_conformance_report_is_signed_complete_and_subject_bound() {
    let directory = tempfile::tempdir().unwrap();
    let payload = directory.path().join("payload");
    fs::create_dir_all(payload.join("installer/release")).unwrap();
    fs::write(payload.join("security-input"), b"exact-tested-content").unwrap();
    fs::write(
        payload.join("SOURCE_REVISIONS"),
        b"BLOOM_BROKER_SHA=2222222\nBLOOM_MACHINE_SHA=1111111\nBLOOM_SIGNER_SHA=3333333\n",
    )
    .unwrap();
    for script in [
        "macos-conformance-subject.sh",
        "sign-macos-conformance-report.sh",
        "verify-macos-conformance.sh",
    ] {
        let destination = payload.join("installer/release").join(script);
        fs::copy(release_script(script), &destination).unwrap();
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let subject = macos_subject(&payload);
    assert!(subject.status.success());
    let subject = String::from_utf8(subject.stdout).unwrap();
    let private_key = directory.path().join("conformance.pem");
    let public_key = payload.join("MACOS_CONFORMANCE_REPORT.pub");
    let evidence = directory.path().join("evidence");
    fs::create_dir(&evidence).unwrap();
    for criterion in [
        "mui_01",
        "mui_02",
        "mui_03",
        "mui_04",
        "mui_05",
        "mui_06",
        "mui_07",
        "mui_08",
        "mui_09",
        "mui_10",
        "mui_11",
        "mui_12",
        "installed_ac_01_35",
        "negative_access",
    ] {
        fs::write(evidence.join(format!("{criterion}.pass")), &subject).unwrap();
    }
    generate_ed25519_key(&private_key);
    let missing = Command::new(release_script("sign-macos-conformance-report.sh"))
        .arg(&payload)
        .arg("44".repeat(32))
        .args(["2026-07-30T12:00:00Z", "25G86", "arm64", "w0-test-report"])
        .arg(&evidence)
        .arg(&private_key)
        .arg(&payload)
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("two_login_lifecycle"));
    fs::write(evidence.join("two_login_lifecycle.pass"), &subject).unwrap();
    let signed = Command::new(release_script("sign-macos-conformance-report.sh"))
        .arg(&payload)
        .arg("44".repeat(32))
        .args(["2026-07-30T12:00:00Z", "25G86", "arm64", "w0-test-report"])
        .arg(&evidence)
        .arg(&private_key)
        .arg(&payload)
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let key_digest = Command::new("shasum")
        .args(["-a", "256"])
        .arg(&public_key)
        .output()
        .unwrap();
    assert!(key_digest.status.success());
    let key_digest = String::from_utf8(key_digest.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let verified = Command::new(release_script("verify-macos-conformance.sh"))
        .arg(&payload)
        .arg(&key_digest)
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );

    fs::write(payload.join("security-input"), b"post-test-change").unwrap();
    let changed = Command::new(release_script("verify-macos-conformance.sh"))
        .arg(&payload)
        .arg(&key_digest)
        .output()
        .unwrap();
    assert!(!changed.status.success());
    assert!(
        String::from_utf8_lossy(&changed.stderr).contains("does not bind this release subject")
    );
}

#[test]
fn release_scan_rejects_debug_or_accepting_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::write(
        staging.join("bin/bloom-broker"),
        b"bloom-broker-debug-driver",
    )
    .unwrap();
    let key = directory.path().join("release-key.pem");
    generate_ed25519_key(&key);
    let built = build(&staging, &directory.path().join("forbidden.tar.gz"), &key);
    assert!(!built.status.success());
    assert!(String::from_utf8_lossy(&built.stderr).contains("forbidden production artifact"));
}

#[test]
fn release_scan_rejects_ma08_secret_artifact_probe() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::write(
        staging.join("bin/bloom-machine"),
        b"assert-machine-secret-confinement",
    )
    .unwrap();
    let built = build(
        &staging,
        &directory.path().join("forbidden-ma08-probe.tar.gz"),
        &directory.path().join("unused-key"),
    );
    assert!(!built.status.success());
    assert!(
        String::from_utf8_lossy(&built.stderr)
            .contains("forbidden production artifact marker: assert-machine-secret-confinement")
    );
}

#[test]
fn release_scan_rejects_empty_debug_artifacts_globally() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::create_dir_all(staging.join("signer/tools")).unwrap();
    fs::write(staging.join("signer/tools/bloom-broker-debug-driver"), b"").unwrap();
    let built = build(
        &staging,
        &directory.path().join("forbidden.tar.gz"),
        &directory.path().join("unused-key"),
    );
    assert!(!built.status.success());
    assert!(
        String::from_utf8_lossy(&built.stderr).contains(
            "forbidden production debug/test artifact: signer/tools/bloom-broker-debug-driver"
        ),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
}

#[test]
fn bundle_rejects_a_service_outside_the_current_only_matrix() {
    let directory = tempfile::tempdir().unwrap();
    let staging = make_staging(directory.path());
    fs::write(
        staging.join("bin/bloom-signer"),
        b"#!/bin/sh\necho bloom-signer 0.0.9\n",
    )
    .unwrap();
    let key = directory.path().join("release-key.pem");
    generate_ed25519_key(&key);
    let built = build(&staging, &directory.path().join("old-signer.tar.gz"), &key);
    assert!(!built.status.success());
    assert!(String::from_utf8_lossy(&built.stderr).contains("compatibility matrix"));

    let staging = make_staging(&directory.path().join("migration-skew"));
    fs::write(
        staging.join("bin/bloom-signer-migrate"),
        b"#!/bin/sh\necho bloom-signer-migrate 0.0.9\n",
    )
    .unwrap();
    let built = build(
        &staging,
        &directory.path().join("old-migration-tool.tar.gz"),
        &key,
    );
    assert!(!built.status.success());
    assert!(String::from_utf8_lossy(&built.stderr).contains("compatibility matrix"));
}

#[test]
fn linux_installer_upgrade_rotation_and_confirmed_uninstall_are_staged_safely() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let release_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let installer = release_script("install-linux.sh");
    let install = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let broker_unit =
        fs::read_to_string(root.join("usr/lib/systemd/system/bloom-broker@.service")).unwrap();
    assert!(broker_unit.contains("ExecStart=/usr/libexec/bloom/current/bloom-broker"));
    assert!(!broker_unit.contains("@BLOOM_"));
    let sysusers = fs::read_to_string(root.join("usr/lib/sysusers.d/bloom-1000.conf")).unwrap();
    assert!(sysusers.contains("bloom-broker-1000"));
    assert!(sysusers.contains("alice"));
    let tmpfiles = fs::read_to_string(root.join("usr/lib/tmpfiles.d/bloom-1000.conf")).unwrap();
    assert!(tmpfiles.contains("/var/lib/bloom/1000/machine 0700 1000 1000"));
    assert!(!tmpfiles.contains("@LOGIN_"));
    let machine_unit =
        fs::read_to_string(root.join("usr/lib/systemd/user/bloom-machine.service")).unwrap();
    assert!(machine_unit.contains("ExecStart=/usr/bin/bloom serve --mount %h/bloom"));
    let nfs_port = installed_nfs_port(&root, "1000");
    let fstab = fs::read_to_string(root.join("etc/fstab")).unwrap();
    assert!(fstab.contains(&format!(
        "127.0.0.1:/ /home/alice/bloom nfs4 noauto,user,nosuid,nodev,noexec,actimeo=0,sync,vers=4.1,proto=tcp,port={nfs_port},rsize=65536,wsize=65536,timeo=10 0 0 # x-bloom.login-uid=1000"
    )));
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/1000/machine.env")).unwrap(),
        format!(
            "BLOOM_NFS_LISTEN=127.0.0.1:{nfs_port}\nBLOOM_RELEASE_DIGEST={}\nBLOOM_CHECKOUT_SOCKET=/run/bloom/1000/checkout/rpc/checkout.sock\nBLOOM_CHECKOUT_UID=65533\n",
            release_digest
        )
    );
    assert!(root.join("home/alice/bloom").is_dir());
    assert_eq!(
        fs::metadata(root.join("home/alice/bloom"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(root.join("etc/bloom/1000/signer/config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::write(payload.join("bin/bloom-broker"), b"upgraded-broker").unwrap();
    fs::write(payload.join("SHA256SUMS"), b"upgraded payload\n").unwrap();
    assert!(
        Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args(["1000", "alice"])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        fs::read(root.join("usr/libexec/bloom/current/bloom-broker")).unwrap(),
        b"upgraded-broker"
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/fstab"))
            .unwrap()
            .matches("x-bloom.login-uid=1000")
            .count(),
        1
    );

    let custody = root.join("var/lib/bloom/1000/signer/wallet-custody");
    fs::create_dir_all(custody.parent().unwrap()).unwrap();
    fs::write(&custody, b"retain me").unwrap();
    fs::write(
        root.join("etc/bloom/enrollments/2000.json"),
        b"{\"state\":\"active\"}",
    )
    .unwrap();
    assert!(
        Command::new(&installer)
            .args(["uninstall", "--retain-custody"])
            .arg(&root)
            .arg("1000")
            .status()
            .unwrap()
            .success()
    );
    assert!(root.join("etc/bloom/1000/edge-manifest.json").is_file());
    assert_eq!(fs::read(&custody).unwrap(), b"retain me");
    assert!(!root.join("etc/bloom/enrollments/1000.json").exists());
    assert!(root.join("etc/bloom/retained/1000.json").is_file());
    assert!(root.join("usr/bin/bloom").is_file());
    assert!(
        !fs::read_to_string(root.join("etc/fstab"))
            .unwrap()
            .contains("x-bloom.login-uid=1000")
    );

    fs::remove_file(root.join("etc/bloom/enrollments/2000.json")).unwrap();
    assert!(
        Command::new(&installer)
            .args(["uninstall", "--retain-custody"])
            .arg(&root)
            .arg("1000")
            .status()
            .unwrap()
            .success()
    );
    assert!(!root.join("usr/bin/bloom").exists());
    assert!(root.join("usr/bin/bloom-uninstall").is_file());
    assert!(
        root.join("usr/libexec/bloom/bloom-linux-maintenance")
            .is_file()
    );
    for service in ["broker", "signer"] {
        assert!(
            !root
                .join(format!("usr/lib/systemd/system/bloom-{service}@.service"))
                .exists()
        );
    }

    assert!(
        Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args(["1000", "alice"])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(&custody).unwrap(), b"retain me");
    assert!(root.join("etc/bloom/enrollments/1000.json").is_file());
    assert!(!root.join("etc/bloom/retained/1000.json").exists());
    assert!(root.join("usr/bin/bloom").is_file());
    for service in ["broker", "signer"] {
        assert!(
            root.join(format!("usr/lib/systemd/system/bloom-{service}@.service"))
                .is_file()
        );
    }
    assert!(
        fs::read_to_string(root.join("etc/fstab"))
            .unwrap()
            .contains("x-bloom.login-uid=1000")
    );

    fs::write(
        payload.join("config/broker-identity.json"),
        b"{\"changed\":true}",
    )
    .unwrap();
    let changed_identity = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(changed_identity.status.success());
    assert_eq!(
        fs::read(root.join("etc/bloom/1000/broker/identity.json")).unwrap(),
        b"{}"
    );
    fs::write(payload.join("config/broker-identity.json"), b"{}").unwrap();

    let payload_manifest = fs::read(payload.join("config/edge-manifest.json")).unwrap();
    let installed_manifest = fs::read(root.join("etc/bloom/1000/edge-manifest.json")).unwrap();
    fs::write(
        payload.join("config/edge-manifest.json"),
        b"{\"changed\":true}",
    )
    .unwrap();
    let changed_manifest = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(changed_manifest.status.success());
    assert_eq!(
        fs::read(root.join("etc/bloom/1000/edge-manifest.json")).unwrap(),
        installed_manifest
    );
    fs::write(payload.join("config/edge-manifest.json"), payload_manifest).unwrap();

    assert!(
        !Command::new(&installer)
            .args(["uninstall"])
            .arg(&root)
            .args(["1000", "wrong-confirmation"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&installer)
            .args(["uninstall"])
            .arg(&root)
            .args(["1000", "delete-bloom-login-1000"])
            .status()
            .unwrap()
            .success()
    );
    assert!(!root.join("etc/bloom/1000").exists());
    assert!(!root.join("var/lib/bloom/1000").exists());
    assert!(!root.join("usr/bin/bloom-uninstall").exists());
    assert!(
        !root
            .join("usr/libexec/bloom/bloom-linux-maintenance")
            .exists()
    );
    assert!(
        !root
            .join("usr/lib/systemd/system/bloom-signer@1000.service.d")
            .exists()
    );
    assert!(!root.join("usr/libexec/bloom/current/bloom-broker").exists());
    assert!(
        !root
            .join("usr/lib/systemd/user/bloom-machine.service")
            .exists()
    );
    assert!(
        !root
            .join("usr/lib/systemd/system/bloom-checkout@.service")
            .exists()
    );
    assert!(
        !fs::read_to_string(root.join("etc/fstab"))
            .unwrap()
            .contains("x-bloom.login-uid=1000")
    );
}

#[test]
fn linux_installer_rejects_missing_service_configs_before_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let installer = release_script("install-linux.sh");
    assert!(
        Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args(["1000", "alice"])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .status()
            .unwrap()
            .success()
    );
    let installed_binary = root.join("usr/libexec/bloom/current/bloom-broker");
    let installed_binary_before = fs::read(&installed_binary).unwrap();

    for relative in ["broker/config.json", "signer/config.json"] {
        let installed_config = root.join("etc/bloom/1000").join(relative);
        let original = fs::read(&installed_config).unwrap();
        fs::remove_file(&installed_config).unwrap();
        let rejected = Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args(["1000", "alice"])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap();
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("installed Linux enrollment is incomplete")
        );
        assert_eq!(
            fs::read(&installed_binary).unwrap(),
            installed_binary_before
        );
        fs::write(installed_config, original).unwrap();
    }

    let manifest = root.join("etc/bloom/1000/edge-manifest.json");
    let original_manifest = fs::read(&manifest).unwrap();
    fs::remove_file(&manifest).unwrap();
    let missing_manifest = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(!missing_manifest.status.success());
    assert!(
        String::from_utf8_lossy(&missing_manifest.stderr)
            .contains("residual Linux enrollment state exists without a manifest")
    );
    assert_eq!(
        fs::read(&installed_binary).unwrap(),
        installed_binary_before
    );
    fs::write(&manifest, original_manifest).unwrap();

    let state_only_root = directory.path().join("state-only-root");
    let custody = state_only_root.join("var/lib/bloom/2000/signer/custody.db");
    fs::create_dir_all(custody.parent().unwrap()).unwrap();
    fs::write(&custody, b"existing-custody").unwrap();
    let residual_state = Command::new(&installer)
        .args(["install"])
        .arg(&state_only_root)
        .args(["2000", "bob"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(!residual_state.status.success());
    assert!(
        String::from_utf8_lossy(&residual_state.stderr)
            .contains("residual Linux enrollment state exists without a manifest")
    );
    assert_eq!(fs::read(custody).unwrap(), b"existing-custody");
    assert!(!state_only_root.join("etc/bloom/2000").exists());
}

#[test]
fn linux_installer_authenticates_payload_before_mutating_existing_files() {
    let installer_source = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    let snapshot = installer_source.find("cp -R -- \"$payload/.\"").unwrap();
    let verify = installer_source
        .find("verify_release_payload \"$payload\" 0")
        .unwrap();
    let first_mutation = installer_source.find("installed_config_root=").unwrap();
    assert!(snapshot < verify && verify < first_mutation);
    assert!(installer_source.contains("payload contains a symlink or non-regular entry"));
    assert!(!installer_source.contains("$script_dir/linux/"));
    assert!(!installer_source.contains("$script_dir/release/install-linux.sh"));
    for authenticated_input in [
        "$payload/installer/release/install-linux.sh",
        "$payload/installer/linux/sysusers.d/bloom-login.conf.in",
        "$payload/installer/linux/tmpfiles.d/bloom-login.conf.in",
        "$payload/installer/linux/systemd/bloom-broker@.service.in",
        "$payload/installer/linux/systemd/bloom-signer@.service.in",
    ] {
        assert!(installer_source.contains(authenticated_input));
    }

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let private_key = directory.path().join("release-key");
    let pinned_key = directory.path().join("pinned-release-key.pub");
    generate_ed25519_key(&private_key);
    write_ed25519_public_key(&private_key, &pinned_key);
    authenticate_installer_payload(&payload, &private_key);

    let installed_binary = root.join("usr/libexec/bloom/current/bloom-broker");
    fs::create_dir_all(installed_binary.parent().unwrap()).unwrap();
    fs::write(&installed_binary, b"existing-install").unwrap();

    authenticate_installer_payload(&payload, &private_key);
    fs::write(payload.join("bin/bloom-broker"), b"tampered").unwrap();
    let installer = release_script("install-linux.sh");
    let tampered = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_TEST_VERIFY_RELEASE_PAYLOAD", "true")
        .env("BLOOM_RELEASE_PUBLIC_KEY", &pinned_key)
        .output()
        .unwrap();
    assert!(!tampered.status.success());
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("payload file authentication failed")
    );
    assert_eq!(fs::read(&installed_binary).unwrap(), b"existing-install");

    authenticate_installer_payload(&payload, &private_key);
    fs::write(payload.join("RELEASE_SIGNATURE"), b"invalid signature").unwrap();
    let bad_signature = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_TEST_VERIFY_RELEASE_PAYLOAD", "true")
        .env("BLOOM_RELEASE_PUBLIC_KEY", &pinned_key)
        .output()
        .unwrap();
    assert!(!bad_signature.status.success());
    assert!(
        String::from_utf8_lossy(&bad_signature.stderr)
            .contains("payload release signature is invalid")
    );
    assert_eq!(fs::read(&installed_binary).unwrap(), b"existing-install");
}

/// The released Signer is built without AWS KMS support and refuses KMS
/// configuration. The installer must refuse KMS inputs, and a login that
/// already has a KMS enrollment, before it changes anything: an install would
/// leave a Signer that cannot start, and an upgrade would silently discard the
/// enrollment's credentials and network profile.
#[test]
fn linux_installer_refuses_aws_kms_signer_configuration_before_changing_state() {
    fn tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        fn visit(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                let relative = path.strip_prefix(root).unwrap().to_path_buf();
                if path.is_dir() {
                    out.push((relative, Vec::new()));
                    visit(root, &path, out);
                } else {
                    out.push((relative, fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        visit(root, root, &mut out);
        out.sort();
        out
    }

    let directory = tempfile::tempdir().unwrap();
    let payload = make_installer_payload(directory.path());
    let installer = release_script("install-linux.sh");
    let install = |root: &Path| {
        Command::new(&installer)
            .args(["install"])
            .arg(root)
            .args(["1000", "alice"])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap()
    };

    let root = directory.path().join("payload-overlay-root");
    fs::create_dir(&root).unwrap();
    for (overlay, contents) in [
        ("credentials/aws-credentials", &b"[default]\n"[..]),
        (
            "config/aws-kms-ip-allow.conf",
            &b"IPAddressAllow=192.0.2.0/24\n"[..],
        ),
    ] {
        let path = payload.join(overlay);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        let refused = install(&root);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("does not support AWS KMS Signer backends"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
        assert!(tree(&root).is_empty(), "{overlay}: {:?}", tree(&root));
        fs::remove_file(&path).unwrap();
    }

    for enrollment in [
        "etc/bloom/1000/signer/aws-credentials",
        "usr/lib/systemd/system/bloom-signer@1000.service.d/50-aws-kms.conf",
    ] {
        let root = directory.path().join(enrollment.replace('/', "-"));
        let path = root.join(enrollment);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"existing KMS enrollment").unwrap();
        let before = tree(&root);
        let refused = install(&root);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("has an AWS KMS Signer enrollment"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
        assert_eq!(tree(&root), before, "{enrollment}");
    }
}

#[test]
fn linux_installer_uses_ephemeral_checkout_ports_on_install_and_upgrade() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.path().join("release-a"));
    let installer = release_script("install-linux.sh");
    let view_port = |uid: &str| {
        fs::read_to_string(root.join(format!("etc/bloom/{uid}/checkout.env")))
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("BLOOM_CHECKOUT_VIEW_PORT="))
            .unwrap()
            .to_owned()
    };
    // Old installations used a UID-derived port. Reinstall replaces it with
    // zero so a stale recorded port cannot prevent service startup.
    for (uid, user) in [("1000", "alice"), ("9000", "carol"), ("1000", "alice")] {
        let installed = Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args([uid, user])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap();
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
        assert_eq!(view_port(uid), "0");
        if uid == "9000" {
            let env = root.join("etc/bloom/1000/checkout.env");
            let text = fs::read_to_string(&env).unwrap().replace(
                "BLOOM_CHECKOUT_VIEW_PORT=0",
                "BLOOM_CHECKOUT_VIEW_PORT=11000",
            );
            fs::write(env, text).unwrap();
        }
    }
    assert_eq!(view_port("1000"), "0");
    assert_eq!(view_port("9000"), "0");
}

#[test]
fn linux_installer_allocates_distinct_ports_and_rejects_mixed_release_sets() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.path().join("release-a"));
    let release_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let installer = release_script("install-linux.sh");
    for (uid, user) in [("1000", "alice"), ("2000", "bob")] {
        let installed = Command::new(&installer)
            .args(["install"])
            .arg(&root)
            .args([uid, user])
            .arg(&payload)
            .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
            .output()
            .unwrap();
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
    }
    let alice_port = installed_nfs_port(&root, "1000");
    let bob_port = installed_nfs_port(&root, "2000");
    assert_ne!(alice_port, bob_port);
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/1000/machine.env")).unwrap(),
        format!(
            "BLOOM_NFS_LISTEN=127.0.0.1:{alice_port}\nBLOOM_RELEASE_DIGEST={}\n\
             BLOOM_CHECKOUT_SOCKET=/run/bloom/1000/checkout/rpc/checkout.sock\n\
             BLOOM_CHECKOUT_UID=65533\n",
            release_digest
        )
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/2000/machine.env")).unwrap(),
        format!(
            "BLOOM_NFS_LISTEN=127.0.0.1:{bob_port}\nBLOOM_RELEASE_DIGEST={}\n\
             BLOOM_CHECKOUT_SOCKET=/run/bloom/2000/checkout/rpc/checkout.sock\n\
             BLOOM_CHECKOUT_UID=65533\n",
            release_digest
        )
    );
    let fstab = fs::read_to_string(root.join("etc/fstab")).unwrap();
    assert!(
        fstab.contains(&format!("port={alice_port},"))
            && fstab.contains(&format!("port={bob_port},"))
    );
    // Each process binds a free loopback port at runtime.
    for (uid, port) in [("1000", "0"), ("2000", "0")] {
        assert!(
            fs::read_to_string(root.join(format!("etc/bloom/{uid}/checkout.env")))
                .unwrap()
                .contains(&format!("BLOOM_CHECKOUT_VIEW_PORT={port}\n"))
        );
    }
    let checkout_unit =
        fs::read_to_string(root.join("usr/lib/systemd/system/bloom-checkout@.service")).unwrap();
    assert!(checkout_unit.contains("--view-port ${BLOOM_CHECKOUT_VIEW_PORT}"));
    assert!(!checkout_unit.contains("18736"));
    // Unbraced so "--xvfb <path>" becomes two arguments and empty becomes none.
    assert!(checkout_unit.contains(" $BLOOM_CHECKOUT_DISPLAY_ARGS\n"));
    assert!(
        fs::read_to_string(root.join("etc/bloom/1000/checkout.env"))
            .unwrap()
            .contains("BLOOM_CHECKOUT_DISPLAY_ARGS=\n")
    );

    let installed_binary = root.join("usr/libexec/bloom/current/bloom-broker");
    let before = fs::read(&installed_binary).unwrap();
    let broker_config = root.join("etc/bloom/1000/broker/config.json");
    let original_broker_config = fs::read(&broker_config).unwrap();
    fs::write(
        &broker_config,
        format!(r#"{{"build_digest":"{}"}}"#, "00".repeat(32)),
    )
    .unwrap();
    let inconsistent = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["1000", "alice"])
        .arg(&payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(!inconsistent.status.success());
    assert!(
        String::from_utf8_lossy(&inconsistent.stderr)
            .contains("service build digest is inconsistent")
    );
    assert_eq!(fs::read(&installed_binary).unwrap(), before);
    fs::write(&broker_config, original_broker_config).unwrap();

    let other_payload = make_installer_payload(&directory.path().join("release-b"));
    fs::write(
        other_payload.join("SHA256SUMS"),
        b"different signed manifest\n",
    )
    .unwrap();
    fs::write(
        other_payload.join("bin/bloom-broker"),
        b"different release broker",
    )
    .unwrap();
    let rejected = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["3000", "carol"])
        .arg(&other_payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("different Linux release must be installed through an active enrollment")
    );
    assert_eq!(fs::read(&installed_binary).unwrap(), before);
    assert!(!root.join("etc/bloom/3000").exists());

    let retained = Command::new(&installer)
        .args(["uninstall", "--retain-custody"])
        .arg(&root)
        .arg("2000")
        .output()
        .unwrap();
    assert!(retained.status.success());
    let retained_record = fs::read_to_string(root.join("etc/bloom/retained/2000.json")).unwrap();
    assert!(retained_record.contains("\"release_digest\":"));
    assert!(retained_record.contains(&format!("\"nfs_port\":{bob_port}")));
    let rejected_restore = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["2000", "bob"])
        .arg(&other_payload)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .output()
        .unwrap();
    assert!(!rejected_restore.status.success());
    assert!(root.join("etc/bloom/retained/2000.json").is_file());
}

#[test]
fn macos_live_installer_verifies_and_reads_a_root_owned_payload_snapshot() {
    let installer = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let snapshot = installer.find("snapshot_live_payload;").unwrap();
    let verify = installer.find("paths; verify_payload;").unwrap();
    assert!(snapshot < verify);
    assert!(
        installer.contains(
            "payload_scratch=\"$(mktemp -d /private/var/tmp/bloom-macos-payload.XXXXXX)\""
        )
    );
    assert!(installer.contains("payload=\"$payload_scratch\""));
    assert!(installer.contains("payload contains a symlink or non-regular entry"));
}

#[test]
fn linux_installer_demand_starts_only_the_active_login_ceremony_socket() {
    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    assert!(installer.contains(
        "systemctl disable --now \\\n        \"bloom-broker-ceremony@$login_uid.socket\" \\\n        \"bloom-broker-ceremony-ipv6@$login_uid.socket\""
    ));
    assert!(installer.contains("systemctl enable --now \"bloom-session@$login_uid.path\""));
    assert!(!installer.contains(
        "systemctl enable --now \\\n        \"bloom-broker-ceremony@$login_uid.socket\""
    ));
    assert!(!installer.contains(
        "systemctl enable --now \\\n        \"bloom-broker-ceremony-ipv6@$login_uid.socket\""
    ));
}

#[test]
fn linux_services_send_structured_stderr_to_stable_journal_identifiers() {
    let root = workspace().join("packaging/triad/linux");
    for (relative, identifier) in [
        ("systemd-user/bloom-machine.service", "bloom-machine"),
        ("systemd-user/bloom-session.service", "bloom-session"),
        ("systemd/bloom-broker@.service.in", "bloom-broker-%i"),
        ("systemd/bloom-signer@.service.in", "bloom-signer-%i"),
    ] {
        let source = fs::read_to_string(root.join(relative)).unwrap();
        assert!(source.contains("StandardOutput=journal"));
        assert!(source.contains("StandardError=journal"));
        assert!(source.contains(&format!("SyslogIdentifier={identifier}")));
    }
    for relative in [
        "systemd-user/bloom-machine.service",
        "systemd-user/bloom-session.service",
    ] {
        assert!(
            fs::read_to_string(root.join(relative))
                .unwrap()
                .contains("Environment=BLOOM_LOG_OUTPUT=json-stderr")
        );
    }
}

#[test]
fn installers_invoke_signer_administration_directly_and_report_retry() {
    for (installer, function) in [
        ("install-linux.sh", "provision_linux_remote_ceremonies"),
        ("install-macos.sh", "provision_remote_ceremonies"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let release = directory.path().join("release with spaces");
        let binary = release.join("current/bloom-signer");
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(
            &binary,
            r#"#!/bin/sh
printf '%s\n' "$@" >> "$ADMIN_TEST_LOG"
if [ "$2" = status ]; then
  printf '{}\n'
  exit 0
fi
sleep "$ADMIN_TEST_DELAY_SECONDS"
exit "$ADMIN_TEST_EXIT"
"#,
        )
        .unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let source = fs::read_to_string(release_script(installer)).unwrap();
        let start = source.find(&format!("{function}() {{")).unwrap();
        let end = start + source[start..].find("\n}").unwrap() + 2;
        let function_source = source[start..end].replace(
            "if ! /usr/libexec/bloom/current/bloom-signer admin",
            "if ! \"$release_base/current/bloom-signer\" admin",
        );
        let script = format!(
            r#"set -eu
release_base="$1"; runtime="$2"; login_uid=1000; live=true
field() {{
  case "$2" in
    desired_mode) printf '%s' "$ADMIN_DESIRED" ;;
    effective_mode) printf '%s' "$ADMIN_EFFECTIVE" ;;
    remote_tls_ready) printf '%s' "$ADMIN_TLS" ;;
    remote_routing_ready) printf '%s' "$ADMIN_ROUTING" ;;
    stage) printf '%s' "$ADMIN_STAGE" ;;
  esac
}}
{function_source}
{function} 1000
"#
        );
        for exit_code in ["0", "1"] {
            let log = directory.path().join("invocation");
            let _ = fs::remove_file(&log);
            let result = Command::new("bash")
                .args(["-c", &script, "direct-admin-test"])
                .arg(&release)
                .arg(directory.path())
                .env("ADMIN_TEST_LOG", &log)
                .env("ADMIN_TEST_EXIT", exit_code)
                .env(
                    "ADMIN_TEST_DELAY_SECONDS",
                    if installer == "install-macos.sh" && exit_code != "0" {
                        "1"
                    } else {
                        "0"
                    },
                )
                .env("BLOOM_RELAY_PROVISION_TIMEOUT_SECONDS", "0")
                .env("BLOOM_RELAY_PROVISION_POLL_SECONDS", "0")
                .env("ADMIN_DESIRED", "remote_enabled")
                .env("ADMIN_EFFECTIVE", "remote_enabled")
                .env("ADMIN_TLS", "true")
                .env("ADMIN_ROUTING", "true")
                .env("ADMIN_STAGE", "ready")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let invocation = fs::read_to_string(log).unwrap();
            let stderr = String::from_utf8(result.stderr).unwrap();
            if installer == "install-macos.sh" {
                assert!(invocation.starts_with("admin\nprovision\n--login-uid\n1000\n"));
                if exit_code == "0" {
                    assert!(invocation.lines().count() == 4);
                    assert!(stderr.contains("Hosted ceremony provisioning command completed."));
                } else {
                    assert!(invocation.contains("admin\nstatus\n--login-uid\n1000\n"));
                    assert!(stderr.contains("Hosted ceremony relay is ready"));
                }
            } else {
                assert_eq!(invocation, "admin\nprovision\n--login-uid\n1000\n");
                if exit_code == "0" {
                    assert!(stderr.is_empty());
                } else {
                    assert!(stderr.contains("localhost remains available. Retry: sudo "));
                    assert!(stderr.contains("bloom-signer"));
                    assert!(stderr.contains("admin provision --login-uid 1000"));
                }
            }
        }
    }
    assert!(!release_script("bloom-ceremonies").exists());
    assert!(
        !fs::read_to_string(release_script("build-bundle.sh"))
            .unwrap()
            .contains("bloom-ceremonies")
    );
}

#[test]
fn linux_installer_materializes_and_checks_service_directories_at_activation() {
    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    let numericize = installer
        .rfind("numericize_linux_tmpfiles_ownership \"$tmpfiles\" \"$login_uid\"")
        .unwrap();
    let create = installer
        .rfind("materialize_linux_layout \"$tmpfiles\" \"$login_uid\"")
        .unwrap();
    let activate = installer
        .find("systemctl enable --now \"bloom-session@$login_uid.path\"")
        .unwrap();

    assert!(numericize < create && create < activate);
    assert_eq!(
        installer
            .matches("systemd-tmpfiles --create \"$layout_config\"")
            .count(),
        1
    );
    for required_directory in [
        "/run/bloom/$layout_uid/broker/rpc",
        "/run/bloom/$layout_uid/broker/control",
        "/run/bloom/$layout_uid/signer/rpc",
        "/run/bloom/$layout_uid/signer/control",
        "/run/bloom/$layout_uid/signer/admin",
        "/run/bloom/$layout_uid/session",
        "/var/lib/bloom/$layout_uid/broker",
        "/var/lib/bloom/$layout_uid/broker/relay",
        "/var/lib/bloom/$layout_uid/installer/admin",
        "/var/lib/bloom/$layout_uid/signer",
        "/var/lib/bloom/$layout_uid/machine",
    ] {
        assert!(
            installer.contains(required_directory),
            "installer does not verify {required_directory}"
        );
    }
    assert!(installer.contains("if ($4 == broker_name) $4 = broker_uid"));
    assert!(installer.contains("if ($5 == broker_signer_name) $5 = broker_signer_gid"));
    assert!(installer.contains("Linux installation failed to materialize $required_directory"));

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("bloom-1000.conf");
    fs::write(
        &config,
        concat!(
            "d /run/bloom/1000/broker/rpc 0710 bloom-broker-1000 bloom-machine-broker-1000 -\n",
            "d /run/bloom/1000/broker/control 0710 bloom-broker-1000 bloom-revoke-1000 -\n",
            "d /run/bloom/1000/signer/rpc 0710 bloom-signer-1000 bloom-broker-signer-1000 -\n",
            "d /run/bloom/1000/session 0710 1000 bloom-session-1000 -\n",
            "d /run/bloom/1000/checkout/rpc 0710 bloom-checkout-1000 bloom-mco-1000 -\n",
        ),
    )
    .unwrap();
    let transformed = Command::new("bash")
        .args([
            "-c",
            r#"
id() {
  case "$1:$2" in
    -u:bloom-broker-1000) echo 2001 ;;
    -g:bloom-broker-1000) echo 2101 ;;
    -u:bloom-signer-1000) echo 2002 ;;
    -g:bloom-signer-1000) echo 2102 ;;
    -u:bloom-checkout-1000) echo 2003 ;;
    -g:bloom-checkout-1000) echo 2103 ;;
    *) return 1 ;;
  esac
}
getent() {
  case "$2" in
    bloom-machine-broker-1000) echo "$2:x:2201:" ;;
    bloom-broker-signer-1000) echo "$2:x:2202:" ;;
    bloom-revoke-1000) echo "$2:x:2203:" ;;
    bloom-session-1000) echo "$2:x:2204:" ;;
    bloom-mco-1000) echo "$2:x:2205:" ;;
    bloom-bco-1000) echo "$2:x:2206:" ;;
    *) return 1 ;;
  esac
}
eval "$(sed -n '/^numericize_linux_tmpfiles_ownership()/,/^}/p' "$1")"
numericize_linux_tmpfiles_ownership "$2" 1000
"#,
        ])
        .arg("numericize-linux-tmpfiles-test")
        .arg(release_script("install-linux.sh"))
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        transformed.status.success(),
        "{}",
        String::from_utf8_lossy(&transformed.stderr)
    );
    let config = fs::read_to_string(config).unwrap();
    for expected in [
        "broker/rpc 0710 2001 2201",
        "broker/control 0710 2001 2203",
        "signer/rpc 0710 2002 2202",
        "session 0710 1000 2204",
        "checkout/rpc 0710 2003 2205",
    ] {
        assert!(config.contains(expected), "missing {expected} in {config}");
    }
    assert!(!config.contains("bloom-"));
}

#[test]
fn linux_installer_uses_the_resolved_numeric_primary_gid() {
    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    let identity_validation = installer.find("actual_login_uid=\"$(id -u").unwrap();
    let first_installed_path = installer.find("installed_config_root=").unwrap();
    assert!(identity_validation < first_installed_path);
    assert!(installer.contains("[[ \"$actual_login_uid\" == \"$login_uid\" ]]"));
    assert!(installer.contains("LOGIN_USER does not match LOGIN_UID"));
    assert!(installer.contains("login_gid=\"$(id -g -- \"$login_user\""));
    assert!(installer.contains("s/@LOGIN_GID@/$login_gid/g"));
    assert!(installer.contains("chown \"$login_uid:$login_gid\""));

    let readme = fs::read_to_string(workspace().join("packaging/triad/release/README.md")).unwrap();
    assert!(readme.contains("generates a complete fresh per-login enrollment"));
    assert!(!readme.contains("does not yet generate a complete per-login enrollment"));
}

#[test]
fn linux_uninstaller_defaults_to_retaining_custody_and_requires_explicit_purge() {
    let wrapper =
        fs::read_to_string(workspace().join("packaging/triad/linux/bin/bloom-uninstall")).unwrap();
    for required in [
        "--retain-custody",
        "--purge",
        "delete-bloom-login-LOGIN_UID",
        "${SUDO_UID:-}",
        "/usr/libexec/bloom/bloom-linux-maintenance",
    ] {
        assert!(wrapper.contains(required), "uninstaller omits {required}");
    }
    assert!(wrapper.contains("mode=\"retain\""));
    assert!(wrapper.contains("~/.bloom Machine state is also permanently deleted"));

    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    assert!(installer.contains("uninstall --retain-custody ROOT LOGIN_UID"));
    assert!(installer.contains("retained_custody=false"));
    assert!(installer.contains("$root/etc/bloom/retained/$login_uid.json"));
    assert!(installer.contains(
        "systemctl --user stop \\\n          bloom-machine.service bloom-session.service"
    ));
    assert!(installer.contains("systemctl --user is-active --quiet \"$stopped_user_unit\""));
    assert!(installer.contains("remove_linux_mount_authorization \"$root\" \"$login_uid\""));
    assert!(installer.contains(
        "if [[ \"$retain_custody\" == false ]]; then\n          runuser -u \"$login_user\" -- rm -rf -- \"$login_home/.bloom\""
    ));
    assert!(installer.contains("userdel \"$service_user\""));
    assert!(installer.contains("groupdel \"$service_group\""));

    let stop_activation_sources = installer
        .find("# Remove every activation source before stopping Broker or Signer.")
        .expect("uninstaller must stop activation sources first");
    let stop_services = installer[stop_activation_sources..]
        .find("systemctl stop")
        .map(|offset| stop_activation_sources + offset)
        .expect("uninstaller must explicitly stop Broker and Signer");
    let verify_stopped = installer[stop_services..]
        .find("if systemctl is-active --quiet \"$stopped_unit\"")
        .map(|offset| stop_services + offset)
        .expect("uninstaller must verify that every unit stopped");
    let delete_state = installer[verify_stopped..]
        .find("rm -rf -- \"$config_target\" \"$state_target\"")
        .map(|offset| verify_stopped + offset)
        .expect("uninstaller must eventually delete purged state");
    assert!(stop_activation_sources < stop_services);
    assert!(stop_services < verify_stopped);
    assert!(verify_stopped < delete_state);
    assert!(installer.contains("refusing to uninstall while $stopped_unit is still active"));
}

#[test]
fn linux_installer_accepts_the_native_or_portable_sha256_tool() {
    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    assert!(installer.contains("command -v sha256sum"));
    assert!(installer.contains("sha256sum \"$input\" | awk '{print $1}'"));
    assert!(installer.contains("command -v shasum"));
    assert!(installer.contains("shasum -a 256 \"$input\" | awk '{print $1}'"));
    assert!(installer.contains("release_digest=\"$(sha256_digest \"$payload/SHA256SUMS\")\""));
    assert!(installer.contains("Linux installation requires sha256sum or shasum"));
}

#[test]
fn macos_installer_stages_unix_principals_launchdaemons_and_confirmed_uninstall() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let installer = release_script("install-macos.sh");
    let installed = stage_macos_install(&installer, &root, &payload);
    assert!(
        installed.status.success(),
        "status: {}; stderr: {}",
        installed.status,
        String::from_utf8_lossy(&installed.stderr)
    );
    let broker_plist = root.join("Library/LaunchDaemons/com.bloom.broker.501.plist");
    let signer_plist = root.join("Library/LaunchDaemons/com.bloom.signer.501.plist");
    for (service, plist) in [("broker", &broker_plist), ("signer", &signer_plist)] {
        let source = fs::read_to_string(plist).unwrap();
        assert!(!source.contains("@BLOOM_"));
        assert!(source.contains(&format!(
            "BLOOM_{}_AUDIT_CHECKPOINT_DIR",
            service.to_ascii_uppercase()
        )));
        assert!(source.contains("BLOOM_AUTHORITY_EDGE_HISTORY"));
        assert!(source.contains(&format!("BLOOM_{}_LOG_PATH", service.to_ascii_uppercase())));
        assert!(source.contains(&format!(
            "BLOOM_{}_LOG_OWNER_UID",
            service.to_ascii_uppercase()
        )));
        assert!(source.contains(&format!(
            "BLOOM_{}_LOG_READER_GID",
            service.to_ascii_uppercase()
        )));
        assert!(source.contains("<string>/dev/null</string>"));
        assert!(source.contains("<key>UserName</key>"));
        assert_eq!(
            fs::metadata(plist).unwrap().permissions().mode() & 0o777,
            0o644
        );
        if cfg!(target_os = "macos") {
            assert!(
                Command::new("plutil")
                    .args(["-lint"])
                    .arg(plist)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    let containment_plist = root.join("Library/LaunchDaemons/com.bloom.containment.plist");
    let containment_source = fs::read_to_string(&containment_plist).unwrap();
    assert!(containment_source.contains("<string>serve</string>"));
    assert!(containment_source.contains("<string>triad-pf-monitor</string>"));
    assert!(!containment_source.contains("@BLOOM_"));
    assert_eq!(
        fs::metadata(&containment_plist)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(root.join("var/db/bloom/501/signer/audit-checkpoints"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(root.join("var/db/bloom/501/machine/audit-checkpoints"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for service in ["broker", "signer"] {
        for name in [
            format!("{service}.jsonl"),
            format!("{service}-bootstrap.log"),
        ] {
            let log = root.join("var/log/bloom/501").join(name);
            assert_eq!(
                fs::metadata(log).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
    }
    let rotation = fs::read_to_string(root.join("etc/newsyslog.d/bloom-501.conf")).unwrap();
    assert!(rotation.contains("broker.jsonl bloom-broker-501:bloom-log-501 640 5 1024 * BN"));
    assert!(rotation.contains("signer.jsonl bloom-signer-501:bloom-log-501 640 5 1024 * BN"));
    let authority_history = fs::read_to_string(
        root.join("Library/Application Support/BloomTriad/config/501/authority-edge-history.json"),
    )
    .unwrap();
    assert!(authority_history.contains("bloom.authority-edge-application-history.1"));
    let edge_manifest = fs::read_to_string(
        root.join("Library/Application Support/BloomTriad/config/501/edge-manifest.json"),
    )
    .unwrap();
    assert!(edge_manifest.contains("\"machine_uid\": 501"));
    assert!(edge_manifest.contains("\"broker_uid\": 250501"));
    assert!(edge_manifest.contains("\"signer_uid\": 250502"));
    assert!(edge_manifest.contains("\"session_socket_gid\": 260503"));
    let enrollment = fs::read_to_string(
        root.join("Library/Application Support/BloomTriad/enrollments/501.json"),
    )
    .unwrap();
    assert_eq!(
        fs::metadata(root.join("Library/Application Support/BloomTriad/enrollments/501.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert!(enrollment.contains("\"broker_gid\":260499"));
    assert!(enrollment.contains("\"state\":\"activating\""));
    assert!(enrollment.contains("\"signer_gid\":260500"));
    assert!(enrollment.contains("\"machine_broker_gid\":260501"));
    assert!(enrollment.contains("\"broker_signer_gid\":260502"));
    assert!(enrollment.contains("\"revoke_gid\":260503"));
    assert!(!root.join("etc/pf.anchors/com.bloom.triad.501").exists());
    assert!(
        root.join("usr/local/libexec/bloom/current/bloom-broker")
            .exists()
    );
    assert!(
        root.join("Library/LaunchAgents/com.bloom.session.plist")
            .exists()
    );
    assert!(
        root.join("Library/LaunchAgents/com.bloom.machine.plist")
            .exists()
    );
    assert_eq!(
        fs::metadata(root.join("Library/Application Support/BloomTriad/config/501/session"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for relative in [
        "machine/identity.json",
        "machine/revoke-identity.json",
        "installer/identity.json",
        "provenance-catalog.json",
    ] {
        assert!(
            root.join("Library/Application Support/BloomTriad/config/501")
                .join(relative)
                .is_file(),
            "macOS install omitted {relative}"
        );
    }

    let signer_checkpoints = root.join("var/db/bloom/501/signer/audit-checkpoints");
    let substituted = directory.path().join("substituted-checkpoints");
    fs::create_dir(&substituted).unwrap();
    fs::set_permissions(&substituted, fs::Permissions::from_mode(0o777)).unwrap();
    fs::remove_dir(&signer_checkpoints).unwrap();
    std::os::unix::fs::symlink(&substituted, &signer_checkpoints).unwrap();
    let rejected = stage_macos_install(&installer, &root, &payload);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("security directory"));
    assert_eq!(
        fs::metadata(&substituted).unwrap().permissions().mode() & 0o777,
        0o777,
        "rejected symlink substitution must not chmod the target"
    );
    fs::remove_file(&signer_checkpoints).unwrap();
    fs::create_dir(&signer_checkpoints).unwrap();

    let edge_manifest =
        root.join("Library/Application Support/BloomTriad/config/501/edge-manifest.json");
    let edge_backup = directory.path().join("edge-manifest.backup.json");
    fs::rename(&edge_manifest, &edge_backup).unwrap();
    std::os::unix::fs::symlink(&edge_backup, &edge_manifest).unwrap();
    let rejected = stage_macos_install(&installer, &root, &payload);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("installed edge manifest is missing or substituted")
    );
    fs::remove_file(&edge_manifest).unwrap();
    fs::rename(&edge_backup, &edge_manifest).unwrap();

    assert!(
        Command::new(&installer)
            .args(["uninstall"])
            .arg(&root)
            .args(["501", "delete-bloom-login-501"])
            .status()
            .unwrap()
            .success()
    );
    assert!(!broker_plist.exists());
    assert!(!signer_plist.exists());
    assert!(
        !root.join("usr/local/libexec/bloom").exists(),
        "the last permanent purge must remove the unreferenced shared release"
    );
}

#[test]
fn macos_installer_creates_enrollment_workspace_with_private_modes() {
    let installer = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    assert!(
        installer.contains(r#"mkdir -m 0700 "$templates" "$material""#),
        "macOS enrollment generation directories must not inherit a permissive umask"
    );
}

#[test]
fn macos_staged_lifecycle_upgrades_repairs_retains_restores_and_rejects_downgrade() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let baseline = make_installer_payload(&directory.path().join("baseline"));
    let candidate = make_installer_payload(&directory.path().join("candidate"));
    let installer = release_script("install-macos.sh");
    let old_digest = "11".repeat(32);
    let new_digest = "22".repeat(32);
    assert!(
        stage_macos_install_digest(&installer, &root, &baseline, &old_digest)
            .status
            .success()
    );
    let second = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["502", "bob"])
        .arg(&baseline)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_MACOS_BROKER_UID", "250511")
        .env("BLOOM_MACOS_SIGNER_UID", "250512")
        .env("BLOOM_MACOS_BROKER_GID", "260509")
        .env("BLOOM_MACOS_SIGNER_GID", "260510")
        .env("BLOOM_MACOS_MACHINE_BROKER_GID", "260511")
        .env("BLOOM_MACOS_BROKER_SIGNER_GID", "260512")
        .env("BLOOM_MACOS_REVOKE_GID", "260513")
        .env("BLOOM_MACOS_LOG_GID", "260514")
        .env("BLOOM_RELEASE_DIGEST", &old_digest)
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let identity =
        root.join("Library/Application Support/BloomTriad/config/501/signer/identity.json");
    let identity_before = fs::read(&identity).unwrap();

    // Schema 1 is a supported migration source for the current release.
    fs::write(
        root.join("Library/Application Support/BloomTriad/state-schema"),
        b"machine=1\nbroker=1\nsigner=1\n",
    )
    .unwrap();

    let upgraded = stage_macos_install_digest(&installer, &root, &candidate, &new_digest);
    assert!(
        upgraded.status.success(),
        "{}",
        String::from_utf8_lossy(&upgraded.stderr)
    );
    assert_eq!(
        fs::read_link(root.join("usr/local/libexec/bloom/current")).unwrap(),
        Path::new("releases").join(&new_digest)
    );
    assert_eq!(fs::read(&identity).unwrap(), identity_before);
    for uid in ["501", "502"] {
        let enrollment = fs::read_to_string(root.join(format!(
            "Library/Application Support/BloomTriad/enrollments/{uid}.json"
        )))
        .unwrap();
        assert!(enrollment.contains(&new_digest));
        for service in ["broker", "signer"] {
            let log = root.join(format!("var/log/bloom/{uid}/{service}.jsonl"));
            assert_eq!(
                fs::metadata(log).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
    }
    assert!(
        stage_macos_install_digest(&installer, &root, &candidate, &new_digest)
            .status
            .success(),
        "same-digest repair must be idempotent"
    );

    // A retained pre-observability enrollment must not acquire a sentinel
    // log GID that prevents restore from performing the real migration.
    let enrollment_501 = root.join("Library/Application Support/BloomTriad/enrollments/501.json");
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment_501).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("log_group");
    legacy.as_object_mut().unwrap().remove("log_gid");
    fs::write(&enrollment_501, serde_json::to_vec(&legacy).unwrap()).unwrap();

    let retained = Command::new(&installer)
        .args(["uninstall", "--retain-custody"])
        .arg(&root)
        .arg("501")
        .output()
        .unwrap();
    assert!(
        retained.status.success(),
        "{}",
        String::from_utf8_lossy(&retained.stderr)
    );
    assert!(
        !root
            .join("Library/Application Support/BloomTriad/enrollments/501.json")
            .exists()
    );
    assert!(
        root.join("Library/Application Support/BloomTriad/retained/501.json")
            .is_file()
    );
    assert!(
        !fs::read_to_string(root.join("Library/Application Support/BloomTriad/retained/501.json"))
            .unwrap()
            .contains("log_gid")
    );
    assert_eq!(fs::read(&identity).unwrap(), identity_before);

    let restored = Command::new(&installer)
        .args(["restore"])
        .arg(&root)
        .args(["501", "alice"])
        .arg(&candidate)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_MACOS_BROKER_UID", "250501")
        .env("BLOOM_MACOS_SIGNER_UID", "250502")
        .env("BLOOM_MACOS_BROKER_GID", "260499")
        .env("BLOOM_MACOS_SIGNER_GID", "260500")
        .env("BLOOM_MACOS_MACHINE_BROKER_GID", "260501")
        .env("BLOOM_MACOS_BROKER_SIGNER_GID", "260502")
        .env("BLOOM_MACOS_REVOKE_GID", "260503")
        .env("BLOOM_MACOS_LOG_GID", "260504")
        .env("BLOOM_RELEASE_DIGEST", &new_digest)
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(fs::read(&identity).unwrap(), identity_before);

    // Installed Machine state one past what the candidate declares, so the
    // candidate would be a downgrade whatever the current schema is.
    fs::write(
        root.join("Library/Application Support/BloomTriad/state-schema"),
        format!(
            "machine={}\nbroker={}\nsigner={}\n",
            declared_current_state("machine") + 1,
            declared_current_state("broker"),
            declared_current_state("signer"),
        ),
    )
    .unwrap();
    let downgrade = stage_macos_install_digest(&installer, &root, &candidate, &new_digest);
    assert!(!downgrade.status.success());
    assert!(
        String::from_utf8_lossy(&downgrade.stderr)
            .contains("machine state-schema downgrade rejected"),
        "{}",
        String::from_utf8_lossy(&downgrade.stderr)
    );
    assert_eq!(fs::read(&identity).unwrap(), identity_before);

    fs::write(
        root.join("Library/Application Support/BloomTriad/state-schema"),
        b"machine=2\nbroker=2\nsigner=2\n",
    )
    .unwrap();
    fs::write(
        candidate.join("compatibility-v1.toml"),
        b"malformed = true\n",
    )
    .unwrap();
    let malformed = stage_macos_install_digest(&installer, &root, &candidate, &new_digest);
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("compatibility metadata"));
    assert_eq!(fs::read(&identity).unwrap(), identity_before);
}

#[test]
fn installers_expose_checkout_only_when_a_browser_is_available() {
    let linux = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    let start = linux.find("write_linux_checkout_environment() {").unwrap();
    let end = start + linux[start..].find("\n}\n").unwrap() + 3;
    let linux_function = linux[start..end].replace("[[ \"$install_root\" == / ]]", "true");
    let mac = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let start = mac.find("write_macos_checkout_endpoint() {").unwrap();
    let end = start + mac[start..].find("\n}\n").unwrap() + 3;
    let mac_function = &mac[start..end];
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("etc/bloom/501");
    fs::create_dir_all(&config).unwrap();
    for available in [true, false] {
        fs::write(
            config.join("machine.env"),
            "BLOOM_NFS_LISTEN=old\nBLOOM_CHECKOUT_SOCKET=old\nBLOOM_CHECKOUT_UID=4\n",
        )
        .unwrap();
        let harness = format!(
            r#"set -Eeuo pipefail
id() {{ echo 501; }}
linux_checkout_browser() {{ [[ {available} == true ]] && printf /usr/bin/chromium || true; }}
atomic_install() {{ install -m "$3" "$1" "$2"; }}
{linux_function}
write_linux_checkout_environment '{root}' 501
config='{config}'; runtime=/run/bloom/501; BLOOM_MACOS_CHECKOUT_UID=501
checkout_browser_available() {{ {available}; }}
{mac_function}
write_macos_checkout_endpoint
"#,
            root = root.path().display(),
            config = config.display()
        );
        let output = Command::new("bash")
            .arg("-c")
            .arg(harness)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let machine = fs::read_to_string(config.join("machine.env")).unwrap();
        assert!(machine.contains("BLOOM_NFS_LISTEN=old"));
        assert_eq!(machine.contains("BLOOM_CHECKOUT_SOCKET="), available);
        assert_eq!(config.join("checkout.json").exists(), available);
    }
}

#[test]
fn linux_upgrade_requests_relogin_when_checkout_group_is_new() {
    let source = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    let start = source.find("linux_checkout_relogin_required() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let function = &source[start..end];
    for (groups, expected) in [("users", "1"), ("users bloom-mco-1000", "0")] {
        let harness = format!(
            r#"set -Eeuo pipefail
release_upgrade=true; root=/; login_user=alice; login_uid=1000
id() {{ echo '{groups}'; }}
{function}
linux_checkout_relogin_required
"#
        );
        let output = Command::new("bash")
            .arg("-c")
            .arg(harness)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
}

// The `checkout_macos_` tests run on Linux: CI skips names that start `macos_`.
#[test]
fn checkout_macos_legacy_checkout_identity_is_persisted_before_reloading() {
    let source = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let start = source.find("persist_legacy_log_identity() {").unwrap();
    let end = source.find("\nallocate_accounts() {").unwrap();
    let functions = &source[start..end];
    let directory = tempfile::tempdir().unwrap();
    let harness = format!(
        r#"set -Eeuo pipefail
live=true; action=install; enrollment='{enrollment}'; BLOOM_RELEASE_DIGEST=candidate
checkout_user=checkout; checkout_group=checkout; machine_checkout_group=machine; broker_checkout_group=broker; log_group=log
created_users=''; created_groups=''
field() {{
  case "$2" in
    checkout_uid) [[ -f "$enrollment" ]] && echo 301 ;;
    checkout_gid|machine_checkout_gid|broker_checkout_gid) echo 302 ;;
    state) echo active ;;
    release_digest) echo old ;;
    *) echo 501 ;;
  esac
}}
allocate_checkout_accounts() {{
  [[ ! -f "$enrollment.allocated" ]] || {{ echo 'allocated twice' >&2; return 1; }}
  : > "$enrollment.allocated"
  BLOOM_MACOS_CHECKOUT_UID=301; BLOOM_MACOS_CHECKOUT_GID=302
  BLOOM_MACOS_MACHINE_CHECKOUT_GID=303; BLOOM_MACOS_BROKER_CHECKOUT_GID=304
  created_users=' checkout'; created_groups=' checkout machine broker'
}}
write_enrollment() {{ : > "$enrollment"; }}
{functions}
load_ids
[[ -f "$enrollment" && "$created_users" = '' && "$created_groups" = '' ]]
load_ids
[[ "$BLOOM_MACOS_CHECKOUT_UID" = 301 && "$BLOOM_RELEASE_DIGEST" = candidate ]]
"#,
        enrollment = directory.path().join("enrollment").display()
    );
    let output = Command::new("bash")
        .arg("-c")
        .arg(harness)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn macos_active_legacy_enrollment_migrates_log_identity_before_upgrade() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let baseline = make_installer_payload(&directory.path().join("baseline"));
    let candidate = make_installer_payload(&directory.path().join("candidate"));
    let installer = release_script("install-macos.sh");
    let old_digest = "11".repeat(32);
    let new_digest = "22".repeat(32);
    assert!(
        stage_macos_install_digest(&installer, &root, &baseline, &old_digest)
            .status
            .success()
    );
    let enrollment = root.join("Library/Application Support/BloomTriad/enrollments/501.json");
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("log_group");
    legacy.as_object_mut().unwrap().remove("log_gid");
    legacy["state"] = serde_json::Value::String("activating".to_owned());
    legacy["release_digest"] = serde_json::Value::String("33".repeat(32));
    fs::write(&enrollment, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let transaction = root.join("Library/Application Support/BloomTriad/upgrade-transaction");
    fs::create_dir(&transaction).unwrap();
    fs::write(
        transaction.join("schema"),
        b"bloom.macos-upgrade-transaction.2\n",
    )
    .unwrap();
    fs::write(transaction.join("old-digest"), format!("{old_digest}\n")).unwrap();
    fs::write(transaction.join("new-digest"), format!("{new_digest}\n")).unwrap();
    let rollback_archive = transaction.join("rollback-state.tar");
    let rollback = Command::new("tar")
        .current_dir(&root)
        .args([
            "-cpf",
            rollback_archive.to_str().unwrap(),
            "Library/Application Support/BloomTriad/enrollments",
            "Library/Application Support/BloomTriad/config",
            "Library/LaunchDaemons/com.bloom.containment.plist",
            "Library/LaunchAgents/com.bloom.session.plist",
            "Library/LaunchAgents/com.bloom.machine.plist",
            "Library/LaunchDaemons/com.bloom.broker.501.plist",
            "Library/LaunchDaemons/com.bloom.signer.501.plist",
            "etc/newsyslog.d/bloom-501.conf",
        ])
        .output()
        .unwrap();
    assert!(
        rollback.status.success(),
        "{}",
        String::from_utf8_lossy(&rollback.stderr)
    );

    let migrated = stage_macos_install_digest(&installer, &root, &candidate, &new_digest);
    assert!(
        migrated.status.success(),
        "{}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    assert!(
        String::from_utf8_lossy(&migrated.stderr)
            .contains("resuming interrupted Bloom macOS upgrade toward the requested release")
    );
    let migrated_enrollment = fs::read_to_string(&enrollment).unwrap();
    assert!(migrated_enrollment.contains(r#""log_group":"bloom-log-501""#));
    assert!(migrated_enrollment.contains(r#""log_gid":260504"#));
    assert!(migrated_enrollment.contains(&new_digest));
    assert!(!transaction.exists());
}

#[test]
fn macos_upgrade_journal_fences_rollback_and_accepts_a_compatible_fix() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let baseline = make_installer_payload(&directory.path().join("baseline"));
    let corrected = make_installer_payload(&directory.path().join("corrected"));
    let installer = release_script("install-macos.sh");
    let old_digest = "11".repeat(32);
    let failed_digest = "22".repeat(32);
    let corrected_digest = "33".repeat(32);
    assert!(
        stage_macos_install_digest(&installer, &root, &baseline, &old_digest)
            .status
            .success()
    );

    let product = root.join("Library/Application Support/BloomTriad");
    let transaction = product.join("upgrade-transaction");
    fs::create_dir(&transaction).unwrap();
    fs::write(
        transaction.join("schema"),
        "bloom.macos-upgrade-transaction.3\n",
    )
    .unwrap();
    fs::write(transaction.join("old-digest"), format!("{old_digest}\n")).unwrap();
    fs::write(transaction.join("new-digest"), format!("{failed_digest}\n")).unwrap();
    fs::write(transaction.join("phase"), "rollback_allowed\n").unwrap();
    fs::write(
        transaction.join("source-state-schema"),
        "machine=1\nbroker=1\nsigner=1\n",
    )
    .unwrap();
    fs::write(
        transaction.join("target-state-schema"),
        "machine=3\nbroker=3\nsigner=3\n",
    )
    .unwrap();
    let archive = transaction.join("rollback-state.tar");
    let archived = Command::new("tar")
        .current_dir(&root)
        .args([
            "-cpf",
            archive.to_str().unwrap(),
            "Library/Application Support/BloomTriad/enrollments",
            "Library/Application Support/BloomTriad/config",
            "Library/LaunchDaemons/com.bloom.containment.plist",
            "Library/LaunchAgents/com.bloom.session.plist",
            "Library/LaunchAgents/com.bloom.machine.plist",
            "Library/LaunchDaemons/com.bloom.broker.501.plist",
            "Library/LaunchDaemons/com.bloom.signer.501.plist",
            "etc/newsyslog.d/bloom-501.conf",
        ])
        .output()
        .unwrap();
    assert!(archived.status.success());

    let rejected = stage_macos_install_digest(&installer, &root, &corrected, &corrected_digest);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("candidate state schema is below the interrupted upgrade target")
    );
    assert_eq!(
        fs::read_to_string(transaction.join("phase")).unwrap(),
        "forward_only\n"
    );
    assert_eq!(
        fs::read_link(root.join("usr/local/libexec/bloom/current")).unwrap(),
        Path::new("releases").join(&old_digest),
        "target rejection must occur before selecting the candidate"
    );

    fs::write(
        transaction.join("target-state-schema"),
        "machine=2\nmachine=2\nsigner=2\n",
    )
    .unwrap();
    let duplicate = stage_macos_install_digest(&installer, &root, &corrected, &corrected_digest);
    assert!(!duplicate.status.success());
    assert!(
        String::from_utf8_lossy(&duplicate.stderr)
            .contains("candidate state schema is below the interrupted upgrade target")
    );

    fs::write(
        transaction.join("target-state-schema"),
        "machine=2\nbroker=2\nsigner=2\n",
    )
    .unwrap();
    let recovered = stage_macos_install_digest(&installer, &root, &corrected, &corrected_digest);
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(!transaction.exists());
    assert_eq!(
        fs::read_link(root.join("usr/local/libexec/bloom/current")).unwrap(),
        Path::new("releases").join(&corrected_digest)
    );
}

#[test]
fn installer_upgrade_transactions_preserve_recovery_state_atomically() {
    let macos = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    assert!(macos.contains("upgrade_release \"$upgrade_old_digest\" \"$BLOOM_RELEASE_DIGEST\""));
    assert!(macos.contains("snapshot_macos_upgrade_state"));
    assert!(macos.contains("restore_macos_upgrade_state"));
    assert!(macos.contains("bloom.macos-upgrade-transaction.3"));
    assert!(macos.contains("write_upgrade_phase forward_only"));
    assert!(macos.contains("write_upgrade_phase committed"));
    assert!(macos.contains("source-state-schema"));
    assert!(macos.contains("target-state-schema"));
    assert!(macos.contains("upgrade_transaction_scratch=\"${transaction_final}.new.$$\""));
    assert!(macos.contains("mv \"$upgrade_transaction\" \"$transaction_final\""));
    assert!(macos.contains(
        "! cmp -s \"$product/state-schema\" \"$upgrade_transaction/source-state-schema\""
    ));
    assert!(macos.contains("candidate state schema is below the interrupted upgrade target"));
    assert!(macos.contains("state migration is forward-only; retry this candidate release"));
    let upgrade = &macos
        [macos.find("upgrade_release() {").unwrap()..macos.find("case \"$action\" in").unwrap()];
    let committed = upgrade.find("write_upgrade_phase committed").unwrap();
    assert!(
        committed < committed + upgrade[committed..].find("activate_installed_set").unwrap(),
        "the durable commit must precede the first full Machine activation"
    );
    let rollback = upgrade.find("restore_macos_upgrade_state").unwrap();
    assert!(
        upgrade[..rollback].contains("[[ \"$upgrade_phase\" == rollback_allowed ]]"),
        "old-release restoration must be limited to the rollback-safe phase"
    );

    let linux = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    assert!(linux.contains("upgrade_transaction_scratch=\"${upgrade_transaction}.new.$$\""));
    assert!(linux.contains("mv -T \"$upgrade_transaction_scratch\" \"$upgrade_transaction\""));
    assert!(linux.contains("require_linux_triad_health"));
    assert!(linux.contains("preflight_linux_release_set"));
    assert!(linux.contains("linux_release_units_active"));
    assert!(linux.contains("systemctl is-active --quiet \"$unit\""));
    assert!(linux.contains("systemctl --user is-active --quiet \"$unit\""));
    assert!(
        linux.find("preflight_linux_release_set \"$root\"").unwrap()
            < linux.find("install_linux_release \"$root\"").unwrap()
    );
    assert!(linux.contains("bloom.linux-upgrade-transaction.3"));
    assert!(linux.contains(
        "snapshot_linux_upgrade_units \"$install_root\" \"$upgrade_transaction_scratch\""
    ));
    assert!(
        linux
            .find("snapshot_linux_upgrade_units \"$install_root\"")
            .unwrap()
            < linux
                .find("\"$payload/installer/linux/systemd/bloom-broker-ceremony@.socket\"")
                .unwrap()
    );
    let restore = &linux[linux.find("restore_linux_previous_release() {").unwrap()
        ..linux.find("rollback_linux_upgrade() {").unwrap()];
    assert!(
        restore.contains("restore_linux_upgrade_units \"$upgrade_root\" \"$upgrade_transaction\""),
        "restoring the previous release must restore its installed unit contract"
    );
    assert!(!restore.contains("start_linux_release_set"));
    let rollback = &linux[linux.find("rollback_linux_upgrade() {").unwrap()
        ..linux.find("finish_linux_upgrade() {").unwrap()];
    assert!(
        rollback.find("restore_linux_previous_release").unwrap()
            < rollback
                .find("start_linux_release_set \"$upgrade_root\"")
                .unwrap(),
        "rollback must restore the installed unit contract before any restart"
    );
    // Recovery clears the transaction before its restart, so it never depends
    // on the previous release passing its health gate.
    let recovery = &linux[linux.find("recover_interrupted_linux_upgrade() {").unwrap()
        ..linux.find("allocate_linux_nfs_port() {").unwrap()];
    assert!(recovery.contains("restore_linux_previous_release"));
    assert!(
        recovery.find("finish_linux_upgrade").unwrap()
            < recovery
                .find("start_linux_release_set \"$install_root\" ||")
                .unwrap()
    );
    assert!(!recovery.contains("rollback_linux_upgrade"));
    assert!(!recovery.contains("upgrade_rollback_required=true"));
    assert!(!linux.contains("completing interrupted"));
    // IPv6 loopback is checked after recovery and before anything new is
    // installed.
    let ipv6 = linux.find("require_linux_ipv6_loopback /proc").unwrap();
    assert!(
        linux
            .find("recover_interrupted_linux_upgrade \"$root\"")
            .unwrap()
            < ipv6
    );
    assert!(ipv6 < linux.find("install_linux_release \"$root\"").unwrap());

    let daemon = fs::read_to_string(workspace().join("crates/bloom-daemon/src/lib.rs")).unwrap();
    assert!(daemon.contains(".require_outbox_petal_eligibility(&request.wallet, chain_name, id)"));
}

#[test]
fn macos_upgrade_runtime_fences_schema_and_publication_failures() {
    let source = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let functions = &source[source
        .find("installed_state_requires_forward_only() {")
        .unwrap()..source.find("\ncase \"$action\" in").unwrap()];
    let harness = format!(
        r#"set -Eeuo pipefail
die() {{ echo "$*" >&2; exit 65; }}
{functions}
live=false
product="$ROOT/product"; release_base="$ROOT/releases"; enrollments="$ROOT/enrollments"
upgrade_transaction=""; upgrade_phase=""; upgrade_old_digest=""
upgrade_transaction_scratch=""
candidate_machine_state=2; candidate_broker_state=2; candidate_signer_state=2
candidate_machine_floor="$CANDIDATE_FLOOR"; candidate_broker_floor="$CANDIDATE_FLOOR"; candidate_signer_floor="$CANDIDATE_FLOOR"
mkdir -p "$product" "$release_base" "$enrollments"
printf 'machine=%s\nbroker=%s\nsigner=%s\n' "$SOURCE_SCHEMA" "$SOURCE_SCHEMA" "$SOURCE_SCHEMA" > "$product/state-schema"
snapshot_macos_upgrade_state() {{ : > "$upgrade_transaction/rollback-state.tar"; }}
stop_all_enrollments() {{ echo stop >> "$ROOT/log"; }}
rewrite_all_enrollments() {{ echo "rewrite $1 $2" >> "$ROOT/log"; }}
switch_release() {{ echo "switch $1" >> "$ROOT/log"; }}
restore_macos_upgrade_state() {{ echo restore >> "$ROOT/log"; }}
install_cli_link() {{ echo link >> "$ROOT/log"; }}
write_state_schema() {{ printf 'machine=2\nbroker=2\nsigner=2\n' > "$product/state-schema"; echo state >> "$ROOT/log"; }}
reload_installed_set() {{
  count=$(cat "$ROOT/reload-count" 2>/dev/null || echo 0); count=$((count + 1)); echo "$count" > "$ROOT/reload-count"
  echo "reload $count" >> "$ROOT/log"
  case "$SCENARIO" in
    rollback) [[ "$count" -gt 1 ]];;
    migration|resume_floor) return 1;;
    partial) return 0;;
    # The candidate times out; then the restore's own reload either times
    # out, succeeds, or fails without a timeout.
    restore_timeout) health_timed_out=true; health_timed_out_uids="501, 502"; return 1;;
    activation_timeout) [[ "$count" -gt 1 ]] || {{ health_timed_out=true; return 1; }};;
    restore_failed) [[ "$count" -gt 1 ]] && return 1; health_timed_out=true; return 1;;
  esac
}}
activate_installed_set() {{
  echo 'activate first-full-machine then second-fails' >> "$ROOT/log"
  [[ "$SCENARIO" != activation_timeout ]] || {{ health_timed_out=true; return 1; }}
  [[ "$SCENARIO" != partial ]]
}}
if [[ "$SCENARIO" == resume_floor ]]; then
  upgrade_transaction="$product/upgrade-transaction"; mkdir "$upgrade_transaction"
  printf 'bloom.macos-upgrade-transaction.3\n' > "$upgrade_transaction/schema"
  printf 'old\n' > "$upgrade_transaction/old-digest"; printf 'new\n' > "$upgrade_transaction/new-digest"
  printf 'rollback_allowed\n' > "$upgrade_transaction/phase"
  upgrade_phase=rollback_allowed
  cp "$product/state-schema" "$upgrade_transaction/source-state-schema"
  printf 'machine=2\nbroker=2\nsigner=2\n' > "$upgrade_transaction/target-state-schema"
  : > "$upgrade_transaction/rollback-state.tar"
fi
if upgrade_release old new; then echo success > "$ROOT/result"; else echo failure > "$ROOT/result"; fi
find "$ROOT" -name '*.new.*' -print > "$ROOT/stray"
"#
    );

    for (scenario, source_schema, floor) in [
        ("rollback", "2", "2"),
        ("migration", "1", "2"),
        ("resume_floor", "1", "2"),
        ("partial", "2", "2"),
        ("restore_timeout", "2", "2"),
        ("activation_timeout", "2", "2"),
        ("restore_failed", "2", "2"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output = Command::new("bash")
            .arg("-c")
            .arg(&harness)
            .env("ROOT", directory.path())
            .env("SCENARIO", scenario)
            .env("SOURCE_SCHEMA", source_schema)
            .env("CANDIDATE_FLOOR", floor)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let log = fs::read_to_string(directory.path().join("log")).unwrap();
        let transaction = directory.path().join("product/upgrade-transaction");
        match scenario {
            "rollback" => {
                assert!(log.contains("restore\nswitch old"));
                assert!(!transaction.exists());
            }
            "migration" | "resume_floor" => {
                assert!(!log.contains("restore"));
                assert_eq!(
                    fs::read_to_string(transaction.join("phase")).unwrap(),
                    "forward_only\n"
                );
            }
            "partial" => {
                assert!(!log.contains("restore"));
                assert_eq!(
                    fs::read_to_string(transaction.join("phase")).unwrap(),
                    "committed\n"
                );
                assert!(log.contains("state\nactivate first-full-machine then second-fails"));
                assert!(log.ends_with("rewrite new activating\n"));
            }
            "restore_timeout" | "activation_timeout" | "restore_failed" => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(log.contains("restore\nswitch old"), "{log}");
                assert!(
                    transaction.exists(),
                    "an unconfirmed restore keeps the journal"
                );
                let expected = match scenario {
                    "restore_timeout" => {
                        "services are loaded for every login, but UID 501, 502 did not report healthy"
                    }
                    "activation_timeout" => "did not report healthy within 600s and was stopped",
                    _ => "automatic restoration of the previous Bloom release failed",
                };
                assert!(stderr.contains(expected), "{scenario}: {stderr}");
                assert!(
                    stderr.contains("did not report healthy within 600s\n"),
                    "{scenario}: the candidate timed out: {stderr}"
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(
            fs::read_to_string(directory.path().join("stray")).unwrap(),
            ""
        );
    }
}

struct LinuxTrackedUnit {
    relative: &'static str,
    bytes: Vec<u8>,
    mode: u32,
}

fn set_linux_mode(path: &Path, mode: u32) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).unwrap();
}

/// Rewrites an installed tree into the real pre-IPv6 unit layout: the one
/// ceremony socket publishes the bare `broker-ceremony` descriptor, the
/// Broker consumes a single socket, the IPv6 unit does not exist, and the
/// retired RPC/control socket templates are still installed. One unit gets a
/// non-default mode so restoration can be held to exact bytes and modes.
fn apply_pre_ipv6_linux_layout(root: &Path) -> Vec<LinuxTrackedUnit> {
    fn unit(relative: &'static str, contents: &str, mode: u32) -> LinuxTrackedUnit {
        LinuxTrackedUnit {
            relative,
            bytes: contents.as_bytes().to_vec(),
            mode,
        }
    }
    let layout = vec![
        unit(
            "usr/lib/systemd/system/bloom-broker-ceremony@.socket",
            concat!(
                "[Unit]\nDescription=old IPv4 ceremony\n\n",
                "[Socket]\nListenStream=127.0.0.1:18734\n",
                "FileDescriptorName=broker-ceremony\nService=bloom-broker@%i.service\n",
            ),
            0o644,
        ),
        unit(
            "usr/lib/systemd/system/bloom-broker@.service",
            concat!(
                "[Unit]\nDescription=old broker\n\n",
                "[Service]\nExecStart=/usr/libexec/bloom/current/bloom-broker\n",
                "Sockets=bloom-broker-ceremony@%i.socket\n",
            ),
            0o640,
        ),
        unit(
            "usr/lib/systemd/system/bloom-signer@.service",
            "[Unit]\nDescription=old signer\n",
            0o600,
        ),
        unit(
            "usr/lib/systemd/system/bloom-session@.path",
            "[Unit]\nDescription=old session path\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/system/bloom-signer-rpc@.socket",
            "[Socket]\nListenStream=/run/bloom/%i/signer/rpc/signer.sock\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/system/bloom-signer-control@.socket",
            "[Socket]\nListenStream=/run/bloom/%i/signer/control/signer-control.sock\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/system/bloom-broker-rpc@.socket",
            "[Socket]\nListenStream=/run/bloom/%i/broker/rpc/broker.sock\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/system/bloom-broker-control@.socket",
            "[Socket]\nListenStream=/run/bloom/%i/broker/control/broker-control.sock\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/user/bloom-session.service",
            "[Unit]\nDescription=old session sentinel\n",
            0o644,
        ),
        unit(
            "usr/lib/systemd/user/bloom-machine.service",
            "[Unit]\nDescription=old machine\n",
            0o644,
        ),
    ];
    let ipv6 = root.join("usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket");
    if fs::symlink_metadata(&ipv6).is_ok() {
        fs::remove_file(&ipv6).unwrap();
    }
    for tracked in &layout {
        let path = root.join(tracked.relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &tracked.bytes).unwrap();
        set_linux_mode(&path, tracked.mode);
    }
    fs::write(
        root.join("usr/lib/systemd/system/unrelated-admin.service"),
        b"[Unit]\nDescription=administrator-owned\n",
    )
    .unwrap();
    layout
}

fn assert_pre_ipv6_linux_contract(root: &Path, layout: &[LinuxTrackedUnit]) {
    for tracked in layout {
        let path = root.join(tracked.relative);
        assert!(path.is_file(), "{} is missing", tracked.relative);
        assert_eq!(
            fs::read(&path).unwrap(),
            tracked.bytes,
            "{} was not restored byte for byte",
            tracked.relative
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            tracked.mode,
            "{} was not restored with its recorded mode",
            tracked.relative
        );
    }
    assert!(
        !root
            .join("usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket")
            .exists(),
        "the IPv6 ceremony socket that never existed in the old installation must be removed"
    );
    assert_eq!(
        fs::read(root.join("usr/lib/systemd/system/unrelated-admin.service")).unwrap(),
        b"[Unit]\nDescription=administrator-owned\n",
        "restoration must not touch administrator units"
    );
}

fn installed_nfs_port(root: &Path, uid: &str) -> u64 {
    let record: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join(format!("etc/bloom/enrollments/{uid}.json"))).unwrap(),
    )
    .unwrap();
    let port = record["nfs_port"].as_u64().unwrap();
    assert!((20000..=60999).contains(&port));
    port
}

fn run_linux_installer(root: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(release_script("install-linux.sh"));
    command.arg(args[0]).arg(root).args(&args[1..]);
    if args[0] == "install" {
        command.env("BLOOM_ALLOW_TEST_UNCLAIMED", "true");
    }
    command.env("BLOOM_HEALTH_TIMEOUT_SECONDS", "2");
    command.output().unwrap()
}

fn make_linux_candidate_payload(
    directory: &Path,
    name: &str,
    broker_binary: &[u8],
    manifest: &[u8],
) -> (PathBuf, String) {
    let payload = make_installer_payload(&directory.join(name));
    fs::write(payload.join("bin/bloom-broker"), broker_binary).unwrap();
    fs::write(payload.join("SHA256SUMS"), manifest).unwrap();
    let digest = hex::encode(Sha256::digest(manifest));
    (payload, digest)
}

/// A bash harness that evaluates the real installer functions (everything
/// the script defines before its `case` dispatch) and replaces only the
/// systemctl-integrating helpers with logging stubs. `interrupt` runs
/// `begin_linux_upgrade` and then performs the candidate unit writes up to
/// the requested boundary — `none`, `sockets`, `services`, or `all` — and
/// exits without the EXIT-trap rollback, simulating an interrupted process.
/// `rollback` performs the same writes and then runs the in-process rollback
/// the EXIT trap would. `recover` runs `recover_interrupted_linux_upgrade` on
/// the preserved transaction. `retry` recovers and then runs the install's
/// upgrade steps for the same candidate. `check` runs the pre-activation
/// state-record check and logs whether the upgrade is forward-only. The start stub fingerprints the units it
/// observes, so a startup attempt over mixed state is detectable in the log.
fn write_linux_upgrade_harness(directory: &Path) -> PathBuf {
    let script = directory.join("linux-upgrade-harness.sh");
    fs::write(
        &script,
        r##"#!/usr/bin/env bash
set -euo pipefail
installer="$1"; root="$2"; mode="$3"; log="$4"
stage="${5:-}"; old_digest="${6:-}"; new_digest="${7:-}"
# The evaluated installer prefix shifts the positional parameters, so every
# argument is captured before it is loaded.
eval "$(sed -n '1,/^case "$action" in$/p' "$installer" | sed '$d')"
# The harness asserts recovery itself; it must not re-run it from the trap.
cleanup_scratch() { status=$?; trap - EXIT; exit "$status"; }
stop_linux_release_set() { echo "stop" >> "$log"; }
rewrite_linux_release_set() { echo "rewrite $2 $3" >> "$log"; }
preflight_linux_release_set() { :; }
start_linux_release_set() {
  if [[ -e "$root/var/lib/bloom/start-fails" ]]; then
    echo "start refused" >> "$log"
    return 1
  fi
  printf 'start current=%s v4=%s broker=%s v6=%s\n' \
    "$(readlink "$1/usr/libexec/bloom/current")" \
    "$(sha256sum "$1/usr/lib/systemd/system/bloom-broker-ceremony@.socket" | cut -d' ' -f1)" \
    "$(sha256sum "$1/usr/lib/systemd/system/bloom-broker@.service" | cut -d' ' -f1)" \
    "$(test -e "$1/usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket" && echo present || echo absent)" >> "$log"
}
write_candidate_units() {
  unit_root="$root/usr/lib/systemd/system"
  user_unit_root="$root/usr/lib/systemd/user"
  if [[ "$stage" != none ]]; then
    printf 'candidate v4 socket\n' > "$unit_root/bloom-broker-ceremony@.socket"
    printf 'candidate v6 socket\n' > "$unit_root/bloom-broker-ceremony-ipv6@.socket"
    printf 'candidate session path\n' > "$unit_root/bloom-session@.path"
  fi
  if [[ "$stage" == services || "$stage" == all ]]; then
    printf 'candidate session unit\n' > "$user_unit_root/bloom-session.service"
    printf 'candidate machine unit\n' > "$user_unit_root/bloom-machine.service"
    printf 'candidate broker unit\n' > "$unit_root/bloom-broker@.service"
    printf 'candidate signer unit\n' > "$unit_root/bloom-signer@.service"
  fi
  if [[ "$stage" == all ]]; then
    rm -f -- "$unit_root/bloom-signer-rpc@.socket" \
      "$unit_root/bloom-signer-control@.socket" \
      "$unit_root/bloom-broker-rpc@.socket" \
      "$unit_root/bloom-broker-control@.socket"
  fi
}
# Installs the candidate's state declaration as install_linux_release would.
# var/lib/bloom/candidate-broker-state can hold "current downgrade_floor
# migration_floor" for the candidate's Broker.
stage_candidate_release() {
  local release="$root/usr/libexec/bloom/releases/$new_digest"
  local raised="$root/var/lib/bloom/candidate-broker-state" state=""
  [[ ! -f "$raised" ]] || state="$(<"$raised")"
  mkdir -p "$release"
  awk -v state="$state" '
    BEGIN { split(state, value, " ") }
    /^\[/ { broker = ($0 == "[state.broker]") }
    broker && state != "" && $1 == "current" { $0 = "current = " value[1] }
    broker && state != "" && $1 == "downgrade_floor" { $0 = "downgrade_floor = " value[2] }
    broker && state != "" && $1 == "migration_floor" { $0 = "migration_floor = " value[3] }
    { print }
  ' "$(dirname "$installer")/compatibility-v1.toml" > "$release/compatibility-v1.toml"
}
# Only forward-only recovery selects the candidate; other tests install the
# candidate digest from their own payloads afterwards.
begin_upgrade() {
  stage_candidate_release
  begin_linux_upgrade "$root" "$old_digest" "$new_digest"
  [[ -e "$upgrade_transaction/forward-only" ]] ||
    command rm -rf -- "$root/usr/libexec/bloom/releases/$new_digest"
}
case "$mode" in
  interrupt)
    begin_upgrade
    write_candidate_units
    ;;
  rollback)
    begin_upgrade
    write_candidate_units
    rollback_linux_upgrade
    ;;
  finish-killed)
    # The upgrade succeeds, then the process dies while deleting the
    # transaction, after removing its forward-only marker.
    rm() {
      if [[ "${*: -1}" == *upgrade-transaction* ]]; then
        command rm -f -- "${*: -1}/forward-only"
        kill -9 $$
      fi
      command rm "$@"
    }
    begin_upgrade
    write_candidate_units
    finish_linux_upgrade
    ;;
  recover)
    recover_interrupted_linux_upgrade "$root"
    ;;
  check)
    stage_candidate_release
    check_linux_candidate_state "$root" "$old_digest" "$new_digest"
    if linux_upgrade_is_forward_only "$root" "$old_digest" "$new_digest"; then
      echo "forward-only" >> "$log"
    fi
    ;;
  retry)
    # The install dispatch after recovery, requesting the kept candidate.
    recover_interrupted_linux_upgrade "$root"
    if linux_release_upgrade_required "$new_digest" "$new_digest"; then
      begin_linux_upgrade "$root" "$new_digest" "$new_digest"
      stop_linux_release_set "$root"
      start_linux_release_set "$root" || { rollback_linux_upgrade; exit 1; }
      finish_linux_upgrade
    fi
    ;;
esac
"##,
    )
    .unwrap();
    set_linux_mode(&script, 0o755);
    script
}

fn run_linux_upgrade_harness(
    script: &Path,
    installer: &Path,
    root: &Path,
    mode: &str,
    log: &Path,
    extra_args: &[&str],
) -> std::process::Output {
    Command::new(script)
        .arg(installer)
        .arg(root)
        .arg(mode)
        .arg(log)
        .args(extra_args)
        .output()
        .unwrap()
}

/// Installs the default fixture payload once, rewrites the tree into the
/// pre-IPv6 layout, and returns the layout plus the digests.
fn stage_interrupted_linux_root(
    directory: &Path,
    harness: &Path,
    stage: &str,
) -> (PathBuf, Vec<LinuxTrackedUnit>, String, String) {
    let (root, layout, old_digest, new_digest, _) =
        stage_linux_upgrade_root(directory, harness, "interrupt", stage, |_| {});
    (root, layout, old_digest, new_digest)
}

/// Like `stage_interrupted_linux_root`, but runs the harness in `mode` and
/// lets the caller shape the installed tree before the upgrade snapshots it.
fn stage_linux_upgrade_root(
    directory: &Path,
    harness: &Path,
    mode: &str,
    stage: &str,
    prepare: impl FnOnce(&Path),
) -> (
    PathBuf,
    Vec<LinuxTrackedUnit>,
    String,
    String,
    std::process::Output,
) {
    let root = directory.join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.join("release-a"));
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let installed = run_linux_installer(
        &root,
        &["install", "1000", "alice", payload.to_str().unwrap()],
    );
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let layout = apply_pre_ipv6_linux_layout(&root);
    prepare(&root);
    let new_digest = hex::encode(Sha256::digest(b"upgraded manifest\n"));
    let log = directory.join(format!("{mode}-{stage}.log"));
    let staged = run_linux_upgrade_harness(
        harness,
        &release_script("install-linux.sh"),
        &root,
        mode,
        &log,
        &[stage, &old_digest, &new_digest],
    );
    if mode == "interrupt" {
        assert!(
            staged.status.success(),
            "{}",
            String::from_utf8_lossy(&staged.stderr)
        );
    }
    (root, layout, old_digest, new_digest, staged)
}

#[test]
fn linux_upgrade_failure_restores_the_previous_unit_contract_before_restart() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload_a = make_installer_payload(&directory.path().join("release-a"));
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let (payload_b, new_digest) = make_linux_candidate_payload(
        directory.path(),
        "release-b",
        b"upgraded broker\n",
        b"upgraded manifest\n",
    );
    let installed = run_linux_installer(
        &root,
        &["install", "1000", "alice", payload_a.to_str().unwrap()],
    );
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let layout = apply_pre_ipv6_linux_layout(&root);
    let nfs_port = installed_nfs_port(&root, "1000");

    // Force the upgrade to fail after the candidate unit writes: the
    // fstab-authorized mount path must be a real directory.
    let mount_path = root.join("home/alice/bloom");
    fs::remove_dir_all(&mount_path).unwrap();
    std::os::unix::fs::symlink(directory.path().join("not-a-mount-target"), &mount_path).unwrap();
    let failed = run_linux_installer(
        &root,
        &["install", "1000", "alice", payload_b.to_str().unwrap()],
    );
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr)
            .contains("Bloom mount path is not a real directory")
    );

    // The EXIT-trap rollback restored the previous coherent installation.
    assert_eq!(
        fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
        format!("releases/{old_digest}")
    );
    assert_eq!(
        fs::read(root.join("usr/libexec/bloom/current/bloom-broker")).unwrap(),
        fs::read(payload_a.join("bin/bloom-broker")).unwrap(),
        "the previous Broker binary selection must be restored"
    );
    assert_pre_ipv6_linux_contract(&root, &layout);
    let enrollment = fs::read_to_string(root.join("etc/bloom/enrollments/1000.json")).unwrap();
    assert!(enrollment.contains(&format!("\"release_digest\":\"{old_digest}\"")));
    assert!(enrollment.contains("\"state\":\"active\""));
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/1000/machine.env")).unwrap(),
        format!(
            "BLOOM_CHECKOUT_SOCKET=/run/bloom/1000/checkout/rpc/checkout.sock\n\
             BLOOM_CHECKOUT_UID=65533\n\
             BLOOM_NFS_LISTEN=127.0.0.1:{nfs_port}\nBLOOM_RELEASE_DIGEST={old_digest}\n"
        )
    );
    assert!(
        fs::read_to_string(root.join("etc/bloom/1000/broker/config.json"))
            .unwrap()
            .contains(&old_digest)
    );
    assert!(
        !root.join("var/lib/bloom/upgrade-transaction").exists(),
        "a completed rollback must clear the transaction"
    );

    // With the fault removed, the same candidate upgrade succeeds and a
    // same-release repair still works.
    fs::remove_file(&mount_path).unwrap();
    for attempt in 1..=2 {
        let retried = run_linux_installer(
            &root,
            &["install", "1000", "alice", payload_b.to_str().unwrap()],
        );
        assert!(
            retried.status.success(),
            "attempt {attempt}: {}",
            String::from_utf8_lossy(&retried.stderr)
        );
        assert_eq!(
            fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
            format!("releases/{new_digest}")
        );
        assert_eq!(
            fs::read(root.join("usr/libexec/bloom/current/bloom-broker")).unwrap(),
            b"upgraded broker\n"
        );
        assert!(
            root.join("usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket")
                .is_file()
        );
        for obsolete in [
            "signer-rpc",
            "signer-control",
            "broker-rpc",
            "broker-control",
        ] {
            assert!(
                !root
                    .join(format!("usr/lib/systemd/system/bloom-{obsolete}@.socket"))
                    .exists()
            );
        }
        assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());
    }
}

/// Sets the harness candidate's Broker `current downgrade_floor migration_floor`.
fn set_linux_candidate_broker_state(root: &Path, state: &str) {
    fs::create_dir_all(root.join("var/lib/bloom")).unwrap();
    fs::write(root.join("var/lib/bloom/candidate-broker-state"), state).unwrap();
}

/// Makes the harness candidate write Broker state 4 that the installed
/// state-3 readers cannot open.
fn raise_linux_candidate_broker_state(root: &Path) {
    set_linux_candidate_broker_state(root, "4 4 1");
}

/// The candidate's declared state decides, before anything changes, whether
/// the upgrade may proceed and whether it can roll back, as on macOS.
#[test]
fn linux_candidate_state_record_gates_the_upgrade() {
    let harness_directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(harness_directory.path());
    let installer = release_script("install-linux.sh");
    // The installed release declares compatibility-v1.toml's Broker state 3.
    // (candidate state, refusal, forward-only)
    let cases = [
        ("3 3 1", None, false),
        ("4 3 1", None, false),
        ("4 4 1", None, true),
        (
            "2 2 1",
            Some("broker state-schema downgrade rejected"),
            false,
        ),
        ("5 5 4", Some("below the candidate migration floor"), false),
        ("4 1 2", Some("malformed broker state"), false),
    ];
    for (state, refusal, forward_only) in cases {
        let directory = tempfile::tempdir().unwrap();
        let (root, old_digest, new_digest, _staged) =
            stage_forward_only_linux_upgrade(directory.path(), &harness, "interrupt", |root| {
                set_linux_candidate_broker_state(root, state)
            });
        // The staged interrupt is irrelevant here; only the records matter.
        fs::remove_dir_all(root.join("var/lib/bloom/upgrade-transaction")).unwrap();
        let log = directory.path().join("check.log");
        let checked = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "check",
            &log,
            &["all", &old_digest, &new_digest],
        );
        let stderr = String::from_utf8_lossy(&checked.stderr);
        match refusal {
            Some(message) => {
                assert!(!checked.status.success(), "{state}");
                assert!(stderr.contains(message), "{state}: {stderr}");
            }
            None => {
                assert!(checked.status.success(), "{state}: {stderr}");
                let log = fs::read_to_string(&log).unwrap_or_default();
                assert_eq!(log.contains("forward-only"), forward_only, "{state}");
            }
        }
    }
}

/// Upgrades that the candidate's declared state versions make forward-only.
fn stage_forward_only_linux_upgrade(
    directory: &Path,
    harness: &Path,
    mode: &str,
    prepare: impl FnOnce(&Path),
) -> (PathBuf, String, String, std::process::Output) {
    let (root, _layout, old_digest, new_digest, staged) =
        stage_linux_upgrade_root(directory, harness, mode, "all", prepare);
    (root, old_digest, new_digest, staged)
}

/// A candidate that declares a newer Broker state, or that upgrades a
/// release with no state record, migrates state on its first start. When it
/// then fails, neither the in-process rollback nor recovery may put the
/// previous release back over that state.
#[test]
fn linux_forward_only_upgrade_failure_keeps_the_candidate() {
    let harness_directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(harness_directory.path());
    let installer = release_script("install-linux.sh");
    fn drop_installed_record(root: &Path) {
        let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
        fs::remove_file(root.join(format!(
            "usr/libexec/bloom/releases/{old_digest}/compatibility-v1.toml"
        )))
        .unwrap();
    }
    let cases = [
        (
            "newer broker state",
            raise_linux_candidate_broker_state as fn(&Path),
        ),
        ("no installed state record", drop_installed_record),
    ];
    for (case, prepare) in cases {
        let directory = tempfile::tempdir().unwrap();
        let (root, old_digest, new_digest, failed) =
            stage_forward_only_linux_upgrade(directory.path(), &harness, "rollback", prepare);
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(!failed.status.success(), "{case}: {stderr}");
        assert!(
            stderr.contains("state migration is forward-only"),
            "{case}: {stderr}"
        );
        let log = fs::read_to_string(directory.path().join("rollback-all.log")).unwrap();
        assert!(!log.contains("start"), "{case}: {log}");
        let transaction = root.join("var/lib/bloom/upgrade-transaction");
        assert!(transaction.join("forward-only").is_file(), "{case}");

        let recover_log = directory.path().join("recover.log");
        let recovered = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "recover",
            &recover_log,
            &[&old_digest, &new_digest],
        );
        let stderr = String::from_utf8_lossy(&recovered.stderr);
        assert!(recovered.status.success(), "{case}: {stderr}");
        assert!(stderr.contains("forward-only"), "{case}: {stderr}");
        assert_eq!(
            fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
            PathBuf::from(format!("releases/{new_digest}")),
            "{case}"
        );
        let log = fs::read_to_string(&recover_log).unwrap();
        assert!(
            log.contains(&format!("rewrite {new_digest} active")),
            "{case}: {log}"
        );
        assert!(!log.contains("start"), "{case}: {log}");
        // Recovery alone has not health-checked the candidate.
        assert!(transaction.join("forward-only").is_file(), "{case}");

        // Retrying the same candidate still runs the health-gated start; a
        // failed start keeps the candidate and the transaction.
        fs::write(root.join("var/lib/bloom/start-fails"), "").unwrap();
        let retry_log = directory.path().join("retry.log");
        let retried = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "retry",
            &retry_log,
            &["all", &old_digest, &new_digest],
        );
        assert!(!retried.status.success(), "{case}");
        let log = fs::read_to_string(&retry_log).unwrap();
        assert!(log.contains("start refused"), "{case}: {log}");
        assert!(transaction.join("forward-only").is_file(), "{case}");

        fs::remove_file(root.join("var/lib/bloom/start-fails")).unwrap();
        let retried = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "retry",
            &retry_log,
            &["all", &old_digest, &new_digest],
        );
        let stderr = String::from_utf8_lossy(&retried.stderr);
        assert!(retried.status.success(), "{case}: {stderr}");
        let log = fs::read_to_string(&retry_log).unwrap();
        assert!(
            log.contains(&format!("start current=releases/{new_digest}")),
            "{case}: {log}"
        );
        assert!(!transaction.exists(), "{case}");
    }
}

/// A process killed while deleting a forward-only transaction must not leave
/// one that recovery would roll back over migrated state.
#[test]
fn linux_upgrade_interrupted_cleanup_never_rolls_back_a_forward_only_upgrade() {
    let harness_directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(harness_directory.path());
    let directory = tempfile::tempdir().unwrap();
    let (root, old_digest, new_digest, killed) =
        stage_forward_only_linux_upgrade(directory.path(), &harness, "finish-killed", |root| {
            raise_linux_candidate_broker_state(root)
        });
    assert!(!killed.status.success());
    let recovered = run_linux_upgrade_harness(
        &harness,
        &release_script("install-linux.sh"),
        &root,
        "recover",
        &directory.path().join("recover.log"),
        &[&old_digest, &new_digest],
    );
    let stderr = String::from_utf8_lossy(&recovered.stderr);
    assert!(recovered.status.success(), "{stderr}");
    assert!(!stderr.contains("restoring"), "{stderr}");
    let leftovers: Vec<_> = fs::read_dir(root.join("var/lib/bloom"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with("upgrade-transaction"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn linux_interrupted_upgrade_recovery_restores_before_any_restart() {
    let directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(directory.path());
    let installer = release_script("install-linux.sh");

    for stage in ["none", "sockets", "services", "all"] {
        let stage_root = tempfile::tempdir().unwrap();
        let (root, layout, old_digest, new_digest) =
            stage_interrupted_linux_root(stage_root.path(), &harness, stage);
        assert!(
            root.join("var/lib/bloom/upgrade-transaction/schema")
                .is_file(),
            "the interrupted transaction must be preserved at stage {stage}"
        );

        let log = stage_root.path().join("recover.log");
        let recovered = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "recover",
            &log,
            &[&old_digest, &new_digest],
        );
        assert!(
            recovered.status.success(),
            "stage {stage}: {}",
            String::from_utf8_lossy(&recovered.stderr)
        );
        let log = fs::read_to_string(&log).unwrap();
        let stop = log
            .find("stop\n")
            .unwrap_or_else(|| panic!("no stop at {stage}"));
        let rewrite = log
            .find(&format!("rewrite {old_digest} active"))
            .unwrap_or_else(|| panic!("no metadata restore at {stage}"));
        assert!(
            stop < rewrite,
            "the release set must stop before it is restored at {stage}"
        );
        // Recovery restarts the previous release only after restoring it.
        let start = log
            .find(&format!("start current=releases/{old_digest} "))
            .unwrap_or_else(|| panic!("no restart of the restored release at {stage}: {log}"));
        assert!(
            rewrite < start && log.contains("v6=absent"),
            "recovery must restart only the restored release at {stage}: {log}"
        );
        assert_eq!(
            fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
            format!("releases/{old_digest}")
        );
        assert_pre_ipv6_linux_contract(&root, &layout);
        assert!(
            !root.join("var/lib/bloom/upgrade-transaction").exists(),
            "successful recovery must clear the transaction at {stage}"
        );
    }

    // Retrying the interrupted candidate and an alternate requested release
    // both go through the same entrypoint path after recovery.
    for (name, payload_directory, digest_marker) in [
        ("same-candidate", "release-b", "upgraded manifest\n"),
        ("alternate-release", "release-a", "test payload\n"),
    ] {
        let retry_root = tempfile::tempdir().unwrap();
        let (root, _layout, old_digest, new_digest) =
            stage_interrupted_linux_root(retry_root.path(), &harness, "services");
        let payload = if name == "same-candidate" {
            make_linux_candidate_payload(
                retry_root.path(),
                payload_directory,
                b"upgraded broker\n",
                b"upgraded manifest\n",
            )
            .0
        } else {
            make_installer_payload(&retry_root.path().join(payload_directory))
        };
        let log = retry_root.path().join("retry.log");
        let recovered = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "recover",
            &log,
            &[&old_digest, &new_digest],
        );
        assert!(
            recovered.status.success(),
            "{}: {}",
            name,
            String::from_utf8_lossy(&recovered.stderr)
        );
        let installed = run_linux_installer(
            &root,
            &["install", "1000", "alice", payload.to_str().unwrap()],
        );
        assert!(
            installed.status.success(),
            "{}: {}",
            name,
            String::from_utf8_lossy(&installed.stderr)
        );
        let expected = hex::encode(Sha256::digest(digest_marker.as_bytes()));
        assert_eq!(
            fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
            format!("releases/{expected}"),
            "{name} must finish on its requested release"
        );
        assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());
    }
}

#[test]
fn linux_upgrade_recovery_failure_preserves_the_transaction_and_retries() {
    let directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(directory.path());
    let installer = release_script("install-linux.sh");

    for variant in [
        "missing-manifest",
        "untracked-path",
        "duplicate-entry",
        "incomplete",
        "missing-content",
        "content-symlink",
    ] {
        let variant_root = tempfile::tempdir().unwrap();
        let (root, layout, old_digest, new_digest) =
            stage_interrupted_linux_root(variant_root.path(), &harness, "all");
        let transaction = root.join("var/lib/bloom/upgrade-transaction");
        let manifest = transaction.join("units/manifest");
        let original_manifest = fs::read_to_string(&manifest).unwrap();
        match variant {
            "missing-manifest" => fs::remove_file(&manifest).unwrap(),
            "untracked-path" => fs::write(
                &manifest,
                format!("{original_manifest}present 644 etc/passwd\n"),
            )
            .unwrap(),
            "duplicate-entry" => {
                let first = original_manifest.lines().next().unwrap().to_string();
                fs::write(&manifest, format!("{original_manifest}{first}\n")).unwrap();
            }
            "incomplete" => {
                let reduced: String = original_manifest
                    .lines()
                    .filter(|line| !line.ends_with("bloom-signer@.service"))
                    .collect::<Vec<_>>()
                    .join("\n");
                fs::write(&manifest, format!("{reduced}\n")).unwrap();
            }
            "missing-content" => {
                fs::remove_file(
                    transaction.join("units/files/usr/lib/systemd/system/bloom-signer@.service"),
                )
                .unwrap();
            }
            "content-symlink" => {
                let content =
                    transaction.join("units/files/usr/lib/systemd/system/bloom-signer@.service");
                fs::remove_file(&content).unwrap();
                std::os::unix::fs::symlink("/etc/passwd", &content).unwrap();
            }
            _ => unreachable!(),
        }

        let log = variant_root.path().join("recover.log");
        let recovered = run_linux_upgrade_harness(
            &harness,
            &installer,
            &root,
            "recover",
            &log,
            &[&old_digest, &new_digest],
        );
        assert!(!recovered.status.success(), "{variant} must fail closed");
        let stderr = String::from_utf8_lossy(&recovered.stderr);
        assert!(
            stderr.contains("could not restore installed units") || stderr.contains("snapshot"),
            "{variant} must report the restoration failure: {stderr}"
        );
        assert!(
            !fs::read_to_string(&log).unwrap().contains("start"),
            "{variant} must never reach service startup"
        );
        assert!(
            transaction.join("schema").is_file(),
            "{variant} must preserve the transaction for retry"
        );
        assert_eq!(
            fs::read(root.join("usr/lib/systemd/system/bloom-broker-ceremony@.socket")).unwrap(),
            b"candidate v4 socket\n",
            "{variant} must leave the installation untouched, not half restored"
        );

        if variant == "missing-manifest" {
            // Once the fault is repaired, retrying recovery completes.
            fs::write(&manifest, original_manifest).unwrap();
            let retry_log = variant_root.path().join("retry.log");
            let retried = run_linux_upgrade_harness(
                &harness,
                &installer,
                &root,
                "recover",
                &retry_log,
                &[&old_digest, &new_digest],
            );
            assert!(
                retried.status.success(),
                "{}",
                String::from_utf8_lossy(&retried.stderr)
            );
            assert_pre_ipv6_linux_contract(&root, &layout);
            assert!(!transaction.exists());
        }
    }

    // A filesystem fault during restoration keeps startup away, and removing
    // the fault lets the retry complete.
    let fault_root = tempfile::tempdir().unwrap();
    let (root, layout, old_digest, new_digest) =
        stage_interrupted_linux_root(fault_root.path(), &harness, "all");
    set_linux_mode(&root.join("usr/lib/systemd/system"), 0o500);
    let log = fault_root.path().join("recover.log");
    let blocked = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "recover",
        &log,
        &[&old_digest, &new_digest],
    );
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("could not restore installed units"));
    assert!(!fs::read_to_string(&log).unwrap().contains("start"));
    assert!(
        root.join("var/lib/bloom/upgrade-transaction/schema")
            .is_file()
    );
    set_linux_mode(&root.join("usr/lib/systemd/system"), 0o755);
    let retry_log = fault_root.path().join("retry.log");
    let retried = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "recover",
        &retry_log,
        &[&old_digest, &new_digest],
    );
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    assert_pre_ipv6_linux_contract(&root, &layout);
    assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());

    // A previous release that cannot pass its health gate — the release a
    // host is upgrading away from — must not strand the host. The in-process
    // rollback restores it coherently, fails its health gate, and keeps the
    // transaction. Recovery then restores it, clears the transaction, and
    // attempts a restart without gating on it, and the retried upgrade to the
    // candidate completes.
    let health_root = tempfile::tempdir().unwrap();
    let (root, layout, old_digest, new_digest, rolled_back) =
        stage_linux_upgrade_root(health_root.path(), &harness, "rollback", "all", |root| {
            fs::create_dir_all(root.join("var/lib/bloom")).unwrap();
            fs::write(root.join("var/lib/bloom/start-fails"), b"1").unwrap();
        });
    assert!(!rolled_back.status.success());
    let rollback_log = fs::read_to_string(health_root.path().join("rollback-all.log")).unwrap();
    assert!(rollback_log.contains("start refused"));
    assert!(
        String::from_utf8_lossy(&rolled_back.stderr).contains("transaction preserved for retry")
    );
    assert!(
        root.join("var/lib/bloom/upgrade-transaction/schema")
            .is_file()
    );
    assert_pre_ipv6_linux_contract(&root, &layout);

    let log = health_root.path().join("recover.log");
    let recovered = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "recover",
        &log,
        &[&old_digest, &new_digest],
    );
    assert!(
        recovered.status.success(),
        "recovery must not depend on the previous release's health: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(fs::read_to_string(&log).unwrap().contains("start refused"));
    assert!(String::from_utf8_lossy(&recovered.stderr).contains("did not start cleanly"));
    assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());
    assert_pre_ipv6_linux_contract(&root, &layout);

    let (candidate, _) = make_linux_candidate_payload(
        health_root.path(),
        "release-b",
        b"upgraded broker\n",
        b"upgraded manifest\n",
    );
    let upgraded = run_linux_installer(
        &root,
        &["install", "1000", "alice", candidate.to_str().unwrap()],
    );
    assert!(
        upgraded.status.success(),
        "{}",
        String::from_utf8_lossy(&upgraded.stderr)
    );
    assert_eq!(
        fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
        format!("releases/{new_digest}")
    );
    assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());
}

/// Uninstall refuses while an interrupted upgrade is pending: the installed
/// units, binaries, and release metadata may be mixed until recovery restores
/// the previous installation. Once recovery has run, uninstall proceeds.
#[test]
fn linux_uninstall_refuses_while_an_interrupted_upgrade_is_pending() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.path().join("release-a"));
    install_linux_logins(&root, &payload, &[("1000", "alice"), ("2000", "bob")]);
    let harness = write_linux_upgrade_harness(directory.path());
    let installer = release_script("install-linux.sh");
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let new_digest = hex::encode(Sha256::digest(b"upgraded manifest\n"));
    let interrupted = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "interrupt",
        &directory.path().join("interrupt.log"),
        &["all", &old_digest, &new_digest],
    );
    assert!(
        interrupted.status.success(),
        "{}",
        String::from_utf8_lossy(&interrupted.stderr)
    );
    let transaction = root.join("var/lib/bloom/upgrade-transaction");
    let uninstall = || {
        Command::new(&installer)
            .args(["uninstall", "--retain-custody"])
            .arg(&root)
            .arg("2000")
            .output()
            .unwrap()
    };

    let refused = uninstall();
    assert_eq!(refused.status.code(), Some(65));
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("an interrupted Linux upgrade must be recovered first")
    );
    assert!(root.join("etc/bloom/enrollments/2000.json").is_file());
    assert!(transaction.join("schema").is_file());

    let recovered = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "recover",
        &directory.path().join("recover.log"),
        &[&old_digest, &new_digest],
    );
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(!transaction.exists());
    let uninstalled = uninstall();
    assert!(
        uninstalled.status.success(),
        "{}",
        String::from_utf8_lossy(&uninstalled.stderr)
    );
    assert!(root.join("etc/bloom/retained/2000.json").is_file());
}

/// Writes a harness that evaluates the real installer functions and treats
/// the staged root as a live host, with systemctl, runuser, and the
/// authenticated health check replaced by logging stubs. A marker file
/// `fail-<words>` under the root makes the matching stub fail.
fn write_linux_live_harness(directory: &Path, body: &str) -> PathBuf {
    let script = directory.join("linux-live-harness.sh");
    fs::write(
        &script,
        format!(
            r##"#!/usr/bin/env bash
set -euo pipefail
# The evaluated installer prefix shifts the positional parameters, so every
# argument is captured before it is loaded.
installer="$1"; root="$2"; log="$3"
arg1="${{4:-}}"; arg2="${{5:-}}"; arg3="${{6:-}}"
eval "$(sed -n '1,/^case "$action" in$/p' "$installer" | sed '$d')"
cleanup_scratch() {{ status=$?; trap - EXIT; exit "$status"; }}
linux_root_is_live() {{ return 0; }}
stub_fails() {{
  local marker
  marker="$root/fail-$(printf '%s' "$*" | tr ' /@' '---')"
  [[ -e "$marker" ]]
}}
systemctl() {{
  echo "systemctl $*" >> "$log"
  ! stub_fails systemctl "$@"
}}
runuser() {{ echo "runuser $*" >> "$log"; }}
require_linux_triad_health() {{
  echo "health $2" >> "$log"
  ! stub_fails health "$2"
}}
{body}
"##
        ),
    )
    .unwrap();
    set_linux_mode(&script, 0o755);
    script
}

fn install_linux_logins(root: &Path, payload: &Path, logins: &[(&str, &str)]) {
    for (uid, user) in logins {
        let installed =
            run_linux_installer(root, &["install", uid, user, payload.to_str().unwrap()]);
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
    }
}

#[test]
fn linux_same_release_reinstall_skips_only_services_a_retained_uninstall_removed() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.path().join("payload"));
    install_linux_logins(&root, &payload, &[("1000", "alice")]);
    // systemctl knows a unit exactly while its template is installed. The
    // reinstall selects the retained release before this dispatch runs.
    let release_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let harness = write_linux_live_harness(
        directory.path(),
        r#"
systemctl() {
  printf '%s\n' "$*" >> "$log"
  local template="$root/usr/lib/systemd/system/${2%@*}@.service"
  case "$1:${3:-}" in
    show:--property=LoadState)
      if [[ -f "$template" ]]; then echo loaded; else echo not-found; fi ;;
    show:--property=ActiveState) echo inactive ;;
    stop:*) [[ -f "$template" ]] || { echo "Unit $2 not loaded" >&2; return 5; } ;;
    *) return 64 ;;
  esac
}
switch_linux_release "$root" "$arg1"
stop_linux_same_release_services "$root" 1000
"#,
    );
    let service_stops = |name: &str| -> Vec<String> {
        let log = directory.path().join(name);
        let output = Command::new(&harness)
            .arg(release_script("install-linux.sh"))
            .arg(&root)
            .arg(&log)
            .arg(&release_digest)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("stop "))
            .filter(|unit| unit.ends_with("@1000.service"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        service_stops("installed.log"),
        ["bloom-broker@1000.service", "bloom-signer@1000.service"]
    );

    let uninstalled = Command::new(release_script("install-linux.sh"))
        .args(["uninstall", "--retain-custody"])
        .arg(&root)
        .arg("1000")
        .output()
        .unwrap();
    assert!(
        uninstalled.status.success(),
        "{}",
        String::from_utf8_lossy(&uninstalled.stderr)
    );
    for service in ["broker", "signer"] {
        assert!(
            !root
                .join(format!("usr/lib/systemd/system/bloom-{service}@.service"))
                .exists()
        );
    }
    assert!(service_stops("retained.log").is_empty());
}

#[test]
fn linux_reinstall_service_stop_only_skips_missing_inactive_units() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let harness = write_linux_live_harness(
        directory.path(),
        r#"
systemctl() {
  printf '%s\n' "$*" >> "$log"
  case "$1:${3:-}" in
    show:--property=LoadState)
      [[ "$arg1" != query-failed ]] || return 9
      echo "$arg1" ;;
    show:--property=ActiveState)
      [[ "$arg2" != query-failed ]] || return 10
      echo "$arg2" ;;
    stop:*) return "$arg3" ;;
    *) return 64 ;;
  esac
}
stop_linux_service_if_present bloom-broker@1000.service
"#,
    );
    for (load, active, stop, expected, calls_stop) in [
        ("not-found", "inactive", "5", 0, false),
        ("loaded", "active", "0", 0, true),
        ("loaded", "inactive", "7", 7, true),
        ("not-found", "active", "7", 7, true),
        ("query-failed", "inactive", "0", 9, false),
        ("not-found", "query-failed", "0", 10, false),
        ("error", "inactive", "7", 7, true),
    ] {
        let log = directory.path().join(format!("{load}-{active}-{stop}.log"));
        let output = Command::new(&harness)
            .arg(release_script("install-linux.sh"))
            .arg(&root)
            .arg(&log)
            .args([load, active, stop])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{load}/{active}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(&log)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("stop ")),
            calls_stop
        );
    }
}

/// Rollback runs with errexit suspended. Starting and stopping the release
/// set must still report a failure from any login, not only the last one,
/// and a rollback whose first login stays unhealthy must keep the
/// transaction instead of reporting success.
#[test]
fn linux_release_set_start_and_stop_fail_when_any_login_fails() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(&directory.path().join("release-a"));
    install_linux_logins(&root, &payload, &[("1000", "alice"), ("2000", "bob")]);
    let harness = write_linux_live_harness(
        directory.path(),
        r#"
case "$arg1" in
  start)
    if start_linux_release_set "$root"; then echo "start ok"; else echo "start failed"; fi
    ;;
  stop)
    if stop_linux_release_set "$root"; then echo "stop ok"; else echo "stop failed"; fi
    ;;
  rollback)
    begin_linux_upgrade "$root" "$arg2" "$arg3"
    if rollback_linux_upgrade; then echo "rollback ok"; else echo "rollback failed"; fi
    ;;
esac
"#,
    );
    let installer = release_script("install-linux.sh");
    let run = |log: &Path, args: &[&str]| {
        Command::new(&harness)
            .arg(&installer)
            .arg(&root)
            .arg(log)
            .args(args)
            .output()
            .unwrap()
    };

    // The first login fails its health gate; the second is still started,
    // and the set reports failure.
    fs::write(root.join("fail-health-1000"), b"").unwrap();
    let log = directory.path().join("start.log");
    let started = run(&log, &["start"]);
    assert_eq!(
        String::from_utf8_lossy(&started.stdout).trim(),
        "start failed"
    );
    let log = fs::read_to_string(&log).unwrap();
    assert!(
        log.contains("health 1000") && log.contains("health 2000"),
        "{log}"
    );
    fs::remove_file(root.join("fail-health-1000")).unwrap();

    // With every login healthy, the set starts.
    let log = directory.path().join("start-ok.log");
    assert_eq!(
        String::from_utf8_lossy(&run(&log, &["start"]).stdout).trim(),
        "start ok"
    );

    // A failed Broker stop for the first login is reported even though the
    // last stop succeeds.
    fs::write(
        root.join("fail-systemctl-stop-bloom-broker-1000.service"),
        b"",
    )
    .unwrap();
    let log = directory.path().join("stop.log");
    assert_eq!(
        String::from_utf8_lossy(&run(&log, &["stop"]).stdout).trim(),
        "stop failed"
    );
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .contains("bloom-signer@2000.service")
    );
    fs::remove_file(root.join("fail-systemctl-stop-bloom-broker-1000.service")).unwrap();

    // A rollback whose first login stays unhealthy keeps the transaction.
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let new_digest = hex::encode(Sha256::digest(b"upgraded manifest\n"));
    fs::write(root.join("fail-health-1000"), b"").unwrap();
    let log = directory.path().join("rollback.log");
    let rolled_back = run(&log, &["rollback", &old_digest, &new_digest]);
    assert_eq!(
        String::from_utf8_lossy(&rolled_back.stdout).trim(),
        "rollback failed",
        "{}",
        String::from_utf8_lossy(&rolled_back.stderr)
    );
    assert!(
        root.join("var/lib/bloom/upgrade-transaction/schema")
            .is_file(),
        "a rollback with an unhealthy login must keep its transaction"
    );
}

#[test]
fn linux_installer_requires_ipv6_loopback_on_a_live_host() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let harness = write_linux_live_harness(
        directory.path(),
        r#"
if require_linux_ipv6_loopback "$arg1"; then echo "available"; else echo "unavailable $?"; fi
"#,
    );
    let installer = release_script("install-linux.sh");
    let loopback_v6 = "00000000000000000000000000000001 01 80 10 80       lo\n";
    let other_v6 = "fe800000000000000000000000000001 02 40 20 80     eth0\n";
    for (name, disable_ipv6, if_inet6, expected) in [
        ("enabled", Some("0\n"), Some(loopback_v6), "available"),
        ("kernel-disabled", None, None, "unavailable 69"),
        (
            "sysctl-disabled",
            Some("1\n"),
            Some(loopback_v6),
            "unavailable 69",
        ),
        (
            "no-loopback-address",
            Some("0\n"),
            Some(other_v6),
            "unavailable 69",
        ),
        ("no-address-table", Some("0\n"), None, "unavailable 69"),
    ] {
        let proc_root = directory.path().join(name);
        if let Some(value) = disable_ipv6 {
            let sysctl = proc_root.join("sys/net/ipv6/conf/lo/disable_ipv6");
            fs::create_dir_all(sysctl.parent().unwrap()).unwrap();
            fs::write(sysctl, value).unwrap();
        }
        if let Some(table) = if_inet6 {
            fs::create_dir_all(proc_root.join("net")).unwrap();
            fs::write(proc_root.join("net/if_inet6"), table).unwrap();
        }
        let output = Command::new(&harness)
            .arg(&installer)
            .arg(&root)
            .arg(directory.path().join(format!("{name}.log")))
            .arg(&proc_root)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            expected,
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected != "available" {
            assert!(String::from_utf8_lossy(&output.stderr).contains("requires IPv6 loopback"));
        }
    }
}

#[test]
fn linux_upgrade_recovery_shares_templates_and_rejects_foreign_transactions() {
    let directory = tempfile::tempdir().unwrap();
    let harness = write_linux_upgrade_harness(directory.path());
    let installer = release_script("install-linux.sh");
    let payload = make_installer_payload(&directory.path().join("release-a"));
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    let new_digest = hex::encode(Sha256::digest(b"upgraded manifest\n"));

    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    for (uid, user) in [("1000", "alice"), ("2000", "bob"), ("3000", "carol")] {
        let installed =
            run_linux_installer(&root, &["install", uid, user, payload.to_str().unwrap()]);
        assert!(
            installed.status.success(),
            "{}",
            String::from_utf8_lossy(&installed.stderr)
        );
    }
    let custody = root.join("var/lib/bloom/3000/signer/wallet-custody");
    fs::create_dir_all(custody.parent().unwrap()).unwrap();
    fs::write(&custody, b"retain me").unwrap();
    let retained = Command::new(release_script("install-linux.sh"))
        .args(["uninstall", "--retain-custody"])
        .arg(&root)
        .arg("3000")
        .status()
        .unwrap();
    assert!(retained.success());

    let layout = apply_pre_ipv6_linux_layout(&root);
    let log = directory.path().join("interrupt.log");
    let interrupted = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "interrupt",
        &log,
        &["all", &old_digest, &new_digest],
    );
    assert!(
        interrupted.status.success(),
        "{}",
        String::from_utf8_lossy(&interrupted.stderr)
    );
    let recovered = run_linux_upgrade_harness(
        &harness,
        &installer,
        &root,
        "recover",
        &directory.path().join("recover.log"),
        &[&old_digest, &new_digest],
    );
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    // One restoration serves every login that shares the templates.
    assert_pre_ipv6_linux_contract(&root, &layout);
    for uid in ["1000", "2000"] {
        let record =
            fs::read_to_string(root.join(format!("etc/bloom/enrollments/{uid}.json"))).unwrap();
        assert!(
            record.contains(&format!("\"release_digest\":\"{old_digest}\"")),
            "enrollment {uid} must return to the previous release"
        );
        assert!(record.contains("\"state\":\"active\""));
    }
    let retained_record = fs::read_to_string(root.join("etc/bloom/retained/3000.json")).unwrap();
    assert!(retained_record.contains("\"state\":\"retained\""));
    assert!(retained_record.contains(&format!("\"release_digest\":\"{old_digest}\"")));
    assert_eq!(fs::read(&custody).unwrap(), b"retain me");
    assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());

    // The interrupted candidate then lands for every login through the
    // normal entrypoint path.
    let (candidate, _) = make_linux_candidate_payload(
        directory.path(),
        "release-b",
        b"upgraded broker\n",
        b"upgraded manifest\n",
    );
    let installed = run_linux_installer(
        &root,
        &["install", "1000", "alice", candidate.to_str().unwrap()],
    );
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert_eq!(
        fs::read_link(root.join("usr/libexec/bloom/current")).unwrap(),
        format!("releases/{new_digest}")
    );
    for uid in ["1000", "2000"] {
        let record =
            fs::read_to_string(root.join(format!("etc/bloom/enrollments/{uid}.json"))).unwrap();
        assert!(record.contains(&format!("\"release_digest\":\"{new_digest}\"")));
        assert!(record.contains("\"state\":\"active\""));
    }
    let retained_record = fs::read_to_string(root.join("etc/bloom/retained/3000.json")).unwrap();
    assert!(retained_record.contains(&format!("\"release_digest\":\"{new_digest}\"")));
    assert!(
        root.join("usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket")
            .is_file()
    );

    // A transaction from the earlier installer carries no unit snapshot. It
    // is recovered without one — binary selection and release metadata only —
    // because it is the only interrupted state a deployed host can be in, and
    // refusing it leaves that host with no supported way forward.
    let legacy_root = tempfile::tempdir().unwrap();
    let (root, _layout, _old_digest, new_digest) =
        stage_interrupted_linux_root(legacy_root.path(), &harness, "all");
    fs::write(
        root.join("var/lib/bloom/upgrade-transaction/schema"),
        "bloom.linux-upgrade-transaction.1\n",
    )
    .unwrap();
    fs::remove_dir_all(root.join("var/lib/bloom/upgrade-transaction/units")).unwrap();
    let (candidate, _) = make_linux_candidate_payload(
        legacy_root.path(),
        "release-b",
        b"upgraded broker\n",
        b"upgraded manifest\n",
    );
    let legacy = run_linux_installer(
        &root,
        &["install", "1000", "alice", candidate.to_str().unwrap()],
    );
    assert!(
        legacy.status.success(),
        "a legacy transaction did not recover: {}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    assert!(!root.join("var/lib/bloom/upgrade-transaction").exists());
    assert!(
        fs::read_to_string(root.join("usr/lib/systemd/system/bloom-broker-ceremony@.socket"))
            .unwrap()
            .contains("FileDescriptorName=broker-ceremony-ipv4"),
        "the retried installation must rewrite the units the rollback could not restore"
    );
    assert!(
        fs::read_to_string(root.join("etc/bloom/1000/machine.env"))
            .unwrap()
            .contains(&format!("BLOOM_RELEASE_DIGEST={new_digest}")),
        "the retried installation must complete the upgrade to the candidate"
    );

    // Unknown schema versions still fail closed without mutating anything.
    // The legacy transaction above was consumed by its recovery, so this
    // needs an interrupted installation of its own.
    let future_root = tempfile::tempdir().unwrap();
    let (root, _layout, _old_digest, _new_digest) =
        stage_interrupted_linux_root(future_root.path(), &harness, "all");
    fs::write(
        root.join("var/lib/bloom/upgrade-transaction/schema"),
        "bloom.linux-upgrade-transaction.4\n",
    )
    .unwrap();
    let future = run_linux_installer(
        &root,
        &["install", "1000", "alice", candidate.to_str().unwrap()],
    );
    assert!(!future.status.success());
    assert!(String::from_utf8_lossy(&future.stderr).contains("invalid interrupted Linux upgrade"));
    assert!(
        root.join("var/lib/bloom/upgrade-transaction/schema")
            .is_file()
    );

    fs::write(
        root.join("var/lib/bloom/upgrade-transaction/schema"),
        "bloom.linux-upgrade-transaction.2\n",
    )
    .unwrap();
    fs::remove_dir_all(root.join("var/lib/bloom/upgrade-transaction/units")).unwrap();
    let snapshotless = run_linux_installer(
        &root,
        &["install", "1000", "alice", candidate.to_str().unwrap()],
    );
    assert!(!snapshotless.status.success());
    assert!(
        String::from_utf8_lossy(&snapshotless.stderr).contains("could not restore installed units")
    );
    assert!(
        root.join("var/lib/bloom/upgrade-transaction/schema")
            .is_file()
    );
    assert_eq!(
        fs::read(root.join("usr/lib/systemd/system/bloom-broker-ceremony@.socket")).unwrap(),
        b"candidate v4 socket\n"
    );
}

#[test]
fn macos_restore_cannot_downgrade_the_release_shared_by_an_active_login() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let baseline = make_installer_payload(&directory.path().join("baseline"));
    let candidate = make_installer_payload(&directory.path().join("candidate"));
    let installer = release_script("install-macos.sh");
    let old_digest = "11".repeat(32);
    let new_digest = "22".repeat(32);
    assert!(
        stage_macos_install_digest(&installer, &root, &baseline, &old_digest)
            .status
            .success()
    );
    assert!(
        Command::new(&installer)
            .args(["uninstall", "--retain-custody"])
            .arg(&root)
            .arg("501")
            .status()
            .unwrap()
            .success()
    );

    let second = Command::new(&installer)
        .args(["install"])
        .arg(&root)
        .args(["502", "bob"])
        .arg(&candidate)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_MACOS_BROKER_UID", "250511")
        .env("BLOOM_MACOS_SIGNER_UID", "250512")
        .env("BLOOM_MACOS_BROKER_GID", "260509")
        .env("BLOOM_MACOS_SIGNER_GID", "260510")
        .env("BLOOM_MACOS_MACHINE_BROKER_GID", "260511")
        .env("BLOOM_MACOS_BROKER_SIGNER_GID", "260512")
        .env("BLOOM_MACOS_REVOKE_GID", "260513")
        .env("BLOOM_MACOS_LOG_GID", "260514")
        .env("BLOOM_RELEASE_DIGEST", &new_digest)
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );

    let rejected = Command::new(&installer)
        .args(["restore"])
        .arg(&root)
        .args(["501", "alice"])
        .arg(&baseline)
        .env("BLOOM_ALLOW_TEST_UNCLAIMED", "true")
        .env("BLOOM_MACOS_BROKER_UID", "250501")
        .env("BLOOM_MACOS_SIGNER_UID", "250502")
        .env("BLOOM_MACOS_BROKER_GID", "260499")
        .env("BLOOM_MACOS_SIGNER_GID", "260500")
        .env("BLOOM_MACOS_MACHINE_BROKER_GID", "260501")
        .env("BLOOM_MACOS_BROKER_SIGNER_GID", "260502")
        .env("BLOOM_MACOS_REVOKE_GID", "260503")
        .env("BLOOM_MACOS_LOG_GID", "260504")
        .env("BLOOM_RELEASE_DIGEST", &old_digest)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("restore cannot change the shared release used by active enrollments")
    );
    assert!(
        root.join("Library/Application Support/BloomTriad/retained/501.json")
            .is_file()
    );
    assert!(
        !root
            .join("Library/Application Support/BloomTriad/enrollments/501.json")
            .exists()
    );
}

#[test]
fn macos_installer_requires_authenticated_runtime_health() {
    let installer = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    assert!(
        installer.contains(r#"launchctl kickstart -k "$domain/$label""#),
        "loaded launchd jobs must be explicitly restarted"
    );
    assert!(
        installer.contains(r#"stop_launchd_job "user/$uid/$label""#),
        "an upgrade must stop an existing per-user LaunchAgent"
    );
    assert!(
        installer.contains("triad-health-check"),
        "activation must require authenticated health on the selected release"
    );
}

#[test]
fn macos_installer_never_repairs_or_overwrites_a_digest_named_release() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload = make_installer_payload(directory.path());
    let installer = release_script("install-macos.sh");
    assert!(
        stage_macos_install(&installer, &root, &payload)
            .status
            .success()
    );
    let installed_broker = root.join(format!(
        "usr/local/libexec/bloom/releases/{}/bloom-broker",
        "11".repeat(32)
    ));
    fs::write(&installed_broker, b"substituted").unwrap();

    let rejected = stage_macos_install(&installer, &root, &payload);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("digest-named release does not match the verified payload")
    );
    assert_eq!(fs::read(installed_broker).unwrap(), b"substituted");
}

/// A transaction left by an already-deployed installer carries no unit
/// snapshot. It is still the only interrupted state a real host can be in
/// today, and it has to recover on its own: the interruption already marked
/// the enrollment records `activating`, so an installer that refuses to roll
/// the transaction back strands the host behind `validate_linux_release_set`
/// with no supported way forward.
#[test]
fn linux_legacy_interrupted_upgrade_recovers_without_operator_intervention() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    fs::create_dir(&root).unwrap();
    let payload_a = make_installer_payload(&directory.path().join("release-a"));
    let old_digest = hex::encode(Sha256::digest(b"test payload\n"));
    assert!(
        run_linux_installer(
            &root,
            &["install", "1000", "alice", payload_a.to_str().unwrap()],
        )
        .status
        .success()
    );
    let _layout = apply_pre_ipv6_linux_layout(&root);
    let nfs_port = installed_nfs_port(&root, "1000");
    let (payload_b, new_digest) = make_linux_candidate_payload(
        directory.path(),
        "release-b",
        b"upgraded-broker",
        b"upgraded manifest\n",
    );

    // The candidate release is staged and the metadata has moved forward, but
    // the interruption fell before the binary switch — the window the
    // previous installer opened with `rewrite_linux_release_set activating`.
    let releases = root.join("usr/libexec/bloom/releases").join(&new_digest);
    fs::create_dir_all(&releases).unwrap();
    for binary in [
        "bloom",
        "bloom-broker",
        "bloom-signer",
        "bloom-signer-migrate",
    ] {
        fs::copy(payload_b.join("bin").join(binary), releases.join(binary)).unwrap();
        set_linux_mode(&releases.join(binary), 0o755);
    }
    for relative in [
        "etc/bloom/enrollments/1000.json",
        "etc/bloom/1000/broker/config.json",
        "etc/bloom/1000/signer/config.json",
        "etc/bloom/1000/machine.env",
    ] {
        let path = root.join(relative);
        let moved = fs::read_to_string(&path)
            .unwrap()
            .replace(&old_digest, &new_digest)
            .replace("\"state\":\"active\"", "\"state\":\"activating\"");
        fs::write(&path, moved).unwrap();
    }
    let transaction = root.join("var/lib/bloom/upgrade-transaction");
    fs::create_dir_all(&transaction).unwrap();
    fs::write(
        transaction.join("schema"),
        "bloom.linux-upgrade-transaction.1\n",
    )
    .unwrap();
    fs::write(transaction.join("old-digest"), format!("{old_digest}\n")).unwrap();
    fs::write(transaction.join("new-digest"), format!("{new_digest}\n")).unwrap();

    let recovered = run_linux_installer(
        &root,
        &["install", "1000", "alice", payload_b.to_str().unwrap()],
    );
    assert!(
        recovered.status.success(),
        "a legacy interrupted upgrade did not recover: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(!transaction.exists());
    // Rolled back to the previous release, then retried forward coherently:
    // the candidate binary is selected under the candidate's units.
    assert_eq!(
        fs::read(root.join("usr/libexec/bloom/current/bloom-broker")).unwrap(),
        b"upgraded-broker"
    );
    assert!(
        fs::read_to_string(root.join("usr/lib/systemd/system/bloom-broker-ceremony@.socket"))
            .unwrap()
            .contains("FileDescriptorName=broker-ceremony-ipv4")
    );
    assert!(
        root.join("usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket")
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/bloom/1000/machine.env")).unwrap(),
        format!(
            "BLOOM_CHECKOUT_SOCKET=/run/bloom/1000/checkout/rpc/checkout.sock\n\
             BLOOM_CHECKOUT_UID=65533\n\
             BLOOM_NFS_LISTEN=127.0.0.1:{nfs_port}\nBLOOM_RELEASE_DIGEST={new_digest}\n"
        )
    );
}
#[test]
fn checkout_macos_conformance_installs_checkout_browser_in_every_job() {
    for name in [
        "macos-unix-conformance.yml",
        "macos-two-login-conformance.yml",
    ] {
        let workflow =
            fs::read_to_string(workspace().join(".github/workflows").join(name)).unwrap();
        for job in workflow.split("    runs-on:").skip(1) {
            let chrome = job
                .find("brew install --cask google-chrome")
                .expect("each macOS job needs Chrome");
            assert!(chrome < job.find("- name: Install Rust toolchain").unwrap());
        }
    }
}

#[test]
fn checkout_macos_rollback_restores_or_removes_checkout_plist() {
    let source = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let start = source.find("restore_macos_upgrade_state() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let function = &source[start..end];
    for had_job in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let jobs = root.join("Library/LaunchDaemons");
        let enrollments = root.join("enrollments");
        let transaction = dir.path().join("transaction");
        fs::create_dir_all(&jobs).unwrap();
        fs::create_dir_all(&enrollments).unwrap();
        fs::create_dir_all(&transaction).unwrap();
        fs::write(enrollments.join("501.json"), "{}").unwrap();
        let plist = jobs.join("com.bloom.checkout.501.plist");
        if had_job {
            fs::write(&plist, "old").unwrap();
        }
        let archive = transaction.join("rollback-state.tar");
        let entry = if had_job {
            "Library/LaunchDaemons/com.bloom.checkout.501.plist"
        } else {
            "enrollments/501.json"
        };
        assert!(
            Command::new("tar")
                .current_dir(&root)
                .args(["-cf", archive.to_str().unwrap(), entry])
                .status()
                .unwrap()
                .success()
        );
        fs::write(&plist, "new").unwrap();
        let harness = format!(
            "set -Eeuo pipefail\nlive=false; root_prefix='{}'; enrollments='{}'; upgrade_transaction='{}'\n{}\nrestore_macos_upgrade_state\n",
            root.display(),
            enrollments.display(),
            transaction.display(),
            function
        );
        let output = Command::new("bash")
            .arg("-c")
            .arg(harness)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if had_job {
            assert_eq!(fs::read_to_string(&plist).unwrap(), "old");
        } else {
            assert!(!plist.exists());
        }
    }
}

#[test]
fn macos_rollback_reloads_every_login_before_reporting_a_timeout() {
    let source = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let start = source
        .find("# During a rollback (reload_all_on_timeout=true)")
        .unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let function = &source[start..end];
    let enrollments = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let launchd = root.path().join("Library/LaunchDaemons");
    fs::create_dir_all(&launchd).unwrap();
    fs::write(launchd.join("com.bloom.checkout.502.plist"), "fixture").unwrap();
    for uid in ["501", "502", "503"] {
        fs::write(enrollments.path().join(format!("{uid}.json")), "{}").unwrap();
    }
    let run = |reload_all: &str, fail_signer: &str| {
        let harness = format!(
            r#"set -Eeuo pipefail
live=true; root_prefix='{root}'; release_base=/unused; containment_plist=/unused
enrollments='{enrollments}'
# A Signer that fails to load for UID $FAIL_SIGNER is a hard failure.
reload_launchd_job() {{ [[ "$2" != com.bloom.checkout.* ]] || echo "load $2"; [ "$2" != "com.bloom.signer.${{FAIL_SIGNER:-none}}" ]; }}
reload_launchagent_job() {{ echo "load $1/$2"; }}
field() {{ echo fixture; }}
# 501 and 503 have not answered yet; 502 is healthy.
require_triad_health() {{ [ "$1" = 502 ] && return 0; health_timed_out=true; return 1; }}
{function}
reload_all_on_timeout={reload_all}
if reload_installed_set; then echo healthy; else echo "timed_out=$health_timed_out uids=$health_timed_out_uids"; fi
"#,
            enrollments = enrollments.path().display(),
            root = root.path().display(),
        );
        let output = Command::new("bash")
            .arg("-c")
            .arg(harness)
            .env("FAIL_SIGNER", fail_signer)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let rollback = run("true", "none");
    assert!(
        rollback.contains("load com.bloom.checkout.502"),
        "{rollback}"
    );
    assert!(
        rollback.contains("load 503/com.bloom.machine"),
        "{rollback}"
    );
    assert!(
        rollback.ends_with("timed_out=true uids=501, 503\n"),
        "{rollback}"
    );
    // Outside a rollback the first unanswered login still stops the set.
    let candidate = run("false", "none");
    assert!(!candidate.contains("load 502/"), "{candidate}");
    assert!(candidate.ends_with("timed_out=true uids=\n"), "{candidate}");
    // A hard failure after an earlier timeout is reported as a failure, not
    // as every login loaded.
    let mixed = run("true", "502");
    assert!(!mixed.contains("load 503/"), "{mixed}");
    assert!(mixed.ends_with("timed_out=false uids=501\n"), "{mixed}");
}

#[test]
fn macos_health_check_never_inherits_an_earlier_timeout() {
    let source = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    let start = source
        .find("# Machine verifies its whole audit journal")
        .unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let harness = format!(
        r#"set -Eeuo pipefail
die() {{ echo "$*" >&2; exit 65; }}
release_base=/nonexistent
dscl() {{ echo "NFSHomeDirectory: /nonexistent-home"; }}
{function}
health_timed_out=true
if require_triad_health 502 bob digest; then echo healthy; else echo "timed_out=$health_timed_out"; fi
"#,
        function = &source[start..end],
    );
    let output = Command::new("bash")
        .arg("-c")
        .arg(harness)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    // An unresolvable home is a failure of its own, not an earlier timeout.
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "timed_out=false\n"
    );
}

/// Runs one installer's health wait in bash with stubbed system tools; the
/// health probe succeeds once it has been called `answer_after` times.
fn run_health_wait(installer: &str, call: &str, answer_after: i64, timeout: &str) -> String {
    run_health_wait_with_units(installer, call, answer_after, timeout, "1")
}

/// As [`run_health_wait`], with Linux units active only when `units_active`
/// is "1".
fn run_health_wait_with_units(
    installer: &str,
    call: &str,
    answer_after: i64,
    timeout: &str,
    units_active: &str,
) -> String {
    let home = tempfile::tempdir().unwrap();
    let harness = format!(
        r#"set -Eeuo pipefail
die() {{ echo "$*" >&2; exit 65; }}
release_base=/nonexistent
probes=0
probe() {{ probes=$((probes + 1)); [ "$probes" -ge {answer_after} ]; }}
dscl() {{ echo "NFSHomeDirectory: {home}"; }}
getent() {{ echo "alice:x:501:501::{home}:/bin/sh"; }}
launchctl() {{ probe; }}
linux_release_units_active() {{ [ "${{UNITS_ACTIVE:-1}}" = 1 ]; }}
runuser() {{ probe; }}
eval "$(sed -n '/^# Machine verifies its whole audit journal/,/^}}$/p' '{installer}')"
if BLOOM_HEALTH_TIMEOUT_SECONDS={timeout} {call}; then
  echo "healthy after $probes probes"
else
  echo "unhealthy after $probes probes timed_out=${{health_timed_out:-n/a}}"
fi
"#,
        home = home.path().display(),
        installer = release_script(installer).display(),
    );
    let output = Command::new("bash")
        .arg("-c")
        .arg(harness)
        .env("UNITS_ACTIVE", units_active)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn installers_wait_for_a_slow_machine_and_report_a_plain_timeout() {
    for (installer, call) in [
        ("install-macos.sh", "require_triad_health 501 alice digest"),
        (
            "install-linux.sh",
            "require_linux_triad_health / 501 alice digest",
        ),
    ] {
        // A Machine still verifying its journal answers after a few probes.
        let answered = run_health_wait(installer, call, 4, "30");
        assert!(
            answered.starts_with("healthy after 4 probes"),
            "{installer}: {answered}"
        );
        // One that never answers fails once the deadline passes.
        let never = run_health_wait(installer, call, i64::MAX, "1");
        assert!(never.starts_with("unhealthy"), "{installer}: {never}");
    }
    // Linux needs its units active as well as a healthy probe. With units
    // that never start, the final diagnostic probe passing must not turn the
    // timeout into success.
    let units_down = run_health_wait_with_units(
        "install-linux.sh",
        "require_linux_triad_health / 501 alice digest",
        1,
        "1",
        "0",
    );
    assert!(units_down.starts_with("unhealthy"), "{units_down}");
    let macos = run_health_wait(
        "install-macos.sh",
        "require_triad_health 501 alice digest",
        i64::MAX,
        "1",
    );
    assert!(macos.contains("timed_out=true"), "{macos}");

    // A timed-out rollback says the old release is reinstated, not that
    // restoring it failed.
    let installer = fs::read_to_string(release_script("install-macos.sh")).unwrap();
    assert!(installer.contains("previous Bloom release is reinstated and its services are loaded"));
}

#[test]
fn linux_checkout_browser_skips_the_snap_shim_and_never_blocks_install() {
    let directory = tempfile::tempdir().unwrap();
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let write = |name: &str, body: &[u8]| {
        let path = bin.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    // Ubuntu's chromium is a wrapper that runs the Snap, which cannot start
    // under NoNewPrivileges and ProtectHome.
    write("chromium", b"#!/bin/sh\nexec /snap/bin/chromium \"$@\"\n");
    let select = |path: &Path| {
        let output = Command::new("bash")
            .args([
                "-c",
                "set -euo pipefail\neval \"$(sed -n '/^linux_checkout_browser()/,/^}/p' \"$1\")\"\nPATH=\"$2\" linux_checkout_browser",
                "select",
            ])
            .arg(release_script("install-linux.sh"))
            .arg(path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(select(&bin), "");
    write("google-chrome", b"\x7fELF fixture");
    assert_eq!(
        select(&bin),
        format!("{}\n", bin.join("google-chrome").display())
    );

    let installer = fs::read_to_string(release_script("install-linux.sh")).unwrap();
    assert!(!installer.contains("Bloom checkout requires installed Chromium or Google Chrome"));
    let unit = fs::read_to_string(
        workspace().join("packaging/triad/linux/systemd/bloom-checkout@.service.in"),
    )
    .unwrap();
    // Without a browser the unit is skipped, not failed, and Broker still starts.
    assert!(unit.contains("ExecCondition=/usr/bin/test -n ${BLOOM_CHECKOUT_CHROMIUM}"));
}

#[test]
fn linux_sysusers_and_tmpfiles_names_fit_ten_digit_uids() {
    let uid = "1234567890";
    let sysusers_template = fs::read_to_string(
        workspace().join("packaging/triad/linux/sysusers.d/bloom-login.conf.in"),
    )
    .unwrap();
    let rendered = sysusers_template
        .replace("@LOGIN_UID@", uid)
        .replace("@LOGIN_USER@", "alice");
    for line in rendered.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts[0] {
            "u" | "g" => {
                assert!(
                    parts[1].len() <= 31,
                    "systemd-sysusers rejects names > 31 chars: {}",
                    parts[1]
                );
            }
            "m" => {
                assert!(
                    parts[2].len() <= 31,
                    "systemd-sysusers rejects group names > 31 chars: {}",
                    parts[2]
                );
            }
            other => panic!("unexpected sysusers record type: {other}"),
        }
    }
    assert!(rendered.contains(&format!("g bloom-mco-{uid} -")));
    assert!(rendered.contains(&format!("g bloom-bco-{uid} -")));
    // Also verify with systemd-sysusers --dry-run when installed on the host.
    if let Ok(status) = Command::new("systemd-sysusers")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        && status.success()
    {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("bloom-1234567890.conf");
        fs::write(&conf, &rendered).unwrap();
        let output = Command::new("systemd-sysusers")
            .arg("--dry-run")
            .arg(&conf)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "systemd-sysusers --dry-run failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn linux_upgrade_unit_recovery_accepts_v0_5_manifest_without_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let tx = dir.path().join("tx");
    let files = tx.join("units/files");
    fs::create_dir_all(root.join("usr/lib/systemd/system")).unwrap();
    fs::create_dir_all(root.join("usr/lib/systemd/user")).unwrap();
    fs::create_dir_all(files.join("usr/lib/systemd/system")).unwrap();
    fs::create_dir_all(files.join("usr/lib/systemd/user")).unwrap();

    // Simulate a newly installed checkout unit that did not exist in v0.5.2.
    let checkout_unit = root.join("usr/lib/systemd/system/bloom-checkout@.service");
    fs::write(&checkout_unit, "new checkout unit\n").unwrap();

    // Build a v0.5.2-style schema-3 manifest covering every pre-Checkout unit.
    let pre_checkout_units = [
        "usr/lib/systemd/system/bloom-broker-ceremony@.socket",
        "usr/lib/systemd/system/bloom-broker-ceremony-ipv6@.socket",
        "usr/lib/systemd/system/bloom-broker@.service",
        "usr/lib/systemd/system/bloom-signer@.service",
        "usr/lib/systemd/system/bloom-session@.path",
        "usr/lib/systemd/system/bloom-signer-rpc@.socket",
        "usr/lib/systemd/system/bloom-signer-control@.socket",
        "usr/lib/systemd/system/bloom-broker-rpc@.socket",
        "usr/lib/systemd/system/bloom-broker-control@.socket",
        "usr/lib/systemd/user/bloom-session.service",
        "usr/lib/systemd/user/bloom-machine.service",
    ];
    fs::write(tx.join("schema"), "bloom.linux-upgrade-transaction.3\n").unwrap();
    let mut manifest = String::new();
    for rel in pre_checkout_units {
        fs::write(files.join(rel), format!("old {rel}\n")).unwrap();
        manifest.push_str(&format!("present 0644 {rel}\n"));
    }
    fs::write(tx.join("units/manifest"), manifest).unwrap();

    let output = Command::new("bash")
        .args([
            "-c",
            r#"set -Eeuo pipefail
eval "$(sed -n '/^atomic_install()/,/^}/p' "$1")"
eval "$(sed -n '/^linux_upgrade_unit_paths()/,/^}/p' "$1")"
eval "$(sed -n '/^linux_upgrade_unit_is_tracked()/,/^}/p' "$1")"
eval "$(sed -n '/^restore_linux_upgrade_units()/,/^}/p' "$1")"
restore_linux_upgrade_units "$2" "$3"
"#,
            "restore-v05-test",
        ])
        .arg(release_script("install-linux.sh"))
        .arg(&root)
        .arg(&tx)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "recovery from v0.5.2 manifest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !checkout_unit.exists(),
        "checkout unit should be removed when absent from v0.5.2 manifest"
    );
    assert_eq!(
        fs::read_to_string(root.join("usr/lib/systemd/system/bloom-broker@.service")).unwrap(),
        "old usr/lib/systemd/system/bloom-broker@.service\n"
    );
}
