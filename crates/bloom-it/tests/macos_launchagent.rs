use std::process::Command;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("service activation crate is inside the workspace")
        .to_path_buf()
}

fn assert_ordered(source: &str, needles: &[&str]) {
    let mut offset = 0;
    for needle in needles {
        let position = source[offset..]
            .find(needle)
            .unwrap_or_else(|| panic!("missing ordered source fragment {needle}"));
        offset += position + needle.len();
    }
}

#[test]
fn broker_launchdaemon_selects_owned_unix_sockets_and_direct_ceremony_bind() {
    let source = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchdaemons/com.bloom.broker.plist.in"),
    )
    .expect("read Broker LaunchDaemon source");

    assert!(source.contains("<key>UserName</key>"));
    assert!(source.contains("@BLOOM_BROKER_USER@"));
    assert!(source.contains("<key>GroupName</key>\n  <string>@BLOOM_BROKER_GROUP@</string>"));
    assert!(source.contains("<key>InitGroups</key>\n  <true/>"));
    assert!(source.contains("<key>BLOOM_BROKER_SOCKET</key>"));
    assert!(source.contains("@BLOOM_BROKER_SOCKET@"));
    assert!(source.contains("<key>BLOOM_BROKER_CONTROL_SOCKET</key>"));
    assert!(source.contains("@BLOOM_BROKER_CONTROL_SOCKET@"));
    assert!(!source.contains("<key>Sockets</key>"));
    assert!(!source.contains("SockPath"));
    assert!(
        !source.contains("broker-ceremony")
            && !source.contains("18734")
            && !source.contains("SockNodeName"),
        "Unix-principal Broker must bind the canonical TCP listener itself"
    );
    assert!(
        source.contains("<key>KeepAlive</key>")
            && source.contains("<key>SuccessfulExit</key>")
            && source.contains("<false/>")
            && source.contains("<key>ThrottleInterval</key>"),
        "fatal Broker startup is not configured for throttled launchd retry"
    );
    assert!(source.contains("<key>BLOOM_BROKER_STARTUP_STATUS</key>"));
    assert!(source.contains("@BLOOM_BROKER_STARTUP_STATUS@"));
    assert!(source.contains("<key>Core</key>\n    <integer>0</integer>"));
}

#[test]
fn signer_launchdaemon_exposes_only_broker_and_revoke_group_edges() {
    let source = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchdaemons/com.bloom.signer.plist.in"),
    )
    .expect("read Signer LaunchDaemon source");

    assert!(source.contains("<key>UserName</key>"));
    assert!(source.contains("@BLOOM_SIGNER_USER@"));
    assert!(source.contains("<key>GroupName</key>\n  <string>@BLOOM_SIGNER_GROUP@</string>"));
    assert!(source.contains("<key>InitGroups</key>\n  <true/>"));
    assert!(source.contains("<key>BLOOM_SIGNER_SOCKET</key>"));
    assert!(source.contains("@BLOOM_SIGNER_SOCKET@"));
    assert!(source.contains("<key>BLOOM_SIGNER_CONTROL_SOCKET</key>"));
    assert!(source.contains("@BLOOM_SIGNER_CONTROL_SOCKET@"));
    assert!(source.contains("<key>BLOOM_SESSION_SOCKET</key>"));
    assert!(source.contains("@BLOOM_SESSION_SOCKET@"));
    assert!(!source.contains("<key>Sockets</key>"));
    assert!(!source.contains("SockPath"));
    assert!(!source.contains("com.apple.security.network"));
    assert!(!source.contains("broker-ceremony"));
}

#[test]
fn session_agent_has_no_service_authority_and_stops_with_the_login_domain() {
    let source = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchagents/com.bloom.session.plist.in"),
    )
    .expect("read session LaunchAgent source");

    assert!(source.contains("@BLOOM_MACHINE_BINARY@"));
    assert!(source.contains("<string>serve</string>"));
    assert!(source.contains("<string>session-sentinel</string>"));
    assert!(source.contains("BLOOM_CONFIG_ROOT"));
    assert!(source.contains("/private/var/run/bloom"));
    assert!(source.contains("<string>Aqua</string>"));
    assert!(!source.contains("UserName"));
    assert!(!source.contains("Sockets"));
    assert!(!source.contains("BLOOM_BROKER_CONFIG"));
    assert!(!source.contains("BLOOM_SIGNER_CONFIG"));
}

#[test]
fn machine_agent_runs_bloom_serve_and_mounts_the_login_home() {
    let source = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchagents/com.bloom.machine.plist.in"),
    )
    .expect("read Machine LaunchAgent source");

    assert!(source.contains("<string>com.bloom.machine</string>"));
    assert!(source.contains("@BLOOM_MACHINE_BINARY@"));
    assert!(source.contains("<string>serve</string>"));
    assert!(source.contains("<string>--mount-home</string>"));
    assert!(source.contains("<key>RunAtLoad</key>"));
    assert!(source.contains("<key>KeepAlive</key>"));
    assert!(source.contains("<string>json-file-home</string>"));
    assert!(!source.contains("<key>NumberOfProcesses</key>"));
    assert!(!source.contains("UserName"));
    assert!(!source.contains("/Users/"));
}

#[test]
fn broker_requires_the_authenticated_session_socket_before_ceremonies() {
    let source = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchdaemons/com.bloom.broker.plist.in"),
    )
    .expect("read Broker LaunchDaemon source");
    assert!(source.contains("<key>BLOOM_SESSION_SOCKET</key>"));
    assert!(source.contains("@BLOOM_SESSION_SOCKET@"));

    let machine = fs::read_to_string(workspace().join("crates/bloom/src/session_sentinel.rs"))
        .expect("read Machine session sentinel");
    assert!(machine.contains("authenticate_server"));
    assert!(machine.contains("bloom-session"));
    assert!(machine.contains("remove_owned_stale_socket"));
    assert!(machine.contains("session_socket_gid"));
    assert!(machine.contains("std::os::unix::fs::chown(&socket_path"));
    assert!(!machine.contains("fchown(&listener"));

    let cli = fs::read_to_string(workspace().join("crates/bloom/src/main.rs")).unwrap();
    assert!(cli.contains("/Library/Application Support/BloomTriad/enrollments/"));
    assert!(cli.contains("/private/var/run/bloom/{uid}/machine-broker/broker.sock"));
    assert!(cli.contains("observed_build={}, expected_build={}, state={:?}, conditions={}"));
}

#[test]
fn macos_packaging_pins_platform_time_checkpoint_and_future_rootless_separation() {
    let readme = fs::read_to_string(workspace().join("packaging/triad/macos/README.md")).unwrap();
    assert!(readme.contains("Unix-principal"));
    assert!(readme.contains("macos-rootless-code-identity"));
    assert!(readme.contains("future target"));
    assert!(readme.contains("checkpoint"));
    assert!(readme.contains("disposable macOS W0"));
}

#[test]
fn installed_acceptance_derives_the_signed_release_digest_and_reads_sources_as_login() {
    let source = fs::read_to_string(
        workspace().join("tests/conformance/macos-unix-principals/run-installed-acceptance.sh"),
    )
    .unwrap();
    assert!(source.contains("shasum -a 256 \"$payload/SHA256SUMS\""));
    assert!(source.contains("\"$release_digest\" == \"$payload_release_digest\""));
    assert!(source.contains("sudo -H -u \"$login_user\" /usr/bin/git -C \"$root\" rev-parse HEAD"));
    assert!(source.contains("/usr/bin/git -C \"$root\" status --porcelain --untracked-files=no"));
    assert!(source.contains("BLOOM_MACOS_ACCEPTANCE_CARGO_TARGET_DIR"));
    assert!(source.contains("tool_environment+=(\"CARGO_TARGET_DIR=$cargo_target_dir\")"));
    assert!(!source.contains("$payload/RELEASE_DIGEST"));
}

#[test]
fn legacy_monitor_preserves_session_lifecycle_without_claiming_network_containment() {
    let plist = fs::read_to_string(
        workspace().join("packaging/triad/macos/launchdaemons/com.bloom.containment.plist.in"),
    )
    .unwrap();
    assert!(plist.contains("<string>root</string>"));
    assert!(plist.contains("<string>serve</string>"));
    assert!(plist.contains("<string>triad-pf-monitor</string>"));
    assert!(plist.contains("<key>KeepAlive</key>"));
    assert!(plist.contains("<key>ThrottleInterval</key>"));
    assert!(!plist.contains("<key>StartInterval</key>"));
    assert!(!plist.contains("<key>Sockets</key>"));

    let monitor = fs::read_to_string(workspace().join("crates/bloom/src/pf_monitor.rs")).unwrap();
    assert!(!monitor.contains("/sbin/pfctl"));
    assert!(monitor.contains("available: false"));
    assert!(monitor.contains("network_enforcement: \"none\""));
    assert!(monitor.contains("bloom.macos-platform-status.3"));
    assert!(monitor.contains("/usr/sbin/systemsetup"));
    assert!(monitor.contains("Network Time: On"));
    assert!(monitor.contains("system/com.apple.timed"));
    assert!(monitor.contains("x-bloom-ceremony-owner: bloom-broker-v1"));
    assert!(monitor.contains("ceremony_listener_bloom_shaped"));
    assert!(monitor.contains("status.json"));
    assert!(monitor.contains("restart_services_for_live_session"));
    assert!(monitor.contains("if enrollment_state == \"active\""));
    assert!(monitor.contains("user/{login_uid}/com.bloom.session"));
    assert!(monitor.contains("session.sock"));
    assert!(monitor.contains("metadata.file_type().is_socket()"));
    assert!(monitor.contains("system/com.bloom.{service}.{login_uid}"));
    assert!(monitor.contains("[\"signer\", \"broker\"]"));
    assert!(monitor.contains("\"kickstart\""));
    assert!(!monitor.contains("signing_seed"));
    assert_ordered(
        &monitor,
        &[
            "fn restart_services_for_live_session",
            "prepare_login_sentinel(",
            "session.sock",
            "[\"signer\", \"broker\"]",
            "fn prepare_login_sentinel",
            "user/{login_uid}/com.bloom.session",
            "state = running",
        ],
    );

    for config in ["broker.json.in", "signer.json.in"] {
        let source = fs::read_to_string(
            workspace()
                .join("packaging/triad/macos/config")
                .join(config),
        )
        .unwrap();
        assert!(source.contains("\"network_containment\""));
        assert!(source.contains("\"network_containment\": null"));
    }
}

#[test]
fn live_installer_provisions_fail_closed_directory_service_records() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    for required in [
        "live installation requires root on macOS",
        "lock_installer",
        "next_id",
        "refusing to adopt pre-existing user",
        "refusing to adopt pre-existing group",
        "AuthenticationAuthority ';DisabledUser;'",
        "BLOOM_RELEASE_PUBLIC_KEY",
        "pinned release key must be root owned",
        "init triad-render-macos-enrollment",
        "$payload/installer/macos/config/",
        "dsmemberutil flushcache",
        "chown \"$broker_user:$machine_broker_group\" \"$runtime/machine-broker\"",
        "chown \"$signer_user:$broker_signer_group\" \"$runtime/broker-signer\"",
        "security directory is missing or substituted",
        "ssh-keygen -Y verify",
        "shasum -a 256 -c SHA256SUMS",
    ] {
        assert!(
            source.contains(required),
            "live installer is missing fail-closed input {required}"
        );
    }
    assert!(!source.contains("macos-rootless-code-identity"));
    assert!(!source.contains("com.apple.security.application-groups"));
}

#[test]
fn macos_installer_has_a_forward_only_custody_preserving_lifecycle() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    assert!(source.contains("install ROOT LOGIN_UID LOGIN_USER PAYLOAD_DIR"));
    assert!(source.contains("restore ROOT LOGIN_UID LOGIN_USER PAYLOAD_DIR"));
    assert!(source.contains("uninstall --retain-custody ROOT LOGIN_UID"));
    assert!(source.contains("uninstall ROOT LOGIN_UID delete-bloom-login-LOGIN_UID"));
    for required in [
        "find_interrupted_upgrade",
        "stop_all_enrollments",
        "switch_release",
        "reload_installed_set",
        "resuming interrupted Bloom macOS upgrade toward the requested release",
        "state-schema downgrade rejected before activation",
    ] {
        assert!(source.contains(required), "lifecycle is missing {required}");
    }
    assert!(!source.contains("rollback_upgrade"));
}

#[test]
fn macos_installer_manages_the_path_entry_and_migrates_legacy_cli_post_activation() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    for required in [
        "../libexec/bloom/current/bloom",
        "preflight_cli_link",
        "refusing to overwrite unrelated Bloom CLI",
        "install_cli_link",
        "remove_cli_link",
        "resolve_login_home",
        "/usr/bin/sudo -u \"$login_user\" -- /bin/rm -f -- \"$legacy\"",
        "Bloom is healthy, but legacy CLI cleanup failed",
        "report_legacy_wallets",
        "Legacy v1 Bloom wallets are not supported and were not modified",
    ] {
        assert!(
            source.contains(required),
            "CLI lifecycle is missing {required}"
        );
    }
    assert_ordered(
        &source,
        &[
            "activate_current_enrollment ||",
            "write_state_schema",
            "remove_legacy_cli || die \"Bloom is healthy",
        ],
    );
    assert!(!source.contains("rm -rf -- \"$login_home/.local"));
}

#[test]
fn macos_installer_does_not_regenerate_custody_during_lifecycle_operations() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    for forbidden in ["triad-render-macos-identity-rotation", "rotate-identities"] {
        assert!(!source.contains(forbidden));
    }
    assert!(
        !source
            .lines()
            .any(|line| line.trim_start().starts_with("source ")),
        "installer must not execute shell source commands"
    );
}

#[test]
fn macos_installer_is_self_contained_and_pipe_safe() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    assert!(source.contains("curl ... | sudo bash -s --"));
    assert!(!source.contains("BASH_SOURCE"));
    assert!(!source.contains("ssh-ed25519-verify.sh"));
    assert!(source.contains("ssh-keygen -Y verify"));
}

#[test]
fn macos_permanent_uninstall_is_explicit_and_small() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    for required in [
        "delete-bloom-login-LOGIN_UID",
        "permanent purge confirmation mismatch",
        "custody is unrecoverable",
    ] {
        assert!(
            source.contains(required),
            "macOS installer is missing uninstall behavior {required}"
        );
    }
}

#[test]
fn activating_enrollment_is_accepted_during_forward_convergence() {
    let machine = fs::read_to_string(workspace().join("crates/bloom/src/main.rs")).unwrap();
    assert!(machine.contains("ActivationHealthMachineCommands"));
    assert!(machine.contains("activation_health_only"));
    let health_only = machine.find("if activation_health_only").unwrap();
    let full_daemon = machine.rfind("build_write_daemon(home.clone())").unwrap();
    assert!(health_only < full_daemon);
    assert!(machine.contains("IpcServer::new(bloom_vfs::Vfs::new()"));
    assert!(machine.contains("installed Bloom enrollment is not active"));
    assert!(machine.contains("installed_macos_triad_paths_with_activation(true)"));
    assert!(machine.contains("MachineCommand::TriadHealth { expected_build }"));
    assert!(machine.contains("activation health endpoint only accepts triad health checks"));
    for forbidden in [
        "open_configured_machine_audit_with_activation",
        "configured_machine_checkpoint_path_with_activation",
        "configured_authority_edge_history_path_with_activation",
        "configured_machine_audit_history_path_with_activation",
    ] {
        assert!(
            !machine.contains(forbidden),
            "activation health must not create a second Machine journal owner through {forbidden}"
        );
    }
    let sentinel =
        fs::read_to_string(workspace().join("crates/bloom/src/session_sentinel.rs")).unwrap();
    assert!(sentinel.contains(
        "state == \"active\" || (cfg!(target_os = \"macos\") && state == \"activating\")"
    ));
    let installer =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    assert!(installer.contains("activate_current_enrollment"));
    assert!(installer.contains("activate_installed_set"));
    assert!(installer.contains("write_enrollment active"));
    assert!(installer.contains("reload_launchagent_job \"$login_uid\" com.bloom.machine"));
    assert!(installer.contains("launchctl kickstart -k"));
}

#[test]
fn production_macos_bundle_forbids_archived_private_identity_material() {
    for script in ["build-bundle.sh", "verify-bundle.sh"] {
        let source =
            fs::read_to_string(workspace().join("packaging/triad/release").join(script)).unwrap();
        assert!(source.contains("macOS Unix-principal bundle contains private key material"));
        assert!(source.contains("private_key_seed_hex|signing_seed_hex"));
        assert!(source.contains("private identity-shaped file"));
    }
    let builder =
        fs::read_to_string(workspace().join("packaging/triad/release/build-bundle.sh")).unwrap();
    assert!(!builder.contains("BLOOM_MACOS_CONFORMANCE_KEY_SHA256"));
    assert!(!builder.contains("BLOOM_MACOS_CONFORMANCE_REPORT"));
    let verifier =
        fs::read_to_string(workspace().join("packaging/triad/release/verify-macos-conformance.sh"))
            .unwrap();
    assert!(verifier.contains("bloom.macos-unix-conformance.1"));
    assert!(verifier.contains("installed_ac_01_35"));
    assert!(verifier.contains("two_login_lifecycle"));
    assert!(verifier.contains("release_subject_digest"));
    let templates = workspace().join("packaging/triad/macos/config");
    for entry in fs::read_dir(templates).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read_to_string(&path).unwrap();
        for line in bytes.lines().filter(|line| line.contains("seed_hex")) {
            assert!(
                line.contains('@'),
                "{} contains a concrete private seed",
                path.display()
            );
        }
    }
}

#[test]
fn macos_conformance_workflows_consume_unified_candidates() {
    let compatibility =
        fs::read_to_string(workspace().join("packaging/triad/release/compatibility-v1.toml"))
            .unwrap();
    let pinned_revision = |key: &str| {
        compatibility
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key} = \"")))
            .and_then(|value| value.strip_suffix('"'))
            .unwrap()
    };
    let broker_commit = pinned_revision("broker_commit");
    let signer_commit = pinned_revision("signer_commit");
    // Every Broker/Signer literal (input defaults, fallbacks, checkout refs,
    // reusable-workflow arguments) must carry the manifest pin, so a partial
    // repin fails here instead of in release conformance.
    let assert_every_pin = |workflow: &str, source: &str| {
        assert_workflow_pins(workflow, source, broker_commit, signer_commit)
    };

    for workflow in [
        "macos-unix-conformance.yml",
        "macos-two-login-conformance.yml",
    ] {
        let source =
            fs::read_to_string(workspace().join(".github/workflows").join(workflow)).unwrap();
        assert!(source.contains("packaging/triad/release.sh build macos"));
        assert!(source.contains("bloom-triad-test-unclaimed.tar.gz"));
        assert!(source.contains("Reject mutable sibling refs"));
        assert!(source.contains("^[0-9a-f]{40}$"));
        assert_every_pin(workflow, &source);
    }

    let ci = fs::read_to_string(workspace().join(".github/workflows/ci.yml")).unwrap();
    assert_every_pin("ci.yml", &ci);

    // These assertions read both conformance workflows, so editing either
    // must trigger CI, which runs this binary on Linux. The Unix-principal
    // workflow runs the packaging scripts directly.
    let code_paths = ci.split("- \"Cargo.toml\"").next().unwrap();
    assert!(code_paths.contains("- \".github/workflows/macos-unix-conformance.yml\""));
    assert!(code_paths.contains("- \".github/workflows/macos-two-login-conformance.yml\""));
    assert!(ci.contains("-E 'package(bloom-it) and binary(macos_launchagent)'"));
    let unix = fs::read_to_string(workspace().join(".github/workflows/macos-unix-conformance.yml"))
        .unwrap();
    for script in [
        "macos-installer-staged.sh",
        "macos-pf-retirement.sh",
        "macos-upgrade-rollback.sh",
    ] {
        assert!(unix.contains(&format!("bash bloom/tests/packaging/{script}")));
    }
}

#[test]
fn privileged_w0_harness_requires_an_external_disposable_host_marker() {
    let source = fs::read_to_string(
        workspace().join("tests/conformance/macos-unix-principals/run-disposable.sh"),
    )
    .unwrap();
    assert!(source.contains("BLOOM_RUN_MACOS_UNIX_W0"));
    assert!(source.contains("/private/var/db/bloom-w0-disposable-host"));
    assert!(source.contains("bloom-macos-unix-w0-disposable-v1"));
    assert!(source.contains("macos-unix-principals-w0"));
    // A foreign listener on either loopback family must block the Broker.
    assert!(source.contains("/usr/bin/nc \"-$family\" -lk \"$address\" 18734"));
    assert!(source.contains("assert_foreign_ceremony_conflict 4 127.0.0.1 127.0.0.1"));
    assert!(source.contains("assert_foreign_ceremony_conflict 6 ::1 '[::1]'"));
    assert!(source.contains("for ceremony_host in 127.0.0.1 '[::1]'; do"));
    assert!(source.contains("Broker opened a fallback TCP listener"));
    assert!(source.contains("ceremony_listeners_unavailable"));
    assert!(source.contains(
        "Bloom Broker startup failed: could not acquire both ceremony loopback listeners"
    ));
    let foreign_bind = source
        .find("/usr/bin/nc \"-$family\" -lk \"$address\" 18734")
        .expect("foreign listener bind");
    let broker_bootstrap = source[foreign_bind..]
        .find("launchctl bootstrap system \"$broker_plist\"")
        .map(|offset| foreign_bind + offset)
        .expect("Broker bootstrap after foreign bind");
    assert!(foreign_bind < broker_bootstrap);
    assert!(source.contains("legacy Bloom PF rules remain loaded"));
    assert!(!source.contains("assert_udp_blocked"));
    assert!(source.contains("unrelated local UID opened protected Unix endpoint"));
    assert!(source.contains("Machine login opened the Broker-to-Signer data endpoint"));
    assert!(source.contains("assert_principal_cannot_replace"));
    assert!(source.contains("run_reinstall_with_substitution"));
    assert!(source.contains("installer accepted $substitution edge-manifest tampering"));
    assert!(source.contains("task-access-probe"));
    assert!(source.contains("Machine login sampled"));
    assert!(source.contains("session sentinel did not reject an unauthorized login-UID peer"));
    assert!(source.contains("source \"$conformance_dir/logout-drain.sh\""));
    assert!(source.contains(
        "wait_for_logout_services \"$broker_uid\" \"$signer_uid\" \"$broker_label\" \"$signer_label\""
    ));
    let logout_drain = fs::read_to_string(
        workspace().join("tests/conformance/macos-unix-principals/logout-drain.sh"),
    )
    .unwrap();
    assert!(logout_drain.contains("services did not exit successfully after login-session logout"));
    assert!(
        source.contains(
            "Broker retained the ceremony listener on $ceremony_host after session logout"
        )
    );
    assert!(source.contains("launchctl bootstrap \"user/$login_uid\" \"$session_plist\""));
    assert!(source.contains("run-installed-acceptance.sh"));
    assert!(source.contains("BLOOM_MACOS_INSTALLED_ACCEPTANCE_MAIN_ROOT"));
    assert!(
        !source.contains("touch \"$marker\"")
            && !source.contains("install -m 0600 /dev/null \"$marker\""),
        "the repository must not self-authorize a host as disposable"
    );

    let two_login = fs::read_to_string(
        workspace().join("tests/conformance/macos-unix-principals/run-two-login.sh"),
    )
    .unwrap();
    assert!(two_login.contains("active GUI domains for both selected users"));
    assert!(two_login.contains("ceremony_listeners_unavailable"));
    assert!(two_login.contains("second Broker opened a fallback TCP listener"));
    assert!(two_login.contains("launchctl bootout \"gui/$login_uid_b\""));
    assert!(two_login.contains("through failure-only KeepAlive"));
    assert!(two_login.contains("before any new Machine request"));
    assert!(two_login.contains("two_login_lifecycle"));
    assert!(two_login.contains("failing upgrade unexpectedly committed"));
    assert!(two_login.contains("two-login upgrade rollback split the installed release"));
    assert!(two_login.contains("mui_09.pass"));
    assert!(two_login.contains("macos-conformance-subject.sh"));
    assert!(two_login.contains("shasum -a 256 \"$manifest\""));
    assert!(!two_login.contains("RELEASE_DIGEST"));
    assert!(
        !two_login.contains("touch \"$marker\"")
            && !two_login.contains("install -m 0600 /dev/null \"$marker\""),
        "the two-login harness must not self-authorize a host as disposable"
    );

    let installed_acceptance = fs::read_to_string(
        workspace().join("tests/conformance/macos-unix-principals/run-installed-acceptance.sh"),
    )
    .unwrap();
    assert!(installed_acceptance.contains("installed_ac_01_35"));
    assert!(installed_acceptance.contains("mui_01"));
    assert!(installed_acceptance.contains("mui_11"));
    assert!(installed_acceptance.contains("mui_12"));
    assert!(installed_acceptance.contains("TeamIdentifier="));
    assert!(installed_acceptance.contains("check-release-contract.sh"));
    assert!(installed_acceptance.contains("BLOOM_ACCEPTANCE_BUNDLE_ROOT"));
    assert!(installed_acceptance.contains("assert_installed_process bloom-broker"));
    assert!(installed_acceptance.contains("assert_installed_process bloom-signer"));
    assert!(installed_acceptance.contains("-p bloom-machine-client"));
    assert!(!installed_acceptance.contains("-p bloom-rpc-wire"));
    assert!(installed_acceptance.contains("--workspace"));
    assert!(
        !installed_acceptance.contains("touch \"$marker\"")
            && !installed_acceptance.contains("install -m 0600 /dev/null \"$marker\""),
        "the installed-acceptance harness must not self-authorize a host as disposable"
    );

    let ci = fs::read_to_string(workspace().join(".github/workflows/ci.yml")).unwrap();
    assert!(ci.contains("macos_unix_principal_disposable_w0"));
    assert!(ci.contains("github.event_name == 'workflow_dispatch'"));
    assert!(ci.contains("github.ref_name == 'triad-architecture'"));
    assert!(ci.contains("uses: ./.github/workflows/macos-unix-conformance.yml"));

    let workflow =
        fs::read_to_string(workspace().join(".github/workflows/macos-unix-conformance.yml"))
            .unwrap();
    assert!(workflow.contains("workflow_call:"));

    let two_login_workflow =
        fs::read_to_string(workspace().join(".github/workflows/macos-two-login-conformance.yml"))
            .unwrap();
    assert!(two_login_workflow.contains("bloom-two-login-disposable"));
    assert!(two_login_workflow.contains("test \"$(id -u)\" !="));
    assert!(two_login_workflow.contains("failing-broker.c"));
    assert!(two_login_workflow.contains("run-two-login.sh"));
    assert!(two_login_workflow.contains("macos-two-login-evidence/*.pass"));
}

#[test]
fn macos_pf_retirement_preserves_foreign_rules_and_migrates_legacy_guards() {
    let status = Command::new("bash")
        .arg(workspace().join("tests/packaging/macos-pf-retirement.sh"))
        .status()
        .expect("run isolated macOS PF retirement regression");
    assert!(status.success());
}

#[test]
fn macos_upgrade_rollback_handles_the_system_etc_symlink() {
    let status = Command::new("bash")
        .arg(workspace().join("tests/packaging/macos-upgrade-rollback.sh"))
        .status()
        .expect("run macOS rollback archive regression");
    assert!(status.success());
}

#[test]
fn interactive_services_are_not_throttled_as_background_jobs() {
    // Machine, Broker and Signer answer the user's mount, CLI and ceremony
    // requests. launchd's Background type throttled Machine's startup
    // journal verification about 60-fold; only the monitors stay Background.
    for (template, process_type) in [
        ("launchagents/com.bloom.machine.plist.in", "Standard"),
        ("launchdaemons/com.bloom.broker.plist.in", "Standard"),
        ("launchdaemons/com.bloom.signer.plist.in", "Standard"),
        ("launchagents/com.bloom.session.plist.in", "Background"),
        ("launchdaemons/com.bloom.containment.plist.in", "Background"),
    ] {
        let source =
            fs::read_to_string(workspace().join("packaging/triad/macos").join(template)).unwrap();
        assert!(
            source.contains(&format!(
                "<key>ProcessType</key>\n  <string>{process_type}</string>"
            )),
            "{template} must run as {process_type}"
        );
    }
}

/// Asserts that every Broker/Signer commit literal in a workflow equals the
/// manifest pin. A literal is a pin only when its own line names `broker_ref`
/// or `signer_ref`, or when it is the `default:` of a `broker_ref:` or
/// `signer_ref:` input key. Other 40-hex values (unrelated commits, digests)
/// are not attributed to either service.
fn assert_workflow_pins(workflow: &str, source: &str, broker_commit: &str, signer_commit: &str) {
    let indent = |line: &str| line.len() - line.trim_start().len();
    // Service and indentation of an input key whose default is still unseen.
    let mut pending: Option<(usize, usize)> = None;
    let mut copies = [0, 0];
    for line in source.lines().filter(|line| !line.contains("uses:")) {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if pending.is_some_and(|(_, key_indent)| indent(line) <= key_indent) {
            pending = None;
        }
        let lower = line.to_ascii_lowercase();
        let named = if lower.contains("broker_ref") {
            Some(0)
        } else if lower.contains("signer_ref") {
            Some(1)
        } else {
            None
        };
        let hexes: Vec<&str> = line
            .split(|c: char| !c.is_ascii_hexdigit())
            .filter(|word| word.len() == 40)
            .collect();
        let service = match named {
            Some(service) if hexes.is_empty() => {
                pending = Some((service, indent(line)));
                continue;
            }
            Some(service) => Some(service),
            None if trimmed.starts_with("default:") => pending.take().map(|(service, _)| service),
            None => None,
        };
        let Some(service) = service else { continue };
        for word in hexes {
            let expected = [broker_commit, signer_commit][service];
            assert_eq!(word, expected, "{workflow}: stale pin in `{}`", line.trim());
            copies[service] += 1;
        }
    }
    assert!(
        copies.iter().all(|&count| count > 0),
        "{workflow}: {copies:?}"
    );
}

const PIN_FIXTURE: &str = "\
on:
  workflow_dispatch:
    inputs:
      broker_ref:
        required: true
        default: 1111111111111111111111111111111111111111
      signer_ref:
        required: true
        default: 2222222222222222222222222222222222222222
env:
  BROKER_REF: ${{ inputs.broker_ref || '1111111111111111111111111111111111111111' }}
";

#[test]
fn workflow_pin_scan_ignores_unrelated_commit_literals() {
    let source = format!(
        "{PIN_FIXTURE}  unrelated_commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
         \x20 other_input:\n    default: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    );
    assert_workflow_pins(
        "fixture",
        &source,
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
    );
}

#[test]
#[should_panic(expected = "stale pin")]
fn workflow_pin_scan_rejects_a_stale_input_default() {
    assert_workflow_pins(
        "fixture",
        &PIN_FIXTURE.replace(
            "default: 2222222222222222222222222222222222222222",
            "default: 3333333333333333333333333333333333333333",
        ),
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
    );
}

#[test]
#[should_panic(expected = "stale pin")]
fn workflow_pin_scan_rejects_a_stale_same_line_fallback() {
    assert_workflow_pins(
        "fixture",
        &PIN_FIXTURE.replace(
            "|| '1111111111111111111111111111111111111111'",
            "|| '3333333333333333333333333333333333333333'",
        ),
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
    );
}

#[test]
fn macos_installer_preflight_refuses_unmigrated_v1_passkey_and_skips_migrated() {
    let source =
        fs::read_to_string(workspace().join("packaging/triad/release/install-macos.sh")).unwrap();
    let start = source
        .find("# A legacy v1 passkey wallet has finished migrating")
        .unwrap();
    let report = source[start..].find("report_legacy_wallets() {").unwrap() + start;
    let end = report + source[report..].find("\n}\n").unwrap() + 3;
    let functions = &source[start..end];

    let home = tempfile::tempdir().unwrap();
    let keystore = home.path().join(".bloom/keystore");
    for name in ["done-live", "done-cached", "differs", "pending"] {
        fs::create_dir_all(keystore.join(name)).unwrap();
        fs::write(keystore.join(name).join("kind"), "passkey\n").unwrap();
    }
    fs::write(
        home.path()
            .join(".bloom/done-live.triad-migration-receipt.json"),
        r#"{"address":"0x62D236408548f0F4694Acc9CcD2B1CB6a9551154"}"#,
    )
    .unwrap();
    fs::write(
        keystore.join("done-cached/address"),
        "0x2222222222222222222222222222222222222222\n",
    )
    .unwrap();
    fs::write(
        home.path()
            .join(".bloom/differs.triad-migration-receipt.json"),
        r#"{"address":"0x10ad25D496aFeD7e172bF7b79F1CD786CFE30722"}"#,
    )
    .unwrap();
    fs::create_dir_all(home.path().join(".bloom/cache")).unwrap();
    fs::write(
        home.path().join(".bloom/cache/wallet-projections.json"),
        r#"{"wallets":{"done-cached":{"state":"live","projection":{"keys":[{"addresses":["0x2222222222222222222222222222222222222222"]}]}}}}"#,
    )
    .unwrap();

    let run = |extra: &str| {
        let harness = format!(
            r#"set -Eeuo pipefail
die() {{ echo "$*" >&2; exit 65; }}
live=true; login_uid=501; login_user=alice; release_base=/unused
allow_unmigrated_v1_passkey=false
resolve_login_home() {{ login_home='{home}'; }}
/usr/bin/sudo() {{ shift 3; "$@"; }}
/usr/bin/plutil() {{
  local key="$2" file="${{@: -1}}"
  python3 - "$file" "$key" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
cur = data
for part in sys.argv[2].split('.'):
    if not isinstance(cur, dict) or part not in cur:
        sys.exit(1)
    cur = cur[part]
print(json.dumps(cur) if isinstance(cur, (dict, list)) else cur)
PY
}}
launchctl() {{
  case "${{@: -1}}" in
    done-live) echo 0x62d236408548f0f4694acc9ccd2b1cb6a9551154 ;;
    differs) echo 0x943431A21c2DFF4aB97e9AB41E5dfF9E306c4bD5 ;;
    *) return 1 ;;
  esac
}}
{functions}
{extra}
"#,
            home = home.path().display(),
        );
        Command::new("bash")
            .arg("-c")
            .arg(harness)
            .output()
            .unwrap()
    };

    // Unmigrated wallets (differs, pending) are refused; migrated ones are not listed.
    let refused = run("preflight_legacy_wallets");
    assert_eq!(refused.status.code(), Some(65), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("differs"), "{stderr}");
    assert!(stderr.contains("pending"), "{stderr}");
    assert!(!stderr.contains("done-live"), "{stderr}");
    assert!(!stderr.contains("done-cached"), "{stderr}");
    assert!(
        stderr.contains("Upgrading from v0.5.x with legacy v1 passkey wallets"),
        "{stderr}"
    );

    // Override lets preflight succeed.
    let overridden = run("allow_unmigrated_v1_passkey=true; preflight_legacy_wallets");
    assert!(overridden.status.success(), "{overridden:?}");

    // Removing the unmigrated wallets leaves only migrated wallets: both
    // preflight and post-activation report stay clean and silent (I46).
    fs::remove_dir_all(keystore.join("differs")).unwrap();
    fs::remove_dir_all(keystore.join("pending")).unwrap();
    let migrated_only = run("preflight_legacy_wallets; report_legacy_wallets");
    assert!(migrated_only.status.success(), "{migrated_only:?}");
    assert!(
        migrated_only.stdout.is_empty(),
        "already-migrated wallets must not trigger legacy notice: {}",
        String::from_utf8_lossy(&migrated_only.stdout)
    );

    // Another enrolled login's unmigrated v1 passkey wallet is also refused (R41).
    let second_home = tempfile::tempdir().unwrap();
    let second_ks = second_home.path().join(".bloom/keystore/bob-pending");
    fs::create_dir_all(&second_ks).unwrap();
    fs::write(second_ks.join("kind"), "passkey\n").unwrap();
    let enrollments_dir = tempfile::tempdir().unwrap();
    fs::write(
        enrollments_dir.path().join("502.json"),
        r#"{"schema":"bloom.macos-enrollment.1","login_user":"bob"}"#,
    )
    .unwrap();
    let multi_refused = run(&format!(
        r#"enrollments='{enrollments}'
field() {{ python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }}
resolve_login_home() {{
  case "$login_user" in
    alice) login_home='{alice}' ;;
    bob) login_home='{bob}' ;;
  esac
}}
preflight_legacy_wallets"#,
        enrollments = enrollments_dir.path().display(),
        alice = home.path().display(),
        bob = second_home.path().display(),
    ));
    assert_eq!(multi_refused.status.code(), Some(65), "{multi_refused:?}");
    let multi_stderr = String::from_utf8_lossy(&multi_refused.stderr);
    assert!(multi_stderr.contains("bob-pending"), "{multi_stderr}");

    // Symlink keystore path is refused (R55).
    let symlink_home = tempfile::tempdir().unwrap();
    let symlink_bloom = symlink_home.path().join(".bloom");
    let symlink_target = symlink_home.path().join("real-keystore");
    fs::create_dir_all(&symlink_bloom).unwrap();
    fs::create_dir_all(&symlink_target).unwrap();
    std::os::unix::fs::symlink(&symlink_target, symlink_bloom.join("keystore")).unwrap();
    let symlink_refused = run(&format!(
        "resolve_login_home() {{ login_home='{}'; }}; preflight_legacy_wallets",
        symlink_home.path().display(),
    ));
    assert_eq!(
        symlink_refused.status.code(),
        Some(65),
        "{symlink_refused:?}"
    );
    let symlink_stderr = String::from_utf8_lossy(&symlink_refused.stderr);
    assert!(
        symlink_stderr.contains("keystore path is a symlink"),
        "{symlink_stderr}"
    );
}
