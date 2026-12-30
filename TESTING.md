# Testing

This document describes the test categories used across the `bloom` workspace,
where each one lives, how to run it, and the relevant environment variables.
The taxonomy is enforced informally via `//! Category: ...` header comments on
integration test files.

## Validation gates

Start with the affected package or named test. For a repository-wide code
candidate, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUST_LOG=warn cargo test --workspace --locked
```

For documentation-only changes, check the diff and links. When editing embedded
VFS Markdown, also run the existing documentation tests:

```sh
git diff --check
cargo test -p bloom-vfs --locked root_agent_guidance
cargo test -p bloom-vfs --locked handlers::docs::tests
```

CI runs workspace tests through the split jobs in
[`ci.yml`](./.github/workflows/ci.yml). Ignored suites require their documented
services and tools; run the relevant suite explicitly rather than enabling all
ignored tests on an unprepared host.

Production authority-boundary and release-metadata checks are:

```sh
cargo test -p bloom-it --test triad_release --locked
```

Use a disposable Tart VM for local macOS packaging and principal-isolation
checks. For changes affecting the released service combination, follow the
[release package verification](./packaging/triad/release/README.md) at the
recorded compatibility revisions, including the Linux release build and both
macOS conformance workflows with explicit Broker and Signer refs. Local checks
do not replace required review or CI on the published candidate.

## Headless Linux setup acceptance

On a disposable Linux/systemd host with OpenSSH, Python 3, and NFS client
support, run these as root from the candidate checkout:

```sh
BLOOM_DISPOSABLE_INSTALL_TEST=1 bash tests/packaging/linux-headless-setup.sh first-install
BLOOM_DISPOSABLE_INSTALL_TEST=1 bash tests/packaging/linux-headless-setup.sh upgrade
```

The first mode creates a dedicated login; the second reuses a verified
enrollment and reports whether the version changed or it was a reinstall.
Both exercise the [install guide](install/install.md), root-private TMPDIR,
signed handoff, versions, services, VFS, and audit readiness; upgrade also
checks identity metadata and a Machine-home marker. No wallet operations run.
Evidence stays in `/var/tmp/bloom-headless-test.*`; do not publish raw logs.
Full readiness needs NFS support, not a container that rejects mounts.

Before publishing, the release workflow runs both checks on fresh Ubuntu x86_64
and aarch64 VMs using the signed artifacts from the signing job. To reproduce this
mode, pass the signed artifact directory as the second argument to each command
and set `BLOOM_EXPECTED_RELEASE_TAG` to the candidate tag. Both runs use the same
artifacts, so the second run covers a same-release reinstall. Older-to-newer
upgrade acceptance is a separate disposable-host check.

After publishing, the workflow runs `download` on both architectures using the
checkout's `install/setup.sh`. It verifies that public latest resolves to the
expected tag and that the published bundle downloads and stages successfully.
Run [skill checks and model evals](evals/skills/README.md) separately.

## Triad and Solana ladders

Select the checks for the changed behavior using the map below. Test an
authority change in its owning repository before exercising downstream
boundaries; see the [development workflow](./DEVELOPMENT.md).

The full custody acceptance entrypoint is `scripts/acceptance.sh`. It runs
projection fidelity, raw-key import/transfer, and BIP39 import/transfer through
the real Machine, Broker, and Signer. It requires Foundry, sibling repositories,
the Broker debug ceremony driver, and the trusted-time and kernel
mount prerequisites documented in the development guide.

Solana package tests can run without a validator:

```sh
cargo test -p bloom-solana --locked
cargo test -p bloom-solana-tx --locked
```

Before running any of the following ignored tests, start the pinned Agave
v3.0.0 validator using the setup in
[`solana-validator.yml`](./.github/workflows/solana-validator.yml):

```sh
SOLANA_VALIDATOR_HTTP=http://127.0.0.1:8899 \
  cargo test -p bloom-solana-tx --locked --test local_validator -- \
  --ignored --nocapture
cargo test -p bloom-it --locked --test solana_workflow -- --ignored --nocapture
cargo test -p bloom-it --locked --test solana_multi_account -- --ignored --nocapture
```

`local_validator` reads `SOLANA_VALIDATOR_HTTP`. Both `solana_workflow` and
`solana_multi_account` use `http://127.0.0.1:8899` directly. Those two suites
exercise a real daemon and validator with an in-process Broker fixture; they
do not verify separate Broker/Signer processes or a kernel mount.

## Change-to-test map

Choose by the behavior changed, not merely the file or directory touched.
Start with named regression tests, then run the affected package suite.
Documentation follows the documentation gate above. Add the integration
evidence below when the changed path crosses that boundary; required CI and
release gates still apply.

| Changed behavior | Package coverage | Additional boundary evidence |
|---|---|---|
| Public projection or Broker client | `bloom-machine-client`, affected CLI/VFS tests | Real triad workflow when the projection or protocol contract changes |
| Custody import or account lifecycle | Owning Broker/Signer suites | `scripts/acceptance.sh` for custody/lifecycle behavior; CLI presentation alone needs affected CLI tests |
| VFS routing or handlers | `bloom-vfs` | `bloom-mount --features mount` and mounted reproduction when kernel-adapter behavior changes |
| EVM construction or transaction lifecycle | `bloom-tx` | Affected `bloom-it` transaction workflow when staging, signing, or broadcast behavior changes |
| Solana RPC or genesis checks | `bloom-solana` | Validator-backed coverage when correctness depends on live node behavior |
| Solana construction or outbox logic | `bloom-solana-tx` | `solana_workflow` when the stage/confirm/broadcast/reconciliation path changes |
| Solana account selection | Affected account-selection and VFS tests | `solana_multi_account` when selection changes across staging, signing, or chain reads |
| Petal authority interface | `bloom-petals --test triad_authority_fixture` | Real triad workflow when the authority contract changes |
| Cross-process protocol or transport | Affected suites in each changed repository | Exercise the affected operation through the real triad at recorded revisions |
| Machine authority boundary or production features | Both authority-boundary scripts | Release/package checks above |
| macOS packaging or isolation | Disposable Tart VM acceptance | Required release conformance above |

The prepared-signing SDK host fixture requires the canonical SDK checkout at
Machine's `bloom-petal-contract` revision. In that checkout, run
`cargo run --locked -p bloom-petal-cli -- build --config fixtures/petal-build.toml`
with `wasm32-unknown-unknown`, `wasm32-wasip2` and `wasm-tools` installed. Then run from Machine:
`BLOOM_PREPARED_FIXTURES=<sdk-checkout>/fixtures/components cargo test --locked -p bloom-petals --test prepared_actions`.
The CI prepared-signing fixture job performs these steps against the pinned revision.

The reusable-permission acceptance harness uses built Petal components and real
isolated Machine, Broker and Signer services. Set the four exact executable paths
`BLOOM_INTEGRATION_MACHINE_BIN`, `BLOOM_INTEGRATION_BROKER_BIN`,
`BLOOM_INTEGRATION_SIGNER_BIN` and `BLOOM_INTEGRATION_DEBUG_DRIVER_BIN` as in the
development guide. Then select a canonical package archive (or a built source-package tree) and a fresh empty
`/tmp/pm80-auth.*` directory:

```sh
BLOOM_PM80_POLYMARKET_ROOT=/path/to/polymarket.petal.tar.gz \
  scripts/test-polymarket-authorization.sh /tmp/pm80-auth.example prepared-buy
BLOOM_PM80_GASLESS_ROOT=/path/to/gasless.petal.tar.gz \
  scripts/test-polymarket-authorization.sh /tmp/pm80-auth.gasless prepared-gasless
```

Archive mode enrolls, installs and tests the exact archive package hash. Source
mode regenerates Machine's build artifacts and therefore has a different package
identity; source-mode evidence does not certify the canonical release archive.

Each mode restarts the services, rearms the retained permission and checks exact
account/budget identity, signed-volume charges, retries and exact step-up. The
gasless mode also requires successful mocked Relay submission/status and rejects
malformed review data, mismatched debits and unsupported classes. External venue
observations are controlled; this proves authorization and recovery, not live
funds or settlement. It requires the launcher's systemd and trusted-time setup;
no mounted VFS is needed. Evidence and disposable test state are retained.

Use `cargo test -p <package> --locked` for package entries. A fixture-backed
test is evidence only for the boundary it exercises; starting the launcher
alone is not evidence that a custody or transaction workflow succeeds.

## Categories and entrypoints

Category comments describe a test's purpose; inspect its setup for actual
dependencies. An in-crate test can use a temporary filesystem or local server,
and an integration test can launch subprocesses.

| Category | Where and how to run |
|---|---|
| Unit | In-crate test modules; `cargo test -p <crate> --lib` |
| Integration | `crates/<crate>/tests/`; `cargo test -p <crate> --test <name>` |
| Property / adversarial | Named generative or rejection tests in the owning crate; select the relevant test binary or filter |
| Smoke | Named startup or basic-workflow tests; select the relevant package/filter |
| Acceptance | Ignored service-backed tests; `cargo test -p <crate> --test <name> -- --ignored` after preparing its dependencies |
| CLI-subprocess | `cargo test -p bloom --test cli` and affected `bloom-it` tests |
| IPC-stub | `cargo test -p bloom-daemon`; dispatch fixtures do not prove real service behavior |
| WASM guest | `cargo test -p bloom-petals --tests`; guest modules exercise host imports |

The custody entrypoint runs these scripts in order:

| Script | Evidence |
|---|---|
| `scripts/test-triad-projection-fidelity.sh` | Authenticated public projections and custody ceremonies through the real triad and mount |
| `scripts/test-raw-key-import-transfer.sh` | Imported scalar spends on local Anvil with the expected sender |
| `scripts/test-bip39-import-transfer.sh` | Real Broker/Signer allocation of EVM and Solana account 1, followed by account-1 EVM spending on Anvil and Solana spending on a local Agave validator (requires `solana-test-validator`, `solana`, and `solana-keygen`) |

The default policy has its own end-to-end script,
`scripts/test-default-policy-e2e.sh`: setup's chosen Petals are proposed as one
default policy for a new wallet and approved through a real ceremony on a
developer triad with the catalog Petals. It uses the same
`BLOOM_INTEGRATION_*_BIN` binaries plus `BLOOM_INTEGRATION_DEBUG_DRIVER_BIN`.
Run it after changing `crates/bloom/src/default_policy.rs`, default-policy
handling in `bloom-daemon` or `bloom-vfs`, or the Broker pin.

Use disposable test inputs. Import/transfer suites require `anvil`, `cast`,
and the selected `BLOOM_INTEGRATION_*_BIN` binaries. Successful fixture
signing does not replace these service-boundary checks.

The launcher readiness state machine has a fixture-only regression check that
uses no relay infrastructure: `scripts/test-triad-dev-hosted-relay.sh`. CI runs
it in the static checks job. `BLOOM_TRIAD_DEV_RELAY_TIMEOUT_SECONDS` controls
the hosted launcher wait and defaults to 300 seconds.

For an already provisioned disposable hosted-relay Triad, run:

```sh
BLOOM_INTEGRATION_DEBUG_DRIVER_BIN=/path/to/candidate/bloom-broker-debug-driver \
BLOOM_REMOTE_RELAY_E2E=1 scripts/test-remote-relay-approval.sh \
  /path/to/logs/triad.env http://127.0.0.1:8545 /path/to/new-evidence-directory
```

This opt-in check uses the Broker debug driver and normal public HTTPS trust to
enroll a virtual passkey, authorize policy, and activate a Sealed Approval. Curl
with HTTP/2 support separately checks public browser navigation. The test
checks that approval alone does not execute, then separately confirms the exact
transfer and verifies its receipt on loopback Anvil (chain ID 31337). It needs no
NFS mount. See [hosted-relay developer acceptance](./DEVELOPMENT.md#hosted-relay-developer-acceptance)
for provisioning and trust pins. Real-browser/passkey acceptance remains a
separate check.

Add `BLOOM_REMOTE_RECOVERY_E2E=1` to test `/wallets/recover`, pending-operation
reuse, recovery-factor rotation, and approval with the replacement passkey.
The test also checks that public recovery initiation returns 404 and `/`
redirects to `https://bloom.directory` with an empty body while ceremonies still
succeed. Private recovery fixture files stay outside Machine's home and must not
be included in published evidence.

## Environment variables

| Var | Used by | Purpose |
| --- | --- | --- |
| `RUST_LOG` | all | Tracing filter; default to `warn` for tests. |
| `BLOOM_BIN` | CLI-subprocess | Override compiled bloom binary path. |
| `BLOOM_INTEGRATION_MACHINE_BIN` | triad | Exact Machine binary under test. |
| `BLOOM_INTEGRATION_BROKER_BIN` | triad | Exact Broker binary under test. |
| `BLOOM_INTEGRATION_SIGNER_BIN` | triad | Exact Signer binary under test. |
| `BLOOM_INTEGRATION_STARTUP_TIMEOUT_SECS` | triad | Bounded full-stack startup timeout. |
| `SOLANA_VALIDATOR_HTTP` | Solana acceptance | Local validator JSON-RPC endpoint. |
