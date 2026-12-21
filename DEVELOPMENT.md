# Development guide

Use [AGENTS.md](./AGENTS.md#authority-and-ownership) for repository ownership
and architecture boundaries, and [TESTING.md](./TESTING.md) to select checks.
This guide covers building and running the real Machine–Broker–Signer triad.
The developer profile shares a login; it preserves custody and protocol
boundaries but does not prove production principal isolation.

For the bounded mounted passkey workflow, see
[Local mainnet integration](./docs/local-mainnet-integration.md).

## Prerequisites

| Tool | Use |
|---|---|
| [Rust via rustup](./rust-toolchain.toml) | Workspace builds and tests |
| Foundry (`anvil`, `cast`, `forge`) | Local EVM integration tests |
| `jq` | Developer harnesses and shell tests |
| Agave `solana-test-validator` v3.0.0 | Optional validator-backed Solana tests |
| Docker | Optional Linux and Anvil environments |
| macOS NFS client | Mounted-VFS tests on macOS |
| Tart | macOS packaging and principal-isolation acceptance |

Run builds from the repository checkout so rustup uses the toolchain selected
by `rust-toolchain.toml` (currently stable). The workspace manifest declares
Rust 1.89 as its minimum version; this is separate from the selected
development toolchain.

Keep the three repositories side by side by default:

```text
work/
├── bloom/
├── bloom-broker/
└── bloom-signer/
```

The launcher copies a canonical Machine config into its isolated developer
home. Create that config once before the first launch:

```sh
cargo run -p bloom -- init
```

To use a candidate-specific config instead, set
`BLOOM_TRIAD_DEV_MACHINE_CONFIG` to a regular, non-symlink file. Never point
`--machine-home` at the canonical `~/.bloom`; the launcher requires Machine
state to live inside the selected developer root.

Keep optional RPC endpoints and API keys in ignored local configuration.
Wallet secret input stays in the Broker-hosted ceremony; use only disposable
test inputs with the acceptance harnesses.

## Building

Common Machine builds are:

```sh
# Normal developer build, including the mount adapter.
cargo build -p bloom

# Portable production-shaped Machine.
cargo build -p bloom --no-default-features

# Explicit production feature set.
cargo build -p bloom --no-default-features --features mount

# Developer triad bootstrap. This feature is forbidden in release bundles.
cargo build -p bloom --no-default-features \
  --features mount,triad-dev-harness

# Optional heavy revert-decoder fallback.
cargo build -p bloom --no-default-features \
  --features mount,bytecode-decompile
```

Build Broker and Signer from their own repositories. Release artifacts must be
built through `packaging/triad/release/`; a locally compiled set of binaries is
not a release candidate.

## The efficient triad workflow

Use the cheapest loop that still crosses the boundary you changed.

### Loop 1: owning-repository tests

Most work should stay here. Run the affected package or named test while
editing. Before publishing, run the
[validation gates appropriate to the change](./TESTING.md#validation-gates).

Do not start overlapping Cargo commands in one target directory. Separate
repositories can build concurrently. Separate worktrees of one repository need
distinct `CARGO_TARGET_DIR` values.

### Loop 2: stable services, developer-managed Machine

Use `--services-only` for repeated Machine, CLI, VFS, daemon, or Solana changes.
It keeps real Broker and Signer services running while you rebuild and restart
Machine yourself. No kernel mount or sudo rule is needed.

Terminal 1:

```sh
mkdir -p "$HOME/.bloom/triad-dev/machine-home" /tmp/bloom-triad-logs

scripts/triad-dev-launch.sh \
  --developer-root "$HOME/.bloom/triad-dev" \
  --machine-home "$HOME/.bloom/triad-dev/machine-home" \
  --machine-socket /tmp/bloom-triad-machine.sock \
  --log-dir /tmp/bloom-triad-logs \
  --ready-file /tmp/bloom-triad-ready \
  --services-only
```

Terminal 2:

```sh
source /tmp/bloom-triad-logs/triad.env
cargo build -p bloom --no-default-features \
  --features mount,triad-dev-harness
bloom serve --endpoint "$BLOOM_RPC_ENDPOINT"
```

Stop and restart only Machine between edits. Restart the launcher when the
Broker or Signer binary, their configuration, enrollment, or an authority
protocol changes.

### Loop 3: complete out-of-process triad

Use the full launcher for ceremonies, authenticated transport, process
lifecycle, end-to-end signing, and mounted-VFS behavior:

```sh
scripts/triad-dev-launch.sh --developer-root "$HOME/.bloom/triad-dev" \
  --ceremony-port 28735
```

The Machine home, socket, logs and ready file default inside the developer
root. `--machine-home`, `--machine-socket`, `--log-dir` and `--ready-file`
override them. Add `--mount DIR` only if the test concerns the kernel adapter.
Linux mounts require a narrowly scoped noninteractive sudo rule for that exact
mountpoint. VFS commands and services-only mode do not.

Pass `--with-checkout` (or `--checkout-bin`, `--checkout-fixture-tls`, or
`BLOOM_INTEGRATION_CHECKOUT_BIN`) to build and start Checkout, the shopping
browser, when Chromium is installed. It picks a free view port and on Linux
uses Xvfb when installed. Xvfb runs in Checkout's own user and mount namespace,
so it never touches the desktop's `/tmp/.X11-unix`. `--no-checkout` forces
Checkout off even when `BLOOM_INTEGRATION_CHECKOUT_BIN` is set.

The launcher uses real protocol implementations and authenticated triad
transport. The developer profile runs them under the same non-root login and
therefore makes no production principal-isolation claim. Broker and Signer
run as the launcher's own child processes, so no systemd user manager is
needed and an agent sandbox can launch a Triad. On Linux the Broker takes its
ceremony listeners only as named inherited sockets, as in production, so the
launcher hands them over with `systemd-socket-activate` (shipped with
systemd).

On Linux the launcher writes the trusted-time source `linux-chrony-nts`. That
is a legacy wire name kept for rollback compatibility; the runtime reads it as
the `linux-system-clock` source described in the
[Linux packaging README](./packaging/triad/linux/README.md): Bloom uses the
ordinary host wall clock and guards it against backward steps. No Chrony, NTS
or second time source is required. Keep the host clock synchronized as usual;
a clock stepped backwards freezes Broker and Signer mutations until wall time
catches up.

The launcher writes public connection settings to
`/tmp/bloom-triad-logs/triad.env`. Source that file only in the terminal meant
to address this candidate. It places the selected debug Machine binary first
on `PATH`, and records the selected ceremony port as
`BLOOM_TRIAD_DEV_CEREMONY_PORT` plus the selected public ceremony origin as
`BLOOM_TRIAD_DEV_CEREMONY_ORIGIN`. The startup output prints that same origin.

### Test the binaries you intended

The launcher resolves each sibling repository (`../bloom-broker`,
`../bloom-signer`) only when that service's binary override is absent and the
launcher needs its default build/path. Supplying `BLOOM_INTEGRATION_BROKER_BIN`
skips Broker discovery; supplying `BLOOM_INTEGRATION_SIGNER_BIN` skips Signer
discovery. Supplying all three binary paths needs no sibling checkout
arrangement at all. For the services you do not override, arrange candidate
checkouts side by side, or provide those sibling names as symlinks in an
isolated candidate directory; do not replace another session's checkout or
links. Binary overrides select the executables, not the repository discovery
paths. Build the candidate worktrees first and pin all three binary paths
explicitly:

```sh
cargo build -p bloom --no-default-features \
  --features mount,triad-dev-harness
cargo build --manifest-path ../BROKER_WORKTREE/Cargo.toml \
  -p bloom-broker --features triad-dev-harness
cargo build --manifest-path ../SIGNER_WORKTREE/Cargo.toml \
  -p bloom-signer --features triad-dev-harness

BLOOM_INTEGRATION_MACHINE_BIN="$PWD/target/debug/bloom" \
BLOOM_INTEGRATION_BROKER_BIN="$PWD/../BROKER_WORKTREE/target/debug/bloom-broker" \
BLOOM_INTEGRATION_SIGNER_BIN="$PWD/../SIGNER_WORKTREE/target/debug/bloom-signer" \
scripts/triad-dev-launch.sh \
  --developer-root "$HOME/.bloom/triad-dev" \
  --machine-home "$HOME/.bloom/triad-dev/machine-home" \
  --machine-socket /tmp/bloom-triad-machine.sock \
  --log-dir /tmp/bloom-triad-logs \
  --ready-file /tmp/bloom-triad-ready \
  --ceremony-port 28735
```

Record the actual checkout revisions and dirty state as described under
[Cross-repository changes](#cross-repository-changes).

### Hosted-relay developer acceptance

On macOS or Linux, a `triad-dev-harness` build can provision a disposable hosted
relay installation without elevating the test services. The Signer receives
the separate dev-mode administrator socket whenever relay trust pins are
configured, with or without `--hosted-relay`. By default the launcher
trusts the same public pins the signed release payload ships,
`packaging/triad/relay/control-ca.pem` and `receipt-public-keys.hex` (see
[hosted relay trust](./packaging/triad/relay/README.md)). They are public, so
they live in the repository. To target another relay, set both
`BLOOM_TRIAD_DEV_RELAY_CONTROL_CA_FILE` and
`BLOOM_TRIAD_DEV_RELAY_RECEIPT_KEY_FILE`; setting only one fails.

```sh
BLOOM_TRIAD_DEV_MACHINE_CONFIG=/path/to/disposable-machine.toml \
BLOOM_INTEGRATION_MACHINE_BIN=/path/to/candidate/bloom \
BLOOM_INTEGRATION_BROKER_BIN=/path/to/candidate/bloom-broker \
BLOOM_INTEGRATION_SIGNER_BIN=/path/to/candidate/bloom-signer \
scripts/triad-dev-launch.sh \
  --developer-root /tmp/relay-dev \
  --machine-home /tmp/relay-dev/machine-home \
  --machine-socket /tmp/relay-dev/machine.sock \
  --log-dir /tmp/relay-dev/logs \
  --ready-file /tmp/relay-dev/ready \
  --hosted-relay
```

The receipt pin file holds one to four keys, one per line, each 64 lowercase
hexadecimal characters. The launcher creates
owner-private relay configuration and a separate private administrative socket;
Signer creates the administrator identity and scoped Broker credentials. The
development exception requires the compiled harness feature and validated
same-UID developer identity/manifest. Production administration remains root-only.
`--hosted-relay` is explicit and requires both trust pins and the complete
Triad; it cannot be combined with `--services-only`. The launcher first checks
authenticated Triad health, then uses the exact candidate Signer administrator
to provision and wait for effective remote mode, TLS, and routing before
publishing readiness. Without the flag, the launcher does not initiate
provisioning or wait for remote readiness; it preserves any existing exposure
state, even when trust pins are supplied. Set
`BLOOM_TRIAD_DEV_RELAY_TIMEOUT_SECONDS` to change the 300-second upper bound.
The relay operator must open a bounded enrollment window for the first
provisioning run; close it after provisioning.

Source the generated `triad.env` to inspect status or administer the selected
Signer explicitly:

```sh
/path/to/candidate/bloom-signer admin status --signer-uid "$(id -u)"
```

Use `bloom-signer admin --help` for the administrative interface. In the dev
harness, `--signer-uid` uses the sourced environment paths and validated
developer identity; no elevation is needed. Installed administration instead
uses `--login-uid UID` and explicit elevation of the platform's installed
Signer binary. The installer invokes that same interface inside its existing
root step. There is no separate administration wrapper or automatic elevation.

For manual provisioning without `--hosted-relay`, run `admin provision` with
the same binary and UID while enrollment is open, then poll `admin status`.
A certificate-pending response is not readiness. The hostname and administrator
operation survive retry/restart; do not delete their state to work around an
error. Restarts reject changed public trust pins for an existing relay
configuration, except that the packaged pins replace values listed in
`packaging/triad/relay/superseded-pins`, as the installer does. If an administrator has selected `localhost_only`, the hosted
launcher stops with an actionable error and does not change that choice.

The opt-in `scripts/test-remote-relay-approval.sh TRIAD_ENV ANVIL_RPC RUN_DIR`
uses Broker's debug driver to register a remote test wallet, authorize policy,
activate a remote Sealed Approval, and separately execute one transfer on a
loopback Anvil chain (chain ID 31337). Set `BLOOM_REMOTE_RELAY_E2E=1`; use a new
run directory and a dedicated chain. Set `BLOOM_INTEGRATION_DEBUG_DRIVER_BIN`
to the exact candidate Broker debug driver; its digest is recorded with the
evidence. The test also requires curl with HTTP/2 support to check browser
landing-page navigation. The driver verifies public HTTPS normally
and sends genuine WebAuthn proofs with the assigned origin/RP ID. It does not
bypass certificate validation or substitute localhost for the remote ceremony.
No NFS mount is required. Test state is retained for inspection and explicit
cleanup; never use this fixture wallet or virtual authenticator for real funds.

Set `BLOOM_REMOTE_RECOVERY_E2E=1` to extend this check with VFS-initiated
recovery, a replacement virtual passkey, and approval using that replacement.
Recovery records remain in exclusive mode-0600 files outside Machine's home;
they are test-only browser output and must not be published with evidence.
The check verifies retry reuse, unchanged wallet address, terminal projections,
and removal of public recovery initiation.

The bare `/` route always redirects to `https://bloom.directory`; there is no
landing-page configuration. Remote launch URLs use `/ceremony/#cap=…`, and
local/remote browser reloads use `/ceremony/` independently of the root redirect.
The acceptance check verifies the redirect and its empty body.

### Sharing a host with other candidates

The examples use fixed paths. Before running another candidate, give it a
distinct developer root, Machine home, socket, log directory, ready file,
mountpoint, and ceremony port. Suffixing each path with a candidate name is
sufficient for state isolation.

For disposable authorization tests, `--retain-temporary-files` keeps the
launcher's generated template and runtime directories for diagnosis. Shutdown
still stops only that candidate's services and removes its ready file and
Machine socket. The test runner uses this option without recursive cleanup.

Each candidate also needs its own ceremony port so two complete development
triads, including passkey ceremonies, can run side by side while the installed
custody triad keeps `18734`. Pass the port explicitly; the launcher uses
`--ceremony-port PORT`, otherwise `BLOOM_TRIAD_DEV_CEREMONY_PORT`, otherwise
`18734`:

- Candidate A: `--ceremony-port 28735` with its own short developer root,
  socket, logs, ready file, and optional mount.
- Candidate B: `--ceremony-port 28736` with different paths.
- Installed custody: leave `18734` and all installed units alone.

A candidate that serves a hosted-relay surface also needs its own loopback
relay upstream, where the Broker receives streams from the relay tunnel. The
launcher selects `--remote-upstream-port PORT`, otherwise
`BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT`, otherwise `18735` for the custody
ceremony port and the ceremony port plus 10000 (minus 10000 above 55535) for
any other. Candidates A and B therefore default to `38735` and `38736`. The
upstream must differ from the ceremony port. The Broker binds it only while a
relay surface is active.

The example ports are choices, not reservations. If one is occupied, choose
another. A fresh-root launch on an occupied port fails and cleans up only its
own units; it never stops the conflicting listener, restarts shared services,
or falls back to another port.

All ceremony ports share the `localhost` WebAuthn RP scope (`rpId
"localhost"` covers every `localhost:<port>` origin), so one platform
passkey can serve ceremonies on any candidate port. The shared scope does
not share authorization: a credential must still be enrolled with and
recognized by the destination Triad's own Signer — a passkey created on
candidate A cannot approve a ceremony on candidate B, and a page served by
one Triad posting to another fails the destination's origin check (the
Broker log names the expected origin).

Run one Machine per home. `bloom serve` and `bloom init` hold an exclusive lock
on the whole home for their lifetime, so a second one against the same home
fails with `Bloom home is already open for writing`. Every other command,
including all of `bloom vfs`, is a thin IPC client that never takes that lock:
the Machine serializes writes itself, so concurrent clients need no external
lease. A client with no Machine on its endpoint fails with `ipc <op> via
unix:<path>` rather than a lock error.

A client resolves its Machine in this order:

1. `--connect unix:<path>`
2. `--ipc-socket <path>` (compatibility alias)
3. `BLOOM_RPC_ENDPOINT`
4. `BLOOM_IPC_SOCKET` (compatibility alias)
5. `<BLOOM_HOME, else ~/.bloom>/run/bloom.sock`

Sourcing a candidate's `triad.env` sets `BLOOM_HOME` and `BLOOM_RPC_ENDPOINT`
together, which is why it belongs only in the terminal addressing that
candidate: source each candidate's `triad.env` only in its own shell. An
unsourced shell addresses `~/.bloom`, which is usually nobody's triad.

The launcher binds that candidate's ceremony port before checking
`--services-only`, so that mode also reserves the candidate's port. Use the
existing VFS-only launcher mode (omit `--mount`) for the concurrency test; a
kernel mount adds no evidence about ceremony-port isolation.

`scripts/test-ceremony-port-concurrency.sh` runs the whole acceptance
sequence repeatably: it launches A and B with explicit ports and binary
paths, enrolls a disposable wallet plus a policy-update assertion ceremony
in each, fails a colliding fresh-root launch on A's port, stops A through
its own launcher handle, and restarts A with its enrollment intact while B
stays usable. Supply the four binaries explicitly (Machine, Broker, Signer,
debug driver) and keep run roots short: unix socket paths must fit in
`SUN_LEN`, so the script uses a short directory under `/tmp` regardless of
`TMPDIR`.

## Cross-repository changes

Advance a candidate left to right:

1. Implement, test, and land the change in its owning repository, starting with
   service-runtime or contract dependencies when needed.
2. Advance downstream pins to the full 40-character landed commit, update the
   lockfile and other recorded compatibility refs, and test the affected seam.
3. Repeat in dependency order: Signer, Broker, Machine, then dependent Petals.
4. Run the out-of-process triad at the recorded three commits when behavior
   crosses services. Follow the [release package checks](./packaging/triad/release/README.md)
   for changes affecting the released combination.

Commit each manifest and regenerated lockfile together. Do not repeatedly repin
downstream repositories while upstream code is moving. A new source commit
invalidates evidence for that repository and every repository to its right,
but it does not invalidate already-passing upstream evidence.

Before integration, check the three worktrees and revisions in one pass:

```sh
git -C ../bloom-signer status --short
git -C ../bloom-broker status --short
git status --short
git -C ../bloom-signer rev-parse HEAD
git -C ../bloom-broker rev-parse HEAD
git rev-parse HEAD
```

Keep at most one unmerged parent, including dependencies represented by Cargo
pins. If a temporary stacked candidate is needed, record the exact upstream
revisions and land the lowest PR first. Squash each PR into one landed commit;
then retarget its child and advance the child's pins to that landed commit.
Merge the base forward on branches pinned by downstream code; do not rebase
them. Avoid long-lived combined integration branches and keep temporary stack
details in the task's handoff rather than this contributor guide.

## BIP39 and derived-account development

Mnemonic import is a Broker-hosted owner ceremony. The CLI starts the ceremony;
the recovery phrase is entered only in the browser:

```sh
bloom wallet import imported-wallet
```

The current import profile is passphrase-free and creates the canonical EVM
and Solana account-number-zero children. See [Wallet architecture](./docs/architecture/Wallet.md#bip-39-roots-and-derived-accounts)
for supported inputs, derivation paths, and account-selection invariants.

Import projects the canonical EVM child and the native Solana child
together; read either one after the ceremony completes:

```sh
bloom wallet accounts imported-wallet
bloom wallet address imported-wallet --profile solana
bloom wallet address imported-wallet --profile evm
bloom vfs cat /wallets/imported-wallet/accounts.json
```

After more than one Solana child exists, select addresses by fingerprint and
retire accounts through the Broker-hosted authority ceremony:

```sh
bloom wallet address imported-wallet --profile solana \
  --fingerprint <full-or-unique-prefix>
bloom wallet account-retire imported-wallet \
  --fingerprint <full-fingerprint>
```

Complete the ceremony URL printed by retirement before expecting the
authenticated account projection to change.

Raw secp256k1 migration is a separate explicit ceremony:

```sh
bloom wallet import migrated-wallet --raw-private-key
```

It creates an imported scalar wallet, not a BIP39 root, and cannot derive a
Solana account.

## Solana development

Use [Solana native integration](./docs/architecture/Solana%20Native%20Integration.md)
for crate ownership, genesis and broadcast requirements, and account-addressed
VFS routes. Run the [Solana tests](./TESTING.md#triad-and-solana-ladders) that
exercise the behavior you changed.

## Preinstalled Petals

Every Bloom home provisions Polymarket, Hyperliquid, Enso, Near Intents,
Feedback, Safe, and Pendle from the pinned release catalog. `bloom init`
installs missing releases and updates older catalog releases; Machine startup
also attempts provisioning in the background. Current verified installations
are reused. Legacy `[petals] preinstalled` values are ignored, including empty
lists, and are no longer written to new configs.

The canonical list is `DEFAULT_PETALS` in
[`crates/bloom/src/github_source.rs`](./crates/bloom/src/github_source.rs).
The `PREINSTALLED_*` entries in that file define each Petal's pinned repository,
commit, release archive, and verification hashes. Both init and background
startup provisioning use `DEFAULT_PETALS`.

In a triad, Machine replaces an installed release only when the signed
provenance catalog lists the new release as the active successor. Packaged
upgrades re-sign that catalog with the new binary's release pins; the
developer launcher does the same on every launch
(`init triad-refresh-developer-provenance-catalog`), keeping developer-owned
records such as locally enrolled Petals. A long-lived developer root therefore
picks up new pinned releases on its next launch. An installation without
source provenance (a local install of a default release archive) is reused
when its package hash equals the pinned release's hash. If its hash is an
explicit predecessor in the pinned catalog, provisioning upgrades it through
the same verified download, signed activation and private-state carry-forward
checks as a source-tracked installation. No uninstall is needed. Unknown
package hashes and conflicting source identities are not overwritten.

## General local operation

An already running Machine may continue without Broker for cached public reads,
unsigned staging, and simulation where the public inputs exist. `status` and
`vfs cat` are IPC clients; setting `BLOOM_HOME` does not start a Machine. In a
terminal connected to the candidate (for example, after sourcing its
`triad.env`), inspect it with:

```sh
bloom status
bloom vfs cat /status/daemon.json
```

Signing, custody, approval mutation, and policy mutation must fail promptly
when Broker or Signer is unavailable. They must never restore a local authority
path.

The bounded mounted integration runner is:

```sh
scripts/local-mainnet-integration.sh --wallet test-wallet
```

Its preflight proves generic Petal-scoped derivation and payload signing. It
does not submit a venue order. Installed Petals remain external immutable
packages; do not patch Machine to preserve a retired Petal authority ABI.

## Launcher configuration

Source the candidate's `triad.env` to select its home, IPC endpoint, and
transport configuration together. Avoid assembling those settings by hand.
The launcher's optional controls are:

| Variable | Purpose |
|---|---|
| `BLOOM_TRIAD_DEV_MACHINE_CONFIG` | Config copied into a new developer Machine home |
| `BLOOM_TRIAD_DEV_AUTHORITY_FIXTURE` | Set to `1` to install the deterministic authority fixture |
| `BLOOM_TRIAD_DEV_BUILD_PETALS` | Set to `0` only for already-built reviewed Petals |
| `BLOOM_TRIAD_DEV_SOCKET_TIMEOUT_SECONDS` | Positive launcher socket timeout |
| `BLOOM_TRIAD_DEV_CEREMONY_PORT` | Ceremony listener port when `--ceremony-port` is absent |
| `BLOOM_TRIAD_DEV_REMOTE_UPSTREAM_PORT` | Hosted-relay loopback upstream port when `--remote-upstream-port` is absent |

Every launch refreshes the developer provenance catalog before enrolling, and
that refresh re-derives each Petal operation class's `fee_asset` from
`FEE_BEARING_OPERATION_CLASSES` in `crates/bloom/src/triad_enrollment.rs`. A
class enrolled before the table catalogued it is healed, with a `note:` on
stderr. A heal is one-way, and no rollback undoes it: a build predating the
table carries developer records over verbatim and never reads `fee_asset`, so
the healed value is left untouched, and a build that has the table but not that
row takes the keep-as-signed branch below. Only re-enrolling the Petal against
the older build re-derives the record, so that is the way back.

A **developer-published** class the record already carries any other value for
is never overwritten, whether this build catalogues it differently or no longer
catalogues it at all: one of the record and the table is stale, the refresh
cannot tell which, and it will not re-sign on a guess. Records published by
`bloom-release-pins` are the exception and are not protected this way — the
refresh rebuilds them wholesale from this binary's own pins, so their fee
assets follow the table silently, with no note and no warning. Editing a
catalogued row therefore changes a release record without telling anyone, while
the same change to a developer record is reported. It prints a `warning:`
naming the route, the package hash, the value the record carries and the value
this build derives, and carries on — so a stale record on one class does not
stop a launch, and does not stop a legitimate heal on another. What it does
mean is that Broker will judge that Petal's claims against the signed value,
not against the table, so the warning is worth acting on rather than living
with.

Correcting a row in that table is therefore a breaking change for every
developer root enrolled against the old value. The remedy is per-Petal:
re-enrolling the Petal re-derives its records from the table, for the package
hash on disk — so it clears a warning only while that hash is still the one the
record names. The launcher runs this enrolment for the Hyperliquid package
whenever `BLOOM_TRIAD_DEV_HYPERLIQUID_PACKAGE` is set, immediately after the
refresh, but it rebuilds the package first unless
`BLOOM_TRIAD_DEV_BUILD_PETALS=0`: a Petal whose source has moved therefore gets
a new hash, and the warned-about record survives. For any other Petal, or with
that variable unset, run it yourself from the repository root, once per Petal
the warning names:

```sh
cargo run -p bloom --no-default-features --features mount,triad-dev-harness -- \
  init triad-enroll-developer-petal-provenance \
  "$HOME/.bloom/triad-dev/config" \
  "$HOME/Bloom/bloom-petal-hyperliquid"
```

`cargo run`, not a built path: worktrees are asked to set their own
`CARGO_TARGET_DIR` above, so `target/debug/bloom` is stale or missing in exactly
the setup these roots are built in. A build older than the table re-enrols the
record with no fee asset at all, clearing the value the refresh declined to
clear.

Re-enrol only while the package on disk is still the one the warning names.
Enrolment replaces records for the package hash it reads and leaves every other
hash alone, so re-enrolling a Petal that has been rebuilt since enrols the new
hash and leaves the warned-about record behind as a superseded one. Nothing
clears that but a fresh root, as below — so for the "Petal has changed" cause,
running this command moves the record out of reach of the very remedy it is
offered for.

The first path is the `config` directory under the `--developer-root` the
launcher was given; the second is that Petal's built package directory, the
same path the launcher takes from `BLOOM_TRIAD_DEV_HYPERLIQUID_PACKAGE`. The
warning prints both the command and the config directory it read, so it can be
copied from there. A fresh root works too, and is the only route for a record
the lineage marks `active: false`: the refresh will not overwrite it and
enrolment refuses to reactivate a superseded package hash. There is
deliberately no override — a single flag rewriting every disagreeing record at
once would clear unrelated ones along with the intended one, and correcting a
row has not yet happened.

Adding a row is ordinarily safe: both enrollment sites derive from the same
table, so a record written by either carries no value for a class the table did
not know, and takes the healing path. A record that acquired a value some other
way — an older binary, a hand edit — does disagree when its class is added with
a different value, and is warned about the same way.

The launcher also accepts `--ceremony-port PORT`. The selected port is the
explicit flag, otherwise `BLOOM_TRIAD_DEV_CEREMONY_PORT` when set, otherwise
`18734`. A malformed value fails during argument validation before any build
or config change. Every launch rewrites the selected numeric `ceremony_port`
into both the Broker and Signer configs, so reusing a stopped root never keeps
a silently different old value. The same holds for `--remote-upstream-port`,
which the launcher writes as `remote_upstream_port` into the Broker config.

Binary overrides are covered [above](#test-the-binaries-you-intended);
test-specific variables are in [TESTING.md](./TESTING.md#environment-variables).

## Verification

Use the [change-to-test map](./TESTING.md#change-to-test-map) and
[validation gates](./TESTING.md#validation-gates). Packaging and installed
acceptance require a frozen candidate with recorded service revisions.

## Debugging the triad

The launcher writes `machine.log`, `broker.log`, `signer.log`, and `session.log`
under its log directory. Correlate a failure by operation ID and authenticated
receipt across processes. Do not copy ceremony capabilities or private input
into an issue or shared log.

On macOS, Broker requires a pre-created log file with mode `0640` and explicit
ownership settings. The developer launcher prepares `broker.log` in `--log-dir`
and supplies `BLOOM_BROKER_LOG_PATH`, `BLOOM_BROKER_LOG_OWNER_UID`, and
`BLOOM_BROKER_LOG_READER_GID` automatically, replacing any inherited values.
No manual logging configuration is needed when using the launcher.

Common failures:

| Symptom | Check |
|---|---|
| A fix appears to have no effect | Confirm the three `BLOOM_INTEGRATION_*_BIN` paths and recorded commits |
| Cargo appears hung | Look for another Cargo process sharing the target directory |
| `Bloom home is already open for writing` | Another Machine owns that home; run one Machine and point clients at its socket |
| `ipc ... via unix:<path>` | No Machine on that endpoint; check `BLOOM_IPC_SOCKET`, `BLOOM_HOME`, and that `triad.env` was sourced |
| Linux services never become ready | Inspect the Broker and Signer logs in `--log-dir` |
| Ceremony cannot bind | The selected ceremony port is already owned; choose another port and restart only that candidate, leaving the conflicting triad and the custody port `18734` alone |
| Enrollment is rejected as stale | Start with a new developer root; do not mutate custody files by hand |
| Wallet/account data is missing | Inspect the authenticated Broker projection and its freshness, not a legacy Machine wallet store |
| Solana broadcast is unavailable | Check the pinned genesis, every endpoint, and chain status |
| Solana child selection is ambiguous | Use the full fingerprint/account path; never select by list position |

Useful public diagnostics include:

```sh
bloom vfs cat /status/daemon.json
bloom vfs cat /status/chains/<chain>/connected
bloom vfs cat /status/outbox/pending_count
bloom vfs cat /status/backends/summary.json
bloom vfs cat /wallets/<wallet>/accounts.json
```
