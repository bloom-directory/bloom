# Bloom triad release package

`compatibility-v1.toml` is the closed v1 service matrix. It declares each edge
independently: the Machine–Broker and Broker–Signer authority APIs each require
one exact minor, while Signer control and login-session liveness accept a range.
`triad_release` checks every range against the API crate at the pinned revision.
Service packages may advance independently when every edge remains inside its
declared range; incompatible edges fail closed.
It also records the reviewed Broker, Signer, service-runtime, and
Petal-contract commits plus the current state schema, migration floor, and
downgrade floor for Machine, Broker, and Signer. The migration floor names the
oldest state the candidate can upgrade; it does not authorize an old release
to reopen migrated state. See the
[schema migration review](../../../docs/reviews/2026-09-23-schema-migration.md).
This committed file is the source of truth for
the Broker and Signer revisions: candidate builds require the supplied
checkouts to match its exact pins and never rewrite them.

`build-bundle.sh` accepts the three service binaries and an ephemeral
candidate key. It verifies semantic versions, scans every
staged and generated bundle file for release-blocking markers, records all
three Git revisions, embeds both platform installers, signs the internal
payload manifest for post-elevation verification, normalizes metadata, and
emits a deterministic archive with checksum, signature, and public key.
Release and conformance keys use OpenSSH Ed25519 format. Signatures use the
standard SSHSIG envelope with distinct `bloom-release-archive-v1`,
`bloom-release-payload-v1`, and `bloom-macos-conformance-v1` namespaces.
Verification invokes the OS-owned `/usr/bin/ssh-keygen`; the privileged macOS
path never executes a Homebrew- or login-user-owned crypto implementation.

`verify-bundle.sh` verifies the detached signature and both the outer and
internal checksums before accepting the compatibility matrix or installers.
Production verification accepts Linux ELF and macOS Mach-O bundles. The
non-production `macos-unix-principals-w0` claim accepts Mach-O binaries only
in its explicitly enabled disposable Darwin lane. The `test-unclaimed` marker requires the explicit
`BLOOM_ALLOW_TEST_UNCLAIMED=true` override at build, verification, and install;
neither test claim can be advertised as production.

Production `macos-unix-principals` bundles are authenticated by the same
reviewed release key as Linux bundles. Tart conformance remains available as
an optional manual validation suite, but its report is not an input to
production signing or publication. `macos-conformance-subject.sh`,
`sign-macos-conformance-report.sh`, and `verify-macos-conformance.sh` can bind
manual results to an exact candidate without changing the release contract.

For one candidate payload `C`, the disposable evidence matrix is:

- run the single-login W0 with `C` as its primary payload to produce MUI-01,
  MUI-02, MUI-03, MUI-04, MUI-07, MUI-08, MUI-10, MUI-11, MUI-12,
  `installed_ac_01_35`, and `negative_access`;
- on a two-GUI-login disposable VM, run the two-login W0 with a valid
  digest-distinct payload as the baseline, `C` as `UPGRADE_PAYLOAD`, and a
  distinct deliberately activation-failing payload as
  `FAILING_UPGRADE_PAYLOAD` to produce MUI-05, MUI-06, MUI-09, and
  `two_login_lifecycle`;
- merge only `.pass` files whose contents equal `C`'s canonical subject
  digest, then review and sign them with
  `sign-macos-conformance-report.sh`.

The signer refuses a mixture of evidence from different candidates.

`../release.sh` is the public local and CI entry point:

```sh
packaging/triad/release.sh build linux --output-dir DIR
packaging/triad/release.sh build linux-aarch64 --output-dir DIR
packaging/triad/release.sh build macos --output-dir DIR
```

It defaults to the current `../bloom-broker` and `../bloom-signer` checkouts,
rejects dirty source inputs or HEADs that differ from the compatibility pins,
builds with locked dependencies, validates the selected binary architecture
and installer, assembles and verifies the bundle twice, and publishes
byte-identical `test-unclaimed` output. It does not run
repository-wide formatting, Clippy, or test suites; those are independent CI
source-quality gates. All targets emit the archive plus `.sha256`, `.sig`,
and `.pub` sidecars.

The release workflow builds Linux aarch64 natively on `ubuntu-24.04-arm` and
macOS aarch64 on `macos-15` alongside Linux x86_64 on `ubuntu-24.04`. Both
Linux builds run in a pinned `ubuntu:22.04` container so the binaries need
only glibc 2.35: a build on 24.04 requires glibc 2.38+ and fails to start on
22.04. Both jobs share the same image digest, Ubuntu archive snapshot
(`20261027T000000Z`) and checksum-verified rustup 1.29.2 installer. The snapshot
pins transitive build packages as well as gcc/libc-dev; update it deliberately
for security fixes. The hosted runner's read-only public CA bundle bootstraps
HTTPS until the container installs its own certificates. Archive signatures
remain required; historical snapshot metadata is exempt from expiry checks.
These pins remove live package/bootstrap drift, not a guarantee of bit-identical
binaries across different hosts. A manual `dry_run=true`
dispatch uploads all three `test-unclaimed` candidates as Actions artifacts
and cannot reach production
signing or GitHub publication. Live candidate installation requires both a
root-owned, non-writable pin of that artifact's ephemeral public key and the
explicit `BLOOM_ALLOW_TEST_UNCLAIMED=true` installer opt-in.

**Bloom requires macOS 26 or later.** The installed Machine launch agent always
mounts `~/bloom` through native NFSv4.1 (`serve --mount-home`), which earlier
macOS versions do not support, and an installed Bloom has no configuration
without that mount. Native Unix conformance runs on `macos-26`; live
installation and restore reject older systems before changing service accounts
or runtime state. The macOS 15 minimum in the rootless security design concerns
container protection, not this mount.

`release.sh sign linux|linux-aarch64|macos` is the isolated production signing
pass. It never executes a candidate-owned binary or script. It verifies the
expected version, source revisions, and target architecture, replaces the
ephemeral inner signature, deterministically repacks the payload, signs the
outer checksum, and refuses a private key that does not match the reviewed
public key. GitHub Actions makes the release key available only to the protected
`production-release` signing job. The tag workflow signs and publishes Linux
x86_64, Linux aarch64, and macOS aarch64 together as a normal GitHub Release.
The tag must contain this Linux aarch64-capable release driver: a retry executes
the workflow and `release.sh` from the selected tag and does not backport newer
release machinery into an existing release.

Before merging release-workflow changes, dispatch the branch with
`dry_run=true`. That path builds the exact branch with an ephemeral test key,
uploads the `test-unclaimed` candidate for inspection, and skips both the
protected production-signing job and the publish job. Normal tag pushes and
tag retries cannot select dry-run mode.

Release notes list every Bloom commit since the previous release, with links
to the Broker and Signer changes between the two releases' compatibility
records. `release-notes.sh changes` picks that baseline: the highest published,
non-draft, non-prerelease `vX.Y.Z` release that is an ancestor of the release
commit and older than its tag. A retry therefore reproduces the same list. The
`prepare` job generates this section once, shows it in the job summary (so a dry
run previews it), and the publish job uses it to create or retry the release.
The section sits between `<!-- bloom-release-changes:start -->` and `end`
markers. On a retry, `release-notes.sh splice` replaces only that section and
keeps anything a maintainer wrote around it, such as upgrade notes or known
issues. A body from before the markers keeps its text and gains the section at
the end. `scripts/test-release-notes.sh` covers these cases.

Before compiling, `release.sh` rejects the remaining forbidden production
Machine features from the resolved normal/build Cargo graph. Bundle assembly
independently rejects forbidden paths, printable markers, and retained Machine
symbols.
Debug and accepting-test artifacts remain forbidden across the entire bundle.
Legacy authority markers, files, and symbols are scoped to the Machine
executable and explicit Machine-owned payload roots; conforming custody and
private-signer implementations in `bloom-signer` are not false positives.
The installed macOS acceptance additionally runs the packaged `bloom serve`
Machine against a same-principal hostile Broker socket and an accessible
hostile Signer sentinel, proving prompt fail-closed/degraded behavior, no
direct Signer connection, and no legacy Machine authority state.

Fault-injection acceptance tests remain separately linked test executables:
putting fault hooks into the production services would violate AC-20. Their
post-extraction rerun is bound to the exact clean source revisions recorded in
the signed bundle; process/artifact acceptance additionally executes and
inspects the extracted production binaries.

Linux instance configuration fixtures are site-specific security inputs and
are deliberately not reusable release credentials. Test-only staged
installer fixtures use the following `config/` layout beside the extracted binaries:
`edge-manifest.json`, `broker.json`, `signer.json`,
`machine-identity.json`, `broker-identity.json`, `signer-identity.json`,
`revoke-identity.json`, `session-identity.json`, `installer-identity.json`,
and `provenance-catalog.json`. The macOS W0 bundle deliberately contains none
of these private files: its guarded live installer uses the same fresh
root-owned identity-generation path as the production Unix-principal claim.
On Linux, Bloom uses the host system clock behind its durable rollback and
same-boot forward-step guards; it does not install or require a separate time
daemon. The released Signer has no AWS KMS backend, so the Linux installer
refuses AWS credentials or `aws-kms-ip-allow.conf` in the payload.

The Linux archive generates a complete fresh per-login enrollment from
packaged public templates and the host CSPRNG; it does not require site-specific
private identity inputs. It enables a login-user Machine service that maintains
the `~/bloom` mount without interactive sudo by installing one exact
`user,nosuid,nodev,noexec` loopback-NFS fstab authorization, including the fixed
per-login loopback listener and complete NFS option set; no Bloom process is
given root identity or broad mount capability. Live installed systemd acceptance
remains available as an additional operator validation rather than a publication
requirement.

A live Linux install must receive `BLOOM_RELEASE_PUBLIC_KEY` pointing to a
separately obtained, root-owned, non-writable copy of
`bloom-release-v1.pub`. Before stopping services or writing installation
state, the installer verifies that pin against `RELEASE_PUBLIC_KEY.pem`,
verifies the `bloom-release-payload-v1` signature over `SHA256SUMS`, and then
verifies every listed payload file from a private root-owned snapshot. Every
installed executable, unit, account template, and configuration template is
read from that verified snapshot. The public key is data, not another time
service or software package.

Linux binaries are shared by all enrolled logins. Digest-distinct installs use
an immutable release directory and a coordinated host-wide transaction: stop
all active enrollments, atomically switch `current`, update the release digest
in active and retained configuration, and validate active services before
committing. Active enrollments require available user session buses. Failed
activation and interrupted transactions restore the previous release unless
the upgrade is forward-only (below). Custody, identity material, and allocated
NFS ports are preserved.

Each release directory keeps its `compatibility-v1.toml`. Before anything is
stopped, Linux applies the same state checks as macOS: it refuses a candidate
whose record is malformed, whose `current` state is older than the installed
release's, or whose `migration_floor` is above it. The upgrade is
forward-only when the installed release's `current` state is below the
candidate's `downgrade_floor`, or when the installed release has no record.
A failed forward-only upgrade stops the release set, keeps the candidate
selected, keeps the transaction, and exits with "state migration is
forward-only". The previous binaries could not read the migrated state.

Before any unit is mutated, the transaction (`schema
bloom.linux-upgrade-transaction.3`) snapshots the installed Bloom-owned unit
templates — both ceremony sockets, the Broker and Signer service templates, the
session path, the two user service units, and the retired RPC/control socket
templates — recording explicit absence alongside bytes and modes. A rollback
stops the release set, restores that unit contract, reselects the previous
release, and rewrites release metadata before any restart; a failure at any of
those steps preserves the transaction instead of starting a Broker over
mismatched units. The rollback clears the transaction only when every enrolled
login passes the authenticated health gate. The per-login AWS KMS Signer
drop-in and its credential are not part of the snapshot: they follow the
payload of the last installation, so a KMS host that rolls back after an
upgrade with a payload lacking the KMS overlay is repaired by rerunning the
installer with that overlay.

Recovery of a forward-only transaction selects its candidate and keeps the
transaction. The installer run that triggered recovery then runs the full
upgrade steps even when it requests that same candidate: every login is
rewritten and started under the authenticated health gate, and only then is
the transaction retired. Requesting a different release instead retires the
kept transaction and upgrades from the candidate.

Recovery of any other transaction restores the coherent previous installation and
then lets the verified installer retry the requested release; it never
completes the interrupted candidate in place. Recovery clears the transaction
as soon as the previous installation is restored and only then restarts it,
without gating on the health check: a host whose previous release cannot start
must still be able to install the release that fixes it, and a run that stops
after recovery, or reinstalls the previous release, must not leave the other
enrolled logins stopped until a reboot. Uninstalling a login is refused while
an interrupted upgrade is pending. A
transaction recorded by an earlier installer (`schema
bloom.linux-upgrade-transaction.1`) carries no unit snapshot; it is recovered
by rolling the binary selection and release metadata back on their own, as the
installer that opened it would have, and the retried installation then rewrites
every Bloom-owned unit coherently before starting anything. Schemas 1 and 2
carry no forward-only marker and always roll back, as their installers would.

Linux installs provide `bloom-uninstall`. Its default `--retain-custody` mode
stops and disables the selected enrollment, removes runtime integration, and
preserves its private configuration and Signer state for reinstall. Permanent
purge requires `--purge` and the exact `delete-bloom-login-LOGIN_UID`
confirmation. Shared runtime files are removed only after the last active
enrollment, while the uninstaller remains available until all retained custody
has also been purged.
Reinstalling the retained release recreates removed service units before activation.
The same-release stop step skips only services systemd reports as missing and
inactive; inspection errors and failures to stop existing services still abort.

```sh
sudo bloom-uninstall
sudo bloom-uninstall --purge "delete-bloom-login-$(id -u)"
```

Production macOS enrollment does not accept that private fixture layout. Its
installed Machine binary generates fresh per-login Machine, Broker, Signer,
revoke-client, session, installer, audit, review, ceremony, and revocation
keys from the OS CSPRNG in a root-owned empty staging directory. It renders
only signed public templates from `installer/macos/config`, cross-pins the
public keys, signs the provenance catalog locally, atomically installs the
private outputs under their final principals, and removes the staging
directory. Bundle build and verification reject concrete private seeds and
identity-shaped JSON for a production macOS claim.

The macOS installer stages an immutable release before stopping any installed
triad. A live install first copies the candidate into a private root-owned
snapshot and authenticates and installs exclusively from that snapshot. It then
journals the old and new digests plus source and target schema watermarks, stops every enrollment before
the shared atomic `current` switch, updates build-digest state, and validates
each installed triad in health-only mode before publishing any enrollment
active. Machine verifies its whole audit journal before it listens, so both
installers wait up to `BLOOM_HEALTH_TIMEOUT_SECONDS` (default 600) for that
health, printing progress every 30 seconds. If a rollback's restored release
has not answered by then, the macOS installer says it is reinstated and may
still be starting, rather than reporting a failed restore. Same-schema failures before publication may restore the old release.
Schema migrations become forward-only before candidate authority services
start; every upgrade commits forward before a full Machine can write its cache
or accept user work. Interrupted upgrades resume the recorded target or a
schema-compatible corrected candidate. Custody databases, Machine caches, and
identity directories are never copied or replaced during this sequence. The
candidate state schemas must be at least both the installed schemas and any
journaled target watermark.

The macOS release remains rooted at `/usr/local/libexec/bloom`, with the
user-facing `/usr/local/bin/bloom` symlink following its atomic `current`
selector. Activation then removes the enrolled user's supported legacy
`~/.local/bin/bloom` file or symlink using that user's authority. Foreign PATH
entries fail preflight, and legacy cleanup runs only after authenticated health
has committed; users may need `hash -r`, `rehash`, or a new terminal to clear a
cached command location.

Legacy v1 wallets in `~/.bloom/keystore` are not supported; the installer
reports that location and never modifies it.

### Upgrading from v0.5.x with legacy v1 passkey wallets

Before mutating installed state, both `install-linux.sh` and `install-macos.sh`
inspect `~/.bloom/keystore` for the target login and every other active
enrolled login. If any unmigrated v1 passkey wallet is present, or if
`~/.bloom/keystore` is a symlink, preflight exits `65`.

To migrate a v1 passkey wallet while running Bloom v0.5.x, stage it with
`sudo` and then complete the passkey ceremony as the login user:

```sh
# Linux
sudo /usr/libexec/bloom/current/bloom-signer-migrate stage \
  --source "$HOME/.bloom/keystore/<wallet>" \
  --config "/etc/bloom/<LOGIN_UID>/signer/config.json" \
  --source-uid "<LOGIN_UID>" \
  --signer-uid "$(id -u "bloom-signer-<LOGIN_UID>")" \
  --signer-gid "$(id -g "bloom-signer-<LOGIN_UID>")" \
  --receipt "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
bloom wallet migrate-passkey "$HOME/.bloom/<wallet>.triad-migration-receipt.json"

# macOS
sudo /usr/local/libexec/bloom/current/bloom-signer-migrate stage \
  --source "$HOME/.bloom/keystore/<wallet>" \
  --config "/Library/Application Support/BloomTriad/config/<LOGIN_UID>/signer/config.json" \
  --source-uid "<LOGIN_UID>" \
  --signer-uid "$(id -u "bloom-signer-<LOGIN_UID>")" \
  --signer-gid "$(id -g "bloom-signer-<LOGIN_UID>")" \
  --receipt "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
/usr/local/bin/bloom wallet migrate-passkey "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
```

If the installer exits `65`, an agent must stop and ask the human before moving
`~/.bloom/keystore` aside or passing `--allow-unmigrated-v1-passkey`. If the
human no longer needs those wallets, they can move the old keystore aside
(`mv ~/.bloom/keystore ~/.bloom/keystore.v1.bak`), or bypass the preflight check
by placing `--allow-unmigrated-v1-passkey` immediately after `install` (or
`restore` on macOS):

```sh
install-linux.sh install --allow-unmigrated-v1-passkey / LOGIN_UID LOGIN_USER PAYLOAD_DIR
install-macos.sh install --allow-unmigrated-v1-passkey / LOGIN_UID LOGIN_USER PAYLOAD_DIR
```

Passing `--allow-unmigrated-v1-passkey` is permanent once upgraded v0.6.0+
stores are opened: v0.6.0+ cannot migrate v1 passkey wallets, and state-schema
upgrades refuse downgrading back to v0.5.x to migrate them later. Once Bloom
v0.6.0+ is installed, subsequent repairs, re-enrollments, and 0.6.x upgrades
skip this preflight check.

`uninstall --retain-custody` removes runtime integration while preserving the
exact service principals, private configuration, and custody state. `restore`
requires the exact signed retained release and publishes Machine access only
after authenticated health succeeds. Permanent purge uses the distinct
`delete-bloom-login-LOGIN_UID` confirmation and removes custody and principals.
Live configuration and identity rotation are not installer operations.
The Linux AWS KMS profile requires credentials and a non-wildcard reviewed
CIDR allowlist together; reinstall without that pair removes any prior
instance credential and egress drop-in.

The root-requiring macOS Unix-principal templates implement the production
`macos-unix-principals` profile. The optional disposable W0 lane exercises its
UID/group, filesystem, launchd, listener, network, lifecycle, and rollback
boundaries; a digest-bound conformance report is supplementary evidence, not a
required release asset. Machine and session jobs run in the `user/UID` launchd
domain, while Broker and Signer jobs run in the system domain. The rootless
code-identity architecture remains a separate future profile.


## Remote ceremony packaging contract

The Signer administrative socket is separate from authority RPC and revocation
control. Linux provisions `/run/bloom/LOGIN_UID/signer/admin/admin.sock`;
macOS provisions `signer-admin/admin.sock` beneath the per-login runtime root.
The directory is Signer-owned mode `0700`; production administration accepts
kernel-authenticated root peers, and the administrative client verifies the
Signer peer. Neither the Machine-to-Broker group nor the revoke group receives
administrative socket access. `BLOOM_SIGNER_ADMIN_SOCKET` selects the path only.

Remote setup must retain the existing isolated service principals. Installation
admin key material belongs in protected local administration state. Broker alone
owns ACME account keys, certificate keys and the TLS listener; the relay owns
neither. Signer remains without network access. Only the privileged setup client
may enroll the installation and deliver an authenticated assignment through
Signer administration. A hostname from ordinary configuration is insufficient.

Desired remote-enabled is the setup default, but it is not evidence of effective
remote access. Provisioning must report explicit retryable stages until verified
assignment, valid TLS and externally observed routing are ready. The installer
must not report remote setup as complete based on process health alone. Local
ceremonies stay independently available. Disablement fences remote commits
immediately and waits for Broker's closure acknowledgement at the same revision.

Release acceptance must exercise the admin peer rejection, multi-wallet local
credential guard, restart reconciliation, certificate expiry, relay outage and
retained-hostname re-enable behavior. Public DNS/CA staging drills, ingress
addresses, relay verification pins and infrastructure accounts are deployment
prerequisites; fixture tests do not substitute for those observations. No public
DNS changes or deployment occur as part of ordinary tests.

The Linux Broker service permits IPv4/IPv6 networking for its outbound relay,
ACME and DNS clients. It retains its isolated UID, protected files and Unix-only
authority RPC; Signer retains `PrivateNetwork=yes`, `IPAddressDeny=any` and
`RestrictAddressFamilies=AF_UNIX`. Broker's ceremony TLS listener is loopback-only.
Deployments requiring network enforcement of exact outbound destinations need a
reviewed egress proxy or firewall policy covering relay, ACME and DNS lifecycle;
static ingress addresses alone do not cover CA renewal endpoints.

The shipped v0.4.0 bundle used Machine–Broker API 1.7 and Machine and Broker
state/floor 2. This clear-signing candidate adopts the landed Broker's API 1.8
and moves both Machine and Broker to state/floor 3: Machine state 3 adds
`review_payload_digest` to pending exact-signing state, which Machine 0.4.x
rejects. Broker–Signer remains 1.6 and Signer state/floor remains 2. This is the
coordinated release bump, not an additional bump for each PR. Both upgrades are
forward-only. Take a compatible backup of Machine and Broker state before
migration: neither the old v0.4.0 Machine nor the old v0.4.0 Broker can reopen
state migrated to 3. Rollback requires restoring compatible Machine and Broker
state, not lowering either floor or installing an old binary over migrated data.
Legacy localhost credential wraps, RP IDs and user handles are preserved;
legacy signed receipts retain their original canonical signed bytes. Old pending
ceremonies fail on restart. After activating this state version, supported
rollback must not select the old reusable-recovery or single-origin code.
The receipt delivery window remains bound to its original Browser key even
across service restart; a lost recipient key does not authorize re-encryption.

Production provisioning requires root-owned mode `0600` relay configuration and
CA PEM, and the reviewed relay receipt public key in Signer's configuration.
On Linux, `/var/lib/bloom/<login-uid>/installer/admin` retains the installation
admin key and provisioning retry/binding records in root-only storage.
Broker's generated relay material lives in
`/var/lib/bloom/<login-uid>/broker/relay`, owned by Broker. The packaged systemd
unit selects that directory through `BLOOM_BROKER_RELAY_STATE_DIR`; explicit
`remote_tls` configuration still takes precedence. This is the initial released
relay layout, with no migration from earlier unmerged candidates.
macOS retains its existing `config/<login-uid>/installer/admin` and private
Broker configuration directory under Application Support. Developer paths are
unchanged. Linux relay configuration and administrator-supplied trust pins stay
under `/etc/bloom/<login-uid>`.
Scoped tunnel and DNS credentials are separate `0600` Broker-owned files;
they convey no surface administration or wallet authority. The signed payload includes the reviewed public pins in `installer/relay`.
Before service activation, both installers fill an absent/null Signer pin and
materialize root-only relay configuration from those inputs. Existing matching
trust is preserved; differing pins fail closed and require explicit rotation.
See [hosted relay trust](../relay/README.md) for provenance and retry behavior.
Provisioning publishes the validated control CA to Broker's private
`relay-control-ca.pem` beside its scoped credentials. Broker publishes each
validated certificate/key pair atomically in `relay-tls-bundle.json`; a failed
renewal preserves the previous bundle while it remains valid.
Both installers invoke `bloom-signer admin provision --login-uid UID` directly
inside their existing root step, with no second elevation prompt. There is no
separate ceremony administration wrapper or automatic elevation in Signer.
On macOS, the installer reports TLS and routing readiness while it waits up to
10 minutes for the hosted relay. DNS propagation and ACME issuance commonly
take a few minutes. If readiness is still pending at the deadline, installation
finishes with localhost available and prints the exact retry command; rerunning
`admin provision` is safe and resumes the same installation assignment.
For manual administration, explicitly elevate the installed binary:

```sh
# Linux
sudo /usr/libexec/bloom/current/bloom-signer admin status --login-uid "$(id -u)"
# macOS
sudo /usr/local/libexec/bloom/current/bloom-signer admin status --login-uid "$(id -u)"
```

Replace `status` with `provision`, `remote-enabled` or `localhost-only` as needed.
`--login-uid` selects the installed enrollment and fixed platform paths; it is
not the Signer service UID. `bloom-signer --help` and `bloom-signer admin --help`
work without root. The service itself runs as its dedicated unprivileged user;
root is required for installed administrative operations, not for executing
the binary or displaying help. See `DEVELOPMENT.md` for harness administration.
