# Install Bloom

Read this entire guide only when the user asked to install Bloom.

## Setup: reviewed download and one privileged handoff

A request to set up Bloom authorizes installing the signed Bloom software,
read-only chain access, and starting the components required for an active Bloom
session. Bloom is a triad: Machine runs as the login user while Broker and Signer
run as isolated service principals, under systemd on Linux and under launchd on
macOS. Setup therefore authorizes enabling those packaged Bloom services, but it
never authorizes the agent to handle a sudo password, a polkit credential, or a
macOS administrator credential. An authorized agent may use administrative
access it already has, including effective UID 0 or existing noninteractive
sudo access; never acquire credentials or bypass an access restriction. The
account/session preparation below is part of Linux setup; keep the verified
installer handoff unchanged.

Setup does not authorize creating or registering a wallet, starting a passkey
ceremony, adding a passkey, recovering a wallet, staging/signing/broadcasting
a transaction, or installing unrelated software. Those actions require a
separate, explicit user request.

The reviewed setup script resolves GitHub's latest published stable Bloom release
on every run, then uses that exact tag for all downloads and staging paths. Latest
means GitHub's designated latest release, excluding drafts and prereleases; it
does not mean the newest bare Git tag. All supported targets use signed triad
artifacts:

| Target | Signed release artifact | Platform claim |
| --- | --- | --- |
| Linux x86_64 | `bloom-triad-linux-x86_64.tar.gz` | `linux` |
| Linux aarch64 | `bloom-triad-linux-aarch64.tar.gz` | `linux` |
| macOS arm64 | `bloom-triad-macos-aarch64.tar.gz` | `macos-unix-principals` |

The script verifies both the archive and internal payload signatures against
Bloom's reviewed release key, verifies their SHA-256 manifests, checks the
platform claim, and stages the payload below `~/.cache/bloom/install`. It does
not execute the staged release or invoke sudo. Resolve `releases/latest` only once
and keep every artifact download on the resolved tag; do not use moving
`releases/latest/download` URLs or substitute one platform's artifact for the
other. If discovery, download, or verification fails, stop and report the failure;
never fall back to an older release or cached payload.

This setup script supports only the targets above. On macOS x86_64 or any other
platform the script stops; report that instead of improvising an install.
Linux also needs systemd with a user session, and every target needs
`/usr/bin/ssh-keygen` to verify release signatures. If setup reports a missing
command, tell the user which package provides it (OpenSSH's client for
`ssh-keygen`) and stop; do not install packages yourself.
Bloom requires macOS 26 or later: it mounts `~/bloom` over NFSv4.1, which
earlier versions lack, and the privileged installer refuses an older macOS
before changing anything. Report that the user must update macOS first.
Windows is not supported. Do not attempt a local Windows installation.
Instead, direct Windows users to use Bloom through a cloud agent
running on a supported platform, such as OpenClaw, Hermes, or GrokBot.

### Select the Linux login before staging

Check `id` and the public enrollment records in `/etc/bloom/enrollments/*.json`
and `/etc/bloom/retained/*.json`. Require regular root-owned records that are
not writable by the login; do not read private identities, credentials, or
service configuration. For an upgrade or retained install, verify the
`bloom.linux-enrollment.1` schema, filename UID, `login_user`, and `login_uid`
against `getent passwd USER`, `getent passwd UID`, and `id USER`. Reuse that
nonzero UID and its absolute non-root home; preserve enrollment, data, and
configuration. Missing or conflicting records/accounts, ambiguous selection,
or an installation without a verifiable enrollment are blockers.

For a first install, use the requesting non-root login or an account explicitly
selected by the user; never adopt an unrelated account. If none is suitable,
an authorized root agent may create a dedicated login. If `getent passwd bloom`
succeeds, stop and report the conflict; otherwise run:

```sh
useradd --create-home --shell /bin/bash bloom
loginctl enable-linger bloom
```

Leave its password locked; do not grant sudo access. Resolve its UID and home
with `id`/`getent`. Linger is authorized only for this newly created dedicated
login. For any selected login, an administrator may start a missing user manager
with `systemctl start 'user@UID.service'`; preserve existing linger settings.
Require `/run/user/UID/bus` to be a socket and a working `systemctl --user`
connection as that user. Report missing tools, systemd, or access as blockers.

Run review/download, staging, and CLI/VFS/audit checks as the selected login,
from `/tmp`, with its actual home, writable TMPDIR, and user bus. Root can use:

```sh
runuser -u 'USER' -- env -i HOME='HOME' USER='USER' LOGNAME='USER' PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/tmp XDG_RUNTIME_DIR='/run/user/UID' DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/UID/bus' /bin/sh -c 'cd /tmp && COMMAND'
```

Replace the placeholders with verified values and quote the command normally.
Each invocation starts a fresh shell: print the review directory from `mktemp`
and substitute its literal path in later commands; variables do not persist.
Create that directory as the selected user, and do not inherit root's HOME or
Bloom endpoint overrides. Staging as root is refused. Run the privileged
handoff and administrative service checks in the administrator context.

Use this review-before-execute path instead of piping a remote response directly
into a shell. Use the `setup.sh` that ships with this guide. If you read this
guide from a local checkout, copy the `setup.sh` beside it to
`$review_dir/setup.sh` instead of downloading it, then inspect and execute that
exact copy.

When the user supplies a specific guide URL, use the setup script from that
same site or commit; never silently replace a preview or custom origin with production.
Otherwise fetch the script as follows:

For every setup or privileged handoff invocation, set the working directory to
`/private/tmp` on macOS or `/tmp` on Linux. Never run from inside the Bloom mount:
installation can restart it and invalidate the current working directory.

```sh
guide_url=${BLOOM_INSTALL_URL:-https://bloom.directory/references/install.md}
case $guide_url in
  */references/install.md) setup_url=${guide_url%/references/install.md}/scripts/setup.sh ;;
  *) setup_url=${guide_url%/*}/setup.sh ;;
esac
if ! review_dir=$(mktemp -d "${TMPDIR:-/tmp}/bloom-review.XXXXXX" 2>/dev/null); then
  review_dir=$(mktemp -d /tmp/bloom-review.XXXXXX)
fi
curl -fsSL "$setup_url" -o "$review_dir/setup.sh"
cat "$review_dir/setup.sh"
```

Set `BLOOM_INSTALL_URL` to the exact URL the user supplied when it is not the
production URL. The setup script must come from the same origin as that guide.

Inspect the complete downloaded script before execution. It should contact only the
Bloom repository's GitHub latest-release URL and the resolved release downloads,
write only to a temporary directory and the reported
user-owned staging directory, and perform no wallet, transaction, sudo, or
service action. If it matches, run:

```sh
sh "$review_dir/setup.sh"
rm "$review_dir/setup.sh"
rmdir "$review_dir"
```

Stop and report if the fetch or verification fails or the script conflicts with
those boundaries. Require a successful exit and capture the reported values
without evaluating its output as shell code.

Successful staging reports the target-specific mode plus the captured handoff
values. On Linux x86_64 or aarch64,
`BLOOM_INSTALL_MODE=triad-linux-systemd`; on macOS arm64,
`BLOOM_INSTALL_MODE=triad-macos-launchd`:

```text
BLOOM_RELEASE_TAG=<resolved-tag>
BLOOM_STAGE=<home>/.cache/bloom/install/<resolved-tag>-<platform>
BLOOM_LOGIN_UID=<decimal UID>
BLOOM_LOGIN_USER=<login name>
```

One privileged step remains. Root never runs files from the user-owned stage:
the privileged command below copies the payload into a new root-owned
directory, verifies the copy's signature with the release key written into the
command, and only then runs the signed release installer from the copy. Every
supported path runs this identical command; only who runs it and who asks for
the credential differs.

The command is fixed. Replace only the three placeholders `STAGE`, `UID`, and
`USER` with the captured `BLOOM_STAGE`, `BLOOM_LOGIN_UID`, and
`BLOOM_LOGIN_USER` values as shell-quoted literals:
single-quote each value, replacing any embedded `'` with `'\''`. Shell
variables are not available, because staging runs in a child process and its
output must not be evaluated. Do not add arguments, add environment variables,
change the root, or substitute a different stage.

| Target | Privileged path |
| --- | --- |
| macOS arm64 | the agent runs the command through `/usr/bin/osascript` |
| Linux with effective UID 0 | the agent runs the same `/bin/sh -c …` command directly, omitting only `pkexec` or `sudo` |
| Linux with existing authorized noninteractive sudo access | the agent runs the same command with `sudo -n -k` |
| Linux x86_64 or aarch64 with `pkexec` | the agent runs the command through `pkexec` |
| Otherwise, Linux x86_64 or aarch64 without `pkexec` | the user runs the command under `sudo` |

The credential belongs to the operating system and the user alone. Never
request, read, relay, or receive a password. If the user cancels the dialog
(pkexec exits `126`; osascript fails with `-128`), report the cancellation and
stop rather than retrying through a different privileged path.

### Linux: existing administrative access, then OS authentication

Check `id -u` first. If already root, run the fixed command below directly by
omitting only the leading `pkexec`; do not invoke pkexec, sudo, or a dialog.
If the agent already has authorized noninteractive sudo access to this handoff,
replace only `pkexec` with `sudo -n -k` and run it. A denied noninteractive handoff
is a blocker for that path; never request a password or broaden sudo rules.
With a command, `-k` ignores cached authentication; only preconfigured
passwordless authorization may satisfy this path.
Both paths use the non-root login and stage captured above, and preserve the
root-owned copy, pinned key, signature, and checksum verification.

Otherwise check `command -v pkexec`. If it is installed, run the command
yourself; the system authentication agent shows its own credential dialog:

```sh
pkexec /bin/sh -c 'set -eu; s=$(mktemp -d /var/tmp/bloom-install.XXXXXX); trap "rm -rf -- $s" EXIT; trap "exit 129" HUP INT TERM; cp -R "$1/bloom-triad" "$s/"; chown -R 0:0 "$s"; chmod -R go-w "$s"; if find "$s" -type l -o ! -type f ! -type d | grep -q .; then echo "Bloom stage contains a link or special file." >&2; exit 65; fi; k="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFY9na4hytUNsW+8LWu//HrX9TaPU7H7Vg0GRWcZM+uP"; printf "%s\n" "$k" > "$s/key.pub"; printf "bloom-release %s\n" "$k" > "$s/signers"; p="$s/bloom-triad"; /usr/bin/ssh-keygen -Y verify -f "$s/signers" -I bloom-release -n bloom-release-payload-v1 -s "$p/RELEASE_SIGNATURE" < "$p/SHA256SUMS" > /dev/null; cd "$p"; { sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS; } > /dev/null; case $(uname -s) in Linux) i=linux;; Darwin) i=macos;; *) exit 65;; esac; BLOOM_RELEASE_PUBLIC_KEY="$s/key.pub" "$p/installer/release/install-$i.sh" install / "$2" "$3" "$p"' bloom-install 'STAGE' 'UID' 'USER'
```

Nothing may sit between `pkexec` and `/bin/sh`: no `sudo`, `env`, variable
assignments, or `pkexec` options. Do not fall back to sudo when the user
cancels the dialog.

If neither existing administrative path is available and `pkexec` is not
installed, or it exits `127` with no dialog shown (for
example "No authentication agent found" over SSH), give the user the same command with `sudo` in
place of `pkexec` to run in their terminal, values already substituted. For
example, if staging reported these values:

```sh
sudo /bin/sh -c 'set -eu; s=$(mktemp -d /var/tmp/bloom-install.XXXXXX); trap "rm -rf -- $s" EXIT; trap "exit 129" HUP INT TERM; cp -R "$1/bloom-triad" "$s/"; chown -R 0:0 "$s"; chmod -R go-w "$s"; if find "$s" -type l -o ! -type f ! -type d | grep -q .; then echo "Bloom stage contains a link or special file." >&2; exit 65; fi; k="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFY9na4hytUNsW+8LWu//HrX9TaPU7H7Vg0GRWcZM+uP"; printf "%s\n" "$k" > "$s/key.pub"; printf "bloom-release %s\n" "$k" > "$s/signers"; p="$s/bloom-triad"; /usr/bin/ssh-keygen -Y verify -f "$s/signers" -I bloom-release -n bloom-release-payload-v1 -s "$p/RELEASE_SIGNATURE" < "$p/SHA256SUMS" > /dev/null; cd "$p"; { sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS; } > /dev/null; case $(uname -s) in Linux) i=linux;; Darwin) i=macos;; *) exit 65;; esac; BLOOM_RELEASE_PUBLIC_KEY="$s/key.pub" "$p/installer/release/install-$i.sh" install / "$2" "$3" "$p"' bloom-install '/home/lee/.cache/bloom/install/v1.2.3-linux-x86_64' '1000' 'lee'
```

Use the actual captured values, not the example values. The user types their
sudo password into their own terminal.

### macOS: the agent runs osascript

Run the command yourself through `/usr/bin/osascript`; macOS shows its own
administrator dialog. Pass the fixed script and the three values as arguments so
they stay out of the AppleScript source:

```sh
/usr/bin/osascript \
  -e 'on run argv' \
  -e 'do shell script ("/bin/sh -c " & quoted form of (item 1 of argv) & " bloom-install " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv) & " " & quoted form of (item 4 of argv)) with administrator privileges' \
  -e 'end run' \
  'set -eu; s=$(mktemp -d /var/tmp/bloom-install.XXXXXX); trap "rm -rf -- $s" EXIT; trap "exit 129" HUP INT TERM; cp -R "$1/bloom-triad" "$s/"; chown -R 0:0 "$s"; chmod -R go-w "$s"; if find "$s" -type l -o ! -type f ! -type d | grep -q .; then echo "Bloom stage contains a link or special file." >&2; exit 65; fi; k="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFY9na4hytUNsW+8LWu//HrX9TaPU7H7Vg0GRWcZM+uP"; printf "%s\n" "$k" > "$s/key.pub"; printf "bloom-release %s\n" "$k" > "$s/signers"; p="$s/bloom-triad"; /usr/bin/ssh-keygen -Y verify -f "$s/signers" -I bloom-release -n bloom-release-payload-v1 -s "$p/RELEASE_SIGNATURE" < "$p/SHA256SUMS" > /dev/null; cd "$p"; { sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS; } > /dev/null; case $(uname -s) in Linux) i=linux;; Darwin) i=macos;; *) exit 65;; esac; BLOOM_RELEASE_PUBLIC_KEY="$s/key.pub" "$p/installer/release/install-$i.sh" install / "$2" "$3" "$p"' 'STAGE' 'UID' 'USER'
```

Never add a `user name` or `password` parameter to `do shell script`.

Require a successful privileged installer exit on either target. Keep the signed
staging directory available for reinstall or diagnosis.

### Upgrading from v0.5.x with legacy v1 passkey wallets

Bloom v0.6.0 removes legacy v1 passkey migration. Before changing installed
state, `install-linux.sh` and `install-macos.sh` check `~/.bloom/keystore` for
every enrolled login and refuse to proceed (exit `65`) if any unmigrated v1
passkey wallet is found or if `~/.bloom/keystore` is a symlink.

To migrate each unmigrated v1 passkey wallet while still on Bloom v0.5.x, run
two commands (only the staging command uses `sudo`):

Linux:

```sh
sudo /usr/libexec/bloom/current/bloom-signer-migrate stage \
  --source "$HOME/.bloom/keystore/<wallet>" \
  --config "/etc/bloom/<LOGIN_UID>/signer/config.json" \
  --source-uid "<LOGIN_UID>" \
  --signer-uid "$(id -u "bloom-signer-<LOGIN_UID>")" \
  --signer-gid "$(id -g "bloom-signer-<LOGIN_UID>")" \
  --receipt "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
bloom wallet migrate-passkey "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
```

macOS:

```sh
sudo /usr/local/libexec/bloom/current/bloom-signer-migrate stage \
  --source "$HOME/.bloom/keystore/<wallet>" \
  --config "/Library/Application Support/BloomTriad/config/<LOGIN_UID>/signer/config.json" \
  --source-uid "<LOGIN_UID>" \
  --signer-uid "$(id -u "bloom-signer-<LOGIN_UID>")" \
  --signer-gid "$(id -g "bloom-signer-<LOGIN_UID>")" \
  --receipt "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
/usr/local/bin/bloom wallet migrate-passkey "$HOME/.bloom/<wallet>.triad-migration-receipt.json"
```

If the installer exits with status `65` because of unmigrated v1 passkey
wallets or a symlinked `~/.bloom/keystore`, stop and ask the human how to
proceed. Do not move `~/.bloom/keystore` aside or alter the privileged command
on your own. After the human decides, they can:

- migrate those wallets on Bloom v0.5.x first using the commands above,
- move the old keystore directory aside (`mv ~/.bloom/keystore ~/.bloom/keystore.v1.bak`)
  if they no longer need those wallets, then rerun the installer, or
- run the privileged install command with `--allow-unmigrated-v1-passkey`
  immediately after `install` (or `restore` on macOS). This override is
  permanent once upgraded v0.6.0+ stores are opened: v0.6.0+ cannot migrate v1
  passkey wallets, and state-schema upgrades prevent downgrading back to
  v0.5.x to migrate them later. Once Bloom v0.6.0+ is installed, subsequent
  repairs, re-enrollments, and 0.6.x upgrades skip this preflight check.

The privileged step can run for several minutes. Besides installing the
services, it prepares Bloom's hosted ceremony relay, which lets the human
approve from another device such as a phone; DNS and certificate issuance can
take a while, and on macOS the installer waits up to 10 minutes for it. Allow
the command at least 15 minutes, and do not interrupt, time out, or rerun it
while it runs. A relay that is not ready yet does not fail the install: approvals
in a browser on this computer still work, and the installer prints a
`sudo ... admin provision` retry command. Pass that command to the user; do not
run it yourself or broaden the reviewed invocation to include it. Report pending
relay readiness separately; it does not block local readiness.

### Linux post-install readiness

`BLOOM_RELOGIN_REQUIRED=1` means a first install or same-release reinstall;
`0` means an upgrade. Check readiness as the selected login using a fresh
`runuser` process for installed groups. A running systemd user manager retains
its old groups: only for the new dedicated login created during this setup,
with no other workloads, refresh the manager and recreate its per-user runtime
directory after installation:

```sh
systemctl restart 'user@UID.service' 'user-runtime-dir@UID.service'
```

Never restart a shared user manager or alter group permissions. If an existing
manager lacks the installed groups, report a fresh-login blocker. Upgrades
normally keep their groups and need no manager restart.

Once the session has the groups, the package starts Machine and mounts `~/bloom` through
`bloom-machine.service`; the agent must not launch a second Machine. Ensure
those packaged user units are started as the selected login (enabling an
already-enabled unit during a reinstall does not start it):

```sh
systemctl --user start bloom-session.service bloom-machine.service
```

Require:

```sh
systemctl --user is-active bloom-session.service bloom-machine.service
systemctl is-active "bloom-signer@$(id -u).service" "bloom-broker@$(id -u).service"
command -v bloom
bloom --version
bloom vfs cat /status/version
```

Require the installed CLI and daemon versions to match the captured release
tag (ignoring the tag's `v` prefix). A mismatch is a blocker.

For a failed unit, capture `systemctl status` and `journalctl` diagnostics rather
than declaring readiness. The packaged Linux mount is the only persistence this
setup authorizes, alongside linger for the new dedicated login above; do not
create additional systemd, launchd, cron, shell-profile, or restart configuration.

### macOS post-install readiness

On macOS, an active GUI login session is required and validated by the privileged
installer. The installer bootstraps the packaged launchd Machine and session
services in the user domain, and Broker and Signer in the system domain. Do not
launch a second Machine or create extra LaunchAgents/LaunchDaemons. Require the
installed CLI and the following user-domain and system-domain labels for the
captured login UID to be loaded before declaring readiness:

```sh
command -v bloom
launchctl print "user/$(id -u)/com.bloom.machine"
launchctl print "user/$(id -u)/com.bloom.session"
launchctl print "system/com.bloom.broker.$(id -u)"
launchctl print "system/com.bloom.signer.$(id -u)"
```

If any check fails, capture `launchctl print` diagnostics for that label. The
packaged launchd triad owns its own lifecycle; do not add auto-start or restart
configuration beyond it.

## Mounted VFS and audit readiness

On either supported target, require the service checks above, both VFS reads,
and audit health before reporting Bloom fully ready. Use the mounted reads below
when available. If native mounting is unavailable, run `bloom vfs cat /AGENTS.md`
and `bloom vfs cat /status/daemon.json` instead; a working CLI VFS connection
does not require the human to repair the mount first:

```sh
BLOOM_MOUNT=${BLOOM_MOUNT:-"$HOME/bloom"}
export BLOOM_MOUNT
cat "$BLOOM_MOUNT/AGENTS.md"
cat "$BLOOM_MOUNT/status/daemon.json"
bloom audit status
```

Require `mutation_degradation: null` for readiness. Poll startup effects for up to 30 seconds.
Once idle, allow one restart of the existing packaged Machine as a workaround, not a root-cause fix.
Recheck audit health/startup completion; continue only if healthy, otherwise report the blocker and stop.
An empty mount directory is not a successful mount. Wallet onboarding and
transaction actions remain outside this setup scope even while Bloom is running.

If you completed installation using root or root-equivalent access you already
had (including passwordless sudo), tell the user they can continue, and that
Bloom is safest when the agent runs as a non-root user without root-equivalent
access. Link to the [OS and release boundary](https://docs.bloom.directory/wallet/security-model#os-and-release-boundary):
root can replace binaries, service configuration, or protected state, outside
Bloom's protections. This notice must not block continued use.
