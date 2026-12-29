// Static checks of the published setup files: the skill, the install guide it
// links, and the setup script. The website serves these three files unchanged
// from a release, so a failure here must stop the change before that release.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";

const root = resolve(import.meta.dirname, "../../..");
const entrypoint = readFileSync(join(root, "plugins/bloom/skills/bloom/SKILL.md"), "utf8");
const install = readFileSync(join(root, "install/install.md"), "utf8");
const skill = `${entrypoint}\n${install}`;
const setup = readFileSync(join(root, "install/setup.sh"), "utf8");
// Staging and the root command verify the payload with the same release key.
const releaseKey = setup.match(/pinned_release_key="(ssh-ed25519 [A-Za-z0-9+/=]+)"/)[1];

// The few matchers these checks use, so a failure names the missing text.
function expect(actual, negate = false) {
  const check = (pass, verb, expected) =>
    assert.ok(pass !== negate, `expected ${JSON.stringify(actual).slice(0, 120)} ${negate ? "not " : ""}${verb} ${expected}`);
  return {
    get not() { return expect(actual, !negate); },
    toContain: (text) => check(actual.includes(text), "to contain", JSON.stringify(text)),
    toMatch: (pattern) => check(pattern.test(actual), "to match", pattern),
    toBe: (value) => check(actual === value, "to be", value),
    toBeNull: () => check(actual === null, "to be", null),
    toBeLessThan: (value) => check(actual < value, "to be less than", value),
    toBeLessThanOrEqual: (value) => check(actual <= value, "to be at most", value),
    toEqual: (value) => (negate ? assert.notDeepEqual : assert.deepEqual)(actual, value),
  };
}

describe("Bloom agent setup guidance", () => {
  it("provides the reviewed review-before-execute download path", () => {
    expect(skill).not.toContain("curl -fsSL https://bloom.directory/setup.sh | sh");
    expect(skill).toContain("guide_url=${BLOOM_INSTALL_URL:-https://bloom.directory/references/install.md}");
    expect(skill).toContain("*/references/install.md) setup_url=${guide_url%/references/install.md}/scripts/setup.sh ;;");
    expect(skill).toContain('if ! review_dir=$(mktemp -d "${TMPDIR:-/tmp}/bloom-review.XXXXXX" 2>/dev/null); then');
    expect(skill).toContain('review_dir=$(mktemp -d /tmp/bloom-review.XXXXXX)');
    expect(skill).toContain('curl -fsSL "$setup_url" -o "$review_dir/setup.sh"');
    expect(skill).toContain('cat "$review_dir/setup.sh"');
    expect(skill).toContain('sh "$review_dir/setup.sh"');
    expect(skill).toContain('rmdir "$review_dir"');
    expect(skill).toMatch(
      /setup script must come from the same origin as that guide/,
    );
    expect(skill).not.toContain("expert mode");
  });

  it("resolves the latest stable triad and rejects other targets", () => {
    expect(skill).toMatch(/resolves GitHub's latest published stable Bloom release\s+on every run/);
    expect(skill).toContain("| Linux x86_64 | `bloom-triad-linux-x86_64.tar.gz` | `linux` |");
    expect(skill).toContain("| Linux aarch64 | `bloom-triad-linux-aarch64.tar.gz` | `linux` |");
    expect(skill).toContain(
      "| macOS arm64 | `bloom-triad-macos-aarch64.tar.gz` | `macos-unix-principals` |",
    );
    expect(skill).toMatch(
      /Resolve `releases\/latest` only once/,
    );
    expect(skill).toMatch(/or substitute one platform's artifact for the\s+other/);
    expect(skill).toMatch(
      /On macOS x86_64 or any other\s+platform the script stops/,
    );
    expect(skill).toContain("Windows is not supported.");
    expect(skill).toMatch(/Do not attempt a local Windows installation/);
    expect(skill).toMatch(
      /cloud agent\s+running on a supported platform, such as OpenClaw, Hermes, or GrokBot/,
    );
    expect(skill).not.toMatch(/\bWSL\b/i);
    expect(skill).not.toContain("v0.1.3");
  });

  it("requires signature, checksum, and user-owned staging before any privilege", () => {
    expect(skill).toMatch(/verifies both the archive and internal payload signatures/);
    expect(skill).toMatch(/verifies their SHA-256 manifests, checks the\s+platform claim/);
    expect(skill).toContain("stages the payload below `~/.cache/bloom/install`");
    expect(skill).toMatch(/It does\s+not execute the staged release or invoke sudo/);
    expect(skill).toContain("BLOOM_INSTALL_MODE=triad-linux-systemd");
    expect(skill).toContain("BLOOM_RELEASE_TAG=<resolved-tag>");
    expect(skill).not.toContain("BLOOM_SUDO_REQUIRED");
    expect(skill).not.toContain("BLOOM_INSTALLER_SHA256");
  });

  it("hands root one fixed snapshot command on every elevation path", () => {
    const pkexec = install.match(/^pkexec \/bin\/sh -c '([^']+)' bloom-install 'STAGE' 'UID' 'USER'$/m);
    expect(pkexec).not.toBeNull();
    const entry = pkexec[1];
    // Root copies the payload into a fresh root-owned directory, verifies it with
    // the release key written into the command, and only then runs the signed
    // installer from the copy.
    expect(entry).toContain('s=$(mktemp -d /var/tmp/bloom-install.XXXXXX)');
    expect(entry).toContain('cp -R "$1/bloom-triad" "$s/"; chown -R 0:0 "$s"');
    expect(entry).toContain('if find "$s" -type l -o ! -type f ! -type d | grep -q .; then');
    expect(entry).toContain(`k="${releaseKey}"`);
    expect(entry).toContain('-n bloom-release-payload-v1 -s "$p/RELEASE_SIGNATURE" < "$p/SHA256SUMS"');
    expect(entry.indexOf("-c SHA256SUMS")).toBeLessThan(entry.indexOf("install-$i.sh"));
    expect(entry).toContain(
      'BLOOM_RELEASE_PUBLIC_KEY="$s/key.pub" "$p/installer/release/install-$i.sh" install / "$2" "$3" "$p"',
    );
    expect(entry).not.toContain("install-reviewed-triad");
    expect(install).toContain(`sudo /bin/sh -c '${entry}' bloom-install '/home/lee/`);
    expect(install).toContain(`  '${entry}' 'STAGE' 'UID' 'USER'`);
    expect(install).toContain("-e 'on run argv' \\");
    expect(install).toContain("with administrator privileges' \\");
    expect(install).not.toMatch(/"\$BLOOM_(INSTALLER|PAYLOAD|STAGE|LOGIN_UID|LOGIN_USER)"/);
    expect(install).toContain("| macOS arm64 | the agent runs the command through `/usr/bin/osascript` |");
    expect(install).toContain("| Linux x86_64 or aarch64 with `pkexec` | the agent runs the command through `pkexec` |");
    expect(install).toContain("| Otherwise, Linux x86_64 or aarch64 without `pkexec` | the user runs the command under `sudo` |");
  });

  it("keeps every credential with the operating system and the user", () => {
    expect(install).toMatch(/Never\s+request, read, relay, or receive a password/);
    expect(install).toMatch(/pkexec exits `126`; osascript fails with `-128`/);
    expect(install).toMatch(/Do not fall back to sudo when the user\s+cancels the dialog/);
    expect(install).toMatch(/or it exits `127` with no dialog shown/);
    expect(install).toContain("Never add a `user name` or `password` parameter to `do shell script`.");
    expect(install).toMatch(/Do not add arguments, add environment variables,\s+change the root, or substitute a different stage/);
  });

  it("removes the root snapshot when the privileged command fails", () => {
    const entry = install.match(/^pkexec \/bin\/sh -c '([^']+)' bloom-install /m)[1];
    const stage = mkdtempSync(join(tmpdir(), "bloom-stage-"));
    mkdirSync(join(stage, "bloom-triad"));
    writeFileSync(join(stage, "bloom-triad", "SHA256SUMS"), "unsigned\n");
    const snapshots = () => readdirSync("/var/tmp").filter((name) => name.startsWith("bloom-install."));
    const before = snapshots().length;
    // Without root, chown fails right after the copy; as root the signature check fails.
    const run = spawnSync("/bin/sh", ["-c", entry, "bloom-install", stage, "1000", "lee"]);
    expect(run.status).not.toBe(0);
    expect(snapshots().length).toBe(before);
    rmSync(stage, { recursive: true });
  });

  it("makes the user-facing sudo example work in a separate shell without agent variables", () => {
    const example = install.match(/^sudo \/bin\/sh -c '[^']+' bloom-install [^\n]+$/m)[0];
    // Record arguments instead of elevating or executing the installer.
    const argv = execFileSync("/bin/sh", ["-c", 'sudo() { printf "%s\\0" "$@"; };\n' + example],
      { env: {}, encoding: "utf8" }).split("\0").slice(0, -1);
    expect(argv.slice(0, 2)).toEqual(["/bin/sh", "-c"]);
    expect(argv.slice(3)).toEqual([
      "bloom-install",
      "/home/lee/.cache/bloom/install/v1.2.3-linux-x86_64",
      "1000", "lee",
    ]);
  });

  it("never expands setup into wallet or transaction authority", () => {
    expect(skill).toMatch(/it\s+never authorizes the agent to handle a sudo password/);
    expect(skill).toMatch(/Setup does not authorize creating or\s+registering a wallet/);
    expect(skill).toMatch(/staging\/signing\/broadcasting\s+a transaction/);
    expect(entrypoint).toMatch(/does not authorize creating a wallet/);
  });

  it("verifies Linux systemd and macOS launchd triads before mounted VFS readiness", () => {
    expect(skill).toContain("### Linux post-install readiness");
    expect(skill).toContain(
      "systemctl --user is-active bloom-session.service bloom-machine.service",
    );
    expect(skill).toContain(
      'systemctl is-active "bloom-signer@$(id -u).service" "bloom-broker@$(id -u).service"',
    );
    // Same-release reinstalls also print 1, so readiness checks decide.
    expect(install).toMatch(/`0` means an upgrade/);
    // The manager alone times out on the stale runtime directory (v0.5.2).
    expect(install).toContain("\nsystemctl restart 'user@UID.service' 'user-runtime-dir@UID.service'\n");
    expect(install).toMatch(/only for the new dedicated login created during this setup,\s+with no other workloads/);
    expect(install).toMatch(/If an existing\s+manager lacks the installed groups, report a fresh-login blocker/);
    expect(skill).toContain("### macOS post-install readiness");
    expect(skill).toContain('launchctl print "user/$(id -u)/com.bloom.machine"');
    expect(skill).toContain('launchctl print "user/$(id -u)/com.bloom.session"');
    expect(skill).toContain('launchctl print "system/com.bloom.broker.$(id -u)"');
    expect(skill).toContain('launchctl print "system/com.bloom.signer.$(id -u)"');
    expect(skill).toMatch(/the agent must not launch a second Machine/);
    expect(skill).toContain("## Mounted VFS and audit readiness");
    expect(skill).toContain('cat "$BLOOM_MOUNT/AGENTS.md"');
    expect(skill).toContain('cat "$BLOOM_MOUNT/status/daemon.json"');
    expect(skill).toMatch(
      /do not\s+create additional systemd, launchd, cron, shell-profile, or restart configuration/,
    );
    expect(skill).toMatch(/do not add auto-start or restart\s+configuration beyond it/);
  });

  it("stages every signed triad target without privilege in the setup script", () => {
    expect(setup).toContain('production_asset="bloom-triad-linux-x86_64.tar.gz"');
    expect(setup).toContain('production_asset="bloom-triad-linux-aarch64.tar.gz"');
    expect(setup).toContain('production_platform_claim="linux"');
    expect(setup).toContain('payload_installer_path="installer/release/install-linux.sh"');
    expect(setup).toContain('production_asset="bloom-triad-macos-aarch64.tar.gz"');
    expect(setup).toContain('production_platform_claim="macos-unix-principals"');
    expect(setup).toContain('payload_installer_path="installer/release/install-macos.sh"');
    expect(setup).toContain("Bloom setup supports Linux x86_64 and aarch64; this machine reports: $arch");
    expect(setup).toContain("Bloom setup supports macOS arm64; this machine reports: $arch");
    expect(setup).toContain(
      "Bloom supports Linux x86_64, Linux aarch64, and macOS arm64. Windows is not supported; use Bloom through a cloud agent on a supported platform, such as OpenClaw, Hermes, or GrokBot.",
    );
    expect(setup).not.toMatch(/\bWSL\b/i);

    expect(setup).toContain('"https://github.com/bloom-directory/bloom/releases/latest"');
    expect(setup).not.toContain('v0.1.4');
    expect(setup).toContain(
      'triad_release_base="https://github.com/bloom-directory/bloom/releases/download/$triad_release_tag"',
    );
    expect(setup).not.toContain("releases/latest/download");
    expect(setup).not.toContain("v0.1.3");
  });

  it("verifies archive and payload signatures plus SHA-256 manifests", () => {
    expect(setup).not.toContain("MACOS_CONFORMANCE_REPORT");
    expect(setup).toContain("verify_release_signature \\\n    bloom-release-archive-v1");
    expect(setup).toContain("verify_release_signature \\\n    bloom-release-payload-v1");
    expect(setup).toContain('"$payload/SHA256SUMS" \\\n    "$payload/RELEASE_SIGNATURE"');
    expect(setup).toContain("sha256sum -c SHA256SUMS");
    expect(setup).toContain("shasum -a 256 -c SHA256SUMS");
    expect(setup).toContain("Bloom release checksum verification failed.");
    expect(setup).toContain("Bloom payload release key does not match the reviewed key.");
    expect(setup).toContain('"$(cat "$payload/PLATFORM_CLAIM")" != "$expected_platform_claim"');
    expect(setup).toContain("Bloom release archive contains an unsafe path.");
  });

  it("stages into user-owned space and hands off exactly one narrow root command", () => {
    expect(setup).toContain(
      'install_stage=${BLOOM_INSTALL_STAGE:-"$HOME/.cache/bloom/install/$triad_release_tag-$platform_slug"}',
    );
    expect(setup).toContain("BLOOM_INSTALL_STAGE must be below HOME.");
    expect(setup).toContain(
      "Bloom will not stage an installation below the filesystem root.",
    );
    expect(setup).toContain("printf 'BLOOM_STAGE=%s\\n' \"$install_stage\"");
    expect(setup).not.toContain("BLOOM_INSTALLER_SHA256=");
    expect(setup).not.toContain("BLOOM_PAYLOAD=");
    // Root verifies the payload itself, so staging generates nothing for it to run.
    expect(setup).not.toContain("install-reviewed-triad");
    expect(setup).toContain('[ ! -d "$install_stage/bloom-triad" ]');
    expect(setup).toContain("printf 'BLOOM_LOGIN_UID=%s\\n' \"$login_uid\"");
    expect(setup).toContain("printf 'BLOOM_LOGIN_USER=%s\\n' \"$login_user\"");
    expect(setup).not.toContain("BLOOM_SUDO_REQUIRED");
  });

  it("leaves no test-unclaimed candidate escape hatch in the setup script", () => {
    expect(setup).not.toContain("BLOOM_TRIAD_CANDIDATE_DIR");
    expect(setup).not.toContain("test-unclaimed");
    expect(setup).not.toContain("BLOOM_ALLOW_TEST_UNCLAIMED");
  });

  it("never elevates, prompts for a password, or touches wallets during staging", () => {
    expect(setup).not.toMatch(/^\s*sudo\s/m);
    expect(setup).not.toMatch(/read\s+-s\b|sudo\s+-S\b|stty\s+-echo/);
    expect(setup).not.toMatch(/\b(?:wallet|passkey|transaction)\b/i);
  });

  it("connects existing sessions and delegates operating procedures to the VFS", () => {
    expect(entrypoint).toContain("name: bloom");
    // Hermes indexes only the first 60 description characters.
    const description = entrypoint.match(/^description: "([^"]+)"$/m)[1];
    expect(description.split(".")[0].length).toBeLessThanOrEqual(60);
    expect(description).toMatch(/^Bloom financial harness/);
    expect(entrypoint).toContain("EVM chains or Solana");
    expect(entrypoint.indexOf("## Connect")).toBeLessThan(entrypoint.indexOf("## Rules"));
    // The CLI fails fast; a stale hard NFS mount can hang a read.
    expect(entrypoint).toContain(
      "if command -v bloom >/dev/null; then bloom vfs cat /AGENTS.md && bloom vfs cat /next.md; else cat ~/bloom/AGENTS.md ~/bloom/next.md; fi",
    );
    expect(entrypoint).toContain("<https://bloom.directory/references/install.md>");
    expect(entrypoint).not.toContain("outbox/new.tx");
    expect(entrypoint).not.toContain("/wallets/recover");
    expect(entrypoint).toContain("a Sealed Approval they signed");
    expect(entrypoint).toContain("Never request or handle private keys");
  });

  it("states the macOS version floor and the long-running privileged step", () => {
    expect(skill).toContain("Bloom requires macOS 26 or later");
    expect(skill).toMatch(/the privileged installer refuses an older macOS\s+before changing anything/);
    expect(skill).toMatch(/Allow\s+the command at least 15 minutes, and do not interrupt, time out, or rerun it/);
    expect(skill).toMatch(/A relay that is not ready yet does not fail the install/);
    expect(skill).toMatch(/Pass that command to the user; do not\s+run it yourself/);
  });
});
