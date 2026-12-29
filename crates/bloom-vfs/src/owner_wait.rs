//! Waiting for the owner, for every transport.
//!
//! A confirm refused for owner approval answers at once with the approval
//! link the first time, and a repeat waits for the owner, then sends. This
//! lived in the IPC server, so a mount behaved differently from `bloom vfs`
//! and MCP for the same write. Both now call [`write`].

use std::time::Duration;

use serde_json::Value;

use crate::{Handler, HandlerError, Vfs, VfsPath};

/// Whether the caller gave up (its connection closed, say).
pub type Cancelled<'a> = &'a (dyn Fn() -> bool + Send + Sync);

/// Opens a ceremony URL in the owner's browser; returns `true` when launched.
pub type BrowserOpener = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

fn is_loopback_ceremony_url(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    parsed.scheme() == "http"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_some()
        && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

const BROWSER_OPEN_TIMEOUT: Duration = Duration::from_secs(2);

async fn try_open_browser(opener: Option<&BrowserOpener>, url: &str) -> bool {
    if !is_loopback_ceremony_url(url) {
        return false;
    }
    let Some(open) = opener.cloned() else {
        return false;
    };
    let url = url.to_owned();
    tokio::time::timeout(
        BROWSER_OPEN_TIMEOUT,
        tokio::task::spawn_blocking(move || open(&url)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(false)
}

/// How long a `bloom vfs` or MCP confirm waits for the owner's approval before it returns.
/// It stays under the 60 s request timeout common MCP clients default to.
pub const APPROVAL_WAIT: Duration = Duration::from_secs(50);
pub const APPROVAL_POLL: Duration = Duration::from_millis(500);
pub const BATCH_APPROVAL_POLL: Duration = Duration::from_secs(2);
/// Cap for a pre-broadcast balance snapshot so a slow RPC never stalls
/// broadcast.
const BEFORE_HOLDINGS_TIMEOUT: Duration = Duration::from_millis(1500);
/// A receipt read waits this many polls (5 s) for the transaction to be mined.
pub const RECEIPT_POLLS: u32 = 10;
/// How long a confirm's report of what it sent may run past the approval
/// wait. With [`APPROVAL_WAIT`] it stays under a 60 s request timeout.
pub const REPORT_WAIT: Duration = Duration::from_secs(8);

fn env_disables_browser_open(no_browser: Option<&str>, has_ssh: bool) -> bool {
    if no_browser
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return true;
    }
    has_ssh
}

/// Whether the current process environment indicates that ceremony auto-open
/// should be skipped: `BLOOM_NO_BROWSER` (`1`/`true`/`yes`) or an SSH session
/// (`SSH_CONNECTION` or `SSH_TTY`).
///
/// IPC clients call this so Machine (which may run as a systemd user service
/// or macOS LaunchAgent without the caller's SSH or `BLOOM_NO_BROWSER`
/// environment) suppresses auto-open. `DISPLAY`/`WAYLAND_DISPLAY` are not
/// checked here because an agent sandbox may omit them while Machine runs on
/// the owner's desktop and launches via `systemd-run --user`.
pub fn client_disables_browser_open() -> bool {
    let no_browser = std::env::var("BLOOM_NO_BROWSER").ok();
    let has_ssh = std::env::var_os("SSH_CONNECTION").is_some_and(|v| !v.is_empty())
        || std::env::var_os("SSH_TTY").is_some_and(|v| !v.is_empty());
    env_disables_browser_open(no_browser.as_deref(), has_ssh)
}

/// Open a loopback ceremony URL in the user's default browser when a local
/// desktop session is available. Never opens `https://` hosted relay links
/// (opening one consumes its one-use capability token). Callers are expected
/// to gate on [`client_disables_browser_open`] on the client side so a daemon
/// started from an SSH or tmux session does not silently suppress local
/// requests. Returns `false` when the launcher fails to start.
///
/// On Linux, uses `systemd-run --user --property=KillMode=process --collect
/// --description=bloom-approval --quiet -- xdg-open <url>` so the browser runs
/// in a transient user service inheriting the user manager's desktop session
/// environment, keeps the URL out of the journal description, and is not killed
/// when `xdg-open` exits. On non-systemd Linux desktops, returns `false` and
/// leaves the printed link for the user.
pub fn open_in_default_browser(url: &str) -> bool {
    if !is_loopback_ceremony_url(url) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        match std::process::Command::new("systemd-run")
            .args([
                "--user",
                "--property=KillMode=process",
                "--collect",
                "--description=bloom-approval",
                "--quiet",
                "--",
                "xdg-open",
                url,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Ok(status) if status.success() => true,
            Ok(status) => {
                tracing::debug!(?status, "systemd-run failed to queue ceremony browser open");
                false
            }
            Err(error) => {
                tracing::debug!(%error, "systemd-run unavailable for ceremony browser open");
                false
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match std::process::Command::new("open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Ok(status) if status.success() => true,
            Ok(status) => {
                tracing::debug!(?status, "open failed for ceremony browser open");
                false
            }
            Err(error) => {
                tracing::debug!(%error, "open unavailable for ceremony browser open");
                false
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[derive(Debug)]
pub enum WriteError {
    Handler(HandlerError),
    /// The owner's approval did not arrive; the message says what to do.
    Approval(String),
}

impl From<HandlerError> for WriteError {
    fn from(error: HandlerError) -> Self {
        WriteError::Handler(error)
    }
}

/// The approval challenge beside a pending outbox `confirm` sink.
fn confirm_challenge_path(path: &VfsPath) -> Option<VfsPath> {
    match path.segments() {
        [root, _, _, chains, _, outbox, pending, _, control]
            if root == "wallets"
                && chains == "chains"
                && outbox == "outbox"
                && pending == "pending"
                && matches!(control.as_str(), "confirm" | "confirm.override") =>
        {
            let mut segments = path.segments().to_vec();
            segments.pop();
            VfsPath::parse(&format!("/{}/approval_challenge.json", segments.join("/"))).ok()
        }
        _ => None,
    }
}

/// `.../outbox/pending/<id>/confirm` → `.../outbox/sent/<id>`.
fn sent_entry_path(confirm: &VfsPath) -> Option<VfsPath> {
    let mut segments = confirm.segments().to_vec();
    segments.pop();
    let state = segments.len().checked_sub(2)?;
    segments[state] = "sent".into();
    VfsPath::parse(&format!("/{}", segments.join("/"))).ok()
}

#[derive(Debug, PartialEq, Eq)]
enum SentElsewhere {
    NotSent,
    Sent,
    SimulationFailed(Option<String>),
    OutcomeUnknown(Option<String>),
}

impl SentElsewhere {
    fn outcome_unknown_error(sig: Option<String>) -> HandlerError {
        let detail = match sig {
            Some(sig) if !sig.is_empty() => format!(" (signature {sig})"),
            _ => String::new(),
        };
        HandlerError::Backend(format!(
            "broadcast outcome unknown{detail}; reconcile by signature before staging again"
        ))
    }

    fn simulation_failed_error(detail: Option<String>) -> HandlerError {
        match detail {
            Some(detail) if !detail.is_empty() => HandlerError::Backend(format!(
                "transaction simulation failed before broadcast: {detail}"
            )),
            _ => HandlerError::Backend("transaction simulation failed before broadcast".to_owned()),
        }
    }

    fn resolve(self) -> Option<Result<(), HandlerError>> {
        match self {
            Self::Sent => Some(Ok(())),
            Self::SimulationFailed(detail) => Some(Err(Self::simulation_failed_error(detail))),
            Self::OutcomeUnknown(sig) => Some(Err(Self::outcome_unknown_error(sig))),
            Self::NotSent => None,
        }
    }
}

/// Whether another confirm already sent this entry.
///
/// An EVM entry reaches `sent/` once broadcast, with its `tx_hash` already
/// written. A Solana entry (its `broadcast_attempted.json` carries the
/// Solana schema) moves there before its transaction is simulated and
/// submitted, so for it only the submission marker or a successful receipt
/// says it was sent. EVM entries have a `broadcast_attempted.json` too, so
/// the file alone does not say which chain family the entry belongs to.
///
/// What Bloom recorded as not sent (a receipt that failed on chain, an
/// entry marked unresolved, a broadcast stopped before submitting) answers
/// `NotSent`, so the confirm's own error says why. Doubt is never a send.
async fn sent_elsewhere(vfs: &Vfs, confirm: &VfsPath) -> SentElsewhere {
    let Some(sent) = sent_entry_path(confirm) else {
        return SentElsewhere::NotSent;
    };
    if vfs.lookup(&sent).await.is_err() {
        return SentElsewhere::NotSent;
    }
    let leaf = |leaf: &str| VfsPath::parse(&format!("{}/{leaf}", sent.to_string_path())).ok();
    let has = |name: &str| {
        let path = leaf(name);
        async move {
            match path {
                Some(path) => vfs.lookup(&path).await.is_ok(),
                None => false,
            }
        }
    };
    // EVM writes its hash before every move to `sent/`.
    if has("tx_hash").await {
        return SentElsewhere::Sent;
    }
    let Some(attempt_path) = leaf(bloom_solana_tx::outbox::BROADCAST_ATTEMPT_FILE) else {
        return SentElsewhere::NotSent;
    };
    let attempt = match vfs.read(&attempt_path).await {
        Ok(bytes) => bytes,
        // No attempt marker: an entry of a family that moves to `sent/`
        // only once sent, as before.
        Err(HandlerError::NotFound(_)) => return SentElsewhere::Sent,
        // Entry is already in `sent/`; a backend error reading the attempt
        // marker leaves broadcast outcome unknown rather than safely unsent.
        Err(_) => return SentElsewhere::OutcomeUnknown(None),
    };
    let Ok(attempt) = serde_json::from_slice::<Value>(&attempt) else {
        return SentElsewhere::NotSent;
    };
    if attempt["schema"] != bloom_solana_tx::outbox::SOLANA_BROADCAST_SCHEMA {
        return SentElsewhere::Sent;
    }
    // A Solana receipt is final, so it decides: one that failed on chain is
    // not a send, and the confirm's own error says so.
    if let Some(receipt) = leaf("receipt.json") {
        match vfs.read(&receipt).await {
            Ok(bytes) => {
                return if serde_json::from_slice::<Value>(&bytes)
                    .is_ok_and(|receipt| receipt["outcome"] == "success")
                {
                    SentElsewhere::Sent
                } else {
                    SentElsewhere::NotSent
                };
            }
            Err(HandlerError::NotFound(_)) => {}
            Err(_) => return SentElsewhere::OutcomeUnknown(None),
        }
    }
    // Marked unresolved: no RPC reported it before its blockhash expired, so
    // it is not known to be a send, and the confirm's own error says so.
    if has(bloom_solana_tx::types::UNRESOLVED_FILE).await {
        return SentElsewhere::NotSent;
    }
    if has(bloom_solana_tx::outbox::SUBMISSION_FILE).await {
        return SentElsewhere::Sent;
    }
    // Solana writes `simulation.json` in `sent/` before calling
    // `sendTransaction`. A recorded `success: false` with no submission
    // marker means the confirm failed pre-broadcast, not with an unknown
    // broadcast outcome.
    if let Some(sim_path) = leaf("simulation.json")
        && let Ok(sim_bytes) = vfs.read(&sim_path).await
        && let Ok(sim) = serde_json::from_slice::<Value>(&sim_bytes)
        && sim["success"].as_bool() == Some(false)
    {
        let detail = match &sim["error"] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        };
        return SentElsewhere::SimulationFailed(detail);
    }
    // Bloom recorded that it stopped before submitting.
    if let Some(error_path) = leaf(bloom_solana_tx::outbox::BROADCAST_ERROR_FILE)
        && let Ok(bytes) = vfs.read(&error_path).await
        && serde_json::from_slice::<Value>(&bytes).is_ok_and(|e| e["submitted"] == false)
    {
        return SentElsewhere::NotSent;
    }
    SentElsewhere::OutcomeUnknown(attempt["signature"].as_str().map(str::to_owned))
}

async fn resolve_sent_elsewhere(
    vfs: &Vfs,
    path: &VfsPath,
    err: HandlerError,
) -> Result<(), HandlerError> {
    if matches!(err, HandlerError::Invalid(_)) {
        return Err(err);
    }
    match sent_elsewhere(vfs, path).await {
        SentElsewhere::SimulationFailed(detail) => match &err {
            HandlerError::NotFound(_) => Err(SentElsewhere::simulation_failed_error(detail)),
            HandlerError::Backend(msg) if msg.contains("is in 'sent'") => {
                Err(SentElsewhere::simulation_failed_error(detail))
            }
            _ => Err(err),
        },
        outcome => outcome.resolve().unwrap_or(Err(err)),
    }
}

/// Repeat the confirm; an entry that reached `sent/` meanwhile is the send.
async fn write_or_sent(vfs: &Vfs, path: &VfsPath, bytes: &[u8]) -> Result<(), HandlerError> {
    match vfs.write(path, bytes).await {
        Err(err) => resolve_sent_elsewhere(vfs, path, err).await,
        Ok(()) => Ok(()),
    }
}

/// Whether a write to `path` is one [`write`] may wait for the owner on.
pub fn may_wait(path: &VfsPath) -> bool {
    matches!(path.segments(), [root, _, leaf] if root == "wallets" && leaf == "policy.json")
        || matches!(path.segments(), [root, _, _, leaf] if root == "wallets" && leaf == "confirm-batch")
        || confirm_challenge_path(path).is_some()
}

/// What a successful [`write`] reports to a caller that can show text.
#[derive(Debug, PartialEq, Eq)]
pub enum Written {
    /// Nothing to report.
    Done,
    /// A confirm sent: one line per entry, from the receipts.
    Sent(String),
    /// `new.tx` staged without asking the owner: what will be signed and
    /// the next step. Nothing is signed or sent.
    Staged(String),
    /// `send.tx` staged and is waiting for the owner. Nothing is signed.
    ApprovalPending {
        id: String,
        ceremony_url: String,
        text: String,
    },
}

/// Write `bytes` to `path`, waiting for the owner where a repeat of the
/// same request is the caller's next step. `wait` bounds that wait.
///
/// With `report`, a confirm that sends answers with one line per entry it
/// sent, from the receipts, so the caller need not list `sent/` or read them
/// afterwards. A mount cannot return text, so it passes `false`.
pub async fn write(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    cancelled: Cancelled<'_>,
    report: bool,
) -> Result<Written, WriteError> {
    write_with_opener(vfs, path, bytes, wait, cancelled, report, None).await
}

/// Like [`write`], but opens a loopback ceremony URL in the owner's browser
/// when `opener` is supplied, while still returning the approval link
/// immediately on `send.tx` and first `confirm` so the repeat `confirm` waits.
pub async fn write_with_opener(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    cancelled: Cancelled<'_>,
    report: bool,
    opener: Option<&BrowserOpener>,
) -> Result<Written, WriteError> {
    let deadline = tokio::time::Instant::now() + wait;
    let report_by = deadline + REPORT_WAIT;
    if let [root, wallet, leaf] = path.segments()
        && root == "wallets"
        && leaf == "policy.json"
    {
        write_policy(vfs, wallet, path, bytes, wait, cancelled).await?;
        return Ok(Written::Done);
    }
    if matches!(path.segments(), [root, _, _, leaf] if root == "wallets" && leaf == "confirm-batch")
    {
        write_batch_confirm(vfs, path, bytes, wait, cancelled).await?;
        return Ok(Written::Done);
    }
    let Some(challenge) = confirm_challenge_path(path) else {
        // `new.tx` only stages: answer with what will be signed and the
        // next step, or the caller searches `latest/` for a link.
        if report && path.segments().last().is_some_and(|leaf| leaf == "new.tx") {
            return Ok(staged_reply(vfs, path, bytes).await?);
        }
        return match vfs.write(path, bytes).await {
            // `outbox/send.tx` stages and asks the owner in one write:
            // open the loopback approval page when available and return the
            // live link in the same answer, letting the follow-up `confirm`
            // do the waiting.
            Err(HandlerError::ApprovalPending(challenge))
                if path.segments().last().is_some_and(|leaf| leaf == "send.tx") =>
            {
                let doc = match VfsPath::parse(&format!("/{challenge}")) {
                    Ok(challenge) => vfs.read(&challenge).await.ok(),
                    Err(_) => None,
                }
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
                // Several bodies were staged: say so, or the caller
                // checks each entry before asking the owner.
                let staged = doc
                    .as_ref()
                    .and_then(|doc| doc["entries"].as_array())
                    .filter(|entries| entries.len() > 1)
                    .map(|entries| {
                        format!(" for {} staged transactions, sent in order", entries.len())
                    })
                    .unwrap_or_default();
                // Name the entry: `latest` is whatever was staged last,
                // which another writer may have changed since.
                let id = doc
                    .as_ref()
                    .and_then(|doc| doc["entries"].as_array()?.last()?.as_str())
                    .and_then(|entry| entry.split_once(':'))
                    .map(|(_, id)| id.to_owned())
                    .or_else(|| challenge.rsplit('/').nth(1).map(str::to_owned))
                    .unwrap_or_default();
                let mut entries: Vec<String> = doc
                    .as_ref()
                    .and_then(|doc| doc["entries"].as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| entry.as_str().map(str::to_owned))
                    .collect();
                let chain = match path.segments() {
                    [.., chain, _, _] => Some(chain.as_str()),
                    _ => None,
                };
                // One entry's challenge lists no entries: it is this one.
                if let (Some(chain), true) = (chain, entries.is_empty()) {
                    entries.push(format!("{chain}:{id}"));
                }
                let outbox = outbox_dir(path);
                let url = doc.and_then(|doc| doc["ceremony_url"].as_str().map(str::to_owned));
                if let Some(open_url) = url.as_deref()
                    && entries.len() == 1
                {
                    let _ = try_open_browser(opener, open_url).await;
                }
                // Staging is not a failure: answer with what will be signed,
                // so the caller need not read each plan before confirming.
                // Nothing is sent, so it is never reported as `Sent`.
                if report && let Some(url) = url {
                    let plans = staged_plans(vfs, path, &entries).await;
                    return Ok(Written::ApprovalPending {
                        text: format!(
                            "{plans}Staged; owner approval{staged}: {url} . Write y to {outbox}/pending/{id}/confirm: it waits for their approval, then sends."
                        ),
                        id,
                        ceremony_url: url,
                    });
                }
                Err(match url {
                    Some(url) => WriteError::Approval(format!(
                        "permission denied: owner approval required{staged}: {url} . Write y to {outbox}/pending/{id}/confirm: it waits for their approval, then sends."
                    )),
                    None => HandlerError::ApprovalPending(challenge).into(),
                })
            }
            // A mount cannot wait or show the text, so it keeps the error.
            Err(error) if report && is_petal(path) => {
                petal_write_refused(vfs, path, bytes, error, report_by - REPORT_WAIT, cancelled)
                    .await
            }
            written => {
                if is_petal(path) {
                    forget_petal_ask(path, bytes);
                }
                written?;
                Ok(if report && is_petal(path) {
                    match petal_submit_receipt(vfs, path).await {
                        Some((true, receipt)) => Written::Staged(receipt),
                        Some((false, receipt)) => Written::Sent(receipt),
                        None => Written::Done,
                    }
                } else {
                    Written::Done
                })
            }
        };
    };
    // The batch the latest `confirm-batch` shows, if this entry is in it:
    // a confirm repeated after its link was returned waits for it.
    let batch_ref = match path.segments() {
        [_, _, _, _, chain, _, _, id, _] => format!("{chain}:{id}"),
        _ => String::new(),
    };
    let seen_batch = match path.segments() {
        [_, wallet, number, ..] => {
            VfsPath::parse(&format!("/wallets/{wallet}/{number}/confirm-batch")).ok()
        }
        _ => None,
    };
    let seen_batch = match &seen_batch {
        Some(batch) => awaited_batch(vfs, batch).await,
        None => None,
    }
    .filter(|(_, _, entries)| entries.contains(&batch_ref));
    // A batch's entries are sent together, so the answer covers them all.
    let sending = match &seen_batch {
        Some((_, _, entries)) => entries.clone(),
        None => vec![batch_ref.clone()],
    };
    let waiting_for = approval_id(vfs, &challenge).await;
    let reports = report && matches!(bytes.trim_ascii(), b"y" | b"override");
    let chain = batch_ref.split_once(':').map_or("", |(chain, _)| chain);
    let before = if reports && !chain.is_empty() {
        holdings_before(vfs, path, chain).await
    } else {
        None
    };
    let written: Result<(), WriteError> = match vfs.write(path, bytes).await {
        // An entry asked for as part of a batch waits as its batch does,
        // retrying exactly that batch's entries: a batch another writer
        // starts meanwhile is never sent in its place.
        Err(HandlerError::ApprovalPending(batch)) if batch.ends_with("/confirm-batch") => {
            let pending = || HandlerError::ApprovalPending(batch.clone());
            let batch_path = VfsPath::parse(&format!("/{batch}")).map_err(|_| pending())?;
            match awaited_batch(vfs, &batch_path).await {
                Some((_, _, entries)) if entries.contains(&batch_ref) => {
                    let seen = seen_batch.map(|(action, ..)| action);
                    let named = entries.join(" ");
                    await_batch(vfs, &batch_path, named.as_bytes(), seen, wait, cancelled).await
                }
                _ => Err(pending().into()),
            }
        }
        Err(denied @ (HandlerError::PermissionDenied | HandlerError::ApprovalPending(_))) => {
            await_approval(
                vfs,
                path,
                bytes,
                &challenge,
                waiting_for,
                denied,
                deadline,
                cancelled,
                opener,
            )
            .await
        }
        Err(err) => resolve_sent_elsewhere(vfs, path, err)
            .await
            .map_err(Into::into),
        Ok(()) => Ok(()),
    };
    written?;
    if !reports {
        return Ok(Written::Done);
    }
    // Balances are shown for the confirmed entry's chain, the one `before`
    // was read on, even when its batch spans chains.
    Ok(sent_report(
        vfs,
        path,
        &sending,
        chain,
        before.unwrap_or_else(HoldingsSnapshot::unavailable),
        report_by,
    )
    .await
    .map_or(Written::Done, Written::Sent))
}

fn is_petal(path: &VfsPath) -> bool {
    path.segments().first().is_some_and(|root| root == "petals")
}

/// The action id of a Petal refusal that says only that the owner has not
/// approved yet; `None` for any other refusal. Petals word it differently:
/// `approval required for exchange: {"action_id":…}`, `approval required for
/// derive_agent_key: {"operation_id":…}`, `APPROVAL_PENDING action_id=…`,
/// `Sealed Approval required for action …`, or `… approve it, then retry the
/// exact write: {"action_id":…}`. A refusal without an id, such as a signing
/// denial, never waits.
fn petal_pending_action(error: &HandlerError) -> Option<String> {
    let message = match error {
        HandlerError::Backend(message) if message.contains("APPROVAL_PENDING") => message,
        HandlerError::Denied(message) | HandlerError::Invalid(message) => {
            let lower = message.to_ascii_lowercase();
            [
                "approval_pending",
                "approval required",
                "retry the exact write",
            ]
            .iter()
            .any(|asks| lower.contains(asks))
            .then_some(message)?
        }
        _ => return None,
    };
    [
        "\"action_id\":\"",
        "\"operation_id\":\"",
        "action_id=\"",
        "action_id=",
        "for action ",
    ]
    .iter()
    .find_map(|marker| {
        let id: String = message
            .split_once(marker)?
            .1
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        (!id.is_empty()).then_some(id)
    })
}

/// Bloom's record of a Petal action's approval: its status and, while the
/// owner can act on it, the link. Guests see only the id, so the link is
/// looked up here: an exact signing request, a policy update the Petal's
/// package waits on, or a Petal key request (whose status is not live).
#[derive(Default)]
struct PetalApproval {
    status: String,
    url: Option<String>,
}

impl PetalApproval {
    /// Bloom reports this approval live, and it is still with the owner.
    fn awaiting(&self) -> bool {
        matches!(
            self.status.as_str(),
            "awaiting_owner_approval" | "prepared" | "awaiting_custody" | "prepare_pending"
        )
    }

    fn approved(&self) -> bool {
        matches!(
            self.status.as_str(),
            "approved_retry_required" | "ready_to_commit" | "confirmed"
        )
    }
}

async fn petal_approval(vfs: &Vfs, action: &str) -> Option<PetalApproval> {
    let read = |path: String| async move {
        let raw = vfs.read(&VfsPath::parse(&path).ok()?).await.ok()?;
        serde_json::from_slice::<Value>(&raw).ok()
    };
    let found = |doc: &Value| PetalApproval {
        status: doc["status"].as_str().unwrap_or_default().to_owned(),
        url: doc["ceremony_url"].as_str().map(str::to_owned),
    };
    if let Some(doc) = read(format!("/petal-signing-requests/{action}.json")).await {
        return Some(found(&doc));
    }
    for wallet in vfs
        .list(&VfsPath::parse("/wallets").ok()?)
        .await
        .unwrap_or_default()
    {
        for state in ["pending", "confirmed", "failed"] {
            let status = format!(
                "/wallets/{}/policy-updates/{state}/{action}/status.json",
                wallet.name
            );
            if let Some(doc) = read(status).await {
                return Some(found(&doc));
            }
        }
    }
    for record in vfs
        .list(&VfsPath::parse("/petal-key-requests").ok()?)
        .await
        .ok()?
    {
        if let Some(doc) = read(format!("/petal-key-requests/{}", record.name)).await
            && doc["scope"]["custody_operation_id"] == action
        {
            return Some(PetalApproval {
                status: "key_request".into(),
                ..found(&doc)
            });
        }
    }
    None
}

/// Phrase preceding the ceremony URL in a Petal `WriteError::Approval` message.
pub const PETAL_APPROVAL_LINK_PREFIX: &str = "Owner approval link: ";
/// Phrase included in a Petal `WriteError::Approval` message when repeating the
/// same write will wait for the owner's approval and then send.
pub const PETAL_APPROVAL_WAITS_HINT: &str = "it waits for their approval, then sends";
/// Phrase included in a Petal `WriteError::Approval` message when the caller
/// must tell the owner and retry once approved (no live wait).
pub const PETAL_APPROVAL_RETRY_HINT: &str =
    "Tell the owner; once they approve, write the same body again.";

/// Answer a Petal write the owner has not approved yet: with the link, and
/// whether writing the same body again waits for them.
fn ask_owner(error: &HandlerError, approval: Option<&PetalApproval>) -> WriteError {
    let link = approval
        .and_then(|approval| approval.url.as_deref())
        .map(|url| format!(" {PETAL_APPROVAL_LINK_PREFIX}{url} ."))
        .unwrap_or_default();
    let next = if approval.is_some_and(PetalApproval::awaiting) {
        format!("Tell the owner, then write the same body again: {PETAL_APPROVAL_WAITS_HINT}.")
    } else {
        PETAL_APPROVAL_RETRY_HINT.to_owned()
    };
    WriteError::Approval(format!("{error} .{link} {next}"))
}

/// A Petal write the owner must approve answers with an action id. The first
/// time it answers at once, so the caller can tell the owner. The same write
/// again waits while Bloom reports that approval live, then writes once: it is
/// never repeated before then, since a Petal may rebuild its request on each
/// write. A decline or expiry is reported; any other refusal is returned.
async fn petal_write_refused(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    error: HandlerError,
    deadline: tokio::time::Instant,
    cancelled: Cancelled<'_>,
) -> Result<Written, WriteError> {
    let Some(action) = petal_pending_action(&error) else {
        forget_petal_ask(path, bytes);
        return Err(error.into());
    };
    let mut approval = petal_approval(vfs, &action).await;
    if first_petal_ask(path, bytes, &action)
        || !approval.as_ref().is_some_and(PetalApproval::awaiting)
    {
        return Err(ask_owner(&error, approval.as_ref()));
    }
    // A read that fails mid-wait (Broker busy, say) keeps waiting.
    while !approval.as_ref().is_some_and(PetalApproval::approved) {
        if let Some(ended) = approval.as_ref().filter(|approval| !approval.awaiting()) {
            forget_petal_ask(path, bytes);
            let detail = match ended.status.as_str() {
                "cancelled" | "expired" | "revoked" | "failed" => {
                    "the owner declined it, or it ended. Tell the owner; write the same body again only if they want to retry (if it is refused again, revalidate or start a new draft)."
                }
                _ => {
                    "its outcome is unknown (it may already have been used). Read the result before asking the owner again."
                }
            };
            return Err(WriteError::Approval(format!(
                "{error} . That approval is {}: {detail}",
                ended.status
            )));
        }
        if cancelled() || tokio::time::Instant::now() + BATCH_APPROVAL_POLL >= deadline {
            let link = approval
                .as_ref()
                .and_then(|approval| approval.url.as_deref())
                .map(|url| format!(" {PETAL_APPROVAL_LINK_PREFIX}{url} ."))
                .unwrap_or_default();
            return Err(WriteError::Approval(format!(
                "{error} .{link} The owner has not approved it yet: tell them, then write the same body again; {PETAL_APPROVAL_WAITS_HINT}."
            )));
        }
        tokio::time::sleep(BATCH_APPROVAL_POLL).await;
        approval = petal_approval(vfs, &action).await.or(approval);
    }
    // Approved: write once. On first use Polymarket answers that it retired
    // the policy approval's id, then asks for the action's own approval.
    let mut again = vfs.write(path, bytes).await;
    if again
        .as_ref()
        .is_err_and(|error| error.to_string().contains("was retired"))
    {
        again = vfs.write(path, bytes).await;
    }
    let again = match again {
        Ok(()) => {
            forget_petal_ask(path, bytes);
            return Ok(match petal_submit_receipt(vfs, path).await {
                Some((true, receipt)) => Written::Staged(receipt),
                Some((false, receipt)) => Written::Sent(receipt),
                None => Written::Sent(
                    "Approved by owner; write accepted. Read the venue state to confirm the outcome."
                        .into(),
                ),
            });
        }
        Err(again) => again,
    };
    match petal_pending_action(&again) {
        Some(id) if id != action => {
            first_petal_ask(path, bytes, &id);
            Err(ask_owner(&again, petal_approval(vfs, &id).await.as_ref()))
        }
        _ => {
            forget_petal_ask(path, bytes);
            Err(again.into())
        }
    }
}

/// After a Petal write succeeds, read its companion status/receipt/plan file
/// so agents see the outcome without extra VFS reads:
/// - `.../drafts/<id>/{post,submit}` -> `.../receipts/<id>/receipt.json`
/// - `.../onboard/<w>/<i>/{begin,continue}` -> `.../account/<w>/<i>/buying_power.json`
/// - `.../trade/<w>/<i>/new` -> `.../trade/<w>/<i>/drafts/latest/plan.md`
async fn petal_submit_receipt(vfs: &Vfs, path: &VfsPath) -> Option<(bool, String)> {
    let segs = path.segments();
    let n = segs.len();
    let (staged, receipt_path) =
        if n >= 4 && segs[n - 3] == "drafts" && matches!(segs[n - 1].as_str(), "post" | "submit") {
            let id = &segs[n - 2];
            let prefix = segs[..n - 3].join("/");
            (false, format!("/{prefix}/receipts/{id}/receipt.json"))
        } else if n >= 5
            && segs[n - 4] == "onboard"
            && matches!(segs[n - 1].as_str(), "begin" | "continue")
        {
            let prefix = segs[..n - 4].join("/");
            let (wallet, idx) = (&segs[n - 3], &segs[n - 2]);
            (
                false,
                format!("/{prefix}/account/{wallet}/{idx}/buying_power.json"),
            )
        } else if n >= 5 && segs[n - 4] == "trade" && segs[n - 1] == "new" {
            let prefix = segs[..n - 1].join("/");
            (true, format!("/{prefix}/drafts/latest/plan.md"))
        } else {
            return None;
        };
    let receipt_path = VfsPath::parse(&receipt_path).ok()?;
    let bytes = vfs.read(&receipt_path).await.ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some((staged, trimmed.to_string()))
    }
}

/// The action each Petal request last answered "approval required" for, so a
/// repeat for that action waits and a new action is announced at once.
type AskedKey = (String, Vec<u8>);
static PETAL_ASKED: std::sync::Mutex<Vec<(AskedKey, String)>> = std::sync::Mutex::new(Vec::new());

/// Whether this Petal request has not been asked for `action` yet; records it.
fn first_petal_ask(path: &VfsPath, bytes: &[u8], action: &str) -> bool {
    let key = (path.to_string_path(), bytes.to_vec());
    let mut asked = PETAL_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    if asked.iter().any(|(k, a)| *k == key && a == action) {
        return false;
    }
    asked.retain(|(k, _)| *k != key);
    if asked.len() >= 32 {
        asked.remove(0);
    }
    asked.push((key, action.to_owned()));
    true
}

/// The request ended (sent, or refused for another reason): the next one asks at once.
fn forget_petal_ask(path: &VfsPath, bytes: &[u8]) {
    let key = (path.to_string_path(), bytes.to_vec());
    let mut asked = PETAL_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|(k, _)| *k != key);
}

/// The full path of the outbox a write went to, without a leading `/`, as
/// AGENTS.md writes paths: an agent that runs `bloom vfs` from the root
/// confirms with it as given.
fn outbox_dir(path: &VfsPath) -> String {
    let segments = path.segments();
    segments[..segments.len().saturating_sub(1)].join("/")
}

/// Write `new.tx` and reply with the entry it staged, up to its confirm
/// instructions, and how to ask the owner. The entry's ID is captured with
/// the write: `latest` is whatever was staged last, which another writer
/// may change before the reply is built.
async fn staged_reply(vfs: &Vfs, path: &VfsPath, bytes: &[u8]) -> Result<Written, HandlerError> {
    let latest = match path.segments() {
        [root, wallet, number, _, chain, ..] => VfsPath::parse(&format!(
            "/{root}/{wallet}/{number}/chains/{chain}/outbox/latest"
        ))
        .ok()
        .map(|latest| (chain, latest)),
        _ => None,
    };
    let Some((chain, latest)) = latest else {
        vfs.write(path, bytes).await?;
        return Ok(Written::Done);
    };
    let staged = vfs.write_then_lookup(path, bytes, &latest).await?;
    let Some(id) = staged
        .link_target
        .as_deref()
        .and_then(|target| target.strip_prefix("pending/"))
    else {
        return Ok(Written::Done);
    };
    let plans = staged_plans(vfs, path, &[format!("{chain}:{id}")]).await;
    let outbox = outbox_dir(path);
    Ok(Written::Staged(format!(
        "{plans}Staged, not yet asked. Write y to {outbox}/pending/{id}/confirm: it answers with the owner's approval link."
    )))
}

/// plan.md lines a staging reply leaves out; the agent never acts on them.
/// `Data: N bytes` stays: it is the only line that shows a call carries calldata.
const PLAN_DETAIL: [&str; 4] = ["Wallet:", "From:", "Nonce:", "Gas:"];

/// Each staged `chain:id` entry's `plan.md`, up to its confirm instructions.
async fn staged_plans(vfs: &Vfs, path: &VfsPath, entries: &[String]) -> String {
    let [root, wallet, number, ..] = path.segments() else {
        return String::new();
    };
    let mut plans = String::new();
    for (chain, id) in entries.iter().filter_map(|entry| entry.split_once(':')) {
        let plan = format!("/{root}/{wallet}/{number}/chains/{chain}/outbox/pending/{id}/plan.md");
        let Some(plan) = VfsPath::parse(&plan).ok() else {
            continue;
        };
        if let Ok(raw) = vfs.read(&plan).await {
            let text = String::from_utf8_lossy(&raw);
            let shown = text.split("\n## Confirm").next().unwrap_or_default();
            // The reply carries what the agent checks: target, action, value and policy.
            // Signing details (sender, nonce, gas) and an empty `Data:` stay in plan.md.
            let shown: Vec<&str> = shown
                .lines()
                .filter(|line| !PLAN_DETAIL.iter().any(|label| line.starts_with(label)))
                .filter(|line| !(line.starts_with("Data:") && line.ends_with("(none)")))
                .collect();
            plans.push_str(shown.join("\n").trim_end());
            plans.push_str("\n\n");
        }
    }
    plans
}

/// A single chain's holdings snapshot and whether any token reads failed or
/// timed out (`errors` non-empty).
struct HoldingsSnapshot {
    items: Vec<Value>,
    incomplete: bool,
    error: Option<String>,
}

impl HoldingsSnapshot {
    /// Used when the pre-broadcast snapshot timed out or failed to read.
    fn unavailable() -> Self {
        Self {
            items: Vec::new(),
            incomplete: true,
            error: None,
        }
    }
}

/// One line per `chain:id` entry: its receipt, or where it is when it has
/// none. The receipt is shown whole, since its fields differ by chain.
/// Waits end at `deadline`, so the answer arrives before the caller's
/// request times out; an entry still unmined is reported by its hash.
async fn sent_report(
    vfs: &Vfs,
    path: &VfsPath,
    entries: &[String],
    chain: &str,
    before: HoldingsSnapshot,
    deadline: tokio::time::Instant,
) -> Option<String> {
    let [root, wallet, number, ..] = path.segments() else {
        return None;
    };
    let mut lines = Vec::new();
    for entry in entries {
        let (chain, id) = entry.split_once(':')?;
        let sent = format!("{root}/{wallet}/{number}/chains/{chain}/outbox/sent/{id}");
        let receipt = VfsPath::parse(&format!("/{sent}/receipt.json")).ok()?;
        let raw = match vfs.read(&receipt).await {
            Err(error) if receipt_is_due(vfs, &receipt, &error).await => {
                match tokio::time::timeout_at(deadline, await_receipt(vfs, &receipt, error)).await {
                    Ok(Ok(_)) => vfs.read(&receipt).await.ok(),
                    _ => None,
                }
            }
            read => read.ok(),
        };
        let receipt: Option<Value> = raw.and_then(|raw| serde_json::from_slice(&raw).ok());
        lines.push(match receipt {
            Some(receipt) => format!("{id}: {receipt}"),
            None => match broadcast_hash(vfs, &sent).await {
                Some(BroadcastHash::Broadcast(hash)) => format!(
                    "{id}: broadcast tx {hash}; receipt not recorded yet: {sent}/receipt.json"
                ),
                Some(BroadcastHash::Unconfirmed { txid, error }) => match error {
                    Some(err) => format!("{id}: signed, broadcast not confirmed: {txid} ({err})"),
                    None => format!("{id}: signed, broadcast not confirmed: {txid}"),
                },
                None => format!("{id}: not in sent/; read its entry for the outcome"),
            },
        });
    }
    // What the account holds now on that chain, and how each balance
    // changed, so the caller need not check a swap's or supply's result
    // with separate balance reads, nor mistake a balance for what it got.
    if let Ok(Some(after)) = tokio::time::timeout_at(deadline, holdings(vfs, path, chain)).await {
        let changed = changes(&before, &after);
        // "(change)" only when a delta is shown, so a bare list is never
        // read as amounts that moved.
        let label = if changed.contains(" (") {
            " (change)"
        } else {
            ""
        };
        let note = if after.incomplete {
            match after.error.as_deref() {
                Some(detail) => format!(" ({detail})"),
                None => " (some tokens could not be read)".to_owned(),
            }
        } else if before.incomplete {
            if before.items.is_empty() {
                " (pre-send balances unavailable)".to_owned()
            } else {
                " (some pre-send balances could not be read)".to_owned()
            }
        } else {
            String::new()
        };
        if !changed.is_empty() {
            lines.push(format!("{chain} balances now{label}: {changed}{note}"));
        } else if after.incomplete {
            let detail = after
                .error
                .as_deref()
                .unwrap_or("some tokens could not be read");
            lines.push(format!("{chain} balances now: {detail}"));
        }
    }
    Some(lines.join("\n"))
}

/// The account's holdings on `chain` from the single-chain
/// `chains/<chain>/holdings.json` leaf.
async fn holdings(vfs: &Vfs, path: &VfsPath, chain: &str) -> Option<HoldingsSnapshot> {
    let [root, wallet, number, ..] = path.segments() else {
        return None;
    };
    let chain_path = VfsPath::parse(&format!(
        "/{root}/{wallet}/{number}/chains/{chain}/holdings.json"
    ))
    .ok()?;
    let raw = vfs.read(&chain_path).await.ok()?;
    let doc: Value = serde_json::from_slice(&raw).ok()?;
    let items = doc["holdings"]
        .as_array()?
        .iter()
        .filter(|holding| holding["chain"] == chain)
        .cloned()
        .collect();
    let errors: Vec<String> = doc["errors"]
        .as_object()
        .map(|errors| {
            errors
                .iter()
                .filter_map(|(k, v)| {
                    let detail = v.as_str().filter(|s| !s.is_empty())?;
                    if k == chain {
                        Some(detail.to_owned())
                    } else {
                        Some(format!("{k}: {detail}"))
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let incomplete = doc["errors"]
        .as_object()
        .is_some_and(|errors| !errors.is_empty());
    let error = (!errors.is_empty()).then(|| errors.join("; "));
    Some(HoldingsSnapshot {
        items,
        incomplete,
        error,
    })
}

/// Each holding as `display (+change)`, and a holding that is gone as
/// `0 SYMBOL (-change)`. A holding without a change shows only its display.
/// When either snapshot had unread tokens (`incomplete`), missing tokens are
/// not treated as zero, so timeouts never fabricate gains or losses.
fn changes(before: &HoldingsSnapshot, after: &HoldingsSnapshot) -> String {
    use alloy::primitives::{I256, U256};
    let raw = |h: &Value| h["raw"].as_str().and_then(|raw| raw.parse::<U256>().ok());
    // A token is its contract: two ERC-20s may share a symbol. The native
    // asset has no address, and there is one per chain.
    let same = |a: &Value, b: &Value| a["asset"] == b["asset"] && a["address"] == b["address"];
    let delta = |was: Option<U256>, now: Option<U256>, decimals: u8| {
        let (was, now) = (was.unwrap_or_default(), now.unwrap_or_default());
        let d = I256::from_raw(now).wrapping_sub(I256::from_raw(was));
        (!d.is_zero()).then(|| {
            let sign = if d.is_negative() { "-" } else { "+" };
            format!(
                " ({sign}{})",
                bloom_proto::format_units(d.unsigned_abs(), decimals)
            )
        })
    };
    let decimals = |h: &Value| h["decimals"].as_u64().unwrap_or(0) as u8;
    let mut shown: Vec<String> = after
        .items
        .iter()
        .filter_map(|now| {
            let display = now["display"].as_str()?;
            let was = before.items.iter().find(|was| same(was, now));
            let change = match was {
                Some(was) => delta(raw(was), raw(now), decimals(now)),
                None if before.items.is_empty() || before.incomplete => None,
                None => delta(None, raw(now), decimals(now)),
            };
            Some(format!("{display}{}", change.unwrap_or_default()))
        })
        .collect();
    if !after.incomplete {
        shown.extend(
            before
                .items
                .iter()
                .filter(|was| !after.items.iter().any(|now| same(was, now)))
                .filter_map(|was| {
                    let change = delta(raw(was), None, decimals(was))?;
                    Some(format!("0 {}{change}", was["symbol"].as_str()?))
                }),
        );
    }
    shown.join(", ")
}

/// The batch a `confirm-batch` file reports as waiting for the owner:
/// its action, link and entries in order.
async fn awaited_batch(vfs: &Vfs, path: &VfsPath) -> Option<(String, String, Vec<String>)> {
    let status: Value = serde_json::from_slice(&vfs.read(path).await.ok()?).ok()?;
    let field = |name: &str| status[name].as_str().unwrap_or_default().to_owned();
    let entries = status["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_str().map(str::to_owned))
        .collect();
    (status["status"] == "awaiting_ceremony")
        .then(|| (field("action_id"), field("ceremony_url"), entries))
}

/// `confirm-batch` behaves as a single confirm does: the first write
/// returns the owner's link at once, and a repeat for the same batch
/// waits for their approval, then sends.
async fn write_batch_confirm(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    cancelled: Cancelled<'_>,
) -> Result<(), WriteError> {
    let awaited = awaited_batch(vfs, path).await;
    // `y` repeats the batch waiting now. Retry it by its entries, so a
    // batch another writer starts meanwhile is never sent in its place.
    let named = match &awaited {
        Some((_, _, entries)) if bytes.trim_ascii() == b"y" && !entries.is_empty() => {
            entries.join(" ").into_bytes()
        }
        _ => bytes.to_vec(),
    };
    match vfs.write(path, &named).await {
        Err(HandlerError::ApprovalPending(_)) => {}
        result => return Ok(result?),
    }
    let waiting_for = awaited.map(|(action, ..)| action);
    await_batch(vfs, path, &named, waiting_for, wait, cancelled).await
}

/// Bounded pre-broadcast balance snapshot so a slow RPC never delays
/// broadcast after approval arrives.
async fn holdings_before(vfs: &Vfs, path: &VfsPath, chain: &str) -> Option<HoldingsSnapshot> {
    tokio::time::timeout(BEFORE_HOLDINGS_TIMEOUT, holdings(vfs, path, chain))
        .await
        .ok()
        .flatten()
}

/// After a batch write was denied for approval: when the caller already
/// saw that approval (`waiting_for`), repeat `bytes` until the owner
/// approves; otherwise return the link.
async fn await_batch(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    waiting_for: Option<String>,
    wait: Duration,
    cancelled: Cancelled<'_>,
) -> Result<(), WriteError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let (action, url, _) = awaited_batch(vfs, path).await.unwrap_or_default();
        if waiting_for.as_deref() != Some(action.as_str())
            || cancelled()
            || tokio::time::Instant::now() >= deadline
        {
            let confirm = path.to_string_path();
            let confirm = confirm.trim_start_matches('/');
            return Err(WriteError::Approval(format!(
                "permission denied: owner approval required: {url} . Write y to {confirm}: it waits for their approval, then sends."
            )));
        }
        // Each attempt is an audited request, so poll less often than a
        // single confirm does.
        tokio::time::sleep(BATCH_APPROVAL_POLL).await;
        match vfs.write(path, bytes).await {
            Err(HandlerError::ApprovalPending(_)) => {}
            result => return Ok(result?),
        }
    }
}

/// The current challenge's `approval_id`, if readable.
async fn approval_id(vfs: &Vfs, challenge_path: &VfsPath) -> Option<String> {
    let raw = vfs.read(challenge_path).await.ok()?;
    let challenge = serde_json::from_slice::<Value>(&raw).ok()?;
    challenge["approval_id"].as_str().map(str::to_owned)
}

/// A confirm denied for owner approval returns the ceremony link at once
/// when the approval is new to the caller. A confirm made after the
/// caller already saw that approval waits, outside every VFS lock, for
/// Broker to report it active, then repeats the same write. That retry is
/// the ordinary confirm path: it re-verifies the approval with Broker and
/// signs at most once under the entry's dispatch marker. Waiting never
/// starts a ceremony or restages anything.
#[allow(clippy::too_many_arguments)] // the write, its challenge and the wait's limits
async fn await_approval(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    challenge_path: &VfsPath,
    waiting_for: Option<String>,
    denied: HandlerError,
    deadline: tokio::time::Instant,
    cancelled: Cancelled<'_>,
    opener: Option<&BrowserOpener>,
) -> Result<(), WriteError> {
    let challenge_file = challenge_path.to_string_path();
    let mut retried_active = false;
    let mut first = true;
    loop {
        let Ok(raw) = vfs.read(challenge_path).await else {
            // A denial with no challenge is not an approval wait. A
            // challenge that disappears mid-wait means the entry left
            // `pending/` (sent, cancelled, expired): report where it went.
            if first {
                return Err(denied.into());
            }
            match sent_elsewhere(vfs, path).await {
                // Another confirm may have moved the Solana entry into `sent/`
                // and still be simulating or awaiting `sendTransaction`. Poll
                // until the deadline for `submitted.json`, `receipt.json`, or a
                // failed `simulation.json` before reporting OutcomeUnknown.
                SentElsewhere::OutcomeUnknown(_)
                    if !cancelled() && tokio::time::Instant::now() < deadline =>
                {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    tokio::time::sleep(APPROVAL_POLL.min(remaining)).await;
                    continue;
                }
                outcome => {
                    if let Some(res) = outcome.resolve() {
                        return res.map_err(Into::into);
                    }
                }
            }
            return Ok(write_or_sent(vfs, path, bytes).await?);
        };
        let challenge: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let url = challenge["ceremony_url"].as_str().unwrap_or_default();
        // A Petal rechecks its conditions when it confirms, so its entries
        // are retried through it, never by rewriting this raw confirm.
        if challenge["staged_by"].is_string() {
            let next = challenge["next"].as_str().unwrap_or_default();
            let link = if url.is_empty() {
                String::new()
            } else {
                format!(" Ceremony link: {url}.")
            };
            return Err(WriteError::Approval(format!(
                "permission denied: owner approval required.{link} {next} Details: {challenge_file}"
            )));
        }
        let state = challenge["state"].as_str().unwrap_or("unknown");
        let new_approval = challenge["approval_id"].as_str() != waiting_for.as_deref();
        if new_approval && matches!(state, "awaiting_ceremony" | "unknown") && !url.is_empty() {
            let _ = try_open_browser(opener, url).await;
        }
        match state {
            "active" if retried_active => {
                return sent_elsewhere(vfs, path)
                    .await
                    .resolve()
                    .unwrap_or(Err(HandlerError::PermissionDenied))
                    .map_err(Into::into);
            }
            "active" => {
                retried_active = true;
                match vfs.write(path, bytes).await {
                    Err(HandlerError::PermissionDenied | HandlerError::ApprovalPending(_)) => {
                        continue;
                    }
                    // The write waited on the entry lock while the other
                    // confirm signed, then found the entry in sent/.
                    Err(err) => {
                        return resolve_sent_elsewhere(vfs, path, err)
                            .await
                            .map_err(Into::into);
                    }
                    Ok(()) => return Ok(()),
                }
            }
            // Used while the entry is still pending: another confirm may
            // be signing with it. The write waits for its entry lock and
            // then reports where the entry went.
            "exhausted" => {
                return match write_or_sent(vfs, path, bytes).await {
                    Ok(()) => Ok(()),
                    Err(HandlerError::PermissionDenied | HandlerError::ApprovalPending(_)) => {
                        let next = challenge["next"].as_str().unwrap_or_default();
                        Err(WriteError::Approval(format!(
                            "permission denied: owner approval exhausted. {next} Details: {challenge_file}"
                        )))
                    }
                    Err(other) => Err(other.into()),
                };
            }
            // A decline on EVM: the write reports it and discards a staged
            // entry, so the caller is never invited to ask again for a dead
            // one. Solana does not discard on confirm, so fall through to the
            // state arm below.
            "cancelled"
                if challenge["schema"].as_str() != Some("bloom.solana-approval-challenge/1") =>
            {
                return Ok(vfs.write(path, bytes).await?);
            }
            "awaiting_ceremony" | "unknown" => retried_active = false,
            state => {
                let next = challenge["next"].as_str().unwrap_or_default();
                return Err(WriteError::Approval(format!(
                    "permission denied: owner approval {state}. {next} Details: {challenge_file}"
                )));
            }
        }
        if new_approval || cancelled() || tokio::time::Instant::now() >= deadline {
            // Short on purpose: naming the challenge file here sent
            // agents off to read it before retrying.
            let link = if url.is_empty() {
                format!("the link in {challenge_file}")
            } else {
                url.to_owned()
            };
            // A native Solana transfer is sent by Bloom itself the moment the
            // owner approves; writing confirm again only waits for that.
            let then = if challenge["sends_on_approval"] == true {
                "Bloom signs and sends it the moment they approve: its submitted.json in sent/ means it was submitted, and last_error.json beside this confirm says why a send has not gone out yet. Write confirm again to wait for the send's outcome."
            } else {
                "Write confirm again: it waits for their approval, then sends."
            };
            return Err(WriteError::Approval(format!(
                "permission denied: owner approval required: {link} . {then}"
            )));
        }
        first = false;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(APPROVAL_POLL.min(remaining)).await;
    }
}

enum BroadcastHash {
    Broadcast(String),
    Unconfirmed { txid: String, error: Option<String> },
}

/// The hash of a sent entry's broadcast: an EVM/Bitcoin entry's `tx_hash`, a
/// Solana entry's `signature` in `broadcast_attempted.json`, or a Bitcoin
/// entry's `txid` (and saved error) in `broadcast_attempted.json` when
/// broadcast has not been confirmed.
async fn broadcast_hash(vfs: &Vfs, sent: &str) -> Option<BroadcastHash> {
    let read = |leaf: &str| {
        let path = VfsPath::parse(&format!("/{sent}/{leaf}"));
        async move { vfs.read(&path.ok()?).await.ok() }
    };
    if let Some(hash) = read("tx_hash").await {
        return Some(BroadcastHash::Broadcast(
            String::from_utf8_lossy(&hash).trim().to_owned(),
        ));
    }
    let attempt: Value = serde_json::from_slice(&read("broadcast_attempted.json").await?).ok()?;
    if let Some(signature) = attempt.get("signature").and_then(Value::as_str) {
        return Some(BroadcastHash::Broadcast(signature.to_owned()));
    }
    let txid = attempt.get("txid")?.as_str()?.to_owned();
    let error = attempt
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(BroadcastHash::Unconfirmed { txid, error })
}

/// Whether `path` names the receipt of an outbox entry that was broadcast
/// (it has an EVM/Bitcoin `tx_hash` or a Solana `broadcast_attempted.json`)
/// but has no receipt recorded yet.
pub async fn receipt_is_due(vfs: &Vfs, path: &VfsPath, error: &HandlerError) -> bool {
    let segments = path.segments();
    let [.., outbox, sent, _, leaf] = segments else {
        return false;
    };
    if !matches!(error, HandlerError::NotFound(_))
        || outbox != "outbox"
        || sent != "sent"
        || leaf != "receipt.json"
    {
        return false;
    }
    let entry = segments[..segments.len() - 1].join("/");
    if let Ok(marker) = VfsPath::parse(&format!("/{entry}/tx_hash"))
        && vfs.lookup(&marker).await.is_ok()
    {
        return true;
    }
    if let Ok(marker) = VfsPath::parse(&format!("/{entry}/broadcast_attempted.json"))
        && vfs.lookup(&marker).await.is_ok()
    {
        // A Bitcoin entry whose broadcast failed records `txid` + `error` in
        // `broadcast_attempted.json`; do not block waiting for a receipt that
        // was never broadcast.
        if let Ok(raw) = vfs.read(&marker).await
            && let Ok(attempt) = serde_json::from_slice::<Value>(&raw)
            && attempt.get("txid").is_some()
            && attempt.get("error").and_then(Value::as_str).is_some()
        {
            return false;
        }
        return true;
    }
    false
}

/// A receipt is recorded once the transaction is mined, moments after the
/// confirm that sent it returns. Wait briefly for one that
/// [`receipt_is_due`], so a caller that confirms and then looks the receipt
/// up finds it; `absent` is the answer if it does not arrive.
pub async fn await_receipt(
    vfs: &Vfs,
    path: &VfsPath,
    absent: HandlerError,
) -> Result<crate::Entry, HandlerError> {
    for _ in 0..RECEIPT_POLLS {
        tokio::time::sleep(APPROVAL_POLL).await;
        match vfs.lookup(path).await {
            Err(HandlerError::NotFound(_)) => continue,
            found => return found,
        }
    }
    Err(absent)
}

/// The action each policy write last answered "approval required" for, so a
/// repeat after the owner declined it reports the decline instead of minting
/// a second ceremony. Bounded to 32 entries with FIFO eviction (same bound as
/// `PETAL_ASKED`) to keep daemon memory bounded.
type PolicyAskKey = (String, [u8; 32]);
static POLICY_ASKED: std::sync::Mutex<Vec<(PolicyAskKey, String)>> =
    std::sync::Mutex::new(Vec::new());

fn policy_ask_key(path: &VfsPath, bytes: &[u8]) -> PolicyAskKey {
    use sha2::Digest as _;
    (path.to_string_path(), sha2::Sha256::digest(bytes).into())
}

fn last_policy_ask(path: &VfsPath, bytes: &[u8]) -> Option<String> {
    let key = policy_ask_key(path, bytes);
    let asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, a)| a.clone())
}

fn record_policy_ask(path: &VfsPath, bytes: &[u8], action: &str) {
    let key = policy_ask_key(path, bytes);
    let mut asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|(k, _)| *k != key);
    if asked.len() >= 32 {
        asked.remove(0);
    }
    asked.push((key, action.to_owned()));
}

fn forget_policy_ask(path: &VfsPath, bytes: &[u8]) {
    let key = policy_ask_key(path, bytes);
    let mut asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|(k, _)| *k != key);
}

fn is_retryable_policy_status(doc: &Value) -> bool {
    doc["ceremony_state"]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("expired") || s.eq_ignore_ascii_case("failed"))
        || doc["status"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("expired"))
}

fn policy_declined_error(
    path: &VfsPath,
    bytes: &[u8],
    wallet: &str,
    id: &str,
    doc: &Value,
) -> WriteError {
    forget_policy_ask(path, bytes);
    let status_file = format!("wallets/{wallet}/policy-updates/failed/{id}/status.json");
    let state = doc["ceremony_state"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| doc["status"].as_str().map(str::to_ascii_lowercase))
        .unwrap_or_else(|| "in an unknown state".to_owned());
    let message = match state.as_str() {
        "cancelled" => format!(
            "policy not changed: the update is cancelled (declined); see {status_file}. Only write the policy again if the owner asks to retry."
        ),
        "expired" => format!(
            "policy not changed: the approval expired; see {status_file}. Write the policy again to request a new approval."
        ),
        "failed" => format!(
            "policy not changed: the update failed; see {status_file}. Write the policy again to retry."
        ),
        _ => format!(
            "policy not changed: the update is {state}; see {status_file}. Write the policy again to retry."
        ),
    };
    WriteError::Handler(HandlerError::Refused(message))
}

async fn check_policy_declined(
    vfs: &Vfs,
    wallet: &str,
    path: &VfsPath,
    bytes: &[u8],
    id: &str,
    latest: Option<&Value>,
    allow_expired: bool,
) -> Option<WriteError> {
    const ACTIVE: &[&str] = &[
        "awaiting_custody",
        "prepare_pending",
        "ready_to_commit",
        "confirmed",
    ];
    let failed = if let Some(now) = latest.filter(|u| u["action_id"].as_str() == Some(id)) {
        if matches!(now["status"].as_str(), Some(s) if ACTIVE.contains(&s)) {
            return None;
        }
        now.clone()
    } else {
        let failed_path = VfsPath::parse(&format!(
            "/wallets/{wallet}/policy-updates/failed/{id}/status.json"
        ))
        .ok()?;
        serde_json::from_slice::<Value>(&vfs.read(&failed_path).await.ok()?).ok()?
    };
    if allow_expired && is_retryable_policy_status(&failed) {
        forget_policy_ask(path, bytes);
        return None;
    }
    Some(policy_declined_error(path, bytes, wallet, id, &failed))
}

/// A policy change needs the owner's approval, and the write alone reports
/// that as a bare "permission denied". The first write answers with the
/// ceremony link; a repeat of it waits for the owner, as a repeated confirm
/// does, and installs the policy only if they approved.
async fn write_policy(
    vfs: &Vfs,
    wallet: &str,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    cancelled: Cancelled<'_>,
) -> Result<(), WriteError> {
    const WAITING: &str = "awaiting_custody";
    let status_file = format!("wallets/{wallet}/policy-updates/latest/status.json");
    let status_path = VfsPath::parse(&format!("/{status_file}"))
        .map_err(|e| HandlerError::invalid(e.to_string()))?;
    let read_status = |file: String| async move {
        let p = VfsPath::parse(&format!("/{file}")).ok()?;
        serde_json::from_slice::<Value>(&vfs.read(&p).await.ok()?).ok()
    };
    let update =
        || async { serde_json::from_slice::<Value>(&vfs.read(&status_path).await.ok()?).ok() };
    let confirmed_file =
        |id: &str| format!("wallets/{wallet}/policy-updates/confirmed/{id}/status.json");
    let before = update().await;
    if let Some(prev_id) = last_policy_ask(path, bytes) {
        if let Some(err) =
            check_policy_declined(vfs, wallet, path, bytes, &prev_id, before.as_ref(), true).await
        {
            return Err(err);
        }
        if before.as_ref().is_some_and(|now| {
            now["action_id"].as_str() == Some(prev_id.as_str())
                && matches!(
                    now["status"].as_str(),
                    Some("ready_to_commit" | "confirmed")
                )
        }) {
            forget_policy_ask(path, bytes);
        }
    }
    let waiting_before = before
        .filter(|update| update["status"] == WAITING)
        .and_then(|update| update["action_id"].as_str().map(str::to_owned));
    let denied = match vfs.write(path, bytes).await {
        Err(denied @ (HandlerError::PermissionDenied | HandlerError::ApprovalPending(_))) => denied,
        Ok(()) => {
            forget_policy_ask(path, bytes);
            return Ok(());
        }
        Err(err @ HandlerError::Refused(_)) => {
            forget_policy_ask(path, bytes);
            return Err(err.into());
        }
        Err(err) => return Err(err.into()),
    };
    let asked = update().await;
    // The owner approved between the write and this read.
    if asked
        .as_ref()
        .is_some_and(|update| update["status"] == "ready_to_commit")
    {
        forget_policy_ask(path, bytes);
        return Ok(vfs.write(path, bytes).await?);
    }
    let Some(asked) = asked
        .as_ref()
        .filter(|update| update["status"] == WAITING)
        .cloned()
    else {
        if let Some(prev_id) = last_policy_ask(path, bytes)
            && let Some(err) =
                check_policy_declined(vfs, wallet, path, bytes, &prev_id, asked.as_ref(), false)
                    .await
        {
            return Err(err);
        }
        forget_policy_ask(path, bytes);
        return Err(denied.into());
    };
    if let Some(asked_id) = asked["action_id"].as_str()
        && waiting_before.as_deref() == Some(asked_id)
    {
        let deadline = tokio::time::Instant::now() + wait;
        while tokio::time::Instant::now() < deadline && !cancelled() {
            tokio::time::sleep(APPROVAL_POLL).await;
            let Some(now) = update().await else {
                if let Some(err) =
                    check_policy_declined(vfs, wallet, path, bytes, asked_id, None, false).await
                {
                    return Err(err);
                }
                if read_status(confirmed_file(asked_id)).await.is_some() {
                    forget_policy_ask(path, bytes);
                    return Ok(());
                }
                continue;
            };
            if now["action_id"] != asked["action_id"] {
                if let Some(err) =
                    check_policy_declined(vfs, wallet, path, bytes, asked_id, None, false).await
                {
                    return Err(err);
                }
                if read_status(confirmed_file(asked_id)).await.is_some() {
                    forget_policy_ask(path, bytes);
                    return Ok(());
                }
                forget_policy_ask(path, bytes);
                return Err(WriteError::Approval(format!(
                    "permission denied: another policy update replaced this one; read {status_file}"
                )));
            }
            return match now["status"].as_str() {
                // prepare_pending: Broker has not opened the ceremony yet.
                Some(WAITING | "prepare_pending") => continue,
                Some("confirmed") => {
                    forget_policy_ask(path, bytes);
                    Ok(())
                }
                // Approved: the same bytes written again install the policy.
                Some("ready_to_commit") => {
                    forget_policy_ask(path, bytes);
                    Ok(vfs.write(path, bytes).await?)
                }
                _ => Err(policy_declined_error(path, bytes, wallet, asked_id, &now)),
            };
        }
    }
    if let Some(id) = asked["action_id"].as_str() {
        record_policy_ask(path, bytes, id);
    }
    let url = asked["ceremony_url"].as_str().unwrap_or_default();
    Err(WriteError::Approval(format!(
        "permission denied: owner approval required: {url} . Write the same policy again: it waits for their approval, then installs it."
    )))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::Entry;

    /// A wallet whose policy write is refused until the owner approves: the
    /// update's status appears with the first write.
    #[derive(Default)]
    struct PolicyUpdate {
        writes: AtomicUsize,
        approved: std::sync::atomic::AtomicBool,
        declined: std::sync::atomic::AtomicBool,
        decline_on_second_write: std::sync::atomic::AtomicBool,
        installed: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Handler for PolicyUpdate {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if self.writes.load(Ordering::SeqCst) == 0 {
                return Err(HandlerError::not_found(p.to_string_path()));
            }
            let path = p.to_string_path();
            if self.declined.load(Ordering::SeqCst) {
                // In production, a declined policy update moves out of `pending/`
                // (so `latest/status.json` returns NotFound) into `failed/<id>/status.json`.
                if path.ends_with("/policy-updates/failed/a1/status.json") {
                    return Ok(
                        br#"{"status":"failed","state":"failed","action_id":"a1","ceremony_state":"CANCELLED","ceremony_url":null}"#
                            .to_vec(),
                    );
                }
                return Err(HandlerError::not_found(path));
            }
            if !path.ends_with("/policy-updates/latest/status.json") {
                return Err(HandlerError::not_found(path));
            }
            let status = if self.approved.load(Ordering::SeqCst) {
                "ready_to_commit"
            } else {
                "awaiting_custody"
            };
            Ok(format!(
                r#"{{"status":"{status}","action_id":"a1","ceremony_url":"http://localhost/c/policy"}}"#
            )
            .into_bytes())
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 2 && self.decline_on_second_write.load(Ordering::SeqCst) {
                self.declined.store(true, Ordering::SeqCst);
                return Err(HandlerError::Refused(
                    "policy not changed: the update is cancelled (declined, expired, or the policy changed meanwhile); see wallets/dave-decline-race/policy-updates/failed/a1/status.json. Only write the policy again if the owner asks to retry."
                        .into(),
                ));
            }
            if !self.approved.load(Ordering::SeqCst) {
                return Err(HandlerError::PermissionDenied);
            }
            self.installed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Batch `tx-1, tx-2` awaiting the owner, approved: `tx-1` has its
    /// receipt, `tx-2` was broadcast but is not mined yet.
    struct SentBatch;

    #[async_trait::async_trait]
    impl Handler for SentBatch {
        // The broadcast markers are not looked up, so the answer does not
        // wait 5 s for `tx-2`'s receipt.
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments().last().unwrap().as_str() {
                "tx_hash" | "broadcast_attempted.json" => {
                    Err(HandlerError::not_found(p.to_string_path()))
                }
                leaf => Ok(Entry::file(leaf)),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Ok(match p.to_string_path().as_str() {
                "/w/0/confirm-batch" => {
                    br#"{"status":"awaiting_ceremony","action_id":"b1","entries":["base:tx-1","base:tx-2"]}"#.to_vec()
                }
                "/w/0/chains/base/outbox/sent/tx-1/receipt.json" => {
                    br#"{"outcome":"success","tx_hash":"0xaa","block_number":7,"revert_reason":null}"#.to_vec()
                }
                "/w/0/chains/base/outbox/sent/tx-2/tx_hash" => b"0xbb\n".to_vec(),
                "/w/0/chains/base/holdings.json" => br#"{"holdings":[{"chain":"base","display":"1.5 ETH"},{"chain":"arc","display":"9 USDC"},{"chain":"base","display":"20 USDC"}]}"#.to_vec(),
                other => return Err(HandlerError::not_found(other)),
            })
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            Ok(())
        }
    }

    /// A confirm that sends answers with every entry of its batch, so the
    /// caller need not list `sent/` or read the receipts; `cancel` does not.
    #[tokio::test]
    async fn a_confirm_answers_with_what_it_sent() {
        let vfs = Vfs::builder().mount("wallets", Arc::new(SentBatch)).build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-2/confirm").unwrap();
        let wait = Duration::from_secs(50);
        let sent = write(&vfs, &path, b"y\n", wait, &|| false, true).await;
        assert_eq!(
            sent.ok(),
            Some(Written::Sent(
                "tx-1: {\"outcome\":\"success\",\"tx_hash\":\"0xaa\",\"block_number\":7,\"revert_reason\":null}\n\
                 tx-2: broadcast tx 0xbb; receipt not recorded yet: wallets/w/0/chains/base/outbox/sent/tx-2/receipt.json\n\
                 base balances now: 1.5 ETH, 20 USDC"
                    .into()
            ))
        );
        let cancelled = write(&vfs, &path, b"cancel", wait, &|| false, true).await;
        assert_eq!(cancelled.ok(), Some(Written::Done));
        let mounted = write(&vfs, &path, b"y", wait, &|| false, false).await;
        assert_eq!(mounted.ok(), Some(Written::Done));
    }

    /// A balance is shown with what the confirm changed, so a swap's output
    /// is not mistaken for the whole balance; one spent to zero still shows.
    #[test]
    fn balances_show_what_the_confirm_changed() {
        let h = |symbol: &str, decimals: u8, raw: &str, display: &str| serde_json::json!({"asset": symbol, "symbol": symbol, "decimals": decimals, "raw": raw, "display": display});
        let before = [
            h("ETH", 18, "2000000000000000000", "2 ETH"),
            h("USDC", 6, "50000000000", "50000 USDC"),
            h("WETH", 18, "1", "0.000000000000000001 WETH"),
        ];
        let after = [
            h("ETH", 18, "1500000000000000000", "1.5 ETH"),
            h("USDC", 6, "51144033300", "51144.0333 USDC"),
            h("WETH", 18, "1", "0.000000000000000001 WETH"),
            h("DAI", 18, "1000000000000000000", "1 DAI"),
        ];
        let snap = |items: &[Value], incomplete| HoldingsSnapshot {
            items: items.to_vec(),
            incomplete,
            error: None,
        };
        assert_eq!(
            changes(&snap(&before, false), &snap(&after, false)),
            "1.5 ETH (-0.5), 51144.0333 USDC (+1144.0333), 0.000000000000000001 WETH, 1 DAI (+1)"
        );
        assert_eq!(
            changes(&snap(&after[..2], false), &snap(&after[..1], false)),
            "1.5 ETH, 0 USDC (-51144.0333)"
        );
        // An incomplete post-send snapshot (timeout/error) must not report unread tokens as losses.
        assert_eq!(
            changes(&snap(&after[..2], false), &snap(&after[..1], true)),
            "1.5 ETH"
        );
        // An incomplete pre-send snapshot must not report unread tokens as gains.
        assert_eq!(
            changes(&snap(&after[..1], true), &snap(&after[..2], false)),
            "1.5 ETH, 51144.0333 USDC"
        );
    }

    /// A pending Solana entry: the first confirm prepares the owner's
    /// ceremony, and Bloom itself sends the entry once they approve.
    #[derive(Default)]
    struct SendsOnApproval(AtomicUsize);

    #[async_trait::async_trait]
    impl Handler for SendsOnApproval {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if self.0.load(Ordering::SeqCst) == 0 {
                return Err(HandlerError::not_found(p.to_string_path()));
            }
            Ok(br#"{"approval_id":"a1","state":"awaiting_ceremony","ceremony_url":"http://localhost/c/sol","sends_on_approval":true}"#.to_vec())
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(HandlerError::ApprovalPending(
                "wallets/w/0/chains/sol/outbox/pending/tx-1/approval_challenge.json".into(),
            ))
        }
    }

    /// The link for a transfer Bloom sends on approval says so, instead of
    /// asking for a second confirm as the only way to send.
    #[tokio::test]
    async fn a_solana_confirm_says_bloom_sends_on_approval() {
        let vfs = Vfs::builder()
            .mount("wallets", Arc::new(SendsOnApproval::default()))
            .build();
        let path = VfsPath::parse("/wallets/w/0/chains/sol/outbox/pending/tx-1/confirm").unwrap();
        let Err(WriteError::Approval(message)) =
            write(&vfs, &path, b"y", Duration::from_secs(50), &|| false, true).await
        else {
            panic!("the first confirm must report the approval link");
        };
        assert!(
            message.contains("http://localhost/c/sol")
                && message.contains("Bloom signs and sends it the moment they approve"),
            "{message}"
        );
    }

    /// Both entries were broadcast and neither is mined, so each receipt
    /// read would wait 5 s. The report ends at its deadline instead.
    struct Unmined;

    #[async_trait::async_trait]
    impl Handler for Unmined {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments().last().unwrap().as_str() {
                "tx_hash" => Ok(Entry::file("tx_hash")),
                _ => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match p.segments().last().unwrap().as_str() {
                "tx_hash" => Ok(b"0xbb\n".to_vec()),
                _ => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_sent_report_stops_waiting_at_its_deadline() {
        let vfs = Vfs::builder().mount("wallets", Arc::new(Unmined)).build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap();
        let entries = ["base:tx-1".to_owned(), "base:tx-2".to_owned()];
        let started = tokio::time::Instant::now();
        let deadline = started + APPROVAL_POLL * 2;
        let report = sent_report(
            &vfs,
            &path,
            &entries,
            "base",
            HoldingsSnapshot::unavailable(),
            deadline,
        )
        .await
        .unwrap();
        assert!(
            started.elapsed() < APPROVAL_POLL * 4,
            "{:?}",
            started.elapsed()
        );
        assert!(report.contains("tx-1: broadcast tx 0xbb"), "{report}");
        assert!(report.contains("tx-2: broadcast tx 0xbb"), "{report}");
    }

    /// A Solana entry in `sent/` has no `tx_hash`: its signature is in
    /// `broadcast_attempted.json`, and the reconciler writes the receipt later.
    struct SolanaUnmined;

    #[async_trait::async_trait]
    impl Handler for SolanaUnmined {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            match p.segments().last().unwrap().as_str() {
                "broadcast_attempted.json" => Ok(Entry::file("broadcast_attempted.json")),
                _ => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            match p.segments().last().unwrap().as_str() {
                "broadcast_attempted.json" => Ok(br#"{"signature":"5sig"}"#.to_vec()),
                _ => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_sent_solana_entry_is_reported_by_its_signature() {
        let vfs = Vfs::builder()
            .mount("wallets", Arc::new(SolanaUnmined))
            .build();
        let path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let entries = ["solana:tx-1".to_owned()];
        let deadline = tokio::time::Instant::now() + APPROVAL_POLL * 2;
        let report = sent_report(
            &vfs,
            &path,
            &entries,
            "solana",
            HoldingsSnapshot::unavailable(),
            deadline,
        )
        .await
        .unwrap();
        assert!(
            report.starts_with("tx-1: broadcast tx 5sig; receipt not recorded yet"),
            "{report}"
        );
        let receipt =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/sent/tx-1/receipt.json").unwrap();
        let absent = HandlerError::not_found(receipt.to_string_path());
        assert!(receipt_is_due(&vfs, &receipt, &absent).await);
    }

    /// An entry in `sent/` with the given files, keyed by leaf name; a
    /// confirm of the pending entry is refused because it is no longer there.
    struct SentEntry(Vec<(&'static str, &'static [u8])>);

    #[async_trait::async_trait]
    impl Handler for SentEntry {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            let segments = p.segments();
            let leaf = segments.last().unwrap().as_str();
            if segments.contains(&"sent".to_owned()) && leaf == "tx-1" {
                return Ok(Entry::dir("tx-1"));
            }
            match self.0.iter().find(|(name, _)| *name == leaf) {
                Some(_) if segments.contains(&"sent".to_owned()) => Ok(Entry::file(leaf)),
                _ => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            let leaf = p.segments().last().unwrap().as_str();
            match self.0.iter().find(|(name, _)| *name == leaf) {
                Some((_, body)) => Ok(body.to_vec()),
                None => Err(HandlerError::not_found(p.to_string_path())),
            }
        }
        async fn write(&self, p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            Err(HandlerError::not_found(p.to_string_path()))
        }
    }

    const EVM_ATTEMPT: &[u8] = br#"{"schema":"bloom.broadcast_attempted.v1","tx_hash":"0xbb"}"#;
    const SOLANA_ATTEMPT: &[u8] =
        br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"5sig"}"#;

    async fn sent_elsewhere_with(chain: &str, files: Vec<(&'static str, &'static [u8])>) -> bool {
        let vfs = Vfs::builder()
            .mount("wallets", Arc::new(SentEntry(files)))
            .build();
        let path = VfsPath::parse(&format!(
            "/wallets/w/0/chains/{chain}/outbox/pending/tx-1/confirm"
        ))
        .unwrap();
        sent_elsewhere(&vfs, &path).await == SentElsewhere::Sent
    }

    /// An EVM entry has a `broadcast_attempted.json` too, but never a
    /// Solana submission marker: reaching `sent/` is its send.
    #[tokio::test]
    async fn an_evm_entry_in_sent_was_sent() {
        assert!(
            sent_elsewhere_with(
                "base",
                vec![
                    ("tx_hash", b"0xbb"),
                    ("broadcast_attempted.json", EVM_ATTEMPT)
                ]
            )
            .await
        );
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SentEntry(vec![
                    ("tx_hash", b"0xbb"),
                    ("broadcast_attempted.json", EVM_ATTEMPT),
                ])),
            )
            .build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap();
        assert!(write_or_sent(&vfs, &path, b"y").await.is_ok());
    }

    /// A Solana entry moves to `sent/` before it is simulated and submitted,
    /// so only the submission marker or a receipt says it was sent.
    #[tokio::test]
    async fn a_solana_entry_in_sent_was_sent_only_once_submitted() {
        assert!(
            !sent_elsewhere_with("solana", vec![("broadcast_attempted.json", SOLANA_ATTEMPT)])
                .await
        );
        assert!(
            !sent_elsewhere_with(
                "solana",
                vec![
                    ("broadcast_attempted.json", SOLANA_ATTEMPT),
                    ("broadcast_error.json", br#"{"submitted":false}"#),
                ]
            )
            .await
        );
        assert!(
            sent_elsewhere_with(
                "solana",
                vec![
                    ("broadcast_attempted.json", SOLANA_ATTEMPT),
                    ("submitted.json", br#"{"signature":"5sig"}"#),
                ]
            )
            .await
        );
        assert!(
            sent_elsewhere_with(
                "solana",
                vec![
                    ("broadcast_attempted.json", SOLANA_ATTEMPT),
                    ("receipt.json", br#"{"outcome":"success"}"#),
                ]
            )
            .await
        );
        // Marked unresolved by the reconciler: not known to be a send.
        assert!(
            !sent_elsewhere_with(
                "solana",
                vec![
                    ("broadcast_attempted.json", SOLANA_ATTEMPT),
                    ("submitted.json", br#"{"signature":"5sig"}"#),
                    ("unresolved.md", b"Unresolved"),
                ]
            )
            .await
        );
        // A receipt is final: one that failed on chain is not a send, even
        // though the RPC accepted the transaction.
        assert!(
            !sent_elsewhere_with(
                "solana",
                vec![
                    ("broadcast_attempted.json", SOLANA_ATTEMPT),
                    ("submitted.json", br#"{"signature":"5sig"}"#),
                    ("receipt.json", br#"{"outcome":"failed"}"#),
                ]
            )
            .await
        );
        // An attempt file that cannot be parsed is not taken as a send.
        assert!(
            !sent_elsewhere_with("solana", vec![("broadcast_attempted.json", b"{not json")]).await
        );
        // A sent entry with no attempt marker at all is sent, as before.
        assert!(sent_elsewhere_with("base", Vec::new()).await);
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SentEntry(vec![(
                    "broadcast_attempted.json",
                    SOLANA_ATTEMPT,
                )])),
            )
            .build();
        let path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        assert!(write_or_sent(&vfs, &path, b"y").await.is_err());
    }

    /// `send.tx` stages one entry and asks the owner.
    struct Staging;

    #[async_trait::async_trait]
    impl Handler for Staging {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            Ok(match p.to_string_path().as_str() {
                "/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json" => {
                    br#"{"ceremony_url":"http://localhost/c/1"}"#.to_vec()
                }
                "/w/0/chains/base/outbox/pending/tx-1/plan.md" => {
                    // Signing details the reply leaves out (PLAN_DETAIL) around the line it keeps.
                    b"# Staged tx tx-1\n\nFrom: 0xowner\nTo: 0xabc\nNonce: 1\nGas: limit=1\nData: (none)\n\n## Confirm\nWrite y\n".to_vec()
                }
                other => return Err(HandlerError::not_found(other)),
            })
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            Err(HandlerError::ApprovalPending(
                "wallets/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json".into(),
            ))
        }
    }

    /// Answers each write in turn: an action id asks for approval, "" sends,
    /// "retired" is Polymarket's retired hint and "fail" any other error.
    /// Past the end it repeats the last answer.
    #[derive(Default)]
    struct PendingPetal {
        writes: std::sync::atomic::AtomicUsize,
        answers: Vec<&'static str>,
    }

    #[async_trait::async_trait]
    impl Handler for PendingPetal {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            let n = self
                .writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(match self.answers[n.min(self.answers.len() - 1)] {
                "" => return Ok(()),
                "retired" => HandlerError::Invalid(
                    "host rejected the stored approval hint; it was retired, retry the exact write"
                        .into(),
                ),
                "fail" => HandlerError::Backend("rpc timeout".into()),
                id if n.is_multiple_of(2) => HandlerError::Denied(format!(
                    r#"approval required for exchange: {{"action_id":"{id}","expires_ms":9}}"#
                )),
                id => HandlerError::Invalid(format!(
                    "Sealed Approval required for action {id}; open the owner-visible Bloom \
                     status, approve it, then retry the exact write"
                )),
            })
        }
    }

    /// Bloom's approval records, mounted at `petal-signing-requests` and
    /// `wallets`: each read of an id gives its next status (then the last).
    /// Ids starting `p` are policy updates; `k` has no record.
    #[derive(Default)]
    struct Approvals(std::sync::Mutex<std::collections::HashMap<&'static str, Vec<&'static str>>>);

    #[async_trait::async_trait]
    impl Handler for Approvals {
        async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
            Ok(Entry::file(p.segments().last().unwrap()))
        }
        async fn list(&self, _p: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
            Ok(vec![Entry::dir("main")])
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            let id = match p.segments() {
                [file] if !file.starts_with('p') => file.trim_end_matches(".json"),
                [_, _, state, id, _] if state == "pending" && id.starts_with('p') => id,
                _ => return Err(HandlerError::not_found(p.to_string_path())),
            };
            let mut statuses = self.0.lock().unwrap();
            let Some(seq) = statuses.get_mut(id) else {
                return Err(HandlerError::not_found(p.to_string_path()));
            };
            let status = if seq.len() > 1 { seq.remove(0) } else { seq[0] };
            Ok(serde_json::to_vec(&serde_json::json!({
                "status": status,
                "ceremony_url": format!("http://localhost/c/{id}"),
            }))
            .unwrap())
        }
    }

    /// A Petal write the owner must approve answers at once with the link, so
    /// the caller can tell the owner. The same write again waits while Bloom
    /// reports that approval live, without writing, then writes once.
    #[tokio::test]
    async fn a_petal_write_waits_for_the_owner() {
        let path =
            VfsPath::parse("/petals/hyperliquid/mainnet/exchange/main/0/order.json").unwrap();
        let setup = |answers: &[&'static str], statuses: &[(&'static str, &'static str)]| {
            let petal = Arc::new(PendingPetal {
                answers: answers.to_vec(),
                ..Default::default()
            });
            let approvals = Arc::new(Approvals::default());
            for (id, seq) in statuses {
                approvals
                    .0
                    .lock()
                    .unwrap()
                    .insert(id, seq.split(',').collect());
            }
            let vfs = Vfs::builder()
                .mount("petals", petal.clone())
                .mount("petal-signing-requests", approvals.clone())
                .mount("wallets", approvals)
                .build();
            (vfs, petal)
        };
        let wait = Duration::from_secs(10);
        let ask = |vfs: &Vfs, body: &'static [u8]| {
            let (vfs, path) = (vfs.clone(), path.clone());
            async move { write(&vfs, &path, body, wait, &|| false, true).await }
        };
        let asks_at_once = |vfs: &Vfs, body: &'static [u8], says: &'static str| {
            let (vfs, path) = (vfs.clone(), path.clone());
            async move {
                let started = tokio::time::Instant::now();
                let Err(WriteError::Approval(message)) =
                    write(&vfs, &path, body, wait, &|| false, true).await
                else {
                    panic!("an unapproved Petal write must return an approval error");
                };
                assert!(started.elapsed() < BATCH_APPROVAL_POLL, "{message}");
                assert!(message.contains(says), "{message}");
                message
            }
        };
        let waits = "Tell the owner, then write the same body again: it waits";

        // The repeat polls the approval without writing, then writes once.
        let (vfs, petal) = setup(
            &["a1", "a1", ""],
            &[(
                "a1",
                "awaiting_owner_approval,awaiting_owner_approval,awaiting_owner_approval,approved_retry_required",
            )],
        );
        asks_at_once(&vfs, b"1", "Owner approval link: http://localhost/c/a1").await;
        assert!(matches!(ask(&vfs, b"1").await, Ok(Written::Sent(_))));
        assert_eq!(petal.writes.load(std::sync::atomic::Ordering::SeqCst), 3);

        // A decline is reported, and the next write asks again at once.
        let (vfs, _) = setup(
            &["a2"],
            &[(
                "a2",
                "awaiting_owner_approval,awaiting_owner_approval,cancelled",
            )],
        );
        asks_at_once(&vfs, b"2", waits).await;
        let Err(WriteError::Approval(declined)) = ask(&vfs, b"2").await else {
            panic!("a declined Petal approval must be reported");
        };
        assert!(
            declined.contains("is cancelled: the owner declined"),
            "{declined}"
        );
        asks_at_once(&vfs, b"2", "Tell the owner").await;

        // Polymarket's first use: once the policy update is approved, the
        // retired hint is written past and the action's own approval asked for.
        let (vfs, _) = setup(
            &["p1", "p1", "retired", "r1"],
            &[
                ("p1", "awaiting_custody,awaiting_custody,ready_to_commit"),
                ("r1", "awaiting_owner_approval"),
            ],
        );
        asks_at_once(&vfs, b"3", "http://localhost/c/p1").await;
        let Err(WriteError::Approval(message)) = ask(&vfs, b"3").await else {
            panic!("the action's own approval must be asked for");
        };
        assert!(
            message.contains("action r1") && message.contains("http://localhost/c/r1"),
            "{message}"
        );

        // Any other answer after approval ends the wait with that answer.
        let (vfs, _) = setup(
            &["a3", "a3", "fail"],
            &[(
                "a3",
                "awaiting_owner_approval,awaiting_owner_approval,approved_retry_required",
            )],
        );
        asks_at_once(&vfs, b"4", waits).await;
        let Err(WriteError::Handler(HandlerError::Backend(_))) = ask(&vfs, b"4").await else {
            panic!("another refusal is returned as it is");
        };

        // Sent on the repeat's first write: the same action later asks again.
        let (vfs, _) = setup(&["a4", "", "a4"], &[("a4", "awaiting_owner_approval")]);
        asks_at_once(&vfs, b"5", waits).await;
        assert_eq!(ask(&vfs, b"5").await.ok(), Some(Written::Done));
        asks_at_once(&vfs, b"5", waits).await;

        // An action Bloom cannot report live never waits.
        let (vfs, _) = setup(&["k1"], &[]);
        asks_at_once(&vfs, b"6", "once they approve").await;
        asks_at_once(&vfs, b"6", "once they approve").await;

        // Not approved before the wait ends.
        let (vfs, _) = setup(&["a5"], &[("a5", "awaiting_owner_approval")]);
        asks_at_once(&vfs, b"7", waits).await;
        let Err(WriteError::Approval(message)) =
            write(&vfs, &path, b"7", Duration::ZERO, &|| false, true).await
        else {
            panic!("an unapproved Petal write must say it waits");
        };
        assert!(message.contains("has not approved it yet"), "{message}");

        // A mount keeps the Petal's error and records nothing.
        let (vfs, _) = setup(&["a6", ""], &[("a6", "awaiting_owner_approval")]);
        let Err(WriteError::Handler(HandlerError::Denied(_))) =
            write(&vfs, &path, b"8", wait, &|| false, false).await
        else {
            panic!("a mount must get the Petal's own error");
        };
        assert_eq!(
            write(&vfs, &path, b"8", wait, &|| false, false).await.ok(),
            Some(Written::Done)
        );

        let action = |error| petal_pending_action(&error);
        assert_eq!(
            action(HandlerError::Backend(
                "APPROVAL_PENDING action_id=act_1 ceremony_url=http://localhost/c/1".into()
            )),
            Some("act_1".into())
        );
        assert_eq!(
            action(HandlerError::Backend(
                "APPROVAL_PENDING action_id=\"act_quoted\" ceremony_url=http://localhost/c/1"
                    .into()
            )),
            Some("act_quoted".into())
        );
        assert_eq!(
            action(HandlerError::Denied(
                "review the Relay route and required minimum output, approve it, then retry the exact write: {\"action_id\":\"act_2\"}".into()
            )),
            Some("act_2".into())
        );
        // Hyperliquid's agent key and Pump.fun's key name an operation.
        assert_eq!(
            action(HandlerError::Denied(
                r#"approval required for derive_agent_key: {"operation_id":"op-3","scope_digest":"d","session":"s"}"#.into()
            )),
            Some("op-3".into())
        );
        // Polymarket's signing denial and retired hint name no action: not a wait.
        for refusal in [
            "signing denied: the owner may have rejected the ceremony, the Broker may be \
             unavailable, or an earlier attempt signed but failed afterwards and its \
             single-use approval is spent (wait up to 5 minutes, then retry the exact write)",
            "host rejected the stored approval hint; it was retired, retry the exact write",
        ] {
            assert_eq!(action(HandlerError::Invalid(refusal.into())), None);
        }
        assert_eq!(action(HandlerError::Backend("rpc timeout".into())), None);
    }

    /// Staging answers with the plan and the link instead of an error, so the
    /// caller confirms next without reading the plan; a mount still gets the
    /// refusal it reports.
    #[tokio::test]
    async fn staging_answers_with_the_plan_and_the_link() {
        let vfs = Vfs::builder().mount("wallets", Arc::new(Staging)).build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/send.tx").unwrap();
        let wait = Duration::from_secs(50);
        let staged = write(&vfs, &path, b"send 1 ETH to 0xabc", wait, &|| false, true).await;
        // Nothing is signed: never reported as sent.
        assert_eq!(
            staged.ok(),
            Some(Written::ApprovalPending {
                id: "tx-1".into(),
                ceremony_url: "http://localhost/c/1".into(),
                text: "# Staged tx tx-1\n\nTo: 0xabc\n\nStaged; owner approval: http://localhost/c/1 . \
                 Write y to wallets/w/0/chains/base/outbox/pending/tx-1/confirm: it waits for their approval, then sends."
                    .into(),
            })
        );
        let mounted = write(&vfs, &path, b"send 1 ETH to 0xabc", wait, &|| false, false).await;
        assert!(matches!(mounted, Err(WriteError::Approval(_))));
    }

    /// `new.tx` stages without asking; it answers with the plan and the
    /// next step, so the caller does not search `latest/` for a link.
    #[tokio::test]
    async fn staging_only_answers_with_the_plan_and_the_next_step() {
        struct Staged;
        #[async_trait::async_trait]
        impl Handler for Staged {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/latest" => {
                        Ok(Entry::symlink("latest", "pending/tx-1"))
                    }
                    _ => Ok(Entry::file(p.segments().last().unwrap())),
                }
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-1/plan.md" => {
                        // A call's calldata line stays in the reply.
                        Ok(b"# Staged tx tx-1\n\nTo: 0xabc\nData: 4 bytes\n\n## Confirm\nWrite y\n".to_vec())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Ok(())
            }
        }
        let vfs = Vfs::builder().mount("wallets", Arc::new(Staged)).build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/new.tx").unwrap();
        let wait = Duration::from_secs(50);
        let staged = write(&vfs, &path, b"send 1 ETH to 0xabc", wait, &|| false, true).await;
        assert_eq!(
            staged.ok(),
            Some(Written::Staged(
                "# Staged tx tx-1\n\nTo: 0xabc\nData: 4 bytes\n\nStaged, not yet asked. Write y to \
                 wallets/w/0/chains/base/outbox/pending/tx-1/confirm: it answers with the owner's approval link."
                    .into()
            ))
        );
        let mounted = write(&vfs, &path, b"send 1 ETH to 0xabc", wait, &|| false, false).await;
        assert_eq!(mounted.ok(), Some(Written::Done));
    }

    /// Each `new.tx` write stages `tx-<n>` and moves `latest` to it. The
    /// first read after the first write waits until `resume`.
    #[derive(Default)]
    struct Restaged {
        staged: AtomicUsize,
        paused: std::sync::atomic::AtomicBool,
        reading: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl Handler for Restaged {
        async fn lookup(&self, _p: &VfsPath) -> Result<Entry, HandlerError> {
            let latest = format!("pending/tx-{}", self.staged.load(Ordering::SeqCst));
            Ok(Entry::symlink("latest", &latest))
        }
        async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
            if !self.paused.swap(true, Ordering::SeqCst) {
                self.reading.notify_one();
                self.resume.notified().await;
            }
            let id = match p.segments() {
                [.., state, id, _] if state == "pending" => id.clone(),
                _ => format!("tx-{}", self.staged.load(Ordering::SeqCst)),
            };
            Ok(format!("# Staged tx {id}\n\n## Confirm\nWrite y\n").into_bytes())
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            self.staged.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A `new.tx` reply names the entry its own write staged, even when
    /// another writer stages after it and moves `latest`.
    #[tokio::test]
    async fn a_staging_reply_names_its_own_entry() {
        let wallet = Arc::new(Restaged::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/new.tx").unwrap();
        let wait = Duration::from_secs(50);
        let first = tokio::spawn({
            let (vfs, path) = (vfs.clone(), path.clone());
            async move {
                write(&vfs, &path, b"send", wait, &|| false, true)
                    .await
                    .ok()
            }
        });
        wallet.reading.notified().await;
        let second = write(&vfs, &path, b"send", wait, &|| false, true).await;
        wallet.resume.notify_one();
        let reply = |id: &str| {
            Some(Written::Staged(format!(
                "# Staged tx {id}\n\nStaged, not yet asked. Write y to wallets/w/0/chains/base/outbox/pending/{id}/confirm: \
                 it answers with the owner's approval link."
            )))
        };
        assert_eq!(second.ok(), reply("tx-2"));
        assert_eq!(first.await.unwrap(), reply("tx-1"));
    }

    /// Two tokens with one symbol are told apart by their contract.
    #[test]
    fn same_symbol_tokens_keep_their_own_balances() {
        let h = |address: &str, raw: &str, display: &str| serde_json::json!({"asset": "erc20", "address": address, "symbol": "USDC", "decimals": 6, "raw": raw, "display": display});
        let before = [h("0xA", "1000000", "1 USDC"), h("0xB", "5000000", "5 USDC")];
        let after = [h("0xA", "3000000", "3 USDC"), h("0xB", "5000000", "5 USDC")];
        let snap = |items: &[Value]| HoldingsSnapshot {
            items: items.to_vec(),
            incomplete: false,
            error: None,
        };
        assert_eq!(
            changes(&snap(&before), &snap(&after)),
            "3 USDC (+2), 5 USDC"
        );
        assert_eq!(
            changes(&snap(&before), &snap(&after[..1])),
            "3 USDC (+2), 0 USDC (-5)"
        );
    }

    /// The first policy write answers with the link at once; the repeat
    /// waits for the owner and installs the policy. MCP callers get this
    /// too, not only `bloom vfs write`.
    #[tokio::test]
    async fn a_repeated_policy_write_waits_for_the_owner() {
        let wallet = Arc::new(PolicyUpdate::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path = VfsPath::parse("/wallets/alice/policy.json").unwrap();
        let wait = Duration::from_secs(50);

        let started = tokio::time::Instant::now();
        let Err(WriteError::Approval(first)) =
            write(&vfs, &path, b"{}", wait, &|| false, true).await
        else {
            panic!("the first write is refused with the link");
        };
        assert!(first.contains("http://localhost/c/policy"), "{first}");
        assert!(started.elapsed() < APPROVAL_POLL);

        let owner = wallet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            owner.approved.store(true, Ordering::SeqCst);
        });
        assert!(
            write(&vfs, &path, b"{}", wait, &|| false, true)
                .await
                .is_ok()
        );
        assert!(started.elapsed() >= APPROVAL_POLL);
        assert_eq!(wallet.installed.load(Ordering::SeqCst), 1);
    }
    /// `latest/confirm` is not resolved inside `owner_wait` (IPC follows the
    /// link once so a mid-wait failure never redirects to another entry), and
    /// an incomplete post-send holdings snapshot notes unread tokens.
    #[tokio::test]
    async fn latest_confirm_not_resolved_in_owner_wait_and_incomplete_balances_noted() {
        let latest = VfsPath::parse("/wallets/w/0/chains/base/outbox/latest/confirm").unwrap();
        assert!(!may_wait(&latest));

        struct PartialHoldingsOutbox {
            reads: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl Handler for PartialHoldingsOutbox {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-7/approval_challenge.json" => Ok(
                        br#"{"approval_id":"ap-7","state":"unknown","ceremony_url":"http://localhost/c/7"}"#
                            .to_vec(),
                    ),
                    "/w/0/chains/base/outbox/sent/tx-7/receipt.json" => {
                        Ok(br#"{"status":"0x1"}"#.to_vec())
                    }
                    "/w/0/chains/base/holdings.json" => {
                        let n = self.reads.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            Ok(br#"{"holdings":[{"chain":"base","asset":"erc20","address":"0xA","symbol":"USDC","decimals":6,"raw":"2000000","display":"2 USDC"}],"errors":{}}"#.to_vec())
                        } else {
                            Ok(br#"{"holdings":[{"chain":"base","asset":"erc20","address":"0xA","symbol":"USDC","decimals":6,"raw":"1000000","display":"1 USDC"}],"errors":{"base":"RPC timeout"}}"#.to_vec())
                        }
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Ok(())
            }
        }

        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-7/confirm").unwrap();
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(PartialHoldingsOutbox {
                    reads: AtomicUsize::new(0),
                }),
            )
            .build();
        let Ok(Written::Sent(report)) =
            write(&vfs, &path, b"y", Duration::from_secs(5), &|| false, true).await
        else {
            panic!("expected sent report");
        };
        assert!(report.contains("tx-7:"), "{report}");
        assert!(report.contains("1 USDC (-1)"), "{report}");
        assert!(report.contains("(RPC timeout)"), "{report}");

        // When the pre-send holdings snapshot times out / is unavailable, the
        // report flags that pre-send balances were unavailable instead of
        // silently omitting deltas.
        struct SlowBeforeOutbox {
            reads: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl Handler for SlowBeforeOutbox {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-8/approval_challenge.json" => Ok(
                        br#"{"approval_id":"ap-8","state":"unknown","ceremony_url":"http://localhost/c/8"}"#
                            .to_vec(),
                    ),
                    "/w/0/chains/base/outbox/sent/tx-8/receipt.json" => {
                        Ok(br#"{"status":"0x1"}"#.to_vec())
                    }
                    "/w/0/chains/base/holdings.json" => {
                        let n = self.reads.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            tokio::time::sleep(BEFORE_HOLDINGS_TIMEOUT + Duration::from_millis(200))
                                .await;
                            Ok(br#"{"holdings":[],"errors":{}}"#.to_vec())
                        } else {
                            Ok(br#"{"holdings":[{"chain":"base","asset":"erc20","address":"0xA","symbol":"USDC","decimals":6,"raw":"1000000","display":"1 USDC"}],"errors":{}}"#.to_vec())
                        }
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Ok(())
            }
        }
        let path8 = VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-8/confirm").unwrap();
        let vfs8 = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SlowBeforeOutbox {
                    reads: AtomicUsize::new(0),
                }),
            )
            .build();
        let started = tokio::time::Instant::now();
        let Ok(Written::Sent(report8)) =
            write(&vfs8, &path8, b"y", Duration::from_secs(5), &|| false, true).await
        else {
            panic!("expected sent report");
        };
        assert!(
            started.elapsed() >= BEFORE_HOLDINGS_TIMEOUT,
            "should wait for the pre-send snapshot cap"
        );
        assert!(
            started.elapsed() < BEFORE_HOLDINGS_TIMEOUT + Duration::from_millis(1500),
            "pre-send snapshot cap should bound slow reads"
        );
        assert!(report8.contains("1 USDC"), "{report8}");
        assert!(
            report8.contains("(pre-send balances unavailable)"),
            "{report8}"
        );
    }

    /// `send.tx` opens the loopback approval page and returns the live link in
    /// the same answer; the follow-up `confirm` waits for approval and sends
    /// without re-opening the browser.
    #[tokio::test]
    async fn send_tx_opens_loopback_browser_and_returns_link_for_confirm_wait() {
        struct AutoOpenOutbox {
            approved: std::sync::atomic::AtomicBool,
            sent: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for AutoOpenOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                if path.to_string_path().ends_with("/sent/tx-1") && self.sent.load(Ordering::SeqCst)
                {
                    return Ok(Entry::dir("tx-1"));
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }

            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json" => {
                        let state = if self.approved.load(Ordering::SeqCst) {
                            "active"
                        } else {
                            "awaiting_ceremony"
                        };
                        Ok(serde_json::to_vec(&serde_json::json!({
                            "schema": "bloom.solana-approval-challenge/1",
                            "approval_id": "ap-1",
                            "ceremony_url": "http://127.0.0.1:18734/ceremony/abc",
                            "state": state,
                        }))
                        .unwrap())
                    }
                    "/w/0/chains/solana/outbox/sent/tx-1/receipt.json"
                        if self.sent.load(Ordering::SeqCst) =>
                    {
                        Ok(br#"{"signature":"sig-1","status":"finalized"}"#.to_vec())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }

            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/send.tx" => Err(HandlerError::ApprovalPending(
                        "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                            .into(),
                    )),
                    "/w/0/chains/solana/outbox/pending/tx-1/confirm" => {
                        if self.approved.load(Ordering::SeqCst) {
                            self.sent.store(true, Ordering::SeqCst);
                            Ok(())
                        } else {
                            Err(HandlerError::ApprovalPending(
                                "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                                    .into(),
                            ))
                        }
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(AutoOpenOutbox {
            approved: std::sync::atomic::AtomicBool::new(false),
            sent: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let send_path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let opened = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let opener_ref = opened.clone();
        let opener: BrowserOpener = Arc::new(move |url: &str| {
            opener_ref.lock().unwrap().push(url.to_owned());
            true
        });

        let started = tokio::time::Instant::now();
        let Ok(Written::ApprovalPending {
            id, ceremony_url, ..
        }) = write_with_opener(
            &vfs,
            &send_path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("send.tx must return ApprovalPending immediately with the live link");
        };
        assert_eq!(id, "tx-1");
        assert_eq!(ceremony_url, "http://127.0.0.1:18734/ceremony/abc");
        assert!(started.elapsed() < APPROVAL_POLL);
        assert_eq!(
            opened.lock().unwrap().as_slice(),
            &["http://127.0.0.1:18734/ceremony/abc"]
        );

        let owner = outbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            owner.approved.store(true, Ordering::SeqCst);
        });
        let confirm_path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let Ok(Written::Sent(report)) = write_with_opener(
            &vfs,
            &confirm_path,
            b"y",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("follow-up confirm must wait and broadcast once approved");
        };

        assert_eq!(
            opened.lock().unwrap().len(),
            1,
            "confirm must not re-open the same approval_id"
        );
        assert!(outbox.sent.load(Ordering::SeqCst));
        assert!(report.contains("sig-1"), "{report}");
    }

    #[tokio::test]
    async fn hosted_https_ceremony_link_is_never_auto_opened() {
        struct HostedOutbox {
            staged: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for HostedOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                Err(HandlerError::not_found(path.to_string_path()))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if path.to_string_path()
                    == "/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                    && self.staged.load(Ordering::SeqCst)
                {
                    return Ok(serde_json::to_vec(&serde_json::json!({
                        "schema": "bloom.solana-approval-challenge/1",
                        "approval_id": "ap-hosted",
                        "ceremony_url": "https://ceremony.bloom.example/c/one-time-token",
                        "state": "awaiting_ceremony",
                    }))
                    .unwrap());
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/send.tx"
                    | "/w/0/chains/solana/outbox/pending/tx-1/confirm" => {
                        self.staged.store(true, Ordering::SeqCst);
                        Err(HandlerError::ApprovalPending(
                            "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                                .into(),
                        ))
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let opened = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let opener_ref = opened.clone();
        let opener: BrowserOpener = Arc::new(move |url: &str| {
            opener_ref.lock().unwrap().push(url.to_owned());
            true
        });

        // 1) send.tx must NOT open an https:// hosted link and must return it.
        let outbox = Arc::new(HostedOutbox {
            staged: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox).build();
        let send_path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let Ok(Written::ApprovalPending { ceremony_url, .. }) = write_with_opener(
            &vfs,
            &send_path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("send.tx must return ApprovalPending for hosted link");
        };
        assert_eq!(
            ceremony_url,
            "https://ceremony.bloom.example/c/one-time-token"
        );
        assert!(opened.lock().unwrap().is_empty());

        // 2) First confirm must NOT open an https:// hosted link and must return it at once.
        let outbox = Arc::new(HostedOutbox {
            staged: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox).build();
        let confirm_path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let started = tokio::time::Instant::now();
        let Err(WriteError::Approval(msg)) = write_with_opener(
            &vfs,
            &confirm_path,
            b"y",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("first confirm with hosted link must return Approval error immediately");
        };
        assert!(started.elapsed() < APPROVAL_POLL);
        assert!(
            msg.contains("https://ceremony.bloom.example/c/one-time-token"),
            "{msg}"
        );
        assert!(opened.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn evm_first_confirm_opens_loopback_browser_and_returns_link_immediately() {
        struct EvmFirstConfirmOutbox {
            challenged: std::sync::atomic::AtomicBool,
            approved: std::sync::atomic::AtomicBool,
            sent: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for EvmFirstConfirmOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                if self.sent.load(Ordering::SeqCst) {
                    match path.to_string_path().as_str() {
                        "/w/0/chains/base/outbox/sent/tx-1" => return Ok(Entry::dir("tx-1")),
                        "/w/0/chains/base/outbox/sent/tx-1/tx_hash" => {
                            return Ok(Entry::file("tx_hash"));
                        }
                        _ => {}
                    }
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }

            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json"
                        if self.challenged.load(Ordering::SeqCst) =>
                    {
                        let state = if self.approved.load(Ordering::SeqCst) {
                            "active"
                        } else {
                            "awaiting_ceremony"
                        };
                        Ok(serde_json::to_vec(&serde_json::json!({
                            "approval_id": "ap-evm-1",
                            "ceremony_url": "http://localhost:18734/ceremony/evm-1",
                            "state": state,
                        }))
                        .unwrap())
                    }
                    "/w/0/chains/base/outbox/sent/tx-1/receipt.json"
                        if self.sent.load(Ordering::SeqCst) =>
                    {
                        Ok(br#"{"tx_hash":"0xevm1","status":"confirmed"}"#.to_vec())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }

            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-1/confirm" => {
                        self.challenged.store(true, Ordering::SeqCst);
                        if self.approved.load(Ordering::SeqCst) {
                            self.sent.store(true, Ordering::SeqCst);
                            Ok(())
                        } else {
                            Err(HandlerError::ApprovalPending(
                                "wallets/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json"
                                    .into(),
                            ))
                        }
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(EvmFirstConfirmOutbox {
            challenged: std::sync::atomic::AtomicBool::new(false),
            approved: std::sync::atomic::AtomicBool::new(false),
            sent: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let confirm_path =
            VfsPath::parse("/wallets/w/0/chains/base/outbox/pending/tx-1/confirm").unwrap();
        let opened = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let opener_ref = opened.clone();
        let opener: BrowserOpener = Arc::new(move |url: &str| {
            opener_ref.lock().unwrap().push(url.to_owned());
            true
        });

        let started = tokio::time::Instant::now();
        let Err(WriteError::Approval(msg)) = write_with_opener(
            &vfs,
            &confirm_path,
            b"y",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("first confirm must open loopback browser and return the link immediately");
        };
        assert!(started.elapsed() < APPROVAL_POLL);
        assert!(
            msg.contains("http://localhost:18734/ceremony/evm-1"),
            "{msg}"
        );
        assert_eq!(
            opened.lock().unwrap().as_slice(),
            &["http://localhost:18734/ceremony/evm-1"]
        );

        let owner = outbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            owner.approved.store(true, Ordering::SeqCst);
        });
        let Ok(Written::Sent(report)) = write_with_opener(
            &vfs,
            &confirm_path,
            b"y",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("repeat confirm must wait for approval and send");
        };
        assert_eq!(
            opened.lock().unwrap().len(),
            1,
            "repeat confirm must not re-open the same approval_id"
        );
        assert!(outbox.sent.load(Ordering::SeqCst));
        assert!(report.contains("0xevm1"), "{report}");
    }

    #[tokio::test]
    async fn confirm_surfaces_denied_approval_as_terminal_error() {
        struct DeniedOutbox {
            denied: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for DeniedOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                Err(HandlerError::not_found(path.to_string_path()))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json" => {
                        let state = if self.denied.load(Ordering::SeqCst) {
                            "cancelled"
                        } else {
                            "awaiting_ceremony"
                        };
                        Ok(serde_json::to_vec(&serde_json::json!({
                            "schema": "bloom.solana-approval-challenge/1",
                            "approval_id": "ap-1",
                            "ceremony_url": "http://127.0.0.1:18734/ceremony/abc",
                            "state": state,
                        }))
                        .unwrap())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/confirm" => {
                        Err(HandlerError::ApprovalPending(
                            "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                                .into(),
                        ))
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(DeniedOutbox {
            denied: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let owner = outbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            owner.denied.store(true, Ordering::SeqCst);
        });

        let Err(WriteError::Approval(message)) =
            write(&vfs, &path, b"y", Duration::from_secs(5), &|| false, true).await
        else {
            panic!("a cancelled approval must return WriteError::Approval");
        };
        assert!(message.contains("owner approval cancelled"), "{message}");
    }

    #[tokio::test]
    async fn failed_solana_broadcast_in_sent_returns_error_not_success() {
        struct SimFailSolanaOutbox {
            approved: std::sync::atomic::AtomicBool,
            moved_to_sent: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for SimFailSolanaOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                if self.moved_to_sent.load(Ordering::SeqCst) {
                    match path.to_string_path().as_str() {
                        "/w/0/chains/solana/outbox/sent/tx-1" => return Ok(Entry::dir("tx-1")),
                        "/w/0/chains/solana/outbox/sent/tx-1/broadcast_attempted.json" => {
                            return Ok(Entry::file("broadcast_attempted.json"));
                        }
                        _ => {}
                    }
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json" => {
                        let state = if self.approved.load(Ordering::SeqCst) {
                            "active"
                        } else {
                            "awaiting_ceremony"
                        };
                        Ok(serde_json::to_vec(&serde_json::json!({
                            "approval_id": "ap-1",
                            "ceremony_url": "http://127.0.0.1:18734/ceremony/abc",
                            "state": state,
                        }))
                        .unwrap())
                    }
                    "/w/0/chains/solana/outbox/sent/tx-1/broadcast_attempted.json" => Ok(
                        br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"sig-failed"}"#
                            .to_vec(),
                    ),
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/confirm" => {
                        if self.approved.load(Ordering::SeqCst) {
                            self.moved_to_sent.store(true, Ordering::SeqCst);
                            Err(HandlerError::invalid(
                                "simulation failed: insufficient funds",
                            ))
                        } else {
                            Err(HandlerError::ApprovalPending(
                                "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                                    .into(),
                            ))
                        }
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(SimFailSolanaOutbox {
            approved: std::sync::atomic::AtomicBool::new(false),
            moved_to_sent: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let owner = outbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            owner.approved.store(true, Ordering::SeqCst);
        });

        let err = write(&vfs, &path, b"y", Duration::from_secs(5), &|| false, true)
            .await
            .expect_err("failed confirm must return the error");
        match err {
            WriteError::Handler(HandlerError::Invalid(msg)) => {
                assert!(msg.contains("insufficient funds"), "{msg}");
            }
            _ => panic!("expected HandlerError::Invalid from failed confirm"),
        }
    }

    #[tokio::test]
    async fn sent_elsewhere_distinguishes_evm_and_solana_submission_markers() {
        struct SentEntry(Vec<(&'static str, &'static [u8])>);

        #[async_trait::async_trait]
        impl Handler for SentEntry {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                let s = path.to_string_path();
                if s.ends_with("/outbox/sent/tx-1") {
                    return Ok(Entry::dir("tx-1"));
                }
                if let Some((_, name)) = s.rsplit_once("/outbox/sent/tx-1/")
                    && self.0.iter().any(|(k, _)| *k == name)
                {
                    return Ok(Entry::file(name));
                }
                Err(HandlerError::not_found(s))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                let s = path.to_string_path();
                if let Some((_, name)) = s.rsplit_once("/outbox/sent/tx-1/")
                    && let Some((_, body)) = self.0.iter().find(|(k, _)| *k == name)
                {
                    return Ok((*body).to_vec());
                }
                Err(HandlerError::not_found(s))
            }
            async fn write(&self, _path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                // Real Solana confirm maps OutboxError::StateMismatch to Backend.
                Err(HandlerError::backend(
                    "staged transfer 'tx-1' is in 'sent', not 'pending'",
                ))
            }
        }

        let check = |chain: &'static str, files: Vec<(&'static str, &'static [u8])>| async move {
            let vfs = Vfs::builder()
                .mount("wallets", Arc::new(SentEntry(files)))
                .build();
            let path = VfsPath::parse(&format!(
                "/wallets/w/0/chains/{chain}/outbox/pending/tx-1/confirm"
            ))
            .unwrap();
            sent_elsewhere(&vfs, &path).await
        };

        let solana_attempt =
            br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"5sig123"}"#;
        let evm_attempt = br#"{"schema":"bloom.broadcast_attempted.v1"}"#;

        assert_eq!(
            check(
                "base",
                vec![
                    ("tx_hash", b"0xabc"),
                    ("broadcast_attempted.json", evm_attempt),
                ]
            )
            .await,
            SentElsewhere::Sent
        );
        assert_eq!(
            check("solana", vec![("broadcast_attempted.json", solana_attempt)]).await,
            SentElsewhere::OutcomeUnknown(Some("5sig123".to_owned()))
        );
        // write_or_sent surfaces outcome-unknown instead of generic not-found.
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SentEntry(vec![(
                    "broadcast_attempted.json",
                    solana_attempt,
                )])),
            )
            .build();
        let sol_path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();
        let err = write_or_sent(&vfs, &sol_path, b"y").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("outcome unknown"), "{msg}");
        assert!(msg.contains("reconcile by signature"), "{msg}");
        assert!(msg.contains("5sig123"), "{msg}");

        assert_eq!(
            check(
                "solana",
                vec![
                    ("broadcast_attempted.json", solana_attempt),
                    ("submitted.json", b"{}"),
                ]
            )
            .await,
            SentElsewhere::Sent
        );
        assert_eq!(
            check("solana", vec![("broadcast_attempted.json", b"{not-json")]).await,
            SentElsewhere::NotSent
        );
    }

    #[tokio::test]
    async fn solana_pre_broadcast_simulation_failure_is_not_outcome_unknown() {
        struct SimFailedEntry {
            files: Vec<(&'static str, &'static [u8])>,
            write_err: &'static str,
        }

        #[async_trait::async_trait]
        impl Handler for SimFailedEntry {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                let s = path.to_string_path();
                if s.ends_with("/outbox/sent/tx-1") {
                    return Ok(Entry::dir("tx-1"));
                }
                if let Some((_, name)) = s.rsplit_once("/outbox/sent/tx-1/")
                    && self.files.iter().any(|(k, _)| *k == name)
                {
                    return Ok(Entry::file(name));
                }
                Err(HandlerError::not_found(s))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                let s = path.to_string_path();
                if let Some((_, name)) = s.rsplit_once("/outbox/sent/tx-1/")
                    && let Some((_, body)) = self.files.iter().find(|(k, _)| *k == name)
                {
                    return Ok((*body).to_vec());
                }
                Err(HandlerError::not_found(s))
            }
            async fn write(&self, _path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Err(HandlerError::backend(self.write_err))
            }
        }

        let solana_attempt =
            br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"5sig123"}"#;
        let sim_failed = br#"{"schema":"bloom.solana-simulation/1","block_height":1,"last_valid_block_height":2,"success":false,"error":{"InstructionError":[0,{"Custom":1}]}}"#;
        let sim_ok = br#"{"schema":"bloom.solana-simulation/1","block_height":1,"last_valid_block_height":2,"success":true,"error":null}"#;
        let sol_path =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();

        // Direct confirm: engine moved entry to sent/, wrote simulation.json
        // with success=false, and wallets.rs mapped EngineError::Invalid to
        // HandlerError::Backend. Original simulation error must be preserved.
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SimFailedEntry {
                    files: vec![
                        ("broadcast_attempted.json", solana_attempt),
                        ("simulation.json", sim_failed),
                    ],
                    write_err: "signed transaction simulation failed: {\"InstructionError\":[0,{\"Custom\":1}]}",
                }),
            )
            .build();
        assert_eq!(
            sent_elsewhere(&vfs, &sol_path).await,
            SentElsewhere::SimulationFailed(Some(
                "{\"InstructionError\":[0,{\"Custom\":1}]}".to_owned()
            ))
        );
        let err = write(&vfs, &sol_path, b"y", Duration::ZERO, &|| false, false)
            .await
            .unwrap_err();
        let WriteError::Handler(HandlerError::Backend(msg)) = err else {
            panic!("expected HandlerError::Backend from failed simulation");
        };
        assert!(
            msg.contains("signed transaction simulation failed"),
            "{msg}"
        );
        assert!(msg.contains("InstructionError"), "{msg}");
        assert!(!msg.contains("outcome unknown"), "{msg}");

        // Racing confirm seeing state mismatch reports pre-broadcast
        // simulation failure instead of outcome unknown.
        let racing_vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SimFailedEntry {
                    files: vec![
                        ("broadcast_attempted.json", solana_attempt),
                        ("simulation.json", sim_failed),
                    ],
                    write_err: "staged transfer 'tx-1' is in 'sent', not 'pending'",
                }),
            )
            .build();
        let racing_err = write_or_sent(&racing_vfs, &sol_path, b"y")
            .await
            .unwrap_err();
        let racing_msg = racing_err.to_string();
        assert!(
            racing_msg.contains("simulation failed before broadcast"),
            "{racing_msg}"
        );
        assert!(racing_msg.contains("InstructionError"), "{racing_msg}");
        assert!(!racing_msg.contains("outcome unknown"), "{racing_msg}");

        // Simulation succeeded but sendTransaction left no submitted.json:
        // still OutcomeUnknown.
        let unknown_vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SimFailedEntry {
                    files: vec![
                        ("broadcast_attempted.json", solana_attempt),
                        ("simulation.json", sim_ok),
                    ],
                    write_err: "rpc timeout",
                }),
            )
            .build();
        assert_eq!(
            sent_elsewhere(&unknown_vfs, &sol_path).await,
            SentElsewhere::OutcomeUnknown(Some("5sig123".to_owned()))
        );

        // Refused on a racing confirm must still inspect `sent/` so an
        // in-flight unknown broadcast outcome is never masked as a clean refusal.
        let refused_outcome = resolve_sent_elsewhere(
            &unknown_vfs,
            &sol_path,
            HandlerError::Refused("approval cancelled".to_owned()),
        )
        .await
        .expect_err("unknown outcome must surface");
        assert!(
            matches!(refused_outcome, HandlerError::Backend(ref msg) if msg.contains("broadcast outcome unknown") && msg.contains("5sig123")),
            "unexpected error: {refused_outcome:?}"
        );

        // A backend read error on `broadcast_attempted.json` inside `sent/`
        // also reports OutcomeUnknown rather than NotSent.
        struct UnreadableAttempt;
        #[async_trait::async_trait]
        impl Handler for UnreadableAttempt {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                match path.segments().last().map(String::as_str) {
                    Some("tx-1") => Ok(Entry::dir("tx-1")),
                    Some("broadcast_attempted.json") => Ok(Entry::file("broadcast_attempted.json")),
                    _ => Err(HandlerError::not_found(path.to_string_path())),
                }
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if path.segments().last().map(String::as_str) == Some("broadcast_attempted.json") {
                    Err(HandlerError::Backend("disk read failed".to_owned()))
                } else {
                    Err(HandlerError::not_found(path.to_string_path()))
                }
            }
            async fn list(&self, _path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                Ok(vec![])
            }
        }
        let unreadable_vfs = Vfs::builder()
            .mount("wallets", Arc::new(UnreadableAttempt))
            .build();
        assert_eq!(
            sent_elsewhere(&unreadable_vfs, &sol_path).await,
            SentElsewhere::OutcomeUnknown(None)
        );
    }

    #[test]
    fn open_in_default_browser_rejects_non_loopback_and_https_urls() {
        assert!(is_loopback_ceremony_url("http://127.0.0.1:18734/c/1"));
        assert!(is_loopback_ceremony_url("http://localhost:18734/c/1"));
        assert!(is_loopback_ceremony_url("http://[::1]:18734/c/1"));
        assert!(!is_loopback_ceremony_url(
            "https://ceremony.bloom.example/c/1"
        ));
        assert!(!is_loopback_ceremony_url("https://127.0.0.1:18734/c/1"));
        assert!(!is_loopback_ceremony_url("http://127.0.0.1.evil.com/c/1"));
        assert!(!is_loopback_ceremony_url(
            "http://127.0.0.1:80@evil.example/c/1"
        ));
        assert!(!is_loopback_ceremony_url(
            "http://localhost:18734@evil.example/c/1"
        ));
        assert!(!is_loopback_ceremony_url("http://127.0.0.1/c/1"));
        assert!(!open_in_default_browser("javascript:alert(1)"));
        assert!(!open_in_default_browser("file:///etc/passwd"));
        assert!(!open_in_default_browser(
            "https://ceremony.bloom.example/c/one-time"
        ));
    }

    #[test]
    fn env_disables_browser_open_handles_opt_out_and_ssh() {
        assert!(env_disables_browser_open(Some("1"), false));
        assert!(env_disables_browser_open(Some("TRUE"), false));
        assert!(env_disables_browser_open(Some(" yes "), false));
        assert!(!env_disables_browser_open(Some("0"), false));
        assert!(env_disables_browser_open(None, true));
        assert!(!env_disables_browser_open(None, false));
    }

    /// When a Bitcoin transfer is signed and moved to `sent/` before Esplora
    /// rejects the broadcast, `owner_wait::write` reports the txid and saved
    /// broadcast error rather than claiming the entry is not in `sent/`.
    #[tokio::test]
    async fn bitcoin_failed_broadcast_reports_unconfirmed_txid_and_error() {
        struct BitcoinFailedBroadcast {
            approved: std::sync::atomic::AtomicBool,
            sent: std::sync::atomic::AtomicBool,
            txid: &'static str,
            err: &'static str,
        }

        #[async_trait::async_trait]
        impl Handler for BitcoinFailedBroadcast {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                let s = path.to_string();
                if s.ends_with("/pending/btc-1/approval_challenge.json")
                    && !self.sent.load(Ordering::SeqCst)
                {
                    return Ok(Entry::file("approval_challenge.json"));
                }
                if self.sent.load(Ordering::SeqCst)
                    && (s.ends_with("/sent/btc-1")
                        || s.ends_with("/sent/btc-1/broadcast_attempted.json"))
                {
                    return Ok(Entry::file("broadcast_attempted.json"));
                }
                Err(HandlerError::not_found(s))
            }

            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                let s = path.to_string();
                if s.ends_with("/pending/btc-1/approval_challenge.json") {
                    let state = if self.approved.load(Ordering::SeqCst) {
                        "active"
                    } else {
                        "awaiting_ceremony"
                    };
                    return Ok(serde_json::to_vec(&serde_json::json!({
                        "schema": "bloom.bitcoin-approval-challenge/1",
                        "approval_id": "a1",
                        "ceremony_url": "http://localhost/c/btc1",
                        "state": state,
                        "next": "Write confirm again.",
                    }))
                    .unwrap());
                }
                if self.sent.load(Ordering::SeqCst)
                    && s.ends_with("/sent/btc-1/broadcast_attempted.json")
                {
                    return Ok(serde_json::to_vec(&serde_json::json!({
                        "txid": self.txid,
                        "error": self.err,
                    }))
                    .unwrap());
                }
                Err(HandlerError::not_found(s))
            }

            async fn write(&self, _path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                if !self.approved.load(Ordering::SeqCst) {
                    return Err(HandlerError::ApprovalPending(
                        "wallets/main/0/chains/bitcoin/outbox/pending/btc-1/approval_challenge.json"
                            .into(),
                    ));
                }
                self.sent.store(true, Ordering::SeqCst);
                Err(HandlerError::backend(self.err))
            }
        }

        let handler = Arc::new(BitcoinFailedBroadcast {
            approved: std::sync::atomic::AtomicBool::new(false),
            sent: std::sync::atomic::AtomicBool::new(false),
            txid: "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
            err: "signed transaction deadbeef... broadcast failed (min relay fee not met)",
        });
        let vfs = Vfs::builder().mount("wallets", handler.clone()).build();
        let path =
            VfsPath::parse("/wallets/main/0/chains/bitcoin/outbox/pending/btc-1/confirm").unwrap();
        let wait = Duration::from_secs(5);

        // First confirm asks for approval.
        assert!(matches!(
            write(&vfs, &path, b"y", wait, &|| false, true).await,
            Err(WriteError::Approval(_))
        ));

        // Owner approves while owner_wait is polling; Esplora rejects broadcast
        // after the engine moves the entry to sent/.
        let owner = handler.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            owner.approved.store(true, Ordering::SeqCst);
        });
        let Ok(Written::Sent(report)) = write(&vfs, &path, b"y", wait, &|| false, true).await
        else {
            panic!("owner_wait should report Written::Sent for unconfirmed broadcast");
        };
        assert!(
            report.contains(
                "signed, broadcast not confirmed: deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"
            ),
            "unexpected report: {report}"
        );
        assert!(
            report.contains("min relay fee not met"),
            "saved error missing from report: {report}"
        );
        assert!(
            !report.contains("not in sent/"),
            "must not claim entry is not in sent/: {report}"
        );
    }

    /// A cancelled Solana challenge is identified by its schema, not by the
    /// chain name starting with `solana`: a custom chain name carrying
    /// `bloom.solana-approval-challenge/1` must report the decline without
    /// rewriting `confirm`.
    #[tokio::test]
    async fn cancelled_solana_challenge_checks_schema_not_chain_name() {
        #[derive(Default)]
        struct SolanaCancelled {
            writes: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl Handler for SolanaCancelled {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/svm-custom/outbox/pending/tx-1/approval_challenge.json" => Ok(
                        br#"{"schema":"bloom.solana-approval-challenge/1","state":"cancelled","next":"Restage if you still want to send."}"#
                            .to_vec(),
                    ),
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Err(HandlerError::PermissionDenied)
            }
        }
        let wallet = Arc::new(SolanaCancelled::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path =
            VfsPath::parse("/wallets/w/0/chains/svm-custom/outbox/pending/tx-1/confirm").unwrap();
        let Err(WriteError::Approval(msg)) =
            write(&vfs, &path, b"y", Duration::from_secs(5), &|| false, true).await
        else {
            panic!("cancelled Solana challenge must return WriteError::Approval");
        };
        assert!(msg.contains("owner approval cancelled"), "{msg}");
        assert_eq!(wallet.writes.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn petal_draft_submit_includes_receipt_json() {
        struct SubmitPetal;

        #[async_trait::async_trait]
        impl Handler for SubmitPetal {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(
                    path.segments().last().map(String::as_str).unwrap_or(""),
                ))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/polymarket/trade/main/0/receipts/0001/receipt.json" => {
                        Ok(br#"{"draft_id":"0001","status":"filled"}"#.to_vec())
                    }
                    "/polymarket/account/main/0/buying_power.json" => {
                        Ok(br#"{"onboarded":true,"can_trade_now":true}"#.to_vec())
                    }
                    "/polymarket/trade/main/0/drafts/latest/plan.md" => {
                        Ok(b"# Draft 0001\nBuy 50 pUSD Yes\n".to_vec())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn list(&self, _path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                Ok(vec![])
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/polymarket/trade/main/0/drafts/0001/post"
                    | "/polymarket/trade/main/0/drafts/0001/submit"
                    | "/polymarket/onboard/main/0/begin"
                    | "/polymarket/onboard/main/0/continue"
                    | "/polymarket/trade/main/0/new" => Ok(()),
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let vfs = Vfs::builder()
            .mount("petals", Arc::new(SubmitPetal))
            .build();
        for leaf in ["post", "submit"] {
            let path = VfsPath::parse(&format!(
                "/petals/polymarket/trade/main/0/drafts/0001/{leaf}"
            ))
            .unwrap();
            let Ok(Written::Sent(report)) = write(
                &vfs,
                &path,
                b"{\"post\":true}",
                Duration::ZERO,
                &|| false,
                true,
            )
            .await
            else {
                panic!("draft {leaf} must return sibling receipt.json when present");
            };
            assert!(report.contains("\"status\":\"filled\""), "{report}");
        }
        for leaf in ["begin", "continue"] {
            let path =
                VfsPath::parse(&format!("/petals/polymarket/onboard/main/0/{leaf}")).unwrap();
            let Ok(Written::Sent(report)) = write(
                &vfs,
                &path,
                leaf.as_bytes(),
                Duration::ZERO,
                &|| false,
                true,
            )
            .await
            else {
                panic!("onboard {leaf} must return account buying_power.json when present");
            };
            assert!(report.contains("\"can_trade_now\":true"), "{report}");
        }
        let new_path = VfsPath::parse("/petals/polymarket/trade/main/0/new").unwrap();
        let Ok(Written::Staged(plan)) =
            write(&vfs, &new_path, b"{}", Duration::ZERO, &|| false, true).await
        else {
            panic!("trade new must return Written::Staged with drafts/latest/plan.md when present");
        };
        assert!(plan.contains("# Draft 0001"), "{plan}");
    }

    #[tokio::test]
    async fn direct_confirm_backend_error_reports_solana_outcome_unknown() {
        struct AmbiguousBroadcast;

        #[async_trait::async_trait]
        impl Handler for AmbiguousBroadcast {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana-devnet/outbox/sent/tx-1"
                    | "/w/0/chains/solana-devnet/outbox/sent/tx-1/broadcast_attempted.json" => {
                        Ok(Entry::file("tx-1"))
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana-devnet/outbox/sent/tx-1/broadcast_attempted.json" => Ok(
                        br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"5sigUnknown111"}"#
                            .to_vec(),
                    ),
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn list(&self, _path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                Ok(vec![])
            }
            async fn write(&self, _path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Err(HandlerError::Backend("rpc timeout".into()))
            }
        }

        let vfs = Vfs::builder()
            .mount("wallets", Arc::new(AmbiguousBroadcast))
            .build();
        let path = VfsPath::parse("/wallets/w/0/chains/solana-devnet/outbox/pending/tx-1/confirm")
            .unwrap();
        let Err(WriteError::Handler(HandlerError::Backend(msg))) =
            write(&vfs, &path, b"y", Duration::ZERO, &|| false, false).await
        else {
            panic!("expected Backend outcome unknown error");
        };
        assert!(
            msg.contains("broadcast outcome unknown") && msg.contains("5sigUnknown111"),
            "expected outcome unknown with signature, got: {msg}"
        );
    }

    #[tokio::test]
    async fn vanished_challenge_waits_for_inflight_solana_broadcast() {
        // Phase 0: challenge awaiting ceremony.
        // Phase 1: challenge vanished; entry moved to sent/ with
        //          broadcast_attempted.json, broadcast still in flight.
        // Phase 2: submitted.json written; broadcast succeeded.
        struct InFlightBroadcast {
            phase: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl Handler for InFlightBroadcast {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                let phase = self.phase.load(Ordering::SeqCst);
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana-devnet/outbox/sent/tx-1"
                    | "/w/0/chains/solana-devnet/outbox/sent/tx-1/broadcast_attempted.json"
                        if phase >= 1 =>
                    {
                        Ok(Entry::file("tx-1"))
                    }
                    "/w/0/chains/solana-devnet/outbox/sent/tx-1/submitted.json" if phase >= 2 => {
                        Ok(Entry::file("submitted.json"))
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                let phase = self.phase.load(Ordering::SeqCst);
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana-devnet/outbox/pending/tx-1/approval_challenge.json"
                        if phase == 0 =>
                    {
                        Ok(br#"{"approval_id":"appr-1","state":"awaiting_ceremony","ceremony_url":"http://127.0.0.1:18734/c/appr-1"}"#.to_vec())
                    }
                    "/w/0/chains/solana-devnet/outbox/sent/tx-1/broadcast_attempted.json"
                        if phase >= 1 =>
                    {
                        Ok(br#"{"schema":"bloom.solana-broadcast-attempt/1","signature":"5sigInFlight"}"#.to_vec())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn list(&self, _path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                Ok(vec![])
            }
            async fn write(&self, _path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Err(HandlerError::ApprovalPending("waiting".into()))
            }
        }

        // Case 1: another confirm moves the entry to sent/ and finishes
        // writing submitted.json before our deadline -> Ok.
        let handler = Arc::new(InFlightBroadcast {
            phase: AtomicUsize::new(0),
        });
        let vfs = Vfs::builder().mount("wallets", handler.clone()).build();
        let path = VfsPath::parse("/wallets/w/0/chains/solana-devnet/outbox/pending/tx-1/confirm")
            .unwrap();
        let switcher = handler.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            switcher.phase.store(1, Ordering::SeqCst);
            tokio::time::sleep(APPROVAL_POLL + Duration::from_millis(100)).await;
            switcher.phase.store(2, Ordering::SeqCst);
        });
        let res = write(&vfs, &path, b"y", Duration::from_secs(3), &|| false, false).await;
        assert!(
            matches!(res, Ok(Written::Done)),
            "in-flight Solana broadcast that writes submitted.json must return Ok"
        );

        // Case 2: submitted.json never appears before deadline -> OutcomeUnknown.
        let stuck = Arc::new(InFlightBroadcast {
            phase: AtomicUsize::new(0),
        });
        let stuck_vfs = Vfs::builder().mount("wallets", stuck.clone()).build();
        let switcher = stuck.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            switcher.phase.store(1, Ordering::SeqCst);
        });
        let Err(WriteError::Handler(HandlerError::Backend(msg))) = write(
            &stuck_vfs,
            &path,
            b"y",
            APPROVAL_POLL + Duration::from_millis(200),
            &|| false,
            false,
        )
        .await
        else {
            panic!("stuck broadcast without submitted.json must report OutcomeUnknown at deadline");
        };
        assert!(
            msg.contains("broadcast outcome unknown") && msg.contains("5sigInFlight"),
            "expected outcome unknown with signature, got: {msg}"
        );
    }

    #[tokio::test]
    async fn declined_policy_write_reports_decline_without_reasking() {
        let wallet = Arc::new(PolicyUpdate::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path = VfsPath::parse("/wallets/bob/policy.json").unwrap();
        let wait = Duration::from_secs(5);

        let Err(WriteError::Approval(first)) =
            write(&vfs, &path, b"{\"add\":1}", wait, &|| false, true).await
        else {
            panic!("first write should ask for approval");
        };
        assert!(first.contains("http://localhost/c/policy"), "{first}");
        assert_eq!(wallet.writes.load(Ordering::SeqCst), 1);

        // Owner declines between write 1 and write 2: `latest/status.json`
        // disappears and `failed/a1/status.json` holds the declined status.
        wallet.declined.store(true, Ordering::SeqCst);
        let Err(WriteError::Handler(HandlerError::Refused(second))) =
            write(&vfs, &path, b"{\"add\":1}", wait, &|| false, true).await
        else {
            panic!("second write should report decline as refusal");
        };
        assert!(second.contains("cancelled"), "{second}");
        assert!(
            second.contains("wallets/bob/policy-updates/failed/a1/status.json"),
            "{second}"
        );
        assert!(
            second.contains("Only write the policy again if the owner asks to retry."),
            "{second}"
        );
        assert_eq!(
            wallet.writes.load(Ordering::SeqCst),
            1,
            "must not mint a second ceremony after decline"
        );

        // Declining mid-wait (during the second write's poll loop) also reports
        // the decline immediately instead of timing out when `latest/` empties.
        let mid_wallet = Arc::new(PolicyUpdate::default());
        let mid_vfs = Vfs::builder().mount("wallets", mid_wallet.clone()).build();
        let mid_path = VfsPath::parse("/wallets/carol/policy.json").unwrap();
        assert!(
            write(&mid_vfs, &mid_path, b"{\"add\":2}", wait, &|| false, true)
                .await
                .is_err()
        );
        let decliner = mid_wallet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            decliner.declined.store(true, Ordering::SeqCst);
        });
        let started = tokio::time::Instant::now();
        let Err(WriteError::Handler(HandlerError::Refused(mid_err))) =
            write(&mid_vfs, &mid_path, b"{\"add\":2}", wait, &|| false, true).await
        else {
            panic!("mid-wait decline should return HandlerError::Refused");
        };
        assert!(started.elapsed() < wait, "should not wait until deadline");
        assert!(mid_err.contains("cancelled"), "{mid_err}");
        assert!(
            mid_err.contains("wallets/carol/policy-updates/failed/a1/status.json"),
            "{mid_err}"
        );
        assert!(
            mid_err.contains("Only write the policy again if the owner asks to retry."),
            "{mid_err}"
        );

        // Declining during `vfs.write()` (between the pre-write `before` read
        // and the post-write `latest/status.json` read) causes `wallets.rs` to
        // retire the request and return `HandlerError::Refused`; `write_policy`
        // propagates that refusal and forgets the tracked ask.
        let race_wallet = Arc::new(PolicyUpdate::default());
        race_wallet
            .decline_on_second_write
            .store(true, Ordering::SeqCst);
        let race_vfs = Vfs::builder().mount("wallets", race_wallet.clone()).build();
        let race_path = VfsPath::parse("/wallets/dave-decline-race/policy.json").unwrap();
        assert!(
            write(
                &race_vfs,
                &race_path,
                b"{\"add\":\"race-sentinel\"}",
                wait,
                &|| false,
                true,
            )
            .await
            .is_err()
        );
        let Err(WriteError::Handler(HandlerError::Refused(race_err))) = write(
            &race_vfs,
            &race_path,
            b"{\"add\":\"race-sentinel\"}",
            wait,
            &|| false,
            true,
        )
        .await
        else {
            panic!("decline during vfs.write() should propagate HandlerError::Refused");
        };
        assert!(race_err.contains("cancelled"), "{race_err}");
        assert!(
            race_err.contains("wallets/dave-decline-race/policy-updates/failed/a1/status.json"),
            "{race_err}"
        );
        assert!(
            race_err.contains("Only write the policy again if the owner asks to retry."),
            "{race_err}"
        );
    }

    #[tokio::test]
    async fn check_policy_declined_returns_none_when_latest_and_failed_are_absent() {
        let wallet = Arc::new(PolicyUpdate::default());
        let vfs = Vfs::builder().mount("wallets", wallet).build();
        let path = VfsPath::parse("/wallets/erin/policy.json").unwrap();

        let result =
            check_policy_declined(&vfs, "erin", &path, b"{\"add\":3}", "a1", None, true).await;
        assert!(
            result.is_none(),
            "empty latest/ with no failed/<id>/status.json must be treated as timeout, not decline"
        );
    }

    #[tokio::test]
    async fn temporary_write_error_keeps_policy_ask_so_decline_is_still_reported() {
        #[derive(Default)]
        struct TransientErrorPolicy {
            writes: AtomicUsize,
            fail_transient: std::sync::atomic::AtomicBool,
            declined: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for TransientErrorPolicy {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if self.writes.load(Ordering::SeqCst) == 0 {
                    return Err(HandlerError::not_found(p.to_string_path()));
                }
                let path = p.to_string_path();
                if self.declined.load(Ordering::SeqCst) {
                    if path.ends_with("/policy-updates/failed/a1/status.json") {
                        return Ok(
                            br#"{"status":"failed","action_id":"a1","ceremony_state":"CANCELLED","ceremony_url":null}"#
                                .to_vec(),
                        );
                    }
                    return Err(HandlerError::not_found(path));
                }
                if path.ends_with("/policy-updates/latest/status.json") {
                    return Ok(
                        br#"{"status":"awaiting_custody","action_id":"a1","ceremony_url":"http://localhost/c/p1"}"#
                            .to_vec(),
                    );
                }
                Err(HandlerError::not_found(path))
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                if self.fail_transient.load(Ordering::SeqCst) {
                    return Err(HandlerError::backend("POLICY_COORDINATION_BUSY"));
                }
                Err(HandlerError::PermissionDenied)
            }
        }

        let wallet = Arc::new(TransientErrorPolicy::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path = VfsPath::parse("/wallets/frank-transient/policy.json").unwrap();
        let body = b"{\"add\":\"transient\"}";
        let wait = Duration::from_secs(5);

        let Err(WriteError::Approval(first)) =
            write(&vfs, &path, body, wait, &|| false, true).await
        else {
            panic!("first write should ask for approval");
        };
        assert!(first.contains("http://localhost/c/p1"), "{first}");

        // Second write hits a temporary backend error (e.g. POLICY_COORDINATION_BUSY).
        wallet.fail_transient.store(true, Ordering::SeqCst);
        let Err(WriteError::Handler(HandlerError::Backend(_))) =
            write(&vfs, &path, body, wait, &|| false, true).await
        else {
            panic!("transient error should propagate");
        };
        assert_eq!(wallet.writes.load(Ordering::SeqCst), 2);

        // Owner declines a1 while the caller retries after the transient error.
        wallet.fail_transient.store(false, Ordering::SeqCst);
        wallet.declined.store(true, Ordering::SeqCst);
        let Err(WriteError::Handler(HandlerError::Refused(third))) =
            write(&vfs, &path, body, wait, &|| false, true).await
        else {
            panic!("retry after transient error must report decline instead of re-asking");
        };
        assert!(third.contains("cancelled"), "{third}");
        assert_eq!(
            wallet.writes.load(Ordering::SeqCst),
            2,
            "must not call vfs.write again after decline"
        );
    }

    #[tokio::test]
    async fn expired_policy_ask_is_forgotten_and_next_write_starts_fresh_ceremony() {
        #[derive(Default)]
        struct ExpiringPolicy {
            writes: AtomicUsize,
            expired: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl Handler for ExpiringPolicy {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                let n = self.writes.load(Ordering::SeqCst);
                if n == 0 {
                    return Err(HandlerError::not_found(p.to_string_path()));
                }
                let path = p.to_string_path();
                if self.expired.load(Ordering::SeqCst) {
                    if path.ends_with("/policy-updates/failed/a1/status.json") {
                        return Ok(
                            br#"{"status":"failed","action_id":"a1","ceremony_state":"EXPIRED","ceremony_url":null}"#
                                .to_vec(),
                        );
                    }
                    if n >= 2 && path.ends_with("/policy-updates/latest/status.json") {
                        return Ok(
                            br#"{"status":"awaiting_custody","action_id":"a2","ceremony_url":"http://localhost/c/p2"}"#
                                .to_vec(),
                        );
                    }
                    return Err(HandlerError::not_found(path));
                }
                if path.ends_with("/policy-updates/latest/status.json") {
                    return Ok(
                        br#"{"status":"awaiting_custody","action_id":"a1","ceremony_url":"http://localhost/c/p1"}"#
                            .to_vec(),
                    );
                }
                Err(HandlerError::not_found(path))
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Err(HandlerError::PermissionDenied)
            }
        }

        let wallet = Arc::new(ExpiringPolicy::default());
        let vfs = Vfs::builder().mount("wallets", wallet.clone()).build();
        let path = VfsPath::parse("/wallets/grace-expired/policy.json").unwrap();
        let body = b"{\"add\":\"expired\"}";
        let wait = Duration::from_secs(5);

        let Err(WriteError::Approval(first)) =
            write(&vfs, &path, body, wait, &|| false, true).await
        else {
            panic!("first write should ask for approval");
        };
        assert!(first.contains("http://localhost/c/p1"), "{first}");

        // First ceremony expires; next write forgets a1 and opens fresh ceremony a2.
        wallet.expired.store(true, Ordering::SeqCst);
        let Err(WriteError::Approval(second)) =
            write(&vfs, &path, body, wait, &|| false, true).await
        else {
            panic!("expired policy write should open a fresh ceremony instead of refusing");
        };
        assert!(second.contains("http://localhost/c/p2"), "{second}");
        assert_eq!(wallet.writes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn replaced_policy_update_checks_failed_and_confirmed_before_reporting_replacement() {
        #[derive(Default)]
        struct ReplacedPolicy {
            writes: AtomicUsize,
            // 0 = awaiting a1, 1 = latest is a2 + a1 failed, 2 = latest is a2 + a1 confirmed
            phase: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl Handler for ReplacedPolicy {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if self.writes.load(Ordering::SeqCst) == 0 {
                    return Err(HandlerError::not_found(p.to_string_path()));
                }
                let path = p.to_string_path();
                match self.phase.load(Ordering::SeqCst) {
                    0 => {
                        if path.ends_with("/policy-updates/latest/status.json") {
                            return Ok(
                                br#"{"status":"awaiting_custody","action_id":"a1","ceremony_url":"http://localhost/c/p1"}"#
                                    .to_vec(),
                            );
                        }
                    }
                    1 => {
                        if path.ends_with("/policy-updates/latest/status.json") {
                            return Ok(
                                br#"{"status":"awaiting_custody","action_id":"a2","ceremony_url":"http://localhost/c/p2"}"#
                                    .to_vec(),
                            );
                        }
                        if path.ends_with("/policy-updates/failed/a1/status.json") {
                            return Ok(
                                br#"{"status":"failed","action_id":"a1","ceremony_state":"CANCELLED","ceremony_url":null}"#
                                    .to_vec(),
                            );
                        }
                    }
                    2 => {
                        if path.ends_with("/policy-updates/latest/status.json") {
                            return Ok(
                                br#"{"status":"awaiting_custody","action_id":"a2","ceremony_url":"http://localhost/c/p2"}"#
                                    .to_vec(),
                            );
                        }
                        if path.ends_with("/policy-updates/confirmed/a1/status.json") {
                            return Ok(
                                br#"{"status":"confirmed","action_id":"a1","ceremony_state":"SUCCEEDED"}"#
                                    .to_vec(),
                            );
                        }
                    }
                    _ => {}
                }
                Err(HandlerError::not_found(path))
            }
            async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Err(HandlerError::PermissionDenied)
            }
        }

        let wait = Duration::from_secs(5);

        // Case 1: a1 declined and a2 took over latest/ during the wait.
        let failed_wallet = Arc::new(ReplacedPolicy::default());
        let failed_vfs = Vfs::builder()
            .mount("wallets", failed_wallet.clone())
            .build();
        let failed_path = VfsPath::parse("/wallets/heidi-replaced-fail/policy.json").unwrap();
        let failed_body = b"{\"add\":\"replaced-fail\"}";
        assert!(
            write(
                &failed_vfs,
                &failed_path,
                failed_body,
                wait,
                &|| false,
                true
            )
            .await
            .is_err()
        );
        let switcher = failed_wallet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            switcher.phase.store(1, Ordering::SeqCst);
        });
        let Err(WriteError::Handler(HandlerError::Refused(err))) = write(
            &failed_vfs,
            &failed_path,
            failed_body,
            wait,
            &|| false,
            true,
        )
        .await
        else {
            panic!("a1 declined before a2 replaced latest/ must report the decline");
        };
        assert!(err.contains("cancelled"), "{err}");

        // Case 2: a1 confirmed and a2 took over latest/ during the wait.
        let ok_wallet = Arc::new(ReplacedPolicy::default());
        let ok_vfs = Vfs::builder().mount("wallets", ok_wallet.clone()).build();
        let ok_path = VfsPath::parse("/wallets/ivan-replaced-ok/policy.json").unwrap();
        let ok_body = b"{\"add\":\"replaced-ok\"}";
        assert!(
            write(&ok_vfs, &ok_path, ok_body, wait, &|| false, true)
                .await
                .is_err()
        );
        let switcher = ok_wallet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            switcher.phase.store(2, Ordering::SeqCst);
        });
        assert!(
            write(&ok_vfs, &ok_path, ok_body, wait, &|| false, true)
                .await
                .is_ok(),
            "a1 confirmed before a2 replaced latest/ must return Ok"
        );
    }
}
