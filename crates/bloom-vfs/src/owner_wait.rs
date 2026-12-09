//! Waiting for the owner, for every transport.
//!
//! A confirm refused for owner approval answers at once with the approval
//! link the first time, and a repeat waits for the owner, then sends. When
//! `BLOOM_HEADLESS_APPROVAL_WAIT_MS` is set for a headless/out-of-band
//! approver, first writes wait briefly before returning the link. This
//! lived in the IPC server, so a mount behaved differently from `bloom vfs`
//! and MCP for the same write. Both now call [`write`].

use std::time::Duration;

use serde_json::Value;

use crate::{Handler, HandlerError, Vfs, VfsPath};

/// Whether the caller gave up (its connection closed, say).
pub type Cancelled<'a> = &'a (dyn Fn() -> bool + Send + Sync);

/// Opens a ceremony URL in the owner's browser; returns `true` when launched.
pub type BrowserOpener = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

async fn try_open_browser(opener: Option<&BrowserOpener>, url: &str) -> bool {
    let Some(open) = opener.cloned() else {
        return false;
    };
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || open(&url))
        .await
        .unwrap_or(false)
}

/// How long a `bloom vfs` or MCP confirm waits for the owner's approval before it returns.
/// It stays under the 60 s request timeout common MCP clients default to.
pub const APPROVAL_WAIT: Duration = Duration::from_secs(50);
pub const APPROVAL_POLL: Duration = Duration::from_millis(500);
/// Faster poll used inside an opt-in `BLOOM_HEADLESS_APPROVAL_WAIT_MS` grace window.
const GRACE_APPROVAL_POLL: Duration = Duration::from_millis(100);
/// Solana blockhashes expire in ~60-90 s, so Solana approval challenges poll
/// faster than EVM/policy waits without increasing Broker load on EVM entries.
pub const SOLANA_APPROVAL_POLL: Duration = Duration::from_millis(100);
pub const BATCH_APPROVAL_POLL: Duration = Duration::from_secs(2);
/// Cap for a pre-broadcast balance snapshot so a slow RPC never stalls
/// broadcast.
const BEFORE_HOLDINGS_TIMEOUT: Duration = Duration::from_millis(500);
/// A receipt read waits this many polls (5 s) for the transaction to be mined.
pub const RECEIPT_POLLS: u32 = 10;
/// How long a confirm's report of what it sent may run past the approval
/// wait. With [`APPROVAL_WAIT`] it stays under a 60 s request timeout.
pub const REPORT_WAIT: Duration = Duration::from_secs(8);

/// Opt-in daemon-side grace wait on first write for headless/out-of-band
/// approvers (`BLOOM_HEADLESS_APPROVAL_WAIT_MS`, integer milliseconds).
/// Defaults to zero so human callers receive the approval link immediately.
fn headless_approval_wait() -> Duration {
    let Ok(raw) = std::env::var("BLOOM_HEADLESS_APPROVAL_WAIT_MS") else {
        return Duration::ZERO;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Duration::ZERO;
    }
    match trimmed.parse::<u64>() {
        Ok(ms) => Duration::from_millis(ms),
        Err(_) => {
            tracing::warn!(
                value = %raw,
                "ignoring invalid BLOOM_HEADLESS_APPROVAL_WAIT_MS; expected integer milliseconds"
            );
            Duration::ZERO
        }
    }
}

/// Outcome of polling an approval wait.
enum AwaitOutcome {
    /// Approved and the confirm write succeeded.
    Sent,
    /// Still awaiting the owner when the wait ended (or was cancelled).
    StillPending(String),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn spawn_browser_opener(cmd: &str, url: &str) -> bool {
    let Ok(mut child) = std::process::Command::new(cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    // Give the launcher a brief window to report an immediate failure (e.g.
    // stale DISPLAY or headless macOS) so the ceremony link is not withheld
    // for the full approval wait. Called via `spawn_blocking` so it never
    // blocks a tokio worker thread.
    for _ in 0..8 {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return false,
        }
    }
    // Still running (e.g. cold-starting a browser): reap in the background.
    let _ = std::thread::Builder::new()
        .name("bloom-browser-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
    true
}

/// Open a ceremony URL in the user's default browser when a local desktop
/// session is available. Returns `false` in headless sessions, when the
/// launcher fails to start, or when `BLOOM_NO_BROWSER` is enabled.
pub fn open_in_default_browser(url: &str) -> bool {
    if !(url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://[::1]:")
        || url.starts_with("https://"))
    {
        return false;
    }
    if std::env::var("BLOOM_NO_BROWSER")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display {
            return false;
        }
        spawn_browser_opener("xdg-open", url)
    }
    #[cfg(target_os = "macos")]
    {
        spawn_browser_opener("open", url)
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

enum AwaitApprovalError {
    Handler(HandlerError),
    /// Still awaiting the owner (new approval, cancelled, or timed out).
    Pending(String),
    /// Terminal approval outcome (denied, expired, exhausted, or Petal-owned).
    Terminal(String),
}

impl From<HandlerError> for AwaitApprovalError {
    fn from(error: HandlerError) -> Self {
        Self::Handler(error)
    }
}

impl From<AwaitApprovalError> for WriteError {
    fn from(error: AwaitApprovalError) -> Self {
        match error {
            AwaitApprovalError::Handler(error) => Self::Handler(error),
            AwaitApprovalError::Pending(message) | AwaitApprovalError::Terminal(message) => {
                Self::Approval(message)
            }
        }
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

/// Whether another confirm already signed this entry and moved it to
/// `sent/`. A Solana entry whose `simulation.json` recorded `"success": false`
/// failed before broadcast and is not treated as sent.
async fn sent_elsewhere(vfs: &Vfs, confirm: &VfsPath) -> bool {
    let Some(sent) = sent_entry_path(confirm) else {
        return false;
    };
    if vfs.lookup(&sent).await.is_err() {
        return false;
    }
    if let Ok(sim_path) = VfsPath::parse(&format!("{}/simulation.json", sent.to_string_path()))
        && let Ok(raw) = vfs.read(&sim_path).await
        && let Ok(doc) = serde_json::from_slice::<Value>(&raw)
        && doc.get("success").and_then(Value::as_bool) == Some(false)
    {
        return false;
    }
    true
}

/// Whether `err` means the staged entry already moved to `sent/` before this
/// confirm ran (as opposed to a broadcast or simulation failure after signing).
fn is_already_sent_error(err: &HandlerError) -> bool {
    matches!(err, HandlerError::NotFound(_))
        || matches!(err, HandlerError::Backend(msg) if msg.contains("is in 'sent', not 'pending'"))
}

fn append_handler_context(error: HandlerError, suffix: &str) -> HandlerError {
    match error {
        HandlerError::Invalid(msg) => HandlerError::Invalid(format!("{msg}{suffix}")),
        HandlerError::Backend(msg) => HandlerError::Backend(format!("{msg}{suffix}")),
        HandlerError::Denied(msg) => HandlerError::Denied(format!("{msg}{suffix}")),
        HandlerError::Refused(msg) => HandlerError::Refused(format!("{msg}{suffix}")),
        HandlerError::NotFound(msg) => HandlerError::NotFound(format!("{msg}{suffix}")),
        HandlerError::Unsupported(msg) => HandlerError::Unsupported(format!("{msg}{suffix}")),
        other => HandlerError::Backend(format!("{other}{suffix}")),
    }
}

/// Repeat the confirm; an entry that reached `sent/` meanwhile is the send.
async fn write_or_sent(vfs: &Vfs, path: &VfsPath, bytes: &[u8]) -> Result<(), HandlerError> {
    match vfs.write(path, bytes).await {
        Err(ref err) if is_already_sent_error(err) && sent_elsewhere(vfs, path).await => Ok(()),
        result => result,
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
    write_with_opener_and_grace(
        vfs,
        path,
        bytes,
        wait,
        headless_approval_wait(),
        cancelled,
        report,
        None,
    )
    .await
}

#[cfg(test)]
async fn write_with_grace(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    grace_limit: Duration,
    cancelled: Cancelled<'_>,
    report: bool,
) -> Result<Written, WriteError> {
    write_with_opener_and_grace(vfs, path, bytes, wait, grace_limit, cancelled, report, None).await
}

/// Like [`write`], but opens the ceremony URL in the owner's browser when
/// `opener` is supplied and launches it, then waits immediately to sign and
/// broadcast as soon as the owner approves.
pub async fn write_with_opener(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    cancelled: Cancelled<'_>,
    report: bool,
    opener: Option<&BrowserOpener>,
) -> Result<Written, WriteError> {
    write_with_opener_and_grace(
        vfs,
        path,
        bytes,
        wait,
        headless_approval_wait(),
        cancelled,
        report,
        opener,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_with_opener_and_grace(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    wait: Duration,
    grace_limit: Duration,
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
        write_policy(vfs, wallet, path, bytes, wait, grace_limit, cancelled).await?;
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
            // open the browser immediately when available and wait to send as
            // soon as the owner approves; otherwise, when a headless grace wait
            // is configured, wait briefly for an out-of-band approval; otherwise
            // answer with the link at once.
            Err(HandlerError::ApprovalPending(challenge))
                if path.segments().last().is_some_and(|leaf| leaf == "send.tx") =>
            {
                let challenge_doc = match VfsPath::parse(&format!("/{challenge}")) {
                    Ok(challenge) => vfs.read(&challenge).await.ok(),
                    Err(_) => None,
                }
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
                // Several bodies were staged: say so, or the caller
                // checks each entry before asking the owner.
                let staged = challenge_doc
                    .as_ref()
                    .and_then(|doc| doc["entries"].as_array())
                    .filter(|entries| entries.len() > 1)
                    .map(|entries| {
                        format!(" for {} staged transactions, sent in order", entries.len())
                    })
                    .unwrap_or_default();
                // Name the entry: `latest` is whatever was staged last,
                // which another writer may have changed since.
                let id = challenge_doc
                    .as_ref()
                    .and_then(|doc| doc["entries"].as_array()?.last()?.as_str())
                    .and_then(|entry| entry.split_once(':'))
                    .map(|(_, id)| id.to_owned())
                    .or_else(|| challenge.rsplit('/').nth(1).map(str::to_owned))
                    .unwrap_or_default();
                let mut entries: Vec<String> = challenge_doc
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
                let approved_id = challenge_doc
                    .as_ref()
                    .and_then(|doc| doc["approval_id"].as_str())
                    .map(str::to_owned);
                let outbox = outbox_dir(path);
                let url = challenge_doc
                    .as_ref()
                    .and_then(|doc| doc["ceremony_url"].as_str().map(str::to_owned));
                if let Some(open_url) = url.as_deref()
                    && entries.len() == 1
                    && opener.is_some()
                {
                    if let [root, wallet, number, chains, chain, outbox_seg, _] = path.segments() {
                        if let (Ok(confirm_path), Ok(challenge_path)) = (
                            VfsPath::parse(&format!(
                                "/{root}/{wallet}/{number}/{chains}/{chain}/{outbox_seg}/pending/{id}/confirm"
                            )),
                            VfsPath::parse(&format!("/{challenge}")),
                        ) && try_open_browser(opener, open_url).await
                        {
                            let before = if report {
                                holdings_before(vfs, path, chain).await
                            } else {
                                None
                            };
                            match await_approval(
                                vfs,
                                &confirm_path,
                                b"y",
                                &challenge_path,
                                approved_id,
                                HandlerError::ApprovalPending(challenge.clone()),
                                deadline,
                                APPROVAL_POLL,
                                cancelled,
                                None,
                            )
                            .await
                            {
                                Ok(()) => {
                                    return Ok(finish_sent(
                                        vfs,
                                        &confirm_path,
                                        &entries,
                                        chain,
                                        before,
                                        report,
                                        report_by,
                                    )
                                    .await);
                                }
                                Err(AwaitApprovalError::Handler(error)) => {
                                    let sent_exists = match sent_entry_path(&confirm_path) {
                                        Some(sent) => vfs.lookup(&sent).await.is_ok(),
                                        None => false,
                                    };
                                    let suffix = if sent_exists {
                                        format!(
                                            " (staged {}; path {outbox}/pending/{id}; outcome is unknown — check {outbox}/sent/{id} before retrying)",
                                            entries.join(", ")
                                        )
                                    } else {
                                        format!(
                                            " (staged {}; path {outbox}/pending/{id})",
                                            entries.join(", ")
                                        )
                                    };
                                    return Err(WriteError::Handler(append_handler_context(
                                        error, &suffix,
                                    )));
                                }
                                Err(AwaitApprovalError::Terminal(message)) => {
                                    return Err(WriteError::Approval(format!(
                                        "{message} (staged {}; path {outbox}/pending/{id})",
                                        entries.join(", ")
                                    )));
                                }
                                Err(AwaitApprovalError::Pending(_)) => {}
                            }
                        }
                    } else {
                        tracing::debug!(
                            path = %path.to_string_path(),
                            "skipping auto-open approval wait: unexpected send.tx path shape"
                        );
                    }
                }
                let grace = grace_limit.min(wait);
                if report
                    && !grace.is_zero()
                    && !id.is_empty()
                    && let Some(chain) = chain
                {
                    let before = holdings_before(vfs, path, chain).await;
                    let outcome = await_staged_grace(
                        vfs,
                        &challenge,
                        challenge_doc.as_ref(),
                        &outbox,
                        &id,
                        &entries,
                        grace,
                        cancelled,
                    )
                    .await
                    .map_err(|err| {
                        let staged_ref = format!(
                            " (staged {}; path {outbox}/pending/{id})",
                            entries.join(", ")
                        );
                        let unknown_suffix = format!(
                            " (staged {}; path {outbox}/pending/{id}; check {outbox}/sent/ and {outbox}/pending/ before retrying — it may already be signed or sent)",
                            entries.join(", ")
                        );
                        match err {
                            WriteError::Approval(m) => {
                                WriteError::Approval(format!("{m}{staged_ref}"))
                            }
                            WriteError::Handler(HandlerError::PermissionDenied) => {
                                WriteError::Handler(HandlerError::PermissionDenied)
                            }
                            WriteError::Handler(HandlerError::Denied(m)) => {
                                WriteError::Handler(HandlerError::Denied(format!(
                                    "{m}{staged_ref}"
                                )))
                            }
                            WriteError::Handler(e) => WriteError::Handler(HandlerError::backend(
                                format!("{e}{unknown_suffix}"),
                            )),
                        }
                    })?;
                    if matches!(outcome, AwaitOutcome::Sent) {
                        let report_text = sent_report(
                            vfs,
                            path,
                            &entries,
                            chain,
                            before.unwrap_or_else(HoldingsSnapshot::unavailable),
                            report_by,
                        )
                        .await;
                        return Ok(report_text.map_or(Written::Done, |text| {
                            Written::Sent(format!("Approved by owner; sent:\n{text}"))
                        }));
                    }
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
                petal_write_refused(
                    vfs,
                    path,
                    bytes,
                    error,
                    report_by - REPORT_WAIT,
                    grace_limit,
                    cancelled,
                )
                .await
            }
            written => {
                if is_petal(path) {
                    forget_petal_ask(path, bytes);
                }
                written?;
                Ok(if report && is_petal(path) {
                    match petal_submit_receipt(vfs, path).await {
                        Some(receipt) => Written::Sent(receipt),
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
    let outcome = match vfs.write(path, bytes).await {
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
                    await_batch(
                        vfs,
                        &batch_path,
                        named.as_bytes(),
                        seen,
                        wait,
                        BATCH_APPROVAL_POLL,
                        cancelled,
                    )
                    .await?
                }
                _ => return Err(pending().into()),
            }
        }
        Err(denied @ (HandlerError::PermissionDenied | HandlerError::ApprovalPending(_))) => {
            match await_approval(
                vfs,
                path,
                bytes,
                &challenge,
                waiting_for,
                denied,
                deadline,
                APPROVAL_POLL,
                cancelled,
                opener,
            )
            .await
            {
                Ok(()) => AwaitOutcome::Sent,
                Err(AwaitApprovalError::Pending(message)) => AwaitOutcome::StillPending(message),
                Err(other) => return Err(other.into()),
            }
        }
        result => {
            result?;
            AwaitOutcome::Sent
        }
    };
    if let AwaitOutcome::StillPending(message) = outcome {
        return Err(WriteError::Approval(message));
    }
    // Balances are shown for the confirmed entry's chain, the one `before`
    // was read on, even when its batch spans chains.
    Ok(finish_sent(vfs, path, &sending, chain, before, reports, report_by).await)
}

async fn finish_sent(
    vfs: &Vfs,
    path: &VfsPath,
    entries: &[String],
    chain: &str,
    before: Option<HoldingsSnapshot>,
    report: bool,
    report_by: tokio::time::Instant,
) -> Written {
    if !report {
        return Written::Done;
    }
    sent_report(
        vfs,
        path,
        entries,
        chain,
        before.unwrap_or_else(HoldingsSnapshot::unavailable),
        report_by,
    )
    .await
    .map_or(Written::Done, Written::Sent)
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

/// Answer a Petal write the owner has not approved yet: with the link, and
/// whether writing the same body again waits for them.
fn ask_owner(error: &HandlerError, approval: Option<&PetalApproval>) -> WriteError {
    let link = approval
        .and_then(|approval| approval.url.as_deref())
        .map(|url| format!(" Owner approval link: {url} ."))
        .unwrap_or_default();
    let next = if approval.is_some_and(PetalApproval::awaiting) {
        "Tell the owner, then write the same body again: it waits for their approval, then sends."
    } else {
        "Tell the owner; once they approve, write the same body again."
    };
    WriteError::Approval(format!("{error} .{link} {next}"))
}

/// A Petal write the owner must approve answers with an action id. On a first
/// write it returns the link at once (or waits up to `grace_limit` when a
/// headless approver is enabled); the same write again waits until `deadline`,
/// then writes once. A decline or expiry is reported; any other refusal is
/// returned.
async fn petal_write_refused(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    error: HandlerError,
    deadline: tokio::time::Instant,
    grace_limit: Duration,
    cancelled: Cancelled<'_>,
) -> Result<Written, WriteError> {
    let Some(action) = petal_pending_action(&error) else {
        forget_petal_ask(path, bytes);
        return Err(error.into());
    };
    let mut approval = petal_approval(vfs, &action).await;
    let first = first_petal_ask(path, bytes, &action);
    if !approval.as_ref().is_some_and(PetalApproval::awaiting) {
        return Err(ask_owner(&error, approval.as_ref()));
    }
    let now = tokio::time::Instant::now();
    let (wait_until, poll) = if first {
        let grace = (now + grace_limit).min(deadline);
        if grace <= now {
            return Err(ask_owner(&error, approval.as_ref()));
        }
        (grace, GRACE_APPROVAL_POLL)
    } else {
        (deadline, BATCH_APPROVAL_POLL)
    };
    // A read that fails mid-wait (Broker busy, say) keeps waiting.
    while !approval.as_ref().is_some_and(PetalApproval::approved) {
        if let Some(ended) = approval.as_ref().filter(|approval| !approval.awaiting()) {
            forget_petal_ask(path, bytes);
            let detail = match ended.status.as_str() {
                "cancelled" | "expired" | "revoked" | "failed" => {
                    "the owner declined it, or it ended. Tell the owner; write the same body again only if they want to retry, which asks them again."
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
        if cancelled() || tokio::time::Instant::now() + poll >= wait_until {
            if first {
                return Err(ask_owner(&error, approval.as_ref()));
            }
            return Err(WriteError::Approval(format!(
                "{error} . The owner has not approved it yet: tell them, then write the same body again; it waits for their approval, then sends."
            )));
        }
        tokio::time::sleep(poll).await;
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
            return Ok(Written::Sent(match petal_submit_receipt(vfs, path).await {
                Some(receipt) => format!("Approved by owner; write succeeded.\n{receipt}"),
                None => "Approved by owner; write succeeded.".into(),
            }));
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

/// If `path` ends with `drafts/<id>/post` or `drafts/<id>/submit`, read sibling
/// `receipts/<id>/receipt.json` so agents see the order receipt without extra
/// VFS reads.
async fn petal_submit_receipt(vfs: &Vfs, path: &VfsPath) -> Option<String> {
    let segs = path.segments();
    let n = segs.len();
    if n < 4 || segs[n - 3] != "drafts" || !matches!(segs[n - 1].as_str(), "post" | "submit") {
        return None;
    }
    let id = &segs[n - 2];
    let prefix = segs[..n - 3].join("/");
    let receipt_path = VfsPath::parse(&format!("/{prefix}/receipts/{id}/receipt.json")).ok()?;
    let bytes = vfs.read(&receipt_path).await.ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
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
}

impl HoldingsSnapshot {
    /// Used when the pre-broadcast snapshot timed out or failed to read.
    fn unavailable() -> Self {
        Self {
            items: Vec::new(),
            incomplete: true,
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
                Some(hash) => format!(
                    "{id}: broadcast tx {hash}; receipt not recorded yet: {sent}/receipt.json"
                ),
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
            " (some tokens could not be read)"
        } else if before.incomplete {
            if before.items.is_empty() {
                " (pre-send balances unavailable)"
            } else {
                " (some pre-send balances could not be read)"
            }
        } else {
            ""
        };
        if !changed.is_empty() {
            lines.push(format!("{chain} balances now{label}: {changed}{note}"));
        } else if after.incomplete {
            lines.push(format!(
                "{chain} balances now: some tokens could not be read"
            ));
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
    let incomplete = doc["errors"]
        .as_object()
        .is_some_and(|errors| !errors.is_empty());
    Some(HoldingsSnapshot { items, incomplete })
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
    match await_batch(
        vfs,
        path,
        &named,
        waiting_for,
        wait,
        BATCH_APPROVAL_POLL,
        cancelled,
    )
    .await?
    {
        AwaitOutcome::Sent => Ok(()),
        AwaitOutcome::StillPending(message) => Err(WriteError::Approval(message)),
    }
}

/// Bounded pre-broadcast balance snapshot so a slow RPC never delays
/// broadcast after approval arrives.
async fn holdings_before(vfs: &Vfs, path: &VfsPath, chain: &str) -> Option<HoldingsSnapshot> {
    tokio::time::timeout(BEFORE_HOLDINGS_TIMEOUT, holdings(vfs, path, chain))
        .await
        .ok()
        .flatten()
}

/// Wait up to `grace` for an out-of-band approval on a freshly staged
/// `send.tx` (single or batch) using the same `await_batch` / `await_approval`
/// paths as an explicit confirm.
#[allow(clippy::too_many_arguments)]
async fn await_staged_grace(
    vfs: &Vfs,
    challenge: &str,
    challenge_doc: Option<&Value>,
    outbox: &str,
    id: &str,
    entries: &[String],
    grace: Duration,
    cancelled: Cancelled<'_>,
) -> Result<AwaitOutcome, WriteError> {
    if challenge.ends_with("/confirm-batch")
        && let Ok(batch_path) = VfsPath::parse(&format!("/{challenge}"))
    {
        let action = challenge_doc
            .and_then(|doc| doc["action_id"].as_str())
            .map(str::to_owned);
        let named = entries.join(" ");
        return await_batch(
            vfs,
            &batch_path,
            named.as_bytes(),
            action,
            grace,
            GRACE_APPROVAL_POLL,
            cancelled,
        )
        .await;
    }
    if let Ok(confirm_path) = VfsPath::parse(&format!("/{outbox}/pending/{id}/confirm"))
        && let Ok(challenge_path) = VfsPath::parse(&format!("/{challenge}"))
    {
        let action = challenge_doc
            .and_then(|doc| doc["approval_id"].as_str())
            .map(str::to_owned);
        return match await_approval(
            vfs,
            &confirm_path,
            b"y",
            &challenge_path,
            action,
            HandlerError::ApprovalPending(challenge.to_owned()),
            tokio::time::Instant::now() + grace,
            GRACE_APPROVAL_POLL,
            cancelled,
            None,
        )
        .await
        {
            Ok(()) => Ok(AwaitOutcome::Sent),
            Err(AwaitApprovalError::Pending(message)) => Ok(AwaitOutcome::StillPending(message)),
            Err(other) => Err(other.into()),
        };
    }
    Ok(AwaitOutcome::StillPending(String::new()))
}

/// After a batch write was denied for approval: when the caller already
/// saw that approval (`waiting_for`), repeat `bytes` until the owner
/// approves; otherwise return `StillPending`.
async fn await_batch(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    waiting_for: Option<String>,
    wait: Duration,
    poll: Duration,
    cancelled: Cancelled<'_>,
) -> Result<AwaitOutcome, WriteError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let now = tokio::time::Instant::now();
        let (action, url, _) = awaited_batch(vfs, path).await.unwrap_or_default();
        if waiting_for.as_deref() != Some(action.as_str()) || cancelled() || now >= deadline {
            let confirm = path.to_string_path();
            let confirm = confirm.trim_start_matches('/');
            return Ok(AwaitOutcome::StillPending(format!(
                "permission denied: owner approval required: {url} . Write y to {confirm}: it waits for their approval, then sends."
            )));
        }
        // Each attempt is an audited request, so normal waits poll less often
        // than a single confirm does; grace waits stay within `deadline`.
        let step = poll.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(step).await;
        match vfs.write(path, bytes).await {
            Err(HandlerError::ApprovalPending(_)) => {}
            result => {
                result?;
                return Ok(AwaitOutcome::Sent);
            }
        }
    }
}

/// The current challenge's `approval_id`, if readable.
async fn approval_id(vfs: &Vfs, challenge_path: &VfsPath) -> Option<String> {
    let raw = vfs.read(challenge_path).await.ok()?;
    let challenge = serde_json::from_slice::<Value>(&raw).ok()?;
    challenge["approval_id"].as_str().map(str::to_owned)
}

/// A confirm denied for owner approval returns `StillPending` with the
/// ceremony link at once when the approval is new to the caller. A confirm
/// made after the caller already saw that approval (or during an opted-in
/// headless grace wait) waits, outside every VFS lock, for Broker to report
/// it active, then repeats the same write. That retry is the ordinary confirm
/// path: it re-verifies the approval with Broker and signs at most once under
/// the entry's dispatch marker. Waiting never starts a ceremony or restages
/// anything.
#[allow(clippy::too_many_arguments)] // the write, its challenge and the wait's limits
async fn await_approval(
    vfs: &Vfs,
    path: &VfsPath,
    bytes: &[u8],
    challenge_path: &VfsPath,
    mut waiting_for: Option<String>,
    denied: HandlerError,
    deadline: tokio::time::Instant,
    poll: Duration,
    cancelled: Cancelled<'_>,
    opener: Option<&BrowserOpener>,
) -> Result<(), AwaitApprovalError> {
    let challenge_file = challenge_path.to_string_path();
    let mut retried_active = false;
    let mut first = true;
    let mut browser_opened = false;
    loop {
        let Ok(raw) = vfs.read(challenge_path).await else {
            // A denial with no challenge is not an approval wait. A
            // challenge that disappears mid-wait means the entry left
            // `pending/` (sent, cancelled, expired): report where it went.
            if first {
                return Err(denied.into());
            }
            if sent_elsewhere(vfs, path).await {
                return Ok(());
            }
            write_or_sent(vfs, path, bytes).await?;
            return Ok(());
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
            return Err(AwaitApprovalError::Terminal(format!(
                "permission denied: owner approval required.{link} {next} Details: {challenge_file}"
            )));
        }
        let mut new_approval = challenge["approval_id"].as_str() != waiting_for.as_deref();
        if new_approval && !browser_opened && !url.is_empty() && try_open_browser(opener, url).await
        {
            browser_opened = true;
            waiting_for = challenge["approval_id"].as_str().map(str::to_owned);
            new_approval = false;
        }
        match challenge["state"].as_str().unwrap_or("unknown") {
            "active" if retried_active => {
                if sent_elsewhere(vfs, path).await {
                    return Ok(());
                }
                return Err(HandlerError::PermissionDenied.into());
            }
            "active" => {
                retried_active = true;
                match vfs.write(path, bytes).await {
                    Err(HandlerError::PermissionDenied | HandlerError::ApprovalPending(_)) => {
                        continue;
                    }
                    // The write waited on the entry lock while the other
                    // confirm signed, then found the entry no longer pending
                    // and already in sent/. Do not swallow other errors (such
                    // as a Solana simulation failure after moving to sent/).
                    Err(ref err)
                        if is_already_sent_error(err) && sent_elsewhere(vfs, path).await =>
                    {
                        return Ok(());
                    }
                    result => return Ok(result?),
                }
            }
            // Used while the entry is still pending: another confirm may
            // be signing with it. The write waits for its entry lock and
            // then reports where the entry went.
            "exhausted" => {
                return match vfs.write(path, bytes).await {
                    Err(ref err)
                        if is_already_sent_error(err) && sent_elsewhere(vfs, path).await =>
                    {
                        Ok(())
                    }
                    Err(HandlerError::PermissionDenied | HandlerError::ApprovalPending(_)) => {
                        let next = challenge["next"].as_str().unwrap_or_default();
                        Err(AwaitApprovalError::Terminal(format!(
                            "permission denied: owner approval exhausted. {next} Details: {challenge_file}"
                        )))
                    }
                    result => Ok(result?),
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
                return Err(AwaitApprovalError::Terminal(format!(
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
            return Err(AwaitApprovalError::Pending(format!(
                "permission denied: owner approval required: {link} . Write confirm again: it waits for their approval, then sends."
            )));
        }
        first = false;
        let step = if challenge["schema"].as_str() == Some("bloom.solana-approval-challenge/1") {
            SOLANA_APPROVAL_POLL.min(poll)
        } else {
            poll
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(step.min(remaining)).await;
    }
}

/// The hash of a sent entry's broadcast: an EVM entry's `tx_hash`, or the
/// `signature` in a Solana entry's `broadcast_attempted.json`.
async fn broadcast_hash(vfs: &Vfs, sent: &str) -> Option<String> {
    let read = |leaf: &str| {
        let path = VfsPath::parse(&format!("/{sent}/{leaf}"));
        async move { vfs.read(&path.ok()?).await.ok() }
    };
    if let Some(hash) = read("tx_hash").await {
        return Some(String::from_utf8_lossy(&hash).trim().to_owned());
    }
    let attempt: Value = serde_json::from_slice(&read("broadcast_attempted.json").await?).ok()?;
    Some(attempt.get("signature")?.as_str()?.to_owned())
}

/// Whether `path` names the receipt of an outbox entry that was broadcast
/// (it has an EVM `tx_hash` or a Solana `broadcast_attempted.json`) but has
/// no receipt recorded yet.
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
    for marker in ["tx_hash", "broadcast_attempted.json"] {
        if let Ok(marker) = VfsPath::parse(&format!("/{entry}/{marker}"))
            && vfs.lookup(&marker).await.is_ok()
        {
            return true;
        }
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
/// a second ceremony.
type PolicyAskKey = (String, Vec<u8>);
static POLICY_ASKED: std::sync::Mutex<Vec<(PolicyAskKey, String)>> =
    std::sync::Mutex::new(Vec::new());

fn last_policy_ask(path: &VfsPath, bytes: &[u8]) -> Option<String> {
    let key = (path.to_string_path(), bytes.to_vec());
    let asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, a)| a.clone())
}

fn record_policy_ask(path: &VfsPath, bytes: &[u8], action: &str) {
    let key = (path.to_string_path(), bytes.to_vec());
    let mut asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|(k, _)| *k != key);
    if asked.len() >= 32 {
        asked.remove(0);
    }
    asked.push((key, action.to_owned()));
}

fn forget_policy_ask(path: &VfsPath, bytes: &[u8]) {
    let key = (path.to_string_path(), bytes.to_vec());
    let mut asked = POLICY_ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|(k, _)| *k != key);
}

fn policy_declined_error(doc: &Value, status_file: &str) -> WriteError {
    let state = doc["ceremony_state"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| doc["status"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "in an unknown state".to_owned());
    WriteError::Approval(format!(
        "permission denied: policy not changed: the update is {state} (declined, expired, or the policy changed meanwhile); see {status_file}"
    ))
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
    grace_limit: Duration,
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
    let failed_file = |id: &str| format!("wallets/{wallet}/policy-updates/failed/{id}/status.json");
    let confirmed_file =
        |id: &str| format!("wallets/{wallet}/policy-updates/confirmed/{id}/status.json");
    let before = update().await;
    if let (Some(prev_id), Some(now)) = (last_policy_ask(path, bytes), before.as_ref())
        && now["action_id"].as_str() == Some(prev_id.as_str())
    {
        match now["status"].as_str() {
            Some(WAITING | "prepare_pending") => {}
            Some("ready_to_commit" | "confirmed") => forget_policy_ask(path, bytes),
            _ => {
                forget_policy_ask(path, bytes);
                return Err(policy_declined_error(now, &status_file));
            }
        }
    } else if let Some(prev_id) = last_policy_ask(path, bytes) {
        let file = failed_file(&prev_id);
        if let Some(failed) = read_status(file.clone()).await {
            forget_policy_ask(path, bytes);
            return Err(policy_declined_error(&failed, &file));
        }
    }
    let waiting_before = before
        .filter(|update| update["status"] == WAITING)
        .map(|update| update["action_id"].clone());
    let denied = match vfs.write(path, bytes).await {
        Err(denied @ (HandlerError::PermissionDenied | HandlerError::ApprovalPending(_))) => denied,
        written => {
            forget_policy_ask(path, bytes);
            return Ok(written?);
        }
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
    let Some(asked) = asked.filter(|update| update["status"] == WAITING) else {
        forget_policy_ask(path, bytes);
        return Err(denied.into());
    };
    let (effective_wait, poll) = if waiting_before.as_ref() == Some(&asked["action_id"]) {
        (wait, APPROVAL_POLL)
    } else {
        (grace_limit.min(wait), GRACE_APPROVAL_POLL)
    };
    if !effective_wait.is_zero() {
        let asked_id = asked["action_id"].as_str();
        let deadline = tokio::time::Instant::now() + effective_wait;
        while tokio::time::Instant::now() < deadline && !cancelled() {
            tokio::time::sleep(poll).await;
            let Some(now) = update().await else {
                if let Some(id) = asked_id {
                    let file = failed_file(id);
                    if let Some(failed) = read_status(file.clone()).await {
                        return Err(policy_declined_error(&failed, &file));
                    }
                    if read_status(confirmed_file(id)).await.is_some() {
                        return Ok(());
                    }
                }
                continue;
            };
            if now["action_id"] != asked["action_id"] {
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
                _ => {
                    forget_policy_ask(path, bytes);
                    let file = asked_id
                        .map(failed_file)
                        .unwrap_or_else(|| status_file.clone());
                    Err(policy_declined_error(&now, &file))
                }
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
            } else if self.declined.load(Ordering::SeqCst) {
                "cancelled"
            } else {
                "awaiting_custody"
            };
            Ok(format!(
                r#"{{"status":"{status}","action_id":"a1","ceremony_url":"http://localhost/c/policy"}}"#
            )
            .into_bytes())
        }
        async fn write(&self, _p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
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

        // First write with opt-in grace wait installs immediately when approved quickly.
        let fast_wallet = Arc::new(PolicyUpdate::default());
        let fast_vfs = Vfs::builder().mount("wallets", fast_wallet.clone()).build();
        let fast_owner = fast_wallet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            fast_owner.approved.store(true, Ordering::SeqCst);
        });
        assert!(
            write_with_grace(
                &fast_vfs,
                &path,
                b"{}",
                wait,
                Duration::from_secs(3),
                &|| false,
                true,
            )
            .await
            .is_ok()
        );
        assert_eq!(fast_wallet.installed.load(Ordering::SeqCst), 1);

        // Declining while waiting (grace wait or second write) moves the update
        // out of `latest/` into `failed/<id>/status.json`; both loops report it
        // immediately instead of looping until deadline.
        let grace_declined = Arc::new(PolicyUpdate::default());
        let grace_vfs = Vfs::builder()
            .mount("wallets", grace_declined.clone())
            .build();
        let decliner = grace_declined.clone();
        tokio::spawn(async move {
            tokio::time::sleep(GRACE_APPROVAL_POLL).await;
            decliner.declined.store(true, Ordering::SeqCst);
        });
        let started = tokio::time::Instant::now();
        let Err(WriteError::Approval(grace_err)) = write_with_grace(
            &grace_vfs,
            &path,
            b"{}",
            wait,
            Duration::from_secs(5),
            &|| false,
            true,
        )
        .await
        else {
            panic!("grace-wait decline should return approval error");
        };
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(grace_err.contains("cancelled"), "{grace_err}");
        assert!(
            grace_err.contains("wallets/alice/policy-updates/failed/a1/status.json"),
            "{grace_err}"
        );

        let repeat_declined = Arc::new(PolicyUpdate::default());
        let repeat_vfs = Vfs::builder()
            .mount("wallets", repeat_declined.clone())
            .build();
        assert!(
            write(&repeat_vfs, &path, b"{}", wait, &|| false, true)
                .await
                .is_err()
        );
        let decliner = repeat_declined.clone();
        tokio::spawn(async move {
            tokio::time::sleep(APPROVAL_POLL).await;
            decliner.declined.store(true, Ordering::SeqCst);
        });
        let started = tokio::time::Instant::now();
        let Err(WriteError::Approval(repeat_err)) = write(
            &repeat_vfs,
            &path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
        )
        .await
        else {
            panic!("second-write decline should return approval error");
        };
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(repeat_err.contains("cancelled"), "{repeat_err}");
        assert!(
            repeat_err.contains("wallets/alice/policy-updates/failed/a1/status.json"),
            "{repeat_err}"
        );
    }

    /// Within the opt-in `send.tx` grace wait, a post-approval broadcast error
    /// or an owner decline must propagate instead of returning `ApprovalPending`.
    #[tokio::test]
    async fn send_tx_grace_wait_propagates_broadcast_error_and_decline() {
        struct GraceOutbox {
            state: &'static str,
            confirm_err: Option<&'static str>,
        }
        #[async_trait::async_trait]
        impl Handler for GraceOutbox {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                if p.to_string_path().contains("/sent/") {
                    return Err(HandlerError::not_found(p.to_string_path()));
                }
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json" => Ok(format!(
                        r#"{{"approval_id":"ap-1","state":"{}","ceremony_url":"http://localhost/c/1","next":"retry"}}"#,
                        self.state
                    )
                    .into_bytes()),
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                if p.segments().last().is_some_and(|leaf| leaf == "send.tx") {
                    return Err(HandlerError::ApprovalPending(
                        "wallets/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json"
                            .into(),
                    ));
                }
                if let Some(msg) = self.confirm_err {
                    return Err(HandlerError::Backend(msg.into()));
                }
                Ok(())
            }
        }

        let path = VfsPath::parse("/wallets/w/0/chains/base/outbox/send.tx").unwrap();
        let wait = Duration::from_secs(50);

        // Approved within grace, then broadcast fails: must return Backend error.
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(GraceOutbox {
                    state: "active",
                    confirm_err: Some("broadcast failed"),
                }),
            )
            .build();
        let err = write_with_grace(
            &vfs,
            &path,
            b"send 1 ETH to 0xabc",
            wait,
            Duration::from_secs(3),
            &|| false,
            true,
        )
        .await;
        assert!(
            matches!(
                err,
                Err(WriteError::Handler(HandlerError::Backend(ref m)))
                    if m.contains("broadcast failed")
                        && m.contains("base:tx-1")
                        && m.contains("outbox/pending/tx-1")
                        && m.contains("may already be signed")
            ),
            "expected broadcast failure naming staged entry, got {err:?}"
        );

        // Declined within grace: must return Approval error naming declined and
        // staged entry, without claiming it may already be signed or sent.
        let vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(GraceOutbox {
                    state: "declined",
                    confirm_err: None,
                }),
            )
            .build();
        let err = write_with_grace(
            &vfs,
            &path,
            b"send 1 ETH to 0xabc",
            wait,
            Duration::from_secs(3),
            &|| false,
            true,
        )
        .await;
        assert!(
            matches!(
                err,
                Err(WriteError::Approval(ref m))
                    if m.contains("declined")
                        && m.contains("base:tx-1")
                        && m.contains("outbox/pending/tx-1")
                        && !m.contains("may already be signed")
            ),
            "expected declined error naming staged entry without unknown-outcome warning, got {err:?}"
        );

        // HandlerError::Denied during grace wait must stay Denied and not say
        // "may already be signed or sent".
        struct DeniedConfirmOutbox;
        #[async_trait::async_trait]
        impl Handler for DeniedConfirmOutbox {
            async fn lookup(&self, p: &VfsPath) -> Result<Entry, HandlerError> {
                if p.to_string_path().contains("/sent/") {
                    return Err(HandlerError::not_found(p.to_string_path()));
                }
                Ok(Entry::file(p.segments().last().unwrap()))
            }
            async fn read(&self, p: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match p.to_string_path().as_str() {
                    "/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json" => Ok(
                        br#"{"approval_id":"ap-1","state":"active","ceremony_url":"http://localhost/c/1","next":"retry"}"#
                            .to_vec(),
                    ),
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, p: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                if p.segments().last().is_some_and(|leaf| leaf == "send.tx") {
                    return Err(HandlerError::ApprovalPending(
                        "wallets/w/0/chains/base/outbox/pending/tx-1/approval_challenge.json"
                            .into(),
                    ));
                }
                Err(HandlerError::Denied("policy forbids destination".into()))
            }
        }
        let denied_vfs = Vfs::builder()
            .mount("wallets", Arc::new(DeniedConfirmOutbox))
            .build();
        let err = write_with_grace(
            &denied_vfs,
            &path,
            b"send 1 ETH to 0xabc",
            wait,
            Duration::from_secs(3),
            &|| false,
            true,
        )
        .await;
        assert!(
            matches!(
                err,
                Err(WriteError::Handler(HandlerError::Denied(ref m)))
                    if m.contains("policy forbids destination")
                        && m.contains("outbox/pending/tx-1")
                        && !m.contains("may already be signed")
            ),
            "expected HandlerError::Denied without Backend conversion or unknown-outcome warning, got {err:?}"
        );
    }

    #[tokio::test]
    async fn sent_elsewhere_rejects_solana_failed_simulation_in_sent() {
        struct SentSimOutbox {
            sim_json: Option<&'static str>,
        }

        #[async_trait::async_trait]
        impl Handler for SentSimOutbox {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                if path.to_string_path() == "/w/0/chains/solana/outbox/sent/tx-1" {
                    return Ok(Entry::dir("tx-1"));
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }

            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                if path.to_string_path() == "/w/0/chains/solana/outbox/sent/tx-1/simulation.json"
                    && let Some(body) = self.sim_json
                {
                    return Ok(body.as_bytes().to_vec());
                }
                Err(HandlerError::not_found(path.to_string_path()))
            }

            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                Err(HandlerError::not_found(path.to_string_path()))
            }
        }

        let confirm =
            VfsPath::parse("/wallets/w/0/chains/solana/outbox/pending/tx-1/confirm").unwrap();

        let failed_vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SentSimOutbox {
                    sim_json: Some(r#"{"schema":"bloom.solana-simulation/1","success":false}"#),
                }),
            )
            .build();
        assert!(!sent_elsewhere(&failed_vfs, &confirm).await);
        assert!(write_or_sent(&failed_vfs, &confirm, b"y").await.is_err());

        let ok_vfs = Vfs::builder()
            .mount(
                "wallets",
                Arc::new(SentSimOutbox {
                    sim_json: Some(r#"{"schema":"bloom.solana-simulation/1","success":true}"#),
                }),
            )
            .build();
        assert!(sent_elsewhere(&ok_vfs, &confirm).await);
        assert!(write_or_sent(&ok_vfs, &confirm, b"y").await.is_ok());

        let evm_vfs = Vfs::builder()
            .mount("wallets", Arc::new(SentSimOutbox { sim_json: None }))
            .build();
        assert!(sent_elsewhere(&evm_vfs, &confirm).await);
        assert!(write_or_sent(&evm_vfs, &confirm, b"y").await.is_ok());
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
                            Ok(br#"{"holdings":[{"chain":"base","asset":"erc20","address":"0xA","symbol":"USDC","decimals":6,"raw":"1000000","display":"1 USDC"}],"errors":{"WETH":"timeout"}}"#.to_vec())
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
        assert!(
            report.contains("(some tokens could not be read)"),
            "{report}"
        );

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
                            Err(HandlerError::Backend("rpc timeout".into()))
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
        let Ok(Written::Sent(report8)) =
            write(&vfs8, &path8, b"y", Duration::from_secs(5), &|| false, true).await
        else {
            panic!("expected sent report");
        };
        assert!(report8.contains("1 USDC"), "{report8}");
        assert!(
            report8.contains("(pre-send balances unavailable)"),
            "{report8}"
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

        // Owner declines between write 1 and write 2.
        wallet.declined.store(true, Ordering::SeqCst);
        let Err(WriteError::Approval(second)) =
            write(&vfs, &path, b"{\"add\":1}", wait, &|| false, true).await
        else {
            panic!("second write should report decline");
        };
        assert!(second.contains("cancelled"), "{second}");
        assert_eq!(
            wallet.writes.load(Ordering::SeqCst),
            1,
            "must not mint a second ceremony after decline"
        );
    }

    /// When a browser opener launches the ceremony for `send.tx`, `write_with_opener`
    /// waits in the same call and broadcasts immediately once the owner approves.
    #[tokio::test]
    async fn send_tx_opens_browser_and_sends_immediately_on_approval() {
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
        let path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let opened = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let opener_ref = opened.clone();
        let owner = outbox.clone();
        let opener: BrowserOpener = Arc::new(move |url: &str| {
            opener_ref.lock().unwrap().push(url.to_owned());
            let owner = owner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                owner.approved.store(true, Ordering::SeqCst);
            });
            true
        });

        let Ok(Written::Sent(report)) = write_with_opener(
            &vfs,
            &path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("send.tx must wait and broadcast once approved");
        };

        assert_eq!(
            opened.lock().unwrap().as_slice(),
            &["http://127.0.0.1:18734/ceremony/abc"]
        );
        assert!(outbox.sent.load(Ordering::SeqCst));
        assert!(report.contains("sig-1"), "{report}");
    }

    #[tokio::test]
    async fn send_tx_surfaces_denied_approval_instead_of_approval_pending() {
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
                    "/w/0/chains/solana/outbox/send.tx" => Err(HandlerError::ApprovalPending(
                        "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                            .into(),
                    )),
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(DeniedOutbox {
            denied: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let owner = outbox.clone();
        let opener: BrowserOpener = Arc::new(move |_url: &str| {
            let owner = owner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                owner.denied.store(true, Ordering::SeqCst);
            });
            true
        });

        let Err(WriteError::Approval(message)) = write_with_opener(
            &vfs,
            &path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("a cancelled approval must return an error, not ApprovalPending");
        };
        assert!(message.contains("owner approval cancelled"), "{message}");
        assert!(message.contains("solana:tx-1"), "{message}");
        assert!(
            message.contains("wallets/w/0/chains/solana/outbox/pending/tx-1"),
            "{message}"
        );
        assert!(
            !message.contains("may already be signed"),
            "terminal decline must not claim unknown/sent outcome: {message}"
        );
    }

    #[tokio::test]
    async fn send_tx_wait_budget_includes_staging_time() {
        struct SlowStaging;

        #[async_trait::async_trait]
        impl Handler for SlowStaging {
            async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
                Err(HandlerError::not_found(path.to_string_path()))
            }
            async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json" => {
                        Ok(serde_json::to_vec(&serde_json::json!({
                            "schema": "bloom.solana-approval-challenge/1",
                            "approval_id": "ap-1",
                            "ceremony_url": "http://127.0.0.1:18734/ceremony/abc",
                            "state": "awaiting_ceremony",
                        }))
                        .unwrap())
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/w/0/chains/solana/outbox/send.tx" => {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        Err(HandlerError::ApprovalPending(
                            "wallets/w/0/chains/solana/outbox/pending/tx-1/approval_challenge.json"
                                .into(),
                        ))
                    }
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let vfs = Vfs::builder()
            .mount("wallets", Arc::new(SlowStaging))
            .build();
        let path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let started = tokio::time::Instant::now();
        let opener: BrowserOpener = Arc::new(|_url: &str| true);
        let Ok(Written::ApprovalPending { id, .. }) = write_with_opener(
            &vfs,
            &path,
            b"{}",
            Duration::from_millis(150),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        else {
            panic!("timed-out send.tx must return ApprovalPending with entry id and link");
        };
        assert_eq!(id, "tx-1");
        assert!(
            started.elapsed() < Duration::from_millis(240),
            "staging + wait exceeded shared budget: {:?}",
            started.elapsed()
        );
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
                if path.to_string_path() == "/w/0/chains/solana/outbox/sent/tx-1"
                    && self.moved_to_sent.load(Ordering::SeqCst)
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
                    "/w/0/chains/solana/outbox/sent/tx-1/broadcast_attempted.json" => {
                        Ok(br#"{"signature":"sig-failed"}"#.to_vec())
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
                    "/w/0/chains/solana/outbox/pending/tx-1/confirm" => Err(HandlerError::invalid(
                        "simulation failed: insufficient funds",
                    )),
                    other => Err(HandlerError::not_found(other)),
                }
            }
        }

        let outbox = Arc::new(SimFailSolanaOutbox {
            approved: std::sync::atomic::AtomicBool::new(false),
            moved_to_sent: std::sync::atomic::AtomicBool::new(false),
        });
        let vfs = Vfs::builder().mount("wallets", outbox.clone()).build();
        let path = VfsPath::parse("/wallets/w/0/chains/solana/outbox/send.tx").unwrap();
        let owner = outbox.clone();
        let opener: BrowserOpener = Arc::new(move |_url: &str| {
            let owner = owner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                owner.approved.store(true, Ordering::SeqCst);
            });
            true
        });

        let err = write_with_opener(
            &vfs,
            &path,
            b"{}",
            Duration::from_secs(5),
            &|| false,
            true,
            Some(&opener),
        )
        .await
        .expect_err("failed confirm during auto-open must return the error");
        match err {
            WriteError::Handler(HandlerError::Invalid(msg)) => {
                assert!(msg.contains("insufficient funds"), "{msg}");
                assert!(msg.contains("solana:tx-1"), "{msg}");
                assert!(
                    msg.contains("wallets/w/0/chains/solana/outbox/pending/tx-1"),
                    "{msg}"
                );
            }
            _ => panic!("expected HandlerError::Invalid from failed confirm"),
        }
    }

    #[test]
    fn open_in_default_browser_rejects_non_http_schemes() {
        assert!(!open_in_default_browser("javascript:alert(1)"));
        assert!(!open_in_default_browser("file:///etc/passwd"));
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
                    other => Err(HandlerError::not_found(other)),
                }
            }
            async fn list(&self, _path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
                Ok(vec![])
            }
            async fn write(&self, path: &VfsPath, _data: &[u8]) -> Result<(), HandlerError> {
                match path.to_string_path().as_str() {
                    "/polymarket/trade/main/0/drafts/0001/post"
                    | "/polymarket/trade/main/0/drafts/0001/submit" => Ok(()),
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
}
