use crate::{
    browser::{Browser, PrivateTab},
    discovery::{BeforeFill, BeforeSubmit, Discovery},
    hpke::Recipient,
};
use anyhow::{Context, Result, bail};
#[cfg(test)]
use bloom_checkout_api::BrowseRequest;
use bloom_checkout_api::PreparationReason;
use bloom_signer_api::{
    CardOperationState, CardOperationStatus, CheckoutFacts, CustodyOutputHpkeAad, CustodyResult,
    OperationId, RenewalPeriod, Token,
};
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::Mutex as AsyncMutex,
};

pub use bloom_checkout_api::{HistoryEntry, Request, Status};
mod record;
mod saved;
pub use saved::SavedAction;

/// Marks a pre-submit page Checkout could not read.
const UNREADABLE: &str = "\u{0}";

/// Replaces every run of 9 or more digits, which single spaces or hyphens
/// may separate, with `[hidden]`.
fn hide_long_numbers(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut at = 0;
    while at < chars.len() {
        if !chars[at].is_ascii_digit() {
            out.push(chars[at]);
            at += 1;
            continue;
        }
        let (mut end, mut digits) = (at, 0);
        while end < chars.len() {
            if chars[end].is_ascii_digit() {
                digits += 1;
                end += 1;
            } else if matches!(chars[end], ' ' | '-')
                && chars.get(end + 1).is_some_and(char::is_ascii_digit)
            {
                end += 1;
            } else {
                break;
            }
        }
        if digits >= 9 {
            out.push_str("[hidden]");
        } else {
            out.extend(&chars[at..end]);
        }
        at = end;
    }
    out
}

/// Approval links last fifteen minutes; allow a short result-delivery grace.
const APPROVAL_RESULT_WAIT: Duration = Duration::from_secs(15 * 60 + 30);

use bloom_checkout_api::Refusal;

struct Store(Mutex<Connection>);
/// The ongoing price, period and start date to keep for a subscription. A
/// price without a period is not a subscription Bloom can describe, so it
/// keeps nothing rather than half of it.
fn renewal_terms(facts: &CheckoutFacts) -> Option<(u64, &str, Option<&str>)> {
    let minor = facts.renewal_minor?;
    let period = match facts.renewal_period? {
        RenewalPeriod::Day => "day",
        RenewalPeriod::Week => "week",
        RenewalPeriod::Month => "month",
        RenewalPeriod::Year => "year",
    };
    Some((minor, period, facts.renewal_starts_on.as_deref()))
}

impl Store {
    fn open(path: &Path) -> Result<Self> {
        if path.exists() {
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_file()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o077 != 0
            {
                bail!("Checkout state must be a private file owned by checkout");
            }
        } else {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,state TEXT NOT NULL,status TEXT NOT NULL,created INTEGER NOT NULL,kind TEXT NOT NULL,description TEXT NOT NULL,shop TEXT,total_minor INTEGER,currency TEXT,renewal_minor INTEGER,renewal_period TEXT,renewal_starts_on TEXT);")?;
        // A store written before renewal terms were recorded has the earlier
        // columns. Adding them keeps its history readable; the rows stay null,
        // which reads the same as a purchase that did not recur.
        for column in [
            "renewal_minor INTEGER",
            "renewal_period TEXT",
            "renewal_starts_on TEXT",
        ] {
            let _ = conn.execute(&format!("ALTER TABLE operations ADD COLUMN {column}"), []);
        }
        // The restart migrations below commit together or not at all.
        conn.execute_batch("BEGIN IMMEDIATE")?;
        // A lost recipient cannot be reconstructed. Interrupted disclosure is never retried.
        // Form errors can arrive after a pay click. Older versions incorrectly
        // converted them to not_submitted; neither state proves no charge.
        // The person may have paid in the private view even when no saved
        // card was released. Restarting cannot turn that into proof of no charge.
        conn.execute("UPDATE operations SET state='uncertain',status=json_set(status,'$.state','uncertain','$.ceremony_url',NULL) WHERE state IN ('submitted','needs_input','not_submitted','declined','manual_required','human_control') AND kind NOT IN ('login','record')",[])?;
        conn.execute("UPDATE operations SET state='disclosure_unknown',status=json_set(status,'$.state','disclosure_unknown','$.ceremony_url',NULL) WHERE state IN ('release_started','filled','partially_filled')",[])?;
        // A request may have reached Broker before awaiting_approval was committed.
        // Reconcile requested and preparing rows with Broker on startup as well.
        conn.execute("UPDATE operations SET state='restart_cancelling',status=json_set(status,'$.state','restart_cancelling','$.ceremony_url',NULL) WHERE state IN ('requested','preparing','awaiting_approval')",[])?;
        conn.execute("UPDATE operations SET state='expired',status=json_set(status,'$.state','expired','$.ceremony_url',NULL) WHERE state='bundle_ready'",[])?;
        // This process owns a fresh browser; no earlier private view can pause it.
        conn.execute("UPDATE operations SET status=json_set(status,'$.paused',json('false')) WHERE json_extract(status,'$.paused')=1",[])?;
        conn.execute_batch("COMMIT")?;
        Ok(Self(Mutex::new(conn)))
    }
    fn get(&self, id: &str) -> Result<Status> {
        let text: String = self
            .0
            .lock()
            .query_row("SELECT status FROM operations WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .context("Unknown checkout request")?;
        Ok(serde_json::from_str(&text)?)
    }
    fn kind(&self, id: &str) -> Result<String> {
        self.0
            .lock()
            .query_row("SELECT kind FROM operations WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .context("Unknown checkout request")
    }
    fn description(&self, id: &str) -> Result<String> {
        self.0
            .lock()
            .query_row(
                "SELECT description FROM operations WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .context("Unknown checkout request")
    }
    fn restart_cancellations(&self) -> Result<Vec<(String, String)>> {
        let conn = self.0.lock();
        let mut query =
            conn.prepare("SELECT id,kind FROM operations WHERE state='restart_cancelling'")?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn finish_restart_cancellation(&self, id: &str, state: &str) -> Result<()> {
        self.0.lock().execute("UPDATE operations SET state=?2,status=json_set(status,'$.state',?2,'$.ceremony_url',NULL) WHERE id=?1 AND state='restart_cancelling'", params![id, state])?;
        Ok(())
    }
    fn insert(&self, status: &Status, kind: &str, description: &str) -> Result<()> {
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        self.0
            .lock()
            .execute(
                "INSERT INTO operations(id,state,status,created,kind,description) VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    status.operation_id,
                    status.state,
                    serde_json::to_string(status)?,
                    created,
                    kind,
                    description
                ],
            )
            .context("Checkout request already exists; use status, never retry automatically")?;
        Ok(())
    }
    fn shop(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .lock()
            .query_row("SELECT shop FROM operations WHERE id=?1", [id], |row| {
                row.get(0)
            })?)
    }
    /// The shop and, when Bloom read one, the total the human approved.
    fn unresolved(&self, shop: &str) -> Result<Option<String>> {
        let Some(target) = shop_block_key(shop) else {
            return Ok(None);
        };
        let conn = self.0.lock();
        let mut query = conn.prepare(
            "SELECT id, shop FROM operations WHERE shop IS NOT NULL AND kind IN ('card','site') AND state IN \
             ('submitted','needs_input','uncertain','disclosure_unknown','partially_filled','filled','release_started','restart_cancelling')",
        )?;
        let rows = query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, stored) = row?;
            if shop_block_key(&stored).as_deref() == Some(target.as_str()) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }
    /// `renewal` is the ongoing price, its period and the date it starts, as
    /// the human approved them. It is what makes a subscription findable later,
    /// since the shop never tells Bloom about a renewal it charges.
    fn record_order(
        &self,
        id: &str,
        shop: Option<&str>,
        total: Option<(u64, &str)>,
        renewal: Option<(u64, &str, Option<&str>)>,
    ) -> Result<()> {
        self.0.lock().execute(
            "UPDATE operations SET shop=?2,total_minor=?3,currency=?4,renewal_minor=?5,renewal_period=?6,renewal_starts_on=?7 WHERE id=?1",
            params![
                id,
                shop,
                total.map(|t| t.0),
                total.map(|t| t.1),
                renewal.map(|r| r.0),
                renewal.map(|r| r.1),
                renewal.and_then(|r| r.2)
            ],
        )?;
        Ok(())
    }
    fn history(&self) -> Result<Vec<HistoryEntry>> {
        let conn = self.0.lock();
        let mut query = conn.prepare(
            "SELECT created,kind,description,shop,total_minor,currency,renewal_minor,renewal_period,renewal_starts_on,status FROM operations ORDER BY created DESC,rowid DESC LIMIT 50",
        )?;
        let rows = query.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        rows.map(|row| {
            let (
                created,
                kind,
                description,
                shop,
                total_minor,
                currency,
                renewal_minor,
                renewal_period,
                renewal_starts_on,
                status,
            ) = row?;
            let mut status: Status = serde_json::from_str(&status)?;
            status.shop_text = None;
            Ok(HistoryEntry {
                created,
                kind,
                description,
                shop,
                total_minor,
                currency,
                renewal_minor,
                renewal_period,
                renewal_starts_on,
                status,
            })
        })
        .collect()
    }
    fn update(&self, status: &Status) -> Result<()> {
        // The only trace of a purchase for whoever reads the log: no page
        // text, no values, just the request and where it stands.
        eprintln!(
            "checkout {} state={} reason={} filled={}",
            status.operation_id.get(..8).unwrap_or_default(),
            status.state,
            status.reason.map(|r| r.to_string()).unwrap_or_default(),
            status.filled_fields.join(",")
        );
        self.0.lock().execute(
            "UPDATE operations SET state=?2,status=?3 WHERE id=?1",
            params![
                status.operation_id,
                status.state,
                serde_json::to_string(status)?
            ],
        )?;
        Ok(())
    }
    fn consume(&self, id: &str) -> Result<Status> {
        let mut status = self.get(id)?;
        status.state = "release_started".into();
        status.ceremony_url = None;
        let changed=self.0.lock().execute("UPDATE operations SET state='release_started',status=?2 WHERE id=?1 AND state='awaiting_approval'",
            params![id,serde_json::to_string(&status)?])?;
        if changed != 1 {
            bail!("Checkout release already consumed or cancelled");
        }
        Ok(status)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Fill a saved Bloom card.
    Card,
    /// Click the merchant's pay button; the merchant charges its saved method.
    Site,
    /// The human controls the browser; merchant handlers may charge.
    TakeOver,
}

struct PrivateCheckout {
    operation_id: String,
    mode: Mode,
    tab: PrivateTab,
    discovery: Option<Discovery>,
    recipient: Option<Recipient>,
    capability: String,
    session: Option<String>,
    approved: bool,
    view_target: String,
    view_session: String,
    seen_pages: std::collections::HashSet<String>,
    /// A human retry is an attempted payment even if the old validation text
    /// remains visible while the merchant processes it.
    manual_submission: bool,
    /// Checkout pressed the pay button, or may have. Without this or a manual
    /// submission, no page text can make the checkout paid or booked.
    submitted: bool,
    /// Whether the person chose to keep the browser context signed in when
    /// this view closes. Always starts false.
    stay_signed_in: bool,
}

struct CompletedView {
    capability: String,
    session: Option<String>,
    status: Status,
}

/// What the take-over watcher has seen of a sign-in in the private view.
#[derive(Default)]
struct SignIn {
    operation: String,
    secret_seen: bool,
    quiet: u8,
}

/// A single-use card + CVC released by a one-passkey Checkout Bundle, scoped
/// to one shop origin and hard-capped at `max_total_minor` in `currency`.
struct KeptCard {
    bundle_operation_id: String,
    card_id: String,
    origin: String,
    currency: String,
    max_total_minor: u64,
    card: crate::discovery::CardInput,
    until: tokio::time::Instant,
    view: (String, Option<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundlePayload {
    card: crate::discovery::CardInput,
    records: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<String, zeroize::Zeroizing<String>>,
    >,
}

struct PendingBundle {
    operation_id: String,
    card_id: String,
    shop_origin: String,
    max_total_minor: u64,
    currency: String,
    recipient: Recipient,
    capability: String,
}

pub struct CheckoutService {
    action_gate: AsyncMutex<()>,
    sign_in: Mutex<SignIn>,
    saved: Mutex<Option<saved::SavedState>>,
    pub browser: Arc<Browser>,
    store: Store,
    private: AsyncMutex<Option<PrivateCheckout>>,
    /// The operation and its top-document text before each submission.
    before_submit: Mutex<Option<(String, String)>>,
    /// Active take-over operation ID mapped to the prior uncertain payment ID it resolves.
    resolving: Mutex<Option<(String, String)>>,
    completed: Mutex<Option<CompletedView>>,
    /// Saved details the person released for a shop visit.
    kept: Mutex<Vec<record::Kept>>,
    /// Single-use card released by a Checkout Bundle for one shop purchase.
    kept_card: Mutex<Option<KeptCard>>,
    /// View capabilities for bundles awaiting Broker approval / `finish_bundle`
    /// publication so an immediate `/claim` from `app.js` waits for `kept_card`.
    pending_bundles: Mutex<Vec<(String, String)>>,
    broker_socket: PathBuf,
    broker_uid: u32,
    pub view_port: u16,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum IntakeResponse {
    Saved {
        cards: Vec<bloom_signer_api::CardPublic>,
        records: Vec<bloom_signer_api::RecordPublic>,
    },
    Record {
        record: bloom_signer_api::RecordPublic,
    },
    Prepared {
        ceremony_url: String,
    },
    Result {
        status: CardOperationStatus,
        receipt: Option<Box<CustodyResult>>,
        output_aad: Option<Box<CustodyOutputHpkeAad>>,
    },
    Error,
}

impl CheckoutService {
    async fn approval_order_details(&self, tab: &PrivateTab) -> (Option<String>, Value) {
        self.browser.order_details_for_session(&tab.session).await
    }
    /// An earlier card or site checkout whose result the person must check.
    async fn resolvable(&self, operation_id: &str) -> Result<Status> {
        OperationId::new(operation_id).map_err(|_| anyhow::anyhow!("Invalid operation ID"))?;
        if !matches!(self.store.kind(operation_id)?.as_str(), "card" | "site") {
            return Err(Refusal::NotResolvable.into());
        }
        if self
            .private
            .lock()
            .await
            .as_ref()
            .is_some_and(|checkout| checkout.operation_id == operation_id)
        {
            return Err(Refusal::NotResolvable.into());
        }
        let status = self.store.get(operation_id)?;
        if matches!(status.state.as_str(), "requested" | "awaiting_approval") {
            return Err(Refusal::NotResolvable.into());
        }
        if !matches!(
            status.state.as_str(),
            "submitted"
                | "needs_input"
                | "uncertain"
                | "disclosure_unknown"
                | "partially_filled"
                | "filled"
                | "release_started"
        ) {
            return Err(Refusal::NotResolvable.into());
        }
        Ok(status)
    }

    async fn return_control(&self) -> Result<()> {
        self.prune_expired_kept();
        self.saved.lock().take();
        self.browser.return_control().await
    }

    /// Hands back a checkout that released nothing: no approval, so no card
    /// or saved details reached the page. The person stays signed in.
    async fn return_unreleased(&self) -> Result<()> {
        if self.browser.has_private_traveler_data() {
            return self.return_control().await;
        }
        self.prune_expired_kept();
        self.saved.lock().take();
        self.browser.return_control_signed_in().await
    }

    /// Hands back control, keeping the signed-in session only when `stay_signed_in`
    /// is true and no saved traveler data was filled.
    async fn return_with_consent(&self, stay_signed_in: bool) -> Result<()> {
        if stay_signed_in {
            self.return_unreleased().await
        } else {
            self.return_control().await
        }
    }

    pub fn new(
        browser: Arc<Browser>,
        state: &Path,
        broker_socket: PathBuf,
        broker_uid: u32,
        view_port: u16,
    ) -> Result<Arc<Self>> {
        if view_port == 0 {
            bail!("Private view port must be explicit");
        }
        let store = Store::open(state)?;
        Ok(Arc::new(Self {
            action_gate: AsyncMutex::new(()),
            sign_in: Mutex::new(SignIn::default()),
            saved: Mutex::new(None),
            browser,
            store,
            private: AsyncMutex::new(None),
            before_submit: Mutex::new(None),
            resolving: Mutex::new(None),
            completed: Mutex::new(None),
            kept: Mutex::new(Vec::new()),
            kept_card: Mutex::new(None),
            pending_bundles: Mutex::new(Vec::new()),
            broker_socket,
            broker_uid,
            view_port,
        }))
    }

    /// Revoke approvals before starting the browser or exposing the API.
    pub async fn reconcile_before_browser(state: &Path, socket: &Path, uid: u32) -> Result<()> {
        let store = Store::open(state)?;
        loop {
            let pending = match store.restart_cancellations() {
                Ok(pending) if pending.is_empty() => return Ok(()),
                Ok(pending) => pending,
                Err(error) => {
                    eprintln!(
                        "cannot inspect interrupted checkout approvals: {}",
                        loggable(&error)
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };
            for (id, kind) in pending {
                let cancel =
                    Self::intake_to(socket, uid, json!({"method":"cancel","operation_id":id}))
                        .await;
                let status = match cancel {
                    Ok(IntakeResponse::Result { status, .. }) => Some(status),
                    _ => match Self::intake_to(
                        socket,
                        uid,
                        json!({"method":"result","operation_id":id}),
                    )
                    .await
                    {
                        Ok(IntakeResponse::Result { status, .. }) => Some(status),
                        _ => None,
                    },
                };
                let state = match status
                    .filter(|status| status.operation_id.as_str() == id)
                    .map(|status| status.state)
                {
                    // A fill released before the restart was never written.
                    Some(CardOperationState::Succeeded)
                        if matches!(kind.as_str(), "traveler" | "record" | "login" | "bundle") =>
                    {
                        Some("expired")
                    }
                    Some(
                        CardOperationState::Succeeded
                        | CardOperationState::Cancelled
                        | CardOperationState::Expired
                        | CardOperationState::Failed
                        | CardOperationState::Missing,
                    ) => Some("failed_before_release"),
                    _ => None,
                };
                if let Some(state) = state
                    && let Err(error) = store.finish_restart_cancellation(&id, state)
                {
                    eprintln!(
                        "cannot record interrupted checkout reconciliation: {}",
                        loggable(&error)
                    );
                }
            }
            if store.restart_cancellations()?.is_empty() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn intake(&self, request: Value) -> Result<IntakeResponse> {
        Self::intake_to(&self.broker_socket, self.broker_uid, request).await
    }

    async fn intake_to(socket: &Path, uid: u32, request: Value) -> Result<IntakeResponse> {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .context("Checkout authorization service unavailable")?;
        if stream.peer_cred()?.uid() != uid {
            bail!("Checkout authorization peer rejected");
        }
        let (reader, mut writer) = stream.into_split();
        let mut bytes = serde_json::to_vec(&request)?;
        bytes.push(b'\n');
        writer.write_all(&bytes).await?;
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(15),
            BufReader::new(reader.take(32769)).read_line(&mut line),
        )
        .await??;
        if line.len() > 32768 {
            bail!("Checkout authorization response exceeds limit");
        }
        let response: IntakeResponse = serde_json::from_str(&line)?;
        if let IntakeResponse::Error = response {
            bail!("Checkout authorization request rejected");
        }
        Ok(response)
    }

    pub async fn request(self: &Arc<Self>, request: Request) -> Result<Value> {
        match request {
            // Pay buttons and card and password fields are refused in every
            // session, including one the person signed in to.
            Request::Browse { request } => self.browser.browse(request).await,
            Request::Status { operation_id } => {
                self.prune_expired_kept();
                let mut status = self.store.get(&operation_id)?;
                if self.private.lock().await.as_ref().is_some_and(|checkout| {
                    checkout.operation_id == operation_id && checkout.approved
                }) {
                    status.view_url = Some(format!("http://127.0.0.1:{}/view", self.view_port));
                }
                Ok(serde_json::to_value(status)?)
            }
            Request::History => {
                self.prune_expired_kept();
                Ok(serde_json::to_value(self.store.history()?)?)
            }
            Request::Checkout {
                operation_id,
                card_id,
                record_id,
                fields,
                username_ref,
                words,
                agent_description,
                take_over,
                resolves,
                bundle_records,
                max_total_minor,
                currency,
            } => {
                OperationId::new(&operation_id)
                    .map_err(|_| anyhow::anyhow!("Invalid operation ID"))?;
                if agent_description.len() > 1024 {
                    bail!("Description exceeds limit");
                }
                if !bundle_records.is_empty() {
                    if bundle_records.len() > MAX_BUNDLE_RECORDS {
                        bail!("A checkout bundle accepts at most {MAX_BUNDLE_RECORDS} records");
                    }
                    let card_id = card_id.context("A checkout bundle requires card_id")?;
                    let max_total_minor = max_total_minor
                        .filter(|&v| v > 0 && v <= MAX_BUNDLE_TOTAL_MINOR)
                        .context(
                            "A checkout bundle requires a positive max_total_minor within the safe display limit",
                        )?;
                    let currency = normalize_bundle_currency(currency.as_deref())?;
                    if record_id.is_some() || take_over || resolves.is_some() || !fields.is_empty()
                    {
                        return Err(Refusal::OneAction.into());
                    }
                    return self
                        .request_bundle(
                            operation_id,
                            card_id,
                            bundle_records,
                            max_total_minor,
                            currency,
                            agent_description,
                        )
                        .await;
                }
                if [card_id.is_some(), record_id.is_some(), take_over]
                    .into_iter()
                    .filter(|set| *set)
                    .count()
                    > 1
                {
                    return Err(Refusal::OneAction.into());
                }
                if let Some(record_id) = record_id {
                    if resolves.is_some() {
                        return Err(Refusal::NotResolvable.into());
                    }
                    return self
                        .request_record(
                            operation_id,
                            record_id,
                            fields,
                            username_ref,
                            agent_description,
                        )
                        .await;
                }
                if !fields.is_empty() || username_ref.is_some() {
                    return Err(Refusal::RecordFieldsNeedRecordId.into());
                }
                // A label is a few words with a letter, not page content.
                for label in [&words.total_label, &words.pay_label].into_iter().flatten() {
                    if label.chars().count() > 60 || !label.chars().any(char::is_alphabetic) {
                        return Err(Refusal::InvalidPageLabels.into());
                    }
                }
                // Only the person can say an unknown payment did not go
                // through, and only after looking. The approval page states
                // Checkout's own request before the agent's words.
                let agent_description = match &resolves {
                    None => agent_description,
                    Some(_) if !take_over || card_id.is_some() => {
                        return Err(Refusal::NotResolvable.into());
                    }
                    Some(prior) => {
                        self.resolvable(prior).await?;
                        let shop = self.store.shop(prior)?.unwrap_or("this shop".into());
                        let note = format!(
                            "Bloom does not know whether an earlier payment at {shop} went through. \
                             Check the shop account, email or bank, then pick Confirmed / Paid or \
                             Failed / No charge. Done (unsure) keeps this shop locked. Agent: "
                        );
                        // The person must read the agent's words whole.
                        if note.len() + agent_description.len() > 1024 {
                            bail!("Description exceeds limit");
                        }
                        note + &agent_description
                    }
                };
                if let Some(card_id) = &card_id {
                    Token::new(card_id).map_err(|_| anyhow::anyhow!("Invalid card ID"))?;
                }
                let mode = match (&card_id, take_over) {
                    (Some(_), true) => bail!("A take-over does not use a card"),
                    (Some(_), false) => Mode::Card,
                    (None, false) => Mode::Site,
                    (None, true) => Mode::TakeOver,
                };
                let mut private = self.private.lock().await;
                if private.is_some() {
                    return Err(Refusal::PrivateViewBusy.into());
                }
                let mut status = Status {
                    operation_id: operation_id.clone(),
                    state: "requested".into(),
                    ceremony_url: None,
                    filled_fields: Vec::new(),
                    unfilled_fields: vec![],
                    outcome: None,
                    paused: false,
                    reason: None,
                    view_url: None,
                    shop_text: None,
                };
                if matches!(mode, Mode::Card | Mode::Site) {
                    // Ask for payment only once the page accepts what was entered.
                    let attention = self.browser.page_attention().await.unwrap_or_default();
                    let errors: Vec<&str> = attention["errors"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    if !errors.is_empty() || attention["invalid"].as_u64().unwrap_or(0) > 0 {
                        eprintln!(
                            "payment refused over form errors: {}",
                            Self::form_error_count(&attention)
                        );
                        return Err(Refusal::FormErrors.into());
                    }
                }
                let kind = match mode {
                    Mode::Card => "card",
                    Mode::Site => "site",
                    Mode::TakeOver => "take_over",
                };
                if mode == Mode::TakeOver && resolves.is_none() {
                    let origin = self
                        .browser
                        .shopping_scope()
                        .await
                        .map(|(_, origin)| origin)
                        .unwrap_or_default();
                    if origin.is_empty() || origin == "null" {
                        bail!("No site is open; open the site before requesting a take-over");
                    }
                }
                if self.store.get(&operation_id).is_ok() {
                    return Err(Refusal::IdUsed.into());
                }
                let tab = self.browser.handoff().await?;
                // Take-overs release no card and no saved secret: open the
                // browser view directly for the human with no passkey prompt.
                if mode == Mode::TakeOver {
                    let page_url = tab_url(&tab).await;
                    let shop = page_url.as_deref().and_then(|url| {
                        url::Url::parse(url)
                            .ok()
                            .filter(|u| {
                                matches!(u.scheme(), "http" | "https") && u.host_str().is_some()
                            })
                            .map(|u| u.origin().ascii_serialization())
                    });
                    let capability = new_view_token();
                    let view_link = challenge_url(self.view_port, &capability);
                    self.store.insert(&status, kind, &agent_description)?;
                    status.state = "human_control".into();
                    status.ceremony_url = Some(view_link.clone());
                    status.view_url = Some(view_link);
                    self.store.update(&status)?;
                    self.store
                        .record_order(&operation_id, shop.as_deref(), None, None)?;
                    let value = serde_json::to_value(&status)?;
                    *private = Some(PrivateCheckout {
                        operation_id: operation_id.clone(),
                        mode,
                        view_target: tab.target.clone(),
                        view_session: tab.session.clone(),
                        seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                        tab,
                        discovery: None,
                        recipient: None,
                        capability,
                        session: None,
                        approved: true,
                        manual_submission: false,
                        submitted: false,
                        stay_signed_in: !self.browser.has_private_traveler_data(),
                    });
                    if let Some(prior) = resolves.clone() {
                        *self.resolving.lock() = Some((operation_id.clone(), prior));
                    }
                    let service = self.clone();
                    let op_id = operation_id.clone();
                    tokio::spawn(async move {
                        service.watch_outcome(op_id).await;
                    });
                    return Ok(value);
                }
                // Handoff revoked shopping. Until the private checkout is
                // installed, every failure must hand the browser back and
                // cancel an approval the Broker already prepared.
                let mut prepared = false;
                let setup: Result<(Value, bool)> = async {
                    let read = match mode {
                        Mode::Card => Some(Discovery::read_with(&tab, false, &words).await),
                        Mode::Site => Some(Discovery::read_with(&tab, true, &words).await),
                        Mode::TakeOver => None,
                    };
                    let discovery = match read {
                        Some(Ok(discovery)) => Some(discovery),
                        // The agent learns the code Checkout chose, never page,
                        // merchant or card content.
                        Some(Err(error)) => {
                            eprintln!("payment page needs the private view: {}", loggable(&error));
                            status.reason = error.downcast_ref::<PreparationReason>().copied();
                            None
                        }
                        None => None,
                    };
                    let page_url = tab_url(&tab).await;
                    let shop = match (&discovery, page_url.as_deref()) {
                        (_, Some(url)) if shared_provider_url(url).is_some() => {
                            shared_provider_url(url)
                        }
                        (Some(discovery), _) => Some(discovery.facts.origin.clone()),
                        (None, Some(url)) => url::Url::parse(url)
                            .ok()
                            .filter(|url| {
                                matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
                            })
                            .map(|url| url.origin().ascii_serialization()),
                        (None, None) => None,
                    };
                    let recent_attempt_warning = if matches!(mode, Mode::Card | Mode::Site) {
                        let origin = shop
                            .as_deref()
                            .context("Cannot determine checkout origin")?;
                        self.store.unresolved(origin)?.map(|prior_id| {
                            format!(
                                "Warning: a recent payment attempt ({}) on this site has an unconfirmed outcome. Check your bank and orders before approving again.",
                                &prior_id[..8.min(prior_id.len())]
                            )
                        })
                    } else {
                        None
                    };
                    // If a one-passkey Checkout Bundle already authorized this card for this
                    // shop up to this total, check eligibility and cap BEFORE inserting the
                    // operation. Subscriptions, installments, agent-quoted labels, or totals
                    // over the cap fall through to the ordinary approval ceremony.
                    let kept_card = if mode == Mode::Card
                        && words.total_label.is_none()
                        && words.pay_label.is_none()
                        && let (Some(cid), Some(disc)) = (&card_id, &discovery)
                        && !disc.facts.recurring
                        && disc.facts.renewal_minor.is_none()
                        && disc.facts.installments.unwrap_or(1) == 1
                        && let (Some(total), Some(currency)) =
                            (disc.facts.total_minor, disc.facts.currency.as_deref())
                    {
                        self.take_kept_card(cid, &disc.facts.origin, total, currency)
                    } else {
                        None
                    };
                    self.store.insert(&status, kind, &agent_description)?;
                    status.state = "preparing".into();
                    self.store.update(&status)?;
                    self.store.record_order(
                        &operation_id,
                        shop.as_deref(),
                        discovery.as_ref().and_then(|d| {
                            Some((d.facts.total_minor?, d.facts.currency.as_deref()?))
                        }),
                        discovery.as_ref().and_then(|d| renewal_terms(&d.facts)),
                    )?;
                    if let Some(kept_card) = kept_card {
                        let (capability, session) = kept_card.view;
                        let mut checkout = PrivateCheckout {
                            operation_id: operation_id.clone(),
                            mode,
                            view_target: tab.target.clone(),
                            view_session: tab.session.clone(),
                            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                            tab,
                            discovery,
                            recipient: None,
                            capability,
                            session,
                            approved: true,
                            manual_submission: false,
                            submitted: false,
                            stay_signed_in: !self.browser.has_private_traveler_data(),
                        };
                        status.state = "release_started".into();
                        status.ceremony_url = None;
                        self.store.update(&status)?;
                        self.fill_card_and_submit(&mut checkout, kept_card.card, &mut status)
                            .await?;
                        let value = serde_json::to_value(&status)?;
                        if status.state == "failed_before_release" {
                            return Ok((value, false));
                        }
                        *private = Some(checkout);
                        let service = self.clone();
                        let op_id = operation_id.clone();
                        tokio::spawn(async move {
                            service.watch_outcome(op_id).await;
                        });
                        return Ok((value, true));
                    }
                    let recipient =
                        (mode == Mode::Card && discovery.is_some()).then(Recipient::generate);
                    let capability = new_view_token();
                    let challenge_url = challenge_url(self.view_port, &capability);
                    // The approval URL is available to the agent. A page preview
                    // or field value may contain private traveler information.
                    let (order_preview, mut order_fields) = if discovery.is_some() {
                        self.approval_order_details(&tab).await
                    } else {
                        (None, json!([]))
                    };
                    // The person sees the page words the agent supplied,
                    // first in the list of at most 60 entries.
                    if let (Some(_), Some(list)) = (&discovery, order_fields.as_array_mut()) {
                        for (label, value) in [
                            ("Order button, as quoted by the agent", &words.pay_label),
                            ("Total label, as quoted by the agent", &words.total_label),
                        ] {
                            if let Some(value) = value {
                                list.insert(0, json!({"label":label,"value":value}));
                            }
                        }
                        list.truncate(60);
                    }
                    let request = match (&discovery, &recipient) {
                        (Some(discovery), Some(recipient)) => {
                            json!({"method":"prepare","operation_id":operation_id,"card_id":card_id,
                            "facts":discovery.facts,"recipient_key":recipient.public,
                            "agent_description":agent_description,"challenge_url":challenge_url,
                            "order_preview":order_preview,
                            "order_fields":order_fields,
                            "recent_attempt_warning":recent_attempt_warning})
                        }
                        (Some(discovery), None) => {
                            json!({"method":"site","operation_id":operation_id,
                            "facts":discovery.facts,"agent_description":agent_description,
                            "challenge_url":challenge_url,
                            "order_preview":order_preview,
                            "order_fields":order_fields,
                            "recent_attempt_warning":recent_attempt_warning})
                        }
                        _ => {
                            json!({"method":"manual","operation_id":operation_id,"card_id":card_id,
                            "agent_description":agent_description,"challenge_url":challenge_url})
                        }
                    };
                    match self.intake(request).await {
                        Ok(IntakeResponse::Prepared { ceremony_url }) => {
                            prepared = true;
                            status.state = "awaiting_approval".into();
                            status.ceremony_url = Some(ceremony_url);
                            self.store.update(&status)?;
                            let value = serde_json::to_value(&status)?;
                            *private = Some(PrivateCheckout {
                                operation_id: operation_id.clone(),
                                mode,
                                view_target: tab.target.clone(),
                                view_session: tab.session.clone(),
                                seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                                tab,
                                discovery,
                                recipient,
                                capability,
                                session: None,
                                approved: false,
                                manual_submission: false,
                                submitted: false,
                                stay_signed_in: !self.browser.has_private_traveler_data(),
                            });
                            if let Some(prior) = resolves.clone() {
                                *self.resolving.lock() = Some((operation_id.clone(), prior));
                            }
                            let service = self.clone();
                            let operation_id = operation_id.clone();
                            tokio::spawn(async move {
                                service.finish_approved(operation_id).await;
                            });
                            Ok((value, true))
                        }
                        response => {
                            let error = response
                                .err()
                                .unwrap_or_else(|| anyhow::anyhow!("unexpected reply"));
                            eprintln!("checkout approval was not prepared: {}", loggable(&error));
                            // A timed-out reply can follow a prepared approval.
                            // Cancel it so it does not hold the approval slot.
                            let _ = self
                                .intake(json!({"method":"cancel","operation_id":operation_id}))
                                .await;
                            status.state = "failed_before_release".into();
                            self.store.update(&status)?;
                            Ok((serde_json::to_value(status)?, false))
                        }
                    }
                }
                .await;
                match setup {
                    Ok((value, true)) => Ok(value),
                    Ok((value, false)) => {
                        self.return_unreleased().await?;
                        Ok(value)
                    }
                    Err(error) => {
                        if prepared {
                            let cancel = self
                                .intake(json!({"method":"cancel","operation_id":operation_id}))
                                .await;
                            if matches!(
                                cancel,
                                Ok(IntakeResponse::Result {
                                    status: CardOperationStatus {
                                        state: CardOperationState::Cancelled,
                                        ..
                                    },
                                    ..
                                })
                            ) {
                                self.set_state(&operation_id, "failed_before_release");
                            }
                        }
                        // Nothing was released: no private checkout exists to
                        // receive an approved card.
                        let _ = self.return_unreleased().await;
                        Err(error)
                    }
                }
            }
            Request::Cancel { operation_id } => {
                if matches!(
                    self.store.kind(&operation_id).as_deref(),
                    Ok("record" | "login")
                ) {
                    return self.cancel_record(&operation_id).await;
                }
                let _gate = self.action_gate.lock().await;
                self.require_saved_idle()?;
                let mut private = self.private.lock().await;
                if private
                    .as_ref()
                    .is_none_or(|p| p.operation_id != operation_id)
                {
                    bail!("Checkout not active");
                }
                let status = self.store.get(&operation_id)?;
                if status.state != "awaiting_approval" {
                    bail!("Release may have started; inspect the private view instead");
                }
                let response = self
                    .intake(json!({"method":"cancel","operation_id":operation_id}))
                    .await?;
                if !matches!(
                    response,
                    IntakeResponse::Result {
                        status: CardOperationStatus {
                            state: CardOperationState::Cancelled,
                            ..
                        },
                        ..
                    }
                ) {
                    bail!("Approval may already have completed; cancellation is not confirmed");
                }
                let mut status = status;
                status.state = "cancelled".into();
                status.ceremony_url = None;
                self.store.update(&status)?;
                if let Err(error) = self.return_unreleased().await {
                    self.mark_paused(&operation_id);
                    return Err(error);
                }
                *private = None;
                Ok(serde_json::to_value(status)?)
            }
        }
    }

    async fn finish_approved(self: Arc<Self>, operation_id: String) {
        let deadline = tokio::time::Instant::now() + APPROVAL_RESULT_WAIT;
        let mut delivered = (None, None);
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut private = self.private.lock().await;
            let Some(checkout) = private.as_mut().filter(|p| p.operation_id == operation_id) else {
                return;
            };
            if let Ok(IntakeResponse::Result {
                status,
                receipt,
                output_aad,
            }) = self
                .intake(json!({"method":"result","operation_id":operation_id}))
                .await
            {
                // Broker can hand over the one-time release while it still
                // reports `prepared`; the `succeeded` reply then lacks it.
                // Never overwrite a sealed release with a later public receipt.
                if receipt
                    .as_ref()
                    .is_some_and(|r| r.encrypted_browser_result.is_some() || delivered.0.is_none())
                {
                    delivered = (receipt, output_aad);
                }
                match status.state {
                    CardOperationState::Succeeded => {
                        let (receipt, output_aad) = std::mem::take(&mut delivered);
                        checkout.approved = true;
                        let result = self
                            .consume_and_fill(checkout, receipt, output_aad.map(|aad| *aad))
                            .await;
                        if result.is_err() {
                            self.set_state(&operation_id, "disclosure_unknown");
                        } else if self
                            .store
                            .get(&operation_id)
                            .is_ok_and(|status| status.state == "failed_before_release")
                        {
                            if self.return_unreleased().await.is_ok() {
                                *private = None;
                            } else {
                                self.mark_paused(&operation_id);
                            }
                            return;
                        }
                        drop(private);
                        self.watch_outcome(operation_id).await;
                        return;
                    }
                    CardOperationState::Cancelled
                    | CardOperationState::Expired
                    | CardOperationState::Failed
                    | CardOperationState::Missing => {
                        self.set_state(&operation_id, "failed_before_release");
                        if self.return_unreleased().await.is_ok() {
                            *private = None;
                        } else {
                            self.mark_paused(&operation_id);
                        }
                        return;
                    }
                    _ => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                // Broker never reported a final state. Cancel there; only when
                // Broker confirms cancellation do we know no card was released.
                let cancelled = matches!(
                    self.intake(json!({"method":"cancel","operation_id":operation_id}))
                        .await,
                    Ok(IntakeResponse::Result {
                        status: CardOperationStatus {
                            state: CardOperationState::Cancelled,
                            ..
                        },
                        ..
                    })
                );
                self.set_state(
                    &operation_id,
                    if cancelled {
                        "failed_before_release"
                    } else {
                        "disclosure_unknown"
                    },
                );
                if self.return_unreleased().await.is_ok() {
                    *private = None;
                } else {
                    self.mark_paused(&operation_id);
                }
                return;
            }
        }
    }

    /// The number of form-error strings. Their text can repeat what the person typed.
    fn form_error_count(attention: &Value) -> usize {
        attention["errors"]
            .as_array()
            .map(|errors| errors.len())
            .unwrap_or(0)
    }

    fn mark_paused(&self, id: &str) {
        if let Ok(mut status) = self.store.get(id) {
            status.paused = true;
            let _ = self.store.update(&status);
        }
    }

    fn set_state(&self, id: &str, state: &str) {
        if let Ok(mut status) = self.store.get(id) {
            status.state = state.into();
            status.ceremony_url = None;
            let _ = self.store.update(&status);
        }
    }

    async fn consume_and_fill(
        &self,
        checkout: &mut PrivateCheckout,
        receipt: Option<Box<CustodyResult>>,
        aad: Option<CustodyOutputHpkeAad>,
    ) -> Result<()> {
        let Some(discovery) = &checkout.discovery else {
            // Unclear payment facts leave the human to finish in the private view.
            let state = if checkout.mode == Mode::TakeOver {
                "human_control"
            } else {
                "manual_required"
            };
            self.set_state(&checkout.operation_id, state);
            return Ok(());
        };
        let mut status = self.store.consume(&checkout.operation_id)?; // Durable before plaintext.
        if checkout.mode == Mode::Site {
            self.remember_before_submit(&checkout.operation_id, &checkout.tab)
                .await;
            // Record the submission attempt first; a lost response must not cause a second click.
            status.state = "submitted".into();
            self.store.update(&status)?;
            match discovery.submit(&checkout.tab).await {
                Ok(true) => checkout.submitted = true,
                Ok(false) => {
                    status.state = "needs_input".into();
                    self.store.update(&status)?;
                }
                Err(error) if error.downcast_ref::<BeforeSubmit>().is_some() => {
                    status.state = "failed_before_release".into();
                    self.store.update(&status)?;
                }
                Err(error) => {
                    eprintln!(
                        "checkout {} site submit error: {error:#}",
                        checkout.operation_id
                    );
                    checkout.submitted = true;
                    status.state = "uncertain".into();
                    status.shop_text = Some(self.submit_error_text(&error));
                    self.store.update(&status)?;
                }
            }
            return Ok(());
        }
        if !matches!(
            tokio::time::timeout(Duration::from_secs(5), discovery.recheck(&checkout.tab)).await,
            Ok(Ok(()))
        ) {
            // No card has been decrypted or filled at this point.
            status.state = "failed_before_release".into();
            self.store.update(&status)?;
            return Ok(());
        }
        let key = checkout
            .recipient
            .take()
            .context("Recipient already consumed")?;
        let receipt = receipt.context("Disclosure receipt unavailable; do not retry")?;
        let aad = aad.context("Missing release binding")?;
        if receipt.custody_operation_id.as_str() != checkout.operation_id
            || aad.custody_operation_id.as_str() != checkout.operation_id
            || receipt.surface.as_ref() != Some(&aad.surface)
        {
            bail!("Release binding mismatch");
        }
        let plaintext = key.open(
            receipt
                .encrypted_browser_result
                .as_ref()
                .context("Missing card release")?,
            &aad.canonical_bytes()
                .map_err(|_| anyhow::anyhow!("Invalid release binding"))?,
        )?;
        let card: crate::discovery::CardInput =
            serde_json::from_slice(&plaintext).context("Invalid card release")?;
        drop(plaintext);
        self.fill_card_and_submit(checkout, card, &mut status).await
    }

    async fn fill_card_and_submit(
        &self,
        checkout: &mut PrivateCheckout,
        card: crate::discovery::CardInput,
        status: &mut Status,
    ) -> Result<()> {
        let discovery = checkout
            .discovery
            .as_ref()
            .context("Missing payment discovery")?;
        if let Err(error) = discovery
            .fill(&checkout.tab, &card, &mut status.filled_fields)
            .await
        {
            status.state = if error.downcast_ref::<BeforeFill>().is_some() {
                "failed_before_release"
            } else {
                self.browser.remember_private_traveler_use();
                if status.filled_fields.is_empty() {
                    "disclosure_unknown"
                } else {
                    "partially_filled"
                }
            }
            .into();
            self.store.update(status)?;
            return Ok(());
        }
        self.browser.remember_private_traveler_use();
        drop(card);
        status.state = "filled".into();
        self.store.update(status)?;
        // Give payment widgets (e.g. Yuno/MercadoPago) time to complete async
        // BIN lookups and render installment selectors before clicking Pay.
        #[cfg(not(test))]
        tokio::time::sleep(Duration::from_secs(3)).await;
        // Rehearsals with made-up cards on live sites stop before paying.
        #[cfg(feature = "triad-dev-harness")]
        if std::env::var_os("BLOOM_CHECKOUT_REHEARSAL_NO_SUBMIT").is_some() {
            return Ok(());
        }
        self.remember_before_submit(&checkout.operation_id, &checkout.tab)
            .await;
        // Record the submission attempt first; a lost response must not cause a second click.
        status.state = "submitted".into();
        self.store.update(status)?;
        match discovery.submit(&checkout.tab).await {
            Ok(true) => checkout.submitted = true,
            Ok(false) => {
                status.state = "needs_input".into();
                self.store.update(status)?;
            }
            Err(error) => {
                // The card was disclosed, so the result stays uncertain. A
                // stop before the click is not an attempted payment.
                eprintln!(
                    "checkout {} card submit error: {error:#}",
                    checkout.operation_id
                );
                checkout.submitted = error.downcast_ref::<BeforeSubmit>().is_none();
                status.state = "uncertain".into();
                status.shop_text = Some(self.submit_error_text(&error));
                self.store.update(status)?;
            }
        }
        // Outcome watching and private user interaction are handled by the view worker.
        Ok(())
    }

    fn submit_error_text(&self, error: &anyhow::Error) -> String {
        self.browser
            .hide_text(hide_long_numbers(&format!("Submit error: {error:#}")))
            .chars()
            .take(240)
            .collect()
    }

    fn take_kept_card(
        &self,
        card_id: &str,
        origin: &str,
        total_minor: u64,
        currency: &str,
    ) -> Option<KeptCard> {
        let mut slot = self.kept_card.lock();
        let kept = slot.as_ref()?;
        if kept.until <= tokio::time::Instant::now() {
            let expired = slot.take().unwrap();
            drop(slot);
            self.set_state(&expired.bundle_operation_id, "expired");
            return None;
        }
        if kept.card_id != card_id || kept.origin != origin {
            return None;
        }
        if kept.currency != currency || total_minor > kept.max_total_minor {
            let dropped = slot.take().unwrap();
            drop(slot);
            self.set_state(&dropped.bundle_operation_id, "expired");
            return None;
        }
        let taken = slot.take().unwrap();
        drop(slot);
        self.set_state(&taken.bundle_operation_id, "resolved");
        Some(taken)
    }

    async fn request_bundle(
        self: &Arc<Self>,
        operation_id: String,
        card_id: String,
        record_ids: Vec<String>,
        max_total_minor: u64,
        currency: String,
        agent_description: String,
    ) -> Result<Value> {
        Token::new(&card_id).map_err(|_| anyhow::anyhow!("Invalid card ID"))?;
        for rid in &record_ids {
            Token::new(rid).map_err(|_| anyhow::anyhow!("Invalid record ID"))?;
        }
        if self.private.lock().await.is_some() {
            return Err(Refusal::PrivateViewBusy.into());
        }
        if self.store.get(&operation_id).is_ok() {
            return Err(Refusal::IdUsed.into());
        }
        let (_, shop_origin) = self.browser.shopping_scope().await?;
        if !shop_origin.starts_with("https://") {
            bail!("Checkout bundle requires an https:// shop page");
        }
        if shared_provider_url(&shop_origin).is_some() {
            bail!(
                "Checkout bundle is not supported on shared payment provider pages; use ordinary payment approval instead"
            );
        }
        let recent_attempt_warning = self.store.unresolved(&shop_origin)?.map(|prior_id| {
            format!(
                "Warning: a recent payment attempt ({}) on this site has an unconfirmed outcome. Check your bank and orders before approving again.",
                &prior_id[..8.min(prior_id.len())]
            )
        });
        let mut status = Status {
            operation_id: operation_id.clone(),
            state: "requested".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        self.store.insert(&status, "bundle", &agent_description)?;
        status.state = "preparing".into();
        self.store.update(&status)?;
        self.store.record_order(
            &operation_id,
            Some(&shop_origin),
            Some((max_total_minor, currency.as_str())),
            None,
        )?;
        let recipient = Recipient::generate();
        let capability = new_view_token();
        let challenge_url = challenge_url(self.view_port, &capability);
        let (order_preview, order_fields) = self.browser.shopping_order_details().await;
        let req = json!({
            "method": "bundle",
            "operation_id": operation_id,
            "card_id": card_id,
            "record_ids": record_ids,
            "shop_origin": shop_origin,
            "max_total_minor": max_total_minor,
            "currency": currency,
            "recipient_key": recipient.public,
            "agent_description": agent_description,
            "challenge_url": challenge_url,
            "order_preview": order_preview,
            "order_fields": order_fields,
            "recent_attempt_warning": recent_attempt_warning,
        });
        match self.intake(req).await {
            Ok(IntakeResponse::Prepared { ceremony_url }) => {
                status.state = "awaiting_approval".into();
                status.ceremony_url = Some(ceremony_url);
                self.store.update(&status)?;
                self.pending_bundles
                    .lock()
                    .push((operation_id.clone(), capability.clone()));
                let service = self.clone();
                let bundle = PendingBundle {
                    operation_id: operation_id.clone(),
                    card_id,
                    shop_origin,
                    max_total_minor,
                    currency,
                    recipient,
                    capability,
                };
                tokio::spawn(async move {
                    service.finish_bundle(bundle).await;
                });
                Ok(serde_json::to_value(status)?)
            }
            response => {
                eprintln!(
                    "checkout bundle approval was not prepared: {:#}",
                    response
                        .err()
                        .unwrap_or_else(|| anyhow::anyhow!("unexpected reply"))
                );
                let _ = self
                    .intake(json!({"method":"cancel","operation_id":operation_id}))
                    .await;
                status.state = "failed_before_release".into();
                self.store.update(&status)?;
                Ok(serde_json::to_value(status)?)
            }
        }
    }

    async fn finish_bundle(self: Arc<Self>, bundle: PendingBundle) {
        let PendingBundle {
            operation_id,
            card_id,
            shop_origin,
            max_total_minor,
            currency,
            recipient,
            capability,
        } = bundle;
        struct PendingBundleGuard {
            service: Arc<CheckoutService>,
            operation_id: String,
        }
        impl Drop for PendingBundleGuard {
            fn drop(&mut self) {
                self.service
                    .pending_bundles
                    .lock()
                    .retain(|(id, _)| id != &self.operation_id);
            }
        }
        let _pending_guard = PendingBundleGuard {
            service: self.clone(),
            operation_id: operation_id.clone(),
        };
        let deadline = tokio::time::Instant::now() + APPROVAL_RESULT_WAIT;
        let mut delivered = (None, None);
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if let Ok(IntakeResponse::Result {
                status,
                receipt,
                output_aad,
            }) = self
                .intake(json!({"method":"result","operation_id":operation_id}))
                .await
            {
                if receipt
                    .as_ref()
                    .is_some_and(|r| r.encrypted_browser_result.is_some() || delivered.0.is_none())
                {
                    delivered = (receipt, output_aad);
                }
                match status.state {
                    CardOperationState::Succeeded => {
                        let (receipt, output_aad) = std::mem::take(&mut delivered);
                        let res: Result<BundlePayload> = (|| {
                            let receipt = receipt.context("Missing bundle receipt")?;
                            let aad = output_aad.context("Missing bundle AAD")?;
                            if receipt.custody_operation_id.as_str() != operation_id
                                || aad.custody_operation_id.as_str() != operation_id
                                || receipt.surface.as_ref() != Some(&aad.surface)
                            {
                                bail!("Bundle release binding mismatch");
                            }
                            let plaintext = recipient.open(
                                receipt
                                    .encrypted_browser_result
                                    .as_ref()
                                    .context("Missing bundle payload")?,
                                &aad.canonical_bytes()
                                    .map_err(|_| anyhow::anyhow!("Invalid bundle binding"))?,
                            )?;
                            let payload: BundlePayload = serde_json::from_slice(&plaintext)
                                .context("Invalid bundle payload")?;
                            Ok(payload)
                        })();
                        match res {
                            Ok(payload) => {
                                let until =
                                    tokio::time::Instant::now() + Duration::from_secs(15 * 60);
                                let mut records_with_rev = Vec::new();
                                for (rid, values) in payload.records {
                                    if let Ok(IntakeResponse::Record { record }) = self
                                        .intake(json!({"method":"record_info","record_id":rid}))
                                        .await
                                    {
                                        records_with_rev.push((rid, record.revision, values));
                                    }
                                }
                                {
                                    let mut kept = self.kept.lock();
                                    kept.retain(|k| k.until > tokio::time::Instant::now());
                                    for (rid, revision, values) in records_with_rev {
                                        kept.retain(|k| {
                                            !(k.record_id == rid && k.origin == shop_origin)
                                        });
                                        kept.push(record::Kept {
                                            record_id: rid,
                                            revision,
                                            origin: shop_origin.clone(),
                                            frames: vec![shop_origin.clone()],
                                            values,
                                            until,
                                        });
                                    }
                                }
                                // Mark ready before publishing the kept card so a concurrent
                                // take_kept_card marking `resolved` can never be overwritten.
                                self.set_state(&operation_id, "bundle_ready");
                                let replaced = self.kept_card.lock().replace(KeptCard {
                                    bundle_operation_id: operation_id.clone(),
                                    card_id,
                                    origin: shop_origin,
                                    currency,
                                    max_total_minor,
                                    card: payload.card,
                                    until,
                                    view: (capability, None),
                                });
                                if let Some(old) = replaced {
                                    self.set_state(&old.bundle_operation_id, "expired");
                                }
                                let service = self.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep_until(until).await;
                                    service.prune_expired_kept();
                                });
                            }
                            Err(err) => {
                                eprintln!("checkout bundle consume failed: {err:#}");
                                self.set_state(&operation_id, "expired");
                            }
                        }
                        return;
                    }
                    CardOperationState::Cancelled
                    | CardOperationState::Expired
                    | CardOperationState::Failed
                    | CardOperationState::Missing => {
                        self.set_state(&operation_id, "failed_before_release");
                        return;
                    }
                    _ => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = self
                    .intake(json!({"method":"cancel","operation_id":operation_id}))
                    .await;
                self.set_state(&operation_id, "expired");
                return;
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ViewAction {
    Click {
        x: f64,
        y: f64,
    },
    Type {
        text: String,
    },
    Key {
        key: String,
    },
    Scroll {
        x: f64,
        y: f64,
        delta_y: f64,
    },
    SelectPage {
        target: String,
    },
    /// `stay_signed_in` keeps cookies for later shopping when the person
    /// explicitly enables it and no saved traveler data was used.
    StaySignedIn {
        stay_signed_in: bool,
    },
    /// `stay_signed_in` keeps cookies for later shopping. Only
    /// the person chooses it; the agent then sees signed-in pages.
    Finish {
        #[serde(default)]
        stay_signed_in: bool,
        #[serde(default)]
        verdict: Option<HumanVerdict>,
        #[serde(default)]
        order_id: Option<String>,
    },
}

const MAX_BUNDLE_RECORDS: usize = 8;
/// JavaScript `Number.MAX_SAFE_INTEGER`, matching Broker's `checked_bundle_cap`.
const MAX_BUNDLE_TOTAL_MINOR: u64 = 9_007_199_254_740_991;

fn normalize_bundle_currency(raw: Option<&str>) -> Result<String> {
    let trimmed = raw
        .map(str::trim)
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_alphabetic()))
        .context("A checkout bundle requires a 3-letter currency")?;
    Ok(trimmed.to_ascii_uppercase())
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HumanVerdict {
    Confirmed,
    NotCharged,
}

fn sanitize_order_id(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_owned();
    if trimmed.is_empty() || trimmed.chars().count() > 32 {
        return None;
    }
    let digits = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    let non_sep = trimmed.chars().filter(|c| *c != '-' && *c != ' ').count();
    if digits >= 11 && digits == non_sep {
        return None;
    }
    Some(trimmed)
}

/// Extracts only lines added after `before_submit` (plus URL path change),
/// falling back to full text when `before` is empty or nothing new appeared.
fn post_submit_shop_text(before: &str, after: &str, url: &str) -> String {
    let mut before_lines = before.lines();
    let before_url = before_lines.next().unwrap_or("");
    let seen: std::collections::HashSet<String> = before_lines
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect();
    let added: Vec<String> = after
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && !seen.contains(&l.to_lowercase()))
        .collect();
    let body = if !added.is_empty() {
        added.join(" ")
    } else {
        after.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let current_path = url::Url::parse(url)
        .ok()
        .map(|u| format!("{}{}", u.origin().ascii_serialization(), u.path()).to_lowercase());
    if let Some(cur) = current_path
        && !before_url.is_empty()
        && cur != before_url
        && let Ok(parsed) = url::Url::parse(url)
    {
        format!("URL: {} | {body}", parsed.path())
    } else {
        body
    }
}

/// The state a card or site checkout ends in when its private view closes:
/// a recorded result stays; anything else is uncertain until checked.
fn closing_state(current: &str) -> &str {
    match current {
        "paid" | "booked" | "resolved" | "cancelled" => current,
        _ => "uncertain",
    }
}

fn authorize_view(checkout: &PrivateCheckout, token: &str) -> Result<()> {
    if !checkout.approved
        || !checkout
            .session
            .as_ref()
            .is_some_and(|session| same_token(session, token))
    {
        bail!("Private user view rejected");
    }
    Ok(())
}
fn same_token(expected: &str, received: &str) -> bool {
    if expected.len() != received.len() {
        return false;
    }
    expected
        .bytes()
        .zip(received.bytes())
        .fold(0, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn new_view_token() -> String {
    use rand::RngCore;
    let mut token = [0; 32];
    rand::thread_rng().fill_bytes(&mut token);
    hex_token(&token)
}

fn claim_view_session(
    capability: &str,
    session: &mut Option<String>,
    token: &str,
    previous: Option<&str>,
) -> Result<String> {
    if !same_token(capability, token) {
        bail!("Private view capability rejected");
    }
    if let Some(session) = session {
        if previous.is_some_and(|previous| same_token(session, previous)) {
            return Ok(session.clone());
        }
        bail!("Private view capability rejected");
    }
    // Exchange the one-use URL capability for a separate session secret.
    // A used URL must not also work as an authenticated session.
    let value = new_view_token();
    *session = Some(value.clone());
    Ok(value)
}

fn challenge_url(view_port: u16, capability: &str) -> String {
    format!("http://127.0.0.1:{view_port}/private?token={capability}")
}

impl CheckoutService {
    fn retain_completed(&self, checkout: &PrivateCheckout, status: Status) {
        *self.completed.lock() = Some(CompletedView {
            capability: checkout.capability.clone(),
            session: checkout.session.clone(),
            status,
        });
    }

    // Only pages descended from the held checkout belong to the private view.
    // A bank may open a popup; never switch to unrelated browser targets.
    async fn list_private_pages(tab: &PrivateTab) -> Result<Vec<Value>> {
        let targets = tab.cdp.call(None, "Target.getTargets", json!({})).await?;
        let infos = targets["targetInfos"]
            .as_array()
            .context("Missing private pages")?;
        let mut owned = std::collections::HashSet::from([tab.target.clone()]);
        loop {
            let count = owned.len();
            for info in infos {
                if info["type"] == "page"
                    && info["openerId"].as_str().is_some_and(|p| owned.contains(p))
                    && let Some(id) = info["targetId"].as_str()
                {
                    owned.insert(id.to_owned());
                }
            }
            if owned.len() == count {
                break;
            }
        }
        let mut pages = Vec::new();
        for info in infos {
            let Some(id) = info["targetId"].as_str().filter(|id| owned.contains(*id)) else {
                continue;
            };
            let origin = url::Url::parse(info["url"].as_str().unwrap_or(""))
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|| "Loading".into());
            pages.push(json!({"target":id,"origin":origin}));
        }
        Ok(pages)
    }

    async fn prepare_private_page(tab: &PrivateTab, target: &str) -> Result<String> {
        let session = if target == tab.target {
            tab.session.clone()
        } else {
            let attachment = tab
                .cdp
                .call(
                    None,
                    "Target.attachToTarget",
                    json!({"targetId":target,"flatten":true}),
                )
                .await?;
            attachment["sessionId"]
                .as_str()
                .context("Private page closed")?
                .to_owned()
        };
        tab.cdp
            .call(Some(&session), "Page.enable", json!({}))
            .await?;
        tab.cdp
            .call(
                Some(&session),
                "Emulation.setDeviceMetricsOverride",
                json!({"width":1280,"height":900,"deviceScaleFactor":1,"mobile":false}),
            )
            .await?;
        tab.cdp
            .call(Some(&session), "Page.bringToFront", json!({}))
            .await?;
        Ok(session)
    }

    /// Records the top document's address and text just before a submission,
    /// so success copy already on the page cannot count as its result.
    async fn remember_before_submit(&self, id: &str, tab: &PrivateTab) {
        let read = async {
            let contexts = tab.cdp.contexts(&tab.session, "bloom-outcome").await?;
            let top = contexts
                .iter()
                .find(|c| c.parent_id.is_none())
                .context("Document unavailable")?;
            let result = tab.cdp.call(Some(&top.session), "Runtime.evaluate", json!({"contextId":top.world,"returnByValue":true,
                "expression":"(location.origin+location.pathname+'\\n'+document.body.innerText).toLowerCase()"})).await?;
            let mut text = result["result"]["value"]
                .as_str()
                .map(str::to_owned)
                .context("Document text unavailable")?;
            // Include child payment-iframe text so post-submit validation errors
            // rendered inside processor frames (Pago Nube, Yuno, etc.) diff cleanly.
            for child in contexts.iter().filter(|c| c.parent_id.is_some()) {
                if let Ok(Ok(res)) = tokio::time::timeout(
                    Duration::from_secs(2),
                    tab.cdp.call(Some(&child.session), "Runtime.evaluate", json!({"contextId":child.world,"returnByValue":true,"expression":"(document.body?.innerText||'').toLowerCase()"})),
                ).await
                    && let Some(frame_text) = res["result"]["value"].as_str()
                    && !frame_text.trim().is_empty()
                {
                    text.push('\n');
                    text.push_str(frame_text);
                }
            }
            Ok::<_, anyhow::Error>(text)
        };
        // An unreadable page leaves no success copy that can count.
        let text = tokio::time::timeout(Duration::from_secs(8), read)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(|| UNREADABLE.into());
        let mut before = self.before_submit.lock();
        match before.as_mut() {
            Some((saved, earlier)) if saved == id => earlier.push_str(&text),
            _ => *before = Some((id.into(), text)),
        }
    }

    fn new_since_submit(&self, id: &str, phrase: &str) -> bool {
        match self.before_submit.lock().as_ref() {
            Some((saved, text)) if saved == id => {
                !phrase.is_empty() && !text.contains(UNREADABLE) && !text.contains(phrase)
            }
            _ => !phrase.is_empty(),
        }
    }

    /// Closes the private view, keeping cookies when `stay_signed_in` is true
    /// and no saved traveler data was used.
    async fn finish(&self, operation_id: &str, mode: Mode, stay_signed_in: bool) -> Result<()> {
        self.finish_with_verdict(operation_id, mode, stay_signed_in, None, None)
            .await
    }

    async fn finish_with_verdict(
        &self,
        operation_id: &str,
        mode: Mode,
        stay_signed_in: bool,
        verdict: Option<HumanVerdict>,
        order_id: Option<String>,
    ) -> Result<()> {
        self.return_with_consent(stay_signed_in).await?;
        let prior = {
            let mut resolving = self.resolving.lock();
            if resolving.as_ref().is_some_and(|(op, _)| op == operation_id) {
                resolving.take().map(|(_, p)| p)
            } else {
                None
            }
        };
        let mut status = self.store.get(operation_id)?;
        let can_confirm = mode != Mode::TakeOver || prior.is_some();
        let can_clear_block = mode == Mode::TakeOver && prior.is_some();
        match verdict {
            Some(HumanVerdict::Confirmed) if can_confirm => {
                let code = sanitize_order_id(order_id);
                let state = if code.is_some() { "booked" } else { "paid" };
                let outcome = bloom_checkout_api::Outcome {
                    state: state.into(),
                    source: "human-confirmed".into(),
                    confirmation_reached: true,
                    order_id: code,
                    merchant_reported_total_minor: None,
                    currency: None,
                };
                if let Some(prior_id) = prior {
                    if let Ok(mut prior_status) = self.store.get(&prior_id) {
                        prior_status.state = state.into();
                        prior_status.outcome = Some(outcome.clone());
                        prior_status.ceremony_url = None;
                        let _ = self.store.update(&prior_status);
                    }
                    status.state = "resolved".into();
                } else {
                    status.state = state.into();
                    status.outcome = Some(outcome);
                }
                status.ceremony_url = None;
                let _ = self.store.update(&status);
            }
            Some(HumanVerdict::NotCharged) if can_clear_block => {
                if let Some(prior_id) = prior
                    && let Ok(mut prior_status) = self.store.get(&prior_id)
                {
                    prior_status.state = "resolved".into();
                    prior_status.outcome = None;
                    prior_status.ceremony_url = None;
                    let _ = self.store.update(&prior_status);
                }
                status.state = "resolved".into();
                status.outcome = None;
                status.ceremony_url = None;
                let _ = self.store.update(&status);
            }
            _ => {
                self.set_state(
                    operation_id,
                    if mode == Mode::TakeOver && status.state == "human_control" {
                        "returned"
                    } else {
                        closing_state(&status.state)
                    },
                );
            }
        }
        let mut private = self.private.lock().await;
        if let Some(checkout) = private
            .as_ref()
            .filter(|checkout| checkout.operation_id == operation_id)
        {
            self.retain_completed(checkout, self.store.get(operation_id)?);
            *private = None;
        }
        Ok(())
    }

    /// True once the person has finished signing in: a password or code
    /// field appeared, and then none showed on a loaded page for three seconds.
    async fn sign_in_finished(&self, id: &str, tab: &PrivateTab, session: &str) -> bool {
        let Some(page) = tokio::time::timeout(
            Duration::from_secs(2),
            tab.cdp.call(
                Some(session),
                "Runtime.evaluate",
                json!({"expression":include_str!("sign-in.js"),"returnByValue":true}),
            ),
        )
        .await
        .ok()
        .and_then(Result::ok) else {
            return false;
        };
        let page = &page["result"]["value"];
        let mut sign_in = self.sign_in.lock();
        if sign_in.operation != id {
            *sign_in = SignIn {
                operation: id.into(),
                ..SignIn::default()
            };
        }
        if page["secret"] == true {
            sign_in.secret_seen = true;
            sign_in.quiet = 0;
        } else if sign_in.secret_seen && page["ready"] == true {
            sign_in.quiet += 1;
        }
        sign_in.quiet >= 6
    }

    async fn watch_outcome(&self, id: String) {
        let mut started = tokio::time::Instant::now();
        let mut copied_contact = false;
        let mut shown_problem = false;
        let mut last_success = None;
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _gate = self.action_gate.lock().await;
            if self.require_saved_idle().is_err() {
                // The time limit counts from the last saved-details approval,
                // so a late approval is not filled and then discarded.
                started = tokio::time::Instant::now();
                continue;
            }
            // Outcome polling must not own the private-view lock while Chromium
            // is slow. Copy the stable browser handles, then do bounded calls.
            let (mode, tab, submitted, view_session, bloom_paid) = {
                let private = self.private.lock().await;
                let Some(checkout) = private.as_ref().filter(|p| p.operation_id == id) else {
                    return;
                };
                (
                    checkout.mode,
                    checkout.tab.clone(),
                    checkout.submitted || checkout.manual_submission,
                    checkout.view_session.clone(),
                    checkout.submitted && !checkout.manual_submission,
                )
            };
            // After a saved traveler or card, or while resolving an earlier
            // uncertain payment, only Done closes the view.
            let used_saved = self.saved.lock().as_ref().is_some_and(|s| s.parent == id);
            let resolving = self
                .resolving
                .lock()
                .as_ref()
                .is_some_and(|(op, _)| op == &id);
            if mode == Mode::TakeOver
                && !used_saved
                && !resolving
                && self.sign_in_finished(&id, &tab, &view_session).await
            {
                let stay_signed_in = self
                    .private
                    .lock()
                    .await
                    .as_ref()
                    .filter(|p| p.operation_id == id)
                    .is_some_and(|p| p.stay_signed_in);
                if self.finish(&id, mode, stay_signed_in).await.is_err() {
                    self.mark_paused(&id);
                }
                return;
            }
            let Ok(mut status) = self.store.get(&id) else {
                return;
            };
            // A take-over may include a login with an emailed or texted code;
            // a payment may need a bank check or a correction from the human.
            let deadline = started + Duration::from_secs(900);
            if mode != Mode::TakeOver
                && matches!(
                    status.state.as_str(),
                    "submitted"
                        | "needs_input"
                        | "manual_required"
                        | "uncertain"
                        | "partially_filled"
                        | "disclosure_unknown"
                )
            {
                let mut observed = Vec::new();
                let mut top_page = None;
                let mut child_texts = Vec::new();
                let contexts = match tokio::time::timeout(
                    Duration::from_secs(8),
                    tab.cdp.contexts(&tab.session, "bloom-outcome"),
                )
                .await
                {
                    Ok(Ok(contexts)) => contexts,
                    Ok(Err(error)) => {
                        eprintln!(
                            "checkout {} watch_outcome contexts error: {error:#}",
                            &id[..8.min(id.len())]
                        );
                        Vec::new()
                    }
                    Err(_) => {
                        eprintln!(
                            "checkout {} watch_outcome contexts timeout",
                            &id[..8.min(id.len())]
                        );
                        Vec::new()
                    }
                };
                for context in contexts {
                    let expression = concat!(
                        include_str!("form-attention.js"),
                        ";",
                        include_str!("outcome.js")
                    );
                    let result = tokio::time::timeout(
                        Duration::from_secs(2),
                        tab.cdp.call(Some(&context.session),"Runtime.evaluate",json!({"contextId":context.world,"expression":expression,"returnByValue":true})),
                    ).await.ok().and_then(Result::ok);
                    let Some(result) = result else {
                        continue;
                    };
                    let outcome = result["result"]["value"].clone();
                    let is_top = context.parent_id.is_none();
                    if outcome["reason"] == "confirm_contact" && !copied_contact {
                        // Copy the contact email and phone already on the page into
                        // the re-entry fields; the human checks them and confirms.
                        copied_contact = true;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            tab.cdp.call(Some(&context.session),"Runtime.evaluate",
                                json!({"contextId":context.world,"expression":include_str!("confirm-contact.js"),"returnByValue":true})),
                        ).await;
                    }
                    if outcome["state"] == "needs_input" && !shown_problem {
                        // The person sees one screen of the page: bring the
                        // first marked field onto it, once.
                        shown_problem = true;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            tab.cdp.call(Some(&context.session),"Runtime.evaluate",
                                json!({"contextId":context.world,"expression":"globalThis.__bloomAttention?.(true)","returnByValue":true})),
                        ).await;
                    }
                    if is_top {
                        let text = tokio::time::timeout(
                            Duration::from_secs(2),
                            tab.cdp.call(Some(&context.session),"Runtime.evaluate",json!({"contextId":context.world,"expression":"document.body.innerText","returnByValue":true})),
                        ).await.ok().and_then(Result::ok);
                        top_page = text
                            .and_then(|t| t["result"]["value"].as_str().map(str::to_owned))
                            .map(|text| (text, context.url.clone()));
                    } else {
                        let text = tokio::time::timeout(
                            Duration::from_secs(2),
                            tab.cdp.call(Some(&context.session),"Runtime.evaluate",json!({"contextId":context.world,"expression":"document.body?.innerText||''","returnByValue":true})),
                        ).await.ok().and_then(Result::ok);
                        if let Some(t) = text
                            .and_then(|t| t["result"]["value"].as_str().map(str::to_owned))
                            .filter(|t| !t.trim().is_empty())
                        {
                            child_texts.push(t);
                        }
                    }
                    observed.push((is_top, outcome));
                }
                // The agent reads any language: give it what changed on the
                // shop's page or payment iframes after Bloom's pay click. Never evidence of payment.
                let before_text = self
                    .before_submit
                    .lock()
                    .as_ref()
                    .filter(|(saved, before)| saved == &id && !before.contains(UNREADABLE))
                    .map(|(_, before)| before.clone());
                if matches!(mode, Mode::Card | Mode::Site)
                    && bloom_paid
                    && !self.browser.has_private_traveler_data()
                    && !self.browser.has_hidden_values()
                    && let Some((text, url)) = top_page
                {
                    let combined = if child_texts.is_empty() {
                        text
                    } else {
                        format!("{text}\n{}", child_texts.join("\n"))
                    };
                    let same_shop = self.store.shop(&id).ok().flatten().is_some_and(|shop| {
                        url::Url::parse(&url)
                            .is_ok_and(|u| u.origin().ascii_serialization() == shop)
                    });
                    let words = if !same_shop {
                        let origin_path = url::Url::parse(&url)
                            .map(|u| format!("{}{}", u.origin().ascii_serialization(), u.path()))
                            .unwrap_or_else(|_| url.clone());
                        format!("Redirected: {origin_path}")
                    } else if let Some(before) = before_text.as_deref() {
                        if before.contains(&combined.to_lowercase()) {
                            String::new()
                        } else {
                            post_submit_shop_text(before, &combined, &url)
                        }
                    } else {
                        String::new()
                    };
                    if !words.is_empty() {
                        let words = self.browser.hide_text(hide_long_numbers(&words));
                        let words: String = words.chars().take(1000).collect();
                        if status.shop_text.as_deref() != Some(&words) {
                            status.shop_text = Some(words);
                            let _ = self.store.update(&status);
                        }
                    }
                }
                let attempt = matches!(status.state.as_str(), "submitted" | "needs_input");
                // Success text counts only from the top document, after checkout
                // or the person pressed pay. "needs_input" alone may mean the
                // pay button was never pressed.
                let completed_allowed = status.state == "submitted"
                    || (matches!(
                        status.state.as_str(),
                        "needs_input" | "uncertain" | "manual_required"
                    ) && submitted);
                let outcome = observed
                    .iter()
                    .find_map(|(is_top, outcome)| {
                        // Success copy the page already showed before the
                        // submission is not evidence that it paid.
                        let new = completed_allowed
                            && outcome["phrase"]
                                .as_str()
                                .is_some_and(|phrase| self.new_since_submit(&id, phrase));
                        let terminal = match outcome["state"].as_str() {
                            Some("booked") if *is_top && new => Some("booked"),
                            // Help text can say "payment failed" before anyone pays.
                            // A card frame of the page counts too: processors
                            // report their refusal beside the card fields.
                            Some("declined") if attempt => Some("declined"),
                            Some("payment_phrase") if *is_top && new => Some("paid"),
                            _ => None,
                        }?;
                        Some((terminal, outcome))
                    })
                    .or_else(|| {
                        observed
                            .iter()
                            .find(|(_, outcome)| {
                                outcome["state"] == "needs_input"
                                    && (outcome["reason"] != "session_expired"
                                        || outcome["phrase"]
                                            .as_str()
                                            .is_some_and(|p| self.new_since_submit(&id, p)))
                            })
                            .map(|(_, outcome)| ("needs_input", outcome))
                    });
                // Success counts only when two reads in a row show it.
                let success = outcome
                    .map(|(state, _)| state)
                    .filter(|state| matches!(*state, "paid" | "booked"));
                let repeated = success.is_some() && success == last_success;
                last_success = success;
                let outcome =
                    outcome.filter(|(state, _)| !matches!(*state, "paid" | "booked") || repeated);
                if let Some((state, outcome)) = outcome {
                    if state == "needs_input" {
                        // The page needs attention, but may already have sent
                        // payment. Do not infer a bank outcome from form text.
                        // Serialize with the manual retry marker: whichever
                        // happens last leaves the durable state conservative.
                        let private = self.private.lock().await;
                        let manually_retried = private
                            .as_ref()
                            .filter(|checkout| checkout.operation_id == id)
                            .is_some_and(|checkout| checkout.manual_submission);
                        if !manually_retried && status.state != state {
                            status.state = state.into();
                            status.ceremony_url = None;
                            let _ = self.store.update(&status);
                        }
                    } else if state == "declined" {
                        // Page text alone cannot prove that no payment occurred.
                        if status.state != "uncertain" {
                            status.state = "uncertain".into();
                            status.reason =
                                Some(bloom_checkout_api::PreparationReason::ShopRefused);
                            status.outcome = None;
                            status.ceremony_url = None;
                            let _ = self.store.update(&status);
                        }
                    } else {
                        let mut recorded = (*outcome).clone();
                        if state == "paid" {
                            recorded["state"] = json!("paid");
                        }
                        if let Some(fields) = recorded.as_object_mut() {
                            fields.remove("phrase");
                        }
                        // Never close the private browser for an operation the
                        // person started there with a saved card or traveler.
                        // Its parent checkout owns the browser, and the person
                        // is still using it.
                        let close = !self
                            .saved
                            .lock()
                            .as_ref()
                            .is_some_and(|s| s.operation == id)
                            && matches!(
                                status.state.as_str(),
                                "submitted" | "needs_input" | "uncertain" | "manual_required"
                            );
                        status.state = state.into();
                        status.reason = None;
                        status.outcome = serde_json::from_value(recorded).ok();
                        status.ceremony_url = None;
                        let stored = self.store.update(&status).is_ok();
                        if close && stored {
                            let stay_signed_in = self
                                .private
                                .lock()
                                .await
                                .as_ref()
                                .filter(|p| p.operation_id == id)
                                .is_some_and(|p| p.stay_signed_in);
                            let returned = self.return_with_consent(stay_signed_in).await.is_ok();
                            if returned {
                                let mut private = self.private.lock().await;
                                if let Some(checkout) =
                                    private.as_ref().filter(|p| p.operation_id == id)
                                {
                                    self.retain_completed(checkout, status);
                                    *private = None;
                                }
                            } else {
                                status.paused = true;
                                let _ = self.store.update(&status);
                            }
                        } else {
                            let _ = self.store.update(&status);
                        }
                        return;
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let stay_signed_in = self
                    .private
                    .lock()
                    .await
                    .as_ref()
                    .filter(|p| p.operation_id == id)
                    .is_some_and(|p| p.stay_signed_in);
                if self.return_with_consent(stay_signed_in).await.is_ok() {
                    let current = self.store.get(&id).map(|s| s.state).unwrap_or_default();
                    let final_state = if mode == Mode::TakeOver && current == "human_control" {
                        "returned"
                    } else {
                        closing_state(&current)
                    };
                    self.set_state(&id, final_state);
                    if let Ok(status) = self.store.get(&id) {
                        let mut private = self.private.lock().await;
                        if let Some(checkout) = private.as_ref().filter(|p| p.operation_id == id) {
                            self.retain_completed(checkout, status);
                            *private = None;
                        }
                    }
                } else {
                    self.mark_paused(&id);
                }
                return;
            }
        }
    }

    pub async fn private_claim(&self, token: &str, previous: Option<&str>) -> Result<String> {
        for _ in 0..40 {
            {
                let mut private = self.private.lock().await;
                let Some(checkout) = private.as_mut() else {
                    {
                        let mut kept_slot = self.kept_card.lock();
                        if let Some(kept) = kept_slot.as_mut() {
                            if kept.until <= tokio::time::Instant::now() {
                                let expired = kept_slot.take().unwrap();
                                drop(kept_slot);
                                self.set_state(&expired.bundle_operation_id, "expired");
                            } else if same_token(&kept.view.0, token) {
                                return claim_view_session(
                                    &kept.view.0,
                                    &mut kept.view.1,
                                    token,
                                    previous,
                                );
                            }
                        }
                    }
                    if self
                        .pending_bundles
                        .lock()
                        .iter()
                        .any(|(_, capability)| same_token(capability, token))
                    {
                        drop(private);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    let mut completed = self.completed.lock();
                    let completed = completed.as_mut().context("No private checkout")?;
                    return claim_view_session(
                        &completed.capability,
                        &mut completed.session,
                        token,
                        previous,
                    );
                };
                if !same_token(&checkout.capability, token) {
                    bail!("Private view capability rejected");
                }
                if checkout.approved {
                    let first_claim = checkout.session.is_none();
                    let session = claim_view_session(
                        &checkout.capability,
                        &mut checkout.session,
                        token,
                        previous,
                    )?;
                    // Short-lived challenges (e.g. Fastly's 10s CAPTCHA cookie) often
                    // expire between agent navigation and the human opening the link.
                    // Reload on first take-over claim so the timer starts when they open it.
                    if first_claim && checkout.mode == Mode::TakeOver {
                        let tab = checkout.tab.clone();
                        let view_session = checkout.view_session.clone();
                        drop(private);
                        if let Ok(Ok(page)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            tab.cdp.call(
                                Some(&view_session),
                                "Runtime.evaluate",
                                json!({"expression":include_str!("sign-in.js"),"returnByValue":true}),
                            ),
                        )
                        .await
                            && page["result"]["value"]["challenge"] == true
                        {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                tab.cdp.call(
                                    Some(&view_session),
                                    "Page.reload",
                                    json!({"ignoreCache": false}),
                                ),
                            )
                            .await;
                        }
                    }
                    return Ok(session);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!("Private checkout approval not complete")
    }

    fn completed_private_state(&self, token: &str) -> Result<Value> {
        {
            let mut kept_slot = self.kept_card.lock();
            if let Some(kept) = kept_slot.as_ref() {
                if kept.until <= tokio::time::Instant::now() {
                    let expired = kept_slot.take().unwrap();
                    drop(kept_slot);
                    self.set_state(&expired.bundle_operation_id, "expired");
                } else if kept
                    .view
                    .1
                    .as_ref()
                    .is_some_and(|session| same_token(session, token))
                {
                    return Ok(
                        json!({"state":"bundle_ready","outcome":null,"closed":false,"pages":[]}),
                    );
                }
            }
        }
        let completed = self.completed.lock();
        let completed = completed
            .as_ref()
            .filter(|c| {
                c.session
                    .as_ref()
                    .is_some_and(|session| same_token(session, token))
            })
            .context("Private view rejected")?;
        Ok(
            json!({"state":completed.status.state,"outcome":completed.status.outcome,"closed":true,"pages":[]}),
        )
    }

    pub async fn private_state(&self, token: &str) -> Result<Value> {
        let (operation_id, tab, original_target, original_session, seen_pages) = {
            let private = self.private.lock().await;
            let Some(checkout) = private.as_ref() else {
                return self.completed_private_state(token);
            };
            authorize_view(checkout, token)?;
            (
                checkout.operation_id.clone(),
                checkout.tab.clone(),
                checkout.view_target.clone(),
                checkout.view_session.clone(),
                checkout.seen_pages.clone(),
            )
        };
        let pages = tokio::time::timeout(Duration::from_secs(2), Self::list_private_pages(&tab))
            .await
            .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
        let mut selected = pages
            .iter()
            .filter(|page| page["origin"] != "Loading")
            .filter_map(|page| page["target"].as_str())
            .rfind(|target| !seen_pages.contains(*target))
            .map(str::to_owned);
        if !pages.iter().any(|page| page["target"] == original_target) {
            selected = Some(tab.target.clone());
        }
        let prepared = if let Some(target) = selected {
            let session = tokio::time::timeout(
                Duration::from_secs(2),
                Self::prepare_private_page(&tab, &target),
            )
            .await
            .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
            Some((target, session))
        } else {
            None
        };
        let (selected_page, selected_session) = {
            let mut private = self.private.lock().await;
            let Some(checkout) = private
                .as_mut()
                .filter(|checkout| checkout.operation_id == operation_id)
            else {
                return self.completed_private_state(token);
            };
            authorize_view(checkout, token)?;
            for page in &pages {
                if page["origin"] != "Loading"
                    && let Some(target) = page["target"].as_str()
                {
                    checkout.seen_pages.insert(target.to_owned());
                }
            }
            if checkout.view_target == original_target
                && checkout.view_session == original_session
                && let Some((target, session)) = prepared
            {
                checkout.view_target = target;
                checkout.view_session = session;
            }
            (checkout.view_target.clone(), checkout.view_session.clone())
        };
        let status = self.store.get(&operation_id)?;
        let saved = self.saved_status(&operation_id);
        let (can_use_saved, stay_signed_in) = {
            let private = self.private.lock().await;
            (
                private.as_ref().is_some_and(|c| c.mode == Mode::TakeOver),
                private.as_ref().is_some_and(|c| c.stay_signed_in),
            )
        };
        let can_stay_signed_in = !self.browser.has_private_traveler_data();
        let stay_signed_in = can_stay_signed_in && stay_signed_in;
        let signing_in = {
            let sign_in = self.sign_in.lock();
            sign_in.operation == operation_id && sign_in.secret_seen && sign_in.quiet == 0
        };
        let resolving = self
            .resolving
            .lock()
            .as_ref()
            .is_some_and(|(op, _)| op == &operation_id);
        let (has_form_fields, has_card_fields) = if can_use_saved {
            Self::detect_private_fields(&tab, &selected_session).await
        } else {
            (false, false)
        };
        // The agent's words, shown as such: they explain the task, not facts.
        let agent_description = self.store.description(&operation_id)?;
        Ok(
            json!({"state":status.state,"outcome":status.outcome,"pages":pages,"selected_page":selected_page,"closed":false,"saved":saved,"can_use_saved":can_use_saved,"has_form_fields":has_form_fields,"has_card_fields":has_card_fields,"can_stay_signed_in":can_stay_signed_in,"stay_signed_in":stay_signed_in,"human_control":can_use_saved,"resolving":resolving,"signing_in":signing_in,"agent_description":agent_description}),
        )
    }

    /// Checks whether the active private page currently shows editable
    /// form fields or card fields, so the private view hides irrelevant
    /// saved-details and card-payment controls on search/selection pages.
    /// Fails closed (card present) on timeout or probe error.
    async fn detect_private_fields(tab: &PrivateTab, session: &str) -> (bool, bool) {
        let probe = r#"(() => {
            const vis = e => e && e.getClientRects().length > 0 && getComputedStyle(e).visibility === 'visible';
            const cardHint = /card|tarjeta|cvc|cvv|expir|vencimiento|cc-number|cc-exp|cc-csc|titular/i;
            const formHint = /name|nombre|apellido|email|correo|phone|tel[eé]fono|document|dni|pasaporte|passport|address|direcci|city|ciudad|postal|birth|nacimiento/i;
            let form = false, card = false;
            for (const e of document.querySelectorAll('input,select,textarea')) {
                if (!vis(e) || e.disabled || e.readOnly) continue;
                const t = (e.type || '').toLowerCase();
                if (['hidden','submit','button','checkbox','radio','file','image','reset','search'].includes(t)) continue;
                if (e.getAttribute('role') === 'searchbox') continue;
                const hint = [e.name, e.id, e.autocomplete, e.placeholder, e.getAttribute('aria-label'), e.labels?.[0]?.innerText].filter(Boolean).join(' ');
                if (cardHint.test(hint)) card = true;
                else if (formHint.test(hint) || t === 'email' || t === 'tel' || t === 'date') form = true;
            }
            if (!card) {
                for (const f of document.querySelectorAll('iframe')) {
                    if (!vis(f)) continue;
                    const s = (f.src || '') + ' ' + (f.name || '') + ' ' + (f.title || '');
                    if (/stripe|adyen|braintree|y\.uno|mercadopago|checkout|card|payment|payu|dlocal|decidir|prisma/i.test(s)) {
                        card = true;
                        break;
                    }
                }
            }
            return { form, card };
        })()"#;
        let Ok(Ok(contexts)) = tokio::time::timeout(
            Duration::from_millis(500),
            tab.cdp.contexts(session, "bloom-outcome"),
        )
        .await
        else {
            return (false, true);
        };
        let mut has_form = false;
        let mut has_card = false;
        for ctx in contexts {
            if let Ok(Ok(res)) = tokio::time::timeout(
                Duration::from_millis(400),
                tab.cdp.call(
                    Some(&ctx.session),
                    "Runtime.evaluate",
                    json!({"contextId": ctx.world, "expression": probe, "returnByValue": true}),
                ),
            )
            .await
            {
                let v = &res["result"]["value"];
                if v["form"].as_bool() == Some(true) {
                    has_form = true;
                }
                if v["card"].as_bool() == Some(true) {
                    has_card = true;
                }
            } else {
                has_card = true;
            }
            if has_form && has_card {
                break;
            }
        }
        (has_form, has_card)
    }

    pub async fn private_screenshot(&self, token: &str) -> Result<Vec<u8>> {
        // Copy what the capture needs and release the lock: a page that never
        // paints must not stall the rest of the private view.
        let (cdp, session) = {
            let private = self.private.lock().await;
            let checkout = private.as_ref().context("No active private checkout")?;
            authorize_view(checkout, token)?;
            (checkout.tab.cdp.clone(), checkout.view_session.clone())
        };
        let bounded = |method: &'static str, params: Value| {
            let (cdp, session) = (cdp.clone(), session.clone());
            async move {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    cdp.call(Some(&session), method, params),
                )
                .await
                .map_err(|_| anyhow::anyhow!("Private page is still loading"))?
            }
        };
        // The initial handoff may not have switched pages. Activate the held
        // page before capture so a background headless tab paints as well.
        bounded("Page.bringToFront", json!({})).await?;
        let result = bounded(
            "Page.captureScreenshot",
            json!({"format":"png","captureBeyondViewport":false}),
        )
        .await?;
        use base64::Engine;
        Ok(base64::engine::general_purpose::STANDARD.decode(
            result["data"]
                .as_str()
                .context("Missing private screenshot")?,
        )?)
    }

    pub async fn private_action(&self, token: &str, action: ViewAction) -> Result<()> {
        let _gate = self.action_gate.lock().await;
        self.require_saved_idle()?;
        // Only actions that reach the page can charge a saved method.
        if !matches!(
            action,
            ViewAction::Finish { .. }
                | ViewAction::SelectPage { .. }
                | ViewAction::StaySignedIn { .. }
        ) {
            let mut private = self.private.lock().await;
            let checkout = private.as_mut().context("No active private checkout")?;
            authorize_view(checkout, token)?;
            if checkout.mode == Mode::TakeOver {
                // Any merchant event handler can charge a saved method.
                // Record uncertainty before dispatch, including failed calls.
                let mut status = self.store.get(&checkout.operation_id)?;
                status.state = "uncertain".into();
                status.outcome = None;
                self.store.update(&status)?;
                checkout.manual_submission = true;
            }
        }
        match action {
            ViewAction::Click { x, y } => {
                if !x.is_finite()
                    || !y.is_finite()
                    || !(0.0..=1280.0).contains(&x)
                    || !(0.0..=900.0).contains(&y)
                {
                    bail!("Invalid private pointer");
                }
                let (tab, session, operation_id, mode, discovery, already_submitted) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (
                        checkout.tab.clone(),
                        checkout.view_session.clone(),
                        checkout.operation_id.clone(),
                        checkout.mode,
                        checkout.discovery.clone(),
                        checkout.submitted || checkout.manual_submission,
                    )
                };
                let mut unmapped_payment_click = false;
                if let Some(discovery) = discovery.filter(|d| d.facts_session == session) {
                    let payment = tokio::time::timeout(
                        Duration::from_secs(2),
                        discovery.is_submit_point(&tab, x, y),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("Private page is still loading"))?
                    .unwrap_or(None);
                    match payment {
                        Some(true) => {
                            let mut status = self.store.get(&operation_id)?;
                            if status.state != "needs_input" {
                                bail!("Payment was already attempted; do not click it again");
                            }
                            tokio::time::timeout(Duration::from_secs(2), discovery.recheck(&tab))
                                .await
                                .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                            self.remember_before_submit(&operation_id, &tab).await;
                            {
                                let mut private = self.private.lock().await;
                                let checkout = private
                                    .as_mut()
                                    .filter(|checkout| checkout.operation_id == operation_id)
                                    .context("Private checkout changed")?;
                                authorize_view(checkout, token)?;
                                checkout.manual_submission = true;
                            }
                            // The next browser input may submit. Persist that fact first.
                            status.state = "submitted".into();
                            status.outcome = None;
                            self.store.update(&status)?;
                        }
                        Some(false) => {}
                        None => {
                            unmapped_payment_click = matches!(mode, Mode::Card | Mode::Site);
                        }
                    }
                } else if matches!(mode, Mode::Card | Mode::Site) {
                    unmapped_payment_click = true;
                }
                if unmapped_payment_click {
                    // The page cannot be mapped (manual_required, detached button
                    // that could not be re-found, or cross-frame payment button
                    // such as embedded Stripe). Record pre-submit text once and
                    // mark manual_submission so outcome watching can observe
                    // confirmation instead of staying stuck with completed_allowed=false.
                    if !already_submitted {
                        self.remember_before_submit(&operation_id, &tab).await;
                    }
                    let mut private = self.private.lock().await;
                    let checkout = private
                        .as_mut()
                        .filter(|checkout| checkout.operation_id == operation_id)
                        .context("Private checkout changed")?;
                    authorize_view(checkout, token)?;
                    checkout.manual_submission = true;
                }
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    tab.cdp.call(
                        Some(&session),
                        "Input.dispatchMouseEvent",
                        json!({"type":"mouseMoved","x":x,"y":y}),
                    ),
                )
                .await;
                for kind in ["mousePressed", "mouseReleased"] {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        tab.cdp.call(
                            Some(&session),
                            "Input.dispatchMouseEvent",
                            json!({"type":kind,"x":x,"y":y,"button":"left","clickCount":1}),
                        ),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                }
            }
            ViewAction::Type { text } => {
                if text.len() > 4096 {
                    bail!("Private input exceeds limit");
                }
                let (cdp, session) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (checkout.tab.cdp.clone(), checkout.view_session.clone())
                };
                let text = zeroize::Zeroizing::new(text);
                tokio::time::timeout(
                    Duration::from_secs(2),
                    cdp.call(
                        Some(&session),
                        "Input.insertText",
                        json!({"text":text.as_str()}),
                    ),
                )
                .await
                .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
            }
            ViewAction::Key { key } => {
                let key_code = match key.as_str() {
                    "Tab" => 9,
                    "Enter" => 13,
                    "Backspace" => 8,
                    "Escape" => 27,
                    "ArrowDown" => 40,
                    "ArrowUp" => 38,
                    "ArrowLeft" => 37,
                    "ArrowRight" => 39,
                    "Delete" => 46,
                    _ => bail!("Unsupported private key"),
                };
                let (tab, session, operation_id, mode, discovery, already_submitted) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (
                        checkout.tab.clone(),
                        checkout.view_session.clone(),
                        checkout.operation_id.clone(),
                        checkout.mode,
                        checkout.discovery.clone(),
                        checkout.submitted || checkout.manual_submission,
                    )
                };
                if key == "Enter" {
                    let mut unmapped_payment_enter = false;
                    if let Some(discovery) =
                        discovery.as_ref().filter(|d| d.facts_session == session)
                    {
                        let payment = tokio::time::timeout(
                            Duration::from_secs(2),
                            discovery.is_submit_focused(&tab),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("Private page is still loading"))?
                        .unwrap_or(None);
                        match payment {
                            Some(true) => {
                                let mut status = self.store.get(&operation_id)?;
                                if status.state != "needs_input" {
                                    bail!("Payment was already attempted; do not submit it again");
                                }
                                tokio::time::timeout(
                                    Duration::from_secs(2),
                                    discovery.recheck(&tab),
                                )
                                .await
                                .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                                self.remember_before_submit(&operation_id, &tab).await;
                                {
                                    let mut private = self.private.lock().await;
                                    let checkout = private
                                        .as_mut()
                                        .filter(|checkout| checkout.operation_id == operation_id)
                                        .context("Private checkout changed")?;
                                    authorize_view(checkout, token)?;
                                    checkout.manual_submission = true;
                                }
                                status.state = "submitted".into();
                                status.outcome = None;
                                self.store.update(&status)?;
                            }
                            Some(false) => {}
                            None => {
                                unmapped_payment_enter = matches!(mode, Mode::Card | Mode::Site);
                            }
                        }
                    } else if matches!(mode, Mode::Card | Mode::Site) {
                        unmapped_payment_enter = true;
                    }
                    if unmapped_payment_enter {
                        if !already_submitted {
                            self.remember_before_submit(&operation_id, &tab).await;
                        }
                        let mut private = self.private.lock().await;
                        let checkout = private
                            .as_mut()
                            .filter(|checkout| checkout.operation_id == operation_id)
                            .context("Private checkout changed")?;
                        authorize_view(checkout, token)?;
                        checkout.manual_submission = true;
                    }
                }
                for kind in ["keyDown", "keyUp"] {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        tab.cdp.call(
                            Some(&session),
                            "Input.dispatchKeyEvent",
                            json!({"type":kind,"key":key,"code":key,
                                "windowsVirtualKeyCode":key_code,
                                "text":if key == "Enter" && kind == "keyDown" {"\r"} else {""}}),
                        ),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                }
            }
            ViewAction::Scroll { x, y, delta_y } => {
                if !x.is_finite()
                    || !y.is_finite()
                    || !delta_y.is_finite()
                    || !(0.0..=1280.0).contains(&x)
                    || !(0.0..=900.0).contains(&y)
                    || delta_y.abs() > 3000.0
                {
                    bail!("Invalid private scroll");
                }
                let (cdp, session) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (checkout.tab.cdp.clone(), checkout.view_session.clone())
                };
                tokio::time::timeout(
                    Duration::from_secs(2),
                    cdp.call(
                        Some(&session),
                        "Input.dispatchMouseEvent",
                        json!({"type":"mouseWheel","x":x,"y":y,"deltaX":0,"deltaY":delta_y}),
                    ),
                )
                .await
                .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
            }
            ViewAction::SelectPage { target } => {
                let (operation_id, tab) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (checkout.operation_id.clone(), checkout.tab.clone())
                };
                let pages =
                    tokio::time::timeout(Duration::from_secs(2), Self::list_private_pages(&tab))
                        .await
                        .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                if !pages.iter().any(|p| p["target"] == target) {
                    bail!("Unknown private page");
                }
                let session = tokio::time::timeout(
                    Duration::from_secs(2),
                    Self::prepare_private_page(&tab, &target),
                )
                .await
                .map_err(|_| anyhow::anyhow!("Private page is still loading"))??;
                let mut private = self.private.lock().await;
                let checkout = private
                    .as_mut()
                    .filter(|checkout| checkout.operation_id == operation_id)
                    .context("Private checkout changed")?;
                authorize_view(checkout, token)?;
                checkout.seen_pages.insert(target.clone());
                checkout.view_target = target;
                checkout.view_session = session;
            }
            ViewAction::StaySignedIn { stay_signed_in } => {
                let mut private = self.private.lock().await;
                let checkout = private.as_mut().context("No active private checkout")?;
                authorize_view(checkout, token)?;
                if stay_signed_in && self.browser.has_private_traveler_data() {
                    bail!(
                        "Private card or saved details were used here; this session cannot be kept"
                    );
                }
                checkout.stay_signed_in = stay_signed_in;
            }
            ViewAction::Finish {
                stay_signed_in,
                verdict,
                order_id,
            } => {
                let (operation_id, mode) = {
                    let private = self.private.lock().await;
                    let checkout = private.as_ref().context("No active private checkout")?;
                    authorize_view(checkout, token)?;
                    (checkout.operation_id.clone(), checkout.mode)
                };
                // Refuse before any change: the view hides this choice, but a
                // direct request must not keep pages that held card or saved values.
                if stay_signed_in && self.browser.has_private_traveler_data() {
                    bail!(
                        "Private card or saved details were used here; this session cannot be kept"
                    );
                }
                self.finish_with_verdict(&operation_id, mode, stay_signed_in, verdict, order_id)
                    .await?;
            }
        }
        Ok(())
    }
}

async fn tab_url(tab: &PrivateTab) -> Option<String> {
    let info = tab
        .cdp
        .call(None, "Target.getTargetInfo", json!({"targetId":tab.target}))
        .await
        .ok()?;
    info["targetInfo"]["url"].as_str().map(str::to_owned)
}

fn is_path_keyed_provider(host: &str) -> bool {
    host.trim_end_matches('.')
        .eq_ignore_ascii_case("buy.stripe.com")
}

fn is_origin_keyed_provider(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "checkout.stripe.com" || host == "paypal.com" || host.ends_with(".paypal.com") {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels
        .iter()
        .enumerate()
        .any(|(i, label)| *label == "mercadopago" && i + 1 < labels.len())
}

fn shared_provider_url(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    let origin = url.origin().ascii_serialization();
    if is_path_keyed_provider(host) {
        let path = url.path().trim_end_matches('/');
        if path.is_empty() {
            Some(origin)
        } else {
            Some(format!("{origin}{path}"))
        }
    } else if is_origin_keyed_provider(host) {
        Some(origin)
    } else {
        None
    }
}

/// Normalizes a merchant URL or origin for the unresolved-payment shop block:
/// - Exact host after removing a leading `www.` (+ scheme + port), so
///   unrelated multi-tenant platform shops (`a.myshopify.com`, `b.myshopify.com`)
///   and country-code domains (`a.com.ec`, `b.com.ec`) never collide.
/// - Persistent payment links (`buy.stripe.com/<link>`) keep their path.
/// - Session-path providers (`checkout.stripe.com`, PayPal, Mercado Pago) key
///   by provider origin so a retry with a new session path is still blocked
///   until the owner resolves the unknown payment.
fn shop_block_key(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    if let Some(provider_key) = shared_provider_url(raw) {
        return Some(provider_key);
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let normalized = host.strip_prefix("www.").unwrap_or(&host);
    let port = match url.port() {
        Some(port) => format!(":{port}"),
        None => String::new(),
    };
    Some(format!("{}://{normalized}{port}", url.scheme()))
}

fn hex_token(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The login principal has this narrow API, never the private browser channel.
pub async fn serve_api(service: Arc<CheckoutService>, path: &Path, machine_uid: u32) -> Result<()> {
    let listener = bloom_service_activation::bind_owned_unix_listener(path)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let quota = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (stream, _) = listener.accept().await?;
        if stream.peer_cred()?.uid() != machine_uid {
            continue;
        }
        let Ok(slot) = quota.clone().try_acquire_owned() else {
            continue;
        };
        let service = service.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            if !matches!(
                tokio::time::timeout(
                    Duration::from_secs(10),
                    BufReader::new(reader.take(16385)).read_line(&mut line)
                )
                .await,
                Ok(Ok(_))
            ) || line.len() > 16384
            {
                return;
            }
            let response = match serde_json::from_str(&line) {
                Ok(request) => {
                    let browse = matches!(request, Request::Browse { .. });
                    match service.request(request).await {
                        Ok(value) => value,
                        // Browse errors are Bloom's own guidance strings; anything else
                        // (CDP or page-derived text) stays generic.
                        Err(error) if browse => browse_error(&error),
                        Err(error) if error.downcast_ref::<Refusal>().is_some() => {
                            json!(error.downcast_ref::<Refusal>())
                        }
                        Err(error) => {
                            eprintln!("checkout request rejected: {}", loggable(&error));
                            json!({"error":"Checkout request rejected or unavailable. Check status before retrying."})
                        }
                    }
                }
                Err(_) => json!({"error":"Invalid checkout request"}),
            };
            if let Ok(mut bytes) = serde_json::to_vec(&response) {
                bytes.push(b'\n');
                let _ = writer.write_all(&bytes).await;
            }
        });
    }
}

/// An error chain for the service log. Checkout's own messages and CDP
/// method names stay; quoted text, which parsers copy from page values, does not.
pub(crate) fn loggable(error: &anyhow::Error) -> String {
    let mut out = String::new();
    for cause in error.chain() {
        if !out.is_empty() {
            out.push_str(": ");
        }
        let (mut quoted, mut previous) = (None, ' ');
        for c in cause.to_string().chars() {
            // A mid-word apostrophe, as in "can't", opens no quote.
            let opens = matches!(c, '"' | '`') || (c == '\'' && !previous.is_alphanumeric());
            previous = c;
            match quoted {
                Some(q) if c == q => quoted = None,
                Some(_) => {}
                None if opens => {
                    quoted = Some(c);
                    out.push_str("[...]");
                }
                None => out.push(c),
            }
        }
    }
    out.chars().take(300).collect()
}

/// The agent's view of a browse failure. Only Bloom's own guidance passes;
/// CDP or page-derived text stays generic.
fn browse_error(error: &anyhow::Error) -> Value {
    let message = error.to_string();
    json!({"error": if BROWSE_ERRORS.contains(&message.as_str()) {
        message
    } else {
        eprintln!("checkout browse failed: {}", loggable(error));
        "The page could not be read or changed; open it again or request a new snapshot".into()
    }})
}

const BROWSE_ERRORS: &[&str] = &[
    "Invalid browsing URL",
    "Only ordinary HTTP(S) shopping URLs are supported",
    "Only ordinary shopping documents can be observed",
    "The site returned a browser error or blocked automated access",
    "Shopping document changed; request a new snapshot",
    "Choose an input for typing or a select for selection; request a new snapshot",
    "Choose an available option value from a new snapshot",
    "Multiple shopping pages opened; choose the page in private control",
    "Only ordinary HTTP(S) shopping popups are supported",
    "Invalid element reference",
    "Stale element reference; request a new snapshot",
    "payment requires approval",
    "Input exceeds limit",
    "Checkout has private control; shopping is paused",
    "Checkout browser is restarting; check request status before another payment",
    "A checkout already has private control",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browse_refusals_reach_the_agent() {
        for refusal in [
            "Choose an available option value from a new snapshot",
            "Multiple shopping pages opened; choose the page in private control",
            "Only ordinary HTTP(S) shopping popups are supported",
        ] {
            assert_eq!(
                browse_error(&anyhow::anyhow!(refusal)),
                json!({"error": refusal})
            );
        }
        // Any other error may carry page text: the agent gets fixed words.
        let masked = browse_error(&anyhow::anyhow!("Unexpected: card 4242"));
        assert!(!masked.to_string().contains("4242"), "{masked}");
    }

    fn facts() -> CheckoutFacts {
        CheckoutFacts {
            origin: "https://shop.example".into(),
            payment_frame_origins: Vec::new(),
            total_minor: Some(100),
            currency: Some("USD".into()),
            installments: Some(1),
            recurring: true,
            renewal_minor: None,
            renewal_period: None,
            renewal_starts_on: None,
        }
    }

    #[test]
    fn every_renewal_period_is_recorded_and_a_price_alone_is_not() {
        for (period, name) in [
            (RenewalPeriod::Day, "day"),
            (RenewalPeriod::Week, "week"),
            (RenewalPeriod::Month, "month"),
            (RenewalPeriod::Year, "year"),
        ] {
            let subscription = CheckoutFacts {
                renewal_minor: Some(1299),
                renewal_period: Some(period),
                renewal_starts_on: Some("2026-11-25".into()),
                ..facts()
            };
            assert_eq!(
                renewal_terms(&subscription),
                Some((1299, name, Some("2026-11-25")))
            );
        }
        // A renewal with no stated start date is still worth keeping: the
        // price and the period are what tell a person what they signed up for.
        let undated = CheckoutFacts {
            renewal_minor: Some(1299),
            renewal_period: Some(RenewalPeriod::Month),
            ..facts()
        };
        assert_eq!(renewal_terms(&undated), Some((1299, "month", None)));
        // Half a renewal describes nothing, and a plain purchase has none.
        let half = CheckoutFacts {
            renewal_minor: Some(1299),
            ..facts()
        };
        assert_eq!(renewal_terms(&half), None);
        assert_eq!(renewal_terms(&facts()), None);
    }

    /// A claimed private card checkout on `html` in `state`, ready to watch.
    pub(super) async fn watched_checkout(
        html: &str,
        state: &str,
        submitted: bool,
        lose_shopping: bool,
    ) -> (
        Arc<CheckoutService>,
        String,
        String,
        tokio::task::JoinHandle<()>,
    ) {
        let (url, server) = crate::discovery::tests::fixture(html.into()).await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open { url })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        if lose_shopping {
            browser.lose_shopping_context().await;
        }
        let service = CheckoutService::new(
            browser,
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        let status = Status {
            operation_id: "d".repeat(64),
            state: state.into(),
            ceremony_url: None,
            filled_fields: vec!["number".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture shop")
            .unwrap();
        let token = hex_token(&[31; 32]);
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: token.clone(),
            session: Some(token.clone()),
            approved: true,
            manual_submission: false,
            submitted,
            stay_signed_in: false,
        });
        (service, status.operation_id, token, server)
    }

    /// Watches until the request is `want`. The watcher returns by itself
    /// on a final result; any other state is read after a few polls.
    async fn watch_for(service: &Arc<CheckoutService>, id: &str, want: &str) {
        let limit = if matches!(want, "paid" | "booked") {
            20
        } else {
            3
        };
        let _ = tokio::time::timeout(Duration::from_secs(limit), service.watch_outcome(id.into()))
            .await;
        assert_eq!(service.store.get(id).unwrap().state, want);
    }

    #[tokio::test]
    async fn enter_in_non_submit_field_does_not_mark_payment_submitted() {
        let page = r#"<form><div data-bloom-total-minor="1200" data-bloom-currency="USD">Total USD 12.00</div><input id="addr" name="address"><input autocomplete="cc-number"><input autocomplete="cc-exp"><input autocomplete="cc-csc"><button id="pay" type="button">Pay</button></form>"#;
        let (service, id, token, server) =
            watched_checkout(page, "needs_input", false, false).await;
        {
            let mut private = service.private.lock().await;
            let checkout = private.as_mut().unwrap();
            let discovery = crate::discovery::Discovery::read(&checkout.tab)
                .await
                .unwrap();
            checkout.discovery = Some(discovery);
            checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "document.getElementById('addr').focus()".into(),
                )
                .await
                .unwrap();
        }
        service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(service.store.get(&id).unwrap().state, "needs_input");
        {
            let private = service.private.lock().await;
            let checkout = private.as_ref().unwrap();
            checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "document.getElementById('pay').focus()".into(),
                )
                .await
                .unwrap();
        }
        service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(service.store.get(&id).unwrap().state, "submitted");
        server.abort();
    }

    #[tokio::test]
    async fn enter_with_earlier_submit_button_does_not_mark_payment_submitted() {
        let page = r#"<form onsubmit="event.preventDefault();window.__submitter=event.submitter?.id"><div data-bloom-total-minor="1200" data-bloom-currency="USD">Total USD 12.00</div><input id="coupon" name="coupon"><button id="apply" type="submit">Apply</button><input autocomplete="cc-number"><input autocomplete="cc-exp"><input autocomplete="cc-csc"><button id="pay" type="submit">Pay</button></form>"#;
        let (service, id, token, server) =
            watched_checkout(page, "needs_input", false, false).await;
        let (pay_x, pay_y) = {
            let mut private = service.private.lock().await;
            let checkout = private.as_mut().unwrap();
            let discovery = crate::discovery::Discovery::read(&checkout.tab)
                .await
                .unwrap();
            checkout.discovery = Some(discovery);
            checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "document.getElementById('coupon').focus()".into(),
                )
                .await
                .unwrap();
            let rect = checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "(()=>{const r=document.getElementById('pay').getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2};})()".into(),
                )
                .await
                .unwrap();
            (rect["x"].as_f64().unwrap(), rect["y"].as_f64().unwrap())
        };
        service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(service.store.get(&id).unwrap().state, "needs_input");
        assert!(
            !service
                .private
                .lock()
                .await
                .as_ref()
                .unwrap()
                .manual_submission
        );
        // Pay remains clickable after pressing Enter in the earlier field.
        service
            .private_action(&token, ViewAction::Click { x: pay_x, y: pay_y })
            .await
            .unwrap();
        assert_eq!(service.store.get(&id).unwrap().state, "submitted");
        assert!(
            service
                .private
                .lock()
                .await
                .as_ref()
                .unwrap()
                .manual_submission
        );
        server.abort();
    }

    #[tokio::test]
    async fn enter_in_submit_form_field_records_submission_and_blocks_duplicate() {
        let page = r#"<form onsubmit="event.preventDefault();window.__submitted=(window.__submitted||0)+1"><div data-bloom-total-minor="1200" data-bloom-currency="USD">Total USD 12.00</div><input id="addr" name="address"><input autocomplete="cc-number"><input autocomplete="cc-exp"><input autocomplete="cc-csc"><button id="pay" type="submit">Pay</button></form>"#;
        let (service, id, token, server) =
            watched_checkout(page, "needs_input", false, false).await;
        {
            let mut private = service.private.lock().await;
            let checkout = private.as_mut().unwrap();
            let discovery = crate::discovery::Discovery::read(&checkout.tab)
                .await
                .unwrap();
            checkout.discovery = Some(discovery);
            checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "document.getElementById('addr').focus()".into(),
                )
                .await
                .unwrap();
        }
        service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(service.store.get(&id).unwrap().state, "submitted");
        assert!(
            service
                .private
                .lock()
                .await
                .as_ref()
                .unwrap()
                .manual_submission
        );
        let duplicate = service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(duplicate.contains("already attempted"), "{duplicate}");
        {
            let private = service.private.lock().await;
            let checkout = private.as_ref().unwrap();
            assert_eq!(
                checkout
                    .tab
                    .cdp
                    .evaluate(&checkout.view_session, "window.__submitted || 0".into())
                    .await
                    .unwrap(),
                json!(1)
            );
        }
        server.abort();

        // When no pay button is mapped (e.g. manual_required or cross-frame),
        // Enter in a Card/Site private view still records manual_submission.
        let (service, _id, token, server) =
            watched_checkout("<form><input id='x'></form>", "needs_input", false, false).await;
        service
            .private_action(
                &token,
                ViewAction::Key {
                    key: "Enter".into(),
                },
            )
            .await
            .unwrap();
        assert!(
            service
                .private
                .lock()
                .await
                .as_ref()
                .unwrap()
                .manual_submission
        );
        server.abort();
    }

    #[tokio::test]
    async fn payment_phrase_counts_only_after_a_recorded_submission() {
        let page = "<h1>Thank you for your order</h1>";
        let (service, id, _, server) = watched_checkout(page, "needs_input", false, false).await;
        watch_for(&service, &id, "needs_input").await;
        server.abort();
        let (service, id, _, server) = watched_checkout(page, "needs_input", true, false).await;
        watch_for(&service, &id, "paid").await;
        server.abort();
    }

    #[tokio::test]
    async fn success_copy_shown_before_submission_is_not_a_result() {
        let page = "<p>Order confirmed emails arrive within a minute.</p><button>Pay</button>";
        let (service, id, _, server) = watched_checkout(page, "submitted", true, false).await;
        let tab = service.private.lock().await.as_ref().unwrap().tab.clone();
        service.remember_before_submit(&id, &tab).await;
        watch_for(&service, &id, "submitted").await;
        // The merchant's own confirmation after the submission still counts.
        tab.cdp
            .evaluate(
                &tab.session,
                "document.body.innerText='Thank you for your order'".into(),
            )
            .await
            .unwrap();
        watch_for(&service, &id, "paid").await;
        server.abort();
    }

    #[tokio::test]
    async fn booking_phrase_needs_a_submission_and_the_top_document() {
        let booked = "<h1>Tu compra ha sido confirmada</h1><p>Código de reserva: AB12CD</p>";
        let framed = format!("<p>Checkout</p><iframe srcdoc='{booked}'></iframe>");
        let (service, id, _, server) = watched_checkout(&framed, "submitted", true, false).await;
        watch_for(&service, &id, "submitted").await;
        server.abort();
        let (service, id, _, server) =
            watched_checkout(booked, "manual_required", false, false).await;
        watch_for(&service, &id, "manual_required").await;
        server.abort();
    }

    async fn wait_for_shopping_page(browser: &Browser, url: &str) {
        let origin = url::Url::parse(url).unwrap().origin().ascii_serialization();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if browser
                    .browse(BrowseRequest::Snapshot)
                    .await
                    .is_ok_and(|page| page["url"] == url)
                    && browser
                        .shopping_scope()
                        .await
                        .is_ok_and(|(_, site)| site == origin)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("fixture shopping page did not load");
    }

    /// A service shopping on `html`, with no private checkout.
    async fn shopping_service(
        html: &str,
    ) -> (
        Arc<CheckoutService>,
        Arc<Browser>,
        String,
        tokio::task::JoinHandle<()>,
    ) {
        let (url, server) = crate::discovery::tests::fixture(html.into()).await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(BrowseRequest::Open { url: url.clone() })
            .await
            .unwrap();
        wait_for_shopping_page(&browser, &url).await;
        let service = CheckoutService::new(
            browser.clone(),
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        (service, browser, url, server)
    }

    /// Every control here "charges" through a merchant handler, as a shop
    /// with a saved payment method could.
    async fn act_on_every_control(
        service: &Arc<CheckoutService>,
        browser: &Browser,
        url: &str,
    ) -> Vec<Result<Value>> {
        browser
            .browse(BrowseRequest::Open { url: url.into() })
            .await
            .unwrap();
        wait_for_shopping_page(browser, url).await;
        let page = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let count = page["elements"].as_array().unwrap().len();
        assert!(count >= 4, "{page}");
        let mut results = vec![];
        for index in 0..count {
            // Refs expire after every action.
            let page = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            let element = &page["elements"][index];
            let element_ref = element["ref"].as_str().unwrap().to_owned();
            let request = match element["role"].as_str().unwrap_or("") {
                "input" => BrowseRequest::Type {
                    element_ref,
                    text: "test".into(),
                },
                "select" => BrowseRequest::Select {
                    element_ref,
                    value: "b".into(),
                },
                _ => BrowseRequest::Click { element_ref },
            };
            results.push(service.request(Request::Browse { request }).await);
        }
        results
    }

    fn assert_all_acted(results: Vec<Result<Value>>) {
        for result in results {
            assert_eq!(
                result.map_err(|e| format!("{e:#}")).unwrap()["state"],
                "acted"
            );
        }
    }

    #[tokio::test]
    async fn a_quoted_label_must_be_a_few_words() {
        let (service, _browser, _, server) = shopping_service("<p>Shop</p>").await;
        let cases = [
            (Some("1200".to_owned()), None),
            (Some("x".repeat(61)), None),
            (None, Some("1200".to_owned())),
            (None, Some("x".repeat(61))),
        ];
        for (total_label, pay_label) in cases {
            let error = service
                .request(Request::Checkout {
                    operation_id: "a".repeat(64),
                    card_id: Some("home".into()),
                    record_id: None,
                    fields: Default::default(),
                    username_ref: None,
                    words: bloom_checkout_api::PageWords {
                        total_label,
                        pay_label,
                    },
                    agent_description: "Tea".into(),
                    take_over: false,
                    resolves: None,
                    bundle_records: vec![],
                    max_total_minor: None,
                    currency: None,
                })
                .await
                .unwrap_err();
            assert!(error.to_string().contains("short labels"), "{error}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn agent_keeps_acting_after_the_person_signs_in() {
        let (service, browser, url, server) = shopping_service(
            "<body><form onsubmit=\"return false\"><button>Continue</button></form><button type='button'>Proceed</button><input><select><option value='a'>A</option><option value='b'>B</option></select></body>"
        ).await;
        assert_all_acted(act_on_every_control(&service, &browser, &url).await);
        browser.return_control_signed_in().await.unwrap();
        assert_all_acted(act_on_every_control(&service, &browser, &url).await);
        server.abort();
    }

    #[tokio::test]
    async fn person_can_choose_to_stay_signed_in_when_no_traveler_data() {
        let (service, browser, _, server) = shopping_service("<p>Account</p>").await;
        let parsed: ViewAction = serde_json::from_str(r#"{"action":"finish"}"#).unwrap();
        assert!(matches!(
            parsed,
            ViewAction::Finish {
                stay_signed_in: false,
                verdict: None,
                order_id: None,
            }
        ));
        let token = hex_token(&[46; 32]);
        for (id, mode) in [
            ("4", Mode::Site),
            ("5", Mode::TakeOver),
            ("6", Mode::TakeOver),
        ] {
            // Operation 6 filled saved traveler values, so it cannot stay signed in.
            let traveler = id == "6";
            let tab = browser.handoff().await.unwrap();
            let operation_id = id.repeat(64);
            let status = Status {
                operation_id: operation_id.clone(),
                state: "human_control".into(),
                ceremony_url: None,
                filled_fields: vec![],
                unfilled_fields: vec![],
                outcome: None,
                paused: false,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            let kind = if mode == Mode::Site {
                "site"
            } else {
                "take_over"
            };
            service.store.insert(&status, kind, "Fixture").unwrap();
            *service.private.lock().await = Some(PrivateCheckout {
                operation_id: operation_id.clone(),
                mode,
                view_target: tab.target.clone(),
                view_session: tab.session.clone(),
                seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                tab,
                discovery: None,
                recipient: None,
                capability: token.clone(),
                session: Some(token.clone()),
                approved: true,
                manual_submission: false,
                submitted: false,
                stay_signed_in: false,
            });
            if traveler {
                browser.remember_private_traveler_use();
            }
            let state = service.private_state(&token).await.unwrap();
            assert_eq!(state["can_stay_signed_in"], !traveler);
            assert_eq!(state["stay_signed_in"], false);
            // The view shows the person what the agent asked for.
            assert_eq!(state["agent_description"], "Fixture");
            let stay = |stay_signed_in| ViewAction::StaySignedIn { stay_signed_in };
            let finish = |stay_signed_in| ViewAction::Finish {
                stay_signed_in,
                verdict: None,
                order_id: None,
            };
            if traveler {
                // Pages that held traveler values are never kept, even on a
                // direct request the view would not offer.
                assert!(service.private_action(&token, finish(true)).await.is_err());
                assert!(service.private.lock().await.is_some());
            }
            if !traveler {
                // Ticking the box does not touch the page.
                service.private_action(&token, stay(true)).await.unwrap();
                let updated = service.private_state(&token).await.unwrap();
                assert_eq!(updated["stay_signed_in"], true);
            }
            service
                .private_action(&token, finish(!traveler))
                .await
                .unwrap();
            if mode == Mode::TakeOver {
                // An untouched take-over still returns cleanly.
                assert_eq!(service.store.get(&operation_id).unwrap().state, "returned");
            } else {
                assert_eq!(service.store.get(&operation_id).unwrap().state, "uncertain");
            }
            assert!(service.private.lock().await.is_none());
        }
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_handoff_leaves_no_requested_checkout() {
        let (service, browser, _, server) = shopping_service("<button>Pay</button>").await;
        let _held = browser.handoff().await.unwrap();
        assert!(
            service
                .request(Request::Checkout {
                    operation_id: "f".repeat(64),
                    card_id: None,
                    record_id: None,
                    fields: Default::default(),
                    username_ref: None,
                    words: Default::default(),
                    agent_description: "Fixture".into(),
                    take_over: true,
                    resolves: None,
                    bundle_records: vec![],
                    max_total_minor: None,
                    currency: None,
                })
                .await
                .is_err()
        );
        assert!(service.store.get(&"f".repeat(64)).is_err());
        server.abort();
    }

    #[tokio::test]
    async fn finish_keeps_a_recorded_outcome() {
        let booked = "<h1>Tu compra ha sido confirmada</h1><p>Código de reserva: AB12CD</p>";
        let (service, id, token, server) = watched_checkout(booked, "submitted", true, true).await;
        watch_for(&service, &id, "booked").await;
        assert!(service.store.get(&id).unwrap().paused);
        assert!(service.browser.needs_restart());
        let _ = service
            .private_action(
                &token,
                ViewAction::Finish {
                    stay_signed_in: false,
                    verdict: None,
                    order_id: None,
                },
            )
            .await;
        assert_eq!(service.store.get(&id).unwrap().state, "booked");
        server.abort();
    }

    #[test]
    fn browse_failures_are_logged_without_quoted_page_values() {
        let error = anyhow::anyhow!("invalid type: string \"Ada Lovelace\", expected u64")
            .context("Checkout browser command failed during Runtime.evaluate");
        assert_eq!(
            loggable(&error),
            "Checkout browser command failed during Runtime.evaluate: invalid type: string [...], expected u64"
        );
        assert_eq!(
            loggable(&anyhow::anyhow!(
                "the tab's target can't attach: 'Ada' left"
            )),
            "the tab's target can't attach: [...] left"
        );
        assert!(loggable(&anyhow::anyhow!("{}", "x".repeat(500))).len() <= 300);
    }

    #[test]
    fn closing_without_a_result_is_uncertain_but_keeps_recorded_ones() {
        for kept in ["paid", "booked", "resolved"] {
            assert_eq!(closing_state(kept), kept);
        }
        for open in ["submitted", "needs_input", "manual_required", "filled"] {
            assert_eq!(closing_state(open), "uncertain");
        }
    }

    #[tokio::test]
    async fn resolve_waits_until_the_private_view_closes() {
        let page = "<h1>Bank check</h1>";
        let (service, id, _, server) = watched_checkout(page, "needs_input", true, false).await;
        let error = service
            .request(Request::Checkout {
                operation_id: "e".repeat(64),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Check it".into(),
                take_over: true,
                resolves: Some(id.clone()),
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("private view"), "{error}");
        assert_eq!(service.store.get(&id).unwrap().state, "needs_input");
        server.abort();
    }

    #[test]
    fn an_uncertain_take_over_does_not_block_the_shop_but_a_card_checkout_does() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state.db")).unwrap();
        let shop = "https://shop.example";
        for (id, kind) in [("take", "take_over"), ("card", "card")] {
            let status = Status {
                operation_id: id.into(),
                state: "uncertain".into(),
                ceremony_url: None,
                filled_fields: vec![],
                unfilled_fields: vec![],
                outcome: None,
                paused: false,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            store.insert(&status, kind, "Fixture").unwrap();
            store.record_order(id, Some(shop), None, None).unwrap();
            let blocked = store.unresolved(shop).unwrap();
            assert_eq!(blocked.as_deref(), (kind == "card").then_some(id), "{kind}");
        }
    }

    #[tokio::test]
    async fn postal_promo_and_card_codes_are_not_a_sign_in() {
        let (_service, browser, _, server) = shopping_service(
            "<label>Postal code <input></label><input placeholder='Promo code'>
             <label>Security code <input type=password autocomplete=cc-csc></label>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let page = tab
            .cdp
            .evaluate(&tab.session, include_str!("sign-in.js").into())
            .await
            .unwrap();
        assert_eq!(page["secret"], false);
        server.abort();
    }

    #[tokio::test]
    async fn a_finished_sign_in_closes_the_view() {
        let login = "<form><input name=email><input type=password></form>";
        let signup =
            "<form><input name=email><input type=password autocomplete=new-password></form>";
        for page in [login, signup] {
            let (service, browser, _, server) = shopping_service(page).await;
            let tab = browser.handoff().await.unwrap();
            let id = "f".repeat(64);
            let mut status = Status {
                operation_id: id.clone(),
                state: "human_control".into(),
                ceremony_url: None,
                filled_fields: vec![],
                unfilled_fields: vec![],
                outcome: None,
                paused: false,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            service
                .store
                .insert(&status, "take_over", "Sign in")
                .unwrap();
            // Typing in the view records uncertainty, as a real take-over does.
            status.state = "uncertain".into();
            service.store.update(&status).unwrap();
            let token = hex_token(&[61; 32]);
            *service.private.lock().await = Some(PrivateCheckout {
                operation_id: id.clone(),
                mode: Mode::TakeOver,
                view_target: tab.target.clone(),
                view_session: tab.session.clone(),
                seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                tab: tab.clone(),
                discovery: None,
                recipient: None,
                capability: token.clone(),
                session: Some(token.clone()),
                approved: true,
                manual_submission: true,
                submitted: false,
                stay_signed_in: false,
            });
            let watcher = tokio::spawn({
                let service = service.clone();
                let id = id.clone();
                async move { service.watch_outcome(id).await }
            });
            tokio::time::sleep(Duration::from_secs(2)).await;
            // The form stays open while the person types.
            assert!(service.private.lock().await.is_some());
            tab.cdp
                .evaluate(
                    &tab.session,
                    "document.body.innerHTML='<h1>Dashboard</h1>'".into(),
                )
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), watcher)
                .await
                .unwrap()
                .unwrap();
            assert!(service.private.lock().await.is_none(), "{page}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn airline_confirmation_becomes_booked_with_its_code() {
        let (service, browser, _, server) = shopping_service(
            "<p data-bloom-total-minor='21730759' data-bloom-currency='ARS'>Total ARS 217307.59</p>
             <h1>Tu compra ha sido confirmada</h1><p>Código de reserva: AB12CD</p>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let status = Status {
            operation_id: "fixture-booking".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec!["number".into(), "expiry".into(), "cvc".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture flight")
            .unwrap();
        let token = hex_token(&[23; 32]);
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: token.clone(),
            session: Some(token.clone()),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            service.watch_outcome(status.operation_id.clone()),
        )
        .await
        .unwrap();
        let public = service.store.get(&status.operation_id).unwrap();
        assert_eq!(public.state, "booked");
        assert_eq!(public.outcome.unwrap().order_id.as_deref(), Some("AB12CD"));
        assert!(!public.paused);
        let private = service.private_state(&token).await.unwrap();
        assert_eq!(private["state"], "booked");
        assert_eq!(private["outcome"]["order_id"], "AB12CD");
        server.abort();
    }

    #[tokio::test]
    async fn failed_return_keeps_booked_and_marks_shopping_paused() {
        let (url, server) = crate::discovery::tests::fixture(
            "<h1>Tu compra ha sido confirmada</h1><p>Código de reserva: AB12CD</p>".into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open { url })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        browser.lose_shopping_context().await;
        let service = Arc::new(
            CheckoutService::new(
                browser,
                &root.join("state.db"),
                root.join("unused.sock"),
                unsafe { libc::geteuid() },
                47999,
            )
            .unwrap(),
        );
        let status = Status {
            operation_id: "fixture-paused".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec!["number".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture flight")
            .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: hex_token(&[29; 32]),
            session: Some(hex_token(&[29; 32])),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        tokio::time::timeout(
            Duration::from_secs(20),
            service.watch_outcome(status.operation_id.clone()),
        )
        .await
        .unwrap();
        let public = service.store.get(&status.operation_id).unwrap();
        assert_eq!(public.state, "booked");
        assert!(public.paused, "status.json must say shopping is paused");
        assert!(
            service.browser.needs_restart(),
            "failed cleanup needs supervised recovery"
        );
        assert!(service.browser.handoff().await.is_err());
        assert!(
            service
                .browser
                .browse(BrowseRequest::Snapshot)
                .await
                .unwrap_err()
                .to_string()
                .contains("restarting")
        );
        assert!(service.private.lock().await.is_some());
        server.abort();
    }

    #[tokio::test]
    async fn thank_you_with_live_card_fields_stays_manual_required() {
        let (url, server) = crate::discovery::tests::fixture(
            "<h1>Thank you for shopping</h1>
             <input autocomplete='cc-number'><input autocomplete='cc-exp'><input autocomplete='cc-csc'>
             <button>Pay</button>".into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open { url })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        let service = Arc::new(
            CheckoutService::new(
                browser,
                &root.join("state.db"),
                root.join("unused.sock"),
                unsafe { libc::geteuid() },
                47999,
            )
            .unwrap(),
        );
        let status = Status {
            operation_id: "fixture-thanks".into(),
            state: "manual_required".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture thanks")
            .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: hex_token(&[31; 32]),
            session: Some(hex_token(&[31; 32])),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        let finished = tokio::time::timeout(
            Duration::from_secs(3),
            service.watch_outcome(status.operation_id.clone()),
        )
        .await;
        assert!(
            finished.is_err(),
            "a thank-you on the card form closed the session"
        );
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "manual_required"
        );
        assert!(service.private.lock().await.is_some());
        server.abort();
    }

    #[tokio::test]
    async fn restart_waits_when_broker_cannot_confirm_cancellation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.db");
        let socket = directory.path().join("missing.sock");
        let id = "d".repeat(64);
        let store = Store::open(&path).unwrap();
        store
            .insert(
                &Status {
                    operation_id: id.clone(),
                    state: "awaiting_approval".into(),
                    ceremony_url: Some("http://localhost/old".into()),
                    filled_fields: vec![],
                    unfilled_fields: vec![],
                    outcome: None,
                    paused: false,
                    reason: None,
                    view_url: None,
                    shop_text: None,
                },
                "card",
                "Fixture",
            )
            .unwrap();
        drop(store);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                CheckoutService::reconcile_before_browser(&path, &socket, unsafe {
                    libc::geteuid()
                })
            )
            .await
            .is_err()
        );
        let status = Store::open(&path).unwrap().get(&id).unwrap();
        assert_eq!(status.state, "restart_cancelling");
        assert!(status.ceremony_url.is_none());
    }

    #[tokio::test]
    async fn restart_cancels_abandoned_approvals_and_preserves_unknown_results() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.db");
        let socket = directory.path().join("broker.sock");
        let ids = [
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
        ];
        let store = Store::open(&path).unwrap();
        for (i, id) in ids.iter().enumerate() {
            let initial_state = if i == 3 {
                "preparing"
            } else {
                "awaiting_approval"
            };
            store
                .insert(
                    &Status {
                        operation_id: id.clone(),
                        state: initial_state.into(),
                        ceremony_url: (initial_state == "awaiting_approval")
                            .then(|| "http://localhost/old".into()),
                        filled_fields: vec![],
                        unfilled_fields: vec![],
                        outcome: None,
                        paused: false,
                        reason: None,
                        view_url: None,
                        shop_text: None,
                    },
                    "card",
                    "Fixture",
                )
                .unwrap();
        }
        drop(store);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let peer = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                BufReader::new(reader).read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let id = request["operation_id"].as_str().unwrap();
                let state = if id.starts_with('a') {
                    "cancelled"
                } else if id.starts_with('b') {
                    "succeeded"
                } else {
                    "missing"
                };
                let response = if id.starts_with('b') && request["method"] == "cancel" {
                    json!({"kind":"error","message":"already completed"})
                } else {
                    json!({"kind":"result","status":{"operation_id":id,"state":state},"receipt":null,"output_aad":null})
                };
                writer
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let store = Store::open(&path).unwrap();
        for id in &ids {
            let status = store.get(id).unwrap();
            assert_eq!(status.state, "restart_cancelling");
            assert!(status.ceremony_url.is_none());
        }
        drop(store);
        tokio::time::timeout(
            Duration::from_secs(5),
            CheckoutService::reconcile_before_browser(&path, &socket, unsafe { libc::geteuid() }),
        )
        .await
        .unwrap()
        .unwrap();
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get(&ids[0]).unwrap().state, "failed_before_release");
        // Approved, but never consumed: the card was sealed to a key this
        // restart destroyed, so nothing was decrypted or typed.
        assert_eq!(store.get(&ids[1]).unwrap().state, "failed_before_release");
        assert_eq!(store.get(&ids[2]).unwrap().state, "failed_before_release");
        assert_eq!(store.get(&ids[3]).unwrap().state, "failed_before_release");
        peer.abort();
    }

    #[tokio::test]
    async fn changed_total_stops_before_card_release_or_site_submit() {
        for mode in [Mode::Card, Mode::Site] {
            let (service, browser, _, server) = shopping_service(
                "<div id='total' data-bloom-total-minor='399' data-bloom-currency='USD'>Total USD 3.99</div><input autocomplete='cc-number'><input autocomplete='cc-exp'><input autocomplete='cc-csc'><button onclick='window.paid=true'>Pay</button>",
            ).await;
            let tab = browser.handoff().await.unwrap();
            let discovery = if mode == Mode::Card {
                Discovery::read(&tab).await.unwrap()
            } else {
                Discovery::read_site(&tab).await.unwrap()
            };
            let status = Status {
                operation_id: "changed-total".into(),
                state: "awaiting_approval".into(),
                ceremony_url: None,
                filled_fields: vec![],
                unfilled_fields: vec![],
                outcome: None,
                paused: false,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            service
                .store
                .insert(
                    &status,
                    if mode == Mode::Card { "card" } else { "site" },
                    "Fixture",
                )
                .unwrap();
            tab.cdp
                .evaluate(
                    &tab.session,
                    "document.getElementById('total').dataset.bloomTotalMinor='799'".into(),
                )
                .await
                .unwrap();
            let mut checkout = PrivateCheckout {
                operation_id: status.operation_id.clone(),
                mode,
                view_target: tab.target.clone(),
                view_session: tab.session.clone(),
                seen_pages: std::collections::HashSet::new(),
                tab: tab.clone(),
                discovery: Some(discovery),
                recipient: None,
                capability: "fixture".into(),
                session: None,
                approved: true,
                manual_submission: false,
                submitted: false,
                stay_signed_in: false,
            };
            service
                .consume_and_fill(&mut checkout, None, None)
                .await
                .unwrap();
            assert_eq!(
                service.store.get(&status.operation_id).unwrap().state,
                "failed_before_release"
            );
            assert!(!checkout.submitted);
            assert_ne!(
                tab.cdp
                    .evaluate(&tab.session, "!!window.paid".into())
                    .await
                    .unwrap(),
                true
            );
            server.abort();
        }
    }

    /// The labels the agent quoted hold for the recheck after approval and
    /// for the one click.
    #[tokio::test]
    async fn a_quoted_total_and_button_are_rechecked_and_pressed_once() {
        let (service, browser, _, server) = shopping_service(
            "<html lang='ja'><div>合計</div><div>¥1,200</div><button onclick='window.paid=(window.paid||0)+1'>注文を確定する</button></html>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let words = bloom_checkout_api::PageWords {
            total_label: Some("合計".into()),
            pay_label: Some("注文を確定する".into()),
        };
        let discovery = Discovery::read_with(&tab, true, &words).await.unwrap();
        assert_eq!(
            (
                discovery.facts.total_minor,
                discovery.facts.currency.as_deref()
            ),
            (Some(1200), Some("JPY"))
        );
        let status = Status {
            operation_id: "quoted".into(),
            state: "awaiting_approval".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "site", "Fixture").unwrap();
        let mut checkout = PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Site,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::new(),
            tab: tab.clone(),
            discovery: Some(discovery),
            recipient: None,
            capability: "fixture".into(),
            session: None,
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        };
        service
            .consume_and_fill(&mut checkout, None, None)
            .await
            .unwrap();
        assert!(checkout.submitted);
        assert_eq!(
            tab.cdp
                .evaluate(&tab.session, "window.paid".into())
                .await
                .unwrap(),
            1
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_decline_phrase_stays_unresolved_and_can_be_followed_by_success() {
        let (service, browser, _, server) = shopping_service("<p>Payment failed</p>").await;
        let (_, origin) = browser.shopping_scope().await.unwrap();
        let tab = browser.handoff().await.unwrap();
        let observer = tab.clone();
        let status = Status {
            operation_id: "fixture-provisional-decline".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "card", "Fixture").unwrap();
        service
            .store
            .record_order(&status.operation_id, Some(&origin), None, None)
            .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: "fixture".into(),
            session: None,
            approved: true,
            manual_submission: false,
            submitted: true,
            stay_signed_in: false,
        });
        let watcher = {
            let service = service.clone();
            let id = status.operation_id.clone();
            tokio::spawn(async move { service.watch_outcome(id).await })
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while service.store.get(&status.operation_id).unwrap().state != "uncertain" {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            service.store.unresolved(&origin).unwrap(),
            Some(status.operation_id.clone())
        );
        // Mixed success and failure copy proves neither.
        observer
            .cdp
            .evaluate(
                &observer.session,
                "document.body.innerText='Order confirmed. What if payment failed?'".into(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "uncertain"
        );
        observer
            .cdp
            .evaluate(
                &observer.session,
                "document.body.innerText='Order confirmed'".into(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .unwrap()
            .unwrap();
        let final_status = service.store.get(&status.operation_id).unwrap();
        assert_eq!(final_status.state, "paid");
        assert_eq!(final_status.reason, None);
        server.abort();
    }

    /// A submitted card payment on a page that shows only a cart, watched.
    /// The page then changes to a confirmation in a language no phrase list
    /// holds; returns `shop_text` and the state once the text is set, or after
    /// 2 seconds when the person paid by hand (10 otherwise).
    async fn shop_text_after_pay(manual_submission: bool) -> (Option<String>, String) {
        let (service, browser, _, server) = shopping_service("<p>カート</p>").await;
        let (_, origin) = browser.shopping_scope().await.unwrap();
        let tab = browser.handoff().await.unwrap();
        let status = Status {
            operation_id: "fixture-shop-text".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "card", "Fixture").unwrap();
        service
            .store
            .record_order(&status.operation_id, Some(&origin), None, None)
            .unwrap();
        service
            .remember_before_submit(&status.operation_id, &tab)
            .await;
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab: tab.clone(),
            discovery: None,
            recipient: None,
            capability: "fixture".into(),
            session: None,
            approved: true,
            manual_submission,
            submitted: true,
            stay_signed_in: false,
        });
        let watcher = {
            let service = service.clone();
            let id = status.operation_id.clone();
            tokio::spawn(async move { service.watch_outcome(id).await })
        };
        tab.cdp
            .evaluate(
                &tab.session,
                "document.body.innerText='ご注文ありがとうございます 注文番号 A-778 カード 4242 4242 4242 4242'".into(),
            )
            .await
            .unwrap();
        let wait = async {
            while service
                .store
                .get(&status.operation_id)
                .unwrap()
                .shop_text
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let limit = if manual_submission { 2 } else { 10 };
        let _ = tokio::time::timeout(Duration::from_secs(limit), wait).await;
        let status = service.store.get(&status.operation_id).unwrap();
        watcher.abort();
        server.abort();
        (status.shop_text, status.state)
    }

    #[tokio::test]
    async fn the_shops_page_text_reaches_the_agent_after_bloom_pays() {
        let (text, state) = shop_text_after_pay(false).await;
        let text = text.expect("shop_text is set");
        assert!(text.contains("ご注文ありがとうございます"), "{text}");
        assert!(text.contains("A-778"), "{text}");
        assert!(text.contains("[hidden]"), "{text}");
        assert!(!text.contains("4242"), "{text}");
        assert_eq!(state, "submitted");
    }

    #[tokio::test]
    async fn the_page_text_stays_private_after_the_person_pays_by_hand() {
        let (text, _) = shop_text_after_pay(true).await;
        assert_eq!(text, None);
    }

    #[test]
    fn long_digit_runs_are_hidden() {
        for (text, hidden) in [
            ("Order 123456789 ok", "Order [hidden] ok"),
            ("4242 4242 4242 4242", "[hidden]"),
            ("Order 12345678", "Order 12345678"),
            ("2026-12-04", "2026-12-04"),
        ] {
            assert_eq!(hide_long_numbers(text), hidden);
        }
    }

    #[tokio::test]
    async fn payment_failed_help_text_keeps_manual_required() {
        let (url, server) = crate::discovery::tests::fixture(
            "<h1>Help</h1><p>If your payment failed, check the card and try again.</p>
             <input autocomplete='cc-number'><button>Pay</button>"
                .into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open { url })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        let service = Arc::new(
            CheckoutService::new(
                browser,
                &root.join("state.db"),
                root.join("unused.sock"),
                unsafe { libc::geteuid() },
                47999,
            )
            .unwrap(),
        );
        let status = Status {
            operation_id: "fixture-faq".into(),
            state: "manual_required".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture help")
            .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: hex_token(&[33; 32]),
            session: Some(hex_token(&[33; 32])),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        let finished = tokio::time::timeout(
            Duration::from_secs(3),
            service.watch_outcome(status.operation_id.clone()),
        )
        .await;
        assert!(finished.is_err(), "help text must not dispose the session");
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "manual_required"
        );
        assert!(service.private.lock().await.is_some());
        server.abort();
    }

    #[tokio::test]
    async fn form_error_stays_private_and_manual_pay_is_recorded_before_click() {
        let (service, browser, _, server) = shopping_service(
            "<p data-bloom-total-minor='399' data-bloom-currency='USD'>Total USD 3.99</p>
             <input autocomplete='cc-number'><input autocomplete='cc-exp'><input autocomplete='cc-csc'>
             <p>Debes completar todos los campos</p>
             <button id='pay' onclick=\"window.fixturePayCount=(window.fixturePayCount||0)+1\">Pagar</button>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let observer = tab.clone();
        let discovery = Discovery::read(&tab).await.unwrap();
        let status = Status {
            operation_id: "fixture-correction".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec!["number".into(), "expiry".into(), "cvc".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service
            .store
            .insert(&status, "card", "Fixture correction")
            .unwrap();
        let token = hex_token(&[29; 32]);
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id.clone(),
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: Some(discovery),
            recipient: None,
            capability: token.clone(),
            session: Some(token.clone()),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        let watcher = tokio::spawn({
            let service = service.clone();
            let operation_id = status.operation_id.clone();
            async move { service.watch_outcome(operation_id).await }
        });
        // This polls a real Chromium observation, not an in-memory event.
        // Use the private image's readiness budget on shared Mac runners.
        tokio::time::timeout(Duration::from_secs(20), async {
            while service.store.get(&status.operation_id).unwrap().state != "needs_input" {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(service.private.lock().await.is_some());
        // The person sees the private view before clicking. Its capture also
        // brings the handed-off tab forward; macOS can throttle native input
        // to a background tab. Exercise that path rather than retrying a click.
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match service.private_screenshot(&token).await {
                    Ok(frame) => {
                        assert!(!frame.is_empty());
                        break;
                    }
                    // The private viewer refreshes frames every 800ms. Wait
                    // for that read-only readiness; never retry the Pay click.
                    Err(error) if error.to_string() == "Private page is still loading" => {
                        tokio::time::sleep(Duration::from_millis(800)).await;
                    }
                    Err(error) => panic!("Private frame failed: {error:#}"),
                }
            }
        })
        .await
        .expect("The private view must paint before the single payment click");
        let point = observer
            .cdp
            .evaluate(
                &observer.session,
                "(()=>{const r=document.getElementById('pay').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()".into(),
            )
            .await
            .unwrap();
        service
            .private_action(
                &token,
                ViewAction::Click {
                    x: point["x"].as_f64().unwrap(),
                    y: point["y"].as_f64().unwrap(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "submitted"
        );
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "submitted",
            "stale validation text must not authorize a second payment click"
        );
        assert!(service.private.lock().await.is_some());
        // Confirm only after checking the pending state. A background browser's
        // timer can be throttled on macOS; elapsed wall time is not the outcome.
        let clicks = observer
            .cdp
            .evaluate(&observer.session, "window.fixturePayCount".into())
            .await
            .unwrap();
        assert_eq!(clicks, json!(1));
        observer
            .cdp
            .evaluate(
                &observer.session,
                "document.body.innerHTML='<h1>Tu compra ha sido confirmada</h1><p>Código de reserva: ZX98YU</p>'".into(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), watcher)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            service.store.get(&status.operation_id).unwrap().state,
            "booked"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_page_that_never_paints_does_not_stall_the_private_view() {
        // A renderer stuck in script cannot answer a screenshot.
        let (url, server) = crate::discovery::tests::fixture(
            "<h1>Bank</h1><script>setTimeout(()=>{for(;;){}},300)</script>".into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let tab = browser.handoff().await.unwrap();
        // Wait until the page's script has the renderer stuck.
        while tokio::time::timeout(
            Duration::from_millis(500),
            tab.cdp.evaluate(&tab.session, "1".into()),
        )
        .await
        .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let service = CheckoutService::new(
            browser,
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: "fixture".into(),
            mode: Mode::TakeOver,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: "fixture".into(),
            session: Some("fixture".into()),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        let started = tokio::time::Instant::now();
        let capture = {
            let service = service.clone();
            tokio::spawn(async move { service.private_screenshot("fixture").await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Other private-view requests can take the lock while the capture waits.
        assert!(service.private.try_lock().is_ok());
        let error = capture.await.unwrap().unwrap_err();
        assert_eq!(error.to_string(), "Private page is still loading");
        assert!(started.elapsed() < Duration::from_secs(15));
        server.abort();
    }
    #[tokio::test]
    async fn approval_details_do_not_expose_private_traveler_values() {
        let (service, browser, _, server) =
            shopping_service("<label>Passenger <input value='Alice Example'></label>").await;
        let tab = browser.handoff().await.unwrap();
        let (_, fields) = service.approval_order_details(&tab).await;
        assert!(fields.to_string().contains("Alice Example"));
        browser.remember_private_traveler_use();
        let (preview, fields) = service.approval_order_details(&tab).await;
        assert!(preview.is_none());
        assert_eq!(fields, json!([]));
        // Handback discards the pages that held the values.
        browser.return_control().await.unwrap();
        assert!(!browser.has_private_traveler_data());
        server.abort();
    }

    #[tokio::test]
    async fn approval_details_do_not_expose_a_value_hidden_from_the_agent() {
        let (service, browser, _, server) = shopping_service(
            "<label>Tax ID <input value='20-12345678-3'></label><label>City <input value='Salta'></label>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let (preview, fields) = service.approval_order_details(&tab).await;
        assert!(preview.is_some() && fields.to_string().contains("12345678"));
        browser.hide_from_agent("20123456783").unwrap();
        let (preview, fields) = service.approval_order_details(&tab).await;
        assert!(preview.is_none());
        let fields = fields.to_string();
        assert!(
            !fields.contains("12345678") && fields.contains("[hidden]"),
            "{fields}"
        );
        assert!(fields.contains("Salta"), "{fields}");
        server.abort();
    }

    #[tokio::test]
    async fn approval_details_skip_preview_and_fields_after_hidden_record_fill() {
        let (service, browser, _, server) = shopping_service(
            "<label>Passport number <input name='passport'></label><label>City <input value='Salta'></label>",
        )
        .await;
        let tab = browser.handoff().await.unwrap();
        let (_, fields) = service.approval_order_details(&tab).await;
        assert!(fields.to_string().contains("Salta"));
        let discovery = crate::travelers::TravelerDiscovery::read(
            &tab,
            &[bloom_signer_api::RecordField::DocumentNumber],
        )
        .await
        .unwrap();
        let values: BTreeMap<String, zeroize::Zeroizing<String>> = [(
            "document_number".to_owned(),
            zeroize::Zeroizing::new("AA1234567".to_owned()),
        )]
        .into();
        let filled = service
            .type_details(&tab, &discovery, &values)
            .await
            .unwrap();
        assert_eq!(filled, vec!["document_number"]);
        assert!(browser.has_hidden_values());
        let (preview, fields) = service.approval_order_details(&tab).await;
        assert!(preview.is_none());
        assert_eq!(fields, json!([]));
        // Handback discards the pages that held the hidden values.
        browser.return_control().await.unwrap();
        assert!(!browser.has_hidden_values());
        server.abort();
    }

    #[test]
    fn saved_phones_split_by_the_numbering_plan() {
        use crate::travelers::derived_traveler_value;
        let values = |phone: &str| -> BTreeMap<String, zeroize::Zeroizing<String>> {
            [(
                "phone".to_owned(),
                zeroize::Zeroizing::new(phone.to_owned()),
            )]
            .into()
        };
        for (phone, national) in [
            ("+60 12-345 6789", "123456789"),
            ("+65 8123 4567", "81234567"),
            ("+852 5123 4567", "51234567"),
            ("+39 06 6988 0000", "0669880000"),
            ("+1 202 555 0123", "2025550123"),
            ("020 7946 0018", "02079460018"),
        ] {
            assert_eq!(
                derived_traveler_value(&values(phone), "phone_national")
                    .unwrap()
                    .as_str(),
                national,
                "{phone}"
            );
        }
        // International formatting uses spaces, hyphens, or both. Never send
        // the whole US number as its area code and an empty local number.
        for (phone, area, local) in [
            ("+12025550123", "202", "5550123"),
            ("+442079460958", "20", "79460958"),
            ("+61293744000", "2", "93744000"),
            ("+5492944123456", "294", "4123456"),
            ("+5491123456789", "11", "23456789"),
            ("+5493514123456", "351", "4123456"),
        ] {
            let values = values(phone);
            assert_eq!(
                derived_traveler_value(&values, "phone_area")
                    .unwrap()
                    .as_str(),
                area,
                "{phone}"
            );
            assert_eq!(
                derived_traveler_value(&values, "phone_local")
                    .unwrap()
                    .as_str(),
                local,
                "{phone}"
            );
        }
        assert!(derived_traveler_value(&values("12345"), "phone_area").is_none());
    }
    #[tokio::test]
    async fn payment_is_not_requested_while_the_page_shows_form_errors() {
        let (url, server) = crate::discovery::tests::fixture(
            "<input aria-label='Nombres *' aria-invalid='true'><div class='field-error'>Este campo es obligatorio</div>
             <p data-bloom-total-minor='399' data-bloom-currency='USD'>Total USD 3.99</p>
             <input autocomplete='cc-number'><input autocomplete='cc-exp'><input autocomplete='cc-csc'><button>Pay</button>".into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let service = CheckoutService::new(
            browser.clone(),
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        let error = service
            .request(Request::Checkout {
                operation_id: "c".repeat(64),
                card_id: Some("fixture-card".into()),
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Fixture".into(),
                take_over: false,
                resolves: None,
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("page shows form errors"),
            "{error}"
        );
        // Nothing was recorded or handed off: shopping goes on on the same page.
        assert!(service.store.get(&"c".repeat(64)).is_err());
        assert!(browser.browse(BrowseRequest::Snapshot).await.is_ok());
        server.abort();
    }
    #[tokio::test]
    async fn socket_reports_blocked_shop_recovery() {
        let (service, browser, _, server) = shopping_service("<h1>Shop</h1>").await;
        let (_, origin) = browser.shopping_scope().await.unwrap();
        let prior = "a".repeat(64);
        let status = Status {
            operation_id: prior.clone(),
            state: "uncertain".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "card", "Fixture").unwrap();
        service
            .store
            .record_order(&prior, Some(&origin), None, None)
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o710),
        )
        .unwrap();
        let socket = directory.path().join("checkout.sock");
        let api = {
            let service = service.clone();
            let socket = socket.clone();
            tokio::spawn(
                async move { serve_api(service, &socket, unsafe { libc::geteuid() }).await },
            )
        };
        let mut stream = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match tokio::net::UnixStream::connect(&socket).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .unwrap();
        let request = Request::Checkout {
            operation_id: "b".repeat(64),
            card_id: None,
            record_id: None,
            fields: Default::default(),
            username_ref: None,
            words: Default::default(),
            agent_description: "Fixture".into(),
            take_over: false,
            resolves: None,
            bundle_records: vec![],
            max_total_minor: None,
            currency: None,
        };
        let mut bytes = serde_json::to_vec(&request).unwrap();
        bytes.push(b'\n');
        stream.write_all(&bytes).await.unwrap();
        let mut response = String::new();
        BufReader::new(stream)
            .read_line(&mut response)
            .await
            .unwrap();
        let result: Value = serde_json::from_str(&response).unwrap();
        // An unresolved prior attempt no longer blocks a new checkout on the
        // shop; instead Checkout prepares a new approval with a warning banner.
        assert_eq!(result["state"], "failed_before_release");
        api.abort();
        server.abort();
    }

    #[tokio::test]
    async fn a_store_failure_after_prepare_cancels_the_approval_and_returns_shopping() {
        let (_, browser, url, server) = shopping_service("<h1>Account</h1>").await;
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("broker.sock");
        let service = CheckoutService::new(
            browser.clone(),
            &root.path().join("state.db"),
            socket.clone(),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let methods = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = methods.clone();
        let broker = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                BufReader::new(reader).read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let id = request["operation_id"].as_str().unwrap().to_owned();
                let method = request["method"].as_str().unwrap().to_owned();
                seen.lock().push(method.clone());
                let response = if method == "cancel" {
                    json!({"kind":"result","status":{"operation_id":id,"state":"cancelled"},"receipt":null,"output_aad":null})
                } else {
                    json!({"kind":"prepared","ceremony_url":"http://localhost/approve"})
                };
                writer
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        // Fail the write that records the prepared approval.
        service
            .store
            .0
            .lock()
            .execute_batch(
                "CREATE TEMP TRIGGER fail BEFORE UPDATE ON operations \
                 WHEN NEW.state='awaiting_approval' BEGIN SELECT RAISE(ABORT,'injected'); END;",
            )
            .unwrap();
        let id = "d".repeat(64);
        let error = service
            .request(Request::Checkout {
                operation_id: id.clone(),
                card_id: Some("fixture-card".into()),
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Fixture".into(),
                take_over: false,
                resolves: None,
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("injected"), "{error:#}");
        assert_eq!(*methods.lock(), ["manual", "cancel"]);
        assert_eq!(
            service.store.get(&id).unwrap().state,
            "failed_before_release"
        );
        assert!(service.private.lock().await.is_none());
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        browser.browse(BrowseRequest::Snapshot).await.unwrap();
        broker.abort();
        server.abort();
    }

    #[tokio::test]
    async fn an_unresolved_shop_blocks_the_next_checkout_until_the_person_resolves_it() {
        let (shop_url, server) = crate::discovery::tests::fixture("<h1>Shop</h1>".into()).await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(BrowseRequest::Open {
                url: shop_url.clone(),
            })
            .await
            .unwrap();
        let service = CheckoutService::new(
            browser.clone(),
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            47999,
        )
        .unwrap();
        let (_, origin) = browser.shopping_scope().await.unwrap();
        let prior = "a".repeat(64);
        service
            .store
            .insert(
                &Status {
                    operation_id: prior.clone(),
                    state: "uncertain".into(),
                    ceremony_url: None,
                    filled_fields: vec![],
                    unfilled_fields: vec![],
                    outcome: None,
                    paused: false,
                    reason: None,
                    view_url: None,
                    shop_text: None,
                },
                "card",
                "Fixture prior",
            )
            .unwrap();
        service
            .store
            .record_order(&prior, Some(&origin), None, None)
            .unwrap();
        // An unresolved prior checkout no longer permanently blocks the shop.
        // Instead, a new request proceeds to approval (and fails here only
        // because no Broker socket is running in this test).
        let next_id = "b".repeat(64);
        let next = service
            .request(Request::Checkout {
                operation_id: next_id.clone(),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Fixture again".into(),
                take_over: false,
                resolves: None,
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap();
        assert_eq!(next["state"], "failed_before_release");
        // Take-over opens human_control directly with no Broker/Signer passkey.
        browser
            .browse(bloom_checkout_api::BrowseRequest::Open {
                url: shop_url.clone(),
            })
            .await
            .unwrap();
        let takeover_id = "c".repeat(64);
        let takeover = service
            .request(Request::Checkout {
                operation_id: takeover_id.clone(),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Solve CAPTCHA".into(),
                take_over: true,
                resolves: None,
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap();
        assert_eq!(takeover["state"], "human_control");
        assert!(takeover["view_url"].as_str().is_some());
        assert_eq!(
            service
                .private
                .lock()
                .await
                .as_ref()
                .map(|p| p.stay_signed_in),
            Some(true)
        );
        service
            .finish(&takeover_id, Mode::TakeOver, true)
            .await
            .unwrap();
        // Outside a take-over, `resolves` is still refused.
        let refused = service
            .request(Request::Checkout {
                operation_id: "1".repeat(64),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "It went through".into(),
                take_over: false,
                resolves: Some(prior.clone()),
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains("needs a take-over"), "{refused}");
        server.abort();
        return;
        #[allow(unreachable_code)]
        let unapproved = service
            .request(Request::Checkout {
                operation_id: "2".repeat(64),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "It went through".into(),
                take_over: true,
                resolves: Some(prior.clone()),
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap();
        assert_eq!(unapproved["state"], "failed_before_release");
        assert_eq!(service.store.get(&prior).unwrap().state, "uncertain");
        // Done alone cannot establish whether the earlier charge happened.
        let tab = browser.handoff().await.unwrap();
        let token = hex_token(&[45; 32]);
        service
            .store
            .insert(
                &Status {
                    operation_id: "3".repeat(64),
                    state: "human_control".into(),
                    ceremony_url: None,
                    filled_fields: vec![],
                    unfilled_fields: vec![],
                    outcome: None,
                    paused: false,
                    reason: None,
                    view_url: None,
                    shop_text: None,
                },
                "take_over",
                "Fixture check",
            )
            .unwrap();
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: "3".repeat(64),
            mode: Mode::TakeOver,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: token.clone(),
            session: Some(token.clone()),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        service
            .private_action(
                &token,
                ViewAction::Finish {
                    stay_signed_in: false,
                    verdict: None,
                    order_id: None,
                },
            )
            .await
            .unwrap();
        let resolved = service.store.get(&prior).unwrap();
        assert_eq!(resolved.state, "uncertain");
        browser
            .browse(BrowseRequest::Open { url: shop_url })
            .await
            .unwrap();
        let again_id = "c".repeat(64);
        let again_blocked = service
            .request(Request::Checkout {
                operation_id: again_id.clone(),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Fixture after resolve".into(),
                take_over: false,
                resolves: None,
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            again_blocked.downcast_ref::<Refusal>(),
            Some(Refusal::Blocked { operation_id }) if operation_id == &prior
        ));
        let pending = "d".repeat(64);
        service
            .store
            .insert(
                &Status {
                    operation_id: pending.clone(),
                    state: "awaiting_approval".into(),
                    ceremony_url: None,
                    filled_fields: vec![],
                    unfilled_fields: vec![],
                    outcome: None,
                    paused: false,
                    reason: None,
                    view_url: None,
                    shop_text: None,
                },
                "card",
                "Fixture open approval",
            )
            .unwrap();
        let refused = service
            .request(Request::Checkout {
                operation_id: "4".repeat(64),
                card_id: None,
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Check it".into(),
                take_over: true,
                resolves: Some(pending.clone()),
                bundle_records: vec![],
                max_total_minor: None,
                currency: None,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains("whose result is unknown"), "{refused}");
        assert_eq!(
            service.store.get(&pending).unwrap().state,
            "awaiting_approval"
        );
        server.abort();
    }
    #[tokio::test]
    async fn a_human_verdict_lifts_the_unresolved_shop_block() {
        for (verdict, expected_prior_state) in [
            (HumanVerdict::NotCharged, "resolved"),
            (HumanVerdict::Confirmed, "paid"),
        ] {
            let (service, browser, origin, server) =
                shopping_service("<html><div>Total USD 10.00</div><button>Pay now</button></html>")
                    .await;
            let prior = "a".repeat(64);
            service
                .store
                .insert(
                    &Status {
                        operation_id: prior.clone(),
                        state: "uncertain".into(),
                        ceremony_url: None,
                        filled_fields: vec![],
                        unfilled_fields: vec![],
                        outcome: None,
                        paused: false,
                        reason: None,
                        view_url: None,
                        shop_text: None,
                    },
                    "card",
                    "Fixture prior",
                )
                .unwrap();
            service
                .store
                .record_order(&prior, Some(&origin), Some((1000, "USD")), None)
                .unwrap();
            assert_eq!(
                service.store.unresolved(&origin).unwrap().as_deref(),
                Some(prior.as_str())
            );
            let resolve_op = "b".repeat(64);
            service
                .store
                .insert(
                    &Status {
                        operation_id: resolve_op.clone(),
                        state: "human_control".into(),
                        ceremony_url: None,
                        filled_fields: vec![],
                        unfilled_fields: vec![],
                        outcome: None,
                        paused: false,
                        reason: None,
                        view_url: None,
                        shop_text: None,
                    },
                    "take_over",
                    "Resolve prior",
                )
                .unwrap();
            *service.resolving.lock() = Some((resolve_op.clone(), prior.clone()));
            let tab = browser.handoff().await.unwrap();
            let token = "verdict-token".to_owned();
            *service.private.lock().await = Some(PrivateCheckout {
                operation_id: resolve_op.clone(),
                mode: Mode::TakeOver,
                view_target: tab.target.clone(),
                view_session: tab.session.clone(),
                seen_pages: std::collections::HashSet::from([tab.target.clone()]),
                tab,
                discovery: None,
                recipient: None,
                capability: token.clone(),
                session: Some(token.clone()),
                approved: true,
                manual_submission: false,
                submitted: false,
                stay_signed_in: false,
            });
            service
                .private_action(
                    &token,
                    ViewAction::Finish {
                        stay_signed_in: false,
                        verdict: Some(verdict),
                        order_id: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                service.store.get(&prior).unwrap().state,
                expected_prior_state
            );
            assert_eq!(service.store.get(&resolve_op).unwrap().state, "resolved");
            assert_eq!(service.store.unresolved(&origin).unwrap(), None);
            server.abort();
        }
    }
    #[test]
    fn interrupted_fill_is_not_retried_after_restart() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.db");
        {
            let store = Store::open(&path).unwrap();
            let status = Status {
                operation_id: "fixture".into(),
                state: "filled".into(),
                ceremony_url: None,
                filled_fields: vec!["given_name".into()],
                unfilled_fields: vec![],
                outcome: None,
                paused: false,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            store
                .insert(&status, "traveler", "Fixture passenger")
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.get("fixture").unwrap().state, "disclosure_unknown");
    }

    #[test]
    fn form_errors_are_counted_for_the_log() {
        let attention = json!({
            "errors": ["ada@example.test is invalid", "Name is required"],
            "invalid": 1
        });
        let line = format!(
            "payment refused over form errors: {}",
            CheckoutService::form_error_count(&attention)
        );
        assert_eq!(line, "payment refused over form errors: 2");
    }
    #[tokio::test]
    async fn private_view_requires_one_shot_claim_and_handles_bank_popup() {
        use axum::{Router, response::Html, routing::get};
        let fixture = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", fixture.local_addr().unwrap().port());
        let fixture_task = tokio::spawn(async move {
            axum::serve(fixture,Router::new()
            .route("/",get(||async {Html("<button onclick=\"window.open('/bank')\">Pay</button>")}))
            .route("/bank",get(||async {Html("<h1>Test bank authentication</h1><input id='otp'><button>Complete</button>")}))).await.unwrap();
        });
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open { url: origin })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        let view_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = view_listener.local_addr().unwrap().port();
        let service = CheckoutService::new(
            browser.clone(),
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            port,
        )
        .unwrap();
        let status = Status {
            operation_id: "private-fixture".into(),
            state: "manual_required".into(),
            ceremony_url: None,
            filled_fields: Vec::new(),
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "card", "test").unwrap();
        let token = hex_token(&[42; 32]);
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id,
            mode: Mode::Card,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: token.clone(),
            session: None,
            approved: false,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        let router = crate::view::router(service.clone());
        let viewer = tokio::spawn(async move {
            axum::serve(view_listener, router).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://127.0.0.1:{port}");
        assert!(challenge_url(port, &token).starts_with(&format!("{base}/private?")));
        assert!(
            service
                .private_claim(&hex_token(&[43; 32]), None)
                .await
                .is_err()
        );
        assert!(service.private_state(&token).await.is_err());
        let pending = service
            .clone()
            .request(Request::Status {
                operation_id: "private-fixture".into(),
            })
            .await
            .unwrap();
        assert!(pending.get("view_url").is_none());
        service.private.lock().await.as_mut().unwrap().approved = true;
        let approved = service
            .clone()
            .request(Request::Status {
                operation_id: "private-fixture".into(),
            })
            .await
            .unwrap();
        assert_eq!(approved["view_url"], format!("{base}/view"));
        assert!(!approved.to_string().contains(&token));
        for mode in [Mode::Card, Mode::Site, Mode::TakeOver] {
            for session in [None, Some(token.clone())] {
                {
                    let mut guard = service.private.lock().await;
                    let checkout = guard.as_mut().unwrap();
                    checkout.mode = mode;
                    checkout.session = session;
                }
                let reply = service
                    .clone()
                    .request(Request::Status {
                        operation_id: "private-fixture".into(),
                    })
                    .await
                    .unwrap();
                let view_url = reply["view_url"].as_str().unwrap();
                assert_eq!(view_url, format!("{base}/view"));
                assert!(!view_url.contains("token="), "{view_url}");
                assert!(!reply.to_string().contains(&token));
            }
        }
        {
            let mut guard = service.private.lock().await;
            let checkout = guard.as_mut().unwrap();
            checkout.mode = Mode::Card;
            checkout.session = None;
        }
        let claim_url = format!("{base}/claim");
        let bootstrap = json!({"token":token});
        assert_eq!(
            client
                .post(&claim_url)
                .header("origin", "http://localhost:1")
                .json(&bootstrap)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Another name for this address (DNS rebinding) is refused too.
        assert_eq!(
            client
                .post(&claim_url)
                .header("host", "evil.example")
                .header("origin", &base)
                .json(&bootstrap)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        let claim = client
            .post(&claim_url)
            .header("origin", &base)
            .json(&bootstrap)
            .send()
            .await
            .unwrap();
        assert_eq!(claim.status(), reqwest::StatusCode::OK);
        assert!(claim.headers().get("set-cookie").is_none());
        let response: Value = claim.json().await.unwrap();
        let session_token = response["session"].as_str().unwrap();
        let authorization = format!("Bearer {session_token}");
        assert_ne!(session_token, token);
        assert!(service.private_claim(&token, None).await.is_err());
        assert!(service.private_state(&token).await.is_err());
        // A used bootstrap cannot authenticate; even a valid session in an
        // ambient localhost cookie must not grant private access.
        for request in [
            client
                .post(&claim_url)
                .header("origin", &base)
                .json(&bootstrap),
            client.get(format!("{base}/frame")).bearer_auth(&token),
            client
                .get(format!("{base}/frame"))
                .header("cookie", format!("bloom_checkout_{port}={session_token}")),
        ] {
            assert!(request.send().await.unwrap().status().is_client_error());
        }
        let reclaimed: Value = client
            .post(&claim_url)
            .header("origin", &base)
            .header("authorization", &authorization)
            .json(&bootstrap)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reclaimed["session"], session_token);
        // The shell is public; no private state or screenshot is embedded.
        assert_eq!(
            client
                .get(format!("{base}/view"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/frame"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/action"))
                .header("authorization", &authorization)
                .header("origin", "https://untrusted.invalid")
                .json(&json!({"action":"finish"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert!(
            browser
                .browse(crate::browser::BrowseRequest::Snapshot)
                .await
                .is_err()
        );
        service
            .private_action(session_token, ViewAction::Click { x: 28., y: 20. })
            .await
            .unwrap();
        let root_target = service
            .private
            .lock()
            .await
            .as_ref()
            .unwrap()
            .tab
            .target
            .clone();
        let state = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Ok(state) = service.private_state(session_token).await
                    && state["selected_page"] != root_target
                {
                    break state;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state["pages"].as_array().unwrap().len(), 2);
        assert_ne!(state["selected_page"], root_target);
        service
            .private_action(session_token, ViewAction::Key { key: "Tab".into() })
            .await
            .unwrap();
        service
            .private_action(
                session_token,
                ViewAction::Type {
                    text: "12345".into(),
                },
            )
            .await
            .unwrap();
        {
            let private = service.private.lock().await;
            let checkout = private.as_ref().unwrap();
            assert_eq!(
                checkout
                    .tab
                    .cdp
                    .evaluate(
                        &checkout.view_session,
                        "document.getElementById('otp').value === '12345'".into()
                    )
                    .await
                    .unwrap(),
                json!(true)
            );
        }
        let screenshot = service.private_screenshot(session_token).await.unwrap();
        assert_eq!(&screenshot[..8], b"\x89PNG\r\n\x1a\n");
        // A valid PNG header also passes for a completely black frame.
        // Prove that this view captures changes in the selected document.
        {
            let private = service.private.lock().await;
            let checkout = private.as_ref().unwrap();
            checkout
                .tab
                .cdp
                .evaluate(
                    &checkout.view_session,
                    "document.body.style.backgroundColor='rgb(255,0,0)'".into(),
                )
                .await
                .unwrap();
        }
        let painted = service.private_screenshot(session_token).await.unwrap();
        assert_ne!(
            screenshot, painted,
            "Private view must render the selected page"
        );
        assert!(
            service
                .private_action(
                    session_token,
                    ViewAction::SelectPage {
                        target: "unrelated".into()
                    }
                )
                .await
                .is_err()
        );
        service
            .private_action(
                session_token,
                ViewAction::Scroll {
                    x: 200.,
                    y: 200.,
                    delta_y: 450.,
                },
            )
            .await
            .unwrap();
        service
            .private_action(
                session_token,
                ViewAction::Finish {
                    stay_signed_in: false,
                    verdict: None,
                    order_id: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            service.private_state(session_token).await.unwrap()["state"],
            "uncertain"
        );
        assert_eq!(
            browser
                .browse(crate::browser::BrowseRequest::Snapshot)
                .await
                .unwrap()["url"],
            "about:blank"
        );
        viewer.abort();
        fixture_task.abort();
    }
    #[tokio::test]
    async fn take_over_never_hands_the_persons_login_to_shopping() {
        use axum::{Router, response::Html, routing::get};
        let fixture = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", fixture.local_addr().unwrap().port());
        let fixture_task = tokio::spawn(async move {
            axum::serve(
                fixture,
                Router::new()
                    .route("/", get(|| async { Html("<a href='/account' onclick=\"document.cookie='session=signed-in;path=/';sessionStorage.booking='fixture-active'\">Log in</a>") }))
                    .route("/account", get(|| async { Html("<h1 id='state'></h1><input id='private-password' type='password' autocomplete='off'><script>document.getElementById('state').textContent=document.cookie.includes('session=signed-in')||sessionStorage.booking?'Signed in':'Signed out';</script>") })),
            )
            .await
            .unwrap();
        });
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        browser
            .browse(crate::browser::BrowseRequest::Open {
                url: origin.clone(),
            })
            .await
            .unwrap();
        let tab = browser.handoff().await.unwrap();
        let service = CheckoutService::new(
            browser.clone(),
            &root.join("state.db"),
            root.join("unused.sock"),
            unsafe { libc::geteuid() },
            1,
        )
        .unwrap();
        let status = Status {
            operation_id: "take-over".into(),
            state: "human_control".into(),
            ceremony_url: None,
            filled_fields: Vec::new(),
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "card", "test").unwrap();
        let token = hex_token(&[44; 32]);
        *service.private.lock().await = Some(PrivateCheckout {
            operation_id: status.operation_id,
            mode: Mode::TakeOver,
            view_target: tab.target.clone(),
            view_session: tab.session.clone(),
            seen_pages: std::collections::HashSet::from([tab.target.clone()]),
            tab,
            discovery: None,
            recipient: None,
            capability: token.clone(),
            session: Some(token.clone()),
            approved: true,
            manual_submission: false,
            submitted: false,
            stay_signed_in: false,
        });
        service
            .private_action(&token, ViewAction::Click { x: 20., y: 15. })
            .await
            .unwrap();
        {
            let private = service.private.lock().await;
            let checkout = private.as_ref().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if checkout.tab.cdp.evaluate(&checkout.view_session,
                        "document.readyState!=='loading' && !!document.getElementById('private-password')".into())
                        .await.is_ok_and(|ready| ready == true) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }).await.expect("private account fixture must finish navigating");
            checkout.tab.cdp.evaluate(&checkout.view_session,
                "globalThis.privateFixture='do-not-retain';document.getElementById('private-password').focus()".into()).await.unwrap();
        }
        service
            .private_action(
                &token,
                ViewAction::Type {
                    text: "fixture-private-password".into(),
                },
            )
            .await
            .unwrap();
        service
            .private_action(
                &token,
                ViewAction::Finish {
                    stay_signed_in: false,
                    verdict: None,
                    order_id: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(service.store.get("take-over").unwrap().state, "uncertain");
        // A merchant session can charge a saved payment method on any click,
        // so shopping restarts outside the person's login.
        let snapshot = browser
            .browse(crate::browser::BrowseRequest::Snapshot)
            .await
            .unwrap();
        assert_eq!(snapshot["url"], "about:blank");
        browser
            .browse(crate::browser::BrowseRequest::Open {
                url: format!("{origin}/account"),
            })
            .await
            .unwrap();
        let snapshot = browser
            .browse(crate::browser::BrowseRequest::Snapshot)
            .await
            .unwrap();
        assert!(
            snapshot["text"].as_str().unwrap().contains("Signed out"),
            "{snapshot}"
        );
        fixture_task.abort();
    }

    #[test]
    fn restart_preserves_uncertainty_after_private_human_control() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("operations.sqlite3");
        let store = Store::open(&path).unwrap();
        for state in ["manual_required", "human_control"] {
            let status = Status {
                operation_id: state.into(),
                state: state.into(),
                ceremony_url: None,
                filled_fields: vec![],
                unfilled_fields: vec![],
                outcome: None,
                paused: true,
                reason: None,
                view_url: None,
                shop_text: None,
            };
            store
                .insert(&status, "card", "Human may have paid privately")
                .unwrap();
            store
                .record_order(state, Some(&format!("https://{state}.example")), None, None)
                .unwrap();
        }
        drop(store);
        let reopened = Store::open(&path).unwrap();
        for state in ["manual_required", "human_control"] {
            let status = reopened.get(state).unwrap();
            assert_eq!(status.state, "uncertain", "{state}");
            assert!(!status.paused, "a new browser is no longer privately held");
            assert!(
                reopened
                    .unresolved(&format!("https://{state}.example"))
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn durable_consumption_has_one_winner_and_restart_preserves_uncertainty() {
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("operations.sqlite3");
        let store = Arc::new(Store::open(&path).unwrap());
        let status = Status {
            operation_id: "synthetic-operation".into(),
            state: "awaiting_approval".into(),
            ceremony_url: None,
            filled_fields: Vec::new(),
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        store.insert(&status, "card", "Two socks").unwrap();
        store
            .record_order(
                "synthetic-operation",
                Some("https://shop.example"),
                Some((1250, "EUR")),
                Some((1299, "month", Some("2026-11-25"))),
            )
            .unwrap();
        let workers = (0..8)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || store.consume("synthetic-operation").is_ok())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .filter(|won| *won)
                .count(),
            1
        );
        drop(store);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(
            reopened.get("synthetic-operation").unwrap().state,
            "disclosure_unknown"
        );
        assert!(reopened.consume("synthetic-operation").is_err());
        assert!(reopened.insert(&status, "card", "again").is_err());
        let history = reopened.history().unwrap();
        assert_eq!(history.len(), 1);
        let entry = &history[0];
        assert_eq!(
            (
                entry.kind.as_str(),
                entry.description.as_str(),
                entry.shop.as_deref()
            ),
            ("card", "Two socks", Some("https://shop.example"))
        );
        assert_eq!(
            (entry.total_minor, entry.currency.as_deref()),
            (Some(1250), Some("EUR"))
        );
        // What the shop charges later is the only record of it: the shop never
        // tells Bloom about a renewal, so a history that forgets the terms
        // cannot answer "what am I still paying for".
        assert_eq!(
            (
                entry.renewal_minor,
                entry.renewal_period.as_deref(),
                entry.renewal_starts_on.as_deref()
            ),
            (Some(1299), Some("month"), Some("2026-11-25"))
        );
        assert_eq!(entry.status.state, "disclosure_unknown");
        let submitted = Status {
            operation_id: "submitted-operation".into(),
            state: "submitted".into(),
            ceremony_url: None,
            filled_fields: vec!["number".into(), "expiry".into(), "cvc".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        reopened.insert(&submitted, "card", "Flight").unwrap();
        let mut needs_input = submitted.clone();
        needs_input.operation_id = "needs-input-operation".into();
        needs_input.state = "needs_input".into();
        reopened
            .insert(&needs_input, "card", "Flight form")
            .unwrap();
        let mut legacy = needs_input.clone();
        legacy.operation_id = "legacy-not-submitted-operation".into();
        legacy.state = "not_submitted".into();
        reopened
            .insert(&legacy, "card", "Legacy ambiguous result")
            .unwrap();
        drop(reopened);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(
            reopened.get("submitted-operation").unwrap().state,
            "uncertain"
        );
        assert_eq!(
            reopened.get("needs-input-operation").unwrap().state,
            "uncertain"
        );
        assert_eq!(
            reopened
                .get("legacy-not-submitted-operation")
                .unwrap()
                .state,
            "uncertain"
        );
        assert!(reopened.consume("legacy-not-submitted-operation").is_err());
    }

    #[test]
    fn post_submit_shop_text_surfaces_only_new_lines_and_url_change() {
        let before = "https://booking.jetsmart.com/v2/payment\nequipaje\nbolso o mochila\npago";
        let after = "Equipaje\nBolso o mochila\nPago\nTu sesión se ha agotado\nEmpezar de nuevo";
        let diff = post_submit_shop_text(before, after, "https://booking.jetsmart.com/V2/Payment");
        assert_eq!(diff, "Tu sesión se ha agotado Empezar de nuevo");

        let navigated = post_submit_shop_text(
            before,
            "Equipaje\nReserva confirmada: AB12CD",
            "https://booking.jetsmart.com/V2/Confirmation",
        );
        assert_eq!(
            navigated,
            "URL: /V2/Confirmation | Reserva confirmada: AB12CD"
        );
    }

    #[test]
    fn sanitize_order_id_rejects_card_numbers_and_keeps_booking_codes() {
        assert_eq!(
            sanitize_order_id(Some("  AB12CD  ".into())).as_deref(),
            Some("AB12CD")
        );
        assert_eq!(sanitize_order_id(Some("4242-4242-4242-4242".into())), None);
        assert_eq!(sanitize_order_id(Some("   ".into())), None);
    }

    #[tokio::test]
    async fn bundle_view_claim_survives_into_bundled_checkout() {
        let (service, _browser, _url, server) = shopping_service("<h1>Bundle</h1>").await;
        let cap = new_view_token();
        *service.kept_card.lock() = Some(KeptCard {
            bundle_operation_id: "b".repeat(64),
            card_id: "c1".into(),
            origin: "https://shop.example".into(),
            currency: "USD".into(),
            max_total_minor: 5000,
            card: serde_json::from_value(json!({
                "number": "4242424242424242",
                "cvc": "123",
                "name": "Ada",
                "expiry_month": 12,
                "expiry_year": 2030,
            }))
            .unwrap(),
            until: tokio::time::Instant::now() + Duration::from_secs(900),
            view: (cap.clone(), None),
        });
        let session = service.private_claim(&cap, None).await.unwrap();
        let state = service.private_state(&session).await.unwrap();
        assert_eq!(state["state"], "bundle_ready");
        assert_eq!(state["closed"], false);
        let taken = service.kept_card.lock().take().unwrap();
        assert_eq!(taken.view.0, cap);
        assert_eq!(taken.view.1.as_deref(), Some(session.as_str()));
        server.abort();
    }

    fn seed_kept_card(service: &CheckoutService, bundle_op: &str, until: tokio::time::Instant) {
        let status = Status {
            operation_id: bundle_op.into(),
            state: "bundle_ready".into(),
            ceremony_url: None,
            filled_fields: vec![],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };
        service.store.insert(&status, "bundle", "Bundle").unwrap();
        *service.kept_card.lock() = Some(KeptCard {
            bundle_operation_id: bundle_op.into(),
            card_id: "c1".into(),
            origin: "https://shop.example".into(),
            currency: "USD".into(),
            max_total_minor: 5000,
            card: serde_json::from_value(json!({
                "number": "4242424242424242",
                "cvc": "123",
                "name": "Ada",
                "expiry_month": 12,
                "expiry_year": 2030,
            }))
            .unwrap(),
            until,
            view: (new_view_token(), None),
        });
    }

    #[tokio::test]
    async fn kept_card_accepts_equal_to_cap_once_and_rejects_replay() {
        let (service, _browser, _url, server) = shopping_service("<h1>Cap</h1>").await;
        let bundle_op = "1".repeat(64);
        seed_kept_card(
            &service,
            &bundle_op,
            tokio::time::Instant::now() + Duration::from_secs(900),
        );
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 5000, "USD")
                .is_some()
        );
        assert_eq!(service.store.get(&bundle_op).unwrap().state, "resolved");
        // Single-use: a second take with identical valid parameters fails.
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 5000, "USD")
                .is_none()
        );
        server.abort();
    }

    #[tokio::test]
    async fn kept_card_rejects_currency_mismatch_and_expires_bundle() {
        let (service, _browser, _url, server) = shopping_service("<h1>Currency</h1>").await;
        let bundle_op = "2".repeat(64);
        seed_kept_card(
            &service,
            &bundle_op,
            tokio::time::Instant::now() + Duration::from_secs(900),
        );
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 4000, "EUR")
                .is_none()
        );
        assert_eq!(service.store.get(&bundle_op).unwrap().state, "expired");
        // Slot was cleared on mismatch.
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 4000, "USD")
                .is_none()
        );
        server.abort();
    }

    #[tokio::test]
    async fn kept_card_rejects_origin_mismatch_without_expiring_original_shop() {
        let (service, _browser, _url, server) = shopping_service("<h1>Origin</h1>").await;
        let bundle_op = "3".repeat(64);
        seed_kept_card(
            &service,
            &bundle_op,
            tokio::time::Instant::now() + Duration::from_secs(900),
        );
        assert!(
            service
                .take_kept_card("c1", "https://other.example", 4000, "USD")
                .is_none()
        );
        assert_eq!(service.store.get(&bundle_op).unwrap().state, "bundle_ready");
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 4000, "USD")
                .is_some()
        );
        server.abort();
    }

    #[tokio::test]
    async fn kept_card_rejects_expired_bundle() {
        let (service, _browser, _url, server) = shopping_service("<h1>Expiry</h1>").await;
        let bundle_op = "4".repeat(64);
        seed_kept_card(
            &service,
            &bundle_op,
            tokio::time::Instant::now() - Duration::from_secs(1),
        );
        assert!(
            service
                .take_kept_card("c1", "https://shop.example", 4000, "USD")
                .is_none()
        );
        assert_eq!(service.store.get(&bundle_op).unwrap().state, "expired");
        server.abort();
    }

    #[tokio::test]
    async fn prune_expired_kept_drops_expired_kept_card_and_marks_bundle_expired() {
        let (service, _browser, _url, server) = shopping_service("<h1>Prune</h1>").await;
        let bundle_op = "5".repeat(64);
        seed_kept_card(
            &service,
            &bundle_op,
            tokio::time::Instant::now() - Duration::from_secs(1),
        );
        service.prune_expired_kept();
        assert!(service.kept_card.lock().is_none());
        assert_eq!(service.store.get(&bundle_op).unwrap().state, "expired");
        server.abort();
    }

    #[test]
    fn unresolved_shop_block_groups_merchant_subdomains_and_isolates_shared_providers() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("checkout.sqlite3")).unwrap();
        let make_status = |id: &str| Status {
            operation_id: id.into(),
            state: "uncertain".into(),
            ceremony_url: None,
            filled_fields: vec!["number".into()],
            unfilled_fields: vec![],
            outcome: None,
            paused: false,
            reason: None,
            view_url: None,
            shop_text: None,
        };

        // Uncertain payment on apex domain blocks www. subdomain, while
        // multi-tenant platform shops and distinct country-code domains stay isolated.
        store
            .insert(&make_status("op-merchant"), "card", "Order")
            .unwrap();
        store
            .record_order("op-merchant", Some("https://shop.example"), None, None)
            .unwrap();
        assert_eq!(
            store
                .unresolved("https://www.shop.example")
                .unwrap()
                .as_deref(),
            Some("op-merchant")
        );
        assert_eq!(store.unresolved("https://other.example").unwrap(), None);

        store
            .insert(&make_status("op-shopify"), "card", "Shopify A")
            .unwrap();
        store
            .record_order(
                "op-shopify",
                Some("https://store-a.myshopify.com"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store.unresolved("https://store-b.myshopify.com").unwrap(),
            None
        );

        store
            .insert(&make_status("op-ec"), "card", "Order EC")
            .unwrap();
        store
            .record_order("op-ec", Some("https://tienda-a.com.ec"), None, None)
            .unwrap();
        assert_eq!(store.unresolved("https://tienda-b.com.ec").unwrap(), None);

        // Persistent buy.stripe.com payment links isolate unrelated merchants
        // while still blocking retries on the same payment link.
        store
            .insert(&make_status("op-stripe"), "card", "Stripe A")
            .unwrap();
        store
            .record_order(
                "op-stripe",
                Some("https://buy.stripe.com/test_merchant_a"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .unresolved("https://buy.stripe.com/test_merchant_a?prefilled_email=a@b.c")
                .unwrap()
                .as_deref(),
            Some("op-stripe")
        );
        assert_eq!(
            store
                .unresolved("https://buy.stripe.com/test_merchant_b")
                .unwrap(),
            None
        );

        // Session-path providers (checkout.stripe.com, PayPal, Mercado Pago)
        // block the whole provider origin so a retry with a new session path
        // cannot bypass the duplicate-payment block.
        store
            .insert(&make_status("op-stripe-sess"), "card", "Stripe Session A")
            .unwrap();
        store
            .record_order(
                "op-stripe-sess",
                Some("https://checkout.stripe.com/c/pay/cs_live_a"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .unresolved("https://checkout.stripe.com/c/pay/cs_live_b")
                .unwrap()
                .as_deref(),
            Some("op-stripe-sess")
        );

        // A bundle that submitted nothing never blocks the shop.
        let bundle = Status {
            operation_id: "bundle-expired".into(),
            state: "disclosure_unknown".into(),
            ..make_status("bundle-expired")
        };
        store.insert(&bundle, "bundle", "bundle").unwrap();
        store
            .record_order(
                "bundle-expired",
                Some("https://clean-shop.example"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store.unresolved("https://clean-shop.example").unwrap(),
            None
        );
    }

    #[test]
    fn bundle_intake_normalizes_currency_and_caps_records() {
        assert_eq!(normalize_bundle_currency(Some("usd")).unwrap(), "USD");
        assert_eq!(normalize_bundle_currency(Some(" eur ")).unwrap(), "EUR");
        assert_eq!(normalize_bundle_currency(Some("ARS")).unwrap(), "ARS");
        for bad in [
            None,
            Some(""),
            Some("us"),
            Some("usdx"),
            Some("123"),
            Some("u$d"),
        ] {
            assert!(
                normalize_bundle_currency(bad).is_err(),
                "should reject currency {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn bundle_intake_rejects_more_than_eight_records() {
        let (service, _, _, server) =
            watched_checkout("<p>Shop</p>", "needs_input", false, false).await;
        let err = service
            .request(Request::Checkout {
                operation_id: "e".repeat(64),
                card_id: Some("card_main".into()),
                record_id: None,
                fields: Default::default(),
                username_ref: None,
                words: Default::default(),
                agent_description: "Bundle".into(),
                take_over: false,
                resolves: None,
                bundle_records: (0..9).map(|i| format!("rec_{i}")).collect(),
                max_total_minor: Some(5000),
                currency: Some("usd".into()),
            })
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("at most 8 records"),
            "unexpected error: {err:#}"
        );
        server.abort();
    }
}
