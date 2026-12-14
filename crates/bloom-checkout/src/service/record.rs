//! Saved records the agent asks Bloom to use on its own page: details the
//! agent may read afterwards, or a login whose password it never sees.
use super::*;
use crate::travelers::TravelerDiscovery;
use bloom_signer_api::{Digest32, FillScope, RecordField, RecordKind, RecordPublic};
use std::collections::BTreeMap;

/// Field parts `traveler-fill.js` can fill separately.
const PARTS: [&str; 5] = [
    "born_on.day",
    "born_on.month",
    "born_on.year",
    "phone.area",
    "phone.local",
];
/// Wait for the sign-in page to show its password box or to finish.
const PASSWORD_STEP: Duration = Duration::from_secs(10);
const SIGN_IN_WAIT: Duration = Duration::from_secs(15);

/// One approval covers a shop visit: later forms on the same site take the
/// same record without a new approval. The approval page says so.
const SHOP_VISIT: Duration = Duration::from_secs(30 * 60);

/// A record the person released, kept in memory for [`SHOP_VISIT`] and only
/// for the site they approved. A restart forgets it.
pub(super) struct Kept {
    record_id: String,
    revision: String,
    origin: String,
    /// The documents the approval named as receiving the values.
    frames: Vec<String>,
    values: BTreeMap<String, zeroize::Zeroizing<String>>,
    until: tokio::time::Instant,
}

enum Prepared {
    /// The person must approve: the target, the release key and the link.
    Ask(Use, Recipient, String),
    /// Released earlier in this shop visit.
    Kept(
        TravelerDiscovery,
        BTreeMap<String, zeroize::Zeroizing<String>>,
    ),
}

enum Use {
    /// The bound fields, the record ID, and the record revision they come from.
    Details(Box<TravelerDiscovery>, String, String),
    /// The top document's world, the login page's origin and its binding.
    Login(i64, String, Digest32),
}

fn refused(detail: impl Into<String>) -> anyhow::Error {
    Refusal::FieldRefused {
        detail: detail.into(),
    }
    .into()
}

/// The agent's mapping as `{ref, field, part}` entries, after checking that
/// each field is saved in `record` and may be shown to the agent.
fn wanted(record: &RecordPublic, fields: &BTreeMap<String, String>) -> Result<Vec<Value>> {
    if fields.is_empty() {
        return Err(refused(
            "\"fields\" is empty: map each saved field to its element_ref",
        ));
    }
    fields
        .iter()
        .map(|(key, reference)| {
            let (name, part) = match key.split_once('.') {
                Some((name, part)) if PARTS.contains(&key.as_str()) => (name, Some(part)),
                Some(_) => return Err(refused(format!("{key} is not a field part Bloom fills"))),
                None => (key.as_str(), None),
            };
            let field: RecordField = serde_json::from_value(json!(name))
                .map_err(|_| refused(format!("{key} is not a record field")))?;
            // Bloom hides a document number from the agent after typing it.
            // The other document fields are too short to hide.
            if field.is_document() && field != RecordField::DocumentNumber {
                return Err(refused(format!("{key} needs a take-over")));
            }
            if !record.fields.contains(&field) {
                return Err(refused(format!("{key} is not saved in this record")));
            }
            Ok(json!({"ref":reference,"field":name,"part":part}))
        })
        .collect()
}

impl CheckoutService {
    /// Fills a saved record into the agent's page after the person approves.
    pub(super) async fn request_record(
        self: &Arc<Self>,
        operation_id: String,
        record_id: String,
        fields: BTreeMap<String, String>,
        username_ref: Option<String>,
        agent_description: String,
    ) -> Result<Value> {
        Token::new(&record_id).map_err(|_| anyhow::anyhow!("Invalid record ID"))?;
        if self.private.lock().await.is_some() {
            return Err(Refusal::PrivateViewBusy.into());
        }
        if self.store.get(&operation_id).is_ok() {
            return Err(Refusal::IdUsed.into());
        }
        let record = match self
            .intake(json!({"method":"record_info","record_id":record_id}))
            .await?
        {
            IntakeResponse::Record { record } if record.record_id.as_str() == record_id => record,
            _ => bail!("Saved record unavailable; read saved/index.json"),
        };
        let (refs, mut wanted) = match record.kind {
            RecordKind::Person | RecordKind::Item if username_ref.is_none() => {
                let wanted = wanted(&record, &fields)?;
                let refs = fields.values().cloned().collect::<Vec<_>>();
                (refs, wanted)
            }
            RecordKind::Login if fields.is_empty() => {
                (username_ref.into_iter().collect::<Vec<_>>(), vec![])
            }
            RecordKind::Person | RecordKind::Item => {
                bail!("\"username_ref\" is for a saved login")
            }
            RecordKind::Login => {
                bail!("\"fields\" is for saved details; a login takes \"username_ref\"")
            }
        };
        let (tab, bound) = self.browser.handoff_with(&refs).await?;
        // Shopping is paused. Until the approval is prepared, every failure
        // returns the unchanged page.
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
        let prepared: Result<Option<Prepared>> = async {
            let target = match record.kind {
                RecordKind::Person | RecordKind::Item => {
                    let bound = bound.context("Element refs unavailable")?;
                    for (entry, index) in wanted.iter_mut().zip(&bound.indexes) {
                        entry["index"] = json!(index);
                    }
                    let page_origin = if bound.top {
                        None
                    } else {
                        // The browser's own record of the page, not a script's.
                        let tree = tab
                            .cdp
                            .call(Some(&tab.session), "Page.getFrameTree", json!({}))
                            .await?;
                        let url = tree["frameTree"]["frame"]["url"]
                            .as_str()
                            .context("Page unavailable")?;
                        Some(
                            url::Url::parse(url)
                                .context("Page unavailable")?
                                .origin()
                                .ascii_serialization(),
                        )
                    };
                    let discovery = TravelerDiscovery::bind(
                        &tab,
                        &bound.session,
                        bound.world,
                        json!(wanted),
                        &record.fields,
                        page_origin.as_deref(),
                    )
                    .await?;
                    // A frame may take saved values only when a payment
                    // provider Bloom has reviewed hosts it, as for the card.
                    if let Some(page) = &page_origin {
                        #[cfg(test)]
                        let fixture = tab.fixture_payment_hosts;
                        #[cfg(not(test))]
                        let fixture = false;
                        let frame = &discovery.scope.frame_origins[0];
                        if !crate::discovery::frame_chain_reviewed(
                            frame,
                            &discovery.ancestors,
                            page,
                            fixture,
                        ) {
                            return Err(refused(format!(
                                "{} is inside a frame that no known payment provider hosts",
                                refs.first().map(String::as_str).unwrap_or("The field")
                            )));
                        }
                    }
                    if let Some(values) = self.kept_values(&record_id, &record.revision, &discovery)
                    {
                        return Ok(Some(Prepared::Kept(discovery, values)));
                    }
                    Use::Details(Box::new(discovery), record_id.clone(), record.revision)
                }
                RecordKind::Login => {
                    if self.browser.has_private_traveler_data() || self.browser.has_hidden_values()
                    {
                        return Err(refused(
                            "Private details were used in this session; use a take-over to sign in",
                        ));
                    }
                    if let (Some(bound), Some(reference)) = (&bound, refs.first())
                        && !bound.top
                    {
                        return Err(refused(format!("{reference} is inside a frame")));
                    }
                    let world = match &bound {
                        Some(bound) => bound.world,
                        None => top_world(&tab).await?,
                    };
                    let index = bound.as_ref().and_then(|b| b.indexes.first().copied());
                    let binding = Digest32::from_bytes(rand::random());
                    match login_bind(&tab, world, refs.first(), index, &binding).await? {
                        Err(reason) => {
                            status.reason = Some(reason);
                            return Ok(None);
                        }
                        Ok(origin) if record.origin.as_deref() != Some(origin.as_str()) => {
                            status.reason = Some(PreparationReason::LoginOriginMismatch);
                            return Ok(None);
                        }
                        Ok(origin) => Use::Login(world, origin, binding),
                    }
                }
            };
            let (scope, agent_visible) = match &target {
                Use::Details(discovery, _, _) => {
                    // Ask for every field the agent may see, not only the
                    // ones on this form: the release covers the shop visit.
                    let mut scope = discovery.scope.clone();
                    scope.fields = record
                        .fields
                        .iter()
                        .filter(|f| !f.is_document() || **f == RecordField::DocumentNumber)
                        .cloned()
                        .collect();
                    (scope, true)
                }
                Use::Login(_, origin, binding) => (
                    FillScope {
                        origin: origin.clone(),
                        frame_origins: vec![origin.clone()],
                        document_binding: binding.clone(),
                        fields: vec![RecordField::Username, RecordField::Password],
                    },
                    false,
                ),
            };
            let recipient = Recipient::generate();
            let challenge = format!("http://127.0.0.1:{}/view", self.view_port);
            let response = self
                .intake(
                    json!({"method":"record","operation_id":operation_id,"record_id":record_id,
                    "scope":scope,"recipient_key":recipient.public,"agent_visible":agent_visible,
                    "agent_description":agent_description,"challenge_url":challenge}),
                )
                .await;
            let Ok(IntakeResponse::Prepared { ceremony_url }) = response else {
                let _ = self
                    .intake(json!({"method":"cancel","operation_id":operation_id}))
                    .await;
                bail!("Approval unavailable; the page is unchanged");
            };
            Ok(Some(Prepared::Ask(target, recipient, ceremony_url)))
        }
        .await;
        let kind = match record.kind {
            RecordKind::Person | RecordKind::Item => "record",
            RecordKind::Login => "login",
        };
        let (target, recipient, ceremony_url) = match prepared {
            Ok(Some(Prepared::Ask(target, recipient, ceremony_url))) => {
                (target, recipient, ceremony_url)
            }
            Ok(Some(Prepared::Kept(discovery, values))) => {
                let _gate = self.action_gate.lock().await;
                let filled = self.type_details(&tab, &discovery, &values).await;
                match filled {
                    Ok(filled) => {
                        status.unfilled_fields = discovery
                            .field_names()
                            .into_iter()
                            .filter(|f| !filled.contains(f))
                            .collect();
                        status.filled_fields = filled;
                        status.state = "details_filled".into();
                    }
                    Err(error) => {
                        eprintln!("kept record not used: {error:#}");
                        status.state = "disclosure_unknown".into();
                    }
                }
                let stored = self.store.insert(&status, kind, &agent_description);
                self.browser.resume().await;
                stored?;
                return Ok(serde_json::to_value(status)?);
            }
            Ok(None) => {
                status.state = "failed_before_release".into();
                self.store.insert(&status, kind, &agent_description)?;
                self.browser.resume().await;
                return Ok(serde_json::to_value(status)?);
            }
            Err(error) => {
                self.browser.resume().await;
                return Err(error);
            }
        };
        status.state = "awaiting_approval".into();
        status.ceremony_url = Some(ceremony_url);
        if let Err(error) = self.store.insert(&status, kind, &agent_description) {
            let _ = self
                .intake(json!({"method":"cancel","operation_id":operation_id}))
                .await;
            self.browser.resume().await;
            return Err(error);
        }
        let service = self.clone();
        let operation = operation_id.clone();
        tokio::spawn(async move {
            service
                .finish_record(operation, tab, target, recipient)
                .await;
        });
        Ok(serde_json::to_value(status)?)
    }

    /// Withdraws an approval the person has not given. The finisher then
    /// returns the page.
    pub(super) async fn cancel_record(&self, operation_id: &str) -> Result<Value> {
        let mut status = self.store.get(operation_id)?;
        if status.state != "awaiting_approval" {
            bail!("This request is no longer waiting for approval; read its status");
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
        status.state = "cancelled".into();
        status.ceremony_url = None;
        self.store.update(&status)?;
        Ok(serde_json::to_value(status)?)
    }

    async fn finish_record(
        self: Arc<Self>,
        operation: String,
        tab: PrivateTab,
        target: Use,
        recipient: Recipient,
    ) {
        let login = matches!(target, Use::Login(..));
        let released = self.await_release(&operation).await;
        let _gate = self.action_gate.lock().await;
        // Cancelled/declined/expired requests never released a password, so
        // resume the agent's page instead of wiping it to blank.
        let not_released = matches!(released, Some(None));
        let timed_out = released.is_none();
        let keep_only_cookies = login && !not_released;
        let outcome = match released {
            None | Some(None) => Ok(None),
            Some(Some(delivered)) => self
                .use_record(&operation, &tab, target, recipient, delivered)
                .await
                .map(Some),
        };
        // Return the browser BEFORE publishing the final status so an agent
        // that reads `signed_in` and immediately browses does not see a paused
        // browser.
        let mut paused = false;
        let mut session_discarded = false;
        if keep_only_cookies {
            let returned =
                if self.browser.has_private_traveler_data() || self.browser.has_hidden_values() {
                    session_discarded = true;
                    self.browser.return_control().await
                } else {
                    self.browser.return_control_signed_in().await
                };
            if returned.is_err() {
                paused = true;
            }
        } else {
            self.browser.resume().await;
        }
        match outcome {
            Ok(Some(mut status)) => {
                if session_discarded && status.state == "signed_in" {
                    status.state = "needs_input".into();
                }
                if paused {
                    status.paused = true;
                }
                if let Err(error) = self.store.update(&status) {
                    eprintln!("saved record status not updated: {error:#}");
                    self.set_state(&operation, "disclosure_unknown");
                }
            }
            Ok(None) if timed_out => self.set_state(&operation, "disclosure_unknown"),
            Ok(None) if not_released => {
                // A cancel already recorded its own state.
                if self
                    .store
                    .get(&operation)
                    .is_ok_and(|s| s.state == "awaiting_approval")
                {
                    self.set_state(&operation, "failed_before_release");
                }
            }
            Ok(None) => {}
            Err(error) => {
                eprintln!("saved record not used: {error:#}");
                self.set_state(&operation, "disclosure_unknown");
            }
        }
        if paused {
            self.mark_paused(&operation);
        }
    }

    /// What the person released for this record on this site, if it covers
    /// every field of the form.
    pub(crate) fn prune_expired_kept(&self) {
        let now = tokio::time::Instant::now();
        self.kept.lock().retain(|k| k.until > now);
    }

    fn kept_values(
        &self,
        record_id: &str,
        revision: &str,
        discovery: &TravelerDiscovery,
    ) -> Option<BTreeMap<String, zeroize::Zeroizing<String>>> {
        let mut kept = self.kept.lock();
        kept.retain(|k| k.until > tokio::time::Instant::now());
        let names = discovery.field_names();
        kept.iter()
            .find(|k| {
                k.record_id == record_id
                    && k.revision == revision
                    && k.origin == discovery.scope.origin
                    && discovery
                        .scope
                        .frame_origins
                        .iter()
                        .all(|frame| k.frames.contains(frame))
                    && names.iter().all(|field| k.values.contains_key(field))
            })
            .map(|k| k.values.clone())
    }

    /// Types the released values the form asks for. Returns the fields the
    /// page took.
    pub(super) async fn type_details(
        &self,
        tab: &PrivateTab,
        discovery: &TravelerDiscovery,
        values: &BTreeMap<String, zeroize::Zeroizing<String>>,
    ) -> Result<Vec<String>> {
        let names = discovery.field_names();
        let (mut typed, mut withheld) = (BTreeMap::new(), Vec::new());
        for (field, value) in values.iter().filter(|(field, _)| names.contains(field)) {
            // Hide before typing: a failed fill may still have typed it. A
            // value too short to hide is not typed; the field stays unfilled.
            let hide = ["document_number", "value"].contains(&field.as_str());
            if hide && self.browser.hide_from_agent(value).is_err() {
                withheld.push(field.clone());
                typed.insert(field.clone(), Default::default());
            } else {
                if hide {
                    self.browser.remember_hidden_values();
                }
                typed.insert(field.clone(), value.clone());
            }
        }
        let mut filled = discovery.fill(tab, &typed).await?;
        filled.retain(|field| !withheld.contains(field));
        Ok(filled)
    }

    async fn use_record(
        &self,
        operation: &str,
        tab: &PrivateTab,
        target: Use,
        recipient: Recipient,
        delivered: saved::Delivered,
    ) -> Result<Status> {
        let mut status = self.store.consume(operation)?;
        let values = Self::open_release(operation, recipient, delivered)?;
        match target {
            Use::Details(discovery, record_id, revision) => {
                status.filled_fields = self.type_details(tab, &discovery, &values).await?;
                let mut kept = self.kept.lock();
                kept.retain(|k| {
                    k.until > tokio::time::Instant::now()
                        && (k.record_id != record_id
                            || k.origin != discovery.scope.origin
                            || k.frames != discovery.scope.frame_origins)
                });
                kept.push(Kept {
                    record_id,
                    revision,
                    origin: discovery.scope.origin.clone(),
                    frames: discovery.scope.frame_origins.clone(),
                    values,
                    until: tokio::time::Instant::now() + SHOP_VISIT,
                });
                drop(kept);
                status.unfilled_fields = discovery
                    .field_names()
                    .into_iter()
                    .filter(|f| !status.filled_fields.contains(f))
                    .collect();
                status.state = "details_filled".into();
            }
            Use::Login(world, origin, binding) => {
                let (state, username_typed, password_typed) =
                    sign_in(tab, world, &origin, &binding, &values).await?;
                status.state = state.into();
                status.filled_fields = Vec::new();
                if username_typed {
                    status.filled_fields.push("username".into());
                }
                if password_typed {
                    status.filled_fields.push("password".into());
                }
            }
        }
        Ok(status)
    }
}

async fn top_world(tab: &PrivateTab) -> Result<i64> {
    let contexts = tab.cdp.contexts(&tab.session, "bloom-shopping").await?;
    Ok(contexts
        .iter()
        .find(|c| c.parent_id.is_none())
        .context("Page unavailable")?
        .world)
}

async fn run(tab: &PrivateTab, world: i64, expression: String) -> Result<Value> {
    let response = tab
        .cdp
        .call(
            Some(&tab.session),
            "Runtime.evaluate",
            json!({"contextId":world,"expression":expression,"returnByValue":true,
                "awaitPromise":true,"userGesture":true}),
        )
        .await?;
    if response.get("exceptionDetails").is_some() {
        bail!("Sign-in page changed");
    }
    Ok(response["result"]["value"].clone())
}

/// Binds the username box the agent named (if any) and the page's one
/// password box. Returns the page origin, or why the page cannot be used.
async fn login_bind(
    tab: &PrivateTab,
    world: i64,
    reference: Option<&String>,
    index: Option<usize>,
    binding: &Digest32,
) -> Result<std::result::Result<String, PreparationReason>> {
    let expression = format!(
        "(()=>{{const ref={},index={},nonce={};return {};}})()",
        serde_json::to_string(&reference)?,
        serde_json::to_string(&index)?,
        serde_json::to_string(binding.as_str())?,
        include_str!("../login-bind.js")
    );
    let result = run(tab, world, expression).await?;
    if let Some(detail) = result["refused"].as_str() {
        return Err(refused(detail));
    }
    Ok(match result["origin"].as_str() {
        Some(origin) => Ok(origin.to_owned()),
        None => Err(PreparationReason::LoginFieldsUnsupported),
    })
}

/// Types the saved login into the bound page and submits it. Returns
/// `signed_in` when no password or code box remains, else `needs_input`.
async fn sign_in(
    tab: &PrivateTab,
    world: i64,
    origin: &str,
    binding: &Digest32,
    values: &BTreeMap<String, zeroize::Zeroizing<String>>,
) -> Result<(&'static str, bool, bool)> {
    let value = |field| values.get(field).context("Login release incomplete");
    let step = |action: &str, text: Option<&str>| {
        format!(
            "(()=>{{const action={},origin={},nonce={},text={};return {};}})()",
            serde_json::to_string(action).unwrap(),
            serde_json::to_string(origin).unwrap(),
            serde_json::to_string(binding.as_str()).unwrap(),
            serde_json::to_string(&text).unwrap(),
            include_str!("../login-fill.js")
        )
    };
    let enter = || async {
        for kind in ["keyDown", "keyUp"] {
            tab.cdp
                .call(
                    Some(&tab.session),
                    "Input.dispatchKeyEvent",
                    json!({"type":kind,"key":"Enter","code":"Enter","windowsVirtualKeyCode":13,
                        "text":if kind == "keyDown" { "\r" } else { "" }}),
                )
                .await?;
        }
        anyhow::Ok(())
    };
    let username_typed = match run(tab, world, step("username", Some(value("username")?)))
        .await?
        .as_str()
    {
        Some("typed") => true,
        Some("skipped") => false,
        _ => bail!("Username box changed"),
    };
    // A two-step sign-in shows the password box after the username.
    let mut world = world;
    if run(tab, world, step("has_password", None)).await? != json!(true) {
        enter().await?;
        let deadline = tokio::time::Instant::now() + PASSWORD_STEP;
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            // The next step may be a new document.
            if let Ok(top) = top_world(tab).await
                && run(tab, top, step("find_password", None)).await.ok() == Some(json!(true))
            {
                world = top;
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(("needs_input", username_typed, false));
            }
        }
    }
    if run(tab, world, step("password", Some(value("password")?))).await? != json!("typed") {
        bail!("Password box changed");
    }
    enter().await?;
    let deadline = tokio::time::Instant::now() + SIGN_IN_WAIT;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let check = tab
            .cdp
            .call(
                Some(&tab.session),
                "Runtime.evaluate",
                json!({"expression":include_str!("../sign-in.js"),"returnByValue":true}),
            )
            .await;
        if let Ok(check) = check
            && check["result"]["value"]["ready"] == true
            && check["result"]["value"]["secret"] == false
        {
            return Ok(("signed_in", username_typed, true));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(("needs_input", username_typed, true));
        }
    }
}

#[cfg(test)]
mod tests;
