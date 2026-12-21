use super::*;
use crate::travelers::TravelerDiscovery;
use bloom_signer_api::RecordKind;
use zeroize::Zeroize;
#[cfg(test)]
pub(super) mod tests;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SavedAction {
    /// Fill saved person details into the page.
    Record { record_id: String },
    Pay {
        card_id: String,
        unpaid_checked: bool,
    },
}

pub(super) struct SavedState {
    pub(super) parent: String,
    pub(super) operation: String,
    busy: bool,
    payment: bool,
    ceremony_url: String,
}
impl Drop for SavedState {
    fn drop(&mut self) {
        self.ceremony_url.zeroize();
    }
}

/// The receipt and output binding Broker delivered for one approval.
pub(super) type Delivered = (
    Option<Box<CustodyResult>>,
    Option<Box<CustodyOutputHpkeAad>>,
);

enum Release {
    Traveler(TravelerDiscovery, Recipient),
    Card(Discovery, Recipient),
}

impl CheckoutService {
    pub(super) fn require_saved_idle(&self) -> Result<()> {
        if self.saved.lock().as_ref().is_some_and(|s| s.busy) {
            bail!("Finish or cancel the saved-details approval before changing this page");
        }
        Ok(())
    }

    pub(super) fn saved_status(&self, parent: &str) -> Option<Value> {
        self.saved
            .lock()
            .as_ref()
            .filter(|s| s.parent == parent)
            .map(|s| {
                let mut status = self.store.get(&s.operation).ok();
                if s.busy
                    && let Some(status) = &mut status
                {
                    status.ceremony_url = Some(s.ceremony_url.clone());
                }
                json!({"busy":s.busy,"payment":s.payment,"status":status})
            })
    }
    fn saved_done(&self) {
        if let Some(saved) = self.saved.lock().as_mut() {
            saved.busy = false;
            saved.ceremony_url.zeroize();
        }
    }

    pub async fn private_saved_options(&self, token: &str) -> Result<Value> {
        {
            let private = self.private.lock().await;
            authorize_view(private.as_ref().context("Private view unavailable")?, token)?;
        }
        match self.intake(json!({"method":"saved"})).await? {
            // The private view fills people; a login signs in only by request.
            IntakeResponse::Saved { cards, records } => Ok(json!({"cards":cards,
                "records":records.into_iter().filter(|r| r.kind == RecordKind::Person).collect::<Vec<_>>()})),
            _ => bail!("Saved details unavailable"),
        }
    }

    /// Only the authenticated private view can start these operations. The
    /// public browser remains revoked throughout, including cancelled approval.
    pub async fn private_saved(
        self: &Arc<Self>,
        token: &str,
        action: SavedAction,
    ) -> Result<Value> {
        let _gate = self.action_gate.lock().await;
        self.require_saved_idle()?;
        let private = self.private.lock().await;
        let checkout = private.as_ref().context("Private view unavailable")?;
        authorize_view(checkout, token)?;
        if checkout.mode != Mode::TakeOver {
            bail!("A payment is already in progress; check its outcome");
        }
        if let Some(previous) = self
            .saved
            .lock()
            .as_ref()
            .filter(|s| s.parent == checkout.operation_id && s.payment)
            && self.store.get(&previous.operation)?.state != "failed_before_release"
        {
            bail!("An earlier payment may have started; do not pay again");
        }
        let parent = checkout.operation_id.clone();
        let mut tab = checkout.tab.clone();
        tab.target = checkout.view_target.clone();
        tab.session = checkout.view_session.clone();
        let operation = hex_token(&rand::random::<[u8; 32]>());
        let recipient = Recipient::generate();
        let challenge = format!("http://127.0.0.1:{}/view", self.view_port);
        let (release, request, origin, payment) = match action {
            SavedAction::Record { record_id } => {
                Token::new(&record_id)?;
                let metadata = match self
                    .intake(json!({"method":"record_info","record_id":record_id}))
                    .await?
                {
                    IntakeResponse::Record { record }
                        if record.record_id.as_str() == record_id
                            && record.kind == RecordKind::Person =>
                    {
                        record
                    }
                    _ => bail!("Traveler unavailable"),
                };
                let discovery = TravelerDiscovery::read(&tab, &metadata.fields).await?;
                let origin = discovery.scope.origin.clone();
                let request = json!({"method":"record","operation_id":operation,"record_id":record_id,
                    "scope":discovery.scope,"recipient_key":recipient.public,"challenge_url":challenge});
                (
                    Release::Traveler(discovery, recipient),
                    request,
                    origin,
                    false,
                )
            }
            SavedAction::Pay {
                card_id,
                unpaid_checked,
            } => {
                Token::new(&card_id)?;
                if !unpaid_checked {
                    bail!("Check the merchant order or your bank before requesting payment");
                }
                let discovery = Discovery::read(&tab).await?;
                let origin = discovery.facts.origin.clone();
                let recent_attempt_warning = self.store.unresolved(&origin)?.map(|prior_id| {
                    format!(
                        "Warning: a recent payment attempt ({}) on this site has an unconfirmed outcome. Check your bank and orders before approving again.",
                        &prior_id[..8.min(prior_id.len())]
                    )
                });
                let (order_preview, order_fields) = self.approval_order_details(&tab).await;
                let request = json!({"method":"prepare","operation_id":operation,"card_id":card_id,
                    "facts":discovery.facts,"recipient_key":recipient.public,
                    "agent_description":"Requested in your private browser. You checked the merchant order or your bank and confirmed this order has not been paid.",
                    "challenge_url":challenge,"order_preview":order_preview,
                    "order_fields":order_fields,"recent_attempt_warning":recent_attempt_warning});
                (Release::Card(discovery, recipient), request, origin, true)
            }
        };
        let mut status = Status {
            operation_id: operation.clone(),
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
        self.store.insert(
            &status,
            if payment { "card" } else { "traveler" },
            "Requested in private browser",
        )?;
        let facts = match &release {
            Release::Card(d, _) => Some(&d.facts),
            _ => None,
        };
        self.store.record_order(
            &operation,
            Some(&origin),
            facts.and_then(|f| Some((f.total_minor?, f.currency.as_deref()?))),
            facts.and_then(renewal_terms),
        )?;
        let response = self.intake(request).await;
        let Ok(IntakeResponse::Prepared { ceremony_url }) = response else {
            eprintln!("saved-details approval was not prepared");
            let _ = self
                .intake(json!({"method":"cancel","operation_id":operation}))
                .await;
            self.set_state(&operation, "failed_before_release");
            bail!("Approval unavailable; the seller session is still open");
        };
        status.state = "awaiting_approval".into();
        // The review includes private page values. Never persist its bearer
        // URL in status/history, which Machine and the agent can read.
        if let Err(error) = self.store.update(&status) {
            let _ = self
                .intake(json!({"method":"cancel","operation_id":operation}))
                .await;
            return Err(error);
        }
        *self.saved.lock() = Some(SavedState {
            parent: parent.clone(),
            operation: operation.clone(),
            busy: true,
            payment,
            ceremony_url: ceremony_url.clone(),
        });
        let service = self.clone();
        tokio::spawn(async move {
            service.finish_saved(parent, operation, tab, release).await;
        });
        status.ceremony_url = Some(ceremony_url);
        Ok(serde_json::to_value(status)?)
    }

    async fn finish_saved(
        self: Arc<Self>,
        parent: String,
        operation: String,
        tab: PrivateTab,
        release: Release,
    ) {
        let Some(result) = self.await_release(&operation).await else {
            let _gate = self.action_gate.lock().await;
            self.set_state(&operation, "disclosure_unknown");
            self.saved_done();
            return;
        };
        let gate = self.action_gate.lock().await;
        let mut private = self.private.lock().await;
        let Some(checkout) = private.as_mut().filter(|c| c.operation_id == parent) else {
            self.set_state(&operation, "disclosure_unknown");
            self.saved_done();
            return;
        };
        let Some((receipt, aad)) = result else {
            self.set_state(&operation, "failed_before_release");
            self.saved_done();
            return;
        };
        let payment = matches!(release, Release::Card(..));
        // Restored if preparation fails and the take-over resumes.
        let parent_state = self.store.get(&parent).map(|s| s.state);
        let stay_signed_in = checkout.stay_signed_in;
        let filled = match release {
            Release::Traveler(discovery, recipient) => {
                self.fill_saved_traveler(&operation, &tab, discovery, recipient, receipt, aad)
                    .await
            }
            Release::Card(discovery, recipient) => {
                // The fresh passkey approval follows the person's explicit
                // unpaid-order check, not a generic Done action.
                self.set_state(&parent, "resolved");
                checkout.operation_id = operation.clone();
                checkout.mode = Mode::Card;
                checkout.tab = tab;
                checkout.discovery = Some(discovery);
                checkout.recipient = Some(recipient);
                checkout.manual_submission = false;
                checkout.submitted = false;
                // A session that just received the card is never kept by default.
                checkout.stay_signed_in = false;
                self.consume_and_fill(checkout, receipt, aad.map(|v| *v))
                    .await
            }
        };
        if filled.is_err() {
            self.set_state(&operation, "disclosure_unknown");
        }
        self.saved_done();
        // Failed preparation releases nothing and keeps the same browser
        // available for correction and a fresh approval.
        if payment
            && self
                .store
                .get(&operation)
                .is_ok_and(|s| s.state == "failed_before_release")
        {
            checkout.operation_id = parent.clone();
            checkout.mode = Mode::TakeOver;
            checkout.discovery = None;
            checkout.recipient = None;
            checkout.stay_signed_in = stay_signed_in;
            // Earlier clicks in the view may have charged; keep what they recorded.
            self.set_state(&parent, parent_state.as_deref().unwrap_or("uncertain"));
            return;
        }
        drop(private);
        drop(gate);
        if payment {
            self.watch_outcome(operation).await;
        }
    }

    /// Waits for the person's answer. `Some(Some(_))` carries the release,
    /// `Some(None)` means nothing was released, and `None` means the wait
    /// ended without an answer: the approval is cancelled and the outcome
    /// is unknown.
    pub(super) async fn await_release(&self, operation: &str) -> Option<Option<Delivered>> {
        let deadline = tokio::time::Instant::now() + APPROVAL_RESULT_WAIT;
        let mut delivered = (None, None);
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if let Ok(IntakeResponse::Result {
                status,
                receipt,
                output_aad,
            }) = self
                .intake(json!({"method":"result","operation_id":operation}))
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
                    CardOperationState::Succeeded => return Some(Some(delivered)),
                    CardOperationState::Cancelled
                    | CardOperationState::Expired
                    | CardOperationState::Failed
                    | CardOperationState::Missing => return Some(None),
                    _ => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let cancelled = matches!(
                    self.intake(json!({"method":"cancel","operation_id":operation}))
                        .await,
                    Ok(IntakeResponse::Result {
                        status: CardOperationStatus {
                            state: CardOperationState::Cancelled,
                            ..
                        },
                        ..
                    })
                );
                return if cancelled { Some(None) } else { None };
            }
        }
    }

    /// Opens a record release bound to this operation.
    pub(super) fn open_release(
        operation: &str,
        recipient: Recipient,
        (receipt, aad): Delivered,
    ) -> Result<BTreeMap<String, zeroize::Zeroizing<String>>> {
        let receipt = receipt.context("Record receipt unavailable")?;
        let aad = aad.context("Record binding unavailable")?;
        if receipt.custody_operation_id.as_str() != operation
            || aad.custody_operation_id.as_str() != operation
            || receipt.surface.as_ref() != Some(&aad.surface)
        {
            bail!("Record binding changed");
        }
        let plaintext = recipient.open(
            receipt
                .encrypted_browser_result
                .as_ref()
                .context("Record release unavailable")?,
            &aad.canonical_bytes()?,
        )?;
        Ok(serde_json::from_slice(&plaintext)?)
    }

    async fn fill_saved_traveler(
        &self,
        operation: &str,
        tab: &PrivateTab,
        discovery: TravelerDiscovery,
        recipient: Recipient,
        receipt: Option<Box<CustodyResult>>,
        aad: Option<Box<CustodyOutputHpkeAad>>,
    ) -> Result<()> {
        let mut status = self.store.consume(operation)?;
        let values = Self::open_release(operation, recipient, (receipt, aad))?;
        // The discovery's nonce, document and field mapping are rechecked by
        // the fill script. A navigation during approval cannot retarget it.
        // Mark the session first: a fill that fails part-way leaves values.
        self.browser.remember_private_traveler_use();
        status.filled_fields = discovery.fill(tab, &values).await?;
        status.state = "traveler_filled".into();
        status.ceremony_url = None;
        self.store.update(&status)
    }
}
