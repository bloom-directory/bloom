//! Saved contact/profile records unlocked once per session.
//! Records stay encrypted at rest in Signer; one passkey tap unlocks non-document
//! fields in RAM for 8 hours so the agent can fill any form directly with normal
//! `type` and `select` actions. Plaintext values are never persisted to SQLite.
use super::*;
use bloom_signer_api::{Digest32, FillScope, RecordField, RecordKind};
use std::collections::BTreeMap;

/// One passkey unlocks a saved profile in memory for the shopping session.
/// A restart forgets it; Signer keeps the data encrypted at rest.
const SESSION_UNLOCK: Duration = Duration::from_secs(8 * 60 * 60);

/// A record the person unlocked, kept in RAM for [`SESSION_UNLOCK`].
pub(super) struct Kept {
    pub(super) record_id: String,
    pub(super) revision: String,
    /// Operations that returned this unlocked record, so `status.json` attaches
    /// the in-memory values without writing plaintext to SQLite.
    pub(super) operations: Vec<String>,
    pub(super) values: BTreeMap<String, zeroize::Zeroizing<String>>,
    pub(super) until: tokio::time::Instant,
}

fn refused(detail: impl Into<String>) -> anyhow::Error {
    Refusal::FieldRefused {
        detail: detail.into(),
    }
    .into()
}

/// Non-document person fields safe to return to the agent after passkey unlock.
/// Document numbers (passports/IDs) stay private and are handled via take-over.
fn agent_safe_fields(fields: &[RecordField]) -> Vec<RecordField> {
    fields
        .iter()
        .copied()
        .filter(|f| {
            !matches!(
                f,
                RecordField::DocumentNumber | RecordField::Username | RecordField::Password
            )
        })
        .collect()
}

fn public_values(
    values: &BTreeMap<String, zeroize::Zeroizing<String>>,
) -> BTreeMap<String, String> {
    values
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "document_number" | "username" | "password"))
        .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
        .collect()
}

impl CheckoutService {
    /// Unlocks a saved contact/profile record for the session. Prompts once per
    /// session (8 hours) to decrypt from Signer, then returns non-document fields
    /// directly in `status.values` so the agent fills forms with normal browsing.
    pub(super) async fn request_record(
        self: &Arc<Self>,
        operation_id: String,
        record_id: String,
        agent_description: String,
    ) -> Result<Value> {
        Token::new(&record_id).map_err(|_| Refusal::InvalidRecordId)?;
        if self.private.lock().await.is_some() {
            return Err(Refusal::PrivateViewBusy.into());
        }
        if self.store.get(&operation_id).is_ok() {
            return Err(Refusal::IdUsed.into());
        }
        let record = match self
            .intake(json!({"method":"record_info","record_id":record_id}))
            .await
        {
            Ok(IntakeResponse::Record { record }) if record.record_id.as_str() == record_id => {
                record
            }
            _ => return Err(Refusal::RecordUnavailable.into()),
        };
        if record.kind == RecordKind::Login {
            return Err(refused(
                "Saved logins are handled in a take-over so 2FA and cookies stay intact",
            ));
        }
        let safe_fields = agent_safe_fields(&record.fields);
        if safe_fields.is_empty() {
            return Err(refused(
                "This record contains only private document fields; use a take-over",
            ));
        }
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
            values: None,
        };
        if let Some(values) = self.kept_values_for(&record_id, &record.revision, &operation_id) {
            status.state = "details_unlocked".into();
            status.filled_fields = values.keys().cloned().collect();
            self.store.insert(&status, "record", &agent_description)?;
            status.values = Some(values);
            return Ok(serde_json::to_value(status)?);
        }
        let origin = self
            .browser
            .shopping_scope()
            .await
            .ok()
            .map(|(_, o)| o)
            .filter(|o| bloom_signer_api::is_https_origin(o))
            .unwrap_or_else(|| "https://bloom.local".into());
        let scope = FillScope {
            origin: origin.clone(),
            frame_origins: vec![origin],
            document_binding: Digest32::from_bytes(rand::random()),
            fields: safe_fields,
        };
        let recipient = Recipient::generate();
        let challenge = format!("http://127.0.0.1:{}/view", self.view_port);
        let response = self
            .intake(json!({
                "method": "record",
                "operation_id": operation_id,
                "record_id": record_id,
                "scope": scope,
                "recipient_key": recipient.public,
                "agent_visible": true,
                "agent_description": agent_description,
                "challenge_url": challenge,
            }))
            .await;
        let Ok(IntakeResponse::Prepared { ceremony_url }) = response else {
            let _ = self
                .intake(json!({"method":"cancel","operation_id":operation_id}))
                .await;
            return Err(Refusal::ApprovalUnavailable.into());
        };
        status.state = "awaiting_approval".into();
        status.ceremony_url = Some(ceremony_url);
        if let Err(error) = self.store.insert(&status, "record", &agent_description) {
            let _ = self
                .intake(json!({"method":"cancel","operation_id":operation_id}))
                .await;
            return Err(error);
        }
        let service = self.clone();
        let operation = operation_id.clone();
        let revision = record.revision;
        tokio::spawn(async move {
            service
                .finish_record(operation, record_id, revision, recipient)
                .await;
        });
        Ok(serde_json::to_value(status)?)
    }

    pub(super) async fn cancel_record(&self, operation_id: &str) -> Result<Value> {
        let mut status = self.store.get(operation_id)?;
        if status.state != "awaiting_approval" {
            return Err(Refusal::NotAwaitingApproval.into());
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
            return Err(Refusal::CancelUnconfirmed.into());
        }
        status.state = "cancelled".into();
        status.ceremony_url = None;
        self.store.update(&status)?;
        Ok(serde_json::to_value(status)?)
    }

    async fn finish_record(
        self: Arc<Self>,
        operation: String,
        record_id: String,
        revision: String,
        recipient: Recipient,
    ) {
        let released = self.await_release(&operation).await;
        let _gate = self.action_gate.lock().await;
        let not_released = matches!(released, Some(None));
        let timed_out = released.is_none();
        match released {
            Some(Some(delivered)) => {
                match self.unlock_record(&operation, record_id, revision, recipient, delivered) {
                    Ok(status) => {
                        if let Err(error) = self.store.update(&status) {
                            eprintln!("saved record status not updated: {error:#}");
                            self.set_state(&operation, "disclosure_unknown");
                        }
                    }
                    Err(error) => {
                        eprintln!("saved record not unlocked: {error:#}");
                        self.set_state(&operation, "disclosure_unknown");
                    }
                }
            }
            None if timed_out => self.set_state(&operation, "disclosure_unknown"),
            Some(None)
                if not_released
                    && self
                        .store
                        .get(&operation)
                        .is_ok_and(|s| s.state == "awaiting_approval") =>
            {
                self.set_state(&operation, "failed_before_release");
            }
            _ => {}
        }
    }

    pub(crate) fn prune_expired_kept(&self) {
        let now = tokio::time::Instant::now();
        self.kept.lock().retain(|k| k.until > now);
    }

    /// Attaches in-memory unlocked values for `operation_id` without ever
    /// persisting plaintext contact info to SQLite.
    pub(super) fn unlocked_values_for_operation(
        &self,
        operation_id: &str,
    ) -> Option<BTreeMap<String, String>> {
        let mut kept = self.kept.lock();
        kept.retain(|k| k.until > tokio::time::Instant::now());
        kept.iter()
            .find(|k| k.operations.iter().any(|op| op == operation_id))
            .map(|k| public_values(&k.values))
    }

    fn kept_values_for(
        &self,
        record_id: &str,
        revision: &str,
        operation_id: &str,
    ) -> Option<BTreeMap<String, String>> {
        let mut kept = self.kept.lock();
        kept.retain(|k| k.until > tokio::time::Instant::now());
        let entry = kept
            .iter_mut()
            .find(|k| k.record_id == record_id && k.revision == revision)?;
        entry.operations.push(operation_id.to_owned());
        Some(public_values(&entry.values))
    }

    fn unlock_record(
        &self,
        operation: &str,
        record_id: String,
        revision: String,
        recipient: Recipient,
        delivered: saved::Delivered,
    ) -> Result<Status> {
        let mut status = self.store.consume(operation)?;
        let values = Self::open_release(operation, recipient, delivered)?;
        let safe = public_values(&values);
        let mut kept = self.kept.lock();
        kept.retain(|k| k.until > tokio::time::Instant::now() && k.record_id != record_id);
        kept.push(Kept {
            record_id,
            revision,
            operations: vec![operation.to_owned()],
            values,
            until: tokio::time::Instant::now() + SESSION_UNLOCK,
        });
        drop(kept);
        status.filled_fields = safe.keys().cloned().collect();
        status.state = "details_unlocked".into();
        // Keep `status.values` None when writing to SQLite so plaintext stays in RAM only.
        status.values = None;
        Ok(status)
    }
}

#[cfg(test)]
mod tests;
