//! Background reconciliation of broadcast Solana transfers to their on-chain
//! outcome, mirroring `bloom-tx/src/reconcile.rs`.
//!
//! Nothing else writes a sent transfer's final status. This loop polls every
//! un-reconciled `sent/<id>/` entry, asks the node for its signature status,
//! and records a `receipt.json` sibling (`success`/`failed` + slot + error).
//! A post-dispatch timeout stays *un*reconciled until the node actually sees
//! the signature — the loop never invents an outcome.

use std::sync::Arc;
use std::time::Duration;

use bloom_proto::{AuditLog, AuditRecord};
use bloom_solana::{SolanaChainRegistry, SolanaClient};
use sha2::Digest as _;
use tokio::sync::oneshot;

use crate::outbox::{OutboxError, SolanaOutbox};
use crate::types::{
    CONFIRMATION_FILE, CONFIRMATION_SCHEMA, RECEIPT_FILE, SolanaConfirmation, SolanaReceipt,
    UNRESOLVED_FILE,
};

/// How often sent transfers are polled. A Solana transfer is confirmed within
/// a second or two of landing and final about 13 s later; polling every five
/// seconds keeps `confirmation.json` and the receipt close behind the cluster
/// at the cost of one `getSignatureStatuses` call per tick, batched over
/// every unreconciled entry.
const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Polls sent transfers and records their on-chain outcome.
pub struct SolanaReconciler {
    outbox: SolanaOutbox,
    chains: SolanaChainRegistry,
    interval: Duration,
    audit: Arc<AuditLog>,
}

impl SolanaReconciler {
    pub fn new(outbox: SolanaOutbox, chains: SolanaChainRegistry, audit: Arc<AuditLog>) -> Self {
        Self {
            outbox,
            chains,
            interval: POLL_INTERVAL,
            audit,
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// One pass over all not-yet-reconciled sent entries. Returns the number
    /// of entries newly marked mined. Best-effort: per-entry errors are
    /// logged and skipped.
    pub async fn tick(&self) -> usize {
        let entries = match self.outbox.walk_all_sent() {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "solana_reconcile.walk_failed");
                return 0;
            }
        };
        let mut updated = 0;
        for entry in entries {
            if entry.mined {
                continue;
            }
            let Some(chain) = self.chains.get(&entry.chain) else {
                continue;
            };
            match self.reconcile_one(&chain, &entry).await {
                Ok(Some(receipt)) => {
                    tracing::info!(
                        id = %entry.id,
                        chain = %entry.chain,
                        outcome = %receipt.outcome,
                        "solana_reconcile.mined"
                    );
                    updated += 1;
                }
                Ok(None) => {} // not seen on-chain yet; leave unreconciled
                Err(e) => tracing::warn!(error = %e, id = %entry.id, "solana_reconcile.failed"),
            }
        }
        updated
    }

    /// Spawn the periodic loop. Returns a shutdown sender; send or drop to stop.
    pub fn spawn(self: Arc<Self>) -> oneshot::Sender<()> {
        let (tx, mut rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => { self.tick().await; }
                    _ = &mut rx => break,
                }
            }
        });
        tx
    }

    /// Reconcile a single sent entry. `Ok(None)` means "not seen yet" — the
    /// entry stays unreconciled for a later tick.
    async fn reconcile_one(
        &self,
        chain: &SolanaClient,
        entry: &crate::types::SolanaSentEntry,
    ) -> Result<Option<SolanaReceipt>, OutboxError> {
        let statuses = chain
            .get_signature_statuses(std::slice::from_ref(&entry.signature))
            .await
            .map_err(|e| OutboxError::Other(e.to_string()))?;
        let Some(Some(status)) = statuses.into_iter().next() else {
            // The failover path observed `null`. That is one endpoint's
            // absence: a lagging peer can miss a signature another endpoint
            // finalized. Once the validity window has closed, ask every
            // configured endpoint for an observation.
            let current_height = chain
                .get_block_height()
                .await
                .map_err(|error| OutboxError::Other(error.to_string()))?;
            if current_height <= entry.last_valid_block_height {
                return Ok(None);
            }
            let probes = chain
                .probe_signature_status_all_endpoints(&entry.signature)
                .await;
            let observed: Vec<_> = probes
                .into_iter()
                .filter_map(|probe| probe.status.ok().flatten())
                .collect();
            if let Some(status) = observed
                .iter()
                .find(|s| s.confirmation_status.as_deref() == Some("finalized"))
            {
                return self.write_outcome_receipt(chain, entry, status);
            }
            if let Some(status) = observed.first() {
                // Seen but not yet finalized; a receipt stays terminal-only.
                self.write_confirmation(entry, status)?;
                return Ok(None);
            }
            // No endpoint reports it, but RPC history can miss a landed
            // transaction, so absence never becomes a failed receipt. The
            // entry stays `sent`; tell the operator how to settle it.
            self.write_unresolved_notice(chain, entry, current_height)?;
            return Ok(None);
        };

        // `processed` and `confirmed` are forkable observations. A durable
        // receipt is terminal state, so wait until the cluster reports finality;
        // meanwhile say what the cluster sees, so a reader is not left with a
        // bare `sent` for the half minute finality takes.
        if status.confirmation_status.as_deref() != Some("finalized") {
            self.write_confirmation(entry, &status)?;
            return Ok(None);
        }
        self.write_outcome_receipt(chain, entry, &status)
    }

    /// Record the cluster's latest non-final view of a sent transfer. Not an
    /// audited effect: it is overwritten as the view changes and superseded
    /// by the receipt, which is the only audited projection.
    fn write_confirmation(
        &self,
        entry: &crate::types::SolanaSentEntry,
        status: &bloom_solana::SignatureStatus,
    ) -> Result<(), OutboxError> {
        // The view usually holds for several ticks; rewrite only on a change.
        let sent = self.outbox.read_in_state(
            &entry.wallet,
            &entry.chain,
            &entry.id,
            crate::outbox::SolanaOutboxState::Sent,
        )?;
        if let Ok(bytes) = std::fs::read(sent.dir.join(CONFIRMATION_FILE))
            && let Ok(previous) = serde_json::from_slice::<SolanaConfirmation>(&bytes)
            && previous.slot == status.slot
            && previous.confirmation_status == status.confirmation_status
            && previous.err == status.err
        {
            return Ok(());
        }
        let confirmation = SolanaConfirmation {
            schema: CONFIRMATION_SCHEMA.to_string(),
            signature: entry.signature.clone(),
            slot: status.slot,
            confirmation_status: status.confirmation_status.clone(),
            err: status.err.clone(),
            observed_at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis() as u64)
                .unwrap_or(0),
        };
        self.outbox.write_sent_sibling(
            entry,
            CONFIRMATION_FILE,
            &serde_json::to_vec_pretty(&confirmation)?,
        )
    }

    /// Publish `unresolved.md` once for a transfer no endpoint reports after
    /// its blockhash expired.
    fn write_unresolved_notice(
        &self,
        chain: &SolanaClient,
        entry: &crate::types::SolanaSentEntry,
        current_height: u64,
    ) -> Result<(), OutboxError> {
        let sent = self.outbox.read_in_state(
            &entry.wallet,
            &entry.chain,
            &entry.id,
            crate::outbox::SolanaOutboxState::Sent,
        )?;
        if sent.dir.join(UNRESOLVED_FILE).exists() {
            return Ok(());
        }
        let explorer = chain
            .configured_genesis()
            .and_then(|genesis| crate::types::explorer_url(genesis, &entry.signature))
            .map(|url| format!(" ({url})"))
            .unwrap_or_default();
        let text = format!(
            "Unresolved: no configured RPC reports signature `{signature}`, and its \
blockhash expired at block height {last_valid} (observed {current_height}).\n\n\
This does not prove the transfer failed. RPC history can miss a landed \
transaction, so Bloom will not mark it failed or restage it.\n\n\
Look up `{signature}` in a block explorer{explorer} or an archival RPC for this chain.\n\
- If it landed, the payment is done: do not pay again. Bloom records the receipt \
once a configured RPC reports it.\n\
- If it did not land, it can no longer land. Stage a new transfer to pay again. \
This entry stays in `sent` as a record.\n",
            signature = entry.signature,
            last_valid = entry.last_valid_block_height,
        );
        self.outbox
            .write_sent_sibling(entry, UNRESOLVED_FILE, text.as_bytes())
    }

    /// Record a receipt from a finalized on-chain observation.
    fn write_outcome_receipt(
        &self,
        chain: &SolanaClient,
        entry: &crate::types::SolanaSentEntry,
        status: &bloom_solana::SignatureStatus,
    ) -> Result<Option<SolanaReceipt>, OutboxError> {
        let outcome = if status.err.is_some() {
            "failed"
        } else {
            "success"
        };
        let receipt = SolanaReceipt {
            outcome: outcome.to_string(),
            signature: entry.signature.clone(),
            slot: Some(status.slot),
            err: status.err.clone(),
            confirmation_status: status.confirmation_status.clone(),
            explorer_url: chain
                .configured_genesis()
                .and_then(|genesis| crate::types::explorer_url(genesis, &entry.signature)),
        };
        let bytes = serde_json::to_vec_pretty(&receipt)?;
        self.project_receipt(entry, &bytes)?;
        Ok(Some(receipt))
    }

    fn project_receipt(
        &self,
        entry: &crate::types::SolanaSentEntry,
        bytes: &[u8],
    ) -> Result<(), OutboxError> {
        let details = serde_json::json!({
            "operation": "solana.tx.reconcile.receipt_projection",
            "wallet": entry.wallet,
            "chain": entry.chain,
            "tx_id": entry.id,
            "signature": entry.signature,
            "target": RECEIPT_FILE,
            "payload_sha256": hex::encode(sha2::Sha256::digest(bytes)),
            "payload_size": bytes.len(),
        });
        let correlation = self.audit_intent(entry, details).ok_or_else(|| {
            OutboxError::Other("Machine audit unavailable before receipt projection".to_owned())
        })?;
        let write_result = self.outbox.write_sent_sibling(entry, RECEIPT_FILE, bytes);
        let result = match &write_result {
            Ok(()) => serde_json::json!({"outcome": "written"}),
            Err(error) => serde_json::json!({
                "outcome": "error",
                "error": error.to_string(),
            }),
        };
        if !self.audit_result(entry, &correlation, result) {
            return Err(OutboxError::Other(
                "Machine audit unavailable after receipt projection".to_owned(),
            ));
        }
        write_result
    }

    fn audit_intent(
        &self,
        entry: &crate::types::SolanaSentEntry,
        details: serde_json::Value,
    ) -> Option<String> {
        let canonical = serde_jcs::to_vec(&details).ok()?;
        let operation_id = hex::encode(sha2::Sha256::digest(&canonical));
        let correlation_id = format!("{operation_id}:{}", self.audit.sequence() + 1);
        self.audit
            .append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.intent".into(),
                wallet: Some(entry.wallet.clone()),
                chain: Some(entry.chain.clone()),
                data: serde_json::json!({
                    "operation_id": operation_id,
                    "correlation_id": correlation_id,
                    "details": details,
                }),
                prev: String::new(),
                digest: String::new(),
            })
            .map(|_| correlation_id)
            .map_err(|error| {
                tracing::error!(%error, "solana_reconcile.audit_intent_failed");
            })
            .ok()
    }

    fn audit_result(
        &self,
        entry: &crate::types::SolanaSentEntry,
        correlation_id: &str,
        result: serde_json::Value,
    ) -> bool {
        self.audit
            .append(AuditRecord {
                ts_ms: 0,
                kind: "machine.effect.result".into(),
                wallet: Some(entry.wallet.clone()),
                chain: Some(entry.chain.clone()),
                data: serde_json::json!({
                    "operation": "solana.tx.reconcile",
                    "correlation_id": correlation_id,
                    "result": result,
                }),
                prev: String::new(),
                digest: String::new(),
            })
            .map(|_| true)
            .map_err(|error| {
                tracing::error!(%error, "solana_reconcile.audit_result_failed");
            })
            .unwrap_or(false)
    }
}
