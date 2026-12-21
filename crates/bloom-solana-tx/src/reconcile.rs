//! Background reconciliation of broadcast Solana transfers to their on-chain
//! outcome, mirroring `bloom-tx/src/reconcile.rs`.
//!
//! Nothing else writes a sent transfer's final status. This loop polls every
//! un-reconciled `sent/<id>/` entry, asks the node for its signature status,
//! and records a `receipt.json` sibling (`success`/`failed` + slot + error).
//! A post-dispatch timeout stays *un*reconciled until the node actually sees
//! the signature — the loop never invents an outcome.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
/// a second or two of landing and final about 13 s later; polling every two
/// seconds keeps `confirmation.json` and the receipt close behind the cluster.
/// Each tick asks `getSignatureStatuses` about a chain's unreconciled entries
/// in batches of up to [`STATUS_BATCH`], and makes at most one
/// `getBlockHeight` per chain, failed or not; with nothing unreconciled it
/// makes none.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Signatures per `getSignatureStatuses` call; the RPC accepts up to 256.
const STATUS_BATCH: usize = 256;

/// Minimum interval between re-polls of an expired transfer that no RPC
/// endpoint reports (`unresolved.md` written). It can no longer land, so a
/// re-poll only looks for a landing the RPC history missed; asking every
/// endpoint on every tick would load public RPCs indefinitely.
const UNRESOLVED_REPOLL_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Polls sent transfers and records their on-chain outcome.
pub struct SolanaReconciler {
    outbox: SolanaOutbox,
    chains: SolanaChainRegistry,
    interval: Duration,
    unresolved_repoll_interval: Duration,
    unresolved_next_at: Mutex<HashMap<String, Instant>>,
    audit: Arc<AuditLog>,
}

impl SolanaReconciler {
    pub fn new(outbox: SolanaOutbox, chains: SolanaChainRegistry, audit: Arc<AuditLog>) -> Self {
        Self {
            outbox,
            chains,
            interval: POLL_INTERVAL,
            unresolved_repoll_interval: UNRESOLVED_REPOLL_INTERVAL,
            unresolved_next_at: Mutex::new(HashMap::new()),
            audit,
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn with_unresolved_repoll_interval(mut self, interval: Duration) -> Self {
        self.unresolved_repoll_interval = interval;
        self
    }

    fn entry_key(entry: &crate::types::SolanaSentEntry) -> String {
        format!("{}/{}/{}", entry.wallet, entry.chain, entry.id)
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
        let active_keys: HashSet<String> = entries
            .iter()
            .filter(|entry| !entry.mined)
            .map(Self::entry_key)
            .collect();
        if let Ok(mut backoff) = self.unresolved_next_at.lock() {
            backoff.retain(|key, _| active_keys.contains(key));
        }
        // An entry marked unresolved can no longer land, so it is asked
        // about again only after its backoff, not on every tick.
        let now = Instant::now();
        let backed_off = |entry: &crate::types::SolanaSentEntry| {
            self.unresolved_next_at.lock().is_ok_and(|backoff| {
                backoff
                    .get(&Self::entry_key(entry))
                    .is_some_and(|next_at| now < *next_at)
            })
        };
        let mut by_chain: std::collections::BTreeMap<String, Vec<_>> = Default::default();
        for entry in entries
            .into_iter()
            .filter(|entry| !entry.mined && !backed_off(entry))
        {
            // The RPC refuses a whole batch over one malformed signature, so
            // a damaged record must not stall every other entry on its chain.
            // It cannot be asked about at all; say so at the unresolved pace,
            // not on every tick.
            if !bs58::decode(&entry.signature)
                .into_vec()
                .is_ok_and(|bytes| bytes.len() == 64)
            {
                tracing::warn!(id = %entry.id, chain = %entry.chain, "solana_reconcile.malformed_signature");
                if let Ok(mut backoff) = self.unresolved_next_at.lock() {
                    backoff.insert(
                        Self::entry_key(&entry),
                        Instant::now() + self.unresolved_repoll_interval,
                    );
                }
                continue;
            }
            by_chain.entry(entry.chain.clone()).or_default().push(entry);
        }
        let mut updated = 0;
        for (chain_name, entries) in by_chain {
            let Some(chain) = self.chains.get(&chain_name) else {
                continue;
            };
            let mut height = None;
            for batch in entries.chunks(STATUS_BATCH) {
                let signatures: Vec<String> =
                    batch.iter().map(|entry| entry.signature.clone()).collect();
                let statuses = match chain.get_signature_statuses(&signatures).await {
                    Ok(statuses) if statuses.len() == batch.len() => statuses,
                    Ok(statuses) => {
                        tracing::warn!(
                            chain = %chain_name,
                            asked = batch.len(),
                            answered = statuses.len(),
                            "solana_reconcile.status_count_mismatch"
                        );
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, chain = %chain_name, "solana_reconcile.failed");
                        continue;
                    }
                };
                for (entry, status) in batch.iter().zip(statuses) {
                    match self.reconcile_one(&chain, entry, status, &mut height).await {
                        Ok(Some(receipt)) => {
                            if let Ok(mut backoff) = self.unresolved_next_at.lock() {
                                backoff.remove(&Self::entry_key(entry));
                            }
                            tracing::info!(
                                id = %entry.id,
                                chain = %entry.chain,
                                outcome = %receipt.outcome,
                                "solana_reconcile.mined"
                            );
                            updated += 1;
                        }
                        Ok(None) => {} // not seen on-chain yet; leave unreconciled
                        Err(e) => {
                            tracing::warn!(error = %e, id = %entry.id, "solana_reconcile.failed")
                        }
                    }
                }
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

    /// Reconcile a single sent entry from the `status` the tick's batched
    /// call observed. `Ok(None)` means "not seen yet" — the entry stays
    /// unreconciled for a later tick. `height` caches the chain's block
    /// height, or the failure to read it, for the rest of the tick.
    async fn reconcile_one(
        &self,
        chain: &SolanaClient,
        entry: &crate::types::SolanaSentEntry,
        status: Option<bloom_solana::SignatureStatus>,
        height: &mut Option<Result<u64, String>>,
    ) -> Result<Option<SolanaReceipt>, OutboxError> {
        let Some(status) = status else {
            // The failover path observed `null`. That is one endpoint's
            // absence: a lagging peer can miss a signature another endpoint
            // finalized. Once the validity window has closed, ask every
            // configured endpoint for an observation.
            let read = match height {
                Some(read) => read.clone(),
                None => height
                    .insert(
                        chain
                            .get_block_height()
                            .await
                            .map_err(|error| error.to_string()),
                    )
                    .clone(),
            };
            let current_height = read.map_err(OutboxError::Other)?;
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
                return self.write_outcome_receipt(entry, status);
            }
            // Publish the most advanced view: a lagging endpoint may still
            // say `processed` of what a peer reports `confirmed`.
            if let Some(status) =
                observed
                    .iter()
                    .max_by_key(|status| match status.confirmation_status.as_deref() {
                        Some("confirmed") => 2,
                        Some("processed") => 1,
                        _ => 0,
                    })
            {
                // Seen but not yet finalized; a receipt stays terminal-only.
                self.write_confirmation(entry, status)?;
                return Ok(None);
            }
            // No endpoint reports it, but RPC history can miss a landed
            // transaction, so absence never becomes a failed receipt. The
            // entry stays `sent`; tell the operator how to settle it, and back
            // off asking so an unresolved record does not load the RPCs on
            // every tick.
            self.write_unresolved_notice(entry, current_height)?;
            if let Ok(mut backoff) = self.unresolved_next_at.lock() {
                backoff.insert(
                    Self::entry_key(entry),
                    Instant::now() + self.unresolved_repoll_interval,
                );
            }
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
        self.write_outcome_receipt(entry, &status)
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
        )?;
        // An RPC reports the transfer after all, so a notice that none does
        // is no longer true.
        match std::fs::remove_file(sent.dir.join(UNRESOLVED_FILE)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Publish `unresolved.md` once for a transfer no endpoint reports after
    /// its blockhash expired.
    fn write_unresolved_notice(
        &self,
        entry: &crate::types::SolanaSentEntry,
        current_height: u64,
    ) -> Result<(), OutboxError> {
        let sent = self.outbox.read_in_state(
            &entry.wallet,
            &entry.chain,
            &entry.id,
            crate::outbox::SolanaOutboxState::Sent,
        )?;
        // No endpoint reports it now, so an earlier `processed` or
        // `confirmed` view (of a fork since dropped, say) no longer holds:
        // left beside this notice it would read as a landing.
        match std::fs::remove_file(sent.dir.join(CONFIRMATION_FILE)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        if sent.dir.join(UNRESOLVED_FILE).exists() {
            return Ok(());
        }
        let explorer = crate::types::explorer_url(&entry.genesis_hash, &entry.signature)
            .map(|url| format!(" ({url})"))
            .unwrap_or_default();
        // On a test cluster this was a rehearsal: say so first, and never
        // call its landing a payment.
        let notice = crate::types::test_sol_notice(&entry.chain, &entry.genesis_hash)
            .map(|notice| format!("{notice}\n\n"))
            .unwrap_or_default();
        let text = format!(
            "{notice}Unresolved: no configured RPC reports signature `{signature}`, and its \
blockhash expired at block height {last_valid} (observed {current_height}).\n\n\
This does not prove the transfer failed. RPC history can miss a landed \
transaction, so Bloom will not mark it failed or restage it.\n\n\
Look up `{signature}` in a block explorer{explorer} or an archival RPC for this chain.\n\
- If it landed, the transfer is done: do not send it again. Bloom records the receipt \
once a configured RPC reports it.\n\
- If it did not land, it can no longer land. Stage a new transfer to send it again. \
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
            explorer_url: crate::types::explorer_url(&entry.genesis_hash, &entry.signature),
        };
        let bytes = serde_json::to_vec_pretty(&receipt)?;
        // Bring the non-final view up to the final one first, so a reader of
        // `confirmation.json` alone never sees `processed` beside a receipt.
        // If that write fails, or Machine stops here, the entry has no
        // receipt yet and the next tick tries both again.
        self.write_confirmation(entry, status)?;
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
