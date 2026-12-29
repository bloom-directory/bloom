use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bloom_bitcoin::BitcoinClient;

use crate::outbox::{BitcoinOutbox, BitcoinOutboxState, FINAL_CONFIRMATIONS};
use crate::types::{BitcoinReceipt, BitcoinTxStatus, StagedBitcoinTransfer};

/// Grace period after broadcast before a 404 from Esplora is treated as
/// mempool eviction (avoids false positives during propagation).
const EVICTION_GRACE_MS: u64 = 120_000;

/// Reconciles sent Bitcoin transactions against Esplora:
/// - Writes `receipt.json` once confirmed (1+ confirmations).
/// - Writes `unresolved.md` if evicted from Esplora after the grace period,
///   keeping inputs locked permanently until explicitly replaced.
/// - Cascades `unresolved.md` to any descendant `Sent` entries spending an
///   evicted parent's unconfirmed change.
pub struct BitcoinReconciler {
    client: Arc<BitcoinClient>,
    outbox: BitcoinOutbox,
    eviction_grace_ms: u64,
}

impl BitcoinReconciler {
    pub fn new(client: Arc<BitcoinClient>, outbox: BitcoinOutbox) -> Self {
        Self {
            client,
            outbox,
            eviction_grace_ms: EVICTION_GRACE_MS,
        }
    }

    pub fn with_eviction_grace_ms(mut self, grace_ms: u64) -> Self {
        self.eviction_grace_ms = grace_ms;
        self
    }

    pub async fn reconcile_wallet_chain(&self, wallet: &str, chain: &str) -> Result<usize, String> {
        let entries = self
            .outbox
            .list_entries(wallet, chain, BitcoinOutboxState::Sent)
            .map_err(|e| e.to_string())?;
        if entries.is_empty() {
            return Ok(0);
        }

        let tip_height = self.client.tip_height().await.ok();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let mut newly_unresolved_txids: HashSet<String> = HashSet::new();
        let mut superseded_txids: HashSet<String> = entries
            .iter()
            .filter(|e| e.status == BitcoinTxStatus::Superseded)
            .filter_map(|e| e.txid.clone())
            .collect();
        let mut updated = 0usize;

        // Collect unresolved entry IDs that already have a pending or active
        // sent replacement so we do not rebroadcast the old payment while the
        // owner is approving (or waiting on) its replacement.
        let mut replaced_ids: HashSet<String> = entries
            .iter()
            .filter(|e| e.status != BitcoinTxStatus::Superseded)
            .filter_map(|e| e.replaces_unresolved_id.clone())
            .collect();
        if let Ok(pending_entries) =
            self.outbox
                .list_entries(wallet, chain, BitcoinOutboxState::Pending)
        {
            for pending in pending_entries {
                if let Some(target_id) = pending.replaces_unresolved_id {
                    replaced_ids.insert(target_id);
                }
            }
        }

        // Pass 0: supersede any unsettled sent entry that shares an input with
        // an already-Confirmed entry so losing replacements never stay locked.
        let mut confirmed_inputs: HashSet<(String, u32)> = HashSet::new();
        for entry in &entries {
            if entry.status == BitcoinTxStatus::Confirmed {
                for inp in &entry.inputs {
                    confirmed_inputs.insert((inp.txid.clone(), inp.vout));
                }
            }
        }
        if !confirmed_inputs.is_empty() {
            updated += self.supersede_conflicting_sent_entries(
                wallet,
                chain,
                &confirmed_inputs,
                None,
                "Superseded by another confirmed transfer spending the same input",
                &mut superseded_txids,
            );
        }

        let mut queue: VecDeque<String> = entries.into_iter().map(|e| e.id).collect();
        let mut polled: HashSet<String> = HashSet::new();
        while let Some(id) = queue.pop_front() {
            // Reload fresh from disk on every iteration so an entry superseded
            // by an earlier confirmed sibling in this pass is never overwritten.
            let Ok(mut entry) = self
                .outbox
                .load(wallet, chain, BitcoinOutboxState::Sent, &id)
            else {
                continue;
            };
            if entry.status == BitcoinTxStatus::Superseded {
                continue;
            }
            if !polled.insert(id) {
                continue;
            }
            let was_confirmed = entry.status == BitcoinTxStatus::Confirmed;
            let existing_receipt = if was_confirmed {
                match self.outbox.read_receipt(wallet, chain, &entry.id) {
                    Ok(Some(receipt)) if receipt.confirmations >= FINAL_CONFIRMATIONS => {
                        continue;
                    }
                    Ok(other) => other,
                    Err(_) => None,
                }
            } else {
                None
            };
            let Some(txid) = entry.txid.clone() else {
                continue;
            };
            let was_unresolved = entry.status == BitcoinTxStatus::Unresolved;

            match self.client.tx_status(&txid).await {
                Ok(Some(status)) if status.confirmed => {
                    let confirmations = match (tip_height, status.block_height) {
                        (Some(tip), Some(bh)) if tip >= bh => tip - bh + 1,
                        _ => 1,
                    };
                    let receipt = BitcoinReceipt {
                        txid: txid.clone(),
                        to: entry.to.clone(),
                        amount_sats: entry.amount_sats,
                        fee_sats: entry.fee_sats,
                        block_height: status.block_height,
                        block_hash: status.block_hash,
                        block_time: status.block_time,
                        confirmations,
                    };
                    if was_confirmed {
                        if existing_receipt.as_ref() != Some(&receipt) {
                            self.outbox
                                .write_receipt(wallet, chain, &entry.id, &receipt)
                                .map_err(|e| e.to_string())?;
                            updated += 1;
                        }
                        continue;
                    }
                    self.outbox
                        .write_receipt(wallet, chain, &entry.id, &receipt)
                        .map_err(|e| e.to_string())?;
                    if was_unresolved {
                        self.outbox
                            .remove_unresolved(wallet, chain, &entry.id)
                            .map_err(|e| e.to_string())?;
                    }
                    entry.status = BitcoinTxStatus::Confirmed;
                    entry.error = None;
                    self.outbox
                        .save(BitcoinOutboxState::Sent, &entry, None)
                        .map_err(|e| e.to_string())?;
                    // Mark EVERY other non-Confirmed/non-Superseded sent entry
                    // that spent any of the same inputs as Superseded so losing
                    // transfers (original, replacement, or sibling) release
                    // their remaining locked inputs immediately.
                    let confirmed_inputs: HashSet<(String, u32)> = entry
                        .inputs
                        .iter()
                        .map(|inp| (inp.txid.clone(), inp.vout))
                        .collect();
                    let reason = format!("Superseded by confirmed transfer {} ({txid})", entry.id);
                    self.supersede_conflicting_sent_entries(
                        wallet,
                        chain,
                        &confirmed_inputs,
                        Some(&entry.id),
                        &reason,
                        &mut superseded_txids,
                    );
                    self.client.invalidate_address_cache(&entry.sender_address);
                    updated += 1;
                }
                Ok(Some(_unconfirmed)) => {
                    if was_confirmed {
                        // Shallow confirmation was reorged back into the mempool:
                        // remove receipt.json, demote to Sent so inputs stay locked,
                        // and restore any Superseded siblings so they are re-polled.
                        self.outbox
                            .remove_receipt(wallet, chain, &entry.id)
                            .map_err(|e| e.to_string())?;
                        entry.status = BitcoinTxStatus::Sent;
                        entry.error = None;
                        self.outbox
                            .save(BitcoinOutboxState::Sent, &entry, None)
                            .map_err(|e| e.to_string())?;
                        let restored = self.restore_superseded_siblings(
                            wallet,
                            chain,
                            &entry,
                            &mut superseded_txids,
                        )?;
                        updated += restored.len();
                        for restored_id in restored {
                            queue.push_back(restored_id);
                        }
                        self.client.invalidate_address_cache(&entry.sender_address);
                        updated += 1;
                    } else if was_unresolved {
                        // Transaction reappeared in the mempool: restore Sent
                        // status and remove unresolved.md.
                        entry.status = BitcoinTxStatus::Sent;
                        entry.error = None;
                        let _ = self.outbox.remove_unresolved(wallet, chain, &entry.id);
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &entry, None);
                        updated += 1;
                    } else if entry.error.is_some() {
                        entry.error = None;
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &entry, None);
                        updated += 1;
                    }
                }
                Ok(None) => {
                    if was_confirmed {
                        // Shallow confirmation disappeared (reorg + eviction):
                        // remove receipt.json, demote before rebroadcast/unresolved,
                        // and restore any Superseded siblings so they are re-polled.
                        self.outbox
                            .remove_receipt(wallet, chain, &entry.id)
                            .map_err(|e| e.to_string())?;
                        entry.status = BitcoinTxStatus::Sent;
                        entry.error = None;
                        self.outbox
                            .save(BitcoinOutboxState::Sent, &entry, None)
                            .map_err(|e| e.to_string())?;
                        let restored = self.restore_superseded_siblings(
                            wallet,
                            chain,
                            &entry,
                            &mut superseded_txids,
                        )?;
                        updated += restored.len();
                        for restored_id in restored {
                            queue.push_back(restored_id);
                        }
                        self.client.invalidate_address_cache(&entry.sender_address);
                        updated += 1;
                    }
                    // Always attempt idempotent rebroadcast of persisted signed
                    // bytes on 404 (both Sent and Unresolved, regardless of age
                    // or error flag) so crashes or outages self-heal — unless a
                    // pending or active sent replacement already targets this
                    // entry.
                    if !replaced_ids.contains(&entry.id)
                        && let Some(ref signed_hex) = entry.signed_tx_hex
                        && self.client.broadcast_tx(signed_hex).await.is_ok()
                    {
                        entry.status = BitcoinTxStatus::Sent;
                        entry.error = None;
                        if was_unresolved {
                            let _ = self.outbox.remove_unresolved(wallet, chain, &entry.id);
                        }
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &entry, None);
                        self.client.invalidate_address_cache(&entry.sender_address);
                        updated += 1;
                        continue;
                    }
                    if was_unresolved {
                        newly_unresolved_txids.insert(txid);
                        continue;
                    }
                    let broadcast_at = entry.broadcast_at_ms.unwrap_or(entry.created_at_ms);
                    if now_ms.saturating_sub(broadcast_at) >= self.eviction_grace_ms {
                        let msg = format!(
                            "Transaction `{txid}` was not found on Esplora (possibly evicted from mempool).\n\n\
                             **Inputs remain locked** because this transaction could still confirm elsewhere.\n\
                             To safely retry without risking a double payment, submit a new intent with:\n\
                             `\"replaces_unresolved_id\": \"{}\"`\n\
                             so Bloom reuses at least one of these locked inputs.",
                            entry.id
                        );
                        self.mark_unresolved(wallet, chain, &mut entry, &msg)?;
                        newly_unresolved_txids.insert(txid);
                        updated += 1;
                    } else if was_confirmed {
                        entry.status = BitcoinTxStatus::Sent;
                        entry.error = None;
                        self.outbox
                            .save(BitcoinOutboxState::Sent, &entry, None)
                            .map_err(|e| e.to_string())?;
                        updated += 1;
                    }
                }
                Err(err) => {
                    if was_unresolved {
                        newly_unresolved_txids.insert(txid.clone());
                    }
                    tracing::warn!(%txid, error = %err, "Bitcoin reconciler Esplora poll failed");
                }
            }
        }

        // Cascade Superseded status to any descendant entries spending a
        // superseded parent's change output (fixed-point loop for chains up to 25).
        if !superseded_txids.is_empty() {
            let mut changed = true;
            while changed {
                changed = false;
                let current = self
                    .outbox
                    .list_entries(wallet, chain, BitcoinOutboxState::Sent)
                    .map_err(|e| e.to_string())?;
                for mut child in current {
                    if matches!(
                        child.status,
                        BitcoinTxStatus::Confirmed | BitcoinTxStatus::Superseded
                    ) {
                        continue;
                    }
                    if let Some(superseded_parent) = child
                        .parent_txids
                        .iter()
                        .find(|p| superseded_txids.contains(*p))
                        .cloned()
                    {
                        child.status = BitcoinTxStatus::Superseded;
                        child.error = Some(format!(
                            "Superseded because parent transaction `{superseded_parent}` was superseded"
                        ));
                        let _ = self.outbox.remove_unresolved(wallet, chain, &child.id);
                        self.outbox
                            .save(BitcoinOutboxState::Sent, &child, None)
                            .map_err(|e| e.to_string())?;
                        if let Some(child_txid) = &child.txid {
                            superseded_txids.insert(child_txid.clone());
                        }
                        changed = true;
                        updated += 1;
                    }
                }
            }
        }

        // Cascade unresolved status to any descendant Sent entries spending an
        // evicted parent's unconfirmed change (fixed-point loop for chains up to 25).
        if !newly_unresolved_txids.is_empty() {
            let mut changed = true;
            while changed {
                changed = false;
                let current = self
                    .outbox
                    .list_entries(wallet, chain, BitcoinOutboxState::Sent)
                    .map_err(|e| e.to_string())?;
                for mut child in current {
                    if child.status != BitcoinTxStatus::Sent {
                        continue;
                    }
                    if let Some(bad_parent) = child
                        .parent_txids
                        .iter()
                        .find(|p| newly_unresolved_txids.contains(*p))
                        .cloned()
                    {
                        let msg = format!(
                            "Parent transaction `{bad_parent}` became unresolved, so this descendant \
                             spending its unconfirmed change cannot confirm independently.\n\n\
                             **Inputs remain locked.** Retry with `\"replaces_unresolved_id\": \"{}\"` \
                             after resolving the parent.",
                            child.id
                        );
                        self.mark_unresolved(wallet, chain, &mut child, &msg)?;
                        if let Some(child_txid) = &child.txid {
                            newly_unresolved_txids.insert(child_txid.clone());
                        }
                        changed = true;
                        updated += 1;
                    }
                }
            }
        }

        Ok(updated)
    }

    /// Restore `Superseded` siblings that shared an input with a demoted
    /// shallow-confirmed transfer (and any descendants superseded only because
    /// of them) back to `Sent`, unless another still-`Confirmed` transfer still
    /// spends one of their inputs.
    fn restore_superseded_siblings(
        &self,
        wallet: &str,
        chain: &str,
        demoted: &StagedBitcoinTransfer,
        superseded_txids: &mut HashSet<String>,
    ) -> Result<Vec<String>, String> {
        let demoted_inputs: HashSet<(String, u32)> = demoted
            .inputs
            .iter()
            .map(|inp| (inp.txid.clone(), inp.vout))
            .collect();
        let all_sent = self
            .outbox
            .list_entries(wallet, chain, BitcoinOutboxState::Sent)
            .map_err(|e| e.to_string())?;
        let still_confirmed_inputs: HashSet<(String, u32)> = all_sent
            .iter()
            .filter(|e| e.id != demoted.id && e.status == BitcoinTxStatus::Confirmed)
            .flat_map(|e| e.inputs.iter().map(|i| (i.txid.clone(), i.vout)))
            .collect();

        let mut restored_ids: Vec<String> = Vec::new();
        let mut restored_id_set: HashSet<String> = HashSet::new();
        let mut restored_txids: HashSet<String> = HashSet::new();

        for mut other in all_sent.clone() {
            if other.id == demoted.id || other.status != BitcoinTxStatus::Superseded {
                continue;
            }
            let shares_demoted = other
                .inputs
                .iter()
                .any(|inp| demoted_inputs.contains(&(inp.txid.clone(), inp.vout)));
            let shares_still_confirmed = other
                .inputs
                .iter()
                .any(|inp| still_confirmed_inputs.contains(&(inp.txid.clone(), inp.vout)));
            if shares_demoted && !shares_still_confirmed {
                other.status = BitcoinTxStatus::Sent;
                other.error = None;
                self.outbox
                    .save(BitcoinOutboxState::Sent, &other, None)
                    .map_err(|e| e.to_string())?;
                if let Some(other_txid) = &other.txid {
                    superseded_txids.remove(other_txid);
                    restored_txids.insert(other_txid.clone());
                }
                restored_id_set.insert(other.id.clone());
                restored_ids.push(other.id);
            }
        }

        // Fixed-point restore of Superseded descendants whose parent was restored.
        let mut changed = !restored_txids.is_empty();
        while changed {
            changed = false;
            for mut other in all_sent.clone() {
                if other.status != BitcoinTxStatus::Superseded
                    || restored_id_set.contains(&other.id)
                {
                    continue;
                }
                let shares_still_confirmed = other
                    .inputs
                    .iter()
                    .any(|inp| still_confirmed_inputs.contains(&(inp.txid.clone(), inp.vout)));
                let has_restored_parent = other
                    .parent_txids
                    .iter()
                    .any(|p| restored_txids.contains(p));
                let has_superseded_parent = other
                    .parent_txids
                    .iter()
                    .any(|p| superseded_txids.contains(p));
                if has_restored_parent && !shares_still_confirmed && !has_superseded_parent {
                    other.status = BitcoinTxStatus::Sent;
                    other.error = None;
                    self.outbox
                        .save(BitcoinOutboxState::Sent, &other, None)
                        .map_err(|e| e.to_string())?;
                    if let Some(other_txid) = &other.txid {
                        superseded_txids.remove(other_txid);
                        restored_txids.insert(other_txid.clone());
                    }
                    restored_id_set.insert(other.id.clone());
                    restored_ids.push(other.id);
                    changed = true;
                }
            }
        }

        Ok(restored_ids)
    }

    fn supersede_conflicting_sent_entries(
        &self,
        wallet: &str,
        chain: &str,
        confirmed_inputs: &HashSet<(String, u32)>,
        exclude_id: Option<&str>,
        reason: &str,
        superseded_txids: &mut HashSet<String>,
    ) -> usize {
        let Ok(all_sent) = self
            .outbox
            .list_entries(wallet, chain, BitcoinOutboxState::Sent)
        else {
            return 0;
        };
        let mut count = 0usize;
        for mut other in all_sent {
            if exclude_id.is_some_and(|id| other.id == id)
                || matches!(
                    other.status,
                    BitcoinTxStatus::Confirmed | BitcoinTxStatus::Superseded
                )
            {
                continue;
            }
            if other
                .inputs
                .iter()
                .any(|inp| confirmed_inputs.contains(&(inp.txid.clone(), inp.vout)))
            {
                other.status = BitcoinTxStatus::Superseded;
                other.error = Some(reason.to_owned());
                let _ = self.outbox.remove_unresolved(wallet, chain, &other.id);
                let _ = self.outbox.save(BitcoinOutboxState::Sent, &other, None);
                if let Some(other_txid) = &other.txid {
                    superseded_txids.insert(other_txid.clone());
                }
                count += 1;
            }
        }
        count
    }

    fn mark_unresolved(
        &self,
        wallet: &str,
        chain: &str,
        entry: &mut StagedBitcoinTransfer,
        reason_md: &str,
    ) -> Result<(), String> {
        let md = format!(
            "# Unresolved Bitcoin Transaction `{}`\n\n{reason_md}\n",
            entry.id
        );
        self.outbox
            .write_unresolved(wallet, chain, &entry.id, &md)
            .map_err(|e| e.to_string())?;
        entry.status = BitcoinTxStatus::Unresolved;
        entry.error = Some(reason_md.to_owned());
        self.outbox
            .save(BitcoinOutboxState::Sent, entry, None)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}
