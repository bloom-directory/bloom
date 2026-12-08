use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bloom_bitcoin::BitcoinClient;

use crate::outbox::{BitcoinOutbox, BitcoinOutboxState};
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
        let mut updated = 0usize;

        for mut entry in entries.clone() {
            if matches!(
                entry.status,
                BitcoinTxStatus::Confirmed | BitcoinTxStatus::Superseded
            ) {
                continue;
            }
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
                    // If this confirmed transaction replaced an earlier
                    // unresolved entry, mark that entry Superseded so its
                    // unused inputs are released.
                    if let Some(ref replaced_id) = entry.replaces_unresolved_id
                        && let Ok(mut orig) =
                            self.outbox
                                .load(wallet, chain, BitcoinOutboxState::Sent, replaced_id)
                        && orig.status == BitcoinTxStatus::Unresolved
                    {
                        orig.status = BitcoinTxStatus::Superseded;
                        orig.error = Some(format!(
                            "Superseded by confirmed replacement {} ({txid})",
                            entry.id
                        ));
                        let _ = self.outbox.remove_unresolved(wallet, chain, &orig.id);
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &orig, None);
                    }
                    self.client.invalidate_address_cache(&entry.sender_address);
                    updated += 1;
                }
                Ok(Some(_unconfirmed)) => {
                    if was_unresolved {
                        newly_unresolved_txids.insert(txid);
                    } else if entry.error.is_some() {
                        entry.error = None;
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &entry, None);
                        updated += 1;
                    }
                }
                Ok(None) => {
                    if was_unresolved {
                        newly_unresolved_txids.insert(txid);
                        continue;
                    }
                    let broadcast_at = entry.broadcast_at_ms.unwrap_or(entry.created_at_ms);
                    // If the initial broadcast failed/timed out and we are
                    // still inside the grace period, attempt one rebroadcast
                    // of the persisted signed bytes.
                    if entry.error.is_some()
                        && now_ms.saturating_sub(broadcast_at) < self.eviction_grace_ms
                        && let Some(ref signed_hex) = entry.signed_tx_hex
                        && self.client.broadcast_tx(signed_hex).await.is_ok()
                    {
                        entry.error = None;
                        let _ = self.outbox.save(BitcoinOutboxState::Sent, &entry, None);
                        self.client.invalidate_address_cache(&entry.sender_address);
                        updated += 1;
                        continue;
                    }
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
