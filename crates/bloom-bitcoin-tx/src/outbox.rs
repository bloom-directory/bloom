use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::types::{
    BROADCAST_ATTEMPTED_FILE, BitcoinReceipt, BitcoinTxStatus, INTENT_FILE, PLAN_FILE,
    RECEIPT_FILE, STATUS_FILE, StagedBitcoinTransfer, TX_HASH_FILE, UNRESOLVED_FILE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinOutboxState {
    Pending,
    Sent,
    Failed,
}

impl BitcoinOutboxState {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "sent" => Some(Self::Sent),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Confirmation depth after which a confirmed transaction is considered final:
/// its spent inputs are released from `locked_outpoints` and the reconciler
/// stops re-checking Esplora for reorgs.
pub const FINAL_CONFIRMATIONS: u64 = 6;

#[derive(Debug, Error)]
pub enum OutboxError {
    #[error("Bitcoin outbox entry '{0}' not found")]
    NotFound(String),
    #[error("corrupt Bitcoin outbox entry '{state}/{id}' at {path}: {detail}")]
    CorruptEntry {
        state: &'static str,
        id: String,
        path: PathBuf,
        detail: String,
    },
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate that a Bitcoin outbox entry ID has the canonical `btc-...` form
/// with no path traversal characters.
pub fn validate_entry_id(id: &str) -> Result<(), String> {
    if !id.starts_with("btc-")
        || id.len() > 64
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!("invalid Bitcoin outbox entry id '{id}'"));
    }
    Ok(())
}

/// Durable on-disk Bitcoin outbox: `<root>/<wallet>/<chain>/{pending,sent,failed}/<id>/`.
#[derive(Debug, Clone)]
pub struct BitcoinOutbox {
    root: PathBuf,
}

impl BitcoinOutbox {
    pub fn new(root: PathBuf) -> Result<Self, OutboxError> {
        fs::create_dir_all(&root).map_err(|source| OutboxError::Io {
            path: root.clone(),
            source,
        })?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn entry_dir(
        &self,
        wallet: &str,
        chain: &str,
        state: BitcoinOutboxState,
        id: &str,
    ) -> PathBuf {
        self.root
            .join(wallet)
            .join(chain)
            .join(state.dir_name())
            .join(id)
    }

    fn fsync_dir(dir: &Path) {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }

    fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), OutboxError> {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| OutboxError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("entry");
        let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
        let mut file = fs::File::create(&tmp).map_err(|source| OutboxError::Io {
            path: tmp.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| OutboxError::Io {
            path: tmp.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| OutboxError::Io {
            path: tmp.clone(),
            source,
        })?;
        drop(file);
        fs::rename(&tmp, path).map_err(|source| OutboxError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if let Some(parent) = path.parent() {
            Self::fsync_dir(parent);
        }
        Ok(())
    }

    fn write_entry_files(
        dir: &Path,
        staged: &StagedBitcoinTransfer,
        plan_md: Option<&str>,
    ) -> Result<(), OutboxError> {
        let status_bytes = serde_json::to_vec_pretty(staged)?;
        Self::write_atomic(&dir.join(STATUS_FILE), &status_bytes)?;
        let mut intent_json = serde_json::json!({
            "to": staged.to,
            "amount_sats": staged.amount_sats,
            "fee_sats": staged.fee_sats,
            "fee_rate_sat_vb": staged.fee_rate_sat_vb,
            "replaces_unresolved_id": staged.replaces_unresolved_id,
        });
        if let Some(ref txid) = staged.txid {
            if staged.error.is_none() {
                intent_json["tx_hash"] = serde_json::Value::String(txid.clone());
                Self::write_atomic(&dir.join(TX_HASH_FILE), format!("{txid}\n").as_bytes())?;
                let _ = fs::remove_file(dir.join(BROADCAST_ATTEMPTED_FILE));
            } else {
                let marker = serde_json::json!({
                    "txid": txid,
                    "error": staged.error,
                });
                Self::write_atomic(
                    &dir.join(BROADCAST_ATTEMPTED_FILE),
                    &serde_json::to_vec_pretty(&marker)?,
                )?;
            }
        }
        Self::write_atomic(
            &dir.join(INTENT_FILE),
            &serde_json::to_vec_pretty(&intent_json)?,
        )?;
        if let Some(md) = plan_md {
            Self::write_atomic(&dir.join(PLAN_FILE), md.as_bytes())?;
        }
        Ok(())
    }

    pub fn save(
        &self,
        state: BitcoinOutboxState,
        staged: &StagedBitcoinTransfer,
        plan_md: Option<&str>,
    ) -> Result<PathBuf, OutboxError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

        let dir = self.entry_dir(&staged.wallet, &staged.chain, state, &staged.id);
        if dir.exists() {
            Self::write_entry_files(&dir, staged, plan_md)?;
            return Ok(dir);
        }

        // Build new entries in a hidden sibling directory and rename into place
        // atomically so a crash or full disk never leaves a half-written entry
        // that triggers `CorruptEntry` on subsequent scans.
        let parent = dir
            .parent()
            .expect("outbox entry dir always has a state parent");
        fs::create_dir_all(parent).map_err(|source| OutboxError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let seq = TMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_dir = parent.join(format!(".{}.{pid}.{seq}.tmp", staged.id));
        fs::create_dir_all(&tmp_dir).map_err(|source| OutboxError::Io {
            path: tmp_dir.clone(),
            source,
        })?;
        if let Err(err) = Self::write_entry_files(&tmp_dir, staged, plan_md) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }
        Self::fsync_dir(&tmp_dir);
        if let Err(source) = fs::rename(&tmp_dir, &dir) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(OutboxError::Io { path: dir, source });
        }
        Self::fsync_dir(parent);
        Ok(dir)
    }

    pub fn load(
        &self,
        wallet: &str,
        chain: &str,
        state: BitcoinOutboxState,
        id: &str,
    ) -> Result<StagedBitcoinTransfer, OutboxError> {
        let path = self.entry_dir(wallet, chain, state, id).join(STATUS_FILE);
        if !path.exists() {
            return Err(OutboxError::NotFound(id.to_owned()));
        }
        let bytes = fs::read(&path).map_err(|source| OutboxError::Io { path, source })?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn transition(
        &self,
        wallet: &str,
        chain: &str,
        from: BitcoinOutboxState,
        to: BitcoinOutboxState,
        staged: &StagedBitcoinTransfer,
    ) -> Result<PathBuf, OutboxError> {
        let src = self.entry_dir(wallet, chain, from, &staged.id);
        let dst = self.entry_dir(wallet, chain, to, &staged.id);
        if src == dst || !src.exists() {
            return self.save(to, staged, None);
        }
        // Persist updated status/tx_hash in `src` BEFORE renaming so a crash
        // mid-transition never leaves `sent/<id>` with status `pending`.
        self.save(from, staged, None)?;
        if from == BitcoinOutboxState::Pending && to != BitcoinOutboxState::Pending {
            let _ = fs::remove_file(src.join(crate::types::APPROVAL_CHALLENGE_FILE));
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|source| OutboxError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::rename(&src, &dst).map_err(|source| OutboxError::Io {
            path: dst.clone(),
            source,
        })?;
        if let Some(parent) = dst.parent() {
            Self::fsync_dir(parent);
        }
        Ok(dst)
    }

    /// Expire unapproved `pending/` entries older than `ttl_ms`, moving them
    /// to `failed/` (preserving audit trail and `outbox/latest`) and releasing
    /// their locked UTXOs. Entries with a live approval ceremony are skipped.
    pub fn sweep_expired(
        &self,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Vec<StagedBitcoinTransfer>, OutboxError> {
        self.sweep_expired_filtered(None, now_ms, ttl_ms)
    }

    /// Expire stale unapproved `pending/` entries for a single `chain`, so each
    /// per-chain engine can sweep under its own lock without racing other chains.
    pub fn sweep_expired_for_chain(
        &self,
        chain: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Vec<StagedBitcoinTransfer>, OutboxError> {
        self.sweep_expired_filtered(Some(chain), now_ms, ttl_ms)
    }

    fn sweep_expired_filtered(
        &self,
        only_chain: Option<&str>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Vec<StagedBitcoinTransfer>, OutboxError> {
        let mut swept = Vec::new();
        for (wallet, chain) in self.list_wallets_and_chains()? {
            if only_chain.is_some_and(|target| target != chain) {
                continue;
            }
            for mut entry in self.list_entries(&wallet, &chain, BitcoinOutboxState::Pending)? {
                let has_live_approval = entry.approval_id.is_some()
                    && entry.approval_expires_at_ms.is_some_and(|exp| now_ms < exp);
                if has_live_approval {
                    continue;
                }
                if now_ms.saturating_sub(entry.created_at_ms) >= ttl_ms {
                    entry.status = crate::types::BitcoinTxStatus::Expired;
                    entry.error = Some("expired before confirmation".to_owned());
                    if self
                        .transition(
                            &wallet,
                            &chain,
                            BitcoinOutboxState::Pending,
                            BitcoinOutboxState::Failed,
                            &entry,
                        )
                        .is_ok()
                    {
                        swept.push(entry);
                    }
                }
            }
        }
        Ok(swept)
    }

    pub fn list_ids(
        &self,
        wallet: &str,
        chain: &str,
        state: BitcoinOutboxState,
    ) -> Result<Vec<String>, OutboxError> {
        let dir = self.root.join(wallet).join(chain).join(state.dir_name());
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|source| OutboxError::Io {
            path: dir.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| OutboxError::Io {
                path: dir.clone(),
                source,
            })?;
            if entry.file_type().is_ok_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
            {
                ids.push(name.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn list_entries(
        &self,
        wallet: &str,
        chain: &str,
        state: BitcoinOutboxState,
    ) -> Result<Vec<StagedBitcoinTransfer>, OutboxError> {
        let mut out = Vec::new();
        for id in self.list_ids(wallet, chain, state)? {
            match self.load(wallet, chain, state, &id) {
                Ok(entry) => out.push(entry),
                Err(err) => {
                    if matches!(
                        state,
                        BitcoinOutboxState::Pending | BitcoinOutboxState::Sent
                    ) {
                        let entry_dir = self.entry_dir(wallet, chain, state, &id);
                        if !entry_dir.exists() {
                            continue;
                        }
                        return Err(OutboxError::CorruptEntry {
                            state: state.dir_name(),
                            id,
                            path: entry_dir.join(STATUS_FILE),
                            detail: err.to_string(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    /// Return all `(wallet, chain)` pairs that have a `sent/` directory.
    pub fn list_wallets_and_chains(&self) -> Result<Vec<(String, String)>, OutboxError> {
        let mut out = Vec::new();
        if !self.root.exists() {
            return Ok(out);
        }
        for wallet_entry in fs::read_dir(&self.root).map_err(|source| OutboxError::Io {
            path: self.root.clone(),
            source,
        })? {
            let Ok(wallet_entry) = wallet_entry else {
                continue;
            };
            if !wallet_entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let Some(wallet) = wallet_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(chains) = fs::read_dir(wallet_entry.path()) else {
                continue;
            };
            for chain_entry in chains.flatten() {
                if chain_entry.file_type().is_ok_and(|ft| ft.is_dir())
                    && let Some(chain) = chain_entry.file_name().to_str().map(str::to_owned)
                {
                    out.push((wallet.clone(), chain));
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Collect all locked outpoints `(txid, vout)` for `(wallet, chain)`.
    ///
    /// Inputs of `Pending`, unconfirmed `Sent`, and `Unresolved` transfers all
    /// remain locked! An evicted (`Unresolved`) transaction can still confirm
    /// later, so its inputs stay locked until explicitly replaced via
    /// `replaces_unresolved_id` (which passes its ID as `exclude_unresolved_id`).
    pub fn locked_outpoints(
        &self,
        wallet: &str,
        chain: &str,
        exclude_unresolved_ids: &HashSet<String>,
    ) -> Result<HashSet<(String, u32)>, OutboxError> {
        let mut locked = HashSet::new();
        for entry in self.list_entries(wallet, chain, BitcoinOutboxState::Pending)? {
            for inp in &entry.inputs {
                locked.insert((inp.txid.clone(), inp.vout));
            }
        }
        let sent_entries = self.list_entries(wallet, chain, BitcoinOutboxState::Sent)?;

        // Collect inputs spent by finally confirmed entries (>= FINAL_CONFIRMATIONS).
        // Shallow-confirmed winners (< FINAL_CONFIRMATIONS) can still reorg, so
        // neither they nor the Superseded siblings they displaced may unlock yet.
        let mut final_confirmed_ids: HashSet<String> = HashSet::new();
        let mut final_confirmed_inputs: HashSet<(String, u32)> = HashSet::new();
        for entry in &sent_entries {
            if entry.status == BitcoinTxStatus::Confirmed {
                let is_final = matches!(
                    self.read_receipt(wallet, chain, &entry.id),
                    Ok(Some(receipt)) if receipt.confirmations >= FINAL_CONFIRMATIONS
                );
                if is_final {
                    final_confirmed_ids.insert(entry.id.clone());
                    for inp in &entry.inputs {
                        final_confirmed_inputs.insert((inp.txid.clone(), inp.vout));
                    }
                }
            }
        }

        // Identify Superseded entries whose confirming winner is final (or that
        // descend from one). Only those may safely release their unique inputs.
        let mut finally_superseded_ids: HashSet<String> = HashSet::new();
        let mut finally_superseded_txids: HashSet<String> = HashSet::new();
        let mut changed = true;
        while changed {
            changed = false;
            for entry in &sent_entries {
                if entry.status != BitcoinTxStatus::Superseded
                    || finally_superseded_ids.contains(&entry.id)
                {
                    continue;
                }
                let displaced_by_final = entry
                    .inputs
                    .iter()
                    .any(|inp| final_confirmed_inputs.contains(&(inp.txid.clone(), inp.vout)))
                    || entry
                        .parent_txids
                        .iter()
                        .any(|parent| finally_superseded_txids.contains(parent));
                if displaced_by_final {
                    finally_superseded_ids.insert(entry.id.clone());
                    if let Some(txid) = &entry.txid {
                        finally_superseded_txids.insert(txid.clone());
                    }
                    changed = true;
                }
            }
        }

        for entry in &sent_entries {
            if final_confirmed_ids.contains(&entry.id) || finally_superseded_ids.contains(&entry.id)
            {
                continue;
            }
            if entry.status == BitcoinTxStatus::Unresolved
                && exclude_unresolved_ids.contains(&entry.id)
            {
                continue;
            }
            for inp in &entry.inputs {
                locked.insert((inp.txid.clone(), inp.vout));
            }
        }
        Ok(locked)
    }

    /// Map our own unconfirmed sent change outpoints `(txid, change_vout)` ->
    /// `ancestor_depth` so subsequent sends can spend our own change up to
    /// depth 25 without waiting for a block.
    ///
    /// Excludes `Unresolved` / `Failed` parents so we never spend change from
    /// an evicted transaction.
    pub fn own_unconfirmed_change_outpoints(
        &self,
        wallet: &str,
        chain: &str,
    ) -> Result<HashMap<(String, u32), u32>, OutboxError> {
        let mut map = HashMap::new();
        for entry in self.list_entries(wallet, chain, BitcoinOutboxState::Sent)? {
            if entry.status != BitcoinTxStatus::Sent {
                continue;
            }
            if let (Some(txid), Some(vout)) = (&entry.txid, entry.change_vout)
                && entry.change_sats > 0
            {
                map.insert((txid.clone(), vout), entry.ancestor_depth);
            }
        }
        Ok(map)
    }

    pub fn write_receipt(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        receipt: &BitcoinReceipt,
    ) -> Result<(), OutboxError> {
        let path = self
            .entry_dir(wallet, chain, BitcoinOutboxState::Sent, id)
            .join(RECEIPT_FILE);
        Self::write_atomic(&path, &serde_json::to_vec_pretty(receipt)?)
    }

    pub fn read_receipt(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<Option<BitcoinReceipt>, OutboxError> {
        let path = self
            .entry_dir(wallet, chain, BitcoinOutboxState::Sent, id)
            .join(RECEIPT_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|source| OutboxError::Io { path, source })?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub fn remove_receipt(&self, wallet: &str, chain: &str, id: &str) -> Result<(), OutboxError> {
        let path = self
            .entry_dir(wallet, chain, BitcoinOutboxState::Sent, id)
            .join(RECEIPT_FILE);
        if path.exists() {
            fs::remove_file(&path).map_err(|source| OutboxError::Io { path, source })?;
        }
        Ok(())
    }

    pub fn write_unresolved(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
        markdown: &str,
    ) -> Result<(), OutboxError> {
        let path = self
            .entry_dir(wallet, chain, BitcoinOutboxState::Sent, id)
            .join(UNRESOLVED_FILE);
        Self::write_atomic(&path, markdown.as_bytes())
    }

    pub fn remove_unresolved(
        &self,
        wallet: &str,
        chain: &str,
        id: &str,
    ) -> Result<(), OutboxError> {
        let path = self
            .entry_dir(wallet, chain, BitcoinOutboxState::Sent, id)
            .join(UNRESOLVED_FILE);
        if path.exists() {
            fs::remove_file(&path).map_err(|source| OutboxError::Io { path, source })?;
        }
        Ok(())
    }
}
