use bloom_broker_api::{Digest32, KeyRef};
use serde::{Deserialize, Serialize};

pub const INTENT_FILE: &str = "intent.json";
pub const STATUS_FILE: &str = "status.json";
pub const PLAN_FILE: &str = "plan.md";
pub const RECEIPT_FILE: &str = "receipt.json";
pub const UNRESOLVED_FILE: &str = "unresolved.md";
pub const APPROVAL_CHALLENGE_FILE: &str = "approval_challenge.json";
pub const TX_HASH_FILE: &str = "tx_hash";
pub const BROADCAST_ATTEMPTED_FILE: &str = "broadcast_attempted.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinAmount {
    All,
    Sats(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinFeeRate {
    Fast,
    Medium,
    Slow,
    SatPerVb(u64),
}

/// User/agent intent written to `outbox/new.tx` or `outbox/send.tx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinTransferIntent {
    pub to: String,
    pub amount: String,
    #[serde(default)]
    pub fee_rate: Option<String>,
    /// Optional ID of an `unresolved.md` transfer being replaced. When set, the
    /// retry must reuse at least one of that transfer's locked inputs so both
    /// transactions cannot confirm.
    #[serde(default)]
    pub replaces_unresolved_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BitcoinOutpoint {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitcoinTxStatus {
    Pending,
    Sent,
    Confirmed,
    Unresolved,
    Superseded,
    Cancelled,
    Expired,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBalanceBreakdown {
    pub confirmed_sats: u64,
    pub unconfirmed_incoming_sats: u64,
    pub unconfirmed_change_sats: u64,
    pub locked_sats: u64,
    pub spendable_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinReceipt {
    pub txid: String,
    pub to: String,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub block_time: Option<u64>,
    pub confirmations: u64,
}

/// Durable staged / sent transfer record persisted inside `.bitcoin-outbox/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedBitcoinTransfer {
    pub id: String,
    pub wallet: String,
    pub chain: String,
    pub sender_address: String,
    pub sender_compressed_pubkey_hex: String,
    pub account_key_ref: KeyRef,
    pub to: String,
    pub amount_sats: u64,
    pub change_sats: u64,
    pub change_vout: Option<u32>,
    pub fee_sats: u64,
    pub fee_rate_sat_vb: u64,
    pub estimated_vbytes: u64,
    pub inputs: Vec<BitcoinOutpoint>,
    pub unsigned_tx_hex: String,
    pub prev_txs_hex: Vec<String>,
    /// Single-SHA256 of each input's BIP-143 sighash preimage (hex, 32 bytes each).
    /// The BIP-143 double-SHA256 sighash for input `i` is `SHA256(preimage_sha256s[i])`.
    pub preimage_sha256s_hex: Vec<String>,
    pub genesis_hash: String,
    pub ancestor_depth: u32,
    pub parent_txids: Vec<String>,
    pub remaining_utxos: usize,
    pub replaces_unresolved_id: Option<String>,
    pub status: BitcoinTxStatus,
    pub txid: Option<String>,
    pub signed_tx_hex: Option<String>,
    pub approval_id: Option<Digest32>,
    #[serde(default)]
    pub approval_ceremony_url: Option<String>,
    #[serde(default)]
    pub approval_issued_at_ms: Option<u64>,
    #[serde(default)]
    pub approval_expires_at_ms: Option<u64>,
    #[serde(default)]
    pub approval_attempt: u32,
    pub created_at_ms: u64,
    pub broadcast_at_ms: Option<u64>,
    pub error: Option<String>,
}
