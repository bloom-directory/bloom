use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsploraTxStatus {
    pub confirmed: bool,
    #[serde(default)]
    pub block_height: Option<u64>,
    #[serde(default)]
    pub block_hash: Option<String>,
    #[serde(default)]
    pub block_time: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsploraUtxo {
    pub txid: String,
    pub vout: u32,
    pub status: EsploraTxStatus,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeEstimates {
    /// Target 1–2 blocks, floored at 2 sat/vB to prevent low-fee stuck sends.
    pub fast_sat_vb: u64,
    /// Target ~6 blocks, floored at 1 sat/vB.
    pub medium_sat_vb: u64,
    /// Target ~12 blocks, floored at 1 sat/vB.
    pub slow_sat_vb: u64,
}

impl FeeEstimates {
    pub fn from_esplora_map(map: &BTreeMap<String, f64>) -> Self {
        let pick = |targets: &[&str], fallback: u64| -> u64 {
            for target in targets {
                if let Some(&rate) = map.get(*target)
                    && rate.is_finite()
                    && rate > 0.0
                {
                    return rate.ceil() as u64;
                }
            }
            fallback
        };
        let slow_sat_vb = pick(&["12", "10", "6", "3", "2", "1"], 1).max(1);
        let medium_sat_vb = pick(&["6", "5", "4", "3", "2", "1"], slow_sat_vb).max(slow_sat_vb);
        let fast_sat_vb = pick(&["2", "1", "3", "6"], medium_sat_vb)
            .max(medium_sat_vb)
            .max(2);
        Self {
            fast_sat_vb,
            medium_sat_vb,
            slow_sat_vb,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinChainStatus {
    pub chain: String,
    pub genesis_hash: String,
    pub tip_height: u64,
    pub fast_fee_sat_vb: u64,
    pub medium_fee_sat_vb: u64,
    pub slow_fee_sat_vb: u64,
    pub endpoint_count: usize,
}
