use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use bloom_proto::BitcoinSpec;
use parking_lot::RwLock;
use reqwest::StatusCode;

use crate::error::BitcoinError;
use crate::types::{BitcoinChainStatus, EsploraTxStatus, EsploraUtxo, FeeEstimates};

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(20);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct Cached<T> {
    value: T,
    fetched_at: Instant,
}

impl<T: Clone> Cached<T> {
    fn get_if_fresh(&self, ttl: Duration) -> Option<T> {
        if self.fetched_at.elapsed() < ttl {
            Some(self.value.clone())
        } else {
            None
        }
    }
}

#[derive(Default)]
struct ClientCache {
    verified_endpoints: HashSet<String>,
    observed_genesis: Option<String>,
    tip_height: Option<Cached<u64>>,
    fee_estimates: Option<Cached<FeeEstimates>>,
    address_utxos: HashMap<String, Cached<Vec<EsploraUtxo>>>,
    raw_txs: HashMap<String, String>,
}

/// Esplora HTTP client for a single configured Bitcoin network.
pub struct BitcoinClient {
    spec: BitcoinSpec,
    http: reqwest::Client,
    cache_ttl: Duration,
    cache: RwLock<ClientCache>,
}

impl BitcoinClient {
    pub fn new(spec: BitcoinSpec) -> Result<Self, BitcoinError> {
        if spec.endpoints.is_empty() {
            return Err(BitcoinError::NoEndpoints(spec.name));
        }
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent("bloom-bitcoin/0.5")
            .build()
            .map_err(|e| BitcoinError::AllEndpointsFailed {
                operation: "init_http",
                last_error: e.to_string(),
            })?;
        Ok(Self {
            spec,
            http,
            cache_ttl: DEFAULT_CACHE_TTL,
            cache: RwLock::new(ClientCache::default()),
        })
    }

    pub fn chain_name(&self) -> &str {
        &self.spec.name
    }

    pub fn expected_genesis_hex(&self) -> Option<&str> {
        self.spec.expected_genesis_hex.as_deref()
    }

    pub fn invalidate_address_cache(&self, address: &str) {
        self.cache.write().address_utxos.remove(address);
    }

    fn endpoint_urls(&self) -> Vec<String> {
        self.spec
            .endpoints
            .iter()
            .map(|e| e.url.trim_end_matches('/').to_owned())
            .collect()
    }

    fn required_genesis_pin(&self) -> Result<String, BitcoinError> {
        let Some(pin) = self.spec.expected_genesis_hex.as_deref().map(str::trim) else {
            return Err(BitcoinError::MissingGenesisPin(self.spec.name.clone()));
        };
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BitcoinError::MissingGenesisPin(self.spec.name.clone()));
        }
        Ok(pin.to_ascii_lowercase())
    }

    async fn verify_endpoint_genesis(
        &self,
        base_url: &str,
        force_live: bool,
    ) -> Result<String, BitcoinError> {
        let expected_norm = self.required_genesis_pin()?;
        if !force_live
            && self.cache.read().verified_endpoints.contains(base_url)
            && let Some(genesis) = self.cache.read().observed_genesis.clone()
            && genesis == expected_norm
        {
            return Ok(genesis);
        }
        let url = format!("{base_url}/block-height/0");
        let resp =
            self.http
                .get(&url)
                .send()
                .await
                .map_err(|e| BitcoinError::AllEndpointsFailed {
                    operation: "genesis",
                    last_error: e.to_string(),
                })?;
        if !resp.status().is_success() {
            return Err(BitcoinError::AllEndpointsFailed {
                operation: "genesis",
                last_error: format!("HTTP {}", resp.status()),
            });
        }
        let actual = resp
            .text()
            .await
            .map_err(|e| BitcoinError::AllEndpointsFailed {
                operation: "genesis",
                last_error: e.to_string(),
            })?
            .trim()
            .to_ascii_lowercase();
        if actual.len() != 64 || !actual.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BitcoinError::MalformedResponse {
                operation: "genesis",
                detail: format!("invalid genesis hash '{actual}'"),
            });
        }
        if actual != expected_norm {
            return Err(BitcoinError::GenesisMismatch {
                endpoint: base_url.to_owned(),
                expected: expected_norm,
                actual,
            });
        }
        let mut cache = self.cache.write();
        cache.verified_endpoints.insert(base_url.to_owned());
        cache.observed_genesis = Some(actual.clone());
        Ok(actual)
    }

    async fn get_text(
        &self,
        operation: &'static str,
        path: &str,
    ) -> Result<(StatusCode, String), BitcoinError> {
        let mut last_error = String::from("no endpoints tried");
        for base in self.endpoint_urls() {
            if let Err(err) = self.verify_endpoint_genesis(&base, false).await {
                if matches!(
                    err,
                    BitcoinError::GenesisMismatch { .. } | BitcoinError::MissingGenesisPin(_)
                ) {
                    return Err(err);
                }
                last_error = err.to_string();
                continue;
            }
            let url = format!("{base}{path}");
            match self.http.get(&url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() || status == StatusCode::NOT_FOUND {
                        match resp.text().await {
                            Ok(body) => return Ok((status, body)),
                            Err(e) => last_error = e.to_string(),
                        }
                    } else {
                        last_error = format!("HTTP {status} from {base}");
                    }
                }
                Err(e) => last_error = e.to_string(),
            }
        }
        Err(BitcoinError::AllEndpointsFailed {
            operation,
            last_error,
        })
    }

    pub async fn genesis_hash(&self) -> Result<String, BitcoinError> {
        self.genesis_hash_inner(false).await
    }

    /// Re-verify live endpoint genesis against the required pin without
    /// relying on the cached endpoint verification set.
    pub async fn verify_genesis_live(&self) -> Result<String, BitcoinError> {
        self.genesis_hash_inner(true).await
    }

    async fn genesis_hash_inner(&self, force_live: bool) -> Result<String, BitcoinError> {
        let mut last_error = String::from("no endpoints tried");
        for base in self.endpoint_urls() {
            match self.verify_endpoint_genesis(&base, force_live).await {
                Ok(hash) => return Ok(hash),
                Err(
                    err @ (BitcoinError::GenesisMismatch { .. }
                    | BitcoinError::MissingGenesisPin(_)),
                ) => return Err(err),
                Err(err) => last_error = err.to_string(),
            }
        }
        Err(BitcoinError::AllEndpointsFailed {
            operation: "genesis",
            last_error,
        })
    }

    pub async fn tip_height(&self) -> Result<u64, BitcoinError> {
        if let Some(cached) = self
            .cache
            .read()
            .tip_height
            .as_ref()
            .and_then(|c| c.get_if_fresh(self.cache_ttl))
        {
            return Ok(cached);
        }
        let (status, body) = self.get_text("tip_height", "/blocks/tip/height").await?;
        if status != StatusCode::OK {
            return Err(BitcoinError::MalformedResponse {
                operation: "tip_height",
                detail: format!("unexpected HTTP {status}"),
            });
        }
        let height: u64 = body
            .trim()
            .parse()
            .map_err(|e| BitcoinError::MalformedResponse {
                operation: "tip_height",
                detail: format!("{e}: '{body}'"),
            })?;
        self.cache.write().tip_height = Some(Cached {
            value: height,
            fetched_at: Instant::now(),
        });
        Ok(height)
    }

    pub async fn fee_estimates(&self) -> Result<FeeEstimates, BitcoinError> {
        if let Some(cached) = self
            .cache
            .read()
            .fee_estimates
            .as_ref()
            .and_then(|c| c.get_if_fresh(self.cache_ttl))
        {
            return Ok(cached);
        }
        let (status, body) = self.get_text("fee_estimates", "/fee-estimates").await?;
        if status != StatusCode::OK {
            return Err(BitcoinError::MalformedResponse {
                operation: "fee_estimates",
                detail: format!("unexpected HTTP {status}"),
            });
        }
        let raw: BTreeMap<String, f64> =
            serde_json::from_str(&body).map_err(|e| BitcoinError::MalformedResponse {
                operation: "fee_estimates",
                detail: e.to_string(),
            })?;
        let estimates = FeeEstimates::from_esplora_map(&raw);
        self.cache.write().fee_estimates = Some(Cached {
            value: estimates.clone(),
            fetched_at: Instant::now(),
        });
        Ok(estimates)
    }

    pub async fn address_utxos(&self, address: &str) -> Result<Vec<EsploraUtxo>, BitcoinError> {
        if let Some(cached) = self
            .cache
            .read()
            .address_utxos
            .get(address)
            .and_then(|c| c.get_if_fresh(self.cache_ttl))
        {
            return Ok(cached);
        }
        let path = format!("/address/{address}/utxo");
        let (status, body) = self.get_text("address_utxos", &path).await?;
        if status != StatusCode::OK {
            return Err(BitcoinError::MalformedResponse {
                operation: "address_utxos",
                detail: format!("unexpected HTTP {status}"),
            });
        }
        let utxos: Vec<EsploraUtxo> =
            serde_json::from_str(&body).map_err(|e| BitcoinError::MalformedResponse {
                operation: "address_utxos",
                detail: e.to_string(),
            })?;
        self.cache.write().address_utxos.insert(
            address.to_owned(),
            Cached {
                value: utxos.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(utxos)
    }

    /// Fetch raw consensus-serialized transaction hex (immutable once mined/seen, cached indefinitely).
    pub async fn raw_tx_hex(&self, txid: &str) -> Result<String, BitcoinError> {
        if let Some(cached) = self.cache.read().raw_txs.get(txid).cloned() {
            return Ok(cached);
        }
        let path = format!("/tx/{txid}/hex");
        let (status, body) = self.get_text("raw_tx_hex", &path).await?;
        if status != StatusCode::OK {
            return Err(BitcoinError::MalformedResponse {
                operation: "raw_tx_hex",
                detail: format!("tx {txid} returned HTTP {status}"),
            });
        }
        let hex_str = body.trim().to_owned();
        if hex_str.is_empty()
            || hex_str.len() % 2 != 0
            || !hex_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(BitcoinError::MalformedResponse {
                operation: "raw_tx_hex",
                detail: format!("invalid tx hex for {txid}"),
            });
        }
        self.cache
            .write()
            .raw_txs
            .insert(txid.to_owned(), hex_str.clone());
        Ok(hex_str)
    }

    /// Fetch transaction confirmation status via `GET /tx/<txid>`.
    ///
    /// Uses `/tx/<txid>` rather than `/tx/<txid>/status` because live Esplora
    /// hosts (mempool.space, blockstream.info) return `200 {"confirmed":false}`
    /// for unknown txids on `/status`, whereas `/tx/<txid>` returns `404` when
    /// a transaction is unknown or evicted from the mempool.
    pub async fn tx_status(&self, txid: &str) -> Result<Option<EsploraTxStatus>, BitcoinError> {
        #[derive(serde::Deserialize)]
        struct EsploraTxEnvelope {
            status: EsploraTxStatus,
        }
        let path = format!("/tx/{txid}");
        let (status, body) = self.get_text("tx_status", &path).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(BitcoinError::MalformedResponse {
                operation: "tx_status",
                detail: format!("tx {txid} returned HTTP {status}"),
            });
        }
        let parsed: EsploraTxEnvelope =
            serde_json::from_str(&body).map_err(|e| BitcoinError::MalformedResponse {
                operation: "tx_status",
                detail: e.to_string(),
            })?;
        Ok(Some(parsed.status))
    }

    /// Broadcast a signed raw transaction (hex) via `POST /tx`, returning the txid.
    pub async fn broadcast_tx(&self, raw_tx_hex: &str) -> Result<String, BitcoinError> {
        self.required_genesis_pin()?;
        let mut last_error = String::from("no endpoints tried");
        for base in self.endpoint_urls() {
            if let Err(err) = self.verify_endpoint_genesis(&base, true).await {
                if matches!(
                    err,
                    BitcoinError::GenesisMismatch { .. } | BitcoinError::MissingGenesisPin(_)
                ) {
                    return Err(err);
                }
                last_error = err.to_string();
                continue;
            }
            let url = format!("{base}/tx");
            match self
                .http
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "text/plain")
                .body(raw_tx_hex.to_owned())
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        let txid = body.trim().to_owned();
                        if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Ok(txid);
                        }
                        return Err(BitcoinError::MalformedResponse {
                            operation: "broadcast_tx",
                            detail: format!("unexpected broadcast response: '{txid}'"),
                        });
                    }
                    if status.is_client_error() {
                        return Err(BitcoinError::BroadcastRejected(format!(
                            "HTTP {status}: {}",
                            body.trim()
                        )));
                    }
                    last_error = format!("HTTP {status}: {}", body.trim());
                }
                Err(e) => last_error = e.to_string(),
            }
        }
        Err(BitcoinError::AllEndpointsFailed {
            operation: "broadcast_tx",
            last_error,
        })
    }

    pub async fn status(&self) -> Result<BitcoinChainStatus, BitcoinError> {
        let genesis_hash = self.genesis_hash().await?;
        let tip_height = self.tip_height().await?;
        let fees = self.fee_estimates().await?;
        Ok(BitcoinChainStatus {
            chain: self.spec.name.clone(),
            genesis_hash,
            tip_height,
            fast_fee_sat_vb: fees.fast_sat_vb,
            medium_fee_sat_vb: fees.medium_sat_vb,
            slow_fee_sat_vb: fees.slow_sat_vb,
            endpoint_count: self.spec.endpoints.len(),
        })
    }
}
