//! Layered JSON-RPC transport for Solana.
//!
//! Mirrors `bloom-rpc`'s `transport.rs` shape for the parts that translate:
//! a `reqwest`-based JSON-RPC client over a weighted endpoint list, with
//! retry-on-transient, failover across endpoints, and an active `getHealth`
//! probe loop feeding the shared [`HealthRegistry`]. The `alloy` transport
//! stack (`RootProvider<Ethereum>`, `FallbackLayer`) is deliberately not
//! reused — Solana's JSON-RPC methods and response shapes do not fit it.

use std::time::{Duration, Instant};

use bloom_rpc_common::HealthRegistry;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::watch;

use crate::error::SolanaRpcError;
use crate::retry::{RetrySignal, should_retry};

/// Maximum retry passes across the endpoint list. Matches `bloom-rpc`'s
/// `MAX_RETRIES` so both transports budget transient recovery identically.
const MAX_ATTEMPTS: usize = 3;

/// Initial backoff; doubles per attempt (200 → 400 → 800 ms).
const INITIAL_BACKOFF_MS: u64 = 200;

/// Hard bound for one HTTP request, including body receipt. Without this a
/// connected endpoint that stops responding can stall failover indefinitely.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Active probe interval, matching `bloom-rpc`'s cadence.
const PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Identifies this client to public RPC providers. `reqwest` sends no
/// `User-Agent` unless one is set, and several public Solana endpoints —
/// `solana-rpc.publicnode.com` among them — answer an unidentified request
/// with `403 Forbidden`. That reads as an endpoint outage rather than as a
/// rejected client, so the transport silently sheds every weighted endpoint
/// that enforces the rule and concentrates load on whichever one does not.
const RPC_USER_AGENT: &str = concat!("bloom-solana/", env!("CARGO_PKG_VERSION"));

/// One configured endpoint and its pre-built client.
struct Endpoint {
    url: String,
    weight: u32,
    client: reqwest::Client,
}

/// A collapsed transport failure with its retry classification.
struct CallFailure {
    error: SolanaRpcError,
    retryable: bool,
}

/// One endpoint's direct answer to an all-endpoint probe, identified by a
/// sanitized label so a degraded endpoint can be named without disclosing
/// URL-carried credentials.
pub struct EndpointProbe {
    pub endpoint_label: String,
    pub outcome: Result<Value, SolanaRpcError>,
}

/// The shared Solana RPC transport. Built once per [`crate::SolanaSpec`] and
/// shared via `Arc`.
pub struct SolanaRpcClient {
    chain_name: String,
    endpoints: Vec<Endpoint>,
    health: HealthRegistry,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl SolanaRpcClient {
    /// Build the transport from a spec. Fails with
    /// [`SolanaRpcError::NoEndpoints`] when no usable endpoint is configured.
    pub fn build(spec: &crate::SolanaSpec) -> Result<Self, SolanaRpcError> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(RPC_USER_AGENT)
            .build()
            .map_err(|e| SolanaRpcError::Transport(e.to_string()))?;
        let mut endpoints = Vec::new();
        for ep in &spec.endpoints {
            if ep.url.starts_with("ws://") || ep.url.starts_with("wss://") {
                continue; // read client is HTTP-only for now
            }
            endpoints.push(Endpoint {
                url: ep.url.clone(),
                weight: ep.weight,
                client: client.clone(),
            });
        }
        if endpoints.is_empty() {
            return Err(SolanaRpcError::NoEndpoints(spec.name.clone()));
        }
        endpoints.sort_by_key(|e| std::cmp::Reverse(e.weight));

        let health = HealthRegistry::new(endpoints.iter().map(|e| e.url.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client = Self {
            chain_name: spec.name.clone(),
            endpoints,
            health,
            shutdown_tx: Some(shutdown_tx),
        };

        client.spawn_probe_loop(shutdown_rx);
        Ok(client)
    }

    /// Per-endpoint health snapshot, mirroring `bloom-rpc`'s accessor.
    pub fn endpoints_snapshot(&self) -> Vec<bloom_rpc_common::EndpointHealthSnapshot> {
        self.health.snapshot()
    }

    /// Number of endpoints currently in cooldown.
    pub fn cooled_down_count(&self) -> usize {
        self.health.cooled_down_count()
    }

    /// The chain name this transport was built for.
    pub fn chain_name(&self) -> &str {
        &self.chain_name
    }

    /// One JSON-RPC call with retry + failover. Returns the decoded `result`.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<T, SolanaRpcError> {
        let value = self.call_raw(method, params).await?;
        serde_json::from_value::<T>(value)
            .map_err(|e| SolanaRpcError::Decode(format!("{method}: {e}")))
    }

    /// One JSON-RPC call with retry + failover, returning the raw `result`.
    ///
    /// A non-retryable error from one endpoint (e.g. "method not
    /// supported") says nothing about any *other* configured endpoint, so
    /// it must not short-circuit the whole call — every endpoint gets
    /// tried in this pass before giving up, matching EVM's
    /// `alloy`-`FallbackLayer` behaviour (dispatches to all endpoints, only
    /// fails once every one does), which this module's doc comment already
    /// claims but previously didn't implement.
    ///
    /// A *retryable* error from every endpoint is worth one more pass:
    /// the whole endpoint list is tried again up to `MAX_ATTEMPTS` times.
    /// A non-retryable error from any endpoint is deterministic — rotating
    /// endpoints or retrying the same one won't change the answer, so the
    /// call fails immediately rather than wasting the budget on retries
    /// that can't succeed.
    pub async fn call_raw(&self, method: &str, params: &Value) -> Result<Value, SolanaRpcError> {
        let mut last: Option<SolanaRpcError> = None;
        for attempt in 0..MAX_ATTEMPTS {
            let mut had_non_retryable = false;
            for (idx, endpoint) in self.endpoints.iter().enumerate() {
                let started = Instant::now();
                match self.post(endpoint, method, params).await {
                    Ok(value) => {
                        self.health.record_success(idx, started.elapsed(), None);
                        return Ok(value);
                    }
                    Err(failure) => {
                        let backoff = failure.retryable.then(|| backoff_for(attempt));
                        self.health.record_failure(idx, failure.retryable, backoff);
                        // Record and move on to the next endpoint regardless
                        // of retryability — only exhausting every endpoint
                        // (across all attempt passes) gives up.
                        last = Some(failure.error);
                        if !failure.retryable {
                            had_non_retryable = true;
                        }
                    }
                }
            }
            // A deterministic failure is a capability or argument error, not
            // a transient blip. Retrying won't change the answer; bail now
            // rather than burning the rest of the budget on identical calls.
            if had_non_retryable {
                break;
            }
            // Every endpoint failed with retryable errors; pause before the
            // next pass.
            if attempt + 1 < MAX_ATTEMPTS {
                tokio::time::sleep(backoff_for(attempt)).await;
            }
        }
        Err(last.unwrap_or_else(|| SolanaRpcError::NoEndpoints(self.chain_name.clone())))
    }

    /// Ask every configured endpoint directly, bypassing the failover
    /// ladder. Each endpoint answers exactly once, and its answer — including
    /// its failure — is reported independently.
    ///
    /// Ordinary calls may accept the first successful response, because any
    /// endpoint that answers describes the same cluster. Absence is not such
    /// a fact: a lagging or non-archival endpoint can report `null` for a
    /// signature another endpoint has finalized. Callers that want to treat a
    /// `null` as evidence must collect every endpoint's observation and
    /// decide from the quorum, never from one endpoint.
    pub async fn probe_all_endpoints(&self, method: &str, params: &Value) -> Vec<EndpointProbe> {
        let mut set = tokio::task::JoinSet::new();
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let client = endpoint.client.clone();
            let url = endpoint.url.clone();
            let method = method.to_string();
            let params = params.clone();
            set.spawn(async move {
                let label = endpoint_label(&url);
                let outcome = Self::post_to(&client, &url, &method, &params)
                    .await
                    .map_err(|failure| failure.error);
                (
                    index,
                    EndpointProbe {
                        endpoint_label: label,
                        outcome,
                    },
                )
            });
        }
        let mut ordered: Vec<Option<EndpointProbe>> =
            (0..self.endpoints.len()).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            if let Ok((index, probe)) = joined {
                ordered[index] = Some(probe);
            }
        }
        ordered.into_iter().flatten().collect()
    }

    /// Verify that every configured HTTP endpoint belongs to `expected`.
    ///
    /// Ordinary reads may fail over as soon as one endpoint answers. A write
    /// cannot use that rule: checking endpoint A and later submitting through
    /// endpoint B would leave B's cluster identity unproved. Any unreachable,
    /// malformed, or mismatched endpoint therefore fails the whole check.
    pub async fn verify_all_genesis(&self, expected: &str) -> Result<String, SolanaRpcError> {
        let probes = self
            .probe_all_endpoints("getGenesisHash", &serde_json::json!([]))
            .await;
        for probe in probes {
            let observed = probe.outcome?;
            let observed = observed.as_str().ok_or_else(|| {
                SolanaRpcError::Decode(format!(
                    "getGenesisHash from {} returned {observed}",
                    probe.endpoint_label
                ))
            })?;
            if observed != expected {
                return Err(SolanaRpcError::GenesisMismatch {
                    chain: self.chain_name.clone(),
                    expected: expected.to_string(),
                    observed: observed.to_string(),
                });
            }
        }
        Ok(expected.to_string())
    }

    /// Submit one write through the highest-priority endpoint, after every
    /// configured endpoint has proved the pinned genesis.
    ///
    /// The write is deliberately attempted exactly once. A transport error can
    /// be an ambiguous outcome, so retry/failover belongs in signature-based
    /// reconciliation rather than in the RPC transport.
    pub async fn call_raw_after_genesis_check<F>(
        &self,
        expected: &str,
        method: &str,
        params: &Value,
        before_send: F,
    ) -> Result<Value, SolanaRpcError>
    where
        F: FnOnce() -> Result<(), SolanaRpcError>,
    {
        self.verify_all_genesis(expected).await?;
        before_send()?;
        self.post(&self.endpoints[0], method, params)
            .await
            .map_err(|failure| failure.error)
    }

    /// One raw HTTP POST, collapsing transport + node errors into a
    /// classified [`CallFailure`].
    async fn post(
        &self,
        endpoint: &Endpoint,
        method: &str,
        params: &Value,
    ) -> Result<Value, CallFailure> {
        Self::post_to(&endpoint.client, &endpoint.url, method, params).await
    }

    async fn post_to(
        client: &reqwest::Client,
        url: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, CallFailure> {
        let body =
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let response = client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(classify_reqwest_error)?;

        let status = response.status();
        if !status.is_success() {
            let retryable = should_retry(RetrySignal::HttpStatus(status.as_u16()));
            return Err(CallFailure {
                error: SolanaRpcError::Transport(format!(
                    "{} returned HTTP {}",
                    endpoint_label(url),
                    status.as_u16()
                )),
                retryable,
            });
        }

        let payload: Value = response.json().await.map_err(|e| CallFailure {
            error: SolanaRpcError::Decode(e.to_string()),
            retryable: false,
        })?;

        if let Some(error) = payload.get("error") {
            let code = error.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
            let message = error
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or_default()
                .to_string();
            let retryable = should_retry(RetrySignal::RpcError {
                code,
                message: &message,
            });
            return Err(CallFailure {
                error: SolanaRpcError::Rpc { code, message },
                retryable,
            });
        }

        Ok(payload.get("result").cloned().unwrap_or(Value::Null))
    }

    fn spawn_probe_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let chain = self.chain_name.clone();
        let endpoints: Vec<(usize, String, reqwest::Client)> = self
            .endpoints
            .iter()
            .enumerate()
            .map(|(i, e)| (i, e.url.clone(), e.client.clone()))
            .collect();
        let health = self.health.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::debug!(chain = %chain, "solana.health.probe_loop_skipped_no_runtime");
            return;
        };
        handle.spawn(async move {
            tracing::info!(
                chain = %chain,
                endpoints = endpoints.len(),
                "solana.health.probe_loop_started"
            );
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(PROBE_INTERVAL) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                    }
                }
                for (idx, url, client) in &endpoints {
                    let started = Instant::now();
                    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "getHealth", "params": [] });
                    let response = match client.post(url).json(&body).send().await {
                        Ok(response) => response,
                        Err(_) => {
                            health.record_failure(*idx, true, None);
                            continue;
                        }
                    };
                    let status = response.status().as_u16();
                    let payload = response.bytes().await.ok();
                    match health_probe_outcome(status, payload.as_deref()) {
                        Ok(()) => health.record_success(*idx, started.elapsed(), None),
                        Err(retryable) => {
                            health.record_failure(*idx, retryable, None);
                        }
                    }
                }
            }
        });
    }
}

/// Classify one `getHealth` answer. A node reports an unhealthy or lagging
/// state with HTTP 200 and a JSON-RPC `error` envelope (`-32005 Node is
/// behind by N slots`), so the HTTP status alone says nothing: only an
/// explicit `"ok"` result counts as healthy. `Err` carries the failure's
/// retry classification.
fn health_probe_outcome(status: u16, body: Option<&[u8]>) -> Result<(), bool> {
    if !(200..300).contains(&status) {
        return Err(should_retry(RetrySignal::HttpStatus(status)));
    }
    let Some(payload) = body.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok()) else {
        return Err(true);
    };
    if let Some(error) = payload.get("error") {
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        let message = error.get("message").and_then(Value::as_str).unwrap_or("");
        return Err(should_retry(RetrySignal::RpcError { code, message }));
    }
    match payload.get("result").and_then(Value::as_str) {
        Some("ok") => Ok(()),
        _ => Err(true),
    }
}

impl Drop for SolanaRpcClient {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

fn backoff_for(attempt: usize) -> Duration {
    Duration::from_millis(INITIAL_BACKOFF_MS << attempt.min(8))
}

fn classify_reqwest_error(e: reqwest::Error) -> CallFailure {
    if e.is_timeout() || e.is_connect() {
        return CallFailure {
            error: SolanaRpcError::Transport(if e.is_timeout() {
                "request timed out".to_owned()
            } else {
                "connection failed".to_owned()
            }),
            retryable: true,
        };
    }
    CallFailure {
        // reqwest errors can carry the complete request URL. RPC vendor
        // credentials commonly live in URL userinfo, path segments, or query
        // parameters, so never forward that display value across the VFS.
        error: SolanaRpcError::Transport("request failed".to_owned()),
        retryable: false,
    }
}

/// Identify an endpoint without exposing URL-carried credentials.
///
/// The origin is sufficient to distinguish configured providers in an
/// operator error. Userinfo, path, query, and fragment are deliberately
/// omitted rather than heuristically redacted.
fn endpoint_label(raw: &str) -> String {
    reqwest::Url::parse(raw)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|_| "<invalid endpoint>".to_owned())
}

#[cfg(test)]
mod tests {
    use super::health_probe_outcome;

    #[test]
    fn probe_counts_only_an_explicit_ok_result_as_healthy() {
        assert_eq!(
            health_probe_outcome(200, Some(br#"{"jsonrpc":"2.0","id":1,"result":"ok"}"#)),
            Ok(())
        );
        // agave answers an unhealthy node with HTTP 200 and an error envelope.
        assert!(
            health_probe_outcome(
                200,
                Some(
                    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"Node is behind by 42 slots","data":{"numSlotsBehind":42}}}"#
                )
            )
            .is_err()
        );
        assert!(
            health_probe_outcome(200, Some(br#"{"jsonrpc":"2.0","id":1,"result":"unknown"}"#))
                .is_err()
        );
        assert!(health_probe_outcome(200, Some(b"<html>upstream error</html>")).is_err());
        assert!(health_probe_outcome(200, None).is_err());
        assert_eq!(health_probe_outcome(503, Some(b"")), Err(true));
        assert_eq!(health_probe_outcome(403, Some(b"")), Err(false));
    }
}
