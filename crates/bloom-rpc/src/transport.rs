//! Builds the layered alloy transport stack from a `ChainSpec`.
//!
//! Stack per endpoint:
//!
//! ```text
//! [RetryBackoffLayer with BloomRetryPolicy]
//!  ↓
//! [ThrottleLayer (only if endpoint.max_rps is Some)]
//!  ↓
//! [EndpointHttp: reqwest, each request bounded by REQUEST_TIMEOUT, URL
//!  kept out of errors and logs]
//! ```
//!
//! The per-endpoint stacks are joined by an `EndpointPool`, which ranks
//! them by the `HealthRegistry` on every call and races the top
//! `min(2, endpoints.len())` in parallel. A read whose whole race fails
//! moves on to the next endpoints in the ranking, so it reaches any
//! working endpoint; a submission such as `eth_sendRawTransaction` is
//! never offered to more than the first race. See `pool.rs`.
//!
//! ## HTTP / WS split
//!
//! HTTP endpoints are constructed eagerly inside `RpcEngine::build`
//! (sync; reqwest does not require a handshake before its first call).
//! WS endpoints — `ws://` / `wss://` URLs not flagged `http_only` — are
//! deliberately *not* mixed into the fallback pool. Their construction
//! requires `WsConnect::connect().await`, which would force
//! `RpcEngine::build` and therefore `ChainClient::new` to become async
//! and ripple to every caller in the workspace.
//!
//! Instead, WS URLs are stored as a `Vec<WsConnect>`. The first
//! `RpcEngine::ws_provider().await` call opens the connection lazily
//! under a `tokio::sync::OnceCell` and caches the resulting
//! `RootProvider<Ethereum>` for subsequent callers. The pool of HTTP
//! transports remains the source for one-shot request/response calls;
//! the WS provider is a sibling used only for `subscribe_*`. Callers
//! that need both (the watch executor in particular) hold both Arcs.
//!
//! ## Active probe loop (WP-3)
//!
//! On `RpcEngine::build` we also spawn one tokio task per engine that
//! periodically probes each HTTP endpoint *directly* — bypassing the
//! pool — with a 2 s `eth_blockNumber` call. Outcomes are folded into
//! the `HealthRegistry`, alongside the outcomes of live calls, so every
//! configured endpoint is measured whether or not the pool has routed
//! traffic to it. The pool ranks cooled-down endpoints last rather than
//! removing them. The task is cancelled when `RpcEngine` drops via a
//! `tokio::sync::watch` channel.

use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy::network::Ethereum;
use alloy::primitives::U64;
use alloy::providers::RootProvider;
use alloy::rpc::client::RpcClient;
use alloy::transports::http::reqwest;
use alloy::transports::layers::{RetryBackoffLayer, ThrottleLayer};
use alloy::transports::ws::WsConnect;
use alloy::transports::{BoxTransport, IntoBoxTransport, TransportErrorKind};
use bloom_proto::{ChainSpec, EndpointSpec};
use tokio::sync::{OnceCell, watch};
use tower::ServiceBuilder;
use tracing::{debug, info, warn};

use crate::endpoint::{EndpointScheme, classify_endpoint, is_subscription_capable};
use crate::error::BloomRpcError;
use crate::health::{EndpointHealthSnapshot, HealthRegistry};
use crate::policy::BloomRetryPolicy;
use crate::pool::{EndpointPool, PoolEndpoint, emit_cooldown_event};
use crate::redact::{EndpointHttp, redact_url};

/// Default compute-units-per-second when the operator hasn't set
/// `cu_per_sec`. Mirrors alloy's own internal default for the retry
/// layer (Alchemy free-tier 330 CU/s × 2 ≈ 660). The cost is a
/// conservative throttle on retry pacing only — it doesn't reject
/// calls.
pub(crate) const DEFAULT_CU_PER_SEC: u64 = 660;

/// Maximum retries applied by `RetryBackoffLayer`. Three is the value
/// the spec recommends: one for transient network blips, one for a
/// rate-limit cooldown, one for a tail latency outlier. Anything more
/// risks masking a genuinely-broken endpoint.
const MAX_RETRIES: u32 = 3;

/// Delay before each retry, in milliseconds. alloy's retry layer waits
/// this long before every retry rather than doubling it, so three retries
/// add about 600 ms to a call. A delay the error itself asks for replaces
/// it, up to `policy::MAX_BACKOFF_HINT`, and the layer waits longer while
/// more requests are queued than the endpoint's compute-unit budget
/// allows. Those 600 ms are also all a lagging backend behind a load
/// balancer gets to catch up after answering "header not found".
const INITIAL_BACKOFF_MS: u64 = 200;

/// Active probe interval. 15 s matches the spec's §C.7 recovery
/// cadence — frequent enough that a cooled-down endpoint rejoins the
/// pool quickly, sparse enough that a 50-chain daemon doesn't drown
/// public RPC frontends in idle traffic.
const PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Per-call deadline for the active probe. Anything slower than this
/// is, by definition, no use as a backing transport for live UI
/// reads.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Hard bound for one HTTP request to one endpoint, from connecting until
/// the response body has arrived. A race ends only when an endpoint
/// answers or every endpoint in it has failed, so without this bound an
/// endpoint that accepts the connection and never answers would hold up
/// every call that reaches it before a working endpoint does. A timeout
/// is a transport error: the retry layer does not retry it, and the pool
/// counts it against the endpoint and moves a read on.
///
/// It is longer than `bloom-solana`'s 10 s because EVM calls can be
/// legitimately slow where Solana's are not: `eth_getLogs` over a
/// caller-chosen block range, `debug_traceCall`, `eth_simulateV1`. A
/// tighter bound failed those calls, counted the healthy endpoints that
/// served them as failing, and turned a slow but accepted broadcast into
/// an unknown outcome.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound for establishing the connection, within [`REQUEST_TIMEOUT`]. An
/// endpoint that drops connection attempts (a filtered network, a
/// sinkholed address) fails after this rather than after the full
/// request bound, and no legitimate call needs longer to connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// One entry in the per-endpoint probe table. The `transport` is the
/// fully-layered HTTP stack for one endpoint; the `idx` is the slot
/// in the `HealthRegistry` that owns the corresponding metrics.
struct ProbeTarget {
    idx: usize,
    url: String,
    /// Pre-built `RpcClient` over a single endpoint's stack. Cloning
    /// is cheap (Arc inside) and the probe issues one call per round
    /// per target.
    client: RpcClient,
}

/// The layered RPC engine. Built once per `ChainSpec` and shared via
/// `Arc` by every consumer (the wallet, watch executor, ENS resolver,
/// VFS handlers). The `provider()` accessor exposes the alloy
/// `RootProvider<Ethereum>` so existing call sites that depend on the
/// trait surface continue to compile unchanged.
///
/// WS-capable endpoints, when configured, sit *alongside* the HTTP
/// pool: the engine stores their `WsConnect` configurations and lazily
/// opens a single shared `RootProvider<Ethereum>` for subscriptions on
/// the first `ws_provider()` call. See module-level docs for the
/// rationale (HTTP for request/response, WS exclusively for
/// subscriptions).
pub struct RpcEngine {
    chain_name: String,
    endpoints: Vec<EndpointSpec>,
    provider: Arc<RootProvider<Ethereum>>,
    /// Kept so callers can build a provider with a different network
    /// type (e.g. `RootProvider<Optimism>`) over the same transport.
    client: RpcClient,
    supports_subscriptions: bool,
    health: HealthRegistry,
    /// Send `true` here to cancel the probe loop on drop. Wrapped in
    /// `Option` so `Drop` can take ownership cleanly.
    shutdown_tx: Option<watch::Sender<bool>>,
    ws_connects: Vec<WsConnect>,
    ws_provider: OnceCell<Arc<RootProvider<Ethereum>>>,
}

impl RpcEngine {
    /// Build the layered transport stack for `spec`.
    ///
    /// Returns `BloomRpcError::NoEndpoints` if `spec.endpoints()` is
    /// empty *or* resolves to zero HTTP-shaped endpoints (the engine
    /// always needs at least one HTTP transport for one-shot reads —
    /// `eth_call`, `eth_getLogs`, etc. — even if every WS endpoint is
    /// healthy).
    ///
    /// Each endpoint URL is classified into HTTP or WS; HTTP-shaped
    /// endpoints are wrapped in retry + optional throttle and joined
    /// in an `EndpointPool`. WS-shaped endpoints not flagged
    /// `http_only` are stashed as `WsConnect` configurations and
    /// opened lazily by `ws_provider().await` so the build remains
    /// sync.
    pub fn build(spec: &ChainSpec) -> Result<Self, BloomRpcError> {
        let endpoints = spec.endpoints();
        if endpoints.is_empty() {
            return Err(BloomRpcError::NoEndpoints(spec.name.clone()));
        }

        let mut pool_endpoints: Vec<PoolEndpoint> = Vec::new();
        let mut probe_targets: Vec<ProbeTarget> = Vec::new();
        let mut tracked_urls: Vec<String> = Vec::new();
        let mut ws_connects: Vec<WsConnect> = Vec::new();
        let mut supports_subscriptions = false;
        // One client for every endpoint, so they share its timeouts.
        let http_client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| BloomRpcError::Transport(TransportErrorKind::custom(e)))?;

        for ep in &endpoints {
            let (url, scheme) = classify_endpoint(ep)?;
            if is_subscription_capable(ep) {
                supports_subscriptions = true;
            }
            match scheme {
                EndpointScheme::Http => {
                    let transport = build_http_stack(&url, ep, http_client.clone());
                    let idx = tracked_urls.len();
                    tracked_urls.push(ep.url.clone());
                    // Keep a clone for the probe loop. `BoxTransport`
                    // is `Clone` (Arc inside), so the per-endpoint
                    // RpcClient shares connection state with the
                    // pool — probes therefore reflect exactly what
                    // production traffic would see.
                    let probe_client = RpcClient::new(transport.clone(), false);
                    probe_targets.push(ProbeTarget {
                        idx,
                        url: ep.url.clone(),
                        client: probe_client,
                    });
                    pool_endpoints.push(PoolEndpoint {
                        label: redact_url(&ep.url),
                        transport,
                    });
                    debug!(
                        chain = %spec.name,
                        url = %redact_url(&ep.url),
                        weight = ep.weight,
                        cu_per_sec = ep.cu_per_sec,
                        max_rps = ep.max_rps,
                        "rpc.transport.http_stack_built"
                    );
                }
                EndpointScheme::Ws => {
                    // WS endpoints are recorded for lazy open via
                    // `ws_provider().await`. Honour `http_only` (already
                    // applied to `supports_subscriptions` above): if the
                    // operator has flagged this endpoint HTTP-only we
                    // do not build a WS transport for it.
                    if ep.http_only {
                        debug!(
                            chain = %spec.name,
                            url = %redact_url(&ep.url),
                            "rpc.transport.ws_endpoint_skipped_http_only"
                        );
                        continue;
                    }
                    ws_connects.push(WsConnect::new(url.as_str()));
                    debug!(
                        chain = %spec.name,
                        url = %redact_url(&ep.url),
                        weight = ep.weight,
                        "rpc.transport.ws_connect_registered"
                    );
                }
            }
        }

        if pool_endpoints.is_empty() {
            return Err(BloomRpcError::NoEndpoints(spec.name.clone()));
        }

        let http_endpoints = pool_endpoints.len();
        let health = HealthRegistry::new(tracked_urls);
        let pool = EndpointPool::new(spec.name.clone(), pool_endpoints, health.clone());
        let race_width = pool.race_width();
        // Loopback URLs are tagged "local" by alloy's HTTP transport;
        // we don't have visibility into per-endpoint locality at this
        // outer layer, so default to false (the most conservative
        // choice for retry/timeout heuristics).
        let client: RpcClient = RpcClient::new(pool, false);
        let provider: RootProvider<Ethereum> = RootProvider::<Ethereum>::new(client.clone());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        spawn_probe_loop(
            spec.name.clone(),
            probe_targets,
            health.clone(),
            shutdown_rx,
        );

        info!(
            chain = %spec.name,
            endpoints = endpoints.len(),
            http_endpoints,
            race_width,
            ws_endpoints = ws_connects.len(),
            supports_subscriptions,
            "rpc.engine.built"
        );

        Ok(Self {
            chain_name: spec.name.clone(),
            endpoints,
            provider: Arc::new(provider),
            client,
            supports_subscriptions,
            health,
            shutdown_tx: Some(shutdown_tx),
            ws_connects,
            ws_provider: OnceCell::new(),
        })
    }

    /// The alloy provider backed by the layered stack. Cloning the
    /// `Arc` is the intended way for downstream crates to share the
    /// engine.
    pub fn provider(&self) -> Arc<RootProvider<Ethereum>> {
        self.provider.clone()
    }

    /// Clone of the underlying `RpcClient`, so callers can build a
    /// provider with a different network type (e.g.
    /// `RootProvider<Optimism>`) over the same transport stack.
    pub fn raw_client(&self) -> RpcClient {
        self.client.clone()
    }

    /// True if any configured endpoint declared a ws/wss URL and was
    /// not flagged `http_only`. The watch executor uses this to decide
    /// whether to attempt the WS subscription fast path before falling
    /// back to the HTTP poll loop.
    pub fn supports_subscriptions(&self) -> bool {
        self.supports_subscriptions
    }

    /// Lazily construct the WS-backed `RootProvider<Ethereum>` used for
    /// `subscribe_*` calls.
    ///
    /// Returns `None` when no WS endpoints were configured (or all of
    /// them were flagged `http_only`). On the first call with at least
    /// one WS endpoint, opens a connection and caches the resulting
    /// provider in a `OnceCell` so subsequent callers reuse it without
    /// re-handshaking. Currently uses the *first* configured WS
    /// endpoint; multi-WS failover is out of scope for WP-4 (alloy's
    /// `FallbackLayer` does not coordinate pubsub state across
    /// transports, so we keep WS sticky to one URL until the WS
    /// reconnect notes in §F.2 of the spec direct otherwise).
    ///
    /// If the connection attempt fails, the error is logged with
    /// `rpc.transport.ws_provider_open_failed` and the OnceCell stays
    /// empty so the *next* call retries — useful when the WS endpoint
    /// is flapping (the watch executor's watchdog tick will retry on
    /// every poll cycle).
    pub async fn ws_provider(&self) -> Option<Arc<RootProvider<Ethereum>>> {
        if self.ws_connects.is_empty() {
            return None;
        }
        // OnceCell::get_or_try_init would cache an Err; we want to
        // retry on failure so we manage the slot manually with a
        // get-then-init dance.
        if let Some(p) = self.ws_provider.get() {
            return Some(p.clone());
        }
        let connect = self.ws_connects[0].clone();
        match RpcClient::connect_pubsub(connect).await {
            Ok(client) => {
                let provider: RootProvider<Ethereum> = RootProvider::<Ethereum>::new(client);
                let arc = Arc::new(provider);
                // First writer wins; concurrent callers share the same
                // Arc once it lands.
                let stored = self.ws_provider.get_or_init(|| async { arc.clone() }).await;
                info!(
                    chain = %self.chain_name,
                    "rpc.transport.ws_provider_built"
                );
                Some(stored.clone())
            }
            Err(e) => {
                warn!(
                    chain = %self.chain_name,
                    error = %e,
                    "rpc.transport.ws_provider_open_failed"
                );
                None
            }
        }
    }

    /// Per-endpoint health view, fed by probe outcomes and by the
    /// outcomes of live calls routed through the pool.
    pub fn endpoints_snapshot(&self) -> Vec<EndpointHealthSnapshot> {
        self.health.snapshot()
    }

    /// Number of endpoints currently parked in cooldown. Cheap;
    /// suitable for status-bar style displays.
    pub fn cooled_down_count(&self) -> usize {
        self.health.cooled_down_count()
    }

    /// Chain name this engine was built for. Used by error variants
    /// that surface "all endpoints failed" with operator context.
    pub fn chain_name(&self) -> &str {
        &self.chain_name
    }

    /// Configured endpoints, in source order.
    pub fn endpoints(&self) -> &[EndpointSpec] {
        &self.endpoints
    }
}

impl Drop for RpcEngine {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            // Signal the probe loop to exit; ignore the error, which
            // only fires if every receiver has already dropped (in
            // which case the task is already gone).
            let _ = tx.send(true);
        }
    }
}

/// Spawn the active probe loop.
///
/// The task pulses every `PROBE_INTERVAL`, issues a single
/// `eth_blockNumber` against each tracked endpoint with a hard
/// `PROBE_TIMEOUT`, and folds the outcome into the `HealthRegistry`.
/// Cancellation is observed via `shutdown_rx`: the loop exits as soon
/// as the watched value flips to `true`.
fn spawn_probe_loop(
    chain: String,
    targets: Vec<ProbeTarget>,
    health: HealthRegistry,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if targets.is_empty() {
        return;
    }
    // `RpcEngine::build` is a sync constructor; some unit tests build
    // a `ChainClient` from a sync `#[test]` without a Tokio runtime
    // attached. In that mode there's nothing to probe (no async code
    // would run anyway) so we silently skip the spawn rather than
    // panicking the test binary.
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        debug!(
            chain = %chain,
            "rpc.health.probe_loop_skipped_no_runtime"
        );
        return;
    };
    handle.spawn(async move {
        info!(
            chain = %chain,
            endpoints = targets.len(),
            interval_secs = PROBE_INTERVAL.as_secs(),
            "rpc.health.probe_loop_started"
        );
        loop {
            tokio::select! {
                _ = tokio::time::sleep(PROBE_INTERVAL) => {}
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!(chain = %chain, "rpc.health.probe_loop_stopped");
                        return;
                    }
                }
            }
            run_probe_round(&chain, &targets, &health).await;
        }
    });
}

/// One probe round across every tracked endpoint. Sequential by
/// design: the targets share the underlying reqwest connection pool
/// and we don't want a probe burst to mask a real production call.
async fn run_probe_round(chain: &str, targets: &[ProbeTarget], health: &HealthRegistry) {
    for target in targets {
        let started = Instant::now();
        debug!(
            chain = %chain,
            idx = target.idx,
            url = %redact_url(&target.url),
            "rpc.health.probe_started"
        );
        let call = target.client.request_noparams::<U64>("eth_blockNumber");
        let result = tokio::time::timeout(PROBE_TIMEOUT, call).await;
        match result {
            Ok(Ok(value)) => {
                let elapsed = started.elapsed();
                let block = value.try_into().ok();
                health.record_success(target.idx, elapsed, block);
                debug!(
                    chain = %chain,
                    idx = target.idx,
                    url = %redact_url(&target.url),
                    latency_ms = elapsed.as_millis() as u64,
                    block,
                    "rpc.health.probe_succeeded"
                );
                // Was a cooldown cleared by this success? `cooled_down_indices`
                // is the cheapest way to ask — if the index is no longer
                // listed and it had been before, log the transition.
                if !health.cooled_down_indices().contains(&target.idx) {
                    debug!(
                        chain = %chain,
                        idx = target.idx,
                        "rpc.health.cooldown_cleared"
                    );
                }
            }
            Ok(Err(err)) => {
                let decision = health.record_failure(target.idx, true, None);
                debug!(
                    chain = %chain,
                    idx = target.idx,
                    url = %redact_url(&target.url),
                    error = %err,
                    "rpc.health.probe_failed"
                );
                emit_cooldown_event(chain, target.idx, &redact_url(&target.url), decision);
            }
            Err(_elapsed) => {
                warn!(
                    chain = %chain,
                    idx = target.idx,
                    url = %redact_url(&target.url),
                    timeout_ms = PROBE_TIMEOUT.as_millis() as u64,
                    "rpc.health.probe_timeout"
                );
                let decision = health.record_failure(target.idx, true, None);
                emit_cooldown_event(chain, target.idx, &redact_url(&target.url), decision);
            }
        }
    }
}

/// The retry layer every HTTP endpoint sits behind. It retries what
/// [`BloomRetryPolicy`] classifies as transient (rate limits, 5xx) and
/// passes any other JSON-RPC error reply up to the pool as a response. A
/// broadcast's 408 or 5xx reaches it as a failure it does not retry, since
/// the gateway may have forwarded the transaction (see `EndpointHttp`).
pub(crate) fn retry_layer(cu_per_sec: u64) -> RetryBackoffLayer<BloomRetryPolicy> {
    RetryBackoffLayer::new_with_policy(
        MAX_RETRIES,
        INITIAL_BACKOFF_MS,
        cu_per_sec,
        BloomRetryPolicy::default(),
    )
}

/// Build the HTTP transport stack for one endpoint over `client`, which
/// carries the per-request timeout. The result is box-erased so all
/// endpoints in the pool share a single concrete type.
fn build_http_stack(url: &url::Url, ep: &EndpointSpec, client: reqwest::Client) -> BoxTransport {
    let retry = retry_layer(ep.cu_per_sec.unwrap_or(DEFAULT_CU_PER_SEC));

    // ServiceBuilder applies layers outermost-first when reading
    // top-to-bottom; conceptually retry sits *outside* throttle so
    // throttled-and-rate-limited responses still get retried. For
    // endpoints without a configured `max_rps` we skip the throttle
    // layer entirely (the throttle layer panics on `rps == 0`). The HTTP
    // transport is Bloom's rather than alloy's so that the URL, which may
    // carry an API key, reaches neither the logs nor any error.
    let http = EndpointHttp::new(client, url.clone());
    if let Some(rps) = ep.max_rps {
        let throttle = ThrottleLayer::new(rps);
        let stack = ServiceBuilder::new()
            .layer(retry)
            .layer(throttle)
            .service(http);
        stack.into_box_transport()
    } else {
        let stack = ServiceBuilder::new().layer(retry).service(http);
        stack.into_box_transport()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_proto::{ChainSpec, EndpointSpec};

    fn http_only_spec() -> ChainSpec {
        let mut s = ChainSpec::anvil_default();
        s.rpc_urls = vec!["http://127.0.0.1:65535".into()];
        s.rpc_endpoints.clear();
        s
    }

    fn http_plus_ws_spec() -> ChainSpec {
        let mut s = ChainSpec::anvil_default();
        s.rpc_urls.clear();
        s.rpc_endpoints = vec![
            EndpointSpec {
                url: "http://127.0.0.1:65535".into(),
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            },
            // Use a deliberately-unreachable WS URL — the engine builds
            // sync without dialling, so the test never actually opens
            // the socket. `ws_provider().await` only attempts the dial
            // on first call; the `ws_provider_some_when_one_ws_endpoint`
            // test below avoids triggering it.
            EndpointSpec {
                url: "ws://127.0.0.1:65534".into(),
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: false,
            },
        ];
        s
    }

    #[test]
    fn ws_provider_none_when_no_ws_endpoints() {
        // An HTTP-only spec must report `supports_subscriptions == false`
        // and store zero `WsConnect` entries. We assert the shape via
        // the public surface: `supports_subscriptions()` and the lazy
        // accessor both reflect "no WS available".
        let engine = RpcEngine::build(&http_only_spec()).expect("build engine");
        assert!(!engine.supports_subscriptions());
        assert!(engine.ws_connects.is_empty());

        // Drive the async accessor on a fresh runtime — no WS endpoints
        // means we return `None` immediately without dialling.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let got = rt.block_on(async { engine.ws_provider().await });
        assert!(got.is_none(), "expected None, got Some");
    }

    #[test]
    fn ws_provider_some_when_one_ws_endpoint() {
        // We can't open a real WS handshake against an unreachable
        // address inside a unit test (it would hang on connect), so we
        // verify the build-time shape only:
        //   - `supports_subscriptions` flips to true,
        //   - `ws_connects` has exactly one entry,
        //   - the `WsConnect` round-trips the URL.
        // The end-to-end `ws_provider().await` path is exercised by the
        // anvil-backed integration test in bloom-it's
        // `rpc_ws_subscriptions.rs`.
        let engine = RpcEngine::build(&http_plus_ws_spec()).expect("build engine");
        assert!(engine.supports_subscriptions());
        assert_eq!(engine.ws_connects.len(), 1);
    }

    /// An endpoint URL with an API key in its userinfo, path and query, on
    /// a port nothing listens on, and the origin it may be shown as.
    fn url_with_keys() -> (String, String) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        (
            format!("http://user:USERINFO-KEY@127.0.0.1:{port}/v2/PATH-KEY?apikey=QUERY-KEY"),
            format!("http://127.0.0.1:{port}"),
        )
    }

    fn assert_no_keys(text: &str) {
        for key in ["USERINFO-KEY", "PATH-KEY", "QUERY-KEY", "/v2/"] {
            assert!(!text.contains(key), "{key} leaked: {text}");
        }
    }

    /// A local HTTP endpoint that reads each request and answers it with
    /// `status` and `body`.
    async fn endpoint_answering(status: &'static str, body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(answer(socket, status, body));
            }
        });
        url
    }

    /// A local HTTP endpoint that answers the first request with `status`
    /// and `body` and then stops listening, like a gateway that fails and
    /// goes away. A second request to it fails to connect.
    async fn endpoint_answering_once(status: &'static str, body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                drop(listener);
                answer(socket, status, body).await;
            }
        });
        url
    }

    /// A local HTTP endpoint that answers every request with `status` and
    /// a body quoting the request's target, as Express's `Cannot POST
    /// /v2/KEY` does. Returns its address, `host:port`.
    async fn endpoint_echoing_the_request(status: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut socket).await else {
                        return;
                    };
                    let request = String::from_utf8_lossy(&request).into_owned();
                    let target = request.split(' ').nth(1).unwrap_or_default();
                    let body = format!("<pre>Cannot POST {target}</pre>");
                    respond(&mut socket, status, &body).await;
                });
            }
        });
        addr
    }

    /// A local HTTP endpoint that answers its requests with `bodies` in
    /// turn, all with 200, repeating the last one, and counts the requests
    /// it served.
    async fn endpoint_answering_in_turn(
        bodies: &'static [&'static str],
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&served);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let turn = counter.fetch_add(1, Ordering::SeqCst);
                let body = bodies[turn.min(bodies.len() - 1)];
                tokio::spawn(answer(socket, "200 OK", body));
            }
        });
        (url, served)
    }

    /// Read one whole request from `socket`, so the client sees the answer
    /// rather than a reset connection, and answer it with `status` and
    /// `body`.
    async fn answer(mut socket: tokio::net::TcpStream, status: &str, body: &str) {
        if read_request(&mut socket).await.is_some() {
            respond(&mut socket, status, body).await;
        }
    }

    /// Read one whole request from `socket`, or `None` if the client went
    /// away first.
    async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        use tokio::io::AsyncReadExt;

        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
            let Some(head) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let length = String::from_utf8_lossy(&request[..head])
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0usize);
            if request.len() >= head + 4 + length {
                return Some(request);
            }
        }
    }

    async fn respond(socket: &mut tokio::net::TcpStream, status: &str, body: &str) {
        use tokio::io::AsyncWriteExt;

        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    }

    /// An engine over `urls`, with no configured endpoint overrides.
    fn engine_over(urls: Vec<String>) -> RpcEngine {
        let mut spec = ChainSpec::anvil_default();
        spec.rpc_urls = urls;
        spec.rpc_endpoints.clear();
        RpcEngine::build(&spec).expect("build engine")
    }

    const HEADER_NOT_FOUND: &str =
        r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"header not found"}}"#;

    /// A load-balanced provider answers geth's bare "header not found"
    /// while the backend that took the request lags the others. On a
    /// chain with that one endpoint the read is asked again and gets the
    /// block, as it did on master.
    #[tokio::test]
    async fn a_lone_endpoint_is_asked_again_while_its_backend_lags() {
        use alloy::providers::Provider;
        use std::sync::atomic::Ordering;

        let (url, served) = endpoint_answering_in_turn(&[
            HEADER_NOT_FOUND,
            r#"{"jsonrpc":"2.0","id":0,"result":"0x10"}"#,
        ])
        .await;
        let engine = engine_over(vec![url]);
        let block = engine
            .provider()
            .get_block_number()
            .await
            .expect("the backend catches up");
        assert_eq!(block, 16);
        assert_eq!(served.load(Ordering::SeqCst), 2);
    }

    /// If the endpoint keeps saying "header not found", the read reports
    /// that reply, as a node's answer, not "max retries exceeded".
    #[tokio::test]
    async fn a_lasting_header_not_found_is_reported_as_the_reply() {
        use alloy::providers::Provider;
        use std::sync::atomic::Ordering;

        let (url, served) = endpoint_answering_in_turn(&[HEADER_NOT_FOUND]).await;
        let engine = engine_over(vec![url]);
        let err = engine.provider().get_block_number().await.unwrap_err();
        let payload = err.as_error_resp().expect("the node's reply");
        assert_eq!(payload.message, "header not found");
        assert_eq!(
            served.load(Ordering::SeqCst),
            4,
            "asked, then retried three times"
        );
    }

    /// Some nodes and providers send a JSON-RPC error, a revert among
    /// them, with a 4xx status. It is the node's answer: it must reach the
    /// caller as an error reply, not lose to a dead endpoint's transport
    /// error, which a pre-broadcast simulation reads as "unavailable".
    #[tokio::test]
    async fn a_json_rpc_error_sent_with_an_error_status_is_an_error_reply() {
        use alloy::providers::Provider;

        let reverts = endpoint_answering(
            "400 Bad Request",
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":3,"message":"execution reverted","data":"0x"}}"#,
        )
        .await;
        let (dead, _) = url_with_keys();
        let engine = engine_over(vec![reverts, dead]);
        let err = engine.provider().get_block_number().await.unwrap_err();
        let payload = err
            .as_error_resp()
            .unwrap_or_else(|| panic!("expected an error reply, got {err}"));
        assert_eq!(payload.code, 3);
    }

    /// An error status whose body is not a JSON-RPC error is the
    /// endpoint failing, as before.
    #[tokio::test]
    async fn an_error_status_without_a_json_rpc_error_is_a_transport_error() {
        use alloy::providers::Provider;

        let url = endpoint_answering("400 Bad Request", "bad request").await;
        let err = engine_over(vec![url])
            .provider()
            .get_block_number()
            .await
            .unwrap_err();
        assert!(err.as_error_resp().is_none(), "{err}");
        assert!(err.to_string().contains("400"), "{err}");
    }

    /// A gateway's 5xx is the endpoint failing even when its body is a
    /// JSON-RPC error: the gateway may have forwarded a transaction before
    /// it failed, and 502, 503 and 504 must still be retried and failed
    /// over. A revert is the node's answer whatever the status.
    #[tokio::test]
    async fn a_server_error_is_the_endpoint_failing_unless_it_reports_a_revert() {
        use alloy::providers::Provider;

        for status in ["500 Internal Server Error", "504 Gateway Timeout"] {
            let url = endpoint_answering(
                status,
                r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32603,"message":"upstream request timeout"}}"#,
            )
            .await;
            let err = engine_over(vec![url])
                .provider()
                .get_block_number()
                .await
                .unwrap_err();
            assert!(err.as_error_resp().is_none(), "{status}: {err}");
        }

        let url = endpoint_answering(
            "500 Internal Server Error",
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"execution reverted"}}"#,
        )
        .await;
        let err = engine_over(vec![url])
            .provider()
            .get_block_number()
            .await
            .unwrap_err();
        assert_eq!(
            err.as_error_resp().map(|payload| payload.code),
            Some(-32000)
        );
    }

    /// 401, 402 and 403 refuse the endpoint's key, plan or quota, not the
    /// request, even with a JSON-RPC error in the body. The endpoint has
    /// failed, so a read moves on to one that answers, and on its own the
    /// error is a transport error that proves nothing was sent.
    #[tokio::test]
    async fn a_refused_api_key_is_the_endpoint_failing() {
        use alloy::providers::Provider;

        for status in ["401 Unauthorized", "402 Payment Required", "403 Forbidden"] {
            let refused = endpoint_answering(
                status,
                r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"invalid API key"}}"#,
            )
            .await;
            let answers =
                endpoint_answering("200 OK", r#"{"jsonrpc":"2.0","id":0,"result":"0x10"}"#).await;
            let block = engine_over(vec![refused.clone(), answers])
                .provider()
                .get_block_number()
                .await
                .unwrap_or_else(|err| panic!("{status}: {err}"));
            assert_eq!(block, 16, "{status}");

            let err = engine_over(vec![refused])
                .provider()
                .get_block_number()
                .await
                .unwrap_err();
            assert!(err.as_error_resp().is_none(), "{status}: {err}");
            assert!(crate::redact::never_reached_a_node(&err), "{status}: {err}");
        }
    }

    /// A broadcast that one node refuses while the other endpoint cannot be
    /// reached reports the refusal: the transaction reached only the node
    /// that refused it. Fee repair sets a refused attempt aside on exactly
    /// this reply.
    #[tokio::test]
    async fn a_refusal_is_not_lost_to_an_endpoint_that_was_never_reached() {
        use alloy::providers::Provider;

        let refuses = endpoint_answering(
            "200 OK",
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"replacement transaction underpriced"}}"#,
        )
        .await;
        let (dead, _) = url_with_keys();
        let unauthorized = endpoint_answering("401 Unauthorized", "unauthorized").await;
        for other in [dead, unauthorized] {
            for urls in [
                vec![refuses.clone(), other.clone()],
                vec![other.clone(), refuses.clone()],
            ] {
                let err = engine_over(urls)
                    .provider()
                    .raw_request::<_, alloy::primitives::B256>(
                        "eth_sendRawTransaction".into(),
                        ("0x0201",),
                    )
                    .await
                    .unwrap_err();
                let payload = err
                    .as_error_resp()
                    .unwrap_or_else(|| panic!("the refusal was lost: {err}"));
                assert_eq!(payload.message, "replacement transaction underpriced");
            }
        }
    }

    /// A gateway's 408 or 5xx to a broadcast may follow delivery. The
    /// broadcast is not retried on that endpoint: a retry that then failed
    /// to connect would be the only error passed up, proof that nothing
    /// was sent, and the other node's refusal would read as definite. Fee
    /// repair would set aside a replacement that may be pending.
    #[tokio::test]
    async fn a_broadcast_is_not_retried_after_a_gateway_error() {
        use alloy::providers::Provider;

        let refuses = endpoint_answering(
            "200 OK",
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"replacement transaction underpriced"}}"#,
        )
        .await;
        for status in [
            "504 Gateway Timeout",
            "502 Bad Gateway",
            "503 Service Unavailable",
            "408 Request Timeout",
        ] {
            for gateway_first in [true, false] {
                let gateway = endpoint_answering_once(
                    status,
                    r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32603,"message":"upstream request timeout"}}"#,
                )
                .await;
                let urls = if gateway_first {
                    vec![gateway, refuses.clone()]
                } else {
                    vec![refuses.clone(), gateway]
                };
                let err = engine_over(urls)
                    .provider()
                    .raw_request::<_, alloy::primitives::B256>(
                        "eth_sendRawTransaction".into(),
                        ("0x0201",),
                    )
                    .await
                    .unwrap_err();
                assert!(
                    err.as_error_resp().is_none(),
                    "{status}: a refusal hid a send that may have been delivered: {err}"
                );
                assert!(err.to_string().contains(&status[..3]), "{status}: {err}");
            }
        }

        // A read is still retried on the same endpoint: here the retry
        // finds the gateway gone.
        let gateway = endpoint_answering_once("503 Service Unavailable", "").await;
        let err = engine_over(vec![gateway])
            .provider()
            .get_block_number()
            .await
            .unwrap_err();
        assert!(
            crate::redact::never_reached_a_node(&err),
            "the read was not retried: {err}"
        );
    }

    #[tokio::test]
    async fn transport_errors_name_the_origin_not_the_url() {
        use alloy::providers::Provider;

        let (url, origin) = url_with_keys();
        let mut spec = ChainSpec::anvil_default();
        spec.rpc_urls = vec![url];
        spec.rpc_endpoints.clear();
        let engine = RpcEngine::build(&spec).expect("build engine");
        let err = engine
            .provider()
            .get_block_number()
            .await
            .unwrap_err()
            .to_string();
        assert_no_keys(&err);
        assert!(
            err.contains(&format!("connection failed ({origin})")),
            "{err}"
        );
    }

    /// A server or proxy may quote the request line back in a body it sends
    /// with an error. The body still reaches the error, but the URL's path
    /// and query, where vendors put keys, do not: not in an HTTP error, a
    /// broadcast's gateway error, or a 200 whose body is not JSON-RPC.
    #[tokio::test]
    async fn a_key_the_server_echoes_does_not_reach_the_error() {
        use alloy::providers::Provider;

        for status in ["404 Not Found", "502 Bad Gateway", "200 OK"] {
            let addr = endpoint_echoing_the_request(status).await;
            let engine = engine_over(vec![format!(
                "http://user:USERINFO-KEY@{addr}/v2/PATH-KEY?apikey=QUERY-KEY"
            )]);
            let read = engine
                .provider()
                .get_block_number()
                .await
                .unwrap_err()
                .to_string();
            let send = engine
                .provider()
                .raw_request::<_, alloy::primitives::B256>(
                    "eth_sendRawTransaction".into(),
                    ("0x0201",),
                )
                .await
                .unwrap_err()
                .to_string();
            for err in [read, send] {
                assert_no_keys(&err);
                assert!(
                    err.contains("Cannot POST <redacted>?<redacted>"),
                    "{status}: {err}"
                );
            }
        }
    }

    /// Collects everything a tracing subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<parking_lot::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        /// Capture debug logs on this thread until the guard drops.
        fn debug_logs(&self) -> tracing::subscriber::DefaultGuard {
            let writer = self.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            tracing::subscriber::set_default(subscriber)
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().clone()).unwrap()
        }
    }

    #[tokio::test]
    async fn probe_logs_name_the_origin_not_the_url() {
        let (raw, origin) = url_with_keys();
        let spec = EndpointSpec {
            url: raw.clone(),
            weight: 100,
            cu_per_sec: None,
            max_rps: None,
            http_only: false,
        };
        let (url, _) = classify_endpoint(&spec).unwrap();
        let target = ProbeTarget {
            idx: 0,
            url: raw.clone(),
            client: RpcClient::new(build_http_stack(&url, &spec, reqwest::Client::new()), false),
        };
        let health = HealthRegistry::new(vec![raw]);

        let captured = Captured::default();
        let _guard = captured.debug_logs();
        run_probe_round("test", &[target], &health).await;

        let logs = captured.text();
        assert!(logs.contains("rpc.health.probe_failed"), "{logs}");
        assert!(logs.contains(&origin), "{logs}");
        assert_no_keys(&logs);
    }

    /// The pool's own lines about live calls: the failed call and the
    /// cooldown that repeated failures arm.
    #[tokio::test]
    async fn live_call_logs_name_the_origin_not_the_url() {
        use alloy::providers::Provider;

        let (raw, origin) = url_with_keys();
        let captured = Captured::default();
        let _guard = captured.debug_logs();
        let engine = engine_over(vec![raw]);
        for _ in 0..6 {
            engine.provider().get_block_number().await.unwrap_err();
        }

        let logs = captured.text();
        assert!(logs.contains("rpc.pool.endpoint_failed"), "{logs}");
        assert!(logs.contains("rpc.health.cooldown_set"), "{logs}");
        assert!(logs.contains(&origin), "{logs}");
        assert_no_keys(&logs);
    }
}
