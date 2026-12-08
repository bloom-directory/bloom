//! Health-ranked endpoint pool: the fan-out over a chain's HTTP endpoints.
//!
//! This replaces alloy's `FallbackLayer`, which ranked endpoints only by
//! its own call history. An endpoint it had never called scored the same
//! as one that had only failed, and a stable sort kept configured order on
//! ties, so endpoints after the first `active_transport_count` were never
//! called (#527).
//!
//! Each call ranks endpoints with [`HealthRegistry::selection_order`],
//! which the probe loop and live call outcomes both feed. The top
//! [`RACE_WIDTH`] endpoints are raced in parallel, as before. What happens
//! when that whole window fails depends on the request:
//!
//! - **Reads** move on to the next window of the ranking, until an
//!   endpoint answers or every configured endpoint has failed. An
//!   endpoint that never answers fails when its HTTP request times out
//!   (`REQUEST_TIMEOUT` in `transport.rs`), so it can delay a read but
//!   not stall it.
//! - **Submissions** (any method named `<namespace>_send…`, such as
//!   `eth_sendRawTransaction`) stay in the first window. They are offered
//!   to at most [`RACE_WIDTH`] endpoints, the same count as before this
//!   pool existed, so a failed broadcast is never re-sent to further
//!   endpoints, nor retried on an endpoint whose gateway answered 408 or a
//!   5xx (see `EndpointHttp`). Reconciliation after an ambiguous send stays
//!   the caller's job.
//!
//! A batch containing any submission is dispatched as a submission.
//!
//! An endpoint that replies with a JSON-RPC error (a revert, "nonce too
//! low", an unknown block) has answered. The retry layer below the pool
//! passes that reply up as a response, as if it were a result, so the pool
//! turns it into `TransportError::ErrorResp`, as alloy's RPC client reports
//! it to the caller anyway. The pool treats it as the endpoint's answer,
//! not as a failure:
//!
//! - It is not recorded in endpoint health, for or against. A revert says
//!   nothing about the endpoint, while a reply such as "invalid project
//!   id" says the endpoint is unusable; the probe loop, which sends only
//!   `eth_blockNumber`, tells the two apart. Counting every reply as a
//!   success would rank an endpoint that answers everything with an error
//!   above working ones.
//! - A read takes the first answer in its race, a result or an error
//!   reply, as alloy's `FallbackLayer` does, and that answer ends the read.
//!   Waiting past an error reply for a result would hold every revert until
//!   the slowest endpoint in the window answered or timed out, and would
//!   let a lagging node's result override the revert an up-to-date node
//!   reported. Moving on would only send the same request to more
//!   endpoints.
//! - Except a reply that says only that this node cannot serve the
//!   request: it does not have the block or the state the request names,
//!   or does not offer the method (`reply::is_unavailable_here`). Another
//!   node may well serve it, so the read waits for the rest of its window
//!   and moves on as if the endpoint had failed. That reply is reported
//!   only if no endpoint returns a result, ahead of any transport error,
//!   so a pinned session still sees "unknown block" and falls back.
//!   geth's bare "header not found", which a load-balanced provider
//!   returns while one of its backends lags, is first retried on the same
//!   endpoint (`BloomRetryPolicy`), since a chain may have no other
//!   endpoint up. If every retry gets it, the endpoint's reply is what the
//!   pool sees, not the exhausted retry ([`reply_behind_exhausted_retry`]).
//! - So a read reports an error reply rather than a transport error: a
//!   revert the node sends as a JSON-RPC reply is never reported as an
//!   unreachable endpoint. Callers rely on this: a pre-broadcast simulation
//!   reads a transport error as "simulation unavailable" and lets the
//!   transaction through. A JSON-RPC error sent with a 4xx HTTP status, or
//!   a revert sent with any status, is an error reply too (see
//!   `EndpointHttp`), except with 401, 402 or 403, which refuse the
//!   endpoint's key or quota.
//! - A submission waits for every endpoint in its window, since one may
//!   return the transaction hash while another refuses. If none does, it
//!   reports, in this order of preference: a reply saying the node already
//!   has the transaction, which proves it was accepted; a transport error
//!   after which the transaction may have reached a node, or a reply
//!   saying the node timed out (`reply::is_timeout_reply`), since that
//!   node may have accepted it anyway, so the outcome is
//!   unknown and a refusal from the other endpoint must not make it look
//!   definite; a refusal; and only then a transport error that proves the
//!   transaction never reached a node, a failed connection or a refused
//!   API key (`redact::never_reached_a_node`). With one of two endpoints
//!   down, the other's refusal is therefore what the caller sees. Callers
//!   finalize an already known send, reconcile an unknown one, and set
//!   aside an attempt that a node refused.
//!
//! Only transport errors (connection failures, timeouts, HTTP error
//! statuses without a JSON-RPC answer in the body, a refused API key,
//! retries exhausted on rate limits) count against an endpoint.

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::transports::{BoxTransport, TransportError, TransportErrorKind, TransportFut};
use futures::stream::{FuturesUnordered, StreamExt};
use tower::Service;
use tracing::{debug, warn};

use crate::health::{CooldownDecision, HealthRegistry};
use crate::redact::{is_refused_by_provider, never_reached_a_node};
use crate::reply::{is_already_known, is_timeout_reply, is_unavailable_here};

/// Endpoints raced in parallel per window. Two balances tail latency
/// against duplicate load on public endpoints, and is the count every
/// submission was already offered to.
pub(crate) const RACE_WIDTH: usize = 2;

/// How a request may be spread across endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dispatch {
    /// Race each window in turn until an endpoint answers.
    Read,
    /// Race the first window only.
    Submission,
}

impl Dispatch {
    fn of(req: &RequestPacket) -> Self {
        if req.method_names().any(is_submission) {
            Self::Submission
        } else {
            Self::Read
        }
    }
}

/// True for methods that submit something to the network rather than read
/// from it: `eth_sendRawTransaction`, `eth_sendBundle`,
/// `personal_sendTransaction` and the like.
pub(crate) fn is_submission(method: &str) -> bool {
    method
        .split_once('_')
        .is_some_and(|(_, name)| name.starts_with("send"))
}

/// True when the endpoint answered with a JSON-RPC error rather than
/// failing to answer at all.
fn is_error_reply(err: &TransportError) -> bool {
    err.as_error_resp().is_some()
}

/// A single response carrying a JSON-RPC error, as
/// `TransportError::ErrorResp`. alloy's retry layer passes such a response
/// up as a success, and without this the pool would take a revert or a
/// refusal for a result: a race would end on it as if it had succeeded,
/// and the endpoint would be recorded as working. A batch is left as it
/// is, so each of its requests gets its own response.
fn error_reply_as_err(response: ResponsePacket) -> Result<ResponsePacket, TransportError> {
    match &response {
        ResponsePacket::Single(_) => match response.as_error() {
            Some(payload) => Err(TransportError::ErrorResp(payload.clone())),
            None => Ok(response),
        },
        ResponsePacket::Batch(_) => Ok(response),
    }
}

/// The node's reply, when alloy's retry layer ran out of retries on a
/// reply saying only that the node cannot serve the request: geth's bare
/// "header not found", which it retries because a lagging backend behind a
/// load balancer sends it. alloy keeps the last error as the source of its
/// "Max retries exceeded" error. Taking the reply back out keeps the
/// endpoint's answer an answer, as if it had not been retried: it is not
/// counted against the endpoint's health, a read waits past it for the
/// other endpoints, and if none returns a result it is what the read
/// reports, so a pinned session falls back and a simulation sees a node's
/// reply rather than an unreachable endpoint. Any other exhausted retry,
/// such as one on a rate limit, stays a transport error.
fn reply_behind_exhausted_retry(err: TransportError) -> TransportError {
    let TransportError::Transport(TransportErrorKind::Custom(exhausted)) = &err else {
        return err;
    };
    match exhausted
        .source()
        .and_then(|last| last.downcast_ref::<TransportError>())
        .and_then(TransportError::as_error_resp)
    {
        Some(reply) if is_unavailable_here(reply) => TransportError::ErrorResp(reply.clone()),
        _ => err,
    }
}

/// Whether an error is a read's answer, which ends the read: an error
/// reply, unless it says only that this endpoint cannot serve the request.
fn ends_a_read(err: &TransportError) -> bool {
    err.as_error_resp()
        .is_some_and(|payload| !is_unavailable_here(payload))
}

/// The errors a request's endpoints produced, kept so the right one is
/// returned.
///
/// A read records only replies saying the endpoint cannot serve it, and
/// transport errors: any other reply ends the read ([`ends_a_read`]). So
/// `error_reply` and `already_known` are a submission's alone.
#[derive(Default)]
struct Outcome {
    /// A submission's first error reply other than those below: a refusal.
    error_reply: Option<TransportError>,
    /// The first reply saying the endpoint cannot serve the request.
    unavailable: Option<TransportError>,
    /// A submission's reply saying the node already has the transaction.
    already_known: Option<TransportError>,
    /// The last transport error after which the request may have reached a
    /// node, or reply saying the node gave up on it.
    transport_error: Option<TransportError>,
    /// A transport error proving the request never reached a node: the
    /// last one, unless an earlier one was a provider refusing the key.
    not_sent: Option<TransportError>,
}

impl Outcome {
    fn record(&mut self, err: TransportError, dispatch: Dispatch) {
        match err.as_error_resp() {
            None if never_reached_a_node(&err) => {
                // A provider refusing the key says more than a failed
                // connection, and a simulation refuses on it, so it is kept
                // whichever endpoint failed last.
                let keep_refusal = self.not_sent.as_ref().is_some_and(is_refused_by_provider);
                if is_refused_by_provider(&err) || !keep_refusal {
                    self.not_sent = Some(err);
                }
            }
            None => self.transport_error = Some(err),
            // Every reply a read records says the endpoint cannot serve it,
            // whatever else its wording matches below.
            Some(_) if dispatch == Dispatch::Read => {
                self.unavailable.get_or_insert(err);
            }
            Some(payload) if is_already_known(payload) => {
                self.already_known.get_or_insert(err);
            }
            // The node gave up on the request without saying whether it
            // took the transaction, so this is an unknown outcome, ranked
            // as a transport error that may have followed delivery.
            Some(payload) if is_timeout_reply(payload) => self.transport_error = Some(err),
            Some(payload) if is_unavailable_here(payload) => {
                self.unavailable.get_or_insert(err);
            }
            Some(_) => {
                self.error_reply.get_or_insert(err);
            }
        }
    }

    /// The error that reports a request no endpoint answered. A read
    /// reports a reply saying an endpoint cannot serve it, since that is a
    /// node's answer and a pinned session falls back on it; then a
    /// transport error. A submission reports "already known" if it got it,
    /// since the transaction was accepted; then a transport error after
    /// which the transaction may have reached a node, since that node may
    /// have accepted it and the outcome is unknown; then a refusal; then a
    /// reply saying the node cannot serve it; and last an error proving the
    /// transaction never reached a node.
    fn into_error(self, dispatch: Dispatch) -> TransportError {
        let reported = match dispatch {
            Dispatch::Read => self.unavailable.or(self.transport_error).or(self.not_sent),
            Dispatch::Submission => self
                .already_known
                .or(self.transport_error)
                .or(self.error_reply)
                .or(self.unavailable)
                .or(self.not_sent),
        };
        reported.unwrap_or_else(|| TransportErrorKind::custom_str("no RPC endpoints available"))
    }
}

/// One HTTP endpoint in the pool. Its position matches its index in the
/// [`HealthRegistry`].
pub(crate) struct PoolEndpoint {
    /// Redacted URL, safe to log.
    pub(crate) label: String,
    pub(crate) transport: BoxTransport,
}

/// The fan-out over a chain's HTTP endpoints. Cheap to clone.
#[derive(Clone)]
pub(crate) struct EndpointPool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    chain: String,
    endpoints: Vec<PoolEndpoint>,
    health: HealthRegistry,
    race_width: usize,
}

impl EndpointPool {
    /// Build a pool over `endpoints`. `health` must track the same
    /// endpoints in the same order.
    pub(crate) fn new(chain: String, endpoints: Vec<PoolEndpoint>, health: HealthRegistry) -> Self {
        debug_assert_eq!(endpoints.len(), health.len());
        let race_width = RACE_WIDTH.min(endpoints.len()).max(1);
        Self {
            inner: Arc::new(PoolInner {
                chain,
                endpoints,
                health,
                race_width,
            }),
        }
    }

    /// Endpoints raced in parallel per window.
    pub(crate) fn race_width(&self) -> usize {
        self.inner.race_width
    }
}

impl PoolInner {
    async fn dispatch(&self, req: RequestPacket) -> Result<ResponsePacket, TransportError> {
        let order: Vec<usize> = self
            .health
            .selection_order()
            .into_iter()
            .filter(|&idx| idx < self.endpoints.len())
            .collect();
        let dispatch = Dispatch::of(&req);
        let windows: Vec<&[usize]> = match dispatch {
            Dispatch::Read => order.chunks(self.race_width).collect(),
            Dispatch::Submission => order.chunks(self.race_width).take(1).collect(),
        };

        let mut outcome = Outcome::default();
        for (n, window) in windows.iter().enumerate() {
            if n > 0 {
                debug!(
                    chain = %self.chain,
                    endpoints = ?window,
                    "rpc.pool.failover"
                );
            }
            if let Some(answer) = self.race(window, &req, dispatch, &mut outcome).await {
                return answer;
            }
        }
        Err(outcome.into_error(dispatch))
    }

    /// Call every endpoint in `window` in parallel and return the answer
    /// that ends the request, if one comes. A read ends on the first
    /// result, or on the first error reply that is the node's answer
    /// ([`ends_a_read`]); an error reply that is a node's answer ends it
    /// for good, since asking more endpoints would only repeat the request,
    /// which alloy never did either. A submission ends only on a success,
    /// since another endpoint may still return the hash after one refuses.
    /// Calls still in flight when the race ends are dropped. Every other
    /// error is recorded in `outcome`, which reports the request if no
    /// window ends it (see [`Outcome::into_error`]).
    async fn race(
        &self,
        window: &[usize],
        req: &RequestPacket,
        dispatch: Dispatch,
        outcome: &mut Outcome,
    ) -> Option<Result<ResponsePacket, TransportError>> {
        let mut in_flight: FuturesUnordered<_> = window
            .iter()
            .map(|&idx| self.call_endpoint(idx, req.clone()))
            .collect();
        while let Some(result) = in_flight.next().await {
            match result {
                Ok(response) => return Some(Ok(response)),
                Err(err) if dispatch == Dispatch::Read && ends_a_read(&err) => {
                    return Some(Err(err));
                }
                Err(err) => outcome.record(err, dispatch),
            }
        }
        None
    }

    /// Return a future that calls one endpoint and records the outcome in
    /// the health registry. Nothing is sent until the future is polled,
    /// and a race drops the calls still pending once one endpoint answers,
    /// so an endpoint that loses a race may never see the request and its
    /// outcome is not recorded.
    fn call_endpoint(
        &self,
        idx: usize,
        req: RequestPacket,
    ) -> impl Future<Output = Result<ResponsePacket, TransportError>> + '_ {
        let endpoint = &self.endpoints[idx];
        let mut transport = endpoint.transport.clone();
        let started = Instant::now();
        let call = transport.call(req);
        async move {
            let result = call
                .await
                .map_err(reply_behind_exhausted_retry)
                .and_then(error_reply_as_err);
            match &result {
                Ok(_) => self.health.record_success(idx, started.elapsed(), None),
                // The endpoint answered, but whether the reply reflects on
                // the endpoint (an invalid API key) or only on the request
                // (a revert) is the probe loop's to judge.
                Err(err) if is_error_reply(err) => {}
                Err(err) => {
                    let decision = self.health.record_failure(idx, true, None);
                    debug!(
                        chain = %self.chain,
                        idx,
                        url = %endpoint.label,
                        error = %err,
                        "rpc.pool.endpoint_failed"
                    );
                    emit_cooldown_event(&self.chain, idx, &endpoint.label, decision);
                }
            }
            result
        }
    }
}

impl Service<RequestPacket> for EndpointPool {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.dispatch(req).await })
    }
}

/// Log a cooldown armed by a probe or a live call. `label` must already be
/// redacted.
pub(crate) fn emit_cooldown_event(
    chain: &str,
    idx: usize,
    label: &str,
    decision: CooldownDecision,
) {
    match decision {
        CooldownDecision::None => {}
        CooldownDecision::Fresh(d) => {
            warn!(
                chain = %chain,
                idx,
                url = %label,
                cooldown_secs = d.as_secs(),
                "rpc.health.cooldown_set"
            );
        }
        CooldownDecision::Chronic(d) => {
            warn!(
                chain = %chain,
                idx,
                url = %label,
                cooldown_secs = d.as_secs(),
                "rpc.health.chronic_failer_escalated"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use alloy::rpc::json_rpc::{ErrorPayload, Id, Request, Response, ResponsePayload};
    use alloy::transports::IntoBoxTransport;
    use tower::ServiceBuilder;

    use crate::transport::{DEFAULT_CU_PER_SEC, retry_layer};

    /// What a [`MockEndpoint`] does with each request.
    #[derive(Clone, Copy)]
    enum Behaviour {
        /// Answers `"0x1"`.
        Answers,
        /// Fails with a transport error after which the request may have
        /// reached a node, like a timeout.
        Down,
        /// Fails to connect, so the request never reached a node.
        Unreachable,
        /// The provider refuses the endpoint's key with 401.
        KeyRefused,
        /// Replies that it gave up on the request, as geth does when its
        /// handler times out, possibly after taking the transaction.
        GivesUp,
        /// Replies that it does not have the block, as anvil does for an
        /// unknown block hash.
        UnknownBlock,
        /// Replies that it does not offer the method.
        Unsupported,
        /// Replies with geth's exact wording for a block it does not have,
        /// which alloy's retry policy retries.
        HeaderNotFound,
        /// Replies that the caller is rate limited, which alloy retries.
        RateLimited,
        /// Replies with a JSON-RPC error, like a node reporting a revert.
        Reverts,
        /// Refuses a transaction with a JSON-RPC error, as a node does when
        /// a replacement is underpriced.
        Refuses,
        /// Says it already has the transaction.
        AlreadyKnown,
    }

    /// A transport that counts the calls it receives and handles each as
    /// its [`Behaviour`] says, optionally after a delay, and optionally
    /// switching to another behaviour after a number of calls.
    #[derive(Clone)]
    struct MockEndpoint {
        behaviour: Behaviour,
        later: Option<(usize, Behaviour)>,
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    impl MockEndpoint {
        fn new(healthy: bool) -> Self {
            Self::with(if healthy {
                Behaviour::Answers
            } else {
                Behaviour::Down
            })
        }

        fn with(behaviour: Behaviour) -> Self {
            Self {
                behaviour,
                later: None,
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn after(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        /// Behave as `behaviour` from call number `calls` + 1 on.
        fn then_after(mut self, calls: usize, behaviour: Behaviour) -> Self {
            self.later = Some((calls, behaviour));
            self
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Service<RequestPacket> for MockEndpoint {
        type Response = ResponsePacket;
        type Error = TransportError;
        type Future = TransportFut<'static>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: RequestPacket) -> Self::Future {
            let earlier = self.calls.fetch_add(1, Ordering::SeqCst);
            let behaviour = match self.later {
                Some((calls, later)) if earlier >= calls => later,
                _ => self.behaviour,
            };
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let id = req
                    .requests()
                    .first()
                    .map(|r| r.id().clone())
                    .unwrap_or(Id::None);
                let payload = match behaviour {
                    Behaviour::Down => {
                        return Err(TransportErrorKind::custom_str("request timed out"));
                    }
                    Behaviour::Unreachable => {
                        return Err(crate::redact::EndpointFailure::unreachable("http://mock"));
                    }
                    Behaviour::KeyRefused => {
                        return Err(TransportErrorKind::http_error(
                            401,
                            r#"{"error":"Must be authenticated!"}"#.into(),
                        ));
                    }
                    Behaviour::UnknownBlock => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32001,"message":"Resource not found"}"#)
                            .unwrap(),
                    ),
                    Behaviour::GivesUp => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32002,"message":"request timed out"}"#)
                            .unwrap(),
                    ),
                    Behaviour::HeaderNotFound => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32000,"message":"header not found"}"#)
                            .unwrap(),
                    ),
                    Behaviour::RateLimited => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32005,"message":"rate limited"}"#)
                            .unwrap(),
                    ),
                    Behaviour::Unsupported => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32601,"message":"method not found"}"#)
                            .unwrap(),
                    ),
                    Behaviour::Answers => {
                        ResponsePayload::Success(serde_json::value::to_raw_value("0x1").unwrap())
                    }
                    Behaviour::Reverts => ResponsePayload::Failure(revert_payload()),
                    Behaviour::Refuses => ResponsePayload::Failure(refusal_payload()),
                    Behaviour::AlreadyKnown => ResponsePayload::Failure(
                        serde_json::from_str(r#"{"code":-32000,"message":"already known"}"#)
                            .unwrap(),
                    ),
                };
                Ok(ResponsePacket::Single(Response { id, payload }))
            })
        }
    }

    fn revert_payload() -> ErrorPayload {
        serde_json::from_str(r#"{"code":3,"message":"execution reverted","data":"0x"}"#).unwrap()
    }

    fn refusal_payload() -> ErrorPayload {
        serde_json::from_str(r#"{"code":-32000,"message":"replacement transaction underpriced"}"#)
            .unwrap()
    }

    /// Each mock as the pool's transport, as is.
    fn pool_of(mocks: &[MockEndpoint]) -> (EndpointPool, HealthRegistry) {
        pool_with(mocks, BoxTransport::new)
    }

    /// Each mock behind the production retry layer, which retries rate
    /// limits and passes every other JSON-RPC error reply up as a response.
    fn pool_behind_retry_layer(mocks: &[MockEndpoint]) -> (EndpointPool, HealthRegistry) {
        pool_with(mocks, |mock| {
            ServiceBuilder::new()
                .layer(retry_layer(DEFAULT_CU_PER_SEC))
                .service(mock)
                .into_box_transport()
        })
    }

    fn pool_with(
        mocks: &[MockEndpoint],
        transport: impl Fn(MockEndpoint) -> BoxTransport,
    ) -> (EndpointPool, HealthRegistry) {
        let health = HealthRegistry::new((0..mocks.len()).map(|i| format!("http://mock/{i}")));
        let endpoints = mocks
            .iter()
            .enumerate()
            .map(|(i, m)| PoolEndpoint {
                label: format!("http://mock/{i}"),
                transport: transport(m.clone()),
            })
            .collect();
        (
            EndpointPool::new("test".into(), endpoints, health.clone()),
            health,
        )
    }

    fn calls(mocks: &[MockEndpoint]) -> Vec<usize> {
        mocks.iter().map(MockEndpoint::calls).collect()
    }

    /// The JSON-RPC error code a failed call carries, if it was an error
    /// reply rather than a transport error.
    fn error_reply_code(result: Result<ResponsePacket, TransportError>) -> Option<i64> {
        result
            .expect_err("the call fails")
            .as_error_resp()
            .map(|payload| payload.code)
    }

    fn request(method: &'static str) -> RequestPacket {
        RequestPacket::Single(Request::new(method, Id::Number(1), ()).serialize().unwrap())
    }

    async fn send(
        pool: &EndpointPool,
        method: &'static str,
    ) -> Result<ResponsePacket, TransportError> {
        pool.clone().call(request(method)).await
    }

    #[test]
    fn submissions_are_recognised_by_method_name() {
        assert_eq!(Dispatch::of(&request("eth_blockNumber")), Dispatch::Read);
        assert_eq!(Dispatch::of(&request("eth_call")), Dispatch::Read);
        assert_eq!(
            Dispatch::of(&request("eth_sendRawTransaction")),
            Dispatch::Submission
        );
        assert_eq!(
            Dispatch::of(&request("eth_sendBundle")),
            Dispatch::Submission
        );
        let batch: RequestPacket = [
            Request::new("eth_blockNumber", Id::Number(1), ())
                .serialize()
                .unwrap(),
            Request::new("eth_sendRawTransaction", Id::Number(2), ())
                .serialize()
                .unwrap(),
        ]
        .into_iter()
        .collect();
        assert_eq!(Dispatch::of(&batch), Dispatch::Submission);
    }

    #[tokio::test]
    async fn read_reaches_third_endpoint_when_first_two_fail() {
        // Regression for #527.
        let mocks = [
            MockEndpoint::new(false),
            MockEndpoint::new(false),
            MockEndpoint::new(true),
        ];
        let (pool, _) = pool_of(&mocks);
        send(&pool, "eth_chainId")
            .await
            .expect("third endpoint answers");
        assert_eq!(
            mocks.iter().map(MockEndpoint::calls).collect::<Vec<_>>(),
            vec![1, 1, 1]
        );
    }

    #[tokio::test]
    async fn later_reads_start_from_the_endpoint_that_answered() {
        let mocks = [
            MockEndpoint::new(false),
            MockEndpoint::new(false),
            MockEndpoint::new(true),
        ];
        let (pool, _) = pool_of(&mocks);
        send(&pool, "eth_chainId").await.unwrap();
        send(&pool, "eth_chainId").await.unwrap();
        // The second read races endpoint 2, now proven, with the first
        // failing endpoint (0), and never reaches endpoint 1.
        assert_eq!(
            mocks.iter().map(MockEndpoint::calls).collect::<Vec<_>>(),
            vec![2, 1, 2]
        );
    }

    #[tokio::test]
    async fn read_fails_only_after_every_endpoint_fails() {
        let mocks = [
            MockEndpoint::new(false),
            MockEndpoint::new(false),
            MockEndpoint::new(false),
        ];
        let (pool, _) = pool_of(&mocks);
        send(&pool, "eth_chainId")
            .await
            .expect_err("no endpoint answers");
        assert_eq!(
            mocks.iter().map(MockEndpoint::calls).collect::<Vec<_>>(),
            vec![1, 1, 1]
        );
    }

    #[tokio::test]
    async fn submission_is_not_offered_past_the_race_width() {
        let mocks = [
            MockEndpoint::new(false),
            MockEndpoint::new(false),
            MockEndpoint::new(true),
        ];
        let (pool, _) = pool_of(&mocks);
        send(&pool, "eth_sendRawTransaction")
            .await
            .expect_err("the first window failed and submissions stop there");
        assert_eq!(
            mocks.iter().map(MockEndpoint::calls).collect::<Vec<_>>(),
            vec![1, 1, 0]
        );
    }

    #[tokio::test]
    async fn healthy_later_endpoint_is_selected_on_its_measurements() {
        let mocks = [
            MockEndpoint::new(true),
            MockEndpoint::new(true),
            MockEndpoint::new(true),
        ];
        let (pool, health) = pool_of(&mocks);
        // Probe results: endpoint 1 failed one of its two probes, though it
        // is the fastest; endpoint 2 answered every probe.
        health.record_success(0, Duration::from_millis(900), None);
        health.record_failure(1, true, None);
        health.record_success(1, Duration::from_millis(50), None);
        health.record_success(2, Duration::from_millis(1_500), None);
        send(&pool, "eth_chainId").await.unwrap();
        assert_eq!(
            mocks[1].calls(),
            0,
            "the less reliable endpoint is not raced"
        );
        assert_eq!(mocks[2].calls(), 1, "the reliable later endpoint is raced");
    }

    #[tokio::test]
    async fn a_faster_backup_does_not_displace_healthy_earlier_endpoints() {
        let mocks = [
            MockEndpoint::new(true),
            MockEndpoint::new(true),
            MockEndpoint::new(true),
        ];
        let (pool, health) = pool_of(&mocks);
        // An operator's private primary and secondary, then a faster public
        // backup, all answering every probe.
        health.record_success(0, Duration::from_millis(1_500), None);
        health.record_success(1, Duration::from_millis(900), None);
        health.record_success(2, Duration::from_millis(50), None);
        send(&pool, "eth_chainId").await.unwrap();
        assert_eq!(
            mocks[0].calls(),
            1,
            "the first configured endpoint is raced"
        );
        assert_eq!(mocks[2].calls(), 0, "the faster backup is not raced");
    }

    #[tokio::test]
    async fn cooled_down_endpoint_is_tried_after_healthy_ones() {
        let mocks = [
            MockEndpoint::new(true),
            MockEndpoint::new(true),
            MockEndpoint::new(true),
        ];
        let (pool, health) = pool_of(&mocks);
        for _ in 0..5 {
            health.record_failure(0, true, None);
        }
        assert_eq!(health.cooled_down_indices(), vec![0]);
        send(&pool, "eth_chainId").await.unwrap();
        assert_eq!(mocks[0].calls(), 0, "the cooled-down endpoint waits");
    }

    #[tokio::test]
    async fn single_endpoint_pool_races_alone() {
        let mocks = [MockEndpoint::new(true)];
        let (pool, _) = pool_of(&mocks);
        assert_eq!(pool.race_width(), 1);
        send(&pool, "eth_chainId").await.unwrap();
        assert_eq!(mocks[0].calls(), 1);
    }

    #[tokio::test]
    async fn revert_ends_a_read_and_is_not_masked_by_a_dead_later_endpoint() {
        // Two endpoints report the revert; the third is down. Moving on to
        // it would turn the revert into a connection error, which a
        // pre-broadcast simulation reads as "unavailable".
        let mocks = [
            MockEndpoint::with(Behaviour::Reverts),
            MockEndpoint::with(Behaviour::Reverts),
            MockEndpoint::with(Behaviour::Down),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        assert_eq!(error_reply_code(send(&pool, "eth_call").await), Some(3));
        assert_eq!(mocks[2].calls(), 0, "the read stopped at the revert");
    }

    #[tokio::test]
    async fn revert_is_returned_over_a_slower_transport_error() {
        let mocks = [
            MockEndpoint::with(Behaviour::Reverts),
            MockEndpoint::with(Behaviour::Down).after(Duration::from_millis(50)),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        assert_eq!(error_reply_code(send(&pool, "eth_call").await), Some(3));
    }

    #[tokio::test]
    async fn a_read_takes_the_first_answer() {
        // A revert does not wait for a slower endpoint's result: that
        // endpoint may be lagging behind the state that reverts, or may not
        // answer until it times out.
        let mocks = [
            MockEndpoint::with(Behaviour::Reverts),
            MockEndpoint::with(Behaviour::Answers).after(Duration::from_secs(5)),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        let started = Instant::now();
        assert_eq!(error_reply_code(send(&pool, "eth_call").await), Some(3));
        assert!(started.elapsed() < Duration::from_secs(1));

        // A result that comes first wins the same way.
        let mocks = [
            MockEndpoint::with(Behaviour::Reverts).after(Duration::from_millis(50)),
            MockEndpoint::with(Behaviour::Answers),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        let response = send(&pool, "eth_call").await.expect("the result wins");
        assert!(response.as_error().is_none());
    }

    #[tokio::test]
    async fn a_submission_waits_past_a_refusal_for_the_hash() {
        // One node refuses the transaction that another accepts.
        let mocks = [
            MockEndpoint::with(Behaviour::Refuses),
            MockEndpoint::with(Behaviour::Answers).after(Duration::from_millis(50)),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        let response = send(&pool, "eth_sendRawTransaction")
            .await
            .expect("the hash wins");
        assert!(response.as_error().is_none());
    }

    #[tokio::test]
    async fn already_known_reports_a_submission() {
        // The node has the transaction, so it was accepted, whatever the
        // other endpoint says and in either order.
        for other in [Behaviour::Down, Behaviour::Refuses] {
            for known_first in [true, false] {
                let (known, other) = (
                    MockEndpoint::with(Behaviour::AlreadyKnown),
                    MockEndpoint::with(other),
                );
                let mocks = if known_first {
                    [known, other.after(Duration::from_millis(50))]
                } else {
                    [other, known.after(Duration::from_millis(50))]
                };
                let (pool, _) = pool_behind_retry_layer(&mocks);
                let err = send(&pool, "eth_sendRawTransaction")
                    .await
                    .expect_err("no hash");
                let payload = err.as_error_resp().expect("an error reply");
                assert_eq!(payload.message, "already known");
            }
        }
    }

    #[tokio::test]
    async fn a_refusal_is_reported_over_an_endpoint_that_was_never_reached() {
        // With one of two endpoints down, the transaction reached only the
        // node that refused it, so the refusal is definite, in either order.
        for mocks in [
            [
                MockEndpoint::with(Behaviour::Refuses),
                MockEndpoint::with(Behaviour::Unreachable).after(Duration::from_millis(50)),
            ],
            [
                MockEndpoint::with(Behaviour::Unreachable),
                MockEndpoint::with(Behaviour::Refuses).after(Duration::from_millis(50)),
            ],
        ] {
            let (pool, _) = pool_behind_retry_layer(&mocks);
            assert_eq!(
                error_reply_code(send(&pool, "eth_sendRawTransaction").await),
                Some(-32000)
            );
        }

        // Unreachable everywhere, the connection error is what there is.
        let mocks = [
            MockEndpoint::with(Behaviour::Unreachable),
            MockEndpoint::with(Behaviour::Unreachable),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        let err = send(&pool, "eth_sendRawTransaction")
            .await
            .expect_err("nothing was sent");
        assert!(never_reached_a_node(&err), "{err}");
    }

    #[tokio::test]
    async fn a_timeout_reply_keeps_a_send_unknown_over_a_refusal() {
        // The node that timed out may still have taken the transaction, so
        // the other node's refusal does not make the outcome definite, in
        // either order.
        for mocks in [
            [
                MockEndpoint::with(Behaviour::Refuses),
                MockEndpoint::with(Behaviour::GivesUp).after(Duration::from_millis(50)),
            ],
            [
                MockEndpoint::with(Behaviour::GivesUp),
                MockEndpoint::with(Behaviour::Refuses).after(Duration::from_millis(50)),
            ],
        ] {
            let (pool, _) = pool_behind_retry_layer(&mocks);
            assert_eq!(
                error_reply_code(send(&pool, "eth_sendRawTransaction").await),
                Some(-32002)
            );
        }
    }

    #[tokio::test]
    async fn a_refused_key_is_reported_over_a_failed_connection() {
        // Neither reached a node, but the refusal is what a simulation
        // refuses on, so it is reported whichever fails last.
        for dispatch in ["eth_call", "eth_sendRawTransaction"] {
            for mocks in [
                [
                    MockEndpoint::with(Behaviour::KeyRefused),
                    MockEndpoint::with(Behaviour::Unreachable).after(Duration::from_millis(50)),
                ],
                [
                    MockEndpoint::with(Behaviour::Unreachable),
                    MockEndpoint::with(Behaviour::KeyRefused).after(Duration::from_millis(50)),
                ],
            ] {
                let (pool, _) = pool_behind_retry_layer(&mocks);
                let err = send(&pool, dispatch).await.expect_err("nothing answers");
                assert!(is_refused_by_provider(&err), "{dispatch}: {err}");
            }
        }
    }

    #[tokio::test]
    async fn a_read_waits_past_an_endpoint_that_cannot_serve_it() {
        // A node without the pinned block, or without the method, answers
        // first; the node that has it answers later and wins.
        for cannot in [Behaviour::UnknownBlock, Behaviour::Unsupported] {
            let mocks = [
                MockEndpoint::with(cannot),
                MockEndpoint::with(Behaviour::Answers).after(Duration::from_millis(50)),
            ];
            let (pool, _) = pool_behind_retry_layer(&mocks);
            let response = send(&pool, "eth_getBalance")
                .await
                .expect("the endpoint that can serve it answers");
            assert!(response.as_error().is_none());
        }

        // It moves on to the next window as it would past a failure.
        let mocks = [
            MockEndpoint::with(Behaviour::UnknownBlock),
            MockEndpoint::with(Behaviour::Unsupported),
            MockEndpoint::with(Behaviour::Answers),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        send(&pool, "eth_getBalance")
            .await
            .expect("the third endpoint answers");
        assert_eq!(calls(&mocks), vec![1, 1, 1]);
    }

    #[tokio::test]
    async fn a_lagging_backend_is_asked_again_when_no_other_endpoint_answers() {
        // A load-balanced provider answers geth's bare "header not found"
        // while the backend that took the request lags, then the block.
        // With one endpoint, or the other one down, asking again is the
        // only way the read succeeds, as it did on master.
        let lone =
            [MockEndpoint::with(Behaviour::HeaderNotFound).then_after(1, Behaviour::Answers)];
        let beside_a_dead_one = [
            MockEndpoint::with(Behaviour::HeaderNotFound).then_after(1, Behaviour::Answers),
            MockEndpoint::with(Behaviour::Unreachable),
        ];
        for mocks in [&lone[..], &beside_a_dead_one[..]] {
            let (pool, health) = pool_behind_retry_layer(mocks);
            let response = send(&pool, "eth_getBalance")
                .await
                .expect("the lagging backend catches up");
            assert!(response.as_error().is_none());
            assert_eq!(mocks[0].calls(), 2);
            assert_eq!(health.snapshot()[0].success_rate, 1.0);
        }

        // A reply that does not pass in a moment, such as anvil's for an
        // unknown hash, is not asked again.
        let mocks = [MockEndpoint::with(Behaviour::UnknownBlock)];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        assert_eq!(
            error_reply_code(send(&pool, "eth_getBalance").await),
            Some(-32001)
        );
        assert_eq!(mocks[0].calls(), 1);
    }

    #[tokio::test]
    async fn an_exhausted_retry_on_a_rate_limit_stays_a_transport_error() {
        // Only a reply saying the node cannot serve the request is taken
        // out of an exhausted retry: a rate limit still counts against
        // the endpoint and is never reported as the node's answer.
        let mocks = [MockEndpoint::with(Behaviour::RateLimited)];
        let (pool, health) = pool_behind_retry_layer(&mocks);
        health.record_success(0, Duration::from_millis(5), None);
        let err = send(&pool, "eth_getBalance").await.unwrap_err();
        assert!(err.as_error_resp().is_none(), "{err}");
        assert_eq!(mocks[0].calls(), 4);
        assert!(health.snapshot()[0].success_rate < 1.0);
    }

    #[test]
    fn a_read_reports_the_reply_it_waited_past_whatever_else_it_says() {
        // A node without the block is one that cannot serve the read even
        // if its reply also says it timed out or that something is already
        // known: the read reports that reply over a later transport error,
        // so a pinned session still falls back.
        for message in [
            "Resource not found: upstream request timed out",
            "Resource not found: already known",
        ] {
            let reply: ErrorPayload =
                serde_json::from_value(serde_json::json!({ "code": -32001, "message": message }))
                    .unwrap();
            let mut outcome = Outcome::default();
            outcome.record(TransportError::ErrorResp(reply), Dispatch::Read);
            outcome.record(
                TransportErrorKind::custom_str("request timed out"),
                Dispatch::Read,
            );
            let reported = outcome.into_error(Dispatch::Read);
            assert_eq!(
                reported.as_error_resp().map(|payload| payload.code),
                Some(-32001),
                "{message}: {reported}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_no_endpoint_can_serve_reports_the_reply() {
        // "Unknown block" is what a pinned session falls back on, so it is
        // reported over a dead endpoint's transport error, in either order.
        for mocks in [
            [
                MockEndpoint::with(Behaviour::UnknownBlock),
                MockEndpoint::with(Behaviour::Down).after(Duration::from_millis(50)),
            ],
            [
                MockEndpoint::with(Behaviour::Down),
                MockEndpoint::with(Behaviour::UnknownBlock).after(Duration::from_millis(50)),
            ],
        ] {
            let (pool, _) = pool_behind_retry_layer(&mocks);
            assert_eq!(
                error_reply_code(send(&pool, "eth_getBalance").await),
                Some(-32001)
            );
        }

        // geth's bare "header not found" is retried, and when every retry
        // gets it, the pool reports the reply, not the exhausted retry,
        // and does not count it against the endpoint.
        let mocks = [
            MockEndpoint::with(Behaviour::HeaderNotFound),
            MockEndpoint::with(Behaviour::Down).after(Duration::from_millis(50)),
        ];
        let (pool, health) = pool_behind_retry_layer(&mocks);
        health.record_success(0, Duration::from_millis(5), None);
        assert_eq!(
            error_reply_code(send(&pool, "eth_getBalance").await),
            Some(-32000)
        );
        assert_eq!(mocks[0].calls(), 4, "asked, then retried three times");
        assert_eq!(health.snapshot()[0].success_rate, 1.0);

        // A revert still ends the read at once, whatever the others say.
        let mocks = [
            MockEndpoint::with(Behaviour::UnknownBlock),
            MockEndpoint::with(Behaviour::Reverts).after(Duration::from_millis(50)),
            MockEndpoint::with(Behaviour::Answers),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        assert_eq!(error_reply_code(send(&pool, "eth_call").await), Some(3));
        assert_eq!(mocks[2].calls(), 0, "the revert ended the read");
    }

    #[test]
    fn a_batch_keeps_each_response() {
        let failure = Response {
            id: Id::Number(1),
            payload: ResponsePayload::Failure(revert_payload()),
        };
        let success = Response {
            id: Id::Number(2),
            payload: ResponsePayload::Success(serde_json::value::to_raw_value("0x1").unwrap()),
        };
        let batch = ResponsePacket::Batch(vec![failure.clone(), success]);
        let kept = error_reply_as_err(batch).expect("a batch passes through");
        assert_eq!(kept.responses().len(), 2);

        let single = ResponsePacket::Single(failure);
        let err = error_reply_as_err(single).expect_err("a single error reply");
        assert_eq!(err.as_error_resp().map(|payload| payload.code), Some(3));
    }

    #[tokio::test]
    async fn error_replies_leave_health_to_the_probes() {
        let mocks = [
            MockEndpoint::with(Behaviour::Reverts),
            MockEndpoint::with(Behaviour::Reverts),
        ];
        let (pool, health) = pool_behind_retry_layer(&mocks);
        // The probe loop has put endpoint 0 in cooldown.
        for _ in 0..5 {
            health.record_failure(0, true, None);
        }
        for _ in 0..10 {
            send(&pool, "eth_call").await.expect_err("reverts");
        }
        // Replies neither clear endpoint 0's cooldown nor arm one for
        // endpoint 1.
        assert_eq!(health.cooled_down_indices(), vec![0]);
        assert!(calls(&mocks).iter().sum::<usize>() >= 10);
    }

    #[tokio::test]
    async fn submission_reports_an_unknown_outcome_over_a_refusal() {
        // The endpoint that failed may have taken the transaction before
        // its reply was lost, in either order.
        for mocks in [
            [
                MockEndpoint::with(Behaviour::Refuses),
                MockEndpoint::with(Behaviour::Down).after(Duration::from_millis(50)),
            ],
            [
                MockEndpoint::with(Behaviour::Down),
                MockEndpoint::with(Behaviour::Refuses).after(Duration::from_millis(50)),
            ],
        ] {
            let (pool, _) = pool_behind_retry_layer(&mocks);
            let result = send(&pool, "eth_sendRawTransaction").await;
            assert_eq!(error_reply_code(result), None, "a transport error");
        }

        // Refused everywhere, the refusal is the answer.
        let mocks = [
            MockEndpoint::with(Behaviour::Refuses),
            MockEndpoint::with(Behaviour::Refuses),
        ];
        let (pool, _) = pool_behind_retry_layer(&mocks);
        assert_eq!(
            error_reply_code(send(&pool, "eth_sendRawTransaction").await),
            Some(-32000)
        );
    }

    #[tokio::test]
    async fn live_failures_arm_a_cooldown() {
        let mocks = [MockEndpoint::new(false), MockEndpoint::new(false)];
        let (pool, health) = pool_of(&mocks);
        for _ in 0..5 {
            send(&pool, "eth_chainId").await.expect_err("both down");
        }
        assert_eq!(health.cooled_down_indices(), vec![0, 1]);
    }

    #[tokio::test]
    async fn live_successes_clear_a_cooldown() {
        let mocks = [MockEndpoint::new(true), MockEndpoint::new(false)];
        let (pool, health) = pool_of(&mocks);
        for _ in 0..5 {
            health.record_failure(0, true, None);
        }
        assert_eq!(health.cooled_down_indices(), vec![0]);
        // Endpoint 1 fails each race, so endpoint 0 answers both reads.
        for _ in 0..2 {
            send(&pool, "eth_chainId").await.unwrap();
        }
        assert!(health.cooled_down_indices().is_empty());
    }

    #[tokio::test]
    async fn cooled_down_endpoint_is_still_tried_when_the_others_fail() {
        let mocks = [
            MockEndpoint::new(true),
            MockEndpoint::new(false),
            MockEndpoint::new(false),
        ];
        let (pool, health) = pool_of(&mocks);
        for _ in 0..5 {
            health.record_failure(0, true, None);
        }
        assert_eq!(health.cooled_down_indices(), vec![0]);
        send(&pool, "eth_chainId")
            .await
            .expect("the cooled-down endpoint answers last");
        assert_eq!(calls(&mocks), vec![1, 1, 1]);
    }

    #[tokio::test]
    async fn live_calls_do_not_set_last_block() {
        let mocks = [MockEndpoint::new(true), MockEndpoint::new(true)];
        let (pool, health) = pool_of(&mocks);
        send(&pool, "eth_blockNumber").await.unwrap();
        assert!(health.snapshot().iter().all(|s| s.last_block.is_none()));
    }
}
