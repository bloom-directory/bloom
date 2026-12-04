//! Retry policy layered on top of alloy's `RateLimitRetryPolicy`.
//!
//! Alloy already covers HTTP 429 / 503, JSON-RPC `-32005` / `-32007`,
//! Infura's `data.rate.backoff_seconds`, "rate limited, try again in
//! Xms" messages, and `null` responses. This module adds the
//! vendor-specific patterns alloy doesn't already match (Alchemy
//! "exceeded its compute units", "over rate limit", "capacity"
//! responses) plus the HTTP 408/502/504 set that surfaces from flaky
//! frontends — sourced from [`bloom_rpc_common::retry`], the same
//! chain-neutral rule table `bloom-solana`'s transport classifies
//! against, so the two transports can't drift apart (Fix H,
//! PLAN-SOLANA-PR-FIXES.md). Deterministic JSON-RPC errors like "method
//! not supported" are explicitly NOT retried — pinned by a unit test
//! below.
//!
//! A revert is never retried, whatever its message says: the message
//! carries the contract's revert reason, so "execution reverted: Vault
//! capacity exceeded" is the contract's answer, not a rate limit. Retrying
//! it would end in "max retries exceeded", a transport error that a
//! pre-broadcast simulation reads as "unavailable".
//!
//! A delay the server asks for is honoured only up to
//! [`MAX_BACKOFF_HINT`]: the endpoint pool fails over to another endpoint
//! instead of waiting out a long one.

use std::time::Duration;

use alloy::transports::TransportError;
use alloy::transports::layers::{RateLimitRetryPolicy, RetryPolicy};
use bloom_rpc_common::retry::{RetrySignal, should_retry as shared_should_retry};

use crate::redact::is_endpoint_failure;
use crate::reply::{is_revert_reply, is_transient_lag_reply, is_unavailable_here};

/// The longest retry delay a server can choose, through a JSON-RPC
/// payload such as Infura's `data.rate.backoff_seconds` or a "try again
/// in 4s" message. With three retries, a rate-limited endpoint holds a
/// call for at most a few seconds before the pool moves on.
pub const MAX_BACKOFF_HINT: Duration = Duration::from_secs(1);

/// Bloom's retry policy. Composes alloy's default with extra
/// detection rules; the alloy policy still runs as the fallback so any
/// future signal upstream adds (without us noticing) is honoured for
/// free.
#[derive(Debug, Clone, Default)]
pub struct BloomRetryPolicy {
    inner: RateLimitRetryPolicy,
}

impl RetryPolicy for BloomRetryPolicy {
    fn should_retry(&self, error: &TransportError) -> bool {
        if is_revert(error) {
            return false;
        }
        // A failed connection, a timeout, or a broadcast's gateway error is
        // never retried on the same endpoint, even if its text happens to
        // quote "429 Too Many Requests", which alloy would otherwise retry.
        // A retried broadcast reports only its last attempt, and that must
        // not hide one that may have been delivered.
        if is_endpoint_failure(error) {
            return false;
        }
        // A reply saying only that this node lacks the block, the state or
        // the method is answered by moving on to another endpoint, not by
        // asking this one again. The exception is geth's bare "header not
        // found", which a load-balanced provider returns while the backend
        // that took the request lags the others: alloy retries it for that
        // reason, and a chain with one endpoint, or one still up, has no
        // other endpoint to move on to. If every retry gets it, the pool
        // reports the reply, not the exhausted retry
        // (`pool::reply_behind_exhausted_retry`).
        if error
            .as_error_resp()
            .is_some_and(|reply| is_unavailable_here(reply) && !is_transient_lag_reply(reply))
        {
            return false;
        }
        if self.inner.should_retry(error) {
            return true;
        }
        if matches_extended_rule(error) {
            return true;
        }
        false
    }

    fn backoff_hint(&self, error: &TransportError) -> Option<Duration> {
        if is_revert(error) {
            return None;
        }
        self.inner
            .backoff_hint(error)
            .map(|hint| hint.min(MAX_BACKOFF_HINT))
    }
}

fn is_revert(error: &TransportError) -> bool {
    error.as_error_resp().is_some_and(is_revert_reply)
}

/// Returns true if the error matches one of the shared retry rules.
/// Overlaps with what alloy's default `RateLimitRetryPolicy` already
/// handles (429/503, -32005/-32007, "rate limited ...") are harmless —
/// `should_retry` consults the inner policy first, this is the fallback —
/// and keeping the full shared table here (rather than only the subset
/// alloy doesn't cover) is exactly what keeps this in lockstep with
/// `bloom-solana`'s classification instead of two hand-maintained lists.
fn matches_extended_rule(error: &TransportError) -> bool {
    use alloy::transports::TransportErrorKind;

    if let TransportError::Transport(TransportErrorKind::HttpError(http)) = error
        && shared_should_retry(RetrySignal::HttpStatus(http.status))
    {
        return true;
    }
    if let TransportError::ErrorResp(payload) = error
        && shared_should_retry(RetrySignal::RpcError {
            code: payload.code,
            message: &payload.message,
        })
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::rpc::json_rpc::ErrorPayload;
    use alloy::transports::TransportErrorKind;

    fn http_err(status: u16) -> TransportError {
        TransportErrorKind::http_error(status, "{}".into())
    }

    fn err_resp(code: i64, message: &str) -> TransportError {
        let payload: ErrorPayload = serde_json::from_str(&format!(
            r#"{{"code":{code},"message":{}}}"#,
            serde_json::to_string(message).unwrap()
        ))
        .unwrap();
        TransportError::ErrorResp(payload)
    }

    #[test]
    fn a_node_without_the_block_is_not_asked_again() {
        let policy = BloomRetryPolicy::default();
        assert!(!policy.should_retry(&err_resp(-32000, "header for hash not found")));
        assert!(!policy.should_retry(&err_resp(-32001, "Resource not found")));
        assert!(!policy.should_retry(&err_resp(
            -32602,
            "BlockOutOfRangeError: block height is 3 but requested was 5"
        )));
        assert!(!policy.should_retry(&err_resp(-32601, "method not found")));
        // A rate limit still is.
        assert!(policy.should_retry(&err_resp(-32005, "rate limited")));
    }

    #[test]
    fn a_lagging_backend_is_asked_again() {
        // A load-balanced provider returns geth's bare "header not found"
        // while the backend that took the request lags; alloy retries it,
        // as master did.
        let policy = BloomRetryPolicy::default();
        assert!(policy.should_retry(&err_resp(-32000, "header not found")));
    }

    #[test]
    fn an_endpoint_failure_is_not_retried_whatever_its_text() {
        let policy = BloomRetryPolicy::default();
        let gateway = crate::redact::EndpointFailure::gateway_error_for_test(
            503,
            "upstream said 429 Too Many Requests",
        );
        assert!(!policy.should_retry(&gateway));
        // The same text in a plain custom error is what alloy retries.
        assert!(policy.should_retry(&TransportErrorKind::custom_str(
            "upstream said 429 Too Many Requests"
        )));
    }

    #[test]
    fn retry_policy_extends_alloy_for_429() {
        // Sentinel: anything alloy already handles must still be
        // retried after we wrap. A regression here means we accidentally
        // shadowed the inner policy's decision.
        let policy = BloomRetryPolicy::default();
        assert!(policy.should_retry(&http_err(429)));
        assert!(policy.should_retry(&http_err(503)));
        assert!(policy.should_retry(&err_resp(-32005, "rate limited, try again in 4ms")));
    }

    #[test]
    fn retry_policy_handles_alchemy_compute_units() {
        let policy = BloomRetryPolicy::default();
        let err = err_resp(
            -32600,
            "Your app has exceeded its compute units per second capacity.",
        );
        assert!(policy.should_retry(&err));
    }

    #[test]
    fn retry_policy_handles_408_502_504() {
        let policy = BloomRetryPolicy::default();
        for status in [408u16, 502, 504] {
            assert!(
                policy.should_retry(&http_err(status)),
                "expected retry on HTTP {status}"
            );
        }
        // Spot-check a non-retryable status so we don't accidentally
        // start retrying everything 4xx.
        assert!(!policy.should_retry(&http_err(400)));
        assert!(!policy.should_retry(&http_err(401)));
    }

    #[test]
    fn retry_policy_does_not_retry_method_not_supported() {
        // §F.2 of the spec: deterministic JSON-RPC errors must NOT
        // rotate transports. `debug_traceCall` not being available on a
        // free-tier endpoint is a deterministic capability gap, not a
        // transient rate-limit. Pinning the behaviour here keeps a
        // future cleanup of the policy from accidentally widening it.
        let policy = BloomRetryPolicy::default();
        let err = err_resp(
            -32601,
            "the method debug_traceCall does not exist/is not available",
        );
        assert!(!policy.should_retry(&err));
        let err = err_resp(-32004, "method not supported");
        assert!(!policy.should_retry(&err));
    }

    #[test]
    fn retry_policy_handles_capacity_messages() {
        let policy = BloomRetryPolicy::default();
        assert!(policy.should_retry(&err_resp(429, "you are over rate limit")));
        assert!(policy.should_retry(&err_resp(429, "node at capacity, try later")));
    }

    #[test]
    fn a_revert_reason_is_not_a_rate_limit() {
        let policy = BloomRetryPolicy::default();
        for (code, message) in [
            (3, "execution reverted: Vault capacity exceeded"),
            (3, "execution reverted: rate limited, try again in 300s"),
            (-32000, "execution reverted: over rate limit"),
            (
                -32603,
                "reverted with reason string 'exceeded its compute units'",
            ),
        ] {
            let err = err_resp(code, message);
            assert!(!policy.should_retry(&err), "{message}");
            assert_eq!(policy.backoff_hint(&err), None, "{message}");
        }
    }

    #[test]
    fn a_server_cannot_choose_a_long_retry_delay() {
        let policy = BloomRetryPolicy::default();
        let infura: ErrorPayload = serde_json::from_str(
            r#"{"code":-32005,"message":"daily request count exceeded, request rate limited",
                "data":{"rate":{"backoff_seconds":300}}}"#,
        )
        .unwrap();
        let err = TransportError::ErrorResp(infura);
        assert!(policy.should_retry(&err));
        assert_eq!(policy.backoff_hint(&err), Some(MAX_BACKOFF_HINT));
        let err = err_resp(-32005, "rate limited, try again in 30s");
        assert_eq!(policy.backoff_hint(&err), Some(MAX_BACKOFF_HINT));
        // A short hint is kept as it is.
        let err = err_resp(-32005, "rate limited, try again in 4ms");
        assert_eq!(policy.backoff_hint(&err), Some(Duration::from_millis(4)));
    }
}
