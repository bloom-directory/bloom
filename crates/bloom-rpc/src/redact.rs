//! Keeps endpoint URLs out of errors and logs.
//!
//! RPC vendors put API keys in the URL's path (Alchemy, Infura), its query
//! or its userinfo. alloy's HTTP transport lets the URL out twice:
//!
//! - reqwest's error messages quote it, as in `error sending request for url
//!   (https://eth-mainnet.g.alchemy.com/v2/KEY)`, and those messages reach
//!   debug and warn logs and the `ChainError` text users and agents read;
//! - alloy records it in a debug span around every request, so with debug
//!   logging on, every log line emitted inside a request carries it.
//!
//! A server can let the path and query out a third way, by quoting the
//! request back in the body of an error, which alloy puts in the error.
//!
//! So each endpoint is called through [`EndpointHttp`], which sends requests
//! as alloy's `Http<reqwest::Client>` does but names the endpoint only by
//! its origin and scrubs its path and query from the bodies it quotes, and
//! every log line names an endpoint by [`redact_url`].

use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::task::{Context, Poll};

use alloy::rpc::json_rpc::{ErrorPayload, RequestPacket, ResponsePacket};
use alloy::transports::http::reqwest;
use alloy::transports::{TransportError, TransportErrorKind, TransportFut, TransportResult};
use tower::Service;
use tracing::{Instrument, debug, debug_span};
use url::Url;

use crate::pool::is_submission;
use crate::reply::is_revert_reply;

/// The URL as safe to show: scheme, host and port, without userinfo, path,
/// query or fragment. A string that does not parse keeps only what looks
/// like its scheme and host, and not even the host if it contains an `@`:
/// without a parse, that `@` may end userinfo that itself contains `/`,
/// `?` or `#`, so nothing tells the host from a password.
pub fn redact_url(raw: &str) -> String {
    if let Ok(url) = Url::parse(raw) {
        return origin(&url);
    }
    match raw.split_once("://") {
        Some((scheme, rest)) if rest.contains('@') => format!("{scheme}://<redacted>"),
        Some((scheme, rest)) => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            format!("{scheme}://{host}")
        }
        None => "<unparseable url>".to_owned(),
    }
}

fn origin(url: &Url) -> String {
    let host = url.host_str().unwrap_or("?");
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!("{}://{host}{port}", url.scheme())
}

/// One endpoint's HTTP transport. It posts each JSON-RPC request and reads
/// the reply much as alloy's `Http<reqwest::Client>` does: a non-2xx status
/// is an HTTP error carrying the body, and a body that is not JSON-RPC is a
/// deserialization error carrying it. A JSON-RPC error that comes with an
/// error status is the node's answer when [`answers_despite_status`] says
/// so.
///
/// Unlike alloy's, neither its tracing span nor its errors contain the URL,
/// not even where the server quotes it back in a body it sends with an
/// error ([`Self::scrub`]), and it does not turn a `Retry-After` header into
/// a retry delay: the pool moves a call on to another endpoint rather than
/// wait out whatever delay a server asks for.
#[derive(Clone)]
pub(crate) struct EndpointHttp {
    client: reqwest::Client,
    url: Url,
    origin: Arc<str>,
    /// The URL's path, unless it is only `/`, and its query: the parts of
    /// the request line that may hold an API key.
    request_target: Arc<[String]>,
}

impl EndpointHttp {
    pub(crate) fn new(client: reqwest::Client, url: Url) -> Self {
        let path = Some(url.path()).filter(|path| !path.is_empty() && *path != "/");
        let query = url.query().filter(|query| !query.is_empty());
        Self {
            client,
            origin: origin(&url).into(),
            request_target: path.into_iter().chain(query).map(str::to_owned).collect(),
            url,
        }
    }

    /// `body` with each quote of the URL's path or query replaced. A body
    /// sent with an error goes into the error's text, and from there into
    /// logs and the `ChainError` users and agents read, and a server or
    /// proxy may echo the request in it, as Express's `Cannot POST
    /// /v2/KEY` does.
    fn scrub(&self, body: &[u8]) -> String {
        self.request_target
            .iter()
            .fold(String::from_utf8_lossy(body).into_owned(), |body, part| {
                body.replace(part.as_str(), "<redacted>")
            })
    }

    async fn request(self, req: RequestPacket) -> TransportResult<ResponsePacket> {
        let broadcast = req.method_names().any(is_submission);
        let failed = |err: reqwest::Error| {
            TransportErrorKind::custom(EndpointFailure::new(err, self.url.as_str(), &self.origin))
        };
        let resp = self
            .client
            .post(self.url.clone())
            .json(&req)
            .headers(req.headers())
            .send()
            .await
            .map_err(failed)?;
        let status = resp.status();
        debug!(%status, "received response from server");
        // Read the body whatever the status: an error status may still
        // explain itself in it.
        let body = resp.bytes().await.map_err(failed)?;
        if !status.is_success() {
            if let Ok(reply) = serde_json::from_slice::<ResponsePacket>(&body)
                && reply
                    .as_error()
                    .is_some_and(|payload| answers_despite_status(status, payload))
            {
                return Ok(reply);
            }
            let body = self.scrub(&body);
            // A gateway may have forwarded a broadcast before it failed. The
            // retry layer passes up only its last attempt's error, so a
            // retry that then failed to connect would hide this one behind
            // proof that nothing was sent, and another node's refusal would
            // read as definite. Fail without a retry instead.
            if broadcast && (status.is_server_error() || status.as_u16() == 408) {
                return Err(TransportErrorKind::custom(
                    EndpointFailure::after_gateway_error(status.as_u16(), &body),
                ));
            }
            return Err(TransportErrorKind::http_error(status.as_u16(), body));
        }
        // A 200 whose body is not JSON-RPC, such as a proxy's HTML page, is
        // quoted in the error too.
        serde_json::from_slice(&body)
            .map_err(|err| TransportError::deser_err(err, self.scrub(&body)))
    }
}

/// Whether a JSON-RPC error sent with an error status is the node's answer
/// rather than the endpoint failing.
///
/// A 4xx is the node answering the request: a malformed call, a refused
/// transaction, a revert some providers send with 400. Four 4xx statuses
/// are not:
/// - 401, 402 and 403 are the provider refusing this endpoint's key, plan
///   or quota before any node sees the request ([`REFUSED_ENDPOINT`]).
///   Another endpoint may answer it, so this one has failed.
/// - 408 and 429, like a 5xx, say the server failed or wants the request
///   later, whatever the body says. A gateway in front of the node may
///   have forwarded a transaction before it failed, so a broadcast's
///   outcome is unknown. A read is still retried on these statuses; a
///   broadcast is not retried on 408 or a 5xx (see [`EndpointHttp::request`]).
///
/// A revert is the contract's answer whatever the status.
fn answers_despite_status<E>(status: reqwest::StatusCode, payload: &ErrorPayload<E>) -> bool {
    let code = status.as_u16();
    let client_error =
        status.is_client_error() && !REFUSED_ENDPOINT.contains(&code) && !matches!(code, 408 | 429);
    client_error || is_revert_reply(payload)
}

/// HTTP statuses with which a provider refuses the endpoint itself (its
/// API key, plan or quota) rather than answering the request.
const REFUSED_ENDPOINT: [u16; 3] = [401, 402, 403];

/// Whether a failed call never reached a node, so a transaction it carried
/// was not sent from this endpoint. True when the connection could not be
/// made (refused, DNS, TLS), since then no byte of the request left this
/// machine, and when the provider refused the endpoint with 401, 402 or
/// 403. Every other transport error, a timeout above all, may have
/// followed delivery, and is not proof of anything.
///
/// The error is the last attempt's: the retry layer passes up no other.
/// That speaks for the whole call because a broadcast is retried only
/// after errors that also prove nothing was accepted, such as a rate
/// limit. A gateway's 408 or 5xx, which may follow delivery, ends a
/// broadcast without a retry (see [`EndpointHttp`]).
pub(crate) fn never_reached_a_node(err: &TransportError) -> bool {
    is_refused_by_provider(err) || endpoint_failure(err).is_some_and(|failure| !failure.sent)
}

/// Whether the provider refused the endpoint itself, its API key, plan or
/// quota, with 401, 402 or 403. No node ran the request, and none will on
/// that endpoint until its configuration changes, so a caller should treat
/// it as a refusal rather than an outage to wait out. A pre-broadcast
/// simulation refuses the transaction on it instead of letting it through
/// to a ceremony whose broadcast the same endpoints would refuse.
pub fn is_refused_by_provider(err: &TransportError) -> bool {
    matches!(err, TransportError::Transport(TransportErrorKind::HttpError(http))
        if REFUSED_ENDPOINT.contains(&http.status))
}

/// Whether a call failed in [`EndpointHttp`] without an HTTP answer it can
/// pass on: a failed connection, a timeout, a body that could not be read,
/// or a broadcast's gateway error.
pub(crate) fn is_endpoint_failure(err: &TransportError) -> bool {
    endpoint_failure(err).is_some()
}

fn endpoint_failure(err: &TransportError) -> Option<&EndpointFailure> {
    match err {
        TransportError::Transport(TransportErrorKind::Custom(failure)) => {
            failure.downcast_ref::<EndpointFailure>()
        }
        _ => None,
    }
}

impl Service<RequestPacket> for EndpointHttp {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // reqwest is always ready.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        let this = self.clone();
        let span = debug_span!("rpc_request", endpoint = %this.origin);
        Box::pin(this.request(req).instrument(span.or_current()))
    }
}

/// A request to one endpoint that failed before it was answered, described
/// without the endpoint's URL.
#[derive(Debug)]
pub(crate) struct EndpointFailure {
    message: String,
    /// False when the connection could not be made, so the request was
    /// never sent.
    sent: bool,
}

impl EndpointFailure {
    /// A failure to connect to an endpoint, as a transport error: the
    /// request was never sent.
    #[cfg(test)]
    pub(crate) fn unreachable(origin: &str) -> TransportError {
        TransportErrorKind::custom(Self {
            message: format!("connection failed ({origin})"),
            sent: false,
        })
    }

    /// [`Self::after_gateway_error`], as a transport error.
    #[cfg(test)]
    pub(crate) fn gateway_error_for_test(status: u16, body: &str) -> TransportError {
        TransportErrorKind::custom(Self::after_gateway_error(status, body))
    }

    /// A gateway's 408 or 5xx to a broadcast, worded as alloy words an HTTP
    /// error. The gateway may have forwarded the transaction first.
    fn after_gateway_error(status: u16, body: &str) -> Self {
        let body = if body.is_empty() {
            "empty body".to_owned()
        } else {
            format!("body: {body}")
        };
        Self {
            message: format!("HTTP error {status} with {body}"),
            sent: true,
        }
    }

    fn new(err: reqwest::Error, url: &str, origin: &str) -> Self {
        // reqwest reports a refused connection, a DNS failure and a failed
        // TLS handshake as connect errors, all before a byte of the
        // request is written.
        let sent = !err.is_connect();
        let what = if err.is_timeout() {
            "request timed out"
        } else if err.is_connect() {
            "connection failed"
        } else if err.is_body() || err.is_decode() {
            "reading the response failed"
        } else {
            "request failed"
        };
        // The causes say why (a refused connection, a DNS failure), and
        // only reqwest's own message quotes the URL.
        let err = err.without_url();
        let mut message = format!("{what} ({origin})");
        let mut cause = err.source();
        while let Some(source) = cause {
            message.push_str(": ");
            message.push_str(&source.to_string());
            cause = source.source();
        }
        // Should a cause ever quote the URL, it still must not get out.
        Self {
            message: message.replace(url, origin),
            sent,
        }
    }
}

impl fmt::Display for EndpointFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for EndpointFailure {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_replaces_the_path_and_query_but_not_a_bare_slash() {
        let scrub = |url: &str, body: &str| {
            EndpointHttp::new(reqwest::Client::new(), url.parse().unwrap()).scrub(body.as_bytes())
        };
        assert_eq!(
            scrub("https://rpc.example.com/v3/KEY?x=1", "no /v3/KEY here, x=1"),
            "no <redacted> here, <redacted>"
        );
        // A root path is every URL's, and quoting it gives nothing away.
        assert_eq!(
            scrub("https://rpc.example.com/", "Cannot POST /"),
            "Cannot POST /"
        );
        assert_eq!(scrub("https://rpc.example.com", "a/b?c"), "a/b?c");
    }

    #[test]
    fn redact_url_keeps_only_scheme_host_and_port() {
        for (raw, shown) in [
            (
                "https://eth-mainnet.g.alchemy.com/v2/SECRET",
                "https://eth-mainnet.g.alchemy.com",
            ),
            (
                "https://rpc.example.com/?apikey=SECRET",
                "https://rpc.example.com",
            ),
            (
                "https://user:SECRET@rpc.example.com:8545/x#frag",
                "https://rpc.example.com:8545",
            ),
            (
                "wss://user:SECRET@ws.example.com/v3/SECRET",
                "wss://ws.example.com",
            ),
            // Unparseable (an invalid port): no path, and no host either
            // once an `@` appears, since the password may contain `/`.
            (
                "https://rpc.example.com:99999999/v2/SECRET",
                "https://rpc.example.com:99999999",
            ),
            (
                "https://user:SECRET@rpc.example.com:99999999/v2/SECRET",
                "https://<redacted>",
            ),
            (
                "https://user:SEC/RET@rpc.example.com:99999999/v2/SECRET",
                "https://<redacted>",
            ),
            (
                "https://rpc.example.com:99999999/v2@SECRET",
                "https://<redacted>",
            ),
            ("not a url SECRET", "<unparseable url>"),
        ] {
            assert_eq!(redact_url(raw), shown, "{raw}");
        }
    }
}
