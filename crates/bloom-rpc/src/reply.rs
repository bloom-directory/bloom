//! What a JSON-RPC error reply says, for the decisions that depend on it:
//! whether to retry it, whether it is the node's answer, whether another
//! endpoint may answer it instead, and which reply reports a broadcast.

use alloy::rpc::json_rpc::ErrorPayload;

/// Whether a JSON-RPC error reply reports that the call reverted, rather
/// than that the node could not or would not run it.
///
/// Nodes report a revert in one of two ways:
/// - code 3 with the revert data, which geth, erigon, reth, anvil and
///   current nethermind send when the revert carries data;
/// - a message that says so, such as geth's and erigon's `-32000
///   "execution reverted"` for a revert without data, besu's "Execution
///   reverted", or hardhat's `-32603` "reverted with reason string".
///
/// Every other reply is about the node or the request, not the contract:
/// an invalid API key, an unsupported method, an internal error, missing
/// state, out of gas. Older nethermind's `-32015 "VM execution error."`
/// also lands here, since its message does not mention the revert.
///
/// A revert's message carries the revert reason, which the contract
/// chooses, so nothing else may read meaning into it: a reason such as
/// "Vault capacity exceeded" is not a rate limit.
pub fn is_revert_reply<E>(payload: &ErrorPayload<E>) -> bool {
    payload.code == 3 || payload.message.to_ascii_lowercase().contains("revert")
}

/// Whether a reply to a broadcast says the node already has the
/// transaction, which proves it was accepted. The broadcast path reads the
/// same words.
pub(crate) fn is_already_known<E>(payload: &ErrorPayload<E>) -> bool {
    payload
        .message
        .to_ascii_lowercase()
        .contains("already known")
}

/// Whether a reply says the node gave up on the request rather than
/// answering it, such as geth's `-32002 "request timed out"`. geth can
/// still add a broadcast transaction to its pool after sending that reply,
/// so for a broadcast the outcome is unknown, as after a transport error.
/// A revert is never one, whatever its reason says.
pub(crate) fn is_timeout_reply<E>(payload: &ErrorPayload<E>) -> bool {
    let message = payload.message.to_ascii_lowercase();
    !is_revert_reply(payload) && (message.contains("timed out") || message.contains("timeout"))
}

/// Whether a reply says only that this node cannot serve the request,
/// rather than answering it. Another node may well serve it:
/// - the node does not have the block the request names
///   ([`is_unknown_block_reply`]), as a node behind the others or on
///   another fork does not;
/// - it no longer has the state, as a pruned node reports with "missing
///   trie node";
/// - it does not offer the method (`-32601` method not found, `-32004`
///   method not supported).
///
/// A revert is never one: it is the contract's answer, wherever it runs.
pub(crate) fn is_unavailable_here<E>(payload: &ErrorPayload<E>) -> bool {
    !is_revert_reply(payload)
        && (is_unknown_block_reply(payload)
            || payload
                .message
                .to_ascii_lowercase()
                .contains("missing trie node")
            || matches!(payload.code, -32601 | -32004))
}

/// Whether a reply says the node does not have the block the request
/// named. Anvil answers an unknown block hash with `-32001 "Resource not
/// found"`, the EIP-1474 code for a missing resource. A revert whose
/// reason happens to say "block not found" is not one.
pub(crate) fn is_unknown_block_reply<E>(payload: &ErrorPayload<E>) -> bool {
    !is_revert_reply(payload)
        && (payload.code == -32001 || mentions_unknown_block(&payload.message))
}

/// Whether a reply is geth's bare `"header not found"`, the one reply
/// saying a node lacks a block that may be gone a moment later: a
/// load-balanced provider such as Infura returns it while the backend that
/// took the request lags the others, so alloy's retry policy matches this
/// exact message. geth gives it for a block number above its head; for an
/// unknown block hash it says "header for hash not found" instead.
pub(crate) fn is_transient_lag_reply<E>(payload: &ErrorPayload<E>) -> bool {
    payload.message == "header not found"
}

/// Whether an error's text says a block was not found, in any of the
/// phrasings of geth and its forks (bor, op-geth), erigon, anvil, Alchemy,
/// Infura and QuickNode. geth says "header not found" for a block number
/// and "header for hash not found" for a block hash it does not have.
/// anvil says `-32602 "BlockOutOfRangeError: block height is 3 but
/// requested was 5"` for a block number above its head.
pub(crate) fn mentions_unknown_block(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "unknown block",
        "block not found",
        "could not find block",
        "hash is not currently canonical",
        "resource not found",
        "blockoutofrange",
    ]
    .iter()
    .any(|phrase| text.contains(phrase))
        || (text.contains("header") && text.contains("not found"))
        || (text.contains("block") && text.contains("out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(code: i64, message: &str) -> ErrorPayload {
        serde_json::from_value(serde_json::json!({ "code": code, "message": message })).unwrap()
    }

    #[test]
    fn reverts_are_recognised_by_code_or_wording() {
        for (code, message, revert) in [
            (3, "execution reverted: Vault capacity exceeded", true),
            (3, "custom error", true),
            (-32000, "execution reverted", true),
            (
                -32603,
                "Error: VM Exception: reverted with reason string 'x'",
                true,
            ),
            (-32000, "Execution Reverted", true),
            (-32000, "nonce too low", false),
            (-32005, "rate limited", false),
            (-32015, "VM execution error.", false),
        ] {
            assert_eq!(
                is_revert_reply(&payload(code, message)),
                revert,
                "{code} {message}"
            );
        }
    }

    #[test]
    fn a_node_that_cannot_serve_a_request_is_told_from_one_that_answers_it() {
        for (code, message, unavailable) in [
            (-32001, "Resource not found", true),
            (-32000, "unknown block", true),
            (-32000, "header not found", true),
            // geth, bor and op-geth, for a block hash they do not have.
            (-32000, "header for hash not found", true),
            (-32000, "block #123 out of range", true),
            // anvil, for a block number above its head.
            (
                -32602,
                "BlockOutOfRangeError: block height is 3 but requested was 5",
                true,
            ),
            (
                -32000,
                "missing trie node 0xabc (path ) state 0xdef is not available",
                true,
            ),
            (-32601, "the method debug_traceCall does not exist", true),
            (-32004, "method not supported", true),
            // Answers: wherever the request goes, it gets the same reply.
            (3, "execution reverted: block not found", false),
            (-32000, "execution reverted", false),
            (-32000, "nonce too low", false),
            (
                -32602,
                "invalid argument 0: hex string without 0x prefix",
                false,
            ),
            (-32000, "insufficient funds for gas * price + value", false),
        ] {
            assert_eq!(
                is_unavailable_here(&payload(code, message)),
                unavailable,
                "{code} {message}"
            );
        }
    }

    #[test]
    fn a_node_giving_up_on_a_request_is_told_from_one_that_refuses_it() {
        for (code, message, timed_out) in [
            (-32002, "request timed out", true),
            (-32000, "upstream request timeout", true),
            (-32000, "replacement transaction underpriced", false),
            (-32000, "insufficient funds for gas * price + value", false),
            (-32000, "nonce too low", false),
            // The contract chose this reason; the node ran the call.
            (3, "execution reverted: timeout", false),
        ] {
            assert_eq!(
                is_timeout_reply(&payload(code, message)),
                timed_out,
                "{code} {message}"
            );
        }
    }

    #[test]
    fn only_geths_bare_header_not_found_may_pass_in_a_moment() {
        assert!(is_transient_lag_reply(&payload(-32000, "header not found")));
        for message in [
            "header for hash not found",
            "unknown block",
            "Resource not found",
            "BlockOutOfRangeError: block height is 3 but requested was 5",
        ] {
            assert!(
                !is_transient_lag_reply(&payload(-32000, message)),
                "{message}"
            );
        }
    }

    #[test]
    fn already_known_is_recognised_in_any_case() {
        assert!(is_already_known(&payload(-32000, "already known")));
        assert!(is_already_known(&payload(-32000, "Already Known")));
        assert!(!is_already_known(&payload(-32000, "nonce too low")));
    }
}
