use thiserror::Error;

#[derive(Debug, Error)]
pub enum BitcoinError {
    #[error("no Esplora endpoints configured for chain '{0}'")]
    NoEndpoints(String),
    #[error("bitcoin chain '{0}' requires a 64-hex expected_genesis_hex pin")]
    MissingGenesisPin(String),
    #[error("genesis hash mismatch on {endpoint}: expected {expected}, got {actual}")]
    GenesisMismatch {
        endpoint: String,
        expected: String,
        actual: String,
    },
    #[error("all Esplora endpoints failed for {operation}: {last_error}")]
    AllEndpointsFailed {
        operation: &'static str,
        last_error: String,
    },
    #[error("Esplora rejected transaction broadcast: {0}")]
    BroadcastRejected(String),
    #[error("malformed Esplora response for {operation}: {detail}")]
    MalformedResponse {
        operation: &'static str,
        detail: String,
    },
}
