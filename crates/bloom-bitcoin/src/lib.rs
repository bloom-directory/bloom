//! Read/broadcast Bitcoin Esplora client and chain registry.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod types;

use std::collections::BTreeMap;
use std::sync::Arc;

pub use client::BitcoinClient;
pub use error::BitcoinError;
pub use types::{BitcoinChainStatus, EsploraTxStatus, EsploraUtxo, FeeEstimates};

/// Registry of configured Bitcoin Esplora clients, keyed by chain name.
#[derive(Clone, Default)]
pub struct BitcoinChainRegistry {
    clients: BTreeMap<String, Arc<BitcoinClient>>,
}

impl BitcoinChainRegistry {
    pub fn insert(&mut self, name: impl Into<String>, client: Arc<BitcoinClient>) {
        self.clients.insert(name.into(), client);
    }

    pub fn get(&self, name: &str) -> Option<Arc<BitcoinClient>> {
        self.clients.get(name).cloned()
    }

    pub fn names(&self) -> Vec<String> {
        self.clients.keys().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Arc<BitcoinClient>)> {
        self.clients.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use axum::{Router, extract::Path};
    use bloom_proto::{BITCOIN_MAINNET_GENESIS_HASH, BitcoinSpec, EndpointSpec};
    use tokio::net::TcpListener;

    async fn spawn_mock_esplora(genesis: &'static str) -> String {
        let app = Router::new()
            .route("/block-height/0", get(move || async move { genesis }))
            .route("/blocks/tip/height", get(|| async { "890123" }))
            .route(
                "/fee-estimates",
                get(|| async { r#"{"1":14.2,"2":12.1,"6":7.4,"12":3.1}"# }),
            )
            .route(
                "/address/{addr}/utxo",
                get(|Path(_addr): Path<String>| async {
                    r#"[{"txid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","vout":0,"status":{"confirmed":true,"block_height":890100,"block_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","block_time":1700000000},"value":150000}]"#
                }),
            )
            .route(
                "/tx/{txid}/hex",
                get(|Path(_txid): Path<String>| async { "02000000000100000000" }),
            )
            .route(
                "/tx/{txid}",
                get(|Path(txid): Path<String>| async move {
                    if txid.starts_with("missing") {
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            "Transaction not found".to_owned(),
                        )
                    } else {
                        (
                            axum::http::StatusCode::OK,
                            r#"{"txid":"ok","status":{"confirmed":true,"block_height":890120}}"#
                                .to_owned(),
                        )
                    }
                }),
            )
            .route(
                "/tx/{txid}/status",
                get(|Path(_txid): Path<String>| async move {
                    // Live Esplora returns 200 {"confirmed":false} even for unknown txids.
                    (axum::http::StatusCode::OK, r#"{"confirmed":false}"#.to_owned())
                }),
            )
            .route(
                "/tx",
                post(|_body: String| async {
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn client_reads_verifies_genesis_and_broadcasts() {
        let url = spawn_mock_esplora(BITCOIN_MAINNET_GENESIS_HASH).await;
        let client = BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
        })
        .unwrap();

        let status = client.status().await.unwrap();
        assert_eq!(status.tip_height, 890_123);
        assert_eq!(status.fast_fee_sat_vb, 13);
        assert_eq!(status.medium_fee_sat_vb, 8);
        assert_eq!(status.slow_fee_sat_vb, 4);

        let utxos = client
            .address_utxos("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
            .await
            .unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].value, 150_000);

        assert!(client.tx_status("missing_tx").await.unwrap().is_none());
        assert!(
            client
                .tx_status("found_tx")
                .await
                .unwrap()
                .unwrap()
                .confirmed
        );

        let txid = client.broadcast_tx("02000000").await.unwrap();
        assert_eq!(txid.len(), 64);
    }

    #[tokio::test]
    async fn client_rejects_mismatched_genesis() {
        let wrong_genesis = "1111111111111111111111111111111111111111111111111111111111111111";
        let url = spawn_mock_esplora(wrong_genesis).await;
        let client = BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: Some(BITCOIN_MAINNET_GENESIS_HASH.into()),
        })
        .unwrap();
        let err = client.tip_height().await.unwrap_err();
        assert!(matches!(err, BitcoinError::GenesisMismatch { .. }));
    }

    #[tokio::test]
    async fn client_refuses_broadcast_and_genesis_verify_without_pin() {
        let url = spawn_mock_esplora(BITCOIN_MAINNET_GENESIS_HASH).await;
        let client = BitcoinClient::new(BitcoinSpec {
            name: "bitcoin".into(),
            endpoints: vec![EndpointSpec {
                url,
                weight: 100,
                cu_per_sec: None,
                max_rps: None,
                http_only: true,
            }],
            expected_genesis_hex: None,
        })
        .unwrap();
        let err = client.broadcast_tx("02000000").await.unwrap_err();
        assert!(matches!(err, BitcoinError::MissingGenesisPin(_)));
        let err = client.verify_genesis_live().await.unwrap_err();
        assert!(matches!(err, BitcoinError::MissingGenesisPin(_)));
    }
}
