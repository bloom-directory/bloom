//! Category: integration
//!
//! Integration test for the multi-endpoint failover path introduced in
//! WP-2 of the RPC robustness overhaul.
//!
//! Spawns two `anvil` instances on separate ports, builds a
//! `ChainClient` with both URLs, runs a sequence of `block_number()`
//! calls, kills the first anvil mid-loop, and asserts subsequent calls
//! still succeed via the second endpoint within < 1 s.
//!
//! Requires `anvil` from Foundry on `$PATH`.

use std::time::{Duration, Instant};

use alloy::primitives::Address;
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;
use anyhow::{Context, Result, anyhow, bail};
use bloom_evm::ChainClient;
use bloom_it::{pick_free_port, spawn_anvil};
use bloom_proto::ChainSpec;
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread")]
async fn block_number_failover_when_first_anvil_dies() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,bloom_rpc=debug")),
        )
        .with_test_writer()
        .try_init();

    // Two independent anvils, each on its own port.
    let mut anvil_a = spawn_anvil().await.context("spawn anvil A")?;
    let anvil_b = spawn_anvil().await.context("spawn anvil B")?;

    let url_a = anvil_a.rpc_url();
    let url_b = anvil_b.rpc_url();

    let mut spec = ChainSpec::anvil_default();
    spec.rpc_urls = vec![url_a.clone(), url_b.clone()];
    let client = ChainClient::new(spec).map_err(|e| anyhow!("build chain client: {e}"))?;

    // Warm-up: confirm the client can reach the first anvil.
    let _ = client
        .block_number()
        .await
        .context("initial block_number sanity call")?;

    // Run 25 calls before the kill, then kill anvil A and run 25 more.
    // The fallback layer queries the top two transports in parallel,
    // so even before the kill both anvils see traffic.
    for _ in 0..25 {
        client
            .block_number()
            .await
            .context("pre-kill block_number")?;
    }

    // Kill anvil A. Drop the guard so any background readers stop.
    if let Some(mut child) = anvil_a.take_child() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    // First post-kill call must still succeed via anvil B within 1 s.
    let started = Instant::now();
    let res = timeout(Duration::from_secs(1), client.block_number()).await;
    let elapsed = started.elapsed();
    res.map_err(|_| anyhow!("post-kill block_number timed out after {elapsed:?}"))?
        .map_err(|e| anyhow!("post-kill block_number failed: {e}"))?;

    // 24 more calls — every one must succeed.
    for i in 0..24 {
        client
            .block_number()
            .await
            .with_context(|| format!("post-kill block_number iteration {i}"))?;
    }

    drop(anvil_b);
    Ok(())
}

/// Regression for #527: with the first two endpoints unreachable, reads
/// must reach the third. Before the health-ranked pool, alloy's
/// `FallbackLayer` raced only the first two endpoints forever and the
/// third was never called.
#[tokio::test(flavor = "multi_thread")]
async fn block_number_reaches_third_endpoint_when_first_two_are_unreachable() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,bloom_rpc=debug")),
        )
        .with_test_writer()
        .try_init();

    // Ports bound and released at once, so connections are refused.
    let dead_a = format!("http://127.0.0.1:{}", pick_free_port()?);
    let dead_b = format!("http://127.0.0.1:{}", pick_free_port()?);
    let anvil = spawn_anvil().await.context("spawn anvil")?;

    let mut spec = ChainSpec::anvil_default();
    spec.rpc_urls = vec![dead_a, dead_b, anvil.rpc_url()];
    spec.rpc_endpoints.clear();
    let client = ChainClient::new(spec).map_err(|e| anyhow!("build chain client: {e}"))?;

    // The very first read must already succeed through the third endpoint.
    let started = Instant::now();
    let res = timeout(Duration::from_secs(5), client.block_number()).await;
    let elapsed = started.elapsed();
    res.map_err(|_| anyhow!("first block_number timed out after {elapsed:?}"))?
        .map_err(|e| anyhow!("first block_number failed: {e}"))?;

    for i in 0..10 {
        client
            .block_number()
            .await
            .with_context(|| format!("block_number iteration {i}"))?;
    }

    drop(anvil);
    Ok(())
}

/// An HTTP endpoint that accepts connections, reads nothing and never
/// answers. Abort the returned task to close its connections.
async fn endpoint_that_never_answers() -> Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind silent endpoint")?;
    let url = format!("http://{}", listener.local_addr()?);
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    Ok((url, task))
}

/// An endpoint that accepts the connection and never answers must not
/// stall reads. A dead endpoint and a silent one are ranked first, so the
/// first read waits out the silent endpoint's request timeout and then
/// reaches the live third endpoint. The silent endpoint then ranks below
/// the live one, so the next read is quick. Takes about 30 s, the request
/// timeout.
#[tokio::test(flavor = "multi_thread")]
async fn read_moves_past_an_endpoint_that_never_answers() -> Result<()> {
    let dead = format!("http://127.0.0.1:{}", pick_free_port()?);
    let (silent, silent_task) = endpoint_that_never_answers().await?;
    let anvil = spawn_anvil().await.context("spawn anvil")?;

    let mut spec = ChainSpec::anvil_default();
    spec.rpc_urls = vec![dead, silent, anvil.rpc_url()];
    spec.rpc_endpoints.clear();
    let client = ChainClient::new(spec).map_err(|e| anyhow!("build chain client: {e}"))?;

    let started = Instant::now();
    let res = timeout(Duration::from_secs(45), client.block_number()).await;
    let elapsed = started.elapsed();
    res.map_err(|_| anyhow!("first block_number still waiting after {elapsed:?}"))?
        .map_err(|e| anyhow!("first block_number failed: {e}"))?;

    let started = Instant::now();
    let res = timeout(Duration::from_secs(2), client.block_number()).await;
    let elapsed = started.elapsed();
    res.map_err(|_| anyhow!("second block_number still waiting after {elapsed:?}"))?
        .map_err(|e| anyhow!("second block_number failed: {e}"))?;

    silent_task.abort();
    Ok(())
}

/// Runtime code that always reverts: `PUSH1 0 PUSH1 0 REVERT`.
const ALWAYS_REVERTS: &str = "0x60006000fd";

/// A live endpoint reports a revert while the other endpoint is down. The
/// caller must see the revert, not the dead endpoint's connection error: a
/// pre-broadcast simulation reads a transport error as "simulation
/// unavailable" and would let a reverting transaction through to signing.
/// With two endpoints the pool races both on every call, so every call
/// here races the revert against the connection error, with the dead
/// endpoint configured first and then second.
#[tokio::test(flavor = "multi_thread")]
async fn revert_is_reported_when_the_other_endpoint_is_down() -> Result<()> {
    let anvil = spawn_anvil().await.context("spawn anvil")?;
    let reverter = Address::repeat_byte(0xde);
    let mut spec = ChainSpec::anvil_default();
    spec.rpc_urls = vec![anvil.rpc_url()];
    spec.rpc_endpoints.clear();
    let single = ChainClient::new(spec).map_err(|e| anyhow!("build chain client: {e}"))?;
    let _: serde_json::Value = single
        .provider()
        .raw_request("anvil_setCode".into(), (reverter, ALWAYS_REVERTS))
        .await
        .context("install reverting code")?;

    let dead = format!("http://127.0.0.1:{}", pick_free_port()?);
    for urls in [
        vec![dead.clone(), anvil.rpc_url()],
        vec![anvil.rpc_url(), dead.clone()],
    ] {
        let mut spec = ChainSpec::anvil_default();
        spec.rpc_urls = urls;
        spec.rpc_endpoints.clear();
        let client = ChainClient::new(spec).map_err(|e| anyhow!("build chain client: {e}"))?;
        for i in 0..3 {
            let call = TransactionRequest::default().to(reverter);
            let outcome = timeout(
                Duration::from_secs(5),
                client.eth_call_capture_revert(call, None),
            )
            .await
            .map_err(|_| anyhow!("call {i} timed out"))?;
            match outcome {
                Ok(Err(_revert)) => {}
                other => bail!("call {i}: expected the revert, got {other:?}"),
            }
        }
    }
    Ok(())
}
