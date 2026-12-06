//! Network speed test between two Pals: `bench <endpoint-id> [MiB]`.
//!
//! The other Pal streams zeros to us over a plain QUIC stream, using this app's own endpoint
//! settings (same QUIC windows, same encryption, same path). Nothing touches the disk, nothing
//! is hashed, and iroh-blobs isn't involved. That makes it a yardstick for finding where a
//! slow file transfer loses its speed:
//!
//! * `bench` is fast, real transfers are slow -> the problem is in the transfer pipeline:
//!   hash verification, the blob store's disk writes, antivirus, or the sender's disk.
//! * `bench` is just as slow -> it is the link itself (Wi-Fi), the QUIC settings, or the CPU
//!   (a debug build). Compare with `iperf3`, and with a `--release` build, to tell which.
//!
//! Run it from both Pals: the direction matters (Wi-Fi is often asymmetric).

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointId,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::RwLock;

use crate::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    pals::Pals,
    transfer::{format_size, path_snapshot},
};

/// Protocol name. Add it to the AuthorizationHook's allowed protocols, like the others.
pub const ALPN: &[u8] = b"pal2pal/bench/1";

const DEFAULT_MIB: u64 = 256;
const MAX_MIB: u64 = 4096;
/// Size of the blocks written and read.
const BLOCK: usize = 256 * 1024;

// ---------------------------------------------------------------------------
// The side that sends the data (the one being tested)
// ---------------------------------------------------------------------------

/// Register on the Router: `.accept(bench::ALPN, bench::BenchProtocol)`.
#[derive(Clone, Debug, Default)]
pub struct BenchProtocol;

impl ProtocolHandler for BenchProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // An error here only means the other side gave up; nothing to report.
        let _ = serve(&connection).await;
        // Keep the connection open until the other side has read everything and closed it.
        // Returning (and dropping the connection) earlier could cut the data short.
        connection.closed().await;
        Ok(())
    }
}

/// Reads "how many bytes do you want" (8 bytes) and then sends that many zeros.
async fn serve(connection: &Connection) -> Result<()> {
    let (mut send, mut recv) = connection.accept_bi().await?;
    let mut request = [0u8; 8];
    recv.read_exact(&mut request).await?;
    let total = u64::from_be_bytes(request).min(MAX_MIB * 1024 * 1024);

    let block = vec![0u8; BLOCK];
    let mut left = total;
    while left > 0 {
        let n = left.min(BLOCK as u64) as usize;
        send.write_all(&block[..n]).await?;
        left -= n as u64;
    }
    send.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The side that measures
// ---------------------------------------------------------------------------

/// Downloads `mib` MiB of zeros from the Pal and prints the speed every second.
pub async fn run(
    endpoint: &Endpoint,
    endpoint_id: &str,
    mib: Option<u64>,
    pals: &RwLock<Pals>,
    address_cache: &RwLock<PeerAddressCache>,
) -> Result<()> {
    let remote: EndpointId = endpoint_id
        .parse()
        .map_err(|e| anyhow!("failed to parse endpoint ID: {e}"))?;
    let pal = pals
        .read()
        .await
        .get(&remote)
        .cloned()
        .ok_or_else(|| anyhow!("endpoint is not an authorized Pal"))?;
    let addr = PalAddressBuilder::build(&pal, &*address_cache.read().await, unix_now()?);

    let mib = mib.unwrap_or(DEFAULT_MIB).clamp(1, MAX_MIB);
    let total = mib * 1024 * 1024;

    println!("Connecting...");
    let connection = endpoint
        .connect(addr, ALPN)
        .await
        .context("could not reach the Pal (is it running a version with `bench`?)")?;
    // iroh often starts on a relay and moves to a direct path a moment later: let it settle,
    // so the test measures the path a real transfer would use.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = path_snapshot(&connection);
    println!("Path: {:?}, round-trip time: {:?}", before.kind, before.rtt);
    println!("Receiving {} ...", format_size(total));

    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&total.to_be_bytes()).await?;
    send.finish()?;

    let started = Instant::now();
    let mut buffer = vec![0u8; BLOCK];
    let mut received = 0u64;
    let (mut tick_bytes, mut tick_start) = (0u64, started);
    while let Some(n) = recv.read(&mut buffer).await.context("the stream broke")? {
        received += n as u64;
        tick_bytes += n as u64;
        if tick_start.elapsed() >= Duration::from_secs(1) {
            println!(
                "  {:>5.1}s  {}",
                started.elapsed().as_secs_f64(),
                speed(tick_bytes, tick_start.elapsed().as_secs_f64())
            );
            tick_bytes = 0;
            tick_start = Instant::now();
        }
    }

    let secs = started.elapsed().as_secs_f64();
    let after = path_snapshot(&connection);
    println!(
        "Done: {} in {secs:.1}s, average {}",
        format_size(received),
        speed(received, secs)
    );
    println!("Path: {:?}, round-trip time: {:?}", after.kind, after.rtt);
    // Packet loss and congestion-window numbers, if you need to dig deeper.
    println!("QUIC stats: {:?}", connection.stats());

    connection.close(0u32.into(), b"bench done");
    Ok(())
}

/// "18.4 MiB/s (154 Mbit/s)": MiB/s for comparing with file transfers, Mbit/s for `iperf3`.
fn speed(bytes: u64, secs: f64) -> String {
    let per_second = bytes as f64 / secs.max(0.001);
    format!(
        "{}/s ({:.0} Mbit/s)",
        format_size(per_second as u64),
        per_second * 8.0 / 1_000_000.0
    )
}
