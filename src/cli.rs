use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{
    address_cache::{
        LanAddressLookup, PalAddressBuilder, PeerAddressCache, is_lan, lan_address_family_filter,
        unix_now,
    },
    authorization::AuthorizationHook,
    bench,
    chat::{self, ChatService},
    identity,
    meeting::{self, MeetingService},
    monitor::Monitor,
    pals::{PalProfile, Pals},
    transfer::{self, DownloadState, OfferTicket, TransferService},
};
use anyhow::{Result, anyhow};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::RwLock;

const APP_NAME: &str = "Pal2pal";
const IPV4_PORT: u16 = 24680;
const IPV6_PORT: u16 = 24681;
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct PingProtocol {
    monitor: Monitor,
}

impl ProtocolHandler for PingProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.monitor.log(format!(
            "connection accepted from {}",
            connection.remote_id()
        ));

        let (mut send, mut recv) = connection.accept_bi().await?;
        let request = recv.read_to_end(4).await.map_err(AcceptError::from_err)?;
        if request.as_slice() != b"PING" {
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid ping request",
            )));
        }

        send.write_all(b"PONG")
            .await
            .map_err(AcceptError::from_err)?;
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}

fn print_help() {
    println!("Commands:");
    println!("  id              Print this endpoint's id");
    println!("  ping <endpoint-id>  Ping another endpoint using its endpoint ID");
    println!("  ticket [uses]  Print a meeting ticket; optionally set its use count");
    println!("  meet <ticket>   Join a meeting and add the other endpoint as a Pal");
    println!("  message <endpoint-id>  Open a direct message with a trusted Pal");
    println!("  share <path>    Offer a file to your Pals (prints a ticket)");
    println!("  offers          List the files you are sharing");
    println!("  unshare <offer-id>  Stop sharing a file");
    println!(
        "  get <ticket> [folder-or-path]  Download a file a Pal offered (default: your Downloads folder)"
    );
    println!("  transfers       Show your downloads and their progress");
    println!("  bench <endpoint-id> [MiB]  Measure raw QUIC transfer speed");
    println!("  monitor         Open a separate console for connection monitoring");
    println!("  help            Print this message");
    println!("  quit            Shut down and exit");
    println!();
}

/// Drops one pair of surrounding quotes (Windows' "Copy as path" adds them).
fn unquote(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text)
}

/// Parse an endpoint ID and ping it using the endpoint's default address discovery.
async fn ping_peer(
    endpoint: &Endpoint,
    endpoint_id_str: &str,
    pals: &RwLock<Pals>,
    address_cache: &RwLock<PeerAddressCache>,
) -> Result<()> {
    let endpoint_id: EndpointId = endpoint_id_str
        .parse()
        .map_err(|e| anyhow!("failed to parse endpoint ID: {e}"))?;
    let pal = pals
        .read()
        .await
        .get(&endpoint_id)
        .cloned()
        .ok_or_else(|| anyhow!("endpoint is not an authorized Pal"))?;
    let addr = PalAddressBuilder::build(&pal, &*address_cache.read().await, unix_now()?);

    println!("pinging...");
    let (rtt, path) = tokio::time::timeout(PING_TIMEOUT, async {
        let connection = endpoint.connect(addr, iroh_ping::ALPN).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        let start = std::time::Instant::now();
        send.write_all(b"PING").await?;
        send.finish()?;
        let response = recv.read_to_end(4).await?;
        if response.as_slice() != b"PONG" {
            return Err(anyhow!("invalid ping response"));
        }
        let rtt = start.elapsed();
        let path = connection
            .paths()
            .iter()
            .find(|path| path.is_selected())
            .map(|path| {
                format!(
                    "{} via {:?} (RTT {:?})",
                    if path.is_relay() { "relay" } else { "direct" },
                    path.remote_addr(),
                    path.rtt()
                )
            })
            .unwrap_or_else(|| "unknown (no selected path)".to_owned());
        connection.close(0u32.into(), b"bye!");
        Ok::<_, anyhow::Error>((rtt, path))
    })
    .await
    .map_err(|_| anyhow!("timed out after 10s"))??;

    println!("ping took: {:?} to complete", rtt);
    println!("path used: {path}");
    Ok(())
}

async fn run_meeting_command(
    meeting_service: &mut Option<MeetingService>,
    uses: Option<u64>,
    local_endpoint_id: iroh::EndpointId,
    local_endpoint_addr: iroh::EndpointAddr,
    local_profile: &PalProfile,
    pals: Arc<RwLock<Pals>>,
    address_cache: Arc<RwLock<PeerAddressCache>>,
    monitor: Monitor,
) -> Result<()> {
    if let Some(uses) = uses {
        match meeting_service {
            Some(service) => service.set_uses(uses).await?,
            None => {
                *meeting_service = Some(
                    MeetingService::start(
                        local_endpoint_id,
                        local_endpoint_addr,
                        local_profile.clone(),
                        pals.clone(),
                        address_cache.clone(),
                        uses,
                        monitor,
                    )
                    .await?,
                );
            }
        }
    } else if meeting_service.is_none() {
        *meeting_service = Some(
            MeetingService::start(
                local_endpoint_id,
                local_endpoint_addr,
                local_profile.clone(),
                pals,
                address_cache,
                1,
                monitor,
            )
            .await?,
        );
    }

    let service = meeting_service
        .as_ref()
        .ok_or_else(|| anyhow!("meeting service failed to start"))?;
    let ticket = service.ticket().await?;
    println!(
        "Meeting ticket ({} uses remaining):\n{ticket}",
        service.remaining_uses().await
    );
    Ok(())
}

pub async fn run() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let identity = match identity::load_identity()? {
        Some(identity) => {
            println!("Welcome back {}!", identity.display_name);
            identity
        }
        None => {
            println!("Welcome to Pal2pal. What is your name?");
            print!("> ");
            std::io::stdout().flush()?;
            let Some(display_name) = lines.next_line().await? else {
                return Ok(());
            };
            let identity = identity::create_identity(&display_name)?;
            println!(
                "New identity created with display name: {}",
                identity.display_name
            );
            identity
        }
    };

    // Shared log sink. The `monitor` command opens a separate console that shows these lines.
    let monitor = Monitor::default();
    let local_endpoint_id = identity.secret_key.public();
    let local_profile = PalProfile {
        display_name: identity.display_name.clone(),
        about_me: String::new(),
        created_at: identity.created_at,
    };
    local_profile.validate()?;

    // Pals are the peers we trust (loaded from disk). The address cache remembers where
    // each one was last reachable, so we can reconnect without a fresh lookup.
    let pals = Arc::new(RwLock::new(Pals::load()?));
    let address_cache = Arc::new(RwLock::new(PeerAddressCache::load()?));
    // mDNS lets Pals on the same LAN find each other's addresses without any server.
    let mdns = MdnsAddressLookup::builder()
        .service_name(APP_NAME)
        .addr_filter(lan_address_family_filter())
        .build(local_endpoint_id)?;
    // Create the main endpoint and bind to a preferred port.
    // TODO: allow the user to configure the port, and/or try to bind to a random port if the preferred port is unavailable.
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(identity.secret_key)
        .address_lookup(LanAddressLookup::new(mdns.clone()))
        // Bigger QUIC flow-control windows: without them a single transfer is capped well
        // below what the network can do (see `quic_transport_config`). Both Pals need this.
        .transport_config(transfer::quic_transport_config())
        // The hook turns away anyone who isn't a Pal (and any protocol we don't serve)
        // before a handler ever sees the connection.
        .hooks(AuthorizationHook::new(
            local_endpoint_id,
            pals.clone(),
            address_cache.clone(),
            vec![
                iroh_ping::ALPN.to_vec(),
                chat::ALPN.to_vec(),
                iroh_blobs::ALPN.to_vec(),
                bench::ALPN.to_vec(),
            ],
            monitor.clone(),
        ))
        .bind_addr(format!("0.0.0.0:{IPV4_PORT}").as_str())?
        .bind_addr(format!("[::]:{IPV6_PORT}").as_str())?
        .bind()
        .await?;

    let mut mdns_events = mdns.subscribe().await;
    let mdns_pals = pals.clone();
    let mdns_cache = address_cache.clone();
    let mdns_monitor = monitor.clone();
    let mdns_task = tokio::spawn(async move {
        while let Some(event) = mdns_events.next().await {
            match &event {
                DiscoveryEvent::Discovered { endpoint_info, .. } => {
                    let endpoint_id = endpoint_info.endpoint_id;
                    if mdns_pals.read().await.contains(&endpoint_id) {
                        let addrs: Vec<_> = endpoint_info
                            .ip_addrs()
                            .filter(|addr| is_lan(addr))
                            .copied()
                            .collect();
                        if !addrs.is_empty() {
                            mdns_cache.write().await.remember_lan_addresses(
                                endpoint_id,
                                addrs,
                                Instant::now(),
                            );
                        }
                    }
                }
                DiscoveryEvent::Expired { endpoint_id } => {
                    mdns_cache.write().await.remove_lan_address(endpoint_id);
                }
                _ => {}
            }
            mdns_monitor.log(format!("mDNS address lookup event: {event:?}"));
        }
    });

    {
        let periodic_endpoint = endpoint.clone();
        let periodic_pals = pals.clone();
        let periodic_cache = address_cache.clone();
        let periodic_monitor = monitor.clone();
        tokio::spawn(async move {
            let mut resolve_ticks = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(15 * 60)).await;
                let now = match unix_now() {
                    Ok(now) => now,
                    Err(error) => {
                        periodic_monitor.log(format!("address cache clock error: {error:#}"));
                        continue;
                    }
                };
                let ids: Vec<EndpointId> = periodic_pals
                    .read()
                    .await
                    .list()
                    .iter()
                    .map(|pal| pal.endpoint_id)
                    .collect();
                for endpoint_id in ids {
                    let needs_resolve = {
                        let cache = periodic_cache.read().await;
                        !cache.has_fresh_fallback(&endpoint_id, now)
                    };
                    if needs_resolve {
                        if let Ok(services) = periodic_endpoint.address_lookup() {
                            let mut stream = services.resolve(endpoint_id);
                            // Some lookup streams never end; bound the wait so one peer
                            // can't stall the refresh of every other peer.
                            let drain = async {
                                while let Some(result) = stream.next().await {
                                    if let Ok(Ok(item)) = result {
                                        let addr = item.to_endpoint_addr();
                                        periodic_cache.write().await.merge_from_resolve(
                                            &endpoint_id,
                                            &addr,
                                            now,
                                        );
                                        if let Err(error) =
                                            periodic_cache.read().await.persist().await
                                        {
                                            periodic_monitor.log(format!(
                                                "failed to refresh address cache remote={endpoint_id} error={error:#}"
                                            ));
                                        }
                                        break;
                                    }
                                }
                            };
                            let _ = tokio::time::timeout(RESOLVE_TIMEOUT, drain).await;
                        }
                    }
                }
                resolve_ticks = resolve_ticks.wrapping_add(1);
                if resolve_ticks % 4 == 0 {
                    periodic_cache.write().await.prune(now);
                    if let Err(error) = periodic_cache.read().await.persist().await {
                        periodic_monitor.log(format!("failed to prune address cache: {error:#}"));
                    }
                }
            }
        });
    }

    // ChatService owns all chat state: windows, the outbox, and the connections to Pals.
    let chat = Arc::new(ChatService::new(
        endpoint.clone(),
        pals.clone(),
        address_cache.clone(),
        monitor.clone(),
    ));
    // TransferService owns file sharing: the blob store, our offers and our downloads.
    let transfers = TransferService::start(
        endpoint.clone(),
        pals.clone(),
        address_cache.clone(),
        monitor.clone(),
        &transfer::default_store_dir()?,
    )
    .await?;
    // The Router reads the protocol name (ALPN) of each incoming connection and hands it
    // to the matching handler: ping, chat, file transfer or benchmark.
    let router = Router::builder(endpoint.clone())
        .accept(
            iroh_ping::ALPN,
            PingProtocol {
                monitor: monitor.clone(),
            },
        )
        .accept(chat::ALPN, chat.protocol())
        .accept(iroh_blobs::ALPN, transfers.protocol())
        .accept(bench::ALPN, bench::BenchProtocol)
        .spawn();

    let mut meetings = None;

    print_help();

    // Main command loop
    loop {
        print!("Pal2pal/{}> ", identity.display_name);
        std::io::stdout().flush()?;
        let Some(line) = lines.next_line().await? else {
            break;
        };
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else {
            continue;
        };
        // Everything after the command word, untouched: file paths may contain spaces.
        let rest = line.trim_start()[cmd.len()..].trim();
        match cmd {
            "help" => print_help(),
            "id" => println!("{}", endpoint.id()),
            "ticket" => {
                let uses = match parts.next() {
                    Some(value) => match value.parse::<u64>() {
                        Ok(uses) => Some(uses),
                        Err(_) => {
                            println!("usage: ticket [positive-use-count]");
                            println!();
                            continue;
                        }
                    },
                    None => None,
                };
                if let Err(error) = run_meeting_command(
                    &mut meetings,
                    uses,
                    local_endpoint_id,
                    endpoint.addr(),
                    &local_profile,
                    pals.clone(),
                    address_cache.clone(),
                    monitor.clone(),
                )
                .await
                {
                    println!("Meeting ticket unavailable: {error:#}");
                }
            }
            "meet" => {
                let Some(ticket) = parts.next() else {
                    println!("usage: meet <ticket>");
                    println!();
                    continue;
                };
                if let Err(error) = meeting::join(
                    &endpoint,
                    ticket,
                    local_endpoint_id,
                    local_profile.clone(),
                    pals.clone(),
                    address_cache.clone(),
                    monitor.clone(),
                )
                .await
                {
                    println!("Meeting failed: {error:#}");
                } else {
                    println!("Meeting complete; Pal records synchronized.");
                }
            }
            "monitor" => match monitor.open_console() {
                Ok(()) => println!("Monitoring console opened."),
                Err(error) => println!("Failed to open monitoring console: {error:#}"),
            },
            "message" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: message <endpoint-id>");
                    println!();
                    continue;
                };
                match endpoint_id.parse::<EndpointId>() {
                    Ok(endpoint_id) => match chat.open_chat(endpoint_id).await {
                        Ok(()) => println!("Chat window opened."),
                        Err(error) => println!("Failed to open chat: {error:#}"),
                    },
                    Err(error) => println!("Invalid endpoint ID: {error}"),
                }
            }
            "share" => {
                let path = unquote(rest);
                if path.is_empty() {
                    println!("usage: share <path-to-file>");
                    println!();
                    continue;
                }
                println!("Hashing {path} (big files take a moment)...");
                match transfers.share(Path::new(path)).await {
                    Ok(ticket) => {
                        println!(
                            "Sharing {} ({})",
                            ticket.offer.name,
                            transfer::format_size(ticket.offer.size)
                        );
                        println!("Offer id: {}", transfer::short_id(&ticket.offer.id));
                        println!("Give this ticket to a Pal; they run `get <ticket>`:");
                        println!("{}", ticket.encode());
                    }
                    Err(error) => println!("Could not share: {error:#}"),
                }
            }
            "offers" => {
                let offers = transfers.offers();
                if offers.is_empty() {
                    println!("You are not sharing any files.");
                }
                for shared in offers {
                    println!(
                        "  {}  {:>9}  {}  ({})",
                        transfer::short_id(&shared.offer.id),
                        transfer::format_size(shared.offer.size),
                        shared.offer.name,
                        shared.path.display()
                    );
                }
            }
            "unshare" => match transfers.unshare(rest).await {
                Ok(removed) => println!("Stopped sharing {}.", removed.offer.name),
                Err(error) => println!("Could not unshare: {error:#}"),
            },
            "get" => {
                let (ticket_text, dest) = match rest.split_once(char::is_whitespace) {
                    Some((ticket, dest)) => (ticket, unquote(dest)),
                    None => (rest, ""),
                };
                if ticket_text.is_empty() {
                    println!("usage: get <ticket> [folder-or-path]");
                    println!();
                    continue;
                }
                let ticket = match OfferTicket::decode(ticket_text) {
                    Ok(ticket) => ticket,
                    Err(error) => {
                        println!("Invalid ticket: {error:#}");
                        println!();
                        continue;
                    }
                };
                let dest = (!dest.is_empty()).then(|| Path::new(dest));
                match transfers.get(ticket, dest).await {
                    Ok(id) => {
                        println!("Transfer #{id} started. Type `transfers` to see progress.");
                        if dest.is_none() {
                            println!("Saving to {}", transfers.download_dir().display());
                        }
                    }
                    Err(error) => println!("Could not start the download: {error:#}"),
                }
            }
            "transfers" => {
                let downloads = transfers.downloads();
                if downloads.is_empty() {
                    println!("No downloads yet.");
                }
                for download in downloads {
                    let percent = if download.offer.size == 0 {
                        100.0
                    } else {
                        download.done as f64 / download.offer.size as f64 * 100.0
                    };
                    let state = match &download.state {
                        DownloadState::Starting => "starting".to_owned(),
                        DownloadState::Downloading => "downloading".to_owned(),
                        DownloadState::Exporting => "saving".to_owned(),
                        DownloadState::Completed => "complete".to_owned(),
                        DownloadState::Failed(reason) => format!("failed: {reason}"),
                    };
                    println!(
                        "  #{}  {:5.1}%  {} / {}  {}  [{}]",
                        download.id,
                        percent,
                        transfer::format_size(download.done),
                        transfer::format_size(download.offer.size),
                        download.offer.name,
                        state
                    );
                }
            }
            "bench" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: bench <endpoint-id> [MiB]");
                    println!();
                    continue;
                };
                let mib = match parts.next() {
                    Some(value) => match value.parse::<u64>() {
                        Ok(mib) => Some(mib),
                        Err(_) => {
                            println!("usage: bench <endpoint-id> [MiB]");
                            println!();
                            continue;
                        }
                    },
                    None => None,
                };
                if let Err(error) =
                    bench::run(&endpoint, endpoint_id, mib, &pals, &address_cache).await
                {
                    println!("Benchmark failed: {error:#}");
                }
            }
            "ping" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: ping <endpoint-id>");
                    println!();
                    continue;
                };
                if let Err(e) = ping_peer(&endpoint, endpoint_id, &pals, &address_cache).await {
                    println!("ping failed: {e:#}");
                }
            }
            "quit" | "exit" => break,
            other => println!("unknown command '{other}', type 'help'"),
        }
        println!();
    }

    monitor.stop();
    mdns_task.abort();
    if let Some(meetings) = meetings {
        meetings.shutdown().await?;
    }

    chat.shutdown();
    transfers.shutdown();
    endpoint.close().await;
    router.shutdown().await?;
    Ok(())
}

pub async fn run_monitor() -> Result<()> {
    crate::monitor::run_monitor().await
}

pub async fn run_chat_console(endpoint_id: &str) -> Result<()> {
    chat::run_chat_console(endpoint_id).await
}
