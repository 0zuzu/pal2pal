use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointId};
use pal2pal_core::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    bench, identity,
    meeting::{self, MeetingService},
    monitor::Monitor,
    pals::{PalProfile, Pals},
    transfer::{self, DownloadState, OfferTicket},
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::RwLock;

const PING_TIMEOUT: Duration = Duration::from_secs(10);

fn print_help() {
    println!("Commands:");
    println!("  id              Print this endpoint's id");
    println!("  ping <endpoint-id>  Ping another endpoint using its endpoint ID");
    println!("  ticket [uses]  Print a meeting ticket; optionally set its use count");
    println!("  meet <ticket>   Join a meeting and add the other endpoint as a Pal");
    println!("  message <endpoint-id>  Start or reconnect a conversation");
    println!("  send <endpoint-id> <message>  Queue a direct message");
    println!("  history <endpoint-id> [count]  Show recent messages (default: 50)");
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
    let display_name = match identity::load_identity()? {
        Some(identity) => {
            println!("Welcome back {}!", identity.display_name);
            None
        }
        None => {
            println!("Welcome to Pal2pal. What is your name?");
            print!("> ");
            std::io::stdout().flush()?;
            let Some(display_name) = lines.next_line().await? else {
                return Ok(());
            };
            Some(display_name)
        }
    };

    let core = pal2pal_core::Core::start(display_name.as_deref()).await?;
    if display_name.is_some() {
        println!(
            "New identity created with display name: {}",
            core.identity.display_name
        );
    }

    let local_endpoint_id = core.identity.secret_key.public();
    let local_profile = core.local_profile.clone();
    let endpoint = &core.endpoint;
    let pals = &core.pals;
    let address_cache = &core.address_cache;
    let monitor = &core.monitor;
    let chat = &core.chat;
    let transfers = &core.transfers;

    let mut meetings = None;

    print_help();

    // Main command loop
    loop {
        print!("Pal2pal/{}> ", core.identity.display_name);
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
                    Ok(endpoint_id) => match chat.start_conversation(endpoint_id).await {
                        Ok(()) => println!("Conversation connection started."),
                        Err(error) => println!("Could not start conversation: {error:#}"),
                    },
                    Err(error) => println!("Invalid endpoint ID: {error}"),
                }
            }
            "send" => {
                let Some((endpoint_id, body)) = rest.split_once(char::is_whitespace) else {
                    println!("usage: send <endpoint-id> <message>");
                    println!();
                    continue;
                };
                let remote = match endpoint_id.parse::<EndpointId>() {
                    Ok(remote) => remote,
                    Err(error) => {
                        println!("Invalid endpoint ID: {error}");
                        println!();
                        continue;
                    }
                };
                match chat.send_message(remote, body.trim().to_owned()).await {
                    Ok(message) => println!("Queued message {}.", message.id),
                    Err(error) => println!("Could not queue message: {error:#}"),
                }
            }
            "history" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: history <endpoint-id> [count]");
                    println!();
                    continue;
                };
                let limit = match parts.next() {
                    Some(value) => match value.parse::<usize>() {
                        Ok(limit) => limit,
                        Err(_) => {
                            println!("usage: history <endpoint-id> [count]");
                            println!();
                            continue;
                        }
                    },
                    None => 50,
                };
                let remote = match endpoint_id.parse::<EndpointId>() {
                    Ok(remote) => remote,
                    Err(error) => {
                        println!("Invalid endpoint ID: {error}");
                        println!();
                        continue;
                    }
                };
                match chat.history(remote, limit).await {
                    Ok(messages) if messages.is_empty() => {
                        println!("No messages in this conversation.")
                    }
                    Ok(messages) => {
                        for message in messages {
                            let direction = match message.direction {
                                pal2pal_core::storage::MessageDirection::Incoming => "received",
                                pal2pal_core::storage::MessageDirection::Outgoing => "sent",
                            };
                            let status = match message.status {
                                pal2pal_core::storage::MessageStatus::Pending => "pending",
                                pal2pal_core::storage::MessageStatus::Delivered => "delivered",
                            };
                            println!(
                                "{} [{direction}, {status}] {}",
                                message.created_at, message.body
                            );
                        }
                    }
                    Err(error) => println!("Could not load history: {error:#}"),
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

    if let Some(meetings) = meetings {
        meetings.shutdown().await?;
    }

    core.shutdown().await?;
    Ok(())
}

pub async fn run_monitor() -> Result<()> {
    pal2pal_core::monitor::run_monitor().await
}
