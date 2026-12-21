use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointId};
use pal2pal_core::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    bench, identity,
    pal_id::PalId,
    pals::Pals,
    transfer::{self, DownloadState},
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::RwLock;

const PING_TIMEOUT: Duration = Duration::from_secs(10);

fn print_help() {
    println!("Commands:");
    println!("  id              Print this endpoint's id");
    println!("  ping <endpoint-id>  Ping another endpoint using its endpoint ID");
    println!("  ticket [uses]  Print a compact meeting ticket; optionally set its use count");
    println!("  meet <ticket>   Join with a meeting ticket and add the other endpoint as a Pal");
    println!("  message <endpoint-id>  Start or reconnect a conversation");
    println!("  send <endpoint-id> <message>  Queue a direct message");
    println!("  history <endpoint-id> [count]  Show recent messages (default: 50)");
    println!("  pals            List stable Pal IDs");
    println!("  share <pal-id> <path>  Send a file attachment in that Pal's chat");
    println!("  offers          List the files you are sharing");
    println!("  unshare <offer-id>  Stop sharing a file");
    println!("  get <pal-id> <message-id> [folder]  Download an incoming chat attachment");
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

    let endpoint = &core.endpoint;
    let pals = &core.pals;
    let address_cache = &core.address_cache;
    let monitor = &core.monitor;
    let chat = &core.chat;
    let transfers = &core.transfers;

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
                let uses = match parts.next().map(str::parse::<u64>).transpose() {
                    Ok(Some(uses)) => uses,
                    Ok(None) => 1,
                    Err(_) => {
                        println!("usage: ticket [positive-use-count]");
                        println!();
                        continue;
                    }
                };
                match core
                    .meeting
                    .create_ticket("CLI invite".to_owned(), uses, 3 * 60 * 60)
                    .await
                {
                    Ok(summary) => println!(
                        "Meeting invite:\n{}",
                        summary
                            .ticket
                            .ok_or_else(|| anyhow!("created ticket has no active invite ticket"))?
                    ),
                    Err(error) => println!("Meeting ticket unavailable: {error:#}"),
                }
            }
            "meet" => {
                let Some(ticket) = parts.next() else {
                    println!("usage: meet <ticket>");
                    println!();
                    continue;
                };
                match core.meeting.open_invite(ticket).await {
                    Ok(invite) => {
                        println!("Invite from {}. Accept? [y/N]", invite.profile.display_name);
                        print!("> ");
                        std::io::stdout().flush()?;
                        if lines
                            .next_line()
                            .await?
                            .is_some_and(|answer| answer.trim().eq_ignore_ascii_case("y"))
                        {
                            let request_id = core.meeting.accept_invite(&invite.handle).await?;
                            println!("Invite request {request_id} is pending.");
                        } else {
                            core.meeting.decline_invite(&invite.handle).await?;
                            println!("Invite declined.");
                        }
                    }
                    Err(error) => println!("Meeting invite failed: {error:#}"),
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
                match chat.history(remote, None, limit).await {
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
                                pal2pal_core::storage::MessageStatus::Sending => "sending",
                                pal2pal_core::storage::MessageStatus::Retrying => "retrying",
                                pal2pal_core::storage::MessageStatus::Delivered => "delivered",
                                pal2pal_core::storage::MessageStatus::Failed => "failed",
                            };
                            let content = message.attachment.as_ref().map_or_else(
                                || message.body.clone(),
                                |attachment| {
                                    format!(
                                        "[file: {} ({})]",
                                        attachment.name,
                                        transfer::format_size(attachment.size)
                                    )
                                },
                            );
                            println!(
                                "{} {} [{direction}, {status}] {}",
                                message.id, message.created_at, content
                            );
                        }
                    }
                    Err(error) => println!("Could not load history: {error:#}"),
                }
            }
            "pals" => {
                for pal in core.pals.read().await.list() {
                    println!("{}  {}", pal.pal_id, pal.profile.display_name);
                }
            }
            "share" => {
                let Some((pal_id, path)) = rest.split_once(char::is_whitespace) else {
                    println!("usage: share <pal-id> <path-to-file>");
                    println!();
                    continue;
                };
                let pal_id = match pal_id.parse::<PalId>() {
                    Ok(pal_id) => pal_id,
                    Err(error) => {
                        println!("Invalid Pal ID: {error}");
                        println!();
                        continue;
                    }
                };
                let path = unquote(path);
                if path.is_empty() {
                    println!("usage: share <pal-id> <path-to-file>");
                    println!();
                    continue;
                }
                println!("Hashing {path} (big files take a moment)...");
                match core
                    .send_file_attachment_to_pal(pal_id, Path::new(path))
                    .await
                {
                    Ok(message) => {
                        println!(
                            "Queued file attachment {} as chat message {}.",
                            message.attachment.as_ref().map_or_else(
                                || "file".to_owned(),
                                |attachment| attachment.name.clone()
                            ),
                            message.id
                        );
                    }
                    Err(error) => println!("Could not send file attachment: {error:#}"),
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
                let Some((pal_id, remainder)) = rest.split_once(char::is_whitespace) else {
                    println!("usage: get <pal-id> <message-id> [folder-or-path]");
                    println!();
                    continue;
                };
                let mut attachment_args = remainder.trim_start().splitn(2, char::is_whitespace);
                let Some(message_id) = attachment_args.next().filter(|id| !id.is_empty()) else {
                    println!("usage: get <pal-id> <message-id> [folder-or-path]");
                    println!();
                    continue;
                };
                let dest = attachment_args
                    .next()
                    .map(str::trim)
                    .map(unquote)
                    .filter(|dest| !dest.is_empty());
                let pal_id = match pal_id.parse::<PalId>() {
                    Ok(pal_id) => pal_id,
                    Err(error) => {
                        println!("Invalid Pal ID: {error}");
                        println!();
                        continue;
                    }
                };
                let dest = dest.map(Path::new);
                match core
                    .download_chat_attachment_for_pal(pal_id, message_id, dest)
                    .await
                {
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

    core.shutdown().await?;
    Ok(())
}

pub async fn run_monitor() -> Result<()> {
    pal2pal_core::monitor::run_monitor().await
}
