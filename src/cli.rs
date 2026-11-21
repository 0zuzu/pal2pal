use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use crate::{
    authorization::AuthorizationHook,
    identity,
    meeting::{self, MeetingService},
    monitor::Monitor,
    pals::{PalProfile, Pals},
};
use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointAddr, EndpointId, endpoint::presets, protocol::Router};
use iroh_ping::Ping;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::RwLock;

const PING_TIMEOUT: Duration = Duration::from_secs(10);

fn print_help() {
    println!("Commands:");
    println!("  id              Print this endpoint's id");
    println!("  ping <endpoint-id>  Ping another endpoint using its endpoint ID");
    println!("  ticket [uses]  Print a meeting ticket; optionally set its use count");
    println!("  meet <ticket>   Join a meeting and add the other endpoint as a Pal");
    println!("  monitor         Open a separate console for connection monitoring");
    println!("  help            Print this message");
    println!("  quit            Shut down and exit");
    println!();
}

/// Parse an endpoint ID and ping it using the endpoint's default address discovery.
async fn ping_peer(endpoint: &Endpoint, pinger: &Ping, endpoint_id_str: &str) -> Result<()> {
    let endpoint_id: EndpointId = endpoint_id_str
        .parse()
        .map_err(|e| anyhow!("failed to parse endpoint ID: {e}"))?;

    println!("pinging...");
    let outcome = tokio::time::timeout(
        PING_TIMEOUT,
        pinger.ping(endpoint, EndpointAddr::new(endpoint_id)),
    )
    .await
    .map_err(|_| anyhow!("timed out after 10s"))?;

    let rtt = outcome?;
    println!("ping took: {:?} to complete", rtt);
    Ok(())
}

async fn run_meeting_command(
    meeting_service: &mut Option<MeetingService>,
    uses: Option<u64>,
    local_endpoint_id: iroh::EndpointId,
    local_profile: &PalProfile,
    pals: Arc<RwLock<Pals>>,
    monitor: Monitor,
) -> Result<()> {
    if let Some(uses) = uses {
        match meeting_service {
            Some(service) => service.set_uses(uses).await?,
            None => {
                *meeting_service = Some(
                    MeetingService::start(
                        local_endpoint_id,
                        local_profile.clone(),
                        pals,
                        uses,
                        monitor,
                    )
                    .await?,
                );
            }
        }
    } else if meeting_service.is_none() {
        *meeting_service = Some(
            MeetingService::start(local_endpoint_id, local_profile.clone(), pals, 1, monitor)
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

    let monitor = Monitor::default();
    let local_endpoint_id = identity.secret_key.public();
    let local_profile = PalProfile {
        display_name: identity.display_name.clone(),
        about_me: String::new(),
        created_at: identity.created_at,
    };
    local_profile.validate()?;

    let pals = Arc::new(RwLock::new(Pals::load()?));
    // Create the main endpoint and bind to a random port.
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(identity.secret_key)
        .hooks(AuthorizationHook::new(
            local_endpoint_id,
            pals.clone(),
            vec![iroh_ping::ALPN.to_vec()],
            monitor.clone(),
        ))
        .bind()
        .await?;

    let _router = Router::builder(endpoint.clone())
        .accept(iroh_ping::ALPN, Ping::new())
        .spawn();

    let mut meetings = None;

    let pinger = Ping::new();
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
                    &local_profile,
                    pals.clone(),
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
            "ping" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: ping <endpoint-id>");
                    println!();
                    continue;
                };
                if let Err(e) = ping_peer(&endpoint, &pinger, endpoint_id).await {
                    println!("ping failed: {e:#}");
                }
            }
            "quit" | "exit" => break,
            other => println!("unknown command '{other}', type 'help'"),
        }
        println!();
    }

    monitor.stop();
    if let Some(meetings) = meetings {
        meetings.shutdown().await?;
    }

    endpoint.close().await;
    Ok(())
}

pub async fn run_monitor() -> Result<()> {
    crate::monitor::run_monitor().await
}
