use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use crate::{
    address_cache::{PalAddressBuilder, PeerAddressCache, unix_now},
    authorization::AuthorizationHook,
    identity,
    meeting::{self, MeetingService},
    monitor::Monitor,
    pals::{PalProfile, Pals},
};
use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointId, endpoint::presets, protocol::Router};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_ping::Ping;
use n0_future::StreamExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::RwLock;

const APP_NAME: &str = "Pal2pal";
const IPV4_PORT: u16 = 24680;
const IPV6_PORT: u16 = 24681;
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
async fn ping_peer(
    endpoint: &Endpoint,
    pinger: &Ping,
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
    let outcome = tokio::time::timeout(PING_TIMEOUT, pinger.ping(endpoint, addr))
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

    let monitor = Monitor::default();
    let local_endpoint_id = identity.secret_key.public();
    let local_profile = PalProfile {
        display_name: identity.display_name.clone(),
        about_me: String::new(),
        created_at: identity.created_at,
    };
    local_profile.validate()?;

    let pals = Arc::new(RwLock::new(Pals::load()?));
    let address_cache = Arc::new(RwLock::new(PeerAddressCache::load()?));
    let mdns = MdnsAddressLookup::builder().service_name(APP_NAME).build(local_endpoint_id)?;
    // Create the main endpoint and bind to a preferred port.
    // TODO: allow the user to configure the port, and/or try to bind to a random port if the preferred port is unavailable.
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(identity.secret_key)
        .address_lookup(mdns.clone())
        .hooks(AuthorizationHook::new(
            local_endpoint_id,
            pals.clone(),
            address_cache.clone(),
            vec![iroh_ping::ALPN.to_vec()],
            monitor.clone(),
        ))
        .bind_addr(format!("0.0.0.0:{IPV4_PORT}").as_str())?
        .bind_addr(format!("[::]:{IPV6_PORT}").as_str())?
        .bind()
        .await?;

    let mut mdns_events = mdns.subscribe().await;
    let mdns_monitor = monitor.clone();
    let mdns_task = tokio::spawn(async move {
        while let Some(event) = mdns_events.next().await {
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
                    let needs_resolve =
                        periodic_cache.read().await.get(&endpoint_id, now).is_none();
                    if needs_resolve {
                        if let Ok(services) = periodic_endpoint.address_lookup() {
                            let mut stream = services.resolve(endpoint_id);
                            while let Some(result) = stream.next().await {
                                if let Ok(Ok(item)) = result {
                                    let addr = item.to_endpoint_addr();
                                    if let Err(error) = periodic_cache
                                        .write()
                                        .await
                                        .merge_from_resolve(&endpoint_id, &addr, now)
                                    {
                                        periodic_monitor.log(format!(
                                            "failed to refresh address cache remote={endpoint_id} error={error:#}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                resolve_ticks = resolve_ticks.wrapping_add(1);
                if resolve_ticks % 4 == 0 {
                    if let Err(error) = periodic_cache.write().await.prune(now) {
                        periodic_monitor.log(format!("failed to prune address cache: {error:#}"));
                    }
                }
            }
        });
    }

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
            "ping" => {
                let Some(endpoint_id) = parts.next() else {
                    println!("usage: ping <endpoint-id>");
                    println!();
                    continue;
                };
                if let Err(e) =
                    ping_peer(&endpoint, &pinger, endpoint_id, &pals, &address_cache).await
                {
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

    endpoint.close().await;
    Ok(())
}

pub async fn run_monitor() -> Result<()> {
    crate::monitor::run_monitor().await
}
