use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use iroh::{
    EndpointAddr, EndpointId, RelayUrl, TransportAddr,
    address_lookup::{
        AddrFilter, AddressLookup, EndpointData, EndpointInfo, Error as AddressLookupError, Item,
    },
};
use n0_future::{StreamExt, boxed::BoxStream};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::identity;
use crate::pals::Pal;

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

const ADDRESS_CACHE_FILE_NAME: &str = "peer_addresses.json";
const ADDRESS_CACHE_VERSION: u32 = 1;
const MAX_ADDRESSES_PER_PEER: usize = 8;
const UNVERIFIED_ADDRESS_TTL: u64 = 60 * 60;
const VERIFIED_ADDRESS_TTL: u64 = 30 * 24 * 60 * 60;
const RELAY_TTL: u64 = 7 * 24 * 60 * 60;
const CACHE_FRESHNESS: u64 = 24 * 60 * 60;
const MAX_LAN_ADDRESS_ENTRIES: usize = 128;
const LAN_ADDRESS_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CachedPeer {
    pub endpoint_id: EndpointId,
    pub relay_url: Option<RelayUrl>,
    pub relay_last_seen: Option<u64>,
    pub addrs: Vec<CachedAddr>,
    pub last_seen: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CachedAddr {
    pub addr: SocketAddr,
    pub kind: AddrKind,
    pub last_seen: u64,
    pub last_success: Option<u64>,
    pub session_count: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AddrKind {
    Lan,
    Wan,
    Observed,
}

#[derive(Debug, Deserialize, Serialize)]
struct AddressCacheFile {
    version: u32,
    peers: Vec<CachedPeer>,
}

#[derive(Debug)]
pub struct PeerAddressCache {
    path: PathBuf,
    peers: HashMap<EndpointId, CachedPeer>,
    lan_addresses: HashMap<(EndpointId, LanAddressFamily), CachedLanAddress>,
    persist_lock: Arc<Mutex<()>>,
}

#[derive(Clone, Copy, Debug)]
struct CachedLanAddress {
    addr: SocketAddr,
    seen_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum LanAddressFamily {
    Ipv4,
    Ipv6,
}

impl PeerAddressCache {
    pub fn load() -> Result<Self> {
        Self::open(identity::app_data_dir()?.join(ADDRESS_CACHE_FILE_NAME))
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let contents = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    peers: HashMap::new(),
                    lan_addresses: HashMap::new(),
                    persist_lock: Arc::new(Mutex::new(())),
                });
            }
            Err(error) => {
                return Err(
                    anyhow::Error::new(error).context(format!("failed to read {}", path.display()))
                );
            }
        };

        let data: AddressCacheFile = serde_json::from_str(&contents)
            .with_context(|| format!("address cache {} is corrupt", path.display()))?;
        if data.version != ADDRESS_CACHE_VERSION {
            return Ok(Self {
                path,
                peers: HashMap::new(),
                lan_addresses: HashMap::new(),
                persist_lock: Arc::new(Mutex::new(())),
            });
        }

        Ok(Self {
            path,
            peers: data
                .peers
                .into_iter()
                .map(|peer| (peer.endpoint_id, peer))
                .collect(),
            lan_addresses: HashMap::new(),
            persist_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn get(&self, endpoint_id: &EndpointId, now: u64) -> Option<EndpointAddr> {
        let peer = self.peers.get(endpoint_id)?;
        let has_fresh_address = peer.addrs.iter().any(|entry| is_fresh_address(entry, now));
        let has_fresh_relay = peer.relay_url.is_some()
            && peer
                .relay_last_seen
                .is_some_and(|last_seen| now.saturating_sub(last_seen) <= CACHE_FRESHNESS);
        if !has_fresh_address && !has_fresh_relay {
            return None;
        }

        let mut addr = EndpointAddr::new(*endpoint_id);
        if let (Some(relay_url), Some(last_seen)) = (peer.relay_url.clone(), peer.relay_last_seen) {
            if now.saturating_sub(last_seen) <= CACHE_FRESHNESS {
                addr = addr.with_relay_url(relay_url);
            }
        }
        for entry in peer
            .addrs
            .iter()
            .filter(|entry| is_fresh_address(entry, now))
        {
            addr = addr.with_ip_addr(entry.addr);
        }
        Some(addr)
    }

    pub(crate) fn has_fresh_fallback(&self, endpoint_id: &EndpointId, now: u64) -> bool {
        let Some(peer) = self.peers.get(endpoint_id) else {
            return false;
        };
        let has_fresh_relay = peer.relay_url.is_some()
            && peer
                .relay_last_seen
                .is_some_and(|last_seen| now.saturating_sub(last_seen) <= CACHE_FRESHNESS);
        has_fresh_relay
            || peer
                .addrs
                .iter()
                .any(|entry| !is_lan(&entry.addr) && is_fresh_address(entry, now))
    }

    pub fn merge_from_paths(&mut self, endpoint_id: &EndpointId, addrs: &[SocketAddr], now: u64) {
        self.remember_lan_addresses(*endpoint_id, addrs.iter().copied(), Instant::now());
        let peer = self
            .peers
            .entry(*endpoint_id)
            .or_insert_with(|| CachedPeer {
                endpoint_id: *endpoint_id,
                relay_url: None,
                relay_last_seen: None,
                addrs: Vec::new(),
                last_seen: now,
            });
        peer.last_seen = now;

        let unique: HashSet<SocketAddr> = addrs.iter().copied().collect();
        for addr in unique {
            if let Some(existing) = peer.addrs.iter_mut().find(|entry| entry.addr == addr) {
                existing.kind = AddrKind::Observed;
                existing.last_seen = now;
                existing.last_success = Some(now);
                existing.session_count = existing.session_count.saturating_add(1);
            } else {
                peer.addrs.push(CachedAddr {
                    addr,
                    kind: AddrKind::Observed,
                    last_seen: now,
                    last_success: Some(now),
                    session_count: 1,
                });
            }
        }
    }

    pub fn merge_from_addr(&mut self, endpoint_id: &EndpointId, addr: &EndpointAddr, now: u64) {
        self.remember_lan_addresses(*endpoint_id, addr.ip_addrs().copied(), Instant::now());
        let peer = self
            .peers
            .entry(*endpoint_id)
            .or_insert_with(|| CachedPeer {
                endpoint_id: *endpoint_id,
                relay_url: None,
                relay_last_seen: None,
                addrs: Vec::new(),
                last_seen: now,
            });
        peer.last_seen = now;

        if let Some(relay_url) = addr.relay_urls().next().cloned() {
            peer.relay_url = Some(relay_url);
            peer.relay_last_seen = Some(now);
        }
        Self::merge_ip_addrs(peer, addr.ip_addrs().copied(), now, false);
    }

    pub fn merge_from_resolve(&mut self, endpoint_id: &EndpointId, addr: &EndpointAddr, now: u64) {
        self.remember_lan_addresses(*endpoint_id, addr.ip_addrs().copied(), Instant::now());
        let peer = self
            .peers
            .entry(*endpoint_id)
            .or_insert_with(|| CachedPeer {
                endpoint_id: *endpoint_id,
                relay_url: None,
                relay_last_seen: None,
                addrs: Vec::new(),
                last_seen: now,
            });
        peer.last_seen = now;

        if let Some(relay_url) = addr.relay_urls().next().cloned() {
            peer.relay_url = Some(relay_url);
            peer.relay_last_seen = Some(now);
        }
        Self::merge_ip_addrs(peer, addr.ip_addrs().copied(), now, true);
    }

    pub(crate) fn remember_lan_addresses(
        &mut self,
        endpoint_id: EndpointId,
        addrs: impl IntoIterator<Item = SocketAddr>,
        now: Instant,
    ) {
        let mut addresses = Vec::with_capacity(2);
        let mut seen_ipv4 = false;
        let mut seen_ipv6 = false;
        for addr in addrs {
            if !is_lan(&addr) {
                continue;
            }
            let seen = if addr.is_ipv4() {
                &mut seen_ipv4
            } else {
                &mut seen_ipv6
            };
            if !*seen {
                *seen = true;
                addresses.push((
                    if addr.is_ipv4() {
                        LanAddressFamily::Ipv4
                    } else {
                        LanAddressFamily::Ipv6
                    },
                    addr,
                ));
            }
        }
        if addresses.is_empty() {
            return;
        }

        self.prune_lan_addresses(now);
        let additional_entries = addresses
            .iter()
            .filter(|(family, _)| !self.lan_addresses.contains_key(&(endpoint_id, *family)))
            .count();
        while self.lan_addresses.len() + additional_entries > MAX_LAN_ADDRESS_ENTRIES {
            if let Some(oldest) = self
                .lan_addresses
                .iter()
                .min_by_key(|(_, entry)| entry.seen_at)
                .map(|(key, _)| *key)
            {
                self.lan_addresses.remove(&oldest);
            } else {
                break;
            }
        }
        for (family, addr) in addresses {
            self.lan_addresses.insert(
                (endpoint_id, family),
                CachedLanAddress { addr, seen_at: now },
            );
        }
    }

    pub(crate) fn lan_addresses(&self, endpoint_id: &EndpointId, now: Instant) -> Vec<SocketAddr> {
        [LanAddressFamily::Ipv4, LanAddressFamily::Ipv6]
            .into_iter()
            .filter_map(|family| {
                let entry = self.lan_addresses.get(&(*endpoint_id, family))?;
                (now.saturating_duration_since(entry.seen_at) <= LAN_ADDRESS_TTL)
                    .then_some(entry.addr)
            })
            .collect()
    }

    fn verified_lan_addresses(&self, endpoint_id: &EndpointId, now: u64) -> Vec<SocketAddr> {
        let Some(peer) = self.peers.get(endpoint_id) else {
            return Vec::new();
        };
        let mut best: [Option<((u64, u32, u64), SocketAddr)>; 2] = [None, None];
        for entry in &peer.addrs {
            let Some(last_success) = entry.last_success else {
                continue;
            };
            if now.saturating_sub(last_success) > CACHE_FRESHNESS || !is_lan(&entry.addr) {
                continue;
            }
            let family_index = if entry.addr.is_ipv4() { 0 } else { 1 };
            let rank = (last_success, entry.session_count, entry.last_seen);
            if best[family_index].is_none_or(|(best_rank, _)| rank > best_rank) {
                best[family_index] = Some((rank, entry.addr));
            }
        }
        best.into_iter().flatten().map(|(_, addr)| addr).collect()
    }

    pub(crate) fn remove_lan_address(&mut self, endpoint_id: &EndpointId) {
        self.lan_addresses
            .retain(|(cached_id, _), _| cached_id != endpoint_id);
    }

    fn prune_lan_addresses(&mut self, now: Instant) {
        self.lan_addresses
            .retain(|_, entry| now.saturating_duration_since(entry.seen_at) <= LAN_ADDRESS_TTL);
    }

    fn merge_ip_addrs(
        peer: &mut CachedPeer,
        addrs: impl Iterator<Item = SocketAddr>,
        now: u64,
        ignore_lan: bool,
    ) {
        for addr in addrs {
            if ignore_lan && is_lan(&addr) {
                continue;
            }
            if let Some(existing) = peer.addrs.iter_mut().find(|entry| entry.addr == addr) {
                existing.last_seen = now;
                if existing.kind != AddrKind::Observed {
                    existing.kind = if is_lan(&addr) {
                        AddrKind::Lan
                    } else {
                        AddrKind::Wan
                    };
                }
            } else {
                peer.addrs.push(CachedAddr {
                    addr,
                    kind: if is_lan(&addr) {
                        AddrKind::Lan
                    } else {
                        AddrKind::Wan
                    },
                    last_seen: now,
                    last_success: None,
                    session_count: 0,
                });
            }
        }
    }

    pub fn prune(&mut self, now: u64) {
        self.prune_lan_addresses(Instant::now());
        for peer in self.peers.values_mut() {
            peer.addrs.retain(|entry| match entry.last_success {
                Some(last_success) => now.saturating_sub(last_success) <= VERIFIED_ADDRESS_TTL,
                None => now.saturating_sub(entry.last_seen) <= UNVERIFIED_ADDRESS_TTL,
            });

            peer.addrs
                .sort_by(|a, b| rank_key(b, now).cmp(&rank_key(a, now)));
            peer.addrs.truncate(MAX_ADDRESSES_PER_PEER);

            if peer
                .relay_last_seen
                .is_some_and(|last_seen| now.saturating_sub(last_seen) > RELAY_TTL)
            {
                peer.relay_url = None;
                peer.relay_last_seen = None;
            }
        }
    }

    pub fn remove(&mut self, endpoint_id: &EndpointId) {
        self.peers.remove(endpoint_id);
        self.remove_lan_address(endpoint_id);
    }

    pub(crate) async fn persist(&self) -> Result<()> {
        let persist_guard = self.persist_lock.clone().lock_owned().await;
        let mut peers: Vec<CachedPeer> = self.peers.values().cloned().collect();
        peers.sort_by_key(|peer| peer.endpoint_id.to_string());
        let contents = serde_json::to_string_pretty(&AddressCacheFile {
            version: ADDRESS_CACHE_VERSION,
            peers,
        })?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _persist_guard = persist_guard;
            write_cache_atomically(&path, contents)
        })
        .await
        .context("address cache writer task failed")?
    }
}

fn is_fresh_address(entry: &CachedAddr, now: u64) -> bool {
    match entry.last_success {
        Some(last_success) => now.saturating_sub(last_success) <= CACHE_FRESHNESS,
        None => now.saturating_sub(entry.last_seen) <= UNVERIFIED_ADDRESS_TTL,
    }
}

fn write_cache_atomically(path: &Path, contents: String) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create folder {}", parent.display()))?;

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("address cache path has no file name: {}", path.display()))?;
    let mut temp_name = file_name.to_os_string();
    temp_name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let temp_path = parent.join(temp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result.with_context(|| format!("failed to atomically write {}", path.display()))
}

pub(crate) fn is_lan(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Keeps one LAN candidate per address family while retaining non-LAN fallbacks.
fn filter_to_one_lan_address_per_family(
    addrs: impl IntoIterator<Item = TransportAddr>,
) -> Vec<TransportAddr> {
    let mut found_ipv4 = false;
    let mut found_ipv6 = false;
    addrs
        .into_iter()
        .filter(|addr| match addr {
            TransportAddr::Ip(ip) if is_lan(ip) => {
                let found = if ip.is_ipv4() {
                    &mut found_ipv4
                } else {
                    &mut found_ipv6
                };
                if *found {
                    false
                } else {
                    *found = true;
                    true
                }
            }
            _ => true,
        })
        .collect()
}

pub(crate) fn lan_address_family_filter() -> AddrFilter {
    AddrFilter::new(|addrs| Cow::Owned(filter_to_one_lan_address_per_family(addrs.iter().cloned())))
}

#[derive(Clone, Debug)]
pub(crate) struct LanAddressLookup {
    inner: iroh_mdns_address_lookup::MdnsAddressLookup,
}

impl LanAddressLookup {
    pub(crate) fn new(inner: iroh_mdns_address_lookup::MdnsAddressLookup) -> Self {
        Self { inner }
    }
}

impl AddressLookup for LanAddressLookup {
    fn publish(&self, data: &EndpointData) {
        self.inner.publish(data);
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<Item, AddressLookupError>>> {
        let stream = self.inner.resolve(endpoint_id)?;
        Some(Box::pin(stream.map(|result| {
            result.map(|item| {
                let info = item.endpoint_info();
                let mut data =
                    EndpointData::new(filter_to_one_lan_address_per_family(info.addrs().cloned()));
                data.set_user_data(item.user_data());
                Item::new(
                    EndpointInfo::from_parts(info.endpoint_id, data),
                    item.provenance(),
                    item.last_updated(),
                )
            })
        })))
    }
}

fn is_lan_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn rank_key(addr: &CachedAddr, now: u64) -> (u8, u32, u8, u64) {
    let recency = match addr.last_success {
        Some(last_success) => {
            if now.saturating_sub(last_success) <= 60 * 60 {
                3
            } else if now.saturating_sub(last_success) <= 24 * 60 * 60 {
                2
            } else {
                1
            }
        }
        None => 0,
    };
    let kind = match addr.kind {
        AddrKind::Observed => 3,
        AddrKind::Lan => 2,
        AddrKind::Wan => 1,
    };
    (recency, addr.session_count, kind, addr.last_seen)
}

pub fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| anyhow!("system clock is before the Unix epoch: {error}"))?
        .as_secs())
}

pub struct PalAddressBuilder;

impl PalAddressBuilder {
    pub fn build(pal: &Pal, cache: &PeerAddressCache, now: u64) -> EndpointAddr {
        let mut addr = EndpointAddr::new(pal.endpoint_id);
        let mut lan_by_family = [None, None];
        for lan_addr in cache.lan_addresses(&pal.endpoint_id, Instant::now()) {
            let family_index = if lan_addr.is_ipv4() { 0 } else { 1 };
            lan_by_family[family_index] = Some(lan_addr);
        }
        for cached_addr in cache.verified_lan_addresses(&pal.endpoint_id, now) {
            let family_index = if cached_addr.is_ipv4() { 0 } else { 1 };
            if lan_by_family[family_index].is_none() {
                lan_by_family[family_index] = Some(cached_addr);
            }
        }
        let mut selected_addrs = HashSet::new();
        for lan_addr in lan_by_family.into_iter().flatten() {
            if selected_addrs.insert(lan_addr) {
                addr = addr.with_ip_addr(lan_addr);
            }
        }
        if let Some(cached) = cache.get(&pal.endpoint_id, now) {
            for relay in cached.relay_urls() {
                addr = addr.with_relay_url(relay.clone());
            }
            for ip_addr in cached.ip_addrs().filter(|ip_addr| !is_lan(ip_addr)) {
                if selected_addrs.insert(*ip_addr) {
                    addr = addr.with_ip_addr(*ip_addr);
                }
            }
        }
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pals::PalProfile;
    use iroh::{SecretKey, address_lookup::EndpointData};

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "pal2pal-{name}-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[tokio::test]
    async fn round_trip_preserves_observed_address() -> Result<()> {
        let path = temp_path("round-trip");
        let endpoint_id = SecretKey::generate().public();
        let addr: SocketAddr = "192.168.1.20:12345".parse().unwrap();
        let mut cache = PeerAddressCache::open(&path)?;

        cache.merge_from_paths(&endpoint_id, &[addr], 1000);
        cache.persist().await?;
        cache.merge_from_paths(&endpoint_id, &[addr], 1001);
        cache.persist().await?;
        let loaded = PeerAddressCache::open(&path)?;
        let built = loaded.get(&endpoint_id, 1001).unwrap();

        assert_eq!(built.id, endpoint_id);
        assert_eq!(built.ip_addrs().copied().collect::<Vec<_>>(), vec![addr]);
        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn merge_from_paths_marks_address_observed_and_counts_once() -> Result<()> {
        let path = temp_path("paths");
        let endpoint_id = SecretKey::generate().public();
        let addr: SocketAddr = "10.0.0.8:4567".parse().unwrap();
        let mut cache = PeerAddressCache::open(&path)?;

        cache.merge_from_paths(&endpoint_id, &[addr], 1000);
        cache.merge_from_paths(&endpoint_id, &[addr], 1001);

        let peer = cache.peers.get(&endpoint_id).unwrap();
        let entry = &peer.addrs[0];
        assert_eq!(entry.kind, AddrKind::Observed);
        assert_eq!(entry.last_success, Some(1001));
        assert_eq!(entry.session_count, 2);
        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn get_filters_stale_addresses_even_when_a_fresh_relay_exists() -> Result<()> {
        let path = temp_path("fresh-address-filter");
        let endpoint_id = SecretKey::generate().public();
        let now = unix_now()?;
        let fresh_unverified: SocketAddr = "203.0.113.10:1111".parse().unwrap();
        let stale_verified: SocketAddr = "203.0.113.11:2222".parse().unwrap();
        let stale_unverified: SocketAddr = "203.0.113.12:3333".parse().unwrap();
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let cache = PeerAddressCache {
            path,
            peers: HashMap::from([(
                endpoint_id,
                CachedPeer {
                    endpoint_id,
                    relay_url: Some(relay.clone()),
                    relay_last_seen: Some(now),
                    addrs: vec![
                        CachedAddr {
                            addr: fresh_unverified,
                            kind: AddrKind::Wan,
                            last_seen: now,
                            last_success: None,
                            session_count: 0,
                        },
                        CachedAddr {
                            addr: stale_verified,
                            kind: AddrKind::Observed,
                            last_seen: now,
                            last_success: Some(now.saturating_sub(CACHE_FRESHNESS + 1)),
                            session_count: 1,
                        },
                        CachedAddr {
                            addr: stale_unverified,
                            kind: AddrKind::Wan,
                            last_seen: now.saturating_sub(UNVERIFIED_ADDRESS_TTL + 1),
                            last_success: None,
                            session_count: 0,
                        },
                    ],
                    last_seen: now,
                },
            )]),
            lan_addresses: HashMap::new(),
            persist_lock: Arc::new(Mutex::new(())),
        };

        let addr = cache.get(&endpoint_id, now).unwrap();
        assert_eq!(
            addr.ip_addrs().copied().collect::<Vec<_>>(),
            vec![fresh_unverified]
        );
        assert_eq!(addr.relay_urls().cloned().collect::<Vec<_>>(), vec![relay]);
        Ok(())
    }

    #[test]
    fn fresh_lan_address_does_not_count_as_a_cached_fallback() -> Result<()> {
        let endpoint_id = SecretKey::generate().public();
        let now = unix_now()?;
        let lan: SocketAddr = "192.168.1.10:1111".parse().unwrap();
        let wan: SocketAddr = "203.0.113.10:2222".parse().unwrap();
        let mut cache = PeerAddressCache {
            path: temp_path("fallback-freshness"),
            peers: HashMap::from([(
                endpoint_id,
                CachedPeer {
                    endpoint_id,
                    relay_url: None,
                    relay_last_seen: None,
                    addrs: vec![CachedAddr {
                        addr: lan,
                        kind: AddrKind::Observed,
                        last_seen: now,
                        last_success: Some(now),
                        session_count: 1,
                    }],
                    last_seen: now,
                },
            )]),
            lan_addresses: HashMap::new(),
            persist_lock: Arc::new(Mutex::new(())),
        };

        assert!(!cache.has_fresh_fallback(&endpoint_id, now));
        cache
            .peers
            .get_mut(&endpoint_id)
            .unwrap()
            .addrs
            .push(CachedAddr {
                addr: wan,
                kind: AddrKind::Wan,
                last_seen: now,
                last_success: Some(now),
                session_count: 1,
            });
        assert!(cache.has_fresh_fallback(&endpoint_id, now));
        Ok(())
    }

    #[test]
    fn lan_cache_expires_and_evicts_the_oldest_entry_at_capacity() {
        let path = temp_path("lan-cache");
        let mut cache = PeerAddressCache::open(&path).unwrap();
        let now = Instant::now();
        let first = SecretKey::generate().public();
        let first_ipv4: SocketAddr = "192.168.1.1:24680".parse().unwrap();
        let first_ipv6: SocketAddr = "[fd00::1]:24680".parse().unwrap();
        cache.remember_lan_addresses(first, [first_ipv4, first_ipv6], now);

        assert_eq!(
            cache.lan_addresses(&first, now + LAN_ADDRESS_TTL),
            vec![first_ipv4, first_ipv6]
        );
        assert_eq!(
            cache.lan_addresses(&first, now + LAN_ADDRESS_TTL + Duration::from_secs(1)),
            Vec::<SocketAddr>::new()
        );

        for index in 0..MAX_LAN_ADDRESS_ENTRIES {
            let endpoint_id = SecretKey::generate().public();
            let addr: SocketAddr = format!("10.0.0.{}:24680", index + 1).parse().unwrap();
            cache.remember_lan_addresses(
                endpoint_id,
                [addr],
                now + Duration::from_secs(index as u64 + 1),
            );
        }

        assert_eq!(cache.lan_addresses.len(), MAX_LAN_ADDRESS_ENTRIES);
        assert_eq!(
            cache.lan_addresses(&first, now + Duration::from_secs(1)),
            Vec::<SocketAddr>::new()
        );
        let _ = fs::remove_file(path);
    }

    #[tokio::test]
    async fn address_builder_reuses_recent_persisted_lan_addresses_after_restart() -> Result<()> {
        let path = temp_path("persisted-lan-addresses");
        let endpoint_id = SecretKey::generate().public();
        let ipv4: SocketAddr = "192.168.1.20:24680".parse().unwrap();
        let ipv6: SocketAddr = "[fd00::20]:24680".parse().unwrap();
        let wan: SocketAddr = "203.0.113.20:24680".parse().unwrap();
        let now = unix_now()?;
        let mut cache = PeerAddressCache::open(&path)?;
        cache.merge_from_paths(&endpoint_id, &[ipv4, ipv6, wan], now);
        cache.persist().await?;

        let loaded = PeerAddressCache::open(&path)?;
        assert!(
            loaded
                .lan_addresses(&endpoint_id, Instant::now())
                .is_empty()
        );
        let pal = Pal {
            pal_id: crate::pal_id::PalId::new(),
            endpoint_id,
            profile: PalProfile {
                display_name: "Pal".to_owned(),
                about_me: String::new(),
                created_at: now,
            },
        };
        let built = PalAddressBuilder::build(&pal, &loaded, now);
        let mut built_ips: Vec<_> = built.ip_addrs().copied().collect();
        let mut expected_ips = vec![ipv4, ipv6, wan];
        built_ips.sort();
        expected_ips.sort();

        assert_eq!(built_ips, expected_ips);
        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn address_builder_uses_one_fresh_address_per_family_and_keeps_fallbacks() -> Result<()> {
        let path = temp_path("lan-address-builder");
        let endpoint_id = SecretKey::generate().public();
        let old_lan: SocketAddr = "192.168.1.10:24680".parse().unwrap();
        let fresh_lan: SocketAddr = "192.168.1.11:24680".parse().unwrap();
        let old_ipv6: SocketAddr = "[fd00::10]:24680".parse().unwrap();
        let fresh_ipv6: SocketAddr = "[fd00::11]:24680".parse().unwrap();
        let wan: SocketAddr = "203.0.113.10:24680".parse().unwrap();
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let now = unix_now()?;
        let mut cache = PeerAddressCache::open(&path)?;
        cache.merge_from_addr(
            &endpoint_id,
            &EndpointAddr::new(endpoint_id)
                .with_relay_url(relay.clone())
                .with_ip_addr(old_lan)
                .with_ip_addr("192.168.1.12:24680".parse().unwrap())
                .with_ip_addr(old_ipv6)
                .with_ip_addr(wan),
            now,
        );
        cache.merge_from_paths(&endpoint_id, &[old_lan, old_ipv6], now);
        cache.remember_lan_addresses(endpoint_id, [fresh_lan, fresh_ipv6], Instant::now());
        cache
            .peers
            .get_mut(&endpoint_id)
            .unwrap()
            .addrs
            .push(CachedAddr {
                addr: wan,
                kind: AddrKind::Observed,
                last_seen: now,
                last_success: Some(now),
                session_count: 1,
            });

        let pal = Pal {
            pal_id: crate::pal_id::PalId::new(),
            endpoint_id,
            profile: PalProfile {
                display_name: "Pal".to_owned(),
                about_me: String::new(),
                created_at: now,
            },
        };
        let built = PalAddressBuilder::build(&pal, &cache, now);

        let mut built_ips: Vec<_> = built.ip_addrs().copied().collect();
        let mut expected_ips = vec![fresh_lan, fresh_ipv6, wan];
        built_ips.sort();
        expected_ips.sort();
        assert_eq!(built_ips, expected_ips);
        assert_eq!(built.relay_urls().cloned().collect::<Vec<_>>(), vec![relay]);
        let _ = fs::remove_file(path);
        Ok(())
    }

    #[test]
    fn mdns_addresses_keep_one_candidate_per_family_and_preserve_fallbacks() {
        let first_lan: SocketAddr = "192.168.1.10:24680".parse().unwrap();
        let second_lan: SocketAddr = "10.0.0.10:24680".parse().unwrap();
        let first_ipv6: SocketAddr = "[fd00::10]:24680".parse().unwrap();
        let second_ipv6: SocketAddr = "[fd00::11]:24680".parse().unwrap();
        let wan: SocketAddr = "203.0.113.10:24680".parse().unwrap();
        let relay: RelayUrl = "https://relay.example.com".parse().unwrap();
        let addresses = EndpointData::new(vec![
            TransportAddr::Ip(first_lan),
            TransportAddr::Relay(relay.clone()),
            TransportAddr::Ip(second_lan),
            TransportAddr::Ip(first_ipv6),
            TransportAddr::Ip(second_ipv6),
            TransportAddr::Ip(wan),
        ]);

        let filtered = filter_to_one_lan_address_per_family(addresses.addrs().cloned());
        assert_eq!(
            filtered,
            vec![
                TransportAddr::Ip(first_lan),
                TransportAddr::Relay(relay),
                TransportAddr::Ip(first_ipv6),
                TransportAddr::Ip(wan),
            ]
        );
    }

    #[test]
    fn prune_drops_unverified_and_expired_verified_addresses() -> Result<()> {
        let path = temp_path("prune");
        let endpoint_id = SecretKey::generate().public();
        let unverified: SocketAddr = "203.0.113.10:1111".parse().unwrap();
        let verified: SocketAddr = "203.0.113.11:2222".parse().unwrap();
        let mut cache = PeerAddressCache::open(&path)?;

        cache.merge_from_addr(
            &endpoint_id,
            &EndpointAddr::new(endpoint_id).with_ip_addr(unverified),
            100,
        );
        cache.merge_from_paths(&endpoint_id, &[verified], 100);
        cache
            .peers
            .get_mut(&endpoint_id)
            .unwrap()
            .addrs
            .iter_mut()
            .find(|entry| entry.addr == verified)
            .unwrap()
            .last_success = Some(100);

        cache.prune(100 + VERIFIED_ADDRESS_TTL + 1);
        let peer = cache.peers.get(&endpoint_id).unwrap();
        assert!(peer.addrs.is_empty());
        let _ = fs::remove_file(path);
        Ok(())
    }
}
