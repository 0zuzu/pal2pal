use std::{
    collections::{HashMap, HashSet},
    fs,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use iroh::{EndpointAddr, EndpointId, RelayUrl};
use serde::{Deserialize, Serialize};

use crate::identity;
use crate::pals::Pal;

const ADDRESS_CACHE_FILE_NAME: &str = "peer_addresses.json";
const ADDRESS_CACHE_VERSION: u32 = 1;
const MAX_ADDRESSES_PER_PEER: usize = 8;
const UNVERIFIED_ADDRESS_TTL: u64 = 60 * 60;
const VERIFIED_ADDRESS_TTL: u64 = 30 * 24 * 60 * 60;
const RELAY_TTL: u64 = 7 * 24 * 60 * 60;
const CACHE_FRESHNESS: u64 = 24 * 60 * 60;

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
            });
        }

        Ok(Self {
            path,
            peers: data
                .peers
                .into_iter()
                .map(|peer| (peer.endpoint_id, peer))
                .collect(),
        })
    }

    pub fn get(&self, endpoint_id: &EndpointId, now: u64) -> Option<EndpointAddr> {
        let peer = self.peers.get(endpoint_id)?;
        let has_fresh_address = peer.addrs.iter().any(|entry| {
            entry
                .last_success
                .is_some_and(|last_success| now.saturating_sub(last_success) <= CACHE_FRESHNESS)
        });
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
        for entry in &peer.addrs {
            addr = addr.with_ip_addr(entry.addr);
        }
        Some(addr)
    }

    pub fn merge_from_paths(
        &mut self,
        endpoint_id: &EndpointId,
        addrs: &[SocketAddr],
        now: u64,
    ) -> Result<()> {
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
        self.save()
    }

    pub fn merge_from_addr(
        &mut self,
        endpoint_id: &EndpointId,
        addr: &EndpointAddr,
        now: u64,
    ) -> Result<()> {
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
        self.save()
    }

    pub fn merge_from_resolve(
        &mut self,
        endpoint_id: &EndpointId,
        addr: &EndpointAddr,
        now: u64,
    ) -> Result<()> {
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
        self.save()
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

    pub fn prune(&mut self, now: u64) -> Result<()> {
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
        self.save()
    }

    pub fn remove(&mut self, endpoint_id: &EndpointId) -> Result<()> {
        self.peers.remove(endpoint_id);
        self.save()
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create folder {}", parent.display()))?;
        }
        let mut peers: Vec<CachedPeer> = self.peers.values().cloned().collect();
        peers.sort_by_key(|peer| peer.endpoint_id.to_string());
        let contents = serde_json::to_string_pretty(&AddressCacheFile {
            version: ADDRESS_CACHE_VERSION,
            peers,
        })?;
        fs::write(&self.path, contents)
            .with_context(|| format!("failed to write {}", self.path.display()))
    }
}

fn is_lan(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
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
        cache
            .get(&pal.endpoint_id, now)
            .unwrap_or_else(|| EndpointAddr::new(pal.endpoint_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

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

    #[test]
    fn round_trip_preserves_observed_address() -> Result<()> {
        let path = temp_path("round-trip");
        let endpoint_id = SecretKey::generate().public();
        let addr: SocketAddr = "192.168.1.20:12345".parse().unwrap();
        let mut cache = PeerAddressCache::open(&path)?;

        cache.merge_from_paths(&endpoint_id, &[addr], 1000)?;
        let loaded = PeerAddressCache::open(&path)?;
        let built = loaded.get(&endpoint_id, 1000).unwrap();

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

        cache.merge_from_paths(&endpoint_id, &[addr], 1000)?;
        cache.merge_from_paths(&endpoint_id, &[addr], 1001)?;

        let peer = cache.peers.get(&endpoint_id).unwrap();
        let entry = &peer.addrs[0];
        assert_eq!(entry.kind, AddrKind::Observed);
        assert_eq!(entry.last_success, Some(1001));
        assert_eq!(entry.session_count, 2);
        let _ = fs::remove_file(path);
        Ok(())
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
        )?;
        cache.merge_from_paths(&endpoint_id, &[verified], 100)?;
        cache
            .peers
            .get_mut(&endpoint_id)
            .unwrap()
            .addrs
            .iter_mut()
            .find(|entry| entry.addr == verified)
            .unwrap()
            .last_success = Some(100);

        cache.prune(100 + VERIFIED_ADDRESS_TTL + 1)?;
        let peer = cache.peers.get(&endpoint_id).unwrap();
        assert!(peer.addrs.is_empty());
        let _ = fs::remove_file(path);
        Ok(())
    }
}
