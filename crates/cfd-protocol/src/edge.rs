//! Edge discovery (SRV + region balancing) and per-connection address assignment.

use crate::dns;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 7844;
const IPV6_FALLBACK_WINDOW: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    Auto,
    V4,
    V6,
}

impl IpVersion {
    pub fn parse(s: &str) -> Option<IpVersion> {
        match s {
            "auto" | "" => Some(IpVersion::Auto),
            "4" => Some(IpVersion::V4),
            "6" => Some(IpVersion::V6),
            _ => None,
        }
    }
}

pub fn srv_name(region: &str) -> String {
    if region.is_empty() {
        "_v2-origintunneld._tcp.argotunnel.com".to_string()
    } else {
        format!("_{region}-v2-origintunneld._tcp.argotunnel.com")
    }
}

#[derive(Debug)]
pub struct Edge {
    regions: Vec<Vec<SocketAddr>>,
    assigned: HashMap<u8, SocketAddr>,
    rotations: HashMap<u8, usize>,
    ipv: IpVersion,
    /// When set, IPv4 is forced until this instant (after an IPv6 connectivity error).
    v4_forced_until: Option<Instant>,
}

impl Edge {
    /// Explicit addresses (`--edge`), a single region.
    pub fn from_static(addrs: Vec<SocketAddr>, ipv: IpVersion) -> Edge {
        Edge { regions: vec![addrs], assigned: HashMap::new(), rotations: HashMap::new(), ipv, v4_forced_until: None }
    }

    pub fn from_regions(regions: Vec<Vec<SocketAddr>>, ipv: IpVersion) -> Edge {
        Edge { regions, assigned: HashMap::new(), rotations: HashMap::new(), ipv, v4_forced_until: None }
    }

    /// Discover via SRV; every target is resolved to its IPs.
    pub async fn discover(region: &str, ipv: IpVersion) -> Result<Edge, String> {
        let name = srv_name(region);
        let srvs = dns::lookup_srv(&name).await.map_err(|e| format!("Could not lookup SRV records on {name}: {e}"))?;
        if srvs.is_empty() {
            return Err(format!("no SRV records found for {name}"));
        }
        let mut regions = Vec::new();
        for s in srvs {
            let ips = dns::lookup_ips(&s.target).await?;
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, s.port)).collect();
            if !addrs.is_empty() {
                regions.push(addrs);
            }
        }
        if regions.is_empty() {
            return Err("edge discovery returned no addresses".into());
        }
        Ok(Edge::from_regions(regions, ipv))
    }

    fn filter(&self, addrs: &[SocketAddr]) -> Vec<SocketAddr> {
        let forced_v4 = self.v4_forced_until.is_some_and(|t| Instant::now() < t);
        let v4: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
        let v6: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
        match self.ipv {
            IpVersion::V4 => v4,
            IpVersion::V6 => v6,
            // `auto` prefers IPv4 and uses IPv6 only if no IPv4 address exists.
            IpVersion::Auto => {
                if !v4.is_empty() || forced_v4 { v4 } else { v6 }
            }
        }
    }

    /// Address for a connection slot; rotates to a different address on demand.
    pub fn addr_for(&mut self, conn_index: u8, rotate: bool) -> Option<SocketAddr> {
        if rotate {
            *self.rotations.entry(conn_index).or_insert(0) += 1;
            self.assigned.remove(&conn_index);
        }
        if let Some(a) = self.assigned.get(&conn_index) {
            return Some(*a);
        }
        let n = self.regions.len().max(1);
        let rot = *self.rotations.get(&conn_index).unwrap_or(&0);
        // Spread slots over regions; rotation moves to the other region first.
        let region_idx = (conn_index as usize + rot) % n;
        let candidates = self.filter(&self.regions[region_idx]);
        let candidates = if candidates.is_empty() {
            self.regions.iter().flat_map(|r| self.filter(r)).collect::<Vec<_>>()
        } else {
            candidates
        };
        if candidates.is_empty() {
            return None;
        }
        let used: Vec<SocketAddr> = self.assigned.values().copied().collect();
        let start = (conn_index as usize / n + rot / n) % candidates.len();
        let pick = (0..candidates.len())
            .map(|i| candidates[(start + i) % candidates.len()])
            .find(|a| !used.contains(a))
            .unwrap_or(candidates[start]);
        self.assigned.insert(conn_index, pick);
        Some(pick)
    }

    /// Record an IPv6 connectivity failure: stay on IPv4 for 10 minutes when possible.
    pub fn note_ipv6_failure(&mut self) {
        if self.ipv == IpVersion::Auto && self.regions.iter().flatten().any(|a| a.is_ipv4()) {
            self.v4_forced_until = Some(Instant::now() + IPV6_FALLBACK_WINDOW);
        }
    }

    pub fn available(&self) -> usize {
        self.regions
            .iter()
            .flat_map(|r| self.filter(r))
            .map(|a| a.ip())
            .collect::<std::collections::HashSet<IpAddr>>()
            .len()
            .max(self.regions.iter().flat_map(|r| self.filter(r)).count().min(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn srv_names() {
        assert_eq!(srv_name(""), "_v2-origintunneld._tcp.argotunnel.com");
        assert_eq!(srv_name("us"), "_us-v2-origintunneld._tcp.argotunnel.com");
    }

    #[test]
    fn balances_and_rotates() {
        let mut e = Edge::from_regions(
            vec![
                vec![a("1.1.1.1:7844"), a("1.1.1.2:7844")],
                vec![a("2.2.2.1:7844"), a("2.2.2.2:7844"), a("[2001:db8::1]:7844")],
            ],
            IpVersion::Auto,
        );
        let picks: Vec<SocketAddr> = (0..4).map(|i| e.addr_for(i, false).unwrap()).collect();
        // two from each region, all distinct, no IPv6 in auto while IPv4 exists
        assert_eq!(picks.iter().filter(|p| p.to_string().starts_with('1')).count(), 2);
        assert_eq!(picks.iter().filter(|p| p.to_string().starts_with('2')).count(), 2);
        let uniq: std::collections::HashSet<_> = picks.iter().collect();
        assert_eq!(uniq.len(), 4);
        assert!(picks.iter().all(|p| p.is_ipv4()));
        // stable until rotated
        assert_eq!(e.addr_for(0, false).unwrap(), picks[0]);
        let r = e.addr_for(0, true).unwrap();
        assert_ne!(r, picks[0]);
    }

    #[test]
    fn ip_version_filter() {
        let regions = vec![vec![a("1.1.1.1:7844"), a("[2001:db8::1]:7844")]];
        let mut v6 = Edge::from_regions(regions.clone(), IpVersion::V6);
        assert!(v6.addr_for(0, false).unwrap().is_ipv6());
        let mut v4 = Edge::from_regions(regions, IpVersion::V4);
        assert!(v4.addr_for(0, false).unwrap().is_ipv4());
        let mut only6 = Edge::from_regions(vec![vec![a("[2001:db8::1]:7844")]], IpVersion::Auto);
        assert!(only6.addr_for(0, false).unwrap().is_ipv6());
    }
}
