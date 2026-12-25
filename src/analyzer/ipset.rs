use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Represents either a single IP address or a CIDR subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(IpAddr),
    Net(IpNet),
}

impl TargetAddr {
    pub fn canonical_string(&self) -> String {
        match self {
            TargetAddr::Ip(ip) => ip.to_string(),
            TargetAddr::Net(net) => net.trunc().to_string(),
        }
    }

    pub fn is_ipv4(&self) -> bool {
        match self {
            TargetAddr::Ip(ip) => ip.is_ipv4(),
            TargetAddr::Net(net) => matches!(net, IpNet::V4(_)),
        }
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        match self {
            TargetAddr::Ip(single) => *single == ip,
            TargetAddr::Net(net) => net.contains(&ip),
        }
    }

    pub fn overlaps_net(&self, other: IpNet) -> bool {
        let other = other.trunc();
        match self {
            TargetAddr::Ip(ip) => other.contains(ip),
            TargetAddr::Net(net) => nets_overlap(*net, other),
        }
    }
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) into canonical `IpAddr::V4`.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// Parses an IP address or CIDR string (`1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`).
/// Single-host CIDRs (`/32` or `/128`) are normalized to `TargetAddr::Ip` for O(1) lookup.
pub fn parse_target(raw: &str) -> Option<TargetAddr> {
    let s = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if s.is_empty() {
        return None;
    }
    if s.contains('/') {
        let net = IpNet::from_str(s).ok()?.trunc();
        match net {
            IpNet::V4(v4) if v4.prefix_len() == 32 => Some(TargetAddr::Ip(IpAddr::V4(v4.addr()))),
            IpNet::V6(v6) if v6.prefix_len() == 128 => {
                Some(TargetAddr::Ip(canonicalize_ip(IpAddr::V6(v6.addr()))))
            }
            _ => Some(TargetAddr::Net(net)),
        }
    } else {
        let ip = IpAddr::from_str(s).ok()?;
        Some(TargetAddr::Ip(canonicalize_ip(ip)))
    }
}

/// Checks whether two CIDR networks overlap (same address family).
pub fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a.trunc(), b.trunc()) {
        (IpNet::V4(na), IpNet::V4(nb)) => na.contains(&nb.network()) || nb.contains(&na.network()),
        (IpNet::V6(na), IpNet::V6(nb)) => na.contains(&nb.network()) || nb.contains(&na.network()),
        _ => false,
    }
}

/// Returns true for loopback, RFC1918 private, unspecified, link-local, or unique-local addresses.
pub fn is_intrinsic_safe_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv6_unique_local(v6)
                || is_ipv6_unicast_link_local(v6)
        }
    }
}

fn is_ipv6_unique_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_unicast_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Returns true if `net` overlaps any intrinsic safe network (loopback, RFC1918, link-local).
pub fn net_overlaps_intrinsic_safe(net: IpNet) -> bool {
    let safe_v4 = [
        Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
        Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
        Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap(),
        Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
        Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
        Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 8).unwrap(),
    ];
    let safe_v6 = [
        Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).unwrap(),
        Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).unwrap(),
        Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap(),
    ];
    match net.trunc() {
        IpNet::V4(v4) => safe_v4
            .iter()
            .any(|s| s.contains(&v4.network()) || v4.contains(&s.network())),
        IpNet::V6(v6) => safe_v6
            .iter()
            .any(|s| s.contains(&v6.network()) || v6.contains(&s.network())),
    }
}

/// Fast set of individual IPs (O(1) HashSet) plus CIDR prefix lists.
#[derive(Debug, Clone, Default)]
pub struct IpSet {
    ips: HashSet<IpAddr>,
    nets: Vec<IpNet>,
}

impl IpSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, target: TargetAddr) {
        match target {
            TargetAddr::Ip(ip) => {
                self.ips.insert(canonicalize_ip(ip));
            }
            TargetAddr::Net(net) => {
                let n = net.trunc();
                if !self.nets.contains(&n) {
                    self.nets.push(n);
                }
            }
        }
    }

    pub fn remove(&mut self, target: TargetAddr) {
        match target {
            TargetAddr::Ip(ip) => {
                self.ips.remove(&canonicalize_ip(ip));
            }
            TargetAddr::Net(net) => {
                let n = net.trunc();
                self.nets.retain(|x| *x != n);
            }
        }
    }

    pub fn clear(&mut self) {
        self.ips.clear();
        self.nets.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.nets.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ips.len() + self.nets.len()
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        if self.ips.contains(&ip) {
            return true;
        }
        self.nets.iter().any(|n| n.contains(&ip))
    }

    pub fn overlaps_target(&self, target: TargetAddr) -> bool {
        match target {
            TargetAddr::Ip(ip) => self.contains_ip(ip),
            TargetAddr::Net(net) => {
                self.ips.iter().any(|ip| net.contains(ip))
                    || self.nets.iter().any(|n| nets_overlap(*n, net))
            }
        }
    }

    pub fn cidrs_as_strings(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.len());
        for n in &self.nets {
            out.push(n.to_string());
        }
        for ip in &self.ips {
            let suffix = if ip.is_ipv4() { "/32" } else { "/128" };
            out.push(format!("{}{}", ip, suffix));
        }
        out
    }
}
