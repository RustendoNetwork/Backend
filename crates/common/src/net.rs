//! Client addresses: IP networks, and how many connections one client may hold on a public listener.

use crate::util::now;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
};

/// An IP network (`10.0.0.0/8`, `fd00::/8`); a bare IP is a /32 or /128.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Net(IpAddr, u8);

impl Net {
    fn parse(s: &str) -> Option<Net> {
        let (ip, len) = s.split_once('/').unwrap_or((s, ""));
        let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let len = if len.is_empty() { max } else { len.parse().ok().filter(|l| *l <= max)? };
        Some(Net(ip, len))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, 32),
            IpAddr::V6(v) => (u128::from(v), 128),
        };
        let ((net, w1), (ip, w2)) = (bits(self.0), bits(ip.to_canonical()));
        let mask = if self.1 == 0 { 0 } else { u128::MAX << (128 - u32::from(self.1)) };
        w1 == w2 && net & mask == ip & mask
    }
}

/// The setting `name`: comma-separated IPs or CIDR networks; `none` is an empty list.
pub fn parse_nets(name: &str, list: &str) -> anyhow::Result<Vec<Net>> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "none")
        .map(|s| Net::parse(s).ok_or_else(|| anyhow::anyhow!("{name}: not an IP or network: {s}")))
        .collect()
}

/// What counts as one client: an IPv4 address, or an IPv6 /64, which one connection usually has whole.
pub fn client_net(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => Ipv6Addr::from(u128::from(v) >> 64 << 64).into(),
        v4 => v4,
    }
}

/// An address no internet client has: a proxy, sni-router or the Docker gateway, each with many clients behind it.
fn is_internal(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.is_loopback() || v.is_private(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local(),
    }
}

const WARN_SECONDS: u64 = 10;

/// Caps a listener's connections: `max` in all and `per_client` for each client. Internal addresses and `exempt`
/// stand for many clients, so only `max` counts for them.
pub struct ConnLimits {
    name: String,
    max: usize,
    per_client: usize,
    exempt: Vec<Net>,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    all: usize,
    clients: HashMap<IpAddr, usize>,
    /// When a full `max` and a full client were last logged.
    warned: [u64; 2],
}

impl ConnLimits {
    pub fn new(name: &str, max: usize, per_client: usize, exempt: Vec<Net>) -> Arc<Self> {
        Arc::new(ConnLimits { name: name.to_owned(), max, per_client, exempt, open: Mutex::default() })
    }

    /// A place for a connection from `ip`, held until the permit is dropped; None when there is none left.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnPermit> {
        let client = (!is_internal(ip) && !self.exempt.iter().any(|n| n.contains(ip))).then(|| client_net(ip));
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let full = open.all >= self.max;
        if full || client.is_some_and(|c| open.clients.get(&c).is_some_and(|n| *n >= self.per_client)) {
            let (t, warned) = (now(), &mut open.warned[usize::from(!full)]);
            if t.abs_diff(*warned) >= WARN_SECONDS {
                *warned = t;
                let cap = if full { self.max } else { self.per_client };
                tracing::warn!("{}: {} connection cap ({cap}) reached, dropping {ip}", self.name, if full { "total" } else { "per-client" });
            }
            return None;
        }
        open.all += 1;
        if let Some(c) = client {
            *open.clients.entry(c).or_insert(0) += 1;
        }
        Some(ConnPermit { limits: self.clone(), client })
    }
}

pub struct ConnPermit {
    limits: Arc<ConnLimits>,
    client: Option<IpAddr>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut open = self.limits.open.lock().unwrap_or_else(|e| e.into_inner());
        open.all -= 1;
        if let Some(c) = self.client
            && let Some(n) = open.clients.get_mut(&c)
        {
            *n -= 1;
            if *n == 0 {
                open.clients.remove(&c);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn networks() {
        let nets = parse_nets("X", "127.0.0.1, 172.18.0.0/16, fd00::/8").unwrap();
        let has = |s: &str| nets.iter().any(|n| n.contains(ip(s)));
        assert!(has("127.0.0.1") && has("172.18.4.2") && has("::ffff:172.18.0.9") && has("fd12::1"));
        assert!(!has("127.0.0.2") && !has("172.19.0.1") && !has("fe80::1") && !has("::1"));
        assert!(parse_nets("X", "10.0.0.0/33").is_err() && parse_nets("X", "nope").is_err());
        assert!(parse_nets("X", "none").unwrap().is_empty());
        assert_eq!(client_net(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
        assert_eq!(client_net(ip("::ffff:203.0.113.9")), ip("203.0.113.9"));
    }

    #[test]
    fn one_client_cannot_take_every_place() {
        let limits = ConnLimits::new("test", 8, 2, parse_nets("X", "198.51.100.0/24").unwrap());
        // One IPv4 address, however it is written, and one IPv6 /64.
        for client in [["203.0.113.1", "::ffff:203.0.113.1", "203.0.113.1"], ["2001:db8::1", "2001:db8::2", "2001:db8::3"]] {
            let held: Vec<_> = client[..2].iter().map(|c| limits.try_acquire(ip(c)).expect("a place")).collect();
            assert!(limits.try_acquire(ip(client[2])).is_none(), "{client:?}");
            assert!(limits.try_acquire(ip("203.0.113.2")).is_some() && limits.try_acquire(ip("2001:db8:0:1::1")).is_some(), "others go on");
            drop(held);
            assert!(limits.try_acquire(ip(client[2])).is_some(), "its places are free again");
        }
        // Proxies: only the total counts.
        for proxy in ["127.0.0.1", "172.18.0.1", "::ffff:172.18.0.1", "fd12::1", "198.51.100.7"] {
            let held: Vec<_> = (0..8).map(|_| limits.try_acquire(ip(proxy)).expect("a place")).collect();
            assert!(limits.try_acquire(ip("203.0.113.2")).is_none(), "full");
            drop(held);
        }
        let open = limits.open.lock().unwrap();
        assert!(open.all == 0 && open.clients.is_empty());
    }
}
