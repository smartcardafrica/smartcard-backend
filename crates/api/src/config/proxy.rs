//! Trusted reverse proxies and client IP resolution.

use std::net::IpAddr;

use anyhow::{Result, anyhow, ensure};

const MAX_TRUSTED_PROXIES: usize = 32;
const MAX_FORWARDED_HOPS: usize = 16;

/// An IP network in CIDR notation (`10.0.0.0/8`, `fd00::/8`) or a single
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNetwork {
    address: IpAddr,
    prefix: u8,
}

impl IpNetwork {
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();

        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };

        let address: IpAddr = address
            .parse()
            .map_err(|_| anyhow!("Invalid trusted proxy address"))?;

        let max_prefix = if address.is_ipv4() { 32 } else { 128 };

        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .map_err(|_| anyhow!("Invalid trusted proxy prefix"))?,
            None => max_prefix,
        };

        ensure!(prefix <= max_prefix, "Invalid trusted proxy prefix");

        Ok(Self { address, prefix })
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.address, normalize(candidate)) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = mask32(self.prefix);
                u32::from(network) & mask == u32::from(candidate) & mask
            }

            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = mask128(self.prefix);
                u128::from(network) & mask == u128::from(candidate) & mask
            }

            _ => false,
        }
    }
}

/// Proxies allowed to set `X-Forwarded-For` (Traefik).
///
/// With an empty list, forwarding headers are ignored and the TCP peer
/// address is the client address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<IpNetwork>);

impl TrustedProxies {
    /// Parses a comma-separated list of addresses or CIDR networks.
    pub fn parse(value: &str) -> Result<Self> {
        let networks = value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(IpNetwork::parse)
            .collect::<Result<Vec<_>>>()?;

        ensure!(
            networks.len() <= MAX_TRUSTED_PROXIES,
            "Too many trusted proxies"
        );

        Ok(Self(networks))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn trusts(&self, address: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(address))
    }

    /// Resolves the client address of a request.
    ///
    /// `X-Forwarded-For` is read only when the TCP peer is a trusted
    /// proxy, from right to left, skipping trusted hops. The first
    /// untrusted address is the client. Spoofed entries added by the
    /// client sit further left and are never reached.
    pub fn client_ip(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        let peer = normalize(peer);

        if !self.trusts(peer) {
            return peer;
        }

        let Some(forwarded_for) = forwarded_for else {
            return peer;
        };

        for hop in forwarded_for.rsplit(',').take(MAX_FORWARDED_HOPS) {
            let Ok(address) = hop.trim().parse::<IpAddr>() else {
                // A malformed hop ends the trusted chain.
                return peer;
            };

            let address = normalize(address);

            if !self.trusts(address) {
                return address;
            }
        }

        peer
    }
}

/// Maps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn parses_networks_and_addresses() {
        let proxies = TrustedProxies::parse("10.0.0.0/8, 172.18.0.2, fd00::/8").unwrap();

        assert!(proxies.trusts(ip("10.1.2.3")));
        assert!(proxies.trusts(ip("172.18.0.2")));
        assert!(!proxies.trusts(ip("172.18.0.3")));
        assert!(proxies.trusts(ip("fd12::1")));
        assert!(proxies.trusts(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn rejects_invalid_entries() {
        for value in ["10.0.0.0/33", "not-an-ip", "::/129", "10.0.0.0/x"] {
            assert!(TrustedProxies::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn ignores_forwarding_headers_from_untrusted_peers() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();

        assert_eq!(
            proxies.client_ip(ip("203.0.113.9"), Some("198.51.100.1")),
            ip("203.0.113.9")
        );

        let none = TrustedProxies::default();

        assert_eq!(
            none.client_ip(ip("10.0.0.5"), Some("198.51.100.1")),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn takes_the_first_untrusted_hop_from_the_right() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();

        // The client prepended a spoofed address; Traefik appended the
        // real client address.
        assert_eq!(
            proxies.client_ip(ip("10.0.0.2"), Some("1.2.3.4, 198.51.100.7, 10.0.0.3")),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn falls_back_to_the_peer() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();

        assert_eq!(proxies.client_ip(ip("10.0.0.2"), None), ip("10.0.0.2"));
        assert_eq!(
            proxies.client_ip(ip("10.0.0.2"), Some("garbage")),
            ip("10.0.0.2")
        );
    }
}
