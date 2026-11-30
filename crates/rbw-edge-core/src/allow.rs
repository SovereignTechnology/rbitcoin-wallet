//! Which peers may talk to the server: Core's `HTTPServer::ClientAllowed` and `InitHTTPAllowList`
//! (`core:src/httpserver.cpp:78-114`), with as much of `CNetAddr` and `CSubNet` as they use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use rbw_ipc::Subnet;

/// An address as Core's `CNetAddr` holds it after `SetLegacyIPv6` (`core:src/netaddress.cpp:138-165`):
/// an IPv4 address embedded in IPv6 (`::ffff:0:0/96`) is IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetAddr {
    V4(u32),
    V6(u128),
    /// The two IPv6 prefixes Core reserves for itself (TORv2 and "internal",
    /// `core:src/netaddress.h:69-79`), which are never valid peers.
    Reserved,
}

impl NetAddr {
    fn new(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::V4(u32::from(v4));
                }
                let bits = u128::from(v6);
                let prefix48 = bits >> 80;
                if prefix48 == 0xfd87_d87e_eb43 || prefix48 == 0xfd6b_88c0_8724 {
                    return Self::Reserved;
                }
                Self::V6(bits)
            }
        }
    }

    /// Core's `CNetAddr::IsValid` (`core:src/netaddress.cpp:430-457`): not `::`, not the documentation
    /// ranges `2001:db8::/32` and `3fff::/20`, not `0.0.0.0` and not `255.255.255.255`.
    const fn is_valid(self) -> bool {
        match self {
            Self::V4(addr) => addr != 0 && addr != u32::MAX,
            Self::V6(addr) => addr != 0 && (addr >> 96) != 0x2001_0db8 && (addr >> 108) != 0x3_fff0,
            Self::Reserved => false,
        }
    }
}

/// Core's `CSubNet` for IPv4 and IPv6 (`core:src/netaddress.cpp:926-945`): a network address already
/// cut to its mask, and the mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubNet {
    V4 {
        network: u32,
        mask: u32,
        bits: u8,
    },
    V6 {
        network: u128,
        mask: u128,
        bits: u8,
    },
    /// A prefix longer than the address, or a reserved address: Core's `valid == false`.
    Invalid,
}

impl SubNet {
    fn new(addr: IpAddr, bits: u8) -> Self {
        match NetAddr::new(addr) {
            NetAddr::V4(addr) if bits <= 32 => {
                let mask = u32::MAX
                    .checked_shl(32u32.saturating_sub(u32::from(bits)))
                    .unwrap_or(0);
                Self::V4 {
                    network: addr & mask,
                    mask,
                    bits,
                }
            }
            NetAddr::V6(addr) if bits <= 128 => {
                let mask = u128::MAX
                    .checked_shl(128u32.saturating_sub(u32::from(bits)))
                    .unwrap_or(0);
                Self::V6 {
                    network: addr & mask,
                    mask,
                    bits,
                }
            }
            _ => Self::Invalid,
        }
    }

    /// Core's `CSubNet::Match` (`core:src/netaddress.cpp:1025-1051`): the peer is valid, of the
    /// subnet's family, and equal to the network under the mask.
    const fn matches(self, addr: NetAddr) -> bool {
        if !addr.is_valid() {
            return false;
        }
        match (self, addr) {
            (Self::V4 { network, mask, .. }, NetAddr::V4(addr)) => addr & mask == network,
            (Self::V6 { network, mask, .. }, NetAddr::V6(addr)) => addr & mask == network,
            _ => false,
        }
    }

    /// Core's `CSubNet::ToString` (`core:src/netaddress.cpp:1053-1084`): `10.0.0.0/8`, `::1/128`.
    fn to_text(self) -> String {
        match self {
            Self::V4 { network, bits, .. } => format!("{}/{bits}", Ipv4Addr::from(network)),
            Self::V6 { network, bits, .. } => format!("{}/{bits}", Ipv6Addr::from(network)),
            Self::Invalid => String::new(),
        }
    }
}

/// The server's access list. Port of `m_allow_subnets` (`core:src/httpserver.h:422`).
#[derive(Debug, Clone)]
pub(crate) struct AllowList {
    subnets: Vec<SubNet>,
}

impl AllowList {
    /// Port of `HTTPServer::InitHTTPAllowList` (`core:src/httpserver.cpp:90-114`): `127.0.0.0/8` and
    /// `::1` always, then each `-rpcallowip` entry. The launcher has parsed the entries
    /// (`LookupSubNet`, `core:src/netbase.cpp:831`) and reported an invalid one itself
    /// (`core:src/httpserver.cpp:103`); one that is invalid here matches nobody.
    pub(crate) fn new(allow: &[Subnet]) -> Self {
        let mut subnets = vec![
            SubNet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8),
            SubNet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
        ];
        subnets.extend(
            allow
                .iter()
                .map(|subnet| SubNet::new(subnet.addr, subnet.prefix)),
        );
        Self { subnets }
    }

    /// Port of `HTTPServer::ClientAllowed` (`core:src/httpserver.cpp:79-87`).
    pub(crate) fn client_allowed(&self, peer: IpAddr) -> bool {
        let addr = NetAddr::new(peer);
        addr.is_valid() && self.subnets.iter().any(|subnet| subnet.matches(addr))
    }

    /// The `%s` of Core's line `Allowing HTTP connections from: %s` (`core:src/httpserver.cpp:109-112`):
    /// every subnet followed by a space.
    pub(crate) fn describe(&self) -> String {
        self.subnets
            .iter()
            .map(|subnet| subnet.to_text() + " ")
            .collect()
    }
}

/// Core's `CService::ToStringAddrPort` (`core:src/netaddress.cpp:909-918`) for a socket address:
/// `1.2.3.4:8332`, `[::1]:8332`, and an IPv4 address embedded in IPv6 printed as IPv4, as Core stores
/// it. Core's IPv6 text is the standard library's (`core:src/netaddress.cpp:534`). For the two
/// prefixes Core reserves (see [`AllowList`]) this prints the plain IPv6 address where Core prints
/// its own form; such a peer is refused either way.
pub(crate) fn to_string_addr_port(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{}", v6.port()),
            None => v6.to_string(),
        },
        SocketAddr::V4(v4) => v4.to_string(),
    }
}

/// Core's `CNetAddr::IsBindAny` (`core:src/netaddress.cpp:303-309`): `0.0.0.0` or `::`.
pub(crate) fn is_bind_any(ip: IpAddr) -> bool {
    ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn list(entries: &[(&str, u8)]) -> AllowList {
        let subnets: Vec<Subnet> = entries
            .iter()
            .map(|&(addr, prefix)| Subnet {
                addr: ip(addr),
                prefix,
            })
            .collect();
        AllowList::new(&subnets)
    }

    /// `core:src/httpserver.cpp:97-98`.
    #[test]
    fn loopback_is_always_allowed() {
        let allow = list(&[]);
        for peer in ["127.0.0.1", "127.255.255.254", "127.1.2.3", "::1"] {
            assert!(allow.client_allowed(ip(peer)), "{peer}");
        }
        for peer in ["128.0.0.1", "126.255.255.255", "10.0.0.1", "::2", "fe80::1"] {
            assert!(!allow.client_allowed(ip(peer)), "{peer}");
        }
        assert_eq!(allow.describe(), "127.0.0.0/8 ::1/128 ");
    }

    /// The case of `core:src/test/httpserver_tests.cpp:1063-1066`: `-rpcallowip=4.4.4.4` does not
    /// admit 5.5.5.5.
    #[test]
    fn a_single_address_admits_only_itself() {
        let allow = list(&[("4.4.4.4", 32)]);
        assert!(allow.client_allowed(ip("4.4.4.4")));
        assert!(!allow.client_allowed(ip("5.5.5.5")));
        assert!(!allow.client_allowed(ip("4.4.4.5")));
        assert_eq!(allow.describe(), "127.0.0.0/8 ::1/128 4.4.4.4/32 ");
    }

    /// `core:src/netaddress.cpp:942`: the network is cut to its mask.
    #[test]
    fn a_network_is_normalised_and_matched_under_its_mask() {
        let allow = list(&[("10.1.2.3", 8), ("192.168.4.0", 22), ("fd00:1:2:3::9", 64)]);
        for peer in [
            "10.0.0.1",
            "10.255.255.255",
            "192.168.7.255",
            "fd00:1:2:3:ffff::1",
        ] {
            assert!(allow.client_allowed(ip(peer)), "{peer}");
        }
        for peer in ["11.0.0.1", "192.168.8.0", "fd00:1:2:4::1"] {
            assert!(!allow.client_allowed(ip(peer)), "{peer}");
        }
        assert_eq!(
            allow.describe(),
            "127.0.0.0/8 ::1/128 10.0.0.0/8 192.168.4.0/22 fd00:1:2:3::/64 "
        );
    }

    /// `core:src/netaddress.cpp:1027`: a subnet matches its own family only.
    #[test]
    fn everyone_of_one_family_is_not_everyone() {
        let v4 = list(&[("0.0.0.0", 0)]);
        assert!(v4.client_allowed(ip("8.8.8.8")));
        assert!(!v4.client_allowed(ip("2001:4860::8888")));
        let v6 = list(&[("::", 0)]);
        assert!(v6.client_allowed(ip("2001:4860::8888")));
        assert!(!v6.client_allowed(ip("8.8.8.8")));
    }

    /// `core:src/netaddress.cpp:144-147`: `::ffff:a.b.c.d` is the IPv4 address.
    #[test]
    fn an_ipv4_address_inside_ipv6_is_ipv4() {
        let allow = list(&[("10.0.0.0", 8)]);
        assert!(allow.client_allowed(ip("::ffff:10.1.1.1")));
        assert!(allow.client_allowed(ip("::ffff:127.0.0.1")));
        assert!(!allow.client_allowed(ip("::ffff:11.1.1.1")));
        let mapped = list(&[("::ffff:10.0.0.0", 8)]);
        assert!(mapped.client_allowed(ip("10.9.9.9")));
        // 104 bits is no IPv4 prefix: the entry is invalid and admits nobody.
        let too_long = list(&[("::ffff:10.0.0.0", 104)]);
        assert!(!too_long.client_allowed(ip("10.9.9.9")));
    }

    /// `core:src/httpserver.cpp:81` with `core:src/netaddress.cpp:430-457`.
    #[test]
    fn an_invalid_peer_is_refused_whatever_the_list_says() {
        let allow = list(&[("0.0.0.0", 0), ("::", 0)]);
        for peer in [
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "2001:db8::1",
            "3fff:0fff::1",
            "fd87:d87e:eb43::1",
            "fd6b:88c0:8724::1",
        ] {
            assert!(!allow.client_allowed(ip(peer)), "{peer}");
        }
        for peer in [
            "3fff:1000::1",
            "2001:db9::1",
            "fd87:d87e:eb44::1",
            "1.1.1.1",
        ] {
            assert!(allow.client_allowed(ip(peer)), "{peer}");
        }
    }

    #[test]
    fn a_prefix_longer_than_the_address_admits_nobody() {
        let allow = list(&[("10.0.0.0", 33), ("fd00::", 129)]);
        assert!(!allow.client_allowed(ip("10.0.0.0")));
        assert!(!allow.client_allowed(ip("fd00::")));
    }

    /// `core:src/netaddress.cpp:909-918`.
    #[test]
    fn peers_print_as_core_prints_them() {
        let text = |s: &str| to_string_addr_port(s.parse().unwrap());
        assert_eq!(text("127.0.0.1:8332"), "127.0.0.1:8332");
        assert_eq!(text("[::1]:18443"), "[::1]:18443");
        assert_eq!(
            text("[2001:db8::8:800:200c:417a]:1"),
            "[2001:db8::8:800:200c:417a]:1"
        );
        assert_eq!(text("[::ffff:1.2.3.4]:80"), "1.2.3.4:80");
        assert!(is_bind_any(ip("0.0.0.0")) && is_bind_any(ip("::")));
        assert!(!is_bind_any(ip("127.0.0.1")) && !is_bind_any(ip("::1")));
    }
}
