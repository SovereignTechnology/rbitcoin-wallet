//! Core's reading of an address and of a subnet where it allows no name lookup: `Lookup` and `LookupHost`
//! with `fAllowLookup = false` and `LookupSubNet` (`core:src/netbase.cpp:173-207`, `:831-864`), as far as
//! `-rpcbind` and `-rpcallowip` need them (`spec/01-transport.md` TR-001, TR-002).
//!
//! The launcher resolves these two options itself and hands the edge socket addresses and prefix lengths
//! (`spec/07-launcher.md` LA-211). Core gives the text to `getaddrinfo` with `AI_NUMERICHOST`
//! (`core:src/netbase.cpp:45-97`); here it is the standard library's parser. That is the same for every
//! address in its usual spelling. Three things `getaddrinfo` takes and this does not, each of which is
//! then an address that does not resolve: the old short and non-decimal IPv4 forms (`127.1`, `0x7f.0.0.1`,
//! a part with a leading zero), an IPv6 address with a zone (`fe80::1%eth0`), and the Tor and I2P names
//! Core reads as addresses before it asks `getaddrinfo` (`core:src/netbase.cpp:149-155`), none of which a
//! TCP listener or a TCP peer can have.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use rbw_coreutil::{split_host_port_parts, to_integral};
use rbw_ipc::Subnet;

/// The first 48 bits of the addresses Core keeps for names it could not resolve
/// (`INTERNAL_IN_IPV6_PREFIX`, `core:src/netaddress.h:79`), and of Tor v2 addresses in IPv6
/// (`TORV2_IN_IPV6_PREFIX`, `core:src/netaddress.h:69`).
const INTERNAL_PREFIX: u128 = 0xfd6b_88c0_8724;
const TORV2_PREFIX: u128 = 0xfd87_d87e_eb43;

/// A numeric host as Core's `CNetAddr` holds it: `LookupIntern` without lookup
/// (`core:src/netbase.cpp:145-171`) with `SetLegacyIPv6` (`core:src/netaddress.cpp:138-165`). An IPv4
/// address written as IPv6 (`::ffff:1.2.3.4`) is that IPv4 address, a Tor v2 address in IPv6 reads as
/// `::`, and an "internal" address is never the result of a lookup.
fn lookup_intern(name: &str) -> Option<IpAddr> {
    if name.contains('\0') {
        return None;
    }
    match name.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Some(IpAddr::V4(v4));
            }
            match u128::from(v6) >> 80 {
                INTERNAL_PREFIX => None,
                TORV2_PREFIX => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                _ => Some(IpAddr::V6(v6)),
            }
        }
        v4 @ IpAddr::V4(_) => Some(v4),
    }
}

/// `LookupHost(name, false)` (`core:src/netbase.cpp:173-189`): no NUL, not empty, one pair of enclosing
/// brackets removed.
fn lookup_host(name: &str) -> Option<IpAddr> {
    if name.is_empty() {
        return None;
    }
    let host = name
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(name);
    lookup_intern(host)
}

/// The socket address of a host that `GetBindAddresses` named, with the port it goes with: Core's
/// `Lookup(name, portDefault, false)` (`core:src/netbase.cpp:191-213`), which splits a port off the name
/// once more, whatever its caller split off before, and takes that port when there is one. `None` is
/// Core's `Address lookup failed` (`core:src/httpserver.cpp:1380`).
pub(crate) fn lookup_numeric(name: &str, port_default: u16) -> Option<SocketAddr> {
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    let parts = split_host_port_parts(name);
    let ip = lookup_intern(&parts.host)?;
    Some(SocketAddr::new(ip, parts.port.unwrap_or(port_default)))
}

/// What a value of `-rpcallowip` admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Allowed {
    /// The peers of this subnet.
    Subnet(Subnet),
    /// A value Core accepts that no TCP peer can match: a single address that Core reads as CJDNS
    /// (`core:src/netaddress.cpp:998-1019`, `:1025-1028`).
    Nobody,
}

/// The number of leading one-bits of a netmask of `width` bits, if it is ones followed by zeros and
/// nothing else: Core's check in `CSubNet(addr, mask)` (`core:src/netaddress.cpp:973-984`).
fn netmask_prefix(leading_ones: u32, trailing_zeros: u32, width: u32) -> Option<u8> {
    (leading_ones.checked_add(trailing_zeros)? == width)
        .then(|| u8::try_from(leading_ones).ok())
        .flatten()
}

/// A value of `-rpcallowip`: Core's `LookupSubNet` (`core:src/netbase.cpp:831-864`). A single address is
/// its own subnet; after the last `/` comes a prefix length, or a netmask that is a run of one-bits
/// (`core:src/netaddress.cpp:926-996`). `None` is Core's invalid subnet (`core:src/httpserver.cpp:101`).
///
/// `cjdns` says whether CJDNS counts as reachable (`core:src/init.cpp:1603-1622`): an IPv6 address in
/// `fc00::/8` is then a CJDNS address (`MaybeFlipIPv6toCJDNS`, `core:src/netbase.cpp:961-968`), which
/// takes no mask at all and, alone, matches no peer of the RPC server.
pub(crate) fn lookup_subnet(subnet_str: &str, cjdns: bool) -> Option<Allowed> {
    if subnet_str.contains('\0') {
        return None;
    }
    let (str_addr, netmask_str) = match subnet_str.rfind('/') {
        Some(slash) => (
            subnet_str.get(..slash)?,
            Some(subnet_str.get(slash.checked_add(1)?..)?),
        ),
        None => (subnet_str, None),
    };
    let addr = lookup_host(str_addr)?;
    let is_cjdns = cjdns && matches!(addr, IpAddr::V6(v6) if v6.octets().first() == Some(&0xfc));
    let width: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match netmask_str {
        // Single IP subnet (<ipv4>/32 or <ipv6>/128).
        None if is_cjdns => return Some(Allowed::Nobody),
        None => width,
        Some(_) if is_cjdns => return None,
        Some(netmask_str) => match to_integral::<u8>(netmask_str) {
            // Valid number; assume CIDR variable-length subnet masking.
            Some(bits) => bits,
            // Invalid number; try full netmask syntax. Never allow lookup for netmask.
            None => match (addr, lookup_host(netmask_str)?) {
                (IpAddr::V4(_), IpAddr::V4(mask)) => {
                    let mask = u32::from(mask);
                    netmask_prefix(mask.leading_ones(), mask.trailing_zeros(), 32)?
                }
                (IpAddr::V6(_), IpAddr::V6(mask)) => {
                    let mask = u128::from(mask);
                    netmask_prefix(mask.leading_ones(), mask.trailing_zeros(), 128)?
                }
                _ => return None,
            },
        },
    };
    (prefix <= width).then_some(Allowed::Subnet(Subnet { addr, prefix }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn subnet(text: &str) -> Option<(String, u8)> {
        match lookup_subnet(text, false)? {
            Allowed::Subnet(subnet) => Some((subnet.addr.to_string(), subnet.prefix)),
            Allowed::Nobody => panic!("{text} admits nobody"),
        }
    }

    /// The forms `-rpcallowip`'s help text names (`core:src/init.cpp:735`) and the cases of
    /// `core:src/test/netbase_tests.cpp:138-312` (`subnet_test`) that turn on the text.
    #[test]
    fn a_subnet_is_an_address_a_prefix_length_or_a_netmask() {
        let ok = |text: &str, addr: &str, prefix: u8| {
            assert_eq!(subnet(text), Some((addr.to_owned(), prefix)), "{text}");
        };
        ok("1.2.3.4", "1.2.3.4", 32);
        ok("1.2.3.4/24", "1.2.3.4", 24);
        ok("1.2.3.4/255.255.255.0", "1.2.3.4", 24);
        ok("0.0.0.0/0", "0.0.0.0", 0);
        ok("::/0", "::", 0);
        ok("1.2.3.4/0.0.0.0", "1.2.3.4", 0);
        ok("1.2.3.4/255.255.255.255", "1.2.3.4", 32);
        ok("1.2.3.4/255.255.248.0", "1.2.3.4", 21);
        ok("::1", "::1", 128);
        ok("[::1]", "::1", 128);
        ok("1:2:3:4:5:6:7:8/128", "1:2:3:4:5:6:7:8", 128);
        ok(
            "1:2:3:4:5:6:7:8/ffff:ffff:ffff:fffe::",
            "1:2:3:4:5:6:7:8",
            63,
        );
        ok("1:2:3:4:5:6:7:8/ffff::", "1:2:3:4:5:6:7:8", 16);
        // An IPv4 address written as IPv6 is IPv4, so its prefix is at most 32.
        ok("::ffff:127.0.0.1", "127.0.0.1", 32);
        ok("::ffff:127.0.0.1/8", "127.0.0.1", 8);
        // The last slash separates.
        assert_eq!(subnet("1.2.3.4/8/16"), None);
        for bad in [
            "",
            "/",
            "/8",
            "1.2.3.4/33",
            "1.2.3.4/-1",
            "1.2.3.4/",
            "1.2.3.4/ 8",
            "1.2.3.4/256",
            "::1/129",
            "::ffff:127.0.0.1/96",
            // A netmask with a hole, or of the other family.
            "1.2.3.4/255.255.232.0",
            "1.2.3.4/255.0.255.255",
            "1.2.3.4/ffff::",
            "1:2:3:4:5:6:7:8/255.255.255.0",
            "1:2:3:4:5:6:7:8/fff:ffff:ffff:fffe::",
            // No name is looked up, and a NUL byte ends nothing.
            "localhost",
            "example.com/24",
            "1.2.3.4\0",
            "1.2.3.4/24\0",
            // An address Core never takes as the result of a lookup.
            "fd6b:88c0:8724::1",
        ] {
            assert_eq!(lookup_subnet(bad, false), None, "{bad:?}");
        }
    }

    /// `core:src/httpserver.cpp:103`: "RFC4193 is allowed only if -cjdnsreachable=0".
    #[test]
    fn with_cjdns_reachable_an_fc_address_is_no_subnet_of_tcp_peers() {
        assert_eq!(subnet("fc00::/8"), Some(("fc00::".to_owned(), 8)));
        assert_eq!(lookup_subnet("fc00::/8", true), None);
        assert_eq!(lookup_subnet("fc00::1/ffff::", true), None);
        assert_eq!(lookup_subnet("fc00::1", true), Some(Allowed::Nobody));
        // Other addresses are what they were.
        assert_eq!(
            lookup_subnet("fd00::/8", true),
            lookup_subnet("fd00::/8", false)
        );
        assert_eq!(
            lookup_subnet("10.0.0.0/8", true),
            lookup_subnet("10.0.0.0/8", false)
        );
    }

    /// `core:src/netbase.cpp:191-207`: the name is split once more, and its own port wins.
    #[test]
    fn a_bind_address_resolves_without_a_lookup() {
        let addr = |name: &str, port: u16| lookup_numeric(name, port).map(|addr| addr.to_string());
        assert_eq!(addr("127.0.0.1", 8332), Some("127.0.0.1:8332".to_owned()));
        assert_eq!(addr("::1", 8332), Some("[::1]:8332".to_owned()));
        assert_eq!(addr("0.0.0.0", 1), Some("0.0.0.0:1".to_owned()));
        assert_eq!(addr("::", 18443), Some("[::]:18443".to_owned()));
        assert_eq!(addr("1.2.3.4:5", 6), Some("1.2.3.4:5".to_owned()));
        assert_eq!(addr("[::1]:5", 6), Some("[::1]:5".to_owned()));
        assert_eq!(
            addr("::ffff:10.0.0.1", 7),
            Some("10.0.0.1:7".to_owned()),
            "an IPv4 address in IPv6 is bound as IPv4"
        );
        for bad in [
            "",
            "localhost",
            "example.com",
            "127.1",
            "1.2.3.4\0",
            "fe80::1%lo",
        ] {
            assert_eq!(lookup_numeric(bad, 8332), None, "{bad:?}");
        }
    }
}
