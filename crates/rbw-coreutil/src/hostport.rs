//! Core's `SplitHostPort`.

use crate::int::to_integral;

/// Everything Core's `SplitHostPort` hands back: its return value and its two out-parameters.
///
/// Core's callers do not all stop at a `false` return. `Lookup` (`core:src/netbase.cpp:198`) and
/// `CConnman::ConnectNode` (`core:src/net.cpp:507`) ignore it and go on with the host and port, so both are
/// here for the invalid case too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPortParts {
    /// Core's `hostOut`, always set. One pair of enclosing brackets is removed: `[::1]` gives `::1`. When
    /// the port did not parse, this is the input with the bad port still attached (`"host:99999"`), brackets
    /// and all (`"[::1]:x"`).
    pub host: String,
    /// `Some` where Core assigns `portOut`: a port was split off and parsed as a `uint16_t`. That includes
    /// `Some(0)`, which is invalid. `None` where Core leaves `portOut` as the caller initialised it.
    pub port: Option<u16>,
    /// Core's return value: `true` if there is no port or it is in 1 to 65535.
    pub valid: bool,
}

/// Splits `host:port` into host and port, keeping all of Core's outputs.
///
/// Port of `SplitHostPort` (`core:src/util/strencodings.cpp:71`):
///
/// - the last `:` separates a port if it is the first character, or it follows `[...]`, or it is the only
///   `:` in the string. So `"::1"` and `"[::1]"` have no port, `"[::1]:8332"` and `":8332"` have one;
/// - the port must be the whole rest of the string and parse as a `uint16_t` ([`to_integral`]): no sign,
///   no whitespace, not empty. If it does not, the result is invalid, the port is `None` and the host is the
///   whole input. Port 0 parses and is split off, and the result is invalid all the same;
/// - then one pair of enclosing brackets is removed from the host.
pub fn split_host_port_parts(input: &str) -> HostPortParts {
    let bytes = input.as_bytes();
    let mut host = input;
    let mut port = None;
    let mut valid = false;

    let colon = input.rfind(':');
    // if a : is found, and it either follows a [...], or no other : is in the string, treat it as port separator
    let bracketed = colon.is_some_and(|colon| {
        bytes.first() == Some(&b'[')
            && colon.checked_sub(1).and_then(|before| bytes.get(before)) == Some(&b']')
    });
    let multi_colon = colon.is_some_and(|colon| {
        bytes
            .get(..colon)
            .is_some_and(|before| before.contains(&b':'))
    });
    match colon {
        Some(colon) if colon == 0 || bracketed || !multi_colon => {
            if let Some(n) = input.get(colon + 1..).and_then(to_integral::<u16>) {
                host = input.get(..colon).unwrap_or_default();
                port = Some(n);
                valid = n != 0;
            }
        }
        _ => valid = true,
    }
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);

    HostPortParts {
        host: host.to_owned(),
        port,
        valid,
    }
}

/// Splits `host:port` into host and optional port; `None` where Core's `SplitHostPort` returns `false`.
///
/// Port of `SplitHostPort` (`core:src/util/strencodings.cpp:71`) for callers that reject an invalid port,
/// which is what Core does for `-rpcbind` (`core:src/httpserver.cpp:231`), `-rpcconnect`
/// (`core:src/bitcoin-cli.cpp:1166`) and the address options checked at start-up
/// (`core:src/init.cpp:1321`). The mapping of Core's out-parameters:
///
/// | Core | here |
/// |---|---|
/// | returns `false` (port 0, out of range, empty or not a number) | `None` |
/// | returns `true`, `portOut` untouched (no port in the input) | `Some((host, None))` |
/// | returns `true`, `portOut` assigned | `Some((host, Some(port)))`, port 1 to 65535 |
///
/// `host` is Core's `hostOut`. On `None` Core has still written a host, and for port 0 a port;
/// [`split_host_port_parts`] returns them.
pub fn split_host_port(s: &str) -> Option<(String, Option<u16>)> {
    let parts = split_host_port_parts(s);
    parts.valid.then_some((parts.host, parts.port))
}
