//! The mappings that are functions: one per `conversion = "fn"` row of `spec/07-options-overlay.toml`,
//! found by the mapping's id (`spec/07-launcher.md` sections 3.2 to 3.6; step S22 of `docs/m0-plan.md`).
//!
//! Each function does three things in this order: Core's own check of the value, with Core's text, where
//! Core checks it (LA-043; a [`Verdict::Invalid`]); the row's "mapped / refused" rule (LA-041, LA-042; a
//! [`Verdict::Refused`] that says what the node lacks); then the node's conf line or lines, in the form
//! the node's `apply_kv` reads (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`). They are pure
//! functions of the arguments, called at every start whether their option is set or not, after
//! parameter interaction (LA-026). The one look outside is `-asmap`, which asks whether its file exists.
//!
//! Options that act together share one reading: `-bind`, `-listen`, `-port` and `-whitebind` are the
//! node's listeners ([`net`]); `-proxy` and `-onion` are its two SOCKS proxies ([`proxies`]). Each node
//! key is written by one function only, so that no line is written twice.
//!
//! An address is taken as Core takes one that it may not look up: `SplitHostPort` and then an IP literal
//! (`Lookup` with `fAllowLookup = false`, `core:src/netbase.cpp:191-214`). Literals are the ones Rust's
//! `IpAddr` parses; the other spellings `getaddrinfo` accepts (`127.1`, a scope id) are not taken.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rbw_args::{ArgsError, ArgsManager, ChainType};
use rbw_coreutil::{SafeChars, sanitize_bytes, split_host_port_parts, to_integral};

use crate::disposition::{NodeConf, Verdict};
use crate::options::OptionRow;
use crate::order::{CoreStep, check_ports_of};

/// What a mapping function is given.
pub(crate) struct Ctx<'a> {
    /// The arguments, after parameter interaction.
    pub args: &'a ArgsManager,
    /// The chain that was selected when the configuration was read.
    pub chain: ChainType,
    /// The row of the option the function is the mapping of.
    pub row: &'static OptionRow,
}

/// Why a function ends early: a getter's error (a `settings.json` value of the wrong type), or the one
/// verdict that stops the start.
enum Stop {
    Args(ArgsError),
    Verdict(Verdict),
}

impl From<ArgsError> for Stop {
    fn from(error: ArgsError) -> Self {
        Stop::Args(error)
    }
}

type Out = Result<Vec<Verdict>, Stop>;
type MapFn = fn(&Ctx<'_>) -> Out;

/// The function of the mapping `id`, if there is one.
fn function(id: &str) -> Option<MapFn> {
    let function: MapFn = match id {
        "assumevalid" => assumevalid,
        "maxmempool" => maxmempool,
        "minimumchainwork" => minimumchainwork,
        "prune" => prune,
        "blockfilterindex" => blockfilterindex,
        "asmap" => asmap,
        "bind" => bind,
        "connect" => connect,
        "discover" => discover,
        "externalip" => externalip,
        "listen" => listen,
        "listenonion" => listenonion,
        "maxconnections" => maxconnections,
        "onion" => onion,
        "i2psam" => i2psam,
        "i2pacceptincoming" => i2pacceptincoming,
        "onlynet" => onlynet,
        "peerblockfilters" => peerblockfilters,
        "port" => port,
        "proxy" => proxy,
        "peertimeout" => peertimeout,
        "torcontrol" => torcontrol,
        "whitebind" => whitebind,
        "whitelist" => whitelist,
        "test" => test,
        "limitclustercount" => limitclustercount,
        "limitclustersize" => limitclustersize,
        "mocktime" => mocktime,
        "uacomment" => uacomment,
        "dustrelayfee" => dustrelayfee,
        "minrelaytxfee" => minrelaytxfee,
        "blockmintxfee" => blockmintxfee,
        "blockversion" => blockversion,
        "testactivationheight" => testactivationheight,
        "signetchallenge" => signetchallenge,
        _ => return None,
    };
    Some(function)
}

/// Whether the mapping `id` has a function.
pub(crate) fn has_function(id: &str) -> bool {
    function(id).is_some()
}

/// Runs the function of the mapping `id` for `ctx.row`: its verdicts, `None` if there is no such
/// function, or the error a getter throws.
pub(crate) fn run(id: &str, ctx: &Ctx<'_>) -> Option<Result<Vec<Verdict>, ArgsError>> {
    Some(match function(id)?(ctx) {
        Ok(verdicts) => Ok(verdicts),
        Err(Stop::Verdict(verdict)) => Ok(vec![verdict]),
        Err(Stop::Args(error)) => Err(error),
    })
}

// ------------------------------------------------------------------------------------------- the verdicts

/// Core's own init error for a value (LA-043), and where Core's start gives it: the text is Core's, byte for byte.
fn invalid(step: CoreStep, parts: &[&[u8]]) -> Stop {
    Stop::Verdict(Verdict::Invalid(step, parts.concat()))
}

/// Core's error for a bad port in a value of `option` (`core:src/init.cpp:1301-1333`), an option that names an address.
fn ports(args: &ArgsManager, option: &str) -> Result<(), Stop> {
    match check_ports_of(args, option)? {
        Some(text) => Err(Stop::Verdict(Verdict::Invalid(CoreStep::HostPorts, text))),
        None => Ok(()),
    }
}

/// `-<name>=<value> is not supported with rbitcoin-node: <reason>` (LA-041). No option that is refused
/// here is `SENSITIVE`.
fn refuse(name: &str, value: &[u8], reason: &str) -> Stop {
    let text = [
        name.as_bytes(),
        b"=",
        value,
        b" is not supported with rbitcoin-node: ",
        reason.as_bytes(),
    ]
    .concat();
    Stop::Verdict(Verdict::Refused(text))
}

/// A warning of ours for `debug.log`: `-<name>=<value>: <text>` (decision D9).
fn warning(name: &str, value: &[u8], text: &str) -> Verdict {
    Verdict::Warning([name.as_bytes(), b"=", value, b": ", text.as_bytes()].concat())
}

fn conf(key: &'static str, value: impl Into<Vec<u8>>) -> Verdict {
    Verdict::NodeConf(NodeConf {
        key,
        value: value.into(),
        sensitive: false,
    })
}

/// The option's one value as Core's `GetArg` reads it, for a text of ours.
fn shown(ctx: &Ctx<'_>) -> Result<Vec<u8>, ArgsError> {
    ctx.args.get_arg_or(ctx.row.name, "")
}

// ------------------------------------------------------------------------------------------ small parsers

/// `uint256::FromUserHex` (`core:src/uint256.h:167-177`): an optional `0x`, then at most 64 hex digits.
/// Gives the digits.
fn from_user_hex(value: &[u8]) -> Option<&[u8]> {
    let digits = value.strip_prefix(b"0x").unwrap_or(value);
    (digits.len() <= 64 && digits.iter().all(u8::is_ascii_hexdigit)).then_some(digits)
}

/// `ParseMoney` (`core:src/util/moneystr.cpp:45-87`): a decimal number of BTC with at most 8 decimals,
/// as satoshis.
pub(crate) fn parse_money(value: &[u8]) -> Option<i64> {
    const COIN: i64 = 100_000_000;
    if value.contains(&0) {
        return None;
    }
    let text = rbw_coreutil::trim_bytes(value);
    let (whole, decimals) = match text.iter().position(|byte| *byte == b'.') {
        Some(dot) => (text.get(..dot)?, text.get(dot + 1..)?),
        None => (text, &b""[..]),
    };
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    if text.is_empty() || !digits(whole) || !digits(decimals) || decimals.len() > 8 {
        return None;
    }
    // guard against 63 bit overflow
    if whole.len() > 10 {
        return None;
    }
    let number = |part: &[u8]| {
        part.iter().try_fold(0i64, |sum, digit| {
            sum.checked_mul(10)?.checked_add(i64::from(digit - b'0'))
        })
    };
    let scale = 10i64.checked_pow(u32::try_from(8 - decimals.len()).ok()?)?;
    let units = number(decimals)?.checked_mul(scale)?;
    let amount = number(whole)?.checked_mul(COIN)?.checked_add(units)?;
    // `MoneyRange` (core:src/consensus/amount.h:27)
    (0..=21_000_000 * COIN).contains(&amount).then_some(amount)
}

/// Satoshis as the BTC amount the node's `parse_btc_to_sat` reads back exactly
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:31-64`).
fn btc(sat: i64) -> String {
    format!("{}.{:08}", sat / 100_000_000, sat % 100_000_000)
}

/// `std::quoted`, as `fs::quoted` prints a path (`core:src/util/fs.h:136`).
fn quoted(text: &[u8]) -> Vec<u8> {
    let mut out = vec![b'"'];
    for byte in text {
        if matches!(byte, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(*byte);
    }
    out.push(b'"');
    out
}

/// What a C++ stream prints for a whole `double` (six significant digits, as `%g`): Core formats
/// `std::ceil` of a number with `%d`, and tinyformat hands a `double` to the stream as it is.
fn stream_double(value: f64) -> String {
    if value.abs() < 1e6 {
        return format!("{value:.0}");
    }
    let scientific = format!("{value:.5e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
    let exponent: i32 = exponent.parse().unwrap_or(0);
    format!("{mantissa}e+{exponent:02}")
}

/// An IP literal, as Core's `CNetAddr` holds it: an IPv4-mapped IPv6 address is IPv4.
fn ip_literal(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// `CNetAddr::IsValid` (`core:src/netaddress.cpp:430-457`) for an IP address: not unspecified, not the
/// IPv4 broadcast address, not an IPv6 documentation address (RFC 3849, RFC 9637).
fn is_valid_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let documentation =
                (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] == 0x3fff && s[1] & 0xf000 == 0);
            !(v6.is_unspecified() || documentation)
        }
    }
}

/// The value as text, if it is UTF-8. One that is not is no address and no name of anything.
fn utf8(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value).ok()
}

/// Whether `host` could be the name of a host: labels of letters, digits, `-` and `_` with single dots
/// between them. A name that is not, such as `abc..abc`, is one no resolver finds, and Core says so
/// (`core:test/functional/feature_proxy.py:384-386`).
fn could_be_host_name(host: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    host.len() <= 253 && host.strip_suffix('.').unwrap_or(host).split('.').all(label)
}

/// The TCP endpoint `text` names, for a node key that takes `ip:port`: Core's `Lookup` with
/// `default_port`. A `unix:` path and a host name are refused: the node parses a socket address
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2180-2186`). `core_error` is the start of Core's text for
/// an address it cannot use and where Core gives it, where Core has one: for an address that is not valid
/// (`CNetAddr::IsValid`), for a name no resolver could find, and for a `unix:` path longer than a socket
/// address holds, which Core then takes for a host name (`core:src/netbase.cpp:226-242`).
fn endpoint(
    option: &str,
    text: &str,
    default_port: u16,
    core_error: Option<(CoreStep, &str)>,
) -> Result<SocketAddr, Stop> {
    let raw = text.as_bytes();
    let unusable = |fallback: &str| match core_error {
        Some((step, start)) => invalid(step, &[start.as_bytes(), raw, b"'"]),
        None => refuse(option, raw, fallback),
    };
    if let Some(path) = text.strip_prefix("unix:") {
        // `sun_path` holds 108 bytes, the final NUL among them.
        if path.len() >= 108 {
            return Err(unusable("the path is too long for a unix socket"));
        }
        let reason = "the node reaches it over TCP only, not through a unix socket";
        return Err(refuse(option, raw, reason));
    }
    let parts = split_host_port_parts(text);
    match ip_literal(&parts.host) {
        Some(ip) if is_valid_ip(ip) => Ok(SocketAddr::new(ip, parts.port.unwrap_or(default_port))),
        Some(_) => Err(unusable(
            "the address is not one a connection can be made to",
        )),
        None if !could_be_host_name(&parts.host) => {
            Err(unusable("it is neither an address nor a host name"))
        }
        None => Err(refuse(
            option,
            raw,
            "the node takes an IP address here, not a host name",
        )),
    }
}

// ------------------------------------------------------------------------------------- general (section 3.2)

/// `-assumevalid` (section 3.2): `0` is `milestone=0`, the node's switch for full script checks; any other
/// hash is refused, since the node's explicit milestone is a height
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2015-2020`, `:787-801`). Core's check:
/// `core:src/node/chainstatemanager_args.cpp:40-46`.
fn assumevalid(ctx: &Ctx<'_>) -> Out {
    let Some(value) = ctx.args.get_arg("-assumevalid")? else {
        return Ok(Vec::new());
    };
    let Some(digits) = from_user_hex(&value) else {
        return Err(invalid(
            CoreStep::AssumeValid,
            &[
                b"Invalid assumevalid block hash specified (",
                &value,
                b"), must be up to 64 hex digits (or 0 to disable)",
            ],
        ));
    };
    if digits.iter().any(|digit| *digit != b'0') {
        let reason = "the node's milestone is a block height, not a block hash; only 0, which turns the skipping of script checks off, can be mapped";
        return Err(refuse("-assumevalid", &value, reason));
    }
    Ok(vec![conf("milestone", "0")])
}

/// `-maxmempool` (section 3.2): `mempool_size_mb`, the same number
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2037-2047`). Core's floor comes first, for its default of 300 too:
/// 40 times the cluster size limit (`core:src/node/mempool_args.cpp:47-53`, `core:src/txmempool.cpp:166-173`). `0` is
/// refused: the node's key must be at least 1.
fn maxmempool(ctx: &Ctx<'_>) -> Out {
    let given = ctx.args.get_int_arg("-maxmempool")?;
    let megabytes = given.unwrap_or(300);
    let value = shown(ctx)?;
    let cluster_kvb = ctx.args.get_int_arg_or("-limitclustersize", 101)?;
    let bytes = megabytes.checked_mul(1_000_000);
    let floor = cluster_kvb.checked_mul(40_000);
    let (Some(bytes), Some(floor)) = (bytes, floor) else {
        if given.is_none() {
            return Ok(Vec::new()); // -limitclustersize refuses such a number itself.
        }
        return Err(refuse("-maxmempool", &value, "the number is out of range"));
    };
    if bytes < 0 || (bytes > 0 && bytes < floor) {
        // The division is Core's, in floating point.
        #[allow(clippy::cast_precision_loss)]
        let least = stream_double((floor as f64 / 1_000_000.0).ceil());
        return Err(invalid(
            CoreStep::MempoolSize,
            &[b"-maxmempool must be at least ", least.as_bytes(), b" MB"],
        ));
    }
    if megabytes == 0 {
        let reason = "the node's mempool cannot be turned off: its mempool_size_mb is at least 1";
        return Err(refuse("-maxmempool", &value, reason));
    }
    if megabytes == 300 {
        return Ok(Vec::new());
    }
    Ok(vec![conf("mempool_size_mb", megabytes.to_string())])
}

/// `-minimumchainwork` (section 3.2): `min_chain_work`, which reads the same hex number
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2246-2264`). Core's check:
/// `core:src/node/chainstatemanager_args.cpp:32-38`.
fn minimumchainwork(ctx: &Ctx<'_>) -> Out {
    let Some(value) = ctx.args.get_arg("-minimumchainwork")? else {
        return Ok(Vec::new());
    };
    let Some(digits) = from_user_hex(&value) else {
        return Err(invalid(
            CoreStep::MinimumChainWork,
            &[
                b"Invalid minimum work specified (",
                &value,
                b"), must be up to 64 hex digits",
            ],
        ));
    };
    let digits = if digits.is_empty() { &b"0"[..] } else { digits };
    Ok(vec![conf("min_chain_work", digits)])
}

/// `-prune` (section 3.2, decision D11): from 550 on it is `prune_seqsigwit=1`, with a warning that the
/// size has no effect; `1`, manual pruning, is refused. Core's checks: `core:src/init.cpp:1031-1039`,
/// `core:src/node/blockmanager_args.cpp:23-35`. Turning it off again is the node's to refuse
/// (`rbitcoin:docs/operator/operations.md:381-383`).
fn prune(ctx: &Ctx<'_>) -> Out {
    let megabytes = ctx.args.get_int_arg_or("-prune", 0)?;
    if megabytes == 0 {
        return Ok(Vec::new());
    }
    let incompatible = [
        ("-txindex", "Prune mode is incompatible with -txindex."),
        (
            "-txospenderindex",
            "Prune mode is incompatible with -txospenderindex.",
        ),
        (
            "-reindex-chainstate",
            "Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead.",
        ),
    ];
    for (option, text) in incompatible {
        if ctx.args.get_bool_arg_or(option, false)? {
            return Err(invalid(CoreStep::Prune, &[text.as_bytes()]));
        }
    }
    if megabytes < 0 {
        return Err(invalid(
            CoreStep::PruneTarget,
            &[b"Prune cannot be configured with a negative value."],
        ));
    }
    let value = shown(ctx)?;
    if megabytes == 1 {
        let reason = "the node has no manual pruning: it has no pruneblockchain";
        return Err(refuse("-prune", &value, reason));
    }
    if megabytes < 550 {
        return Err(invalid(
            CoreStep::PruneTarget,
            &[b"Prune configured below the minimum of 550 MiB.  Please use a higher number."],
        ));
    }
    let text = "the node keeps the witness data of its last 288 blocks and never prunes to a size, so the target size has no effect; a node data directory that was started this way cannot be started without -prune again";
    Ok(vec![
        conf("prune_seqsigwit", "1"),
        warning("-prune", &value, text),
    ])
}

/// Whether `-blockfilterindex` turns the basic filter index on, with Core's check of the type names
/// (`core:src/init.cpp:1000-1013`).
fn filter_index(args: &ArgsManager) -> Result<bool, Stop> {
    let value = args.get_arg_or("-blockfilterindex", "0")?;
    if value.is_empty() || value == b"1" {
        return Ok(true);
    }
    if value == b"0" {
        return Ok(false);
    }
    for name in args.get_args("-blockfilterindex")? {
        if name != b"basic" {
            return Err(invalid(
                CoreStep::BlockFilterIndex,
                &[b"Unknown -blockfilterindex value ", &name, b"."],
            ));
        }
    }
    Ok(true)
}

/// `-blockfilterindex` (section 3.2): `block_filter_index=1` for `1` and `basic`
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1645`). The node then serves the filters to its peers too
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:1252-1277`), which Core does only with `-peerblockfilters`.
fn blockfilterindex(ctx: &Ctx<'_>) -> Out {
    if !filter_index(ctx.args)? {
        return Ok(Vec::new());
    }
    let mut out = vec![conf("block_filter_index", "1")];
    if !ctx.args.get_bool_arg_or("-peerblockfilters", false)? {
        let text = "the node also serves the filters to its peers (BIP 157) once the index has reached the tip, as Bitcoin Core does only with -peerblockfilters=1";
        out.push(warning("-blockfilterindex", &shown(ctx)?, text));
    }
    Ok(out)
}

/// `-peerblockfilters` (section 3.3): Core's check that the index is on (`core:src/init.cpp:1020-1027`).
/// There is no node key: a node with the index serves the filters.
fn peerblockfilters(ctx: &Ctx<'_>) -> Out {
    if ctx.args.get_bool_arg_or("-peerblockfilters", false)? && !filter_index(ctx.args)? {
        return Err(invalid(
            CoreStep::PeerBlockFilters,
            &[b"Cannot set -peerblockfilters without -blockfilterindex."],
        ));
    }
    Ok(Vec::new())
}

/// `-asmap` (section 3.3): a file's path, made absolute against the chain's data directory as Core does
/// (`core:src/init.cpp:1662-1675`); the node's own relative paths are under its data directory
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2060-2065`). The bare form asks for the embedded map,
/// which the node has not.
fn asmap(ctx: &Ctx<'_>) -> Out {
    if !ctx.args.is_arg_set("-asmap") || ctx.args.is_arg_negated("-asmap") {
        return Ok(Vec::new());
    }
    if ctx.args.get_bool_arg_or("-asmap", false)? {
        let reason = "the node has no embedded asmap; give the path of an asmap file";
        return Err(refuse("-asmap", &shown(ctx)?, reason));
    }
    let mut path = ctx.args.get_path_arg("-asmap", std::path::Path::new(""))?;
    if !path.is_absolute() {
        path = ctx.args.get_data_dir_net()?.join(path);
    }
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    if !path.exists() {
        return Err(invalid(
            CoreStep::Asmap,
            &[b"Could not find asmap file ", &quoted(bytes)],
        ));
    }
    Ok(vec![conf("asmap", bytes)])
}

// ------------------------------------------------------------------------------- listeners (section 3.3)

/// One `-bind` value.
struct Bind {
    raw: Vec<u8>,
    addr: SocketAddr,
    /// `=onion`: the listener Tor forwards to.
    onion: bool,
    /// Whether the value named its port.
    explicit_port: bool,
}

/// One `-whitebind` value.
struct WhiteBind {
    /// The permissions with their `@`, as given; empty for a bare address.
    permissions: String,
    addr: SocketAddr,
    /// Whether the permissions hold `noban` (`all` does).
    noban: bool,
}

/// The node's P2P listeners, as `-bind`, `-listen`, `-port` and `-whitebind` ask for them.
struct Net {
    /// `-port`, or the chain's default P2P port.
    port: u16,
    binds: Vec<Bind>,
    whitebinds: Vec<WhiteBind>,
    listening: bool,
}

/// The default P2P port of a chain (`core:src/kernel/chainparams.cpp:153`, `:278`, `:385`, `:535`, `:624`).
fn default_port(chain: ChainType) -> u16 {
    match chain {
        ChainType::Main => 8333,
        ChainType::Testnet => 18333,
        ChainType::Testnet4 => 48333,
        ChainType::Signet => 38333,
        ChainType::Regtest => 18444,
    }
}

/// `TryParsePermissionFlags` (`core:src/net_permissions.cpp:26-88`): where the address starts, and
/// whether `noban` is among the permissions. The error is Core's text.
fn parse_permissions(text: &str, allow_out: bool) -> Result<(usize, bool), Vec<u8>> {
    let Some(at) = text.find('@') else {
        return Ok((0, false));
    };
    let (mut any, mut noban, mut direction) = (false, false, false);
    for permission in text.get(..at).unwrap_or_default().split(',') {
        match permission {
            "bloomfilter" | "bloom" | "forcerelay" | "mempool" | "download" | "relay" | "addr" => {
                any = true;
            }
            "noban" | "all" => (any, noban) = (true, true),
            "in" => direction = true,
            "out" if allow_out => direction = true,
            "out" => {
                return Err(
                    b"whitebind may only be used for incoming connections (\"out\" was passed)"
                        .to_vec(),
                );
            }
            // Allow empty entries
            "" => {}
            other => return Err(format!("Invalid P2P permission: '{other}'").into_bytes()),
        }
    }
    if direction && !any {
        return Err(format!("Only direction was set, no permissions: '{text}'").into_bytes());
    }
    Ok((at + 1, noban))
}

/// One `-bind` value, whose port [`ports`] has checked: Core's lookup (`core:src/init.cpp:2225-2249`). `port` is the port of a value that names none; an `=onion` bind gets
/// the next one.
fn parse_bind(raw: &[u8], port: u16) -> Result<Bind, Stop> {
    let unresolved = || {
        invalid(
            CoreStep::Bind,
            &[b"Cannot resolve -bind address: '", raw, b"'"],
        )
    };
    let text = utf8(raw).ok_or_else(unresolved)?;
    let (hostport, suffix) = match text.rfind('=') {
        Some(at) => (
            text.get(..at).unwrap_or_default(),
            Some(text.get(at + 1..).unwrap_or_default()),
        ),
        None => (text, None),
    };
    let parts = split_host_port_parts(hostport);
    let onion = match suffix {
        None => false,
        Some("onion") => true,
        Some(_) => return Err(unresolved()),
    };
    let ip = ip_literal(&parts.host).ok_or_else(unresolved)?;
    let default = if onion { port.wrapping_add(1) } else { port };
    Ok(Bind {
        raw: raw.to_vec(),
        addr: SocketAddr::new(ip, parts.port.unwrap_or(default)),
        onion,
        explicit_port: parts.port.is_some(),
    })
}

/// One `-whitebind` value, whose port [`ports`] has checked: `NetWhitebindPermissions::TryParse`
/// (`core:src/net_permissions.cpp:104-124`).
fn parse_whitebind(raw: &[u8]) -> Result<WhiteBind, Stop> {
    let text = utf8(raw).ok_or_else(|| {
        invalid(
            CoreStep::WhiteBind,
            &[b"Cannot resolve -whitebind address: '", raw, b"'"],
        )
    })?;
    let (offset, noban) =
        parse_permissions(text, false).map_err(|error| invalid(CoreStep::WhiteBind, &[&error]))?;
    let (permissions, address) = text.split_at_checked(offset).unwrap_or(("", text));
    let parts = split_host_port_parts(address);
    let Some(ip) = ip_literal(&parts.host) else {
        return Err(invalid(
            CoreStep::WhiteBind,
            &[
                b"Cannot resolve -whitebind address: '",
                address.as_bytes(),
                b"'",
            ],
        ));
    };
    let Some(port) = parts.port.filter(|port| *port != 0) else {
        return Err(invalid(
            CoreStep::WhiteBind,
            &[
                b"Need to specify a port with -whitebind: '",
                address.as_bytes(),
                b"'",
            ],
        ));
    };
    Ok(WhiteBind {
        permissions: permissions.to_owned(),
        addr: SocketAddr::new(ip, port),
        noban,
    })
}

/// Reads the listener options, with Core's checks in Core's order: `-bind` or `-whitebind` without
/// listening (`core:src/init.cpp:1046-1050`), `-port` (`core:src/init.cpp:1289-1299`), the ports of both, each `-bind`
/// and each `-whitebind`.
fn net(ctx: &Ctx<'_>) -> Result<Net, Stop> {
    let args = ctx.args;
    let listening = args.get_bool_arg_or("-listen", true)?;
    let (bind_values, whitebind_values) = (args.get_args("-bind")?, args.get_args("-whitebind")?);
    if !listening && !(bind_values.is_empty() && whitebind_values.is_empty()) {
        return Err(invalid(
            CoreStep::BindWithoutListen,
            &[b"Cannot set -bind or -whitebind together with -listen=0"],
        ));
    }
    let port = match args.get_arg("-port")? {
        None => default_port(ctx.chain),
        Some(given) => {
            let port = utf8(&given).and_then(to_integral::<u16>);
            port.filter(|port| *port != 0).ok_or_else(|| {
                invalid(
                    CoreStep::HostPorts,
                    &[b"Invalid port specified in -port: '", &given, b"'"],
                )
            })?
        }
    };
    ports(args, "-bind")?;
    ports(args, "-whitebind")?;
    let binds: Result<Vec<Bind>, Stop> = bind_values
        .iter()
        .map(|value| parse_bind(value, port))
        .collect();
    let whitebinds: Result<Vec<WhiteBind>, Stop> = whitebind_values
        .iter()
        .map(|value| parse_whitebind(value))
        .collect();
    Ok(Net {
        port,
        binds: binds?,
        whitebinds: whitebinds?,
        listening,
    })
}

impl Net {
    /// `GetListenPort` (`core:src/net.cpp:139-163`): the port of the first `-bind` that names one, else of
    /// the first `-whitebind` without `noban`, else `-port`.
    fn listen_port(&self) -> u16 {
        let bound = self
            .binds
            .iter()
            .find(|bind| bind.explicit_port && !bind.onion);
        let white = self.whitebinds.iter().find(|bind| !bind.noban);
        bound
            .map(|bind| bind.addr.port())
            .or(white.map(|bind| bind.addr.port()))
            .unwrap_or(self.port)
    }

    /// `CheckBindingConflicts` (`core:src/init.cpp:1343-1368`): the first address that is bound twice,
    /// among the `-whitebind` addresses, then the plain `-bind` ones, then the onion ones. Core's onion
    /// binds hold the default target, loopback on the next port, when there is no `-bind` at all
    /// (`core:src/init.cpp:2274-2282`).
    fn conflict(&self) -> Option<SocketAddr> {
        let default_onion = self
            .binds
            .is_empty()
            .then(|| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), self.port.wrapping_add(1)));
        let ordered = (self.whitebinds.iter().map(|bind| bind.addr))
            .chain(
                self.binds
                    .iter()
                    .filter(|bind| !bind.onion)
                    .map(|bind| bind.addr),
            )
            .chain(
                self.binds
                    .iter()
                    .filter(|bind| bind.onion)
                    .map(|bind| bind.addr),
            )
            .chain(default_onion);
        let mut seen = Vec::new();
        for addr in ordered {
            if seen.contains(&addr) {
                return Some(addr);
            }
            seen.push(addr);
        }
        None
    }
}

/// `IsBadPort` (`core:src/netbase.cpp:866-958`): the 85 ports that other services own, which peers will
/// not connect to.
fn is_bad_port(port: u16) -> bool {
    const BAD: [u16; 85] = [
        1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101,
        102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389,
        427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636,
        989, 990, 993, 995, 1719, 1720, 1723, 2049, 3306, 3389, 3659, 4045, 5060, 5061, 5432, 5900,
        6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080, 27017,
    ];
    BAD.contains(&port)
}

/// Core's warning for a listener on a bad port (`core:src/init.cpp:2217-2223`), an `InitWarning`.
fn bad_port_warning(step: CoreStep, option: &str, port: u16) -> Verdict {
    let text = format!(
        "{option} request to listen on port {port}. This port is considered \"bad\" and thus it is unlikely that any peer will connect to it. See doc/p2p-bad-ports.md for details and a full list."
    );
    Verdict::CoreWarning(step, text.into_bytes())
}

/// `-bind` (section 3.3): each value is a `listen` line of the node, `=onion` kept
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1524`). The node takes one `=onion` listener, with a
/// specific address (`rbitcoin:crates/rbitcoin-node/src/config.rs:848-864`). Core warns about a plain
/// `-bind` on a bad port (`core:src/init.cpp:2230-2234`).
fn bind(ctx: &Ctx<'_>) -> Out {
    bind_with(ctx, false)
}

/// [`bind`], and with `extra_onions_plain` every `=onion` value on a specific address after the first is a plain
/// listener, where the product refuses it ([`bind_extra_onions_plain`]).
fn bind_with(ctx: &Ctx<'_>, extra_onions_plain: bool) -> Out {
    let net = net(ctx)?;
    let mut out = Vec::new();
    let mut onion_seen = false;
    for bind in &net.binds {
        if !bind.onion && is_bad_port(bind.addr.port()) {
            out.push(bad_port_warning(CoreStep::Bind, "-bind", bind.addr.port()));
        }
        if bind.addr.port() == 0 {
            return Err(refuse(
                "-bind",
                &bind.raw,
                "the node needs a port other than 0",
            ));
        }
        let specific = !bind.addr.ip().is_unspecified();
        let plain = bind.onion && onion_seen && specific && extra_onions_plain;
        if bind.onion && !plain && (onion_seen || !specific) {
            let reason = "the node takes one =onion listener, on a specific address";
            return Err(refuse("-bind", &bind.raw, reason));
        }
        onion_seen |= bind.onion;
        let suffix = if bind.onion && !plain { "=onion" } else { "" };
        out.push(conf("listen", format!("{}{suffix}", bind.addr)));
    }
    Ok(out)
}

/// `-bind` as the conformance build maps it (`conformance/conformance-mode.toml` CM-026): an `=onion` value after
/// the first, on a specific address, is a plain listener of the node, which the product refuses. rbitcoin's own
/// adapter makes every onion bind a plain listener (`rbitcoin:scripts/core-functional/bitcoind:420-434`); here the
/// first stays the node's `=onion` listener. `row` is the row of `-bind`; the verdicts are in
/// [`evaluate_option`](crate::evaluate_option)'s form.
pub fn bind_extra_onions_plain(
    row: &'static OptionRow,
    args: &ArgsManager,
    chain: ChainType,
) -> Result<Vec<Verdict>, ArgsError> {
    match bind_with(&Ctx { args, chain, row }, true) {
        Ok(verdicts) => Ok(verdicts),
        Err(Stop::Verdict(verdict)) => Ok(vec![verdict]),
        Err(Stop::Args(error)) => Err(error),
    }
}

/// `-listen` (section 3.3, decision D12): `0` is `listen=0`; `1` with no `-bind` and no `-whitebind` is
/// Core's bind on any address, `[::]` and `0.0.0.0` on `-port` (`core:src/init.cpp:2258-2260`,
/// `core:src/net.cpp:3556-3569`), where the node's own default is loopback
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:201-211`). With binds the lines are theirs. Without `-bind`,
/// whatever `-listenonion` says, Core also binds its default onion service target, loopback on `-port` + 1, as
/// an onion bind (`core:src/init.cpp:2215`, `:2270-2278`, `core:src/torcontrol.cpp:732-737`), which a Tor hidden
/// service set up for Core forwards to: the node's one `=onion` listener. On port 65535 Core's target wraps
/// to port 0, a port the kernel picks, which no one can forward to; the node takes no port 0 there
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:848-852`), and the line is left out. Core's check for an
/// address bound twice comes first (`core:src/init.cpp:2365-2370`).
fn listen(ctx: &Ctx<'_>) -> Out {
    let net = net(ctx)?;
    if let Some(addr) = net.conflict() {
        let text = format!(
            "Duplicate binding configuration for address {addr}. Please check your -bind, -bind=...=onion and -whitebind settings."
        );
        return Err(invalid(CoreStep::BindingConflict, &[text.as_bytes()]));
    }
    if !net.listening {
        return Ok(vec![conf("listen", "0")]);
    }
    let mut out = Vec::new();
    if net.binds.is_empty() && net.whitebinds.is_empty() {
        out.push(conf("listen", format!("[::]:{}", net.port)));
        out.push(conf("listen", format!("0.0.0.0:{}", net.port)));
    }
    if let Some(target) = net.port.checked_add(1).filter(|_| net.binds.is_empty()) {
        out.push(conf("listen", format!("127.0.0.1:{target}=onion")));
    }
    Ok(out)
}

/// `-port` (section 3.3): Core's check of the number; it is the port of the lines `-bind` and `-listen`
/// write. Core warns about a bad port when it binds on any address (`core:src/init.cpp:2258-2269`).
fn port(ctx: &Ctx<'_>) -> Out {
    let net = net(ctx)?;
    let any = net.binds.is_empty() && net.whitebinds.is_empty();
    if any && ctx.args.is_arg_set("-port") && is_bad_port(net.port) {
        return Ok(vec![bad_port_warning(CoreStep::Port, "-port", net.port)]);
    }
    Ok(Vec::new())
}

/// `-whitebind` (section 3.3): each value is `net_permission_bind`, which also is a listener of the node
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1919-1934`). The node knows Core's permission names
/// (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:196-239`).
fn whitebind(ctx: &Ctx<'_>) -> Out {
    let net = net(ctx)?;
    let line = |bind: &WhiteBind| {
        conf(
            "net_permission_bind",
            format!("{}{}", bind.permissions, bind.addr),
        )
    };
    Ok(net.whitebinds.iter().map(line).collect())
}

/// The prefix length of a netmask, if its 1-bits all come first: Core's test in
/// `CSubNet::CSubNet(const CNetAddr&, const CNetAddr&)` (`core:src/netaddress.cpp:967-995`), which also
/// wants the mask of the address's own family.
fn netmask_prefix(addr: IpAddr, mask: IpAddr) -> Option<u8> {
    let bits: u128 = match (addr, mask) {
        (IpAddr::V4(_), IpAddr::V4(mask)) => u128::from(u32::from(mask)) << 96,
        (IpAddr::V6(_), IpAddr::V6(mask)) => u128::from(mask),
        _ => return None,
    };
    let ones = bits.leading_ones();
    let contiguous = bits.checked_shl(ones).unwrap_or(0) == 0;
    let ones = if addr.is_ipv4() { ones.min(32) } else { ones };
    contiguous.then(|| u8::try_from(ones).ok()).flatten()
}

/// `-whitelist` (section 3.3): each value is `net_permission`. Core's check is
/// `NetWhitelistPermissions::TryParse` (`core:src/net_permissions.cpp:126-146`, `core:src/netbase.cpp:831-864`).
/// The node takes a network as an address with a prefix length
/// (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:241-282`): a netmask Core accepts is written as its
/// prefix length, which is the same network.
fn whitelist(ctx: &Ctx<'_>) -> Out {
    let mut out = Vec::new();
    for raw in ctx.args.get_args("-whitelist")? {
        let bad_mask = |net: &[u8]| {
            invalid(
                CoreStep::Whitelist,
                &[b"Invalid netmask specified in -whitelist: '", net, b"'"],
            )
        };
        let text = utf8(&raw).ok_or_else(|| bad_mask(&raw))?;
        let (offset, _) = parse_permissions(text, true)
            .map_err(|error| invalid(CoreStep::Whitelist, &[&error]))?;
        let (permissions, subnet) = text.split_at_checked(offset).unwrap_or(("", text));
        let (host, mask) = match subnet.rfind('/') {
            Some(slash) => (
                subnet.get(..slash).unwrap_or_default(),
                Some(subnet.get(slash + 1..).unwrap_or_default()),
            ),
            None => (subnet, None),
        };
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let Some(ip) = ip_literal(unbracketed) else {
            // Core takes a Tor or I2P address as a network of one, and with a mask as no network.
            if mask.is_none() && (host.ends_with(".onion") || host.ends_with(".b32.i2p")) {
                let reason = "the node's permissions are for IP networks only";
                return Err(refuse("-whitelist", &raw, reason));
            }
            return Err(bad_mask(subnet.as_bytes()));
        };
        let widest = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match mask {
            None => widest,
            Some(mask) => match to_integral::<u8>(mask) {
                Some(prefix) if prefix <= widest => prefix,
                Some(_) => return Err(bad_mask(subnet.as_bytes())),
                None => ip_literal(mask)
                    .and_then(|mask| netmask_prefix(ip, mask))
                    .ok_or_else(|| bad_mask(subnet.as_bytes()))?,
            },
        };
        out.push(conf(
            "net_permission",
            format!("{permissions}{ip}/{prefix}"),
        ));
    }
    Ok(out)
}

/// `-connect` (section 3.3, decision D21): each value is a `connect` line, exclusive on the node as in
/// Core (`rbitcoin:crates/rbitcoin-node/src/run.rs:1884-1890`). `-noconnect` and `-connect=0`, Core's
/// "connect to nobody" (`core:src/init.cpp:2330-2338`), are refused: the node has no such switch and would
/// dial the peers of its peers file. The node takes `host[:port]` without white space or `/`
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2274-2299`).
fn connect(ctx: &Ctx<'_>) -> Out {
    let values = ctx.args.get_args("-connect")?;
    let nobody = values.len() == 1 && values.first().is_some_and(|value| value == b"0");
    if ctx.args.is_arg_negated("-connect") || nobody {
        let reason = "the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file";
        return Err(refuse("-connect", b"0", reason));
    }
    let mut out = Vec::new();
    for value in values {
        let usable = !value.is_empty()
            && !value
                .iter()
                .any(|byte| byte.is_ascii_whitespace() || *byte == b'/');
        if !usable {
            let reason = "the node takes host[:port] here";
            return Err(refuse("-connect", &value, reason));
        }
        out.push(conf("connect", value));
    }
    Ok(out)
}

/// Whether an address names an onion service, as [`externalip`] reads it.
fn is_onion(raw: &[u8]) -> bool {
    utf8(raw).is_some_and(|text| split_host_port_parts(text).host.ends_with(".onion"))
}

/// Whether an address is one of CJDNS (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:376-378`).
fn is_cjdns(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.octets().starts_with(&[0xfc]))
}

/// Whether the node may dial peers of IPv4 or IPv6, or by name, through `-proxy`. It takes such a peer for one of
/// Tor's and tells it the onion address it has (`rbitcoin:crates/rbitcoin-net/src/peers.rs:1051-1074`,
/// `:927-932`; `rbitcoin:docs/operator/operations.md:233-234`). Core keeps that address from every peer of another
/// network (`core:src/net.cpp:176-182`). A peer that `addnode` names later is not known here, and an error in the
/// options read here is for their own rows to give.
fn dials_clearnet_through_proxy(args: &ArgsManager) -> Result<bool, ArgsError> {
    let given = args.get_arg_or("-proxy", "")?;
    let proxy = proxies(args).and_then(|found| found.clearnet(&given));
    if !matches!(proxy, Ok(Some(_))) {
        return Ok(false);
    }
    // With -connect the node dials those peers and no other, whatever -onlynet says. Those of I2P and CJDNS it reaches
    // without the proxy (`rbitcoin:crates/rbitcoin-net/src/socks.rs:150-159`).
    let named = args.get_args("-connect")?;
    if !named.is_empty() {
        return Ok(named.iter().any(|peer| {
            let host = split_host_port_parts(utf8(peer).unwrap_or_default()).host;
            let elsewhere = host.ends_with(".onion")
                || host.ends_with(".i2p")
                || ip_literal(&host).is_some_and(is_cjdns);
            peer != b"0" && !elsewhere
        }));
    }
    let nets = args.get_args("-onlynet")?;
    let clearnet =
        |net: &Vec<u8>| net.eq_ignore_ascii_case(b"ipv4") || net.eq_ignore_ascii_case(b"ipv6");
    Ok(nets.is_empty() || nets.iter().any(clearnet))
}

/// `-discover` (section 3.3). The node looks for no address of its own, so the option decides only what it says of
/// those it has. With `no_discover` it announces no address of `external_ip` and none it listens on
/// (`rbitcoin:crates/rbitcoin-net/src/peers.rs:2777-2786`, `:2998-3018`); its onion service and its I2P address it
/// announces all the same (`:2809-2811`, `:2832-2835`), as Core does.
///
/// Core's `-discover=0`, which `-externalip` sets, leaves an address the user has named alone
/// (`core:src/net.cpp:285`), so the key is not written beside one. But it is, `-discover=1` or not, where the node
/// would tell a named onion address to peers that Core keeps it from ([`dials_clearnet_through_proxy`]). Without a
/// listener, or without an inbound slot, the node announces nothing anyway, and there the key stays.
fn discover(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let on = args.get_bool_arg_or("-discover", true)?;
    let key = || conf("no_discover", "1");
    let named = args.get_args("-externalip")?;
    let listens = args.get_bool_arg_or("-listen", true)?
        && inbound_slots(args).is_ok_and(|(_, inbound)| inbound > 0);
    if named.is_empty() || !listens {
        return Ok(if on { Vec::new() } else { vec![key()] });
    }
    if let Some(onion) = named.iter().find(|raw| is_onion(raw))
        && dials_clearnet_through_proxy(args)?
    {
        let text = "no address is announced, because the node would also tell this one to the IPv4 and IPv6 peers it reaches through -proxy, which could then link those connections to it; with -onlynet=onion it is announced, to onion peers only";
        return Ok(vec![key(), warning("-externalip", onion, text)]);
    }
    // Without the key the node also announces the address of its first listener that is not Tor's, if that is one of
    // CJDNS and no other of CJDNS is named (`rbitcoin:crates/rbitcoin-node/src/run.rs:834-838`, `:3999-4015`;
    // `rbitcoin:crates/rbitcoin-net/src/peers.rs:3014-3017`). Core does not (`core:src/net.cpp:3532`). What is wrong
    // with a -bind is that option's to say.
    if !on
        && args.get_bool_arg_or("-cjdnsreachable", false)?
        && let Ok(net) = net(ctx)
    {
        let mut binds = net.binds.iter().filter(|bind| !bind.onion);
        let first = binds.next().map(|bind| bind.addr.ip());
        let first = first.or_else(|| net.whitebinds.first().map(|bind| bind.addr.ip()));
        let names_cjdns = named.iter().any(|raw| {
            let host = split_host_port_parts(utf8(raw).unwrap_or_default()).host;
            ip_literal(&host).is_some_and(is_cjdns)
        });
        if first.is_some_and(is_cjdns) && !names_cjdns {
            let shown = named.first().map(Vec::as_slice).unwrap_or_default();
            let reason = "the node would announce the CJDNS address it listens on too: name that address with -externalip as well, put another -bind before it, or leave -cjdnsreachable out";
            return Err(refuse("-externalip", shown, reason));
        }
    }
    Ok(Vec::new())
}

/// `-externalip` (section 3.3): each value is `external_ip`, an IP address or an onion address with its
/// port (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:303-326`). Core resolves the value and gives it its
/// listening port (`core:src/init.cpp:1861-1867`); a host name is refused.
fn externalip(ctx: &Ctx<'_>) -> Out {
    let values = ctx.args.get_args("-externalip")?;
    if values.is_empty() {
        return Ok(Vec::new());
    }
    // Core resolves these before it reads its listeners, so an error of theirs waits until an address needs the port.
    let listen_port = net(ctx).map(|net| net.listen_port());
    for raw in &values {
        let resolves = utf8(raw)
            .filter(|text| !text.is_empty())
            .map(|text| ip_literal(&split_host_port_parts(text).host))
            .is_some_and(|ip| ip.is_none_or(is_valid_ip));
        if !resolves {
            return Err(invalid(
                CoreStep::ExternalIp,
                &[b"Cannot resolve -externalip address: '", raw, b"'"],
            ));
        }
    }
    let listen_port = listen_port?;
    let mut out = Vec::new();
    for raw in values {
        let parts = split_host_port_parts(utf8(&raw).unwrap_or_default());
        let port = parts.port.unwrap_or(listen_port);
        let value = match ip_literal(&parts.host) {
            Some(ip) => SocketAddr::new(ip, port).to_string(),
            None if parts.host.ends_with(".onion") => format!("{}:{port}", parts.host),
            None => {
                let reason =
                    "the node takes an IP address or an onion address here, not a host name";
                return Err(refuse("-externalip", &raw, reason));
            }
        };
        if port == 0 {
            return Err(refuse(
                "-externalip",
                &raw,
                "the node needs a port other than 0",
            ));
        }
        out.push(conf("external_ip", value));
    }
    Ok(out)
}

/// Whether the user asked for the Tor onion service: an explicit `-listenonion=1`. Core's default, on, is
/// not applied (decision D12).
fn onion_service(args: &ArgsManager) -> Result<bool, ArgsError> {
    Ok(args.is_arg_set("-listenonion") && args.get_bool_arg_or("-listenonion", true)?)
}

/// The inbound slots `-maxconnections` leaves: Core's own rule, the number less its 11 outbound slots
/// (`core:src/net.h:69-75`, `:1128-1131`). Core's checks: `core:src/init.cpp:1062-1070`. Gives Core's
/// number too, after its cut to 2000.
fn inbound_slots(args: &ArgsManager) -> Result<(i32, i32), Stop> {
    let connections = args.get_arg_as_or::<i32>("-maxconnections", 200)?;
    if connections < 0 {
        return Err(invalid(
            CoreStep::MaxConnections,
            &[b"-maxconnections must be greater or equal than zero"],
        ));
    }
    let connections = connections.min(2000);
    Ok((connections, connections.saturating_sub(11).max(0)))
}

/// `-listenonion` (section 3.3, decision D12): an explicit `1` is `listen_onion=1`; `-torcontrol` writes
/// the control address beside it. Core's check with `-listen=0`: `core:src/init.cpp:1052-1055`. The node's
/// onion service needs inbound slots (`rbitcoin:crates/rbitcoin-node/src/config.rs:1196-1207`).
fn listenonion(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    if !args.get_bool_arg_or("-listen", true)? && args.get_bool_arg_or("-listenonion", true)? {
        return Err(invalid(
            CoreStep::ListenOnion,
            &[b"Cannot set -listen=0 together with -listenonion=1"],
        ));
    }
    if !onion_service(args)? {
        return Ok(Vec::new());
    }
    if inbound_slots(args)?.1 == 0 {
        let reason =
            "the node's onion service needs inbound slots: -maxconnections must be above 11";
        return Err(refuse("-listenonion", b"1", reason));
    }
    let mut out = vec![conf("listen_onion", "1")];
    if dials_clearnet_through_proxy(args)? {
        let text = "the node also tells the address of its onion service to the IPv4 and IPv6 peers it reaches through -proxy, which can then link those connections to it; with -onlynet=onion it tells onion peers only";
        out.push(warning("-listenonion", b"1", text));
    }
    Ok(out)
}

/// `-torcontrol` (section 3.3): `tor_control`, when the option is set or the onion service is asked for;
/// Core's default address is `127.0.0.1:9051` (`core:src/torcontrol.cpp:46`, `core:src/torcontrol.h:25`).
/// Core's port check: `core:src/init.cpp:1308`. The node parses a socket address
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1574-1580`).
fn torcontrol(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    ports(args, "-torcontrol")?;
    let given = args
        .get_arg("-torcontrol")?
        .filter(|_| !args.is_arg_negated("-torcontrol"));
    let addr = match given {
        Some(value) => endpoint("-torcontrol", &String::from_utf8_lossy(&value), 9051, None)?,
        None if onion_service(args)? => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9051),
        None => return Ok(Vec::new()),
    };
    Ok(vec![conf("tor_control", addr.to_string())])
}

/// `-maxconnections` (section 3.3): `max_inbound`, Core's number less its 11 outbound slots; the node's
/// outbound count stays its own. Core's checks and its warning: `core:src/init.cpp:1062-1070`. `0` is
/// refused: the node always dials (`rbitcoin:crates/rbitcoin-node/src/config.rs:2021-2029`).
fn maxconnections(ctx: &Ctx<'_>) -> Out {
    let asked = ctx.args.get_arg_as_or::<i32>("-maxconnections", 200)?;
    let (connections, inbound) = inbound_slots(ctx.args)?;
    let mut out = Vec::new();
    if asked > connections {
        let text = format!("Reducing -maxconnections from {asked} to {connections}.");
        out.push(Verdict::CoreWarning(
            CoreStep::MaxConnections,
            text.into_bytes(),
        ));
    }
    if connections == 0 {
        let reason = "the node always makes outbound connections (its max_outbound is at least 1), so it cannot run with none";
        return Err(refuse("-maxconnections", &shown(ctx)?, reason));
    }
    if connections != 200 {
        out.push(conf("max_inbound", inbound.to_string()));
    }
    Ok(out)
}

/// `-peertimeout` (section 3.3): `peer_timeout`, in seconds as in Core
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2000-2010`). Core's check: `core:src/init.cpp:1147-1150`.
fn peertimeout(ctx: &Ctx<'_>) -> Out {
    let seconds = ctx.args.get_int_arg_or("-peertimeout", 60)?;
    if seconds <= 0 {
        return Err(invalid(
            CoreStep::PeerTimeout,
            &[b"peertimeout must be a positive integer."],
        ));
    }
    if seconds == 60 {
        return Ok(Vec::new());
    }
    Ok(vec![conf("peer_timeout", seconds.to_string())])
}

// --------------------------------------------------------------------------------- proxies (section 3.3)

/// The SOCKS proxy of each of Core's networks once every `-proxy` and `-onion` is applied
/// (`core:src/init.cpp:1755-1859`).
#[derive(Default)]
struct Proxies {
    ipv4: Option<SocketAddr>,
    ipv6: Option<SocketAddr>,
    name: Option<SocketAddr>,
    cjdns: Option<SocketAddr>,
    onion: Option<SocketAddr>,
    /// `-onion=0` or `-noonion`.
    onion_forbidden: bool,
}

/// Reads `-proxy` and `-onion` with Core's checks: the port of each value (`core:src/init.cpp:1304-1305`),
/// then Core's own loop over `-proxy` (`:1762-1803`) and its reading of `-onion` (`:1823-1843`).
fn proxies(args: &ArgsManager) -> Result<Proxies, Stop> {
    let mut found = Proxies::default();
    ports(args, "-onion")?;
    ports(args, "-proxy")?;
    for raw in args.get_args("-proxy")? {
        let unusable = "Invalid -proxy address or hostname: '";
        // Core names the address without its `=network` (`core:src/init.cpp:1764`, `:1780`).
        let proxy_str = match raw.iter().rposition(|byte| *byte == b'=') {
            Some(at) => raw.get(..at).unwrap_or_default(),
            None => &raw[..],
        };
        let text = utf8(&raw)
            .ok_or_else(|| invalid(CoreStep::Proxy, &[unusable.as_bytes(), proxy_str, b"'"]))?;
        let eq = text.rfind('=');
        let address = eq.map_or(text, |at| text.get(..at).unwrap_or_default());
        let network = match eq {
            Some(at) if at + 1 == text.len() => {
                return Err(invalid(
                    CoreStep::Proxy,
                    &[
                        b"Invalid -proxy address or hostname, ends with '=': '",
                        &raw,
                        b"'",
                    ],
                ));
            }
            Some(at) => text.get(at + 1..),
            None => None,
        };
        let proxy = match address {
            "" | "0" => None,
            address => Some(endpoint(
                "-proxy",
                address,
                9050,
                Some((CoreStep::Proxy, unusable)),
            )?),
        };
        match network.map(str::to_ascii_lowercase).as_deref() {
            None => {
                (found.ipv4, found.ipv6, found.name) = (proxy, proxy, proxy);
                (found.cjdns, found.onion) = (proxy, proxy);
            }
            Some("ipv4") => (found.ipv4, found.name) = (proxy, proxy),
            Some("ipv6") => (found.ipv6, found.name) = (proxy, proxy),
            Some("onion") => found.onion = proxy,
            Some("cjdns") => found.cjdns = proxy,
            Some(_) => {
                let network = network.unwrap_or_default();
                return Err(invalid(
                    CoreStep::Proxy,
                    &[
                        b"Unrecognized network in -proxy='",
                        &raw,
                        b"': '",
                        network.as_bytes(),
                        b"'",
                    ],
                ));
            }
        }
    }
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy
    let onion = args.get_arg_or("-onion", "")?;
    if onion == b"0" {
        (found.onion, found.onion_forbidden) = (None, true);
    } else if !onion.is_empty() {
        let unusable = "Invalid -onion address or hostname: '";
        let text = utf8(&onion)
            .ok_or_else(|| invalid(CoreStep::Onion, &[unusable.as_bytes(), &onion, b"'"]))?;
        found.onion = Some(endpoint(
            "-onion",
            text,
            9050,
            Some((CoreStep::Onion, unusable)),
        )?);
    }
    Ok(found)
}

impl Proxies {
    /// The node's one proxy for every network (`rbitcoin:crates/rbitcoin-node/src/config.rs:108-111`):
    /// Core's proxies for IPv4, IPv6, names and CJDNS, which must be the same one. `raw` is `-proxy`'s
    /// value for the refusal.
    fn clearnet(&self, raw: &[u8]) -> Result<Option<SocketAddr>, Stop> {
        if self.ipv4 == self.ipv6 && self.ipv6 == self.name && self.name == self.cjdns {
            return Ok(self.ipv4);
        }
        let reason = "the node has one proxy for every network and one for onion addresses; a proxy for one other network cannot be mapped";
        Err(refuse("-proxy", raw, reason))
    }
}

/// `-proxy` (section 3.3): `proxy`, for an IP literal with Core's default port 9050
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1568-1570`). `=onion` is `-onion`'s line.
fn proxy(ctx: &Ctx<'_>) -> Out {
    let clearnet = proxies(ctx.args)?.clearnet(&shown(ctx)?)?;
    Ok(clearnet
        .map(|addr| conf("proxy", addr.to_string()))
        .into_iter()
        .collect())
}

/// `-onion` (section 3.3): `onion`, from `-onion` or from `-proxy=...=onion`, when it is not the node's
/// one proxy anyway (`rbitcoin:crates/rbitcoin-node/src/config.rs:1571-1573`). Onion connections that are
/// to stay off a proxy that is set (`-noonion` with `-proxy`) are refused.
fn onion(ctx: &Ctx<'_>) -> Out {
    let found = proxies(ctx.args)?;
    let proxy_value = ctx.args.get_arg_or("-proxy", "")?;
    let clearnet = found.clearnet(&proxy_value)?;
    match (clearnet, found.onion) {
        (Some(_), None) => {
            let reason = "the node sends its onion connections through its proxy and cannot keep them off it";
            let (name, value) = if found.onion_forbidden {
                ("-onion", &b"0"[..])
            } else {
                ("-proxy", &proxy_value[..])
            };
            Err(refuse(name, value, reason))
        }
        (clearnet, Some(onion)) if clearnet != Some(onion) => {
            Ok(vec![conf("onion", onion.to_string())])
        }
        _ => Ok(Vec::new()),
    }
}

/// `-i2psam` (section 3.3): `i2p_sam`, for an IP literal with Core's default port 7656
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1597-1603`). Core's checks: `core:src/init.cpp:1303`,
/// `:2348-2353`.
fn i2psam(ctx: &Ctx<'_>) -> Out {
    ports(ctx.args, "-i2psam")?;
    let value = ctx.args.get_arg_or("-i2psam", "")?;
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let unusable = "Invalid -i2psam address or hostname: '";
    let text = utf8(&value)
        .ok_or_else(|| invalid(CoreStep::I2pSam, &[unusable.as_bytes(), &value, b"'"]))?;
    let addr = endpoint("-i2psam", text, 7656, Some((CoreStep::I2pSam, unusable)))?;
    Ok(vec![conf("i2p_sam", addr.to_string())])
}

/// `-i2pacceptincoming` (section 3.3): `i2p_accept_incoming=1` when `-i2psam` is set and the option is on,
/// which is Core's default; the node's is off and needs a P2P listener to forward to
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1176-1195`).
fn i2pacceptincoming(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let sam = !args.get_arg_or("-i2psam", "")?.is_empty();
    if !sam || !args.get_bool_arg_or("-i2pacceptincoming", true)? {
        return Ok(Vec::new());
    }
    if !args.get_bool_arg_or("-listen", true)? {
        let reason =
            "the node's I2P listener forwards to a P2P listener, and -listen=0 leaves it none";
        return Err(refuse("-i2pacceptincoming", b"1", reason));
    }
    Ok(vec![conf("i2p_accept_incoming", "1")])
}

/// `-onlynet` (section 3.3): each value is `only_net` (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:31-41`).
/// Core's checks: the network names (`core:src/init.cpp:1604-1613`), CJDNS (`:1615-1622`), an explicit
/// `-dnsseed=1` (`:1744-1749`), Tor (`:1826-1831`, `:1846-1858`) and I2P (`:2355-2360`). Where Core waits
/// for the Tor control port to give it a proxy, the node needs one named
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1137-1145`).
fn onlynet(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let mut nets = Vec::new();
    for value in args.get_args("-onlynet")? {
        let name = utf8(&value)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !matches!(name.as_str(), "ipv4" | "ipv6" | "onion" | "i2p" | "cjdns") {
            return Err(invalid(
                CoreStep::OnlyNet,
                &[b"Unknown network specified in -onlynet: '", &value, b"'"],
            ));
        }
        nets.push(name);
    }
    let has = |net: &str| nets.iter().any(|name| name == net);
    if has("cjdns") && !args.is_arg_set("-cjdnsreachable") {
        return Err(invalid(CoreStep::OnlyNet, &[
            b"Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided",
        ]));
    }
    if !nets.is_empty()
        && !has("ipv4")
        && !has("ipv6")
        && args.get_bool_arg("-dnsseed")? == Some(true)
    {
        return Err(invalid(CoreStep::DnsSeed, &[
            b"Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6",
        ]));
    }
    let mut without_proxy = false;
    if has("onion") {
        let found = proxies(args)?;
        let start = "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is ";
        if found.onion_forbidden {
            return Err(invalid(
                CoreStep::Onion,
                &[start.as_bytes(), b"explicitly forbidden: -onion=0"],
            ));
        }
        if found.onion.is_none() && !args.get_bool_arg_or("-listenonion", true)? {
            return Err(invalid(
                CoreStep::Onion,
                &[
                    start.as_bytes(),
                    b"not provided: none of -proxy, -onion or -listenonion is given",
                ],
            ));
        }
        without_proxy = found.onion.is_none();
    }
    if has("i2p") && args.get_arg_or("-i2psam", "")?.is_empty() {
        return Err(invalid(CoreStep::I2pSam, &[
            b"Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided",
        ]));
    }
    // What the node cannot do comes after everything Core itself would stop at.
    if has("cjdns") && !args.get_bool_arg_or("-cjdnsreachable", false)? {
        let reason = "the node dials CJDNS addresses only with -cjdnsreachable=1";
        return Err(refuse("-onlynet", b"cjdns", reason));
    }
    if without_proxy {
        let reason = "the node needs -proxy or -onion to reach Tor; it does not learn a proxy from the Tor control port";
        return Err(refuse("-onlynet", b"onion", reason));
    }
    Ok(nets.into_iter().map(|net| conf("only_net", net)).collect())
}

// ------------------------------------------------------------------- testing and relay (sections 3.5, 3.6)

/// `-test` (section 3.5): `bip94` is `test=bip94` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1884-1891`);
/// Core's other two test options are refused. Core's checks: regtest only, and a warning for a name it
/// does not know (`core:src/init.cpp:1171-1184`, `core:src/common/args.cpp:845-849`).
fn test(ctx: &Ctx<'_>) -> Out {
    let options = ctx.args.get_args("-test")?;
    if !options.is_empty() && ctx.chain != ChainType::Regtest {
        return Err(invalid(
            CoreStep::Test,
            &[b"-test=<option> can only be used with regtest"],
        ));
    }
    let mut out = Vec::new();
    for option in options {
        match option.as_slice() {
            b"bip94" => out.push(conf("test", "bip94")),
            b"addrman" => {
                let reason = "the node has no deterministic address manager for tests";
                return Err(refuse("-test", &option, reason));
            }
            b"reindex_after_failure_noninteractive_yes" => {
                let reason =
                    "the node never asks for a reindex, so there is no answer to give for it";
                return Err(refuse("-test", &option, reason));
            }
            _ => out.push(Verdict::CoreWarning(
                CoreStep::Test,
                [
                    &b"Unrecognised option \""[..],
                    &option,
                    b"\" provided in -test=<option>.",
                ]
                .concat(),
            )),
        }
    }
    Ok(out)
}

/// `-limitclustercount` (section 3.5): `limit_cluster_count`
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1965-1970`). Core reads the number into an `unsigned` and
/// checks its limit (`core:src/kernel/mempool_limits.h:20`, `core:src/node/mempool_args.cpp:34`, `:104-106`).
fn limitclustercount(ctx: &Ctx<'_>) -> Out {
    let Some(given) = ctx.args.get_int_arg("-limitclustercount")? else {
        return Ok(Vec::new());
    };
    let count = u32::try_from(given & 0xffff_ffff).unwrap_or(u32::MAX);
    if count > 64 {
        return Err(invalid(
            CoreStep::LimitClusterCount,
            &[b"limitclustercount must be less than or equal to 64"],
        ));
    }
    if given == 64 {
        return Ok(Vec::new());
    }
    Ok(vec![conf("limit_cluster_count", count.to_string())])
}

/// `-limitclustersize` (section 3.5): `limit_cluster_size`, in kvB on both sides
/// (`core:src/node/mempool_args.cpp:36`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1983-1988`, the
/// field `limit_cluster_size_kvb`).
fn limitclustersize(ctx: &Ctx<'_>) -> Out {
    let Some(kvb) = ctx.args.get_int_arg("-limitclustersize")? else {
        return Ok(Vec::new());
    };
    if kvb == 101 {
        return Ok(Vec::new());
    }
    if u32::try_from(kvb).is_err() {
        let reason = "the node takes a size from 0 to 4294967295 kvB";
        return Err(refuse("-limitclustersize", &shown(ctx)?, reason));
    }
    Ok(vec![conf("limit_cluster_size", kvb.to_string())])
}

/// `-mocktime` (section 3.5): `mock_time` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2089-2097`). Core
/// asserts that the time is not negative (`core:src/init.cpp:1161-1164`, `core:src/util/time.cpp:53-57`):
/// it has no error text for that, so a negative time is refused in words of ours.
fn mocktime(ctx: &Ctx<'_>) -> Out {
    let seconds = ctx.args.get_int_arg_or("-mocktime", 0)?;
    if seconds < 0 {
        let reason = "a mock time is a number of seconds since 1970 and cannot be negative";
        return Err(refuse("-mocktime", &shown(ctx)?, reason));
    }
    if seconds == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![conf("mock_time", seconds.to_string())])
}

/// `-uacomment` (section 3.5): each value is a `ua_comment` line
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1877`). Core's check of the characters:
/// `core:src/init.cpp:1732-1737`. Its check of the whole string's length (`:1738-1742`) needs the node's
/// version and is made where the conf file is written (`node_conf::render`).
fn uacomment(ctx: &Ctx<'_>) -> Out {
    let mut out = Vec::new();
    for comment in ctx.args.get_args("-uacomment")? {
        if sanitize_bytes(&comment, SafeChars::UaComment).as_bytes() != comment {
            return Err(invalid(
                CoreStep::UserAgentComment,
                &[
                    b"User Agent comment (",
                    &comment,
                    b") contains unsafe characters.",
                ],
            ));
        }
        // A space is the one white space Core lets through; the node trims its conf values
        // (`rbitcoin:crates/rbitcoin-node/src/config.rs:1422`).
        if comment.first() == Some(&b' ') || comment.last() == Some(&b' ') {
            let reason = "the node trims what it reads, so a comment that starts or ends with a space would not be the one given";
            return Err(refuse("-uacomment", &comment, reason));
        }
        out.push(conf("ua_comment", comment));
    }
    Ok(out)
}

/// Core's dust rate, in satoshis per 1000 virtual bytes (`core:src/policy/policy.h:69`).
const DUST_RELAY_TX_FEE: i64 = 3000;

/// `-dustrelayfee` (section 3.6): the wallets' rate. The node has none, which is a rate of 0.
fn dustrelayfee(ctx: &Ctx<'_>) -> Out {
    let Some(amount) = money(ctx, CoreStep::DustRelayFee)? else {
        return Ok(Vec::new());
    };
    let mut out = vec![Verdict::Emulated(ctx.row.owner)];
    if amount != 0 && amount != DUST_RELAY_TX_FEE {
        out.push(warning(
            ctx.row.name,
            &shown(ctx)?,
            "the rate is the wallets' only; rbitcoin-node relays dust",
        ));
    }
    Ok(out)
}

/// `-minrelaytxfee` (section 3.6): `min_relay_tx_fee`; see [`fee`].
fn minrelaytxfee(ctx: &Ctx<'_>) -> Out {
    fee(ctx, "min_relay_tx_fee", CoreStep::MinRelayTxFee)
}

/// `-blockmintxfee` (section 3.6): `block_min_tx_fee`; see [`fee`].
fn blockmintxfee(ctx: &Ctx<'_>) -> Out {
    fee(ctx, "block_min_tx_fee", CoreStep::BlockMinTxFee)
}

/// An amount in BTC per kvB, in satoshis. Core's check is `ParseMoney` (`core:src/node/mempool_args.cpp:65-91`,
/// `core:src/node/mining_args.cpp:63-67`, `core:src/common/messages.cpp:158-161`).
fn money(ctx: &Ctx<'_>, step: CoreStep) -> Result<Option<i64>, Stop> {
    let Some(value) = ctx.args.get_arg(ctx.row.name)? else {
        return Ok(None);
    };
    let Some(amount) = parse_money(&value) else {
        return Err(invalid(
            step,
            &[
                b"Invalid amount for ",
                ctx.row.name.as_bytes(),
                b"=<amount>: '",
                &value,
                b"'",
            ],
        ));
    };
    Ok(Some(amount))
}

/// [`money`] under `key`, in BTC per kvB on both sides
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1943-1952`, `:2119-2128`).
fn fee(ctx: &Ctx<'_>, key: &'static str, step: CoreStep) -> Out {
    Ok(money(ctx, step)?
        .map(|amount| conf(key, btc(amount)))
        .into_iter()
        .collect())
}

/// `-blockversion` (section 3.6): `block_version` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2113-2118`).
/// Core reads it on regtest only (`core:src/node/miner.cpp:152-156`); elsewhere it is ignored here too,
/// with a warning.
fn blockversion(ctx: &Ctx<'_>) -> Out {
    let Some(version) = ctx.args.get_int_arg("-blockversion")? else {
        return Ok(Vec::new());
    };
    let value = shown(ctx)?;
    if ctx.chain != ChainType::Regtest {
        let text = "ignored on any chain but regtest, as in Bitcoin Core";
        return Ok(vec![warning("-blockversion", &value, text)]);
    }
    if i32::try_from(version).is_err() {
        let reason = "a block version is a 32-bit number";
        return Err(refuse("-blockversion", &value, reason));
    }
    Ok(vec![conf("block_version", version.to_string())])
}

/// Core's check of one `-testactivationheight` value: its text if the value is bad
/// (`core:src/chainparams.cpp:28-46`, `core:src/deploymentinfo.cpp:36-50`).
fn activation_height_error(value: &[u8]) -> Option<Vec<u8>> {
    let wrong = |what: &str| {
        Some(
            [
                b"Invalid ",
                what.as_bytes(),
                b" (",
                value,
                b") for -testactivationheight=name@height.",
            ]
            .concat(),
        )
    };
    let Some(at) = value.iter().position(|byte| *byte == b'@') else {
        return wrong("format");
    };
    let (name, height) = (value.get(..at), value.get(at + 1..));
    let height = height.and_then(utf8).and_then(to_integral::<i32>);
    if !height.is_some_and(|height| (0..i32::MAX).contains(&height)) {
        return wrong("height value");
    }
    let known: [&[u8]; 5] = [b"segwit", b"bip34", b"dersig", b"cltv", b"csv"];
    if !name.is_some_and(|name| known.contains(&name)) {
        return wrong("name");
    }
    None
}

/// Core's check of one `-vbparams` value, `deployment:start:end[:min_activation_height]`: its text if the
/// value is bad (`core:src/chainparams.cpp:48-86`; the one deployment is `testdummy`,
/// `core:src/deploymentinfo.cpp:11-16`).
fn vbparams_error(value: &[u8]) -> Option<Vec<u8>> {
    let parts: Vec<&[u8]> = value.split(|byte| *byte == b':').collect();
    if !(3..=4).contains(&parts.len()) {
        let text = "Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]";
        return Some(text.as_bytes().to_vec());
    }
    let named = [
        (1, "nStartTime"),
        (2, "nTimeout"),
        (3, "min_activation_height"),
    ];
    for (index, what) in named {
        let Some(part) = parts.get(index) else {
            continue;
        };
        if utf8(part).and_then(to_integral::<i64>).is_none() {
            return Some([b"Invalid ", what.as_bytes(), b" (", part, b")"].concat());
        }
    }
    let deployment = parts.first().copied().unwrap_or_default();
    (deployment != b"testdummy").then(|| [&b"Invalid deployment ("[..], deployment, b")"].concat())
}

/// `HandleDeploymentArgs` (`core:src/chainparams.cpp:26-87`): the checks Core makes of
/// `-testactivationheight` and `-vbparams` on every chain when it selects the chain's parameters, before
/// anything else of the start (`core:src/common/init.cpp:43`, `:116-117`). The error's text is Core's.
pub(crate) fn check_deployment_args(args: &ArgsManager) -> Result<(), ArgsError> {
    let heights = args.get_args("-testactivationheight")?;
    let vbparams = args.get_args("-vbparams")?;
    let errors = heights.iter().map(|value| activation_height_error(value));
    let errors = errors.chain(vbparams.iter().map(|value| vbparams_error(value)));
    errors
        .flatten()
        .next()
        .map_or(Ok(()), |text| Err(ArgsError::new(text)))
}

/// `-testactivationheight` (section 3.5): each value is `test_activation_height`, on regtest, which is
/// the only chain the node has it for (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:464-481`). Core's
/// checks: the form of each value on every chain ([`check_deployment_args`], which the start sequence has
/// made already), then mainnet (`core:src/init.cpp:1187-1190`).
fn testactivationheight(ctx: &Ctx<'_>) -> Out {
    let values = ctx.args.get_args("-testactivationheight")?;
    let mut out = Vec::new();
    for value in &values {
        if let Some(text) = activation_height_error(value) {
            return Err(Stop::Verdict(Verdict::Invalid(CoreStep::ChainParams, text)));
        }
        out.push(conf("test_activation_height", value.clone()));
    }
    if ctx.chain == ChainType::Main && ctx.args.is_arg_set("-testactivationheight") {
        return Err(invalid(
            CoreStep::Mainnet,
            &[b"The -testactivationheight option may not be used on mainnet."],
        ));
    }
    match values.first() {
        Some(first) if ctx.chain != ChainType::Regtest => {
            let reason = "the node changes activation heights on regtest only";
            Err(refuse("-testactivationheight", first, reason))
        }
        _ => Ok(out),
    }
}

/// `-signetchallenge` (section 3.5): `signet_challenge`, on signet, where Core reads it and the start
/// sequence has checked that it is one hex string (`core:src/chainparams.cpp:99-113`). On another chain
/// Core ignores it, and the node would refuse the key
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:928-934`).
fn signetchallenge(ctx: &Ctx<'_>) -> Out {
    if ctx.chain != ChainType::Signet {
        return Ok(Vec::new());
    }
    let values = ctx.args.get_args("-signetchallenge")?;
    Ok(values
        .into_iter()
        .take(1)
        .map(|challenge| conf("signet_challenge", challenge))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn money_is_parsed_as_core_parses_it() {
        // core:src/test/util_tests.cpp (util_ParseMoney), a selection.
        for (text, sat) in [
            ("0.00001", Some(1_000)),
            ("0.00000001", Some(1)),
            ("1", Some(100_000_000)),
            (" 1.5 ", Some(150_000_000)),
            (".5", Some(50_000_000)),
            ("1.", Some(100_000_000)),
            ("21000000", Some(2_100_000_000_000_000)),
            ("21000000.00000001", None),
            ("0.000000001", None),
            ("", None),
            (" ", None),
            ("-1", None),
            ("1e3", None),
            ("1 2", None),
            ("12345678901", None),
            (".", Some(0)),
        ] {
            assert_eq!(parse_money(text.as_bytes()), sat, "{text:?}");
        }
        assert_eq!(parse_money(b"1\x000"), None);
        assert_eq!(btc(1_000), "0.00001000");
        assert_eq!(btc(150_000_000), "1.50000000");
    }

    #[test]
    fn a_whole_double_prints_as_a_stream_prints_it() {
        for (value, text) in [
            (5.0, "5"),
            (-0.0, "-0"),
            (0.0, "0"),
            (999_999.0, "999999"),
            (1_000_000.0, "1e+06"),
            (1_234_567.0, "1.23457e+06"),
            (40_000_000_000.0, "4e+10"),
        ] {
            assert_eq!(stream_double(value), text);
        }
    }

    #[test]
    fn user_hex_and_quoting_follow_core() {
        assert_eq!(from_user_hex(b"0x1f"), Some(&b"1f"[..]));
        assert_eq!(from_user_hex(b""), Some(&b""[..]));
        assert_eq!(from_user_hex(&[b'a'; 64]), Some(&[b'a'; 64][..]));
        assert_eq!(from_user_hex(&[b'a'; 65]), None);
        assert_eq!(from_user_hex(b"0X1f"), None);
        assert_eq!(from_user_hex(b"xyz"), None);
        assert_eq!(quoted(br#"/a "b"\c"#), br#""/a \"b\"\\c""#);
    }

    #[test]
    fn deployment_values_are_checked_as_core_checks_them() {
        // core:src/chainparams.cpp:26-87; core:test/functional/feature_cltv.py:87 and the like.
        let text = |error: Option<Vec<u8>>| error.map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text(activation_height_error(b"segwit@0")), None);
        assert_eq!(text(activation_height_error(b"csv@2147483646")), None);
        for (value, what) in [
            ("segwit", "format"),
            ("segwit@", "height value"),
            ("segwit@+1", "height value"),
            ("segwit@2147483647", "height value"),
            ("taproot@1", "name"),
            ("@1", "name"),
        ] {
            assert_eq!(
                text(activation_height_error(value.as_bytes())).as_deref(),
                Some(
                    format!("Invalid {what} ({value}) for -testactivationheight=name@height.")
                        .as_str()
                )
            );
        }
        assert_eq!(text(vbparams_error(b"testdummy:0:9")), None);
        assert_eq!(text(vbparams_error(b"testdummy:-1:-1:0")), None);
        let malformed = "Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]";
        for (value, expected) in [
            ("testdummy:1", malformed),
            ("testdummy:1:2:3:4", malformed),
            ("testdummy:x:2", "Invalid nStartTime (x)"),
            ("testdummy:1::", "Invalid nTimeout ()"),
            ("testdummy:1:2:h", "Invalid min_activation_height (h)"),
            ("taproot:1:2", "Invalid deployment (taproot)"),
        ] {
            assert_eq!(
                text(vbparams_error(value.as_bytes())).as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn netmasks_and_bad_ports_follow_core() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(netmask_prefix(ip("1.2.3.0"), ip("255.255.255.0")), Some(24));
        assert_eq!(netmask_prefix(ip("1.2.3.0"), ip("0.0.0.0")), Some(0));
        assert_eq!(
            netmask_prefix(ip("1.2.3.0"), ip("255.255.255.255")),
            Some(32)
        );
        assert_eq!(netmask_prefix(ip("1.2.3.0"), ip("255.0.255.0")), None);
        assert_eq!(netmask_prefix(ip("1.2.3.0"), ip("ffff::")), None);
        assert_eq!(netmask_prefix(ip("fd00::"), ip("ffff:fff0::")), Some(28));
        assert_eq!(
            netmask_prefix(ip("fd00::"), ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            Some(128)
        );
        assert!(is_bad_port(1) && is_bad_port(6669) && is_bad_port(27017));
        assert!(!is_bad_port(0) && !is_bad_port(8333) && !is_bad_port(18444));
    }

    #[test]
    fn permissions_are_parsed_as_core_parses_them() {
        // core:src/test/netbase_tests.cpp (netpermissions_test), a selection.
        assert_eq!(parse_permissions("1.2.3.4", true), Ok((0, false)));
        assert_eq!(parse_permissions("@1.2.3.4", true), Ok((1, false)));
        assert_eq!(parse_permissions("noban,in,out@x", true), Ok((13, true)));
        assert_eq!(parse_permissions("all@x", false), Ok((4, true)));
        assert_eq!(parse_permissions("bloom,,relay@x", false), Ok((13, false)));
        let text = |result: Result<(usize, bool), Vec<u8>>| String::from_utf8(result.unwrap_err());
        assert_eq!(
            text(parse_permissions("bloom,oops@x", true)).as_deref(),
            Ok("Invalid P2P permission: 'oops'")
        );
        assert_eq!(
            text(parse_permissions("in,out@x", true)).as_deref(),
            Ok("Only direction was set, no permissions: 'in,out@x'")
        );
        assert_eq!(
            text(parse_permissions("noban,out@x", false)).as_deref(),
            Ok("whitebind may only be used for incoming connections (\"out\" was passed)")
        );
    }
}
