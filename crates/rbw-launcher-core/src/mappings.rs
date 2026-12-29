//! The mappings that are functions: one per `conversion = "fn"` row of `spec/07-options-overlay.toml`,
//! found by the mapping's id (`spec/07-launcher.md` sections 3.2 to 3.6; step S22 of `docs/m0-plan.md`).
//!
//! Each function does three things in this order: Core's own check of the value, with Core's text, where
//! Core checks it (LA-043; a [`Verdict::Invalid`]); the row's "mapped / refused" rule (LA-041, LA-042; a
//! [`Verdict::Refused`] that says what the node lacks); then the node's conf line or lines, in the form
//! the node's `apply_kv` reads (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`), or the call that the edge
//! makes in their place once the node serves ([`StartCall`], LA-057). They are pure
//! functions of the arguments, called at every start whether their option is set or not, after
//! parameter interaction (LA-026). They look outside in three places: `-asmap` reads its file, `-blocksdir` looks
//! whether it names the data directory, and `-i2psam` asks whether an address is one of this machine's.
//!
//! Options that act together share one reading: `-bind`, `-listen`, `-port` and `-whitebind` are the
//! node's listeners ([`net`]), and with `-maxconnections`, `-i2psam`, `-listenonion` and `-discover` they say who can
//! reach the node ([`Inbound`]); `-proxy` and `-onion` are its two SOCKS proxies ([`proxies`]), and with `-connect`,
//! `-onlynet`, `-i2psam` and `-cjdnsreachable` they say whom it can connect to ([`Reach`]). Each node key is written by
//! one function only, so that no line is written twice. Two keys can be there more than once, and each option has its
//! own lines: `listen` for `-bind` and `-listen`, and `seed_node` for `-seednode` and `-signetseednode`.
//!
//! An address is taken as Core takes one that it may not look up: `SplitHostPort` and then an IP literal
//! (`Lookup` with `fAllowLookup = false`, `core:src/netbase.cpp:191-214`). Literals are the ones Rust's
//! `IpAddr` parses; the other spellings `getaddrinfo` accepts (`127.1`, a scope id) are not taken.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::ffi::OsStrExt;

use rbw_args::{ArgsError, ArgsManager, ChainType};
use rbw_coreutil::{
    SafeChars, hex_str, sanitize_bytes, split_host_port_parts, to_integral, trim_bytes,
    try_parse_hex,
};

use crate::disk_space::MAIN_CHAIN;
use crate::disposition::{NodeConf, StartCall, Verdict};
use crate::node_conf::NODE_DATADIR_NAME;
use crate::node_options;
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
    /// Whether it is the conformance build that asks ([`conformance_listeners`]).
    pub conformance: bool,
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
        "blocksdir" => blocksdir,
        "prune" => prune,
        "blockfilterindex" => blockfilterindex,
        "addnode" => addnode,
        "asmap" => asmap,
        "bind" => bind,
        "connect" => connect,
        "discover" => discover,
        "dnsseed" => dnsseed,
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
        "seednode" => seednode,
        "torcontrol" => torcontrol,
        "whitebind" => whitebind,
        "whitelist" => whitelist,
        "test" => test,
        "limitclustercount" => limitclustercount,
        "limitclustersize" => limitclustersize,
        "mocktime" => mocktime,
        "maxtipage" => maxtipage,
        "uacomment" => uacomment,
        "dustrelayfee" => dustrelayfee,
        "minrelaytxfee" => minrelaytxfee,
        "blockmintxfee" => blockmintxfee,
        "blockversion" => blockversion,
        "testactivationheight" => testactivationheight,
        "signetchallenge" => signetchallenge,
        "signetseednode" => signetseednode,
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

/// `CNetAddr::IsRoutable` (`core:src/netaddress.cpp:468-471`) for an IP address: one that a peer elsewhere could reach.
/// An address of fc00::/8 is one of CJDNS with `-cjdnsreachable` (`cjdns`), and a private one without.
fn is_routable(ip: IpAddr, cjdns: bool) -> bool {
    let private = match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && b & 0xc0 == 64; // RFC 6598
            let benchmark = a == 198 && b & 0xfe == 18; // RFC 2544
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || (a == 0 || shared || benchmark)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let link_local = matches!(s, [0xfe80, 0, 0, 0, ..]);
            // RFC 4843 and RFC 7343
            let orchid = s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020);
            let unique_local = v6.is_unique_local() && !(cjdns && is_cjdns(ip));
            v6.is_loopback() || link_local || orchid || unique_local
        }
    };
    is_valid_ip(ip) && !private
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

/// Whether the chain is the public signet, the only one for which Core has values built in
/// (`core:src/kernel/chainparams.cpp:466-490`). An error here has ended the start before.
fn is_public_signet(args: &ArgsManager, chain: ChainType) -> bool {
    let custom = args.get_args("-signetchallenge");
    chain == ChainType::Signet && custom.is_ok_and(|challenge| challenge.is_empty())
}

/// Core's default for `-assumevalid`, the block up to which it checks no scripts
/// (`core:src/kernel/chainparams.cpp:142`, `:272`, `:379`, `:476`), and whether the node checks none up to the same
/// block by itself (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:627-687`). `None` where Core has no such block.
/// The node's can be another with each of its releases, so `probe:node-default-milestone` asks it.
fn assumed_valid(args: &ArgsManager, chain: ChainType) -> Option<(&'static str, bool)> {
    Some(match chain {
        ChainType::Main => (
            "00000000000000000000748969ec33043c0e52a763c6dd5193861f559f2c72e3",
            true,
        ),
        ChainType::Testnet => (
            "00000000b318a3703d14a844c55ef507f4c2fc8f8766e24271fd43c180c51637",
            true,
        ),
        ChainType::Testnet4 => (
            "0000000021df65b91665a342e26ceb05e54826ad7d8fcd40316230058fa3b865",
            false,
        ),
        ChainType::Signet if is_public_signet(args, chain) => (
            "00000002a5e0ba0498f1e9f4591af0b66b63c654665efe65206fd0ae7bbaf923",
            false,
        ),
        ChainType::Signet | ChainType::Regtest => return None,
    })
}

/// Whether the node checks the scripts of blocks for which Core has their validity built in (decision D12).
pub(crate) fn checks_more_scripts(args: &ArgsManager, chain: ChainType) -> bool {
    assumed_valid(args, chain).is_some_and(|(_, node_too)| !node_too)
}

/// Hex digits without the zeros before them.
fn significant(digits: &[u8]) -> &[u8] {
    let zeros = digits.iter().take_while(|digit| **digit == b'0').count();
    digits.get(zeros..).unwrap_or_default()
}

/// `-assumevalid` (section 3.2): `0` is `milestone=0`, the node's switch for full script checks. Core's own default
/// changes nothing, and is warned about where the node does not have it. Any other hash is refused, since the node's
/// explicit milestone is a height (`rbitcoin:crates/rbitcoin-node/src/config.rs:2015-2020`, `:787-801`). Core's check:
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
    let hash = significant(digits);
    if hash.is_empty() {
        return Ok(vec![conf("milestone", "0")]);
    }
    let default = assumed_valid(ctx.args, ctx.chain);
    match default.filter(|(core, _)| hash.eq_ignore_ascii_case(significant(core.as_bytes()))) {
        Some((_, true)) => Ok(Vec::new()),
        Some((_, false)) => {
            let text = "the node checks the scripts of every block on this chain";
            Ok(vec![warning("-assumevalid", &value, text)])
        }
        None => {
            let reason = "the node's milestone is a block height, not a block hash; only 0, which turns the skipping of script checks off, and Bitcoin Core's default for the chain can be given";
            Err(refuse("-assumevalid", &value, reason))
        }
    }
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

/// Core's default for `-minimumchainwork` on the public signet (`core:src/kernel/chainparams.cpp:475`).
const SIGNET_CHAIN_WORK: &str = "1090e9dc1520";

/// `-minimumchainwork` (section 3.2): `min_chain_work`, which reads the same hex number
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2246-2264`). Core's check:
/// `core:src/node/chainstatemanager_args.cpp:32-38`. The node has Core's defaults built in for every chain but the
/// public signet (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:688-704`), where it is written.
fn minimumchainwork(ctx: &Ctx<'_>) -> Out {
    let Some(value) = ctx.args.get_arg("-minimumchainwork")? else {
        let default = is_public_signet(ctx.args, ctx.chain);
        let line = default.then(|| conf("min_chain_work", SIGNET_CHAIN_WORK));
        return Ok(line.into_iter().collect());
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

/// `-blocksdir` (section 3.2): `datadir_cold`, a directory of the node's own in the blocks directory that Core would
/// use, so that one `-blocksdir` serves several chains and a real Core beside them. Of the node's files the large ones
/// that only grow are there (`rbitcoin:docs/operator/operations.md:354-371`); LA-055 is about changing it later. The
/// data directory itself is what is used without the option. A directory that does not exist is Core's error
/// (`core:src/init.cpp:998-1000`), which the start gives.
fn blocksdir(ctx: &Ctx<'_>) -> Out {
    let Some(blocks) = ctx.args.blocks_dir_elsewhere()? else {
        return Ok(Vec::new());
    };
    let moved = if ctx.args.get_int_arg_or("-prune", 0)? == 0 {
        MAIN_CHAIN.blocks
    } else {
        MAIN_CHAIN.pruned_blocks
    };
    let text = format!(
        "rbitcoin-node keeps a part of its block data there: on the main chain some {moved} GiB, while some {} GiB stay in the data directory. The next starts need -blocksdir too",
        MAIN_CHAIN.data
    );
    let directory = blocks.join(NODE_DATADIR_NAME);
    Ok(vec![
        conf("datadir_cold", directory.as_os_str().as_bytes()),
        warning("-blocksdir", &shown(ctx)?, &text),
    ])
}

/// `-prune` (section 3.2, decision D11): from 550 on it is `prune_seqsigwit=1`, with a warning that says what stays;
/// `1`, manual pruning, is refused. Core's checks: `core:src/init.cpp:1031-1039`,
/// `core:src/node/blockmanager_args.cpp:23-35`. A start without it after one with it is LA-055's.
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
    let text = format!(
        "the target size has no effect: rbitcoin-node drops the signatures of the blocks before its last 288 and nothing else, so that on the main chain some {} GiB stay. This data directory cannot be used without -prune again, and a wallet that has to read older blocks cannot follow the node",
        MAIN_CHAIN.data.saturating_add(MAIN_CHAIN.pruned_blocks)
    );
    Ok(vec![
        conf("prune_seqsigwit", "1"),
        warning("-prune", &value, &text),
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
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2060-2065`). Core's checks of the file: that it is there, and that it
/// is a map (`:1677-1682`; [`crate::asmap`]). The bare form asks for the embedded map, which the node has not.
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
    let what = if !path.exists() {
        "find"
    } else if !crate::asmap::is_usable(&path) {
        "parse"
    } else {
        return Ok(vec![conf("asmap", bytes)]);
    };
    let text = format!("Could not {what} asmap file ");
    Err(invalid(CoreStep::Asmap, &[text.as_bytes(), &quoted(bytes)]))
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
    raw: Vec<u8>,
    /// The permissions with their `@`, as given; empty for a bare address.
    permissions: String,
    addr: SocketAddr,
    /// Whether the permissions hold `noban` (`all` does).
    noban: bool,
    /// [`Permissions::idle`].
    idle: bool,
}

/// What a `-whitebind` or `-whitelist` value says before its address.
struct Permissions {
    /// Where the address starts in the value.
    address: usize,
    /// Whether `noban` is among them (`all` holds it).
    noban: bool,
    /// Whether the value names one that the node does not act on ([`IDLE`]).
    idle: bool,
    /// Whether they hold for connections that come in, and for those the node makes.
    inbound: bool,
    outbound: bool,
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

/// `TryParsePermissionFlags` (`core:src/net_permissions.cpp:26-88`). The error is Core's text.
fn parse_permissions(text: &str, allow_out: bool) -> Result<Permissions, Vec<u8>> {
    let mut found = Permissions {
        address: 0,
        noban: false,
        idle: false,
        inbound: false,
        outbound: false,
    };
    let Some(at) = text.find('@') else {
        found.inbound = true;
        return Ok(found);
    };
    let mut any = false;
    for permission in text.get(..at).unwrap_or_default().split(',') {
        match permission {
            "bloomfilter" | "bloom" | "mempool" => (any, found.idle) = (true, true),
            "forcerelay" | "download" | "relay" | "addr" => any = true,
            "noban" | "all" => (any, found.noban) = (true, true),
            "in" => found.inbound = true,
            "out" if allow_out => found.outbound = true,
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
    if !found.inbound && !found.outbound {
        // By default, whitelist only applies to incoming connections
        found.inbound = true;
    } else if !any {
        return Err(format!("Only direction was set, no permissions: '{text}'").into_bytes());
    }
    found.address = at + 1;
    Ok(found)
}

/// Said of a value that names one of the permissions which the node only lists: it treats each such message as a fault,
/// whoever sends it (`rbitcoin:crates/rbitcoin-net/src/peer.rs:4641-4644`, `:8891-8897`).
const IDLE: &str = "the permissions mempool and bloomfilter have no effect: the node ends the connection to any peer that asks for its mempool or sends it a bloom filter (BIP 35, BIP 37)";

/// One `-bind` value, whose port [`ports`] has checked: Core's lookup (`core:src/init.cpp:2225-2249`). `port` is the
/// port of a value that names none; an `=onion` bind gets the next one.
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
    let found =
        parse_permissions(text, false).map_err(|error| invalid(CoreStep::WhiteBind, &[&error]))?;
    let (permissions, address) = text.split_at_checked(found.address).unwrap_or(("", text));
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
        raw: raw.to_vec(),
        permissions: permissions.to_owned(),
        addr: SocketAddr::new(ip, port),
        noban: found.noban,
        idle: found.idle,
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
    /// Whether a plain listener is on another address than loopback.
    fn is_open_to_others(&self) -> bool {
        let plain = self.binds.iter().filter(|bind| !bind.onion);
        let plain = plain.map(|bind| bind.addr);
        let mut addrs = plain.chain(self.whitebinds.iter().map(|bind| bind.addr));
        (self.binds.is_empty() && self.whitebinds.is_empty())
            || addrs.any(|addr| !addr.ip().is_loopback())
    }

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

/// What becomes of peers from I2P.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FromI2p {
    /// None come: they are not asked for, or there is no listener or no slot for them. What is wrong with `-i2psam` is
    /// that option's to say.
    No,
    /// The router is on another machine, and there it would look for the node ([`i2pacceptincoming`]).
    OutOfReach,
    Yes,
}

/// Whether peers from I2P can come in, on a node that is open to any.
fn from_i2p(args: &ArgsManager) -> Result<FromI2p, ArgsError> {
    if !args.get_bool_arg_or("-i2pacceptincoming", true)? {
        return Ok(FromI2p::No);
    }
    match i2p_router(args) {
        Ok(Some(router)) if is_this_machine(router.ip()) => Ok(FromI2p::Yes),
        Ok(Some(_)) => Ok(FromI2p::OutOfReach),
        Ok(None) | Err(Stop::Verdict(_)) => Ok(FromI2p::No),
        Err(Stop::Args(error)) => Err(error),
    }
}

/// Whether an address is one of this machine's, as a socket finds out: no other can be bound.
pub(crate) fn is_this_machine(ip: IpAddr) -> bool {
    ip.is_loopback() || UdpSocket::bind((ip, 0)).is_ok()
}

/// The plain listener that the launcher adds before all others where the node needs one ([`Inbound::own_listener`]): on
/// loopback, at a port the kernel picks. The node then has the I2P router and Tor bring their peers to the port it got
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:919-958`).
pub(crate) const OWN_LISTENER: &str = "127.0.0.1:0";

/// Who can reach the node and where, read from the options that decide it together.
struct Inbound {
    net: Net,
    /// Whether anybody can: the node listens, and `-maxconnections` leaves a slot. If not, no listener is opened.
    open: bool,
    i2p: FromI2p,
    /// Whether the node makes an onion service ([`onion_service`]).
    onion_service: bool,
    /// `-discover`, once parameter interaction is applied.
    discover: bool,
    /// `-cjdnsreachable`.
    cjdns: bool,
    /// The networks `-onlynet` names, in lower case; none for all of them.
    nets: Vec<String>,
    /// The values of `-externalip`.
    named: Vec<Vec<u8>>,
    /// Whether it is the conformance build that asks: its `-whitebind` listeners are as given
    /// ([`conformance_listeners`]).
    conformance: bool,
}

impl Inbound {
    fn read(ctx: &Ctx<'_>) -> Result<Self, Stop> {
        let args = ctx.args;
        let net = net(ctx)?;
        let open = net.listening && inbound_slots(args).is_ok_and(|(_, inbound)| inbound > 0);
        let lower = |net: &Vec<u8>| String::from_utf8_lossy(net).to_ascii_lowercase();
        Ok(Self {
            net,
            open,
            i2p: if open { from_i2p(args)? } else { FromI2p::No },
            onion_service: onion_service(args)?,
            discover: args.get_bool_arg_or("-discover", true)?,
            cjdns: args.get_bool_arg_or("-cjdnsreachable", false)?,
            nets: args.get_args("-onlynet")?.iter().map(lower).collect(),
            named: args.get_args("-externalip")?,
            conformance: ctx.conformance,
        })
    }

    /// [`Inbound::read`] for an option that these only touch: `None` while nobody can come in, and where another option
    /// is wrong, which is that one's to say.
    fn of_an_open_node(ctx: &Ctx<'_>) -> Result<Option<Self>, ArgsError> {
        match Self::read(ctx) {
            Ok(inbound) => Ok(Some(inbound).filter(|inbound| inbound.open)),
            Err(Stop::Verdict(_)) => Ok(None),
            Err(Stop::Args(error)) => Err(error),
        }
    }

    /// The node's one `=onion` listener, which takes the peers that Tor brings: the `-bind` marked so, and without any
    /// `-bind` Core's default target, loopback on `-port` + 1 ([`listen`]).
    fn onion_target(&self) -> Option<SocketAddr> {
        if self.net.binds.is_empty() {
            let port = self.net.port.checked_add(1)?;
            return Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port));
        }
        let marked = self.net.binds.iter().find(|bind| bind.onion);
        marked.map(|bind| bind.addr)
    }

    /// Whether the node could take v1 connections at a `-whitebind`, by its address, a loopback or private one
    /// (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:320-341`), and by its port, which must not be that of the
    /// `=onion` listener (`rbitcoin:crates/rbitcoin-node/src/config.rs:967-1006`).
    fn may_take_v1(&self, bind: &WhiteBind) -> bool {
        let local = match bind.addr.ip() {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                v4.is_loopback() || v4.is_private() || (a == 100 && b & 0xc0 == 64)
            }
            // fd00::/8: the other half of the unique-local addresses is CJDNS.
            IpAddr::V6(v6) => v6.is_loopback() || v6.octets().starts_with(&[0xfd]),
        };
        let onion = self.onion_target().map(|onion| onion.port());
        !self.conformance && local && onion != Some(bind.addr.port())
    }

    /// The first plain listener that the options ask for, and whether it gives `noban`. It is never a `-whitebind` that
    /// takes v1 connections (`rbitcoin:crates/rbitcoin-node/src/config.rs:1926-1927`): the first that cannot is, or one
    /// before it that then may not, because it has the same port.
    fn first(&self) -> Option<(SocketAddr, bool)> {
        let (binds, whitebinds) = (&self.net.binds, &self.net.whitebinds);
        let any = (binds.is_empty() && whitebinds.is_empty())
            .then(|| SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), self.net.port));
        let bound = binds.iter().find(|bind| !bind.onion).map(|bind| bind.addr);
        let without_v1 = whitebinds.iter().find(|bind| !self.may_take_v1(bind));
        let port = without_v1.map(|bind| bind.addr.port());
        let mut white = whitebinds.iter();
        let white = white.find(|bind| Some(bind.addr.port()) == port);
        let white = white.map(|bind| (bind.addr, bind.noban));
        any.or(bound).map(|addr| (addr, false)).or(white)
    }

    /// Why the node gets a listener of the launcher's before all others ([`OWN_LISTENER`]), if it does.
    ///
    /// The I2P router brings its peers to 127.0.0.1 at the port of the node's first plain listener, and so does Tor
    /// where no listener is marked `=onion`. Without one of its own for them that would be a listener somebody asked
    /// for with another purpose: it can be on another address, where they do not get through, or a `-whitebind`, whose
    /// permissions they would get. In Core they come in without one, or at the one onion target, and have no
    /// permissions (`core:src/net.cpp:3312`, `:1795-1799`).
    ///
    /// The first listener matters in two more ways. A node without a plain one is Tor's alone, or has one that nobody
    /// asked for (`rbitcoin:crates/rbitcoin-node/src/config.rs:199-219`), and then it announces no IP address of
    /// `-externalip` (`rbitcoin:crates/rbitcoin-node/src/run.rs:829-830`); a `-whitebind` that takes v1 connections
    /// does not count. And the node announces the address of the first one if that is of CJDNS
    /// (`rbitcoin:crates/rbitcoin-node/src/run.rs:834-838`, `:3999-4015`), also where Core does not
    /// ([`Inbound::announces`]); the key that `-discover=0` writes keeps it from that, where it is written
    /// ([`discover`]).
    fn own_listener(&self) -> Option<&'static str> {
        if !self.open {
            return None;
        }
        let forwarded = self.onion_service && self.onion_target().is_none();
        let first = self.first();
        let names_ip = self.named.iter().any(|raw| named_ip(raw).is_some());
        let unwanted = |(addr, noban): (SocketAddr, bool)| {
            let ip = addr.ip();
            self.cjdns && is_cjdns(ip) && !self.announces(ip, noban) && !self.names(ip)
        };
        Some(if self.i2p == FromI2p::Yes || forwarded {
            "for the peers that the I2P router or Tor brings"
        } else if first.is_none() && !self.net.whitebinds.is_empty() {
            "because the node needs one beside those of -whitebind that take v1 connections"
        } else if first.is_none() && names_ip {
            "because without one beside that for Tor it announces no address of -externalip"
        } else if first.is_some_and(unwanted) && (self.discover || !self.named.is_empty()) {
            "so that the node does not announce the CJDNS address that it listens on"
        } else {
            return None;
        })
    }

    /// Whether the node is told to take v1 connections at a `-whitebind`, beside those of v2: where it can. Its port
    /// must not be that of the first plain listener either.
    fn takes_v1(&self, bind: &WhiteBind) -> bool {
        let first = self.first().filter(|_| self.own_listener().is_none());
        self.may_take_v1(bind) && first.is_none_or(|(addr, _)| addr.port() != bind.addr.port())
    }

    /// Whether the node takes a connection from this machine for one that Tor or the I2P router makes for a peer
    /// (`rbitcoin:crates/rbitcoin-node/src/config.rs:171-174`, `rbitcoin:crates/rbitcoin-net/src/peers.rs:2598-2617`).
    fn loopback_is_forwarded(&self) -> bool {
        let onion = self.onion_service || self.named.iter().any(|raw| is_onion(raw));
        self.i2p == FromI2p::Yes || (onion && self.onion_target().is_none())
    }

    /// Whether Core announces an address that it listens on, for a `-bind` that is not `=onion` or a `-whitebind`, and
    /// whether that one gives `noban` (`core:src/net.cpp:3532-3534`, `:277-289`): one that others can reach, of a
    /// network that `-onlynet` leaves.
    fn announces(&self, ip: IpAddr, noban: bool) -> bool {
        let net = match ip {
            _ if self.cjdns && is_cjdns(ip) => "cjdns",
            IpAddr::V4(_) => "ipv4",
            IpAddr::V6(_) => "ipv6",
        };
        self.discover && !noban && is_routable(ip, self.cjdns) && self.reaches(net)
    }

    /// Whether `-externalip` names an IP address.
    fn names(&self, ip: IpAddr) -> bool {
        self.named.iter().any(|raw| named_ip(raw) == Some(ip))
    }

    /// Whether `-onlynet` leaves a network.
    fn reaches(&self, net: &str) -> bool {
        self.nets.is_empty() || self.nets.iter().any(|named| named == net)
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
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1524`). The node takes one `=onion` listener, with a specific
/// address (`rbitcoin:crates/rbitcoin-node/src/config.rs:848-864`); in the conformance build every later one on a
/// specific address is a plain listener ([`conformance_listeners`]). Core warns about a plain `-bind` on a bad port
/// (`core:src/init.cpp:2230-2234`).
///
/// The node's first `listen` line counts, and this row's come first, so the one of the launcher's own is written here,
/// with or without a `-bind` ([`Inbound::own_listener`]).
fn bind(ctx: &Ctx<'_>) -> Out {
    let inbound = Inbound::read(ctx)?;
    let mut out = Vec::new();
    if let Some(reason) = inbound.own_listener() {
        out.push(conf("listen", OWN_LISTENER));
        let text = format!(
            "The node also listens on 127.0.0.1, at a port that the system picks, {reason}."
        );
        out.push(Verdict::Note(text.into_bytes()));
    }
    let mut onion_seen = false;
    for bind in &inbound.net.binds {
        if !bind.onion && is_bad_port(bind.addr.port()) {
            out.push(bad_port_warning(CoreStep::Bind, "-bind", bind.addr.port()));
        }
        if !inbound.open {
            continue; // `listen=0`, from [`listen`]
        }
        if bind.addr.port() == 0 {
            return Err(refuse(
                "-bind",
                &bind.raw,
                "the node needs a port other than 0",
            ));
        }
        let specific = !bind.addr.ip().is_unspecified();
        let plain = bind.onion && onion_seen && specific && ctx.conformance;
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

/// `-bind` and `-whitebind` as the conformance build maps them (`conformance/conformance-mode.toml`), where they differ
/// from the product's; `None` for the row of any other option. The verdicts are in
/// [`evaluate_option`](crate::evaluate_option)'s form.
///
/// * CM-026: an `=onion` value of `-bind` after the first, on a specific address, is a plain listener of the node,
///   which the product refuses. rbitcoin's own adapter makes every onion bind a plain listener
///   (`rbitcoin:scripts/core-functional/bitcoind:420-434`); here the first stays the node's `=onion` listener.
/// * CM-032: a `-whitebind` has the permissions it names and no other.
pub fn conformance_listeners(
    row: &'static OptionRow,
    args: &ArgsManager,
    chain: ChainType,
) -> Option<Result<Vec<Verdict>, ArgsError>> {
    if !matches!(row.name, "-bind" | "-whitebind") {
        return None;
    }
    let ctx = Ctx {
        args,
        chain,
        row,
        conformance: true,
    };
    run(row.mapping?.id, &ctx)
}

/// `-listen` (section 3.3, decision D12): `0` is `listen=0`, and so is a node without a slot for a peer that comes in
/// ([`maxconnections`]), where Core takes each connection and closes it (`core:src/net.cpp:1842-1849`). `1` with no
/// `-bind` and no `-whitebind` is Core's bind on any address, `[::]` and `0.0.0.0` on `-port`
/// (`core:src/init.cpp:2258-2260`, `core:src/net.cpp:3556-3569`), where the node's own default is loopback
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:201-211`). With binds the lines are theirs. Without `-bind`,
/// whatever `-listenonion` says, Core also binds its default onion service target, loopback on `-port` + 1, as
/// an onion bind (`core:src/init.cpp:2215`, `:2270-2278`, `core:src/torcontrol.cpp:732-737`), which a Tor hidden
/// service set up for Core forwards to: the node's one `=onion` listener. On port 65535 Core's target wraps
/// to port 0, a port the kernel picks, which no one can forward to; the node takes no port 0 there
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:848-852`), and the line is left out. Core's check for an
/// address bound twice comes first (`core:src/init.cpp:2365-2370`).
fn listen(ctx: &Ctx<'_>) -> Out {
    let inbound = Inbound::read(ctx)?;
    let net = &inbound.net;
    if let Some(addr) = net.conflict() {
        let text = format!(
            "Duplicate binding configuration for address {addr}. Please check your -bind, -bind=...=onion and -whitebind settings."
        );
        return Err(invalid(CoreStep::BindingConflict, &[text.as_bytes()]));
    }
    if !inbound.open {
        return Ok(vec![conf("listen", "0")]);
    }
    let mut out = Vec::new();
    if net.binds.is_empty() && net.whitebinds.is_empty() {
        out.push(conf("listen", format!("[::]:{}", net.port)));
        out.push(conf("listen", format!("0.0.0.0:{}", net.port)));
    }
    if let Some(target) = inbound.onion_target().filter(|_| net.binds.is_empty()) {
        out.push(conf("listen", format!("{target}=onion")));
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
///
/// A listener of Core's takes v1 connections and those of v2 (BIP 324; `core:src/net.cpp:1854-1857`), one of the node's
/// v2 alone, but for one with the node's own permission `v1` (`rbitcoin:crates/rbitcoin-net/src/v1.rs:210-238`). It is
/// written wherever the node takes it ([`Inbound::takes_v1`]): a wallet or an indexer that is to have these permissions
/// can be one that knows v1 only. A user cannot name it, as in Core.
fn whitebind(ctx: &Ctx<'_>) -> Out {
    let inbound = Inbound::read(ctx)?;
    let mut out = Vec::new();
    for bind in inbound.net.whitebinds.iter().filter(|_| inbound.open) {
        let v1 = inbound.takes_v1(bind);
        let permissions = if v1 {
            with_v1(&bind.permissions, ctx.args)?
        } else {
            bind.permissions.clone()
        };
        let value = format!("{permissions}{}", bind.addr);
        out.push(conf("net_permission_bind", value));
        if !v1 && !ctx.conformance {
            let text = "this listener takes v2 connections only (BIP 324), so a program that knows only v1 cannot use it; on a loopback or private address, at a port that no -bind has, it takes both";
            out.push(warning("-whitebind", &bind.raw, text));
        }
        if bind.idle {
            out.push(warning("-whitebind", &bind.raw, IDLE));
        }
    }
    Ok(out)
}

/// The permissions of a `-whitebind`, as given, with the node's `v1` before them. A bare address then is one that names
/// its permissions, so those that the bare form stands for are named (`core:src/net.cpp:586-592`,
/// `rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:156-179`).
fn with_v1(permissions: &str, args: &ArgsManager) -> Result<String, ArgsError> {
    if !permissions.is_empty() {
        return Ok(format!("v1,{permissions}"));
    }
    let mut names = String::from("v1,noban,mempool");
    if args.get_bool_arg_or("-whitelistrelay", true)? {
        names.push_str(",relay");
    }
    if args.get_bool_arg_or("-whitelistforcerelay", false)? {
        names.push_str(",forcerelay");
    }
    names.push('@');
    Ok(names)
}

/// Whether the node counts a network among those that hold an address which Tor and the I2P router connect from
/// (`rbitcoin:crates/rbitcoin-net/src/peers.rs:2598-2617`).
fn covers_loopback(ip: IpAddr, prefix: u8) -> bool {
    let same = |a: u128, b: u128, width: u32| {
        let rest = width.saturating_sub(u32::from(prefix));
        (a ^ b).checked_shr(rest).unwrap_or(0) == 0
    };
    match ip {
        IpAddr::V4(v4) => {
            let own = u128::from(u32::from(Ipv4Addr::LOCALHOST));
            v4.is_loopback() || same(u128::from(u32::from(v4)), own, 32)
        }
        IpAddr::V6(v6) => same(u128::from(v6), u128::from(Ipv6Addr::LOCALHOST), 128),
    }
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
///
/// Three things the node does otherwise get a warning: a permission it does not act on ([`IDLE`]); a rule for
/// connections it makes, which Core applies to those that somebody named (`core:src/net.cpp:517-519`) and the node to
/// all (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:380-392`); and a rule for this machine where the node
/// takes a connection from it for one of Tor's or of the I2P router's ([`Inbound::loopback_is_forwarded`]).
fn whitelist(ctx: &Ctx<'_>) -> Out {
    let forwarded =
        Inbound::of_an_open_node(ctx)?.is_some_and(|inbound| inbound.loopback_is_forwarded());
    let mut out = Vec::new();
    for raw in ctx.args.get_args("-whitelist")? {
        let bad_mask = |net: &[u8]| {
            invalid(
                CoreStep::Whitelist,
                &[b"Invalid netmask specified in -whitelist: '", net, b"'"],
            )
        };
        let text = utf8(&raw).ok_or_else(|| bad_mask(&raw))?;
        let found = parse_permissions(text, true)
            .map_err(|error| invalid(CoreStep::Whitelist, &[&error]))?;
        let (permissions, subnet) = text.split_at_checked(found.address).unwrap_or(("", text));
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
        if found.idle {
            out.push(warning("-whitelist", &raw, IDLE));
        }
        if found.outbound {
            let text = "the node gives these permissions to every peer of the network that it connects to, where Bitcoin Core gives them only to those that -connect, -addnode or the addnode RPC names";
            out.push(warning("-whitelist", &raw, text));
        }
        if found.inbound && forwarded && covers_loopback(ip, prefix) {
            let text = "a connection from this machine does not get these permissions, because the peers that the I2P router or Tor brings come from here too; a -whitebind at a port of its own gives them";
            out.push(warning("-whitelist", &raw, text));
        }
    }
    Ok(out)
}

/// A peer to connect to, as `-addnode`, `-connect` or `-seednode` names it.
struct Peer {
    /// Its network, as [`network_of`] has it.
    net: &'static str,
    /// What the node's conf file is given: an address with its port, or a name.
    value: String,
    /// What the node's `addnode` call is given: the text of the option.
    named: String,
}

/// The network of an address, as the node sorts it (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:449-457`, `:506-542`)
/// and by the name that `-onlynet` has for it; `name` for what can only be the name of a host.
fn network_of(host: &str) -> &'static str {
    let ends = |suffix: &str| {
        let at = host.len().checked_sub(suffix.len()).filter(|at| *at > 0);
        at.and_then(|at| host.get(at..))
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
    };
    match ip_literal(host) {
        Some(ip) if is_cjdns(ip) => "cjdns",
        Some(IpAddr::V4(_)) => "ipv4",
        Some(IpAddr::V6(_)) => "ipv6",
        None if ends(".onion") => "onion",
        None if ends(".b32.i2p") => "i2p",
        None => "name",
    }
}

/// [`network_of`] for a value of `-connect`.
fn network_of_peer(raw: &[u8]) -> &'static str {
    network_of(&split_host_port_parts(utf8(raw).unwrap_or_default()).host)
}

/// Whether `host` is an onion or I2P address of the form that the node can read: 56 or 52 characters of base32 before
/// the suffix (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:565-596`, `:631-645`). The checksum in an onion address is
/// the node's to check.
fn is_overlay_address(host: &str, net: &str) -> bool {
    let (length, suffix) = match net {
        "onion" => (56, ".onion"),
        _ => (52, ".b32.i2p"),
    };
    let name = host.as_bytes().get(..length).unwrap_or_default();
    let base32 = |byte: &u8| byte.is_ascii_alphabetic() || matches!(byte, b'2'..=b'7');
    host.len() == length + suffix.len() && name.iter().all(base32)
}

/// Reads one value of `option`, `-addnode`, `-connect` or `-seednode`, for the node.
///
/// Core gives an address without a port the chain's default port, and one of I2P port 0 (`core:src/net.cpp:3509-3517`).
/// The node takes an address without a port in its conf file for the name of a host, which it then has looked up
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:2274-2299`), so the port is always written there. An onion or I2P
/// address that is none ends the node's start with a line in its own log, and is refused here.
///
/// Its `addnode` call adds the port by itself (`rbitcoin:crates/rbitcoin-net/src/peers.rs:5009-5027`), and gets the
/// text as it is: `addnode` with `remove` has to give the same text again, there as in Core
/// (`rbitcoin:crates/rbitcoin-net/src/peers.rs:4211-4219`, `core:src/net.cpp:3862-3872`). It gets the other form where
/// it reads something else than Core does: in brackets around what is no IPv6 address, and in an IPv4 address written
/// as one of IPv6.
fn peer(option: &str, raw: &[u8], chain: ChainType) -> Result<Peer, Stop> {
    let bad = |reason: &str| Err(refuse(option, raw, reason));
    const NOTHING: &str = "it is neither an address nor a host name";
    let Some(text) = utf8(raw) else {
        return bad(NOTHING);
    };
    let parts = split_host_port_parts(text);
    let host = &parts.host;
    let net = network_of(host);
    let port = parts.port.unwrap_or(match net {
        "i2p" => 0,
        _ => default_port(chain),
    });
    if port == 0 && net != "i2p" {
        return bad("the node needs a port other than 0");
    }
    let ip = ip_literal(host);
    let value = match (net, ip) {
        (_, Some(ip)) if !is_valid_ip(ip) => {
            return bad("the address is not one a connection can be made to");
        }
        (_, Some(ip)) => SocketAddr::new(ip, port).to_string(),
        ("onion" | "i2p", _) if !is_overlay_address(host, net) => {
            return bad("it is not a complete onion or I2P address");
        }
        ("onion" | "i2p", _) => format!("{host}:{port}"),
        _ if !could_be_host_name(host) => return bad(NOTHING),
        _ => match parts.port {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        },
    };
    let v6 = ip.is_some_and(|ip| ip.is_ipv6());
    let read_alike = host.parse().ok() == ip && (v6 || !text.starts_with('['));
    let named = if read_alike { text } else { &value }.to_owned();
    Ok(Peer { net, value, named })
}

/// Which networks the node can connect to while it catches up with the chain. It does that at every start, and for as
/// long as it finds nobody to connect to (`rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:297-312`,
/// `rbitcoin:crates/rbitcoin-ibd/src/ibd/mod.rs:715-733`, `rbitcoin:crates/rbitcoin-net/src/seeds.rs:534-549`).
struct Reach {
    /// Whether the node has a proxy for every network.
    proxy: bool,
    /// Whether it has one for onion addresses.
    onion: bool,
    i2p: bool,
    cjdns: bool,
    /// The networks `-onlynet` names, in lower case; none for all of them.
    nets: Vec<String>,
}

impl Reach {
    /// `None` where one of the options that decide it is wrong, which is that one's to say.
    fn read(args: &ArgsManager) -> Result<Option<Self>, ArgsError> {
        let read = || -> Result<Self, Stop> {
            let found = proxies(args)?;
            let lower = |net: &Vec<u8>| String::from_utf8_lossy(net).to_ascii_lowercase();
            Ok(Self {
                proxy: found.clearnet(&args.get_arg_or("-proxy", "")?)?.is_some(),
                onion: found.onion.is_some(),
                i2p: i2p_router(args)?.is_some(),
                cjdns: args.get_bool_arg_or("-cjdnsreachable", false)?,
                nets: args.get_args("-onlynet")?.iter().map(lower).collect(),
            })
        };
        match read() {
            Ok(reach) => Ok(Some(reach)),
            Err(Stop::Verdict(_)) => Ok(None),
            Err(Stop::Args(error)) => Err(error),
        }
    }

    /// Why the node can never connect to an address of the network `net`, if it cannot
    /// (`rbitcoin:crates/rbitcoin-net/src/socks.rs:286-307`).
    fn no_way(&self, net: &str) -> Option<&'static str> {
        match net {
            "onion" if !self.onion => {
                Some("the node reaches onion addresses only through -proxy or -onion")
            }
            "i2p" if !self.i2p => Some("the node reaches I2P addresses only with -i2psam"),
            _ => None,
        }
    }

    /// Why the node does not connect to an address of the network `net` while it catches up with the chain, if it does
    /// not.
    fn problem(&self, net: &str) -> Option<&'static str> {
        let left = |net: &str| self.nets.is_empty() || self.nets.iter().any(|named| named == net);
        let catching_up = match net {
            "cjdns" if !self.cjdns => Some(CJDNS_UNREACHABLE),
            "name" if self.proxy => Some(
                "behind -proxy the node connects to a peer by its name only once it has caught up with the chain, and for that it needs another peer; give the peer's address",
            ),
            "name" if left("ipv4") || left("ipv6") => None,
            net if left(net) => None,
            _ => Some(
                "-onlynet leaves out the network of this peer, and the node, unlike Bitcoin Core, then does not connect to it to catch up with the chain",
            ),
        };
        self.no_way(net).or(catching_up)
    }
}

const CJDNS_UNREACHABLE: &str = "the node takes an address of fc00::/8 for one of CJDNS, and connects to it only with -cjdnsreachable=1";

/// Whether the node is to connect to any onion address: to one that `-connect` names, or without `-connect` to any,
/// where `-onlynet` leaves them. A `-connect` that names nobody is one of the conformance build's (CM-010).
fn dials_onion(args: &ArgsManager) -> Result<bool, ArgsError> {
    let nets = args.get_args("-onlynet")?;
    let left = nets.is_empty() || nets.iter().any(|net| net.eq_ignore_ascii_case(b"onion"));
    let named = args.get_args("-connect")?;
    let mut named = named.iter().filter(|peer| *peer != b"0").peekable();
    let wanted = named.peek().is_none() || named.any(|peer| network_of_peer(peer) == "onion");
    Ok(left && wanted)
}

/// `-connect` (section 3.3, decision D21): each value is a `connect` line, exclusive on the node as in Core
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:1884-1890`), once the node's address book is out of its way (LA-052).
/// `-noconnect` and `-connect=0`, Core's "connect to nobody" (`core:src/init.cpp:2330-2338`), are refused: the node has
/// no such switch and would dial the peers of its peers file. A `0` beside other values names nobody.
///
/// The node first catches up with the chain, and there it cannot connect to every peer that Core can ([`Reach`]). With
/// none that it can connect to, it would wait for ever, so that is refused; one such beside others is a warning.
fn connect(ctx: &Ctx<'_>) -> Out {
    let values = ctx.args.get_args("-connect")?;
    let nobody = !values.is_empty() && values.iter().all(|value| value == b"0");
    if ctx.args.is_arg_negated("-connect") || nobody {
        let reason = "the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file";
        return Err(refuse("-connect", b"0", reason));
    }
    let reach = Reach::read(ctx.args)?;
    let mut out = Vec::new();
    let mut unreachable = Vec::new();
    for raw in values.iter().filter(|value| *value != b"0") {
        let peer = peer("-connect", raw, ctx.chain)?;
        out.push(conf("connect", peer.value));
        let problem = reach.as_ref().and_then(|reach| reach.problem(peer.net));
        if problem == Some(CJDNS_UNREACHABLE) {
            // The node does not start with one (`rbitcoin:crates/rbitcoin-node/src/config.rs:1160-1170`).
            return Err(refuse("-connect", raw, CJDNS_UNREACHABLE));
        }
        unreachable.extend(problem.map(|problem| (raw, problem)));
    }
    if unreachable.len() == out.len()
        && let Some((raw, problem)) = unreachable.first()
    {
        return Err(refuse("-connect", raw, problem));
    }
    let warnings = unreachable.into_iter();
    out.extend(warnings.map(|(raw, problem)| warning("-connect", raw, problem)));
    Ok(out)
}

/// `-addnode` (section 3.3): a peer that the node is to keep a connection to beside its others, and with `-connect`
/// too. Its conf file has no key for one, so the edge asks for it once the node serves ([`StartCall`], LA-057). Such a
/// peer is not one of those that `-onlynet` is about, in the node as in Core.
///
/// Core drops an empty value with this warning (`core:src/init.cpp:2196-2204`).
fn addnode(ctx: &Ctx<'_>) -> Out {
    let reach = Reach::read(ctx.args)?;
    let mut out = Vec::new();
    for raw in &ctx.args.get_args("-addnode")? {
        if trim_bytes(raw).is_empty() {
            out.push(Verdict::Warning(b"Ignoring empty -addnode value".to_vec()));
            continue;
        }
        let peer = peer("-addnode", raw, ctx.chain)?;
        out.push(Verdict::StartCall(StartCall::AddNode(peer.named)));
        let problem = reach.as_ref().and_then(|reach| reach.no_way(peer.net));
        out.extend(problem.map(|problem| warning("-addnode", raw, problem)));
    }
    Ok(out)
}

/// Whether `-connect` is given, in any form: the node, as Core, then looks for no other peers.
fn is_pinned(args: &ArgsManager) -> Result<bool, ArgsError> {
    Ok(args.is_arg_negated("-connect") || !args.get_args("-connect")?.is_empty())
}

/// The lines for the values of `option`, `-seednode` or `-signetseednode`: each is `seed_node`, an address with its
/// port (`rbitcoin:crates/rbitcoin-node/src/run.rs:4017-4030`). Core looks a name up; the node would pass over it with
/// a line in its own log, so it is refused.
fn seed_nodes(ctx: &Ctx<'_>, option: &str) -> Out {
    let reach = Reach::read(ctx.args)?;
    let mut out = Vec::new();
    for raw in &ctx.args.get_args(option)? {
        let peer = peer(option, raw, ctx.chain)?;
        if peer.net == "name" {
            let reason = "the node takes an IP address, an onion address or an I2P address here, not a host name";
            return Err(refuse(option, raw, reason));
        }
        out.push(conf("seed_node", peer.value));
        let problem = reach.as_ref().and_then(|reach| reach.no_way(peer.net));
        out.extend(problem.map(|problem| warning(option, raw, problem)));
    }
    Ok(out)
}

/// `-seednode` (section 3.3): [`seed_nodes`]. With `-connect` Core ignores the option, and says so where that names
/// somebody (`core:src/init.cpp:2328-2341`).
fn seednode(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    if is_pinned(args)? {
        let pinned = args.get_args("-connect")?;
        let somebody = pinned.len() > 1 || pinned.iter().any(|peer| peer != b"0");
        let line = b"-seednode is ignored when -connect is used".to_vec();
        let said = somebody && !args.get_args("-seednode")?.is_empty();
        return Ok(said.then_some(Verdict::Note(line)).into_iter().collect());
    }
    seed_nodes(ctx, "-seednode")
}

/// `-signetseednode` (section 3.5): on signet, whom Core asks in the place of its own DNS seeds
/// (`core:src/chainparams.cpp:99-103`, `core:src/kernel/chainparams.cpp:499-501`), and so not with `-dnsseed=0`. It
/// looks up `x9.` and the value, which finds nothing for an address, and then connects to it to ask it for others
/// (`core:src/net.cpp:2408-2435`), as it does with a `-seednode`: these are [`seed_nodes`] too. [`dnsseed`] turns the
/// node's own seeds off.
fn signetseednode(ctx: &Ctx<'_>) -> Out {
    let asked = ctx.args.get_bool_arg_or("-dnsseed", true)? && !is_pinned(ctx.args)?;
    if ctx.chain != ChainType::Signet || !asked {
        return Ok(Vec::new());
    }
    seed_nodes(ctx, "-signetseednode")
}

/// The first value of `-signetseednode`, where it is given in the place of the seeds that the node has built in: those
/// of the public signet (`rbitcoin:crates/rbitcoin-node/src/run.rs:2097-2102`).
fn instead_of_seeds(args: &ArgsManager, chain: ChainType) -> Option<Vec<u8>> {
    let given = args.get_args("-signetseednode").unwrap_or_default();
    let first = given.into_iter().next();
    first.filter(|_| is_public_signet(args, chain))
}

/// Whether the node uses the seeds it has built in, the DNS seeds and the fixed ones: it has one switch for both.
pub(crate) fn has_seeds(args: &ArgsManager, chain: ChainType) -> Result<bool, ArgsError> {
    Ok(args.get_bool_arg_or("-dnsseed", true)? && instead_of_seeds(args, chain).is_none())
}

/// `-dnsseed` (section 3.3): off, it is `no_seeds=1`, the node's one switch for its DNS seeds and its fixed ones
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:2078-2116`), and the warning says that the fixed ones, which Core has
/// `-fixedseeds` for, are off too.
///
/// It is off by itself where `-onlynet` leaves neither IPv4 nor IPv6 (`core:src/init.cpp:865-874`). There Core finds
/// its first peers among the fixed seeds, and so does the node, which asks no DNS seed then. The line would leave it
/// nobody to connect to, so it is written there for `-fixedseeds=0` alone. With `-connect` neither is used.
///
/// It is written for `-signetseednode` too, which names others in the place of Core's DNS seeds.
fn dnsseed(ctx: &Ctx<'_>) -> Out {
    const BOTH: &str = "the node's fixed seeds are off too, because it has one switch for both";
    let args = ctx.args;
    let pinned = is_pinned(args)?;
    let fixed = args.get_bool_arg_or("-fixedseeds", true)?;
    if args.get_bool_arg_or("-dnsseed", true)? {
        if let Some(first) = instead_of_seeds(args, ctx.chain).filter(|_| !pinned) {
            let mut out = vec![conf("no_seeds", "1")];
            out.extend(fixed.then(|| warning("-signetseednode", &first, BOTH)));
            return Ok(out);
        }
        let ignored = pinned && args.is_arg_set("-dnsseed") && args.is_arg_set("-proxy");
        // core:src/init.cpp:2343-2345
        let line = b"-dnsseed is ignored when -connect is used and -proxy is specified".to_vec();
        return Ok(ignored.then_some(Verdict::Note(line)).into_iter().collect());
    }
    let nets = args.get_args("-onlynet")?;
    let clearnet =
        |net: &Vec<u8>| net.eq_ignore_ascii_case(b"ipv4") || net.eq_ignore_ascii_case(b"ipv6");
    if !(pinned || nets.is_empty() || nets.iter().any(clearnet)) && fixed {
        return Ok(Vec::new());
    }
    let mut out = vec![conf("no_seeds", "1")];
    if fixed && !pinned {
        out.push(warning("-dnsseed", b"0", BOTH));
    }
    Ok(out)
}

/// Whether an address names an onion service, as [`externalip`] reads it.
fn is_onion(raw: &[u8]) -> bool {
    utf8(raw).is_some_and(|text| split_host_port_parts(text).host.ends_with(".onion"))
}

/// The IP address that a value of `-externalip` names, if it is one.
fn named_ip(raw: &[u8]) -> Option<IpAddr> {
    ip_literal(&split_host_port_parts(utf8(raw)?).host)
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
        let clearnet = |peer: &Vec<u8>| {
            peer != b"0" && matches!(network_of_peer(peer), "ipv4" | "ipv6" | "name")
        };
        return Ok(named.iter().any(clearnet));
    }
    let nets = args.get_args("-onlynet")?;
    let clearnet =
        |net: &Vec<u8>| net.eq_ignore_ascii_case(b"ipv4") || net.eq_ignore_ascii_case(b"ipv6");
    Ok(nets.is_empty() || nets.iter().any(clearnet))
}

/// `-discover` (section 3.3). Core finds the addresses to announce in three places: the interfaces of the machine, when
/// it listens on any address (`core:src/init.cpp:2289-2314`); the addresses it listens on, which are [`externalip`]'s
/// to write; and what its peers say they see it at (`core:src/net.cpp:234-267`). The node can do the last with
/// `discover_from_peers`: each peer of IPv4 or IPv6 that it connected to is told the address which that peer reported,
/// at the port of the node's first listener, while no such address is named
/// (`rbitcoin:crates/rbitcoin-node/src/run.rs:3988-3994`). So the key is written where that listener is one that others
/// reach, at the port Core would announce, and a line in `debug.log` says so where it is not.
///
/// With `no_discover` the node announces no address of `external_ip` and none it listens on
/// (`rbitcoin:crates/rbitcoin-net/src/peers.rs:2777-2786`, `:2998-3018`); its onion service and its I2P address it
/// announces all the same (`:2809-2811`, `:2832-2835`), as Core does. Core's `-discover=0`, which `-externalip` sets,
/// leaves an address the user has named alone (`core:src/net.cpp:285`), so the key is not written beside one. But it
/// is, `-discover=1` or not, where the node would tell a named onion address to peers that Core keeps it from
/// ([`dials_clearnet_through_proxy`]). A node that nobody can connect to announces nothing, and there the key stays.
fn discover(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let on = args.get_bool_arg_or("-discover", true)?;
    let key = || conf("no_discover", "1");
    let Some(inbound) = Inbound::of_an_open_node(ctx)? else {
        return Ok(if on { Vec::new() } else { vec![key()] });
    };
    let proxied = dials_clearnet_through_proxy(args)?;
    if let Some(onion) = inbound.named.iter().find(|raw| is_onion(raw))
        && proxied
    {
        let text = "no address is announced, because the node would also tell this one to the IPv4 and IPv6 peers it reaches through -proxy, which could then link those connections to it; with -onlynet=onion it is announced, to onion peers only";
        return Ok(vec![key(), warning("-externalip", onion, text)]);
    }
    if !on {
        let named = !inbound.named.is_empty();
        return Ok(if named { Vec::new() } else { vec![key()] });
    }
    if !(inbound.reaches("ipv4") || inbound.reaches("ipv6")) {
        return Ok(Vec::new());
    }
    let first = inbound
        .first()
        .filter(|_| inbound.own_listener().is_none())
        .map(|(addr, _)| addr);
    let port = inbound.net.listen_port();
    let reason = if proxied {
        "it announces none that a peer reports which it reaches through -proxy"
    } else if first.is_some_and(|addr| !addr.ip().is_loopback() && addr.port() == port) {
        return Ok(vec![conf("discover_from_peers", "1")]);
    } else {
        "it announces the one its peers report only for its first listener, which is not the one to announce here"
    };
    if !inbound.net.is_open_to_others() {
        return Ok(Vec::new());
    }
    let text = format!(
        "Bitcoin Core's -discover=1 does not hold in full: rbitcoin-node does not look for its address, and {reason}. An address that others are to know is one for -externalip."
    );
    Ok(vec![Verdict::Note(text.into_bytes())])
}

/// `-externalip` (section 3.3): each value is `external_ip`, an IP address or an onion address with its
/// port (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:303-326`). Core resolves the value and gives it its
/// listening port (`core:src/init.cpp:1861-1867`); a host name is refused.
///
/// With `-discover` Core also announces the addresses that `-bind` and `-whitebind` name, those that others can reach
/// ([`Inbound::announces`]). The node announces none of them by itself, so they are `external_ip` too, after the ones
/// the user names: of those for IPv4 and IPv6 it takes the first. An IP address that is there has its port
/// (`core:src/net.cpp:297-305`).
fn externalip(ctx: &Ctx<'_>) -> Out {
    let values = ctx.args.get_args("-externalip")?;
    // Core resolves these before it reads its listeners, so an error of theirs waits until an address needs the port.
    let inbound = Inbound::read(ctx);
    if values.is_empty() && matches!(inbound, Err(Stop::Verdict(_))) {
        return Ok(Vec::new());
    }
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
    let inbound = inbound?;
    let listen_port = inbound.net.listen_port();
    let mut out = Vec::new();
    let mut ips = Vec::new();
    for raw in values {
        let parts = split_host_port_parts(utf8(&raw).unwrap_or_default());
        let port = parts.port.unwrap_or(listen_port);
        let value = match ip_literal(&parts.host) {
            Some(ip) => {
                ips.push(ip);
                SocketAddr::new(ip, port).to_string()
            }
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
    let plain = inbound.net.binds.iter().filter(|bind| !bind.onion);
    let plain = plain.map(|bind| (bind.addr, false));
    let white = inbound.net.whitebinds.iter();
    let white = white.map(|bind| (bind.addr, bind.noban));
    for (addr, noban) in plain.chain(white).filter(|_| inbound.open) {
        if inbound.announces(addr.ip(), noban) && !ips.contains(&addr.ip()) {
            ips.push(addr.ip());
            out.push(conf("external_ip", addr.to_string()));
        }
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
    let asked_for = match proxies(args) {
        Ok(found) => found.onion.is_some() || found.onion_forbidden,
        // What is wrong with them is theirs to say.
        Err(Stop::Verdict(_)) => true,
        Err(error) => return Err(error),
    };
    let pinned = !args.get_args("-connect")?.is_empty();
    if !asked_for && !pinned && dials_onion(args)? {
        // Core asks Tor for its SOCKS port and uses that (`core:src/torcontrol.cpp:448-481`, `:540-544`).
        let text = "onion peers can connect to this node, but it connects to none, because it does not ask Tor for a proxy; with -onion=127.0.0.1:9050, or where Tor's SOCKS port is, it does";
        out.push(warning("-listenonion", b"1", text));
    }
    Ok(out)
}

/// `-torcontrol` (section 3.3): `tor_control`, when the onion service is asked for, as Core talks to Tor for that alone
/// (`core:src/init.cpp:2281-2288`); its default address is `127.0.0.1:9051` (`core:src/torcontrol.cpp:46`,
/// `core:src/torcontrol.h:25`). Core's port check comes first in any case: `core:src/init.cpp:1308`. The node parses a
/// socket address (`rbitcoin:crates/rbitcoin-node/src/config.rs:1574-1580`). Before the node starts, the launcher sees
/// whether Tor lets it in ([`crate::services`]; LA-053).
fn torcontrol(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    ports(args, "-torcontrol")?;
    let given = args
        .get_arg("-torcontrol")?
        .filter(|_| !args.is_arg_negated("-torcontrol"));
    // The node's own servers for wallets can be onion services as well.
    let servers = ["electrum_onion", "esplora_onion"];
    let mut asked_for = onion_service(args)?;
    for key in servers {
        asked_for = asked_for || node_options::is_on(args, key)?;
    }
    if !asked_for {
        // Core's default -listenonion=1 is not applied here (decision D12).
        let text = "it is used for the onion service, which this node makes with -listenonion=1";
        let unused = given.filter(|_| !args.is_arg_set("-listenonion"));
        let line = unused.map(|value| warning("-torcontrol", &value, text));
        return Ok(line.into_iter().collect());
    }
    let addr = match given {
        Some(value) => endpoint("-torcontrol", &String::from_utf8_lossy(&value), 9051, None)?,
        None => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9051),
    };
    Ok(vec![conf("tor_control", addr.to_string())])
}

/// `-maxconnections` (section 3.3), when it is not Core's default: `max_inbound`, Core's number less its 11 outbound
/// slots, and `max_outbound`, its number of outbound peers that relay blocks and transactions, 8 or what there is
/// (`core:src/net.h:69`, `:1128`). Core's checks and its warning: `core:src/init.cpp:1062-1070`. `0` is refused: the
/// node always dials (`rbitcoin:crates/rbitcoin-node/src/config.rs:2021-2029`). With no slot for a peer that comes in
/// the node does not listen ([`listen`]).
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
        out.push(conf("max_outbound", connections.min(8).to_string()));
    }
    if inbound == 0 && ctx.args.get_bool_arg_or("-listen", true)? {
        let text = format!(
            "With -maxconnections={connections} nobody can connect to this node, because the first 11 connections are for those it makes itself. So it does not listen, and a -bind or -whitebind opens no port."
        );
        out.push(Verdict::Note(text.into_bytes()));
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
    /// Whether CJDNS addresses are dialled at all: `-cjdnsreachable`.
    cjdns_dialled: bool,
}

/// Reads `-proxy` and `-onion` with Core's checks: the port of each value (`core:src/init.cpp:1304-1305`),
/// then Core's own loop over `-proxy` (`:1762-1803`) and its reading of `-onion` (`:1823-1843`).
fn proxies(args: &ArgsManager) -> Result<Proxies, Stop> {
    let mut found = Proxies {
        cjdns_dialled: args.get_bool_arg_or("-cjdnsreachable", false)?,
        ..Proxies::default()
    };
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
    /// Core's proxies for IPv4, IPv6 and names, which must be the same one. The node connects to CJDNS addresses
    /// directly, whatever its proxy (`rbitcoin:crates/rbitcoin-net/src/socks.rs:305-307`), so where it does, Core's
    /// proxy for them must be off. `raw` is `-proxy`'s value for the refusal.
    fn clearnet(&self, raw: &[u8]) -> Result<Option<SocketAddr>, Stop> {
        if self.ipv4 != self.ipv6 || self.ipv6 != self.name {
            let reason = "the node has one proxy for every network and one for onion addresses; a proxy for one other network cannot be mapped";
            return Err(refuse("-proxy", raw, reason));
        }
        if self.cjdns_dialled && self.cjdns.is_some() {
            let reason = "with -cjdnsreachable=1 the node connects to CJDNS addresses directly and not through a proxy; -proxy=0=cjdns after it says the same to Bitcoin Core";
            return Err(refuse("-proxy", raw, reason));
        }
        Ok(self.ipv4)
    }
}

/// How the node sends the transactions that come from this machine once it has a proxy: over connections of their own,
/// and not to the peers it is connected to (`rbitcoin:crates/rbitcoin-node/src/run.rs:1110-1118`,
/// `rbitcoin:crates/rbitcoin-net/src/peer.rs:2489-2494`), each time to two of the peers it knows whose network has a
/// proxy (`rbitcoin:crates/rbitcoin-net/src/ephemeral.rs:23-60`). Without such a peer it sends them to nobody.
const SENT_BY_PROXY: &str = "the node sends the transactions of its own wallets and RPCs over new connections through this proxy, to two peers that it knows of, and not to the peers it is connected to. It does so again every few minutes, until one of those sends the transaction back";

/// `-proxy` (section 3.3): `proxy`, for an IP literal with Core's default port 9050
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1568-1570`). `=onion` is `-onion`'s line. A warning says how the node
/// then sends its own transactions ([`SENT_BY_PROXY`]). With I2P and CJDNS peers alone, which it does not reach through
/// a proxy, it would send them to nobody, and that is refused.
fn proxy(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let given = shown(ctx)?;
    let Some(addr) = proxies(args)?.clearnet(&given)? else {
        return Ok(Vec::new());
    };
    let apart = |net: &str| matches!(net, "i2p" | "cjdns");
    let nets = args.get_args("-onlynet")?;
    let only_nets = !nets.is_empty()
        && nets
            .iter()
            .all(|net| apart(&String::from_utf8_lossy(net).to_ascii_lowercase()));
    let named = args.get_args("-connect")?;
    // A `0` names nobody ([`connect`]).
    let mut named = named.iter().filter(|peer| *peer != b"0").peekable();
    let only_named = named.peek().is_some() && named.all(|peer| apart(network_of_peer(peer)));
    if only_nets || only_named {
        let reason = "with a proxy the node sends the transactions of its own wallets through that alone, and with I2P or CJDNS peers only there is nobody it reaches that way; leave -proxy out, or let the node connect to onion peers too";
        return Err(refuse("-proxy", addr.to_string().as_bytes(), reason));
    }
    let addr = addr.to_string();
    let sent = warning("-proxy", addr.as_bytes(), SENT_BY_PROXY);
    Ok(vec![conf("proxy", addr), sent])
}

/// `-onion` (section 3.3): `onion`, from `-onion` or from `-proxy=...=onion`, when it is not the node's
/// one proxy anyway (`rbitcoin:crates/rbitcoin-node/src/config.rs:1571-1573`). Onion connections that are
/// to stay off a proxy that is set (`-noonion` with `-proxy`) are refused.
///
/// Without `-proxy` the node would send its own transactions to onion peers alone ([`SENT_BY_PROXY`]), so the line is
/// left out where it is to connect to none ([`dials_onion`]), and a warning says what follows in each case.
fn onion(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let found = proxies(args)?;
    let proxy_value = args.get_arg_or("-proxy", "")?;
    let clearnet = found.clearnet(&proxy_value)?;
    let onion = match (clearnet, found.onion) {
        (Some(_), None) => {
            let reason = "the node sends its onion connections through its proxy and cannot keep them off it";
            let (name, value) = if found.onion_forbidden {
                ("-onion", &b"0"[..])
            } else {
                ("-proxy", &proxy_value[..])
            };
            return Err(refuse(name, value, reason));
        }
        (clearnet, onion) => onion.filter(|onion| clearnet != Some(*onion)),
    };
    let Some(onion) = onion else {
        return Ok(Vec::new());
    };
    let line = conf("onion", onion.to_string());
    if clearnet.is_some() {
        return Ok(vec![line]);
    }
    let (name, value) = if shown(ctx)?.is_empty() {
        ("-proxy", format!("{onion}=onion"))
    } else {
        ("-onion", onion.to_string())
    };
    if !dials_onion(args)? {
        let text = "the node is not told of this proxy, because -connect or -onlynet leaves it no onion peer to connect to, and with the proxy it would send the transactions of its own wallets to onion peers alone. An onion address that the addnode RPC names is not reached";
        return Ok(vec![warning(name, value.as_bytes(), text)]);
    }
    let text = format!("{SENT_BY_PROXY}. So only onion peers get them from this node");
    Ok(vec![line, warning(name, value.as_bytes(), &text)])
}

/// The address of the I2P router that `-i2psam` names, an IP literal with Core's default port 7656; `None` without one.
/// Core's checks: `core:src/init.cpp:1303`, `:2348-2353`.
fn i2p_router(args: &ArgsManager) -> Result<Option<SocketAddr>, Stop> {
    ports(args, "-i2psam")?;
    let value = args.get_arg_or("-i2psam", "")?;
    if value.is_empty() {
        return Ok(None);
    }
    let unusable = "Invalid -i2psam address or hostname: '";
    let text = utf8(&value)
        .ok_or_else(|| invalid(CoreStep::I2pSam, &[unusable.as_bytes(), &value, b"'"]))?;
    endpoint("-i2psam", text, 7656, Some((CoreStep::I2pSam, unusable))).map(Some)
}

/// `-i2psam` (section 3.3): `i2p_sam` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1597-1603`).
fn i2psam(ctx: &Ctx<'_>) -> Out {
    let line = |router: SocketAddr| conf("i2p_sam", router.to_string());
    Ok(i2p_router(ctx.args)?.into_iter().map(line).collect())
}

/// `-i2pacceptincoming` (section 3.3): `i2p_accept_incoming=1` when `-i2psam` is set and the option is on,
/// which is Core's default; the node's is off and needs a P2P listener to forward to
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1176-1195`).
///
/// The router then connects to the node for each peer, and the node tells it to do so at 127.0.0.1
/// (`rbitcoin:crates/rbitcoin-net/src/i2p_sam.rs:348-358`). On another machine that is somebody else, so there the line
/// is left out, with a warning. Core takes these peers over connections that it makes to the router
/// (`core:src/net.cpp:3300-3316`), wherever that is.
fn i2pacceptincoming(ctx: &Ctx<'_>) -> Out {
    let args = ctx.args;
    let router = args.get_arg_or("-i2psam", "")?;
    if router.is_empty() || !args.get_bool_arg_or("-i2pacceptincoming", true)? {
        return Ok(Vec::new());
    }
    if !args.get_bool_arg_or("-listen", true)? {
        let reason =
            "the node's I2P listener forwards to a P2P listener, and -listen=0 leaves it none";
        return Err(refuse("-i2pacceptincoming", b"1", reason));
    }
    let i2p = Inbound::of_an_open_node(ctx)?.map_or(FromI2p::No, |inbound| inbound.i2p);
    Ok(match i2p {
        FromI2p::No => Vec::new(),
        FromI2p::OutOfReach => {
            let text = "nobody can connect to this node over I2P, because the node has the router bring such peers to 127.0.0.1, and this router is on another machine; with a router on this one they can";
            vec![warning("-i2psam", &router, text)]
        }
        FromI2p::Yes => vec![conf("i2p_accept_incoming", "1")],
    })
}

/// `-onlynet` (section 3.3): each value is `only_net` (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:31-41`).
/// Core's checks: the network names (`core:src/init.cpp:1604-1613`), CJDNS (`:1615-1622`), an explicit
/// `-dnsseed=1` (`:1744-1749`), Tor (`:1826-1831`, `:1846-1858`) and I2P (`:2355-2360`). Where Core waits
/// for the Tor control port to give it a proxy, the node needs one named
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:1137-1145`). So `onion` is left out where the node is not told of the
/// proxy that is ([`onion`]): there `-connect` names the peers, and none of them is an onion one.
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
    let mut without_onion = false;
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
        let clearnet = found.clearnet(b"");
        without_onion = matches!(clearnet, Ok(None)) && !dials_onion(args)?;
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
    let kept = nets
        .into_iter()
        .filter(|net| !(without_onion && net == "onion"));
    Ok(kept.map(|net| conf("only_net", net)).collect())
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

/// `-mocktime` (section 3.5): `mock_time` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2089-2097`), with which the
/// node starts. It sets the clock of the node's chain alone (`rbitcoin:crates/rbitcoin-node/src/run.rs:730-732`). Core
/// has one clock for everything, so on regtest the edge also makes the call that sets those of the node's mempool and
/// of its peers (`rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:557-573`, LA-057). On the other chains the node
/// refuses that call, as Core does, and a warning says what keeps the real time.
///
/// Core asserts that the time is not negative (`core:src/init.cpp:1161-1164`, `core:src/util/time.cpp:53-57`), and its
/// clock, which counts nanoseconds, overflows with one after the last that the node takes. It has no error text for
/// either, so both are refused in words of ours.
fn mocktime(ctx: &Ctx<'_>) -> Out {
    // rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:594
    const LAST: u64 = 9_223_372_036;
    let Ok(seconds) = u64::try_from(ctx.args.get_int_arg_or("-mocktime", 0)?) else {
        let reason = "a mock time is a number of seconds since 1970 and cannot be negative";
        return Err(refuse("-mocktime", &shown(ctx)?, reason));
    };
    if seconds > LAST {
        let reason =
            "the clock of the node ends 9223372036 seconds after 1970, as Bitcoin Core's does";
        return Err(refuse("-mocktime", &shown(ctx)?, reason));
    }
    if seconds == 0 {
        return Ok(Vec::new());
    }
    let rest = if ctx.chain == ChainType::Regtest {
        Verdict::StartCall(StartCall::SetMockTime(seconds))
    } else {
        let text = "the node's mempool and its peers keep the real time, because the node takes a time for them on regtest alone";
        warning("-mocktime", &shown(ctx)?, text)
    };
    Ok(vec![conf("mock_time", seconds.to_string()), rest])
}

/// `-maxtipage` (section 3.5): `max_tip_age`, the same number of seconds. With a negative one no tip is recent for Core
/// but one from the future, so that its initial download does not end (`core:src/validation.cpp:3291-3298`,
/// `core:src/chain.h:431-436`). The node takes none (`rbitcoin:crates/rbitcoin-node/src/config.rs:2104-2112`).
fn maxtipage(ctx: &Ctx<'_>) -> Out {
    // core:src/kernel/chainstatemanager_opts.h:24
    const DEFAULT: i64 = 24 * 60 * 60;
    let age = ctx.args.get_int_arg_or("-maxtipage", DEFAULT)?;
    if age < 0 {
        let reason = "the node takes no number below 0 here: it cannot be kept in its initial download for good";
        return Err(refuse("-maxtipage", &shown(ctx)?, reason));
    }
    let line = (age != DEFAULT).then(|| conf("max_tip_age", age.to_string()));
    Ok(line.into_iter().collect())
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
/// (`rbitcoin:crates/rbitcoin-node/src/config.rs:928-934`). Core skips white space between the bytes
/// (`core:src/util/strencodings.cpp:49-66`) and the node does not take it, so what is written is the bytes that Core
/// reads.
fn signetchallenge(ctx: &Ctx<'_>) -> Out {
    if ctx.chain != ChainType::Signet {
        return Ok(Vec::new());
    }
    let values = ctx.args.get_args("-signetchallenge")?;
    let line = |challenge: Vec<u8>| {
        let read = utf8(&challenge).and_then(try_parse_hex);
        conf(
            "signet_challenge",
            read.map_or(challenge, |bytes| hex_str(&bytes).into_bytes()),
        )
    };
    Ok(values.into_iter().take(1).map(line).collect())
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
        // Where the address starts, noban, a permission the node does not act on, for incoming and for outgoing.
        for (text, out, expected) in [
            ("1.2.3.4", true, (0, false, false, true, false)),
            ("@1.2.3.4", true, (1, false, false, true, false)),
            ("noban,in,out@x", true, (13, true, false, true, true)),
            ("noban,out@x", true, (10, true, false, false, true)),
            ("all@x", false, (4, true, false, true, false)),
            ("bloom,,relay@x", false, (13, false, true, true, false)),
            ("mempool,in@x", false, (11, false, true, true, false)),
        ] {
            let found = parse_permissions(text, out).ok().map(|found| {
                (
                    found.address,
                    found.noban,
                    found.idle,
                    found.inbound,
                    found.outbound,
                )
            });
            assert_eq!(found, Some(expected), "{text}");
        }
        for (text, out, expected) in [
            ("bloom,oops@x", true, "Invalid P2P permission: 'oops'"),
            // The node's own permission is not Core's: nobody can ask for it.
            ("v1,relay@x", false, "Invalid P2P permission: 'v1'"),
            (
                "in,out@x",
                true,
                "Only direction was set, no permissions: 'in,out@x'",
            ),
            (
                "noban,out@x",
                false,
                "whitebind may only be used for incoming connections (\"out\" was passed)",
            ),
        ] {
            let error = parse_permissions(text, out).err();
            assert_eq!(error, Some(expected.as_bytes().to_vec()), "{text}");
        }
    }

    #[test]
    fn an_address_that_others_can_reach_is_core_s_routable_one() {
        // core:src/test/netbase_tests.cpp (netbase_properties), and the ends of the ranges.
        for (text, cjdns, expected) in [
            ("8.8.8.8", false, true),
            ("100.63.255.255", false, true),
            ("100.64.0.0", false, false),
            ("100.127.255.255", false, false),
            ("100.128.0.0", false, true),
            ("198.17.255.255", false, true),
            ("198.18.0.1", false, false),
            ("198.19.255.255", false, false),
            ("198.20.0.0", false, true),
            ("10.0.0.1", false, false),
            ("172.32.0.0", false, true),
            ("192.168.1.1", false, false),
            ("169.254.1.1", false, false),
            ("192.0.2.1", false, false),
            ("0.1.2.3", false, false),
            ("127.0.0.1", false, false),
            ("255.255.255.255", false, false),
            ("2001:4860::1", false, true),
            ("::1", false, false),
            ("::", false, false),
            ("fe80::1", false, false),
            // Core asks for the 64 bits of fe80::/64.
            ("fe80:0:0:1::1", false, true),
            ("2001:10::1", false, false),
            ("2001:1f::1", false, false),
            ("2001:2f::1", false, false),
            ("2001:30::1", false, true),
            ("2001:db8::1", false, false),
            ("3fff::1", false, false),
            ("fd00::1", true, false),
            ("fc00::1", false, false),
            ("fc00::1", true, true),
        ] {
            let ip = ip_literal(text).unwrap();
            assert_eq!(is_routable(ip, cjdns), expected, "{text} {cjdns}");
        }
    }

    #[test]
    fn the_networks_that_hold_this_machine_are_those_the_node_counts() {
        // rbitcoin:crates/rbitcoin-net/src/net_permissions.rs, `overlaps_loopback`.
        for (text, prefix, expected) in [
            ("127.0.0.1", 32, true),
            ("127.9.9.9", 32, true),
            ("126.0.0.0", 7, true),
            ("0.0.0.0", 0, true),
            ("128.0.0.0", 1, false),
            ("10.0.0.0", 8, false),
            ("::1", 128, true),
            ("::", 127, true),
            ("::", 0, true),
            ("::2", 128, false),
            ("fd00::", 8, false),
        ] {
            let ip = ip_literal(text).unwrap();
            assert_eq!(covers_loopback(ip, prefix), expected, "{text}/{prefix}");
        }
    }
}
