//! The order in which Core's start meets its errors.
//!
//! The option table is judged as a whole and in its own order ([`evaluate`](crate::evaluate)). Core checks an option
//! where its start gets to it, so that of two bad values the one it names depends on that place. Each text of Core's
//! that the engine gives carries its place here, and the start reports them by place (`spec/07-launcher.md` LA-041).

use std::ops::RangeInclusive;

use rbw_args::{ArgsError, ArgsManager};
use rbw_coreutil::{split_host_port_parts, to_integral};

use crate::disposition::{Finding, Verdict};

/// Where Core's start makes a check of an option's value: the places in the order they are come to. The first is made
/// when the chain's parameters are selected; from [`CoreStep::BlockFilterIndex`] to [`CoreStep::LimitClusterCount`]
/// they are `AppInitParameterInteraction`'s (`core:src/init.cpp:948-1228`), before the data directory is locked; from
/// [`CoreStep::HostPorts`] on they are `AppInitMain`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoreStep {
    /// The form of a deployment's parameters (`core:src/chainparams.cpp:26-87`).
    ChainParams,
    /// The filter types (`core:src/init.cpp:1000-1015`).
    BlockFilterIndex,
    /// `-peerblockfilters` without the index (`core:src/init.cpp:1023-1026`).
    PeerBlockFilters,
    /// What pruning cannot be combined with (`core:src/init.cpp:1031-1039`).
    Prune,
    /// `-bind` or `-whitebind` without listening (`core:src/init.cpp:1046-1050`).
    BindWithoutListen,
    /// `-listenonion` without listening (`core:src/init.cpp:1052-1055`).
    ListenOnion,
    /// `-maxconnections`, and the warning that it is cut (`core:src/init.cpp:1062-1071`).
    MaxConnections,
    /// `-peertimeout` (`core:src/init.cpp:1147-1150`).
    PeerTimeout,
    /// `-blockmintxfee` (`core:src/init.cpp:1152-1155`, `core:src/node/mining_args.cpp:66-68`).
    BlockMinTxFee,
    /// `-test`, and the warning for a name Core does not know (`core:src/init.cpp:1169-1183`).
    Test,
    /// What mainnet does not take (`core:src/init.cpp:1186-1193`).
    Mainnet,
    /// `-minimumchainwork` (`core:src/node/chainstatemanager_args.cpp:33-39`).
    MinimumChainWork,
    /// `-assumevalid` (`core:src/node/chainstatemanager_args.cpp:41-47`).
    AssumeValid,
    /// The size to prune to (`core:src/node/blockmanager_args.cpp:23-34`).
    PruneTarget,
    /// `-minrelaytxfee` (`core:src/node/mempool_args.cpp:70-76`).
    MinRelayTxFee,
    /// `-dustrelayfee` (`core:src/node/mempool_args.cpp:85-90`).
    DustRelayFee,
    /// `-acceptnonstdtxn` on mainnet (`core:src/node/mempool_args.cpp:101-104`).
    AcceptNonStdTxn,
    /// `-limitclustercount` (`core:src/node/mempool_args.cpp:110-112`).
    LimitClusterCount,
    /// The ports of every option that names an address (`core:src/init.cpp:1600`): [`check_host_port_options`].
    HostPorts,
    /// The networks of `-onlynet`, and CJDNS among them (`core:src/init.cpp:1604-1622`).
    OnlyNet,
    /// The file of `-asmap` (`core:src/init.cpp:1662-1682`).
    Asmap,
    /// `-uacomment` (`core:src/init.cpp:1731-1743`).
    UserAgentComment,
    /// `-dnsseed=1` with an `-onlynet` that forbids it (`core:src/init.cpp:1745-1749`).
    DnsSeed,
    /// `-proxy` (`core:src/init.cpp:1755-1804`).
    Proxy,
    /// `-onion`, and `-onlynet=onion` without a proxy for it (`core:src/init.cpp:1820-1859`).
    Onion,
    /// `-externalip` (`core:src/init.cpp:1861-1867`).
    ExternalIp,
    /// The floor of `-maxmempool`, which the mempool itself checks when the chain is loaded
    /// (`core:src/txmempool.cpp:166-173`).
    MempoolSize,
    /// `-bind`, and the warning for a bad port (`core:src/init.cpp:2225-2249`).
    Bind,
    /// `-whitebind` (`core:src/init.cpp:2251-2256`).
    WhiteBind,
    /// The warning for a bad `-port` (`core:src/init.cpp:2262-2269`).
    Port,
    /// `-whitelist` (`core:src/init.cpp:2315-2326`).
    Whitelist,
    /// `-i2psam`, and `-onlynet=i2p` without it (`core:src/init.cpp:2347-2362`).
    I2pSam,
    /// An address that is bound twice (`core:src/init.cpp:2365-2371`).
    BindingConflict,
}

/// What Core says at the places `steps`: the errors and the warnings of `findings` that are Core's, by their place, and
/// in the table's order where they share one.
pub(crate) fn core_findings(
    findings: &[Finding],
    steps: &RangeInclusive<CoreStep>,
) -> Vec<Verdict> {
    let mut found: Vec<(CoreStep, &Verdict)> = findings
        .iter()
        .filter_map(|finding| match &finding.verdict {
            verdict @ (Verdict::Invalid(step, _) | Verdict::CoreWarning(step, _)) => {
                steps.contains(step).then_some((*step, verdict))
            }
            _ => None,
        })
        .collect();
    found.sort_by_key(|(step, _)| *step);
    found
        .into_iter()
        .map(|(_, verdict)| verdict.clone())
        .collect()
}

/// `InvalidPortErrMsg` (`core:src/common/messages.cpp:148-151`).
fn invalid_port(option: &str, value: &[u8]) -> Vec<u8> {
    [
        b"Invalid port specified in ",
        option.as_bytes(),
        b": '",
        value,
        b"'",
    ]
    .concat()
}

/// Whether the port in `value` is one, or `value` names none (`SplitHostPort`, `core:src/util/strencodings.cpp:102`).
fn port_is_valid(value: &[u8]) -> bool {
    split_host_port_parts(&String::from_utf8_lossy(value)).valid
}

/// The options that name an address, in the order Core checks their ports (`core:src/init.cpp:1301-1318`), each with
/// whether it may be a `unix:` path and whether an `=` and a suffix may follow the address.
const ADDRESS_OPTIONS: [(&str, bool, bool); 12] = [
    ("-i2psam", false, false),
    ("-onion", true, false),
    ("-proxy", true, true),
    ("-bind", false, true),
    ("-rpcbind", false, false),
    ("-torcontrol", false, false),
    ("-whitebind", false, false),
    ("-zmqpubhashblock", true, false),
    ("-zmqpubhashtx", true, false),
    ("-zmqpubrawblock", true, false),
    ("-zmqpubrawtx", true, false),
    ("-zmqpubsequence", true, false),
];

/// Core's check of the ports of one option that names an address: the error of its first bad value.
pub(crate) fn check_ports_of(
    args: &ArgsManager,
    option: &str,
) -> Result<Option<Vec<u8>>, ArgsError> {
    let row = ADDRESS_OPTIONS.iter().find(|(name, ..)| *name == option);
    let (unix, suffix) = row.map_or((false, false), |(_, unix, suffix)| (*unix, *suffix));
    for value in args.get_args(option)? {
        let end = match value.iter().rposition(|byte| *byte == b'=') {
            Some(at) if suffix => at,
            _ => value.len(),
        };
        let valid = port_is_valid(value.get(..end).unwrap_or_default());
        if !valid && !(unix && value.starts_with(b"unix:")) {
            return Ok(Some(invalid_port(option, &value)));
        }
    }
    Ok(None)
}

/// Core's one check of every port, made whether or not there is to be a server or a listener: `CheckHostPortOptions`
/// (`core:src/init.cpp:1288-1335`). `-port` and `-rpcport` are 1 to 65535 in digits. Gives the text of the first error.
pub fn check_host_port_options(args: &ArgsManager) -> Result<Option<Vec<u8>>, ArgsError> {
    for option in ["-port", "-rpcport"] {
        if let Some(port) = args.get_arg(option)? {
            let number = std::str::from_utf8(&port).ok().and_then(to_integral::<u16>);
            if number.is_none_or(|number| number == 0) {
                return Ok(Some(invalid_port(option, &port)));
            }
        }
    }
    for (option, ..) in ADDRESS_OPTIONS {
        if let Some(error) = check_ports_of(args, option)? {
            return Ok(Some(error));
        }
    }
    Ok(None)
}
