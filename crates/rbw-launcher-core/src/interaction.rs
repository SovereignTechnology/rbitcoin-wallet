//! Parameter interaction: the options Core sets for the user because of other options
//! (`spec/07-launcher.md` section 2.1 and LA-026).
//!
//! A port of `InitParameterInteraction` (`core:src/init.cpp:794-875`) and of the wallet's share,
//! `WalletInit::ParameterInteraction` (`core:src/wallet/init.cpp:85-100`), in Core's order. Every change is
//! a soft-set (`core:src/common/args.cpp:611-631`): it takes effect only when no source sets the option,
//! and Core logs a line for each one made. The launcher applies them before any option is mapped, so that
//! the node's conf file and what the edge and the wallet are handed reflect the result.

use rbw_args::{ArgsError, ArgsManager};

/// `DEFAULT_MAX_PEER_CONNECTIONS` (`core:src/net.h:81`).
const DEFAULT_MAX_PEER_CONNECTIONS: i64 = 200;

/// `DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB` (`core:src/kernel/mempool_options.h:21`).
const DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB: &str = "5";

/// Soft-sets `option` to `value` and, if that took effect, notes Core's log line.
fn soft_set(
    args: &mut ArgsManager,
    log: &mut Vec<String>,
    option: &str,
    value: bool,
    because: &str,
) {
    if args.soft_set_bool_arg(option, value) {
        let value = u8::from(value);
        log.push(format!(
            "parameter interaction: {because} -> setting {option}={value}"
        ));
    }
}

/// Applies Core's parameter interaction to `args` and gives the lines Core logs for it, in order, each
/// without its line end (LA-026). An error is the one a getter throws for a `settings.json` value of a
/// type it cannot convert.
///
/// Port of `InitParameterInteraction` (`core:src/init.cpp:794`), then of
/// `WalletInit::ParameterInteraction` (`core:src/wallet/init.cpp:85`), which Core runs later, from
/// `AppInitParameterInteraction` (`core:src/init.cpp:1159`).
pub fn init_parameter_interaction(args: &mut ArgsManager) -> Result<Vec<String>, ArgsError> {
    let mut log = Vec::new();
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if !args.get_args("-bind")?.is_empty() {
        soft_set(args, &mut log, "-listen", true, "-bind set");
    }
    if !args.get_args("-whitebind")?.is_empty() {
        soft_set(args, &mut log, "-listen", true, "-whitebind set");
    }

    if !args.get_args("-connect")?.is_empty()
        || args.is_arg_negated("-connect")
        || args.get_int_arg_or("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS)? <= 0
    {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        // do the same when connections are disabled
        let because = "-connect or -maxconnections=0 set";
        soft_set(args, &mut log, "-dnsseed", false, because);
        soft_set(args, &mut log, "-listen", false, because);
    }

    let proxy = args.get_arg_or("-proxy", "")?;
    if !proxy.is_empty() && proxy.as_slice() != b"0" {
        // to protect privacy, do not listen by default if a default proxy server is specified
        soft_set(args, &mut log, "-listen", false, "-proxy set");
        // to protect privacy, do not map ports when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        soft_set(args, &mut log, "-natpmp", false, "-proxy set");
        // to protect privacy, do not discover addresses by default
        soft_set(args, &mut log, "-discover", false, "-proxy set");
    }

    if !args.get_bool_arg_or("-listen", true)? {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        for option in ["-natpmp", "-discover", "-listenonion", "-i2pacceptincoming"] {
            soft_set(args, &mut log, option, false, "-listen=0");
        }
    }

    if !args.get_args("-externalip")?.is_empty() {
        // if an explicit public IP is specified, do not try to find others
        soft_set(args, &mut log, "-discover", false, "-externalip set");
    }

    if args.get_bool_arg_or("-blocksonly", false)? {
        // disable whitelistrelay in blocksonly mode
        soft_set(args, &mut log, "-whitelistrelay", false, "-blocksonly=1");
        // Reduce default mempool size in blocksonly mode to avoid unexpected resource usage
        if args.soft_set_arg("-maxmempool", DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB) {
            log.push(format!(
                "parameter interaction: -blocksonly=1 -> setting -maxmempool={DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB}"
            ));
        }
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if args.get_bool_arg_or("-whitelistforcerelay", false)? {
        soft_set(
            args,
            &mut log,
            "-whitelistrelay",
            true,
            "-whitelistforcerelay=1",
        );
    }
    let onlynets = args.get_args("-onlynet")?;
    if !onlynets.is_empty() {
        // `ParseNetwork` (core:src/netbase.cpp:100) compares the lower-cased name.
        let clearnet_reachable = onlynets
            .iter()
            .any(|net| net.eq_ignore_ascii_case(b"ipv4") || net.eq_ignore_ascii_case(b"ipv6"));
        if !clearnet_reachable {
            soft_set(
                args,
                &mut log,
                "-dnsseed",
                false,
                "-onlynet excludes IPv4 and IPv6",
            );
        }
    }

    // core:src/wallet/init.cpp:85-100. The values are the wallet process's; the launcher keeps them right.
    if args.get_bool_arg_or("-disablewallet", false)? {
        for wallet in args.get_args("-wallet")? {
            let wallet = String::from_utf8_lossy(&wallet);
            log.push(format!(
                "Parameter interaction: -disablewallet -> ignoring -wallet={wallet}"
            ));
        }
    } else if args.get_bool_arg_or("-blocksonly", false)?
        && args.soft_set_bool_arg("-walletbroadcast", false)
    {
        log.push("Parameter interaction: -blocksonly=1 -> setting -walletbroadcast=0".to_owned());
    }
    Ok(log)
}
