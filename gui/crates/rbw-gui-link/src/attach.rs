//! Where a node that is already running answers, from what is in its data directory (`spec/08-gui.md` D2).

use std::path::Path;

use rbw_args::{ArgsError, ArgsManager, ChainType, ConfigFileError};
use rbw_coreutil::split_host_port;
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::own;

use crate::endpoint::{Credential, Endpoint};

/// The options that say where a node answers and who may ask it, and those that choose the chain.
const OPTIONS: [&str; 13] = [
    "-chain",
    "-conf",
    "-datadir",
    "-includeconf",
    "-regtest",
    "-rpcconnect",
    "-rpccookiefile",
    "-rpcpassword",
    "-rpcport",
    "-rpcuser",
    "-signet",
    "-testnet",
    "-testnet4",
];

/// The endpoint that `bitcoin-cli -datadir=<datadir>` asks (`core:src/bitcoin-cli.cpp:168-240`, `:1155-1220`). In one
/// thing this follows the node instead: files that the configuration includes count.
///
/// `chain` is the chain of our own command line, and `connect` the `host:port` of `-rbwgui-rpcconnect`. The chain that
/// comes back is the configuration's when the command line has none.
///
/// # Errors
/// What is wrong, for the user.
pub fn attach(
    tr: &Tr,
    datadir: &Path,
    chain: Option<ChainType>,
    connect: Option<&str>,
) -> Result<(ChainType, Endpoint), String> {
    let says = |error: ArgsError| error.to_string();
    let mut args = ArgsManager::new();
    args.add_hidden_args(&OPTIONS)
        .map_err(|error| error.to_string())?;
    let mut line = vec![
        b"rbw-gui".to_vec(),
        [b"-datadir=", datadir.as_os_str().as_encoded_bytes()].concat(),
    ];
    line.extend(chain.map(|chain| format!("-chain={}", chain.as_str()).into_bytes()));
    args.parse_parameters(&line).map_err(says)?;
    if !args.check_data_dir_option().map_err(says)? {
        let datadir = datadir.display();
        return Err(format!(
            "Specified data directory \"{datadir}\" does not exist."
        ));
    }
    // Core says what it throws there, such as two chains at once, without these words.
    args.read_config_files(true).map_err(|error| match error {
        ConfigFileError::Failed(error) => {
            let error = without_the_line(&error.to_string());
            format!("Error reading configuration file: {error}")
        }
        ConfigFileError::Exception(error) => error.to_string(),
    })?;
    let chain = args.get_chain_type().map_err(says)?;
    args.select_base_params(chain);

    let host_and_port = match connect {
        Some(connect) => connect.to_owned(),
        None => text(&args.get_arg_or("-rpcconnect", "127.0.0.1").map_err(says)?),
    };
    let (host, port) = split_host_port(&host_and_port)
        .ok_or_else(|| format!("Invalid port provided in -rpcconnect: {host_and_port}"))?;
    // Our own option is about this one connection, so its port comes before all.
    let configured = args.get_arg("-rpcport").map_err(says)?;
    let port = match (configured, port) {
        (Some(configured), port) if connect.is_none() || port.is_none() => {
            let configured = text(&configured);
            let port = configured.parse().ok().filter(|port| *port != 0);
            port.ok_or_else(|| format!("Invalid port provided in -rpcport: {configured}"))?
        }
        (_, Some(port)) => port,
        (_, None) => chain.base_params().rpc_port(),
    };

    let password = args.get_arg_or("-rpcpassword", "").map_err(says)?;
    let credential = if password.is_empty() {
        let cookie = args.get_path_arg("-rpccookiefile", Path::new(".cookie"));
        let cookie = cookie.map_err(says)?;
        if cookie.as_os_str().is_empty() {
            return Err(tr.text(&own::NO_CREDENTIAL).to_owned());
        }
        Credential::Cookie(args.abs_path_for_config_val(&cookie, true).map_err(says)?)
    } else {
        let user = args.get_arg_or("-rpcuser", "").map_err(says)?;
        Credential::Password([user.as_slice(), b":", &password].concat())
    };
    let endpoint = Endpoint::of(&host, port, credential);
    endpoint
        .map(|endpoint| (chain, endpoint.of_the_node_in(datadir)))
        .ok_or_else(|| tr.with(&own::NOT_HERE, &[&host]))
}

/// What is wrong with the configuration file, with the number of the line and without the line: Core repeats it, and a
/// password may stand in it.
fn without_the_line(error: &str) -> String {
    const DASH: &str = ", options in configuration file must be specified without leading -";
    let place = error
        .split_once(": ")
        .map(|(place, _)| place)
        .filter(|place| place.starts_with("parse error on line "));
    match place {
        Some(place) if error.ends_with(DASH) => format!("{place}{DASH}"),
        Some(place) => place.to_owned(),
        None => error.to_owned(),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Folder;

    const EN: Tr = Tr::english();

    fn cookie(
        folder: &Folder,
        chain: ChainType,
        host: &str,
        port: u16,
        name: &str,
    ) -> Result<(ChainType, Endpoint), String> {
        let credential = Credential::Cookie(folder.path(name));
        let endpoint = Endpoint::of(host, port, credential).expect("an address of this machine");
        Ok((chain, endpoint.of_the_node_in(&folder.path(""))))
    }

    fn says(text: &str) -> Result<(ChainType, Endpoint), String> {
        Err(text.to_owned())
    }

    #[test]
    fn a_data_directory_alone_gives_cores_defaults() {
        let folder = Folder::new("defaults");
        let here = folder.path("");
        assert_eq!(
            attach(&EN, &here, None, None),
            cookie(&folder, ChainType::Main, "127.0.0.1", 8332, ".cookie")
        );
        folder.write("regtest/debug.log", "");
        let regtest = Some(ChainType::Regtest);
        assert_eq!(
            attach(&EN, &here, regtest, None),
            cookie(
                &folder,
                ChainType::Regtest,
                "127.0.0.1",
                18443,
                "regtest/.cookie"
            )
        );
        assert_eq!(
            attach(&EN, &here, regtest, Some("[::1]:7")),
            cookie(&folder, ChainType::Regtest, "::1", 7, "regtest/.cookie")
        );
    }

    #[test]
    fn the_nodes_configuration_counts_as_for_bitcoin_cli() {
        let folder = Folder::new("configuration");
        let here = folder.path("");
        folder.write("more.conf", "[signet]\nrpccookiefile=who\n");
        folder.write(
            "bitcoin.conf",
            "signet=1\nincludeconf=more.conf\nwallet=other\n[signet]\nrpcport=9\n[main]\nrpcport=8\n",
        );
        assert_eq!(
            attach(&EN, &here, None, None),
            cookie(&folder, ChainType::Signet, "127.0.0.1", 9, "signet/who")
        );
        // The port of our own option comes first, and what it does not say comes from the file.
        assert_eq!(
            attach(&EN, &here, None, Some("localhost:10")),
            cookie(&folder, ChainType::Signet, "localhost", 10, "signet/who")
        );
        assert_eq!(
            attach(&EN, &here, None, Some("::1")),
            cookie(&folder, ChainType::Signet, "::1", 9, "signet/who")
        );
        assert_eq!(
            attach(&EN, &here, Some(ChainType::Regtest), None),
            says(
                "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one."
            )
        );
    }

    #[test]
    fn a_password_in_the_configuration_comes_before_the_cookie() {
        let folder = Folder::new("password");
        let word = format!("word{}", std::process::id());
        folder.write("bitcoin.conf", &format!("rpcuser=me\nrpcpassword={word}\n"));
        let credential = Credential::Password(format!("me:{word}").into_bytes());
        let endpoint = Endpoint::of("127.0.0.1", 8332, credential).expect("this machine");
        let here = folder.path("");
        assert_eq!(
            attach(&EN, &here, None, None),
            Ok((ChainType::Main, endpoint.of_the_node_in(&here)))
        );
    }

    #[test]
    fn what_is_wrong_is_said() {
        let folder = Folder::new("wrong");
        let here = folder.path("");
        let missing = folder.path("missing");
        assert_eq!(
            attach(&EN, &missing, None, None),
            says(&format!(
                "Specified data directory \"{}\" does not exist.",
                missing.display()
            ))
        );
        assert_eq!(
            attach(&EN, &here, None, Some("192.0.2.1:8332")),
            says("192.0.2.1 is not an address of this machine")
        );
        assert_eq!(
            attach(&EN, &here, None, Some("127.0.0.1:0")),
            says("Invalid port provided in -rpcconnect: 127.0.0.1:0")
        );
        let word = "w".repeat(9);
        let [colon, hash] = [
            format!("server=1\nrpcpassword: {word}, b\n"),
            format!("rpcpassword={word}#b\n"),
        ];
        for (text, error) in [
            ("rpcport=x\n", "Invalid port provided in -rpcport: x"),
            (
                "rpcconnect=node\n",
                "node is not an address of this machine",
            ),
            (
                "norpccookiefile=1\n",
                "The node writes no cookie file, and its configuration file has no rpcpassword",
            ),
            (
                "-x=1\n",
                "Error reading configuration file: parse error on line 1, options in configuration file must be \
                 specified without leading -",
            ),
            (
                &colon,
                "Error reading configuration file: parse error on line 2",
            ),
            (
                &hash,
                "Error reading configuration file: parse error on line 1, using # in rpcpassword can be ambiguous and \
                 should be avoided",
            ),
        ] {
            folder.write("bitcoin.conf", text);
            assert_eq!(attach(&EN, &here, None, None), says(error), "{text}");
        }
    }
}
