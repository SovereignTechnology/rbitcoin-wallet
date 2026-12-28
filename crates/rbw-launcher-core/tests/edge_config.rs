//! The edge's configuration from Core's RPC server options, as a function of the options with a
//! stand-in for the bind (step S14 of `docs/m0-plan.md`; `spec/07-launcher.md` section 3.7, LA-211,
//! LA-212; `spec/01-transport.md` TR-001, TR-002, TR-020 to TR-026). Where a case mirrors one of Core's
//! tests, the comment names it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;

use bitcoin_hashes::{HashEngine, HmacEngine, sha256};
use rbw_args::{ArgsManager, ChainType};
use rbw_coreutil::hex_str;
use rbw_ipc::{AuthEntry, Chain, Limits, LogCategory, LogLevel, NodeLink, Secret, Subnet};
use rbw_launcher_core::{
    Binder, EdgeSetup, Entropy, Level, RpcListeners, RpcOptionsError, check_parameter_interaction,
    edge_config, evaluate, register_launcher_options, register_options, rpc_options,
};

const CLIENT: &str = "rbitcoin-wallet";
const ENTROPY: Entropy = Entropy {
    cookie: [0xab; 32],
    salt: [0x5a; 16],
};

/// The arguments of `bitcoind <argv>` on regtest, with `-server` soft-set as `bitcoind` does
/// (`core:src/bitcoind.cpp:186`) and `/` as the data directory, which nothing here writes to.
fn args(argv: &[&str]) -> ArgsManager {
    let mut args = ArgsManager::new();
    register_options(&mut args).unwrap();
    register_launcher_options(&mut args).unwrap();
    let mut full = vec!["bitcoind", "-datadir=/"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args.select_base_params(ChainType::Regtest);
    args.soft_set_bool_arg("-server", true);
    args
}

/// A binder that binds nothing: each address it is asked for counts as bound, unless it is one of
/// those it refuses, with the reason `taken`. It keeps the addresses it was asked for, in order.
#[derive(Default)]
struct Pretend {
    refuse: Vec<SocketAddr>,
    asked: Vec<SocketAddr>,
}

impl Binder for Pretend {
    fn bind(&mut self, to: SocketAddr, client_name: &str) -> Result<SocketAddr, Vec<u8>> {
        assert_eq!(client_name, CLIENT);
        self.asked.push(to);
        if self.refuse.contains(&to) {
            Err(b"taken".to_vec())
        } else {
            Ok(to)
        }
    }
}

fn options(argv: &[&str]) -> Result<EdgeSetup, RpcOptionsError> {
    rpc_options(
        &args(argv),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut Pretend::default(),
    )
}

/// Core's line for each endpoint it binds (`core:src/httpserver.cpp:1367`): the host as the option
/// gave it.
fn binding(host: &str, port: u16) -> (Level, String) {
    (
        Level::Info,
        format!("Binding RPC on address {host} port {port}"),
    )
}

fn ok(argv: &[&str]) -> EdgeSetup {
    options(argv).unwrap_or_else(|error| panic!("{argv:?}: {error:?}"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn lines(log: &[(Level, Vec<u8>)]) -> Vec<(Level, String)> {
    log.iter()
        .map(|(level, line)| (*level, text(line)))
        .collect()
}

/// The init error of a bad option: `Error: <text>` with Core's own text.
#[track_caller]
fn init_error(argv: &[&str]) -> String {
    match options(argv) {
        Err(RpcOptionsError::Init(error)) => text(&error),
        other => panic!("{argv:?}: {other:?}"),
    }
}

/// Core's failed `AppInitServers`: the lines logged up to the failure, and the text shown before
/// `Unable to start HTTP server. See debug log for details.`
#[track_caller]
fn server_error(argv: &[&str]) -> (Vec<(Level, String)>, Option<String>) {
    match options(argv) {
        Err(RpcOptionsError::HttpServer { log, shown }) => {
            (lines(&log), shown.as_deref().map(text))
        }
        other => panic!("{argv:?}: {other:?}"),
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn hmac(salt: &[u8], password: &[u8]) -> String {
    let mut engine = HmacEngine::<sha256::HashEngine>::new(salt);
    engine.input(password);
    hex_str(engine.finalize().as_ref())
}

/// What a start without RPC options gives: loopback on the chain's port, the cookie, Core's defaults
/// (`core:src/httpserver.cpp:208-239`, `core:src/httpserver.h:33-47`, `core:src/httprpc.cpp:248-277`).
#[test]
fn the_defaults_are_cores() {
    let setup = ok(&[]);
    let config = &setup.config;
    assert_eq!(config.chain, Chain::Regtest);
    assert_eq!(config.client_name, CLIENT);
    assert_eq!(config.binds, [addr("[::1]:18443"), addr("127.0.0.1:18443")]);
    assert!(config.allow.is_empty());
    // The cookie is hashed with a random salt as Core does it (core:src/httprpc.cpp:284-295), before it crosses.
    let (salt, password) = ("5a".repeat(16), "ab".repeat(32));
    assert_eq!(
        config.auth,
        [AuthEntry {
            user: Secret::new("__cookie__"),
            salt: Secret::new(salt.clone()),
            hash: Secret::new(hmac(salt.as_bytes(), password.as_bytes())),
        }]
    );
    assert!(config.whitelist.is_empty());
    assert!(!config.whitelist_default);
    assert_eq!(
        config.limits,
        Limits {
            rpc_threads: 16,
            rpc_work_queue: 64,
            rpc_server_timeout: 30,
            rpc_max_connections: 16,
        }
    );
    assert!(config.log.is_empty());
    // getrpcinfo's logpath (core:src/rpc/server.cpp:239, core:src/init/common.cpp:51).
    assert_eq!(config.log_path, PathBuf::from("/regtest/debug.log"));
    assert!(!config.log_ips);
    assert_eq!(config.node_health, None);
    assert_eq!(config.mock_time, None);
    assert!(config.add_nodes.is_empty());
    // The cookie in the chain's data directory (core:src/rpc/request.cpp:91-101).
    let cookie = setup.cookie_file.as_ref().unwrap();
    assert_eq!(cookie.path, PathBuf::from("/regtest/.cookie"));
    assert_eq!(cookie.tmp, PathBuf::from("/regtest/.cookie.tmp"));
    assert_eq!(cookie.mode, None);
    assert_eq!(
        lines(&setup.bind_log),
        [binding("::1", 18443), binding("127.0.0.1", 18443)]
    );
    assert_eq!(
        lines(&setup.auth_log),
        [(
            Level::Info,
            "Using random cookie authentication.".to_owned()
        )]
    );
    // Each chain has its own port (core:src/chainparamsbase.cpp:43-53).
    for (chain, port) in [
        (ChainType::Main, 8332),
        (ChainType::Testnet, 18332),
        (ChainType::Testnet4, 48332),
        (ChainType::Signet, 38332),
    ] {
        let setup =
            rpc_options(&args(&[]), chain, CLIENT, &ENTROPY, &mut Pretend::default()).unwrap();
        assert_eq!(
            setup.config.binds[1],
            SocketAddr::from(([127, 0, 0, 1], port))
        );
    }
}

/// `EdgeSetup::with_node` and `edge_config`: the node's socket and health address (LA-067).
#[test]
fn the_node_link_is_the_managed_nodes_socket_and_health_address() {
    let link = rbw_launcher_core::NodeLink {
        rpc_socket: PathBuf::from("/data/regtest/rbitcoin/rpc.sock"),
        health: addr("127.0.0.1:40111"),
    };
    let mut binder = Pretend::default();
    let setup = edge_config(
        &args(&[]),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut binder,
        &link,
    )
    .unwrap();
    assert_eq!(
        setup.config.node,
        NodeLink::Unix {
            path: PathBuf::from("/data/regtest/rbitcoin/rpc.sock")
        }
    );
    assert_eq!(setup.config.node_health, Some(addr("127.0.0.1:40111")));
}

/// `EdgeSetup::with_start_calls`: what the edge asks of the node when that starts to serve (LA-057), from the options
/// of the node.
#[test]
fn what_the_node_is_asked_for_when_it_serves_comes_from_its_options() {
    let given = |argv: &[&str]| -> (Option<u64>, Vec<String>) {
        let args = args(argv);
        let setup = rpc_options(
            &args,
            ChainType::Regtest,
            CLIENT,
            &ENTROPY,
            &mut Pretend::default(),
        );
        let found = evaluate(&args, ChainType::Regtest).unwrap();
        let config = setup.unwrap().with_start_calls(&found).config;
        (config.mock_time, config.add_nodes)
    };
    assert_eq!(given(&[]), (None, Vec::new()));
    let argv = [
        "-addnode=node.example",
        "-mocktime=1700000000",
        "-addnode=1.2.3.4:9000",
        "-connect=1.2.3.5",
    ];
    let peers = ["node.example", "1.2.3.4:9000"].map(str::to_owned);
    assert_eq!(given(&argv), (Some(1_700_000_000), peers.to_vec()));
}

/// `-server=0`: no address, nothing bound, no credential, no cookie (`core:src/init.cpp:1633-1637`);
/// the port checks still apply (`:1600`).
#[test]
fn without_server_there_is_nothing_to_listen_on() {
    let mut binder = Pretend::default();
    let argv = [
        "-server=0",
        "-rpcallowip=bad",
        "-rpcauth=bad",
        "-rpcpassword=x",
    ];
    let setup = rpc_options(
        &args(&argv),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut binder,
    )
    .unwrap();
    assert!(binder.asked.is_empty());
    assert!(setup.bind_log.is_empty());
    assert!(setup.config.binds.is_empty());
    assert!(setup.config.auth.is_empty());
    assert!(setup.cookie_file.is_none());
    assert!(setup.auth_log.is_empty());
    assert_eq!(
        init_error(&["-server=0", "-rpcport=0"]),
        "Invalid port specified in -rpcport: '0'"
    );
}

/// `CheckHostPortOptions` (`core:src/init.cpp:1288-1326`, `core:src/common/messages.cpp:148-151`);
/// `core:test/functional/rpc_bind.py:48-59`.
#[test]
fn a_bad_port_is_cores_init_error() {
    for value in ["0", "65536", "-1", "x", "8332a", ""] {
        assert_eq!(
            init_error(&[&format!("-rpcport={value}")]),
            format!("Invalid port specified in -rpcport: '{value}'")
        );
    }
    // A negated option reads as "0".
    assert_eq!(
        init_error(&["-norpcport"]),
        "Invalid port specified in -rpcport: '0'"
    );
    for value in ["127.0.0.1:0", "127.0.0.1:65536", "[::1]:x", "host:"] {
        assert_eq!(
            init_error(&[&format!("-rpcbind={value}")]),
            format!("Invalid port specified in -rpcbind: '{value}'")
        );
    }
    // Checked whether or not -rpcallowip makes -rpcbind count.
    assert_eq!(
        init_error(&["-rpcallowip=127.0.0.1", "-rpcbind=127.0.0.1:0"]),
        "Invalid port specified in -rpcbind: '127.0.0.1:0'"
    );
    // The low sixteen bits of a good port are used as they are.
    let setup = ok(&["-rpcport=65535"]);
    assert_eq!(setup.config.binds[1], addr("127.0.0.1:65535"));
}

/// `-rpcmaxconnections` below one (`core:src/init.cpp:1079-1083`), whatever `-server` says.
#[test]
fn rpcmaxconnections_must_be_positive() {
    let error = "-rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP.";
    for value in ["0", "-1", "x"] {
        let args = args(&[&format!("-rpcmaxconnections={value}")]);
        assert_eq!(
            text(&check_parameter_interaction(&args).unwrap_err()),
            error
        );
    }
    assert_eq!(check_parameter_interaction(&args(&[])), Ok(()));
    assert_eq!(
        check_parameter_interaction(&args(&["-rpcmaxconnections=1"])),
        Ok(())
    );
}

/// `GetBindAddresses` (`core:src/httpserver.cpp:208-239`): both options or loopback, with Core's warning
/// for the one given alone; `core:test/functional/rpc_bind.py:30-46`, `:139-162`.
#[test]
fn rpcbind_counts_only_with_rpcallowip() {
    let setup = ok(&["-rpcallowip=10.0.0.0/8"]);
    assert_eq!(
        setup.config.binds,
        [addr("[::1]:18443"), addr("127.0.0.1:18443")]
    );
    assert_eq!(
        lines(&setup.bind_log),
        [
            (
                Level::Warning,
                "Option -rpcallowip was specified without -rpcbind; this doesn't usually make sense"
                    .to_owned()
            ),
            binding("::1", 18443),
            binding("127.0.0.1", 18443),
        ]
    );
    // The subnet is kept: it allows nobody the loopback listener would not.
    assert_eq!(
        setup.config.allow,
        [Subnet {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8
        }]
    );

    let setup = ok(&["-rpcbind=0.0.0.0"]);
    assert_eq!(
        setup.config.binds,
        [addr("[::1]:18443"), addr("127.0.0.1:18443")]
    );
    assert_eq!(
        lines(&setup.bind_log),
        [
            (
                Level::Warning,
                "Option -rpcbind was ignored because -rpcallowip was not specified, refusing to allow everyone to connect".to_owned()
            ),
            binding("::1", 18443),
            binding("127.0.0.1", 18443),
        ]
    );

    // Both: each -rpcbind with its own port or -rpcport's.
    let setup = ok(&[
        "-rpcallowip=127.0.0.1",
        "-rpcport=18555",
        "-rpcbind=127.0.0.1",
        "-rpcbind=[::1]:18666",
        "-rpcbind=::ffff:127.0.0.2",
        "-rpcbind=0.0.0.0:18777",
    ]);
    assert_eq!(
        setup.config.binds,
        [
            addr("127.0.0.1:18555"),
            addr("[::1]:18666"),
            addr("127.0.0.2:18555"),
            addr("0.0.0.0:18777"),
        ]
    );
    // The host as the option gave it; the warning for every interface before its bind
    // (core:src/httpserver.cpp:1367-1372).
    assert_eq!(
        lines(&setup.bind_log),
        [
            binding("127.0.0.1", 18555),
            binding("::1", 18666),
            binding("::ffff:127.0.0.2", 18555),
            binding("0.0.0.0", 18777),
            (
                Level::Warning,
                "The RPC server is not safe to expose to untrusted networks such as the public internet"
                    .to_owned()
            ),
        ]
    );
}

/// `core:src/httpserver.cpp:1368-1387`: a name is no address here, and with none left the server is
/// not started.
#[test]
fn a_bind_address_that_does_not_resolve_is_skipped_and_none_left_fails() {
    let setup = ok(&[
        "-rpcallowip=127.0.0.1",
        "-rpcbind=localhost",
        "-rpcbind=127.0.0.1:18999",
    ]);
    assert_eq!(setup.config.binds, [addr("127.0.0.1:18999")]);
    assert_eq!(
        lines(&setup.bind_log),
        [
            binding("localhost", 18443),
            (
                Level::Warning,
                "Could not bind RPC on address localhost port 18443: Address lookup failed."
                    .to_owned()
            ),
            binding("127.0.0.1", 18999),
        ]
    );
    assert_eq!(
        server_error(&["-rpcallowip=127.0.0.1", "-rpcbind=nowhere.invalid"]),
        (
            vec![
                binding("nowhere.invalid", 18443),
                (
                    Level::Warning,
                    "Could not bind RPC on address nowhere.invalid port 18443: Address lookup failed."
                        .to_owned()
                ),
                (
                    Level::Error,
                    "Unable to bind any endpoint for RPC server".to_owned()
                ),
            ],
            None
        )
    );
}

/// `core:src/httpserver.cpp:1363-1387` through the binder: an address that cannot be bound is Core's
/// warning after its line, and the others are bound; `binds` is what was bound, in order.
#[test]
fn an_address_that_cannot_be_bound_is_a_warning() {
    let mut binder = Pretend {
        refuse: vec![addr("[::1]:18443")],
        ..Pretend::default()
    };
    let setup = rpc_options(
        &args(&[]),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut binder,
    )
    .unwrap();
    assert_eq!(binder.asked, [addr("[::1]:18443"), addr("127.0.0.1:18443")]);
    assert_eq!(setup.config.binds, [addr("127.0.0.1:18443")]);
    assert_eq!(
        lines(&setup.bind_log),
        [
            binding("::1", 18443),
            (
                Level::Warning,
                "Binding RPC on address [::1]:18443 failed: taken".to_owned()
            ),
            binding("127.0.0.1", 18443),
        ]
    );
    assert!(setup.cookie_file.is_some());
}

/// Nothing bound: Core's warnings, then its error (`core:src/httpserver.cpp:1385`) and the failed
/// start, before the credentials are looked at (`core:src/init.cpp:781-787`): a bad `-rpcauth` says
/// nothing then.
#[test]
fn nothing_bound_is_cores_failed_start() {
    let mut binder = Pretend {
        refuse: vec![addr("[::1]:18443"), addr("127.0.0.1:18443")],
        ..Pretend::default()
    };
    let error = rpc_options(
        &args(&["-rpcauth=bad"]),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut binder,
    );
    let Err(RpcOptionsError::HttpServer { log, shown }) = error else {
        panic!("{error:?}");
    };
    assert_eq!(shown, None);
    assert_eq!(
        lines(&log),
        [
            binding("::1", 18443),
            (
                Level::Warning,
                "Binding RPC on address [::1]:18443 failed: taken".to_owned()
            ),
            binding("127.0.0.1", 18443),
            (
                Level::Warning,
                "Binding RPC on address 127.0.0.1:18443 failed: taken".to_owned()
            ),
            (
                Level::Error,
                "Unable to bind any endpoint for RPC server".to_owned()
            ),
        ]
    );
}

/// The product's binder on real sockets: what the options name is bound and held, a port already
/// taken is Core's warning with Core's reason (`core:src/httpserver.cpp:774`), and the sockets go
/// with the binder.
#[test]
fn the_real_binder_binds_and_holds_the_listeners() {
    use std::net::{TcpListener, TcpStream};
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = busy.local_addr().unwrap();
    let free = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    let mut held = RpcListeners::new();
    let setup = rpc_options(
        &args(&[
            "-rpcallowip=127.0.0.1",
            &format!("-rpcbind={taken}"),
            &format!("-rpcbind={free}"),
        ]),
        ChainType::Regtest,
        CLIENT,
        &ENTROPY,
        &mut held,
    )
    .unwrap();
    assert_eq!(setup.config.binds, [free]);
    assert_eq!(held.addrs(), [free]);
    assert_eq!(
        lines(&setup.bind_log)[1],
        (
            Level::Warning,
            format!(
                "Binding RPC on address {taken} failed: Unable to bind to {taken} on this computer. {CLIENT} is probably already running."
            )
        )
    );
    // Listening, with nobody accepting: the kernel completes the connection.
    drop(TcpStream::connect(free).unwrap());
    drop(held);
    assert!(TcpStream::connect(free).is_err());
}

/// `InitHTTPAllowList` (`core:src/httpserver.cpp:90-114`) with `LookupSubNet`; the error text of
/// `core:test/functional/rpc_bind.py:84-101`.
#[test]
fn rpcallowip_takes_cores_subnet_forms_and_refuses_the_rest() {
    let subnet = |addr: &str, prefix: u8| Subnet {
        addr: addr.parse().unwrap(),
        prefix,
    };
    let setup = ok(&[
        "-rpcallowip=1.2.3.4",
        "-rpcallowip=1.2.3.0/24",
        "-rpcallowip=1.2.0.0/255.255.0.0",
        "-rpcallowip=0.0.0.0/0",
        "-rpcallowip=::/0",
        "-rpcallowip=fe80::/10",
        "-rpcallowip=fc00::1",
    ]);
    assert_eq!(
        setup.config.allow,
        [
            subnet("1.2.3.4", 32),
            subnet("1.2.3.0", 24),
            subnet("1.2.0.0", 16),
            subnet("0.0.0.0", 0),
            subnet("::", 0),
            subnet("fe80::", 10),
            subnet("fc00::1", 128),
        ]
    );
    let invalid = |value: &str| {
        format!(
            "Invalid -rpcallowip subnet specification: {value}. Valid values are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0."
        )
    };
    for value in [
        "1.2.3.4/33",
        "1.2.3.4/255.0.255.0",
        "host",
        "1.2.3.4/",
        "::1/129",
        "",
    ] {
        assert_eq!(
            server_error(&[&format!("-rpcallowip={value}")]),
            (vec![], Some(invalid(value))),
            "{value}"
        );
    }
    // With CJDNS reachable an fc00::/8 address is CJDNS: no mask, and alone it admits no TCP peer
    // (core:src/init.cpp:1602-1626, core:src/netbase.cpp:961-968; rpc_bind.py:84-101).
    assert_eq!(
        server_error(&["-rpcallowip=fc00::/80", "-cjdnsreachable"]),
        (vec![], Some(invalid("fc00::/80")))
    );
    assert!(
        ok(&["-rpcallowip=fc00::1", "-cjdnsreachable"])
            .config
            .allow
            .is_empty()
    );
    // -onlynet without cjdns leaves CJDNS unreachable: the address is IPv6 again.
    assert_eq!(
        ok(&["-rpcallowip=fc00::/80", "-cjdnsreachable", "-onlynet=ipv4"])
            .config
            .allow,
        [subnet("fc00::", 80)]
    );
}

/// `InitRPCAuthentication` (`core:src/httprpc.cpp:248-337`) with `-rpcpassword`: Core's two lines, and
/// the pair hashed with a fresh salt before it leaves the launcher (LA-212, TR-024).
#[test]
fn a_plain_password_crosses_only_as_a_salted_hmac() {
    let setup = ok(&["-rpcuser=alice", "-rpcpassword=canary-pass"]);
    assert!(setup.cookie_file.is_none());
    let salt = "5a".repeat(16);
    assert_eq!(
        setup.config.auth,
        [AuthEntry {
            user: Secret::new("alice"),
            salt: Secret::new(salt.clone()),
            hash: Secret::new(hmac(salt.as_bytes(), b"canary-pass")),
        }]
    );
    assert_eq!(
        lines(&setup.auth_log),
        [
            (Level::Info, "Using rpcuser/rpcpassword authentication.".to_owned()),
            (
                Level::Warning,
                "The use of rpcuser/rpcpassword is less secure, because credentials are configured in plain text. It is recommended that locally-run instances switch to cookie-based auth, or otherwise to use hashed rpcauth credentials. See share/rpcauth in the source directory for more information.".to_owned()
            ),
        ]
    );
    // The password is in no field of what the edge is told, in no line, and not in Debug output.
    let shown = format!("{setup:?}");
    assert!(!shown.contains("canary-pass"), "{shown}");
    // An empty -rpcpassword is no password: the cookie (core:src/httprpc.cpp:253).
    assert!(
        ok(&["-rpcuser=alice", "-rpcpassword="])
            .cookie_file
            .is_some()
    );
}

/// `-rpcauth` (`core:src/httprpc.cpp:298-312`): `<user>:<salt>$<hash>` split at every colon and every
/// dollar sign; anything else fails the start. The values of `core:test/functional/rpc_users.py:157-182`.
#[test]
fn rpcauth_is_parsed_as_core_parses_it() {
    let setup = ok(&["-rpcauth=rt:f8b3$4e49", "-rpcauth=:$", "-rpcauth=u:$"]);
    // The first is the cookie's.
    let entries: Vec<(String, String, String)> = setup
        .config
        .auth
        .iter()
        .skip(1)
        .map(|entry| {
            (
                text(entry.user.expose()),
                text(entry.salt.expose()),
                text(entry.hash.expose()),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            ("rt".into(), "f8b3".into(), "4e49".into()),
            (String::new(), String::new(), String::new()),
            ("u".into(), String::new(), String::new()),
        ]
    );
    assert_eq!(
        lines(&setup.auth_log),
        [
            (
                Level::Info,
                "Using random cookie authentication.".to_owned()
            ),
            (Level::Info, "Using rpcauth authentication.".to_owned()),
        ]
    );
    // core:test/functional/rpc_users.py:157-176: empty and malformed values, alone or among good ones.
    for bad in [
        "",
        "\"\"",
        "foo",
        "foo:bar",
        "foo:bar:baz",
        "foo$bar:baz",
        "foo$bar$baz",
        "a:b$c$d",
    ] {
        let (log, shown) = server_error(&["-rpcauth=rt:f8b3$4e49", &format!("-rpcauth={bad}")]);
        assert_eq!(shown, None);
        assert_eq!(
            log.last().unwrap(),
            &(Level::Warning, "Invalid -rpcauth argument.".to_owned()),
            "{bad}"
        );
    }
    // -norpcauth drops the values before it (rpc_users.py:178-182), and leaves the cookie.
    let setup = ok(&["-rpcauth=rt:f8b3$4e49", "-rpcauth=u:$", "-norpcauth"]);
    assert_eq!(setup.config.auth.len(), 1);
    assert!(setup.cookie_file.is_some());
}

/// `-rpccookieperms` and `-rpccookiefile` (`core:src/httprpc.cpp:253-276`,
/// `core:src/util/fs_helpers.cpp:310-324`, `core:src/rpc/request.cpp:91-101`;
/// `core:test/functional/rpc_users.py:86-119`).
#[test]
fn the_cookie_options_are_cores() {
    for (word, mode) in [("owner", 0o600), ("group", 0o640), ("all", 0o644)] {
        let setup = ok(&[&format!("-rpccookieperms={word}")]);
        assert_eq!(setup.cookie_file.unwrap().mode, Some(mode));
    }
    // After the binds, as Core checks the credentials after it binds (core:src/init.cpp:781-787).
    assert_eq!(
        server_error(&["-rpccookieperms=world"]),
        (
            vec![
                binding("::1", 18443),
                binding("127.0.0.1", 18443),
                (
                    Level::Error,
                    "Invalid -rpccookieperms=world; must be one of 'owner', 'group', or 'all'."
                        .to_owned()
                ),
            ],
            None
        )
    );
    // A relative file is in the chain's data directory, an absolute one where it says.
    let cookie = ok(&["-rpccookiefile=sub/my.cookie"]).cookie_file.unwrap();
    assert_eq!(cookie.path, PathBuf::from("/regtest/sub/my.cookie"));
    assert_eq!(cookie.tmp, PathBuf::from("/regtest/sub/my.cookie.tmp"));
    let cookie = ok(&["-rpccookiefile=/elsewhere/c"]).cookie_file.unwrap();
    assert_eq!(cookie.path, PathBuf::from("/elsewhere/c"));
    // -norpccookiefile: no cookie, and Core's line (core:test/functional/rpc_users.py:121-138).
    let setup = ok(&["-norpccookiefile"]);
    assert!(setup.cookie_file.is_none() && setup.config.auth.is_empty());
    assert_eq!(
        lines(&setup.auth_log),
        [(
            Level::Info,
            "RPC authentication cookie file generation is disabled.".to_owned()
        )]
    );
}

/// `-rpcwhitelist` and `-rpcwhitelistdefault` (`core:src/httprpc.cpp:314-334`): one entry per user,
/// repeated entries intersected; an entry without a colon leaves an existing set alone and gives a new
/// user the empty set. `core:test/functional/rpc_whitelist.py`.
#[test]
fn whitelists_are_merged_as_core_merges_them() {
    let setup = ok(&[
        "-rpcwhitelist=user1:getbestblockhash,getblockcount",
        "-rpcwhitelist=user1:getblockcount, getbestblockhash",
        "-rpcwhitelist=user2:getblockcount",
        "-rpcwhitelist=user2:getbestblockhash",
        "-rpcwhitelist=user3",
        "-rpcwhitelist=user4:getblockcount",
        "-rpcwhitelist=user4",
        "-rpcwhitelist=user5:",
    ]);
    let config = setup.config;
    assert!(config.whitelist_default);
    let lists: Vec<(String, Vec<String>)> = config
        .whitelist
        .iter()
        .map(|entry| {
            (
                text(entry.user.as_slice()),
                entry
                    .methods
                    .iter()
                    .map(|method| text(method.as_slice()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        lists,
        [
            (
                "user1".into(),
                vec!["getbestblockhash".into(), "getblockcount".into()]
            ),
            ("user2".into(), vec![]),
            ("user3".into(), vec![]),
            ("user4".into(), vec!["getblockcount".into()]),
            ("user5".into(), vec![String::new()]),
        ]
    );
    assert!(
        !ok(&["-rpcwhitelist=a:b", "-rpcwhitelistdefault=0"])
            .config
            .whitelist_default
    );
    assert!(ok(&["-rpcwhitelistdefault"]).config.whitelist_default);
    assert!(!ok(&[]).config.whitelist_default);
}

/// The limits with Core's bounds (`core:src/httpserver.cpp:1360-1399`), the debug categories with
/// their levels (`core:src/init/common.cpp:62-107`), and `-logips`.
#[test]
fn limits_log_categories_and_logips_are_passed_on() {
    let setup = ok(&[
        "-rpcthreads=0",
        "-rpcworkqueue=-5",
        "-rpcservertimeout=-1",
        "-rpcmaxconnections=3",
        "-debug=http",
        "-debug=rpc",
        "-debug=net",
        "-loglevel=rpc:trace",
        "-logips",
    ]);
    assert_eq!(
        setup.config.limits,
        Limits {
            rpc_threads: 1,
            rpc_work_queue: 1,
            rpc_server_timeout: 0,
            rpc_max_connections: 3,
        }
    );
    let categories: Vec<(String, LogLevel)> = setup
        .config
        .log
        .iter()
        .map(|LogCategory { name, level }| (name.clone(), *level))
        .filter(|(name, _)| name == "http" || name == "rpc")
        .collect();
    assert_eq!(
        categories,
        [
            ("http".to_owned(), LogLevel::Debug),
            ("rpc".to_owned(), LogLevel::Trace),
        ]
    );
    assert!(setup.config.log_ips);
    // A category at level info is on all the same; -debugexclude takes it out.
    let setup = ok(&[
        "-debug=http",
        "-debug=rpc",
        "-loglevel=http:info",
        "-debugexclude=rpc",
    ]);
    assert_eq!(
        setup.config.log,
        [LogCategory {
            name: "http".to_owned(),
            level: LogLevel::Info,
        }]
    );
}

/// `-debug=net -loglevel=net:info`: Core's `logging` lists `net` as active, since its list reads the categories and
/// not their levels (`core:src/logging.cpp:156-159`, `:287-295`); the level says only whether the category's debug
/// lines are written (`:161-172`). So the edge, which answers `logging`, is told of every category that is on, at its
/// level, whether that is its own or the global one (`core:src/init/common.cpp:62-79`), and the last value of a
/// category's own level wins (`core:src/logging.cpp:606-618`).
#[test]
fn a_category_at_level_info_is_on_for_the_edge() {
    let named = |argv: &[&str]| -> Vec<(String, String)> {
        ok(argv)
            .config
            .log
            .iter()
            .map(|category| (category.name.clone(), format!("{:?}", category.level)))
            .collect()
    };
    let pair = |name: &str, level: &str| (name.to_owned(), level.to_owned());
    assert_eq!(
        named(&["-debug=net", "-loglevel=net:info"]),
        [pair("net", "Info")]
    );
    assert_eq!(
        named(&[
            "-debug=http",
            "-debug=rpc",
            "-loglevel=info",
            "-loglevel=rpc:trace"
        ]),
        [pair("http", "Info"), pair("rpc", "Trace")]
    );
    assert_eq!(
        named(&["-debug=http", "-loglevel=http:info", "-loglevel=http:debug"]),
        [pair("http", "Debug")]
    );
    // A level turns nothing on.
    assert_eq!(
        named(&["-loglevel=net:info", "-loglevel=info"]),
        Vec::<(String, String)>::new()
    );
}
