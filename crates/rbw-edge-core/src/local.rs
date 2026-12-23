//! What the edge answers itself, and the state behind it: Core's warmup flag and status
//! (`core:src/rpc/server.cpp:42-45`, `:689-714`), its list of running commands (`:48-75`), and the
//! bodies of `help`, `stop` and `getrpcinfo` (`:127-247`), of `getopenrpcinfo` and `rpc.discover`
//! (`:571-608`), of `getzmqnotifications` and of `syncwithvalidationinterfacequeue`. Requirements:
//! `spec/01-transport.md` TR-070, TR-072 to TR-075.

use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rbw_json::Value;
use rbw_rpc_model::{
    DUMP_ALL_COMMAND_CONVERSIONS, Method, Owner, RpcError, RpcErrorCode, help_result,
};

use crate::log::Log;
use crate::pool::lock;

/// Core's status while its RPC server is in warmup and nothing has reported yet
/// (`core:src/rpc/server.cpp:45`).
const WARMUP_STARTED: &str = "RPC server started";

/// Core's `fRPCInWarmup` and `rpcWarmupStatus` under their mutex (`core:src/rpc/server.cpp:42-45`).
#[derive(Debug)]
pub(crate) struct Warmup {
    /// `None` once warmup is over; until then the status every call is answered with.
    status: Mutex<Option<String>>,
}

impl Warmup {
    /// In warmup, with Core's first status.
    pub(crate) fn new() -> Self {
        Self {
            status: Mutex::new(Some(WARMUP_STARTED.to_owned())),
        }
    }

    /// Port of `SetRPCWarmupFinished` (`core:src/rpc/server.cpp:701-706`): warmup ends, for good.
    pub(crate) fn finish(&self) {
        *lock(&self.status) = None;
    }

    /// The check `CRPCTable::execute` starts with (`core:src/rpc/server.cpp:861-866`), TR-037:
    /// while in warmup every call, whatever its method, is `RPC_IN_WARMUP` with the status.
    pub(crate) fn check(&self) -> Result<(), RpcError> {
        match lock(&self.status).as_deref() {
            Some(status) => Err(RpcError::new(RpcErrorCode::InWarmup, status)),
            None => Ok(()),
        }
    }
}

/// Core's `g_rpc_server_info.active_commands` (`core:src/rpc/server.cpp:48-60`): the commands being
/// run, in the order they started.
#[derive(Debug, Default)]
pub(crate) struct ActiveCommands {
    list: Mutex<Vec<(u64, &'static str, Instant)>>,
    next: Mutex<u64>,
}

/// Core's `RPCCommandExecution` (`core:src/rpc/server.cpp:62-75`): a command is in the list for as
/// long as this lives.
pub(crate) struct Execution<'a> {
    commands: &'a ActiveCommands,
    id: u64,
}

impl ActiveCommands {
    /// Enters a command. The list holds at most one entry per worker thread.
    pub(crate) fn enter(&self, method: &'static str) -> Execution<'_> {
        let id = {
            let mut next = lock(&self.next);
            *next = next.wrapping_add(1);
            *next
        };
        lock(&self.list).push((id, method, Instant::now()));
        Execution { commands: self, id }
    }

    /// The `active_commands` of `getrpcinfo` (`core:src/rpc/server.cpp:228-235`): method and running
    /// time in microseconds.
    fn to_value(&self) -> Value {
        let mut active_commands = Value::array();
        for (_, method, start) in lock(&self.list).iter() {
            let micros = i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
            let mut entry = Value::object();
            // `entry` is an object and `active_commands` an array: nothing to refuse.
            let _ = entry.push_kv("method", Value::str(*method));
            let _ = entry.push_kv("duration", Value::int(micros));
            let _ = active_commands.push(entry);
        }
        active_commands
    }
}

impl Drop for Execution<'_> {
    fn drop(&mut self) {
        lock(&self.commands.list).retain(|(id, _, _)| *id != self.id);
    }
}

/// The methods the edge answers from its own state. Which methods these are is decided in
/// `rpc::route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Local {
    /// `help` (TR-073).
    Help,
    /// `stop` (TR-072).
    Stop,
    /// `getrpcinfo` (TR-074).
    GetRpcInfo,
    /// `getopenrpcinfo` (TR-075).
    GetOpenRpcInfo,
    /// `rpc.discover` (TR-075).
    RpcDiscover,
    /// `getzmqnotifications`: no notifier exists, so the list is empty
    /// (`core:src/zmq/zmqrpc.cpp:23-58`).
    GetZmqNotifications,
    /// `syncwithvalidationinterfacequeue` (`core:src/rpc/blockchain.cpp:513-528`): null. The edge
    /// has no queue; with a wallet this is where its barrier goes (`spec/04-chain-sync.md` CS-062).
    SyncWithValidationInterfaceQueue,
    /// `logging` (`core:src/rpc/node.cpp:228-310`): Core's categories, read and changed at run time.
    /// The node's own `logging` names rbitcoin's prefixes, which are not Core's set (`TR-080`).
    Logging,
}

/// What a local method reads of the server.
pub(crate) struct LocalContext<'a> {
    /// `CLIENT_NAME`, for the `stop` reply.
    pub(crate) client_name: &'a str,
    /// The path `getrpcinfo` reports.
    pub(crate) log_path: &'a [u8],
    /// The running commands.
    pub(crate) active: &'a ActiveCommands,
    /// The OpenRPC document of this listener, made at the first call that asks for it.
    pub(crate) openrpc: &'a OnceLock<Vec<u8>>,
    /// The process's log, whose categories `logging` reads and changes.
    pub(crate) log: &'a Log,
    /// Whether there are wallet processes.
    pub(crate) wallets: bool,
}

/// The recorded `getopenrpcinfo` of the 32.1 release binary, hidden methods and arguments left out
/// (`conformance/probes/core-32.1/results/openrpc.json`): data, compiled in.
const OPENRPC_RECORDING: &[u8] =
    include_bytes!("../../../conformance/probes/core-32.1/results/openrpc.json");

/// The OpenRPC document of the methods `served` accepts (TR-075), as compact JSON text: the
/// recording with the entries of `methods` that are not served taken out, in the recording's order,
/// which is Core's (`core:src/rpc/server.cpp:913`). `openrpc` and `info` are the binary's.
fn openrpc_document(served: impl Fn(&Method) -> bool) -> Vec<u8> {
    let recording = Value::read(OPENRPC_RECORDING).unwrap_or_default();
    let mut doc = Value::object();
    for (key, value) in recording.keys().iter().zip(recording.values()) {
        let value = if key == b"methods" {
            let mut methods = Value::array();
            for entry in value.values() {
                let name = entry.find_value("name").val_bytes();
                if rbw_rpc_model::method(name).is_some_and(&served) {
                    let _ = methods.push(entry.clone());
                }
            }
            methods
        } else {
            value.clone()
        };
        let _ = doc.push_kv_end(key.clone(), value);
    }
    doc.write()
}

/// Runs a local method on its positional parameters, which `Method::prepare` has checked. The
/// second value says that `stop` was called: the caller tells the launcher once the reply is
/// written.
///
/// `served` says which methods this listener answers: `help` lists and knows only those, and the
/// OpenRPC document holds only those, as in a Core built without the others (TR-073, TR-075).
pub(crate) fn run(
    which: Local,
    params: &Value,
    context: &LocalContext<'_>,
    served: impl Fn(&Method) -> bool + Copy,
) -> Result<(Vec<u8>, bool), RpcError> {
    let done = |value: Value| Ok((value.write(), false));
    match which {
        // `core:src/rpc/server.cpp:143-152`
        Local::Help => {
            let command = params.at(0);
            let command = (!command.is_null()).then(|| command.val_bytes());
            // The conversions are those of the whole command table, a method nobody here answers included: a
            // client's own table has it (TR-073). The wallet's are left out with the wallet, as in Core.
            let dump = command == Some(DUMP_ALL_COMMAND_CONVERSIONS.as_bytes());
            let whole = |m: &Method| context.wallets || m.owner != Owner::Wallet;
            done(help_result(command, |m| {
                if dump { whole(m) } else { served(m) }
            }))
        }
        // `core:src/rpc/server.cpp:170-179`. Core asks for the shutdown first, sleeps and answers;
        // the edge sleeps, answers and then tells the launcher (`rbw_ipc::Message::StopRequested`).
        Local::Stop => {
            let wait = params.at(0);
            if wait.is_num() {
                let millis = wait
                    .get_int::<i32>()
                    .map_err(|e| RpcError::new(RpcErrorCode::MiscError, e.to_string()))?;
                // `UninterruptibleSleep` of a negative time returns at once.
                thread::sleep(Duration::from_millis(u64::try_from(millis).unwrap_or(0)));
            }
            let result = Value::str(format!("{} stopping", context.client_name));
            Ok((result.write(), true))
        }
        // `core:src/rpc/server.cpp:226-245`
        Local::GetRpcInfo => {
            let mut result = Value::object();
            let _ = result.push_kv("active_commands", context.active.to_value());
            let _ = result.push_kv("logpath", Value::str(context.log_path));
            done(result)
        }
        // `core:src/rpc/server.cpp:584-588`. The recording is of `show_hidden=false`: no record
        // of the binary holds the hidden methods and arguments, so the other answer cannot be
        // given and is refused in the edge's own words.
        Local::GetOpenRpcInfo if params.at(0).is_true() => Err(RpcError::new(
            RpcErrorCode::MiscError,
            "getopenrpcinfo: the document with hidden commands and arguments is not available",
        )),
        // `core:src/rpc/server.cpp:603-606`
        Local::GetOpenRpcInfo | Local::RpcDiscover => {
            let document = context.openrpc.get_or_init(|| openrpc_document(served));
            Ok((document.clone(), false))
        }
        Local::GetZmqNotifications => done(Value::array()),
        Local::SyncWithValidationInterfaceQueue => done(Value::NULL),
        // `core:src/rpc/node.cpp:247-310`: `include` first, then `exclude`, each name applied as it
        // comes; an unknown one is -8 `unknown logging category <name>` after the names before it
        // took effect. An element that is not a string is `get_str`'s type error.
        Local::Logging => {
            for (index, enable) in [(0, true), (1, false)] {
                let names = params.at(index);
                if !names.is_array() {
                    continue;
                }
                for entry in names.values() {
                    let name = entry.get_str_bytes().map_err(|error| {
                        RpcError::new(RpcErrorCode::TypeError, error.to_string())
                    })?;
                    let applied = if enable {
                        context.log.enable(name)
                    } else {
                        context.log.disable(name)
                    };
                    if !applied {
                        let mut message = b"unknown logging category ".to_vec();
                        message.extend_from_slice(name);
                        return Err(RpcError::new(RpcErrorCode::InvalidParameter, message));
                    }
                }
            }
            let mut result = Value::object();
            for (name, active) in context.log.categories() {
                let _ = result.push_kv(name, Value::bool(active));
            }
            done(result)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw_rpc_model::Owner;

    static OPENRPC: OnceLock<Vec<u8>> = OnceLock::new();
    static LOG: Log = Log::new();

    fn context_with<'a>(active: &'a ActiveCommands, log: &'a Log) -> LocalContext<'a> {
        LocalContext {
            client_name: "Test Core",
            log_path: b"/data/regtest/debug.log",
            active,
            openrpc: &OPENRPC,
            log,
            wallets: false,
        }
    }

    fn context(active: &ActiveCommands) -> LocalContext<'_> {
        context_with(active, &LOG)
    }

    fn all(_: &Method) -> bool {
        true
    }

    fn text(result: Result<(Vec<u8>, bool), RpcError>) -> String {
        String::from_utf8(result.unwrap().0).unwrap()
    }

    /// TR-037, TR-070 (`core:src/rpc/server.cpp:45`, `:861-866`, `:701-706`).
    #[test]
    fn warmup_answers_28_with_cores_status_until_it_is_finished() {
        let warmup = Warmup::new();
        let error = warmup.check().unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InWarmup);
        assert_eq!(error.code.code(), -28);
        assert_eq!(error.message, b"RPC server started");
        warmup.finish();
        assert_eq!(warmup.check(), Ok(()));
        warmup.finish();
        assert_eq!(warmup.check(), Ok(()));
    }

    /// TR-074 (`core:src/rpc/server.cpp:62-75`, `:226-245`): commands are listed in the order they
    /// started and leave the list when they end. `core:test/functional/interface_rpc.py:99-105`
    /// reads one entry, the call itself, and the log's path; `feature_shutdown.py:26` reads two.
    #[test]
    fn getrpcinfo_lists_the_running_commands_and_the_log_path() {
        let active = ActiveCommands::default();
        let params = Value::array();
        let run_it = || {
            let _itself = active.enter("getrpcinfo");
            Value::read(text(run(
                Local::GetRpcInfo,
                &params,
                &context(&active),
                all,
            )))
            .unwrap()
        };

        let info = run_it();
        assert_eq!(
            info.keys(),
            [b"active_commands".to_vec(), b"logpath".to_vec()]
        );
        assert_eq!(
            info.find_value("logpath").get_str().unwrap(),
            "/data/regtest/debug.log"
        );
        let commands = info.find_value("active_commands");
        assert_eq!(commands.len(), 1);
        assert_eq!(
            commands.at(0).keys(),
            [b"method".to_vec(), b"duration".to_vec()]
        );
        assert_eq!(
            commands.at(0).find_value("method").get_str().unwrap(),
            "getrpcinfo"
        );
        assert!(
            commands
                .at(0)
                .find_value("duration")
                .get_int::<i64>()
                .unwrap()
                >= 0
        );

        let waiting = active.enter("waitfornewblock");
        let info = run_it();
        let methods: Vec<&str> = info
            .find_value("active_commands")
            .values()
            .iter()
            .map(|entry| entry.find_value("method").get_str().unwrap())
            .collect();
        assert_eq!(methods, ["waitfornewblock", "getrpcinfo"]);
        drop(waiting);
        assert_eq!(run_it().find_value("active_commands").len(), 1);
        assert!(lock(&active.list).is_empty());
    }

    /// TR-072 (`core:src/rpc/server.cpp:158`, `:175-178`): the reply names the client, and a
    /// `wait` that is a number is slept.
    #[test]
    fn stop_answers_with_the_client_name_and_says_so() {
        let active = ActiveCommands::default();
        let (result, stop) = run(Local::Stop, &Value::array(), &context(&active), all).unwrap();
        assert_eq!(result, b"\"Test Core stopping\"");
        assert!(stop);

        let started = Instant::now();
        let wait = Value::read("[30]").unwrap();
        assert!(run(Local::Stop, &wait, &context(&active), all).unwrap().1);
        assert!(started.elapsed() >= Duration::from_millis(30));
        // A negative wait is no wait, and null is no number.
        for params in ["[-1000000]", "[null]"] {
            let started = Instant::now();
            let params = Value::read(params).unwrap();
            assert!(run(Local::Stop, &params, &context(&active), all).unwrap().1);
            assert!(started.elapsed() < Duration::from_secs(60));
        }
        // `getInt<int>` of a number that is no int is Core's runtime error, which is -1.
        for params in ["[1.5]", "[3000000000]", "[1e3]"] {
            let params = Value::read(params).unwrap();
            let error = run(Local::Stop, &params, &context(&active), all).unwrap_err();
            assert_eq!(
                (error.code, error.message.as_slice()),
                (RpcErrorCode::MiscError, &b"JSON integer out of range"[..])
            );
        }
    }

    /// `core:test/functional/rpc_help.py:134` and TR-073: `help` knows the served methods only.
    #[test]
    fn help_goes_through_the_served_set() {
        let active = ActiveCommands::default();
        let help = |params: &str, served: fn(&Method) -> bool| {
            let params = Value::read(params).unwrap();
            let json = text(run(Local::Help, &params, &context(&active), served));
            Value::read(json).unwrap()
        };
        assert_eq!(
            help(r#"["foo"]"#, all).get_str().unwrap(),
            "help: unknown command: foo"
        );
        assert!(
            help(r#"["stop"]"#, all)
                .get_str()
                .unwrap()
                .starts_with("stop\n")
        );
        let no_wallet = |m: &Method| m.owner != Owner::Wallet;
        assert_eq!(
            help(r#"["getbalance"]"#, no_wallet).get_str().unwrap(),
            "help: unknown command: getbalance"
        );
        let listing = help("[]", no_wallet);
        let listing = listing.get_str().unwrap();
        assert!(listing.starts_with("== Blockchain ==\n"), "{listing}");
        assert!(!listing.contains("== Wallet =="));
        assert!(listing.contains("\n== Control ==\n"));
        assert_eq!(help("[null]", no_wallet).get_str().unwrap(), listing);
        // The dump is not the listing: it has every method, but none of a wallet that is not there.
        let dumped = |wallets: bool| -> Vec<String> {
            let params = Value::read(r#"["dump_all_command_conversions"]"#).unwrap();
            let context = LocalContext {
                wallets,
                ..context(&active)
            };
            let json = text(run(Local::Help, &params, &context, |_| false));
            let rows = Value::read(json).unwrap();
            let name = |row: &Value| row.at(0).get_str().unwrap().to_owned();
            rows.values().iter().map(name).collect()
        };
        let (without, with) = (dumped(false), dumped(true));
        assert!(with.len() > without.len());
        for absent in ["dumptxoutset", "setban"] {
            let method = rbw_rpc_model::method(absent).unwrap();
            assert_eq!(method.owner, Owner::NodeAbsent, "{absent}");
            assert!(without.iter().any(|name| name == absent), "{absent}");
        }
        assert!(with.iter().any(|name| name == "getbalance"));
        assert!(!without.iter().any(|name| name == "getbalance"));
    }

    /// TR-075 and `core:test/functional/rpc_openrpc.py:27-41`: the document's three members, the
    /// methods in Core's order, none that is not served.
    #[test]
    fn the_openrpc_document_holds_the_served_methods() {
        let names = |doc: &Value| -> Vec<String> {
            doc.find_value("methods")
                .values()
                .iter()
                .map(|entry| entry.find_value("name").get_str().unwrap().to_owned())
                .collect()
        };
        let whole = Value::read(openrpc_document(all)).unwrap();
        assert_eq!(
            whole.keys(),
            [b"openrpc".to_vec(), b"info".to_vec(), b"methods".to_vec()]
        );
        assert_eq!(whole.find_value("openrpc").get_str().unwrap(), "1.4.1");
        assert!(whole.find_value("info").is_object());
        let all_names = names(&whole);
        assert_eq!(all_names.len(), 157);
        assert!(all_names.is_sorted());
        assert!(all_names.iter().any(|name| name == "rpc.discover"));
        assert!(all_names.iter().any(|name| name == "getbalance"));

        let no_wallet = |m: &Method| m.owner != Owner::Wallet;
        let narrowed = names(&Value::read(openrpc_document(no_wallet)).unwrap());
        assert!(narrowed.len() < all_names.len());
        assert!(
            narrowed.iter().all(|name| {
                rbw_rpc_model::method(name).is_some_and(|m| m.owner != Owner::Wallet)
            })
        );
        assert!(narrowed.iter().any(|name| name == "getblockcount"));

        // `stop` shows no hidden argument, and `rpc.discover` takes none.
        let params_of = |name: &str| {
            whole
                .find_value("methods")
                .values()
                .iter()
                .find(|entry| entry.find_value("name").val_bytes() == name.as_bytes())
                .map(|entry| entry.find_value("params").len())
        };
        assert_eq!(params_of("stop"), Some(0));
        assert_eq!(params_of("rpc.discover"), Some(0));
    }

    #[test]
    fn the_other_local_methods() {
        let active = ActiveCommands::default();
        let run_it =
            |which, params: &str| run(which, &Value::read(params).unwrap(), &context(&active), all);
        assert_eq!(text(run_it(Local::GetZmqNotifications, "[]")), "[]");
        assert_eq!(
            text(run_it(Local::SyncWithValidationInterfaceQueue, "[]")),
            "null"
        );
        let discovered = text(run_it(Local::RpcDiscover, "[]"));
        assert_eq!(text(run_it(Local::GetOpenRpcInfo, "[]")), discovered);
        assert_eq!(text(run_it(Local::GetOpenRpcInfo, "[false]")), discovered);
        assert_eq!(text(run_it(Local::GetOpenRpcInfo, "[null]")), discovered);
        let error = run_it(Local::GetOpenRpcInfo, "[true]").unwrap_err();
        assert_eq!(error.code, RpcErrorCode::MiscError);
    }

    /// `core:test/functional/feature_logging.py:103-123` and `core:src/rpc/node.cpp:247-310`: every
    /// category is answered, `include` goes on before `exclude` comes off, and an unknown name is -8
    /// after the names before it took effect.
    #[test]
    fn logging_answers_every_category_and_changes_them_in_order() {
        let active = ActiveCommands::default();
        let log = Log::new();
        let run_it = |params: &str| {
            run(
                Local::Logging,
                &Value::read(params).unwrap(),
                &context_with(&active, &log),
                all,
            )
        };

        let reply = Value::read(text(run_it("[]"))).unwrap();
        assert_eq!(reply.len(), 30);
        assert_eq!(
            reply.keys().first().map(Vec::as_slice),
            Some(&b"addrman"[..])
        );
        assert_eq!(reply.keys().last().map(Vec::as_slice), Some(&b"zmq"[..]));
        assert!(reply.values().iter().all(|value| !value.is_true()));

        // A name in both arrays ends up off: `include` is applied first.
        let reply = Value::read(text(run_it(r#"[[ "rpc", "http" ], [ "http" ]]"#))).unwrap();
        assert!(reply.find_value("rpc").is_true());
        assert!(!reply.find_value("http").is_true());
        let reply = Value::read(text(run_it(r#"[["all"]]"#))).unwrap();
        assert!(reply.values().iter().all(Value::is_true));
        let reply = Value::read(text(run_it(r#"[[], ["1"]]"#))).unwrap();
        assert!(reply.values().iter().all(|value| !value.is_true()));

        // Names before the unknown one have taken effect; the error stops the rest.
        let error = run_it(r#"[[ "net", "abc" ]]"#).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParameter);
        assert_eq!(error.message, b"unknown logging category abc");
        let reply = Value::read(text(run_it("[]"))).unwrap();
        assert!(reply.find_value("net").is_true());
        assert!(!reply.find_value("rpc").is_true());

        // An element that is not a string is `get_str`'s error.
        let error = run_it("[[1]]").unwrap_err();
        assert_eq!(error.code, RpcErrorCode::TypeError);
        assert_eq!(
            error.message,
            b"JSON value of type number is not of expected type string"
        );

        // The deprecated name warns and changes nothing.
        let before = text(run_it("[]"));
        assert_eq!(text(run_it(r#"[["libevent"]]"#)), before);
    }

    /// A category the launcher names at level `info` (`-debug=net -loglevel=net:info`, or a global
    /// `-loglevel=info`) is on: `logging` lists it as active, as Core's list reads the categories and not
    /// their levels (`core:src/logging.cpp:156-159`, `:287-295`), and it writes no debug line
    /// (`:161-172`), not even once `logging` has turned it off and on again: no call changes a level.
    #[test]
    fn logging_lists_a_category_at_info_as_active_and_it_writes_no_debug_line() {
        use crate::log::Category;
        use rbw_ipc::{LogCategory, LogLevel};

        let active = ActiveCommands::default();
        let log = Log::new();
        log.set_categories(&[
            LogCategory {
                name: "http".into(),
                level: LogLevel::Info,
            },
            LogCategory {
                name: "net".into(),
                level: LogLevel::Info,
            },
            LogCategory {
                name: "rpc".into(),
                level: LogLevel::Debug,
            },
        ]);
        let run_it = |params: &str| {
            run(
                Local::Logging,
                &Value::read(params).unwrap(),
                &context_with(&active, &log),
                all,
            )
        };
        let on = |reply: &Value| -> Vec<String> {
            reply
                .keys()
                .iter()
                .zip(reply.values())
                .filter(|(_, value)| value.is_true())
                .map(|(key, _)| String::from_utf8(key.clone()).unwrap())
                .collect()
        };

        let reply = Value::read(text(run_it("[]"))).unwrap();
        assert_eq!(reply.len(), 30);
        assert_eq!(on(&reply), ["http", "net", "rpc"]);
        assert!(!log.accepts(Category::Http));
        assert!(log.accepts(Category::Rpc));

        let reply = Value::read(text(run_it(r#"[[], ["http"]]"#))).unwrap();
        assert_eq!(on(&reply), ["net", "rpc"]);
        let reply = Value::read(text(run_it(r#"[["http"]]"#))).unwrap();
        assert_eq!(on(&reply), ["http", "net", "rpc"]);
        assert!(!log.accepts(Category::Http));
    }
}
