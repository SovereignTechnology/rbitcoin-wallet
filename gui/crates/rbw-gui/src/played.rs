//! The whole program for the tests: with a window that nobody sees, and a node that is only played.

use std::collections::VecDeque;

use iced::Size;
use rbw_gui_core::Now;
use rbw_gui_core::console::Failure;
use rbw_gui_core::format::LocalTime;
use rbw_gui_core::text::Tr;
use rbw_gui_core::window::{Reply, Request};
use rbw_json::Value;

use crate::app::{App, Effect, Message, Setup};
use crate::screen::Screen;
use crate::settings::Kept;
use crate::views;

/// The time of the last block of the played chain, in seconds.
pub(crate) const TIP: i64 = 1_700_000_000;

/// How large the window is.
pub(crate) const SIZE: Size = Size::new(850.0, 550.0);

/// What a node answers.
pub(crate) type Node = fn(&Request) -> Reply;

/// The program, and what it wanted.
pub(crate) struct Played {
    pub(crate) app: App,
    pub(crate) now: Now,
    /// What was asked of the node, but for the questions that the window repeats by itself.
    pub(crate) called: Vec<String>,
    /// What was to be done outside, but for what the node is asked and when to wake.
    pub(crate) done: Vec<Effect>,
    pub(crate) node: Node,
}

impl Played {
    /// The program as it starts, a minute after the last block.
    pub(crate) fn new(node: Node, change: impl FnOnce(&mut Setup)) -> Played {
        let now = Now {
            unix_millis: (TIP + 60) * 1000,
            millis: 0,
        };
        let mut setup = Setup {
            tr: Tr::english(),
            now,
            local,
            product: "rbitcoin-wallet",
            version: "v0.0.1",
            chain: "signet",
            help:
                "rbitcoin-wallet version v0.0.1\n\nOptions:\n\n  -min\n       Start minimized\n\n"
                    .to_owned(),
            datadir: Some("/srv/node/signet".to_owned()),
            kept: Kept::default(),
            pays: false,
        };
        change(&mut setup);
        let mut app = App::new(setup);
        let effects = app.start();
        let mut played = Played {
            app,
            now,
            called: Vec::new(),
            done: Vec::new(),
            node,
        };
        played.follow(effects);
        played
    }

    /// The window that shows it.
    pub(crate) fn screen(self) -> Screen<Played, Message> {
        Screen::new(
            SIZE,
            self,
            |played| views::window(&played.app),
            Played::hear,
        )
        .of_the_program()
    }

    /// Something happens.
    pub(crate) fn hear(&mut self, message: Message) {
        let effects = self.app.update(message, self.now);
        self.follow(effects);
    }

    /// Time goes by.
    pub(crate) fn wait(&mut self, millis: i64) {
        self.now.unix_millis += millis;
        self.now.millis += millis;
        self.hear(Message::Woke);
    }

    /// Does what is to be done, until there is nothing more. The node answers at once.
    fn follow(&mut self, effects: Vec<Effect>) {
        let mut effects = VecDeque::from(effects);
        while let Some(effect) = effects.pop_front() {
            match effect {
                Effect::Ask(ask, request) => {
                    self.note(&request);
                    let reply = (self.node)(&request);
                    effects.extend(self.app.update(Message::Heard(ask, reply), self.now));
                }
                Effect::Wake(_) => {}
                effect => self.done.push(effect),
            }
        }
    }

    fn note(&mut self, request: &Request) {
        let Request::Call(call) = request else {
            return;
        };
        let is_action = ["disconnectnode", "setban", "setnetworkactive"].contains(&call.method);
        if is_action {
            let params: Vec<String> = call.params.values().iter().map(text).collect();
            self.called
                .push(format!("{} {}", call.method, params.join(" ")));
        }
    }
}

fn text(value: &Value) -> String {
    String::from_utf8_lossy(&value.write()).into_owned()
}

/// Everything happens on one day.
pub(crate) fn local(_: i64) -> LocalTime {
    LocalTime {
        year: 2023,
        month: 11,
        day: 14,
        weekday: 1,
        hour: 22,
        minute: 13,
        second: 20,
    }
}

pub(crate) fn json(text: &str) -> Value {
    Value::read(text).expect("JSON")
}

/// An error of the endpoint.
pub(crate) fn error(code: i64, message: &str) -> Reply {
    let error = json(&format!(r#"{{"code":{code},"message":"{message}"}}"#));
    Reply::Call(Err(Failure::Rpc(error)))
}

const PEERS: &str = r#"[
    {"id":2,"addr":"203.0.113.4:38333","addrbind":"192.0.2.1:50000","addrlocal":"198.51.100.9:50000","network":"ipv4",
     "services":"0000000000000c09","servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"],"relaytxes":true,
     "lastsend":1700000050,"lastrecv":1700000058,"last_transaction":1700000000,"last_block":0,"bytessent":1500000,
     "bytesrecv":2500000,"conntime":1699910000,"timeoffset":-2,"pingtime":0.0421,"minping":0.0299,"version":70016,
     "subver":"/Satoshi:32.1.0/","inbound":false,"bip152_hb_to":true,"bip152_hb_from":true,"presynced_headers":-1,
     "synced_headers":230000,"synced_blocks":230000,"inflight":[],"addr_relay_enabled":true,"addr_processed":1003,
     "addr_rate_limited":0,"permissions":[],"minfeefilter":0.00001,"connection_type":"outbound-full-relay",
     "transport_protocol_type":"v2","session_id":"00"},
    {"id":5,"addr":"pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:38333","network":"onion",
     "services":"0000000000000409","servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED"],"relaytxes":true,
     "bytessent":52000,"bytesrecv":870000,"conntime":1699996000,"minping":0.412,"pingtime":0.5,"version":70016,
     "subver":"/Satoshi:30.0.0/","inbound":false,"connection_type":"block-relay-only","transport_protocol_type":"v1"},
    {"id":9,"addr":"[2001:db8::7]:51234","network":"ipv6","services":"0000000000000000","servicesnames":[],
     "relaytxes":false,"bytessent":900,"bytesrecv":120,"conntime":1700000040,"version":70015,"subver":"/some-tool:0.3/",
     "inbound":true,"connection_type":"inbound","transport_protocol_type":"v1"}]"#;

/// Core, when it has caught up.
pub(crate) fn core(request: &Request) -> Reply {
    let Request::Call(call) = request else {
        return Reply::Get(None);
    };
    let reply = match call.method {
        "getblockchaininfo" => {
            r#"{"chain":"signet","blocks":230000,"headers":230000,"time":1700000000,"verificationprogress":1.0}"#
        }
        "getnetworkinfo" => {
            r#"{"subversion":"/Satoshi:32.1.0/","connections":3,"connections_in":1,"connections_out":2,
                "networkactive":true,"localaddresses":[{"address":"198.51.100.9","port":38333,"score":1}],
                "networks":[{"name":"ipv4","proxy":""},{"name":"ipv6","proxy":""}],"warnings":[]}"#
        }
        "help" => {
            let help = "== Blockchain ==\ngetbestblockhash\ngetblock \"blockhash\"\ngetblockcount\n\n== Control ==\n\
                        help\nstop\n\n== Network ==\ndisconnectnode ( \"address\" nodeid )\ngetpeerinfo\nlistbanned\n\
                        setban \"subnet\" \"command\" ( bantime absolute )\nsetnetworkactive state";
            return Reply::Call(Ok(Value::str(help)));
        }
        "getpeerinfo" => PEERS,
        "listbanned" => {
            r#"[{"address":"203.0.113.6/32","banned_until":1700090000},
                {"address":"203.0.113.9/32","banned_until":1700090000}]"#
        }
        "getnettotals" => r#"{"totalbytesrecv":2500000,"totalbytessent":1500000,"timemillis":5}"#,
        "getmempoolinfo" => r#"{"size":12,"usage":21000,"maxmempool":300000000}"#,
        "uptime" => "90000",
        "getrpcinfo" => r#"{"active_commands":[],"logpath":"/srv/node/signet/debug.log"}"#,
        _ => "null",
    };
    Reply::Call(Ok(json(reply)))
}

/// Core in its first hours: sixteen weeks behind, through a proxy, and with something to say.
pub(crate) fn behind(request: &Request) -> Reply {
    let Request::Call(call) = request else {
        return Reply::Get(None);
    };
    let reply = match call.method {
        "getblockchaininfo" => {
            r#"{"chain":"signet","blocks":120000,"headers":230000,"time":1690000000,"verificationprogress":0.41}"#
        }
        "getnetworkinfo" => {
            r#"{"subversion":"/Satoshi:32.1.0/","connections":3,"connections_in":1,"connections_out":2,
                "networkactive":false,"networks":[{"name":"ipv4","proxy":"127.0.0.1:9050"},
                {"name":"ipv6","proxy":"127.0.0.1:9050"}],"warnings":["This is one.","This is another."]}"#
        }
        _ => return core(request),
    };
    Reply::Call(Ok(json(reply)))
}

/// A node that has no list of banned addresses and cannot leave the network, as ours.
pub(crate) fn ours(request: &Request) -> Reply {
    match request {
        Request::Call(call) if call.method == "help" => {
            let help = "== Network ==\ndisconnectnode ( \"address\" nodeid )\ngetpeerinfo";
            Reply::Call(Ok(Value::str(help)))
        }
        Request::Call(call) if call.method == "listbanned" => error(-32601, "Method not found"),
        Request::Call(call) if call.method == "disconnectnode" => {
            error(-29, "Node not found in connected nodes")
        }
        _ => core(request),
    }
}
