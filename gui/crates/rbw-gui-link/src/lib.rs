//! How the GUI reaches the RPC endpoint and the node's health routes: HTTP on this machine and nothing else
//! (`spec/08-gui.md` GU-101, GU-104).
//!
//! Every function waits for its answer, so the program calls it on a thread of its own. Every request has its own
//! connection, as `bitcoin-cli`'s have: the endpoint takes sixteen (`core:src/httpserver.h:47`), and one that is kept
//! would be missing to its other clients for as long as the window is open. Only the calls of one console line share
//! one, for as long as the line runs.

mod attach;
mod endpoint;
mod http;
mod owner;

use std::net::SocketAddr;
use std::time::Duration;

use rbw_gui_core::console::{Answer, Command, answer};
use rbw_gui_core::text::Tr;
use rbw_gui_core::window::{Reply, Request};

pub use attach::attach;
pub use endpoint::{Credential, Endpoint};

/// How long the window waits for what it asks by itself. Qt would stand still for as long as the node is busy.
const POLL: Duration = Duration::from_secs(30);

/// How long a health route may take. It answers from what the node holds in memory.
const ROUTE: Duration = Duration::from_secs(2);

/// The largest body of a health route that is read. `/metrics` has some 20 KB.
const ROUTE_MAX: u64 = 1024 * 1024;

/// What answers the node window's questions.
#[derive(Clone, Debug)]
pub struct Link {
    /// The language of the reasons it gives.
    pub tr: Tr,
    /// The RPC endpoint.
    pub endpoint: Endpoint,
    /// The node's health listener, when the launcher has said where it is.
    pub health: Option<SocketAddr>,
}

impl Link {
    /// The answer to one question of the window.
    #[must_use]
    pub fn ask(&self, request: &Request) -> Reply {
        match request {
            Request::Call(call) => Reply::Call(self.endpoint.call(
                &self.tr,
                "/",
                call.method,
                &call.params,
                Some(POLL),
            )),
            Request::Get(route) => Reply::Get(self.get(route)),
        }
    }

    /// What the console shows for a command. It waits for as long as the command takes, as Qt does.
    ///
    /// A line can give the result of one call to the next. All of them go over one connection, so to one and the same
    /// program. When it ends, so does the line: another node may have the address by then, and what the first one said
    /// is not for it.
    #[must_use]
    pub fn run(&self, command: &Command) -> Answer {
        let mut talk = None;
        answer(&command.line, &mut |method, params| {
            let talk = match &mut talk {
                Some(talk) => talk,
                none => none.insert(self.endpoint.talk(&self.tr)?),
            };
            talk.call(&command.path, method, &params)
        })
    }

    /// The status and the body of a health route, `None` when no whole answer came.
    fn get(&self, route: &str) -> Option<(u16, Vec<u8>)> {
        let health = self.health.filter(|health| endpoint::is_here(*health))?;
        let head = format!("GET {route} HTTP/1.1\r\nHost: {health}\r\nConnection: close\r\n\r\n");
        let until = http::Deadline::after(Some(ROUTE));
        let mut stream = http::connect(health, until).ok()?;
        let reply = http::exchange(&mut stream, head.as_bytes(), ROUTE_MAX, until).ok()?;
        Some((reply.status, reply.body))
    }
}

#[cfg(test)]
mod testing;

#[cfg(test)]
mod tests {

    use rbw_gui_core::rpc::Call;
    use rbw_json::Value;

    use super::*;
    use crate::testing::{Folder, json, nobody, reply, serve, serve_each};

    fn link(folder: &Folder, endpoint: SocketAddr, health: Option<SocketAddr>) -> Link {
        folder.write(".cookie", &format!("name:{}", "w".repeat(9)));
        Link {
            tr: Tr::english(),
            endpoint: Endpoint::at(endpoint, Credential::Cookie(folder.path(".cookie")))
                .expect("an address of this machine"),
            health,
        }
    }

    #[test]
    fn a_question_of_the_window_gets_its_answer() {
        let folder = Folder::new("ask");
        let (endpoint, calls) = serve(vec![reply(200, r#"{"result":7,"error":null,"id":1}"#)]);
        let (health, routes) = serve(vec![reply(503, "not ready: starting\n")]);
        let link = link(&folder, endpoint, Some(health));
        assert_eq!(
            link.ask(&Request::Call(Call::new("uptime", []))),
            Reply::Call(Ok(Value::int(7)))
        );
        assert_eq!(
            link.ask(&Request::Get("/readyz")),
            Reply::Get(Some((503, b"not ready: starting\n".to_vec())))
        );
        assert!(calls.join().expect("calls")[0].starts_with("POST / HTTP/1.1\r\n"));
        assert_eq!(
            routes.join().expect("routes")[0],
            format!("GET /readyz HTTP/1.1\r\nHost: {health}\r\nConnection: close\r\n\r\n")
        );
    }

    #[test]
    fn a_route_that_nobody_answers_is_none() {
        let folder = Folder::new("routes");
        let gone = nobody();
        let (cut, thread) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok".to_vec(),
        ]);
        let elsewhere = "192.0.2.1:9".parse().expect("an address");
        for health in [None, Some(gone), Some(cut), Some(elsewhere)] {
            let link = link(&folder, gone, health);
            assert_eq!(link.ask(&Request::Get("/metrics")), Reply::Get(None));
        }
        thread.join().expect("the server");
    }

    #[test]
    fn a_console_line_can_make_several_calls_of_the_chosen_wallet() {
        let folder = Folder::new("console");
        let (endpoint, calls) = serve_each(vec![vec![
            reply(200, r#"{"result":"aa","error":null,"id":1}"#),
            reply(200, r#"{"result":{"height":0},"error":null,"id":1}"#),
        ]]);
        let command = Command {
            line: "getblock(getblockhash(0) 1)[height]".to_owned(),
            path: "/wallet/a%20b".to_owned(),
        };
        let link = link(&folder, endpoint, None);
        assert_eq!(link.run(&command), Answer::Reply("0".to_owned()));
        let calls = calls.join().expect("calls");
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .all(|call| call.starts_with("POST /wallet/a%20b HTTP/1.1\r\n"))
        );
        assert_eq!(json(&calls[1]).find_value("params"), &{
            let mut params = Value::array();
            params
                .push_all([Value::str("aa"), Value::int(1)])
                .expect("an array");
            params
        });
    }

    #[test]
    fn a_console_line_stops_when_its_connection_ends_between_two_calls() {
        let folder = Folder::new("two-nodes");
        // The second connection would reach another node at the same address.
        let (endpoint, calls) = serve_each(vec![
            vec![reply(200, r#"{"result":"aa","error":null,"id":1}"#)],
            vec![reply(200, r#"{"result":"sent","error":null,"id":1}"#)],
        ]);
        let command = Command {
            line: "sendtoaddress(getnewaddress(), 1)".to_owned(),
            path: "/wallet/a".to_owned(),
        };
        let link = link(&folder, endpoint, None);
        let Answer::Error(text) = link.run(&command) else {
            panic!("it went on");
        };
        let whys = [
            "Error: The connection broke",
            "Error: The reply cannot be read",
        ];
        assert!(whys.iter().any(|why| text.starts_with(why)), "{text}");
        // The next line is another matter, and it is the first that the other node hears.
        let next = Command {
            line: "uptime".to_owned(),
            path: "/".to_owned(),
        };
        assert_eq!(link.run(&next), Answer::Reply("sent".to_owned()));
        let calls = calls.join().expect("calls");
        let methods = calls
            .iter()
            .map(|call| json(call).find_value("method").write());
        assert_eq!(
            methods.collect::<Vec<_>>(),
            [&b"\"getnewaddress\""[..], b"\"uptime\""]
        );
    }
}
