//! `FakeHealth`: the node's health listener, with answers a test sets.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rbw_http::{Request, RequestMethod};

use crate::fake_node::publish_listener_addr;
use crate::net::{Endpoint, Handler, Plan, Server, lock, unix_now};
use crate::reply;

/// One route's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Route {
    fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".into(),
            body: body.as_bytes().to_vec(),
        }
    }
}

struct Routes {
    routes: Mutex<HashMap<String, Route>>,
    seen: Mutex<Vec<String>>,
}

impl Handler for Routes {
    fn handle(&self, _connection: u64, request: Request) -> Plan {
        let target = String::from_utf8_lossy(request.uri()).into_owned();
        let path = target.split('?').next().unwrap_or_default().to_owned();
        lock(&self.seen).push(target);
        let route = lock(&self.routes).get(&path).cloned();
        let now = unix_now();
        let bytes = match route {
            // axum: an unknown path is an empty 404, a known one with another method an empty 405.
            None => reply::node(404, &[], b"", now),
            Some(_) if !matches!(request.method(), RequestMethod::Get | RequestMethod::Head) => {
                reply::node(405, &[("allow", "GET,HEAD")], b"", now)
            }
            Some(route) => {
                let headers = [("content-type", route.content_type.as_str())];
                let mut bytes = reply::node(route.status, &headers, &route.body, now);
                if request.method() == RequestMethod::Head {
                    bytes.truncate(bytes.len().saturating_sub(route.body.len()));
                }
                bytes
            }
        };
        Plan::send(bytes)
    }
}

/// An in-process stand-in for the health listener of `rbitcoin-node`: `GET /healthz`, `/readyz` and
/// `/progress` on TCP, no authentication (`rbitcoin:crates/rbitcoin-node/src/health.rs:348-353`).
///
/// It starts as a node that follows the tip: `/healthz` answers 200 `ok\n`, `/readyz` 200 `ok\n`,
/// `/progress` 200 `{"finished":null,"phase":"following","stage":null}` (`:393-395`, `:412-424`,
/// `:430-470`).
pub struct FakeHealth {
    routes: Arc<Routes>,
    server: Server,
}

impl FakeHealth {
    /// Listens on `127.0.0.1`, on a port the kernel picks.
    pub fn start() -> io::Result<Self> {
        Self::start_at(SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    /// Listens on `addr`.
    pub fn start_at(addr: SocketAddr) -> io::Result<Self> {
        let routes = Arc::new(Routes {
            routes: Mutex::new(HashMap::new()),
            seen: Mutex::new(Vec::new()),
        });
        let handler = Arc::clone(&routes) as Arc<dyn Handler>;
        let server = Server::start(&Endpoint::Tcp(addr), handler, false)?;
        let health = Self { routes, server };
        health.set_route("/healthz", 200, "text/plain; charset=utf-8", b"ok\n");
        health.set_ready();
        health.set_progress(br#"{"finished":null,"phase":"following","stage":null}"#);
        Ok(health)
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        match self.server.endpoint() {
            Endpoint::Tcp(addr) => *addr,
            Endpoint::Unix(..) => SocketAddr::from(([0, 0, 0, 0], 0)),
        }
    }

    /// Writes the bound address to `<datadir>/run/health.addr`, where the node publishes it
    /// (`rbitcoin:crates/rbitcoin-node/src/run.rs:565`). Gives the file's path.
    pub fn publish(&self, datadir: &Path) -> io::Result<PathBuf> {
        publish_listener_addr(datadir, "health", self.addr())
    }

    /// Sets what `path` answers to GET: any status, type and body.
    pub fn set_route(&self, path: &str, status: u16, content_type: &str, body: &[u8]) -> &Self {
        let route = Route {
            status,
            content_type: content_type.to_owned(),
            body: body.to_vec(),
        };
        lock(&self.routes.routes).insert(path.to_owned(), route);
        self
    }

    /// `/readyz` answers 200 `ok\n`: the node follows the tip.
    pub fn set_ready(&self) -> &Self {
        lock(&self.routes.routes).insert("/readyz".into(), Route::text(200, "ok\n"));
        self
    }

    /// `/readyz` answers 503 `not ready: <reason>\n`. The node's reasons are its phase names
    /// (`opening`, `starting`, `catch-up`, `indexing`, `stopping`) and texts such as `initial block
    /// download` (`rbitcoin:crates/rbitcoin-node/src/health.rs:76-85`, `:204-228`).
    pub fn set_not_ready(&self, reason: &str) -> &Self {
        let route = Route::text(503, &format!("not ready: {reason}\n"));
        lock(&self.routes.routes).insert("/readyz".into(), route);
        self
    }

    /// `/progress` answers 200 `application/json` with this body, which the node writes with sorted
    /// keys and no final newline.
    pub fn set_progress(&self, json: &[u8]) -> &Self {
        self.set_route("/progress", 200, "application/json", json)
    }

    /// The request-targets asked for so far, in order.
    pub fn requests(&self) -> Vec<String> {
        lock(&self.routes.seen).clone()
    }

    /// Stops and joins the threads. Dropping the value does the same.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for FakeHealth {
    fn drop(&mut self) {
        self.server.stop();
    }
}
