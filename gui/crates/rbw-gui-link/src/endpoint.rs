//! Calls of the RPC endpoint, as `bitcoin-cli` makes them (`core:src/bitcoin-cli.cpp:1155-1272`).

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rbw_coreutil::encode_base64;
use rbw_gui_core::console::Failure;
use rbw_gui_core::format::clean;
use rbw_gui_core::text::{Msg, Tr};
use rbw_gui_core::texts::own;
use rbw_json::Value;

use crate::http::{self, Deadline, Trouble};
use crate::owner::Users;

/// The largest reply that is read: the one our own endpoint passes on (`spec/01` TR-106).
const REPLY_MAX: u64 = 256 * 1024 * 1024;

/// What Core and our own endpoint say with a 503 (`core:src/httpserver.cpp:168`, `:194`). Something else that listens
/// there could say anything.
const BUSY: [&str; 2] = [
    "Work queue depth exceeded",
    "Request rejected during server shutdown",
];

/// What the endpoint knows us by.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// The file with the cookie that a node writes at its start. It is read for every call: a node that was started
    /// again has another one, and none of them stays in memory.
    Cookie(PathBuf),
    /// `user:password`.
    Password(Vec<u8>),
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credential::Cookie(path) => f.debug_tuple("Cookie").field(path).finish(),
            Credential::Password(_) => f.write_str("Password(<redacted>)"),
        }
    }
}

impl Credential {
    /// `GetAuthCookie` (`core:src/rpc/request.cpp`): the first line of the file.
    fn read(&self) -> io::Result<Vec<u8>> {
        const MAX: u64 = 4096;
        let path = match self {
            Credential::Password(password) => return Ok(password.clone()),
            Credential::Cookie(path) => path,
        };
        let mut line = Vec::new();
        let mut file = BufReader::new(File::open(path)?.take(MAX));
        file.read_until(b'\n', &mut line)?;
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        Ok(line)
    }
}

/// Where the endpoint is, and what it knows us by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Of this machine alone (GU-104). They are tried in this order.
    addresses: Vec<SocketAddr>,
    credential: Credential,
    /// Whose data directory it belongs to. With one, nothing is sent to a stranger's program.
    datadir: Option<PathBuf>,
}

/// The user a file belongs to.
fn owner(path: &Path) -> Option<u32> {
    path.metadata().ok().map(|file| file.uid())
}

/// Whether only this machine reaches an address.
pub(crate) fn is_here(address: SocketAddr) -> bool {
    address.ip().to_canonical().is_loopback()
}

/// What the system says of an error, without its number.
fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    let end = text.find(" (os error").unwrap_or(text.len());
    text.get(..end).unwrap_or_default().to_owned()
}

impl Endpoint {
    /// The endpoint at an address, `None` when others than this machine reach it.
    #[must_use]
    pub fn at(address: SocketAddr, credential: Credential) -> Option<Endpoint> {
        is_here(address).then(|| Endpoint {
            addresses: vec![address],
            credential,
            datadir: None,
        })
    }

    /// The same for a host as people write it. No name is looked up: `localhost` is this machine, and every other
    /// name is refused, for asking a name server tells it what runs here.
    #[must_use]
    pub fn of(host: &str, port: u16, credential: Credential) -> Option<Endpoint> {
        if host.eq_ignore_ascii_case("localhost") {
            return Some(Endpoint {
                addresses: vec![
                    (Ipv4Addr::LOCALHOST, port).into(),
                    (Ipv6Addr::LOCALHOST, port).into(),
                ],
                credential,
                datadir: None,
            });
        }
        Endpoint::at(SocketAddr::new(host.parse().ok()?, port), credential)
    }

    /// The same endpoint as that of a node that somebody else started, in this data directory. Any user of the machine
    /// can listen at an address that the node does not use, or not any more. So the credential and the call go only to a
    /// program of ours, of root's, of the directory's owner or of the one who wrote the cookie.
    #[must_use]
    pub fn of_the_node_in(self, datadir: &Path) -> Endpoint {
        Endpoint {
            datadir: Some(datadir.to_owned()),
            ..self
        }
    }

    /// Calls a method on a path of the endpoint, `/` or a wallet's, and waits for the result this long, or for as long
    /// as it takes.
    ///
    /// # Errors
    /// The endpoint's error, or why there was no reply.
    pub fn call(
        &self,
        tr: &Tr,
        path: &str,
        method: &str,
        params: &Value,
        wait: Option<Duration>,
    ) -> Result<Value, Failure> {
        let until = Deadline::after(wait);
        let mut talk = self.open(tr, until)?;
        talk.send(path, method, params, "Connection: close\r\n", until)
    }

    /// Several calls to one and the same program, each of which may take as long as it does.
    ///
    /// # Errors
    /// Why there is no connection.
    pub fn talk<'a>(&'a self, tr: &'a Tr) -> Result<Talk<'a>, Failure> {
        self.open(tr, Deadline::after(None))
    }

    fn open<'a>(&'a self, tr: &'a Tr, until: Deadline) -> Result<Talk<'a>, Failure> {
        let (address, stream) = self.connect(tr, until).map_err(Failure::Local)?;
        // Only now: when nobody is there, that is what to say, and Core takes the file away when it stops.
        let credential = self.credential.read().map_err(|error| {
            Failure::Local(tr.with(&own::NO_COOKIE, &[&self.cookie(), &reason(&error)]))
        })?;
        Ok(Talk {
            endpoint: self,
            tr,
            address,
            stream,
            credential,
        })
    }

    /// The first address at which the node takes a connection, or what is wrong with the first when there is none.
    fn connect(&self, tr: &Tr, until: Deadline) -> Result<(SocketAddr, TcpStream), String> {
        let mut first = None;
        for address in &self.addresses {
            let because = |msg: &Msg, why: &str| tr.with(msg, &[&address.to_string(), why]);
            let stream = http::connect(*address, until)
                .map_err(|error| because(&own::NO_CONNECTION, &reason(&error)));
            let stream = stream.and_then(|stream| match self.stranger(&stream) {
                Ok(None) => Ok(stream),
                Ok(Some(user)) => Err(because(&own::A_STRANGER, &user.to_string())),
                Err(error) => Err(because(&own::WHOSE, &reason(&error))),
            });
            match stream {
                Ok(stream) => return Ok((*address, stream)),
                Err(why) => {
                    first.get_or_insert(why);
                }
            }
        }
        // There is always one.
        Err(first.unwrap_or_default())
    }

    /// The user at the other end, when nothing may be sent there.
    fn stranger(&self, stream: &TcpStream) -> io::Result<Option<u32>> {
        let Some(datadir) = &self.datadir else {
            return Ok(None);
        };
        let cookie = match &self.credential {
            Credential::Cookie(path) => owner(path),
            Credential::Password(_) => None,
        };
        Ok(Users::of(stream)?.stranger(&[owner(datadir), cookie]))
    }

    fn cookie(&self) -> String {
        match &self.credential {
            Credential::Cookie(path) => clean(path.as_os_str().as_encoded_bytes()),
            Credential::Password(_) => String::new(),
        }
    }
}

/// One connection to the endpoint, and so one program at its other end for as long as it lasts.
pub struct Talk<'a> {
    endpoint: &'a Endpoint,
    /// The language of the reasons.
    tr: &'a Tr,
    address: SocketAddr,
    stream: TcpStream,
    credential: Vec<u8>,
}

impl Talk<'_> {
    /// Calls a method as [`Endpoint::call`] does. When the connection has ended, no other one is made.
    ///
    /// # Errors
    /// The endpoint's error, or why there was no reply.
    pub fn call(&mut self, path: &str, method: &str, params: &Value) -> Result<Value, Failure> {
        self.send(path, method, params, "", Deadline::after(None))
    }

    fn send(
        &mut self,
        path: &str,
        method: &str,
        params: &Value,
        connection: &str,
        until: Deadline,
    ) -> Result<Value, Failure> {
        let because = |msg: &Msg, args: &[&str]| Failure::Local(self.tr.with(msg, args));
        let body = body(method, params);
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\n{connection}Content-Type: application/json\r\n\
             Authorization: Basic {}\r\nContent-Length: {}\r\n\r\n",
            self.address,
            encode_base64(&self.credential),
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        let reply = http::exchange(&mut self.stream, &request, REPLY_MAX, until);
        let reply = reply.map_err(|trouble| match trouble {
            Trouble::TimedOut => because(&own::NO_REPLY_IN_TIME, &[]),
            Trouble::Broken(error) => because(&own::CONNECTION_BROKE, &[&reason(&error)]),
            Trouble::NoReply(error) => because(&own::BAD_REPLY, &[&error.to_string()]),
        })?;

        match (reply.status, &self.endpoint.credential) {
            (401, Credential::Cookie(_)) => {
                return Err(because(&own::COOKIE_REFUSED, &[&self.endpoint.cookie()]));
            }
            (401, Credential::Password(_)) => return Err(because(&own::PASSWORD_REFUSED, &[])),
            // The endpoint has too much to do, or ends, and says so.
            (503, _) => {
                let body = reply.body.trim_ascii();
                let says = BUSY.iter().find(|says| says.as_bytes() == body);
                return Err(match says {
                    Some(says) => because(&own::SERVER_SAYS, &[says]),
                    None => because(&own::HTTP_STATUS, &["503"]),
                });
            }
            // An error of a call comes with one of these when it is an old one.
            (400 | 404 | 500, _) => {}
            (status @ 400.., _) => {
                return Err(because(&own::HTTP_STATUS, &[&status.to_string()]));
            }
            _ => {}
        }
        let reply = Value::read(&reply.body).ok();
        let reply = reply.filter(|reply| reply.exists("result") || reply.exists("error"));
        let reply = reply.ok_or_else(|| because(&own::NO_JSON_RPC, &[]))?;
        match reply.find_value("error") {
            error if error.is_null() => Ok(reply.find_value("result").clone()),
            error => Err(Failure::Rpc(error.clone())),
        }
    }
}

/// `JSONRPCRequestObj` (`core:src/rpc/request.cpp`), which `bitcoin-cli` ends with a line feed.
fn body(method: &str, params: &Value) -> Vec<u8> {
    let mut request = Value::object();
    // An object takes every key.
    let _ = request.push_kv("method", Value::str(method));
    let _ = request.push_kv("params", params.clone());
    let _ = request.push_kv("id", Value::int(1));
    let _ = request.push_kv("jsonrpc", Value::str("2.0"));
    let mut body = request.write();
    body.push(b'\n');
    body
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;
    use crate::testing::{Folder, nobody, reply, serve, serve_at};

    const EN: Tr = Tr::english();

    fn at(address: SocketAddr, credential: Credential) -> Endpoint {
        Endpoint::at(address, credential).expect("an address of this machine")
    }

    fn password() -> Credential {
        Credential::Password(format!("name:{}", "w".repeat(9)).into_bytes())
    }

    /// What one call gives when the server answers this.
    fn call(answer: Vec<u8>) -> Result<Value, Failure> {
        let (address, thread) = serve(vec![answer]);
        let endpoint = at(address, password());
        let result = endpoint.call(&EN, "/", "help", &Value::array(), None);
        thread.join().expect("the server");
        result
    }

    fn local(text: &str) -> Result<Value, Failure> {
        Err(Failure::Local(text.to_owned()))
    }

    #[test]
    fn a_request_is_the_one_bitcoin_cli_sends() {
        let folder = Folder::new("request");
        let (address, thread) = serve(vec![
            reply(200, r#"{"result":null,"error":null,"id":1}"#),
            reply(200, r#"{"jsonrpc":"2.0","result":[1],"id":1}"#),
        ]);
        let endpoint = at(address, Credential::Cookie(folder.path(".cookie")));
        let mut params = Value::array();
        params.push(Value::str("a\"b")).expect("an array");
        let [one, two] = ["1", "2"].map(|digit| format!("__cookie__:{}", digit.repeat(9)));
        folder.write(".cookie", &format!("{one}\nand more"));
        let result = endpoint.call(&EN, "/wallet/a", "getblock", &params, None);
        assert_eq!(result, Ok(Value::NULL));
        // A node that was started again has another cookie.
        folder.write(".cookie", &two);
        let result = endpoint.call(&EN, "/", "help", &Value::array(), None);
        assert_eq!(result.map(|value| value.write()), Ok(b"[1]".to_vec()));
        let requests = thread.join().expect("the server");
        assert_eq!(
            requests[0],
            format!(
                "POST /wallet/a HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\
                 Content-Type: application/json\r\nAuthorization: Basic {}\r\nContent-Length: 63\r\n\r\n\
                 {{\"method\":\"getblock\",\"params\":[\"a\\\"b\"],\"id\":1,\"jsonrpc\":\"2.0\"}}\n",
                encode_base64(one.as_bytes())
            )
        );
        let two = format!("Basic {}\r\n", encode_base64(two.as_bytes()));
        assert!(requests[1].contains(&two), "{}", requests[1]);
    }

    #[test]
    fn the_endpoints_error_is_the_error_of_the_call() {
        let error = r#"{"code":-32601,"message":"Method not found"}"#;
        for status in [200, 400, 404, 500] {
            let body = format!(r#"{{"result":null,"error":{error},"id":1}}"#);
            let Err(Failure::Rpc(value)) = call(reply(status, &body)) else {
                panic!("{status}");
            };
            assert_eq!(value.write(), error.as_bytes());
        }
    }

    #[test]
    fn anything_else_is_no_answer_and_says_why() {
        let cases = [
            (reply(401, ""), "The user name and password were refused"),
            (
                reply(503, "Work queue depth exceeded\r\n"),
                "The server says: Work queue depth exceeded",
            ),
            (
                reply(503, "Request rejected during server shutdown"),
                "The server says: Request rejected during server shutdown",
            ),
            (
                reply(503, "Work queue depth exceeded, name"),
                "HTTP status 503",
            ),
            (reply(503, ""), "HTTP status 503"),
            (reply(403, ""), "HTTP status 403"),
            (reply(200, ""), "The reply is not one of a node"),
            (reply(200, "<html>"), "The reply is not one of a node"),
            (reply(200, "{}"), "The reply is not one of a node"),
            (reply(500, "[1]"), "The reply is not one of a node"),
            (
                b"SSH-2.0-server\r\n".to_vec(),
                "The reply cannot be read (HTTP reply status line malformed)",
            ),
            (
                Vec::new(),
                "The reply cannot be read (connection closed before an HTTP reply)",
            ),
        ];
        for (answer, text) in cases {
            assert_eq!(call(answer), local(text));
        }
    }

    #[test]
    fn what_is_wrong_with_the_cookie_is_said() {
        let folder = Folder::new("cookie");
        let path = folder.path(".cookie");
        let shown = path.display().to_string();
        let (address, thread) = serve_at("127.0.0.2", vec![reply(401, "")]);
        let endpoint = at(address, Credential::Cookie(path));
        let ask = || endpoint.call(&EN, "/", "help", &Value::array(), None);
        folder.write(".cookie", &format!("__cookie__:{}", "1".repeat(9)));
        assert_eq!(ask(), local(&format!("The cookie in {shown} was refused")));
        thread.join().expect("the server");

        // Nobody is there any more, and that comes before the missing file. A program that another test starts right
        // now has a copy of the socket for a moment.
        while TcpStream::connect(address).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
        folder.remove(".cookie");
        assert_eq!(
            ask(),
            local(&format!(
                "Could not connect to {address} (Connection refused)"
            ))
        );
        let _listener = TcpListener::bind(address).expect("the same port");
        assert_eq!(
            ask(),
            local(&format!(
                "The cookie file {shown} cannot be read (No such file or directory)"
            ))
        );
    }

    #[test]
    fn a_question_that_takes_too_long_is_given_up() {
        // The system takes the connection, and nobody reads from it.
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address");
        let endpoint = at(address, password());
        for wait in [Duration::ZERO, Duration::from_millis(50)] {
            let result = endpoint.call(&EN, "/", "help", &Value::array(), Some(wait));
            let Err(Failure::Local(text)) = result else {
                panic!("{result:?}");
            };
            assert!(
                text == "No reply came in time" || text.contains("timed out"),
                "{text}"
            );
        }
    }

    #[test]
    fn only_this_machine_is_asked() {
        let of = |host| Endpoint::of(host, 8332, Credential::Password(Vec::new()));
        for host in ["127.0.0.1", "127.9.8.7", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(of(host).map(|endpoint| endpoint.addresses.len()), Some(1));
        }
        for host in [
            "192.168.1.2",
            "0.0.0.0",
            "::",
            "::ffff:192.0.2.1",
            "fe80::1",
            "node.example",
            "",
        ] {
            assert_eq!(of(host), None, "{host}");
        }
        let both = of("LocalHost").expect("this machine").addresses;
        assert_eq!(
            both,
            [
                "127.0.0.1:8332".parse().expect("an address"),
                "[::1]:8332".parse().expect("an address"),
            ]
        );
    }

    #[test]
    fn a_node_that_listens_on_one_of_two_addresses_is_found() {
        let answers = vec![reply(200, r#"{"result":1,"error":null,"id":1}"#)];
        let (address, thread) = serve_at("127.0.0.3", answers);
        let gone = nobody();
        let endpoint = Endpoint {
            addresses: vec![gone, address],
            credential: Credential::Password(Vec::new()),
            datadir: Some(std::env::temp_dir()),
        };
        let result = endpoint.call(&EN, "/", "uptime", &Value::array(), None);
        assert_eq!(result, Ok(Value::int(1)));
        thread.join().expect("the server");
        let result = endpoint.call(&EN, "/", "uptime", &Value::array(), None);
        assert_eq!(
            result,
            local(&format!("Could not connect to {gone} (Connection refused)"))
        );
    }

    #[test]
    fn a_password_is_not_printed() {
        let endpoint = Endpoint::of("::1", 1, password());
        assert!(!format!("{endpoint:?}").contains("www"));
        // As numbers neither.
        assert!(!format!("{endpoint:?}").contains("119, 119"));
    }
}
