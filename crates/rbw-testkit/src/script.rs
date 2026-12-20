//! The script file of the fake `rbitcoin-node` binary: what a test tells a process it cannot reach
//! any other way, because the launcher starts the node with a cleared environment and nothing on its
//! argv but `--conf` (`spec/07-launcher.md` LA-061, LA-062).

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::time::Duration;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;

use crate::fake_node::{Answer, Fault};
use crate::reply::ReplyStyle;

/// What the fake `rbitcoin-node` binary does beyond its defaults. A test builds one, writes it into
/// the node's datadir with [`NodeScript::write_to`] before the node starts, and the binary reads it
/// once, after its conf file.
///
/// The file is `fake-node.json` in the datadir: one JSON object, bytes as hex. Everything in it is
/// the fake's own; the real node has no such file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeScript {
    /// Canned answers by method; a method that is named several times answers with one after the other,
    /// and with its last from then on. A closure cannot cross a process boundary, so these are all there
    /// is; a method without one answers as an unscripted [`FakeNode`](crate::FakeNode), except
    /// `getblockchaininfo`, which answers with the conf file's chain.
    pub methods: Vec<(String, Answer)>,
    /// Faults for the first requests on each RPC listener, as [`FakeNode::inject`](crate::FakeNode::inject).
    pub faults: Vec<(Fault, u32)>,
    /// Fail at start: print this line on stderr and exit with this status, after the datadir, the
    /// health listener, the lock and the network marker and before any RPC. The node's own init
    /// errors are `Error: <text>` with status 1.
    pub fail_start: Option<(String, u8)>,
    /// How long after the start `run/health.addr` appears, the health listener already bound: a node that
    /// is slow to start, which the launcher waits for (LA-064).
    pub health_delay: Duration,
    /// How long after the start the RPC listeners open: a node that catches up first.
    pub rpc_delay: Duration,
    /// How long an orderly stop takes: a node that flushes its store.
    pub exit_delay: Duration,
    /// The exit status of an orderly stop.
    pub exit_code: u8,
    /// `/readyz` answers 503 `not ready: <reason>`.
    pub not_ready: Option<String>,
    /// The body of `/progress`.
    pub progress: Option<Vec<u8>>,
    /// How replies are spelled.
    pub reply_style: ReplyStyle,
}

fn fault_to_json(fault: &Fault) -> Value {
    let (kind, extra): (&str, Vec<(&str, Value)>) = match fault {
        Fault::WorkQueueFull => ("work_queue_full", Vec::new()),
        Fault::Unauthorized => ("unauthorized", Vec::new()),
        Fault::Status(status, body) => (
            "status",
            vec![
                ("status", Value::uint(u64::from(*status))),
                ("body", Value::str(hex_str(body))),
            ],
        ),
        Fault::Delay(wait) => ("delay", vec![("ms", millis(*wait))]),
        Fault::CloseBeforeReply => ("close_before_reply", Vec::new()),
        Fault::CloseMidReply => ("close_mid_reply", Vec::new()),
        Fault::CloseAfterReply => ("close_after_reply", Vec::new()),
        Fault::Hang => ("hang", Vec::new()),
        Fault::NotHttp => ("not_http", Vec::new()),
        Fault::NotJson => ("not_json", Vec::new()),
        Fault::Drip => ("drip", Vec::new()),
    };
    let mut members = vec![("kind", Value::str(kind))];
    members.extend(extra);
    object(members)
}

fn fault_from_json(value: &Value) -> Result<Fault, String> {
    let kind = text(value, "kind")?;
    Ok(match kind.as_str() {
        "work_queue_full" => Fault::WorkQueueFull,
        "unauthorized" => Fault::Unauthorized,
        "status" => Fault::Status(number(value, "status")?, bytes(value, "body")?),
        "delay" => Fault::Delay(Duration::from_millis(number(value, "ms")?)),
        "close_before_reply" => Fault::CloseBeforeReply,
        "close_mid_reply" => Fault::CloseMidReply,
        "close_after_reply" => Fault::CloseAfterReply,
        "hang" => Fault::Hang,
        "not_http" => Fault::NotHttp,
        "not_json" => Fault::NotJson,
        "drip" => Fault::Drip,
        other => return Err(format!("unknown fault kind {other:?}")),
    })
}

fn object(members: Vec<(&str, Value)>) -> Value {
    let mut out = Value::object();
    for (key, value) in members {
        // Cannot fail: `out` is an object.
        let _ = out.push_kv_end(key, value);
    }
    out
}

fn array(items: impl IntoIterator<Item = Value>) -> Value {
    let mut out = Value::array();
    // Cannot fail: `out` is an array.
    let _ = out.push_all(items);
    out
}

fn millis(duration: Duration) -> Value {
    Value::uint(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn member<'a>(value: &'a Value, key: &str) -> Result<&'a Value, String> {
    if value.exists(key) {
        Ok(value.find_value(key))
    } else {
        Err(format!("{key:?} is missing"))
    }
}

fn text(value: &Value, key: &str) -> Result<String, String> {
    member(value, key)?
        .get_str()
        .map(str::to_owned)
        .map_err(|_| format!("{key:?} is not a string"))
}

fn bytes(value: &Value, key: &str) -> Result<Vec<u8>, String> {
    try_parse_hex(&text(value, key)?).ok_or_else(|| format!("{key:?} is not hex"))
}

fn number<T: rbw_json::JsonInt>(value: &Value, key: &str) -> Result<T, String> {
    member(value, key)?
        .get_int::<T>()
        .map_err(|_| format!("{key:?} is not a number in range"))
}

/// `null` or what `f` reads.
fn optional<T>(
    value: &Value,
    key: &str,
    f: impl Fn(&Value, &str) -> Result<T, String>,
) -> Result<Option<T>, String> {
    if member(value, key)?.is_null() {
        Ok(None)
    } else {
        f(value, key).map(Some)
    }
}

impl NodeScript {
    /// The script's file name in the node's datadir.
    pub const FILE_NAME: &'static str = "fake-node.json";

    /// Adds a canned answer: the method's next, when it has some already.
    #[must_use]
    pub fn on(mut self, method: &str, answer: Answer) -> Self {
        self.methods.push((method.to_owned(), answer));
        self
    }

    /// Adds a fault for the next `requests` requests.
    #[must_use]
    pub fn inject(mut self, fault: Fault, requests: u32) -> Self {
        self.faults.push((fault, requests));
        self
    }

    fn to_json(&self) -> Value {
        let methods = self.methods.iter().map(|(method, answer)| {
            let (kind, payload) = match answer {
                Answer::Result(raw) => ("result", Value::str(hex_str(raw))),
                Answer::Error(raw) => ("error", Value::str(hex_str(raw))),
                Answer::Body(raw) => ("body", Value::str(hex_str(raw))),
                Answer::Fault(fault) => ("fault", fault_to_json(fault)),
            };
            object(vec![
                ("method", Value::str(method.as_str())),
                (kind, payload),
            ])
        });
        let faults = self.faults.iter().map(|(fault, requests)| {
            object(vec![
                ("fault", fault_to_json(fault)),
                ("requests", Value::uint(u64::from(*requests))),
            ])
        });
        let fail_start = self
            .fail_start
            .as_ref()
            .map_or(Value::NULL, |(line, code)| {
                object(vec![
                    ("stderr", Value::str(line.as_str())),
                    ("exit_code", Value::uint(u64::from(*code))),
                ])
            });
        let reply_style = match self.reply_style {
            ReplyStyle::Node => "node",
            ReplyStyle::TitleCase => "title_case",
            ReplyStyle::Chunked => "chunked",
        };
        object(vec![
            ("methods", array(methods)),
            ("faults", array(faults)),
            ("fail_start", fail_start),
            ("health_delay_ms", millis(self.health_delay)),
            ("rpc_delay_ms", millis(self.rpc_delay)),
            ("exit_delay_ms", millis(self.exit_delay)),
            ("exit_code", Value::uint(u64::from(self.exit_code))),
            (
                "not_ready",
                self.not_ready
                    .as_ref()
                    .map_or(Value::NULL, |reason| Value::str(reason.as_str())),
            ),
            (
                "progress",
                self.progress
                    .as_ref()
                    .map_or(Value::NULL, |body| Value::str(hex_str(body))),
            ),
            ("reply_style", Value::str(reply_style)),
        ])
    }

    fn from_json(value: &Value) -> Result<Self, String> {
        if !value.is_object() {
            return Err("not a JSON object".into());
        }
        let mut methods = Vec::new();
        for item in member(value, "methods")?.values() {
            let answer = if item.exists("result") {
                Answer::Result(bytes(item, "result")?)
            } else if item.exists("error") {
                Answer::Error(bytes(item, "error")?)
            } else if item.exists("body") {
                Answer::Body(bytes(item, "body")?)
            } else {
                Answer::Fault(fault_from_json(member(item, "fault")?)?)
            };
            methods.push((text(item, "method")?, answer));
        }
        let mut faults = Vec::new();
        for item in member(value, "faults")?.values() {
            faults.push((
                fault_from_json(member(item, "fault")?)?,
                number(item, "requests")?,
            ));
        }
        let fail_start = optional(value, "fail_start", |value, key| {
            let fail = member(value, key)?;
            Ok((text(fail, "stderr")?, number(fail, "exit_code")?))
        })?;
        let reply_style = match text(value, "reply_style")?.as_str() {
            "node" => ReplyStyle::Node,
            "title_case" => ReplyStyle::TitleCase,
            "chunked" => ReplyStyle::Chunked,
            other => return Err(format!("unknown reply style {other:?}")),
        };
        Ok(Self {
            methods,
            faults,
            fail_start,
            health_delay: Duration::from_millis(number(value, "health_delay_ms")?),
            rpc_delay: Duration::from_millis(number(value, "rpc_delay_ms")?),
            exit_delay: Duration::from_millis(number(value, "exit_delay_ms")?),
            exit_code: number(value, "exit_code")?,
            not_ready: optional(value, "not_ready", text)?,
            progress: optional(value, "progress", bytes)?,
            reply_style,
        })
    }

    /// Writes the script into `datadir`, which is created (mode 0700, parents included) if it is not
    /// there: the node's datadir need not exist before the node's first start.
    pub fn write_to(&self, datadir: &Path) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(datadir)?;
        fs::write(
            datadir.join(Self::FILE_NAME),
            self.to_json().write_pretty(2),
        )
    }

    /// Reads the script of `datadir`: the default when there is no file, an error text when the file
    /// is not a script.
    pub fn read_from(datadir: &Path) -> Result<Self, String> {
        let path = datadir.join(Self::FILE_NAME);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let value = Value::read(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&value).map_err(|e| format!("{}: {e}", path.display()))
    }
}
