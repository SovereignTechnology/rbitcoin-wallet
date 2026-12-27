//! The channel between the launcher and the graphical interface that started it (`spec/07-launcher.md` section 10.2;
//! `spec/08-gui.md` D1).
//!
//! The frame, the strictness and the hello are those of the other channels (the crate's documentation), the messages are
//! not: here the launcher is the child, and what the two say to each other is about the settings, where things are and
//! the end. A program that links this crate for [`GuiRequest`] and [`GuiNotice`] speaks no other message with it.
//!
//! The interface speaks first. It hands the launcher one end of a socket pair as its standard input, with its hello in
//! it, and the launcher answers with its own, whatever the first one says: so the interface can tell its user which of
//! the two is of another build. After that both speak when they have something to say.
//!
//! Neither waits for the other to read. A message goes out whole or the channel is broken ([`say`]): what is said here
//! is little, and who does not read it is stuck.

use std::error::Error;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use rbw_json::{VType, Value};
use rustix::io::Errno;
use rustix::net::{RecvFlags, recv};

use crate::channel::{READ_CHUNK, end_of, next_of, write_frame_now};
use crate::frame::{Decoder, encode_frame};
use crate::message::{Chain, Hello, Role};
use crate::secret::Secret;
use crate::wire::{self, Fields, Obj, display_value, path_value};
use crate::{DecodeError, EncodeError, Problem, RecvError};

/// What the graphical interface says to the launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuiRequest {
    /// The first message.
    Hello(Hello),
    /// Say what is at this path and how much room there is ([`GuiNotice::Looked`]). Only before [`Self::Begin`].
    Look {
        /// Comes back with the answer.
        id: u32,
        /// As the user has written it.
        path: PathBuf,
    },
    /// Go on with the start: the answer to [`GuiNotice::Choose`]. [`GuiNotice::Begun`] answers it.
    Begin {
        /// The data directory, which is made if it is not there. None: as the command line has it.
        datadir: Option<PathBuf>,
        /// Whether old block data is to be deleted. None: as the command line or the settings have it.
        prune: Option<bool>,
    },
    /// Change one setting in `settings.json` (LA-180). [`GuiNotice::Applied`] answers it.
    SettingSet {
        /// Comes back with the answer.
        id: u32,
        /// The key as Bitcoin-Qt writes it: an option's name without its dash, with `-prev` behind it or not.
        name: String,
        /// The value in Bitcoin-Qt's shape (LA-181): a text or a boolean. Null takes the key out.
        value: Value,
    },
    /// Put `settings.json` aside as `settings.json.bak` and begin an empty one (LA-185). [`GuiNotice::Applied`]
    /// answers it.
    SettingsReset {
        /// Comes back with the answer.
        id: u32,
    },
    /// The answer to [`GuiNotice::SettingsError`] with `asks`.
    SettingsAnswer {
        /// Go on without what the file held, or end the start.
        reset: bool,
    },
    /// Shut down (LA-010). The end of the channel asks for the same; after this the interface still hears how it goes.
    Stop,
}

/// What the launcher says to the graphical interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuiNotice {
    /// The answer to the interface's hello.
    Hello(Hello),
    /// The command line is read and nothing else yet. The start waits for [`GuiRequest::Begin`].
    Choose(GuiChoice),
    /// The answer to [`GuiRequest::Look`].
    Looked {
        /// The request's.
        id: u32,
        /// What is there.
        found: Found,
        /// How many bytes are free for this user on the file system that it is on or would be on.
        free: u64,
    },
    /// The answer to [`GuiRequest::Begin`].
    Begun {
        /// Why the directory cannot be made. The start waits for another one.
        error: Option<String>,
    },
    /// A text for the user, as it goes to the launcher's standard error: Core's `InitError` or `InitWarning`.
    Message {
        /// An error, after which the launcher ends, or a warning.
        error: bool,
        /// The text without `Error: ` or `Warning: ` before it.
        text: String,
    },
    /// `settings.json` could not be read, and what to do is the user's to say, or it could not be written, and the
    /// start ends (`spec/08-gui.md` GU-210). There is no [`GuiNotice::Message`] about it beside this.
    SettingsError {
        /// It could not be read: the start waits for [`GuiRequest::SettingsAnswer`].
        asks: bool,
        /// Core's message.
        text: String,
        /// The errors behind it.
        details: Vec<String>,
    },
    /// Where things are, once the launcher has its data directory (`spec/08-gui.md` section 2).
    Place(Box<GuiPlace>),
    /// The shared options that the command line sets, so that what the settings say of them does not count (LA-182).
    Overridden {
        /// Each option's name without its dash, and its value.
        options: Vec<(String, String)>,
    },
    /// What the settings say of the shared options: `settings.json` before `bitcoin.conf`, and never the command line,
    /// as Core's `getPersistentSetting` has it. It comes once at the start and after every change.
    Settings {
        /// Each key that is set, and its value as it is in the file.
        values: Vec<(String, Value)>,
    },
    /// The answer to a request about the settings, after [`GuiNotice::Settings`] if something has changed.
    Applied {
        /// The request's.
        id: u32,
        /// Why nothing has changed.
        error: Option<String>,
    },
    /// The node runs and answers at its health listener.
    Node {
        /// Its release.
        version: String,
        /// Where `/readyz`, `/progress` and `/metrics` are.
        health: SocketAddr,
    },
    /// The RPC endpoint takes calls, and what the interface calls with.
    Endpoint {
        /// On loopback, for the interface alone, whatever `-server` says.
        addr: SocketAddr,
        /// The user.
        user: String,
        /// Its password.
        password: Secret,
    },
    /// The shutdown has begun, whoever asked for it. The end of the channel is the end of the launcher.
    Stopping,
}

/// What the graphical interface needs to know to ask its user where the data is to be (`spec/08-gui.md` GU-202).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuiChoice {
    /// The chain that the command line names. The configuration can name another one, and is not read yet.
    pub chain: Chain,
    /// The default data directory. None when the command line has `-datadir`: then there is nothing to choose.
    pub datadir: Option<PathBuf>,
    /// The user wants to be asked: `-choosedatadir` or `-resetguisettings`.
    pub asked: bool,
    /// What `-prune` on the command line says.
    pub prune: Option<bool>,
    /// What the node's files will take, for a chain of which that is known.
    pub sizes: Option<GuiSizes>,
}

/// What the node's files take, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuiSizes {
    /// All of them.
    pub whole: u64,
    /// What is left of them with `-prune`.
    pub pruned: u64,
}

/// What is at a path (`core:src/qt/freespacechecker.cpp:16-60`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing: a directory can be made there.
    Nothing,
    /// A directory.
    Directory,
    /// Something else.
    NoDirectory,
    /// It cannot be said, or no directory can be made there.
    Unusable,
}

impl Found {
    const ALL: [Self; 4] = [
        Self::Nothing,
        Self::Directory,
        Self::NoDirectory,
        Self::Unusable,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Nothing => "nothing",
            Self::Directory => "directory",
            Self::NoDirectory => "no_directory",
            Self::Unusable => "unusable",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|found| found.name() == name)
    }
}

/// The files and directories the graphical interface names or opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuiPlace {
    /// The chain that runs.
    pub chain: Chain,
    /// `-datadir`, or the default.
    pub datadir: PathBuf,
    /// The chain's directory in it.
    pub datadir_net: PathBuf,
    /// The chain's directory for blocks.
    pub blocks_dir: PathBuf,
    /// `bitcoin.conf`, whether or not there is one; none with `-noconf`.
    pub conf: Option<PathBuf>,
    /// `debug.log`; none with `-nodebuglogfile`.
    pub debug_log: Option<PathBuf>,
    /// The configuration that the launcher writes for the node.
    pub node_conf: PathBuf,
    /// The node's own log.
    pub node_log: PathBuf,
    /// The launcher's version, as `-version` has it.
    pub version: String,
}

mod sealed {
    /// The payload of a message and back.
    pub trait Payload: Sized {
        /// The JSON object, compact.
        fn to_payload(&self) -> Vec<u8>;
        /// Strict: what [`Self::to_payload`] does not write is an error.
        fn from_payload(payload: &[u8]) -> Result<Self, crate::DecodeError>;
    }
}
use sealed::Payload;

/// A message of this channel: [`GuiRequest`] or [`GuiNotice`].
pub trait GuiMessage: Payload {}
impl GuiMessage for GuiRequest {}
impl GuiMessage for GuiNotice {}

/// A name and what is said of it.
fn pair(name: &str, value: Value) -> Value {
    Obj::new().text("name", name).put("value", value).done()
}

fn read_pair<T>(
    value: &Value,
    field: &'static str,
    read: impl Fn(&mut Fields<'_>) -> Result<T, DecodeError>,
) -> Result<(String, T), DecodeError> {
    let mut f = Fields::new(value, field)?;
    let pair = (f.text("name")?, read(&mut f)?);
    f.finish()?;
    Ok(pair)
}

fn opt_text(text: Option<&String>) -> Value {
    text.map_or(Value::NULL, |text| Value::str(text.as_str()))
}

fn opt_flag(flag: Option<bool>) -> Value {
    flag.map_or(Value::NULL, Value::bool)
}

fn read_flag(value: &Value, field: &'static str) -> Result<bool, DecodeError> {
    value
        .get_bool()
        .map_err(|_| DecodeError::field(field, Problem::WrongType))
}

fn sizes_value(sizes: GuiSizes) -> Value {
    Obj::new()
        .uint("whole", sizes.whole)
        .uint("pruned", sizes.pruned)
        .done()
}

fn read_sizes(value: &Value, field: &'static str) -> Result<GuiSizes, DecodeError> {
    let mut f = Fields::new(value, field)?;
    let sizes = GuiSizes {
        whole: f.uint("whole")?,
        pruned: f.uint("pruned")?,
    };
    f.finish()?;
    Ok(sizes)
}

fn opt_path(path: Option<&PathBuf>) -> Value {
    path.map_or(Value::NULL, |path| path_value(path))
}

fn read_path(value: &Value, field: &'static str) -> Result<PathBuf, DecodeError> {
    use std::os::unix::ffi::OsStringExt;
    wire::bytes(value, field).map(|bytes| PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

fn hello_fields(obj: Obj, hello: &Hello) -> Obj {
    obj.uint("protocol", hello.protocol)
        .text("role", hello.role.name())
        .text("build", &hello.build)
}

fn read_hello(f: &mut Fields<'_>) -> Result<Hello, DecodeError> {
    Ok(Hello {
        protocol: f.uint("protocol")?,
        role: f.parsed("role", Role::parse)?,
        build: f.text("build")?,
    })
}

/// Reads a payload with `read`, which gets the message's type and its other members, and holds it against what `write`
/// makes of the message: one message has one encoding.
fn read_payload<M: Payload>(
    payload: &[u8],
    read: impl FnOnce(&str, &mut Fields<'_>) -> Result<M, DecodeError>,
) -> Result<M, DecodeError> {
    let value = Value::read(payload).map_err(|e| DecodeError::NotJson { offset: e.offset })?;
    if !value.is_object() {
        return Err(DecodeError::NotAnObject);
    }
    let mut f = Fields::new(&value, "type")?;
    let tag = f.text("type")?;
    let message = read(&tag, &mut f)?;
    f.finish()?;
    if message.to_payload() != payload {
        return Err(DecodeError::NotCanonical);
    }
    Ok(message)
}

impl Payload for GuiRequest {
    fn to_payload(&self) -> Vec<u8> {
        let obj = Obj::new();
        match self {
            Self::Hello(hello) => hello_fields(obj.text("type", "hello"), hello),
            Self::Look { id, path } => obj
                .text("type", "look")
                .uint("id", *id)
                .put("path", path_value(path)),
            Self::Begin { datadir, prune } => obj
                .text("type", "begin")
                .put("datadir", opt_path(datadir.as_ref()))
                .put("prune", opt_flag(*prune)),
            Self::SettingSet { id, name, value } => obj
                .text("type", "setting_set")
                .uint("id", *id)
                .text("name", name)
                .put("value", value.clone()),
            Self::SettingsReset { id } => obj.text("type", "settings_reset").uint("id", *id),
            Self::SettingsAnswer { reset } => {
                obj.text("type", "settings_answer").flag("reset", *reset)
            }
            Self::Stop => obj.text("type", "stop"),
        }
        .done()
        .write()
    }

    fn from_payload(payload: &[u8]) -> Result<Self, DecodeError> {
        read_payload(payload, |tag, f| {
            Ok(match tag {
                "hello" => Self::Hello(read_hello(f)?),
                "look" => Self::Look {
                    id: f.uint("id")?,
                    path: f.path("path")?,
                },
                "begin" => Self::Begin {
                    datadir: f.opt("datadir", read_path)?,
                    prune: f.opt("prune", read_flag)?,
                },
                "setting_set" => {
                    let id = f.uint("id")?;
                    let name = f.text("name")?;
                    let value = f.json("value")?;
                    // No setting is a number, a list or an object: LA-181.
                    if !matches!(value.vtype(), VType::Null | VType::Str | VType::Bool) {
                        return Err(DecodeError::field("value", Problem::WrongType));
                    }
                    Self::SettingSet { id, name, value }
                }
                "settings_reset" => Self::SettingsReset { id: f.uint("id")? },
                "settings_answer" => Self::SettingsAnswer {
                    reset: f.flag("reset")?,
                },
                "stop" => Self::Stop,
                _ => return Err(DecodeError::UnknownType(wire::clip(tag.as_bytes()))),
            })
        })
    }
}

impl Payload for GuiNotice {
    fn to_payload(&self) -> Vec<u8> {
        let obj = Obj::new();
        match self {
            Self::Hello(hello) => hello_fields(obj.text("type", "hello"), hello),
            Self::Choose(choice) => obj
                .text("type", "choose")
                .text("chain", choice.chain.name())
                .put("datadir", opt_path(choice.datadir.as_ref()))
                .flag("asked", choice.asked)
                .put("prune", opt_flag(choice.prune))
                .put("sizes", choice.sizes.map_or(Value::NULL, sizes_value)),
            Self::Looked { id, found, free } => obj
                .text("type", "looked")
                .uint("id", *id)
                .text("found", found.name())
                .uint("free", *free),
            Self::Begun { error } => obj
                .text("type", "begun")
                .put("error", opt_text(error.as_ref())),
            Self::Message { error, text } => obj
                .text("type", "message")
                .flag("error", *error)
                .text("text", text),
            Self::SettingsError {
                asks,
                text,
                details,
            } => obj
                .text("type", "settings_error")
                .flag("asks", *asks)
                .text("text", text)
                .list("details", details, |detail| Value::str(detail.as_str())),
            Self::Place(place) => obj
                .text("type", "place")
                .text("chain", place.chain.name())
                .put("datadir", path_value(&place.datadir))
                .put("datadir_net", path_value(&place.datadir_net))
                .put("blocks_dir", path_value(&place.blocks_dir))
                .put("conf", opt_path(place.conf.as_ref()))
                .put("debug_log", opt_path(place.debug_log.as_ref()))
                .put("node_conf", path_value(&place.node_conf))
                .put("node_log", path_value(&place.node_log))
                .text("version", &place.version),
            Self::Overridden { options } => {
                obj.text("type", "overridden")
                    .list("options", options, |(name, value)| {
                        pair(name, Value::str(value.as_str()))
                    })
            }
            Self::Settings { values } => {
                obj.text("type", "settings")
                    .list("values", values, |(name, value)| pair(name, value.clone()))
            }
            Self::Applied { id, error } => obj
                .text("type", "applied")
                .uint("id", *id)
                .put("error", opt_text(error.as_ref())),
            Self::Node { version, health } => obj
                .text("type", "node")
                .text("version", version)
                .put("health", display_value(health)),
            Self::Endpoint {
                addr,
                user,
                password,
            } => obj
                .text("type", "endpoint")
                .put("addr", display_value(addr))
                .text("user", user)
                .bytes("password", password.expose()),
            Self::Stopping => obj.text("type", "stopping"),
        }
        .done()
        .write()
    }

    fn from_payload(payload: &[u8]) -> Result<Self, DecodeError> {
        let addr = |text: &str| text.parse::<SocketAddr>().ok();
        read_payload(payload, |tag, f| {
            Ok(match tag {
                "hello" => Self::Hello(read_hello(f)?),
                "choose" => Self::Choose(GuiChoice {
                    chain: f.parsed("chain", Chain::parse)?,
                    datadir: f.opt("datadir", read_path)?,
                    asked: f.flag("asked")?,
                    prune: f.opt("prune", read_flag)?,
                    sizes: f.opt("sizes", read_sizes)?,
                }),
                "looked" => Self::Looked {
                    id: f.uint("id")?,
                    found: f.parsed("found", Found::parse)?,
                    free: f.uint("free")?,
                },
                "begun" => Self::Begun {
                    error: f.opt("error", wire::text)?,
                },
                "message" => Self::Message {
                    error: f.flag("error")?,
                    text: f.text("text")?,
                },
                "settings_error" => Self::SettingsError {
                    asks: f.flag("asks")?,
                    text: f.text("text")?,
                    details: f.list("details", wire::text)?,
                },
                "place" => Self::Place(Box::new(GuiPlace {
                    chain: f.parsed("chain", Chain::parse)?,
                    datadir: f.path("datadir")?,
                    datadir_net: f.path("datadir_net")?,
                    blocks_dir: f.path("blocks_dir")?,
                    conf: f.opt("conf", read_path)?,
                    debug_log: f.opt("debug_log", read_path)?,
                    node_conf: f.path("node_conf")?,
                    node_log: f.path("node_log")?,
                    version: f.text("version")?,
                })),
                "overridden" => Self::Overridden {
                    options: f.list("options", |value, field| {
                        read_pair(value, field, |f| f.text("value"))
                    })?,
                },
                "settings" => Self::Settings {
                    values: f.list("values", |value, field| {
                        read_pair(value, field, |f| f.json("value"))
                    })?,
                },
                "applied" => Self::Applied {
                    id: f.uint("id")?,
                    error: f.opt("error", wire::text)?,
                },
                "node" => Self::Node {
                    version: f.text("version")?,
                    health: f.parsed("health", addr)?,
                },
                "endpoint" => Self::Endpoint {
                    addr: f.parsed("addr", addr)?,
                    user: f.text("user")?,
                    password: Secret::new(f.bytes("password")?),
                },
                "stopping" => Self::Stopping,
                _ => return Err(DecodeError::UnknownType(wire::clip(tag.as_bytes()))),
            })
        })
    }
}

/// Why a message was not said. The channel is of no more use, but for [`SayError::Encode`].
#[derive(Debug)]
pub enum SayError {
    /// The message does not fit a frame. Nothing was written.
    Encode(EncodeError),
    /// The other side does not read what it is told: the socket has no room for the message.
    Full,
    /// The write failed; `BrokenPipe` means that the other side is gone.
    Io(io::Error),
}

impl fmt::Display for SayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(error) => error.fmt(f),
            Self::Full => f.write_str("control channel write: the other side does not read"),
            Self::Io(error) => write!(f, "control channel write: {error}"),
        }
    }
}

impl Error for SayError {}

/// Says `message` on `stream`, whole and without waiting. One writer at a time, as for
/// [`write_message`](crate::write_message).
///
/// # Errors
/// Why it was not said.
pub fn say<M: GuiMessage>(stream: &UnixStream, message: &M) -> Result<(), SayError> {
    let frame = encode_frame(&message.to_payload()).map_err(SayError::Encode)?;
    match write_frame_now(stream, &frame) {
        Ok(true) => Ok(()),
        Ok(false) => Err(SayError::Full),
        Err(error) => Err(SayError::Io(error)),
    }
}

/// Hears what the other side says: `GuiHearer<GuiRequest>` in the launcher, `GuiHearer<GuiNotice>` in the interface.
/// It owns the receive state, so one channel has one.
#[derive(Debug)]
pub struct GuiHearer<M> {
    stream: UnixStream,
    decoder: Decoder,
    hears: PhantomData<fn() -> M>,
}

impl<M: GuiMessage> GuiHearer<M> {
    /// One that takes payloads of at most `max_frame_len` bytes: [`CHILD_FRAME_LIMIT`](crate::CHILD_FRAME_LIMIT) in
    /// the launcher, [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN) in the interface, whose settings may be as long as the
    /// user's own files make them.
    #[must_use]
    pub fn new(stream: UnixStream, max_frame_len: usize) -> Self {
        Self {
            stream,
            decoder: Decoder::new(max_frame_len),
            hears: PhantomData,
        }
    }

    /// Waits for the next message, this long or for as long as it takes.
    ///
    /// # Errors
    /// As [`MessageReader::read_message`](crate::MessageReader::read_message).
    pub fn hear(&mut self, timeout: Option<Duration>) -> Result<M, RecvError> {
        next_of(
            &self.stream,
            &mut self.decoder,
            timeout,
            |decoder| decoder.next_with(M::from_payload),
            |mut stream, chunk| io::Read::read(&mut stream, chunk).map_err(RecvError::Io),
        )
    }

    /// The next message if there is a whole one, without waiting for it.
    ///
    /// # Errors
    /// The end of the channel, or what it broke on.
    pub fn heard(&mut self) -> Result<Option<M>, RecvError> {
        let mut chunk = [0_u8; READ_CHUNK];
        loop {
            let message = self.decoder.next_with(M::from_payload);
            if let Some(message) = message.map_err(RecvError::Decode)? {
                return Ok(Some(message));
            }
            match recv(&self.stream, &mut chunk, RecvFlags::DONTWAIT) {
                Ok((_, 0)) => return Err(end_of(&self.decoder)),
                Ok((_, got)) => self.decoder.feed(chunk.get(..got).unwrap_or_default()),
                Err(Errno::AGAIN) => return Ok(None),
                Err(Errno::INTR) => {}
                Err(error) => return Err(RecvError::Io(error.into())),
            }
        }
    }

    /// What to wait on for the next message.
    #[must_use]
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }
}
