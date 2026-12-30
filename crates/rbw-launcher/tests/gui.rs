//! Spawn tests of the control channel between the launcher and a graphical interface (`spec/07-launcher.md` section
//! 10.2, LA-180 to LA-185): the real `rbw-launcher`, the real edge and the fake `rbitcoin-node` of `rbw-testkit`, and
//! the test in the place of the interface. It does what the interface does: it makes a socket pair, puts its hello into
//! it, starts the launcher with the other end as its standard input, and speaks `rbw_ipc::gui` with it.
//!
//! The directories, the deadlines and what is killed at the end are as in `tests/node.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rbw_http::{ReplyParser, ReplyProgress};
use rbw_ipc::gui::{Found, GuiChoice, GuiHearer, GuiNotice, GuiPlace, GuiRequest, say};
use rbw_ipc::{BUILD_IDENTITY, Chain, Hello, MAX_FRAME_LEN, RecvError, Role, Secret};
use rbw_json::Value;
use rbw_testkit::{
    PINNED_NODE_VERSION, STARTED_FILE_NAME, TempDir, fake_node_binary, install_fake_node,
};
use rustix::process::{Pid, Signal, kill_process};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_rbw-launcher");
/// How long anything may take before the test gives up and says what it saw.
const PATIENCE: Duration = Duration::from_secs(120);

fn read(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

/// An example of this package, beside the test binaries.
fn example(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let binary = test
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("examples")
        .join(name);
    assert!(binary.is_file(), "{name} is not built");
    binary
}

/// One test's directories, with the fake node in `bin/`.
struct Sandbox {
    tmp: TempDir,
    exec: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let exec = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rbw-gui-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&exec);
        fs::create_dir_all(exec.join("bin")).unwrap();
        let sandbox = Sandbox {
            tmp: TempDir::short().unwrap(),
            exec: fs::canonicalize(&exec).unwrap(),
        };
        fs::create_dir_all(sandbox.net()).unwrap();
        fs::create_dir(sandbox.tmp.join("home")).unwrap();
        install_fake_node(
            &fake_node_binary!().unwrap(),
            &sandbox.exec.join("bin"),
            Some(PINNED_NODE_VERSION),
        )
        .unwrap();
        sandbox
    }

    fn data(&self) -> PathBuf {
        self.tmp.join("data")
    }

    fn net(&self) -> PathBuf {
        self.data().join("regtest")
    }

    fn settings(&self) -> PathBuf {
        self.net().join("settings.json")
    }

    /// The launcher, not started: this sandbox's data directory and programs, regtest, no wallets and nothing that
    /// listens on a port of its own.
    fn command(&self, more: &[&str]) -> Command {
        let mut command = self.homeless(more);
        command.arg(format!("-datadir={}", self.data().display()));
        command
    }

    /// The same without `-datadir`.
    fn homeless(&self, more: &[&str]) -> Command {
        let mut command = Command::new(LAUNCHER);
        command
            .args(["-regtest", "-listen=0", "-disablewallet"])
            .arg(format!(
                "-rbwnodebin={}",
                self.exec.join("bin/rbitcoin-node").display()
            ));
        for (option, name) in [
            ("-rbwedgebin", "rbw-launcher-edge"),
            ("-rbwutilbin", "rbw-launcher-util"),
            ("-rbwchainbin", "rbw-launcher-chain"),
        ] {
            command.arg(format!("{option}={}", example(name).display()));
        }
        command
            .args(more)
            .env_clear()
            .env("HOME", self.tmp.join("home"))
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .stdout(File::create(self.tmp.join("out")).unwrap())
            .stderr(File::create(self.tmp.join("err")).unwrap());
        command
    }

    /// Starts the launcher as the interface does.
    fn start(&self, more: &[&str]) -> Interface {
        self.start_with(more, &Hello::new(Role::Gui, BUILD_IDENTITY))
    }

    fn start_with(&self, more: &[&str], hello: &Hello) -> Interface {
        self.speak(self.command(more), hello)
    }

    /// Starts the launcher without a data directory.
    fn start_homeless(&self, more: &[&str]) -> Interface {
        self.speak(self.homeless(more), &Hello::new(Role::Gui, BUILD_IDENTITY))
    }

    fn speak(&self, mut command: Command, hello: &Hello) -> Interface {
        let (ours, theirs) = UnixStream::pair().unwrap();
        say(&ours, &GuiRequest::Hello(hello.clone())).unwrap();
        let child = command
            .arg("-rbwcontrolfd=0")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .spawn()
            .unwrap();
        Interface {
            child,
            hearer: Some(GuiHearer::new(ours, MAX_FRAME_LEN)),
            net: self.net(),
            err: self.tmp.join("err"),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.exec);
    }
}

/// The test's end of the channel, and the launcher at the other.
struct Interface {
    child: Child,
    hearer: Option<GuiHearer<GuiNotice>>,
    net: PathBuf,
    err: PathBuf,
}

impl Interface {
    fn log(&self) -> String {
        read(&self.net.join("debug.log"))
    }

    fn report(&mut self) -> String {
        format!(
            "launcher: {:?}\n--- stderr\n{}--- debug.log\n{}",
            self.child.try_wait(),
            read(&self.err),
            self.log(),
        )
    }

    fn try_hear(&mut self) -> Result<GuiNotice, RecvError> {
        self.hearer.as_mut().unwrap().hear(Some(PATIENCE))
    }

    #[track_caller]
    fn hear(&mut self) -> GuiNotice {
        match self.try_hear() {
            Ok(notice) => notice,
            Err(error) => panic!("{error}\n{}", self.report()),
        }
    }

    /// The launcher's hello, which is the first thing it says.
    #[track_caller]
    fn greeted(&mut self) {
        let hello = self.hear();
        let own = Hello::new(Role::Launcher, BUILD_IDENTITY);
        assert_eq!(hello, GuiNotice::Hello(own));
    }

    /// The launcher's hello and its question where the data is.
    #[track_caller]
    fn asked(&mut self) -> GuiChoice {
        self.greeted();
        match self.hear() {
            GuiNotice::Choose(choice) => choice,
            other => panic!("{other:?}\n{}", self.report()),
        }
    }

    /// The answer to that: whether the start goes on, or why the directory cannot be made.
    #[track_caller]
    fn begin(&mut self, datadir: Option<&Path>, prune: Option<bool>) -> Option<String> {
        let datadir = datadir.map(Path::to_path_buf);
        self.ask(&GuiRequest::Begin { datadir, prune });
        match self.hear() {
            GuiNotice::Begun { error } => error,
            other => panic!("{other:?}\n{}", self.report()),
        }
    }

    /// Both, where the command line has the data directory.
    #[track_caller]
    fn begun(&mut self) {
        let choice = self.asked();
        assert_eq!(choice.datadir, None);
        assert_eq!(self.begin(None, None), None);
    }

    #[track_caller]
    fn look(&mut self, id: u32, path: &Path) -> (Found, u64) {
        let path = path.to_path_buf();
        self.ask(&GuiRequest::Look { id, path });
        match self.hear() {
            GuiNotice::Looked {
                id: of,
                found,
                free,
            } if of == id => (found, free),
            other => panic!("{other:?}\n{}", self.report()),
        }
    }

    /// Everything up to the end of the channel.
    #[track_caller]
    fn rest(&mut self) -> Vec<GuiNotice> {
        let mut heard = Vec::new();
        loop {
            match self.try_hear() {
                Ok(notice) => heard.push(notice),
                Err(RecvError::Closed) => return heard,
                Err(error) => panic!("{error}\n{}", self.report()),
            }
        }
    }

    fn ask(&self, request: &GuiRequest) {
        say(self.hearer.as_ref().unwrap().stream(), request).unwrap();
    }

    /// Asks for one change, and gives the settings after it, or the refusal.
    #[track_caller]
    fn change(&mut self, id: u32, request: &GuiRequest) -> Result<Vec<(String, Value)>, String> {
        self.ask(request);
        let mut settings = None;
        loop {
            match self.hear() {
                GuiNotice::Settings { values } => settings = Some(values),
                GuiNotice::Applied { id: of, error } => {
                    assert_eq!(of, id);
                    return match error {
                        None => Ok(settings.expect("the settings after a change")),
                        Some(error) => {
                            assert_eq!(settings, None, "nothing has changed");
                            Err(error)
                        }
                    };
                }
                other => panic!("{other:?}\n{}", self.report()),
            }
        }
    }

    #[track_caller]
    fn set(&mut self, id: u32, name: &str, value: Value) -> Result<Vec<(String, Value)>, String> {
        let name = name.to_owned();
        self.change(id, &GuiRequest::SettingSet { id, name, value })
    }

    /// The pid that the fake node noted when it started.
    fn node_pid(&self) -> Option<i32> {
        read(&self.net.join("rbitcoin").join(STARTED_FILE_NAME))
            .lines()
            .next()?
            .strip_prefix("pid ")?
            .parse()
            .ok()
    }

    /// Waits for the launcher to end and gives its exit status and its standard error.
    #[track_caller]
    fn ended(&mut self) -> (Option<i32>, String) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status.code(), read(&self.err));
            }
            assert!(
                Instant::now() < deadline,
                "it does not end\n{}",
                self.report()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let marker = self.net.join("rbw-node.conf").into_os_string();
        let marker = marker.as_encoded_bytes();
        if let Some(pid) = self.node_pid()
            && fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| line.windows(marker.len()).any(|part| part == marker))
        {
            let _ = kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL);
        }
    }
}

/// Whether a process is there and is no zombie.
fn runs(pid: i32) -> bool {
    let stat = read(Path::new(&format!("/proc/{pid}/stat")));
    stat.rsplit_once(") ")
        .is_some_and(|(_, rest)| !rest.starts_with('Z'))
}

/// `method` posted to the endpoint: the status and the body.
fn call(addr: SocketAddr, user: &str, password: &[u8], method: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let pair = [user.as_bytes(), b":", password].concat();
    let credentials = rbw_coreutil::encode_base64(&pair);
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
    let request = format!(
        "POST / HTTP/1.1\r\nAuthorization: Basic {credentials}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut parser = ReplyParser::new(1 << 20, false);
    let mut buf = [0_u8; 4096];
    let reply = loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break parser.finish().unwrap();
        }
        if let ReplyProgress::Complete { reply, .. } = parser.feed(&buf[..n]).unwrap() {
            break reply;
        }
    };
    let body = String::from_utf8_lossy(&reply.body).into_owned();
    (reply.status, body)
}

fn text(value: &str) -> Value {
    Value::str(value)
}

/// What the start says, in its order, up to the endpoint.
struct Opening {
    place: GuiPlace,
    overridden: Vec<(String, String)>,
    settings: Vec<(String, Value)>,
    node: (String, SocketAddr),
    endpoint: (SocketAddr, String, Secret),
}

#[track_caller]
fn opening(interface: &mut Interface) -> Opening {
    interface.begun();
    let (place, overridden, settings) = facts(interface);
    let GuiNotice::Node { version, health } = interface.hear() else {
        panic!("no node\n{}", interface.report());
    };
    let GuiNotice::Endpoint {
        addr,
        user,
        password,
    } = interface.hear()
    else {
        panic!("no endpoint\n{}", interface.report());
    };
    Opening {
        place,
        overridden,
        settings,
        node: (version, health),
        endpoint: (addr, user, password),
    }
}

/// The three notices that come once the data directory is locked.
#[track_caller]
#[allow(clippy::type_complexity)]
fn facts(interface: &mut Interface) -> (GuiPlace, Vec<(String, String)>, Vec<(String, Value)>) {
    let GuiNotice::Place(place) = interface.hear() else {
        panic!("no place\n{}", interface.report());
    };
    let GuiNotice::Overridden { options } = interface.hear() else {
        panic!("no overridden list\n{}", interface.report());
    };
    let GuiNotice::Settings { values } = interface.hear() else {
        panic!("no settings\n{}", interface.report());
    };
    (*place, options, values)
}

/// A start as the interface makes it: what it is told, the endpoint that is there for it alone although the RPC server
/// is off, as it is by default in Bitcoin-Qt, `/metrics` at the node, and a shutdown that it asks for.
#[test]
fn a_start_tells_the_interface_everything_and_stop_ends_it() {
    let sandbox = Sandbox::new("start");
    let mut gui = sandbox.start(&[]);
    let told = opening(&mut gui);
    let net = sandbox.net();
    assert_eq!(told.place.chain, Chain::Regtest);
    assert_eq!(told.place.datadir, sandbox.data());
    assert_eq!(told.place.datadir_net, net);
    assert_eq!(told.place.blocks_dir, net.join("blocks"));
    assert_eq!(told.place.conf, Some(sandbox.data().join("bitcoin.conf")));
    assert_eq!(told.place.debug_log, Some(net.join("debug.log")));
    assert_eq!(told.place.node_conf, net.join("rbw-node.conf"));
    assert_eq!(told.place.node_log, net.join("rbitcoin/node.log"));
    assert_eq!(
        told.overridden,
        [("listen".to_owned(), "0".to_owned())],
        "the command line's, of the options that Bitcoin-Qt has in its dialog"
    );
    assert_eq!(told.settings, []);
    assert_eq!(told.node.0, PINNED_NODE_VERSION);
    assert!(told.node.1.ip().is_loopback());
    assert!(read(&told.place.node_conf).contains("\nmetrics=1\n"));

    // The endpoint: its credential and nobody else's.
    let (addr, user, password) = told.endpoint;
    assert!(addr.ip().is_loopback());
    assert_eq!(user, "__gui__");
    assert_eq!(password.expose().len(), 64);
    let (status, body) = call(addr, &user, password.expose(), "getblockcount");
    assert_eq!(status, 200, "{body}");
    let (_, short) = password.expose().split_last().unwrap();
    assert_eq!(call(addr, &user, short, "getblockcount").0, 401);
    assert_eq!(call(addr, "__cookie__", password.expose(), "help").0, 401);
    assert!(!net.join(".cookie").exists(), "the RPC server is off");

    // Neither the password nor its place is anywhere but in the channel.
    let password = String::from_utf8(password.expose().to_vec()).unwrap();
    for text in [gui.log(), read(&told.place.node_conf), read(&gui.err)] {
        assert!(!text.contains(&password));
    }

    let node = gui.node_pid().unwrap();
    gui.ask(&GuiRequest::Stop);
    assert_eq!(gui.rest(), [GuiNotice::Stopping]);
    assert_eq!(gui.ended(), (Some(0), String::new()));
    assert!(!runs(node));
    let log = gui.log();
    assert!(
        log.contains("The graphical interface asks for the shutdown"),
        "{log}"
    );
    assert!(log.contains("Shutdown done"), "{log}");
    assert_eq!(read(&sandbox.tmp.join("out")), "", "the log is in its file");
}

/// An interface that is gone takes everything with it, in order. The RPC server is on here, for others: the interface
/// has its own listener beside it, and no whitelist holds for it (`spec/01-transport.md` TR-029).
#[test]
fn the_end_of_the_channel_is_a_shutdown() {
    let sandbox = Sandbox::new("end");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut gui = sandbox.start(&[
        "-server=1",
        &format!("-rpcport={}", port.port()),
        "-rpcwhitelistdefault=1",
        "-rpcwhitelist=__gui__:help",
        "-printtoconsole",
    ]);
    let (addr, user, password) = opening(&mut gui).endpoint;
    assert_ne!(addr, port);
    let cookie = read(&sandbox.net().join(".cookie"));
    let (others, secret) = cookie.split_once(':').unwrap();
    for at in [addr, port] {
        let reply = call(at, &user, password.expose(), "getblockcount");
        assert_eq!(reply.0, 200, "{reply:?}");
        assert_eq!(call(at, others, secret.as_bytes(), "getblockcount").0, 403);
    }
    let node = gui.node_pid().unwrap();
    gui.hearer = None;
    assert_eq!(gui.ended(), (Some(0), String::new()));
    assert!(!runs(node));
    let log = gui.log();
    assert!(
        log.contains("has ended: it is gone. Shutting down."),
        "{log}"
    );
    assert!(log.contains("Shutdown done"), "{log}");
    let console = read(&sandbox.tmp.join("out"));
    assert!(console.contains("Shutdown done"), "{console}");
}

/// So does one that goes while the node is still starting, and one that says what nobody understands.
#[test]
fn an_interface_that_goes_early_or_speaks_nonsense_ends_the_start() {
    for nonsense in [false, true] {
        let sandbox = Sandbox::new(if nonsense { "nonsense" } else { "early" });
        let mut gui = sandbox.start(&[]);
        gui.begun();
        facts(&mut gui);
        if nonsense {
            let mut stream = gui.hearer.as_ref().unwrap().stream();
            stream.write_all(b"\0\0\0\x02{}").unwrap();
        } else {
            gui.hearer = None;
        }
        assert_eq!(gui.ended(), (Some(0), String::new()));
        let log = gui.log();
        assert!(log.contains("control channel to the graphical"), "{log}");
        assert!(log.contains("Shutdown done"), "{log}");
        if let Some(pid) = gui.node_pid() {
            assert!(!runs(pid));
        }
    }
}

/// SIGTERM is what it always was, and the interface hears of it.
#[test]
fn a_signal_stops_the_launcher_and_the_interface_is_told() {
    let sandbox = Sandbox::new("signal");
    let mut gui = sandbox.start(&[]);
    opening(&mut gui);
    kill_process(Pid::from_child(&gui.child), Signal::TERM).unwrap();
    assert_eq!(gui.rest(), [GuiNotice::Stopping]);
    assert_eq!(gui.ended(), (Some(0), String::new()));
}

/// LA-180 to LA-185: `settings.json` changes through the channel, at once, in Bitcoin-Qt's shapes; what the next start
/// would refuse is refused with nothing changed; and a reset keeps a copy.
#[test]
fn settings_are_changed_through_the_channel() {
    let sandbox = Sandbox::new("settings");
    fs::write(
        sandbox.data().join("bitcoin.conf"),
        "[regtest]\npar=3\nnatpmp=0\nproxy=127.0.0.1:9\n",
    )
    .unwrap();
    fs::write(
        sandbox.settings(),
        r#"{"dbcache":"450","par":"4","wallet":["w"]}"#,
    )
    .unwrap();
    let mut gui = sandbox.start(&["-dbcache=100", "-noproxy"]);
    let told = opening(&mut gui);
    let pair = |name: &str, value: Value| (name.to_owned(), value);
    assert_eq!(
        told.overridden,
        [("dbcache", "100"), ("listen", "0"), ("proxy", "0")]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
    // `settings.json` first, then the configuration file, never the command line.
    let mut now = vec![
        pair("dbcache", text("450")),
        pair("par", text("4")),
        pair("natpmp", text("0")),
        pair("proxy", text("127.0.0.1:9")),
    ];
    assert_eq!(told.settings, now);
    let stored = |name: &str| {
        let file = Value::read(fs::read(sandbox.settings()).unwrap()).unwrap();
        file.find_value(name).clone()
    };

    now.insert(3, pair("prune", text("190819")));
    assert_eq!(gui.set(1, "prune", text("190819")), Ok(now.clone()));
    assert_eq!(stored("prune"), text("190819"));
    // Turned off, as Bitcoin-Qt does it: the value goes to `prune-prev`.
    now.push(pair("prune-prev", text("190819")));
    assert_eq!(gui.set(2, "prune-prev", text("190819")), Ok(now.clone()));
    now[3].1 = text("0");
    assert_eq!(gui.set(3, "prune", text("0")), Ok(now.clone()));
    // Without its own value a key has the configuration file's again.
    now[1].1 = text("3");
    assert_eq!(gui.set(4, "par", Value::NULL), Ok(now.clone()));
    assert!(stored("par").is_null());

    let before = fs::read(sandbox.settings()).unwrap();
    for (id, name, value) in [
        (5, "prune", text("549")),
        (6, "prune", text("1")),
        (7, "prune", Value::bool(true)),
        (8, "wallet", text("x")),
        (9, "blocknotify", text("touch /tmp/x")),
        (10, "rbwnodebin", text("/bin/true")),
        (11, "proxy", text("127.0.0.1:99999")),
    ] {
        let refusal = gui.set(id, name, value).unwrap_err();
        assert!(!refusal.is_empty(), "{name}");
    }
    assert_eq!(fs::read(sandbox.settings()).unwrap(), before);

    // The wallets that are loaded at the start are settings too, and Core's reset takes them with it.
    let reset = GuiRequest::SettingsReset { id: 12 };
    let left = [("par", "3"), ("natpmp", "0"), ("proxy", "127.0.0.1:9")]
        .map(|(name, value)| pair(name, text(value)));
    assert_eq!(gui.change(12, &reset), Ok(left.to_vec()));
    let copy = sandbox.net().join("settings.json.bak");
    assert_eq!(fs::read(copy).unwrap(), before);
    assert!(stored("dbcache").is_null() && stored("wallet").is_null());

    // A file that cannot be written: the user is told, and nothing has changed.
    fs::remove_file(sandbox.settings()).unwrap();
    fs::create_dir(sandbox.settings()).unwrap();
    fs::write(sandbox.settings().join("in-the-way"), "").unwrap();
    assert_eq!(
        gui.set(13, "server", Value::bool(true)),
        Err("Settings file could not be written".to_owned())
    );
    fs::remove_dir_all(sandbox.settings()).unwrap();
    let mut now = left.to_vec();
    now.insert(2, pair("server", Value::bool(false)));
    assert_eq!(gui.set(14, "server", Value::bool(false)), Ok(now));

    gui.ask(&GuiRequest::Stop);
    assert_eq!(gui.rest(), [GuiNotice::Stopping]);
    assert_eq!(gui.ended().0, Some(0));
    let log = gui.log();
    assert!(
        log.contains("The graphical interface has changed the setting prune\n"),
        "{log}"
    );
    assert!(log.contains("has reset the settings"), "{log}");
    assert!(!log.contains("190819"), "a value is in the log\n{log}");
}

/// LA-184: the node's own settings are changed as Bitcoin-Qt's are. One that cannot be had at the next start, here
/// because another program has the port by then, leaves that start as it is: there would be no window to put it right
/// in.
#[test]
fn the_nodes_own_settings_are_changed_too_and_fail_no_start() {
    let sandbox = Sandbox::new("own");
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let secret = "-rbwnode-sv2_tp_authority_sec_file=/CANARY/key";
    let mut gui = sandbox.start(&["-rbwnode-log_level=debug", secret]);
    let told = opening(&mut gui);
    let own = ("rbwnode-log_level".to_owned(), "debug".to_owned());
    assert!(told.overridden.contains(&own), "{:?}", told.overridden);
    let hidden = (
        "rbwnode-sv2_tp_authority_sec_file".to_owned(),
        "****".to_owned(),
    );
    assert!(told.overridden.contains(&hidden), "{:?}", told.overridden);
    let yes = Value::bool(true);
    let place = text(&format!("127.0.0.1:{port}"));
    let (listen, onion) = ("rbwnode-electrum_listen", "rbwnode-electrum_onion");
    let names = |settings: Vec<(String, Value)>| -> Vec<String> {
        let names = settings.into_iter().map(|(name, _)| name);
        names.filter(|name| name.starts_with("rbwnode-")).collect()
    };
    assert_eq!(
        gui.set(1, onion, yes.clone()).map(names),
        Ok(vec![onion.to_owned()])
    );
    assert_eq!(
        gui.set(2, listen, place).map(names),
        Ok(vec![listen.to_owned(), onion.to_owned()])
    );
    for (id, name, value, why) in [
        (
            3,
            onion,
            text("1"),
            "Invalid value for the setting rbwnode-electrum_onion",
        ),
        (
            4,
            listen,
            text("x"),
            "The value of rbwnode-electrum_listen is not an IP address with a port",
        ),
        (
            5,
            "rbwnode-datadir",
            text("/"),
            "rbwnode-datadir is no setting of the graphical interface",
        ),
        (
            6,
            "rbwnode-trust_peer",
            text("1.2.3.4"),
            "rbwnode-trust_peer is no setting of the graphical interface",
        ),
    ] {
        assert_eq!(gui.set(id, name, value), Err(why.to_owned()));
    }
    gui.ask(&GuiRequest::Stop);
    assert_eq!(gui.rest(), [GuiNotice::Stopping]);
    assert_eq!(gui.ended().0, Some(0));

    let mut gui = sandbox.start(&[]);
    gui.begun();
    let _ = facts(&mut gui);
    // What is left out is said before the node starts.
    let mut said = Vec::new();
    loop {
        match gui.hear() {
            GuiNotice::Message { text, .. } => said.push(text),
            GuiNotice::Endpoint { .. } => break,
            _ => {}
        }
    }
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].contains("-rbwnode-electrum_listen is left out of this run: Unable to bind to"),
        "{said:?}"
    );
    assert!(
        said[1].contains("-rbwnode-electrum_onion is left out of this run"),
        "{said:?}"
    );
    gui.ask(&GuiRequest::Stop);
    let _ = gui.rest();
    assert_eq!(gui.ended().0, Some(0));
}

/// GU-202: without `-datadir` the interface chooses the data directory, with everything that it needs for that from the
/// launcher; what cannot be made is said, and the start waits for another one. What it chooses about pruning is in
/// `settings.json` before the node starts, in Bitcoin-Qt's shape.
#[test]
fn the_interface_chooses_where_the_data_is() {
    let sandbox = Sandbox::new("choose");
    let home = sandbox.tmp.join("home");
    let default = home.join(".local/share/rbitcoin-wallet");
    let mut gui = sandbox.start_homeless(&["-choosedatadir"]);
    assert_eq!(
        gui.asked(),
        GuiChoice {
            chain: Chain::Regtest,
            datadir: Some(default.clone()),
            asked: true,
            prune: None,
            sizes: None,
        }
    );
    let file = sandbox.tmp.join("err");
    let (found, free) = gui.look(1, &default);
    assert!(found == Found::Nothing && free > 0, "{found:?} {free}");
    // Other programs write to this disk between two looks.
    let (found, now) = gui.look(2, &home);
    assert_eq!(found, Found::Directory);
    assert!(now.abs_diff(free) < 1 << 30, "{free} {now}");
    assert_eq!(gui.look(3, &file).0, Found::NoDirectory);
    for (id, path) in [
        (4, file.join("in-it")),
        (5, "no-such/place".into()),
        (6, "".into()),
    ] {
        assert_eq!(gui.look(id, &path), (Found::Unusable, 0), "{path:?}");
    }
    let error = gui.begin(Some(&file.join("in-it")), None);
    assert!(error.is_some_and(|error| !error.is_empty()));
    assert!(!default.exists(), "a look makes nothing");

    let chosen = sandbox.tmp.join("chosen/one");
    gui.net = chosen.join("regtest");
    assert_eq!(gui.begin(Some(&chosen), Some(true)), None);
    assert!(chosen.join("wallets").is_dir());
    let (place, overridden, settings) = facts(&mut gui);
    assert_eq!(place.datadir, chosen);
    // What the test gives, and nothing for what was chosen: the interface is not the command line.
    assert_eq!(overridden, [("listen".to_owned(), "0".to_owned())]);
    assert_eq!(settings, [("prune".to_owned(), text("1907"))]);
    gui.hearer = None;
    assert_eq!(gui.ended().0, Some(0));
    assert!(gui.log().contains("has changed the setting prune\n"));
    assert!(!default.exists());
}

/// The default is the default even when it is chosen: its `bitcoin.conf` may name another one, as for bitcoind
/// (`core:src/qt/intro.cpp:184-189`).
#[test]
fn a_datadir_line_in_the_defaults_configuration_counts() {
    let sandbox = Sandbox::new("conf-datadir");
    let default = sandbox.tmp.join("home/.local/share/rbitcoin-wallet");
    fs::create_dir_all(&default).unwrap();
    let conf = format!("datadir={}\n", sandbox.data().display());
    fs::write(default.join("bitcoin.conf"), conf).unwrap();
    let mut gui = sandbox.start_homeless(&["-prune=0"]);
    let choice = gui.asked();
    assert_eq!((choice.asked, choice.prune), (false, Some(false)));
    assert_eq!(gui.begin(Some(&default), None), None);
    assert!(!default.join("wallets").exists(), "it was there before");
    assert_eq!(facts(&mut gui).0.datadir, sandbox.data());
    gui.hearer = None;
    assert_eq!(gui.ended().0, Some(0));
}

/// Who does not choose does not start anything (`core:src/qt/intro.cpp:160-163`).
#[test]
fn leaving_before_the_choice_leaves_nothing() {
    let sandbox = Sandbox::new("leave");
    for says_so in [true, false] {
        let mut gui = sandbox.start_homeless(&[]);
        gui.asked();
        if says_so {
            gui.ask(&GuiRequest::Stop);
            assert_eq!(gui.rest(), []);
        } else {
            gui.hearer = None;
        }
        assert_eq!(gui.ended(), (Some(0), String::new()));
        assert!(!sandbox.tmp.join("home/.local").exists());
    }
}

/// A start that fails says so in the window too, with the text that is on standard error.
#[test]
fn a_failed_start_tells_the_interface_why() {
    // Before the command line is parsed, and after the data directory is locked.
    for (name, argument, error) in [
        (
            "parse",
            "-nosuchoption=1",
            "Error parsing command line arguments: Invalid parameter -nosuchoption=1",
        ),
        ("late", "-prune=1", ""),
    ] {
        let sandbox = Sandbox::new(name);
        let mut gui = sandbox.start(&[argument]);
        if name == "parse" {
            gui.greeted();
        } else {
            gui.begun();
        }
        let heard = gui.rest();
        let errors: Vec<&String> = heard
            .iter()
            .filter_map(|notice| match notice {
                GuiNotice::Message { error: true, text } => Some(text),
                _ => None,
            })
            .collect();
        let [shown] = errors.as_slice() else {
            panic!("{heard:?}\n{}", gui.report());
        };
        assert!(shown.contains(error), "{shown}");
        let (status, stderr) = gui.ended();
        assert_eq!(status, Some(1));
        assert_eq!(stderr, format!("Error: {shown}\n"));
    }
}

/// `settings.json` that cannot be read (`core:src/qt/bitcoin.cpp:154-171`): the user says whether the start goes on
/// without what it holds, and until then nothing is written.
#[test]
fn an_unreadable_settings_file_is_the_users_to_reset() {
    for reset in [false, true] {
        let sandbox = Sandbox::new(if reset { "reset" } else { "abort" });
        fs::write(sandbox.settings(), "{ not json").unwrap();
        let mut gui = sandbox.start(&[]);
        gui.begun();
        let GuiNotice::SettingsError {
            asks: true,
            text,
            details,
        } = gui.hear()
        else {
            panic!("{}", gui.report());
        };
        assert_eq!(text, "Settings file could not be read");
        assert!(details[0].contains("settings.json"), "{details:?}");
        assert_eq!(read(&sandbox.settings()), "{ not json");
        gui.ask(&GuiRequest::SettingsAnswer { reset });
        if reset {
            facts(&mut gui);
            assert!(read(&sandbox.settings()).starts_with("{\n"));
            gui.hearer = None;
            assert_eq!(gui.ended(), (Some(0), String::new()));
        } else {
            // The user knows: there is no second message about it.
            assert_eq!(gui.rest(), []);
            let (status, stderr) = gui.ended();
            assert_eq!(status, Some(1));
            assert!(stderr.starts_with("Error: Settings file could not be read:\n- "));
            assert_eq!(read(&sandbox.settings()), "{ not json");
        }
    }
}

/// `-resetguisettings` (`core:src/qt/bitcoin.cpp:652`) is the way out of a setting that no start takes; and what
/// Bitcoin-Qt does not look at in `bitcoin.conf` does not stop a start with a window.
#[test]
fn a_reset_at_the_start_and_a_daemon_line_in_the_configuration() {
    let sandbox = Sandbox::new("reset-start");
    fs::write(sandbox.data().join("bitcoin.conf"), "daemon=1\n").unwrap();
    fs::write(sandbox.settings(), r#"{"prune":"1"}"#).unwrap();
    let mut gui = sandbox.start(&["-resetguisettings"]);
    let told = opening(&mut gui);
    assert_eq!(told.settings, []);
    let copy = Value::read(fs::read(sandbox.net().join("settings.json.bak")).unwrap()).unwrap();
    assert_eq!(copy.find_value("prune"), &text("1"));
    let log = gui.log();
    assert!(log.contains("The settings are reset"), "{log}");
    assert!(
        log.contains("-daemon and -daemonwait have no effect"),
        "{log}"
    );
    gui.hearer = None;
    assert_eq!(gui.ended().0, Some(0));
}

/// The node cannot do without `-prune` once it has pruned (LA-055), and a reset clears that too. Somebody who starts
/// the program with a window would have no way out of the error.
#[test]
fn a_directory_that_has_pruned_goes_on() {
    const LINE: &str = "This data directory was used with -prune: the setting prune is on again";
    let sandbox = Sandbox::new("has-pruned");
    let node = sandbox.net().join("rbitcoin");
    fs::create_dir_all(node.join("store")).unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(node.join("store/seqsigwit.prune"), "").unwrap();
    let on = |target: &str| vec![("prune".to_owned(), text(target))];
    for (before, more, after, says) in [
        ("{}", &[][..], on("1907"), true),
        (r#"{"prune":"0"}"#, &[], on("1907"), true),
        (r#"{"prune":"5000"}"#, &[], on("5000"), false),
        (
            r#"{"prune":"5000"}"#,
            &["-resetguisettings"],
            on("1907"),
            true,
        ),
        // Who gives the option has said what is to be.
        ("{}", &["-prune=550"], vec![], false),
    ] {
        fs::write(sandbox.settings(), before).unwrap();
        let _ = fs::remove_file(sandbox.net().join("debug.log"));
        let mut gui = sandbox.start(more);
        assert_eq!(opening(&mut gui).settings, after, "{before} {more:?}");
        assert_eq!(gui.log().contains(LINE), says, "{before} {more:?}");
        gui.hearer = None;
        assert_eq!(gui.ended().0, Some(0));
    }
    // Without a window it is the error that it was.
    fs::write(sandbox.settings(), "{}").unwrap();
    let status = sandbox.command(&[]).status().unwrap();
    assert_eq!(status.code(), Some(1));
    let error = read(&sandbox.tmp.join("err"));
    assert!(error.contains("Give -prune=550."), "{error}");
}

/// The two must be of one build: each learns the other's, and the launcher ends.
#[test]
fn another_build_is_told_from_this_one() {
    let sandbox = Sandbox::new("build");
    let other = Hello::new(Role::Gui, "another");
    let mut gui = sandbox.start_with(&[], &other);
    gui.greeted();
    let heard = gui.rest();
    let [GuiNotice::Message { error: true, text }] = heard.as_slice() else {
        panic!("{heard:?}");
    };
    assert!(
        text.starts_with("Unable to speak with the graphical interface: "),
        "{text}"
    );
    assert_eq!(gui.ended(), (Some(1), format!("Error: {text}\n")));
    assert_eq!(gui.log(), "", "nothing was begun");
}

/// The option is the interface's alone, and only on the command line with a socket as the standard input.
#[test]
fn the_option_is_refused_everywhere_else() {
    const ALONE: &str = "Error: -rbwcontrolfd is for the graphical interface alone: -rbwcontrolfd=0 on the command line, with its control channel as the standard input\n";
    const NO_CHANNEL: &str = "Error: -rbwcontrolfd: the standard input is no control channel\n";
    let sandbox = Sandbox::new("option");
    let run = |command: &mut Command| {
        let status = command.status().unwrap();
        (status.code(), read(&sandbox.tmp.join("err")))
    };
    let no_channel = (Some(1), NO_CHANNEL.to_owned());
    let alone = (Some(1), ALONE.to_owned());
    assert_eq!(run(&mut sandbox.command(&["-rbwcontrolfd=0"])), no_channel);
    let file = File::open("/etc/passwd").unwrap();
    assert_eq!(
        run(sandbox.command(&["-rbwcontrolfd=0"]).stdin(file)),
        no_channel
    );
    for argument in ["-rbwcontrolfd=1", "-rbwcontrolfd", "-rbwcontrolfd=3"] {
        assert_eq!(run(&mut sandbox.command(&[argument])), alone, "{argument}");
    }
    // A file cannot make a start take its standard input for a channel.
    let conf = sandbox.data().join("bitcoin.conf");
    fs::write(&conf, "rbwcontrolfd=0\n").unwrap();
    assert_eq!(run(&mut sandbox.command(&[])), alone);
    fs::remove_file(&conf).unwrap();
    fs::write(sandbox.settings(), r#"{"rbwcontrolfd":"0"}"#).unwrap();
    assert_eq!(run(&mut sandbox.command(&[])), alone);
}
