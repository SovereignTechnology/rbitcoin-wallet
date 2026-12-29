//! Parts of the confinement, applied for real in a child process and tried from inside it: this test binary runs again
//! with only the `child` test and a scenario in its environment, and prints one line per thing it tries. The wallet
//! process's whole policy, path rules included, is tried by `tests/wallet_policy.rs`; here, the x32 kill, the path
//! rules themselves, the rule of the edge and the chain for the node's token file (`spec/06-security.md` §7,
//! SE-041), and the descriptors that a process keeps to itself (SE-012).

#![allow(
    clippy::print_stdout,
    clippy::expect_used,
    clippy::unwrap_used,
    unsafe_code
)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rbw_sandbox::{
    Access, Outcome, PathRule, Rule, Syscall, TokenRule, WALLET_DENIED, deny_calls, harden,
    keep_descriptors, restrict_paths, token_rule,
};

const SCENARIO: &str = "RBW_SANDBOX_SCENARIO";
const DIR: &str = "RBW_SANDBOX_DIR";
const REQUIRE: &str = "RBW_SANDBOX_REQUIRE";

fn say(name: &str, result: io::Result<()>) {
    let verdict = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "denied".to_owned(),
        Err(e) => format!("error {e}"),
    };
    println!("probe {name}: {verdict}");
}

fn errno(returned: i64) -> io::Result<()> {
    if returned < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn parent_pid() -> i32 {
    // SAFETY: getppid has no arguments and always succeeds.
    unsafe { libc::getppid() }
}

/// An x32 call, which the architecture check alone would let by, kills the process.
fn x32() {
    harden().expect("harden");
    if let Outcome::Unavailable(why) = deny_calls(WALLET_DENIED).expect("seccomp") {
        println!("probe unavailable: {why}");
        return;
    }
    // SAFETY: getpid takes no argument; with the x32 bit the filter kills the process before the kernel looks.
    let pid = unsafe { libc::syscall(libc::SYS_getpid | 0x4000_0000) };
    println!("probe x32 getpid: returned {pid}");
}

/// The descriptor of a file that is open and not close-on-exec, as somebody else would leave it: before the one call
/// that marks all, after it, or after its substitute when that call is refused, as an outer sandbox may; and the
/// error when `/proc` cannot be read either.
fn descriptors(refuse: bool, close_proc: bool) {
    let file = fs::File::open(env::current_exe().expect("test binary")).expect("open");
    let number = file.as_raw_fd();
    // SAFETY: F_SETFD takes integers only and closes nothing.
    say(
        "clear",
        errno(i64::from(unsafe { libc::fcntl(number, libc::F_SETFD, 0) })),
    );
    if refuse {
        harden().expect("harden");
        let call = Syscall {
            name: "close_range",
            number: libc::SYS_close_range,
            rule: Rule::Deny,
        };
        if let Outcome::Unavailable(why) = deny_calls(&[call]).expect("seccomp") {
            println!("probe unavailable: {why}");
            return;
        }
    }
    if close_proc && let Outcome::Unavailable(why) = restrict_paths(&[]).expect("Landlock") {
        println!("probe unavailable: {why}");
        return;
    }
    say("keep", keep_descriptors());
    // SAFETY: F_GETFD takes a number and gives one.
    let flags = unsafe { libc::fcntl(number, libc::F_GETFD) };
    println!("probe marked: {}", flags == libc::FD_CLOEXEC);
}

/// Its own folder read-write, one file read-only, nothing else.
fn paths(base: &Path) {
    let own = base.join("own");
    let other = base.join("other");
    let read_only = base.join("read-only");
    let rules = [
        PathRule {
            path: &own,
            access: Access::ReadWrite,
        },
        PathRule {
            path: &read_only,
            access: Access::Read,
        },
    ];
    let scoped = match restrict_paths(&rules).expect("Landlock") {
        Outcome::Applied(what) => {
            println!("probe outcome: {what}");
            what.contains("scoped")
        }
        Outcome::Unavailable(why) => {
            println!("probe unavailable: {why}");
            return;
        }
    };
    say("own write", fs::write(own.join("made"), b"x"));
    say("own read", fs::read(own.join("made")).map(drop));
    say(
        "own rename",
        fs::rename(own.join("made"), own.join("renamed")),
    );
    say("own mkdir", fs::create_dir(own.join("sub")));
    say(
        "own truncate",
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(own.join("renamed"))
            .map(drop),
    );
    say("own remove", fs::remove_file(own.join("renamed")));
    say("read-only read", fs::read(&read_only).map(drop));
    say(
        "read-only write",
        OpenOptions::new().write(true).open(&read_only).map(drop),
    );
    say("other read", fs::read(other.join("secret")).map(drop));
    say("other list", fs::read_dir(&other).map(drop));
    say("base write", fs::write(base.join("new"), b"x"));
    say("proc read", fs::read("/proc/self/status").map(drop));
    // A thread made afterwards is confined too.
    let other_secret = other.join("secret");
    say(
        "thread other read",
        thread::spawn(move || fs::read(other_secret).map(drop))
            .join()
            .expect("thread"),
    );
    if scoped {
        let parent = parent_pid();
        // SAFETY: signal 0 sends nothing; it asks whether the parent could be signalled.
        say(
            "signal parent",
            errno(i64::from(unsafe { libc::kill(parent, 0) })),
        );
    }
}

/// The directories of the token scenario, each with the node's token file `rpc.token` in it or to come: `shared`
/// holds another wallet's file as well, `own` nothing else, `own-later` nothing yet, `shared-later` another file and no
/// token yet, and `in-place` holds another file and has its token rewritten where it is, not replaced.
const TOKEN_DIRS: [&str; 5] = ["shared", "own", "own-later", "shared-later", "in-place"];

fn rule_name(rule: TokenRule<'_>) -> &'static str {
    match rule {
        TokenRule::Directory(_) => "directory",
        TokenRule::File(_) => "file",
        TokenRule::Nothing => "nothing",
    }
}

/// What the edge and the chain take for the node's token file ([`token_rule`]), each directory's, in one domain: what
/// they read before and after the token is replaced by a new file (the parent replaces it while this waits on its
/// standard input).
fn token(base: &Path) {
    let tokens: Vec<PathBuf> = TOKEN_DIRS
        .iter()
        .map(|dir| base.join(dir).join("rpc.token"))
        .collect();
    let mut rules = Vec::new();
    for (dir, token) in TOKEN_DIRS.iter().zip(&tokens) {
        let rule = token_rule(token);
        println!("probe rule {dir}: {}", rule_name(rule));
        if let TokenRule::Directory(path) | TokenRule::File(path) = rule {
            rules.push(PathRule {
                path,
                access: Access::Read,
            });
        }
    }
    match restrict_paths(&rules).expect("Landlock") {
        Outcome::Applied(what) => println!("probe outcome: {what}"),
        Outcome::Unavailable(why) => {
            println!("probe unavailable: {why}");
            return;
        }
    }
    let read = |name: &str, path: PathBuf| say(name, fs::read(path).map(drop));
    read("shared token", base.join("shared/rpc.token"));
    read("shared other wallet", base.join("shared/wallet.dat"));
    say("shared list", fs::read_dir(base.join("shared")).map(drop));
    read("own token", base.join("own/rpc.token"));
    read("in-place other wallet", base.join("in-place/wallet.dat"));
    println!("probe waiting: yes");
    let mut line = String::new();
    io::stdin().read_line(&mut line).expect("the parent's word");
    read("shared token replaced", base.join("shared/rpc.token"));
    read("own token replaced", base.join("own/rpc.token"));
    read("own-later token", base.join("own-later/rpc.token"));
    read("shared-later token", base.join("shared-later/rpc.token"));
    read("in-place token rewritten", base.join("in-place/rpc.token"));
}

#[test]
fn child() {
    let Ok(scenario) = env::var(SCENARIO) else {
        return;
    };
    match scenario.as_str() {
        "x32" => x32(),
        "descriptors" => descriptors(false, false),
        "descriptors one by one" => descriptors(true, false),
        "descriptors not at all" => descriptors(true, true),
        "paths" => paths(&PathBuf::from(env::var(DIR).expect("dir"))),
        "token" => token(&PathBuf::from(env::var(DIR).expect("dir"))),
        other => panic!("no scenario {other}"),
    }
}

struct Ran {
    probes: BTreeMap<String, String>,
    signal: Option<i32>,
    code: Option<i32>,
}

/// One `probe <name>: <verdict>` line of the child's: libtest has written `test child ... ` with no line end before
/// the child's first line, under `--nocapture` with one thread.
fn probe(line: &str) -> Option<(&str, &str)> {
    line.strip_prefix("test child ... ")
        .unwrap_or(line)
        .strip_prefix("probe ")?
        .split_once(": ")
}

fn run(scenario: &str, dir: &Path) -> Ran {
    let out = Command::new(env::current_exe().expect("test binary"))
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(SCENARIO, scenario)
        .env(DIR, dir)
        .output()
        .expect("child");
    let text = String::from_utf8_lossy(&out.stdout);
    let probes = text
        .lines()
        .filter_map(probe)
        .map(|(name, verdict)| (name.to_owned(), verdict.to_owned()))
        .collect();
    Ran {
        probes,
        signal: out.status.signal(),
        code: out.status.code(),
    }
}

fn scratch(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = env::temp_dir().join(format!("rbw-sandbox-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn expect(ran: &Ran, name: &str, verdict: &str) {
    assert_eq!(
        ran.probes.get(name).map(String::as_str),
        Some(verdict),
        "{name}: {:?}",
        ran.probes
    );
}

#[test]
fn an_x32_call_kills_the_process() {
    if !cfg!(target_arch = "x86_64") {
        return;
    }
    let ran = run("x32", &env::temp_dir());
    if let Some(why) = ran.probes.get("unavailable") {
        println!("seccomp is not in this kernel, nothing was tried: {why}");
        return;
    }
    assert_eq!(ran.signal, Some(libc::SIGSYS), "{:?}", ran.probes);
    assert!(!ran.probes.contains_key("x32 getpid"));
}

/// SE-012 (d): what a process was started with is marked, with the one call and without it, and the process learns when
/// it is not.
#[test]
fn a_process_keeps_its_descriptors_or_learns_that_it_cannot() {
    for (scenario, keep, marked) in [
        ("descriptors", "ok", "true"),
        ("descriptors one by one", "ok", "true"),
        ("descriptors not at all", "denied", "false"),
    ] {
        let ran = run(scenario, &env::temp_dir());
        assert_eq!(ran.code, Some(0), "{scenario}: {:?}", ran.probes);
        expect(&ran, "clear", "ok");
        if let Some(why) = ran.probes.get("unavailable") {
            println!("{scenario}: not in this kernel, nothing was tried: {why}");
            continue;
        }
        expect(&ran, "keep", keep);
        expect(&ran, "marked", marked);
    }
}

#[test]
fn a_confined_process_reaches_its_own_folder_and_nothing_else() {
    let base = scratch("paths");
    fs::create_dir(base.join("own")).expect("own");
    fs::create_dir(base.join("other")).expect("other");
    fs::write(base.join("other").join("secret"), b"another wallet").expect("secret");
    fs::write(base.join("read-only"), b"r").expect("read-only");
    let ran = run("paths", &base);
    let _ = fs::remove_dir_all(&base);
    assert_eq!(ran.code, Some(0), "{:?}", ran.probes);
    if let Some(why) = ran.probes.get("unavailable") {
        println!("Landlock is not in this kernel, nothing was tried: {why}");
        return;
    }
    println!(
        "{}",
        ran.probes
            .get("outcome")
            .map(String::as_str)
            .unwrap_or_default()
    );
    for name in [
        "own write",
        "own read",
        "own rename",
        "own mkdir",
        "own truncate",
        "own remove",
        "read-only read",
    ] {
        expect(&ran, name, "ok");
    }
    for name in [
        "read-only write",
        "other read",
        "other list",
        "base write",
        "proc read",
        "thread other read",
    ] {
        expect(&ran, name, "denied");
    }
    if ran
        .probes
        .get("outcome")
        .is_some_and(|what| what.contains("scoped"))
    {
        expect(&ran, "signal parent", "denied");
    }
}

/// A new token in the place of `path`: written beside it and renamed over it, as the node and Core write theirs.
fn replace(path: &Path, content: &[u8]) {
    let staged = path.with_extension("token.tmp");
    fs::write(&staged, content).expect("staged token");
    fs::rename(&staged, path).expect("rename");
}

/// The rule of the edge and the chain for the node's token file (SE-041): a directory that holds nothing but the token
/// is read beneath, so that a token replaced by a new file is read too; a directory that holds anything else is not
/// read at all, and only the token file is, which a replacement then takes away until the process starts again; no
/// directory of its own and no token: nothing.
#[test]
fn the_token_rule_gives_away_no_other_file() {
    let base = scratch("token");
    for dir in TOKEN_DIRS {
        fs::create_dir(base.join(dir)).expect("dir");
    }
    for dir in ["shared", "own", "in-place"] {
        fs::write(base.join(dir).join("rpc.token"), b"first").expect("token");
    }
    for dir in ["shared", "shared-later", "in-place"] {
        fs::write(base.join(dir).join("wallet.dat"), b"another wallet").expect("wallet");
    }
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(SCENARIO, "token")
        .env(DIR, &base)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("child");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut probes = BTreeMap::new();
    for line in BufReader::new(child.stdout.take().expect("stdout")).lines() {
        let line = line.expect("line");
        let Some((name, verdict)) = probe(&line) else {
            continue;
        };
        if name == "waiting" {
            replace(&base.join("shared/rpc.token"), b"second");
            replace(&base.join("own/rpc.token"), b"second");
            fs::write(base.join("own-later/rpc.token"), b"later").expect("token");
            fs::write(base.join("shared-later/rpc.token"), b"later").expect("token");
            // In place: the same inode, truncated and written.
            fs::write(base.join("in-place/rpc.token"), b"second").expect("token");
            stdin.write_all(b"go\n").expect("go");
        }
        probes.insert(name.to_owned(), verdict.to_owned());
    }
    drop(stdin);
    let status = child.wait().expect("wait");
    let ran = Ran {
        probes,
        signal: status.signal(),
        code: status.code(),
    };
    let _ = fs::remove_dir_all(&base);
    assert_eq!(ran.code, Some(0), "{:?}", ran.probes);
    if let Some(why) = ran.probes.get("unavailable") {
        assert!(
            env::var_os(REQUIRE).is_none_or(|value| value != "1"),
            "{REQUIRE}=1 and Landlock is not there: {why}"
        );
        println!("Landlock is not in this kernel, nothing was tried: {why}");
        return;
    }
    for (dir, rule) in [
        ("shared", "file"),
        ("own", "directory"),
        ("own-later", "directory"),
        ("shared-later", "nothing"),
        ("in-place", "file"),
    ] {
        expect(&ran, &format!("rule {dir}"), rule);
    }
    for name in [
        "shared token",
        "own token",
        "own token replaced",
        "own-later token",
        "in-place token rewritten",
    ] {
        expect(&ran, name, "ok");
    }
    for name in [
        "shared other wallet",
        "shared list",
        "in-place other wallet",
        "shared token replaced",
        "shared-later token",
    ] {
        expect(&ran, name, "denied");
    }
    assert!(ran.signal.is_none());
}

/// The token rule itself, without confinement: the token's directory only when it holds nothing but the token and its
/// staged copy, else the token file alone, else nothing. (Here and not in the crate's unit tests, which
/// `tools/check-conformance-separation.py` reads as product sources: they may not take the temporary directory from
/// the environment.)
#[test]
fn the_token_rule_takes_a_directory_only_when_it_holds_nothing_else() {
    let base = scratch("token-rule");
    let made = |dir: &str, files: &[&str]| {
        let dir = base.join(dir);
        fs::create_dir_all(&dir).expect("dir");
        for file in files {
            fs::write(dir.join(file), b"x").expect("file");
        }
        dir.join("rpc.token")
    };
    let alone = made("alone", &["rpc.token"]);
    let staged = made("staged", &["rpc.token", "rpc.token.tmp"]);
    let not_yet = made("not-yet", &[]);
    let shared = made("shared", &["rpc.token", "wallet.dat"]);
    let nested = made("nested", &["rpc.token"]);
    fs::create_dir(base.join("nested").join("wallets")).expect("sub");
    let shared_not_yet = made("shared-not-yet", &["wallet.dat"]);
    let missing = base.join("missing").join("rpc.token");
    let token_is_a_directory = made("token-dir", &[]);
    fs::create_dir(&token_is_a_directory).expect("token dir");

    assert_eq!(
        token_rule(&alone),
        TokenRule::Directory(&base.join("alone"))
    );
    assert_eq!(
        token_rule(&staged),
        TokenRule::Directory(&base.join("staged"))
    );
    assert_eq!(
        token_rule(&not_yet),
        TokenRule::Directory(&base.join("not-yet"))
    );
    assert_eq!(token_rule(&shared), TokenRule::File(&shared));
    assert_eq!(token_rule(&nested), TokenRule::File(&nested));
    assert_eq!(token_rule(&shared_not_yet), TokenRule::Nothing);
    assert_eq!(token_rule(&missing), TokenRule::Nothing);
    assert_eq!(token_rule(&token_is_a_directory), TokenRule::Nothing);
    // The root holds more than the token: never a rule on `/`.
    assert!(!matches!(
        token_rule(Path::new("/rpc.token")),
        TokenRule::Directory(_)
    ));
    let _ = fs::remove_dir_all(&base);
}
