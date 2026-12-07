//! Parts of the confinement, applied for real in a child process and tried from inside it: this test binary runs again
//! with only the `child` test and a scenario in its environment, and prints one line per thing it tries. The wallet
//! process's whole policy is tried by `tests/wallet_policy.rs`; here, the x32 kill and the path rules that
//! `rbw-walletd` does not apply yet (`spec/06-security.md` §7).

#![allow(
    clippy::print_stdout,
    clippy::expect_used,
    clippy::unwrap_used,
    unsafe_code
)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rbw_sandbox::{Access, Outcome, PathRule, WALLET_DENIED, deny_calls, harden, restrict_paths};

const SCENARIO: &str = "RBW_SANDBOX_SCENARIO";
const DIR: &str = "RBW_SANDBOX_DIR";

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

#[test]
fn child() {
    let Ok(scenario) = env::var(SCENARIO) else {
        return;
    };
    match scenario.as_str() {
        "x32" => x32(),
        "paths" => paths(&PathBuf::from(env::var(DIR).expect("dir"))),
        other => panic!("no scenario {other}"),
    }
}

struct Ran {
    probes: BTreeMap<String, String>,
    signal: Option<i32>,
    code: Option<i32>,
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
        .filter_map(|line| line.strip_prefix("probe "))
        .filter_map(|line| line.split_once(": "))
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
