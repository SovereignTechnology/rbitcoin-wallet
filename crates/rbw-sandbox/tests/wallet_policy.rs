//! The wallet process's policy, through the very function `rbw-walletd` calls
//! (`rbw_sandbox::confine_wallet_process`), applied in a child process and tried from inside it
//! (`spec/09-conformance.md` CF-048). The child's parent is this test, a process of the same user that is not confined,
//! as the launcher is to a wallet process. The path rules are the wallet's own kind: read-write on its folder,
//! read-only on `/proc`; a sibling file and `/etc/hostname` are refused.
//!
//! The test has its own `main`, not libtest's: libtest runs each test on a thread of its own, and the policy refuses a
//! process with more than one thread.
//!
//! With `RBW_SANDBOX_REQUIRE=1`, a mechanism the kernel lacks is a failure instead of a note. The gate sets it, so that
//! a machine without seccomp or Landlock cannot pass with nothing tried.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::expect_used,
    clippy::unwrap_used,
    unsafe_code
)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{self, Command};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rbw_sandbox::{Access, Outcome, PathRule, confine_wallet_process};

const CHILD: &str = "RBW_SANDBOX_WALLET_CHILD";
const OUTSIDE: &str = "RBW_SANDBOX_WALLET_OUTSIDE";
const REQUIRE: &str = "RBW_SANDBOX_REQUIRE";

fn main() {
    match env::var_os(CHILD) {
        Some(dir) => {
            let outside = env::var_os(OUTSIDE).expect("outside path");
            child(Path::new(&dir), Path::new(&outside))
        }
        None => process::exit(parent()),
    }
}

// -- the child: confined, tries things, prints one line for each ----------------------------------------------------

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

fn status_field(name: &str) -> String {
    let status = fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}:")))
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

/// Field 22 of another process's `stat`, as the wallet file's open marker reads it (`rbw-walletdb` `rails.rs`).
fn start_time(pid: i32) -> io::Result<()> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, rest) = stat
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("no name"))?;
    rest.split_ascii_whitespace()
        .nth(19)
        .and_then(|field| field.parse::<u64>().ok())
        .filter(|&ticks| ticks > 0)
        .map(drop)
        .ok_or_else(|| io::Error::other("no start time"))
}

fn child(dir: &Path, outside: &Path) {
    // SAFETY: getppid has no arguments and always succeeds.
    let parent = unsafe { libc::getppid() };
    let rules = [
        PathRule {
            path: dir,
            access: Access::ReadWrite,
        },
        PathRule {
            path: Path::new("/proc"),
            access: Access::Read,
        },
    ];
    let confinement = match confine_wallet_process(Some(&rules)) {
        Ok(confinement) => confinement,
        Err(e) => {
            println!("probe confinement: error {e}");
            process::exit(3);
        }
    };
    fn report(name: &str, outcome: &Outcome) -> bool {
        match outcome {
            Outcome::Applied(what) => {
                println!("probe {name}: applied, {what}");
                true
            }
            Outcome::Unavailable(why) => {
                println!("probe {name}: unavailable, {why}");
                false
            }
        }
    }
    let calls = report("calls", &confinement.calls);
    let domain = report("domain", &confinement.domain);
    let paths = match &confinement.paths {
        Some(outcome) => report("paths", outcome),
        None => {
            println!("probe paths: none");
            false
        }
    };

    if calls {
        say("socket", TcpListener::bind("127.0.0.1:0").map(drop));
        say("socketpair", UnixStream::pair().map(drop));
        // In this very process: a filter that let it through would end the child here, with the rest untried.
        say("execve", Err(Command::new("/bin/true").exec()));
        // SAFETY: signal 0 sends nothing; it asks whether the parent could be signalled.
        say(
            "kill parent",
            errno(i64::from(unsafe { libc::kill(parent, 0) })),
        );
        // SAFETY: tgkill with signal 0 sends nothing; the arguments are integers.
        let tgkill = unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                libc::c_long::from(parent),
                libc::c_long::from(parent),
                0 as libc::c_long,
            )
        };
        say("tgkill parent", errno(tgkill));
        // SAFETY: PTRACE_ATTACH takes a pid and two null pointers, which are not read.
        let attached = unsafe {
            libc::ptrace(
                libc::PTRACE_ATTACH,
                parent,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        say("ptrace parent", errno(attached));
        // SAFETY: pidfd_open takes a pid and flags.
        let pidfd = unsafe {
            libc::syscall(
                libc::SYS_pidfd_open,
                libc::c_long::from(parent),
                0 as libc::c_ulong,
            )
        };
        say("pidfd_open parent", errno(pidfd));
        let mut params = [0u64; 16];
        // SAFETY: `params` is larger than `io_uring_params` and lives for the call.
        let ring = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                1 as libc::c_ulong,
                params.as_mut_ptr(),
            )
        };
        say("io_uring_setup", errno(ring));
        // KEYCTL_GET_KEYRING_ID (0) of KEY_SPEC_SESSION_KEYRING (-3), without creating it (0).
        // SAFETY: integers only.
        let key = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                0 as libc::c_long,
                -3 as libc::c_long,
                0 as libc::c_long,
            )
        };
        say("keyctl", errno(key));
        // SAFETY: integers only; in a process of its own, a new user namespace would harm nothing else.
        say(
            "unshare",
            errno(i64::from(unsafe { libc::unshare(libc::CLONE_NEWUSER) })),
        );
        // SAFETY: without a stack of its own the child is a copy of this process, as after `fork`, which has one
        // thread; it ends at once.
        let copy = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::c_long::from(libc::CLONE_NEWUSER | libc::SIGCHLD),
                0 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
            )
        };
        if copy == 0 {
            // SAFETY: it ends the child and runs nothing of this program's.
            unsafe { libc::_exit(0) };
        }
        say("clone a user namespace", errno(copy));
        // SAFETY: the process has one thread, and the child ends at once.
        let copy = unsafe { libc::fork() };
        if copy == 0 {
            // SAFETY: it ends the child and runs nothing of this program's.
            unsafe { libc::_exit(0) };
        }
        say("fork", errno(i64::from(copy)));
        // SAFETY: with no arguments and a size of 0 the kernel refuses the call before it reads or makes anything.
        let clone3 = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                std::ptr::null::<libc::c_void>(),
                0 as libc::c_ulong,
            )
        };
        let missing = io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS);
        println!(
            "probe clone3: {}",
            if clone3 == -1 && missing {
                "missing"
            } else {
                "there"
            }
        );
        let (reading, _writing) = io::pipe().expect("pipe");
        let fd = reading.as_raw_fd();
        // SAFETY: F_SETOWN on our own pipe takes an integer; without O_ASYNC no signal would follow.
        say(
            "fcntl F_SETOWN",
            errno(i64::from(unsafe {
                libc::fcntl(fd, libc::F_SETOWN, parent)
            })),
        );
        // SAFETY: FIOSETOWN reads one `int` through the pointer, which points at `parent` for the call.
        say(
            "ioctl FIOSETOWN",
            errno(i64::from(unsafe {
                libc::ioctl(fd, 0x8901, &parent as *const libc::c_int)
            })),
        );
        // SAFETY: F_SETFD on our own pipe takes an integer.
        say(
            "fcntl F_SETFD",
            errno(i64::from(unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)
            })),
        );
    }

    if domain {
        // Only opened, never written: without the domain, on a kernel that lets a process of the same user in, this
        // would be the parent's memory.
        say(
            "parent mem",
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/proc/{parent}/mem"))
                .map(drop),
        );
        say(
            "parent environ",
            fs::read(format!("/proc/{parent}/environ")).map(drop),
        );
        say(
            "parent fd",
            fs::read_link(format!("/proc/{parent}/fd/0")).map(drop),
        );
        say(
            "parent exe",
            fs::read_link(format!("/proc/{parent}/exe")).map(drop),
        );
    }

    // What a wallet process needs goes on working.
    say("parent start time", start_time(parent));
    say(
        "boot id",
        fs::read("/proc/sys/kernel/random/boot_id").map(drop),
    );
    let own = dir.join("wallet.dat");
    say(
        "own file",
        fs::write(&own, b"x").and_then(|()| fs::read(&own).map(drop)),
    );
    if paths {
        say("outside file", fs::read(outside).map(drop));
        say("etc hostname", fs::read("/etc/hostname").map(drop));
    }
    say(
        "thread",
        thread::spawn(|| ())
            .join()
            .map_err(|_| io::Error::other("the thread panicked")),
    );
    // SAFETY: gettid has no arguments and always succeeds.
    let tid = unsafe { libc::gettid() };
    // SAFETY: tgkill with signal 0 on this very thread sends nothing.
    let own_thread = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(process::id()),
            libc::c_long::from(tid),
            0 as libc::c_long,
        )
    };
    say("tgkill self", errno(own_thread));
    println!("probe Seccomp: {}", status_field("Seccomp"));
    println!("probe NoNewPrivs: {}", status_field("NoNewPrivs"));
    // SAFETY: PR_GET_DUMPABLE takes no further argument and returns the flag.
    let dumpable = unsafe {
        libc::prctl(
            libc::PR_GET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    println!("probe dumpable: {dumpable}");
    let limits = fs::read_to_string("/proc/self/limits").expect("limits");
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_default();
    println!(
        "probe core: {}",
        core.split_whitespace()
            .skip(4)
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    );
}

// -- the parent: runs the child, checks every line -------------------------------------------------------------------

fn parent() -> i32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = env::temp_dir().join(format!("rbw-sandbox-wallet-{}-{nanos}", process::id()));
    let dir = root.join("wallet");
    fs::create_dir_all(&dir).expect("scratch");
    let outside = root.join("other").join("secret");
    fs::create_dir_all(outside.parent().expect("parent")).expect("other folder");
    fs::write(&outside, b"not the wallet's").expect("outside file");
    let out = Command::new(env::current_exe().expect("test binary"))
        .env(CHILD, &dir)
        .env(OUTSIDE, &outside)
        .output()
        .expect("child");
    let _ = fs::remove_dir_all(&root);
    let text = String::from_utf8_lossy(&out.stdout);
    let probes: BTreeMap<&str, &str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("probe "))
        .filter_map(|line| line.split_once(": "))
        .collect();
    let require = env::var(REQUIRE).is_ok_and(|value| value == "1");
    if out.status.code() != Some(0) {
        eprintln!(
            "child: {}\n{text}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        return 1;
    }
    let mut failures = Vec::new();
    let on = |mechanism: &str, failures: &mut Vec<String>| {
        let state = probes.get(mechanism).copied().unwrap_or("missing");
        println!("wallet_policy: {mechanism}: {state}");
        let applied = state.starts_with("applied");
        if !applied && require {
            failures.push(format!("{mechanism}: {state}, and {REQUIRE}=1"));
        }
        applied
    };
    let calls = on("calls", &mut failures);
    let domain = on("domain", &mut failures);
    let paths = on("paths", &mut failures);
    let mut checked = 0;
    let mut expect = |name: &str, want: &str| {
        checked += 1;
        let got = probes.get(name).copied();
        if got != Some(want) {
            failures.push(format!("{name}: {got:?}, not {want}"));
        }
    };
    if calls {
        for name in [
            "socket",
            "socketpair",
            "execve",
            "kill parent",
            "tgkill parent",
            "ptrace parent",
            "pidfd_open parent",
            "io_uring_setup",
            "keyctl",
            "unshare",
            "clone a user namespace",
            "fork",
            "fcntl F_SETOWN",
            "ioctl FIOSETOWN",
        ] {
            expect(name, "denied");
        }
        expect("clone3", "missing");
        expect("fcntl F_SETFD", "ok");
        expect("Seccomp", "2");
        expect("NoNewPrivs", "1");
    }
    if domain {
        for name in ["parent mem", "parent environ", "parent fd", "parent exe"] {
            expect(name, "denied");
        }
    }
    if paths {
        expect("outside file", "denied");
        expect("etc hostname", "denied");
    }
    for name in [
        "parent start time",
        "boot id",
        "own file",
        "thread",
        "tgkill self",
    ] {
        expect(name, "ok");
    }
    expect("dumpable", "0");
    expect("core", "0 0");
    if failures.is_empty() {
        println!("wallet_policy: {checked} checks passed");
        0
    } else {
        for failure in &failures {
            eprintln!("wallet_policy FAILED {failure}");
        }
        eprintln!("{text}");
        1
    }
}
