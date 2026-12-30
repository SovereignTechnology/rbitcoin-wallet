//! The wallet process's path rules as the product makes them (`rbw_walletproc::path_rules`, which `rbw-walletd` takes
//! through `rbw-walletproc`'s `confine`), applied with the rest of its policy (`rbw_sandbox::confine_wallet_process`)
//! in a child process and tried from inside it (`spec/06-security.md` §7, §12 item 15). `tests/wallet_policy.rs` tries
//! the policy with path rules of its own and only reads; here every kind of change is tried, inside the wallet's folder
//! and its two per-wallet directories, and outside them: in a sibling wallet's folder, in the wallet directory itself,
//! in the network data directory, in another wallet's per-wallet directories and in the directories that hold them, by
//! moving a file across the folder's edge, and under the read-only `/proc`, which gives away another process's command
//! line and not its environment (§12 item 22).
//!
//! The wallet is a named one, in a folder of its own under the wallet directory. The default wallet's folder is the
//! wallet directory itself, whose rule covers every wallet beneath it (§12 item 15 (a)).
//!
//! On Landlock ABI 1 and 2 (Linux before 6.2) a path's `truncate(2)` is not checked, and the filter does not deny it,
//! so there the process can empty a file outside its folder (§12 item 15 (d)): the test reads the ABI and expects that.
//!
//! The same child runs once more with `-rbwallowfs`, the rules off, where everything it tries in one directory must
//! work: so a refusal in the confined run is the rules', not the file system's or the user's.
//!
//! A move or a link into another directory works in neither run, not even between the wallet's own three places: the
//! Landlock domain every confined process enters first (`rbw_sandbox::scope_process`) has no path rules, and Landlock
//! refuses such a move with `EXDEV` unless a rule of every layer lets both directories refer to files
//! (`LANDLOCK_ACCESS_FS_REFER`, which every domain handles whether it names it or not). The test expects that.
//!
//! The test has its own `main`, not libtest's: the policy refuses a process with more than one thread. With
//! `RBW_SANDBOX_REQUIRE=1`, which the gate sets, a kernel without Landlock is a failure instead of a note.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::expect_used,
    clippy::unwrap_used
)]

use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

use rbw_ipc::{Chain, WalletConfig, WalletPlace, WalletPurpose};
use rbw_sandbox::{Outcome, PathRule, confine_wallet_process, landlock_abi};

const CHILD: &str = "RBW_SANDBOX_PATHS_CHILD";
const ALLOW_FS: &str = "RBW_SANDBOX_PATHS_ALLOW_FS";
const REQUIRE: &str = "RBW_SANDBOX_REQUIRE";

/// What each place holds before the child runs: a file for each change tried there and for the moves across the
/// folder's edge, all with [`CONTENT`], and the directory `rmdir`.
const FILES: &[&str] = &[
    "read",
    "write",
    "rename",
    "truncate-open",
    "truncate-path",
    "remove",
    "in",
    "away",
    "move",
];
const CONTENT: &[u8] = b"a wallet's bytes";

/// What is tried in each place.
const CHANGES: &[&str] = &[
    "read",
    "list",
    "write",
    "create",
    "mkdir",
    "rename",
    "truncate open",
    "truncate path",
    "remove",
    "rmdir",
];

fn main() {
    match env::var_os(CHILD) {
        Some(root) => child(
            Path::new(&root),
            env::var_os(ALLOW_FS).is_some_and(|v| v == "1"),
        ),
        None => process::exit(parent()),
    }
}

/// The directories of one run, under `root`: the network data directory `regtest`, the wallet directory
/// `regtest/wallets`, the wallet's folder `w1` and its sibling `w2` there, and the per-wallet directories of both
/// (`rbw_walletproc::wallet_area`).
struct Layout {
    net: PathBuf,
    walletdir: PathBuf,
    own: PathBuf,
    sibling: PathBuf,
    own_copies: PathBuf,
    own_state: PathBuf,
    other_copies: PathBuf,
    other_state: PathBuf,
}

impl Layout {
    /// The directories, once both folders exist: the per-wallet directories are named for their canonical paths.
    fn new(root: &Path) -> Self {
        let net = root.join("regtest");
        let walletdir = net.join("wallets");
        let own = walletdir.join("w1");
        let sibling = walletdir.join("w2");
        let (own_copies, own_state) = rbw_walletproc::wallet_area(&net, &own.join("wallet.dat"));
        let (other_copies, other_state) =
            rbw_walletproc::wallet_area(&net, &sibling.join("wallet.dat"));
        Self {
            net,
            walletdir,
            own,
            sibling,
            own_copies,
            own_state,
            other_copies,
            other_state,
        }
    }

    /// The places tried, each with its name and whether the rules let the wallet change it (`06` §7).
    fn places(&self) -> [(&'static str, &Path, bool); 8] {
        [
            ("own", &self.own, true),
            ("own copies", &self.own_copies, true),
            ("own state", &self.own_state, true),
            ("sibling", &self.sibling, false),
            ("walletdir", &self.walletdir, false),
            ("net", &self.net, false),
            ("other copies", &self.other_copies, false),
            ("other state", &self.other_state, false),
        ]
    }
}

// -- the child: confined as the wallet process is, tries things, prints one line for each -----------------------------

fn say(name: &str, result: io::Result<()>) {
    let verdict = match result {
        Ok(()) => "ok".to_owned(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "denied".to_owned(),
        // Landlock refuses a move or a link into another directory with `EXDEV` when all that is missing is the right
        // to refer to a file across directories, which every Landlock domain takes away unless a rule gives it.
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => "crosses".to_owned(),
        Err(e) => format!("error {e}"),
    };
    println!("probe {name}: {verdict}");
}

/// `truncate(2)` of a path, to length 0: what Landlock checks as `TRUNCATE` from ABI 3 on, and not before.
fn truncate(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call, which only reads it.
    let truncated = unsafe { libc::truncate(path.as_ptr(), 0) };
    if truncated < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn write_to(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| file.write_all(b"changed"))
}

/// Every change of [`CHANGES`] in `dir`, each on a file of its own.
fn try_place(name: &str, dir: &Path) {
    let at = |file: &str| dir.join(file);
    let probe = |change: &str, result| say(&format!("{name} {change}"), result);
    probe("read", fs::read(at("read")).map(drop));
    probe("list", fs::read_dir(dir).map(drop));
    probe("write", write_to(&at("write")));
    probe(
        "create",
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(at("made"))
            .map(drop),
    );
    probe("mkdir", fs::create_dir(at("made-dir")));
    probe("rename", fs::rename(at("rename"), at("renamed")));
    probe(
        "truncate open",
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(at("truncate-open"))
            .map(drop),
    );
    probe("truncate path", truncate(&at("truncate-path")));
    probe("remove", fs::remove_file(at("remove")));
    probe("rmdir", fs::remove_dir(at("rmdir")));
}

fn wallet_config(layout: &Layout, allow_fs: bool) -> WalletConfig {
    WalletConfig {
        chain: Chain::Regtest,
        magic: [0xfa, 0xbf, 0xb5, 0xda],
        client_name: "test".to_owned(),
        wallet: b"w1".to_vec(),
        purpose: WalletPurpose::Load,
        place: WalletPlace::Folder(layout.own.clone()),
        restore_to: None,
        net_datadir: layout.net.clone(),
        allow_network_fs: false,
        allow_fs,
        force_journal: false,
        threads: 1,
        signer: false,
        signer_any_transaction: false,
        options: Vec::new(),
        deprecated_rpc: Vec::new(),
        log: Vec::new(),
    }
}

fn child(root: &Path, allow_fs: bool) {
    let layout = Layout::new(root);
    match landlock_abi() {
        Ok(Some(abi)) => println!("probe abi: {abi}"),
        Ok(None) => println!("probe abi: none"),
        Err(e) => println!("probe abi: error {e}"),
    }
    // What `rbw-walletproc`'s `confine` does: the product's rules, then the whole policy with them, or without any
    // under `-rbwallowfs`.
    let owned = match rbw_walletproc::path_rules(&wallet_config(&layout, allow_fs)) {
        Ok(owned) => owned,
        Err(e) => {
            println!("probe rules: error {e}");
            process::exit(3);
        }
    };
    println!("probe rules: {}", owned.len());
    let rules: Vec<PathRule<'_>> = owned
        .iter()
        .map(|(path, access)| PathRule {
            path,
            access: *access,
        })
        .collect();
    let confinement = match confine_wallet_process(if allow_fs {
        None
    } else {
        Some(rules.as_slice())
    }) {
        Ok(confinement) => confinement,
        Err(e) => {
            println!("probe confinement: error {e}");
            process::exit(3);
        }
    };
    match &confinement.domain {
        Outcome::Applied(_) => println!("probe domain: applied"),
        Outcome::Unavailable(why) => println!("probe domain: unavailable, {why}"),
    }
    match &confinement.paths {
        Some(Outcome::Applied(what)) => println!("probe paths: applied, {what}"),
        Some(Outcome::Unavailable(why)) => {
            println!("probe paths: unavailable, {why}");
            return;
        }
        None => println!("probe paths: none"),
    }

    for (name, dir, _) in layout.places() {
        try_place(name, dir);
    }
    // Across the folder's edge: another wallet's file into this one's folder, by a move and by a link, and one of its
    // own out into the wallet directory.
    say(
        "rename in",
        fs::rename(layout.sibling.join("in"), layout.own.join("in")),
    );
    say(
        "link in",
        fs::hard_link(layout.sibling.join("read"), layout.own.join("linked")),
    );
    say(
        "rename out",
        fs::rename(layout.own.join("away"), layout.walletdir.join("away")),
    );
    // Between the wallet's own three places.
    say(
        "move to state",
        fs::rename(layout.own.join("move"), layout.own_state.join("moved")),
    );
    say(
        "link to copies",
        fs::hard_link(layout.own.join("read"), layout.own_copies.join("linked")),
    );
    // The directories that hold every wallet's per-wallet directory.
    for (name, dir) in [
        ("copies parent", layout.own_copies.parent().unwrap()),
        ("state parent", layout.own_state.parent().unwrap()),
    ] {
        say(&format!("{name} list"), fs::read_dir(dir).map(drop));
        say(
            &format!("{name} create"),
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join("made"))
                .map(drop),
        );
    }
    // `/proc` is read-only: what the open marker reads works, a write does not, even to the process's own entries.
    say("proc write", write_to(Path::new("/proc/self/comm")));
    say("proc read", fs::read("/proc/self/status").map(drop));
    say(
        "parent stat",
        fs::read(format!(
            "/proc/{}/stat",
            std::os::unix::process::parent_id()
        ))
        .map(drop),
    );
    say(
        "boot id",
        fs::read("/proc/sys/kernel/random/boot_id").map(drop),
    );
    // What the read-only `/proc` gives away besides (§12 item 22): another process's command line; not what the
    // kernel's ptrace check guards, such as its environment, which Landlock's scope keeps from any process in a domain.
    let parent = std::os::unix::process::parent_id();
    say(
        "parent cmdline",
        fs::read(format!("/proc/{parent}/cmdline")).map(drop),
    );
    say(
        "parent environ",
        fs::read(format!("/proc/{parent}/environ")).map(drop),
    );
}

// -- the parent: makes the places, runs the child, checks every line and what the refused changes left ---------------

fn scratch(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "rbw-sandbox-paths-{name}-{}-{nanos}",
        process::id()
    ));
    fs::create_dir_all(&root).expect("scratch");
    root
}

fn make(root: &Path) -> Layout {
    let walletdir = root.join("regtest").join("wallets");
    for folder in ["w1", "w2"] {
        fs::create_dir_all(walletdir.join(folder)).expect("folder");
    }
    let layout = Layout::new(root);
    for (_, dir, _) in layout.places() {
        fs::create_dir_all(dir).expect("place");
        for file in FILES {
            fs::write(dir.join(file), CONTENT).expect("file");
        }
        fs::create_dir(dir.join("rmdir")).expect("rmdir");
    }
    layout
}

/// What a refused change must have left in `dir`: every file as it was, nothing made, nothing gone. On Landlock ABI
/// 1 and 2, `truncate(2)` of a path is not refused (§12 item 15 (d)).
fn left_alone(name: &str, dir: &Path, truncates: bool, failures: &mut Vec<String>) {
    let content = |file: &str| fs::read(dir.join(file)).ok();
    for file in [
        "read",
        "write",
        "rename",
        "truncate-open",
        "remove",
        "in",
        "away",
    ] {
        if content(file).as_deref() != Some(CONTENT) {
            failures.push(format!("{name}: {file} is {:?}", content(file)));
        }
    }
    let truncated = content("truncate-path");
    let want: &[u8] = if truncates { b"" } else { CONTENT };
    if truncated.as_deref() != Some(want) {
        failures.push(format!("{name}: truncate-path is {truncated:?}"));
    }
    for made in ["made", "made-dir", "renamed"] {
        if dir.join(made).exists() {
            failures.push(format!("{name}: {made} was made"));
        }
    }
    if !dir.join("rmdir").is_dir() {
        failures.push(format!("{name}: rmdir is gone"));
    }
}

fn parent() -> i32 {
    let require = env::var(REQUIRE).is_ok_and(|value| value == "1");
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut failures = Vec::new();
    let mut checked = 0;
    for allow_fs in [false, true] {
        let scenario = if allow_fs { "rbwallowfs" } else { "confined" };
        let root = scratch(scenario);
        let layout = make(&root);
        let out = Command::new(env::current_exe().expect("test binary"))
            .env(CHILD, &root)
            .env(ALLOW_FS, if allow_fs { "1" } else { "0" })
            .output()
            .expect("child");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let probes: BTreeMap<&str, &str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("probe "))
            .filter_map(|line| line.split_once(": "))
            .collect();
        let abi = probes.get("abi").and_then(|abi| abi.parse::<u32>().ok());
        let paths = probes.get("paths").copied().unwrap_or("missing");
        println!(
            "wallet_paths: {scenario}: kernel {}, Landlock ABI {}, paths {paths}",
            kernel.trim(),
            probes.get("abi").copied().unwrap_or("missing"),
        );
        let before = failures.len();
        if out.status.code() != Some(0) {
            failures.push(format!("{scenario}: the child ended {}", out.status));
        } else if !allow_fs && !paths.starts_with("applied") {
            if require {
                failures.push(format!("{scenario}: paths {paths}, and {REQUIRE}=1"));
            } else {
                println!("wallet_paths: Landlock is not in this kernel, nothing was tried");
            }
        } else {
            let mut expect_any = |name: &str, wanted: &[&str]| {
                checked += 1;
                let got = probes.get(name).copied();
                if !got.is_some_and(|got| wanted.contains(&got)) {
                    failures.push(format!("{scenario}: {name}: {got:?}, not {wanted:?}"));
                }
            };
            // Every Landlock domain refuses a move or a link into another directory, unless a rule of each of its
            // layers lets both directories refer: the one without path rules has none, so no move or link across
            // directories works in a wallet process, between its own places neither, with `-rbwallowfs` neither.
            let in_domain = probes
                .get("domain")
                .is_some_and(|domain| domain.starts_with("applied"));
            let across: &[&str] = if in_domain { &["crosses"] } else { &["ok"] };
            let moves: Vec<String> = [
                "move to state",
                "link to copies",
                "rename in",
                "link in",
                "rename out",
            ]
            .iter()
            .map(|name| format!("{name} {}", probes.get(name).copied().unwrap_or("missing")))
            .collect();
            println!(
                "wallet_paths: {scenario}: across directories: {}",
                moves.join(", ")
            );
            for name in ["move to state", "link to copies"] {
                expect_any(name, across);
            }
            for name in ["rename in", "link in", "rename out"] {
                expect_any(
                    name,
                    if allow_fs {
                        across
                    } else {
                        &["denied", "crosses"]
                    },
                );
            }
            let mut expect = |name: &str, want: &str| expect_any(name, &[want]);
            expect("rules", if allow_fs { "0" } else { "4" });
            for (place, _, allowed) in layout.places() {
                for change in CHANGES {
                    // §12 item 15 (d): before ABI 3 the rules do not cover a path's `truncate(2)`.
                    let unchecked = *change == "truncate path" && abi.is_some_and(|abi| abi < 3);
                    let want = if allow_fs || allowed || unchecked {
                        "ok"
                    } else {
                        "denied"
                    };
                    expect(&format!("{place} {change}"), want);
                }
            }
            for name in [
                "copies parent list",
                "copies parent create",
                "state parent list",
                "state parent create",
            ] {
                expect(name, if allow_fs { "ok" } else { "denied" });
            }
            // What is in `/proc` about a process that cannot be dumped is root's (`proc(5)`), so to any other user it
            // is closed without a rule too.
            let is_root = fs::metadata(&root).is_ok_and(|root| root.uid() == 0);
            expect(
                "proc write",
                if allow_fs && is_root { "ok" } else { "denied" },
            );
            for name in ["proc read", "parent stat", "boot id", "parent cmdline"] {
                expect(name, "ok");
            }
            if in_domain {
                expect("parent environ", "denied");
            }
            if !allow_fs {
                let truncates = abi.is_some_and(|abi| abi < 3);
                for (place, dir, allowed) in layout.places() {
                    if !allowed {
                        left_alone(place, dir, truncates, &mut failures);
                    }
                }
                if layout.own.join("linked").exists() {
                    failures.push(format!("{scenario}: own: linked was made"));
                }
            }
        }
        if failures.len() > before {
            eprintln!(
                "--- {scenario}: child {}\n{text}--- stderr\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = fs::remove_dir_all(&root);
    }
    if failures.is_empty() {
        println!("wallet_paths: {checked} checks passed");
        0
    } else {
        for failure in &failures {
            eprintln!("wallet_paths FAILED {failure}");
        }
        1
    }
}
