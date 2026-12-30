//! Spawn tests of the launcher's start sequence: everything it does before it starts a child process
//! (step S9 of `docs/m0-plan.md`; `spec/07-launcher.md` sections 1, 2, 3 and 6).
//!
//! Each test starts the launcher in a data directory of its own under the target directory. Since step
//! S10 the product goes on to start a node, so these tests run the example `start-only`: the product's
//! own start sequence (`launcher_main` with `ProductHooks`) with no child after it. The product binary
//! with its node is tested in `tests/node.rs`. Where one of Bitcoin Core's functional tests asserts the
//! same text, the comment names its file and line in the v32.1 tree. The tests hold for any user: they
//! never rely on a permission being refused, which root, the user in the gate's VM, would not be refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, fcntl_lock};

const CLIENT: &str = "rbitcoin-wallet";
const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const HELP: &str = include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help.txt");
const HELP_DEBUG: &str =
    include_str!("../../../conformance/data/core-32.1/texts/bitcoind-help-debug.txt");

/// An example of this package. Cargo builds a package's examples together with its integration tests and
/// puts them beside the test binaries.
fn example(name: &str) -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let examples = test.parent().unwrap().parent().unwrap().join("examples");
    let binary = examples.join(name);
    assert!(
        binary.is_file(),
        "the example `{name}` is not at {}; that directory holds {:?}",
        binary.display(),
        fs::read_dir(&examples).map(|dir| dir.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
    );
    binary
}

/// The example `hold`: the launcher with a stand-in for its children that waits for a file.
fn hold_binary() -> PathBuf {
    example("hold")
}

/// The example `start-only`: the launcher's start sequence with no child after it.
fn start_only_binary() -> PathBuf {
    example("start-only")
}

/// What a finished launcher left behind.
#[derive(Debug)]
struct Run {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// An init error: Core's text on standard error, nothing on standard output, exit status 1 (LA-008).
    #[track_caller]
    fn failed_with(&self, stderr: &str) {
        assert_eq!(
            (self.status, self.stderr.as_str(), self.stdout.as_str()),
            (Some(1), stderr, "")
        );
    }

    #[track_caller]
    fn succeeded(&self) -> &Self {
        assert_eq!(
            (self.status, self.stderr.as_str()),
            (Some(0), ""),
            "{self:?}"
        );
        self
    }
}

/// A directory of one test's own, removed when the test ends: `data` is the data directory and `home`
/// the `HOME` the launcher sees.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rbw-s9-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        Sandbox {
            root: fs::canonicalize(&root).unwrap(),
        }
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_str().unwrap().to_owned()
    }

    fn data(&self) -> String {
        self.path("data")
    }

    /// The chain's data directory: every test runs on regtest.
    fn net(&self, name: &str) -> PathBuf {
        self.root.join("data/regtest").join(name)
    }

    fn net_dir(&self) -> String {
        self.path("data/regtest")
    }

    fn write_conf(&self, text: &str) {
        fs::write(self.root.join("data/bitcoin.conf"), text).unwrap();
    }

    fn write_settings(&self, text: &str) {
        fs::create_dir_all(self.net("")).unwrap();
        fs::write(self.net("settings.json"), text).unwrap();
    }

    /// The launcher's environment is empty but for `HOME`, and it starts in the sandbox.
    fn command(&self, binary: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(binary);
        command
            .args(args)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .current_dir(&self.root)
            .stdin(Stdio::null());
        command
    }

    /// Runs the start sequence with exactly `args`.
    fn run_raw(&self, args: &[&str]) -> Run {
        let output = self.command(&start_only_binary(), args).output().unwrap();
        Run {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Runs the start sequence on this sandbox's data directory, on regtest.
    fn run(&self, args: &[&str]) -> Run {
        let datadir = format!("-datadir={}", self.data());
        let mut all = vec![datadir.as_str(), "-regtest"];
        all.extend_from_slice(args);
        self.run_raw(&all)
    }

    /// [`Self::run`] on a machine that allows `files` open files and no more.
    fn run_with_files(&self, files: &str, args: &[&str]) -> Run {
        let start = start_only_binary();
        let datadir = format!("-datadir={}", self.data());
        let mut all = vec![
            "-c",
            "ulimit -S -n \"$1\" && ulimit -H -n \"$1\" && shift && exec \"$@\"",
            "sh",
            files,
            start.to_str().unwrap(),
            datadir.as_str(),
            "-regtest",
        ];
        all.extend_from_slice(args);
        let output = self.command(Path::new("/bin/sh"), &all).output().unwrap();
        Run {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Runs quietly: the log goes to `debug.log` only, as under Core's test framework
    /// (`core:test/functional/test_framework/util.py:551`).
    fn run_quiet(&self, args: &[&str]) -> Run {
        let mut all = vec!["-printtoconsole=0"];
        all.extend_from_slice(args);
        self.run(&all)
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&fs::read(self.net("debug.log")).unwrap()).into_owned()
    }

    /// Starts the `hold` example on this data directory and waits until it holds: its start sequence is
    /// through, and it waits where the product would run its children.
    fn hold(&self, args: &[&str]) -> Child {
        let datadir = format!("-datadir={}", self.data());
        let mut all = vec![datadir.as_str(), "-regtest", "-printtoconsole=0"];
        all.extend_from_slice(args);
        // What an earlier run of this sandbox logged does not count.
        let logged_before = fs::read(self.net("debug.log")).map_or(0, |log| log.len());
        let mut child = self
            .command(&hold_binary(), &all)
            .stdout(fs::File::create(self.root.join("hold.out")).unwrap())
            .stderr(fs::File::create(self.root.join("hold.err")).unwrap())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let log = fs::read(self.net("debug.log")).unwrap_or_default();
            let log = log.get(logged_before..).unwrap_or_default();
            if String::from_utf8_lossy(log).contains("Holding until rbw-hold-release appears") {
                return child;
            }
            let exited = child.try_wait().unwrap();
            assert!(
                exited.is_none() && Instant::now() < deadline,
                "the held launcher is not holding: exit {exited:?}, stderr {:?}, log {:?}",
                fs::read_to_string(self.root.join("hold.err")),
                String::from_utf8_lossy(log)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Lets a held launcher go on, by the file named `signal` in the chain's data directory, and waits
    /// for it to exit.
    fn finish(&self, mut child: Child, signal: &str) -> Run {
        fs::write(self.net(signal), "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("the held launcher did not exit after {signal}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        fs::remove_file(self.net(signal)).unwrap();
        Run {
            status: status.code(),
            stdout: fs::read_to_string(self.root.join("hold.out")).unwrap(),
            stderr: fs::read_to_string(self.root.join("hold.err")).unwrap(),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .permissions()
        .mode()
}

/// The log lines of the last run, without the five empty lines that set it apart.
fn lines(log: &str) -> Vec<&str> {
    let last_run = log.rsplit("\n\n\n\n\n").next().unwrap();
    last_run.lines().collect()
}

#[track_caller]
fn assert_logged(log: &str, needle: &str) {
    assert!(log.contains(needle), "{needle:?} is not in the log:\n{log}");
}

/// Whether `line` starts with Core's timestamp, `2026-11-30T12:34:56Z ` or with microseconds
/// `2026-11-30T12:34:56.123456Z `, and what follows it.
fn after_stamp(line: &str, micros: bool) -> Option<&str> {
    let shape = if micros {
        "dddd-dd-ddTdd:dd:dd.ddddddZ "
    } else {
        "dddd-dd-ddTdd:dd:ddZ "
    };
    let stamp = line.get(..shape.len())?;
    let fits = stamp.bytes().zip(shape.bytes()).all(|(byte, shape)| {
        if shape == b'd' {
            byte.is_ascii_digit()
        } else {
            byte == shape
        }
    });
    fits.then(|| &line[shape.len()..])
}

// ----------------------------------------------------------------------------- the command line (LA-001)

#[test]
fn command_line_errors_have_cores_texts_and_order() {
    let sandbox = Sandbox::new("cmdline");
    // core:test/functional/feature_help.py:53-58, core:test/functional/feature_config_args.py:119
    sandbox
        .run(&["-fakearg"])
        .failed_with("Error: Error parsing command line arguments: Invalid parameter -fakearg\n");
    sandbox.run(&["-dash_cli=1"]).failed_with(
        "Error: Error parsing command line arguments: Invalid parameter -dash_cli=1\n",
    );
    // spec/07 LA-040: bitcoind does not register -ipcbind.
    sandbox.run(&["-ipcbind=unix"]).failed_with(
        "Error: Error parsing command line arguments: Invalid parameter -ipcbind=unix\n",
    );
    // core:test/functional/feature_config_args.py:220
    sandbox.run(&["-proxy"]).failed_with(
        "Error: Error parsing command line arguments: Can not set -proxy with no value. Please specify value with -proxy=value.\n",
    );
    sandbox.run(&["-nodatadir"]).failed_with(
        "Error: Error parsing command line arguments: Negating of -datadir is meaningless and therefore forbidden\n",
    );
    // core:test/functional/feature_includeconf.py:45, :49
    sandbox.run(&["-noincludeconf=0"]).failed_with(
        "Error: Error parsing command line arguments: -includeconf cannot be used from commandline; -includeconf=true\n",
    );
    sandbox.run(&["-includeconf=relative2.conf"]).failed_with(
        "Error: Error parsing command line arguments: -includeconf cannot be used from commandline; -includeconf=\"relative2.conf\"\n",
    );
    // core:src/bitcoind.cpp:128-133: a loose token, the empty one too.
    const TOKEN: &str = "see bitcoind -h for a list of options.\n";
    sandbox.run(&["foo"]).failed_with(&format!(
        "Error: Command line contains unexpected token 'foo', {TOKEN}"
    ));
    sandbox.run(&[""]).failed_with(&format!(
        "Error: Command line contains unexpected token '', {TOKEN}"
    ));
    // LA-001: what follows a loose word is not parsed at all, so its errors never show ...
    sandbox.run(&["foo", "-fakearg"]).failed_with(&format!(
        "Error: Command line contains unexpected token 'foo', {TOKEN}"
    ));
    // ... a parse error before it wins, and so does a failure of InitConfig.
    sandbox
        .run(&["-fakearg", "foo"])
        .failed_with("Error: Error parsing command line arguments: Invalid parameter -fakearg\n");
    let missing = sandbox.path("missing");
    // core:test/functional/feature_config_args.py:561
    let no_datadir = format!("Error: Specified data directory \"{missing}\" does not exist.\n");
    let datadir = format!("-datadir={missing}");
    sandbox.run_raw(&[&datadir]).failed_with(&no_datadir);
    sandbox.run_raw(&[&datadir, "foo"]).failed_with(&no_datadir);
    // LA-002: help and version are handled after InitConfig and the loose-token check.
    sandbox
        .run_raw(&["-help", &datadir])
        .failed_with(&no_datadir);
    sandbox
        .run_raw(&["-version", &datadir])
        .failed_with(&no_datadir);
    sandbox.run(&["-help", "foo"]).failed_with(&format!(
        "Error: Command line contains unexpected token 'foo', {TOKEN}"
    ));
    // Nothing was created by any of these but the directories InitConfig makes.
    assert!(!sandbox.net(".lock").exists() && !sandbox.net("settings.json").exists());
}

#[test]
fn chain_selection_errors_are_cores() {
    let sandbox = Sandbox::new("chain");
    const COMBINATION: &str = "Error: Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.\n";
    // core:src/common/args.cpp:942; thrown, so printed without a prefix (core:src/common/init.cpp:116).
    sandbox.run(&["-signet"]).failed_with(COMBINATION);
    sandbox.run(&["-chain=regtest"]).failed_with(COMBINATION);
    let datadir = format!("-datadir={}", sandbox.data());
    sandbox
        .run_raw(&[&datadir, "-chain=foo"])
        .failed_with("Error: Unknown chain foo.\n");
    // The same conflict out of the configuration file is met while looking for includeconf lines.
    sandbox.write_conf("signet=1\n");
    sandbox.run(&[]).failed_with(COMBINATION);
    sandbox.write_conf("");
    // core:src/chainparams.cpp:105-111
    sandbox
        .run_raw(&[&datadir, "-signet", "-signetchallenge=zz"])
        .failed_with("Error: -signetchallenge must be hex, not 'zz'.\n");
    sandbox
        .run_raw(&[
            &datadir,
            "-signet",
            "-signetchallenge=51",
            "-signetchallenge=52",
        ])
        .failed_with("Error: -signetchallenge cannot be multiple values.\n");
    // Without a HOME there is no default data directory (spec/07 decision D15).
    let mut no_home = sandbox.command(&start_only_binary(), &["-regtest"]);
    let output = no_home.env_remove("HOME").output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (output.status.code(), &*stderr),
        (
            Some(1),
            "Error: Cannot determine the default data directory: HOME is not set. Specify -datadir.\n"
        )
    );
}

// --------------------------------------------------------------------- configuration files (LA-021, LA-025)

#[test]
fn configuration_file_errors_are_cores() {
    let sandbox = Sandbox::new("conf-errors");
    const PREFIX: &str = "Error: Error reading configuration file: ";
    for (conf, error) in [
        // core:test/functional/feature_config_args.py:80
        ("garbage\n", "parse error on line 1: garbage"),
        // core:test/functional/feature_config_args.py:138
        (
            "-dash=1\n",
            "parse error on line 1: -dash=1, options in configuration file must be specified without leading -",
        ),
        // core:test/functional/feature_config_args.py:153
        (
            "nono\n",
            "parse error on line 1: nono, if you intended to specify a negated option, use nono=1 instead",
        ),
        // core:test/functional/feature_config_args.py:157
        (
            "server=1\nrpcuser=someuser\nrpcpassword=some#pass\n",
            "parse error on line 3, using # in rpcpassword can be ambiguous and should be avoided",
        ),
        // core:test/functional/feature_config_args.py:165
        (
            "server=1\nrpcuser=someuser\n[main]\nrpcpassword=some#pass\n",
            "parse error on line 4, using # in rpcpassword can be ambiguous and should be avoided",
        ),
        // core:test/functional/feature_config_args.py:104-115
        (
            "conf=some.conf\n",
            "conf cannot be set in the configuration file; use includeconf= if you want to include additional config files",
        ),
        (
            "[regtest]\nconf=some.conf\n",
            "conf cannot be set in the configuration file; use includeconf= if you want to include additional config files",
        ),
        // core:test/functional/feature_includeconf.py:70
        (
            "includeconf=relative.conf\n",
            "Failed to include configuration file relative.conf",
        ),
    ] {
        sandbox.write_conf(conf);
        sandbox.run(&[]).failed_with(&format!("{PREFIX}{error}\n"));
    }
    // core:test/functional/feature_config_args.py:62
    sandbox.write_conf("includeconf=.\n");
    let data = sandbox.data();
    sandbox.run(&[]).failed_with(&format!(
        "{PREFIX}Included config file \"{data}/.\" is a directory.\n"
    ));
    // core:test/functional/feature_config_args.py:52
    fs::remove_file(sandbox.root.join("data/bitcoin.conf")).unwrap();
    fs::create_dir(sandbox.root.join("data/bitcoin.conf")).unwrap();
    sandbox.run(&[]).failed_with(&format!(
        "{PREFIX}Config file \"{data}/bitcoin.conf\" is a directory.\n"
    ));
    fs::remove_dir(sandbox.root.join("data/bitcoin.conf")).unwrap();
    // core:test/functional/feature_config_args.py:577
    let none = sandbox.path("none.conf");
    sandbox
        .run(&[&format!("-conf={none}")])
        .failed_with(&format!(
            "{PREFIX}specified config file \"{none}\" could not be opened.\n"
        ));
    // core:test/functional/feature_config_args.py:573: the file's own datadir= does not exist.
    let missing = sandbox.path("missing");
    let conf = sandbox.path("elsewhere.conf");
    fs::write(&conf, format!("datadir={missing}\n")).unwrap();
    sandbox
        .run_raw(&[&format!("-conf={conf}"), "-regtest"])
        .failed_with(&format!(
            "{PREFIX}specified data directory \"{missing}\" does not exist.\n"
        ));
    // core:test/functional/feature_config_args.py:461-470: a bitcoin.conf in the data directory that is
    // not the file in use.
    sandbox.write_conf("");
    fs::write(&conf, "").unwrap();
    let ignored = sandbox.run(&[&format!("-conf={conf}")]);
    assert_eq!(ignored.status, Some(1));
    assert!(
        ignored.stderr.starts_with(&format!(
            "Error: Data directory \"{data}\" contains a \"bitcoin.conf\" file which is ignored, because a different configuration file \"{conf}\" from command line argument \"-conf={conf}\" is being used instead."
        )),
        "{ignored:?}"
    );
    sandbox
        .run_quiet(&[&format!("-conf={conf}"), "-allowignoredconf"])
        .succeeded();
    assert_logged(&sandbox.log(), "[warning] Data directory ");
}

#[test]
fn sections_follow_cores_rules() {
    let sandbox = Sandbox::new("sections");
    let conf = sandbox.path("data/bitcoin.conf");
    // core:test/functional/feature_config_args.py:143: a network-only option in the default section, on a
    // chain that is not main. One line per option, and Core's message ends in a newline of its own.
    sandbox.write_conf("wallet=x\nrpcport=1\n");
    sandbox.run(&[]).failed_with(
        "Error: Config setting for -rpcport only applied on regtest network when in [regtest] section.\nConfig setting for -wallet only applied on regtest network when in [regtest] section.\n\n",
    );
    // In its section, on the command line or negated it is fine.
    sandbox.write_conf("nowallet=1\n[regtest]\nrpcport=1\n");
    sandbox.run_quiet(&[]).succeeded();
    // core:test/functional/feature_config_args.py:176: unknown sections are a warning on standard error,
    // with the file and the line; the start goes on.
    sandbox.write_conf("testnet.keypool=3\n[testnot]\nserver=1\n[regtest]\nserver=1\n");
    let run = sandbox.run_quiet(&[]);
    assert_eq!(
        (run.status, run.stderr.as_str(), run.stdout.as_str()),
        (
            Some(0),
            format!("Warning: {conf}:1 Section [testnet] is not recognized.\n{conf}:2 Section [testnot] is not recognized.\n\n").as_str(),
            ""
        )
    );
    let log = sandbox.log();
    assert_logged(
        &log,
        &format!("[warning] {conf}:1 Section [testnet] is not recognized.\n"),
    );
    assert_logged(&log, "Config file arg: [testnet] keypool=\"3\"\n");
    // core:test/functional/feature_config_args.py:246-247
    assert_logged(&log, "Config file arg: [regtest] server=\"1\"\n");
    assert_logged(&log, "Config file arg: [testnot] server=\"1\"\n");
}

#[test]
fn includeconf_is_followed_one_level_deep() {
    let sandbox = Sandbox::new("includeconf");
    sandbox.write_conf("includeconf=relative.conf\n[regtest]\nserver=1\n");
    fs::write(sandbox.root.join("data/relative.conf"), "keypool=7\n").unwrap();
    sandbox.run_quiet(&[]).succeeded();
    let log = sandbox.log();
    assert_logged(&log, "Included configuration file relative.conf\n");
    assert_logged(&log, "Config file arg: keypool=\"7\"\n");
    assert_logged(&log, "Config file arg: includeconf=\"relative.conf\"\n");
    assert_logged(
        &log,
        &format!("Config file: {}/bitcoin.conf\n", sandbox.data()),
    );
    // core:test/functional/feature_includeconf.py:53-59: an includeconf in an included file is not
    // followed, and says so on standard error.
    let included = "keypool=7\nincludeconf=relative2.conf\n";
    fs::write(sandbox.root.join("data/relative.conf"), included).unwrap();
    fs::write(sandbox.root.join("data/relative2.conf"), "keypool=9\n").unwrap();
    let run = sandbox.run_quiet(&[]);
    assert_eq!(
        (run.status, run.stderr.as_str()),
        (
            Some(0),
            "warning: -includeconf cannot be used from included files; ignoring -includeconf=relative2.conf\n"
        )
    );
    assert!(
        !sandbox
            .log()
            .rsplit("\n\n\n\n\n")
            .next()
            .unwrap()
            .contains("relative2.conf\n")
    );
    // -noincludeconf on the command line drops them all (core:src/common/config.cpp:166).
    sandbox.run_quiet(&["-noincludeconf"]).succeeded();
    let log = sandbox.log();
    assert!(
        !lines(&log)
            .iter()
            .any(|line| line.contains("Included configuration file"))
    );
}

// -------------------------------------------------------------------------- help and version (LA-002, Q15)

#[test]
fn help_is_cores_text_with_our_name() {
    let sandbox = Sandbox::new("help");
    let ours = |core: &str| {
        core.replacen(
            "Bitcoin Core daemon version v32.1.0 bitcoind",
            &format!("{CLIENT} daemon version {VERSION} bitcoind"),
            1,
        )
        .replacen(
            "The Bitcoin Core daemon",
            &format!("The {CLIENT} daemon"),
            1,
        )
    };
    // core:test/functional/feature_help.py:38-43: `-h` prints the help on standard output and exits 0.
    // Any of the four spellings counts once it is set at all, a negated one too (core:src/common/args.cpp:812).
    for option in ["-h", "-?", "-help", "--help", "-help=0", "-nohelp"] {
        let run = sandbox.run(&[option]);
        run.succeeded();
        assert!(
            run.stdout == ours(HELP),
            "{option} printed:\n{}",
            run.stdout
        );
        assert!(run.stdout.contains("Options"));
    }
    let run = sandbox.run(&["-help-debug"]);
    run.succeeded();
    assert!(
        run.stdout == ours(HELP_DEBUG),
        "-help-debug printed:\n{}",
        run.stdout
    );
    // core:test/functional/feature_help.py:45-50, core:test/functional/tool_bitcoin.py:108-110
    for args in [&["-version"][..], &["-version", "-help"]] {
        let run = sandbox.run(args);
        run.succeeded();
        let first = run.stdout.lines().next().unwrap();
        assert_eq!(first, format!("{CLIENT} daemon version {VERSION} bitcoind"));
        assert!(run.stdout.contains("Bitcoin Core v32.1.0") && !run.stdout.contains("Options:"));
    }
    sandbox.run(&["-version=0"]).succeeded();
}

/// spec/11 Q15 and spec/07 LA-002, D10: on the help path Core's order is followed (the data directories
/// appear, `settings.json` is read and its errors win), but no lock is taken and nothing is written.
#[test]
fn help_reads_the_data_directory_and_writes_nothing() {
    let sandbox = Sandbox::new("help-datadir");
    sandbox.run(&["-help"]).succeeded();
    assert_eq!(mode(&sandbox.net("")), 0o40700);
    assert_eq!(mode(&sandbox.net("wallets")), 0o40700);
    let made: Vec<_> = fs::read_dir(sandbox.net(""))
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(made, ["wallets"], "only InitConfig's directories");
    // A settings file is read: a bad one is Core's error, a good one is left as it is.
    sandbox.write_settings("invalid json");
    let path = sandbox.path("data/regtest/settings.json");
    sandbox.run(&["-version"]).failed_with(&format!(
        "Error: Settings file could not be read:\n- Settings file {path} does not contain valid JSON. This may be caused by a crash, power loss, full disk, or storage error, and can be fixed by removing the file, which will reset settings to default values.\n"
    ));
    sandbox.write_settings("{\"keypool\":\"5\"}");
    sandbox.run(&["-help"]).succeeded();
    assert_eq!(
        fs::read_to_string(sandbox.net("settings.json")).unwrap(),
        "{\"keypool\":\"5\"}"
    );
    // The file is a source like any other (core:src/common/settings.cpp:50): it can ask for the version.
    sandbox.write_settings("{\"version\":true}");
    let run = sandbox.run(&[]);
    run.succeeded();
    assert!(run.stdout.starts_with(&format!("{CLIENT} daemon version ")));
    assert!(!sandbox.net(".lock").exists() && !sandbox.net("debug.log").exists());
}

// ------------------------------------------------------------ the data directory (LA-004, LA-100 to LA-103)

/// A normal start to the seam and back: the files of spec/07 section 6.2 with Core's modes, Core's first
/// log lines, exit 0 and nothing on standard error (LA-007).
#[test]
fn a_start_makes_cores_files_with_cores_modes() {
    let sandbox = Sandbox::new("files");
    let run = sandbox.run_quiet(&[]);
    assert_eq!(
        (run.status, run.stderr.as_str(), run.stdout.as_str()),
        (Some(0), "", "")
    );
    // core:test/functional/feature_posix_fs_permissions.py:33-41: directories 0700, files 0600 (umask 077,
    // core:src/common/system.cpp:86).
    for dir in ["", "wallets", "blocks"] {
        assert_eq!(mode(&sandbox.net(dir)), 0o40700, "{dir}");
    }
    for file in ["debug.log", "settings.json", ".lock", "blocks/.lock"] {
        assert_eq!(mode(&sandbox.net(file)), 0o100600, "{file}");
    }
    // LA-102: nothing else, and nothing Core's bitcoind owns by name. The pid file is gone again.
    let mut made: Vec<String> = fs::read_dir(sandbox.net(""))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    made.sort();
    assert_eq!(
        made,
        [".lock", "blocks", "debug.log", "settings.json", "wallets"]
    );
    assert_eq!(fs::read_dir(sandbox.net("blocks")).unwrap().count(), 1);
    // core:test/functional/feature_settings.py:45-49
    assert_eq!(
        fs::read_to_string(sandbox.net("settings.json")).unwrap(),
        format!(
            "{{\n    \"_warning_\": \"This file is automatically generated and updated by {CLIENT}. Please do not edit this file while the node is running, as any changes might be ignored or overwritten.\"\n}}\n"
        )
    );
    let log = sandbox.log();
    assert!(log.starts_with("\n\n\n\n\n"), "core:src/logging.cpp:72");
    let messages: Vec<&str> = lines(&log)
        .into_iter()
        .map(|line| after_stamp(line, false).unwrap_or_else(|| panic!("no timestamp: {line:?}")))
        .collect();
    let data = sandbox.data();
    assert_eq!(
        messages,
        [
            format!("{CLIENT} version {VERSION} (release build)"),
            "Log output may contain privacy-sensitive information. Be cautious when sharing logs."
                .to_owned(),
            DEFAULTS_NOT_APPLIED[0].to_owned(),
            DEFAULTS_NOT_APPLIED[1].to_owned(),
            DEFAULTS_NOT_APPLIED[2].to_owned(),
            DEFAULTS_NOT_APPLIED[3].to_owned(),
            format!(
                "Default data directory {}/home/.local/share/rbitcoin-wallet",
                sandbox.root.display()
            ),
            format!("Using data directory {data}/regtest"),
            format!("Config file: {data}/bitcoin.conf (not found, skipping)"),
            format!("Command-line arg: datadir=\"{data}\""),
            "Command-line arg: printtoconsole=\"0\"".to_owned(),
            "Command-line arg: regtest=\"\"".to_owned(),
            "No child process is started by this program; shutting down".to_owned(),
            "Shutdown in progress...".to_owned(),
            "Shutdown done".to_owned(),
        ]
    );
    // A second run appends, set apart by five newlines, and creates nothing new.
    sandbox.run_quiet(&[]).succeeded();
    assert_eq!(sandbox.log().matches("\n\n\n\n\n").count(), 2);
    // An existing data directory gets no `wallets` (core:src/common/init.cpp:46-63).
    let other = Sandbox::new("files-existing");
    fs::create_dir_all(other.net("chainstate")).unwrap();
    other.run_quiet(&[]).succeeded();
    assert!(!other.net("wallets").exists());
    // LA-100, decision D18: a data directory with a real Core's chain data is accepted with a warning,
    // and nothing of Core's is touched (LA-104).
    assert_logged(
        &other.log(),
        &format!(
            "[warning] Data directory {} holds a chainstate of Bitcoin Core; only the launcher's own files in it are used\n",
            other.net_dir()
        ),
    );
    assert_eq!(fs::read_dir(other.net("chainstate")).unwrap().count(), 0);
    assert!(!sandbox.log().contains("holds a chainstate"));
    // A relative -datadir is relative to the current directory and earns Core's warning
    // (core:src/init.cpp:1519).
    let relative = sandbox.run_raw(&["-datadir=data", "-regtest", "-printtoconsole=0"]);
    relative.succeeded();
    assert_logged(
        &sandbox.log(),
        &format!(
            "[warning] Relative datadir option 'data' specified, which will be interpreted relative to the current working directory '{}'. This is fragile",
            sandbox.root.display()
        ),
    );
    // The default data directory is created when it is used (spec/07 decision D15, LA-100).
    sandbox
        .run_raw(&["-regtest", "-printtoconsole=0"])
        .succeeded();
    assert!(
        sandbox
            .root
            .join("home/.local/share/rbitcoin-wallet/regtest/debug.log")
            .is_file()
    );
    assert!(!sandbox.root.join("home/.bitcoin").exists());
}

fn try_lock(path: &Path) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    match fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(errno) => Err(errno.to_string()),
    }
}

/// LA-004, LA-101: while one launcher runs, a second one on its data directory fails with Core's text and
/// changes nothing; the lock is Core's POSIX `fcntl` lock, on both `.lock` files; it is gone when the
/// first exits.
#[test]
fn a_second_instance_fails_on_the_lock_while_the_first_runs() {
    let sandbox = Sandbox::new("lock");
    let first = sandbox.hold(&[]);
    // LA-005: the pid file holds the launcher's own pid (core:src/init.cpp:211).
    let pid_file = fs::read_to_string(sandbox.net("bitcoind.pid")).unwrap();
    assert_eq!(pid_file, format!("{}\n", first.id()));
    assert_eq!(mode(&sandbox.net("bitcoind.pid")), 0o100600);
    let before = (
        fs::read(sandbox.net("settings.json")).unwrap(),
        sandbox.log(),
    );

    // core:test/functional/feature_filelock.py:32-34
    let locked = format!(
        "Error: Cannot obtain a lock on directory {}. {CLIENT} is probably already running.\n",
        sandbox.net_dir()
    );
    sandbox.run(&["-noserver"]).failed_with(&locked);
    // Before the lock nothing is written, so the first launcher's files are untouched (D10).
    assert_eq!(
        before,
        (
            fs::read(sandbox.net("settings.json")).unwrap(),
            sandbox.log()
        )
    );
    assert_eq!(
        fs::read_to_string(sandbox.net("bitcoind.pid")).unwrap(),
        pid_file
    );
    // Help and version take no lock (LA-002).
    sandbox.run(&["-version"]).succeeded();
    // What a real bitcoind does to take the lock fails here (core:src/util/fs.cpp:60-77).
    assert!(try_lock(&sandbox.net(".lock")).is_err());
    assert!(try_lock(&sandbox.net("blocks/.lock")).is_err());
    // That probe opened and closed descriptors in this process only; the launcher still holds its lock.
    sandbox.run(&["-noserver"]).failed_with(&locked);

    let done = sandbox.finish(first, "rbw-hold-release");
    assert_eq!(
        (done.status, done.stderr.as_str(), done.stdout.as_str()),
        (Some(0), "", "")
    );
    assert!(
        !sandbox.net("bitcoind.pid").exists(),
        "removed on a clean exit"
    );
    assert_logged(&sandbox.log(), "Shutdown done\n");
    sandbox.run_quiet(&[]).succeeded();

    // The reverse: a lock held as bitcoind holds it stops the launcher, on either directory.
    let held = try_lock(&sandbox.net(".lock")).unwrap();
    sandbox.run(&[]).failed_with(&locked);
    drop(held);
    let held = try_lock(&sandbox.net("blocks/.lock")).unwrap();
    // core:test/functional/feature_filelock.py:36-38
    sandbox.run(&[]).failed_with(&format!(
        "Error: Cannot obtain a lock on directory {}/blocks. {CLIENT} is probably already running.\n",
        sandbox.net_dir()
    ));
    drop(held);
    // A lock file that cannot be created (core:src/init.cpp:1235); no permission is involved.
    fs::remove_file(sandbox.net(".lock")).unwrap();
    fs::create_dir(sandbox.net(".lock")).unwrap();
    sandbox.run(&[]).failed_with(&format!(
        "Error: Cannot write to directory '{}'; check permissions.\n",
        sandbox.net_dir()
    ));
}

/// LA-005: the pid file is written after the lock, at `-pid` or `bitcoind.pid`, and removed on the way
/// out, also when the children fail; `-nopid` writes none.
#[test]
fn the_pid_file_lives_as_long_as_the_launcher() {
    let sandbox = Sandbox::new("pid");
    let held = sandbox.hold(&["-pid=foo.pid"]);
    assert_eq!(
        fs::read_to_string(sandbox.net("foo.pid")).unwrap(),
        format!("{}\n", held.id())
    );
    assert!(!sandbox.net("bitcoind.pid").exists());
    // What the children report is an init error (LA-008, LA-011) ...
    let failed = sandbox.finish(held, "rbw-hold-fail");
    assert_eq!(
        (failed.status, failed.stderr.as_str()),
        (Some(1), "Error: rbitcoin-node: stand-in failure\n")
    );
    // ... and the launcher still cleans up.
    assert!(!sandbox.net("foo.pid").exists());
    let log = sandbox.log();
    assert_logged(&log, "[error] rbitcoin-node: stand-in failure\n");
    assert_logged(&log, "Shutdown done\n");

    let absolute = sandbox.path("abs.pid");
    let held = sandbox.hold(&[&format!("-pid={absolute}")]);
    assert!(Path::new(&absolute).is_file());
    sandbox.finish(held, "rbw-hold-release").succeeded();
    assert!(!Path::new(&absolute).exists());

    let held = sandbox.hold(&["-nopid"]);
    assert!(!sandbox.net("bitcoind.pid").exists());
    sandbox.finish(held, "rbw-hold-release").succeeded();

    // core:src/init.cpp:216
    sandbox.run(&["-pid=nodir/x.pid"]).failed_with(&format!(
        "Error: Unable to create the PID file '{}/nodir/x.pid': No such file or directory (2)\n",
        sandbox.net_dir()
    ));
    // A pid file that is gone at shutdown is a warning in the log (core:src/init.cpp:226).
    let held = sandbox.hold(&[]);
    fs::remove_file(sandbox.net("bitcoind.pid")).unwrap();
    sandbox.finish(held, "rbw-hold-release").succeeded();
    assert_logged(
        &sandbox.log(),
        &format!(
            "[warning] Unable to remove PID file ({}/bitcoind.pid): File does not exist\n",
            sandbox.net_dir()
        ),
    );
}

// ---------------------------------------------------------------------- -shutdownnotify (section 7, LA-010)

/// Every command runs at the same time as the others, with the launcher's environment and working
/// directory, before Core's first shutdown line, and is waited for (`core:src/init.cpp:275-291`; LA-010,
/// LA-123, LA-126). A failure is Core's line (`core:src/common/system.cpp:53`).
#[test]
fn shutdownnotify_commands_run_at_once_and_the_shutdown_waits_for_them() {
    let sandbox = Sandbox::new("shutdownnotify");
    let first = ": > a; until [ -e b ]; do sleep 0.01; done; printf %s \"$0:$HOME\" > a.done";
    let second = ": > b; until [ -e a ]; do sleep 0.01; done; sleep 0.2; \
         grep -c '^[^ ]* Shutdown in progress' data/regtest/debug.log > b.done; \
         [ -e data/regtest/bitcoind.pid ] && echo pid >> b.done; exit 3";
    sandbox
        .run_quiet(&[
            &format!("-shutdownnotify={first}"),
            &format!("-shutdownnotify={second}"),
            "-shutdownnotify=",
        ])
        .succeeded();
    let read = |name: &str| fs::read_to_string(sandbox.root.join(name)).unwrap();
    // The shell is `sh`, whatever file it is, as `system(3)` has it.
    assert_eq!(read("a.done"), format!("sh:{}", sandbox.path("home")));
    assert_eq!(read("b.done"), "0\npid\n");
    let log = sandbox.log();
    let failure = format!("Z [warning] runCommand error: system({second}) returned 768\n");
    assert_logged(&log, &failure);
    assert!(
        log.find(&failure) < log.find("Z Shutdown in progress...\n"),
        "{log}"
    );
    assert_eq!(log.matches("runCommand error").count(), 1, "{log}");

    // A failure of the children is no different.
    fs::remove_file(sandbox.root.join("a")).unwrap();
    let held = sandbox.hold(&["-shutdownnotify=: > a"]);
    assert!(!sandbox.root.join("a").exists());
    let failed = sandbox.finish(held, "rbw-hold-fail");
    assert_eq!(failed.status, Some(1));
    assert!(sandbox.root.join("a").exists());
}

/// Core's `main` runs the commands after any failure of `AppInit` too (`core:src/bitcoind.cpp:286-290`), the
/// lock's included (`:239`), and not after what fails or ends before it.
#[test]
fn shutdownnotify_commands_run_after_an_init_error_and_not_after_a_usage_error() {
    let sandbox = Sandbox::new("shutdownnotify-init");
    let ran = || {
        let path = sandbox.root.join("ran");
        let lines = fs::read_to_string(&path).map_or(0, |text| text.lines().count());
        let _ = fs::remove_file(path);
        lines
    };
    let notify = "-shutdownnotify=echo ran >> ran";
    sandbox.run(&[notify, "-version"]).succeeded();
    sandbox
        .run(&[notify, "loose"])
        .failed_with("Error: Command line contains unexpected token 'loose', see bitcoind -h for a list of options.\n");
    assert_eq!(ran(), 0);

    sandbox
        .run(&[notify, "-blocksdir=nodir"])
        .failed_with("Error: Specified blocks directory \"nodir\" does not exist.\n");
    assert_eq!(ran(), 1);
    sandbox.run(&["-blocksdir=nodir", notify, "-noshutdownnotify"]);
    assert_eq!(ran(), 0);
    let held = sandbox.hold(&[]);
    assert_eq!(sandbox.run(&[notify]).status, Some(1));
    assert_eq!(ran(), 1);
    sandbox.finish(held, "rbw-hold-release").succeeded();
    assert_eq!(ran(), 0);
}

// ------------------------------------------------------------------------------ debug.log (section 3.8)

#[test]
fn log_lines_follow_the_logging_options() {
    let sandbox = Sandbox::new("log-format");
    let first_line = |args: &[&str]| {
        sandbox.run_quiet(args).succeeded();
        let log = sandbox.log();
        lines(&log)[0].to_owned()
    };
    let banner = format!("{CLIENT} version {VERSION} (release build)");
    // -logtimestamps is on by default (core:src/logging.h:32).
    assert_eq!(after_stamp(&first_line(&[]), false), Some(banner.as_str()));
    // core:test/functional/test_framework/test_node.py:145 passes -logtimemicros to every node.
    assert_eq!(
        after_stamp(&first_line(&["-logtimemicros"]), true),
        Some(banner.as_str())
    );
    assert_eq!(first_line(&["-nologtimestamps"]), banner);
    // Without timestamps Core logs the time once (core:src/init/common.cpp:123).
    let log = sandbox.log();
    let startup: Vec<&str> = lines(&log)
        .into_iter()
        .filter_map(|line| line.strip_prefix("Startup time: "))
        .collect();
    let [startup] = startup.as_slice() else {
        panic!("not once: {startup:?}");
    };
    assert_eq!(after_stamp(&format!("{startup} "), false), Some(""));
    // core:test/functional/test_framework/test_node.py:166, :168
    assert_eq!(
        first_line(&["-logtimestamps=0", "-logthreadnames"]),
        format!("[init] {banner}")
    );
    // `[file:line] [function] ` (core:src/logging.cpp:425): ours are the launcher's own.
    let located = first_line(&["-logtimestamps=0", "-logsourcelocations"]);
    let (file_line, rest) = located.strip_prefix('[').unwrap().split_once("] ").unwrap();
    let (file, line) = file_line.rsplit_once(':').unwrap();
    assert!(
        file.ends_with("src/start.rs") && line.parse::<u32>().is_ok(),
        "{located}"
    );
    assert_eq!(rest, format!("[app_init] {banner}"));
    assert_eq!(
        first_line(&["-logtimestamps=0", "-loglevelalways"]),
        format!("[all:info] {banner}")
    );
    let all = first_line(&[
        "-logtimemicros",
        "-logthreadnames",
        "-logsourcelocations",
        "-loglevelalways",
    ]);
    let rest = after_stamp(&all, true).unwrap();
    assert!(
        rest.starts_with("[init] [")
            && rest.ends_with(&format!("] [app_init] [all:info] {banner}")),
        "{all}"
    );
    // A warning carries its level (core:src/logging.cpp:352), with -loglevelalways the category too.
    sandbox.run_quiet(&["-dbcache=100"]).succeeded();
    assert_logged(
        &sandbox.log(),
        "Z [warning] -dbcache=100 has no effect with rbitcoin-node\n",
    );
    sandbox
        .run_quiet(&["-dbcache=100", "-loglevelalways"])
        .succeeded();
    assert_logged(
        &sandbox.log(),
        "Z [all:warning] -dbcache=100 has no effect with rbitcoin-node\n",
    );
    // core:src/init.cpp:1556
    assert!(!sandbox.log().contains("Log rate limiting disabled"));
    sandbox.run_quiet(&["-logratelimit=0"]).succeeded();
    assert_logged(&sandbox.log(), "Z Log rate limiting disabled\n");
}

#[test]
fn the_log_goes_where_the_options_send_it() {
    let sandbox = Sandbox::new("log-target");
    // -printtoconsole is on by default without -daemon (core:src/init/common.cpp:52): the lines go to
    // standard output and to the file, the same bytes.
    let run = sandbox.run(&["-nologtimestamps"]);
    run.succeeded();
    assert_eq!(format!("\n\n\n\n\n{}", run.stdout), sandbox.log());
    // core:test/functional/feature_logging.py:63-68: -nodebuglogfile writes no file.
    fs::remove_file(sandbox.net("debug.log")).unwrap();
    let run = sandbox.run(&["-nodebuglogfile", "-logtimestamps=0"]);
    run.succeeded();
    assert!(!sandbox.net("debug.log").exists());
    assert!(run.stdout.ends_with("Shutdown done\n"), "{}", run.stdout);
    // core:test/functional/feature_logging.py:28-35: another name, relative to the chain's directory or
    // absolute.
    sandbox.run_quiet(&["-debuglogfile=foo.log"]).succeeded();
    assert!(sandbox.net("foo.log").is_file() && !sandbox.net("debug.log").exists());
    let outside = sandbox.path("outside.log");
    sandbox
        .run_quiet(&[&format!("-debuglogfile={outside}")])
        .succeeded();
    assert!(Path::new(&outside).is_file());
    // core:test/functional/feature_logging.py:38-49: a directory that is not there is an init error, and
    // the start works once it exists.
    let error = format!(
        "Error: Could not open debug log file {}/foo/foo.log\n",
        sandbox.net_dir()
    );
    sandbox
        .run(&["-debuglogfile=foo/foo.log"])
        .failed_with(&error);
    assert!(
        !sandbox.net("bitcoind.pid").exists(),
        "the pid file is removed after a failed start"
    );
    fs::create_dir(sandbox.net("foo")).unwrap();
    sandbox
        .run_quiet(&["-debuglogfile=foo/foo.log"])
        .succeeded();
    assert!(sandbox.net("foo/foo.log").is_file());
    // core:test/functional/feature_logging.py:70-71: "just sanity check no crash here"
    sandbox.run_quiet(&["-debuglogfile=/dev/null"]).succeeded();
    // core:test/functional/feature_logging.py:76-101
    for (option, error) in [
        ("-debug=abc", "Unsupported logging category -debug=abc."),
        (
            "-debugexclude=abc",
            "Unsupported logging category -debugexclude=abc.",
        ),
        (
            "-loglevel=abc",
            "Unsupported global logging level -loglevel=abc. Valid values: info, debug, trace.",
        ),
    ] {
        sandbox
            .run(&[option])
            .failed_with(&format!("Error: {error}\n"));
    }
    let run = sandbox.run(&["-loglevel=net:abc"]);
    assert_eq!(run.status, Some(1));
    assert!(
        run.stderr
            .starts_with("Error: Unsupported category-specific logging level -loglevel=net:abc."),
        "{run:?}"
    );
    // core:test/functional/feature_logging.py:103-115: a later -debug=0, -debug=none or -nodebug clears
    // what came before it, an unknown category included. The framework's own arguments are fine too
    // (core:test/functional/test_framework/test_node.py:146-148).
    sandbox
        .run_quiet(&[
            "-debug=http",
            "-debug=abc",
            "-nodebug",
            "-debug=rpc",
            "-debug=net",
        ])
        .succeeded();
    sandbox
        .run_quiet(&["-debug", "-debugexclude=leveldb", "-debugexclude=rand"])
        .succeeded();
}

/// `-shrinkdebugfile`: once the file is over 11 MB its last 10 MB are kept (core:src/logging.cpp:519-545);
/// the default is on only while no `-debug` category is (core:src/init/common.cpp:112).
#[test]
fn the_log_is_shrunk_by_cores_rule() {
    let sandbox = Sandbox::new("shrink");
    fs::create_dir_all(sandbox.net("")).unwrap();
    let size = || fs::metadata(sandbox.net("debug.log")).unwrap().len();
    let fill = |bytes: usize| {
        let mut old = vec![b'o'; bytes];
        old[bytes - 10_000_000] = b'k';
        fs::write(sandbox.net("debug.log"), old).unwrap();
    };
    fill(11_000_001);
    sandbox.run_quiet(&[]).succeeded();
    assert!((10_000_000..10_010_000).contains(&size()), "{}", size());
    assert!(
        fs::read(sandbox.net("debug.log"))
            .unwrap()
            .starts_with(b"ko"),
        "the last 10 MB"
    );
    // Exactly 11 MB is not more than 11 MB.
    fill(11_000_000);
    sandbox.run_quiet(&[]).succeeded();
    assert!(size() > 11_000_000, "{}", size());
    fill(11_000_001);
    sandbox.run_quiet(&["-debug=net"]).succeeded();
    assert!(size() > 11_000_001, "{}", size());
    fill(11_000_001);
    sandbox.run_quiet(&["-noshrinkdebugfile"]).succeeded();
    assert!(size() > 11_000_001, "{}", size());
    fill(11_000_001);
    sandbox
        .run_quiet(&["-debug=net", "-shrinkdebugfile"])
        .succeeded();
    assert!(size() < 10_010_000, "{}", size());
}

/// Lines logged before the log is open are kept and written once it is (core:src/logging.cpp:86), and the
/// argument log has Core's lines.
#[test]
fn early_lines_and_the_argument_log_reach_the_file() {
    let sandbox = Sandbox::new("early");
    // core:test/functional/feature_config_args.py:125, :132
    sandbox.write_conf("dash_conf=1\nreindex=1\nregtest=1\n[regtest]\nserver=1\n");
    let datadir = format!("-datadir={}", sandbox.data());
    // core:test/functional/feature_config_args.py:232, :251-262
    let run = sandbox.run_raw(&[
        &datadir,
        "-printtoconsole=0",
        "-nolisten=0",
        "-rpcauth=alice:f7efda5c189b999524f151318c0c86$d5b51b3beffbc0",
        "-rpcbind=127.1.1.1",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        "-rpcpassword=",
        "-rpcuser=secret-rpcuser",
        "-torpassword=secret-torpassword",
    ]);
    run.succeeded();
    let log = sandbox.log();
    for expected in [
        "[warning] Parsed potentially confusing double-negative -listen=0\n",
        "[warning] Ignoring unknown configuration value dash_conf\n",
        "[warning] reindex=1 is set in the configuration file, which will significantly slow down startup. Consider removing or commenting out this option for better performance, unless there is currently a condition which makes rebuilding the indexes necessary\n",
        // Ours, for an option that is accepted and does nothing here (spec/07 section 3.1).
        "[warning] -reindex=1 has no effect with rbitcoin-node: it rebuilds nothing, and a data directory that was used with -prune stays pruned\n",
        "Command-line arg: rpcauth=****\n",
        "Command-line arg: rpcpassword=****\n",
        "Command-line arg: rpcuser=****\n",
        "Command-line arg: torpassword=****\n",
        "Command-line arg: rpcbind=\"127.1.1.1\"\n",
        "Config file arg: regtest=\"1\"\n",
        "Config file arg: [regtest] server=\"1\"\n",
    ] {
        assert_logged(&log, expected);
    }
    for unexpected in [
        "alice:f7efda5c189b999524f151318c0c86$d5b51b3beffbc0",
        "secret-rpcuser",
        "secret-torpassword",
        "Command-line arg: rpcbind=****",
        "Command-line arg: rpcallowip=****",
    ] {
        assert!(
            !log.contains(unexpected),
            "{unexpected:?} is in the log:\n{log}"
        );
    }
    // The early lines come first, in the order they were logged.
    let all = lines(&log);
    let at = |needle: &str| all.iter().position(|line| line.contains(needle)).unwrap();
    assert!(at("double-negative") < at("dash_conf") && at("dash_conf") < at(" version "));
    // core:test/functional/feature_config_args.py:513-518: the testnet3 line, on testnet3 only.
    assert!(!log.contains("testnet3 is deprecated"));
    sandbox.write_conf("");
    sandbox
        .run_raw(&[&datadir, "-testnet", "-printtoconsole=0"])
        .succeeded();
    let testnet_log = fs::read_to_string(sandbox.root.join("data/testnet3/debug.log")).unwrap();
    assert_logged(
        &testnet_log,
        "Warning: Support for testnet3 is deprecated and will be removed in an upcoming release. Consider switching to testnet4.\n",
    );
}

// ------------------------------------------------------------------------------- settings.json (LA-023)

#[test]
fn settings_json_is_read_logged_and_written_back() {
    let sandbox = Sandbox::new("settings");
    // core:test/functional/feature_settings.py:52-71
    sandbox.write_settings(
        "{\"string\": \"string\", \"num\": 5, \"bool\": true, \"null\": null, \"list\": [6, 7]}",
    );
    sandbox.run_quiet(&[]).succeeded();
    let log = sandbox.log();
    for expected in [
        "Ignoring unknown rw_settings value bool\n",
        "Ignoring unknown rw_settings value list\n",
        "Ignoring unknown rw_settings value null\n",
        "Ignoring unknown rw_settings value num\n",
        "Ignoring unknown rw_settings value string\n",
        "Setting file arg: string = \"string\"\n",
        "Setting file arg: num = 5\n",
        "Setting file arg: bool = true\n",
        "Setting file arg: null = null\n",
        "Setting file arg: list = [6,7]\n",
    ] {
        // Once: the file is read before the lock and again under it, and only one reading is logged.
        assert_eq!(log.matches(expected).count(), 1, "{expected:?} in:\n{log}");
    }
    // "Assert settings are unchanged after shutdown": rewritten with the warning first, nothing lost.
    let written = fs::read_to_string(sandbox.net("settings.json")).unwrap();
    assert!(
        written.starts_with(&format!(
            "{{\n    \"_warning_\": \"This file is automatically generated and updated by {CLIENT}. Please do not edit"
        )),
        "{written}"
    );
    for member in [
        "    \"bool\": true,\n",
        "    \"list\": [",
        "    \"null\": null,\n",
        "    \"num\": 5,\n",
        "    \"string\": \"string\"\n}\n",
    ] {
        assert!(written.contains(member), "{member:?} is not in:\n{written}");
    }
    assert!(!sandbox.net("settings.json.tmp").exists());
    // core:test/functional/feature_settings.py:73-88
    let path = sandbox.path("data/regtest/settings.json");
    const READ: &str = "Error: Settings file could not be read:\n- ";
    sandbox.write_settings("invalid json");
    sandbox.run(&[]).failed_with(&format!(
        "{READ}Settings file {path} does not contain valid JSON. This may be caused by a crash, power loss, full disk, or storage error, and can be fixed by removing the file, which will reset settings to default values.\n"
    ));
    sandbox.write_settings("\"string\"");
    sandbox.run(&[]).failed_with(&format!(
        "{READ}Found non-object value \"string\" in settings file {path}\n"
    ));
    sandbox.write_settings("{\"key\": 1, \"key\": 2}");
    sandbox.run(&[]).failed_with(&format!(
        "{READ}Found duplicate key key in settings file {path}\n"
    ));
    // core:test/functional/feature_settings.py:90-100: -nosettings ignores the file, from either source.
    sandbox.run_quiet(&["-nosettings"]).succeeded();
    assert_logged(&sandbox.log(), "Command-line arg: settings=false\n");
    assert_eq!(
        fs::read_to_string(sandbox.net("settings.json")).unwrap(),
        "{\"key\": 1, \"key\": 2}"
    );
    sandbox.write_conf("[regtest]\nnosettings=1\n");
    sandbox.run_quiet(&[]).succeeded();
    assert_logged(
        &sandbox.log(),
        "Config file arg: [regtest] settings=false\n",
    );
    // core:test/functional/feature_settings.py:102-108: another path.
    sandbox.write_conf("");
    let alt = sandbox.path("data/altsettings.json");
    fs::write(&alt, "{\"key\": \"value\"}").unwrap();
    sandbox
        .run_quiet(&[&format!("-settings={alt}")])
        .succeeded();
    assert_logged(&sandbox.log(), "Setting file arg: key = \"value\"\n");
    // A settings file can set any option (core:src/common/settings.cpp:50): this one is refused.
    sandbox.write_settings("{\"coinstatsindex\": true}");
    sandbox.run(&[]).failed_with(
        "Error: -coinstatsindex=1 is not supported with rbitcoin-node: the node keeps no UTXO set to index\n",
    );
    // A value of a type the option's getter cannot read is Core's exception text
    // (core:src/common/args.cpp:582, core:src/univalue/lib/univalue.cpp:209).
    sandbox.write_settings("{\"printtoconsole\": 5}");
    sandbox
        .run(&[])
        .failed_with("Error: JSON value of type number is not of expected type string\n");
}

// --------------------------------------------------------------------------------- secrets (LA-027)

/// A SENSITIVE value given on the command line, in the configuration file and in `settings.json` reaches
/// neither `debug.log` nor standard output nor standard error; Core itself would print three of these.
#[test]
fn sensitive_values_never_reach_the_log_or_the_console() {
    let sandbox = Sandbox::new("secrets");
    sandbox.write_conf("rpcpassword=CANARY-conf-value\nnorpcuser=CANARY-double-negative\n");
    sandbox.write_settings(
        "{\"rpcauth\": \"CANARY-settings-value\", \"regtest.torpassword\": \"CANARY-odd-key\"}",
    );
    // The log goes to standard output too here.
    let run = sandbox.run(&[
        "-rpcuser=CANARY-argv-value",
        "-torpassword=CANARY-argv-mapped",
    ]);
    run.succeeded();
    let log = sandbox.log();
    for expected in [
        "Config file arg: rpcpassword=****\n",
        "Command-line arg: rpcuser=****\n",
        "Command-line arg: torpassword=****\n",
        // The three places where Core prints the value (spec/07 LA-027).
        "Setting file arg: rpcauth = ****\n",
        "Setting file arg: regtest.torpassword = ****\n",
        "[warning] Parsed potentially confusing double-negative -rpcuser=****\n",
    ] {
        assert_logged(&log, expected);
    }
    for (name, text) in [
        ("debug.log", &log),
        ("stdout", &run.stdout),
        ("stderr", &run.stderr),
    ] {
        assert!(!text.contains("CANARY"), "a secret is in {name}:\n{text}");
    }
    // The errors that quote a whole argument or a whole line (core:src/common/args.cpp:234,
    // core:src/common/config.cpp:51, :65).
    sandbox
        .run(&["-regtest.rpcpassword=CANARY-argv-dotted"])
        .failed_with("Error: Error parsing command line arguments: Invalid parameter ****\n");
    sandbox.write_conf("rpcpassword CANARY-conf-no-equals\n");
    sandbox
        .run(&[])
        .failed_with("Error: Error reading configuration file: parse error on line 1: ****\n");
    sandbox.write_conf("-rpcauth=CANARY-conf-dash\n");
    sandbox.run(&[]).failed_with(
        "Error: Error reading configuration file: parse error on line 1: ****, options in configuration file must be specified without leading -\n",
    );
}

// ----------------------------------------------------------------------- the option table (LA-041, LA-044)

/// Bad values with the text Core has for each, in the order its start comes to them on regtest. The oracle script
/// `conformance/oracles/launcher.py` asks Bitcoin Core for the same order (`BAD_VALUES`).
const BAD_VALUES: [(&[&str], &str); 38] = [
    (
        &["-blocksdir=nodir"],
        "Specified blocks directory \"nodir\" does not exist.",
    ),
    (
        &["-blockfilterindex=abc"],
        "Unknown -blockfilterindex value abc.",
    ),
    (
        &["-prune=600", "-txindex=1"],
        "Prune mode is incompatible with -txindex.",
    ),
    (
        &["-forcednsseed=1", "-dnsseed=0"],
        "Cannot set -forcednsseed to true when setting -dnsseed to false.",
    ),
    (
        &["-listen=0", "-bind=127.0.0.1"],
        "Cannot set -bind or -whitebind together with -listen=0",
    ),
    (
        &["-listen=0", "-listenonion=1"],
        "Cannot set -listen=0 together with -listenonion=1",
    ),
    (
        &["-maxconnections=-1"],
        "-maxconnections must be greater or equal than zero",
    ),
    (
        &["-rpcmaxconnections=0"],
        "-rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP.",
    ),
    (&["-debug=abc"], "Unsupported logging category -debug=abc."),
    (
        &["-peertimeout=0"],
        "peertimeout must be a positive integer.",
    ),
    (
        &["-blockmintxfee=abc"],
        "Invalid amount for -blockmintxfee=<amount>: 'abc'",
    ),
    (
        &["-minimumchainwork=xyz"],
        "Invalid minimum work specified (xyz), must be up to 64 hex digits",
    ),
    (
        &["-assumevalid=xyz"],
        "Invalid assumevalid block hash specified (xyz), must be up to 64 hex digits (or 0 to disable)",
    ),
    (
        &["-prune=2"],
        "Prune configured below the minimum of 550 MiB.  Please use a higher number.",
    ),
    (
        &["-minrelaytxfee=abc"],
        "Invalid amount for -minrelaytxfee=<amount>: 'abc'",
    ),
    (
        &["-dustrelayfee=abc"],
        "Invalid amount for -dustrelayfee=<amount>: 'abc'",
    ),
    (
        &["-limitclustercount=65"],
        "limitclustercount must be less than or equal to 64",
    ),
    (&["-port=0"], "Invalid port specified in -port: '0'"),
    (&["-rpcport=0"], "Invalid port specified in -rpcport: '0'"),
    (
        &["-i2psam=1.2.3.4:x"],
        "Invalid port specified in -i2psam: '1.2.3.4:x'",
    ),
    (
        &["-onion=1.2.3.4:x"],
        "Invalid port specified in -onion: '1.2.3.4:x'",
    ),
    (
        &["-proxy=1.2.3.4:x"],
        "Invalid port specified in -proxy: '1.2.3.4:x'",
    ),
    (
        &["-bind=1.2.3.4:x"],
        "Invalid port specified in -bind: '1.2.3.4:x'",
    ),
    (
        &["-rpcbind=1.2.3.4:x"],
        "Invalid port specified in -rpcbind: '1.2.3.4:x'",
    ),
    (
        &["-torcontrol=1.2.3.4:x"],
        "Invalid port specified in -torcontrol: '1.2.3.4:x'",
    ),
    (
        &["-whitebind=1.2.3.4:x"],
        "Invalid port specified in -whitebind: '1.2.3.4:x'",
    ),
    (
        &["-zmqpubhashblock=abc:x"],
        "Invalid port specified in -zmqpubhashblock: 'abc:x'",
    ),
    (
        &["-onlynet=abc"],
        "Unknown network specified in -onlynet: 'abc'",
    ),
    (
        &["-asmap=/no/such/file"],
        "Could not find asmap file \"/no/such/file\"",
    ),
    (
        &["-uacomment=/"],
        "User Agent comment (/) contains unsafe characters.",
    ),
    (
        &["-proxy=0.0.0.0:1"],
        "Invalid -proxy address or hostname: '0.0.0.0:1'",
    ),
    (
        &["-onion=0.0.0.0:1"],
        "Invalid -onion address or hostname: '0.0.0.0:1'",
    ),
    (
        &["-externalip=0.0.0.0"],
        "Cannot resolve -externalip address: '0.0.0.0'",
    ),
    (&["-maxmempool=1"], "-maxmempool must be at least 5 MB"),
    (
        &["-bind=nowhere"],
        "Cannot resolve -bind address: 'nowhere'",
    ),
    (
        &["-whitebind=127.0.0.1"],
        "Need to specify a port with -whitebind: '127.0.0.1'",
    ),
    (
        &["-whitelist=nowhere"],
        "Invalid netmask specified in -whitelist: 'nowhere'",
    ),
    (
        &["-i2psam=0.0.0.0:1"],
        "Invalid -i2psam address or hostname: '0.0.0.0:1'",
    ),
];

/// LA-050: the start raises the limit on open files to what the options need, and where it cannot it says what Core
/// says. What the node and the edge are given is in `tests/node.rs`.
#[test]
fn a_machine_with_too_few_open_files_is_answered_as_in_core() {
    let sandbox = Sandbox::new("open-files");
    let run = |files: &str, options: &[&str]| {
        let run = sandbox.run_with_files(files, &[&["-printtoconsole=0"], options].concat());
        (run.status, run.stderr, run.stdout)
    };
    let says = |status: i32, text: &str| (Some(status), text.to_owned(), String::new());

    assert_eq!(run("378", &[]), says(0, ""));
    let fewer = "Reducing -maxconnections from 500 to 122, because of system limitations.";
    assert_eq!(
        run("300", &["-maxconnections=500"]),
        says(0, &format!("Warning: {fewer}\n"))
    );
    assert_logged(&sandbox.log(), &format!("[warning] {fewer}\n"));
    assert_eq!(
        run("100", &[]),
        says(
            1,
            "Error: Not enough file descriptors available. 100 available, 178 required.\n"
        )
    );
    // After the check of -rpcmaxconnections and before that of -debug.
    let clients = ["-rpcmaxconnections=17", "-debug=abc"];
    assert_eq!(
        run("300", &clients),
        says(
            1,
            "Error: Not enough file descriptors available. Try reducing -rpcmaxconnections or using the default value of 16\n"
        )
    );
    assert_eq!(
        run("300", &["-debug=abc"]),
        says(
            1,
            "Warning: Reducing -maxconnections from 200 to 122, because of system limitations.\nError: Unsupported logging category -debug=abc.\n"
        )
    );
}

/// LA-041, LA-043: of two bad values the one is named that Core's start comes to first, wherever the two stand on the
/// command line and in the option table.
#[test]
fn of_two_bad_values_the_one_core_meets_first_is_named() {
    let sandbox = Sandbox::new("order");
    let fails = |options: &[&str], text: &str| {
        let run = sandbox.run(options);
        assert_eq!(
            (run.status, run.stderr.as_str(), run.stdout.as_str()),
            (Some(1), format!("Error: {text}\n").as_str(), ""),
            "{options:?}"
        );
    };
    let mut next = BAD_VALUES.iter().skip(1);
    for (options, text) in BAD_VALUES {
        fails(options, text);
        if let Some((others, _)) = next.next() {
            fails(&[options, *others].concat(), text);
            fails(&[*others, options].concat(), text);
        }
    }
    // An option whose own checks are far apart, and one whose check needs what another one is wrong about.
    let conflict = ["-bind=127.0.0.1:18555", "-bind=127.0.0.1:18555"];
    let duplicate = "Duplicate binding configuration for address 127.0.0.1:18555. Please check your -bind, -bind=...=onion and -whitebind settings.";
    fails(&conflict, duplicate);
    fails(
        &[&conflict[..], &["-whitelist=nowhere"]].concat(),
        "Invalid netmask specified in -whitelist: 'nowhere'",
    );
    fails(
        &["-bind=nowhere", "-externalip=0.0.0.0"],
        "Cannot resolve -externalip address: '0.0.0.0'",
    );
    fails(
        &["-bind=nowhere", "-whitebind=1.2.3.4:x"],
        "Invalid port specified in -whitebind: '1.2.3.4:x'",
    );
    fails(
        &["-onlynet=i2p", "-bind=nowhere"],
        "Cannot resolve -bind address: 'nowhere'",
    );
    fails(
        &["-onlynet=onion", "-dnsseed=1", "-uacomment=/"],
        "User Agent comment (/) contains unsafe characters.",
    );
    fails(
        &["-onlynet=onion", "-dnsseed=1", "-proxy=0.0.0.0:1"],
        "Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6",
    );
    fails(
        &["-peerblockfilters=1", "-prune=600", "-txindex=1"],
        "Cannot set -peerblockfilters without -blockfilterindex.",
    );

    // What this node cannot do is said after everything that Core itself would stop at.
    let refusal = "-coinstatsindex=1 is not supported with rbitcoin-node: the node keeps no UTXO set to index";
    fails(&["-coinstatsindex=1"], refusal);
    for (options, text) in BAD_VALUES {
        fails(&[&["-coinstatsindex=1"], options].concat(), text);
    }

    // A warning of Core's is given if Core comes to it before it stops.
    let cut = "Warning: Reducing -maxconnections from 3000 to 2000.\nWarning: Reducing -maxconnections from 2000 to 846, because of system limitations.\n";
    let stops = |options: &[&str], text: &str| {
        let run = sandbox.run_with_files("1024", options);
        assert_eq!(
            (run.status, run.stderr.as_str()),
            (Some(1), text),
            "{options:?}"
        );
    };
    stops(
        &["-maxconnections=3000", "-blockfilterindex=abc"],
        "Error: Unknown -blockfilterindex value abc.\n",
    );
    stops(
        &["-maxconnections=3000", "-peertimeout=0"],
        &format!("{cut}Error: peertimeout must be a positive integer.\n"),
    );
    stops(
        &["-maxconnections=3000", "-coinstatsindex=1"],
        &format!("{cut}Error: {refusal}\n"),
    );

    // Mainnet's own errors (core:src/init.cpp:1172, :1186-1193): nothing is started before any of these.
    let datadir = format!("-datadir={}", sandbox.data());
    let height = "Error: The -testactivationheight option may not be used on mainnet.\n";
    let vbparams = "Error: The -vbparams option may not be used on mainnet.\n";
    let test = "Error: -test=<option> can only be used with regtest\n";
    for (options, text) in [
        (
            ["-vbparams=testdummy:0:9", "-testactivationheight=segwit@1"],
            height,
        ),
        (["-assumevalid=xyz", "-vbparams=testdummy:0:9"], vbparams),
        (["-testactivationheight=segwit@1", "-test=bip94"], test),
    ] {
        let run = sandbox.run_raw(&[&datadir, options[0], options[1]]);
        assert_eq!(
            (run.status, run.stderr.as_str()),
            (Some(1), text),
            "{options:?}"
        );
    }
}

#[test]
fn options_are_refused_warned_about_or_accepted_as_the_table_says() {
    let sandbox = Sandbox::new("dispositions");
    // LA-041: refused before anything is started, with the reason; the default is not refused.
    sandbox.run(&["-coinstatsindex"]).failed_with(
        "Error: -coinstatsindex=1 is not supported with rbitcoin-node: the node keeps no UTXO set to index\n",
    );
    assert!(!sandbox.net("debug.log").exists() && !sandbox.net("bitcoind.pid").exists());
    sandbox
        .run_quiet(&["-coinstatsindex=0", "-nozmqpubrawtx", "-rest=0"])
        .succeeded();
    sandbox.run(&["-blocksonly"]).failed_with(
        "Error: -blocksonly=1 is not supported with rbitcoin-node: the node asks its peers for transactions all the same, and turns each one that then sends some away for a day\n",
    );
    // Decision D20: Core's blocks directory is made and locked where Core has it, and holds nothing else of ours.
    let blocks = sandbox.path("elsewhere");
    fs::create_dir(&blocks).unwrap();
    sandbox
        .run_quiet(&[&format!("-blocksdir={blocks}")])
        .succeeded();
    let made: Vec<_> = fs::read_dir(sandbox.root.join("elsewhere/regtest/blocks"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(made, [".lock"]);
    sandbox.write_conf("[regtest]\naddnode=some.node\n");
    sandbox.run(&[]).failed_with(
        "Error: -addnode=some.node is not supported with rbitcoin-node: the node has no additive peer list; its connect list is exclusive\n",
    );
    sandbox.write_conf("");
    // LA-043: where Core checks a value, the check and its text are Core's
    // (core:test/functional/feature_port.py:54-56, mempool_limit.py:287).
    sandbox
        .run(&["-port=0"])
        .failed_with("Error: Invalid port specified in -port: '0'\n");
    sandbox
        .run(&["-maxmempool=4"])
        .failed_with("Error: -maxmempool must be at least 5 MB\n");
    // Core checks the deployment options where it selects the chain, on every chain
    // (core:src/chainparams.cpp:26-87, core:src/common/init.cpp:43, :116-117).
    sandbox
        .run(&["-testactivationheight=segwit"])
        .failed_with("Error: Invalid format (segwit) for -testactivationheight=name@height.\n");
    sandbox
        .run(&["-vbparams=testdummy:soon:1"])
        .failed_with("Error: Invalid nStartTime (soon)\n");
    sandbox.run(&["-port=18445"]).succeeded();
    // Accepted with no effect: a warning in debug.log, never on standard error (spec/07 decision D9).
    sandbox
        .run_quiet(&[
            "-dbcache=100",
            "-natpmp=1",
            "-lang=es",
            "-whitelistforcerelay",
            "-dnsseed=0",
            "-txindex=1",
        ])
        .succeeded();
    let log = sandbox.log();
    assert_logged(
        &log,
        "[warning] -dbcache=100 has no effect with rbitcoin-node\n",
    );
    assert_logged(
        &log,
        "[warning] -natpmp=1 has no effect with rbitcoin-node\n",
    );
    assert_logged(
        &log,
        "[warning] -dnsseed=0: the node's fixed seeds are off too, because it has one switch for both\n",
    );
    // Nothing is said about a GUI-only option, about a mapped one, or about `-txindex=1`, which is what
    // the node does anyway (spec/07 section 3.2).
    assert!(
        !log.contains("-lang") && !log.contains("forcerelay=1 has") && !log.contains("-txindex=1"),
        "{log}"
    );
    // LA-026: Core's parameter interaction, with Core's lines (core:src/init.cpp:860-863).
    assert_logged(
        &log,
        "parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n",
    );
    // LA-044: Core's own warnings for removed options, on standard error as Core prints them
    // (core:src/init.cpp:957-965).
    let run = sandbox.run_quiet(&[
        "-checkpoints=0",
        "-limitancestorsize=1",
        "-limitdescendantsize=1",
    ]);
    assert_eq!(
        (run.status, run.stderr.as_str()),
        (
            Some(0),
            "Warning: Option '-checkpoints' is set but checkpoints were removed. This option has no effect.\nWarning: Option '-limitancestorsize' is given but ancestor size limits have been replaced with cluster size limits (see -limitclustersize). This option has no effect.\nWarning: Option '-limitdescendantsize' is given but descendant size limits have been replaced with cluster size limits (see -limitclustersize). This option has no effect.\n"
        )
    );
    assert_logged(
        &sandbox.log(),
        "[warning] Option '-checkpoints' is set but checkpoints were removed.",
    );
    // core:src/init.cpp:1041-1044, with a -dnsseed=0 that was given and with the one -connect sets.
    for other in ["-dnsseed=0", "-connect=127.0.0.1:1"] {
        sandbox.run(&["-forcednsseed", other]).failed_with(
            "Error: Cannot set -forcednsseed to true when setting -dnsseed to false.\n",
        );
    }
}

/// What the log says of them, in this order.
const DEFAULTS_NOT_APPLIED: [&str; 4] = [
    "Bitcoin Core's default -txindex=0 does not hold: rbitcoin-node finds every transaction by its txid",
    "Bitcoin Core's default -natpmp=1 is not applied: rbitcoin-node asks no router to forward its port",
    "Bitcoin Core's default -listenonion=1 is not applied: rbitcoin-node makes an onion service when -listenonion=1 is given",
    "Bitcoin Core's default -acceptnonstdtxn=0 does not hold: rbitcoin-node takes and relays transactions that Bitcoin Core calls nonstandard",
];

/// Decision D12: each of Core's defaults that does not hold here is named in the log, and only while it is the default.
#[test]
fn the_defaults_that_do_not_hold_are_logged() {
    let sandbox = Sandbox::new("defaults");
    let run = sandbox.run_quiet(&[]);
    assert_eq!((run.status, run.stderr.as_str()), (Some(0), ""));
    for line in DEFAULTS_NOT_APPLIED {
        let line = format!("Z {line}\n");
        assert_eq!(sandbox.log().matches(&line).count(), 1, "{line}");
    }
    // Given, or set by parameter interaction: -listen=0 sets the other two to 0 (core:src/init.cpp:831-843).
    let sandbox = Sandbox::new("defaults-given");
    sandbox
        .run_quiet(&["-txindex=0", "-listen=0", "-acceptnonstdtxn"])
        .succeeded();
    let log = sandbox.log();
    assert!(!log.contains("Bitcoin Core's default"), "{log}");
    // Core assumes the scripts of old blocks valid on these chains too, and the node does not.
    const SCRIPTS: &str = "Z Bitcoin Core's default -assumevalid is not applied on this chain: rbitcoin-node checks the scripts of every block\n";
    for (name, dir, options, times) in [
        ("signet", "signet", &["-signet"][..], 1),
        ("testnet4", "testnet4", &["-testnet4"], 1),
        ("all", "signet", &["-signet", "-assumevalid=0"], 0),
        ("own", "signet", &["-signet", "-signetchallenge=51"], 0),
        ("main", ".", &["-chain=main"], 0),
        ("regtest", "regtest", &["-regtest"], 0),
    ] {
        let sandbox = Sandbox::new(&format!("defaults-{name}"));
        let datadir = format!("-datadir={}", sandbox.data());
        let mut argv = vec![datadir.as_str(), "-printtoconsole=0"];
        argv.extend_from_slice(options);
        sandbox.run_raw(&argv).succeeded();
        let log = fs::read_to_string(Path::new(&sandbox.data()).join(dir).join("debug.log"));
        assert_eq!(log.unwrap().matches(SCRIPTS).count(), times, "{name}");
    }
}

/// `core:src/logging.cpp:236-239`.
#[test]
fn the_deprecated_logging_category_is_warned_about() {
    let sandbox = Sandbox::new("libevent");
    sandbox
        .run_quiet(&["-debug=libevent", "-loglevel=libevent:debug"])
        .succeeded();
    let line = "[warning] The logging category `libevent` is deprecated, does nothing, and will be removed in a future version\n";
    assert_eq!(sandbox.log().matches(line).count(), 2);
}

// ------------------------------------------------------------- -daemon and -daemonwait (LA-003)

const STARTING: &str = "rbitcoin-wallet starting\n";

/// What waits at most two minutes for `what` to be true.
#[track_caller]
fn wait_until(what: &str, mut is_so: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !is_so() {
        assert!(Instant::now() < deadline, "waited in vain: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The server `-daemon` has left behind, by its process id.
struct Server(u32);

impl Server {
    /// The one that wrote the pid file of this sandbox, once it holds.
    fn holding(sandbox: &Sandbox) -> Server {
        wait_until("the background process holds", || {
            fs::read_to_string(sandbox.net("debug.log"))
                .is_ok_and(|log| log.contains("Holding until rbw-hold-release appears"))
        });
        let pid = fs::read_to_string(sandbox.net("bitcoind.pid")).unwrap();
        Server(pid.trim_end().parse().unwrap())
    }

    fn proc(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/{}/{name}", self.0))
    }

    /// The fields of `/proc/<pid>/stat` from the state on: state, parent, process group, session, terminal.
    fn stat(&self) -> Option<Vec<String>> {
        let stat = fs::read_to_string(self.proc("stat")).ok()?;
        let fields = stat.rsplit_once(") ")?.1;
        Some(fields.split(' ').map(str::to_owned).collect())
    }

    /// Whether it has ended. Nobody may be there to reap it, in a container.
    fn is_gone(&self) -> bool {
        self.stat().is_none_or(|fields| fields[0] == "Z")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // A test that failed leaves nothing behind.
        if !self.is_gone()
            && let Some(pid) = rustix::process::Pid::from_raw(self.0.cast_signed())
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
}

impl Sandbox {
    /// The `hold` example on this data directory with `args`, its three streams caught.
    fn holder(&self, args: &[&str]) -> Command {
        let datadir = format!("-datadir={}", self.data());
        let mut all = vec![datadir.as_str(), "-regtest"];
        all.extend_from_slice(args);
        let mut command = self.command(&hold_binary(), &all);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    fn signal(&self, name: &str) {
        fs::write(self.net(name), "").unwrap();
    }
}

fn ended(child: Child) -> Run {
    let output = child.wait_with_output().unwrap();
    Run {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

impl Run {
    #[track_caller]
    fn is(&self, status: i32, stdout: &str, stderr: &str) {
        assert_eq!(
            (self.status, self.stdout.as_str(), self.stderr.as_str()),
            (Some(status), stdout, stderr)
        );
    }
}

#[test]
fn daemon_leaves_a_server_behind_that_has_nothing_of_the_terminal() {
    let sandbox = Sandbox::new("daemon");
    // The foreground process is told at once, whatever becomes of the start. That its streams end shows
    // that the background process has none of them.
    ended(sandbox.holder(&["-daemon"]).spawn().unwrap()).is(0, STARTING, "");
    let server = Server::holding(&sandbox);

    let stat = server.stat().unwrap();
    let own = server.0.to_string();
    // A process group and a session of its own, and no terminal (`setsid`).
    assert_eq!(
        (stat[2].as_str(), stat[3].as_str(), stat[4].as_str()),
        (own.as_str(), own.as_str(), "0")
    );
    for stream in 0..3 {
        let target = fs::read_link(server.proc(&format!("fd/{stream}"))).unwrap();
        assert_eq!(target, Path::new("/dev/null"), "descriptor {stream}");
    }
    // The pipe to the foreground process is closed. One this test was itself started with may be handed on.
    let pipes = |fds: PathBuf| -> Vec<PathBuf> {
        let targets = fs::read_dir(fds).unwrap().flatten();
        let targets = targets.filter_map(|entry| fs::read_link(entry.path()).ok());
        targets
            .filter(|target| target.to_string_lossy().starts_with("pipe:"))
            .collect()
    };
    let ours = pipes(PathBuf::from("/proc/self/fd"));
    let mut its = pipes(server.proc("fd"));
    its.retain(|pipe| !ours.contains(pipe));
    assert_eq!(its, Vec::<PathBuf>::new());
    assert_eq!(fs::read_link(server.proc("cwd")).unwrap(), sandbox.root);
    // It is known by the name it was started with.
    assert_eq!(fs::read_to_string(server.proc("comm")).unwrap(), "hold\n");
    let command = fs::read(server.proc("cmdline")).unwrap();
    let mut words = command.split(|&byte| byte == 0);
    let arg0 = format!("{}/background/", hold_binary().display());
    assert_eq!(words.next().unwrap(), arg0.as_bytes());
    assert_eq!(
        words.next().unwrap(),
        format!("-datadir={}", sandbox.data()).as_bytes()
    );

    // It holds the lock: a second one ends on the terminal, before it goes to the background.
    ended(sandbox.holder(&["-daemon"]).spawn().unwrap()).is(
        1,
        "",
        &format!(
            "Error: Cannot obtain a lock on directory {}. {CLIENT} is probably already running.\n",
            sandbox.net_dir()
        ),
    );

    sandbox.signal("rbw-hold-release");
    wait_until("the server ends", || server.is_gone());
    let log = sandbox.log();
    assert_eq!(
        after_stamp(lines(&log).last().unwrap(), false),
        Some("Shutdown done")
    );
    assert!(!sandbox.net("bitcoind.pid").exists());
}

#[test]
fn daemonwait_waits_until_the_start_is_complete() {
    let sandbox = Sandbox::new("daemonwait");
    // In the configuration file, as on a machine that starts it so every time.
    sandbox.write_conf("[regtest]\ndaemonwait=1\n");
    let mut child = sandbox.holder(&[]).spawn().unwrap();
    let server = Server::holding(&sandbox);
    // Core has its signal handlers by the time it forks, and nothing in the parent looks at what they note.
    let foreground = rustix::process::Pid::from_child(&child);
    for signal in [rustix::process::Signal::INT, rustix::process::Signal::TERM] {
        rustix::process::kill_process(foreground, signal).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "it did not wait");
    sandbox.signal("rbw-hold-complete");
    ended(child).is(0, STARTING, "");
    assert!(!server.is_gone());
    sandbox.signal("rbw-hold-release");
    wait_until("the server ends", || server.is_gone());
}

#[test]
fn daemonwait_tells_of_a_start_that_failed() {
    let failed = |file: &str| format!("Error during initialization - check {file} for details\n");
    let sandbox = Sandbox::new("daemonwait-fails");
    // Core's own case: the pid file is written after the fork (core:src/init.cpp:1507).
    let nowhere = format!("-pid={}/none/x.pid", sandbox.data());
    ended(sandbox.holder(&["-daemonwait", &nowhere]).spawn().unwrap()).is(
        1,
        STARTING,
        &failed("debug.log"),
    );
    // Without -daemonwait nobody waits for that.
    ended(sandbox.holder(&["-daemon", &nowhere]).spawn().unwrap()).is(0, STARTING, "");

    // A child process that fails; the name is that of the log file, without its folder.
    let options = ["-daemonwait", "-debuglogfile=logs/other.log"];
    fs::create_dir_all(sandbox.net("logs")).unwrap();
    let child = sandbox.holder(&options).spawn().unwrap();
    let log = sandbox.net("logs/other.log");
    wait_until("the background process holds", || {
        fs::read_to_string(&log).is_ok_and(|log| log.contains("Holding until"))
    });
    sandbox.signal("rbw-hold-fail");
    ended(child).is(1, STARTING, &failed("other.log"));
    wait_until("the reason is in the log", || {
        fs::read_to_string(&log)
            .is_ok_and(|log| log.contains("stand-in failure") && log.contains("Shutdown done"))
    });
}

#[test]
fn daemonwait_takes_a_shutdown_during_the_start_for_a_start() {
    // `AppInitMain` returns true when shutdown was asked for (core:src/init.cpp:1944).
    let sandbox = Sandbox::new("daemonwait-stops");
    let child = sandbox.holder(&["-daemonwait"]).spawn().unwrap();
    let server = Server::holding(&sandbox);
    let pid = rustix::process::Pid::from_raw(server.0.cast_signed()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    ended(child).is(0, STARTING, "");
    wait_until("the server ends", || server.is_gone());
}

#[test]
fn only_the_background_process_shuts_down() {
    let sandbox = Sandbox::new("daemon-notify");
    let said = sandbox.path("said");
    let notify = format!("-shutdownnotify=echo down >> '{said}'");
    sandbox.run(&["-daemonwait", &notify]).is(0, STARTING, "");
    wait_until("the server ends", || {
        fs::read_to_string(sandbox.net("debug.log")).is_ok_and(|log| log.contains("Shutdown done"))
    });
    assert_eq!(fs::read_to_string(&said).unwrap(), "down\n");
}

#[test]
fn what_is_wrong_with_the_options_is_said_before_the_fork() {
    let sandbox = Sandbox::new("daemon-errors");
    sandbox
        .run(&["-daemon", "-foo"])
        .failed_with("Error: Error parsing command line arguments: Invalid parameter -foo\n");
    sandbox
        .run(&["-daemon", "-maxmempool=4"])
        .failed_with("Error: -maxmempool must be at least 5 MB\n");
    assert!(!sandbox.net("debug.log").exists());
}

#[test]
fn daemon_refuses_a_configuration_it_cannot_read_twice() {
    let sandbox = Sandbox::new("daemon-pipe");
    // The same text by a pipe, and as a file that is the standard input, which is a regular file to who opens it.
    let redirected = sandbox.root.join("redirected.conf");
    fs::write(&redirected, "regtest=1\n").unwrap();
    let with_input = |piped: bool, args: &[&str]| {
        let datadir = format!("-datadir={}", sandbox.data());
        let mut all = vec![datadir.as_str(), "-conf=/dev/stdin"];
        all.extend_from_slice(args);
        let input = if piped {
            Stdio::piped()
        } else {
            Stdio::from(fs::File::open(&redirected).unwrap())
        };
        let mut child = sandbox
            .command(&start_only_binary(), &all)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut input) = child.stdin.take() {
            std::io::Write::write_all(&mut input, b"regtest=1\n").unwrap();
        }
        ended(child)
    };
    for piped in [true, false] {
        with_input(piped, &["-printtoconsole=0"]).is(0, "", "");
        let _ = fs::remove_file(sandbox.net("debug.log"));
        for option in ["-daemon", "-daemonwait"] {
            with_input(piped, &[option]).failed_with(
                "Error: -daemon and -daemonwait read the configuration a second time, which a pipe or the standard input does not allow. Give the path of a file.\n",
            );
            // The background process would have started on mainnet: nothing of one is there.
            assert!(!sandbox.net("debug.log").exists());
            assert!(!sandbox.root.join("data/debug.log").exists());
        }
    }

    // Nothing is lost with a file that has nothing.
    sandbox
        .run(&["-daemonwait", "-conf=/dev/null"])
        .is(0, STARTING, "");
    wait_until("the server ends", || {
        fs::read_to_string(sandbox.net("debug.log")).is_ok_and(|log| log.contains("Shutdown done"))
    });
}
