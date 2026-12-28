# 07 Launcher (T5: the process contract)

Requirement ids: `LA-`. Pins and citation forms: `00-overview.md` §6 and §11. Core is v32.1 at `f0de87f04062`;
rbitcoin is release v0.10.3 at `9de2ab150`. In the option tables of §3, a bare line number is in `core:src/init.cpp`, unless the subsection heading names
another file.

`rbw-launcher` is the program a user, a service manager or a test harness starts under the name `bitcoind`. It:

- reads Core's command line, `bitcoin.conf` and `settings.json` with Core's rules (§2);
- gives every option `bitcoind` 32.1 registers one of four dispositions (§3);
- starts `rbitcoin-node` (managed mode, §4) or attaches to one something else runs (sidecar mode, §5);
- starts `rbw-edge`, `rbw-chain` and one `rbw-walletd` per loaded wallet, is their parent (`00-overview.md` §9; §10a),
  and tells each what it needs over a control channel (§10b);
- owns the datadir, its `.lock`, `bitcoind.pid`, `debug.log`, `settings.json` and the cookie file (§6);
- is the only process that runs external commands (§7, `06-security.md` SE-012);
- in a separate build, carries the test-only differences Core's functional tests need (§8).

Out of scope here: the RPC endpoint (`01`), wallet behaviour (`03*`), chain following (`04`), wallet files (`05`),
sandboxing (`06`), GUI screens (`08`).

## 0. Decisions made in this document

These are the drafter's choices where the plan is silent. Each needs the owner's review.

| # | Decision | Why |
|---|---|---|
| D1 | `CLIENT_NAME` is a build constant holding our product name, never "Bitcoin Core". Text that Core builds from `CLIENT_NAME` is built the same way from ours. | Core's own tests read the name from the framework's `config.ini`, not from a literal (`core:test/functional/feature_filelock.py:32-37`, `core:test/functional/feature_settings.py:47`, `core:test/functional/interface_bitcoin_cli.py:439-442`, `core:test/functional/wallet_multiwallet.py:258`). The product name itself is an open question. |
| D2 | `-version` prints Core's first-line SHAPE with our own name and our own version: `rbitcoin-wallet daemon version v<our version> bitcoind`, then a line naming the Core RPC level it implements (32.1). Decided by the owner on 2026-11-26: our own identity everywhere, nothing poses as Bitcoin Core. | A harness that reads a Core version out of that line will read ours; that is accepted. The conformance build (D13) prints the pinned Core version where one of Core's own tests parses it. |
| D3 | Launcher-only options use a `-rbw` prefix and never shadow a Core name (§2.4). | Mirrors the `rbw_` RPC namespace rule (plan). |
| D4 | The settings that rbitcoin has and Core does not are options `-rbwnode-<key>`, from one table that the launcher and the GUI share, so they follow Core's precedence like any other option. What a Core option sets has that option's name alone. | One precedence model for the command line, `bitcoin.conf`, `settings.json` and the GUI's Node tab. |
| D5 | The managed node's datadir is `<net datadir>/rbitcoin/`. | The node wants one datadir per network and never adds a per-network directory (`rbitcoin:docs/operator/operations.md:354`). |
| D6 | The managed node is started as `rbitcoin-node --conf <generated file>` and nothing else on its argv. | No secret on argv (`-torpassword`), one place to audit, unknown keys never reach the node. |
| D7 | The managed node opens no TCP RPC unless `-rbwnoderpcport` asks for it; the front talks to it over its unix socket. | The edge holds Core's `-rpcport`; node and Core share default ports (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:284-293`, `core:src/chainparamsbase.cpp:40-55`). |
| D8 | The node's own `alert_notify` and `startup_notify` are never set. The launcher runs every hook. | The launcher must stay the only exec process; the node's hooks differ from Core's in timing (§4.1). |
| D9 | Warnings for options accepted with no effect go to `debug.log`, not to stderr. | Core's framework fails a test whose node wrote anything unexpected to stderr (`core:test/functional/test_framework/test_node.py:516-545`). Core's own stderr warnings are still reproduced on stderr. |
| D10 | The launcher takes the datadir lock before it writes anything, `settings.json` included. Core rewrites `settings.json` before it locks. On the `-help` and `-version` path, where Core takes no lock at all, the launcher reads `settings.json` and does not rewrite it (LA-002). The file can itself ask for help or version (§2.1), so the launcher reads it once without the lock to learn which path it is on, and on the normal path again under the lock; that second reading is the one it uses, logs and writes back. | Two launchers racing on a file the GUI also changes. |
| D11 | `-prune>=550` maps to the node's `prune_seqsigwit`, with a warning that the size target has no effect and that says how much stays; `-prune=1` is refused. | Nearest node behaviour; both are one-way in practice (§3). |
| D12 | Core defaults that need a node feature are applied when the node has it (`-listen=1` binds all interfaces, as Core does) and not applied when it does not or its failure mode is unproven (`-natpmp=1`, `-listenonion=1`). Each non-applied default is logged at startup, and so are those the node cannot honour (`-txindex=0`, `-acceptnonstdtxn=0`, and on signet and testnet4 that of `-assumevalid`), while the option is not given. | Honest about every difference; no unproven start path. |
| D13 | Conformance mode is a separate build (`rbw-launcher-conformance`), not a flag or variable in the shipped binary. | "Never in the product" (plan) is then checkable on the release binary. |
| D14 | The launcher is the only writer of `settings.json`. The GUI sends changes over an inherited control descriptor; `rbw-walletd` sends load-on-startup changes over its broker socket. | Core writes the file from one process (`core:src/common/args.cpp:485-503`); we have three. |
| D15 | Default datadir: `${XDG_DATA_HOME:-$HOME/.local/share}/<product>`. An unset `HOME` is a start error, not Core's `/.bitcoin`. | Plan: never default to `~/.bitcoin`. |
| D16 | "Initialization complete" (the `-daemonwait` token, `-startupnotify`) is the moment the edge's warmup ends (`01-transport.md` TR-070): edge bound and startup wallets loaded and attached. A wallet process attaches its wallet once the node serves, as Core loads its wallets after its chain (`core:src/init.cpp:1885`, `:2003-2005`), so a startup wallet waits for the node's own start (`rbw-walletd` `Node::wait_until_serving`; the lab of 2026-12-06 lost ten scripts that restart a node with a wallet to load). Without a startup wallet a node still catching up does not delay it, but with `-mocktime` on regtest (LA-057); calls that need the node answer `-28` per TR-071. The log line `init message: Done loading` is not this moment: it follows both this moment and the first `node_serving` (LA-211). | Core's moment is the end of `AppInitMain`, after wallets load and warmup ends (`core:src/init.cpp:2409`, `:2425`); Core does not wait for sync either. |
| D17 | The node's log goes to `<net datadir>/rbitcoin/node.log`, not into `debug.log`, outside conformance mode. | Its lines are its own dialect (`rbitcoin:docs/core-functional.md:290-300`); mixing them misleads greps. |
| D18 | An explicit `-datadir` that holds a real Core's chain data is accepted with a warning; it is never the default. | The plan forbids the default only; wallets there are governed by `05`. |
| D19 | A GUI that did not start the launcher cannot change shared options while the launcher runs (LA-186). | Keeps D14 without a network-reachable settings writer. |
| D20 | The launcher also creates Core's blocks directory, `<-blocksdir or datadir>/<net>/blocks/`, with Core's `.lock` in it, and locks it. | Core locks the blocks directory too; a real Core pointed at our datadir must fail there as well (`core:src/init.cpp:1230-1246`), and so must a second server of ours with the same `-blocksdir`. |
| D21 | `-noconnect`/`connect=0` is refused in the product and mapped only in conformance mode. | The node has no "dial nobody" switch (§3.3, LA-052). An approximation would change who the node talks to. `-addnode` was refused with it until 2026-12-23, because the node has no key for a peer beside those that it finds itself: `connect` names the only ones. Since then such a peer is named to the node when it answers (LA-057). |
| D22 | The node's environment is cleared, not inherited. | Several `RBITCOIN_*` variables change behaviour, one deletes the store (`rbitcoin:crates/rbitcoin-node/src/config.rs:342-389`). |
| D23 | In sidecar mode a loopback node RPC on the chain's default port forces an explicit `-rpcport`. | Node and Core share default RPC ports (plan, "Startup"). |

## 1. Core's process contract

### 1.1 What `bitcoind` 32.1 does

| Aspect | Core behaviour | Source |
|---|---|---|
| Executable name in text | Constant `bitcoind`, not `argv[0]` | `core:src/init/bitcoind.cpp:22`, `:40` |
| Argument parsing | `-name` or `--name`; `-noname` negates; flags `DISALLOW_NEGATION`, `DISALLOW_ELISION`, `NETWORK_ONLY`, `SENSITIVE`, `DEBUG_ONLY`; an unknown or dotted name is `Invalid parameter %s`, quoting the whole argument; `-includeconf` on the command line is an error. `-noname=<v>` with a `<v>` that reads as zero (`0`, `false`, any word) is a double negative: it SETS the option and logs a warning that quotes `<v>`. The first argument without a dash ends option parsing: it and everything after it are kept as a "command" and its arguments, and no option after it is applied | `core:src/common/args.cpp:75-124`, `:175-254` (double negative `:112-116`, command `:204-219`) |
| Parse failure | stderr `Error parsing command line arguments: %s`, exit 1. A loose word (any argument that does not start with `-`) gives `Command line contains unexpected token '%s', see bitcoind -h for a list of options.`, but only once `InitConfig` has run without an error: the check is a loop over the raw arguments that comes after it | `core:src/bitcoind.cpp:114-135` (the loop `:128-133`), `:263-293` |
| `-help`, `-h`, `-?`, `-help-debug` | Usage on stdout, exit 0, **after** `ParseArgs` has returned: the command line is parsed, `InitConfig` has run and the loose-token check has passed (see "Init order"). Any of the four counts when it is set at all, `-help=0` and `-nohelp` included. The option list has one group per `OptionsCategory` in the order of that enum (Options, Connection, Wallet, Wallet debugging/testing, ZeroMQ, Debugging/Testing, Chain selection, Node relay, Block creation, RPC server), the options of a group sorted by name, `DEBUG_ONLY` ones only with `-help-debug` | `core:src/common/args.cpp:720-821`; `core:src/common/args.h:53-75`, `:147`; `core:src/bitcoind.cpp:137-167`, `:281-283` |
| `-version` | First line `CLIENT_NAME " daemon version " + FormatFullVersion() + " " + exe_name`, then the license paragraph; exit 0; handled at the same point as `-help`. The man page shows `Bitcoin Core daemon version v32.1.0 bitcoind` | `core:src/bitcoind.cpp:137-148`, `:281-283`; `core:doc/man/bitcoind.1:9` |
| Version string | 32.1.0, release build; `BUILD_DESC` is the git tag or `"v" + CLIENT_VERSION_STRING` | `core:CMakeLists.txt:29-35`; `core:src/clientversion.cpp:36-39`, `:56-58` |
| `-server` | Soft-set to 1 by `bitcoind` | `core:src/bitcoind.cpp:186` |
| Init order | `ParseParameters` → `InitConfig` (checks `-datadir`, reads the configuration files, selects the chain, creates a missing datadir, reads and rewrites `settings.json`; §2.1) → loose-token check → `-help` and `-version` exit → `-server` soft-set → logging setup → parameter interaction → signal setup → option checks → sanity checks with a probe lock → optional fork → `LockDirectories` → `AppInitMain` (pid file, then log file, RPC warmup, wallets, warmup end, `-startupnotify`). So `bitcoind -help` and `bitcoind -version` fail on a `-datadir` that does not exist, a faulty `bitcoin.conf` or a loose word, and on a fresh datadir they create it and its `settings.json` before they print. No lock is held before `AppInit` | `core:src/bitcoind.cpp:114-135`, `:186`, `:188-244`, `:281-286`; `core:src/common/init.cpp:18-120`; `core:src/init.cpp:1248-1277`, `:1507`, `:1511`, `:2409`, `:2425` |
| `-daemon`, `-daemonwait` | Prints `CLIENT_NAME " starting"` on stdout, forks with `setsid`, keeps the working directory, closes stdio. Without `-daemonwait` the child reports success at once; with it, after init. On failure the parent prints `Error during initialization - check <log file name> for details` on stderr and exits 1 | `core:src/bitcoind.cpp:53-110`, `:210-237`, `:252-258` |
| pid file | `-pid`, default `bitcoind.pid`, relative paths under the net datadir; content `<pid>\n`; `-nopid` skips it; error `Unable to create the PID file '%s': %s`; removed at the very end of shutdown, only if this process created it | `core:src/init.cpp:190`, `:197-228`, `:432` |
| Directory locks | `.lock` in the net datadir and in the blocks directory; created by `fopen` append, opened read-write, POSIX `fcntl(F_SETLK, F_WRLCK)` on the whole file. Errors `Cannot write to directory '%s'; check permissions.` and `Cannot obtain a lock on directory %s. %s is probably already running.`; before the second, Core logs `Error while attempting to lock directory %s: %s`, the reason being the `strerror` text and the number in brackets. Core takes the locks late: it probes both as the last of its sanity checks, after every check of `AppInitParameterInteraction`, and takes them for good after the optional fork. So a second `bitcoind` on a held datadir that also has a bad option reports the option, and it has rewritten `settings.json` by then | `core:src/init.cpp:1230-1246` (the probe `:1264`, the held locks `:1272`); `core:src/bitcoind.cpp:194-207`, `:239`; `core:src/util/fs_helpers.cpp:53-79` (the log line `:71`); `core:src/util/fs.cpp:45-77`; `core:src/util/syserror.cpp:18-38` |
| Signals | SIGTERM and SIGINT request shutdown; SIGHUP only reopens `debug.log`; SIGPIPE ignored. The SIGHUP handler does nothing but set a flag. The logger acts on the flag when it next writes a line to the file: it opens the file anew by its name, for appending, keeps the old one if that fails, and logs nothing about it. So the new file appears with the next log line, not at the signal, and with `-nodebuglogfile` the signal has no effect | `core:src/init.cpp:443-453`, `:931-940`; `core:src/logging.cpp:505-514`; `core:src/logging.h:178` |
| Shutdown | `Interrupt` first runs every `-shutdownnotify` command in its own thread and joins them all; `Shutdown` then stops RPC (the cookie is deleted), flushes, removes the pid file last. `Shutdown` logs `Shutdown in progress...` as its first line and `Shutdown done` as its last, after the pid file is gone; a pid file that cannot be removed is the logged warning `Unable to remove PID file (%s): %s`, with `File does not exist` when it is missing. Everything `Shutdown` stops, it stops between its two lines. A shutdown that is requested while `AppInitMain` still runs ends the start early with the line `Shutdown requested. Exiting.`, and the exit status stays 0. `Shutdown` renames its thread `shutoff`, which is what `-logthreadnames` shows from there on | `core:src/init.cpp:275-291`, `:309-435` (the two lines `:314`, `:434`; the pid file `:220-228`, `:432`; the thread `:321`; the early end `:1945-1947`); `core:src/bitcoind.cpp:286`; `core:src/rpc/request.cpp:169-179` |
| `stop` RPC reply | `CLIENT_NAME " stopping"` | `core:src/rpc/server.cpp:156-158` |
| Errors and warnings | `InitError` prints `Error: <msg>` and `InitWarning` prints `Warning: <msg>` on stderr, and both are logged, as `[error] <msg>` and `[warning] <msg>` | `core:src/noui.cpp:20-43`; `core:src/node/interface_ui.cpp:15-36`; `core:src/logging.cpp:352-376` |
| Log lines before the log file is open | Kept in memory, at most 1 MB of them, and written when `StartLogging` opens the file, which is after the pid file is written. Nothing else ever writes them: the logger is never destroyed. So a start that fails before that point (a parse error, any `InitConfig` or parameter error, a held lock, a pid file that cannot be created) writes nothing to `debug.log` and does not create it; the `Error:` line on stderr is all there is. Once the file is open, the first lines are `Default data directory %s`, `Using data directory %s`, one `Config file:` line and the argument log (§2.1), preceded by `Startup time: %s` when `-logtimestamps=0` | `core:src/logging.cpp:28-43`, `:54-101`, `:444-461`; `core:src/logging.h:65`; `core:src/init.cpp:1507-1514`; `core:src/init/common.cpp:109-148` |
| Console log | With `-printtoconsole` (default on unless `-daemon`) log lines go to stdout | `core:src/init/common.cpp:44`, `:52`; `core:src/logging.cpp:92` |
| umask | 0077 | `core:src/common/system.cpp:86-87` |
| Exit status | 1 on parse or init failure, 0 for help and version, otherwise the node's exit status, which is 0 also when shutdown was requested during the start ("Shutdown") | `core:src/bitcoind.cpp:263-293` |
| Wrapper | `bitcoin node` runs `bitcoind` (or `bitcoin-node` with `-m`), looked up in `../libexec`, then beside the wrapper, then on `PATH` when the wrapper itself was found on `PATH` | `core:src/bitcoin.cpp:86-91`, `:193-238` |
| Installed names | `bin/bitcoind`, `bin/bitcoin-cli`, `bin/bitcoin`; `libexec/bitcoin-node` | `core:doc/files.md:134-164` |

How Core's framework drives it: the binary comes from `BITCOIND` (default `<BUILDDIR>/bin/bitcoind`), or the
`bitcoin` wrapper when `BITCOIN_CMD` or IPC is needed (`core:test/functional/test_framework/util.py:308-357`). Every
node gets `-datadir`, `-logtimemicros`, `-debug`, `-debugexclude=leveldb`, `-debugexclude=rand`,
`-uacomment=testnode<i>` on argv (`core:test/functional/test_framework/test_node.py:143-150`) and a written `bitcoin.conf` with the chain line and
section, `port`, `rpcport`, `rpcservertimeout=99000`, `rpcdoccheck=1`, `rpcthreads=2`, `fallbackfee=0.0002`,
`server=1`, `keypool=1`, `discover=0`, `dnsseed=0`, `fixedseeds=0`, `listenonion=0`, `peertimeout=999999999`,
`printtoconsole=0`, `natpmp=0`, `shrinkdebugfile=0`, `unsafesqlitesync=1`, and usually `connect=0`
(`core:test/functional/test_framework/util.py:520-557`). It waits until `getblockcount` succeeds, treating `-28` and `-342` as "still starting"
(`core:test/functional/test_framework/test_node.py:351-420`), and on stop requires exit code 0 and an empty stderr unless a test says otherwise
(`core:test/functional/test_framework/test_node.py:516-545`), within 60 seconds
(`core:test/functional/test_framework/test_node.py:46`, `:557-560`).

### 1.2 Requirements

- **LA-001** The launcher MUST parse its command line with Core's `ArgsManager` rules and fail with Core's texts
  and exit status 1, including the loose-token message. Failures MUST come in Core's order (§1.1): a command
  line parse error first, then any failure of the `InitConfig` steps (LA-025), then the loose token. A `-datadir`
  that does not exist followed by a loose word gives the datadir error. Options that come AFTER a loose word are
  not applied at all before that error (§1.1, "Argument parsing"), and the launcher MUST NOT apply them either.
  *Verified by:* `test/functional/feature_config_args.py`, `test/functional/feature_help.py`,
  `probe:core-parse-errors`.
- **LA-002** `-version` and `-help` (with `-h`, `-?` and `-help-debug`) MUST print to stdout and exit 0 at the
  point where Core handles them (§1.1): after the command line is parsed, the `InitConfig` steps have run
  (LA-025: `-datadir` checked, the configuration files read, the chain selected, a missing datadir created) and
  the loose-token check has passed. A failure in any of these MUST win over the help text, with Core's error and
  exit status 1. This replaces the earlier "before reading any datadir": the contract is `bitcoind`'s behaviour,
  and in `core:src/bitcoind.cpp:114-135` and `:281-283` both the loose-token check and the help exit sit after
  `InitConfig`. On this path the launcher takes no lock, as Core has taken none yet (the help exit at
  `core:src/bitcoind.cpp:283` comes before `AppInit`, `:286`). By LA-004 it therefore only reads `settings.json`,
  failing as Core does when the file cannot be read, and MUST NOT rewrite it (D10). `settings.json` is a source
  for every option, `help` and `version` included (§2.1: `{"version": true}` in it makes a plain start print the
  version), so which path a start is on is known only once the file has been read. The launcher therefore MUST
  read it once before any lock, to decide that, and on the normal path MUST read it again under the net-datadir
  lock (LA-004) and use, log and write back that second reading alone: each `Ignoring unknown rw_settings value`
  line appears once. The first line is
  `<CLIENT_NAME> daemon version v<our version> bitcoind` (D1, D2); the last word is always `bitcoind`. After it
  Core prints its licence text, wrapped at 79 columns (`FormatParagraph(LicenseInfo())`,
  `core:src/bitcoind.cpp:149`; `core:src/common/license_info.cpp:26-43`), and no help text, whatever else asks
  for help (`core:src/bitcoind.cpp:148-160`). The product prints in that place, wrapped the same way, a text of
  its own (D2), which names the Core release whose `bitcoind` interface it implements and its own licences: the
  paragraph `Implements the bitcoind interface of Bitcoin Core v32.1.0 in front of an rbitcoin node.`, an empty
  line, the paragraph `This is experimental software, not part of Bitcoin Core or rbitcoin and not endorsed by their
  developers: do not use it with real funds.` (`00-overview.md` §1, N9), and the paragraph `Distributed under the MIT software license
  or the Apache License 2.0, see the accompanying files LICENSE-MIT and LICENSE-APACHE.` The help text
  lists Core's options in Core's groups and order (the order of `OptionsCategory`, by name within a group;
  `core:src/common/args.cpp:720-810`, `core:src/common/args.h:53-75`), adds an `-rbw` group, and
  SHOULD append a bracketed note to each refused or no-effect option. *Verified by:*
  `test/functional/feature_help.py`, `test/functional/tool_bitcoin.py`, `probe:core-version-text`,
  `probe:core-parse-errors`.
- **LA-003** `-daemon` and `-daemonwait` MUST behave as in §1.1: the `starting` line, `setsid`, closed stdio, the
  success token at once or at "initialization complete" (D16), the failure line and exit 1. No child process is
  started before that. `fork` needs `unsafe` (`06` SE-050), so the launcher starts itself again instead, from
  `/proc/self/exe`, with its own command line, environment and working directory:
  - The process the operator started checks the options, the data directory and the locks, prints the `starting` line,
    lets go of the locks (LA-101), starts the background process and exits as its token says. The background process
    goes through the same checks again and then on; its `argv[0]` is the first one's with `/background/` behind it,
    which no option, file or path of an executable can produce, and its name (`/proc/<pid>/comm`) is the first one's.
  - *Different from Core:* the configuration is read twice. The launcher MUST refuse to go to the background when a
    configuration file gave its text to the first reading alone (a pipe, `-conf=<(...)`; the standard input,
    `-conf=/dev/stdin < file`): the second would find nothing and the server would start with the defaults, on mainnet.

  With a graphical interface that has started the launcher (§10.2) both options do nothing, and a line in `debug.log`
  says so: Bitcoin-Qt does not look at them, and a `daemon=1` in a `bitcoin.conf` that it shares with `bitcoind` does
  not keep it from starting.

  *Verified by:* `crates/rbw-launcher/tests/spawn.rs`, `crates/rbw-launcher/tests/gui.rs`, `probe:core-daemonwait`,
  `differential`.
- **LA-004** The launcher MUST take the net-datadir lock (LA-101) before it writes any file: `settings.json`,
  pid file, `debug.log`, cookie, node conf; and the blocks-directory lock before every one of these but
  `settings.json`, which is written under the net-datadir lock alone. A second launcher on a held datadir MUST
  exit with Core's lock message and leave every file of the first untouched (D10). This is earlier than Core,
  which locks only after all its parameter checks, and after it has rewritten `settings.json` (§1.1, "Directory
  locks"). The launcher MUST take the net-datadir lock right after the help and version exit (LA-002), before
  `settings.json` is written and before any option is checked, and the blocks-directory lock where Core takes it,
  once the option checks of §3 have passed and before the pid file (`core:src/init.cpp:1245`). Before the first lock
  it writes nothing but the directories of LA-025. The visible consequence: a
  second launcher on a held datadir that also has a bad or refused option reports the lock, where a second
  `bitcoind` reports the option. As Core does, the launcher logs `Error while attempting to lock directory %s:
  %s` before the lock error; like every line of a start that fails this early, it never reaches `debug.log`
  (§1.1, "Log lines before the log file is open"). *Verified by:*
  `test/functional/feature_filelock.py`, `probe:core-settings-before-lock`.
- **LA-005** The pid file MUST follow §1.1 exactly, holding the launcher's own pid, written after the lock and
  before logging starts, removed last and only if this process wrote it. *Verified by:*
  `test/functional/feature_init.py`, `test/functional/feature_filelock.py`.
- **LA-006** SIGTERM and SIGINT MUST start the shutdown of LA-010. SIGHUP MUST only reopen `debug.log`, and MUST
  NOT be forwarded to the node: the node treats SIGHUP, SIGUSR1 and SIGUSR2 as shutdown
  (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-241`). SIGPIPE is ignored. The reopening MUST be Core's (§1.1,
  "Signals"): the signal only sets a flag, the next line that is logged opens the file anew by its name, and
  nothing is logged for the signal itself. A file that was moved away is therefore let go with the next line,
  not at the signal. The handlers MUST be in place before the pid file is written, as Core's are
  (`core:src/init.cpp:931-940` runs before `AppInitMain`), so that a SIGTERM never leaves a pid file behind. A
  second SIGTERM or SIGINT during shutdown MUST change nothing. *Verified by:* `probe:core-sighup`,
  `test/functional/feature_shutdown.py`, the launcher's spawn tests.
- **LA-007** Outside errors and Core's own warnings, the launcher MUST write nothing to stderr, and children's
  stderr MUST NOT reach the launcher's stderr: what a child writes there is log lines in the form of LA-214, for
  `debug.log`. Log lines go to stdout only under `-printtoconsole`. *Verified by:*
  every test in the inventory (the framework's stop check), `test/functional/feature_logging.py`.
- **LA-008** The exit status MUST be 1 for a parse error, an init error, a refused option (§3) or an unexpected child exit;
  0 for help, version and a requested shutdown that completed. A shutdown that is requested while the start is
  still under way (SIGTERM or SIGINT after the handlers of LA-006 are in place and before the node is up) is a
  requested shutdown like any other: the launcher MUST log Core's line `Shutdown requested. Exiting.`, stop
  whatever it has started by then (LA-010) and exit 0. Core does so when it is told to stop during its own
  start (`core:src/init.cpp:1945-1947`, `core:src/bitcoind.cpp:286`), and its own test relies on it
  (`core:test/functional/feature_init.py:36-44`). A requested shutdown has not completed, and the status is 1,
  when the node's stop did not (LA-069). *Verified by:*
  `test/functional/feature_framework_startup_failures.py`, `probe:core-signal-shutdown`, the launcher's spawn
  tests.
- **LA-009** The `stop` RPC MUST be answered by the edge with `<CLIENT_NAME> stopping` and start the launcher's
  shutdown. The node's own reply, `rbitcoin stopping`
  (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:717-721`), never reaches a client. The order is the edge's
  reply first, then the shutdown: the edge sends `stop_requested` when the reply is written, at most once in a
  run, and the launcher MUST start LA-010 when it reads that message and MUST NOT wait for anything more from the
  edge first. Core asks for its shutdown before `stop`'s `wait` and answers after it; the edge answers and then
  asks, which a client can tell apart only while a `wait` runs. `01` TR-072 has the difference and the reason.
  The `CLIENT_NAME` in the reply is the one the launcher puts in `edge_config`. *Verified by:*
  `test/functional/feature_shutdown.py`, `test/functional/interface_rpc.py`, the edge's spawn tests (the reply,
  then `stop_requested` on the launcher's end, once).
- **LA-010** Shutdown MUST run in this order: (1) run every `-shutdownnotify` command concurrently and wait for all of them;
  (2) the edge stops accepting and finishes or fails requests in flight, and once it has exited the launcher closes
  its own copies of the RPC server's listening sockets (`01` TR-001), so that the port is closed from then on, as
  Core's is at the end of `StopHTTPServer` (`core:src/httpserver.cpp:1446-1447`); then `rbw-util` is stopped, which
  those requests may still need, and after it `rbw-chain`, which `rbw-util` may; (3) `rbw-walletd` flushes and closes
  every wallet, and only then, when there is one, is `rbw-chain` stopped; (4) managed mode only: the node is stopped per LA-069; (5) the launcher deletes the cookie file, if
  it wrote one (LA-212); (6) the pid file is removed and the locks released. The launcher MUST keep the shape
  of Core's two shutdown lines (§1.1, "Shutdown"): step (1) comes before `Shutdown in progress...`, steps (2) to
  (5) between the two lines, then the pid file is removed, then `Shutdown done` is logged. A socket directory
  the launcher made (LA-063) is removed after step (5). A child that was sent `shutdown` and has not exited within
  60 s is killed, and the kill is logged; a wallet killed this way recovers on its next start from SQLite's journal.
  In the code step (1) is the start sequence's own and the rest is the seam's second method:
  `Children::run` returns when shutdown is to begin, whether it was asked for or a child failed; the launcher
  logs the first line and calls `Children::stop`, which stops whatever `run` started, in this order, and
  returns when it is gone; the launcher then removes the pid file and logs the last line. An error that `stop`
  returns is printed like an init error and makes the exit status 1 (LA-008). As built, all of them but (3), which comes with
  `rbw-walletd`. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_shutdown.py`,
  `probe:core-signal-shutdown`, the launcher's spawn tests.
- **LA-011** Init errors the launcher detects itself MUST use Core's texts where Core has one (§2, §3, §6), with
  the `Error: ` prefix on stderr. Errors relayed from the node are prefixed `Error: rbitcoin-node: `, unless they
  are given in Core's words (LA-066). *Verified by:* `test/functional/feature_config_args.py`,
  `test/functional/feature_init.py`.
- **LA-012** The release installs `rbw-launcher` also under the name `bitcoind`, and MUST NOT overwrite an existing
  file of that name. *Verified by:* `probe:core-version-text` (name check on our package), `differential`.

## 2. Configuration sources and precedence

### 2.1 Core's rules

| Rule | Source |
|---|---|
| Sources, highest first: forced values, command line, `settings.json`, the config file's section for the chain, the config file's default section | `core:src/common/settings.cpp:23-68` |
| A config-file source yields its **first** value for a single-value option; the command line and `settings.json` yield the **last**. Negation and list rules differ per source | `core:src/common/settings.cpp:153-208`, `:210-253` |
| A `NETWORK_ONLY` option's values in the default section are ignored on any chain but main. A negation there (`noname=1` as the section's last value for it) is applied even so. For **every** such option whose only value is in the default section (nothing forced, on the command line, in `settings.json` or in the chain's section; a negated value does not count) init fails with `Config setting for %s only applied on %s network when in [%s] section.`, one line per option. An option is treated as `NETWORK_ONLY` only when it is asked for with its dash | `core:src/common/args.cpp:132-150`, `:956-980`; `core:src/common/settings.cpp:163-191`, `:255-268`; `core:src/init.cpp:974-981` |
| Sections are `[main] [test] [testnet4] [signet] [regtest]`, or a `regtest.` key prefix; an unknown section is the warning `%s:%i Section [%s] is not recognized.`, with the file and line first. `[]` is a section with an empty name: its keys land in the default section, and it is warned about | `core:src/common/args.cpp:152-167`; `core:src/common/config.cpp:46-49`, `:61-63`; `core:src/init.cpp:988-996`; `core:doc/bitcoin-conf.md:41-49` |
| Chain choice: at most one of `-regtest -signet -testnet -testnet4 -chain`, else `Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.`; a `-chain` value that names no chain is `Unknown chain %s.` The four switches are read without any section, a file's LAST value counts for them, and a negated one (`-noregtest`) is skipped, not applied: it does not undo `regtest=1` in the file | `core:src/common/args.cpp:910-954`; `core:src/common/settings.cpp:169-197` |
| Config parser: `#` starts a comment anywhere on a line; what is left is trimmed of space, tab, CR and LF, and so are the key and the value around the first `=`; a value is bytes, with no quoting. A leading `-` is an error; a line without `=` is an error, with a negation hint when it starts with `no`. A `#` on a line whose key, section prefix included, contains `rpcpassword` is an error, wherever on the line the `#` stands. `conf` as a key is an error, in a section and negated too. A key named `reindex` logs a warning whatever its value: `reindex=0` and `noreindex=1` get it as `reindex=1` does | `core:src/common/config.cpp:32-89` (texts at `:51`, `:57`, `:65-67`, `:79`, `:85`; trimming `:43-55`; the `rpcpassword` test `:56`; the two key tests `:78`, `:82`) |
| Unknown key in a file: `bitcoind` reads with `ignore_invalid_keys`, so it logs `Ignoring unknown configuration value %s`, the key as written with its section prefix, and continues | `core:src/common/config.cpp:91-118`; `core:src/common/init.cpp:38` (`ReadConfigFiles(error, true)`) |
| `-conf` is relative to the base datadir and only allowed on the command line. A directory there is `Config file "%s" is a directory.` A file that cannot be opened is an error only when `-conf` is set: `specified config file "%s" could not be opened.` `-conf=` with an empty value means the default file and still counts as set. `-noconf` reads no file | `core:src/common/config.cpp:132-160` (`:138`, `:145-154`) |
| `includeconf` is followed for the chain's section, then for the default section, one level only (`warning: -includeconf cannot be used from included files; ignoring -includeconf=%s` on stderr). `noincludeconf=1` in the file drops the `includeconf` lines before it; `-noincludeconf` on the command line drops them all. A relative name is under the base datadir as `bitcoind` looked it up BEFORE it read the file, so the file's own `datadir=` does not move it. Failures: `Included config file "%s" is a directory.`, `Failed to include configuration file %s` | `core:src/common/config.cpp:161-225` (`:166-170`, `:181`, `:196-209`, `:223`); `core:src/common/init.cpp:34`; `core:src/common/args.cpp:336-339` |
| What `ReadConfigFiles` reports through its error string is printed as `Error reading configuration file: %s`. What it throws is printed alone, without that prefix: the chain conflict above when it is met while looking for `includeconf` lines, and `JSON value of type bool is not of expected type string` for `noincludeconf=0`, which stores `true` | `core:src/common/init.cpp:37-40`, `:116-118`; `core:src/common/config.cpp:173`, `:182`; `core:src/common/args.cpp:112-116`; `core:src/univalue/lib/univalue.cpp:209-215` |
| A `-datadir` that is not a directory: `Specified data directory "%s" does not exist.`, quoting the option as it was given. When the configuration file set it, the text is `specified data directory "%s" does not exist.` behind the configuration file prefix. A relative `-datadir` is relative to the current directory. The default datadir is not checked: a missing one is created | `core:src/common/init.cpp:21-23`; `core:src/common/config.cpp:228-233`; `core:src/common/args.cpp:341-350`, `:891-895` |
| `InitConfig` creates a missing base datadir together with `wallets/` in it, and a missing net datadir together with `wallets/` in it (an existing directory gets no `wallets/`); refuses a `bitcoin.conf` in the datadir that is not the file it read, which happens when `-conf` or the read file's own `datadir=` point elsewhere, unless `-allowignoredconf` (then the same text is a logged warning); with `-noconf` such a file is only logged: `Data directory %s contains a %s file which is explicitly ignored using -noconf.`; reads `settings.json`, then rewrites it | `core:src/common/init.cpp:18-120` (`:46-63`, `:67-97`, `:100-114`) |
| `settings.json`: path `-settings`, default `settings.json` in the net datadir, `-nosettings` disables it; read errors for invalid JSON, a non-object, a duplicate key; unknown keys logged `Ignoring unknown rw_settings value %s` and kept; written to `.tmp` then renamed; `_warning_` key `This file is automatically generated and updated by %s. Please do not edit this file while the node is running, as any changes might be ignored or overwritten.`, indent 4; reset writes a `.bak` first | `core:src/common/args.cpp:35-36`, `:436-503`; `core:src/common/settings.cpp:71-151`; the reset is `core:src/node/interfaces.cpp:196-203` |
| A settings file failure is `Settings file could not be read` or `Settings file could not be written`, with the single reasons as details. An error that has details is printed as `<message>:\n- <detail>`, with `\n- <detail>` again for each further one | `core:src/common/init.cpp:100-114`; `core:src/node/interface_ui.cpp:21-31`; `core:src/util/string.h:230-233` |
| A `settings.json` value may be of any JSON type, and the file is a source for EVERY option, the chain switches, `-datadir` and `-settings` included. `GetBoolArg` throws for a JSON number, `GetIntArg` for a number that is not an integer, and all the getters for an array or an object | `core:src/common/settings.cpp:50-53`; `core:src/common/args.cpp:528-587` |
| A soft-set (`SoftSetArg`) takes effect only when no source sets the option, and then lands in the forced layer | `core:src/common/args.cpp:611-631` |
| Parameter interaction soft-sets, in order: `-bind`/`-whitebind` → `listen=1`; `-connect`, `-noconnect` or `-maxconnections<=0` → `dnsseed=0`, `listen=0`; `-proxy` → `listen=0`, `natpmp=0`, `discover=0`; `listen=0` → `natpmp=0`, `discover=0`, `listenonion=0`, `i2pacceptincoming=0`; `-externalip` → `discover=0`; `-blocksonly` → `whitelistrelay=0`, `maxmempool=5`; `-whitelistforcerelay` → `whitelistrelay=1`; `-onlynet` without a clearnet network → `dnsseed=0`; wallet: `-blocksonly` → `walletbroadcast=0` | `core:src/init.cpp:794-875`; `core:src/wallet/init.cpp:85-100`; `core:src/kernel/mempool_options.h:21` |
| `LogArgs` prints the value of a `SENSITIVE` option as `****` for the configuration file and for the command line. It prints every `settings.json` entry as it is, whatever the option's flags | `core:src/common/args.cpp:982-1010` (the mask `:991-995`, `settings.json` `:1006-1008`) |
| Core's own document says the GUI's settings rank below the config file (`core:doc/bitcoin-conf.md:5`) but also that `settings.json` overrides it (`:13`); the code is the second | as cited |

### 2.2 Our sources

| Source | Who writes it | Holds |
|---|---|---|
| Command line | the caller | Core options, `-rbw*` options |
| `bitcoin.conf` (and `includeconf` files) | the user; the GUI's "Open Configuration File" | Core options, `-rbw*` options |
| `settings.json` in the net datadir | the launcher only (D14) | Core option keys the GUI changes, the `wallet` load-on-startup list, `rbwnode-*` keys from the Node tab |
| `<net datadir>/rbw-node.conf` | generated by the launcher at every managed start | the node's own conf, never edited by hand (§4) |

### 2.3 Requirements

- **LA-020** Precedence MUST be §2.1 exactly, for Core options and for `-rbw*` options alike. *Verified by:*
  `test/functional/feature_config_args.py`, `test/functional/feature_settings.py`.
- **LA-021** The config parser MUST accept and reject what Core's does, with Core's error texts, sections,
  `includeconf` rules and negation forms. *Verified by:* `test/functional/feature_config_args.py`,
  `test/functional/feature_includeconf.py`.
- **LA-022** An unknown key in a config file MUST be logged as `Ignoring unknown configuration value %s` and
  skipped; an unknown name on the command line MUST be `Invalid parameter`. *Verified by:*
  `test/functional/feature_config_args.py`.
- **LA-023** `settings.json` MUST be read, validated, rewritten and backed up as in §2.1, with the `_warning_` text
  built from our `CLIENT_NAME`. Unknown keys, including the GUI's `-prev` keys (§10), are logged and kept.
  *Verified by:* `test/functional/feature_settings.py`.
- **LA-024** `settings.json` MUST be written only by the launcher (D14), always through `.tmp` and rename, and
  only after LA-004's lock. *Verified by:* `test/functional/feature_settings.py`, `differential`.
- **LA-025** The datadir checks, the `wallets` directories and the ignored-config check of `InitConfig` MUST be
  reproduced with Core's texts. *Verified by:* `test/functional/feature_config_args.py`.
- **LA-026** Parameter interaction (§2.1) MUST be applied before any option is mapped (§3), and logged with Core's
  `parameter interaction:` lines. *Verified by:* `test/functional/feature_config_args.py`, `differential`.
- **LA-027** Values of `SENSITIVE` options (`-rpcauth`, `-rpcpassword`, `-rpcuser`, `-torpassword`) MUST NOT be
  logged or put on any child's argv or environment. Those a child of ours needs reach it over its control channel and no other way (§10b; `06` SE-019). This is stricter than Core, and a deliberate difference from
  it: Core itself prints such a value in three places. `LogArgs` logs every `settings.json` entry unmasked
  (`core:src/common/args.cpp:1006-1008`). The double-negative warning quotes the value given to a negated
  option, so `norpcpassword=<v>` logs `<v>` (`core:src/common/args.cpp:112-116`). And the configuration file's
  parse errors quote the whole offending line (`core:src/common/config.cpp:51`, `:65-67`). A fourth place is of
  the same kind as the third: `Invalid parameter %s` quotes a whole command line argument
  (`core:src/common/args.cpp:234`). The launcher MUST mask all of them: it prints `****` for the value in the
  first two, and in the other two it prints `****` in place of the quoted line or argument when that names a
  `SENSITIVE` option. Everywhere else the text stays Core's. *Verified by:*
  `test/functional/feature_config_args.py`, `probe:no-secret-on-argv`.

### 2.4 Options of our own

| Option | Mode | Meaning |
|---|---|---|
| `-rbwmode=managed\|sidecar` | both | default `managed` |
| `-rbwnodebin=<path>` | managed | the node binary; default `rbitcoin-node` beside the launcher executable. `PATH` is never searched |
| `-rbwedgebin=<path>` | both | the edge binary; default `rbw-edge` beside the launcher executable (LA-209). `PATH` is never searched |
| `-rbwutilbin=<path>` | both | the `rbw-util` binary; default `rbw-util` beside the launcher executable (LA-209). `PATH` is never searched |
| `-rbwchainbin=<path>` | both | the `rbw-chain` binary; default `rbw-chain` beside the launcher executable (LA-209). `PATH` is never searched |
| `-rbwwalletdbin=<path>` | both | the binary of a wallet process; default `rbw-walletd` beside the launcher executable (LA-209). `PATH` is never searched |
| `-rbwnoderpcport=<port>` | managed | also open the node's TCP RPC on `127.0.0.1:<port>` for node-only clients |
| `-rbwnode-<key>=<value>` | managed | one of the 35 settings that only rbitcoin has (`08` §4.2; LA-058, LA-061, LA-184) |
| `-rbwnoderpc=unix:<path>\|<ip>:<port>` | sidecar | where the node's RPC is |
| `-rbwnodecookiefile=<path>`, `-rbwnodetokenfile=<path>` | sidecar | the node's TCP credential file (Core cookie or Bearer token); read at start |
| `-rbwnodehealth=<ip>:<port>` | sidecar | the node's health listener, optional |
| `-rbwcontrolfd=0` | both | the standard input is the control channel of the graphical interface that has started the launcher (LA-180). On the command line alone, and no other value |
| `-rbwforcejournal=<wallet>` | both | open this wallet although its `wallet.dat-journal` exists and is not ours, after the operator has confirmed no other program has it open (`05-wallet-file-format.md` WF-171). One wallet per use; never a default |
| `-rbwallownetfs` | both | accept wallets on network and FUSE filesystems, where the lock test cannot see another host (`05-wallet-file-format.md` WF-174). Needed in Kata guests, whose shared directories are virtiofs |
| `-rbwmaxfeerate=<amt>` | both | ceiling for the feerates the node reports (`03b` WT-507); the wallet never pays more than this rate without the user asking for it explicitly (default: 0.01 BTC/kvB) |
| `-rbwallowfs` | both | do not confine a wallet process to its folders (`06-security.md` §7). `backupwallet`, `restorewallet` and `exportwatchonlywallet` need it for no path: the launcher opens their files for the process (LA-205). A development escape hatch; not for production |

As built, eleven of these exist:
`-rbwnodebin`, `-rbwnoderpcport`, `-rbwedgebin`, `-rbwutilbin`, `-rbwchainbin`, `-rbwwalletdbin`, `-rbwallownetfs`,
`-rbwforcejournal`, `-rbwmaxfeerate`, `-rbwallowfs` and `-rbwcontrolfd`. All are registered hidden, so that `-help`
and `-help-debug` stay Core's texts until the help has its `-rbw` group (LA-002; §3.9), and all but `-rbwcontrolfd`
follow Core's precedence like any other option (LA-020). So do the 35 options `-rbwnode-<key>`, which are hidden as well
and come from the table of `crates/rbw-node-keys`. The others are not registered yet: on the command line they
are `Invalid parameter`, in a configuration file an unknown key (LA-022), and so is `-rbwnode-` before any other key of
the node. `-rbwallowfs` is a development escape hatch:
like `-rbwforcejournal` it is one wallet's worth of mistrust, and it undoes the Landlock rules of `06` §7 for every
wallet of the process.

- `-rbwnodebin`: the default is `rbitcoin-node` in the directory of the launcher's own executable as
  `/proc/self/exe` names it, with every link resolved: where the launcher is installed under a second name by
  a symbolic link (LA-012), the node is looked for beside the file, not beside the link. A relative value is
  taken against the current directory, as `-datadir` is. An empty or negated value is the init error
  `-rbwnodebin must be the path of the rbitcoin-node binary`.
- `-rbwedgebin`: found and read the same way, with the name `rbw-edge`, and `rbw-edge-conformance` in the
  conformance build (§8). An empty or negated value is `-rbwedgebin must be the path of the rbw-edge binary`.
- `-rbwutilbin`: found and read the same way, with the name `rbw-util`, which the conformance build uses too:
  there is one such binary. An empty or negated value is `-rbwutilbin must be the path of the rbw-util binary`.
- `-rbwchainbin`: the same, with the name `rbw-chain`.
- `-rbwwalletdbin`: the same, with the name `rbw-walletd`. It is looked at when wallets are enabled, and then a wrong
  value fails the start although no wallet is opened.
- `-rbwnoderpcport`: a port from 1 to 65535, in digits only. Anything else is Core's text for a bad port,
  `Invalid port specified in -rbwnoderpcport: '<value>'` (`core:src/common/messages.cpp:150`). A negated
  option is the option left out. The address is test-bound before the node starts (LA-072).

- **LA-028** Every launcher-only option MUST start with `-rbw` and none may equal a Core option name at the pin.
  None carries a secret value. *Verified by:* `probe:core-help-options`.

## 3. Every option `bitcoind` 32.1 registers

### 3.1 Dispositions and rules

| Disposition | Meaning |
|---|---|
| **mapped** | Translated to a node conf key with the same or a stated conversion |
| **emulated** | Core's behaviour is produced by the owner process (launcher, edge, walletd), not by a node key |
| **refused** | A value other than Core's default stops the start with an error |
| **accepted-no-effect** | Accepted; a value other than Core's default is logged once as a warning in `debug.log` (D9) |

The plan's fourth value, "warned", is **accepted-no-effect** here.

- **LA-040** The launcher MUST register every option `bitcoind` registers at the pin, with the same flags, and no
  other Core-named option. `-ipcbind` is not registered for `bitcoind` (`core:src/init.cpp:751-753`; `bitcoind` keeps the
  default `canListenIpc() == false`, `core:src/interfaces/init.h:49`), so it MUST fail as `Invalid parameter
  -ipcbind=...`. *Verified by:* `probe:core-help-options`, `test/functional/tool_bitcoin.py`.
- **LA-041** An option at Core's default value MUST NOT be refused. A refusal MUST happen before any child
  starts, as
  `Error: -<name>=<value> is not supported with rbitcoin-node: <reason>`, exit 1. `<value>` MUST be the
  option's value as Core's own getter for that option reads it out of the merged sources (§2.1), whatever
  spelling set it: for an option Core reads with `GetBoolArg`, `1` or `0` (a bare `-coinstatsindex` is
  `-coinstatsindex=1`, `-nodns` is `-dns=0`); for every other option the one value `GetArg` gives by the rules
  of §2.1 (of several values on the command line the last, of several in the configuration file the first), and
  `0` for a negation; for a `SENSITIVE` option always `****` (LA-027; no such option is refused today, and the
  generator of LA-045 rejects a table in which one would be). "At Core's default" MUST be judged
  with the same getter, so that `-par=0`, `-nopar` and no `-par` at all are one case, and with these three rules
  for what a getter cannot settle: an option whose default depends on the chain, the machine or the build, or is
  an amount the overlay gives no fixed default for (Appendix A), counts as changed whenever it is set at all; an
  amount with one (`default_amount`, so far `-incrementalrelayfee`) is read with `ParseMoney` (ported for Core's
  value check, LA-043) and is at the default however it is written, `0.000001` or `0.00000100`; a negated option that has no value by default
  (`-noloadblock`) counts as not set; but a mapping that is a function (LA-046) decides for itself whether its
  option is set, so that `-noconnect` is not `-connect` left out (D21). Only the first error is printed: of Core's own
  (LA-043) the one its start comes to first, whatever the order of the options on the command line or in §3, with
  those of Core's warnings that come before it; a refusal only when Core itself would stop at nothing, the first in
  the order Core registers the options. Each error of Core's carries its place in Core's start (`CoreStep`,
  `crates/rbw-launcher-core/src/order.rs`); what is left of the difference is in §3.9. *Verified by:*
  `probe:core-error-order`. The same `<value>` and the same test are used for the warning of an accepted-no-effect
  option and for a mapping. That warning line is ours, Core has none:
  `-<name>=<value> has no effect with rbitcoin-node`, logged as a warning, so that `debug.log` reads
  `[warning] -dbcache=100 has no effect with rbitcoin-node` (D9); the hidden GUI-only options get none (§3.8).
  *Verified by:* `differential`.
- **LA-042** Privacy and network options (`-proxy`, `-onion`, `-onlynet`, `-listen`, `-bind`, `-connect`,
  `-addnode`, `-dns`, `-i2psam`, `-torcontrol`, `-privatebroadcast`), `-prune` and `-zmqpub*` are mapped or
  refused; they are never accepted-no-effect (plan, "Managed vs sidecar"). The node's own test adapter ignores
  `-proxy`, `-prune`, `-listen`, `-listenonion`, `-discover`, `-dnsseed` and others
  (`rbitcoin:scripts/core-functional/bitcoind:162-242`); we MUST NOT. *Verified by:* `differential`,
  `test/functional/feature_proxy.py`.
- **LA-043** Where Core validates a value (an unknown `-onlynet` network, a bad `-proxy`, the `-maxmempool` floor,
  the `-prune` minimum, `-peerblockfilters` without an index), the launcher MUST apply Core's check and text
  before mapping. *Verified by:* `test/functional/feature_config_args.py`, `test/functional/feature_proxy.py`,
  `test/functional/feature_pruning.py`.
- **LA-044** Core's own warnings for hidden options (`-checkpoints`, `-limitancestorsize`,
  `-limitdescendantsize`, `core:src/init.cpp:958-964`) MUST be reproduced on stderr with Core's text. *Verified by:*
  `test/functional/feature_config_args.py`.
- **LA-045** The table below MUST be generated into code from one source file, and a unit test MUST compare
  that file's option set with `probe:core-help-options`. *Verified by:* `probe:core-help-options`.
- **LA-046** A mapped row whose conversion is a function (`conversion = "fn"` in `spec/07-options-overlay.toml`)
  MUST be decided by the function of its mapping id in `crates/rbw-launcher-core/src/mappings.rs`, called at
  every start whether the option is set or not, with the arguments after parameter interaction (LA-047) and the
  chain that was selected. A function makes, in this order: Core's check of the value, with Core's text
  (LA-043); the row's refusal (LA-041), whose reason says what the node lacks; then the node's conf lines, and
  what LA-057 has the node asked for.
  Options that act together are read together: `-bind`, `-listen`, `-port` and `-whitebind` give the node's
  listeners, `-proxy` and `-onion` its two proxies. Each node key is written by one function only, but for two
  that can be there more than once: `listen`, for `-bind` and `-listen`, and `seed_node`, for `-seednode` and
  `-signetseednode`. An address is taken as Core takes one that it may not look up, as an IP literal
  (`core:src/netbase.cpp:191-214`); where Core would look a name up, the row says what is done. The tables'
  "Mapping and notes" cells give each function's rule. *Verified by:* `differential`,
  `test/functional/feature_config_args.py`, `test/functional/feature_proxy.py`; and for what the lines then do at the
  node `probe:effect-onlynet`, `probe:effect-seednode`, `probe:effect-payment`, `probe:effect-blocksonly`,
  `probe:effect-persistmempool`, `probe:effect-rights`, `probe:effect-start`.
- **LA-047** Parameter interaction (LA-026) MUST be made where Core makes it, right after the version line is
  logged (`core:src/bitcoind.cpp:187-189`): every soft-set of §2.1 in Core's order, each that takes effect logged
  at info with Core's text, `parameter interaction: <cause> -> setting <option>=<value>`
  (`core:src/init.cpp:794-875`). The wallet's share is made and logged at the same point: for each `-wallet`
  under `-disablewallet` the line `Parameter interaction: -disablewallet -> ignoring -wallet=%s`, else with
  `-blocksonly` the soft-set `-walletbroadcast=0` and its line `Parameter interaction: -blocksonly=1 -> setting
  -walletbroadcast=0` (`core:src/wallet/init.cpp:85-100`). Core makes the wallet's share later, from
  `AppInitParameterInteraction` (`core:src/init.cpp:1159`); nothing before that line reads `-walletbroadcast`, so
  the values are Core's and only the place of those lines in `debug.log` differs (§3.9). The mappings, the
  node's conf file and what the edge and the wallet process are handed all see the options after these
  soft-sets. *Verified by:* `test/functional/feature_config_args.py`, `differential`.
- **LA-048** Core's warning for a P2P listener on a port peers will not connect to MUST be given with Core's text,
  as Core's other init warnings are (stderr and `debug.log`): `%s request to listen on port %u. This port is
  considered "bad" and thus it is unlikely that any peer will connect to it. See doc/p2p-bad-ports.md for details
  and a full list.` It is given for each plain `-bind` on such a port, not for an `=onion` one or a
  `-whitebind` (`core:src/init.cpp:2216-2234`), and for `-port` when it is set and neither `-bind` nor
  `-whitebind` is given (`:2258-2269`). The ports are the 85 of `IsBadPort` (`core:src/netbase.cpp:866-958`).
  *Verified by:* `differential`.
- **LA-049** The form of every `-testactivationheight` and `-vbparams` value MUST be checked on every chain where
  the chain is selected, before the lock is taken, with Core's texts, as Core checks them when it builds the
  chain's parameters (`HandleDeploymentArgs`, `core:src/chainparams.cpp:26-87`, called for
  every chain at `:91`, `:96`, `:115`, `:123`; from `core:src/common/init.cpp:43`, its error printed at
  `:116-117`): `Invalid format (%s) for -testactivationheight=name@height.`, `Invalid height value (%s) for
  -testactivationheight=name@height.`, `Invalid name (%s) for -testactivationheight=name@height.` (the names
  `segwit`, `bip34`, `dersig`, `cltv`, `csv`), `Version bits parameters malformed, expecting
  deployment:start:end[:min_activation_height]`, `Invalid nStartTime (%s)`, `Invalid nTimeout (%s)`, `Invalid
  min_activation_height (%s)` and `Invalid deployment (%s)` (the one deployment is `testdummy`,
  `core:src/deploymentinfo.cpp:11-16`). A well-formed value then meets its row (§3.5). *Verified by:*
  `test/functional/feature_config_args.py`, `differential`.
- **LA-050** The launcher MUST count the open files the options need as Core does, right after the check of
  `-rpcmaxconnections`, and raise its own limit to that number where the machine lets it, before it starts a child:
  its children inherit the limit (`core:src/init.cpp:1090-1136`, `core:src/util/fs_helpers.cpp:159-190`). The number
  is 151 for Core itself, 8 for `-addnode`, one for each `-bind` and `-whitebind` (at least one), one for each
  `-rpcbind` (at least two) and `-rpcmaxconnections` unless `-server=0`, `-maxconnections`, and 64 with
  `-privatebroadcast=1`. Where the limit stays lower it MUST do what Core does, with Core's texts: end the start with
  `Not enough file descriptors available. %d available, %d required.` when not even the number without the peers is
  there, or with `Not enough file descriptors available. Try reducing -rpcmaxconnections or using the default value of
  %d` when more RPC clients than usual were asked for; otherwise warn `Reducing -maxconnections from %d to %d, because
  of system limitations.`, and give the node the lower number. A number beyond the type is `Too many file descriptors
  requested. Try lower values for -rpcmaxconnections or -maxconnections, or fewer settings of -rpcbind, -bind and
  -whitebind`. `probe:core-open-files`. *Verified by:* `differential`.
- **LA-051** A peer that the I2P router or Tor brings MUST NOT come in at a listener that somebody asked for with
  another purpose: at a `-whitebind` it would get that one's permissions, and with a `-bind` on another address it finds
  nobody. In Core such peers get no permissions, and come in at the onion target or over Core's own connections to the
  router (`core:src/net.cpp:1795-1799`, `:3300-3316`). The node has them brought to 127.0.0.1, at the port of its
  first plain `listen` line: those of I2P always, those of Tor where no listener is marked `=onion` (§4.1). So there
  the launcher MUST give the node a listener of its own, before all others: `listen=127.0.0.1:0`, on loopback at a port
  that the kernel picks, without permissions and outside LA-072's test. A line in `debug.log` says that it is there
  and why: `The node also listens on 127.0.0.1, at a port that the system picks, <reason>.`
  The node goes by its first plain listener in other things too, so there are three more cases. A `-whitebind` that
  takes v1 connections does not count as one, and a node that has nothing beside those and the `=onion` one is Tor's
  alone. One that has nothing beside the `=onion` one announces no IP address of `-externalip`. And where the first
  one is on an address of CJDNS, the node announces that address, also where Core does not (`-externalip` row).
  On the node's `master`, commit `6dff665d6`, the peers of I2P come over the node's own connections to the router, and
  an onion service has a listener of its own (`11` U34): with a release of that the first case goes.
  *Verified by:* `probe:effect-i2p`, `probe:effect-tor`, the tests of `rbw-launcher-core`, `differential`.
- **LA-052** With `-connect` the node MUST connect to the peers that it names and to nobody else, as Core does
  (`core:src/init.cpp:2328-2338`, `core:src/net.cpp:2615-2644`). The node does, once it has caught up with the chain.
  Until then it also dials the addresses in its address book, the file `peers` of its data directory
  (`rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:297-312`; `rbitcoin:crates/rbitcoin-node/src/run.rs:993-1012`,
  `:2742-2754`), and it has to catch up at its first start and whenever its chain is older than a day. So before a
  start with `-connect` the launcher MUST rename that file to `peers.before-connect`, a name that the node never
  reads, and before the next start without `-connect` it MUST rename it back. The book that is kept is the one from
  before the first start with `-connect`: what the node writes to `peers` in between, the peers of `-connect` and what
  they told it, is deleted at the next start. This is the last step before the node starts, taken only when there is
  something to do, and under the node's own lock, `.lock` in the same directory. When another process has that, the
  start ends with the node's own text, `Cannot obtain a lock on directory <directory>. rbitcoin is probably already
  running.` (`rbitcoin:crates/rbitcoin-node/src/lock.rs:27-32`). A file that cannot be moved ends it too, with `Unable
  to set aside the address book of rbitcoin-node '<path>': <reason>` (or `put back`, or `remove`): the node MUST NOT
  start with a book that the options rule out. A line in `debug.log` says what was done.
  Two things stay different. An address that a peer of `-connect` sends unasked while the node catches up is dialled
  too (`11` U41). And in such a run `getnodeaddresses` and `getaddrmaninfo` know only those few addresses, where Core
  still has its whole book. *Verified by:* `probe:effect-connect`, the tests of `rbw-launcher-core`, the launcher's
  spawn tests.
- **LA-053** With an explicit `-listenonion=1` the launcher MUST see, before it starts the node, whether Tor lets the
  node in. The node ends its start when Tor does not, and it looks for Tor's cookie at one fixed place unless it is
  told another (§4.1). Core asks Tor where the cookie is, starts without Tor, and tries again as long as it runs
  (`core:src/torcontrol.cpp:626-696`, `:710-725`). The launcher sends `PROTOCOLINFO 1` to the address of
  `-torcontrol`, and goes by the answer in Core's order:
  - with `-torpassword`, it signs in with that as the node will, and leaves;
  - else, if Tor asks for no sign-in (`NULL`), it writes `tor_control_password=none`: the node always gives Tor
    something, and Tor then takes anything;
  - else, with `SAFECOOKIE`, it writes the path that Tor names as `tor_control_cookie`, if that is a file of 32 bytes
    that the launcher, and so the node, can open.
  Where this fails, the launcher MUST start the node without `listen_onion`, `tor_control`, `tor_control_password` and
  the onion services of LA-058,
  and print the warning `There is no onion service in this run, although -listenonion=1 asks for one: <reason>. The node
  asks Tor only when it starts, so once this is put right a new start is needed.` Core writes such things to its log
  alone, but there it goes on trying (`11` U28). A cookie that is not this Tor's the launcher cannot tell: then the node
  ends its start with a line of its own, which is relayed (LA-066). What the launcher may ask, and how long it waits:
  `06` SE-075. *Verified by:* `probe:effect-tor`, the tests of `rbw-launcher-core`, the launcher's spawn tests.
- **LA-054** The node gives every SOCKS proxy a user name and a password that it makes up, and goes no further with one
  that does not take them (`rbitcoin:crates/rbitcoin-net/src/socks.rs:183-209`, `:335-348`). Core also offers to go
  without, and offers nothing else with `-proxyrandomize=0` (`core:src/netbase.cpp:402-411`, `:445-446`, `:817-827`;
  `11` U44). So before the node starts the launcher MUST greet each proxy that it writes into the node's conf as the
  node does, and print a warning for one that refuses: `The proxy <address> does not take a user name and a password.
  The node always gives a proxy both, made up by itself, and cannot do without as Bitcoin Core can, so it connects to
  nobody through this one. Tor's SOCKS port takes them.` The start goes on. A proxy that gives no answer in time is
  passed over without a word: it may be there later, and the node asks it anew for every connection. The limits are
  those of LA-053. The proxy of Core's test framework hands its test a greeting without a request as an error
  (`core:test/functional/test_framework/socks5.py:228-231`); no script that is run here has one. *Verified by:*
  `probe:effect-proxy`, the tests of `rbw-launcher-core`, the launcher's spawn tests.
- **LA-055** What `-blocksdir` and `-prune` do to the node's files lasts. Once a part of them is in the second
  directory, the node notes that in `store/seqsigwit.reloc` and starts only with `datadir_cold`; once it has run with
  `prune_seqsigwit` it notes that in `store/seqsigwit.prune` and starts only with that
  (`rbitcoin:crates/rbitcoin-store/src/store.rs:207-242`, `rbitcoin:crates/rbitcoin-node/src/run.rs:2595-2599`). It
  moves no file (`rbitcoin:docs/operator/operations.md:384-400`), and names one mistake at a time, in the words of its
  own settings. So before it starts the node, the launcher MUST look which files are in `<net datadir>/rbitcoin/store`
  and in the second directory, and end the start with an init error that says what helps, in the words of Core's
  options, when they do not fit them:
  - without `-prune` after a start with it. Core's own text sends the user to `-reindex`
    (`core:src/node/chainstate.cpp:55-59`), which rebuilds nothing here. Where a GUI has started the launcher and the
    command line has no `-prune`, the launcher MUST turn the setting `prune` on instead and say so in `debug.log`: a
    reset (LA-185) or the first window can have turned it off, Bitcoin-Qt offers to rebuild then, and this start would
    fail each time;
  - without `-blocksdir` after a start with it, unless the files were moved back and the note was removed;
  - with `-blocksdir`, while files that belong in the second directory are in the first, or in both, or in neither.

  It MUST also refuse a second directory that may be another data directory's: one that has files while the data
  directory has no chain, and one that is not that of the last start, which `rbw-node.conf` still names, while that one
  is complete too. The node does not say so (`11` U48). With a chain of its own it takes such files and cuts them down
  to what its data directory names (`rbitcoin:crates/rbitcoin-store/src/tx_table/mod.rs:1094-1102`), and the node that
  they belong to never starts again. Without one it removes them, or ends with `store meta missing`
  (`rbitcoin:crates/rbitcoin-store/src/store.rs:669-681`). The launcher itself changes nothing. *Verified by:*
  `probe:node-second-directory`, `probe:node-prune-toggle`, `probe:effect-blocksdir`, `probe:effect-prune`, the tests
  of `rbw-launcher-core`, the launcher's spawn tests.
- **LA-056** Core looks at the free space when it starts, every five minutes while it runs, and before it writes blocks
  or its chain state (`core:src/init.cpp:1538-1548`, `:2034-2060`; `core:src/flatfile.cpp:70`;
  `core:src/validation.cpp:2775`), and ends in good order when there is too little. The node never looks (`11` U47). So
  the launcher MUST, at the disks of its own data directory, of the node's and of the blocks directory:
  - before the node starts, less than 50 MiB are Core's error `Error: Disk space is low for "<directory>"`;
  - on the main chain, as long as the data directory has no chain, a disk that cannot take what will be in a directory
    gets Core's warning, `Disk space for "<directory>" may not accommodate the block files. Approximately <n> GB of data
    will be stored in this directory.`, with the node's sizes: 762 GiB, or 210 GiB and 552 GiB with `-blocksdir`; with
    `-prune` 255 GiB, or 210 GiB and 45 GiB. The node's documents have them (`-blocksdir` row), for the main chain
    alone. They are looked up again with each release of the node that is taken in;
  - while the node runs, every ten seconds, less than 100 MiB end the run as Core's look every five minutes does: the
    line `Shutting down due to lack of disk space!` in `debug.log`, and one that names the directory, then the shutdown
    of LA-010 with exit status 0. The node writes faster than that during its first download, so it may be there first:
    then its end is that of LA-068, with the init error `Disk space is low for "<directory>"` before it.

  *Verified by:* the tests of `rbw-launcher-core`, the launcher's spawn tests.
- **LA-057** What an option says and the node's conf file has no key for, or only one for a part of it, the node MUST
  be asked for by RPC as soon as it answers. The edge makes these calls, since it is the one that learns when the node
  serves (LA-067); the launcher puts them into the edge's configuration (`06` §3.1). There are two:
  - `setmocktime <n>`, for `-mocktime=<n>` on regtest. The key `mock_time` sets the clock of the node's chain alone, and
    this call also those of its mempool and of its peers (`rbitcoin:crates/rbitcoin-node/src/run.rs:730-732`,
    `rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:557-573`); Core has one clock for all of them. The edge MUST make
    it before it reports the node, so that no client's call and no wallet's comes first, and the launcher MUST open the
    wallets of the startup only after that report: one that is opened gives the node its transactions. An error of the
    node's ends the start with `rbitcoin-node does not take the time of -mocktime=<n>: <the node's message>`.
    On the node's `master`, commit `942d3b9fa`, the key sets all three clocks, on every chain: with a release of that
    the call goes, and so does the warning on the other chains (`-mocktime` row).
  - `addnode <peer> add`, for each `-addnode`, in their order and right after the report. Nobody waits for these, since
    the node looks a name up before it answers. For a peer that it does not take there is a line in `debug.log`, a
    warning `rbw-edge: the node did not take -addnode=<peer>: <the node's message>`, and the next one follows.

  Each call is made once in a run, and not again when the node answers again after a pause: a client may have set
  another time by then, or taken a peer away. The node's RPC opens before it catches up with the chain (§4.1), so
  what these options say holds from then on, and not yet while the node opens its store. It is otherwise with
  `-rbwnode-sh_index` once that index is made: the RPC then opens when the node has caught up or has found nobody to
  catch up with (`rbitcoin:crates/rbitcoin-node/src/run.rs:2651-2658`, `:3580-3593`), and until then every client is
  told that it is starting (`01` TR-070). *Verified by:* `probe:node-named-peer`, `probe:node-mock-time`,
  `probe:effect-addnode`, `probe:effect-mocktime`, the tests of `rbw-launcher-core` and of `rbw-edge`, the
  launcher's spawn tests.

- **LA-058** The options `-rbwnode-<key>` (D4; the keys and their limits: `08` §4.2) are read by Core's precedence, and
  the listeners among them (`electrum_listen`, `esplora_listen`, `sv2_tp_listen`) are network only, as `-bind` is. A
  listener without an address is at the node's usual one; a negated option leaves the node to its default; a relative
  path is one in the net data directory. A value that does not fit is an init error before the node is started,
  `Invalid value for -rbwnode-<key>=<value>: it <what is wrong>`, without the value for `sv2_tp_authority_sec_file`.

  A window keeps such settings in `settings.json` (LA-184), and a start that fails on one leaves no window to put it
  right in. So where the node would end its start for the sake of what stands beside a setting, the launcher MUST leave
  that setting out of the run, with a warning `-rbwnode-<key> is left out of this run: <reason>.`:
  - `electrum_onion`, `esplora_onion`, `electrum_i2p`, `esplora_i2p` without their listener, or with one that is not
    at 127.0.0.1 or 0.0.0.0 with a port; the two of I2P also without `-i2psam`, or with a router on another machine,
    which cannot reach this one's 127.0.0.1 (`rbitcoin:crates/rbitcoin-node/src/config.rs:1209-1290`);
  - `sv2_tp_listen` without `sv2_tp_authority_sec_file`, or with one that cannot be read or does not look like a key.
    The launcher reads at most 1 KiB of that file and shows nothing of it. The file without the listener is not written
    into the conf file at all: the node would read it for nothing, and end if it could not;
  - `electrum_listen` and `esplora_listen` at the port of a `-whitebind` that has `v1`;
  - `sp_tweaks` and `-prune` together, set in a window, on a chain that was not made with both. The node makes that
    index of what `-prune` deletes, and starts with both only if the index reaches far enough
    (`rbitcoin:crates/rbitcoin-node/src/run.rs:2601-2645`). Pruning is for good and an index is not, so `-prune` is
    what waits, unless it came from elsewhere or has already pruned. Where no window set either, the node decides,
    and its words are passed on (LA-066).

  A `*_onion` asks for Tor's control port as `-listenonion=1` does: LA-053 holds for it, and its warning names what
  asked. Two settings that name a file could cost the user one. The node deletes whatever is at the path of an
  `esplora_listen` before it makes its socket there (`rbitcoin:crates/rbitcoin-esplora/src/server.rs:2193-2201`), and it
  adds its lines to whatever is at the path of `api_log` (`rbitcoin:crates/rbitcoin-log/src/api_log.rs:20-44`). The
  launcher MUST NOT start the node with the one where something other than a socket is, nor with the other where a file
  is that does not begin as such a log. That is an init error, `Cannot use -rbwnode-<key>: <path> <what is there>`, and
  for a setting of a window the warning above.

  The node does not start with `sh_index` after it was stopped while it wrote that index, because the index may then be
  wrong and not show it, until `RBITCOIN_SH_FORCE_REBUILD=1` tells it to make the index anew
  (`rbitcoin:crates/rbitcoin-query/src/sh_degraded.rs:541-562`). A loss of power is enough for that, and nobody but the
  launcher fills the node's environment (LA-062). So the launcher MUST look for the node's mark
  (`store/scripthash.dirty`, without `store/scripthash.degraded`) and in that start alone set the variable, with a
  warning that this can take hours. Nothing is lost by it: the index is made of the chain. *Verified by:*
  `probe:node-conf-keys`, `probe:node-torn-index`, `probe:node-pruned-index`, the unit tests of `rbw-node-keys` and of
  `rbw-launcher-core` (`node_options.rs`), the launcher's spawn tests.

Defaults: constants and their locations are in Appendix A. "chain" means a per-chain value.

### 3.2 General options (`OptionsCategory::OPTIONS`)

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-help`, `-h`, `-?` | | launcher | emulated | LA-002 | `core:src/common/args.cpp:819-820` |
| `-help-debug` | | launcher | emulated | LA-002 | 480 |
| `-version` | | launcher | emulated | LA-002 | 501 |
| `-alertnotify=<cmd>` | unset | launcher | emulated | §7; source: new strings in the node's `warnings` | 503 |
| `-assumevalid=<hex>` | chain | node | mapped / refused | Core's check first: an optional `0x` and at most 64 hex digits, else `Invalid assumevalid block hash specified (%s), must be up to 64 hex digits (or 0 to disable)` (`core:src/node/chainstatemanager_args.cpp:40-46`). All zeros (`0`, `0x00`) → `milestone=0`, which turns the node's skipping of script checks off (`rbitcoin:crates/rbitcoin-node/src/config.rs:2015-2020`). Core's own default for the chain is never refused, and nothing is written for it, as when the option is not given. On mainnet and testnet3 the node has the same block built in (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:627-640`, `:669-686`; `core:src/kernel/chainparams.cpp:142`, `:272`), which another release of it need not have (`probe:node-default-milestone`). On testnet4 and the public signet, where Core has one too (`core:src/kernel/chainparams.cpp:379`, `:476`), the node has none and checks the scripts of every block (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:651-667`): a line in the log while the option is not given (D12), a warning when Core's default is, `the node checks the scripts of every block on this chain`. Any other hash refused, `the node's milestone is a block height, not a block hash; only 0, which turns the skipping of script checks off, and Bitcoin Core's default for the chain can be given` (`rbitcoin:crates/rbitcoin-node/src/config.rs:787-801`) | 505 |
| `-blocksdir=<dir>` | `<datadir>` | node | mapped | `datadir_cold=<dir>/<net>/blocks/rbitcoin`: a directory of the node's own in Core's blocks directory, whose path is made as Core makes it (§6.1; `rbitcoin:crates/rbitcoin-node/src/config.rs:1484-1490`). The node keeps no block files. There are those of its files that only grow: the signatures, the inputs and the fees of all transactions, and its block filters (`rbitcoin:docs/operator/operations.md:355-371`). On the main chain that is some 550 of 762 GiB, and some 210 GiB stay in the data directory (`rbitcoin:docs/operator/mainnet.md:17-21`, `rbitcoin:SCHEMA.md:939-958`), where Core leaves its chain state alone; a warning says so. The data directory itself as `<dir>` is what is used without the option. Core's check comes first, `Specified blocks directory "%s" does not exist.` (`core:src/init.cpp:998-1000`), and the lock on the blocks directory is taken as ever (D20), so that no two servers use one second directory at once. A later start without the option, or with another directory: LA-055. Was `refused` until 2026-12-23 | 506 |
| `-blocksxor` | 1 | node | accepted-no-effect | no `blk*.dat` | 507 |
| `-fastprune` (debug) | 0 | node | refused | `the node keeps no block files whose size could be reduced`: it stores no `blk*.dat` (`-blocksxor`) and has no conf key for it (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`) | 514 |
| `-blocknotify=<cmd>` | unset | launcher | emulated | §7 | 516 |
| `-blockreconstructionextratxn=<n>` | 100 | node | accepted-no-effect | | 518 |
| `-blocksonly` | 0 | node | refused | `the node asks its peers for transactions all the same, and turns each one that then sends some away for a day`. The node has a key for it, `blocks_only` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1941`), but what it does with it is not what Core does (`11` U30): it would lose one peer after another, and with `-connect` its only one. Conformance: `blocks_only`, after the §2.1 soft-sets | 519 |
| `-coinstatsindex` | 0 | node | refused | no UTXO set (`00-overview.md` N6) | 520 |
| `-conf=<file>` | `bitcoin.conf` | launcher | emulated | §2 | 521 |
| `-datadir=<dir>` | §6 | launcher | emulated | default differs (D15) | 522 |
| `-dbbatchsize` (debug) | 32 MiB | node | accepted-no-effect | | 523 |
| `-dbcache=<n>` | 450 MiB, 1024 MiB with >= 4 GiB RAM | node | accepted-no-effect | | 524 |
| `-includeconf=<file>` | | launcher | emulated | §2 | 525 |
| `-allowignoredconf` | 0 | launcher | emulated | §2 | 526 |
| `-loadblock=<file>` | | node | refused | `the node cannot import blocks from a file; it takes blocks from its peers only`: no conf key and no import path (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`) | 527 |
| `-maxmempool=<n>` | 300 (5 with `-blocksonly`) | node | mapped | `mempool_size_mb = n` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2037-2047`), no line at 300. The node's budget is n x 1,000,000 weight units and `getmempoolinfo.maxmempool` reports weight / 4 (`rbitcoin:docs/rpc.md:177`), so the reported number is a quarter of Core's. Conformance uses `4 x n` as the node's adapter does (`rbitcoin:scripts/core-functional/bitcoind:288-303`). Core's floor first: below 40 times `-limitclustersize` (negative included) is `-maxmempool must be at least %d MB` (`core:src/txmempool.cpp:166-173`, `core:src/node/mempool_args.cpp:47-53`), for the default of 300 as for a given number. Refused: `0`, `the node's mempool cannot be turned off: its mempool_size_mb is at least 1`; a number whose bytes overflow, `the number is out of range` | 528 |
| `-mempoolexpiry=<n>` | 336 | node | mapped | `mempool_expiry` (minimum 1, `rbitcoin:crates/rbitcoin-node/src/config.rs:1953`) | 529 |
| `-minimumchainwork=<hex>` (debug) | chain | node | mapped | `min_chain_work`, the hex digits without `0x`, an empty value as `0` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2011-2014`, `:2246-2264`). Core's check first: `Invalid minimum work specified (%s), must be up to 64 hex digits` (`core:src/node/chainstatemanager_args.cpp:32-38`). Not given: the node has Core's defaults built in but for the public signet (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:688-704`), so there Core's is written, `min_chain_work=1090e9dc1520` (`core:src/kernel/chainparams.cpp:475`) | 530 |
| `-par=<n>` | 0 (auto, up to 15) | node | accepted-no-effect | | 531 |
| `-prevoutfetchthreads=<n>` | 8 (up to 16) | node | accepted-no-effect | | 533 |
| `-persistmempool` | 1 | node | mapped | `persist_mempool` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1909`); what `0` does on the node: `probe:node-persist-mempool-0`. Warned: the node starts with an empty mempool, as Core does, but saves it all the same, so that a later start without the option loads what this run leaves, and not what the run before it left (`11` U31) | 534 |
| `-persistmempoolv1` | 0 | node | accepted-no-effect | no `mempool.dat` | 535 |
| `-pid=<file>` | `bitcoind.pid` | launcher | emulated | LA-005 | 540 |
| `-prune=<n>` | 0 | node | mapped / refused | Core's checks first, in Core's order: with `-txindex`, `-txospenderindex` or `-reindex-chainstate` on, `Prune mode is incompatible with -txindex.` and its two siblings (`core:src/init.cpp:1031-1039`); a negative number `Prune cannot be configured with a negative value.`; 2-549 `Prune configured below the minimum of 550 MiB.  Please use a higher number.` (`core:src/node/blockmanager_args.cpp:23-35`). `1` refused, `the node has no manual pruning: it has no pruneblockchain`. >= 550 → `prune_seqsigwit=1` with a warning (D11): the target size has no effect. The node drops the signatures of the blocks before its last 288 and nothing else, so on the main chain some 255 of 762 GiB stay, where Core comes down to the target and its chain state. A wallet that has to read older blocks cannot follow such a node (`04` CS-031). A later start without the option: LA-055 (`probe:node-prune-toggle`) | 541 |
| `-reindex` | 0 | node | warned | accepted and logged as a warning: the node has no reindex and rebuilds nothing, and the wallet's state is untouched. Core also undoes `-prune` with it; here a data directory that was used with `-prune` stays pruned (LA-055), which the warning says. Was `refused` until 2026-11-30; Core's `wallet_basic.py` restarts every node with it (`09` §4) | 544 |
| `-reindex-chainstate` | 0 | node | refused | `the node keeps no chain state that could be rebuilt from block files`: no UTXO set and no block files (`00-overview.md` N6); `-reindex` itself is accepted-no-effect | 545 |
| `-settings=<file>` | `settings.json` | launcher | emulated | §2 | 546 |
| `-startupnotify=<cmd>` | unset | launcher | emulated | §7 | 548 |
| `-shutdownnotify=<cmd>` | unset | launcher | emulated | §7, LA-010 | 549 |
| `-txindex` | 0 | node | accepted-no-effect | the node answers `getrawtransaction` by txid with no flag and reports `txindex` in `getindexinfo` (plan, "Tx"; `rbitcoin:docs/rpc.md:179`, `:199`): it does what `1` asks already. The launcher tells `rbw-util` what was asked for: without `1`, `gettxoutproof` finds no transaction whose outputs are all spent, as Core does not. `1`, and Core's default left alone, get no warning; an explicit `0` gets LA-041's warning (overlay `node_does = true`). That the default `0` is not honoured is logged at start (D12). With `-prune`, `1` is still Core's error (`-prune` row) | 551 |
| `-txospenderindex` | 0 | node | refused | the node does not name the transaction that spent a confirmed output: `gettxspendingprevout` has no `spendingtxid` for a spend in a block (`probe:node-txospender-confirmed`) | 552 |
| `-blockfilterindex=<type>` | 0 | node | mapped | `1`, an empty value or `basic` → `block_filter_index=1` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1645`); another type is Core's error `Unknown -blockfilterindex value %s.` (`core:src/init.cpp:1000-1013`). The node then serves the filters to its peers too (BIP 157) once the index has reached the tip (`rbitcoin:crates/rbitcoin-node/src/run.rs:1252-1277`), which Core does only with `-peerblockfilters=1`: without it a warning says so | 553 |
| `-daemon` | 0 | launcher | emulated | LA-003 | 756 |
| `-daemonwait` | 0 | launcher | emulated | LA-003 | 757 |

### 3.3 Connection options

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-addnode=<ip>` (network only) | | node | mapped / refused | no key of the node's: `connect` is for the only peers (`rbitcoin:crates/rbitcoin-node/src/run.rs:1884-1890`, `:3870-3873`). Each is named to the node as soon as that answers, with `addnode <peer> add` (LA-057), and the node keeps a connection to it beside its others, also beside those of `-connect`, as Core does (`rbitcoin:crates/rbitcoin-net/src/peers.rs:4192-4210`, `:4616-4646`; `core:src/net.cpp:3068-3103`). It gets the text of the option, because `addnode <peer> remove` has to give the same again, in both programs (`rbitcoin:crates/rbitcoin-net/src/peers.rs:4211-4219`; `core:src/net.cpp:3862-3872`); only what it would read otherwise than Core is put into its form: brackets around what is no IPv6 address, and an IPv4 address that is written as one of IPv6. An empty value is left out with Core's line, `Ignoring empty -addnode value` (`core:src/init.cpp:2196-2204`). Refused, a value that the node cannot use, as in the `-connect` row. Warned: an onion address without a proxy, and one of I2P without `-i2psam`, as there. `-onlynet` is not about these peers, in either program (`core:src/init.cpp:594`; in the node only the address book goes by it, `rbitcoin:crates/rbitcoin-net/src/seeds.rs:534-549`). When the node connects to them, and to how many: §3.9. Was `refused` until 2026-12-23 | 558 |
| `-asmap=<file>` | unset | node | mapped / refused | a path → `asmap`, made absolute against the net datadir as Core does (`core:src/init.cpp:1662-1667`; `rbitcoin:crates/rbitcoin-node/src/config.rs:2060-2065`). Core's checks of the file are made here, because the node only warns about one it cannot use and goes on without (`rbitcoin:crates/rbitcoin-node/src/run.rs:3652-3691`): `Could not find asmap file %s`, the path quoted, when it does not exist, and `Could not parse asmap file %s` when it holds no map that Core's own check passes (`core:src/init.cpp:1669-1681`; `core:src/util/asmap.cpp:237-341`). What is not a regular file, or is larger than 64 MiB, holds none here; the map that Core brings has 1.6 MB. `-noasmap` is nothing; `-asmap=0` is a file named `0`, as in Core. The bare form, `-asmap` or `-asmap=1` (Core's embedded map), refused: `the node has no embedded asmap; give the path of an asmap file` | 559 |
| `-bantime=<n>` | 86400 | node | accepted-no-effect | the node has no manual bans (plan, "Absent") | 566 |
| `-bind=<addr>[:<port>][=onion]` (network only) | `::` and `0.0.0.0` on `-port` | node | mapped | each → `listen=<ip>:<port>`, `=onion` kept (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1524`); without a port it takes `-port`, or `-port` + 1 with `=onion`. A listener of the launcher's own can come before them (LA-051), and none is opened where `-maxconnections` leaves no inbound slot (`-listen` row). The node takes v2 connections only there (BIP 324), where every listener of Core's takes v1 too (`core:src/net.cpp:1854-1857`; `11` U25). What a `[::]` takes: LA-072. Core's checks: with `-listen=0`, `Cannot set -bind or -whitebind together with -listen=0` (`core:src/init.cpp:1046-1050`); `Invalid port specified in -bind: '%s'` (`:1306`); an address that is not an IP literal, a name included, or a suffix other than `=onion` is `Cannot resolve -bind address: '%s'` (`:2225-2249`, no lookup there either); an address bound twice, Core's default onion target `127.0.0.1:<port + 1>` counted when there is no `-bind`, is `Duplicate binding configuration for address %s. Please check your -bind, -bind=...=onion and -whitebind settings.` (`:1343-1368`, reported by the `-listen` row); a bad port warns (LA-048). Refused: port `0`, `the node needs a port other than 0`; a second `=onion` bind, or one on `0.0.0.0` or `::`, `the node takes one =onion listener, on a specific address` (`rbitcoin:crates/rbitcoin-node/src/config.rs:848-864`) | 567 |
| `-cjdnsreachable` | 0 | node | mapped | `cjdns_reachable`. The node connects to CJDNS addresses directly, also when it has a proxy (`-proxy` row). Core looks only whether the option is given, so there CJDNS is on with `0` as well (`core:src/init.cpp:1615-1622`); here it is off | 568 |
| `-connect=<ip>` (network only) | | node | mapped / refused | each → `connect`, for the only peers, as in Core (`rbitcoin:crates/rbitcoin-node/src/run.rs:3864-3873`); the node's address book is out of its way then (LA-052). An address goes with its port: the chain's default port when it has none, 0 for one of I2P (`core:src/net.cpp:3509-3517`), since the node takes an address without a port for the name of a host (`rbitcoin:crates/rbitcoin-node/src/config.rs:2274-2299`). A `0` beside other values names nobody, in Core too (`core:src/net.cpp:418-423`). Refused: `-noconnect`, or nothing but `connect=0` (Core's "connect to nobody", `core:src/init.cpp:2330-2338`), `the node cannot be told to connect to nobody: it has no such switch and would still dial the peers of its peers file` (§4.1, D21). Refused, a value that the node cannot use: `it is neither an address nor a host name`; `the node needs a port other than 0`; for `0.0.0.0` and the like, `the address is not one a connection can be made to`; `it is not a complete onion or I2P address`; and without `-cjdnsreachable=1`, `the node takes an address of fc00::/8 for one of CJDNS, and connects to it only with -cjdnsreachable=1` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1160-1170`). Refused when it is all that `-connect` names, and else a warning: a peer that the node cannot connect to, or not while it catches up with the chain, where it would wait without end (§4.1; `11` U43). That is an onion address without a proxy, `the node reaches onion addresses only through -proxy or -onion`; one of I2P without `-i2psam`, `the node reaches I2P addresses only with -i2psam`; a name behind `-proxy`, `behind -proxy the node connects to a peer by its name only once it has caught up with the chain, and for that it needs another peer; give the peer's address`; and a network that `-onlynet` leaves out, which Core connects to all the same (`core:doc/tor.md:84-88`), `-onlynet leaves out the network of this peer, and the node, unlike Bitcoin Core, then does not connect to it to catch up with the chain`. How the node looks up a name, and peers that speak only the old transport: §3.9. Conformance: §8 | 569 |
| `-discover` | 1 when listening without `-externalip`, `-proxy` | node | mapped | `0` → `no_discover=1`, but not beside an `-externalip` while the node listens and has an inbound slot. With the key the node announces no address of `external_ip` and none it listens on (`rbitcoin:crates/rbitcoin-net/src/peers.rs:2777-2786`, `:2998-3018`); Core announces an address the user has named whatever `-discover` says (`core:src/net.cpp:285`). The addresses of its own onion service and I2P session the node announces with the key too (`:2809-2811`, `:2832-2835`), as Core does. One exception: an onion `-externalip` while the node may dial IPv4 or IPv6 peers through `-proxy`. The node takes such a peer for one of Tor's and would tell it that address (`:927-932`, `:1051-1074`), which Core keeps from every peer of another network (`core:src/net.cpp:176-182`). There the key is written, also with an explicit `-discover=1`, and a warning says that no address is announced, and that this one is, to onion peers only, with `-onlynet=onion`. `1`: the addresses that Core is bound to are `external_ip` (`-externalip` row), and what Core learns from its peers is `discover_from_peers=1`: the node tells each IPv4 or IPv6 peer that it dialled the address which that peer reported, at the port of its first listener, while none is named (`rbitcoin:crates/rbitcoin-node/src/run.rs:3988-3994`; `rbitcoin:crates/rbitcoin-net/src/peers.rs:3020-3034`, `:3970-3971`). The key is written where that is right: the first listener is one that the options ask for, not on loopback, at the port that Core would announce (`-externalip` row), the node dials nobody of these networks through `-proxy`, and `-onlynet` leaves one of the two. Elsewhere, if others can connect, a line in `debug.log` says that `-discover=1` does not hold in full (D12, §3.9) | 570 |
| `-dns` | 1 | node | refused | `0`: without a proxy the node looks up the names that `-connect`, `-addnode` and the `addnode` RPC give it (`rbitcoin:crates/rbitcoin-node/src/run.rs:1032-1038`; `rbitcoin:crates/rbitcoin-net/src/peers.rs:4411-4425`), and has no switch for that. The names of the DNS seeds Core looks up with `-dns=0` too (`core:src/net.cpp:2422`) | 571 |
| `-dnsseed` | 1 (0 with `-connect` or `-maxconnections=0`) | node | mapped | `0` → `no_seeds=1` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2134`), the node's one switch for its DNS seeds and its fixed ones (`rbitcoin:crates/rbitcoin-node/src/run.rs:2097-2102`), with a warning that the fixed ones are off too, unless `-fixedseeds=0` or `-connect` is given. Where `-onlynet` leaves neither `ipv4` nor `ipv6`, and `0` holds by itself (`core:src/init.cpp:865-874`), the key is written for `-fixedseeds=0` or `-connect` alone: the node asks no DNS seed there and has its first peers from the fixed ones (`rbitcoin:crates/rbitcoin-node/src/run.rs:2091-2095`, `:2104-2109`), as Core has (`core:src/net.cpp:2705-2729`). `1` beside `-connect` and `-proxy` gets Core's line `-dnsseed is ignored when -connect is used and -proxy is specified` (`core:src/init.cpp:2343-2345`). On the public signet `-signetseednode` writes the key too, because Core then asks none of its own DNS seeds; the fixed ones, which Core turns to a minute later (`core:src/net.cpp:2685-2733`), are off with them, with the same warning unless `-fixedseeds=0` is given. On a signet with a challenge of its own the node has no seeds (`rbitcoin:crates/rbitcoin-node/src/run.rs:2097-2102`). Behind `-proxy` the node asks every seed at each start (`rbitcoin:crates/rbitcoin-node/src/run.rs:1055-1079`, `:2084-2089`); Core first tries the peers it knows, for 11 seconds or for 5 minutes, and asks no seed when it has two by then (`core:src/net.cpp:2342-2392`), which without a proxy the node does too | 572 |
| `-externalip=<ip>` | | node | mapped | each → `external_ip=<ip>:<port>` or `<name>.onion:<port>` (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:303-326`); without a port it takes Core's listening port, `GetListenPort`: the first `-bind` that names a port, not `=onion`, else the first `-whitebind` without `noban`, else `-port` (`core:src/net.cpp:139-163`). With `-discover` on, Core also announces each address it is bound to that others can reach, with that listener's port: of a `-bind` that is not `=onion` and of a `-whitebind` without `noban`, if `-onlynet` leaves its network, one of CJDNS with `-cjdnsreachable` only (`core:src/net.cpp:3532-3534`, `:277-306`). The node announces none of these by itself but the CJDNS address of its first listener (`rbitcoin:crates/rbitcoin-node/src/run.rs:3996-4015`), so each is an `external_ip` too, after those the user names, since a peer is told the first of its kind (§3.9). An address that is not valid is Core's `Cannot resolve -externalip address: '%s'` (`core:src/init.cpp:1861-1867`). Refused: a host name, `the node takes an IP address or an onion address here, not a host name` (Core would look it up); port `0`, `the node needs a port other than 0` | 573 |
| `-fixedseeds` | 1 | node | accepted-no-effect | the node has one switch for its fixed seeds and its DNS seeds, `no_seeds`, which `-dnsseed=0` writes (its row). A value equal to `-dnsseed`'s after parameter interaction gets no warning (overlay `node_follows = "-dnsseed"`), so Core's framework, which writes both as `0`, gets none; `-fixedseeds=0` while `-dnsseed` is on gets LA-041's warning with that reason, but for the public signet with `-signetseednode`, which turns the node's seeds off as well. Behind `-proxy` the node adds no fixed seed while `-onlynet` leaves it `ipv4` or `ipv6` (`rbitcoin:crates/rbitcoin-node/src/run.rs:1076-1082`, `:2091-2095`); Core does after a minute, for each network of which it knows no address (`core:src/net.cpp:2691-2729`) | 574 |
| `-forcednsseed` | 0 | node | accepted-no-effect | `1` is warned. With `-dnsseed=0`, given or set by parameter interaction, `1` is Core's error `Cannot set -forcednsseed to true when setting -dnsseed to false.` (`core:src/init.cpp:1041-1044`) | 575 |
| `-listen` | 1 (0 with `-proxy`, `-connect`, `-maxconnections=0`) | node | mapped | `0` → `listen=0` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1512`, `:2189-2194`), and so is a node to which `-maxconnections` leaves no inbound slot, 11 or fewer: Core's listeners then take each connection and close it (`core:src/net.cpp:1842-1849`), and of the node's the first would not open and every other would have a slot (§4.1). `1` with no `-bind`/`-whitebind`: `listen=[::]:<port>` and `listen=0.0.0.0:<port>`, Core's bind-on-any (`core:src/init.cpp:2258-2260`, `core:src/net.cpp:3556-3569`); LA-072 may drop one of the two, and whether the node then takes both families: `probe:node-dualstack-listen`. With binds the lines are theirs. Without `-bind` (with or without `-whitebind`, whatever `-listenonion` says), also `listen=127.0.0.1:<port + 1>=onion`, Core's default onion service target, which a Tor hidden service set up for Core forwards to (`core:src/init.cpp:2215`, `:2270-2278`; `core:test/functional/test_framework/test_node.py:253-261`); on port 65535 Core's target wraps to a port the kernel picks and the line is left out. The node's own default is loopback (`rbitcoin:crates/rbitcoin-node/src/config.rs:201-211`). Core's check for an address bound twice is made here (`-bind` row) | 576 |
| `-listenonion` | 1 | node | mapped | only an explicit `1` → `listen_onion=1`, with `tor_control` (`-torcontrol` row); Core's default is not applied (D12). Core's check: `Cannot set -listen=0 together with -listenonion=1` (`core:src/init.cpp:1052-1055`). Refused when `-maxconnections` leaves no inbound slot (11 or fewer), `the node's onion service needs inbound slots: -maxconnections must be above 11` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1196-1207`). With a `-bind` and none marked `=onion`, Tor's peers come in at the launcher's own listener (LA-051), where Core sends them to its first `-bind` (`core:src/init.cpp:2271-2276`). Warned when the node may dial IPv4 or IPv6 peers through `-proxy`: it tells them the address of the service too (`-discover` row), and no key keeps it from that. Warned too when neither `-proxy` nor `-onion` nor `-connect` is given and `-onlynet` does not leave out onion peers: `onion peers can connect to this node, but it connects to none, because it does not ask Tor for a proxy; with -onion=127.0.0.1:9050, or where Tor's SOCKS port is, it does`. Core asks Tor for its SOCKS port and uses that (`core:src/torcontrol.cpp:448-481`, `:540-544`). Before the node starts the launcher sees whether Tor lets it in (LA-053) | 577 |
| `-maxconnections=<n>` | 200 (up to 2000) | node | mapped / refused | `max_inbound = max(0, n - 11)`, Core's own rule (8 + 2 + 1 outbound slots, `core:src/init.cpp:578-581`, `core:src/net.h:69-75`, `:1128-1131`; the adapter uses `max(1, n - 11)`, `rbitcoin:scripts/core-functional/bitcoind:244-246`), and `max_outbound = min(n, 8)`, Core's number of outbound peers that relay transactions and blocks (`core:src/net.h:69`, `:1128`). The node keeps to that one once it has caught up; before, it dials 8 at least (`rbitcoin:crates/rbitcoin-node/src/run.rs:2742`). At 200 there is no line, and the node has its own numbers, 200 inbound and 16 outbound (`rbitcoin:crates/rbitcoin-node/src/config.rs:146-147`; `rbitcoin:crates/rbitcoin-net/src/peer_dos.rs:11`), where Core has 189 and 11. With no inbound slot the node does not listen (`-listen` row), and a line in `debug.log` says so. Core's checks: a negative number is `-maxconnections must be greater or equal than zero`, and above 2000 the warning `Reducing -maxconnections from %d to %d.` and 2000 (`core:src/init.cpp:1062-1070`); fewer where the machine allows too few open files (LA-050). `0` refused, `the node always makes outbound connections (its max_outbound is at least 1), so it cannot run with none` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2021-2029`) | 578 |
| `-inboundrelaypercent=<n>` | 50 | node | accepted-no-effect | the node keeps half (`rbitcoin:crates/rbitcoin-node/src/cli.rs:413`) | 583 |
| `-maxreceivebuffer=<n>` | 5000 | node | accepted-no-effect | | 584 |
| `-maxsendbuffer=<n>` | 1000 | node | accepted-no-effect | | 585 |
| `-maxuploadtarget=<n>` | 0M | node | refused | the node cannot cap upload | 586 |
| `-onion=<ip:port\|path>` | `-proxy` | node | mapped / refused | an IP literal, port default 9050, → `onion` when it is not the node's one proxy anyway (`rbitcoin:crates/rbitcoin-node/src/config.rs:1571-1573`); `-proxy=<addr>=onion` gives it too. Without `-proxy` the node then sends the transactions of its own wallets and RPCs to onion peers alone (§3.9), and a warning says so. Where `-connect` or `-onlynet` leaves it no onion peer to connect to, nobody would get them: there the key is left out, and a warning says that. Core's checks: `Invalid port specified in -onion: '%s'` (`core:src/init.cpp:1304`), and an address that is not valid or a name no resolver could find, or a `unix:` path too long for a socket, `Invalid -onion address or hostname: '%s'` (`:1823-1843`). Refused: onion connections kept off a proxy that is set, `-noonion` or `-onion=0` beside a clearnet `-proxy` (or a `-proxy` whose `=onion` is `0`), `the node sends its onion connections through its proxy and cannot keep them off it`; a `unix:` path, `the node reaches it over TCP only, not through a unix socket`; a host name, `the node takes an IP address here, not a host name` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2180-2186`) | 588 |
| `-i2psam=<ip:port>` | | node | mapped | an IP literal, port default 7656, → `i2p_sam` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1597-1603`). Core's checks: `Invalid port specified in -i2psam: '%s'` (`core:src/init.cpp:1303`); an address that is not valid, `Invalid -i2psam address or hostname: '%s'` (`:2348-2353`). Refused: a host name, `the node takes an IP address here, not a host name` | 592 |
| `-i2pacceptincoming` | 1 (acts only with `-i2psam`) | node | mapped | with `-i2psam`, the option on and an inbound slot → `i2p_accept_incoming=1`; the node's own default is off. The router then brings these peers to the launcher's own listener (LA-051), always at 127.0.0.1 (`rbitcoin:crates/rbitcoin-net/src/i2p_sam.rs:348-358`). If the router is on another machine, that would be somebody else there, so the line is left out and a warning says that nobody can connect over I2P; Core takes such peers over connections that it makes to the router, wherever that is (`core:src/net.cpp:3300-3316`; `11` U34). `-listen=0` turns it off by parameter interaction; an explicit `1` beside `-listen=0` is refused, `the node's I2P listener forwards to a P2P listener, and -listen=0 leaves it none` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1176-1195`) | 593 |
| `-onlynet=<net>` | all | node | mapped | each → `only_net`, lower-cased; the node accepts `ipv4 ipv6 onion i2p cjdns` (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:31-41`). Core's checks, in Core's order: `Unknown network specified in -onlynet: '%s'` (`core:src/init.cpp:1604-1613`); `cjdns` without `-cjdnsreachable`, `Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided` (`:1615-1622`); no `ipv4` or `ipv6` beside an explicit `-dnsseed=1`, `Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6` (`:1744-1749`); `onion` with `-onion=0`, `Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is explicitly forbidden: -onion=0`, or with no proxy and `-listenonion=0`, `... is not provided: none of -proxy, -onion or -listenonion is given` (`:1826-1831`, `:1846-1858`); `i2p` without `-i2psam`, `Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided` (`:2355-2360`). Refused: `cjdns` with `-cjdnsreachable=0`, `the node dials CJDNS addresses only with -cjdnsreachable=1`; `onion` with no proxy, where Core would take one from the Tor control port, `the node needs -proxy or -onion to reach Tor; it does not learn a proxy from the Tor control port` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1137-1145`). `onion` is left out where the node is given no proxy for it (`-onion` row). The node also filters address learning (`rbitcoin:docs/operator/operations.md:214-216`), and at each start it drops the addresses of the networks that are left out from its address book (`rbitcoin:crates/rbitcoin-net/src/seeds.rs:514-562`); Core keeps them and does not choose them (`core:src/net.cpp:2862-2927`). A peer of such a network that `-connect` names: its row | 594 |
| `-v2transport` | 1 | node | accepted-no-effect | `0` not honoured | 595 |
| `-peerbloomfilters` | 0 | node | refused | no BIP37 | 596 |
| `-peerblockfilters` | 0 | node | mapped | no key of its own: a node with the index serves the filters (`-blockfilterindex` row). `1` without the index is Core's `Cannot set -peerblockfilters without -blockfilterindex.` (`core:src/init.cpp:1020-1027`); whether the node then serves BIP157: `probe:node-peerblockfilters` | 597 |
| `-txreconciliation` (debug) | 0 | node | accepted-no-effect | | 598 |
| `-port=<port>` (network only) | chain | node | mapped | no key of its own: the port of the `listen` lines `-bind` and `-listen` write. Core's check: `Invalid port specified in -port: '%s'` for a value that is not 1-65535 (`core:src/init.cpp:1289-1299`); a bad port warns when no `-bind` or `-whitebind` is given (LA-048) | 599 |
| `-proxy=<ip>[:<port>]\|unix:<path>[=<network>]` | disabled | node | mapped / refused | an IP literal, port default 9050, → `proxy` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1568-1570`); `=onion` → `onion` (`-onion` row); `-proxy=0` and an empty address set no proxy. A warning says that the node then sends the transactions of its own wallets and RPCs in a way of its own (§3.9). The proxy must take a user name and a password (LA-054). Core's checks: `Invalid port specified in -proxy: '%s'` (`core:src/init.cpp:1305`), then Core's loop over the values (`:1762-1803`): `Invalid -proxy address or hostname, ends with '=': '%s'`, `Unrecognized network in -proxy='%s': '%s'`, and for an address that is not valid or a name no resolver could find, `Invalid -proxy address or hostname: '%s'`. Refused: a `=ipv4` or `=ipv6` proxy that leaves IPv4, IPv6 and names with different proxies, `the node has one proxy for every network and one for onion addresses; a proxy for one other network cannot be mapped` (`rbitcoin:crates/rbitcoin-node/src/config.rs:108-111`); with `-cjdnsreachable=1` a proxy for CJDNS, which one without `=<network>` is as well, `with -cjdnsreachable=1 the node connects to CJDNS addresses directly and not through a proxy; -proxy=0=cjdns after it says the same to Bitcoin Core` (`rbitcoin:crates/rbitcoin-net/src/socks.rs:150-159`, `:305-307`); a proxy where `-connect` or `-onlynet` leaves only I2P and CJDNS peers, `with a proxy the node sends the transactions of its own wallets through that alone, and with I2P or CJDNS peers only there is nobody it reaches that way; leave -proxy out, or let the node connect to onion peers too`; a `unix:` path, `the node reaches it over TCP only, not through a unix socket`; a host name, `the node takes an IP address here, not a host name` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2180-2186`) | 612 |
| `-proxyrandomize` | 1 | node | mapped | `proxy_randomize` | 620 |
| `-seednode=<ip>` | | node | mapped / refused | each → `seed_node`, an address with its port as in the `-connect` row (`rbitcoin:crates/rbitcoin-node/src/run.rs:4017-4030`), with that row's refusals for a value that the node cannot use. Refused too: a host name, `the node takes an IP address, an onion address or an I2P address here, not a host name`; it passes over one with a line in its own log, where Core looks it up (`core:src/net.cpp:407-413`). Warned: an onion address without a proxy, and one of I2P without `-i2psam`, as there. With `-connect` the option is ignored, with Core's line `-seednode is ignored when -connect is used` (`core:src/init.cpp:2328-2341`). The node turns to a seed node only after it has caught up with the chain, when its address book is empty or it has fewer than two outbound peers ten seconds later (`rbitcoin:crates/rbitcoin-node/src/run.rs:1306-1391`), so hardly ever while its other seeds are on. Core asks one at once when it knows no address, and gives them 30 seconds before it asks the DNS seeds (`core:src/net.cpp:2310-2332`, `:2657-2676`) | 621 |
| `-networkactive` | 1 | node | refused | no `setnetworkactive` (plan, "Absent") | 622 |
| `-timeout=<n>` | 5000 | node | accepted-no-effect | | 623 |
| `-peertimeout=<n>` (debug) | 60 | node | mapped | `peer_timeout`, in seconds (`rbitcoin:crates/rbitcoin-node/src/config.rs:2000-2010`), no line at 60. More than 60 puts off the node's check for a ping without an answer, as in Core, but gives a peer no more time for its handshake, which with the node must be done in 60 (`rbitcoin:crates/rbitcoin-net/src/peers.rs:1793-1804`; `rbitcoin:crates/rbitcoin-net/src/peer.rs:1406-1413`; `core:src/net.cpp:2040-2043`). Core's check: `peertimeout must be a positive integer.` (`core:src/init.cpp:1147-1150`) | 624 |
| `-torcontrol=<ip>:<port>` | 127.0.0.1:9051 | node | mapped | with an explicit `-listenonion=1` → `tor_control=<ip>:<port>`, port default 9051, or `127.0.0.1:9051` when the option is not given (`core:src/torcontrol.h:25`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1574-1580`). Core too turns to Tor for the onion service alone (`core:src/init.cpp:2281-2288`), but makes one by default (D12): without `-listenonion` the option is warned, `it is used for the onion service, which this node makes with -listenonion=1`. Core's check: `Invalid port specified in -torcontrol: '%s'` (`core:src/init.cpp:1308`), which also stops a `unix:` path. Refused, beside `-listenonion=1`: a host name, `the node takes an IP address here, not a host name`; an address no connection can be made to (`0.0.0.0`, `255.255.255.255`), `the address is not one a connection can be made to`; a value that is neither an address nor a name, `it is neither an address nor a host name`. A control port that does not answer: LA-053, §3.9 | 625 |
| `-torpassword=<pass>` (sensitive) | empty | node | mapped | `tor_control_password`, only in the generated conf (the node warns when it is on argv, `rbitcoin:crates/rbitcoin-node/src/cli.rs:172-179`). A backslash in it is written once. Core sends it as it is, and Tor takes it for the start of an escape, so for Core it is written twice (`core:src/torcontrol.cpp:667-668`; `rbitcoin:crates/rbitcoin-node/src/tor_control.rs:506-518`) | 626 |
| `-natpmp` | 1 | node | accepted-no-effect | no port mapping: the node does what `0` asks already. `0`, and Core's default left alone, get no warning, so Core's framework, which writes `natpmp=0`, gets none; an explicit `1` gets LA-041's warning (overlay `node_does = false`). Core's default is not applied, which is logged at start (D12) | 627 |
| `-whitebind=<[perm@]addr>` | | node | mapped | each → `net_permission_bind=<permissions@><ip>:<port>`, a listener of the node too (`rbitcoin:crates/rbitcoin-node/src/config.rs:1919-1934`). Core's takes v1 connections and those of v2 (BIP 324; `core:src/net.cpp:1854-1857`), the node's v2 only, unless it has the node's own permission `v1`. That is written before the user's wherever the node takes it: on a loopback or private address, at a port that neither its first plain listener nor its `=onion` one has (§4.1); elsewhere a warning says that the listener takes v2 only. A bare address then has to name its permissions, so those that it stands for are written out: `noban`, `mempool`, and `relay` and `forcerelay` as `-whitelistrelay` and `-whitelistforcerelay` say (`core:src/net.cpp:586-592`). A warning says that `mempool` and `bloomfilter`, where a value names them, have no effect (`11` U36). Conformance: §8. Core's checks: `Invalid port specified in -whitebind: '%s'` (`core:src/init.cpp:1309`), then `NetWhitebindPermissions::TryParse` (`core:src/net_permissions.cpp:26-124`): `Invalid P2P permission: '%s'`, `Only direction was set, no permissions: '%s'`, `whitebind may only be used for incoming connections ("out" was passed)`, `Cannot resolve -whitebind address: '%s'` (a name included: no lookup there either), `Need to specify a port with -whitebind: '%s'`. The node knows Core's permission names (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:190-239`; `probe:node-permission-names`) | 628 |
| `-whitelist=<[perm@]net>` | | node | mapped | each → `net_permission=<permissions@><ip>/<prefix>`: the node takes a prefix length, not a netmask (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:241-282`), so a netmask whose 1-bits all come first is written as its prefix, the same network; no mask is `/32` or `/128`. Core's checks: the permissions as for `-whitebind`, `out` allowed; `Invalid netmask specified in -whitelist: '%s'` (`core:src/net_permissions.cpp:126-146`, `core:src/netaddress.cpp:967-995`). Refused: a `.onion` or `.b32.i2p` address without a mask, which Core takes as a network of one, `the node's permissions are for IP networks only`. Warned, each value for itself: `mempool` and `bloomfilter`, as for `-whitebind`; a rule with `out`, which the node applies to every peer it connects to (`rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:380-392`), and Core to those that somebody named (`core:src/net.cpp:517-519`; `11` U37); and a rule for this machine while peers of Tor or I2P come in from it, which then holds for no connection from here (§4.1): a `-whitebind` at a port of its own gives a program on this machine its permissions | 632 |

### 3.4 Wallet options (`core:src/wallet/init.cpp`)

Owner `rbw-walletd`, disposition emulated, unless stated. Behaviour is specified in `03*` and `05`; the launcher
passes the effective values to `rbw-walletd` at start.

| Option | Core default | Owner | Disposition | Notes | Line |
|---|---|---|---|---|---|
| `-addresstype` | `bech32` | walletd | emulated | | 46 |
| `-avoidpartialspends` | 0 | walletd | emulated | | 47 |
| `-changetype` | follows `-addresstype` rules | walletd | emulated | | 48 |
| `-consolidatefeerate=<amt>` | 0.0001 | walletd | emulated | | 52 |
| `-disablewallet` | 0 | launcher | emulated | `rbw-walletd` is not started; the edge answers wallet methods as Core does with no wallet component | 53 |
| `-discardfee=<amt>` | 0.0001 | walletd | emulated | | 54 |
| `-fallbackfee=<amt>` | 0 | walletd | emulated | | 58 |
| `-keypool=<n>` | 1000 | walletd | emulated | | 60 |
| `-maxapsfee=<n>` | 0 | walletd | emulated | | 61 |
| `-maxtxfee=<amt>` (debug category) | 0.1 | walletd | emulated | | 62 |
| `-mintxfee=<amt>` | 0.00001 | walletd | emulated | | 64 |
| `-signer=<cmd>` | unset | launcher + walletd | emulated | runs only in the broker (§7); a wallet process and `rbw-util` are told only whether there is one | 67 |
| `-spendzeroconfchange` | 1 | walletd | emulated | | 69 |
| `-txconfirmtarget=<n>` | 6 | walletd | emulated | | 70 |
| `-wallet=<path>` (network only) | | walletd | emulated | loaded at start (D16) | 71 |
| `-walletbroadcast` | 1 (0 with `-blocksonly`) | walletd | emulated | | 72 |
| `-walletdir=<dir>` (network only) | `<datadir>/wallets` if it exists, else `<datadir>` | walletd | emulated | | 73 |
| `-walletnotify=<cmd>` | unset | launcher + walletd | emulated | §7 | 75 |
| `-walletrbf` (deprecated) | 1 | walletd | emulated | | 77 |
| `-unsafesqlitesync` (debug) | false | walletd | emulated | | 79 |
| `-walletrejectlongchains` (debug) | 1 | walletd | emulated | | 81 |
| `-walletcrosschain` (debug) | 0 | walletd | emulated | | 82 |

### 3.5 ZMQ, debugging and testing, chain selection

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-zmqpubhashblock`, `-zmqpubhashtx`, `-zmqpubrawblock`, `-zmqpubrawtx`, `-zmqpubsequence` | unset | edge (later) | refused | until the ZMQ publisher exists (plan, T5) | 641-645 |
| `-zmqpubhashblockhwm`, `-zmqpubhashtxhwm`, `-zmqpubrawblockhwm`, `-zmqpubrawtxhwm`, `-zmqpubsequencehwm` | 1000 | edge (later) | accepted-no-effect | | 646-650 |
| `-checkblocks=<n>` (debug) | 6 | node | mapped | `check_blocks` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2098`) | 664 |
| `-checklevel=<n>` (debug) | 3 | node | accepted-no-effect | | 665 |
| `-checkblockindex` (debug) | chain (on for regtest) | node | accepted-no-effect | | 666 |
| `-checkaddrman=<n>` (debug) | 0 | node | accepted-no-effect | | 667 |
| `-checkmempool=<n>` (debug) | chain (on for regtest) | node | accepted-no-effect | | 668 |
| `-checkpoints` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:958`) | 670 |
| `-deprecatedrpc=<method>` (debug) | | edge | emulated | response profiles, `01` | 671 |
| `-stopafterblockimport` (debug) | 0 | node | refused | `the node imports no block files at startup, so there is nothing to stop after` (as `-loadblock`) | 672 |
| `-stopatheight` (debug) | 0 | node | refused | `the node cannot stop at a block height`: its only self-stop is `max_run_secs`, a duration (`rbitcoin:crates/rbitcoin-node/src/config.rs:2080-2085`) | 673 |
| `-limitancestorcount=<n>` (debug) | 25 | walletd | emulated | deprecated; Core 32 uses it only for wallet coin selection (its help text) | 674 |
| `-limitancestorsize` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:960-961`) | 678 |
| `-limitdescendantsize` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:963-964`) | 679 |
| `-limitdescendantcount=<n>` (debug) | 25 | walletd | emulated | as `-limitancestorcount` | 680 |
| `-test=<option>` (debug) | | node | mapped / refused | `bip94` → `test=bip94`, the one value the node's key takes (`rbitcoin:crates/rbitcoin-node/src/config.rs:1884-1891`). Core's checks: off regtest `-test=<option> can only be used with regtest`; a name Core does not know is the warning `Unrecognised option "%s" provided in -test=<option>.` and is dropped (`core:src/init.cpp:1171-1184`). Refused, of Core's three (`core:src/common/args.cpp:845-849`): `addrman`, `the node has no deterministic address manager for tests`; `reindex_after_failure_noninteractive_yes`, `the node never asks for a reindex, so there is no answer to give for it` | 681 |
| `-limitclustercount=<n>` (debug) | 64 (max 64) | node | mapped | `limit_cluster_count` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1965-1970`), no line at 64. Core reads the number into an `unsigned`, so it is taken modulo 2^32 as Core takes it, then Core's check `limitclustercount must be less than or equal to 64` (`core:src/node/mempool_args.cpp:34`, `:104-106`) | 682 |
| `-limitclustersize=<n>` (debug) | 101 kvB | node | mapped | `limit_cluster_size`, kvB on both sides (`core:src/node/mempool_args.cpp:36`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1983-1988`), no line at 101; it also sets `-maxmempool`'s floor. Refused outside 0-4294967295, `the node takes a size from 0 to 4294967295 kvB`. Unit: `probe:node-cluster-size-units` | 683 |
| `-capturemessages` (debug) | 0 | node | refused | `the node cannot capture its P2P messages to disk`: no conf key (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160`) | 684 |
| `-mocktime=<n>` (debug) | 0 | node + walletd | mapped | `mock_time` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2089-2097`), no line at 0, for the clock of the node's chain; on regtest also `setmocktime`, for those of its mempool and of its peers, before anything else reaches the node (LA-057); the wallet clock too. On the other chains the node refuses that call, as Core does (`core:src/rpc/node.cpp:67-69`), and a warning says so: `the node's mempool and its peers keep the real time, because the node takes a time for them on regtest alone`. Core asserts a time is not negative and has no text for it (`core:src/init.cpp:1161-1164`, `core:src/util/time.cpp:53-57`): a negative one is refused, `a mock time is a number of seconds since 1970 and cannot be negative`. So is one above 9223372036, the last that the node takes (`rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:594`), after which Core's clock of nanoseconds overflows: `the clock of the node ends 9223372036 seconds after 1970, as Bitcoin Core's does` | 685 |
| `-maxsigcachesize=<n>` (debug) | 32 MiB | node | accepted-no-effect | | 686 |
| `-maxtipage=<n>` (debug) | 86400 | node | mapped / refused | `max_tip_age`. A negative number refused, `the node takes no number below 0 here: it cannot be kept in its initial download for good` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2104-2112`): with one, Core takes no tip for recent but one from the future (`core:src/chain.h:430-436`) | 687 |
| `-printpriority` (debug) | 0 | node | accepted-no-effect | | 691 |
| `-uacomment=<cmt>` | | node | mapped | each → `ua_comment` (repeatable, `rbitcoin:crates/rbitcoin-node/src/config.rs:1877`). Core's checks: a character outside Core's safe set, `User Agent comment (%s) contains unsafe characters.` (`core:src/init.cpp:1732-1737`); the whole string over 256 bytes, `Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments.` (`:1738-1742`), checked where the node's conf is written, with the node's version in the string (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:67-102`). Refused: a comment that starts or ends with a space, the one white space Core lets through, `the node trims what it reads, so a comment that starts or ends with a space would not be the one given` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1422`) | 692 |
| `-chain=<chain>` | `main` | launcher | mapped | `network`: `main` → `mainnet`, `test` → `testnet`, `testnet4`, `signet`, `regtest` (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:258-270`) | `core:src/chainparamsbase.cpp:16` |
| `-regtest` (debug) | 0 | launcher | mapped | as `-chain=regtest` | `core:src/chainparamsbase.cpp:17` |
| `-testactivationheight=name@height` (debug) | | node | mapped | on regtest each → `test_activation_height` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1878-1883`). Core's checks: the form, on every chain where the chain is selected (LA-049); on mainnet `The -testactivationheight option may not be used on mainnet.` (`core:src/init.cpp:1187-1188`). Refused on testnet, testnet4 and signet, where Core applies it (`core:src/kernel/chainparams.cpp:269`, `:376`, `:527`), `the node changes activation heights on regtest only` (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:464-481`) | `core:src/chainparamsbase.cpp:19` |
| `-testnet` | 0 | launcher | mapped | as `-chain=test` | `core:src/chainparamsbase.cpp:20` |
| `-testnet4` | 0 | launcher | mapped | as `-chain=testnet4` | `core:src/chainparamsbase.cpp:21` |
| `-vbparams=...` (debug) | | node | refused | `the node has no key for it`. Its form is Core's to check first (LA-049); on mainnet the error is Core's own, `The -vbparams option may not be used on mainnet.` (`core:src/init.cpp:1190-1192`) | `core:src/chainparamsbase.cpp:22` |
| `-signet` | 0 | launcher | mapped | as `-chain=signet` | `core:src/chainparamsbase.cpp:23` |
| `-signetchallenge` | default signet | node | mapped | on signet → `signet_challenge`; on another chain nothing, as Core ignores it there and the node would refuse the key (`rbitcoin:crates/rbitcoin-node/src/config.rs:928-934`). Core's checks, where the chain is selected: `-signetchallenge cannot be multiple values.` and `-signetchallenge must be hex, not '%s'.` (`core:src/chainparams.cpp:99-113`). Core skips white space between the bytes (`core:src/util/strencodings.cpp:49-66`) and the node takes none, so the bytes are written as hex digits alone | `core:src/chainparamsbase.cpp:24` |
| `-signetseednode` | default signet seeds | node | mapped / refused | On signet each → `seed_node`, with the refusals and warnings of the `-seednode` row; on another chain nothing, as Core reads it on signet alone (`core:src/chainparams.cpp:99-103`). In Core the values take the place of its DNS seeds (`core:src/kernel/chainparams.cpp:499-501`). So they are left out with `-dnsseed=0` and with `-connect`, and on the public signet the node's own seeds are turned off beside them (`-dnsseed` row). Core first looks up `x9.` and the value, which finds nothing for an address, and then connects to it to ask it for others (`core:src/net.cpp:2408-2435`), as the node does with a seed node; when, is in the `-seednode` row | `core:src/chainparamsbase.cpp:25` |

### 3.6 Node relay and block creation

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-acceptnonstdtxn` (debug) | 0 | node | accepted-no-effect | the node has no such switch and does what `1` asks already: it takes, relays and mines nearly everything the consensus rules allow, dust and unusual scripts too (`rbitcoin:crates/rbitcoin-consensus/src/policy.rs:6-11`, `:186-206`; `rbitcoin:docs/operator/operations.md:721-727`). So `testmempoolaccept` and `sendrawtransaction` take transactions that Core's peers do not (`11` U32). `1`, and Core's default left alone, get no warning; an explicit `0` gets LA-041's warning (overlay `node_does = true`). That the default `0` is not honoured is logged at start (D12). On mainnet `1` is Core's error `acceptnonstdtxn is not currently supported for main chain` (`core:src/node/mempool_args.cpp:101-104`) | 696 |
| `-incrementalrelayfee=<amt>` (debug) | 0.000001 | node | refused | the wallet follows `03` WE-030 | 697 |
| `-dustrelayfee=<amt>` (debug) | 0.00003 | walletd | mapped | the wallet's rate (`03b` WT-470); Core's check of the amount. The node enforces no dust limit (`rbitcoin:docs/operator/operations.md:726`), hence a warning for a rate above 0 that is not the default | 698 |
| `-acceptstalefeeestimates` (debug) | 0 | node | accepted-no-effect | | 699 |
| `-bytespersigop` | 20 | node | mapped | `bytes_per_sigop` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1971`) | 700 |
| `-datacarrier` | 1 | node | refused | the node enforces no data-carrier cap (`rbitcoin:docs/rpc.md:177`) | 701 |
| `-datacarriersize` | 100000 | node | refused | as above | 702 |
| `-permitbaremultisig` | 1 | node | refused | the node has no bare-multisig gate (`rbitcoin:docs/rpc.md:177`) | 707 |
| `-minrelaytxfee=<amt>` | 0.000001 | node | mapped | `min_relay_tx_fee`, BTC/kvB on both sides, written with 8 decimals so that the node reads back the same satoshis (`rbitcoin:crates/rbitcoin-node/src/config.rs:1943-1952`, `:31-64`). Core's check is its `ParseMoney`, now ported: `Invalid amount for -minrelaytxfee=<amount>: '%s'` (`core:src/node/mempool_args.cpp:65-71`, `core:src/util/moneystr.cpp:45-87`). Any value given is written, Core's default too (LA-041) | 709 |
| `-txsendrate=<n>` (debug) | 14 | node | accepted-no-effect | | 711 |
| `-privatebroadcast` | 0 | node | refused | `1`: the node has no key for it. It sends the transactions of its own wallets and RPCs over connections of their own whenever it has a proxy, and never without one (§3.9; `11` U42) | 715 |
| `-whitelistforcerelay` | 0 | node | mapped | `net_permission_force_relay` | 725 |
| `-whitelistrelay` | 1 | node | mapped | `net_permission_relay` | 726 |
| `-blockmaxweight=<n>` (debug) | MAX_BLOCK_WEIGHT | node | refused | `the node builds its block templates up to the consensus weight limit and has no setting for another`: the limit is a constant (`rbitcoin:crates/rbitcoin-mempool/src/graph.rs:1100-1108`); the only template key is `block_reserved_sigops` | 729 |
| `-blockreservedweight=<n>` | 8000 | node | refused | `the node reserves a fixed 8000 weight units in its block templates and has no setting for another` (`rbitcoin:crates/rbitcoin-mempool/src/graph.rs:1102-1107`; `rbitcoin:crates/rbitcoin-net/src/chain.rs:1155`) | 730 |
| `-blockmintxfee=<amt>` | 0.00000001 | node | mapped | `block_min_tx_fee`, as `-minrelaytxfee` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2119-2128`); Core's check `Invalid amount for -blockmintxfee=<amount>: '%s'` (`core:src/node/mining_args.cpp:63-67`) | 731 |
| `-blockversion=<n>` (debug) | | node | mapped | on regtest → `block_version` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2113-2118`); refused there outside the 32-bit range, `a block version is a 32-bit number`. Core reads it on regtest only (`core:src/node/miner.cpp:152-156`): on another chain it maps to nothing and the warning `ignored on any chain but regtest, as in Bitcoin Core` is logged | 732 |

### 3.7 RPC server (owner `rbw-edge`; behaviour in `01`)

| Option | Core default | Owner | Disposition | Notes | Line |
|---|---|---|---|---|---|
| `-rest` | 0 | edge | refused | not served at M0 | 734 |
| `-rpcallowip=<ip>` | | edge | emulated | | 735 |
| `-rpcauth=<userpw>` (sensitive) | | edge | emulated | | 736 |
| `-rpcbind=<addr>[:port]` (network only) | 127.0.0.1 and ::1 | edge | emulated | | 737 |
| `-rpcdoccheck` (debug) | build-dependent | edge | accepted-no-effect | no warning (overlay `silent = true`): a developer check of the RPC help texts that Core's test framework writes into every `bitcoin.conf` (`core:test/functional/test_framework/util.py:537`), so a warning would be in every test's log | 738 |
| `-rpccookiefile=<loc>` | `.cookie` in the net datadir | edge | emulated | `core:src/rpc/request.cpp:86-101` | 739 |
| `-rpccookieperms=<readable-by>` | owner | edge | emulated | | 740 |
| `-rpcmaxconnections=<n>` | 16 | edge | emulated | The open files it needs: LA-050 | 741 |
| `-rpcpassword=<pw>` (sensitive) | | edge | emulated | | 742 |
| `-rpcport=<port>` (network only) | 8332, 18332, 48332, 38332, 18443 | edge | emulated | `core:src/chainparamsbase.cpp:40-55` | 743 |
| `-rpcservertimeout=<n>` (debug) | 30 | edge | emulated | | 744 |
| `-rpcthreads=<n>` | 16 | edge | emulated | | 745 |
| `-rpcuser=<user>` (sensitive) | | edge | emulated | | 746 |
| `-rpcwhitelist=<whitelist>` | | edge | emulated | | 747 |
| `-rpcwhitelistdefault` | | edge | emulated | | 748 |
| `-rpcworkqueue=<n>` (debug) | 64 | edge | emulated | | 749 |
| `-server` | 1 for `bitcoind` | launcher + edge | emulated | `0`: no RPC listener, no cookie | 750 |

### 3.8 Logging (`core:src/init/common.cpp`) and hidden options

`debug.log` holds the lines of the launcher, the edge and the wallet process; the launcher is its only writer
(children's stderr is piped to it, LA-214). The node's level follows the global setting; categories apply to our processes.

| Option | Core default | Owner | Disposition | Notes | Line |
|---|---|---|---|---|---|
| `-debuglogfile=<file>` | `debug.log`, relative to the net datadir; `-nodebuglogfile` disables | launcher | emulated | | 31 |
| `-debug=<category>` | off | launcher | emulated | Core's category list and error `Unsupported logging category %s=%s.` (`core:src/init/common.cpp:81-107`, texts at `:93`, `:100`). The values before the last `-debug=0` or `-debug=none` are dropped unchecked, an unknown name among them too (`:85-89`), and `-nodebug` drops what precedes it by the list rules of §2.1. The empty value, `1` and `all` mean every category; `libevent` is accepted, enables nothing and logs the warning ``The logging category `%s` is deprecated, does nothing, and will be removed in a future version`` (`core:src/logging.cpp:227-241`). The 30 names of the release build are those its help text lists (`core:src/logging.cpp:179-213`; there is no `lock` there). `1`/`all` also sets the node's `log_level=debug` | 32 |
| `-debugexclude=<category>` | | launcher | emulated | applied after `-debug`, so it wins; the same names and the same error, with `-debugexclude` as its first `%s` (`core:src/init/common.cpp:97-102`) | 35 |
| `-logips` | 0 | launcher | emulated | | 36 |
| `-loglevel=<level>\|<cat>:<level>` (debug) | `debug` | launcher | emulated | Core lets a user set `info`, `debug` and `trace` only. A value with a `:` at its fourth byte or later is a category level, any other a global one; errors `Unsupported global logging level %s=%s. Valid values: %s.` and `Unsupported category-specific logging level %1$s=%2$s. Expected %1$s=<category>:<loglevel>. Valid categories: %3$s. Valid loglevels: %4$s.`, the first `%s` being `-loglevel` (`core:src/init/common.cpp:62-79`, the split at `:65`, texts at `:68`, `:74`; `core:src/logging.cpp:598-618`). A global `trace` with `-debug` sets the node's `log_level=trace` | 37 |
| `-logtimestamps` | 1 | launcher | emulated | | 38 |
| `-logthreadnames` | 0 | launcher | emulated | | 39 |
| `-logsourcelocations` | 0 | launcher | emulated | | 40 |
| `-logtimemicros` (debug) | 0 | launcher | emulated | | 41 |
| `-loglevelalways` | 0 | launcher | emulated | | 42 |
| `-logratelimit` | 1 | launcher | emulated | | 43 |
| `-printtoconsole` | 1 unless `-daemon` | launcher | emulated | stdout | 44 |
| `-shrinkdebugfile` | 1 unless `-debug` | launcher | emulated | keep the last 10 MB once over 11 MB (`core:src/logging.cpp:519-545`): 11,000,000 bytes exactly is not over. The default is on exactly when no category is enabled once `-debug` and `-debugexclude` are applied, so `-debug=net -debugexclude=net` shrinks (`core:src/logging.cpp:174-177`; `core:src/init/common.cpp:111-117`). It runs before the file is opened for appending, only when there is a log file | 45 |
| `-dbcrashratio`, `-forcecompactdb` (hidden) | | node | accepted-no-effect | `core:src/init.cpp:496-497` | |
| `-choosedatadir`, `-lang`, `-min`, `-resetguisettings`, `-splash`, `-uiplatform` (hidden) | | GUI only | accepted-no-effect | no warning, as `bitcoind` | `core:src/init.cpp:498-499` |
| `-ipcbind` | not registered | | | LA-040 | `core:src/init.cpp:751-753` |

### 3.9 Not built yet, and known differences

What the launcher of steps S6, S9, S10 and S22 (`docs/m0-plan.md`) does not do yet with the options above, and
where what it does is known to differ from Core. Each row is a known difference from this section until the step
named closes it; "open" names no step, "none" says why no step is owed.

| What | Today | Owed by |
|---|---|---|
| Which error is reported first | Core's own errors come in Core's order (LA-041), but for these. The errors of the RPC server's options, which Core gives between `-onlynet` and `-asmap` (`AppInitServers`, `core:src/init.cpp:1633-1637`), come after all of §3, when the launcher makes the edge's configuration and binds its sockets (§10b); so does Core's limit on the length of the user agent (`:1738-1742`), which needs the node's version. What Core checks in `AppInitMain`, the ports first (`:1600`), is checked before `-daemon` goes to the background and before the pid file is made: with a bad `-onlynet` Core's `-daemon` exits 0 and the error is in its log alone, ours exits 1 and prints it. A value of an option we refuse is not checked for the error Core would have for it (`-blockmaxweight`, `-maxuploadtarget`), and within one option a refused value hides Core's error for a later one | none: each needs two mistakes in one start, or is said sooner than Core says it |
| The place of the wallet's parameter interaction lines | Logged with the other `parameter interaction:` lines, right after the version line, where Core logs them later, from `AppInitParameterInteraction` (LA-047) | none: the values are Core's |
| The warning for more than one onion bind | `More than one onion bind address is provided. Using %s for the automatically created Tor onion service.` (`core:src/init.cpp:2281-2285`) is never given: a second `=onion` bind is refused (§3.3, `-bind`) | none: the case is refused |
| A Tor control port that does not answer | With an explicit `-listenonion=1` the launcher asks Tor first, and starts the node without the onion service when Tor does not answer or does not let it in (LA-053). A Tor that comes later helps at the next start only. Core logs and tries again in the background (`core:src/torcontrol.cpp:710-725`) | the node (`11` U28) |
| An I2P router that does not answer | `-i2psam` with nobody at the address: the node ends its start, `i2p sam connect <address>: …` (`rbitcoin:crates/rbitcoin-net/src/i2p_sam.rs:252`; measured 2026-12-23), then LA-068. Core starts and, if it is to accept such peers, tries again as long as it runs (`core:src/net.cpp:3273-3300`) | the node: its `master` starts without the router (commit `6dff665d6`, measured 2026-12-23) |
| The I2P address that the node connects from | Without `-i2pacceptincoming` the node connects to all its I2P peers from one address, a new one at each start (`rbitcoin:crates/rbitcoin-node/src/run.rs:932-944`; `rbitcoin:crates/rbitcoin-net/src/i2p_sam.rs:61-85`, `:255`). Core takes a new one for each connection (`core:src/net.cpp:462-482`, `core:doc/i2p.md:92-95`) | the node: its `master` does as Core (commit `6dff665d6`) |
| How the node's own transactions travel behind `-proxy` or `-onion` | The node does not tell the peers it is connected to of a transaction that its RPC was given. It sends it over new connections to two addresses of its address book whose network has a proxy, again every two to three and a half minutes and at most 1,000 times, until a peer it is connected to sends it back; from then on it is told like any other. When it knows no such address, nobody gets the transaction, and there is a line in `node.log` (`rbitcoin:crates/rbitcoin-node/src/run.rs:1110-1118`, `:2113-2116`; `rbitcoin:crates/rbitcoin-net/src/peer.rs:2481-2486`; `rbitcoin:crates/rbitcoin-net/src/ephemeral.rs:23-60`, `:165-170`; `rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:1393`, `:1407-1409`, `:8234-8256`). With `-connect` these are the peers that it names, over a second connection, and what they told the node (LA-052). Core tells its peers as it does without a proxy (`core:src/node/transaction.cpp:97-104`, `:132-134`), and has `-privatebroadcast` for the other way | the node (`11` U42). The launcher warns, and refuses the proxy or leaves it out where nobody would get the transactions (`-proxy` and `-onion` rows) |
| When the node connects to a peer of `-addnode`, and to how many | Core connects to at most 8 of them at a time, beside its other connections: right away when it starts, and then it tries those that it is not connected to every 60 s (`core:src/net.h:70-71`, `core:src/net.cpp:3068-3103`). The node keeps a connection to each of them and tries every two seconds (`rbitcoin:crates/rbitcoin-net/src/peers.rs:4616-4646`). It hears of them as soon as it answers (LA-057), but while it catches up with the chain it takes blocks only from the peers of `-connect` or of its own address book (`rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:297-312`), and a node that knows no other address takes itself for caught up and gets the chain from the added peer the slow way, at most 16 blocks at a time (`rbitcoin:crates/rbitcoin-node/src/run.rs:2341-2352`, `:2698-2733`; `rbitcoin:docs/operator/operations.md:817-826`) | the node: it has no key for such a peer |
| A peer of `-connect` or `-addnode` that is given by its name | Without a proxy the node looks the name up every two seconds, also while it is connected, and takes the first IPv4 address of the answer; when that is not the one it is connected to, it leaves that peer for it (`rbitcoin:crates/rbitcoin-net/src/service.rs:264-282`; `rbitcoin:crates/rbitcoin-net/src/peers.rs:4276-4293`, `:4622-4646`, `:5046-5052`). Core looks a name up only when it is not connected to it, and tries all its addresses (`core:src/net.cpp:411-432`, `:3132-3136`). And a name that has no address yet when the node starts is not waited for: the node takes itself for caught up and gets the chain the slow way, at most 16 blocks at a time, until it is started again (`rbitcoin:crates/rbitcoin-node/src/run.rs:2162-2180`, `:2698-2733`; `rbitcoin:docs/operator/operations.md:817-826`) | the node (`11` U45, U46) |
| A peer that speaks only the old transport | The node opens every connection with BIP 324 and has no other way (`rbitcoin:crates/rbitcoin-net/src/peer.rs:1363-1404`), so it never gets to such a peer, not to one that `-connect`, `-addnode` or the `addnode` RPC names either. Core connects again without it (`core:src/net.cpp:1976-1987`, `:2618-2620`) | the node (`11` U25) |
| Which peers are told an `-externalip` | Core tells a peer the best address it has for that peer's network, and none during the initial download (`core:src/net.cpp:164-196`, `core:src/net_processing.cpp:5745-5764`). The node tells it the first one named of the peer's kind (IPv4 and IPv6 are one kind) and does not look at the download; an IP address only while it has a listener that is not Tor's, and not to an IPv4 or IPv6 peer that it dialled through `-proxy`, which it takes for one of Tor's (`rbitcoin:crates/rbitcoin-net/src/peers.rs:918-1010`, `:1031-1080`, `:2998-3018`; `-discover` row) | open |
| The address that others find the node at | With `-discover=1`, its default, Core announces the addresses of the machine's interfaces when it listens on any address (`core:src/init.cpp:2289-2314`, `core:src/net.cpp:3456-3466`), and tells a peer at times the address that this peer has reported, one that came in too, then with the port it connected to (`core:src/net.cpp:241-269`). The node does not look at the interfaces. It tells a reported address to the IPv4 and IPv6 peers it dialled, not through `-proxy`, at the port of its first listener; where that is the wrong one, or there are only such peers through `-proxy`, it tells none, and `debug.log` says so (`-discover` row). A reported address is not among the `localaddresses` of `getnetworkinfo` | the node (`11` U40). An `-externalip` names the address |
| How a peer is shown that Tor or the I2P router brought | Core shows it as one of that network, the one of I2P with its address (`core:src/net.cpp:610-613`, `:3312`, `core:src/rpc/net.cpp:261`). In `getpeerinfo` it is a peer from 127.0.0.1 in the network `ipv4` here (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:98`, `:114`). `addrbind` is the address of the listener for every peer that came in, so `0.0.0.0` or `[::]` for one on any address, not the address the peer connected to (`:99`; `rbitcoin:crates/rbitcoin-net/src/service.rs:591-603`; `core:src/net.cpp:1778`) | the node (`11` U34, U35) |
| A peer that was sent away for what it did | The node refuses every connection from its address for a day, also at a listener or for a network that has `noban`, and does not dial it for a `-connect` or `addnode` either (`rbitcoin:crates/rbitcoin-net/src/service.rs:542-547`, `:743-746`; `rbitcoin:crates/rbitcoin-net/src/peers.rs:3537-3541`, `:3605-3638`). Core lets one with `noban` in, any other while there is room, and dials those that somebody named (`core:src/net.cpp:1826-1840`, `:3127-3134`) | the node (`11` U39) |
| The limit on open files | Core's rule, numbers and texts (LA-050). But Core counts for one process that holds everything, and here the peers and the RPC clients are held by two, each with the whole limit. The node raises its own limit further, to 16384 or as far as the machine lets it (`rbitcoin:crates/rbitcoin-node/src/cli.rs:305`, `rbitcoin:crates/rbitcoin-store/src/file.rs:1965-2028`). Its store needs about a thousand by its own words (`:2014-2021`), where Core sets 150 aside, and near the limit it takes no new inbound peer (`rbitcoin:crates/rbitcoin-net/src/listen.rs:84-118`). So on a machine that allows few, 1024 for example, it may hold fewer peers than the number Core's warning names | none |
| Undoing `-prune` or `-blocksdir` | Core starts without `-prune` again as long as it has pruned nothing, and with `-reindex` it takes a pruned data directory back to the whole chain (`core:src/node/chainstate.cpp:55-59`). Here one start with `-prune` is enough, and the node's directory has to be removed to get back; the launcher says so (LA-055). A changed `-blocksdir` asks for block files that were moved by hand in both; the node notes that they are elsewhere, so that a file has to be removed too when they are back | the node: it cannot fetch the dropped signatures again |
| A full disk | Core looks before it writes (LA-056). Here the launcher looks every ten seconds, and a node that fills the disk faster stops on its own error; what it has written before is kept | the node (`11` U47) |
| The first download of signet and testnet4 | Core checks no scripts up to the block that it has as `-assumevalid` default for them. The node has no such block there, on purpose, and checks every script (`rbitcoin:crates/rbitcoin-consensus/src/params.rs:651-667`), so the download takes longer. `debug.log` says so at each start (D12) | none: it checks more than Core, not less |
| Rate limiting (`-logratelimit`) | Core limits each source location of its unconditional lines to 1 MiB an hour (`core:src/logging.h:66-68`). Ours limits each child's stderr to 10,000 lines a minute, debug categories too, and `-logratelimit=0` does not lift that (LA-214); the launcher's own lines are not limited. `-logratelimit=0` logs Core's `Log rate limiting disabled` (`core:src/init.cpp:1550-1557`) | open |
| Lines kept before the log file is open | Capped as in Core at 1,000,000, with Core's `Early logging buffer overflowed, %d log lines discarded.`, but a line counts as its message bytes plus 64 where Core counts the memory of the entry (`core:src/logging.cpp:378-383`, `:444-461`) | none: it is a limit on our own memory, and a start does not come near it |
| Mock time in log lines (`-mocktime`) | Core appends ` (mocktime: %s)` to the timestamp (`core:src/logging.cpp:322-324`); the launcher's lines show none. It knows the time of `-mocktime`, but not the one a later `setmocktime` sets, and an old mock time would be worse than none | open |
| The help text of LA-002 | No `-rbw` group and no bracketed notes. The six options of §2.4 that exist are registered, hidden; the others are not (one of them is `Invalid parameter`). The help is Core's, byte for byte but for the two lines that name the client, its lines 1 and 3 (`core:src/bitcoind.cpp:141`, `:152`). The group needs a category of our own in `rbw-args`, whose categories are Core's | open (the group, the other options, and the bracketed notes, which step S22 did not add) |

## 4. The node side and managed mode

### 4.1 What `rbitcoin-node` does (at `9de2ab150`)

Paths below are under `rbitcoin:crates/rbitcoin-node/src/` unless given in full.

| Fact | Source |
|---|---|
| A flag `--kebab-name` is the conf key `kebab_name`; keys are lower-cased and `-` becomes `_` | `rbitcoin:crates/rbitcoin-node/src/cli.rs:581-639`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1481` |
| The conf file is merged first, then command-line keys: the command line wins | `rbitcoin:crates/rbitcoin-node/src/cli.rs:30-52`, `:489` |
| Conf syntax: `key=value`; `#` and `;` comments only at the start of a line; no sections; an unknown key is fatal (`conf {path}:{line}: unknown key`). The file is read as UTF-8 text, and each line and both sides of its first `=` are trimmed of white space | `rbitcoin:crates/rbitcoin-node/src/config.rs:1411-1475` (the reading and trimming `:1411-1422`), `:1465-1470` |
| 117 distinct key strings in `apply_kv`'s top-level arms (114 arms), counting the aliases `trustpeer` and `net_permissions` and the refused `rpcuser`/`rpcpassword` | `rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2160` |
| `--version` prints `rbitcoin-node <version>` | `rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98` |
| An unknown flag prints ``error: unknown argument `--k` `` and exits 2. A configuration error exits 2 (`error: ...`), or 1 for an init error (`Error: ...`). A failure while running exits 1: init and lock errors print `Error: ...` on stderr, others go to the log | `rbitcoin:crates/rbitcoin-node/src/cli.rs:181-188`, `:318-372`, `:642-662`; `rbitcoin:crates/rbitcoin-node/src/error.rs:15-16`, `:33` |
| One datadir per network, never a per-network subdirectory; it holds `store/`, `mempool/`, `peers`, `network`, `rpc.token`, `rpc.sock`; the `network` marker refuses a datadir of another network or signet | `rbitcoin:docs/operator/operations.md:354`; `rbitcoin:docs/core-functional.md:40-45` |
| A datadir and store the node creates get mode 0700 (an existing directory is left as it is) | `rbitcoin:crates/rbitcoin-node/src/config.rs:1322-1396` |
| Its own `.lock`: `<datadir>/.lock`, `O_NOFOLLOW`, mode 0600, BSD `flock(LOCK_EX \| LOCK_NB)`, message `Cannot obtain a lock on directory %s. rbitcoin is probably already running.` | `rbitcoin:crates/rbitcoin-node/src/lock.rs:27-55`, `:75-138` |
| SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2 all request shutdown; there is no other handler | `rbitcoin:crates/rbitcoin-node/src/run.rs:182-241` |
| The health listener binds first, before the store opens, and answers in every phase: `/healthz` (always 200), `/readyz` (200 only when following the tip), `/progress`, `/metrics`; use `/healthz` for liveness, never `/readyz` | `rbitcoin:crates/rbitcoin-node/src/run.rs:615-636`; `rbitcoin:docs/operator/operations.md:547-567`, `:594-595` |
| RPC: `rpc` opens the unix socket `<datadir>/rpc.sock`; `rpc_listen` adds TCP with the Bearer token `<datadir>/rpc.token`; neither is on by default | `rbitcoin:crates/rbitcoin-node/src/config.rs:1290-1321`, `:1831-1842`; `rbitcoin:crates/rbitcoin-node/src/run.rs:248-256` |
| RPC (socket and TCP together) binds **before** a catch-up that may wait for peers, otherwise **after** catch-up | `rbitcoin:crates/rbitcoin-node/src/run.rs:1149-1173`, `:1507-1510`; `rbitcoin:docs/operator/operations.md:547-550` |
| A socket at a custom `rpc_socket` path gets mode 0660, the default one 0600 | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:415` |
| The token file `<datadir>/rpc.token` (or `rpc_token_file`) is read, or minted with mode 0600, whenever any RPC listener is on, the unix socket alone included; only the TCP listener asks for it | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:320`, `:394`, `:450`; `rbitcoin:crates/rbitcoin-rpc/src/auth.rs:166-184`, `:221-266` |
| The health listener is bound and its address published before the datadir lock is taken, so a second node started on a held datadir with a health port of 0 replaces `run/health.addr` and only then fails on the lock | `rbitcoin:crates/rbitcoin-node/src/run.rs:619-631`, `:409-411` |
| Bound listeners are published in `<datadir>/run/<name>.addr`, with the kernel's port when port 0 was asked | `rbitcoin:crates/rbitcoin-node/src/run.rs:2863-2864`, `:2885-2899` |
| A published address is written to `<name>.addr.tmp` and renamed into place, so each start's file is another inode. Nothing removes the file when the node stops: the one of the last run is there when the next begins | `rbitcoin:crates/rbitcoin-node/src/run.rs:2889-2907` |
| The unix socket is bound at its path as given. A path too long for a unix socket fails the bind, which ends the start unless a TCP listener is up | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:413-440` |
| Init and lock errors are printed with `eprintln!`, which panics when standard error cannot be written. After a run that ended in order the exit status is 0 | `rbitcoin:crates/rbitcoin-node/src/cli.rs:642-648`, `:363-369` |
| A configured listener that cannot bind ends the run with exit 1 when its turn comes, which can be after catch-up | `rbitcoin:docs/operator/operations.md:558-560` |
| `startup_notify` runs `sh -c` and **waits** for it; `alert_notify` fires from inside an RPC that computes warnings, once per process, and does not sanitize the message | `rbitcoin:crates/rbitcoin-node/src/run.rs:1554-1563`; `rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:135-160` |
| Environment knobs, among them `RBITCOIN_TEST_DROP_STORE`, `RBITCOIN_SH_FORCE_REBUILD`, `RBITCOIN_RPC_PACKAGE_DIALECT`, `RBITCOIN_RPC_WAIT_TIP_IDLE`; the log level falls back to `RBITCOIN_LOG` / `RUST_LOG`; `RBITCOIN_DEBUG_LOG` copies log lines to a file | `rbitcoin:crates/rbitcoin-node/src/config.rs:342-389`; `rbitcoin:crates/rbitcoin-node/src/cli.rs:267-373`, `:402`; `rbitcoin:crates/rbitcoin-log/src/lib.rs:4-8`, `:67`, `:198-205` |
| Logs go to stderr | `rbitcoin:docs/operator/operations.md:405-421` |
| The default P2P bind is loopback | `rbitcoin:crates/rbitcoin-node/src/config.rs:20-27`; `rbitcoin:docs/operator/operations.md:70` |
| With `connect` the node dials nobody else once it has caught up: it does not fill up from its `peers` file then. While it catches up it dials the `connect` targets first and after them rows of that file, until it has 8 peers or more. A target that the file could not hold as one to dial is left out there: a name behind a proxy, and an address of a network that `only_net` leaves out or that has no proxy or router. As long as nobody can be dialled, the catch-up goes on without end (LA-052, §3.3) | `rbitcoin:crates/rbitcoin-node/src/run.rs:1884-1890`, `:3870-3873`, `:2742-2754`; `rbitcoin:crates/rbitcoin-ibd/src/ibd/dial.rs:287-312`; `rbitcoin:crates/rbitcoin-net/src/seeds.rs:534-549`; `rbitcoin:crates/rbitcoin-ibd/src/ibd/mod.rs:715-733` |
| Without `connect`, the node dials the addresses of its `peers` file whatever `no_seeds` says: the file is loaded at start, and the outbound refill at start and at every refill wake picks from it unless `connect` or `trust_peer` is set. `no_seeds=1` stops the DNS and fixed seeds and the stale-tip pass only. No key makes the node dial nobody (D21, §8) | `rbitcoin:crates/rbitcoin-node/src/run.rs:993-1012`, `:1429-1433`, `:1843-1846`, `:1888-1891`, `:2097-2102`, `:3864-3889` |
| A configured `tor_control` that cannot be connected to or authenticated with ends the start with an error: the node connects once, at start, and does not retry, where Core's `TorController` logs and retries with a growing delay (`core:src/torcontrol.cpp:710-725`). An empty value is `127.0.0.1:9051`; with `tor_control_password` the node signs in with that, whatever Tor asks for; without it, it needs `SAFECOOKIE` and reads the cookie at `tor_control_cookie` or `/run/tor/control.authcookie`. Without `tor_control` the two keys do nothing | `rbitcoin:crates/rbitcoin-node/src/run.rs:886-898`; `rbitcoin:crates/rbitcoin-node/src/tor_control.rs:42-47`, `:63-124`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1574-1596` |
| Every conf key and value is trimmed of white space when the file is read | `rbitcoin:crates/rbitcoin-node/src/config.rs:1422` |
| Block templates reserve a fixed 8000 weight units, Core's default `-blockreservedweight`, and are filled up to the consensus limit; there is no key for either | `rbitcoin:crates/rbitcoin-mempool/src/graph.rs:1100-1108` |
| With no `listen` line the node listens on loopback at the network's default port, and on nothing when an onion bind is set. `listen` takes `0`, `false`, `off`, `no` or `<ip>:<port>[=onion]`; each plain value adds a listener, the same address twice is the init error `Duplicate binding configuration`, and there is one `=onion` bind, on a specific address with a port other than 0. `net_permission_bind` is a listener too | `rbitcoin:crates/rbitcoin-node/src/config.rs:201-211`, `:1508-1524`, `:833-864`, `:1919-1934` |
| The node goes by its first plain `listen` line. At that port of 127.0.0.1 the I2P router brings it the peers of `i2p_accept_incoming`, and Tor those of `listen_onion` where no listener is `=onion`; `discover_from_peers` announces that port, and nothing where the line is on loopback; with `cjdns_reachable` the node announces its address, if it is one of CJDNS and not named. With port 0 the kernel picks one, and that is the port that counts. Without such a line, but with an `=onion` one, the node announces no IP address of `external_ip` | `rbitcoin:crates/rbitcoin-node/src/config.rs:199-219`, `:833-846`; `rbitcoin:crates/rbitcoin-node/src/run.rs:677-700`, `:821-838`, `:919-958`, `:3988-4015` |
| While Tor or the I2P router may bring peers to that listener, or an onion address is named in `external_ip` with no `=onion` listener, a `net_permission` rule holds for no connection from loopback; the permissions of a `net_permission_bind` listener do | `rbitcoin:crates/rbitcoin-net/src/peers.rs:2598-2633` |
| With `max_inbound=0` the first listener is not opened, and every other one is, with one slot | `rbitcoin:crates/rbitcoin-node/src/run.rs:677-683`, `:709-722`; `rbitcoin:crates/rbitcoin-net/src/peer_dos.rs:36-39` |
| The node's listeners are made with `SO_REUSEADDR` and without `IPV6_V6ONLY`, so a `[::]` listener takes IPv4 too where the kernel's default is dual stack (LA-072) | `rbitcoin:crates/rbitcoin-net/src/listen.rs:26-42` |
| `proxy`, `onion`, `tor_control` and `i2p_sam` take `<ip>:<port>` only: no host name and no unix socket. The node has one proxy for every network and one for onion addresses, and sends onion connections through `proxy` when `onion` is not set; `only_net=onion` needs one of the two | `rbitcoin:crates/rbitcoin-node/src/config.rs:2180-2186`, `:1568-1603`, `:106-111`, `:1137-1145`; `rbitcoin:crates/rbitcoin-net/src/socks.rs:150-159`, `:283-291` |
| `listen_onion` needs inbound slots (`max_inbound` above 0) and `tor_control`; `i2p_accept_incoming` needs `i2p_sam` and a P2P listener to forward to | `rbitcoin:crates/rbitcoin-node/src/config.rs:1176-1207` |
| `connect` takes `host[:port]` with no white space or `/`; `external_ip` an IP or onion address, with or without a port | `rbitcoin:crates/rbitcoin-node/src/config.rs:2274-2308`; `rbitcoin:crates/rbitcoin-net/src/netaddr.rs:303-326` |
| `net_permission` takes an address with a prefix length, not a netmask; the permission names are Core's | `rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:190-282` |
| `v1` is a permission of the node's own, for a `net_permission_bind` on a loopback or private address at a port that neither the first plain listener nor the `=onion` one has. That listener takes v1 connections and those of v2, every other one v2 only. `getpeerinfo` lists it among a peer's `permissions` | `rbitcoin:crates/rbitcoin-net/src/net_permissions.rs:320-341`; `rbitcoin:crates/rbitcoin-node/src/config.rs:967-1006`, `:1919-1934`; `rbitcoin:crates/rbitcoin-net/src/v1.rs:210-238` |
| The node ends the connection to a peer that asks for its mempool or sends a bloom filter, whatever permissions it has | `rbitcoin:crates/rbitcoin-net/src/peer.rs:4630-4633`, `:8528-8534` |
| `milestone` is a block height (0 turns the skipping of script checks off); `max_outbound` is at least 1; the only self-stop is `max_run_secs`, a duration | `rbitcoin:crates/rbitcoin-node/src/config.rs:787-801`, `:2015-2029`, `:2080-2085` |
| Amounts (`min_relay_tx_fee`, `block_min_tx_fee`) are BTC with at most 8 decimals | `rbitcoin:crates/rbitcoin-node/src/config.rs:31-64` |
| `test` takes `bip94` only; `test_activation_height` is refused on any network but regtest; `signet_challenge` on any network but signet | `rbitcoin:crates/rbitcoin-node/src/config.rs:1884-1891`, `:928-934`; `rbitcoin:crates/rbitcoin-consensus/src/params.rs:464-481` |
| The user agent is `/rbitcoin:<version>(<c1>; <c2>)/`, at most 256 bytes, the comments free of `/ : ( )` and of anything but ASCII | `rbitcoin:crates/rbitcoin-primitives/src/lib.rs:67-102` |
| On our own deployment, a SIGTERM mid catch-up takes 40-125 s, a SIGKILL there can corrupt the store or index, and SIGHUP/SIGUSR are never sent (the units cite upstream #1350, #1351, #1358, #1361) | `rbitcoin-mainnet.service:36-38`; `rbitcoin-signet.service:32-34` |

### 4.2 Requirements (managed mode)

- **LA-060** The launcher MUST run `<node> --version` before anything else in managed mode, and refuse a version
  its versioned key table does not list: `Error: rbitcoin-node <v> is not a supported version`. The table, one
  file per supported release, gives each conf key its type, default, restart cost and one-way flag (plan, "GUI").
  As built at step S10 of `docs/m0-plan.md`: the probe runs with the environment and the process group of
  LA-062 and `/dev/null` as its standard input. It MUST print exactly one line, `rbitcoin-node <version>`, the
  version of at most 32 letters, digits, `.`, `+` and `-`, and exit with status 0 within 10 seconds, a number
  of ours. A probe that does not finish in that time is killed outright: it is not a running node with a store
  to close, and LA-069's rule against SIGKILL is about that one. A binary that cannot be started, no answer in
  time, a status other than 0 and any other output are init errors, each with a text of its own; a probe that the
  signal which asked for shutdown ended while it was being started is a requested shutdown instead (LA-215).
  The table is data of this repository, because the node has no machine-readable list of its keys (upstream issue
  rbitcoin#2234): `conformance/data/rbitcoin-<commit>/conf-keys.txt`, read from the top-level arms of
  `apply_kv` by `conformance/tools/gen_node_keys.py`, and beside it the hand-kept `launcher-keys.txt` with the
  type of each key the launcher writes. One release is supported, 0.10.3 at `9de2ab150`. A binary
  built from another commit can print the same number, so the version says which table applies, not that the
  binary is that commit. The defaults and limits of the keys that `-rbwnode-*` sets are in the table that the GUI
  shares (LA-184). *Verified by:* `probe:node-version-line`, `differential`, the launcher's spawn
  tests.
- **LA-061** The node MUST be started as `rbitcoin-node --conf <net datadir>/rbw-node.conf` (D6). The file is
  written after the lock, mode 0600, through a temporary file and rename, and holds only keys of the table:
  `datadir`, `network`, `rpc=1`, `health_listen`, the keys of §3, and the user's `-rbwnode-*` keys (LA-058). A value
  holding CR, LF or NUL is refused. No key can come from two options: there is no `-rbwnode-` name for one that a
  Core option sets. As built at step S10 of `docs/m0-plan.md`: the node reads the file as UTF-8
  text and trims what it reads (§4.1), so a value is written only if the node will read back exactly what was
  meant. Besides CR, LF and NUL the launcher MUST refuse a value that is not valid UTF-8, one that begins or
  ends with white space, and one that does not fit the type its key has in the table (`0` or `1`, an integer,
  an absolute path, an IP address with a port, a network name). The refusal is an init error before the node
  is started, `Cannot write the configuration of rbitcoin-node <v>: the value of <option> for the key <key>
  <what is wrong>`. It names the option and the key and MUST NOT show the value (LA-027). A key without a type
  in the table cannot be written at all. A temporary file left by an earlier run is removed, never written
  into, so that its mode cannot become the file's. *Verified
  by:* `probe:no-secret-on-argv`, `differential`, the launcher's spawn tests.
- **LA-062** The node MUST start with a cleared environment plus `PATH` and the allow-list of its version's table.
  `RBITCOIN_TEST_*`, `RBITCOIN_RPC_PACKAGE_DIALECT`, `RBITCOIN_RPC_WAIT_TIP_IDLE`, `RBITCOIN_LOG`, `RUST_LOG` and
  `RBITCOIN_DEBUG_LOG` are never inherited (conformance: §8). The `PATH` MUST be a constant of the launcher,
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, and not the launcher's own: the launcher reads
  three variables of its environment and no other (LA-100), and what the caller's `PATH` holds must not decide
  which program a command of the node's resolves to. The allow-list of the supported release is empty: the
  node's own crates read `RBITCOIN_*` variables and `RUST_LOG` and no other variable (§4.1). One variable the
  launcher sets by itself, in a start in which LA-058 asks for it: `RBITCOIN_SH_FORCE_REBUILD=1`. Every process the
  launcher starts, the version probe of LA-060 and the children of LA-209 included, MUST also be given a
  process group of its own. A signal that is sent to the launcher's process group, as a terminal's Ctrl-C is to
  the whole foreground group, then reaches the launcher alone, and the launcher decides when and how each child
  is told to stop (LA-069, LA-213). One module of the launcher makes every command and applies both rules
  there (`06` SE-012). *Verified by:* `probe:node-env-scrub`, the launcher's spawn tests (the node's environment as
  it reads it; every other child's, read from inside it before its own code runs:
  `every_child_starts_with_the_constant_environment_alone`).
- **LA-063** The node's RPC is its unix socket only (D7). The socket's directory MUST be mode 0700. If
  `<net datadir>/rbitcoin/rpc.sock` is too long for a unix socket path, the launcher sets `rpc_socket` to a path
  in a fresh 0700 directory under `$XDG_RUNTIME_DIR`, knowing the node makes that socket 0660. With
  `-rbwnoderpcport`, `rpc_listen=127.0.0.1:<port>` is added. As built at step S10 of `docs/m0-plan.md`: "too
  long" is more than 107 bytes. `sun_path` has 108 and holds the path with its final NUL (`unix(7)`), and the
  node binds the path as it is given and fails on a longer one (§4.1). Up to 107 bytes the node's own default
  socket is used and no `rpc_socket` is written; its directory is the node datadir, which the launcher creates
  with mode 0700 and MUST refuse to start on when it exists with any access for group or others (`The node
  data directory '<dir>' has mode <mode>: it must be a directory no other user can enter (0700)`), changing
  nothing in it (LA-065). Beyond 107 bytes the directory is named `rbw-<launcher pid>-<8 hex digits>`, the
  digits from the kernel's random source, so that another user cannot take the name first. It MUST be made
  with `mkdir`, which neither follows a link nor takes over a name that exists, and with mode 0700, which is
  checked afterwards. It is made under `$XDG_RUNTIME_DIR` when that is set to an absolute path and the socket's
  path in it fits, and under `/tmp` otherwise, also when it cannot be made in `$XDG_RUNTIME_DIR`. At shutdown,
  after the node is gone, the launcher removes the socket the node left there and then the directory, which
  must be empty by then: it MUST NOT delete recursively. A launcher that is killed outright leaves the
  directory and the socket in it behind. Nothing of ours removes them later; the next start makes a new
  directory. *Verified by:* `probe:node-socket-path-limit`, the launcher's spawn tests.
- **LA-064** The launcher MUST always set `health_listen` (plan, "GUI") on loopback with port 0 and read the bound
  address from `run/health.addr`. The node does not remove that file when it stops, so the one of the last run
  is there when the next begins (§4.1). The launcher MUST take only a file that is new since it started the
  node, which it tells by the file's inode and modification time: the node writes a temporary file and
  renames it into place (`rbitcoin:crates/rbitcoin-node/src/run.rs:2889-2907`). It MUST NOT remove the old
  file (LA-065). An address that is not loopback, or whose port is 0, is not taken: the launcher asked for a
  loopback listener and connects nowhere else on the file's word. For a graphical interface that has started the
  launcher it MUST also set `metrics=1`, which adds `/metrics` to that listener, and tell the interface the address
  (`08` D11). From the node's start to the first answer
  of `/healthz` (LA-067) the launcher allows 60 seconds, a number of ours; the node binds this listener before
  anything that can take long (§4.1). After that the start fails with an init error, `rbitcoin-node did not
  publish its health address in time.` or `rbitcoin-node does not answer /healthz at <address>.`, each
  followed by the path of the node's log, and the node is stopped per LA-069. *Verified by:*
  `probe:node-health-port0`, the launcher's spawn tests (the file of an earlier run; the 60 seconds are not
  tested).
- **LA-065** The node datadir MUST be `<net datadir>/rbitcoin/` (D5). A `network` marker that does not match is
  relayed as the node's error; the launcher MUST NOT edit or delete anything in that directory but the node's
  address book, as LA-052 says. Two things there are the launcher's own: it creates the directory, mode 0700, when
  it is missing (LA-063), and it creates `node.log` there, cuts it down by the rule of LA-066 and opens it for
  appending. Beyond that it only reads: `run/health.addr` (LA-064) and, when the node has exited, `node.log`
  (LA-066). *Verified by:* `probe:node-network-marker`, the launcher's spawn tests.
- **LA-066** The node's stdout and stderr MUST go to `<net datadir>/rbitcoin/node.log` (D17), shrunk by Core's
  `-shrinkdebugfile` rule. The errors with which it ends before it is serving are also relayed per LA-011.
  The node MUST be given the file itself as its standard output and standard error, opened for appending with
  mode 0600, and not a pipe that the launcher copies from. The node prints its init and lock errors with
  `eprintln!`, which panics when standard error cannot be written
  (`rbitcoin:crates/rbitcoin-node/src/cli.rs:642-648`): with a pipe, a node whose launcher was killed would
  lose its log and could fail in the middle of the orderly stop that LA-070 exists for. The launcher therefore
  writes nothing into `node.log`, and reads the lines to relay back from it. When the node has exited without
  being told to, the launcher takes its errors out of what it wrote in this run and prints each as `Error:
  rbitcoin-node: <text>`, before the error of LA-068:
  - The lines that start with `Error:`.
  - The line for a chain whose tip is from the future, which the node writes without that word
    (`rbitcoin:crates/rbitcoin-node/src/error.rs:10`, `:34`). It speaks of options that the user did not give, so
    Core's text MUST be given in its place, with no `rbitcoin-node: ` before it: `The block database contains a
    block which appears to be from the future. This may be due to your computer's date and time being set
    incorrectly. Only rebuild the block database if you are sure that your computer's date and time are correct.`
    (`core:src/node/chainstate.cpp:249-255`). Core goes on with `Please restart with -reindex or
    -reindex-chainstate to recover.` (`core:src/init.cpp:1918-1924`), which is left out: they rebuild nothing here.
  - Where there is neither and the node ended with status 1, the last line that it logged at level `ERROR`. That is
    where it puts most of its errors, such as those of a damaged store or of one that another version made
    (`rbitcoin:crates/rbitcoin-node/src/cli.rs:642-648`).

  Some of the node's texts tell the user to wipe the datadir. To the user that is the launcher's own `-datadir`,
  which has the wallets. The launcher MUST therefore add to a text with that word which directory the node means,
  and that no wallet is in there unless `-walletdir` or `-wallet` put it there.
  The launcher keeps the file's length from the start of the run, searches at most the last 64 KiB and gives at
  most four errors. Each text is cut to 512 bytes and its control characters are replaced, since it is another
  program's. The node's configuration errors are not relayed (they start `error:` and end with status 2, §4.1): the
  error of LA-068 names the status and the log's path. "Before the node is serving" is known to the launcher only
  from step S14 of `docs/m0-plan.md` on, when the edge reports it (LA-067); until then every unexpected exit
  relays. *Verified by:* `test/functional/feature_config_args.py`, `differential`, the launcher's spawn tests.
- **LA-067** Liveness MUST be judged by `/healthz` only. "Node serving" is judged by the edge, not by the
  launcher, which sends the node no RPC of its own: it is the first successful `getblockchaininfo` over the node
  link whose `chain` is the launcher's chain, and the edge reports it with `node_serving` (LA-211; `06` §3.1). A
  node that answers for another chain MUST NOT be reported as serving. The first time, the edge gives the node the
  time of `-mocktime` between the two, and names it the peers of `-addnode` after the report (LA-057). As built at
  step S13 of `docs/m0-plan.md`:
  the edge asks once a second for as long as the node does not serve, and sends `node_serving` each time the node
  starts to answer, not once in a run: after a node whose socket refused a connection has come back, the message
  comes again. The edge MUST NOT send it before `listeners_bound`; it starts asking only when that message is
  sent, with a listener or without one, so the order LA-211 gives always holds. The launcher MUST take every
  `node_serving` as "the node serves now" and none of them as an error. Nothing tells it that the node stopped
  serving: that is `/healthz`'s to show and LA-068's to act on. For a node of another chain the edge logs one
  warning and goes on asking. The launcher MUST hand the edge the node
  link and the health address before the node serves, and does so by putting both in the edge's configuration.
  In managed mode it therefore waits for `run/health.addr` (LA-064) before it sends `edge_config`: the node
  binds and publishes its health listener first, before it takes its datadir lock or opens its store
  (`rbitcoin:crates/rbitcoin-node/src/run.rs:619-631`, `:409-411`), so that wait does not depend on catch-up. A
  wallet process is handed both the same way (M1). Warmup and `-28` answers are then `01` TR-070 and TR-071 and
  `04` §8. The launcher's own part as built at step S10 of `docs/m0-plan.md`: with the first 200 from
  `/healthz` the node is up, and the launcher logs `rbitcoin-node is up: health listener <address>, RPC socket
  <path>` and holds both for the edge. While the node runs the launcher asks `/healthz` every 10 seconds,
  allowing 2 seconds for a request, and logs a change: a warning when the node stops answering, a line when
  it answers again. It MUST NOT act on a node that does not answer: it neither starts it again (LA-068) nor
  signals it (LA-069). It never asks `/readyz`. *Verified by:* `test/functional/interface_rpc.py`,
  `probe:node-rpc-late-bind`, the launcher's spawn tests (the first answer; the polling's log lines are not
  tested).
- **LA-068** An unexpected node exit MUST start LA-010 and end with exit status 1. The launcher MUST NOT restart
  the node itself. The error is `rbitcoin-node exited unexpectedly (<exit status N, or signal N>). Its log is
  <path>.`, after the lines relayed per LA-066. A node that ends with status 0 without having been told to
  stop is unexpected too. *Verified by:* `differential`, the launcher's spawn tests.
- **LA-069** The node MUST be stopped with SIGTERM only, never SIGKILL, SIGHUP, SIGUSR1 or SIGUSR2, and the
  launcher MUST wait with no deadline, logging `/progress` every 10 s. A supervisor's own timeout is the supervisor's business.
  The node's exit status after SIGTERM decides LA-008's "completed". The signal is sent once, to the node's
  process and not to its group; a further request to shut down sends nothing more. Status 0 is a completed
  stop. Any other status, and the end by any signal but the one of case (a), is the error `rbitcoin-node did
  not stop cleanly (<exit status N, or signal N>). Its log is <path>.`, after the lines relayed per LA-066.
  Two cases the exit status does not settle by itself. (a) A node that is ended by the launcher's SIGTERM
  itself, because the signal found it, or the shim of LA-070 before it, without a handler yet: that MUST count
  as a completed stop. The node went on request, and Core exits 0 when it is stopped during its own start
  (LA-008). The same holds for the shim that the SIGINT which asked for this shutdown ended while it was being
  started, still in the launcher's process group (LA-215). (b) A node that is found gone when the launcher comes
  to stop it, shutdown having been requested already: a service manager that stops a whole unit signals every
  process in it (systemd's default `KillMode=control-group`), the node included. Once shutdown is requested the
  launcher MUST therefore look for that request before it looks for the node's exit, and MUST judge a node that
  has ended by its status exactly as after its own SIGTERM, not as the unexpected exit of LA-068. *Verified by:*
  `probe:node-stop-during-catchup`, `probe:node-sigterm-exit-code`, the launcher's spawn tests.
- **LA-070** The node SHOULD get `PR_SET_PDEATHSIG = SIGTERM`, so that a launcher killed outright still leads to
  an orderly node stop. As built at step S10 of `docs/m0-plan.md`, without `unsafe` (`06` SE-050): a process
  can set that signal only for itself, so it has to be set between `fork` and `exec`, and the standard
  library's hook for that point is `unsafe`. The launcher therefore starts ITSELF once more, as a shim that
  sets the signal on itself, checks that its launcher is still there, and replaces itself with the node
  through the safe `exec` call. The setting survives `exec` (`prctl(2)`); the node is the same process, the
  child the launcher started. The shim MUST be entered when `argv[0]` is exactly `rbw-launcher/node-shim/` and
  in no other way: no option, configuration file or `settings.json` entry reaches `argv[0]`, and the name ends
  in `/`, which no path of an executable file does. The launcher starts it as `/proc/self/exe`, its own
  executable whatever has happened to its name on disk. The shim MUST refuse to start the node unless four
  checks pass: (1) its arguments are the launcher's process id in plain decimal and the program by an
  absolute path; (2) setting the parent-death signal succeeded; (3) after that, its parent is the process its
  arguments name, which is the race `prctl(2)` describes: a launcher that died before the call has sent no
  signal, the shim then has another parent, and it exits instead of starting a node nobody watches; (4) that
  parent runs the very executable file the shim is, the same device and inode behind `/proc/<pid>/exe` and
  `/proc/self/exe`, so that a program which forges `argv[0]` gets nothing executed. A refusal is one `Error:`
  line on the shim's standard error, which is `node.log`, and exit status 1; the launcher relays it like a
  line of the node's (LA-066). The signal follows the THREAD that forked the child, not the process
  (`prctl(2)`): the launcher MUST start the node from a thread that lives as long as the launcher does. Today
  it has one thread. Check (4) depends on `/proc`, and on the launcher being dumpable: the executable of a
  process that is not dumpable cannot be read through `/proc` by its own children. Step S16 of
  `docs/m0-plan.md` (`06` §7) MUST keep the launcher dumpable or replace that check. *Verified by:*
  `probe:pdeathsig`, `probe:effect-killed`, the launcher's spawn tests (a launcher killed with SIGKILL; a shim started
  by another program).
- **LA-071** The launcher MUST NOT set the node's `alert_notify` or `startup_notify` (D8). As built at step S10
  of `docs/m0-plan.md`: neither key has a type in the launcher's table (LA-060), a key without one cannot be
  written (LA-061), and `conformance/tools/gen_node_keys.py --check` fails if either is ever listed there.
  *Verified by:* `probe:no-secret-on-argv` (conf content check).
- **LA-072** Before starting the node, the launcher SHOULD test-bind every TCP address the node will listen on, so a
  busy port fails the start instead of ending the run after catch-up. *Verified by:* `probe:effect-bind`,
  `differential`, the launcher's spawn tests. As built (S22), after the conf lines are checked and before the file is
  written: every line that is a TCP listener with a port other than 0 (the P2P `listen` lines, `=onion` included,
  `net_permission_bind`, `rpc_listen`, the servers of LA-058; `health_listen` has port 0) is bound, all held at once
  and then let go, with sockets made as the node makes its own, `SO_REUSEADDR` and no `IPV6_V6ONLY`
  (`rbitcoin:crates/rbitcoin-net/src/listen.rs:26-42`). An address bound by two lines, a `-whitebind` that a `-bind`
  names too, is bound once. Two outcomes correct the lines rather than fail, each logged at info. Where the `[::]`
  socket on a port takes IPv4 too, no IPv4 address can be bound at that port beside it, whichever line comes first:
  the IPv4 line is dropped, `No separate listener on <IPv4 address:P>: the one on <[::]:P> takes IPv4 connections too`
  (Core keeps the two apart with `IPV6_V6ONLY`, `core:src/net.cpp:3415-3423`). A `[::]` line that came later then
  stands where the first one dropped stood, so the port of the node's first listener stays the one that `v1` and
  `discover_from_peers` were decided for (§4.1). And the `[::]` line that `-listen` wrote, not one a `-bind` asked
  for, is dropped when it cannot be bound, `Not listening on <[::]:P>: <reason>`, as Core does not mind that failure
  (`core:src/net.cpp:3556-3561`). Such a pair is not joined when one of the two is Tor's (`=onion`) or a `-whitebind`,
  because the peers of the one would get what is for those of the other: the start ends with `Cannot listen on <IPv4
  address:P> beside <[::]:P>: the listener of rbitcoin-node on <[::]:P> takes IPv4 connections too. Give one of the
  two a port of its own.` And where a `-bind` or a `-whitebind` asks for a `[::]` that takes IPv4 too, and nothing
  asks for `0.0.0.0` at that port, there is a warning: `The listener on <[::]:P> takes connections to every IPv4
  address of this machine too. That of Bitcoin Core takes IPv6 connections only.`, for a `-whitebind` with ` and gives
  them its permissions` after `too` (`11` U38). Any other failure ends the start with Core's text, `Unable to bind to
  %s on this computer. %s is probably already running.` for an address in use, else `Unable to bind to %s on this
  computer (bind returned error %s)` (`core:src/net.cpp:3436`, `:3438`). A server of LA-058 at an address that another
  line has too ends it with `Cannot listen on <address> twice, for <option> and for <option>. Give one of the two a
  port of its own.` If a window set the server, neither ends the start: its line is dropped, with a warning. The node
  may still lose a port to another process between the test and its own bind.

## 5. Sidecar mode

A node that a service manager already runs, as on the fleet hosts. Our own deployment's units are the shape to expect: TCP
RPC on loopback with a Core cookie file created before start, a health listener, loopback P2P listeners, and a
datadir private to the node's user. Flag names used there: `--datadir`, `--network`, `--listen`,
`--net-permission-bind`, `--max-outbound`, `--mempool-size-mb`, `--prune-seqsigwit`, `--sh-index`,
`--block-filter-index`, `--electrum-listen`, `--esplora-listen`, `--log-level`, `--rpc-listen`,
`--rpc-cookie-file`, `--rpc-cookie-perms`, `--health-listen` (`rbitcoin-mainnet.service:29`,
`rbitcoin-signet.service:25`). A datadir the node creates is mode 0700
(`rbitcoin:crates/rbitcoin-node/src/config.rs:1322-1396`), so a front running as another user reaches the node
over TCP, not over `rpc.sock`.

- **LA-080** Sidecar mode is `-rbwmode=sidecar` with `-rbwnoderpc`. Over TCP, exactly one of
  `-rbwnodecookiefile` or `-rbwnodetokenfile` MUST be given; the file MUST be read at start by the processes
  that need it, and its content MUST NOT be passed on argv or in the environment, or logged (`06` SE-041). *Verified by:*
  `probe:no-secret-on-argv`.
- **LA-081** In sidecar mode the launcher MUST NOT start, stop, signal or write to the node or its datadir. Its
  shutdown skips step (4) of LA-010. *Verified by:* `differential`.
- **LA-082** The node's `getblockchaininfo.chain` and genesis hash MUST match the launcher's chain (`04` CS-002),
  or the start fails. *Verified by:* `differential`.
- **LA-083** A node-owned option (§3) at Core's default is accepted. Set to anything else, it MUST be checked
  against what the node reports and refused on a mismatch or when the node cannot show it, with
  `Error: -<name> is owned by the node in sidecar mode; set it on the node`. Candidate checks, each usable only
  once the node is shown to report the field (Unverified 19): `-proxy`/`-onion`
  (`getnetworkinfo.networks[].proxy`), `-onlynet` (`networks[].reachable`), `-blocksonly`
  (`getnetworkinfo.localrelay`), `-prune` (`getblockchaininfo.pruned`), `-blockfilterindex` (`getindexinfo`).
  `-rbwnode-*` options are refused in sidecar mode. *Verified by:* `differential`.
- **LA-084** If `-rbwnoderpc` is a loopback TCP address on the chain's default RPC port and `-rpcport` is not set,
  the start MUST fail naming the clash: the node's port belongs to node-only clients (plan, "Dialect profiles").
  *Verified by:* `differential`.
- **LA-085** A node that stops answering MUST NOT make the launcher exit: the edge answers `-28` until it is back (`04`
  §8). *Verified by:* `differential`.

## 6. Our datadir

### 6.1 Core's layout

Default `$HOME/.bitcoin`, `/.bitcoin` when `HOME` is unset or empty (`core:src/common/args.cpp:859-889`); net datadirs `testnet3`,
`testnet4`, `signet`, `regtest`, none for main (`core:src/chainparamsbase.cpp:40-55`). At 32.1 a custom signet
challenge still uses `signet/`; the `signet_<message start>` names of rbitcoin's adapter
(`rbitcoin:scripts/core-functional/signet_datadir.py:55-62`) follow a later Core. Files in the net datadir:
`bitcoind.pid`, `debug.log`, `settings.json`, `.cookie`, `.lock`, `wallets/`, `blocks/`, `chainstate/`,
`indexes/`, `peers.dat`, `banlist.json`, `fee_estimates.dat`, `mempool.dat`, `anchors.dat`,
`guisettings.ini.bak`; `bitcoin.conf` in the base datadir (`core:doc/files.md:27-76`). The blocks directory is
`<-blocksdir or datadir>/<net>/blocks` (`core:src/common/args.cpp:298-321`). A relative `-blocksdir` is relative
to the current directory, not to the datadir (`core:src/common/args.cpp:308`), as a relative `-datadir` is
(`core:src/common/args.cpp:343`). Asking for the blocks directory creates it (`core:src/common/args.cpp:319`); a
`-blocksdir` that is not a directory is `Specified blocks directory "%s" does not exist.`
(`core:src/init.cpp:998-1000`).

### 6.2 Ours

| Path (net datadir unless noted) | Writer | Note |
|---|---|---|
| `bitcoin.conf` (base datadir) | user, GUI | Core's format |
| `.lock` | launcher | held for the launcher's life |
| `blocks/.lock` | launcher | with `-blocksdir` in `<dir>/<net>/` instead; `blocks/` stays otherwise empty |
| `<-blocksdir>/<net>/blocks/rbitcoin/` | the node | managed only, with `-blocksdir`: a part of its files (§3.2, LA-055) |
| `bitcoind.pid` | launcher | LA-005 |
| `debug.log` | launcher | §3.8 |
| `settings.json` | launcher | D14 |
| `.cookie` | launcher | format and place: `01` TR-023; written after the edge reports its listeners, deleted at shutdown (LA-212, LA-010) |
| `wallets/` (base and net) | walletd | `05` |
| `rbw-node.conf` | launcher | managed only, LA-061 |
| `rbitcoin/` | the node | managed only, LA-065; `node.log` inside, and `peers.before-connect` while `-connect` is given (LA-052) |

- **LA-100** The default datadir MUST be D15's, never `~/.bitcoin`. An explicit `-datadir` MUST exist (Core's text,
  §2.1). An explicit datadir whose net directory holds `chainstate/` is accepted with a startup warning (D18).
  The warning is ours and goes to `debug.log` only (D9), after `Using data directory %s`: `Data directory %s
  holds a chainstate of Bitcoin Core; only the launcher's own files in it are used`, with the net datadir.
  The launcher reads three variables of its environment and no other, in one place: `HOME`, `XDG_DATA_HOME`,
  and `XDG_RUNTIME_DIR` for the node's socket (LA-063). An empty one counts as unset, and a relative
  `XDG_DATA_HOME` or `XDG_RUNTIME_DIR` is ignored, as the XDG base directory specification has it. With neither
  `XDG_DATA_HOME` nor `HOME` and no `-datadir` the start fails with a text of ours, `Cannot determine the
  default data directory: HOME is not set. Specify -datadir.`; a default datadir that does not exist is
  created, as Core creates its own (§2.1). The log line `Default data directory %s`
  (`core:src/init/common.cpp:126`) names ours.
  *Verified by:* `test/functional/feature_config_args.py`, `differential`, the launcher's spawn tests.
- **LA-101** The launcher MUST lock `<net datadir>/.lock` and `<net datadir>/blocks/.lock` exactly as Core does
  (§1.1): created in append mode, opened read-write, a POSIX `fcntl` write lock on the whole file, a probe lock
  before `-daemon` forks and the held lock after it, Core's texts with our `CLIENT_NAME`. A BSD `flock` does not
  do: a real Core started on our datadir must fail on our lock. The launcher MUST NOT open and close another
  descriptor of a `.lock` file while holding it. *Verified by:* `test/functional/feature_filelock.py`,
  `probe:lock-interop`, `probe:core-lock-kind`.
- **LA-102** The launcher MUST NOT create a file or directory that Core's `bitcoind` owns by name in the net
  datadir, other than `blocks/` and the files of §6.2: no `chainstate/`, `indexes/`, `blk*.dat`, `peers.dat`,
  `banlist.json`, `fee_estimates.dat`, `mempool.dat`, `anchors.dat`, and never `node.sock` (§9). *Verified by:*
  `differential`.
- **LA-103** The process umask MUST be 0077 before any file is created. *Verified by:*
  `test/functional/feature_posix_fs_permissions.py`.
- **LA-104** In a datadir that also holds a real Core's data (D18), the launcher MUST touch only the files of §6.2;
  `debug.log` is then shared with Core's history, as Core would. *Verified by:* `differential`.
- **LA-105** Symlinked datadir, wallet and blocks directories MUST be followed as Core follows them. *Verified by:*
  `test/functional/feature_dirsymlinks.py`.

## 7. The exec broker

### 7.1 How Core runs external commands

| Hook | When | Substitution | How it runs | Source |
|---|---|---|---|---|
| `-walletnotify` | a wallet transaction is added or updated, including mempool conflicts | in this order: `%s` txid; `%b` block hash or `unconfirmed`; `%h` height or `-1`; then `%w` = `ShellEscape(wallet name)` (not on Windows) | `runCommand` on a detached thread | `core:src/wallet/wallet.cpp:1172-1197`, `:1501-1520`, `:3127` |
| `-blocknotify` | the tip changes, only after initial download (`POST_INIT`) | `%s` block hash | detached thread | `core:src/init.cpp:2085-2094` |
| `-alertnotify` | a new warning is set | `%s` = `'` + `SanitizeString(message)` + `'` | detached thread | `core:src/node/kernel_notifications.cpp:30-47`, `:79-85` |
| `-startupnotify` | once, at the end of init | none; one value (`GetArg`) | detached thread | `core:src/init.cpp:768-775`, `:2425` |
| `-shutdownnotify` | first step of shutdown | none; every value | one thread each, all joined | `core:src/init.cpp:275-291` |
| `-signer` | wallet signer calls | arguments `enumerate`; `--fingerprint <fp> --chain <chain> displayaddress --desc <descriptor>`; `--fingerprint <fp> --chain <chain> getdescriptors --account <n>`; `--stdin --fingerprint <fp> --chain <chain>` with `signtx <base64 psbt>` on stdin | `subprocess` Popen, **no shell**: the command split on space and tab; first stdout line parsed as JSON; a nonzero exit is `RunCommandParseJSON error: process(%s) returned %d: %s` | `core:src/external_signer.cpp:27-127`; `core:src/common/run_command.cpp:16-44`; `core:src/util/subprocess.h:307-308` |

Common facts: `runCommand` is `::system(cmd)`, so `/bin/sh -c`, and a nonzero result logs `runCommand error:
system(%s) returned %d` (`core:src/common/system.cpp:48-55`). `ShellEscape` replaces each `'` with `'"'"'` and
wraps the whole in `'` (`:39-44`). `ReplaceAll` is a literal, single-pass replacement
(`core:src/util/string.cpp:14-30`); 32.1 made wallet-name substitution literal after a crafted name with regex
replacement characters gave command execution (#36048, `core:doc/release-notes.md:348-352`). Because `%w` is
substituted last (`core:src/wallet/wallet.cpp:1178-1193`), a `%s`, `%b` or `%h` inside a wallet name is not
expanded. The signer's `--chain` value is `main`, `test`, `testnet4`, `signet` or `regtest`
(`core:src/util/chaintype.cpp:12-27`). The node's own `alert_notify` escapes with `'\''`
instead (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:146-148`).

### 7.2 Requirements

- **LA-120** Programs MUST be executed only by `rbw-launcher` (`06` SE-011, SE-012). The broker MUST be part of
  the launcher, not a separate binary. *Verified by:* `probe:no-exec-outside-launcher`.
- **LA-121** Requests MUST reach the broker only over a socket pair the launcher made for the process that asks: from a wallet process and from
  `rbw-util` (and what `rbw-chain` reports on its control channel, `chain_tip` and `chain_warning`). Messages are typed. On the control
  channel: a wallet-transaction event (txid, block hash and height or none; which wallet it is the launcher knows), a load-on-startup
  change. On the link of the external signer, which is a pair of its own (`06` SE-011) and exists only with `-signer`: one of the four calls, with the fingerprint, and the
  PSBT, the descriptor or the account number. A message MUST NOT carry a command string, nor the chain, which is the launcher's own. The broker
  MUST build every command from the configured template and the typed fields after checking them: txid and hashes 64 lowercase hex, height an
  integer, fingerprint 8 hex digits, a descriptor printable ASCII. A reply is the first line of what the program wrote, or the
  text of what failed; with `enumerate`, the line and the command (`03a` §8.3). A request that cannot be decoded ends the link and nothing else. *Verified
  by:* the tests of `rbw-signerlink` and of `rbw-launcher-core`, `probe:broker-fuzz`.
- **LA-122** Shell hooks MUST be run as `/bin/sh -c -- <command>` (what `system(3)` runs since glibc 2.38; before
  that without `--`, which only a command with a leading dash could tell), with `sh` as the shell's own name (`$0`), and
  with Core's substitution order and
  escaping, byte for byte, including `ShellEscape` for `%w`, `SanitizeString` plus quotes for `-alertnotify`, and `-1` /
  `unconfirmed` for an unconfirmed transaction. *Verified by:* `test/functional/feature_notifications.py`,
  `probe:core-notify-shell`.
- **LA-123** Hooks MUST NOT block anything but themselves: the broker MUST NOT wait for `-walletnotify`,
  `-blocknotify`, `-alertnotify` or `-startupnotify` commands (it reaps them), and MUST log Core's
  `runCommand error` line on a nonzero status. `-shutdownnotify` commands run concurrently and are all waited for
  (LA-010). Running hook processes MUST NOT be killed at shutdown, as Core leaves them. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_startupnotify.py`.
- **LA-124** Events MUST fire as in §7.1: `-walletnotify` on the wallet process's event (when: `03b`); `-blocknotify` on
  each block that `rbw-chain`'s watcher reports (`chain_tip`, `06` §3.1; decision D19 of `docs/m0-plan.md`), which
  are the blocks Core runs it for, and not when the report says that the node was in its initial block download;
  `-alertnotify` for each `chain_warning`: once per new string in the node's `warnings`, as the watcher reads them
  after each new tip and every 30 s. A block or a warning that the watcher does not see, because the node had
  replaced it by the next look, is not reported; `rbw-chain` looks on every new tip. On the first look there is no
  block to report, as Core reports none at a start, and every warning is new; `-startupnotify` at D16's moment, one value, the one `GetArg` picks: the
  last on the command line, else the first in a configuration file. `-shutdownnotify` also after an init error, as
  `Interrupt` follows every failure of `AppInit` in Core (`core:src/bitcoind.cpp:286-290`), the directory lock
  included, but not after an error in the command line, the configuration files or `settings.json`. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_startupnotify.py`,
  `test/functional/feature_versionbits_warning.py`, `probe:core-alertnotify-text`.
- **LA-125** The signer MUST run without a shell, its argv split from `-signer` on space and tab exactly as Core
  splits it, with Core's arguments, stdin and error text. Its reply is untrusted (`06` SE-033) and read up to a
  size bound (`03a` §8.3); what goes beyond it ends the call and the program is told to end. Descriptors, PSBTs and the signer's output are never logged (`06` SE-001). *Verified by:*
  `test/functional/wallet_signer.py`, `test/functional/rpc_signer.py`, the tests of the launcher, `probe:core-signer-argv`.
- **LA-126** Children of the broker MUST get the launcher's environment, as Core's children get `bitcoind`'s, and
  the launcher's working directory. They MUST get stdin from `/dev/null` (the signer: the request on a pipe) and no
  inherited descriptor beyond stdio. This is stricter than Core, whose `::system()` children inherit `bitcoind`'s
  stdio and every descriptor not marked close-on-exec; `probe:core-notify-shell` records what Core passes so the
  difference is listed exactly. Two more differences: each has a process group of its own (LA-062), and SIGPIPE has
  its default action, which Core's children inherit as ignored. *Verified by:* `probe:core-notify-shell`.
- **LA-127** Hooks MUST be bounded: at most 32 hook processes may run at once and at most 60 may be started per
  minute, with one count shared by the edge's hook commands (`-blocknotify`/`-alertnotify`/`-startupnotify`) and
  one by the wallets' (`-walletnotify`). A hook beyond either bound is dropped and a warning line names the bound.
  Core has no bound; the bound exists because a wallet process that a bug lets act on its own behalf can ask for a
  hook per event. Any bound reached is logged. The external signer has one that is not logged, since nothing is
  lost by it: each process that asks has one call at a time, and its next one waits. *Verified by:* the tests of
  `rbw-launcher-core` and `differential`.
- **LA-128** **The end of a signer.** Core waits for a signer as long as it takes, and a device waits for a person, so no call has a time limit.
  A call MUST NOT hold up anything but its asker: the launcher has no thread for it and waits for nothing in it. When the launcher stops, calls
  go on while the processes stop that may wait for them, for 30 s at most, so that a person who is about to press the button can; after that a program is sent SIGTERM, and its
  call and every later one fails with `External signer call ended because of shutdown`. Its asker then answers its client and stops. The program of an asker that is gone
  is sent SIGTERM too. SIGTERM goes to the program's process group, and the program is reaped but not waited for: one that does not heed it goes on without the launcher, as
  LA-123 has it for the hooks. Core has nothing of this: its stop waits for the call. *Verified by:* the tests of `rbw-launcher-core`
  and of the launcher (a signer that never ends).

## 8. Conformance mode

Core's framework is pointed at `rbw-launcher-conformance` through `BITCOIND`
(`core:test/functional/test_framework/util.py:332-357`), with `CLIENT_NAME` in `config.ini` set to ours (D1; per
test profile by decision D8 of `docs/m0-plan.md`, the first row below), and the stock Core `bitcoin-cli` as
`BITCOINCLI`. An installation for a test run is one directory with the conformance launcher under the name
`bitcoind`, the stock `rbitcoin-node`, `rbw-edge-conformance`, `rbw-util` and `rbw-chain`. The rows are those of
`conformance/conformance-mode.toml`, which says which are built. rbitcoin's own adapter is the evidence of what the node needs
under test (`rbitcoin:scripts/core-functional/bitcoind`, `rbitcoin:docs/core-functional.md:40-107`).

| Difference | Product | Conformance | Needed by / why |
|---|---|---|---|
| `CLIENT_NAME` | `rbitcoin-wallet` (D1) | the one the file `rbw-conformance-client-name` beside the binary holds, `Bitcoin Core` or `rbitcoin-wallet`; without the file ours; any other content is an init error. A file and not a variable: the framework keeps the name in `config.ini`, which it does not hand to `bitcoind`, and neither build reads an environment variable more than the product does | `core:test/functional/interface_bitcoin_cli.py:439-442`: the stock client names itself |
| Edge binary | `rbw-edge` | `rbw-edge-conformance` | each build starts the edge of its own kind (LA-140) |
| The version the node reports | 190000, the node's (D7 of `docs/m0-plan.md`) | 320100: `rpc_client_version=320100` in the node's conf | stock `bitcoin-cli -netinfo` refuses less than 209900 (`core:src/bitcoin-cli.cpp:518-519`) |
| Node environment | scrubbed (LA-062) | `RBITCOIN_RPC_WAIT_TIP_IDLE=1`, `RBITCOIN_RPC_PACKAGE_DIALECT=1` | `04` CS-065; `rbitcoin:docs/core-functional.md:66-71`, `:95-103` |
| Node log | `rbitcoin/node.log` alone | each line of `node.log` also copied into `debug.log`, followed by the lines rbitcoin's `debuglog_map.toml` gives for it (CM-020, CM-023) | tests that grep `debug.log` (`rbitcoin:docs/core-functional.md:290-300`) |
| Node log level | the node's own default | `log_level=trace` in the node's conf (CM-024) | Core's framework starts every node with `-debug -loglevel=trace` (`core:test/functional/test_framework/test_node.py:146`, `:169-170`); several lines the map translates are the node's trace lines |
| A second `-bind=…=onion` | refused: the node takes one `=onion` listener | a plain listener; the first stays the node's onion listener (CM-026) | `p2p_getaddr_caching.py`, which checks only that each bind keeps its own cache; rbitcoin's adapter makes every onion bind plain (`rbitcoin:scripts/core-functional/bitcoind:420-434`) |
| The permissions of a `-whitebind` | the node's `v1` before those that the value names, wherever the node takes it, and the bare form written out (§3.3) | the value as it was given (CM-032) | `p2p_permissions.py`, which compares the permissions that `getpeerinfo` lists for a peer with those it gave (`core:test/functional/p2p_permissions.py:57-68`, `:147-154`) |
| Wallet built in | always | not with the file `rbw-conformance-no-wallet` beside the binary, which the lab writes for a group with `ENABLE_WALLET=false` (CM-025) | scripts that ask `is_wallet_compiled()` and set no `-disablewallet` (`core:test/functional/rpc_help.py:141-142`) |
| Wallet log lines with addresses | never (`06` SE-001) | Core-format lines | `06` SE-002 |
| `-noconnect` / `connect=0` | refused (D21): the node has no key that makes it dial nobody, and without `connect` lines it dials the addresses of its `peers` file (§4.1) | no `connect` line and `no_seeds=1`, which `dnsseed=0` writes already when parameter interaction has turned `-dnsseed` off (`core:src/init.cpp:807-812`). Acceptable in a lab: a test's datadirs start empty, so the `peers` file holds only addresses the test's own nodes gave, all on loopback, and nothing is dialled outside the machine. A test that counts its peers after a restart may still see a connection Core would not make (`probe:node-noseeds-peersfile`). Answered through `Hooks::conformance_verdicts` (LA-144; built at step S14). In both builds `connect=0` more than once is the same as once; Core then tries to connect to a host with the name `0` (`core:src/init.cpp:2334-2336`), which no test asks for | every functional test: `write_config` writes `connect=0` into every node's `bitcoin.conf` unless the test passes `disable_autoconnect=False` (`core:test/functional/test_framework/util.py:520`, `:556-557`) |
| `-maxmempool=n` | `mempool_size_mb = n` | `4 x n` | the reported `maxmempool` equals Core's (`rbitcoin:docs/core-functional.md:80-81`) |
| `-blocksonly` | refused | `blocks_only=1` | `p2p_blocksonly.py`, `p2p_compactblocks_blocksonly.py`, `p2p_feefilter.py`: what the scripts check of the mode, the node does |
| The transaction an external signer returns | another one than it was sent is refused (`06` SE-033) | any is taken | `core:test/functional/wallet_signer.py:153-246`: the signer of the test answers every PSBT with the same one |
| Mainnet | allowed | refused at start | `06` SE-002 |
| Banner | none | one `debug.log` line naming conformance mode at start | makes a misplaced binary visible |

- **LA-140** Conformance behaviour MUST exist only in the `rbw-launcher-conformance` build; the release
  `rbw-launcher` MUST contain none of it. *Verified by:* `probe:no-conformance-in-release`.
- **LA-141** Every difference MUST be a row of the repository's conformance table (`09` CF-023); this section's rows
  are the launcher's share. A difference not listed is a bug. *Verified by:* `differential` (the conformance
  build against the release build on the same scenarios).
- **LA-142** Conformance mode MUST NOT fabricate evidence: no dummy `blk*.dat`, no invented `Bound to` lines, no
  answers the node did not give. Core's words for a line the node logged (CM-023) are a translation, not an
  invention: every rule of the map fires on a line of the node's alone. rbitcoin's adapter does write such placeholders
  (`rbitcoin:scripts/core-functional/bitcoind:764-781`, `:836-839`), and its own rules forbid running a test whose
  asserts rest on them (`rbitcoin:docs/core-functional.md:158-167`). *Verified by:* `differential`.
- **LA-143** Conformance mode MUST refuse mainnet with an init error. *Verified by:* `differential`.
- **LA-144** A difference of the table above that is about an option MUST be answered through
  `Hooks::conformance_verdicts(option, args, product)`, which returns the verdicts that replace the product's
  for that option, or `None` to keep them. The release build keeps the default, `None` for every option (LA-140).
  The launcher calls it at every start for every option of §3, in table order, after parameter interaction and
  after the product's verdicts are made (`evaluate_with`), so a row may start from what the product found. The
  conformance binary answers this way for `-bind`, `-blocksonly`, `-connect`, `-maxmempool` and `-whitebind`.
  *Verified by:* `probe:no-conformance-in-release`, `differential`.

## 9. `bitcoin-cli` compatibility

The stock Core 32.1 `bitcoin-cli` must work against the front with no option beyond what it needs for any
non-default datadir.

| What the client does | Source | What we must provide |
|---|---|---|
| Reads `bitcoin.conf` like `bitcoind`, ignoring unknown keys | `core:src/bitcoin-cli.cpp:204-255` (`ReadConfigFiles(error, true)` at `:243`) | our `-rbw*` keys must not disturb it (`probe:cli-unknown-conf-key`) |
| Defaults `-rpcconnect=127.0.0.1`, `-rpcport` per chain, `-rpcclienttimeout=900`, `-rpcwaittimeout=0` | `core:src/bitcoin-cli.cpp:63-66`, `:168-180` | the edge on Core's port (§3.7) |
| No `-rpcpassword`: reads `.cookie` from the net datadir or `-rpccookiefile` | `core:src/bitcoin-cli.cpp:1200-1235`; `core:src/rpc/request.cpp:86-101` | the cookie in Core's place and format (`01` TR-023; LA-212) |
| `-ipcconnect=auto` (the default) first tries `<net datadir>/node.sock` and falls back to HTTP | `core:src/bitcoin-cli.cpp:799-830`; `core:src/ipc/interfaces.cpp:97-109`; `core:src/ipc/process.cpp:81` | never a `node.sock` in our net datadir (LA-102) |
| `-rpcwait` retries each second on a refused connection or `-28`, and reads the cookie once, before it connects; an HTTP 401 is not retried | `core:src/bitcoin-cli.cpp:1210-1214`, `:1237-1255`, `:1286-1321` | `-28` during warmup and while the node is not serving (`01` TR-070, TR-071); the cookie in place from the bind on (LA-212) |
| `-rpcwallet=<name>` goes to `/wallet/<url-encoded name>` | `core:src/bitcoin-cli.cpp:1294` | `01` |
| Output and exit status: `error code: N` / `error message:` with the wallet hint; exit status `abs(code)`; HTTP 401 names the config file; 503 prints the body; other statuses `server returned HTTP error %d` | `core:src/bitcoin-cli.cpp:1237-1260`, `:1326-1352` | Core's codes and statuses (`01`) |
| `-getinfo` batches `getnetworkinfo`, `getblockchaininfo`, `getwalletinfo`, `getbalances` (and per-wallet calls); `-netinfo` uses `getpeerinfo` and `getnetworkinfo`; `-generate` uses `getnewaddress` and `generatetoaddress`; `-addrinfo` uses `getaddrmaninfo` | `core:src/bitcoin-cli.cpp:287`, `:330-336`, `:507-508`, `:758-766`, `:1371`, `:1532` | those methods, wallet ones from walletd and node ones passed through |

- **LA-160** The stock 32.1 `bitcoin-cli`, given `-datadir=<ours>`, MUST work for every command of §9 with Core's
  output and exit status. *Verified by:* `test/functional/interface_bitcoin_cli.py` (stock client as
  `BITCOINCLI`), `probe:cli-ipc-auto`.
- **LA-161** `rbw-cli` (late optional, plan "M3 mainnet keys") MUST be a drop-in for `bitcoin-cli` 32.1: same
  options, output and exit status; its only difference is the default datadir (D15); `-version` prints `<CLIENT_NAME> RPC client version
  v32.1.0`. *Verified by:* `test/functional/interface_bitcoin_cli.py` with `BITCOINCLI=rbw-cli`.

## 10. The GUI settings path

### 10.1 What Bitcoin-Qt 32.1 does

| Fact | Source |
|---|---|
| Options shared with the node are stored in `settings.json` under the node's option names: `dbcache`, `par`, `spendzeroconfchange`, `signer`, `natpmp`, `listen`, `server`, `prune`, `proxy`, `onion`, `lang` | `core:src/qt/optionsmodel.cpp:35-57`; option ids `core:src/qt/optionsmodel.h:50-79` |
| `dbcache`, `par` and `prune` are written as JSON strings, for 22.x readers | `core:src/qt/optionsmodel.cpp:59-78` |
| `prune` is stored in MiB and shown in GB (rounded up); `prune=1` (manual) shows as "off"; the shown default is 2 GB | `core:src/qt/optionsmodel.cpp:80-108`; `core:src/qt/optionsmodel.h:30-35`; `core:src/qt/guiconstants.h:61` |
| Turning `prune`, `proxy` or `onion` off keeps the old value under the same name plus `-prev`; turning it back on restores it | `core:src/qt/optionsmodel.cpp:372`, `:428-469`, `:539-588`, `:650-659` |
| Every change is written to `settings.json` at once | `core:src/node/interfaces.cpp:175-185` |
| "Overridden by command line": a shared option counts as overridden when the **command line** sets it; `bitcoin.conf` does not count | `core:src/qt/optionsmodel.cpp:154-157`, `:214-219`; `core:src/node/interfaces.cpp:164-173` |
| GUI-only settings (tray, display unit, third-party URLs, coin control, PSBT controls, chosen datadir `strDataDir`) live in `QSettings`, organization `Bitcoin`, application `Bitcoin-Qt` or `Bitcoin-Qt-<chain>` | `core:src/qt/optionsmodel.cpp:159-213`; `core:src/qt/bitcoin.cpp:555-557`, `:609`; `core:src/qt/guiconstants.h:49-55`; `core:src/qt/networkstyle.cpp:20-24`; `core:src/qt/intro.cpp:137`, `:180` |
| Reset Options backs up and clears `settings.json`, backs up `QSettings` to `<net datadir>/guisettings.ini.bak`, clears it and keeps `strDataDir`; `-resetguisettings` does this at start | `core:src/qt/optionsmodel.cpp:281-300`; `core:src/node/interfaces.cpp:196-203`; `core:src/qt/bitcoin.cpp:475`, `:652` |

### 10.2 Requirements

- **LA-180** The GUI MUST change `settings.json` only through the launcher (D14), over the control channel it has
  started the launcher with. An RPC method MUST NOT write `settings.json`: `signer` and the `*notify` options would
  turn an RPC credential into code execution.
  - *The channel* is one end of a socket pair, as the launcher's standard input (`06` SE-016), and `-rbwcontrolfd=0` on
    the command line says that it is there. A start that says so without a socket there, and one where anything else
    gives the option (another value, `bitcoin.conf`, `settings.json`), MUST fail with an init error. Frames are those
    of `06` SE-017, with its limit of 256 KiB for what the launcher reads. The GUI says its `hello` first, the launcher
    answers with its own, and the two MUST be of one build (`06` SE-018).
  - *What the GUI says:* `look` (a number and a path) and `begin` (a data directory and whether to prune, each or null)
    before the start goes on, then `setting_set` (a number, a name and a value, where null takes the setting away),
    `settings_reset` (a number) and `settings_answer` (to `settings_error`), and `stop` at any time.
  - *Where the data is* (`08` GU-202): once the command line is parsed, and before anything is read or written, the
    launcher MUST say `choose` (the chain that the command line names; the default data directory, or null with a
    `-datadir`; whether `-choosedatadir` or `-resetguisettings` asks for the choice; what `-prune` says; the sizes of
    LA-056 in bytes, on the main chain) and wait for `begin`. It answers each `look` with `looked` (what is at the path,
    as Bitcoin-Qt's `FreespaceChecker` tells it, and the free bytes there), and makes nothing for it. For `begin` it
    makes the directory if it is not there, with `wallets/` in a new one (`core:src/qt/intro.cpp:168-173`), and answers
    `begun`, with a reason when that fails, and then waits for another `begin`. A directory that is not the default
    counts as `-datadir` (`:184-189`). The choice about pruning goes into `settings.json` once that is read, when it
    says something else than what is set (`core:src/qt/optionsmodel.cpp:350-374`), as `1907`, Bitcoin-Qt's 2 GB, for the
    node knows no size (LA-055). A `stop` and the end of the channel end the launcher here with status 0.
  - *What the launcher says,* in the order of a start: `choose` and `begun`; `place` (chain, data directories, the paths
    of `bitcoin.conf`, of the two logs and of the node's conf file, the launcher's version), `overridden` (LA-182) and
    `settings` (what the shared options are without the command line), once the data directory is locked and the
    settings are read; `node` (the node's version and its health address, LA-064) once it answers `/healthz`; `endpoint`
    (`01` TR-029) once the edge accepts; `stopping` when the shutdown begins (LA-010); and at any time `message`, an
    init error or a warning as it stands on standard error (LA-008), and `applied`, the answer to a change by its
    number, with the reason of a refusal, and with the new `settings` before it when there was a change.
  - *What may be changed:* the eleven options of §10.1 and their three `-prev` forms. The launcher MUST check the
    shape of the value (LA-181) and refuse what the next start would refuse (LA-183), with the text that start would
    end with. It MUST write per LA-024, at once, and a change that cannot be written MUST not hold in memory either.
    The `rbwnode-*` keys may be changed too (LA-184). `debug.log` gets the name of a changed setting and never its
    value.
  - *The end:* the end of the channel, a frame that is no message and a GUI that does not read what it is told are
    each a request for the shutdown of LA-010, as `stop` is. The launcher never waits to write to it.
  - *What is Bitcoin-Qt's and not `bitcoind`'s:* `-server` and `-printtoconsole` are off unless they are given
    (`core:src/qt/bitcoin.cpp:311`), and `-daemon` and `-daemonwait` do nothing (LA-003). A `settings.json` that
    cannot be read is a question to the user (`settings_error`): without its content, or not at all
    (`core:src/qt/bitcoin.cpp:154-171`). One that cannot be written ends the start, with the same message and
    nothing to answer (`:172-179`).

  *Verified by:* the tests of `rbw-ipc` (`crates/rbw-ipc/tests/gui.rs`), the unit tests of `rbw-launcher-core`
  (`gui.rs`), `crates/rbw-launcher/tests/gui.rs`; with the GUI's Options dialog `test/functional/feature_settings.py`,
  `differential`.
- **LA-181** Keys and value shapes MUST be Bitcoin-Qt's (§10.1): the names, strings for `dbcache`/`par`/`prune`,
  `prune` in MiB, the `-prev` keys. A `settings.json` written by Bitcoin-Qt 32.1 means the same to us, and one we
  write means the same to Bitcoin-Qt, for every shared key. *Verified by:* `probe:qt-settings-shapes`,
  `differential`.
- **LA-182** At start the launcher MUST send the overridden list: every shared option and `rbwnode-*` option set on its
  command line, by Core's rule (command line only), each with the value in force, `****` for a `SENSITIVE` one.
  *Verified by:* `crates/rbw-launcher/tests/gui.rs`, `differential`.
- **LA-183** `dbcache`, `par` and `natpmp` MUST be stored as Core stores them and MUST NOT be refused; the GUI
  shows them disabled with the reason (plan, "GUI"). `prune` follows §3: a value the launcher would refuse
  (`1`, 2-549) MUST be refused at the control channel, so the next start cannot fail on it. *Verified by:*
  `differential`.
- **LA-184** The Node tab MUST write only `rbwnode-<key>` entries, managed mode only. The keys, with their kinds, limits
  and defaults, are one table in the source, which the launcher and the GUI are both built with
  (`crates/rbw-node-keys`). A setting that is on or off is a JSON boolean, every other a string. `false` for one of
  those is Core's `-no<name>`: the node does what it does without the setting, whatever `bitcoin.conf` says. `null`
  takes a setting away. The launcher MUST refuse a value outside the limits, and a path that LA-058 would refuse, with
  `The value of rbwnode-<key> <what is wrong>`. What one setting needs of another it does not judge here, since the two
  are changed one after the other; the next start settles that (LA-058). None of these keys is one-way: that is
  `-prune` alone (LA-055). Changes take effect at the next start, through Qt's restart flow and the shutdown of
  LA-010. *Verified by:* the unit tests of `rbw-launcher-core` (`gui.rs`), `crates/rbw-launcher/tests/gui.rs`,
  `differential`.
- **LA-185** Reset MUST be Core's: the current read-write settings are written to `settings.json.bak` (through
  `settings.json.bak.tmp` and rename), then cleared and `settings.json` rewritten
  (`core:src/common/args.cpp:436-449`, `:485-503`; `core:src/node/interfaces.cpp:196-203`). GUI-only settings
  are the GUI's (`08`). `-resetguisettings` MUST do the same at the start of a launcher that a GUI has started, before
  anything looks at the settings, so that it is the way out of a stored setting that no start takes. *Different from
  Core:* nothing is cleared when the copy cannot be written; Core goes on without one. *Verified by:*
  `crates/rbw-launcher/tests/gui.rs`, `test/functional/feature_settings.py`, `differential`.
- **LA-186** A GUI that did not start the launcher has no control channel. It MUST NOT write `settings.json`
  while the datadir `.lock` is held by another process; the shared options are then read-only, with the reason
  shown (D19). *Verified by:* `differential`.
- **LA-187** GUI-only settings MUST live under our product's name, never under Qt's `Bitcoin` organization, so the
  two GUIs never share or clobber them. *Verified by:* `probe:qt-settings-shapes`.

## 10a. Wallet processes and the chain process

Decided by the owner on 2026-11-26: one `rbw-walletd` process per loaded wallet, each confined to its wallet's
own folder, and one shared `rbw-chain` process that follows the node (`00-overview.md` §9; `06-security.md`
SE-014, SE-015; `04-chain-sync.md` §2a). The launcher is what makes that work.

- **LA-200** The launcher starts one `rbw-chain` process after the node link is known, and before any wallet
  process. *Verified by:* `simulator: process-tree`.
- **LA-201** A wallet process is started for exactly one wallet folder: at startup for every `-wallet=` and every
  load-on-startup entry of `settings.json`, and at run time for `createwallet`, `loadwallet`, `restorewallet` and
  `migratewallet`. It is stopped at `unloadwallet` and at shutdown, after it has closed its wallet cleanly.
  At startup the launcher MUST do what Core's `VerifyWallets` does (`core:src/wallet/load.cpp:27-116`) before it starts
  the node, and what `LoadWallets` does (`:118-165`) once the edge is up: one process after the other, in the order of
  the list. What a process says with `warning` before its wallet is open is shown as Core's `InitWarning`; `init_error`
  is an init error with its text. After the last one the launcher sends the edge `warmup_finished`, and the edge's answer
  `warmup_ended` (`06` §3.1) is the end of its warmup (LA-211). Three things differ
  from Core, and a client cannot see them: the integrity check of SQLite is made when the wallet is opened, a wallet
  that cannot be opened is found after the node has started, and the line `Using SQLite Version` is the process's.
  *Verified by:* `test/functional/wallet_multiwallet.py`, `test/functional/wallet_startup.py`.
- **LA-202** The launcher resolves a wallet name to its folder with Core's rules and Core's error texts
  (`05-wallet-file-format.md` §1.2): names relative to the walletdir, names with `/`, absolute paths, the default
  wallet. What Core would find wrong with the name ("already loaded", -35; "does not exist", -18; "already exists",
  -4) goes to the process in `wallet_config` and not to the client: Core's checks of the other parameters come first,
  and they are the process's (`docs/m1-plan.md` section 1.2). The table of loaded wallets that `listwallets` reports
  is the edge's, in the order of their loading. `listwalletdir` is
  answered by the launcher walking the walletdir; it is a different process from every lock holder, so its
  inspection of wallet files cannot release a wallet's lock. *Verified by:*
  `test/functional/wallet_multiwallet.py`, `test/functional/wallet_createwallet.py`.
- **LA-203** The edge reads only the wallet name and the load-on-startup flag out of a lifecycle request and asks
  the launcher to start or stop the process. The request itself, with any passphrase, goes from the edge to the
  new wallet process and nowhere else; the launcher never sees it (`06-security.md` SE-010). The one other parameter
  the launcher is told is a path a call names for a file, which it opens for the process (LA-205). *Verified by:*
  `probe:no-secret-on-argv`, `probe:launcher-sees-no-params` *(edge)*.
- **LA-204** A wallet process is started with: its control channel as its standard input (LA-209), channels to
  the edge and to `rbw-chain`, its wallet folder as its only writable path, no network, an empty environment, and
  nothing secret on its argv. The channels other than standard input are handed to it as `06` SE-023 says. With
  `-signer` there is one more, to the launcher, for the calls of the external signer (LA-121, `06` SE-011).
  Confinement is applied before the wallet file is read. *Verified by:*
  `probe:no-secret-on-argv`, `09-conformance.md` CF-048.
- **LA-205** The files of `backupwallet <destination>`, `exportwatchonlywallet <destination>` and
  `restorewallet <name> <backup_file>` are opened by the launcher, on the edge's word, and handed to the wallet
  process of the call as descriptors (`06-security.md` SE-053, SE-023). The edge reads the path after Core's rules
  for the arguments and sends `file_open` (a number, the wallet, the path, `write` or `create`); for a restore the
  path is the `file` of its `wallet_start` (`read`). The launcher opens it as SE-053 says, a relative path against
  its own working directory as Core's is, never truncating and never reading or writing a byte; sends the wallet's
  process `file_handle` with the descriptor, or `file_refused` with the error number and the stage; and only then
  answers the edge, with `file_ready` (for a restore, `wallet_started`). The edge sends the call with the number.
  After an export the edge says with `file_close` whether it failed; if it did, the launcher removes the file it made
  while the path is still that file, as Core removes it (`core:src/wallet/export.cpp:60-62`), and answers `file_ready`,
  which the edge waits for before the client has its reply. The empty name, a backup to
  `:memory:`, which makes no file in Core, and a path that is no text are not opened: the process answers those as
  before. What Core says of each failure is the wallet process's (SE-053). The launcher takes no path from
  a wallet process.

  A `createwallet` or `restorewallet` that opens no wallet leaves no directory that Core would not leave. The
  process makes the wallet's folder, and those of its parents that are missing, before it is confined, so that its
  confinement can name the folder. Core makes them later in the call, once its checks have passed: those of the
  parameters, and for a restore that the backup is there (`core:src/wallet/sqlite.cpp:262`,
  `core:src/wallet/wallet.cpp:480-509`); a restore that fails after that removes the folder and leaves the parents
  (`:523-532`), and a `createwallet` that fails once its file is made leaves both (`:436-441`). The process cannot
  remove anything once it is confined, so the launcher does, when the process says `wallet_closed` without having
  opened its wallet, which is before the client has the answer, or when the process ends within its call: the
  folder and the missing parents for a `createwallet` and for a restore whose backup was not there (`stat`), the
  folder alone for a restore whose backup was there. It removes only what was not there when it told the process
  its folder (`lstat`), only directories and only empty ones, innermost first, and stops at the first one that
  stays: one that holds anything (a wallet made before the call failed stays, with its parents), one that holds the
  folder of another wallet process, and one that is no longer the directory that was made. Each is reached from
  the directory that was there, whose device and inode must be what they were, one by one with `O_NOFOLLOW`, and
  removed through its parent's descriptor (`unlinkat`), so that a link or a renamed directory leads nowhere else. A
  removal that fails is a warning in `debug.log`, without the path. With `-rbwallowfs` the process makes nothing
  before its call and the launcher removes nothing. Two calls racing for one new folder can leave it, empty:
  neither removes a directory the other's folder is in. *Verified by:* `test/functional/wallet_exported_watchonly.py`,
  `conformance/oracles/isolation.py` (Core's errors for these calls, with the path rules on), the spawn tests
  `the_launcher_opens_the_files_that_wallet_calls_name` and `a_call_that_opens_no_wallet_leaves_no_folder_made_for_it`,
  the unit tests of `rbw-launcher-core` `wallets.rs` (`MadeDirs`: links, a moved parent, a folder that is not empty,
  another process's folder). `test/functional/wallet_backup.py` covers restores too, but is skipped in the lab
  (`conformance/inventory.toml`: the node has no `pruneblockchain`, and gap U12).
- **LA-206** If a wallet process exits unexpectedly, the launcher records it, that wallet is reported as not
  loaded (-18 for its RPCs, absent from `listwallets`), every other wallet keeps working, and the process is not
  restarted automatically: an unexpected exit may mean a damaged file, and the next `loadwallet` runs the full
  open checks. An exit is expected after `shutdown`, after `wallet_closed` and after `init_error`, and a process that
  ends with 0 before it has opened anything was told so by the end of its link with the edge. *Verified by:*
  `09-conformance.md` CF-048, the launcher's spawn tests.
- **LA-207** Shutdown order extends LA-010: the edge, then `rbw-util`, then the wallet processes close their wallets
  and exit, then `rbw-chain`, then (managed mode) the node. A process is stopped when nothing that asks it is left. *Verified by:* `test/functional/feature_shutdown.py`.
- **LA-208** The number of wallet processes is bounded, at 256: each has two descriptors in the launcher, and 1024 is
  the usual limit of them. Core's own tests have no more than a few dozen. Reaching it fails the call with the code of a
  wallet that cannot be loaded (-4) and a text that says so. There is no option for it. *Verified by:*
  `test/functional/wallet_multiwallet.py`.

## 10b. The control channel

The launcher's side of the channel that `06-security.md` §3.1 defines. There: the descriptor, the frame, `hello`
and the table of messages. Here: what the launcher does with it, and in which order. It is decision D22 of
`docs/m0-plan.md`, built in the crate `rbw-ipc` at step S8.

- **LA-209** For every child of its own (`rbw-edge`, `rbw-chain`, `rbw-util`, each `rbw-walletd`; not the node,
  LA-061) the launcher MUST make an `AF_UNIX` stream socket pair before it starts the child, give the child one
  end as its standard input, and keep the other. The child's standard output MUST be closed or `/dev/null`, and
  its standard error the pipe whose lines the launcher writes to `debug.log` (§3.8, LA-007). The child MUST inherit
  no other descriptor, and its argv and environment MUST carry nothing it is configured with (LA-027): what a
  child is told, it is told on the channel. *Verified by:* `probe:control-channel-stdin`,
  `probe:no-secret-on-argv`.
- **LA-210** The launcher MUST send its `hello` first, and MUST NOT send a child anything else before it has
  read the child's `hello` and found in it the protocol version, the role of the program it started and its own
  build identity (`06` SE-018). A `hello` that is wrong, or that does not come within a bounded time, is an init
  error. The launcher MUST read a child with the 256 KiB limit of `06` SE-017, and MUST take a frame it cannot
  decode as the failure of that child: the channel cannot be resynchronized. *Verified by:* the launcher's spawn
  tests (steps S9 and S10 of `docs/m0-plan.md`).
- **LA-218** **The order of the children.** The launcher MUST bring up `rbw-chain`, then `rbw-util`, then the edge,
  and only once the node is up. Each of the first two: the socket pair, the process, the two hellos, its
  configuration, and a `worker_link` with one end of each pair the launcher makes for it and another child (`06`
  SE-023): `rbw-chain` and `rbw-util` have one, `rbw-util` and the edge the other. The edge gets its end right after
  its `edge_config` and its `listener`s (LA-211) and accepts nothing before it has it, so that a client never finds
  the edge without its helper.
  From its hello on the launcher watches each as it watches the edge; nothing but a `warning` has a place on the
  channel of `rbw-util`, and on that of `rbw-chain` nothing but that, `chain_tip` and `chain_warning`. Before the
  edge serves, the launcher does not read what `rbw-chain` reports; it runs the commands for it afterwards, in order.
  The end of either, a frame that cannot be decoded and any other message are an unexpected child exit (LA-008):
  there is no state to lose, but a fault in what handles keys is not to be papered over by a restart, and a watcher
  that is gone would be missed by nobody. A call that is with `rbw-util` when it ends is answered by the edge with -1
  `rbw-util has stopped`, an error of the edge's own, and a question that is with `rbw-chain` when that ends is -1
  `rbw-chain has stopped` to the caller. The bring-up of all three together is bounded by one time limit (LA-210).
  *Verified by:* the launcher's spawn tests (a binary that is missing, that quits, that is another of our own; one
  that dies while it serves; a launcher that is killed).
- **LA-211** The edge is brought up in this order (`node_serving` comes only after `listeners_bound`, and again
  each time the node starts to serve: LA-067): (1) before anything is started, where Core's `AppInitServers`
  runs (`core:src/init.cpp:781-787`, before the wallets are looked at, LA-201, and before the node is started),
  the launcher reads the RPC server options, resolves the `-rpcallowip` subnets and binds the RPC server's
  addresses itself, with all of Core's lines about them in Core's order (`01` TR-001, TR-002). When no address
  can be bound it logs Core's error line, prints `Error: Unable to start HTTP server. See debug log for details.`
  on stderr and exits 1 with nothing started (LA-008, LA-011). The listening sockets are its own from then on,
  until the edge has stopped (LA-010); it never accepts on them. Right after the bind it writes the cookie and logs
  Core's lines about the credentials (LA-212), as Core's `StartHTTPRPC` does right after `InitHTTPServer` has bound;
  a cookie it cannot write is the same error with Core's warning before it. (2) The health address is known: in managed
  mode the node has been started and its `run/health.addr` has appeared (LA-064, LA-067), in sidecar mode it is
  `-rbwnodehealth` if that is given (§2.4); (3) the socket pair, the edge, the two hellos (LA-209, LA-210); (4)
  `edge_config`, in which the addresses bound and the `-rpcallowip` subnets are already resolved, then one
  `listener` for each of those addresses, in their order, with the socket (`06` SE-023), then the edge's
  `worker_link` (LA-218); (5) the launcher waits for `listeners_bound` or `init_error`. On `init_error` it prints `Error: <text>` on stderr, logs it, shuts down per LA-010
  and exits 1 (LA-008, LA-011); the edge exits as soon as it has sent it, so the launcher MUST read what is left
  in the channel before it takes the exit for an unexpected one; the edge's text is the one Core shows its user,
  `Unable to start HTTP server. See debug log for details.`, which it sends only when it cannot start a thread
  of its server. In the place of the first `node_serving` an `init_error` means that the node does not take the
  time of the start (LA-057), and has the same consequences. Afterwards `node_serving` is logged (LA-067). With
  wallets the edge's warmup ends
  when the launcher, after the last startup wallet is open, sends `warmup_finished` (LA-201) and the edge answers
  `warmup_ended` (`06` §3.1); without wallets it ends at step (5). A `warmup_ended` without wallets, before
  `warmup_finished` or a second time has no place, and ends the launcher as any message out of its place does
  (LA-008). The edge has ended its warmup before it writes that
  answer, so the launcher MUST NOT run `-startupnotify` or log Core's `init message: Done loading`
  (`core:src/init.cpp:2409-2411`) before that answer (or step (5) without wallets), and MUST NOT log the line before
  the first `node_serving`: a client that waits for the line calls at once
  (`core:test/functional/rpc_users.py:125-132`, which met `-28` in the first lab run). `-startupnotify` runs at the end
  of the warmup, whether or not the node serves (`core:src/init.cpp:2414-2420`). Only when the edge gives the node the
  time of `-mocktime` MUST the warmup wait for the first `node_serving`, and with it the wallets of the startup
  (LA-057). `stop_requested` starts
  LA-010 (LA-009), and `warning` becomes one `debug.log` line at warning level with nothing on stderr (LA-007,
  D9). The line is logged once, when both the end of the warmup and the first `node_serving` have come, in either
  order. *Verified by:* `test/functional/interface_rpc.py`, `test/functional/feature_shutdown.py`, the launcher's
  spawn tests (with a stand-in edge that says what it is told to: `a_warmup_ended_out_of_its_place_ends_the_launcher`,
  `done_loading_waits_for_both_the_warmup_and_the_node_and_is_logged_once`).
- **LA-212** The launcher, not the edge, MUST write and delete the cookie file (`docs/m0-plan.md` D9), so that
  the network-facing process needs no write access to the datadir. With a cookie in use (`01` TR-023) the
  launcher makes the password, writes the file as TR-023 has it (content, `.tmp` and rename, permissions, place)
  right after it has bound the RPC sockets, before the node or any child is started (LA-211 (1)), and sends the
  password to the edge in `edge_config`. Core writes its cookie at the same point, right after its bind
  (`core:src/init.cpp:778-790`). A client that reads the file and connects before the edge is up waits in the
  socket's queue and is answered once the edge is; the edge has the password before it accepts. Until 2026-12-20
  the launcher wrote the file only after `listeners_bound`: `bitcoin-cli -rpcwait` started beside it read no cookie,
  connected to the bound socket and met HTTP 401, which it does not retry, as it retries only a refused connection
  and `-28` (`core:src/bitcoin-cli.cpp:1210-1214`, `:1237-1255`, `:1300-1321`; the bisq-musig lab, `09` section
  10). Every exit after the write deletes the file (LA-010). The cookie crosses as its
  password, and the edge keeps of it only a keyed hash: its entry for the user `__cookie__` is the hex of
  HMAC-SHA256 over the password, keyed with a fixed label (`rbw-edge cookie entry`), where Core's entry is the
  same HMAC keyed with the hex of 16 random bytes (`core:src/httprpc.cpp:284-295`;
  `core:src/rpc/request.cpp:105-151`). The difference is deliberate, and sound for this secret. A random salt
  keeps one guess from being tried on many stored hashes and makes tables computed beforehand useless, which
  matters for a password a person chose. The cookie is 256 random bits made for this run: no table holds it, no
  guessing finds it, and there is one entry to try it on. A fixed label needs no random source in the process
  that faces the network, and the hash still keeps the password out of what the edge holds for its lifetime: what
  it holds cannot be sent as a credential. The comparison is Core's (`01` TR-022). The edge keeps no plain copy
  beyond the configuration message, which it drops before it reports its listeners; that memory is not wiped
  (`06` SE-019). At shutdown
  the launcher deletes the file only if this run wrote it, which is Core's rule
  (`core:src/rpc/request.cpp:103`, `:144`, `:169-179`; `core:src/rpc/server.cpp:667-677`). The other credentials
  cross already salted: the launcher turns the `-rpcuser`/`-rpcpassword` pair into a (user, salt, hash) entry
  itself (`01` TR-024), so that its plain text never leaves the launcher. The file is known by its open descriptor: a device and
  inode number alone can be given out again as soon as the file is unlinked, so a cookie that another process put
  in its place could look like ours. *Verified by:* `test/functional/rpc_users.py`,
  `probe:core-signal-shutdown` (no `.cookie` is left), the launcher's spawn test
  `the_cookie_is_in_place_before_the_node_is_started`.
- **LA-213** The launcher stops a child by sending `shutdown` and waiting for its exit. The end of a child's
  control channel MUST be handled as that child's exit: expected after `shutdown`, and otherwise an unexpected
  child exit (LA-008; for a wallet process LA-206). A child takes the end of the channel as `shutdown` (`06`
  SE-018), so a launcher that dies takes its children down without sending a signal. *Verified by:*
  `test/functional/feature_shutdown.py`, the launcher's spawn tests.
- **LA-214** **A child's log lines.** A child of the launcher's own has no log file: it writes one line per
  message to its stderr, and the launcher writes each to `debug.log`. The form is the edge's, the first child
  built (step S11 of `docs/m0-plan.md`; the crate docs of `rbw-edge-core`), and every later child MUST use it:
  `<category> <level> <message>` and a line feed, with one space between the parts. `category` is Core's name for
  the logging category (`http`, `rpc`, ...), or `all` for a line Core writes whatever `-debug` says
  (`core:src/util/log.h:125-127`; `core:src/logging.cpp:263`). `level` is Core's name for the level: `debug`,
  `info`, `warning` or `error` (`core:src/logging.cpp:243-258`). `message` is the rest of the line: Core's text
  for the event, already escaped as Core escapes a log message, a byte below 32 or equal to 127 as `\xNN`
  (`core:src/logging.cpp:338-349`), and the line feed escaped as well, so that one message is one line. It is
  bytes and need not be UTF-8: a request-target is logged as it was received, as Core logs it. A message that
  begins `rbw-edge: `, or with another child's own name, reports a fault of the child itself, for which Core has
  no text: a broken control channel, a panic. A child MUST write nothing else to its stderr; the edge reports a
  panic in this form too. The launcher MUST add the time stamp and Core's prefix for the category and the level
  (`core:src/logging.cpp:352-376`) and write the message's bytes unchanged. It MUST NOT filter by `-debug` a
  second time: the child was told which categories are on (`06` §3.1). A line that is not of this form can only
  come from below the child's own code, and the launcher SHOULD log it whole as a warning that names the child.
  The launcher MUST read every child's stderr without pause for as long as the child lives: a child blocks in its
  next log line when the pipe is full, and for the edge that stops the serving of every client. The launcher
  SHOULD write a line to `debug.log` as soon as it has read it, not at its loop's next look: Core writes a line
  before it acts on what the line says, and Core's tests read `debug.log` once, at once, after a reply
  (`core:test/functional/test_framework/test_node.py:612-642`, `timeout=0`). The reader of a child's stderr
  wakes the loop for each line (`rbw-launcher-core` `own_child.rs`, `wait_for_any`). The queue between the reader
  and the loop holds at most 4096 lines: a line read while the queue is full is dropped and counted with the
  others below, instead of growing memory without bound. A line longer than 64 KiB, its line feed counted, is cut
  there and the rest is read as lines of their own, and the reader takes the lines out of each read before it reads
  again, not once the pipe is empty: so what it holds of a line not yet ended stays below 64 KiB and one read of
  64 KiB, however fast the child writes and whether or not it ever ends a line. At most `10_000` lines per child
  per minute are written to `debug.log`; the rest are dropped and counted, and one line at the end of the minute
  says how many were dropped, as `-logratelimit` would. The launcher MUST NOT act on a
  message from a child's channel before the lines the child wrote to its stderr before that message are in
  `debug.log`: it takes the message, waits until the child's stderr pipe is empty while its reader is between two
  reads, and writes the lines it queued (`own_child.rs`, `OwnChild::read`). Its own lines about a wallet that was
  opened then follow the wallet's. A wallet process's reply goes to the edge, not through the launcher, so the
  process MUST NOT reply to a call before the lines it wrote until then are in `debug.log`: when it wrote any since
  the last answer, it sends `log_sync` with a number and waits for `log_synced` with the same number, which the
  launcher sends after it has taken the question and so written those lines (`rbw-walletproc` `Launcher::sync_log`;
  `06` §3.1 table). It does not wait once the launcher is gone or has asked it to stop. Without it a test that reads
  `debug.log` at once after the reply missed the wallet's line (`wallet_groups.py`, lab of 2026-12-06). The edge MUST
  do the same before it writes a reply (`rbw-edge-core` `Log::before_reply`): `interface_http.py` missed a line of
  the edge in the same way (lab of 2026-12-21). It asks from `listeners_bound` until `shutdown`, one question at a
  time for all its threads, and only when it wrote a line since the last answer, so without `-debug` a reply hardly
  ever waits. A reply waits one second at most; after that none waits until the answer has come, so that a launcher
  that is held up does not hold the clients. *Verified by:* the edge's spawn tests (every line of every run is checked against
  the form) and there `a_reply_comes_after_its_lines_are_logged`; the unit tests of `rbw-edge-core` `log.rs`; the
  launcher's spawn tests (step S10 of `docs/m0-plan.md`), with
  `the_edges_lines_are_in_the_log_before_the_reply`; the edge test
  `the_wallets_of_the_startup_are_opened_in_order_before_the_warmup_ends`; the unit tests of `own_child.rs`
  `lines_are_cut_at_line_feeds_at_the_cap_and_at_the_end` and
  `a_line_without_end_is_cut_at_the_cap_while_the_child_writes`.
- **LA-215** **Signals and the launcher's children.** A child of the launcher's own cannot change what a signal
  does to it: the standard library has no call for that, and first-party code has no `unsafe` (`06` SE-050).
  SIGINT, SIGTERM, SIGHUP and SIGQUIT therefore end such a child at once; SIGPIPE alone is ignored, by the
  language's runtime. A terminal sends SIGINT, SIGQUIT and SIGHUP to every process of its foreground group, which
  would end the children while the launcher is starting its orderly shutdown (LA-006, LA-010). The launcher MUST
  start each child of its own in a process group of its own, which the standard library's process builder can do,
  so that a terminal's signals reach the launcher alone; it stops its children itself, with `shutdown` (LA-213). A
  child that a signal ends all the same is an unexpected child exit (LA-008), with one exception. A child is in the
  launcher's process group for a moment after it was made: the standard library starts it with `posix_spawn`, glibc
  blocks every signal before it makes the child, and the child, every handler back to the default, calls `setpgid`
  and unblocks the signals only just before `exec` (`glibc:sysdeps/unix/sysv/linux/spawni.c`). A signal sent to the
  launcher's group in that moment, as a Ctrl-C is, stays pending in the child and ends it when the signals are
  unblocked. When that signal is SIGINT or SIGTERM and the same signal has asked the launcher to shut down
  (LA-006), the child went with that shutdown and its end MUST NOT be taken for an unexpected exit: a child of
  LA-209 or a wallet process that it ends before the child has its configuration, the version probe of LA-060, and
  the node shim (LA-069, case (a)). The launcher logs `<name> was ended by <SIGINT or SIGTERM> while it was being
  started` for a child of LA-209 or a wallet process, and LA-069's line for the shim, and goes on with the shutdown
  that was asked for, as it does with any other request to shut down at that point (LA-008, LA-010). A wallet
  start that the edge asked for is answered as failed, with that line. Any other signal, a child that has its
  configuration, and SIGINT or SIGTERM when it was not that signal that asked for shutdown, are still an
  unexpected child exit. The node handles signals itself and is stopped as LA-069 says. *Verified by:* the
  launcher's spawn tests (step S10 of `docs/m0-plan.md`;
  `a_child_that_the_stop_signal_ends_as_it_is_started_goes_with_the_shutdown`,
  `a_sigint_that_ends_the_node_as_it_is_started_goes_with_the_shutdown`).
- **LA-216** **How the edge ends.** After `shutdown` the edge runs Core's stop (`01` TR-015): it waits for the
  requests that are with its workers, then for up to 30 s for clients that still have a reply coming or have not
  sent a whole request, and exits. The launcher MUST NOT take the edge for hung before that time is over; step
  (2) of LA-010 lasts as long. `rbw-util` after `shutdown` reads no further call, answers those it runs and exits;
  its exit status follows the same rules, but that a `shutdown` before its configuration is complete is status 0.
  `rbw-chain` does the same, and ends its calls at the node: a question that waits for one is answered that the
  process stops.
  The edge's exit status is 0 after `shutdown`, and after the end of the control
  channel while it was serving, which to the edge means that the launcher is gone (`06` SE-018). It is 1 when
  start-up failed, after `init_error`; when the launcher's `hello` was not acceptable, or the channel ended or
  broke before the configuration; when a message arrived that the edge does not expect (if it was serving, it
  makes the same orderly stop first); and when its socket thread failed. An edge that a signal ended has no exit
  status of its own (LA-215). Every end of the edge that the launcher did not ask for is an unexpected child exit
  (LA-008, LA-213). *Verified by:* the edge's spawn tests; the launcher's spawn tests (step S10 of
  `docs/m0-plan.md`).
- **LA-217** **The build identity.** The build identity in `hello` (`06` SE-018) MUST come from one place for the
  launcher and for every child, so that two binaries carry the same one exactly when they were built together.
  It is one constant in `rbw-ipc`, which every binary links (`rbw_ipc::BUILD_IDENTITY`, step S14): the value of
  `RBW_BUILD_ID` when the binaries are compiled, and the workspace's package version when it is not set. A release
  build MUST set it to the commit id of the source tree; without it the check tells versions apart and not builds.
  That value differs between commits, is the same in every binary of one build, and leaves the build reproducible
  (`06` SE-064), which a time stamp or a random value would not. *Verified by:* the launcher's spawn tests.

**Settled at step S18.** A child needs socket pairs to other children: the edge with `rbw-util`; since step S21
`rbw-util` with `rbw-chain`; and from M1 each wallet process with the edge and with `rbw-chain` (`06` SE-011, LA-204). They
are handed over on the control channel, as `06` SE-023 says. The link of the external signer comes the same way; its other end is the
launcher's. The other way that was considered, adopting inherited
descriptors by their numbers in one crate in which `unsafe` is allowed, would have amended `06` SE-016 and could
not reach a process that already runs.

## 11. Differences from the plan

Found in source while writing this document. The plan is not edited; each item needs the owner's decision.

| # | The plan says | The source says | Effect here |
|---|---|---|---|
| P1 | "TCP RPC binds only after catch-up and never answers `-28` (`rbitcoin:crates/rbitcoin-node/src/run.rs:1507-1510`)" (plan, "What stock rbitcoin gives the wallet", Startup) | RPC (socket and TCP together) binds **before** a catch-up that may wait for peers, "so `stop`, `addnode`, and status calls still work", and late only otherwise (`rbitcoin:crates/rbitcoin-node/src/run.rs:1149-1173`, `:1507-1510`; `rbitcoin:docs/operator/operations.md:547-550`) | LA-067 does not rely on either order; `probe:node-rpc-late-bind` settles which applies when |
| P2 | "upstream's test shim ignores `-proxy` and `-prune`" (plan, Managed vs sidecar) | it also ignores `-listen`, `-listenonion`, `-discover`, `-dnsseed`, `-natpmp`, `-rest`, `-datacarrier`, `-rpcallowip`, `-rpcbind` and more (`rbitcoin:scripts/core-functional/bitcoind:162-242`), while the node has `--proxy`, `--onion`, `--only-net`, `--listen`, `--listen-onion` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1508-1542`, `:1568-1573`, `:1607`) | §3 maps them; LA-042 |
| P3 | the fourth value is "warned" (plan, Managed vs sidecar) | the brief names it "accepted-no-effect" | the brief's term is used (§3.1) |
| P4 | (not the plan) `core:doc/bitcoin-conf.md:5` says the GUI's settings rank below the config file | the code and `core:doc/bitcoin-conf.md:13` put `settings.json` above it (`core:src/common/settings.cpp:23-68`) | LA-020 follows the code |
| P5 | "take Core's datadir `.lock`" (plan, Datadir) | the node's own lock is a BSD `flock` (`rbitcoin:crates/rbitcoin-node/src/lock.rs:103-138`) and Core's is a POSIX `fcntl` lock (`core:src/util/fs_helpers.cpp:53-79`); on Linux the two do not see each other (unverified) | LA-101 requires the launcher to use `fcntl` itself |

## Appendix A. Where the defaults in §3 come from

Paths are under `core:src/`.

| Constant | Value | Location |
|---|---|---|
| `DEFAULT_XOR_BLOCKSDIR` | true | `core:src/kernel/blockmanager_opts.h:18` |
| `DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN` | 100 | `core:src/net_processing.h:44` |
| `DEFAULT_BLOCKSONLY` | false | `core:src/net.h:89` |
| `DEFAULT_COINSTATSINDEX` | false | `core:src/index/coinstatsindex.h:25` |
| `DEFAULT_DB_CACHE_BATCH` | 32 MiB | `core:src/kernel/caches.h:21` |
| `DEFAULT_KERNEL_CACHE`; with >= 4 GiB RAM | 450 MiB; 1 GiB | `core:src/kernel/caches.h:19`; `core:src/node/caches.cpp:32-45` |
| `DEFAULT_MAX_MEMPOOL_SIZE_MB`; with `-blocksonly` | 300; 5 | `core:src/kernel/mempool_options.h:19`, `:21` |
| `DEFAULT_MEMPOOL_EXPIRY_HOURS` | 336 | `core:src/kernel/mempool_options.h:23` |
| `DEFAULT_PERSIST_V1_DAT` | false | `core:src/kernel/mempool_options.h:25` |
| `DEFAULT_ACCEPT_NON_STD_TXN` | false | `core:src/kernel/mempool_options.h:27` |
| `DEFAULT_SCRIPTCHECK_THREADS`; maximum | 0; 15 | `core:src/node/chainstatemanager_args.h:14`; `core:src/validation.h:90` |
| `DEFAULT_PREVOUTFETCH_THREADS`; maximum | 8; 16 | `core:src/kernel/chainstatemanager_opts.h:25`; `core:src/validation.h:93` |
| `DEFAULT_PERSIST_MEMPOOL` | true | `core:src/node/mempool_persist_args.h:18` |
| `MIN_DISK_SPACE_FOR_BLOCK_FILES` | 550 MiB | `core:src/validation.h:87` |
| `DEFAULT_TXINDEX`, `DEFAULT_TXOSPENDERINDEX` | false, false | `core:src/index/txindex.h:23`; `core:src/index/txospenderindex.h:24` |
| `DEFAULT_BLOCKFILTERINDEX` | "0" | `core:src/index/blockfilterindex.h:28` |
| `MAX_ADDNODE_CONNECTIONS` | 8 | `core:src/net.h:71` |
| `DEFAULT_MISBEHAVING_BANTIME` | 86400 | `core:src/banman.h:19` |
| `DEFAULT_NAME_LOOKUP`, `DEFAULT_CONNECT_TIMEOUT` | true, 5000 | `core:src/netbase.h:30`, `:28` |
| `DEFAULT_DNSSEED`, `DEFAULT_FIXEDSEEDS`, `DEFAULT_FORCEDNSSEED` | true, true, false | `core:src/net.h:100`, `:101`, `:99` |
| `DEFAULT_LISTEN` | true | `core:src/net.h:79` |
| `DEFAULT_MAX_PEER_CONNECTIONS`; `MAX_PEER_CONNECTIONS` | 200; 2000 | `core:src/net.h:81`, `:83` |
| `DEFAULT_FULL_RELAY_INBOUND_PCT` | 50 | `core:src/net.h:85` |
| `DEFAULT_MAX_UPLOAD_TARGET` | "0M" | `core:src/net.h:87` |
| `DEFAULT_PEER_CONNECT_TIMEOUT` | 60 | `core:src/net.h:91` |
| `DEFAULT_PRIVATE_BROADCAST` | false | `core:src/net.h:93` |
| `DEFAULT_MAXRECEIVEBUFFER`, `DEFAULT_MAXSENDBUFFER` | 5000, 1000 | `core:src/net.h:102`, `:103` |
| `DEFAULT_V2_TRANSPORT` | true | `core:src/net.h:105` |
| `DEFAULT_LISTEN_ONION` | true | `core:src/torcontrol.h:27` |
| `DEFAULT_TOR_SOCKS_PORT`, `DEFAULT_TOR_CONTROL_PORT` | 9050, 9051 | `core:src/torcontrol.h:24`, `:25` |
| `DEFAULT_TOR_CONTROL` | 127.0.0.1:9051 | `core:src/torcontrol.cpp:46` |
| `DEFAULT_PROXYRANDOMIZE`, `DEFAULT_REST_ENABLE`, `DEFAULT_I2P_ACCEPT_INCOMING`, `DEFAULT_STOPAFTERBLOCKIMPORT` | true, false, true, false | `core:src/init.cpp:171-174` |
| `DEFAULT_PEERBLOOMFILTERS`, `DEFAULT_PEERBLOCKFILTERS` | false, false | `core:src/net_processing.h:47`, `:48` |
| `DEFAULT_TXRECONCILIATION_ENABLE` | false | `core:src/net_processing.h:41` |
| `DEFAULT_TX_SEND_RATE` | 14 | `core:src/net_processing.h:46` |
| `DEFAULT_NATPMP` | true | `core:src/mapport.h:8` |
| `DEFAULT_ZMQ_SNDHWM` | 1000 | `core:src/zmq/zmqabstractnotifier.h:22` |
| `DEFAULT_CHECKBLOCKS`, `DEFAULT_CHECKLEVEL` | 6, 3 | `core:src/validation.h:77`, `:78` |
| `DEFAULT_ADDRMAN_CONSISTENCY_CHECKS` | 0 | `core:src/addrman.h:56` |
| `DEFAULT_STOPATHEIGHT` | 0 | `core:src/node/kernel_notifications.h:29` |
| `DEFAULT_ANCESTOR_LIMIT`, `DEFAULT_DESCENDANT_LIMIT` | 25, 25 | `core:src/policy/policy.h:76`, `:78` |
| `DEFAULT_CLUSTER_LIMIT`; `MAX_CLUSTER_COUNT_LIMIT` | 64; 64 | `core:src/policy/policy.h:72`; `core:src/txgraph.h:18` |
| `DEFAULT_CLUSTER_SIZE_LIMIT_KVB` | 101 | `core:src/policy/policy.h:74` |
| `DEFAULT_VALIDATION_CACHE_BYTES` | 32 MiB | `core:src/script/sigcache.h:29` |
| `DEFAULT_MAX_TIP_AGE` | 24 h | `core:src/kernel/chainstatemanager_opts.h:24` |
| `DEFAULT_PRINT_MODIFIED_FEE` | false | `core:src/node/mining_args.h:15` |
| `DEFAULT_INCREMENTAL_RELAY_FEE`, `DEFAULT_MIN_RELAY_TX_FEE` | 100, 100 sat/kvB | `core:src/policy/policy.h:48`, `:70` |
| `DUST_RELAY_TX_FEE` | 3000 sat/kvB | `core:src/policy/policy.h:68` |
| `DEFAULT_BYTES_PER_SIGOP` | 20 | `core:src/policy/policy.h:50` |
| `DEFAULT_ACCEPT_DATACARRIER`; `MAX_OP_RETURN_RELAY` | true; `MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR` | `core:src/policy/policy.h:80`, `:84` |
| `DEFAULT_PERMIT_BAREMULTISIG` | true | `core:src/policy/policy.h:52` |
| `DEFAULT_BLOCK_MAX_WEIGHT`, `DEFAULT_BLOCK_RESERVED_WEIGHT`, `DEFAULT_BLOCK_MIN_TX_FEE` | `MAX_BLOCK_WEIGHT`, 8000, 1 sat/kvB | `core:src/policy/policy.h:25`, `:27`, `:36` |
| `DEFAULT_ACCEPT_STALE_FEE_ESTIMATES` | false | `core:src/policy/fees/block_policy_estimator.h:34` |
| `DEFAULT_WHITELISTRELAY`, `DEFAULT_WHITELISTFORCERELAY` | true, false | `core:src/net_permissions.h:20`, `:22` |
| `DEFAULT_RPC_DOC_CHECK` | build-dependent | `rpc/util.h:44` |
| `DEFAULT_HTTP_THREADS`, `DEFAULT_HTTP_WORKQUEUE`, `DEFAULT_HTTP_SERVER_TIMEOUT`, `DEFAULT_MAX_HTTP_CONNECTIONS` | 16, 64, 30, 16 | `core:src/httpserver.h:34`, `:40`, `:42`, `:47` |
| `DEFAULT_DAEMON`, `DEFAULT_DAEMONWAIT` | false, false | `core:src/init.h:12`, `:14` |
| `DEFAULT_LOGTIMEMICROS`, `DEFAULT_LOGIPS`, `DEFAULT_LOGTIMESTAMPS`, `DEFAULT_LOGTHREADNAMES`, `DEFAULT_LOGSOURCELOCATIONS`, `DEFAULT_LOGLEVELALWAYS` | false, false, true, false, false, false | `core:src/logging.h:30-35` |
| `DEFAULT_LOG_LEVEL`; `DEFAULT_LOGRATELIMIT` | Debug; true | `core:src/logging.h:64`, `:68` |

Wallet defaults, under `core:src/wallet/`:

| Constant | Value | Location |
|---|---|---|
| `DEFAULT_ADDRESS_TYPE` | bech32 | `core:src/wallet/wallet.h:148` |
| `DEFAULT_AVOIDPARTIALSPENDS` | false | `core:src/wallet/coincontrol.h:27` |
| `DEFAULT_FALLBACK_FEE`, `DEFAULT_DISCARD_FEE`, `DEFAULT_TRANSACTION_MINFEE`, `DEFAULT_CONSOLIDATE_FEERATE` | 0, 10000, 1000, 10000 sat/kvB | `core:src/wallet/wallet.h:106`, `:108`, `:110`, `:112` |
| `DEFAULT_MAX_AVOIDPARTIALSPEND_FEE` | 0 | `core:src/wallet/wallet.h:120` |
| `DEFAULT_SPEND_ZEROCONF_CHANGE`, `DEFAULT_WALLET_REJECT_LONG_CHAINS` | true, true | `core:src/wallet/wallet.h:126`, `:128` |
| `DEFAULT_TX_CONFIRM_TARGET` | 6 | `core:src/wallet/wallet.h:130` |
| `DEFAULT_WALLET_RBF`, `DEFAULT_WALLETBROADCAST`, `DEFAULT_DISABLE_WALLET`, `DEFAULT_WALLETCROSSCHAIN` | true, true, false, false | `core:src/wallet/wallet.h:132-135` |
| `DEFAULT_TRANSACTION_MAXFEE` | `COIN / 10` | `core:src/wallet/wallet.h:137` |
| `DEFAULT_KEYPOOL_SIZE` | 1000 | `core:src/wallet/scriptpubkeyman.h:64` |

## Facts to confirm on the 32.1 binary / on a real node

Core probes run the release `bitcoind`/`bitcoin-cli` 32.1 in a throwaway VM with `D=$(mktemp -d)` and
`-regtest -datadir=$D` unless stated. Node probes run `rbitcoin-node` at `9de2ab150` on regtest or signet in a
throwaway datadir. Record stdout, stderr and the exit status byte for byte. Never print a cookie, token or
environment value: list environment variable names only.

| Probe | What to run | Settles |
|---|---|---|
| `core-version-text` | `bitcoind -version \| head -1`; same through the `bitcoin` wrapper (`bitcoin node -version`) | LA-002 first line, the last word |
| `core-help-options` | `bitcoind -help-debug`; extract `^  -[a-z0-9-]+`; diff against §3's generated list (hidden options are compared with the `AddArg` calls instead) | LA-040, LA-045 |
| `core-error-order` | `bitcoind` with one bad value for each check of its start, then with each beside the next in the order of the source (`BAD_VALUES` in `conformance/oracles/launcher.py`) | LA-041, the order of Core's errors |
| `core-open-files` | `bitcoind` with a limit on open files from 100 to 1024 and the options that need some (`OPEN_FILES` in `conformance/oracles/launcher.py`) | LA-050, what a start says when there are too few |
| `effect-onlynet`, `effect-connect`, `effect-seednode`, `effect-addnode`, `effect-proxy`, `effect-payment`, `effect-blocksonly`, `effect-persistmempool`, `effect-mocktime`, `effect-blocksdir`, `effect-prune`, `effect-i2p`, `effect-tor`, `effect-bind`, `effect-rights`, `effect-start` | the cases of that name in `conformance/oracles/effects.py`, on Core and on ours | whether the lines that §3 gives the node do there what the options do in Core: LA-046, LA-051 to LA-055, LA-057, LA-072 |
| `effect-killed` | the program killed with SIGKILL after 20 blocks, on Core and on ours, then a start | LA-070 with the real node: whether something stays, and what the next start finds |
| `core-parse-errors` | `bitcoind -foo`; `bitcoind foo`; `bitcoind -datadir=$D/missing`; `bitcoind -datadir=$D/missing foo`; `bitcoind -help -datadir=$D/missing`; `bitcoind -datadir=$D -help foo`; `bitcoind -help -datadir=$E` on an empty `$E`, then `ls -A $E`; conf files holding `-x=1`, `rpcpassword=a#b`, `noprune`, `conf=x`, `reindex=1`, `bogus=1`, `[bogus]` | LA-001, LA-002, LA-021, LA-022 texts, exit codes, the order of the failures, and what `-help` leaves in a fresh datadir |
| `core-daemonwait` | `bitcoind -daemonwait`, then `bitcoin-cli stop`; again with `-pid=$D/none/x.pid` (fails inside init, after the fork) | LA-003 stdout, stderr, exit status |
| `core-settings-before-lock` | start node A on `$D`; `sha256sum $D/regtest/settings.json`; start node B on `$D`; hash again | whether Core rewrites `settings.json` before the lock fails (D10) |
| `core-lock-kind` | while A runs: `grep -F "$(stat -c %i $D/regtest/.lock)" /proc/locks` | POSIX vs FLOCK lock type on `.lock` and `blocks/.lock` |
| `lock-interop` | (1) Core running: `flock -n $D/regtest/.lock true; echo $?`; (2) hold `flock $D/regtest/.lock sleep 600 &`, then start Core; (3) our launcher running, then start Core on its datadir | that `flock` and `fcntl` do not exclude each other on Linux; that LA-101 stops a real Core |
| `core-sighup` | `mv $D/regtest/debug.log $D/old.log; kill -HUP <pid>`; check the node is alive and a new `debug.log` exists | LA-006 |
| `core-signal-shutdown` | `-shutdownnotify='touch $D/sn1' -shutdownnotify='touch $D/sn2'`; `kill -TERM <pid>`; wait; check exit status, empty stderr, `sn1`, `sn2`, no pid file, no `.cookie` | LA-008, LA-010 |
| `core-notify-shell` | wallet named `it's %s`; `-walletnotify='echo %s %b %h %w >> $D/wn; ls -l /proc/self/fd >> $D/fds; pwd >> $D/cwd'`; send to it, mine one block; `-blocknotify` likewise | LA-122, LA-126 bytes, descriptors, working directory |
| `core-signer-argv` | `-signer='$D/sig.sh one two'` where `sig.sh` appends `"$@"` (one per line) and stdin to a file and prints `[]` or a fixed JSON; call `enumeratesigners`; also `-signer="$D/sig.sh 'a b'"` | LA-125 split rule (quotes not honoured), arguments, stdin |
| `core-alertnotify-text` | `test/functional/feature_versionbits_warning.py` with its alertnotify file kept; inspect the bytes | LA-122 sanitizing and quoting |
| `cli-ipc-auto` | stock `bitcoin-cli -datadir=<ours> -regtest getblockcount` with `strace -f -e trace=connect` | LA-102, LA-160: no attempt on our datadir's `node.sock` succeeds; HTTP fallback |
| `cli-unknown-conf-key` | `rbwmode=managed` in `bitcoin.conf`; run stock `bitcoin-cli getblockcount` | that the client ignores (or warns on) our keys |
| `qt-settings-shapes` | Bitcoin-Qt 32.1: toggle prune (5 GB, off, on), proxy (set, off, on), dbcache, par; `cat` `settings.json` after each; list Qt's config directory | LA-181 shapes; the QSettings file location on Linux |
| `node-version-line` | `rbitcoin-node --version` | LA-060 parse |
| `node-default-milestone` | `rbitcoin-node --help` beside `bitcoind -help-debug` | up to which block the node checks no scripts by itself, and whether it is Core's (`-assumevalid` row) |
| `node-health-port0` | `--health-listen=127.0.0.1:0`; read `run/health.addr`; `curl` `/healthz` and `/progress` | LA-064 |
| `node-dualstack-listen` | `--listen=[::]:18444 --listen=0.0.0.0:18444` on a host with IPv6 | whether both binds succeed together (`IPV6_V6ONLY`) |
| `node-socket-path-limit` | a datadir path of 100+ bytes with `rpc=1` | the node's behaviour at the unix socket path limit |
| `node-network-marker` | start with `network=signet` on a regtest datadir | the error text relayed by LA-065 |
| `node-env-scrub` | start the node through our launcher; list `/proc/<node pid>/environ` key names only | LA-062 |
| `node-persist-mempool-0` | `persist_mempool=0`, submit a transaction, stop, start | what the node keeps |
| `node-prune-toggle` | `prune_seqsigwit=1`, sync signet a while, stop, start without it | whether turning it off is safe or refused |
| `node-second-directory` | `datadir_cold` on a new datadir; then without it, with its files moved back, and with it for the datadir of another node | LA-055: what is kept there, how it is left again, and what becomes of files that are another node's |
| `node-cluster-size-units` | `limit_cluster_size=101`; compare `getmempoolinfo` and a package at the limit with Core | unit of the mapping |
| `node-permission-names` | `net_permission_bind=noban,relay@127.0.0.1:18555`, every Core permission name | which names the node accepts |
| `node-peerblockfilters` | `block_filter_index=1`; a BIP157 `getcfilters` from a test peer | whether `-peerblockfilters=1` can be mapped |
| `node-txospender-confirmed` | `gettxspendingprevout` for a confirmed spend | whether `-txospenderindex` can be emulated |
| `node-noseeds-peersfile` | `no_seeds=1` on a fresh datadir with no peers file; watch its sockets for 90 s | §8 `connect=0` row |
| `node-rpc-late-bind` | start with no peers on a node behind the tip; when does `rpc.sock` appear, relative to `/readyz` | P1, LA-067 |
| `node-stop-during-catchup` | SIGTERM during signet catch-up; time to exit; restart and verify the store | LA-069 |
| `node-sigterm-exit-code` | SIGTERM at idle and during catch-up; `echo $?` | LA-008, LA-069 |
| `pdeathsig` | launcher started under a shell; `kill -KILL <launcher pid>`; watch the node | LA-070 |
| `no-secret-on-argv` | start the launcher with `-torpassword` and sidecar TCP credentials; `cat /proc/<each child>/cmdline`; `grep -c` the test secret's canary value in every child's argv, `debug.log` and `node.log` | LA-027, LA-061, LA-080 |
| `control-channel-stdin` | start our launcher; for each child of ours `ls -l /proc/<pid>/fd`: 0 is a socket, 1 is `/dev/null` or closed, 2 is a pipe, and nothing else is there that the launcher had open | LA-209, `06` SE-016 |
| `no-exec-outside-launcher` | which source file starts programs; `execve` and `execveat` under each confined process's filter | LA-120 |
| `broker-fuzz` | fuzz the broker socket's message decoder | LA-121 |
| `no-conformance-in-release` | `strings` and symbols of the release binary contain none of §8's markers; it accepts no conformance switch. The gate checks this on debug builds (`tools/check-conformance-separation.py`, with the dependency budgets of `tools/check-deps.sh`), and every lab on the release builds that it makes (`conformance/harness/lab_gate.sh`) | LA-140 |

## Unverified

Nothing below is used as a normative fact; each is a reason a requirement names a probe.

1. Closed: a BSD `flock` and a POSIX `fcntl` lock on the same Linux file do not exclude each other (P5); seen on
   Core's lock and on ours (`probe:lock-interop`).
2. That closing any descriptor of a file drops the process's POSIX locks on it (the reason for LA-101's last
   sentence).
3. Closed: the node takes a socket path of 107 bytes, LA-063's limit, and ends with status 1 at 108
   (`probe:node-socket-path-limit`).
4. Closed: `PR_SET_PDEATHSIG` fires when the launcher dies. It forks the node from its only thread. Its spawn tests see
   a stand-in for the node get SIGTERM when the launcher is killed with SIGKILL (`probe:pdeathsig`), and a real node
   then stops in good order (`probe:effect-killed`).
5. The `QSettings` file location for Bitcoin-Qt on Linux; Core's documentation defers to Qt
   (`core:doc/files.md:101-103`).
6. Closed: the release `bitcoind` 32.1 is built with ZMQ, the external signer and `HAVE_SYSTEM`, as its help shows
   (`conformance/data/core-32.1/texts/bitcoind-help-debug.txt`).
   Without ZMQ the `-zmqpub*` options are still accepted as hidden no-ops (`core:src/init.cpp:640-662`);
   without the other two, `-signer` and the `-*notify` options are not registered at all
   (`core:src/init.cpp:502-504`, `:515-517`, `:547-550`; `core:src/wallet/init.cpp:66-68`, `:74-76`). LA-040's
   option set follows the release build (`probe:core-help-options`).
7. Closed: the node behaviour listed in the node probes above. `conformance/oracles/node.py` asks the pinned node each
   of them and fails when an answer changes.
8. That `apply_kv` is the only place the node accepts conf keys (the count of 117 is from its match arms only).
9. Closed: Core's texts for `-onlynet=onion` without a proxy, and for an `-rpcport` that is taken; ours are the same
   (`probe:effect-start`).
10. Closed: Core's default P2P ports are those that this document takes from rbitcoin's "Core-matching" values
    (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:273-282`; `core:src/kernel/chainparams.cpp:153`, `:278`, `:385`,
    `:535`, `:624`).
11. That `mempool_size_mb = n` gives about the same capacity as Core's `-maxmempool=n`.
12. That the StartOS model (`rbitcoin-startos/startos/fileModels/rbitcoin.conf.ts`) targets node 0.9.2; taken
    from the brief. All its keys exist in master's key set.
13. Closed: `bitcoin-cli` says nothing of an unknown `bitcoin.conf` key (`probe:cli-unknown-conf-key`).
14. The SIGTERM stop time of 40-125 s: taken from comments in our own deployment's units citing upstream issues, not
    measured.
15. Closed: the node's exit status after a stop by SIGTERM is 0, and by SIGINT, SIGHUP, SIGUSR1 and SIGUSR2 too
    (`probe:node-sigterm-exit-code`).
16. Whether Core applies any timeout to a signer call; none was found in `core:src/common/run_command.cpp`.
17. Closed: the node warns of unknown version bits in Core's words, `Unknown new rules activated (versionbit <n>)`
    (`rbitcoin:crates/rbitcoin-net/src/versionbits_warn.rs:42-44`), which LA-124 needs.
18. Closed: `CLIENT_NAME` is `rbitcoin-wallet` (owner's decision, 2026-11-26).
19. Closed: the node reports every field that LA-083 would check
    (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:409-435`, `:453`;
    `rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:104`, `:1627`), and Core's `localrelay` is false under
    `-blocksonly` (`core:src/rpc/net.cpp:753`, `core:src/net_processing.cpp:1975`).
20. What Core's C++ library does where `InitConfig` leans on it, none of which is in Core's own source: the
    text of a `std::filesystem` exception that `InitConfig` lets through as an error
    (`core:src/common/init.cpp:116-118`), which `rbw-args` words as libstdc++ is known to
    (`filesystem error: <what>: <strerror> [<path>]`); that a directory in the place of `settings.json` opens and
    reads as an empty file, so that Core reports invalid JSON (`core:src/common/settings.cpp:79-92`); what
    `fs::equivalent` answers in the ignored-`bitcoin.conf` check when one of the two files is missing
    (`core:src/common/init.cpp:74`); and `lexically_normal` beyond the cases of Core's own tests
    (`core:src/common/args.cpp:287`; `core:src/test/getarg_tests.cpp:288-398`). Written from knowledge of the
    library, not from a compiler run; a differential against compiled Core settles them (`docs/m0-plan.md` §8).
21. That the node reads no environment variable but those of §4.1. LA-062's empty allow-list rests on a search
    of the node's own crates at the pin for `std::env::var`; its dependencies were not searched
    (`probe:node-env-scrub` shows what it is given, not what it would read).
22. What a real node does with a SIGTERM that arrives before its handler is installed, and whether its store
    takes that as it takes any other kill. LA-069 (a) counts the node's end by that signal as a completed
    stop; the launcher's tests show it with a stand-in that has no handler at all.
23. Closed: §4.2 "as built" holds with a real `rbitcoin-node`, which is what Core's scripts and the questions of
    `conformance/oracles/` run with in every lab. The launcher's spawn tests run with the fake node of `rbw-testkit`,
    which follows the node's source by reading (`docs/m0-plan.md` §8).
