# 07 Launcher (T5: the process contract)

Requirement ids: `LA-`. Pins and citation forms: `00-overview.md` §6 and §11. Core is v32.1 at `f0de87f04062`;
rbitcoin is upstream `master` at `0e2d21f19`. In the option tables of §3, a bare line number is in `core:src/init.cpp`, unless the subsection heading names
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
| D4 | rbitcoin's own settings are reachable as `-rbwnode-<key>` options generated from the versioned key table, so they follow Core's precedence like any other option. | One precedence model for the command line, `bitcoin.conf`, `settings.json` and the GUI's Node tab. |
| D5 | The managed node's datadir is `<net datadir>/rbitcoin/`. | The node wants one datadir per network and never adds a per-network directory (`rbitcoin:docs/operator/operations.md:354`). |
| D6 | The managed node is started as `rbitcoin-node --conf <generated file>` and nothing else on its argv. | No secret on argv (`-torpassword`), one place to audit, unknown keys never reach the node. |
| D7 | The managed node opens no TCP RPC unless `-rbwnoderpcport` asks for it; the front talks to it over its unix socket. | The edge holds Core's `-rpcport`; node and Core share default ports (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:275-284`, `core:src/chainparamsbase.cpp:40-55`). |
| D8 | The node's own `alert_notify` and `startup_notify` are never set. The launcher runs every hook. | The launcher must stay the only exec process; the node's hooks differ from Core's in timing (§4.1). |
| D9 | Warnings for options accepted with no effect go to `debug.log`, not to stderr. | Core's framework fails a test whose node wrote anything unexpected to stderr (`core:test/functional/test_framework/test_node.py:516-545`). Core's own stderr warnings are still reproduced on stderr. |
| D10 | The launcher takes the datadir lock before it writes anything, `settings.json` included. Core rewrites `settings.json` before it locks. On the `-help` and `-version` path, where Core takes no lock at all, the launcher reads `settings.json` and does not rewrite it (LA-002). The file can itself ask for help or version (§2.1), so the launcher reads it once without the lock to learn which path it is on, and on the normal path again under the lock; that second reading is the one it uses, logs and writes back. | Two launchers racing on a file the GUI also changes. |
| D11 | `-prune>=550` maps to the node's `prune_seqsigwit`, with a warning that the size target has no effect; `-prune=1` is refused. | Nearest node behaviour; both are one-way in practice (§3). |
| D12 | Core defaults that need a node feature are applied when the node has it (`-listen=1` binds all interfaces, as Core does) and not applied when it does not or its failure mode is unproven (`-natpmp=1`, `-listenonion=1`). Each non-applied default is logged at startup. | Honest about every difference; no unproven start path. |
| D13 | Conformance mode is a separate build (`rbw-launcher-conformance`), not a flag or variable in the shipped binary. | "Never in the product" (plan) is then checkable on the release binary. |
| D14 | The launcher is the only writer of `settings.json`. The GUI sends changes over an inherited control descriptor; `rbw-walletd` sends load-on-startup changes over its broker socket. | Core writes the file from one process (`core:src/common/args.cpp:485-503`); we have three. |
| D15 | Default datadir: `${XDG_DATA_HOME:-$HOME/.local/share}/<product>`. An unset `HOME` is a start error, not Core's `/.bitcoin`. | Plan: never default to `~/.bitcoin`. |
| D16 | "Initialization complete" (the `-daemonwait` token, `-startupnotify`) is the moment the edge's warmup ends (`01-transport.md` TR-070): edge bound, startup wallets loaded and, when the node is serving, attached. A node still catching up does not delay it; calls that need the node answer `-28` per TR-071. | Core's moment is the end of `AppInitMain`, after wallets load and warmup ends (`core:src/init.cpp:2409`, `:2425`); Core does not wait for sync either. |
| D17 | The node's log goes to `<net datadir>/rbitcoin/node.log`, not into `debug.log`, outside conformance mode. | Its lines are its own dialect (`rbitcoin:docs/core-functional.md:286-296`); mixing them misleads greps. |
| D18 | An explicit `-datadir` that holds a real Core's chain data is accepted with a warning; it is never the default. | The plan forbids the default only; wallets there are governed by `05`. |
| D19 | A GUI that did not start the launcher cannot change shared options while the launcher runs (LA-186). | Keeps D14 without a network-reachable settings writer. |
| D20 | The launcher also creates `<net datadir>/blocks/` holding only Core's `.lock`, and locks it. | Core locks the blocks directory too; a real Core pointed at our datadir must fail there as well (`core:src/init.cpp:1230-1246`). |
| D21 | `-noconnect`/`connect=0` and `-addnode` are refused in the product and mapped only in conformance mode. | The node has no "dial nobody" switch and `connect` is exclusive (§3.3); an approximation would change who the node talks to. |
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
  line, the line `This is experimental software.`, and the paragraph `Distributed under the MIT software license
  or the Apache License 2.0, see the accompanying files LICENSE-MIT and LICENSE-APACHE.` The help text
  lists Core's options in Core's groups and order (the order of `OptionsCategory`, by name within a group;
  `core:src/common/args.cpp:720-810`, `core:src/common/args.h:53-75`), adds an `-rbw` group, and
  SHOULD append a bracketed note to each refused or no-effect option. *Verified by:*
  `test/functional/feature_help.py`, `test/functional/tool_bitcoin.py`, `probe:core-version-text`,
  `probe:core-parse-errors`.
- **LA-003** `-daemon` and `-daemonwait` MUST behave as in §1.1: the `starting` line, `setsid`, closed stdio, the
  success token at once or at "initialization complete" (D16), the failure line and exit 1. The fork happens
  before any child process is started. *Verified by:* `probe:core-daemonwait`, `differential`.
- **LA-004** The launcher MUST take the net-datadir lock (LA-101) before it writes any file: `settings.json`,
  pid file, `debug.log`, cookie, node conf; and the blocks-directory lock before every one of these but
  `settings.json`, which is written under the net-datadir lock alone. A second launcher on a held datadir MUST
  exit with Core's lock message and leave every file of the first untouched (D10). This is earlier than Core,
  which locks only after all its parameter checks, and after it has rewritten `settings.json` (§1.1, "Directory
  locks"). The launcher MUST take the net-datadir lock right after the help and version exit (LA-002), before
  `settings.json` is written and before any option is checked, and the blocks-directory lock once the option
  checks of §3 have passed and before the pid file: a refused `-blocksdir` must not get a `blocks` directory
  made in it. Before the first lock it writes nothing but the directories of LA-025. The visible consequence: a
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
  (`rbitcoin:crates/rbitcoin-node/src/run.rs:170-229`). SIGPIPE is ignored. The reopening MUST be Core's (§1.1,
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
  (2) the edge stops accepting and finishes or fails requests in flight; (3) `rbw-walletd` flushes and closes
  every wallet; (4) managed mode only: the node is stopped per LA-069; (5) the launcher deletes the cookie file, if
  it wrote one (LA-212); (6) the pid file is removed and the locks released. The launcher MUST keep the shape
  of Core's two shutdown lines (§1.1, "Shutdown"): step (1) comes before `Shutdown in progress...`, steps (2) to
  (5) between the two lines, then the pid file is removed, then `Shutdown done` is logged. A socket directory
  the launcher made (LA-063) is removed after step (5). In the code this is the seam's second method:
  `Children::run` returns when shutdown is to begin, whether it was asked for or a child failed; the launcher
  logs the first line and calls `Children::stop`, which stops whatever `run` started, in this order, and
  returns when it is gone; the launcher then removes the pid file and logs the last line. An error that `stop`
  returns is printed like an init error and makes the exit status 1 (LA-008). As built at step S10 of
  `docs/m0-plan.md`, steps (4) and (6) and the socket directory exist; (1) to (3) and (5) come with their
  parts. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_shutdown.py`,
  `probe:core-signal-shutdown`, the launcher's spawn tests.
- **LA-011** Init errors the launcher detects itself MUST use Core's texts where Core has one (§2, §3, §6), with
  the `Error: ` prefix on stderr. Errors relayed from the node are prefixed `Error: rbitcoin-node: `. *Verified
  by:* `test/functional/feature_config_args.py`, `test/functional/feature_init.py`.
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
| `-rbwnoderpcport=<port>` | managed | also open the node's TCP RPC on `127.0.0.1:<port>` for node-only clients |
| `-rbwnode-<key>=<value>` | managed | one rbitcoin conf key from the versioned table (§4); registered only for keys the detected node version has |
| `-rbwnoderpc=unix:<path>\|<ip>:<port>` | sidecar | where the node's RPC is |
| `-rbwnodecookiefile=<path>`, `-rbwnodetokenfile=<path>` | sidecar | the node's TCP credential file (Core cookie or Bearer token); read at start |
| `-rbwnodehealth=<ip>:<port>` | sidecar | the node's health listener, optional |
| `-rbwcontrolfd=<n>` | both | an inherited descriptor from the GUI (§10) |
| `-rbwforcejournal=<wallet>` | both | open this wallet although its `wallet.dat-journal` exists and is not ours, after the operator has confirmed no other program has it open (`05-wallet-file-format.md` WF-171). One wallet per use; never a default |
| `-rbwallownetfs` | both | accept wallets on network and FUSE filesystems, where the lock test cannot see another host (`05-wallet-file-format.md` WF-174). Needed in Kata guests, whose shared directories are virtiofs |

As built at step S10 of `docs/m0-plan.md`, two of these exist: `-rbwnodebin` and `-rbwnoderpcport`. Both are
registered hidden, so that `-help` and `-help-debug` stay Core's texts until the help has its `-rbw` group
(LA-002; §3.9), and both follow Core's precedence like any other option (LA-020). The others are not
registered yet: on the command line they are `Invalid parameter`, in a configuration file an unknown key
(LA-022).

- `-rbwnodebin`: the default is `rbitcoin-node` in the directory of the launcher's own executable as
  `/proc/self/exe` names it, with every link resolved: where the launcher is installed under a second name by
  a symbolic link (LA-012), the node is looked for beside the file, not beside the link. A relative value is
  taken against the current directory, as `-datadir` is. An empty or negated value is the init error
  `-rbwnodebin must be the path of the rbitcoin-node binary`.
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
  an amount (Appendix A; `ParseMoney` is not ported yet), counts as changed whenever it is set at all; a negated
  option that has no value by default (`-noloadblock`) counts as not set; but a negation whose meaning a mapping
  has yet to decide counts as set (`-noconnect` is not `-connect` left out, D21). Only the first refusal is
  printed, in the order Core registers the options. The same `<value>` and the same test are used for the
  warning of an accepted-no-effect option and for a mapping. That warning line is ours, Core has none:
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

Defaults: constants and their locations are in Appendix A. "chain" means a per-chain value.

### 3.2 General options (`OptionsCategory::OPTIONS`)

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-help`, `-h`, `-?` | | launcher | emulated | LA-002 | `core:src/common/args.cpp:819-820` |
| `-help-debug` | | launcher | emulated | LA-002 | 480 |
| `-version` | | launcher | emulated | LA-002 | 501 |
| `-alertnotify=<cmd>` | unset | launcher | emulated | §7; source: new strings in the node's `warnings` | 503 |
| `-assumevalid=<hex>` | chain | node | mapped / refused | `0` → `milestone=0`. Unset → the node's anchored default milestone (`rbitcoin:crates/rbitcoin-node/src/cli.rs:405-410`). Any other hash refused: the node's explicit milestone is height-only | 505 |
| `-blocksdir=<dir>` | `<datadir>` | launcher | refused | the node has no block files. Conformance: existence check and lock only (§8) | 506 |
| `-blocksxor` | 1 | node | accepted-no-effect | no `blk*.dat` | 507 |
| `-fastprune` (debug) | 0 | node | refused | | 514 |
| `-blocknotify=<cmd>` | unset | launcher | emulated | §7 | 516 |
| `-blockreconstructionextratxn=<n>` | 100 | node | accepted-no-effect | | 518 |
| `-blocksonly` | 0 | node | mapped | `blocks_only` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1926`) after the §2.1 soft-sets | 519 |
| `-coinstatsindex` | 0 | node | refused | no UTXO set (`00-overview.md` N6) | 520 |
| `-conf=<file>` | `bitcoin.conf` | launcher | emulated | §2 | 521 |
| `-datadir=<dir>` | §6 | launcher | emulated | default differs (D15) | 522 |
| `-dbbatchsize` (debug) | 32 MiB | node | accepted-no-effect | | 523 |
| `-dbcache=<n>` | 450 MiB, 1024 MiB with >= 4 GiB RAM | node | accepted-no-effect | | 524 |
| `-includeconf=<file>` | | launcher | emulated | §2 | 525 |
| `-allowignoredconf` | 0 | launcher | emulated | §2 | 526 |
| `-loadblock=<file>` | | node | refused | | 527 |
| `-maxmempool=<n>` | 300 (5 with `-blocksonly`) | node | mapped | `mempool_size_mb = n` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2022-2032`). The node's budget is n x 1,000,000 weight units and `getmempoolinfo.maxmempool` reports weight / 4 (`rbitcoin:docs/rpc.md:177`), so the reported number is a quarter of Core's. Conformance uses `4 x n` as the node's adapter does (`rbitcoin:scripts/core-functional/bitcoind:288-303`). Core's floor (`core:src/txmempool.cpp:166-173`) checked first | 528 |
| `-mempoolexpiry=<n>` | 336 | node | mapped | `mempool_expiry` (minimum 1, `rbitcoin:crates/rbitcoin-node/src/config.rs:1938`) | 529 |
| `-minimumchainwork=<hex>` (debug) | chain | node | mapped | `min_chain_work` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1996`) | 530 |
| `-par=<n>` | 0 (auto, up to 15) | node | accepted-no-effect | | 531 |
| `-prevoutfetchthreads=<n>` | 8 (up to 16) | node | accepted-no-effect | | 533 |
| `-persistmempool` | 1 | node | mapped | `persist_mempool` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1894`); what `0` does on the node: `probe:node-persist-mempool-0` | 534 |
| `-persistmempoolv1` | 0 | node | accepted-no-effect | no `mempool.dat` | 535 |
| `-pid=<file>` | `bitcoind.pid` | launcher | emulated | LA-005 | 540 |
| `-prune=<n>` | 0 | node | mapped / refused | `1` refused (no `pruneblockchain`); 2-549 Core's error `Prune configured below the minimum of %d MiB.  Please use a higher number.` (`core:src/node/blockmanager_args.cpp:32`); >= 550 → `prune_seqsigwit=1` with a warning that the target size has no effect (D11). Turning it off on a node datadir that had it: refused until `probe:node-prune-toggle` | 541 |
| `-reindex` | 0 | node | warned | accepted and logged as a warning: the node has no reindex and rebuilds nothing, and the wallet's state is untouched. Was `refused` until 2026-11-30; Core's `wallet_basic.py` restarts every node with it (`09` §4) | 544 |
| `-reindex-chainstate` | 0 | node | refused | | 545 |
| `-settings=<file>` | `settings.json` | launcher | emulated | §2 | 546 |
| `-startupnotify=<cmd>` | unset | launcher | emulated | §7 | 548 |
| `-shutdownnotify=<cmd>` | unset | launcher | emulated | §7, LA-010 | 549 |
| `-txindex` | 0 | node | accepted-no-effect | the node answers `getrawtransaction` by txid with no flag and reports `txindex` in `getindexinfo` (plan, "Tx"; `rbitcoin:docs/rpc.md:179`, `:199`). `1` is therefore already true; the default `0` cannot be honoured and goes on D12's startup list | 551 |
| `-txospenderindex` | 0 | node | refused | until `probe:node-txospender-confirmed` shows confirmed spends are answered | 552 |
| `-blockfilterindex=<type>` | 0 | node | mapped | `1` or `basic` → `block_filter_index=1` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1642`); another type is Core's error | 553 |
| `-daemon` | 0 | launcher | emulated | LA-003 | 756 |
| `-daemonwait` | 0 | launcher | emulated | LA-003 | 757 |

### 3.3 Connection options

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-addnode=<ip>` (network only) | | node | refused | additive peers have no node key; `--connect` is exclusive (`rbitcoin:crates/rbitcoin-node/src/run.rs:1784-1790`, `:3692-3695`). Conformance: `connect` | 558 |
| `-asmap=<file>` | unset | node | mapped / refused | a path → `asmap`, made absolute (`rbitcoin:crates/rbitcoin-node/src/config.rs:2045`). The bare form (embedded map) refused | 559 |
| `-bantime=<n>` | 86400 | node | accepted-no-effect | the node has no manual bans (plan, "Absent") | 566 |
| `-bind=<addr>[:<port>][=onion]` (network only) | `::` and `0.0.0.0` on `-port` | node | mapped | each → `listen` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1505-1521`), `=onion` kept | 567 |
| `-cjdnsreachable` | 0 | node | mapped | `cjdns_reachable` | 568 |
| `-connect=<ip>` (network only) | | node | mapped / refused | each → `connect`, exclusive as in Core. `-noconnect` / `connect=0` refused: the node still dials from its peers file. Conformance: `no_seeds=1` | 569 |
| `-discover` | 1 when listening without `-externalip`, `-proxy` | node | mapped | `0` → `no_discover=1` | 570 |
| `-dns` | 1 | node | refused | the node resolves `connect` names | 571 |
| `-dnsseed` | 1 (0 with `-connect` or `-maxconnections=0`) | node | mapped | `0` → `no_seeds=1` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2119`), which also turns fixed seeds off; warned | 572 |
| `-externalip=<ip>` | | node | mapped | `external_ip` | 573 |
| `-fixedseeds` | 1 | node | accepted-no-effect | `0` alone has no node key; with `-dnsseed=0` it is covered by `no_seeds` | 574 |
| `-forcednsseed` | 0 | node | accepted-no-effect | | 575 |
| `-listen` | 1 (0 with `-proxy`, `-connect`, `-maxconnections=0`) | node | mapped | `0` → `listen=0` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1505-1509`, `:2174-2179`). `1` with no `-bind`/`-whitebind`: `listen=[::]:<port>` and `listen=0.0.0.0:<port>`, Core's bind-on-any (`core:src/init.cpp:2260`, `core:src/net.cpp:3556-3565`). The node's own default is loopback (`rbitcoin:docs/operator/operations.md:70`). Both binds together: `probe:node-dualstack-listen` | 576 |
| `-listenonion` | 1 | node | mapped | an explicit `1` → `listen_onion=1` plus `tor_control`. Core's default is not applied (D12) | 577 |
| `-maxconnections=<n>` | 200 (up to 2000) | node | mapped / refused | `max_inbound = max(0, n - 11)`, Core's own rule (8 + 2 + 1 outbound slots, `core:src/init.cpp:578-581`, `core:src/net.h:69-75`, `:1128-1131`; the adapter uses `max(1, n - 11)`, `rbitcoin:scripts/core-functional/bitcoind:244-246`); outbound stays the node's. `0` refused | 578 |
| `-inboundrelaypercent=<n>` | 50 | node | accepted-no-effect | the node keeps half (`rbitcoin:crates/rbitcoin-node/src/cli.rs:413`) | 583 |
| `-maxreceivebuffer=<n>` | 5000 | node | accepted-no-effect | | 584 |
| `-maxsendbuffer=<n>` | 1000 | node | accepted-no-effect | | 585 |
| `-maxuploadtarget=<n>` | 0M | node | refused | the node cannot cap upload | 586 |
| `-onion=<ip:port\|path>` | `-proxy` | node | mapped / refused | an IP literal → `onion` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1568`). `unix:` refused. `-noonion` while `-proxy` is set refused | 588 |
| `-i2psam=<ip:port>` | | node | mapped | `i2p_sam` | 592 |
| `-i2pacceptincoming` | 1 (acts only with `-i2psam`) | node | mapped | with `-i2psam` and listening → `i2p_accept_incoming=1` | 593 |
| `-onlynet=<net>` | all | node | mapped | each → `only_net`; the node accepts `ipv4 ipv6 onion i2p cjdns` (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:31-41`). Core: unknown name `Unknown network specified in -onlynet: '%s'` (`core:src/init.cpp:1610`). The node also filters address learning (`rbitcoin:docs/operator/operations.md:214-216`) | 594 |
| `-v2transport` | 1 | node | accepted-no-effect | `0` not honoured | 595 |
| `-peerbloomfilters` | 0 | node | refused | no BIP37 | 596 |
| `-peerblockfilters` | 0 | node | mapped | `1` needs `-blockfilterindex` (Core's error); whether the node then serves BIP157: `probe:node-peerblockfilters` | 597 |
| `-txreconciliation` (debug) | 0 | node | accepted-no-effect | | 598 |
| `-port=<port>` (network only) | chain | node | mapped | the port of the computed `listen` entries | 599 |
| `-proxy=<ip>[:<port>]\|unix:<path>[=<network>]` | disabled | node | mapped / refused | an IP literal → `proxy` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1565`), port default 9050. `=onion` → `onion`. Other `=<network>` suffixes, `unix:` and host names refused (the node parses a socket address, `rbitcoin:crates/rbitcoin-node/src/config.rs:2165-2171`) | 612 |
| `-proxyrandomize` | 1 | node | mapped | `proxy_randomize` | 620 |
| `-seednode=<ip>` | | node | mapped | `seed_node` | 621 |
| `-networkactive` | 1 | node | refused | no `setnetworkactive` (plan, "Absent") | 622 |
| `-timeout=<n>` | 5000 | node | accepted-no-effect | | 623 |
| `-peertimeout=<n>` (debug) | 60 | node | mapped | `peer_timeout` | 624 |
| `-torcontrol=<ip>:<port>` | 127.0.0.1:9051 | node | mapped | `tor_control` when set or when `-listenonion=1` | 625 |
| `-torpassword=<pass>` (sensitive) | empty | node | mapped | `tor_control_password`, only in the generated conf (the node warns when it is on argv, `rbitcoin:crates/rbitcoin-node/src/cli.rs:172-179`) | 626 |
| `-natpmp` | 1 | node | accepted-no-effect | no port mapping; Core's default not applied (D12) | 627 |
| `-whitebind=<[perm@]addr>` | | node | mapped | `net_permission_bind`; permission names: `probe:node-permission-names` | 628 |
| `-whitelist=<[perm@]net>` | | node | mapped | `net_permission` | 632 |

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
| `-signer=<cmd>` | unset | launcher + walletd | emulated | runs only in the broker (§7) | 67 |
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
| `-checkblocks=<n>` (debug) | 6 | node | mapped | `check_blocks` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2083`) | 664 |
| `-checklevel=<n>` (debug) | 3 | node | accepted-no-effect | | 665 |
| `-checkblockindex` (debug) | chain (on for regtest) | node | accepted-no-effect | | 666 |
| `-checkaddrman=<n>` (debug) | 0 | node | accepted-no-effect | | 667 |
| `-checkmempool=<n>` (debug) | chain (on for regtest) | node | accepted-no-effect | | 668 |
| `-checkpoints` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:958`) | 670 |
| `-deprecatedrpc=<method>` (debug) | | edge | emulated | response profiles, `01` | 671 |
| `-stopafterblockimport` (debug) | 0 | node | refused | | 672 |
| `-stopatheight` (debug) | 0 | node | refused | | 673 |
| `-limitancestorcount=<n>` (debug) | 25 | walletd | emulated | deprecated; Core 32 uses it only for wallet coin selection (its help text) | 674 |
| `-limitancestorsize` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:960-961`) | 678 |
| `-limitdescendantsize` (hidden) | | launcher | emulated | Core's warning (`core:src/init.cpp:963-964`) | 679 |
| `-limitdescendantcount=<n>` (debug) | 25 | walletd | emulated | as `-limitancestorcount` | 680 |
| `-test=<option>` (debug) | | node | mapped / refused | `bip94` → `bip94` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1870`), regtest only as in Core; `addrman`, `reindex_after_failure_noninteractive_yes` (`core:src/common/args.cpp:845-849`) refused | 681 |
| `-limitclustercount=<n>` (debug) | 64 (max 64) | node | mapped | `limit_cluster_count` | 682 |
| `-limitclustersize=<n>` (debug) | 101 kvB | node | mapped | `limit_cluster_size`; unit: `probe:node-cluster-size-units` | 683 |
| `-capturemessages` (debug) | 0 | node | refused | | 684 |
| `-mocktime=<n>` (debug) | 0 | node + walletd | mapped | `mock_time` (`rbitcoin:crates/rbitcoin-node/src/config.rs:2074`); the wallet clock too | 685 |
| `-maxsigcachesize=<n>` (debug) | 32 MiB | node | accepted-no-effect | | 686 |
| `-maxtipage=<n>` (debug) | 86400 | node | mapped | `max_tip_age` | 687 |
| `-printpriority` (debug) | 0 | node | accepted-no-effect | | 691 |
| `-uacomment=<cmt>` | | node | mapped | each → `ua_comment` (repeatable, `rbitcoin:crates/rbitcoin-node/src/config.rs:1862`) | 692 |
| `-chain=<chain>` | `main` | launcher | mapped | `network`: `main` → `mainnet`, `test` → `testnet`, `testnet4`, `signet`, `regtest` (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:249-261`) | `core:src/chainparamsbase.cpp:16` |
| `-regtest` (debug) | 0 | launcher | mapped | as `-chain=regtest` | `core:src/chainparamsbase.cpp:17` |
| `-testactivationheight=name@height` (debug) | | node | mapped | `test_activation_height` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1863`) | `core:src/chainparamsbase.cpp:19` |
| `-testnet` | 0 | launcher | mapped | as `-chain=test` | `core:src/chainparamsbase.cpp:20` |
| `-testnet4` | 0 | launcher | mapped | as `-chain=testnet4` | `core:src/chainparamsbase.cpp:21` |
| `-vbparams=...` (debug) | | node | refused | no node key | `core:src/chainparamsbase.cpp:22` |
| `-signet` | 0 | launcher | mapped | as `-chain=signet` | `core:src/chainparamsbase.cpp:23` |
| `-signetchallenge` | default signet | node | mapped | `signet_challenge`; more than one value is Core's error (`core:src/chainparams.cpp:105-111`) | `core:src/chainparamsbase.cpp:24` |
| `-signetseednode` | default signet seeds | node | refused | Core uses it as a seed source; the node's `seed_node` is not the same thing | `core:src/chainparamsbase.cpp:25` |

### 3.6 Node relay and block creation

| Option | Core default | Owner | Disposition | Mapping and notes | Line |
|---|---|---|---|---|---|
| `-acceptnonstdtxn` (debug) | 0 | node | refused | the node has no such switch. Conformance: accepted-no-effect, as the node's adapter does | 696 |
| `-incrementalrelayfee=<amt>` (debug) | 0.000001 | node | refused | the wallet follows `03` WE-030 | 697 |
| `-dustrelayfee=<amt>` (debug) | 0.00003 | node | refused | the node does not enforce dust; the wallet follows WE-030 | 698 |
| `-acceptstalefeeestimates` (debug) | 0 | node | accepted-no-effect | | 699 |
| `-bytespersigop` | 20 | node | mapped | `bytes_per_sigop` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1956`) | 700 |
| `-datacarrier` | 1 | node | refused | the node enforces no data-carrier cap (`rbitcoin:docs/rpc.md:177`) | 701 |
| `-datacarriersize` | 100000 | node | refused | as above | 702 |
| `-permitbaremultisig` | 1 | node | refused | the node has no bare-multisig gate (`rbitcoin:docs/rpc.md:177`) | 707 |
| `-minrelaytxfee=<amt>` | 0.000001 | node | mapped | `min_relay_tx_fee`, BTC/kvB (`rbitcoin:crates/rbitcoin-node/src/config.rs:1928`) | 709 |
| `-txsendrate=<n>` (debug) | 14 | node | accepted-no-effect | | 711 |
| `-privatebroadcast` | 0 | node | refused | a privacy feature the node lacks | 715 |
| `-whitelistforcerelay` | 0 | node | mapped | `net_permission_force_relay` | 725 |
| `-whitelistrelay` | 1 | node | mapped | `net_permission_relay` | 726 |
| `-blockmaxweight=<n>` (debug) | MAX_BLOCK_WEIGHT | node | refused | | 729 |
| `-blockreservedweight=<n>` | 8000 | node | refused | | 730 |
| `-blockmintxfee=<amt>` | 0.00000001 | node | mapped | `block_min_tx_fee` | 731 |
| `-blockversion=<n>` (debug) | | node | mapped | `block_version` | 732 |

### 3.7 RPC server (owner `rbw-edge`; behaviour in `01`)

| Option | Core default | Owner | Disposition | Notes | Line |
|---|---|---|---|---|---|
| `-rest` | 0 | edge | refused | not served at M0 | 734 |
| `-rpcallowip=<ip>` | | edge | emulated | | 735 |
| `-rpcauth=<userpw>` (sensitive) | | edge | emulated | | 736 |
| `-rpcbind=<addr>[:port]` (network only) | 127.0.0.1 and ::1 | edge | emulated | | 737 |
| `-rpcdoccheck` (debug) | build-dependent | edge | accepted-no-effect | | 738 |
| `-rpccookiefile=<loc>` | `.cookie` in the net datadir | edge | emulated | `core:src/rpc/request.cpp:86-101` | 739 |
| `-rpccookieperms=<readable-by>` | owner | edge | emulated | | 740 |
| `-rpcmaxconnections=<n>` | 16 | edge | emulated | | 741 |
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

### 3.9 Not built yet: step S22 and later

What the launcher of steps S6, S9 and S10 (`docs/m0-plan.md`) does not do yet with the options above. Each row
is a known difference from this section until the step named closes it.

| What | Today | Owed by |
|---|---|---|
| Mappings that need Core's value check or a conversion that is not plain data | 33 of the 52 mapped options: `conversion = "later"` in `spec/07-options-overlay.toml`, listed by the test `mappings_without_a_function_are_refused_as_not_yet_supported` in `crates/rbw-launcher-core/tests/options.rs`. A value other than Core's default is refused with a text of ours, `Error: -<name>=<value> is not supported with rbitcoin-node: not yet supported (the mapping "<id>" is not built yet)`; Core's default is accepted. The other 19 are plain data and are mapped | S22 |
| Refusal reasons | The table gives no reason for `-fastprune`, `-loadblock`, `-reindex-chainstate`, `-stopafterblockimport`, `-stopatheight`, `-capturemessages`, `-blockmaxweight` and `-blockreservedweight`. They are refused with the generic `the node has nothing that does this`, which wants real wording per option | S22 |
| The warning for `-txindex=1` | Logged as `[warning] -txindex=1 has no effect with rbitcoin-node`, although the node already does what `1` asks (§3.2). The row needs a default of its own, or no warning | S22 |
| Parameter interaction (LA-026) | Not applied: no soft-set of §2.1 is made and no `parameter interaction:` line is logged. Every option is judged as it was given | S22 |
| Daemon mode: `-daemon`, `-daemonwait` (LA-003) | Accepted and ignored: the launcher stays in the foreground and probes no lock. The one effect is Core's own, `-printtoconsole` then defaults to 0 | S14 |
| Rate limiting (`-logratelimit`) | Nothing is rate-limited. `-logratelimit=0` logs Core's `Log rate limiting disabled` (`core:src/init.cpp:1550-1557`) | open |
| Lines kept before the log file is open | Capped as in Core at 1,000,000, with Core's `Early logging buffer overflowed, %d log lines discarded.`, but a line counts as its message bytes plus 64 where Core counts the memory of the entry (`core:src/logging.cpp:378-383`, `:444-461`) | open |
| The `libevent` category of `-debug` | Accepted, without Core's deprecation warning (§3.8) | open |
| Mock time in log lines (`-mocktime`) | Core appends ` (mocktime: %s)` to the timestamp (`core:src/logging.cpp:322-324`); the launcher's clock is never mocked and its lines show none | open |
| The help text of LA-002 | No `-rbw` group and no bracketed notes. Since step S10 `-rbwnodebin` and `-rbwnoderpcport` are registered, hidden; the other options of §2.4 are not (an `-rbw*` option other than these two is `Invalid parameter`). The help is Core's, byte for byte but for the two lines that name the client, its lines 1 and 3 (`core:src/bitcoind.cpp:141`, `:152`). The group needs a category of our own in `rbw-args`, whose categories are Core's | open (the group and the other options), S22 (the notes) |
| The node key of the `-test` mapping | `spec/07-options-overlay.toml` gives `-test` the node key `bip94`. The node has no such key: its key is `test`, and `bip94` is the one value it takes (`rbitcoin:crates/rbitcoin-node/src/config.rs:1869-1876`). The mapping is `later`, so nothing is written today. Of the node keys the overlay names it is the only one the pinned release lacks, and the test `the_mappings_not_built_yet_name_keys_of_the_node_with_one_known_exception` in `crates/rbw-launcher-core/src/node_keys.rs` holds it as that one exception until the overlay is corrected | S22 |
| The thread name in log lines (`-logthreadnames`) | Core names its main thread `init` and renames it `shutoff` when `Shutdown` begins (`core:src/bitcoind.cpp:277`, `core:src/init.cpp:321`, `core:src/logging.cpp:420`). The launcher prints `[init]` on every line, the shutdown lines included | open |

## 4. The node side and managed mode

### 4.1 What `rbitcoin-node` does (at `0e2d21f19`)

Paths below are under `rbitcoin:crates/rbitcoin-node/src/` unless given in full.

| Fact | Source |
|---|---|
| A flag `--kebab-name` is the conf key `kebab_name`; keys are lower-cased and `-` becomes `_` | `rbitcoin:crates/rbitcoin-node/src/cli.rs:579-637`; `rbitcoin:crates/rbitcoin-node/src/config.rs:1478` |
| The conf file is merged first, then command-line keys: the command line wins | `rbitcoin:crates/rbitcoin-node/src/cli.rs:30-52`, `:487` |
| Conf syntax: `key=value`; `#` and `;` comments only at the start of a line; no sections; an unknown key is fatal (`conf {path}:{line}: unknown key`). The file is read as UTF-8 text, and each line and both sides of its first `=` are trimmed of white space | `rbitcoin:crates/rbitcoin-node/src/config.rs:1408-1472` (the reading and trimming `:1408-1419`), `:1462-1467` |
| 116 distinct key strings in `apply_kv`'s top-level arms (113 arms), counting the aliases `trustpeer` and `net_permissions` and the refused `rpcuser`/`rpcpassword`; this matches the plan's count | `rbitcoin:crates/rbitcoin-node/src/config.rs:1477-2145` |
| `--version` prints `rbitcoin-node <version>` | `rbitcoin:crates/rbitcoin-node/src/cli.rs:97-98` |
| An unknown flag prints ``error: unknown argument `--k` `` and exits 2. A configuration error exits 2 (`error: ...`), or 1 for an init error (`Error: ...`). A failure while running exits 1: init and lock errors print `Error: ...` on stderr, others go to the log | `rbitcoin:crates/rbitcoin-node/src/cli.rs:181-188`, `:318-372`, `:640-660`; `rbitcoin:crates/rbitcoin-node/src/error.rs:15-16`, `:33` |
| One datadir per network, never a per-network subdirectory; it holds `store/`, `mempool/`, `peers`, `network`, `rpc.token`, `rpc.sock`; the `network` marker refuses a datadir of another network or signet | `rbitcoin:docs/operator/operations.md:354`; `rbitcoin:docs/core-functional.md:40-45` |
| A datadir and store the node creates get mode 0700 (an existing directory is left as it is) | `rbitcoin:crates/rbitcoin-node/src/config.rs:1319-1393` |
| Its own `.lock`: `<datadir>/.lock`, `O_NOFOLLOW`, mode 0600, BSD `flock(LOCK_EX \| LOCK_NB)`, message `Cannot obtain a lock on directory %s. rbitcoin is probably already running.` | `rbitcoin:crates/rbitcoin-node/src/lock.rs:27-55`, `:75-138` |
| SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2 all request shutdown; there is no other handler | `rbitcoin:crates/rbitcoin-node/src/run.rs:170-229` |
| The health listener binds first, before the store opens, and answers in every phase: `/healthz` (always 200), `/readyz` (200 only when following the tip), `/progress`, `/metrics`; use `/healthz` for liveness, never `/readyz` | `rbitcoin:crates/rbitcoin-node/src/run.rs:554-575`; `rbitcoin:docs/operator/operations.md:545-560`, `:587-588` |
| RPC: `rpc` opens the unix socket `<datadir>/rpc.sock`; `rpc_listen` adds TCP with the Bearer token `<datadir>/rpc.token`; neither is on by default | `rbitcoin:crates/rbitcoin-node/src/config.rs:1287-1318`, `:1816-1827`; `rbitcoin:crates/rbitcoin-node/src/run.rs:236-244` |
| RPC (socket and TCP together) binds **before** a catch-up that may wait for peers, otherwise **after** catch-up | `rbitcoin:crates/rbitcoin-node/src/run.rs:1086-1110`, `:1435-1438`; `rbitcoin:docs/operator/operations.md:545-550` |
| A socket at a custom `rpc_socket` path gets mode 0660, the default one 0600 | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:415` |
| The token file `<datadir>/rpc.token` (or `rpc_token_file`) is read, or minted with mode 0600, whenever any RPC listener is on, the unix socket alone included; only the TCP listener asks for it | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:320`, `:394`, `:450`; `rbitcoin:crates/rbitcoin-rpc/src/auth.rs:166-184`, `:221-266` |
| The health listener is bound and its address published before the datadir lock is taken, so a second node started on a held datadir with a health port of 0 replaces `run/health.addr` and only then fails on the lock | `rbitcoin:crates/rbitcoin-node/src/run.rs:558-570`, `:364-366` |
| Bound listeners are published in `<datadir>/run/<name>.addr`, with the kernel's port when port 0 was asked | `rbitcoin:crates/rbitcoin-node/src/run.rs:2700-2701`, `:2722-2736` |
| A published address is written to `<name>.addr.tmp` and renamed into place, so each start's file is another inode. Nothing removes the file when the node stops: the one of the last run is there when the next begins | `rbitcoin:crates/rbitcoin-node/src/run.rs:2726-2744` |
| The unix socket is bound at its path as given. A path too long for a unix socket fails the bind, which ends the start unless a TCP listener is up | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:413-440` |
| Init and lock errors are printed with `eprintln!`, which panics when standard error cannot be written. After a run that ended in order the exit status is 0 | `rbitcoin:crates/rbitcoin-node/src/cli.rs:640-646`, `:363-369` |
| A configured listener that cannot bind ends the run with exit 1 when its turn comes, which can be after catch-up | `rbitcoin:docs/operator/operations.md:551-553` |
| `startup_notify` runs `sh -c` and **waits** for it; `alert_notify` fires from inside an RPC that computes warnings, once per process, and does not sanitize the message | `rbitcoin:crates/rbitcoin-node/src/run.rs:1476-1485`; `rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:135-160` |
| Environment knobs, among them `RBITCOIN_TEST_DROP_STORE`, `RBITCOIN_SH_FORCE_REBUILD`, `RBITCOIN_RPC_PACKAGE_DIALECT`, `RBITCOIN_RPC_WAIT_TIP_IDLE`; the log level falls back to `RBITCOIN_LOG` / `RUST_LOG`; `RBITCOIN_DEBUG_LOG` copies log lines to a file | `rbitcoin:crates/rbitcoin-node/src/config.rs:342-389`; `rbitcoin:crates/rbitcoin-node/src/cli.rs:267-373`, `:402`; `rbitcoin:crates/rbitcoin-log/src/lib.rs:4-8`, `:67`, `:198-205` |
| Logs go to stderr | `rbitcoin:docs/operator/operations.md:405-421` |
| The default P2P bind is loopback | `rbitcoin:crates/rbitcoin-node/src/config.rs:20-27`; `rbitcoin:docs/operator/operations.md:70` |
| `--connect` is exclusive: refill dials are skipped while it is set | `rbitcoin:crates/rbitcoin-node/src/run.rs:1784-1790`, `:3692-3695` |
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
  time, a status other than 0 and any other output are init errors, each with a text of its own. The table is
  data of this repository, because the node has no machine-readable list of its keys (upstream issue
  rbitcoin#2234): `conformance/data/rbitcoin-<commit>/conf-keys.txt`, read from the top-level arms of
  `apply_kv` by `conformance/tools/gen_node_keys.py`, and beside it the hand-kept `launcher-keys.txt` with the
  type of each key the launcher writes. One release is supported, 0.9.99 at `0e2d21f19`. Upstream keeps one
  version number over many commits, so the version says which table applies, not that the binary is that
  commit. A key's default, restart cost and one-way flag are not in the table yet: they come with the
  `-rbwnode-*` options (LA-184). *Verified by:* `probe:node-version-line`, `differential`, the launcher's spawn
  tests.
- **LA-061** The node MUST be started as `rbitcoin-node --conf <net datadir>/rbw-node.conf` (D6). The file is
  written after the lock, mode 0600, through a temporary file and rename, and holds only keys of the table:
  `datadir`, `network`, `rpc=1`, `health_listen`, the keys of §3, and the user's `-rbwnode-*` keys. A value
  holding CR, LF or NUL is refused. A key set both by an explicitly given Core option and by `-rbwnode-*` is
  refused with both sources named. As built at step S10 of `docs/m0-plan.md`: the node reads the file as UTF-8
  text and trims what it reads (§4.1), so a value is written only if the node will read back exactly what was
  meant. Besides CR, LF and NUL the launcher MUST refuse a value that is not valid UTF-8, one that begins or
  ends with white space, and one that does not fit the type its key has in the table (`0` or `1`, an integer,
  an absolute path, an IP address with a port, a network name). The refusal is an init error before the node
  is started, `Cannot write the configuration of rbitcoin-node <v>: the value of <option> for the key <key>
  <what is wrong>`. It names the option and the key and MUST NOT show the value (LA-027). A key without a type
  in the table cannot be written at all. A temporary file left by an earlier run is removed, never written
  into, so that its mode cannot become the file's. The `-rbwnode-*` keys are not built yet (§2.4). *Verified
  by:* `probe:no-secret-on-argv`, `differential`, the launcher's spawn tests.
- **LA-062** The node MUST start with a cleared environment plus `PATH` and the allow-list of its version's table.
  `RBITCOIN_TEST_*`, `RBITCOIN_RPC_PACKAGE_DIALECT`, `RBITCOIN_RPC_WAIT_TIP_IDLE`, `RBITCOIN_LOG`, `RUST_LOG` and
  `RBITCOIN_DEBUG_LOG` are never inherited (conformance: §8). The `PATH` MUST be a constant of the launcher,
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, and not the launcher's own: the launcher reads
  three variables of its environment and no other (LA-100), and what the caller's `PATH` holds must not decide
  which program a command of the node's resolves to. The allow-list of the supported release is empty: the
  node's own crates read `RBITCOIN_*` variables and `RUST_LOG` and no other variable (§4.1). Every process the
  launcher starts, the version probe of LA-060 and the children of LA-209 included, MUST also be given a
  process group of its own. A signal that is sent to the launcher's process group, as a terminal's Ctrl-C is to
  the whole foreground group, then reaches the launcher alone, and the launcher decides when and how each child
  is told to stop (LA-069, LA-213). One module of the launcher makes every command and applies both rules
  there (`06` SE-012). *Verified by:* `probe:node-env-scrub`, the launcher's spawn tests.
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
  renames it into place (`rbitcoin:crates/rbitcoin-node/src/run.rs:2726-2744`). It MUST NOT remove the old
  file (LA-065). An address that is not loopback, or whose port is 0, is not taken: the launcher asked for a
  loopback listener and connects nowhere else on the file's word. From the node's start to the first answer
  of `/healthz` (LA-067) the launcher allows 60 seconds, a number of ours; the node binds this listener before
  anything that can take long (§4.1). After that the start fails with an init error, `rbitcoin-node did not
  publish its health address in time.` or `rbitcoin-node does not answer /healthz at <address>.`, each
  followed by the path of the node's log, and the node is stopped per LA-069. *Verified by:*
  `probe:node-health-port0`, the launcher's spawn tests (the file of an earlier run; the 60 seconds are not
  tested).
- **LA-065** The node datadir MUST be `<net datadir>/rbitcoin/` (D5). A `network` marker that does not match is
  relayed as the node's error; the launcher MUST NOT edit or delete anything in that directory. Two things
  there are the launcher's own, and they are all it does in it: it creates the directory, mode 0700, when it
  is missing (LA-063), and it creates `node.log` there, cuts it down by the rule of LA-066 and opens it for
  appending. Beyond that it only reads: `run/health.addr` (LA-064) and, when the node has exited, `node.log`
  (LA-066). *Verified by:* `probe:node-network-marker`, the launcher's spawn tests.
- **LA-066** The node's stdout and stderr MUST go to `<net datadir>/rbitcoin/node.log` (D17), shrunk by Core's
  `-shrinkdebugfile` rule. Lines starting `Error:` before the node is serving are also relayed per LA-011.
  The node MUST be given the file itself as its standard output and standard error, opened for appending with
  mode 0600, and not a pipe that the launcher copies from. The node prints its init and lock errors with
  `eprintln!`, which panics when standard error cannot be written
  (`rbitcoin:crates/rbitcoin-node/src/cli.rs:640-646`): with a pipe, a node whose launcher was killed would
  lose its log and could fail in the middle of the orderly stop that LA-070 exists for. The launcher therefore
  writes nothing into `node.log`, and reads the lines to relay back from it. When the node has exited without
  being told to, the launcher takes the lines that start with `Error:` out of what the node wrote in this run
  and prints each as `Error: rbitcoin-node: <text>`, before the error of LA-068. It keeps the file's length
  from the start of the run for that, searches at most the last 64 KiB and takes at most four lines, each cut
  to 512 bytes and with control characters replaced, since they are another program's text. A line of the
  node's that does not start with `Error:` is not relayed (its configuration errors start `error:` and end
  with status 2, §4.1): the error of LA-068 names the status and the log's path. "Before the node is serving"
  is known to the launcher only from step S14 of `docs/m0-plan.md` on, when the edge reports it (LA-067);
  until then every unexpected exit relays. *Verified by:* `test/functional/feature_config_args.py`,
  `differential`, the launcher's spawn tests.
- **LA-067** Liveness MUST be judged by `/healthz` only. "Node serving" is judged by the edge, not by the
  launcher, which sends the node no RPC of its own: it is the first successful `getblockchaininfo` over the node
  link whose `chain` is the launcher's chain, and the edge reports it with `node_serving` (LA-211; `06` §3.1). A
  node that answers for another chain MUST NOT be reported as serving. As built at step S13 of `docs/m0-plan.md`:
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
  (`rbitcoin:crates/rbitcoin-node/src/run.rs:558-570`, `:364-366`), so that wait does not depend on catch-up. A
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
  (LA-008). (b) A node that is found gone when the launcher comes to stop it, shutdown having been requested
  already: a service manager that stops a whole unit signals every process in it (systemd's default
  `KillMode=control-group`), the node included. Once shutdown is requested the launcher MUST therefore look
  for that request before it looks for the node's exit, and MUST judge a node that has ended by its status
  exactly as after its own SIGTERM, not as the unexpected exit of LA-068. *Verified by:*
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
  `probe:pdeathsig`, the launcher's spawn tests (a launcher killed with SIGKILL; a shim started by another
  program).
- **LA-071** The launcher MUST NOT set the node's `alert_notify` or `startup_notify` (D8). As built at step S10
  of `docs/m0-plan.md`: neither key has a type in the launcher's table (LA-060), a key without one cannot be
  written (LA-061), and `conformance/tools/gen_node_keys.py --check` fails if either is ever listed there.
  *Verified by:* `probe:no-secret-on-argv` (conf content check).
- **LA-072** Before starting the node, the launcher SHOULD test-bind every TCP address the node will listen on,
  so a busy port fails the start instead of ending the run after catch-up. As built at step S10 of
  `docs/m0-plan.md`: the launcher binds and releases every address with a port other than 0 that it writes
  into the conf file, and fails with Core's texts, `Unable to bind to %s on this computer. %s is probably
  already running.` or `Unable to bind to %s on this computer (bind returned error %s)`
  (`core:src/net.cpp:3436`, `:3438`). Today that is `rpc_listen` alone (`-rbwnoderpcport`); the health listener
  has port 0. The node's P2P listener is NOT covered yet: until step S22 maps `-listen`, `-bind` and `-port`
  (§3.3) the launcher writes no `listen` key, the node binds its own default, loopback on the chain's port
  (§4.1), and a busy port there still ends the run when its turn comes. *Verified by:* `differential`, the
  launcher's spawn tests.

## 5. Sidecar mode

A node that a service manager already runs, as on the fleet hosts. Our own deployment's units are the shape to expect: TCP
RPC on loopback with a Core cookie file created before start, a health listener, loopback P2P listeners, and a
datadir private to the node's user. Flag names used there: `--datadir`, `--network`, `--listen`,
`--net-permission-bind`, `--max-outbound`, `--mempool-size-mb`, `--prune-seqsigwit`, `--sh-index`,
`--block-filter-index`, `--electrum-listen`, `--esplora-listen`, `--log-level`, `--rpc-listen`,
`--rpc-cookie-file`, `--rpc-cookie-perms`, `--health-listen` (`rbitcoin-mainnet.service:29`,
`rbitcoin-signet.service:25`). A datadir the node creates is mode 0700
(`rbitcoin:crates/rbitcoin-node/src/config.rs:1319-1393`), so a front running as another user reaches the node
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
| `blocks/.lock` | launcher | `blocks/` stays otherwise empty |
| `bitcoind.pid` | launcher | LA-005 |
| `debug.log` | launcher | §3.8 |
| `settings.json` | launcher | D14 |
| `.cookie` | launcher | format and place: `01` TR-023; written after the edge reports its listeners, deleted at shutdown (LA-212, LA-010) |
| `wallets/` (base and net) | walletd | `05` |
| `rbw-node.conf` | launcher | managed only, LA-061 |
| `rbitcoin/` | the node | managed only, LA-065; `node.log` inside |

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
- **LA-121** Requests MUST reach the broker only over an inherited socketpair from `rbw-walletd` (and an internal channel
  from the launcher's own tip and warning watchers). Messages are typed: a wallet-transaction event (txid, wallet
  name, block hash or none, height or none), a signer call (operation, fingerprint, chain, and the PSBT,
  descriptor or account number), a load-on-startup change. A message MUST NOT carry a command string. The broker
  MUST build every command from the configured template and the typed fields after checking them: txid and hashes 64 lowercase hex, height an
  integer, fingerprint 8 hex, chain from the closed list. *Verified by:* `probe:broker-fuzz`.
- **LA-122** Shell hooks MUST be run as `/bin/sh -c <command>` with Core's substitution order and escaping, byte
  for byte, including `ShellEscape` for `%w`, `SanitizeString` plus quotes for `-alertnotify`, and `-1` /
  `unconfirmed` for an unconfirmed transaction. *Verified by:* `test/functional/feature_notifications.py`,
  `probe:core-notify-shell`.
- **LA-123** Hooks MUST NOT block anything but themselves: the broker MUST NOT wait for `-walletnotify`,
  `-blocknotify`, `-alertnotify` or `-startupnotify` commands (it reaps them), and MUST log Core's
  `runCommand error` line on a nonzero status. `-shutdownnotify` commands run concurrently and are all waited for
  (LA-010). Running hook processes MUST NOT be killed at shutdown, as Core leaves them. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_startupnotify.py`.
- **LA-124** Events MUST fire as in §7.1: `-walletnotify` on the wallet process's event (when: `03b`); `-blocknotify` on
  each new tip seen by the launcher's own watcher (`waitforblockheight` plus `getbestblockhash`, plan "Chain
  sync"), not while the node reports initial block download; `-alertnotify` once per new string in the node's
  `warnings`; `-startupnotify` at D16's moment, first value only. *Verified by:*
  `test/functional/feature_notifications.py`, `test/functional/feature_startupnotify.py`,
  `test/functional/feature_versionbits_warning.py`, `probe:core-alertnotify-text`.
- **LA-125** The signer MUST run without a shell, its argv split from `-signer` on space and tab exactly as Core
  splits it, with Core's arguments, stdin and error text. Its reply is untrusted (`06` SE-033) and read up to a
  size bound. Descriptors, PSBTs and the signer's output are never logged (`06` SE-001). *Verified by:*
  `test/functional/wallet_signer.py`, `test/functional/rpc_signer.py`, `probe:core-signer-argv`.
- **LA-126** Children of the broker MUST get the launcher's environment, as Core's children get `bitcoind`'s, and
  the launcher's working directory. They MUST get stdin from `/dev/null` (the signer: the request on a pipe) and no
  inherited descriptor beyond stdio. This is stricter than Core, whose `::system()` children inherit `bitcoind`'s
  stdio and every descriptor not marked close-on-exec; `probe:core-notify-shell` records what Core passes so the
  difference is listed exactly. *Verified by:* `probe:core-notify-shell`.
- **LA-127** The broker MAY bound the number of hook processes running at once, queueing the rest in order; Core
  has no bound. Any bound is logged when reached. *Verified by:* `differential`.

## 8. Conformance mode

Core's framework is pointed at `rbw-launcher-conformance` through `BITCOIND`
(`core:test/functional/test_framework/util.py:332-357`), with `CLIENT_NAME` in `config.ini` set to ours (D1),
and the stock Core `bitcoin-cli` as `BITCOINCLI`. rbitcoin's own adapter is the evidence of what the node needs
under test (`rbitcoin:scripts/core-functional/bitcoind`, `rbitcoin:docs/core-functional.md:40-104`).

| Difference | Product | Conformance | Needed by / why |
|---|---|---|---|
| Node environment | scrubbed (LA-062) | `RBITCOIN_RPC_WAIT_TIP_IDLE=1`, `RBITCOIN_RPC_PACKAGE_DIALECT=1` | `04` CS-065; `rbitcoin:docs/core-functional.md:66-71`, `:92-100` |
| Node log | `rbitcoin/node.log` | node lines plus the mapped Core needles of rbitcoin's `debuglog_map.toml` appended to `debug.log` | tests that grep `debug.log` (`rbitcoin:docs/core-functional.md:286-296`) |
| Wallet log lines with addresses | never (`06` SE-001) | Core-format lines | `06` SE-002 |
| `-noconnect` / `connect=0` | refused | `no_seeds=1` (fresh datadirs have no peers file; `probe:node-noseeds-peersfile`) | every test's `bitcoin.conf` (`core:test/functional/test_framework/util.py:556-557`) |
| `-addnode` | refused | `connect` | the adapter does the same (`rbitcoin:scripts/core-functional/bitcoind:810-815`) |
| `-blocksdir` | refused | existence check (Core's text) and `blocks/.lock` only | `core:test/functional/feature_filelock.py:36-38`, `feature_blocksdir.py` |
| `-maxmempool=n` | `mempool_size_mb = n` | `4 x n` | the reported `maxmempool` equals Core's (`rbitcoin:docs/core-functional.md:77-78`) |
| `-acceptnonstdtxn` | refused | accepted-no-effect | the adapter ignores it (`rbitcoin:scripts/core-functional/bitcoind:162-242`) |
| Mainnet | allowed | refused at start | `06` SE-002 |
| Banner | none | one `debug.log` line naming conformance mode at start | makes a misplaced binary visible |

- **LA-140** Conformance behaviour MUST exist only in the `rbw-launcher-conformance` build; the release
  `rbw-launcher` MUST contain none of it. *Verified by:* `probe:no-conformance-in-release`.
- **LA-141** Every difference MUST be a row of the repository's conformance table (`09` CF-023); this section's rows
  are the launcher's share. A difference not listed is a bug. *Verified by:* `differential` (the conformance
  build against the release build on the same scenarios).
- **LA-142** Conformance mode MUST NOT fabricate evidence: no dummy `blk*.dat`, no invented `Bound to` lines, no
  answers the node did not give. rbitcoin's adapter does write such placeholders
  (`rbitcoin:scripts/core-functional/bitcoind:764-781`, `:836-839`), and its own rules forbid running a test whose
  asserts rest on them (`rbitcoin:docs/core-functional.md:155-163`). *Verified by:* `differential`.
- **LA-143** Conformance mode MUST refuse mainnet with an init error. *Verified by:* `differential`.

## 9. `bitcoin-cli` compatibility

The stock Core 32.1 `bitcoin-cli` must work against the front with no option beyond what it needs for any
non-default datadir.

| What the client does | Source | What we must provide |
|---|---|---|
| Reads `bitcoin.conf` like `bitcoind`, ignoring unknown keys | `core:src/bitcoin-cli.cpp:204-255` (`ReadConfigFiles(error, true)` at `:243`) | our `-rbw*` keys must not disturb it (`probe:cli-unknown-conf-key`) |
| Defaults `-rpcconnect=127.0.0.1`, `-rpcport` per chain, `-rpcclienttimeout=900`, `-rpcwaittimeout=0` | `core:src/bitcoin-cli.cpp:63-66`, `:168-180` | the edge on Core's port (§3.7) |
| No `-rpcpassword`: reads `.cookie` from the net datadir or `-rpccookiefile` | `core:src/bitcoin-cli.cpp:1200-1235`; `core:src/rpc/request.cpp:86-101` | the cookie in Core's place and format (`01` TR-023; LA-212) |
| `-ipcconnect=auto` (the default) first tries `<net datadir>/node.sock` and falls back to HTTP | `core:src/bitcoin-cli.cpp:799-830`; `core:src/ipc/interfaces.cpp:97-109`; `core:src/ipc/process.cpp:81` | never a `node.sock` in our net datadir (LA-102) |
| `-rpcwait` retries each second on a refused connection or `-28` | `core:src/bitcoin-cli.cpp:1286-1321` | `-28` during warmup and while the node is not serving (`01` TR-070, TR-071) |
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

- **LA-180** The GUI MUST change `settings.json` only through the launcher (D14). The GUI starts the launcher with
  `-rbwcontrolfd=<n>`, one end of a socketpair. Messages: set a key, unset a key, reset, and from the launcher the
  overridden list and the applied result. The launcher MUST accept only registered option names, their `-prev` forms,
  `lang` and `rbwnode-*` keys of the detected node version, checks the value's type, writes per LA-024, and
  answers with Core's error text on a refusal. An RPC method MUST NOT write `settings.json`: `signer` and the `*notify`
  options would turn an RPC credential into code execution. *Verified by:* `test/functional/feature_settings.py`,
  `differential`.
- **LA-181** Keys and value shapes MUST be Bitcoin-Qt's (§10.1): the names, strings for `dbcache`/`par`/`prune`,
  `prune` in MiB, the `-prev` keys. A `settings.json` written by Bitcoin-Qt 32.1 means the same to us, and one we
  write means the same to Bitcoin-Qt, for every shared key. *Verified by:* `probe:qt-settings-shapes`,
  `differential`.
- **LA-182** At start the launcher MUST send the overridden list: every shared option and `rbwnode-*` key set on its
  command line, by Core's rule (command line only). *Verified by:* `differential`.
- **LA-183** `dbcache`, `par` and `natpmp` MUST be stored as Core stores them and MUST NOT be refused; the GUI
  shows them disabled with the reason (plan, "GUI"). `prune` follows §3: a value the launcher would refuse
  (`1`, 2-549) MUST be refused at the control channel, so the next start cannot fail on it. *Verified by:*
  `differential`.
- **LA-184** The Node tab MUST write only `rbwnode-<key>` entries, managed mode only. Each key comes from the versioned
  table with its type, default, restart cost and one-way flag. A one-way key (for example `prune_seqsigwit`) is
  marked so in the table; the launcher MUST refuse to turn it back off once the node datadir has used it, until
  `probe:node-prune-toggle` shows the node supports that. Changes take effect at the next start, through Qt's
  restart flow and the shutdown of LA-010. *Verified by:* `probe:node-prune-toggle`, `differential`.
- **LA-185** Reset MUST be Core's: the current read-write settings are written to `settings.json.bak` (through
  `settings.json.bak.tmp` and rename), then cleared and `settings.json` rewritten
  (`core:src/common/args.cpp:436-449`, `:485-503`; `core:src/node/interfaces.cpp:196-203`). GUI-only settings
  are the GUI's (`08`). *Verified by:* `test/functional/feature_settings.py`, `differential`.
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
  *Verified by:* `test/functional/wallet_multiwallet.py`, `test/functional/wallet_startup.py`.
- **LA-202** The launcher resolves a wallet name to its folder with Core's rules and Core's error texts
  (`05-wallet-file-format.md` §1.2): names relative to the walletdir, names with `/`, absolute paths, the default
  wallet. It answers "already loaded" (-35), "does not exist" (-18) and "already exists" (-4) itself, before any
  process is started, and it holds the table of loaded wallets that `listwallets` reports. `listwalletdir` is
  answered by the launcher walking the walletdir; it is a different process from every lock holder, so its
  inspection of wallet files cannot release a wallet's lock. *Verified by:*
  `test/functional/wallet_multiwallet.py`, `test/functional/wallet_createwallet.py`.
- **LA-203** The edge reads only the wallet name and the load-on-startup flag out of a lifecycle request and asks
  the launcher to start or stop the process. The request itself, with any passphrase, goes from the edge to the
  new wallet process and nowhere else; the launcher never sees it (`06-security.md` SE-010). *Verified by:*
  `probe:no-secret-on-argv`, `probe:launcher-sees-no-params` *(edge)*.
- **LA-204** A wallet process is started with: its control channel as its standard input (LA-209), channels to
  the edge and to `rbw-chain`, its wallet folder as its only writable path, no network, an empty environment, and
  nothing secret on its argv. Whether the broker's messages (LA-121) use the control channel or a pair of their
  own, and how the channels other than standard input are handed to the process, is decided with M1 (`06`
  SE-011; §10b, "Not settled"). Confinement is applied before the wallet file is read. *Verified by:*
  `probe:no-secret-on-argv`, `09-conformance.md` CF-048.
- **LA-205** `backupwallet <destination>`: the wallet process writes the backup inside its own folder and the
  launcher moves it to the destination with Core's error behaviour for an unwritable or existing destination.
  `restorewallet <name> <source>`: the launcher copies the source into the new wallet's folder, then starts the
  process, which runs the hostile-file checks before opening it. *Verified by:*
  `test/functional/wallet_backup.py`.
- **LA-206** If a wallet process exits unexpectedly, the launcher records it, that wallet is reported as not
  loaded (-18 for its RPCs, absent from `listwallets`), every other wallet keeps working, and the process is not
  restarted automatically: an unexpected exit may mean a damaged file, and the next `loadwallet` runs the full
  open checks. *Verified by:* `09-conformance.md` CF-048.
- **LA-207** Shutdown order extends LA-010: wallet processes close their wallets and exit, then `rbw-chain`, then
  the edge, then (managed mode) the node. *Verified by:* `test/functional/feature_shutdown.py`.
- **LA-208** The number of wallet processes is bounded by a launcher option with a default high enough for
  Core's own tests; reaching it fails `loadwallet` with a documented error. *Verified by:*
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
- **LA-211** The edge is brought up in this order (`node_serving` comes only after `listeners_bound`, and again
  each time the node starts to serve: LA-067): (1) the health address is known: in managed mode the node
  has been started and its `run/health.addr` has appeared (LA-064, LA-067), in sidecar mode it is
  `-rbwnodehealth` if that is given (§2.4); (2) the socket pair, the edge, the two hellos (LA-209, LA-210); (3)
  `edge_config`, in which the bind addresses and the `-rpcallowip` subnets are already resolved: the launcher
  itself writes Core's warnings and errors about those options (`01` TR-001, TR-002); (4) the launcher waits for
  `listeners_bound` or `init_error`. On `listeners_bound` it writes the cookie (LA-212). On `init_error` it
  prints `Error: <text>` on stderr, logs it, shuts down per LA-010 and exits 1 (LA-008, LA-011); the edge's text
  is the one Core shows its user, `Unable to start HTTP server. See debug log for details.`, and the reason is in
  the edge's log lines (`01` TR-001). Afterwards `node_serving` is logged (LA-067), `stop_requested` starts
  LA-010 (LA-009), and `warning` becomes one `debug.log` line at warning level with nothing on stderr (LA-007,
  D9). *Verified by:* `test/functional/interface_rpc.py`, `test/functional/feature_shutdown.py`, the launcher's
  spawn tests.
- **LA-212** The launcher, not the edge, MUST write and delete the cookie file (`docs/m0-plan.md` D9), so that
  the network-facing process needs no write access to the datadir. With a cookie in use (`01` TR-023) the
  launcher makes the password, sends it to the edge in `edge_config`, and writes the file as TR-023 has it
  (content, `.tmp` and rename, permissions, place) only after `listeners_bound`. The cookie crosses as its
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
  itself (`01` TR-024), so that its plain text never leaves the launcher. Where `01` TR-023 says that the edge
  writes the cookie, this requirement says who does. *Verified by:* `test/functional/rpc_users.py`,
  `probe:core-signal-shutdown` (no `.cookie` is left).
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
  next log line when the pipe is full, and for the edge that stops the serving of every client. *Verified by:*
  the edge's spawn tests (every line of every run is checked against the form); the launcher's spawn tests (step
  S10 of `docs/m0-plan.md`).
- **LA-215** **Signals and the launcher's children.** A child of the launcher's own cannot change what a signal
  does to it: the standard library has no call for that, and first-party code has no `unsafe` (`06` SE-050).
  SIGINT, SIGTERM, SIGHUP and SIGQUIT therefore end such a child at once; SIGPIPE alone is ignored, by the
  language's runtime. A terminal sends SIGINT, SIGQUIT and SIGHUP to every process of its foreground group, which
  would end the children while the launcher is starting its orderly shutdown (LA-006, LA-010). The launcher MUST
  start each child of its own in a process group of its own, which the standard library's process builder can do,
  so that a terminal's signals reach the launcher alone; it stops its children itself, with `shutdown` (LA-213).
  A child that a signal ends all the same is an unexpected child exit (LA-008). The node handles signals itself
  and is stopped as LA-069 says. *Verified by:* the launcher's spawn tests (step S10 of `docs/m0-plan.md`).
- **LA-216** **How the edge ends.** After `shutdown` the edge runs Core's stop (`01` TR-015): it waits for the
  requests that are with its workers, then for up to 30 s for clients that still have a reply coming or have not
  sent a whole request, and exits. The launcher MUST NOT take the edge for hung before that time is over; step
  (2) of LA-010 lasts as long. The edge's exit status is 0 after `shutdown`, and after the end of the control
  channel while it was serving, which to the edge means that the launcher is gone (`06` SE-018). It is 1 when
  start-up failed, after `init_error`; when the launcher's `hello` was not acceptable, or the channel ended or
  broke before the configuration; when a message arrived that the edge does not expect (if it was serving, it
  makes the same orderly stop first); and when its socket thread failed. An edge that a signal ended has no exit
  status of its own (LA-215). Every end of the edge that the launcher did not ask for is an unexpected child exit
  (LA-008, LA-213). *Verified by:* the edge's spawn tests; the launcher's spawn tests (step S10 of
  `docs/m0-plan.md`).
- **LA-217** **The build identity.** The build identity in `hello` (`06` SE-018) MUST come from one place for the
  launcher and for every child, so that two binaries carry the same one exactly when they were built together.
  Today it is the workspace's package version, which the edge takes from its own crate
  (`rbw_edge_core::BUILD_IDENTITY`): every build of one version has the same identity, so the check tells
  versions apart and not builds, and nothing yet makes the launcher use the same constant. Better, and to be
  settled by the step that builds the launcher's side of the channel: one constant in `rbw-ipc`, which every
  binary links, set when the binaries are built to the commit id of the source tree, which the release build
  passes in and the compiler reads (the package version when nothing is passed). That value differs between
  commits, is the same in every binary of one build, and leaves the build reproducible (`06` SE-064), which a
  time stamp or a random value would not. *Verified by:* the launcher's spawn tests.

**Not settled.** A child may need socket pairs to other children: from M0b the edge with `rbw-util`, and
`rbw-util` with `rbw-chain`; from M1 each wallet process with the edge and with `rbw-chain` (`06` SE-011,
LA-204). `06` SE-016 rules out the plain way, inheriting them at agreed numbers, because first-party code can
take over no inherited descriptor but a standard one. The candidates: pass them over the control channel
(`SCM_RIGHTS`) through a vetted crate, since the standard library has no stable call for it; or adopt inherited
descriptors in the one small reviewed crate in which `06` SE-050 allows `unsafe`, which would amend SE-016. For
a wallet process started at run time a pair has to reach processes that already run, which is descriptor
passing either way, unless a pool of pairs is made at start, up to LA-208's bound. The step that first needs
such a pair decides (S17 or S18 of `docs/m0-plan.md`) and extends `rbw-ipc`.

## 11. Differences from the plan

Found in source while writing this document. The plan is not edited; each item needs the owner's decision.

| # | The plan says | The source says | Effect here |
|---|---|---|---|
| P1 | "TCP RPC binds only after catch-up and never answers `-28` (`rbitcoin:crates/rbitcoin-node/src/run.rs:1435-1438`)" (plan, "What stock rbitcoin gives the wallet", Startup) | RPC (socket and TCP together) binds **before** a catch-up that may wait for peers, "so `stop`, `addnode`, and status calls still work", and late only otherwise (`rbitcoin:crates/rbitcoin-node/src/run.rs:1086-1110`, `:1435-1438`; `rbitcoin:docs/operator/operations.md:545-550`) | LA-067 does not rely on either order; `probe:node-rpc-late-bind` settles which applies when |
| P2 | "upstream's test shim ignores `-proxy` and `-prune`" (plan, Managed vs sidecar) | it also ignores `-listen`, `-listenonion`, `-discover`, `-dnsseed`, `-natpmp`, `-rest`, `-datacarrier`, `-rpcallowip`, `-rpcbind` and more (`rbitcoin:scripts/core-functional/bitcoind:162-242`), while the node has `--proxy`, `--onion`, `--only-net`, `--listen`, `--listen-onion` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1505-1539`, `:1565-1570`, `:1604`) | §3 maps them; LA-042 |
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
`-regtest -datadir=$D` unless stated. Node probes run `rbitcoin-node` at `0e2d21f19` on regtest or signet in a
throwaway datadir. Record stdout, stderr and the exit status byte for byte. Never print a cookie, token or
environment value: list environment variable names only.

| Probe | What to run | Settles |
|---|---|---|
| `core-version-text` | `bitcoind -version \| head -1`; same through the `bitcoin` wrapper (`bitcoin node -version`) | LA-002 first line, the last word |
| `core-help-options` | `bitcoind -help-debug`; extract `^  -[a-z0-9-]+`; diff against §3's generated list (hidden options are compared with the `AddArg` calls instead) | LA-040, LA-045 |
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
| `node-health-port0` | `--health-listen=127.0.0.1:0`; read `run/health.addr`; `curl` `/healthz` and `/progress` | LA-064 |
| `node-dualstack-listen` | `--listen=[::]:18444 --listen=0.0.0.0:18444` on a host with IPv6 | whether both binds succeed together (`IPV6_V6ONLY`) |
| `node-socket-path-limit` | a datadir path of 100+ bytes with `rpc=1` | the node's behaviour at the unix socket path limit |
| `node-network-marker` | start with `network=signet` on a regtest datadir | the error text relayed by LA-065 |
| `node-env-scrub` | start the node through our launcher; list `/proc/<node pid>/environ` key names only | LA-062 |
| `node-persist-mempool-0` | `persist_mempool=0`, submit a transaction, stop, start | what the node keeps |
| `node-prune-toggle` | `prune_seqsigwit=1`, sync signet a while, stop, start without it | whether turning it off is safe or refused |
| `node-cluster-size-units` | `limit_cluster_size=101`; compare `getmempoolinfo` and a package at the limit with Core | unit of the mapping |
| `node-permission-names` | `net_permission_bind=noban,relay@127.0.0.1:18555`, every Core permission name | which names the node accepts |
| `node-peerblockfilters` | `block_filter_index=1`; a BIP157 `getcfilters` from a test peer | whether `-peerblockfilters=1` can be mapped |
| `node-txospender-confirmed` | `gettxspendingprevout` for a confirmed spend | whether `-txospenderindex` can be emulated |
| `node-noseeds-peersfile` | `no_seeds=1` on a fresh datadir with no peers file; watch outbound dials for 10 min | §8 `connect=0` row |
| `node-rpc-late-bind` | start with no peers on a node behind the tip; when does `rpc.sock` appear, relative to `/readyz` | P1, LA-067 |
| `node-stop-during-catchup` | SIGTERM during signet catch-up; time to exit; restart and verify the store | LA-069 |
| `node-sigterm-exit-code` | SIGTERM at idle and during catch-up; `echo $?` | LA-008, LA-069 |
| `pdeathsig` | launcher started under a shell; `kill -KILL <launcher pid>`; watch the node | LA-070 |
| `no-secret-on-argv` | start the launcher with `-torpassword` and sidecar TCP credentials; `cat /proc/<each child>/cmdline`; `grep -c` the test secret's canary value in every child's argv, `debug.log` and `node.log` | LA-027, LA-061, LA-080 |
| `control-channel-stdin` | start our launcher; for each child of ours `ls -l /proc/<pid>/fd`: 0 is a socket, 1 is `/dev/null` or closed, 2 is a pipe, and nothing else is there that the launcher had open | LA-209, `06` SE-016 |
| `no-exec-outside-launcher` | trace `execve` of every process in the tree during the full functional run (`strace -f -e trace=execve`) | LA-120 |
| `broker-fuzz` | fuzz the broker socket's message decoder | LA-121 |
| `no-conformance-in-release` | `strings` and symbols of the release binary contain none of §8's markers; it accepts no conformance switch | LA-140 |

## Unverified

Nothing below is used as a normative fact; each is a reason a requirement names a probe.

1. That a BSD `flock` and a POSIX `fcntl` lock on the same Linux file do not exclude each other (P5,
   `probe:lock-interop`).
2. That closing any descriptor of a file drops the process's POSIX locks on it (the reason for LA-101's last
   sentence).
3. The unix socket path limit on Linux (108 bytes) and what the node does beyond it
   (`probe:node-socket-path-limit`). LA-063's 107 bytes are what Rust's socket libraries accept, the path and
   its final NUL in the 108 bytes of `sun_path`; what the node does beyond that is read from its source
   (§4.1), not run.
4. That `PR_SET_PDEATHSIG` fires when the launcher dies, given the thread that forked the node may exit first
   (`probe:pdeathsig`). The launcher forks the node from its only thread, and its spawn tests see a stand-in
   for the node get SIGTERM when the launcher is killed with SIGKILL; a real node is still unproven.
5. The `QSettings` file location for Bitcoin-Qt on Linux; Core's documentation defers to Qt
   (`core:doc/files.md:101-103`).
6. Whether the release `bitcoind` 32.1 binaries are built with ZMQ, the external signer and `HAVE_SYSTEM`.
   Without ZMQ the `-zmqpub*` options are still accepted as hidden no-ops (`core:src/init.cpp:640-662`);
   without the other two, `-signer` and the `-*notify` options are not registered at all
   (`core:src/init.cpp:502-504`, `:515-517`, `:547-550`; `core:src/wallet/init.cpp:66-68`, `:74-76`). LA-040's
   option set follows the release build (`probe:core-help-options`).
7. Every node behaviour listed in the node probes above.
8. That `apply_kv` is the only place the node accepts conf keys (the count of 116 is from its match arms only).
9. Core's exact text for `-onlynet=onion` without a proxy, and for an `-rpcport` that cannot be bound.
10. Core's default P2P ports per chain; this document takes them from rbitcoin's "Core-matching" values
    (`rbitcoin:crates/rbitcoin-primitives/src/lib.rs:275-284`), not from `core:src/kernel/chainparams.cpp`.
11. That `mempool_size_mb = n` gives about the same capacity as Core's `-maxmempool=n`.
12. That the StartOS model (`rbitcoin-startos/startos/fileModels/rbitcoin.conf.ts`) targets node 0.9.2; taken
    from the brief. All its keys exist in master's key set.
13. Whether `bitcoin-cli` warns on an unknown `bitcoin.conf` key (`probe:cli-unknown-conf-key`).
14. The SIGTERM stop time of 40-125 s: taken from comments in our own deployment's units citing upstream issues, not
    measured.
15. The node's exit status after a clean SIGTERM stop (`probe:node-sigterm-exit-code`).
16. Whether Core applies any timeout to a signer call; none was found in `core:src/common/run_command.cpp`.
17. Whether the node raises a warning string for the cases Core's `-alertnotify` covers (unknown version
    bits), which LA-124 needs.
18. Closed: `CLIENT_NAME` is `rbitcoin-wallet` (owner's decision, 2026-11-26).
19. Which of the fields LA-083 would check the node reports (`getnetworkinfo.networks[].proxy` and `reachable`,
    `localrelay`, `getblockchaininfo.pruned`, `getindexinfo`), and that Core's `localrelay` is false under
    `-blocksonly`.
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
23. Everything of §4.2 "as built" against a real `rbitcoin-node`: the launcher's spawn tests run against the
    fake node of `rbw-testkit`, which follows the node's source by reading (`docs/m0-plan.md` §8).
