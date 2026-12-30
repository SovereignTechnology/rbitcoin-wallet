# 06 Security

This document says what is protected, from whom, by which mechanism, and where the protection stops. It makes no
claim that a mechanism cannot back up. Requirements elsewhere that exist for security reasons are referenced, not
repeated.

## 1. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Private keys, wallet master key, passphrases | spend authority | `wallet.dat`; `rbw-walletd` memory while unlocked; a passphrase in transit through `rbw-edge` |
| Extended public keys, descriptors, addresses, the wallet's transaction graph | privacy of the whole wallet, past and future; cannot be rotated | `wallet.dat`; `rbw-walletd` memory; RPC replies |
| Integrity of wallet files | a damaged or silently altered wallet loses funds or history | walletdir |
| Integrity of what the wallet believes about the chain | a wallet fed a false chain view accepts payments that do not exist | the node link |
| RPC credentials | whoever holds them can use the wallet | cookie file, `rpcauth` config, the GUI's memory |
| Availability of the node | the node serves others (LND, mempool, miners) | the node's 16-slot RPC queue |

**SE-001** Extended public keys, descriptors and addresses are secret-grade in this project. They MUST NOT appear
in logs at any level, in process arguments, in environment variables, in file names, in error messages sent
anywhere but to the authenticated caller, in crash reports, in metrics, or in any request the wallet process
makes to the node (which can log RPC parameters, `--api-log`). Two things the node necessarily learns are outside
this rule and are stated to users: the scripts of blocks it is asked to mine and of transactions it relays; the
wallet's unspent outpoints, which the follower must ask the node about and which identify the wallet's coins to
anyone who can read the node's RPC log; and, only if the operator enables the optional scripthash accelerators,
the hashes of the scripts the wallet watches (`04` CS-083). In managed mode the launcher never turns the node's
RPC log on. What a client sends in its own proxied node calls is the client's disclosure. Verified by: the canary run of `09-conformance.md` (every test wallet carries
recognisable canary keys and addresses; logs, `/proc/*/cmdline`, the node's API log and metrics output are
scanned for them and the scan must find none).

**SE-002** The single exception to SE-001 is conformance mode, where Core-format wallet log lines that Core's
tests assert on may be written to the test datadir's `debug.log`. Conformance mode refuses to start on mainnet.

## 2. Adversaries and what each can reach

| Adversary | Reach | Stopped by |
|---|---|---|
| A. Anyone on the network without credentials | the edge's listening socket, before authentication | §3: loopback by default, authentication before any JSON is parsed, a small pre-auth parser in a process that holds no wallet data |
| B. An authenticated client with a restricted whitelist | the methods it is allowed | Core's `rpcwhitelist` semantics, enforced in the edge (`01-transport.md`) |
| C. An authenticated client with full RPC | everything the wallet can do | nothing: this is Core's model. Such a client can spend when the wallet is unlocked and can read every key with `listdescriptors true` |
| D. A counterparty supplying data: a PSBT, a descriptor, a `bitcoin:` URI, a wallet file to restore | parsers in `rbw-walletd` and the GUI | §5: memory-safe parsers, limits, fuzzing, hostile-file checks; high value signs on a hardware device that shows what it signs |
| E. The peer-to-peer network, through the node | block and transaction bytes the node relays | the node validates blocks; the wallet parses them with bounded, fuzzed code and trusts the node's validity verdict |
| F. A compromised or impostor node | the wallet's whole chain view | §6: the node link is local and filesystem-authenticated; there is no defence against a compromised node, as with Core |
| G. Another local user | files and sockets | file modes, a datadir lock, Core's cookie permissions (`01`, `07`) |
| H. A compromised dependency | whatever its process holds | §8: two workspaces, a dependency budget, audits, the process split |
| I. Someone with the disk | wallet files at rest | wallet encryption exactly as Core's (`05`); unencrypted wallets are plaintext, as Core's are |
| J. What answers at the Tor control port or the SOCKS proxy that the options name | a few lines that the launcher reads before it starts the node | SE-075: limits on their size and on the time, and nothing of them used but the path of a cookie file, which is checked |

## 3. The process split and its limits

```
rbw-edge      network-facing. Parses HTTP and the JSON-RPC envelope, authenticates, applies the whitelist,
              routes. Holds: the listening sockets the launcher bound and handed it (it accepts; it never
              binds or listens), client credentials, a node link for proxied calls, one socket
              to rbw-util and one to each loaded wallet's process. Holds NO wallet data. Reads exactly ONE
              file: the node's token file, and that only when its node link is TCP (SE-041) — through its
              directory when that holds nothing else, so that a rotated token stays readable (§7).
rbw-chain     follows the node for every wallet: tip, blocks, filters, mempool. Holds the node link for that
              and a cache. Holds NO wallet data and no keys. Never listens. Never runs a command.
rbw-util      answers the RPCs that need keys, addresses, descriptors or blocks and no wallet. Holds nothing
              between two calls. No network, no files. Receives only authenticated requests from the edge, and
              chain data from rbw-chain. Never listens. Never runs a command.
rbw-walletd   one process per loaded wallet. Holds that wallet's files, its engine and its keys. Confined to
              that wallet's own folder. No network at all. Receives only authenticated requests from the edge
              and chain data from rbw-chain, over inherited socketpairs. Never listens. Never runs a command.
rbw-launcher  parent of all. Reads configuration, resolves wallet names to paths, binds the RPC server's
              addresses and hands the listening sockets to rbw-edge (01 TR-001; it keeps its own copies and
              never accepts on them), starts and stops children (the node in managed mode, a wallet process
              per wallet), and is the only process that executes a program (the node, our own processes,
              notify hooks, the external signer). Connects to the node's health listener, and once, before
              the node starts, to the Tor control port and the SOCKS proxies that the options name (SE-075).
```

- **SE-010** `rbw-edge` MUST NOT open any wallet file, and no wallet data (descriptor, address, key, label,
  transaction) may be held in it beyond the bytes of the request and reply in flight. It does not parse the
  parameters of wallet methods or of those of `rbw-util`: it forwards the authenticated request with an identity envelope (authenticated
  user, source address, listener profile, wallet name from the path). The one exception is the wallet-lifecycle
  methods (`createwallet`, `loadwallet`, `unloadwallet`, `restorewallet`, `migratewallet`), from which it reads
  the wallet name and the load-on-startup flag so the launcher can start or stop the right process; the full
  request, passphrase included, still goes only to that wallet's process.
- **SE-011** A wallet process MUST NOT create a socket of any kind, MUST NOT execute a program, and MUST NOT open
  a path outside its own wallet folder. Its only channels are socket pairs the launcher sets up: to the edge, to
  `rbw-chain`, and to the launcher. The one to the launcher is the control channel of §3.1 and is the process's
  standard input (SE-016); the pairs to the edge and to `rbw-chain` come over it (SE-023). What the broker is asked
  (`07` LA-121) travels on two ways. The event behind `-walletnotify` is a message on the control channel. The calls of the external signer have a pair of
  their own, to the launcher, which exists only with `-signer`: a PSBT is many times longer than a frame of the
  control channel may be, and a signer that waits for a person must not keep the messages behind it from being
  read. `rbw-util`, the first process of this kind (step S18 of `docs/m0-plan.md`), is held to the
  same: no socket of its own making, no program, and no path at all. As built it has the
  control channel, the pair to the edge, the pair to `rbw-chain` (step S21), and with `-signer` one to the launcher.
- **SE-014** One wallet process serves exactly one wallet (decision of 2026-11-26). The launcher starts it for
  the folder Core's rules resolve the wallet name to (`05` §1.2), wherever on disk that is, and the process is
  confined to that folder before it reads a byte of it. Consequences: any path Core accepts works; a flaw
  exploited through one wallet's data reaches neither another wallet nor anything else on disk; one wallet's
  crash does not stop the others; and because the lock holder is a process that opens the file exactly once,
  nothing in our own software can drop that lock by inspecting wallet directories (the launcher lists them from
  another process). *As built:* the folder is enforced by the path domain of §7 (Landlock; `-rbwallowfs` turns it off),
  the files a call names outside it reach the process as descriptors the launcher opened (SE-053), and two layouts
  fall outside the claim (§7, §12 item 15). Verified by: `09` CF-048.
- **SE-015** `rbw-chain` holds no wallet data. It sends every block and every mempool transaction to every
  wallet process and so does not learn which ones mattered; what it does learn from a wallet process (outpoints,
  txids, block ranges) it MUST NOT log (`04` CS-007). From `rbw-util` it learns the same kind of thing, what a client
  asked a proof or a scan for, and the rule is the same. The process exists since step S21 of `docs/m0-plan.md`. It
  holds the node link, reads the node's token file when that link is TCP, with the edge's rule for it (SE-041,
  §7), and its other channels are its
  control channel and the pairs that come over it (SE-023). It asks nothing of another process: the pairs carry
  questions one way and answers the other (`04` CS-085). No text of the node's crosses such a pair, since the node can
  repeat in an error what it was asked; an asker gets one of a closed list of failures, or words of `rbw-chain`'s
  own.
- **SE-012** External commands (`-walletnotify`, `-blocknotify`, `-startupnotify`, `-shutdownnotify`,
  `-alertnotify`, `-signer`) run only in `rbw-launcher`, with the hardening of `07-launcher.md`. The wallet
  process asks; the launcher runs. The launcher is also the only process that executes any program at all.
  What it executes since step S10 of `docs/m0-plan.md`, managed mode: `rbitcoin-node --version` (`07` LA-060);
  the node (`07` LA-061); and itself, as the shim that sets the node's parent-death signal and then becomes
  the node (`07` LA-070). Our own processes follow with their steps, the external commands with step S23 and
  the wallet. Every one of them MUST be started in one module of the launcher, so that what a child gets is
  decided in one place and can be read there. A child MUST get: (a) a cleared environment, which holds a
  `PATH` that is a constant of the launcher and beyond it only what the child's own requirement allows,
  nothing of the launcher's own environment and no secret (SE-019; for the node `07` LA-062, whose allow-list
  is empty for the supported release); (b) a process group of its own, so that a signal sent to the launcher's
  process group, a terminal's Ctrl-C for one, reaches the launcher alone and the launcher decides when and how
  each child is told to stop (`07` LA-062, LA-069, LA-213); (c) `/dev/null` as its standard input, unless that
  is its control channel (SE-016); (d) no descriptor beyond its standard three. What the launcher opens is
  close-on-exec, and so is, from its first step on, whatever it was itself started with: a terminal, a service
  manager or a CI runner can leave descriptors open, and Core passes them on. Where these cannot be marked with one
  call (Linux before 5.11, or an outer sandbox that refuses it), they are marked one by one, and where that fails
  as well the launcher ends with an error before it starts anything. The node and our own processes are executed by
  an absolute path: `PATH` is never searched for them. The shim cannot be selected by any input of `bitcoind` and
  refuses to run for anything but its launcher (`07` LA-070). A hook command of the operator's is the
  exception to rule (a): since step S23 it gets the launcher's environment and working directory, as Core's
  children get `bitcoind`'s (`07` LA-126). What it runs, and who may read that environment, is the operator's own
  choice; the launcher puts nothing into its environment and no secret reaches it there (SE-019). Rules (b), (c)
  and (d) hold for it. Verified by: the launcher's spawn tests
  (the node's environment, the environment and the descriptors of every other child read from inside it, its command
  line, its process group, a shim started by another program); `rbw-sandbox`'s tests (descriptors marked where the
  one call is refused, and the error where `/proc` is closed too);
  `probe:no-exec-outside-launcher`, `probe:node-env-scrub`.
- **SE-013** The protocol between the edge and a wallet process is the Core JSON-RPC request itself plus the envelope,
  using the shared `rbw-rpc-model` types. There is no second, private wallet API to design, fuzz and keep in step.
  It is built in the crate `rbw-worker` (step S18 of `docs/m0-plan.md`), with `rbw-util` as the first process
  behind it: a call is the method's name, the envelope (user, source address, wallet name) and the JSON text of
  `params` exactly as the client wrote it; a reply is the JSON text of the result, or an error's code and message.
  A frame is a four-byte big-endian length and that many bytes; the crate documentation has the fields. Parameters
  and results are not put into JSON a second time, so the edge copies them and does not read them. The limits are
  33 MiB for a call, which holds any body the edge takes, and 256 MiB for a reply, which is what the edge takes
  from the node. The process MUST bear any bytes from the edge, which parses the network, and the edge any bytes
  from the process: no input may make either panic or allocate from a length it has not received the bytes of, and
  the first malformed frame ends the connection. The process applies Core's rules for parameters (named
  arguments, count, types: `01` TR-040 to TR-042) with the code the edge uses for its own methods. A reply is
  matched to its call by an id, so a slow call delays no other; as many calls run at once as the edge has workers
  (`-rpcthreads`). Verified by: the tests of `rbw-worker` (frames cut at every byte, oversized and malformed ones,
  a process that ends at each point) and of `rbw-util`.

**What the split buys.** All parsing of unauthenticated input happens in a process with nothing worth stealing.
A memory-disclosure or logic bug in the HTTP layer cannot reach keys, descriptors or addresses. A process that
holds keys has no socket at all, cannot be made to run a program, and can touch one wallet's folder and nothing
else. The process that talks to the node holds no wallet data.

**What it does not buy, stated plainly:**

- A wallet process still holds its own wallet's keys: confinement limits how far damage spreads, not what a
  wallet's own process can do with its own wallet.
- It does nothing against adversary C. A holder of full RPC credentials is, by Core's design, the wallet's owner.
- The passphrase of an encrypted wallet passes through `rbw-edge` in the body of `walletpassphrase`. Core's RPC
  defines it that way. A compromised edge can capture it.
- A Core-compatible hot wallet is unencrypted by default, signs whatever it is asked to sign, and returns private
  keys on request. Process isolation cannot change a custody model the RPC contract defines.
- Rust's memory safety covers first-party code. Two C libraries remain in `rbw-walletd`: libsecp256k1 and SQLite,
  the same two Bitcoin Core's wallet uses. A third (libzmq) is avoided: the ZMQ publisher, when built, lives in
  the edge and its PUB socket is written in Rust.

### 3.1 The control channel

Each process the launcher starts, other than the node, has one private channel to it: one end of an `AF_UNIX`
stream socket pair that the launcher makes before the child exists. Everything the child is told goes down it,
and what the child reports comes back up it. The crate `rbw-ipc` implements it (step S8 of `docs/m0-plan.md`,
decision D22 there). This section defines the channel; the launcher's side is `07-launcher.md` §10b.

- **SE-016** **The descriptor.** The control channel MUST be the child's standard input, and first-party code
  MUST NOT take over any other descriptor by its number. The reason is SE-050: Rust's standard library makes an
  owned socket out of a descriptor number only through an `unsafe` call, and has a safe path (borrow, duplicate,
  convert) for the three standard descriptors alone. With descriptor 3, the first design, every child would have
  begun with first-party `unsafe`. The launcher hands the socket over with the standard library's process
  builder, which sets a child's standard input from an owned descriptor without `unsafe` too. A child's standard
  output MUST be closed or `/dev/null`; its standard error is the pipe into `debug.log` (`07` §3.8, LA-007).
  The launcher is a child itself when a graphical interface has started it, and the same rule holds: the interface's
  end of the pair is the launcher's standard input, `-rbwcontrolfd=0` on the command line says so, and the launcher
  duplicates it and puts `/dev/null` in its place before it starts anything (`07` LA-180).
  Verified by: `probe:control-channel-stdin`; for the launcher `crates/rbw-launcher/tests/gui.rs`.
- **SE-017** **The frame.** A message is a four-byte big-endian length followed by that many bytes of payload.
  The payload is one JSON object in compact form whose first member, `type`, names the message. A payload MUST
  NOT be longer than 16 MiB, and the launcher MUST refuse a payload longer than 256 KiB from a child when it has
  read the length, before it buffers any of the payload. A child MUST NOT send one that is longer than that: when
  the edge, `rbw-util` or `rbw-chain` breaks its channel, the launcher ends with everything (`07` LA-008), and when
  a wallet process does, that wallet is gone (`07` LA-206), while a client chooses the name of a wallet and the
  path of a file. The call is refused with -4 instead; a `listwalletdir` whose answer is over the larger limit
  is refused with -1. The larger limit is what a child accepts, and is sized
  for the edge's configuration: Core takes any number of `-rpcauth` and `-rpcwhitelist` values
  (`core:src/httprpc.cpp:297-334`), and 16 MiB holds about two thousand users who each have a whitelist of every
  method; a configuration beyond it fails in the launcher as an init error. The smaller limit is there because a
  child is the less trusted end (the edge parses the network), what a child sends is small, and a JSON tree
  costs many times its text in memory. Reading MUST be strict: an unknown `type`, a missing, extra, repeated or
  mistyped member, and any payload that is not byte for byte the one encoding of its message are errors, never
  defaults. The first error ends the channel, since after a bad frame nothing says where the next one starts.
  No input may make the decoder panic, recurse on the input's depth, or allocate from a length it has not
  checked (SE-030, SE-032).
  Verified by: the codec tests of `rbw-ipc` (every kind of malformed frame, a stream cut at every byte, damaged
  frames); `rbw-launcher` `a_name_that_is_too_long_ends_its_call_alone`, `more_wallets_than_an_answer_holds`.
- **SE-018** **Hello, and the end of the channel.** The first message in each direction MUST be `hello`: the
  protocol version, the sender's role (`launcher`, `edge`, `chain`, `util`, `wallet`, `gui`) and the sender's build
  identity. The launcher speaks first, but not to a graphical interface, which speaks first to it (`07` LA-180). The
  child checks the launcher's `hello` and only then sends its own; the launcher checks that one and only then sends
  anything else. A `hello` that is missing, or whose version, role
  or build identity is not the expected one, MUST end the channel, so that the launcher never configures a child
  of another build and a child never takes configuration from another launcher. The encoding of `hello` never
  changes, so that two builds can always tell each other apart. To a child, the end of the channel means that
  its launcher is gone and MUST be handled as `shutdown`. To the launcher, the end of a child's channel is that
  child's exit (`07` LA-213). A channel that ends inside a frame is an error on either side.
  Verified by: the channel tests of `rbw-ipc` (a peer that closes between frames and inside one); the
  launcher's spawn tests (steps S9 and S10 of `docs/m0-plan.md`).
- **SE-023** **Pairs between children.** A child that needs a socket to another child is handed its end over its
  control channel, as a descriptor attached to the frame of `worker_link` (`SCM_RIGHTS`, `unix(7)`), which names
  the other child. The launcher makes the pair, sends each end to its child, and MUST keep no copy of either, so
  that the end of one child is the end of the pair for the other. Descriptors go from the launcher to a child and
  never back: the launcher MUST read its children with calls that take none, so that the kernel closes whatever a
  child attaches. Three messages carry one: `worker_link`; `file_handle`, the file the launcher opened for a wallet
  process's call (SE-053); and `listener`, a listening socket of the RPC server that the launcher bound for the edge
  (`01` TR-001). Of a `listener` the launcher keeps its own copy, unlike a pair's end: it holds the port with it for
  as long as the edge may run, and MUST NOT accept on it, read from it or wait on it. The edge MUST check that the
  socket is bound to the address the message names. A child MUST take any of the three without a descriptor, a
  descriptor on any other message, and more than one descriptor on a message as a broken channel (SE-017), and MUST
  mark what it receives close-on-exec. The call the standard library lacks is `rustix`'s, whose interface is safe, so SE-016 and SE-050
  stand as they are: this is how a descriptor other than standard input reaches first-party code. It replaces the
  two candidates `07` §10b left open, and is the one of them that also serves a wallet process started while the
  others run. Verified by: the link tests of `rbw-ipc` (a missing, an extra and a second descriptor, on `worker_link`,
  on `file_handle` and on `listener`, and a descriptor on another message; frames that arrive in pieces and
  together; a `listener`'s socket that the sender still listens on); the spawn tests of the edge (a missing, a
  misplaced and a wrongly bound listener), of `rbw-util` and of the launcher.
- **SE-024** **A wallet process cannot hold the launcher.** The launcher's loop serves every child, and a wallet
  process can ask it for an answer as often as it likes (`log_sync`, `07` LA-214). The answer to a question the
  process asked (`log_synced`, `settings_updated`) MUST be written without waiting: a process that reads its channel
  has room for it, as it asks again only after it has read the last answer, so a channel with no room for the whole
  frame is one the process does not read, and the process is taken as failed and killed. The edge asks `log_sync` too,
  one question at a time, and is answered in the same way. Every other write to a
  wallet process MUST be bounded in time: one the process does not take in 10 seconds fails as a broken channel
  does. While the edge stops, the launcher reads at most as many messages of a wallet process per round as in a
  turn of its loop, so that a process that says without end does not hold the stop. *Verified by:* the channel test
  `an_answer_does_not_wait_for_a_peer_that_does_not_read` (`rbw-ipc`); review of `rbw-launcher-core` `own_child.rs`
  `OwnChild::answer` and `OwnChild::bound_writes`, and `wallets.rs` `WRITE_AT_MOST` and `settle`.
- **SE-019** **Secrets.** A secret meant for a child (the value of a `SENSITIVE` option, `07` LA-027) MUST reach it over
  the control channel and no other way: not argv, not the environment, not a file written for the child. A password
  that the edge only compares with, the cookie's among them, reaches it as a salted hash (`07` LA-212). In a message
  every credential is held in a type whose debug output is a placeholder, so a message can be logged whole. That
  type redacts and does not wipe: with no `unsafe` and no vetted crate for it yet (SE-050, SE-051), the bytes stay
  in freed memory, and in the frame buffer and the JSON tree they passed through. Whatever is bytes and not text
  (paths, user names, salts, hashes, method names) travels as lowercase hex, because the JSON writer copies bytes
  above 0x7f as they are and its reader refuses what is not UTF-8, so that a path or a user name outside UTF-8 would
  otherwise be a frame the peer cannot read. Verified by: `probe:no-secret-on-argv`; the debug-output test of
  `rbw-ipc`; the launcher's spawn tests `plain_and_hashed_credentials_authenticate_and_never_leak` (argv, files, the
  node's environment) and `every_child_starts_with_the_constant_environment_alone` (the environment `rbw-edge`,
  `rbw-chain`, `rbw-util` and `rbw-walletd` start with, read from inside each before its own code runs: the
  launcher's constant `PATH` alone, nothing of the launcher's own environment, no credential).

The messages at step S8. The set grows with the steps that need more, and any change to it, or to a field,
raises the protocol version.
The version is 2 since step S12 of `docs/m0-plan.md`, which added two fields to `edge_config`: `log_path` and
`log_ips`. Step S13 added nothing to the channel; it is the first to send `node_serving`. The version is 3 since
step S18, which added `util_config`, `worker_link` and the field `util` of `edge_config`, and 4 since step S21, which
added `chain_config`, `chain_tip`, `chain_warning` and the field `tx_index` of `util_config`, and 5 since step W1 of
`docs/m1-plan.md`, which added the messages about wallet processes and the field `wallets` of `edge_config`. It is 6
since step W3, which added `wallet_transaction`, 7 since `wallet_start` can be a `restorewallet`, and 8 since
the external signer: the field `signer` of `util_config` and of `wallet_config`, and `signer_any_transaction` of the latter.
It is 9 since `-rbwallowfs`: the field `allow_fs` of `wallet_config` (`06` §7). It is 10 since the edge answers
`warmup_finished` with `warmup_ended` (`07` LA-211), and 11 since the launcher opens the files that `backupwallet`,
`exportwatchonlywallet` and `restorewallet` name for the wallet process (SE-053, `07` LA-205): `file_open`,
`file_handle`, `file_refused`, `file_ready`, `file_close`, and the field `file` of `wallet_start`. It is 12 since the
launcher binds the RPC server's addresses and hands the edge the sockets (`01` TR-001): `listener`, and `binds` of
`edge_config` as the addresses bound rather than those to bind. It is 13 since a logging category of `edge_config`
can be on at level `info`, which `logging` lists as active and which writes no debug line (`01` §6.1); the
`wallet_config` of a wallet process never has one at that level. It is 14 since the edge asks the node for what options
of the start say and the node's conf file cannot (`07` LA-057): `mock_time` and `add_nodes` of `edge_config`, and
`init_error` in the place of the first `node_serving`. It is 15 since the launcher speaks with a graphical interface
that has started it: the messages of `07` §10.2, which are a set of their own and are not in this table, the role
`gui`, and the field `gui` of `edge_config`.

| `type` | Direction | Meaning |
|---|---|---|
| `hello` | both, first | protocol version, role, build identity (SE-018) |
| `edge_config` | launcher to edge, once, after the hellos | all the edge is told: the chain, `CLIENT_NAME`, the addresses the launcher bound (since version 12; before, the addresses to bind) and the allowed subnets as the launcher resolved them, the credentials as (user, salt, hash) entries (since version 16 the cookie's among them; before, its password), the whitelists, the four limits (`-rpcthreads`, `-rpcworkqueue`, `-rpcservertimeout`, `-rpcmaxconnections`), the node link (a unix socket path, or a TCP address and the path of the token file), the node's health address, the logging categories that are on, each at its level (since version 13 also `info`); and, since version 2, `log_path`, the path of the launcher's debug log as Core's `getrpcinfo` reports it, which the edge answers with and never opens (`01` TR-074), and `log_ips`, whether `-logips` is on, for the peer in Core's `ThreadRPCServer` line (`01` TR-077); and, since version 3, `util`, whether `rbw-util` runs: its `worker_link` then follows the `listener`s, and without it the methods of `rbw-util` do not exist (`01` TR-080). The launcher always sends true; and, since version 14, `mock_time`, the time that the node's clocks get, or null, and `add_nodes`, the peers that are named to the node, as the options have them (`07` LA-057); and, since version 15, `gui`, the credential of the graphical interface that has started the launcher, as such an entry, or null (`01` TR-029) |
| `listener` | launcher to edge, with a descriptor, right after `edge_config`, one for each of its addresses in their order (since version 12) | the address the socket that comes with it is bound to and listens on. The launcher bound it (`01` TR-001) and keeps its own copy until the edge has stopped (`07` LA-010), never accepting on it; the edge checks the address and accepts on the socket (SE-023) |
| `util_config` | launcher to `rbw-util`, once, after the hellos | the chain, how many calls it may run at once (`-rpcthreads`), since version 4 whether Core would have its transaction index (`-txindex`; `01` TR-080), and since version 8 `signer`, whether there is a `-signer`: a third `worker_link` then follows. The command is not in it (`03a` §8.3) |
| `chain_config` | launcher to `rbw-chain`, once, after the hellos | the chain and the node link, as in `edge_config` |
| `worker_link` | launcher to child, right after the child's configuration | which child the socket that comes with it leads to: `util` for the edge; `edge` and then `chain` for `rbw-util`; `util` for `rbw-chain`, which takes as many as there are processes that ask, at any time; `wallet` for the edge, each right after its `wallet_started`; `edge` and then `chain` for a wallet process (SE-023); and for `rbw-util` and a wallet process that were told of a signer, last, `launcher` |
| `wallet_config` | launcher to a wallet process, once, after the hellos | the chain and its message start, `CLIENT_NAME`, the wallet's name, what the process is for, the folder the launcher resolved the name to or Core's error in its place, for `restorewallet` also the folder by the bare name (`05` §1.7), the network data directory, `-rbwallownetfs`, whether `-rbwforcejournal` names the wallet, the wallet options that are set, `-deprecatedrpc`, the log categories; and, since version 8, `signer`, as in `util_config`, and `signer_any_transaction`, which is false but in the conformance build (SE-033); and, since version 9, `allow_fs`, whether `-rbwallowfs` was passed (§7) |
| `wallet_start` | edge to launcher, for each `createwallet`, `loadwallet` and `restorewallet` | a number, the wallet's name, and which of the three; since version 11, for a `restorewallet` whose backup is text, `file`, that path, which the launcher opens for the process (SE-053); no other parameter of the call (`07` LA-203) |
| `wallet_started`, `wallet_start_failed` | launcher to edge | the answer to `wallet_start` with its number, or number 0 and the name for a wallet opened at startup |
| `wallet_gone` | launcher to edge | the process of a wallet ended unasked (`07` LA-206) |
| `wallet_dir_query`, `wallet_dir_answer` | edge to launcher and back | `listwalletdir`: a number, and the names with whether each is a Berkeley DB file (`07` LA-202) |
| `warmup_finished` | launcher to edge, once, when there are wallets | the wallets of the startup are open: the edge ends its warmup (`01` TR-070) and answers `warmup_ended` |
| `warmup_ended` | edge to launcher, once, in answer to `warmup_finished` | the edge's warmup is over: from now on no call answers -28 with the warmup status (`07` LA-211) |
| `file_open` | edge to launcher, for each `backupwallet` and `exportwatchonlywallet` of a loaded wallet whose path is text | a number, the wallet's name, the path, and how it is opened: `write` for a backup, `create` for an export (`read` is a restore's, which rides on `wallet_start`) (SE-053, `07` LA-205) |
| `file_handle` | launcher to wallet process, with a descriptor | the number of the request whose file this is: a regular file, opened as asked. The process keeps it for that call alone (SE-023, SE-053) |
| `file_refused` | launcher to wallet process | the number of the request, the system's error number, and the stage it came at: `status` (looking at the path) or `open` (opening it, or what is there is no regular file, `EINVAL`, or is a file of the wallet's own, `EBUSY`) |
| `file_ready` | launcher to edge | the answer to `file_open`: the process has its `file_handle` or `file_refused`, and the edge sends the call with the number; and the answer to `file_close`, after which the client has its reply |
| `file_close` | edge to launcher, after the call of a `file_open` with `create` | the number, and whether the call failed: then the launcher removes the file it made for it, if the path is still that file, and answers `file_ready` |
| `wallet_opened`, `wallet_closed` | wallet process to launcher, once each | the wallet is open; nothing of it is open any more, because of `unloadwallet` or because a call that was to open it failed, and the process ends. What the call said of opening it at startup |
| `wallet_transaction` | wallet process to launcher, when `-walletnotify` is set | a transaction of the wallet came in or changed: its txid, and the block it is in with its height or none (`07` LA-121). The launcher makes the command and knows the wallet's name |
| `settings_updated` | launcher to wallet process, after each of the two | whether `settings.json` is as the call wanted it |
| `log_sync`, `log_synced` | wallet process or edge to launcher and back, before the reply to a call during which the process wrote log lines | a number, which the answer repeats; the launcher answers once the lines written before the question are in `debug.log` (`07` LA-214) |
| `listeners_bound` | edge to launcher, once | the addresses it accepts on, those of its `listener`s, with the kernel's port where 0 was asked (since version 12 the launcher bound them; before, the edge did); the launcher then writes the cookie file (`07` LA-212). The edge's own warmup is over before it sends this (`01` TR-070), and `node_serving` never comes before it |
| `init_error` | child to launcher | start-up failed; the text is Core's message without the `Error: ` prefix; the launcher prints it, shuts down and exits 1 (`07` LA-008, LA-011). Since version 14 the edge also sends it in the place of the first `node_serving`, when the node does not take the time of the start: then with the node's own message, from which characters outside Core's safe ones are removed (`07` LA-057) |
| `node_serving` | edge to launcher, each time the node starts to answer | the node answered `getblockchaininfo` on the node link and its `chain` is the launcher's (`07` LA-067). Sent by the edge's probe, which asks once a second while the node does not serve: never before `listeners_bound`; once when the node first answers and has the time of `-mocktime` (`07` LA-057); and again each time it answers after a connection to it was refused or found no socket (`01` TR-104). Never sent for a node of another chain. Nothing is sent when the node stops answering |
| `stop_requested` | edge to launcher, at most once | a client called `stop` and its reply is written; the launcher starts its shutdown (`07` LA-009, LA-010). Sent by the worker that answered, after the reply is handed to the connection and so after `stop`'s `wait`; a second `stop` call is answered and not reported again. Core asks for its shutdown before the wait (`01` TR-072) |
| `chain_tip` | `rbw-chain` to launcher, for each block Core would run `-blocknotify` for | the block's hash and height, and whether the node was in its initial block download (`07` LA-124) |
| `chain_warning` | `rbw-chain` to launcher, for each warning of the node's that it did not have before | the node's text, which the launcher makes safe for a shell (`07` LA-122). One that is longer than a frame is not sent |
| `warning` | child to launcher | one line for `debug.log` at warning level; nothing goes to the launcher's stderr (`07` LA-007) |
| `shutdown` | launcher to child | stop: finish what is in flight and exit 0 |

The channel carries no descriptor but those of `worker_link`, `file_handle` and `listener` (SE-023).

## 4. Where real key isolation lives

Core already defines a boundary across which keys never travel: the external-signer protocol (`03a`, external
signer section). A wallet created with `external_signer` holds no private keys; signing is a request to a
separate program.

- **SE-020** External-signer wallets are supported exactly as Core supports them, so that any device HWI supports
  works, and so that the wallet file remains loadable by Core.
- **SE-021** `rbw-signer` (optional, M3): a software signer that speaks the same protocol. It keeps keys in its own
  encrypted store outside `wallet.dat`, runs with no network, and can enforce what Core's RPC cannot: refuse key
  export, require confirmation, apply spending limits. It is the recommended way to hold keys on a server, and it
  needs no change to the Core-compatible surface. Whether it is built is an open question (`11`).
- **SE-022** Documentation MUST say which arrangement protects what: hot wallet (convenience, Core's model),
  encrypted hot wallet (protects keys at rest and while locked), external signer (keys never in the wallet
  process).

## 5. Untrusted input

- **SE-030** Every parser of externally supplied data has explicit size and count limits taken from Core where
  Core has them (`01`, `03a`), and is a fuzz target (`09`): HTTP and JSON-RPC envelope, descriptors, PSBT (v0 and
  v2), transactions and blocks as the wallet parses them, BIP158 filters, wallet files, the dump format, the
  external signer's JSON, `bitcoin:` URIs.
- **SE-031** A file given to `restorewallet`, or found in the walletdir, is hostile until checked: the schema and
  SQLite hardening of `05-wallet-file-format.md` (safety rails) apply before any record is interpreted.
- **SE-032** A parse failure never panics the wallet process. `rbw-walletd` is built to abort on panic only after
  the wallet file has been closed cleanly; a panic in a request handler fails that request.
- **SE-033** The reply of the external signer is untrusted input: the wallet verifies that a returned PSBT
  describes the transaction it sent before using any signature from it. The unsigned transactions of the two are compared, all of
  them; a PSBT of another one is a signer that failed. Core compares nothing, and Core's own test depends on that: its
  signer answers with another transaction. `signer_any_transaction` of `wallet_config` turns the comparison off, and
  only `rbw-launcher-conformance` sets it (`07` §8, CM-022 of `conformance/conformance-mode.toml`). The launcher runs the signer and reads nothing it writes but
  where its first line ends; `rbw-util` and the wallet process parse it, within the bounds of `03a` §8.3. Verified
  by: the tests of `rbw-rpc-util` and of `rbw-wallet` with a signer that returns another transaction; the test of the launcher's hooks.

## 6. The node link

- **SE-040** In managed mode and whenever co-located, `rbw-chain` and `rbw-edge` reach the node over the node's unix socket,
  whose protection is its file mode (`rbitcoin:docs/rpc.md:56-57`). No node credential is used on that path:
  the node asks for none on its socket (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:450`, `:629`). One exists
  all the same. The node mints `<node datadir>/rpc.token`, mode 0600, whenever any RPC listener is on, the
  socket alone included (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:320`;
  `rbitcoin:crates/rbitcoin-rpc/src/auth.rs:166-184`, `:221-266`). It opens nothing while the node has no TCP
  listener (`07` D7), and in that case our processes MUST NOT read it.
- **SE-041** Over TCP the Bearer token is read from its file by the process that needs it, never passed in
  argv or environment, and never logged. It does not travel on the control channel either: the edge is told the
  file's path (`edge_config`, §3.1) and reads the file itself, at start and once more after the node answers 401
  (`01` TR-105), so that a node restarted with a new token is picked up without the launcher. The edge's
  confinement therefore leaves it that one file to read (§7): beneath its directory when that directory holds
  nothing else, so that a token replaced by a new file stays readable, and otherwise the file alone, whose
  replacement is read only once the edge starts again (§12 item 20).
  As built at step S13 of `docs/m0-plan.md`, "at start" is the first request on the link, which is the first try
  of the edge's probe, after `listeners_bound`: the edge reads the file when it builds a request for a TCP link
  and holds no token, once more in a call the node answered 401, and before every request for as long as the file
  gives it no token. It reads at most 4096 bytes and uses them, trimmed, only if every byte is printable ASCII,
  so that nothing in the file can leave the header line it is written into (`01` TR-100). On a unix link it never
  opens the file (SE-040). This is the only file the edge opens: it has no log file, reads no configuration and
  no cookie, and its recorded data (the OpenRPC document of `01` TR-075) is compiled in.
- **SE-042** The wallet trusts the node for validity and chain selection, as Core's wallet trusts its own node.
  It verifies what is cheap to verify and catches plain inconsistency: block parent linkage (`04` CS-021), the
  hash of a fetched block against the requested hash, a transaction's txid against the requested txid, the
  network's genesis hash (CS-002).
- **SE-043** The wallet is a guest in the node's RPC queue. The limits of `04` §9 are security requirements too:
  a rescan must not be able to starve the node's other clients.

## 7. Operating-system containment (Linux)

Partial mitigations, applied where the platform supports them, and described to users as partial.

| Mechanism | `rbw-edge` | `rbw-chain` | `rbw-util` | `rbw-walletd` (each) |
|---|---|---|---|---|
| Filesystem (landlock) | read: only the node's token file, and only when the node link is TCP (SE-041): beneath its directory when that holds nothing but the token, else the file alone; nothing else | read: the same, when the link is TCP; nothing else | nothing | read-write: its own wallet folder, its own directory under `rbw-wallet-state/` (`05` WF-172), `rbw-wallet-copies/` (WF-170); nothing else |
| System calls (seccomp) | no `execve`, no `bind`/`listen` | no `execve`, no `bind`/`listen`/`accept` | no `execve`, no `socket`, no `ptrace`, no `open` | no `execve`, no `socket`, no `ptrace` |
| Not dumpable, no core dumps | yes | yes | yes | yes |
| Locked memory for secrets | n/a | n/a | best effort (`mlock`), with zeroize on drop | best effort (`mlock`), with zeroize on drop |
| Network | accepts on the listening sockets the launcher handed it; the node link | the node link only | none | none |

The table is what the code does (as built, 2026-12-08; the locked-memory row, 2026-12-14). `rbw-chain` writes no file:
what it keeps is in memory (`04` §2a).

**As built (2026-12-08).** All four processes confine themselves with `rbw-sandbox`, after their configuration is
read and before any thread exists or any file is opened. Each:
- gives up no new privileges, is not dumpable, and has no core file;
- takes a seccomp filter that answers with `EPERM`, and `clone3` with `ENOSYS` (the filter kills the process for a
  call made under another architecture, or through the x32 ABI, either of which would get past a list of numbers);
- enters a Landlock domain without path rules, which takes away running a file and, being in a domain, tracing
  any process outside it, or opening that process's memory, environment, descriptors or executable through
  `/proc`. Where the kernel has Landlock's scopes (ABI 6, Linux 6.12), the domain also stops signals to processes
  outside it and connections to abstract unix sockets made outside it. It also takes away moving or linking a file
  into another directory, which every Landlock domain refuses with `EXDEV` unless a rule of its own gives it back
  (`LANDLOCK_ACCESS_FS_REFER`), and this one has no rules: a move or a link within one directory works, and no
  later domain can give the rest back (`rbw-sandbox` `tests/wallet_paths.rs`, run 2026-12-20).

`rbw-walletd` adds the filter of `WALLET_DENIED` (as listed under `rbw-walletd` below) and a second Landlock domain
with path rules: read-write on its own wallet folder, on `rbw-wallet-state/<SHA-256 of the canonical path of
wallet.dat>/` (WF-172) and on `rbw-wallet-copies/<same digest>/` (WF-170), and read-only on `/proc` (the open
marker reads `/proc/<pid>/stat` and the boot id). Nothing else of the filesystem is reachable. For a wallet it
creates or restores, the process makes the folder, and its missing parents, before it enters the domain, which can
name only what is there; it cannot remove them inside the domain, and when its call opens no wallet the launcher
removes what was made for it, as Core never makes it or removes it (`07` LA-205). `-rbwallowfs` turns
the path rules off (below). There is no temporary directory among them: SQLite keeps its temporary data in memory
(`05` WF-031). Before that, the `VACUUM` after `encryptwallet` failed in this domain for any wallet bigger than
SQLite's page cache.

`rbw-walletd`'s filter, `WALLET_DENIED`:
- `execve`, `execveat`, `socket`, `socketpair`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_open`,
  `pidfd_getfd`, `pidfd_send_signal`, `kill`, `tkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo`;
- the three io_uring calls, since seccomp does not see io_uring's operations;
- `keyctl`, `add_key`, `request_key`, `unshare`, `setns`, `bpf`, `perf_event_open` and `userfaultfd`, which reach
  state the kernel shares with the user's other processes or with itself;
- `clone` with a flag that makes a namespace. It stays for threads. `clone3` is answered with `ENOSYS`, as by a
  kernel that does not have it: its flags are behind a pointer, which no filter follows, and the C library then
  makes its threads with `clone`;
- `tgkill` aimed at another process. It stays for the process's own threads, since `abort` signals its own thread
  with it;
- `fcntl` `F_SETOWN` and `F_SETOWN_EX`, and `ioctl` `FIOSETOWN` and `SIOCSPGRP`, with which a descriptor would
  signal another process.

`rbw-edge`: the same filter with `bind` and `listen` in place of `socket` and `socketpair` (it connects to the node
and accepts on the sockets it was handed; it needs those two), the same Landlock scope, and a path domain that
permits only the node's token file, and only when the node link is TCP (`SE-041`; `rbw-sandbox` `token_rule`). A
Landlock rule on a directory covers its whole tree, and a rule on a file covers that file's inode, which a token
replaced by a new file (written beside it and renamed over it, as the node and Core write theirs) no longer is. So
the rule is the token's directory only when, at start, that directory holds nothing but the token and its staged
copy `<name>.tmp`; a token replaced there stays readable. Any other directory (the node's data directory, a home, a
data directory that holds wallets, the root) gets a rule on the file alone: a token rewritten in place stays
readable, and one replaced by a new file is read only once the process starts again, which it says in `debug.log`
at start. With neither the token nor a directory of its own for it at start there is no rule, and a warning: the
process reads no token until it starts again (`rbw-sandbox` `tests/confine.rs`,
`the_token_rule_gives_away_no_other_file`). The launcher builds no TCP link yet (sidecar mode, `07` §5), so only
the tests take this rule. Unix links, and everything else on the filesystem, open nothing. It keeps `socket`, `connect`,
`accept` and `accept4`; it gives up `bind` and `listen`, since the launcher binds the RPC server's addresses and
hands it the listening sockets (`01` TR-001), so that a process taken over through the network cannot open a
listener of its own on another port.

`rbw-chain`: like `rbw-edge`, and in addition `accept` and `accept4` are denied — it connects to the node and serves
questions on descriptors it was handed; it never listens. Its path domain is the edge's: the token rule above.

`rbw-util`: like `rbw-edge`, plus `socket`, `socketpair`, `connect`, `open`, `openat`, `openat2`, `creat` — it
opens no file and connects to nothing; every descriptor it uses is one it was handed. Its path domain permits
nothing at all.

One kernel caveat: on a kernel with Landlock ABI 6 (Linux 6.12) the scope stops a confined process from connecting
to an abstract unix socket made outside its domain. A node reached over an abstract socket cannot serve the edge or
the chain; use a path socket or TCP.

All of this is applied once, before the process does anything else. A kernel built without seccomp, or without
Landlock or with Landlock switched off, gets a warning in `debug.log`, and the process goes on (`docs/m0-plan.md`
E8). Any other failure ends the process: an architecture other than x86_64 and aarch64, a kernel older than 4.14
(it cannot kill a process from a filter), or an outer sandbox that refuses the calls. Not dumpable and the core
limit could be set back by the process itself (`prctl` and `setrlimit` are not denied): they protect it from
others, and a process that has been taken over gains nothing by setting them back.

**As built (2026-12-14; the MuSig2 secret nonce since 2026-12-20): locked memory.** The buffers of the values that
are secret for their whole life are locked with `mlock` where the kernel allows it: a private key (`Key`'s 32
bytes), the bytes and texts of `SecretBytes` and `SecretString` (crypted keys, WIF and extended keys, descriptor
texts), and a MuSig2 secret nonce between its two rounds (`MuSig2SecNonce`, which Core keeps in a
`secure_unique_ptr`, `core:src/musig.cpp:89`, `:92`; it is overwritten and unmapped when it signs). Each is a
page-rounded anonymous mapping of its own (`rbw-sandbox`'s `LockedBytes`), overwritten with volatile writes and
unlocked and unmapped when dropped. The lock is best effort: the limit of locked memory (`RLIMIT_MEMLOCK`) reached,
or a kernel or outer sandbox that refuses the call, leaves the buffer usable and unlocked, and the process goes on;
every live buffer costs at least a page of that limit (a limit of 8 MiB locks 2,048 buffers; a process with
`CAP_IPC_LOCK`, root among them, has none). Not locked: the temporary buffers the values pass through (base58 and
hash scratch, `SE-051`), libsecp256k1's stack copies (`SE-051`; the `secp256k1` crate passes a MuSig2 secret nonce
by value, so a copy of it is on the stack while it is made and while it signs, where Core's calls write and read the
locked buffer itself, `core:src/musig.cpp:151`, `:234`), and the credential types of `rbw-ipc` (`SE-019`). Each
mapping is also left out of a core dump (`madvise(MADV_DONTDUMP)`, best effort), as Core's locked pool is
(`core:src/support/lockedpool.cpp:245-249`). Both `rbw-util` and `rbw-walletd` link `rbw-keys`, so both columns of
the table hold.

The cost is by the buffer, not by the byte, and short-lived copies pay it too. Core carves its secrets out of locked
arenas of 256 KiB (`core:src/support/lockedpool.h:134`, `core:src/support/lockedpool.cpp:290-302`): a key costs it
32 bytes, and system calls only when an arena is added. Here each buffer, locked or not, is:

- a page of resident memory for as long as it lives (4 KiB on x86_64; the lock faults it in);
- part of a mapping of the process. The kernel merges neighbouring buffers (a hundred keys made one after another
  were one mapping of 400 KiB, all of it resident and locked), and dropping one between others splits it again, so
  at worst there is a mapping for each buffer, counted against `vm.max_map_count` (65,530 by default);
- five system calls: `mmap`, `madvise` and `mlock` when it is made, `munlock` and `munmap` when it is dropped. A
  copy (`clone`) is a buffer of its own.

Counted (2026-12-20, the `mlock` calls of a test process): expanding one position of `wpkh(xprv/84h/1h/0h/0/*)`
without a cache, as `deriveaddresses` does, makes 9 buffers (the provider's copy of the key, the four steps of the
path, a copy at each of the three hardened steps, and the child), so 45 system calls; each new position of a `/*h`
descriptor costs the same in a wallet too, as no cache derives it. One `getnewaddress` on a new BIP84 descriptor
wallet makes 11 buffers (12 when the wallet is encrypted and unlocked): a copy of the private key for the top-up, as
Core's `GetKeys` copies it (`core:src/wallet/scriptpubkeyman.cpp:1129`), and the descriptor's record, written twice,
whose texts pass through secret buffers (SE-001). The address itself comes from the cache and makes none. On a `/*h`
descriptor one `getnewaddress` makes 20, and filling a keypool of 1,000 makes about 10,000 (some 50,000 system
calls). Only a few of a derivation's buffers are alive at once. What stays resident is a page for each private key
the wallet holds, encrypted or not: 10,000 single keys are about 39 MiB, where Core's arena holds 32 bytes for each
plain key. A pool like Core's would remove both costs; it is not built.

**The paths a call names.** `backupwallet`, `restorewallet` and `exportwatchonlywallet` take a path from the RPC
call, which may be anywhere. The wallet process does not open it: the launcher does, on the edge's word, and hands
the process the descriptor (SE-053). So the path rules hold for these calls too, and Core's tests run with them
(`09` CF-023: the conformance build has no exception for them). `-rbwallowfs` stays as a development escape hatch
that leaves the wallet's filesystem as it was, but for moving or linking a file into another directory (above); the
files of the three calls are handed all the same.
Copies-of-record (WF-170) and sidecars (WF-172) need no flag: they live under the two directories the rules grant,
as does the copy a backup is made in before its bytes go to the handed file. A path rule covers a whole directory
tree, so a wallet whose folder holds another wallet's folder (the default wallet in the bare network datadir) still
reaches that folder: item 15 of section 12 states the residual.

The edge reads no configuration file and no cookie: its configuration comes over the control channel (§3.1), and
the launcher writes the cookie (`07` LA-212). The node's unix socket is reached with `connect`; on a kernel with
Landlock ABI 6 that socket must be a path socket, not an abstract one (above).

The launcher is not in this table: it is the parent that confines the others. One row binds it all the same.
The node is started through a shim of the launcher that proves its parent is its launcher by reading the
parent's executable through `/proc` (`07` LA-070), and a process that is not dumpable does not let its children
read that. The launcher therefore stays dumpable, even though everything it starts is not (§7): the shim check
would otherwise fail.

- **SE-050** First-party crates are `#![forbid(unsafe_code)]`. The containment calls come from vetted crates, or
  from one small first-party crate that is the only place `unsafe` is permitted, reviewed line by line.
- **SE-051** Limits of zeroing are documented, not hidden: the key type of `secp256k1` is `Copy`
  (`crate:secp256k1-0.33.1/src/key/secret.rs:56`), so copies can remain on the stack and in registers after the
  owning value is cleared. The key types of `rbw-keys` are not `Copy` and are overwritten when they are dropped.
- **SE-053** Core accepts wallet names that are absolute paths, writes `backupwallet` and `exportwatchonlywallet`
  to any destination and reads `restorewallet` from any source (`05` §1). All of them work as in Core without
  widening any wallet process: a wallet at any path gets its own process confined to that path's folder (SE-014),
  and the file a call names reaches the process as a descriptor the launcher opened (`07` LA-205):
  - **The edge vouches for the path; the wallet process never names one.** The edge reads the path of
    `backupwallet` and `exportwatchonlywallet` (positional 0, after Core's rules for the arguments) and sends the
    launcher `file_open` with a number, the wallet, the path and how to open it; the backup of `restorewallet`
    (positional 1) rides on its `wallet_start`. Nothing else of a call is read. The launcher acts on these two
    messages from the edge alone: a wallet process has no message that names a path, and one it sends anyway is a
    broken channel.
  - **The launcher opens, and moves no byte.** It is the one process that is not confined. A backup's destination
    is opened `O_RDWR | O_CREAT`, mode 0600, never truncated; an export's is looked at (`stat`), refused if
    something is there, and made `O_RDWR | O_CREAT | O_EXCL`, mode 0600; a restore's source is looked at and opened
    `O_RDONLY`. Every open is `O_CLOEXEC | O_NOCTTY | O_NONBLOCK`, so that a terminal never becomes the
    launcher's and a pipe never holds its loop. A relative path is the launcher's working directory's, which the
    wallet processes share, as it is Core's. Only a regular file is handed; one whose device and inode are the
    wallet's own `wallet.dat` or its journal, or a file the launcher holds a lock on, is refused with `EBUSY`
    without being handed: closing a descriptor of such a file in the process that locked it would drop the lock
    (SE-081).
  - **The handoff comes before the call.** The launcher sends the wallet's process `file_handle` with the
    descriptor (SE-023), or `file_refused` with the system's error number and the stage it came at (looking at
    the path, or opening it), and only then answers the edge (`file_ready`, or `wallet_started` for a restore). The
    edge then sends the call with the number. The process waits at most 10 s for a file that has not come (SE-024's
    bound on the launcher's writes); at most 4 handed files wait for their calls, the oldest going first; and a file
    its call did not take is closed when the call ends. The edge has one such call per wallet at a time, as Core
    holds the wallet's lock for each.
  - **Core's errors stay the wallet process's.** What the launcher could not do is mapped to the text and code
    Core gives for the same path: for a backup, `Error: Wallet backup failed!`; for an export, the destination that
    is there, the file that could not be made, or the `filesystem error` of a `stat` that failed; for a restore,
    `Backup file does not exist` for a `stat` that found nothing, and Core's `cannot copy file` error for an open
    that failed. A backup is made as before inside the process's own directories, by SQLite's backup API, and its
    bytes then replace what the handed file holds, which is synced. Before that the disk is asked for the room, so
    that a full disk leaves an earlier backup as it was: with `fallocate` and `FALLOC_FL_KEEP_SIZE`, or, where the
    filesystem has none (exFAT, NFS 3), by what `fstatvfs` says is free and the blocks the file will give back. A
    write that does not come to its end after that loses the earlier backup: another program took the room, the disk
    failed, or the process was killed. What SQLite would refuse of the destination is refused first with Core's
    warning: a file that is not empty and does not begin with SQLite's header (`Unable to continue sqlite backup:
    file is not a database`), and one another process holds SQLite's lock on (`database is locked`). WF-006 holds
    for the descriptor: a file this process has open, under any name, or this wallet's journal is refused, and its
    descriptor is never closed. A restore copies the handed file into the new wallet's folder, where the
    hostile-file checks (`05` WF-173) run before SQLite opens it; the folder made for a restore that fails is
    removed by the launcher, as Core removes it (`07` LA-205). A failed export's file goes as in Core
    (`core:src/wallet/export.cpp:60-62`): the edge says after the call, with `file_close`, that it failed, the
    launcher removes the file it made if the path is still that file, and the client has its reply once the
    launcher has answered.

  *Verified by:* the link and codec tests of `rbw-ipc`; `rbw-launcher-core` `handoff.rs` (how each access opens,
  pipes, the wallet's own files, a file the launcher has locked, the removal of a failed export's file); the spawn
  test `the_launcher_opens_the_files_that_wallet_calls_name` (`rbw-launcher`: a confined stand-in wallet process
  writes and reads files outside its folder through handed descriptors) and the edge's
  `the_launcher_opens_a_path_before_the_call_goes`; `backups_into_a_handed_file` (`rbw-walletdb`) and the handed
  cases of `rbw-wallet`'s restore and export tests; `09` CF-048's isolation oracle, whose failing backup and
  restore calls answer as Core 32.1's byte for byte with the path rules on.
- **SE-052** The shipped systemd unit adds the usual sandboxing directives and restricts `rbw-walletd`'s network
  to the node address. Platforms without these mechanisms run without them and say so at startup.

## 8. Supply chain

- **SE-060** Two Cargo workspaces with separate lockfiles: the daemon workspace MUST NOT contain a GUI dependency.
  They are built in separate jobs with separate `CARGO_HOME` and target directories, and share no `[patch]`
  section or `.cargo/config.toml`.
- **SE-061** Each binary has a dependency budget: an explicit list of permitted crates, enforced in CI by
  `cargo deny` bans plus a check of `cargo tree`. Adding a crate to `rbw-walletd` is a reviewed change.
  Expected: what `rbw-keys` links (`secp256k1`, `bitcoin_hashes`, `zeroize`, and `rbw-sandbox` for the locked buffers
  of §7; `deps/rbw-keys.allow`), `miniscript`
  for inner use only if step S29 takes it, `rusqlite` over a trimmed SQLite build, and the
  containment crates. No cipher crate: `rbw-spkm` has a port of Core's AES. No async runtime.
  `rbw-edge` links three third-party crates as built at step S11 of `docs/m0-plan.md`: `rustix`, for the `poll`
  call and, through `rbw-ipc`, for the descriptors of SE-023 (its listening sockets among them; the launcher makes
  those), and with it `bitflags` and `linux-raw-sys`. Its list is
  `deps/rbw-edge.allow`, which `tools/check-deps.sh` compares with `cargo tree`. It has no async runtime either,
  no `hyper` and no `tokio`: the approved plan named those two, and decisions D2 and D23 of `docs/m0-plan.md`
  replace them with a port of Core's own server on plain threads. Nothing else without a recorded reason.
  `rbw-util` links `rbw-keys` and `rbw-descriptor` and with them libsecp256k1, `zeroize` and `bitcoin_hashes`, and `rustix` for the
  descriptor of SE-023 and for random bytes (`deps/rbw-util.allow`). The edge links none of the first two.
  `rbw-chain` links `bitcoin_hashes` and `rustix` (`deps/rbw-chain.allow`) and no key code; the questions it answers
  are a crate of their own, `rbw-chainlink`, so that `rbw-util` links no node client.
- **SE-062** `cargo deny` (advisories, licenses, bans, sources) and `cargo vet` apply to both workspaces. The GUI
  is not "untrusted, so unaudited": it holds RPC credentials and a passphrase in transit.
- **SE-063** SQLite is compiled without loadable extensions, without the URI filename handler unless required,
  and without unused virtual tables (`05`, container section, for the exact options and why).
- **SE-064** Releases are reproducible builds with published hashes, signed by the release key through the
  existing signer workflow. Until a release is reproduced by a second party it is described as unverified.

## 9. Network exposure

- **SE-070** Defaults equal Core's: the RPC endpoint binds loopback only; a non-loopback bind requires both
  `-rpcbind` and `-rpcallowip`, as in Core (`01`). The cookie file is created owner-only by default.
- **SE-071** The endpoint has no TLS, as Core's has none. Documentation names the supported ways to reach it from
  another host (a WireGuard tailnet, an SSH tunnel) and states that plain TCP across an untrusted network exposes
  credentials and the whole wallet.
- **SE-072** Failed authentication is rate-limited as Core does it (`01`), and logged without the attempted
  credential.
- **SE-073** What a peer without credentials can make the edge hold is bounded by Core's own limits (`01` TR-003
  to TR-013). Per connection: a receive buffer of one unfinished line and one read, about 72 KiB; a request body
  of at most 32 MiB; a send buffer that takes no further reply once more than 32 MiB wait in it. One case reads
  more than the 72 KiB, as in Core: a peer that reset its connection while its request is with a worker is read
  from until the kernel has nothing left for it, which is at most the socket's receive buffer. In total:
  `-rpcmaxconnections` connections, 16 by default, so about 512 MiB of request bodies at the worst and up to
  twice that in reserved memory while bodies grow; one request per connection with the workers and
  `-rpcworkqueue` of them waiting; `-rpcthreads` workers and two more threads. Connections over the cap wait in
  the kernel and cost the edge nothing. What such a peer can still do is what it can do to Core, and is stated,
  not hidden: hold every connection slot, since there is no limit per address; have those bodies allocated; hold
  the stop of the endpoint for up to 30 s with one connection that sends nothing (`01` TR-015); and, with the
  `http` debug category on, have log lines written as fast as it sends. A client with credentials can in addition
  ask for large replies and not read them, which costs 32 MiB and one reply per connection until the idle timeout
  ends it (`01` TR-010, TR-011). Verified by: the edge's spawn tests (step S11 of `docs/m0-plan.md`).

- **SE-074** What a client with credentials can make the edge hold and spend is bounded, and stated, per request
  and per batch (`01` TR-044, TR-101 to TR-106; as built at steps S12 and S13 of `docs/m0-plan.md`). What a peer
  without credentials can do is the business of Core's own limits (`01` TR-003 to TR-013).
  - *Memory, for one request on one worker.* Its body, at most 32 MiB. The scan of its top level: 24 bytes for
    each item of a batch, so about 400 MiB for a body of 16.7 million one-byte items, and up to twice that while
    the list grows. The `id` of the item in progress as a value tree, and for a method the edge answers or
    forwards its `params` as one: for hostile nesting, tens of times their text. Core holds the whole body as
    such a tree; the edge holds one item's at a time and drops a forwarded item's before it asks the node. For a
    forwarded item: one copy of its parameters, the node's reply of at most 256 MiB (`NODE_REPLY_MAX`), the
    client's reply as a second copy of it, and the send buffer as a third while the reply is handed over. For a
    batch: the entries made so far, at most 256 MiB (`BATCH_REPLY_MAX`) and one entry. All of it times
    `-rpcthreads`.
  - *Time, for one worker.* 250 ms for a failed login. For `stop`, its `wait`: any `int` of milliseconds, as in
    Core. For a forwarded call: up to 30 s of the node's refusals (`NODE_ADMIT_DEADLINE`) and 900 s for its reply
    (`NODE_REPLY_TIMEOUT`), twice for a read-only call that is sent again. For a long poll: no limit until the
    node answers or the edge is stopped, with a worker held and no place taken in the link's budget. For a batch:
    the sum over its items, and a body of 32 MiB holds more than a million of the shortest.
  - *What such a client can therefore do.* Hold every worker with long polls or with `stop`'s `wait`; fill the
    link's 8 places with slow calls, so that other clients' forwarded calls wait; have the edge allocate the
    above; and everything the methods themselves do (`01` section 2, "What a holder of credentials can do"). Core
    gives the same client the same or more: it bounds neither a reply nor a batch.
  - *Not bounded, and owed.* A call that is no long poll is not given up when the edge is stopped, so the edge's
    exit can wait for a node that does not answer for up to `NODE_REPLY_TIMEOUT`. And none of the memory above is
    counted across workers: the sum is `-rpcthreads` times one request's.

  Verified by: the edge's unit and spawn tests, for the two bounds that are numbers (`BATCH_REPLY_MAX` and
  `NODE_REPLY_MAX`, each reached with a small test value) and for the budget and the timeouts; the rest is read
  from the code, not measured.

- **SE-075** The launcher itself connects to the node's health listener, on loopback (`07` LA-064), and beyond that
  only to what the options name: the Tor control port of `-torcontrol`, with an explicit `-listenonion=1` (`07`
  LA-053), and the SOCKS proxies of `-proxy` and `-onion` (`07` LA-054). It asks each of these once, before the node
  starts, whether it lets the node in. The one secret that it sends is the password of `-torpassword`, and only to a
  control port that says it takes one. What answers is another program, perhaps on another machine, so the launcher
  MUST read at most 16 KiB of its answers, and MUST give each of them no more than 2 seconds for everything, connecting
  included. It uses nothing of an answer but whether the node is let in, and the path of Tor's cookie file. That path
  MUST be absolute and printable and name a regular file of 32 bytes. This is looked at before the file is opened,
  because opening something else can do something, and again at the file that is then open, for the path can have come
  to mean another one; the open does not wait, as that of a pipe can. The launcher does not read the cookie. Verified
  by: the tests of `rbw-launcher-core`.

## 10. Wallet-file safety

The rails are specified with their grounds in `05-wallet-file-format.md`. Their purpose here: a wallet created by
Core may hold funds this software has never been tested against. Until the file-format tests have run for a long
time, the default posture toward a wallet we did not create is suspicion:

- **SE-080** Copy before first open; audit before first write; refuse the whole wallet when any record is not
  understood; never advance the best-block record past what was scanned; never touch a record of unknown type.
- **SE-084** The pre-write copy is itself a wallet and is handled as one (`05` WF-170): outside the walletdir tree
  so nothing lists it as a wallet, owner-only, announced to the user, never including the journal, and deleted
  when the wallet is encrypted or its passphrase changes, so that no unencrypted copy outlives encryption. When the
  process dies before it has deleted it, or cannot delete it, the next load does. One case is left: a change of the
  passphrase goes on when the sidecar cannot be written, and when the process dies right after it, a copy under the old
  passphrase stays until the next change. A change is refused when an earlier deletion is still due and the sidecar
  cannot be written.
  After `encryptwallet` the wallet is closed and reopened, because the journal of an open wallet can still hold
  pre-encryption pages; Core does not do this, and that residue is stated in the user documentation.
- **SE-081** Never open a loaded `wallet.dat` through a second file descriptor in the same process (closing it
  would release the lock that keeps Core out).
- **SE-082** **Mainnet-keys gate.** Until M3's exit criteria are met, `rbw-walletd` refuses to create, load or import
  private keys on mainnet. The refusal is compiled in, not a configuration default: lifting it is a release decision
  recorded in `10-milestones.md`. Watch-only wallets on mainnet are allowed from M2. A wallet with private keys,
  encrypted or not, is refused on the copy that is audited before it is opened (`05` WF-170), and that copy is
  deleted, so that a refusal leaves no keys behind it. Copies that an earlier build made, which audited such a wallet
  and kept the copy, are not looked for: an operator removes them by hand, and nothing depends on them (`05` WF-170).
  Verified by:
  `a_wallet_with_private_keys_is_not_loaded_on_main` in `crates/rbw-wallet/src/tests/process.rs`.
- **SE-083** Mutual exclusion with a running Bitcoin Core is not something a file lock can prove. Core itself
  opens and closes a second descriptor on wallet files it inspects (`core:src/wallet/db.cpp:23-73`, `:126-142`),
  and POSIX advisory locks are dropped when any descriptor on the file is closed. Measured on Core 32.1: after
  its own `listwalletdir`, a second process obtains an exclusive lock on a wallet Core still has loaded, and
  Core never takes the lock back (`probe:lock-drop`; `05` §2.5). Four things stand between two writers, none sufficient alone:
  1. the datadir lock (`07`), which only helps when Core and we would share a datadir;
  2. the journal rule: a wallet whose `wallet.dat-journal` exists is treated as open elsewhere or left by a
     crash, and is refused unless our own open marker shows the previous opener was us and is gone (`05` WF-171,
     WF-172). Core keeps that file for as long as it has a wallet loaded (`probe:journal-life`);
  3. the wallet lock, and a test that it really excludes a second opener (`05` WF-174). That test is run by a
     helper the launcher starts: `rbw-walletd` may not exec, and doing it in-process would itself open a second
     descriptor;
  4. refusal of wallets on network and FUSE filesystems, where a same-host test proves nothing about another
     host, unless the operator opts in (`05` WF-174).
  Residual: a wallet Core has loaded and never written to since may have no journal; rule 2 then does not fire
  and rules 3 and 4 are all that is left. Verified by: `09` CF-045.

## 11. Secrets in the project's own workflow

- **SE-090** Tests, probes and labs use regtest or signet keys generated inside a throwaway VM. No test ever
  reads a real wallet, a real cookie or a real datadir. Probe output is structure only: names, lengths, counts,
  booleans; descriptor strings are masked before they are recorded.
- **SE-091** Tests and probes never run on a workstation; they run in Kata VMs. A private repository's jobs run on
  home runners only. One exception, as long as this repository is public: GitHub runs the quick check of four small
  crates (`.github/workflows/security.yml`) in a throwaway VM of its own, with a read-only token and no secret.
- **SE-092** A suspected vulnerability in rbitcoin found during this work is reported privately according to
  rbitcoin's `SECURITY.md`, on the owner's go, never as a public issue.

## 12. Residual risk, in one place

1. A full-RPC credential is total control (Core's model).
2. Unencrypted hot wallets store keys in plaintext (Core's default).
3. The node is trusted for chain validity.
4. Two C libraries run in the key-holding process.
5. The node learns which outpoints the wallet holds, and can record them if its RPC log is on.
6. No file lock can prove that Bitcoin Core does not have the same wallet open (SE-083).
7. Third parties' unconfirmed payments can lag on large mempools (`04` §11); never treat an unconfirmed payment as
   final in any case.
8. iced has no screen-reader bridge today; some users cannot verify addresses in the GUI without one (`08`).
9. The software is new. Its claim to hold funds rests on the tests of `09-conformance.md` and on outside review
   at M3, not on this document.
10. A peer without credentials can occupy every connection of the RPC endpoint and delay its stop, as with
    Core (SE-073).
11. A wallet process that never answers holds every call the edge must let the wallets see first
    (`sendrawtransaction`, `submitblock`, `submitpackage`, `generate*`, `invalidateblock`,
    `syncwithvalidationinterfacequeue`): the edge waits for each wallet with no limit (`rbw-edge-core` `wallets.rs`
    `Wallets::observe`), so after `-rpcthreads` such calls no client is served. Core waits there too
    (`core:src/node/transaction.cpp:109-126`), in one process; the split makes a stuck or compromised wallet
    process able to stop the others. Open: a bound on that wait, and what a call answers when a wallet passes it.
12. A compromised wallet process cannot make the launcher start shells without bound: `-walletnotify` commands are
    limited to 32 running at once and 60 per minute (`07` LA-127); more are dropped with a warning line. It can
    still start one shell per transaction the wallet genuinely reports, as Core does (`core:src/wallet/wallet.cpp:1172-1199`).
13. A child can no longer fill the disk through its log lines: at most 10,000 lines per child per minute reach
    `debug.log`, the rest are dropped and counted (`07` LA-214), and the queue between the reader thread and the
    loop holds at most 4096 lines. Core's own limit, `-logratelimit`, is another: 1 MiB an hour per source
    location, of unconditional lines only (`core:src/logging.h:66-68`, `core:src/init/common.cpp:43`). Ours
    covers every line of a child, debug categories too, and `-logratelimit=0` does not lift it (`07` LA-214).
14. A wallet process that was sent `shutdown` and does not exit is now killed after 60 s (`07` LA-010); the kill is
    logged and the wallet recovers from SQLite's journal on its next start. A wedged wallet can still hold the
    stop for those 60 s.
15. A wallet process is confined to its own folder, its per-wallet `rbw-wallet-state`/`rbw-wallet-copies`
    directories and a read-only `/proc` (§7), so it cannot open the cookie, the node's data or another wallet that
    lives outside its folder. What remains: (a) the wallet folder itself may hold other wallets' folders (the
    default wallet in the bare network datadir, or any folder that nests wallets, `05` §1.2) — the rule covers the
    whole folder, and Landlock has no way to carve out the sub-folders; (b) the files `backupwallet`, `restorewallet`
    and `exportwatchonlywallet` name are opened by the launcher for the process (SE-053), so a process taken over
    can write the descriptor of the call it is serving, which is what the call asked of it, and nothing else outside
    its rules; (c) writing files still gives a process
    programs by proxy — a line in the user's shell profile, a systemd user unit, or a `-walletnotify` command in
    `bitcoin.conf`, which the launcher runs — so "no `execve`" holds for the process, not for the user; (d) Landlock
    does not cover changing a file's mode, owner, times or extended attributes, so a wallet could make another
    wallet's file in its folder unreadable: a denial of service, not a read; on Landlock ABI 1 and 2 (Linux before
    6.2) it does not cover `truncate` either, and the filter does not deny it, so there a process can empty any
    file the user can write, outside its folder too (`rbw-sandbox` `handled_fs`); (e) a rule on a path that is a symbolic
    link covers the link's target, as Core follows a linked wallet folder. The process cannot reach another process
    (trace it, read or write it through `/proc`, take its descriptors, or signal it) wherever a kernel with Landlock
    and its scopes is in use; the `/proc` part holds only there (§7).
16. The wallet's proofs of its chain come from the node it trusts (`04` §4): every fetched block is checked against
    its header as Core checks a block without its chain (merkle root, no repeated transactions, the coinbase first,
    the witness commitment) and every accepted header must satisfy its own `nBits` and the chain's floor
    (CS-027, CS-028). That keeps a block consistent with itself and refuses a trivial target; it does not prove
    the chain. The floor is the genesis difficulty, about 2^32 hashes a header on mainnet, and nothing checks
    retargeting or chain work, so the node the wallet trusts can still give it blocks of its own making with
    payments that no other node has seen. A rescan's blocks are checked against their headers (CS-027), but those
    headers' work is not checked at all: CS-028 is the follower's. What a node can also do: give the wallet a
    different, honestly-mined fork than the one the rest of the network sees (the fork-choice input is the node's),
    lie in `estimatesmartfee` within the `-rbwmaxfeerate` ceiling, and make a filter "no" that is not the truth —
    the rescan spot-check (CS-042 rule 5) catches systematic lies, not one-off ones; fetch with the filter index
    disabled to rule even that out.
17. The restore and import paths trust the operator: a `restorewallet` of an attacker-supplied file or an
    `importdescriptors` of descriptors carrying private keys the attacker chose gives the attacker the keys or a view
    of the wallet. `restorewallet` carries a warning in the reply (`05` §1.7), the GUI confirms the consequence before
    either is called (`08` GU-913), and the wallet log records that one happened. What remains open:
    a user who ignores the warning, and descriptors that carry keys the GUI cannot see as such before import. There
    is no technical fix for choosing a bad counterparty.
18. Locked memory is best effort and partial (§7): a lock the kernel or an outer sandbox refuses leaves the secret
    swappable, and only the long-lived buffers of `rbw-keys` are locked — the temporary buffers a key passes through,
    libsecp256k1's stack copies and the IPC credential types are not (`SE-019`, `SE-051`). Every live locked buffer
    costs at least a page, so a process with many keys reaches `RLIMIT_MEMLOCK` and locks nothing further. Locked or
    not, each buffer is also a page of resident memory, part of a mapping, and five system calls, short-lived copies
    included (nine buffers for each position of `wpkh(xprv/84h/1h/0h/0/*)` derived from the private key, eleven for a
    `getnewaddress`, §7), where Core's 256 KiB arenas give a key 32 bytes. The locked-pool accounting of Core's
    `getmemoryinfo`, which says how much of the limit was used, is not built.
19. The launcher opens the paths of `backupwallet`, `exportwatchonlywallet` and `restorewallet` on the edge's word
    (SE-053). A compromised edge can therefore have the launcher open any path the user can, for writing (made if
    missing, never truncated by the launcher) or for reading, and hand it to a wallet process, as a client with a
    full-RPC credential can in Core (item 1); a wallet process cannot ask for a path at all. The launcher's open
    waits for the filesystem: one that hangs (a network mount that does not answer) holds the launcher's loop, and
    every child with it, until it answers. A pipe or a device never does: those are opened without waiting and not
    handed.
20. The edge and `rbw-chain` read the node's token file on a TCP link (SE-041), which the launcher does not build
    yet (sidecar mode, `07` §5). A read rule on the token's directory would let a process taken over through the
    network read everything beneath it, every wallet included when the token sits in a data directory or a home, so
    the directory is granted only when it holds nothing but the token at start, and otherwise the file alone (§7).
    What remains: (a) what is put later into a token's directory of its own is readable too; (b) elsewhere, a token
    replaced by a new file, as a cookie written afresh at each start of the node is, cannot be read until the edge
    and the chain start again, and until then the node's calls fail as with a wrong token (`01` TR-105); a token
    rewritten in place is read at once, and rbitcoin's own `rpc.token`, which the node reads again at every start
    and mints only when it is missing (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:166-184`), keeps its file; (c) a
    token whose directory is missing at start, or that is missing at start from a directory that holds other files,
    gets no rule and is never read until the process starts again (it says so in `debug.log`). A directory of its
    own for the token avoids (b) and (c).
21. Confinement fails open (§7). On a kernel without seccomp, or without Landlock or with it switched off, each
    process writes one warning line per mechanism it lacks to `debug.log` (`... not fully confined: ...`) and runs
    on without it: without Landlock, a wallet process, the edge and `rbw-chain` can read and write every file the
    user can (`rbw-util` still opens nothing while its filter holds); `-rbwallowfs` takes away the wallet's path
    rules and is logged the same way. Nothing makes such a start fail: `RBW_SANDBOX_REQUIRE=1` is read by the tests
    alone (`tools/check.sh` sets it, so that the gate cannot pass with nothing tried), not by any process of the
    product, and no option asks for confinement. What an operator has is that warning line at every start, and the
    kernel's own list of active security modules (`/sys/kernel/security/lsm`). Partly confined kernels are item
    15's: before Landlock ABI 3 (Linux 6.2) `truncate` is not covered (15 (d)), and before ABI 6 (Linux 6.12)
    signals and abstract unix sockets are not scoped.
22. The read-only `/proc` rule of each wallet process (the open marker reads `/proc/<pid>/stat` and the boot id, §7)
    opens all of `/proc` to reading. Landlock keeps from it only what the kernel guards with its ptrace check, which
    a process in a Landlock domain fails on any process outside it: another process's memory, environment,
    descriptors, memory map and executable. Readable are the command line, `status` and `stat` of every process
    `/proc` shows (the user's, and every other user's unless `/proc` is mounted with `hidepid`), and the host-wide
    files: the socket tables under `/proc/net` (every socket of the network namespace, the node's peers among them),
    the mounts, and the kernel's settings. A secret on some process's command line, such as a `-rpcpassword` given
    to the launcher on its command line rather than in `bitcoin.conf`, is readable by a wallet process that has been
    taken over (`rbw-sandbox` `tests/wallet_paths.rs`: the parent's command line is read, its environment is not).
