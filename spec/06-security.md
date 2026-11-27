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

## 3. The process split and its limits

```
rbw-edge      network-facing. Parses HTTP and the JSON-RPC envelope, authenticates, applies the whitelist,
              routes. Holds: listening sockets, client credentials, a node link for proxied calls, one socket
              to each loaded wallet's process. Holds NO wallet data.
rbw-chain     follows the node for every wallet: tip, blocks, filters, mempool. Holds the node link for that
              and a cache. Holds NO wallet data and no keys. Never listens. Never runs a command.
rbw-walletd   one process per loaded wallet. Holds that wallet's files, its engine and its keys. Confined to
              that wallet's own folder. No network at all. Receives only authenticated requests from the edge
              and chain data from rbw-chain, over inherited socketpairs. Never listens. Never runs a command.
rbw-launcher  parent of all. Reads configuration, resolves wallet names to paths, starts and stops children
              (a wallet process per wallet), and is the only process that runs external commands (notify
              hooks, the external signer).
```

- **SE-010** `rbw-edge` MUST NOT open any wallet file, and no wallet data (descriptor, address, key, label,
  transaction) may be held in it beyond the bytes of the request and reply in flight. It does not parse the
  parameters of wallet methods: it forwards the authenticated request with an identity envelope (authenticated
  user, source address, listener profile, wallet name from the path). The one exception is the wallet-lifecycle
  methods (`createwallet`, `loadwallet`, `unloadwallet`, `restorewallet`, `migratewallet`), from which it reads
  the wallet name and the load-on-startup flag so the launcher can start or stop the right process; the full
  request, passphrase included, still goes only to that wallet's process.
- **SE-011** A wallet process MUST NOT create a socket of any kind, MUST NOT execute a program, and MUST NOT open
  a path outside its own wallet folder. Its only channels are three descriptors inherited at start: to the
  edge, to `rbw-chain`, and to the launcher's broker.
- **SE-014** One wallet process serves exactly one wallet (decision of 2026-11-26). The launcher starts it for
  the folder Core's rules resolve the wallet name to (`05` §1.2), wherever on disk that is, and the process is
  confined to that folder before it reads a byte of it. Consequences: any path Core accepts works; a flaw
  exploited through one wallet's data reaches neither another wallet nor anything else on disk; one wallet's
  crash does not stop the others; and because the lock holder is a process that opens the file exactly once,
  nothing in our own software can drop that lock by inspecting wallet directories (the launcher lists them from
  another process). Verified by: `09` CF-048.
- **SE-015** `rbw-chain` holds no wallet data. It sends every block and every mempool transaction to every
  wallet process and so does not learn which ones mattered; what it does learn from a wallet process (outpoints,
  txids, block ranges) it MUST NOT log (`04` CS-007).
- **SE-012** External commands (`-walletnotify`, `-blocknotify`, `-startupnotify`, `-shutdownnotify`,
  `-alertnotify`, `-signer`) run only in `rbw-launcher`, with the hardening of `07-launcher.md`. The wallet
  process asks; the launcher runs.
- **SE-013** The protocol between the edge and a wallet process is the Core JSON-RPC request itself plus the envelope,
  using the shared `rbw-rpc-model` types. There is no second, private wallet API to design, fuzz and keep in step.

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
  describes the transaction it sent before using any signature from it.

## 6. The node link

- **SE-040** In managed mode and whenever co-located, `rbw-chain` and `rbw-edge` reach the node over the node's unix socket,
  whose protection is its file mode (`rbitcoin:docs/rpc.md:56-57`). No node credential then exists to leak.
- **SE-041** Over TCP the Bearer token is read from its file by the process that needs it, never passed in
  argv or environment, and never logged.
- **SE-042** The wallet trusts the node for validity and chain selection, as Core's wallet trusts its own node.
  It verifies what is cheap to verify and catches plain inconsistency: block parent linkage (`04` CS-021), the
  hash of a fetched block against the requested hash, a transaction's txid against the requested txid, the
  network's genesis hash (CS-002).
- **SE-043** The wallet is a guest in the node's RPC queue. The limits of `04` §9 are security requirements too:
  a rescan must not be able to starve the node's other clients.

## 7. Operating-system containment (Linux)

Partial mitigations, applied where the platform supports them, and described to users as partial.

| Mechanism | `rbw-edge` | `rbw-chain` | `rbw-walletd` (each) |
|---|---|---|---|
| Filesystem (landlock) | read: its config and cookie directory | read-write: its cache directory | read-write: its own wallet folder; nothing else |
| System calls (seccomp) | no `execve` | no `execve`, no `listen`/`accept` | no `execve`, no `socket`, no `ptrace` |
| Not dumpable, no core dumps | yes | yes | yes |
| Locked memory for secrets | n/a | n/a | best effort (`mlock`), with zeroize on drop |
| Network | listen addresses and the node link | the node link only | none |

- **SE-050** First-party crates are `#![forbid(unsafe_code)]`. The containment calls come from vetted crates, or
  from one small first-party crate that is the only place `unsafe` is permitted, reviewed line by line.
- **SE-051** Limits of zeroing are documented, not hidden: the key types of the libraries in use are `Copy`
  (`crate:secp256k1-0.29.1/src/key.rs:57-58`, `crate:bitcoin-0.32.102/src/bip32.rs:72-74`), so copies can remain
  on the stack and in registers after the owning value is cleared.
- **SE-053** Core accepts wallet names that are absolute paths, writes `backupwallet` to any destination and
  reads `restorewallet` from any source (`05` §1). All three work as in Core without widening any wallet
  process: a wallet at any path gets its own process confined to that path's folder (SE-014); a backup is
  written by the wallet process inside its own folder and moved to the destination by the launcher; a restore
  source is copied by the launcher into the new wallet's folder, where the hostile-file checks (`05` WF-173) run
  before the file is opened.
- **SE-052** The shipped systemd unit adds the usual sandboxing directives and restricts `rbw-walletd`'s network
  to the node address. Platforms without these mechanisms run without them and say so at startup.

## 8. Supply chain

- **SE-060** Two Cargo workspaces with separate lockfiles: the daemon workspace MUST NOT contain a GUI dependency.
  They are built in separate jobs with separate `CARGO_HOME` and target directories, and share no `[patch]`
  section or `.cargo/config.toml`.
- **SE-061** Each binary has a dependency budget: an explicit list of permitted crates, enforced in CI by
  `cargo deny` bans plus a check of `cargo tree`. Adding a crate to `rbw-walletd` is a reviewed change.
  Expected: `bitcoin`, `secp256k1`, `miniscript` (inner use only), `rusqlite` over a trimmed SQLite build, RustCrypto
  `aes`/`cbc`/`sha2`, `serde`, `serde_json`, `zeroize`, and the containment crates. No async runtime.
  `rbw-edge` adds `hyper` (HTTP/1 only) and `tokio`. Nothing else without a recorded reason.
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

## 10. Wallet-file safety

The rails are specified with their grounds in `05-wallet-file-format.md`. Their purpose here: a wallet created by
Core may hold funds this software has never been tested against. Until the file-format tests have run for a long
time, the default posture toward a wallet we did not create is suspicion:

- **SE-080** Copy before first open; audit before first write; refuse the whole wallet when any record is not
  understood; never advance the best-block record past what was scanned; never touch a record of unknown type.
- **SE-084** The pre-write copy is itself a wallet and is handled as one (`05` WF-170): outside the walletdir tree
  so nothing lists it as a wallet, owner-only, announced to the user, never including the journal, and deleted
  when the wallet is encrypted or its passphrase changes, so that no unencrypted copy outlives encryption.
  After `encryptwallet` the wallet is closed and reopened, because the journal of an open wallet can still hold
  pre-encryption pages; Core does not do this, and that residue is stated in the user documentation.
- **SE-081** Never open a loaded `wallet.dat` through a second file descriptor in the same process (closing it
  would release the lock that keeps Core out).
- **SE-082** **Mainnet-keys gate.** Until M3's exit criteria are met, `rbw-walletd` refuses to create, load or
  import private keys on mainnet. The refusal is compiled in, not a configuration default: lifting it is a
  release decision recorded in `10-milestones.md`. Watch-only wallets on mainnet are allowed from M2.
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
  home runners only.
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
