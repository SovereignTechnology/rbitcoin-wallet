# 08 GUI (T6: Bitcoin-Qt on Linux)

Requirement ids: `GU-`. Pins and citation forms: `00-overview.md` §11. Core is v32.1 at `f0de87f04062`; rbitcoin is
release v0.10.5 at `05e86055e`. The feature-by-feature matrix is `08-gui-parity.toml`: one row per user-visible
Bitcoin-Qt feature, with its Qt source, backend, RPC, behaviour beside a stock rbitcoin node and milestone. This
document holds the rules the rows refer to. Where the two disagree, this document wins.

`rbw-gui` is the desktop program. It does what Bitcoin-Qt does, in the way Bitcoin-Qt does it on Linux, and it also
shows the node's own statistics and edits the node's own settings. It is a client: everything it shows or changes
goes through Core's JSON-RPC, the launcher's control channel or the node's health routes.

## 0. Decisions made in this document

These are the drafter's choices where the plan is silent. Each needs the owner's review.

| # | Decision | Why |
|---|---|---|
| D1 | The GUI starts `rbw-launcher` in managed mode and gives it one end of a socketpair as its standard input, the control channel (`07` D14, LA-180). End of file on that channel starts the launcher's ordinary shutdown (LA-010). | Bitcoin-Qt's node lives and dies with its window (`core:src/qt/bitcoin.cpp:329-377`). A crashed GUI must not leave a headless node behind that the user never started on purpose. |
| D2 | A second mode, **attached**: the GUI connects to a `bitcoind` that is already running (ours or Bitcoin Core's), reads its cookie like `bitcoin-cli`, and starts nothing. Launcher-backed rows are then read-only with a reason. | The G0 and G1 exit gates run the same build against real Core 32.1 (`10-milestones.md`, CF-100). |
| D3 | GUI-only command-line options use a `-rbwgui-` prefix (`-rbwgui-attach=<datadir>`, `-rbwgui-rpcconnect=<host:port>`). | Mirrors `07` D3: never shadow a Core name. |
| D4 | GUI-local settings live in one file per network under `${XDG_CONFIG_HOME:-$HOME/.config}/<product>/`, with Qt's QSettings key names. The GUI never reads or writes `~/.config/Bitcoin`. | A Bitcoin-Qt on the same machine keeps its settings; same key names keep the mapping auditable. |
| D5 | Receive requests and BIP21 messages are stored in the wallet in Core's own record format through `rbw_` methods (§7). Against real Core they go to a GUI-local store. | Bitcoin-Qt stores both in the wallet through interfaces with no RPC (`core:src/wallet/interfaces.cpp:214-235`, `:269-273`). Same bytes in the same records means a wallet moved to Bitcoin-Qt keeps them. |
| D6 | Address-book deletion and changing a sending entry's address use `rbw_deleteaddressbookentry`; against real Core both are disabled with a reason. | Core has no RPC that deletes an address-book entry; Bitcoin-Qt calls `delAddressBook` (`core:src/qt/addresstablemodel.cpp:396-408`). |
| D7 | No fee extension. The GUI recomputes Qt's smart-fee label from public RPC plus wallet settings the launcher knows (§6). | Core's `GetMinimumFeeRate` is reproducible from `estimatesmartfee`, `getmempoolinfo` and `getnetworkinfo` (`core:src/wallet/fees.cpp:26-88`). |
| D8 | A send is previewed with `walletcreatefundedpsbt` and committed with `send` using the previewed inputs (`add_inputs=false`), change position and fee rate. | `send` stores the transaction in the wallet and broadcasts it, as `commitTransaction` does (`core:src/wallet/rpc/spend.cpp:1199-1228`); `sendrawtransaction` would bypass the wallet. |
| D9 | The Node tab writes rbitcoin keys as `rbwnode-<key>` settings through the launcher (`07` D4) No restart button: a changed setting shows Qt's restart-required label and applies at the next start (owner's decision, 2026-11-26). | The node reads its configuration only at start and has no reload: SIGHUP, SIGUSR1 and SIGUSR2 shut it down (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-242`). |
| D10 | Unlocking calls `walletpassphrase` with a timeout of at most 300 s and `walletlock` when the operation ends. | Qt relocks when its unlock context ends (`core:src/qt/walletmodel.cpp:429-463`); the RPC needs a timeout (`core:src/wallet/rpc/encrypt.cpp:24`, `:64-66`). |
| D11 | In managed mode the launcher turns on the node's health listener on loopback with `metrics`, and reports its address over the control channel. | During catch-up the node's RPC is not bound and only the health listener answers (`rbitcoin:docs/operator/operations.md:547-560`). |
| D12 | The peer table polls at most once per second with one call in flight, not Qt's 250 ms. | The node serves 16 RPC calls in flight for every client (`rbitcoin:docs/operator/operations.md:125`); a GUI must not compete with LND or the wallet. |
| D13 | Address validation and message verification are done in the GUI. | Addresses are secret-grade and must not reach a node method (SE-001); rbitcoin has no `verifymessage` (absent from `rbitcoin:docs/rpc.md:162-206`). |
| D14 | The console history filter is Core's eight methods plus `importdescriptors` and `descriptorprocesspsbt`. | Their descriptors may carry private keys; Core's list includes neither (`core:src/qt/rpcconsole.cpp:75-83`). |
| D15 | Mempool "Memory usage" is relabelled "Size (virtual bytes)" on rbitcoin. | rbitcoin's `usage` is the virtual size, not memory (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:56`). |
| D16 | "Debug log file" opens the launcher's `debug.log`; a second button opens the managed node's `node.log`. | The node's log is its own file (`07` D17). |
| D17 | Where a screen exists in Bitcoin-Qt, the GUI's English source strings are Qt's strings verbatim. | Core's translation catalogues (§8, S10) can then be imported instead of retranslated. |
| D18 | The "Client version" row shows the GUI's version; the node's version is read from its user agent. | The GUI is the client; rbitcoin's integer `version` is a 190000 shape floor (`rbitcoin:docs/rpc.md:18-21`). |

## 1. Principles and architecture

```
+------------------------------------------------------------------+
| rbw-gui (iced)                                                   |
| holds: one RPC credential; a passphrase while it is in transit   |
| never: keys, wallet files, the walletdir, the node's store       |
+------+--------------------------+-----------------------+--------+
       | Core JSON-RPC            | control channel       | GET /readyz /progress /metrics
       | HTTP, Basic auth,        | (inherited socketpair:| loopback HTTP, no auth
       | loopback                 |  settings, lifecycle, | (managed mode, D11)
       |                          |  paths, signer)       |
+------v-------+          +-------v----------------+   +--v---------------------+
| rbw-edge     |<---------| rbw-launcher           |-->| stock rbitcoin-node     |
| auth, routes | starts   | child of the GUI,      |   | health listener         |
+--+--------+--+          | parent of the others;  |   +--^-----------------^----+
   |        |             | settings.json, confs,  |      |                 |
   |        |             | the only exec process  |      |                 |
   |        |             +------------------------+      |                 |
   |        | node methods: byte pass-through             |                 |
   |        +---------------------------------------------+                 |
   | wallet methods (socketpair)                                            |
+--v-----------+  node RPC (unix socket)                                    |
| rbw-walletd  |------------------------------------------------------------+
+--------------+
```

Attached mode (D2) is the same picture without the launcher and the health routes; the edge may be Bitcoin Core.

- **GU-101** The GUI MUST reach wallet and node only through Core JSON-RPC on the endpoint, the launcher's control
  channel, and the node's health routes. It MUST NOT link wallet or node code, open the walletdir, a wallet file,
  the node's store or its unix socket. *Verified by:* `against-core: g0-g1-session` (the whole G0 and G1 parity
  set scripted against Bitcoin Core 32.1 in attached mode, no launcher, no health routes); `probe: gui-file-access`
  (a scripted G1 session under `strace -f -e trace=openat,connect`: no path under the walletdir or the node
  datadir, no connect to the node socket).
- **GU-102** Every feature whose backend is `rbw-extension` MUST have a written behaviour against real Core (§7),
  and the GUI MUST detect the extension by calling it once and treating "Method not found" (-32601) as "real Core".
  That is no guess about our own endpoint: it MUST have all methods of §7 from its first release on.
  *Verified by:* `against-core: g0-g1-session`.
- **GU-103** Methods the GUI adds MUST be in the `rbw_` namespace; state the GUI adds MUST be GUI-local. The GUI MUST
  NOT send a Core method a parameter Core does not define. *Verified by:* `probe: gui-rpc-trace` (every request of
  a G1 session logged by a test edge; names checked against Core's `help` plus §7, parameters against Core's
  argument tables).
- **GU-104** The GUI MUST connect only to loopback or a unix socket, and offers no remote node management. A host is an
  address or `localhost`, which is `127.0.0.1` and then `::1`; no other name is looked up, for a name server that is
  asked for it learns of the node. *Verified by:* `probe: gui-file-access` (no non-loopback `connect`), unit tests of
  `rbw-gui-link`.
- **GU-109** In attached mode the GUI MUST find the endpoint and its credential as `bitcoin-cli -datadir=<datadir>` does
  (`core:src/bitcoin-cli.cpp:1155-1216`): from the node's `bitcoin.conf`, read by the rules of `07` §2, with
  `rpcconnect`, `rpcport`, `rpccookiefile`, `rpcuser` and `rpcpassword`, and Core's defaults. `-rbwgui-rpcconnect` comes
  before the file. Files that the configuration includes count, as they do for the node; `bitcoin-cli` leaves them out.
  A line of the file that is wrong is named by its number alone: Core's text repeats the line, and a password may stand
  in it. *Verified by:* unit tests of `rbw-gui-link`, `against-core: g0-g1-session`.
- **GU-105** In managed mode the GUI MUST start exactly one launcher per network datadir, pass it the control
  channel as an inherited descriptor and nothing secret on argv or in the environment, and MUST NOT signal any other
  process. *Verified by:* `simulator: managed-start` (process tree and `/proc/<pid>/cmdline` and `environ` key names
  of the launcher checked; no secret-shaped value).
- **GU-106** When the control channel closes, the launcher MUST shut down per LA-010 (D1). *Verified by:*
  `simulator: gui-crash` (GUI killed; launcher, edge, walletd and node exit cleanly; no pid file left).
- **GU-107** Milestones are those of `10-milestones.md`: G0 the shell, launcher integration, node window,
  statistics, Options with the Node tab, and the intro, with no wallet; G1 the wallet views on regtest and signet
  and PSBT creation; G2 encryption, sign and verify, PSBT operations, external signer, fee bumping, tray,
  notifications, URIs, autostart, translations and the remaining options and arguments. Each matrix row carries
  its milestone. *Verified by:* the milestone exit gates of `10-milestones.md`.
- **GU-108** The GUI MUST NOT present itself as Bitcoin Core, Bitcoin-Qt or part of rbitcoin (`00-overview.md` §1,
  N9). Where Qt shows `CLIENT_NAME` or its own icon (window title, `display.window_title`; About, `menu.about`;
  splash; tray tooltip; the desktop entry and its icon), the GUI shows this project's name and icon. The About dialog
  and the first-run intro MUST say that the GUI is unofficial and experimental, that neither project's developers make
  or endorse it, and that it is not for real funds; until the mainnet-keys gate is lifted (`06` SE-082) the intro
  says so on every start on mainnet. Texts Qt shows that a client or a user matches on (RPC errors, the scam warning
  of the console) are kept as Qt's. *Verified by:* `simulator: identity-texts` (window title, About, intro, splash,
  tray tooltip and desktop entry read for the notice and for the absence of "Bitcoin Core" as the application's own
  name).

## 2. Matching Bitcoin-Qt on Linux

| Aspect | Bitcoin-Qt v32.1 | This GUI |
|---|---|---|
| Data directory default | `$HOME/.bitcoin/` (`core:doc/files.md:31`) | the launcher's default, `${XDG_DATA_HOME:-$HOME/.local/share}/<product>` (`07` D15), reported over the control channel |
| `settings.json` | in the net datadir; read-write settings from the GUI or RPC (`core:doc/files.md:74`); Qt writes `dbcache`, `par`, `spendzeroconfchange`, `signer`, `natpmp`, `listen`, `server`, `prune`, `proxy`, `onion`, `lang` there (`core:src/qt/optionsmodel.cpp:36-57`) | same file, names and encodings; written only by the launcher on the GUI's request (`07` D14) |
| `bitcoin.conf` | never written by the software (`core:doc/files.md:66`), except that Open Configuration File creates it empty when missing (`core:src/qt/guiutil.cpp:440-462`) | same |
| GUI settings | `QSettings`, platform location (`core:doc/files.md:101-103`); organisation `Bitcoin`, application `Bitcoin-Qt` with `-testnet`, `-testnet4`, `-signet`, `-regtest` suffixes (`core:src/qt/guiconstants.h:49-55`, `core:src/qt/networkstyle.cpp:18-24`, `core:src/qt/bitcoin.cpp:553-557`) | own file per network (D4); same key names |
| Reset backup | `guisettings.ini.bak` in the datadir (`core:doc/files.md:69`, `core:src/qt/optionsmodel.cpp:281-307`) | same name and place |
| Intro | shown when the datadir does not exist, with `-choosedatadir`, after a reset, never with `-datadir`; stores `strDataDir`; creates the directory and `wallets/`; prune choice (`core:src/qt/intro.cpp:125-140`, `:156-189`, `core:src/qt/forms/intro.ui:14-248`) | same; the launcher looks at the paths and makes the directory (`07` LA-180), and has the space figures (LA-056) |
| Autostart | `$XDG_CONFIG_HOME/autostart`, else `$HOME/.config/autostart` (`core:src/qt/guiutil.cpp:588-591`); `bitcoin.desktop` on main, `bitcoin-<chain>.desktop` otherwise (`:597-600`); `Type=Application`, `Name=Bitcoin` or `Bitcoin (<chain>)`, `Exec=<exe> -min -chain=<chain>`, `Terminal=false`, `Hidden=false` (`:640-650`); a file with `Hidden=true` reads as off (`:606-614`) | same location and contents, own file name (GU-205) |
| `bitcoin:` URIs | parsed by `parseBitcoinURI` (`core:src/qt/guiutil.cpp:149-203`); from the command line and from a second start over a local socket named `BitcoinQt` plus a hash of the net datadir, 1000 ms timeout (`core:src/qt/paymentserver.cpp:35-54`, `:92-152`); queued until the wallet is ready (`:174-196`) | same flow, own socket name (GU-207) |
| Scheme registration | no `.desktop` file or `x-scheme-handler/bitcoin` entry in the source tree (searched at the pin) | the package ships one (GU-208) |
| Tray | `QSystemTrayIcon` when the platform has one; menu Show/Hide, Send, Receive, Sign, Verify, Options, Node window, Quit (`core:src/qt/bitcoingui.cpp:894-988`, `:726-733`); tray options disabled without a tray (`core:src/qt/optionsdialog.cpp:196-201`) | same; spike S3 |
| Notifications | freedesktop notifications over D-Bus when built `WITH_DBUS` (on by default on Linux, `core:CMakeLists.txt:128`; `core:src/qt/notificator.cpp:33-57`, `:142-194`), else the tray balloon (`core:src/qt/notificator.h:47-51`) | same order; spike S3 |
| `-resetguisettings`, `-choosedatadir`, `-lang`, `-min`, `-splash` | registered by `SetupUIArgs` (`core:src/qt/bitcoin.cpp:470-478`); language order system, stored, `-lang` (`:96-109`); splash (`:646-647`) | same names and meanings |
| Window state | `MainWindowGeometry` (`core:src/qt/bitcoingui.cpp:98-102`, `:241-242`); node window geometry, splitter and table headers (`core:src/qt/rpcconsole.cpp:450-467`, `:564-578`); transaction and request table headers (`core:src/qt/transactionview.cpp:149`, `:196`; `core:src/qt/receivecoinsdialog.cpp:62`, `:116`); coin control mode and sort (`core:src/qt/coincontroldialog.cpp:114-134`); send fee section (`core:src/qt/sendcoinsdialog.cpp:119-133`, `:209-230`); console font size (`core:src/qt/rpcconsole.cpp:59`) | same keys in the GUI-local file |
| Console history | in memory only: the console's `QSettings` uses are geometry and font size (`core:src/qt/rpcconsole.cpp:450`, `:564`, `:815`) | same |
| Shutdown | `requestShutdown` hides windows, shows "%1 is shutting down…" / "Do not shut down the computer until this window disappears." and waits (`core:src/qt/bitcoin.cpp:329-377`, `core:src/qt/utilitydialog.cpp:143-152`) | same window; the launcher stops the stack (GU-904) |

- **GU-201** The GUI MUST NOT default to, create, read or write `$HOME/.bitcoin` or `~/.config/Bitcoin`. An explicit
  `-datadir` given by the user is passed to the launcher unchanged (`07` D18). *Verified by:* `probe: gui-file-access`
  with a fresh `$HOME` (neither path exists afterwards).
- **GU-202** The intro MUST appear under Qt's conditions and store the chosen directory as Qt does, passing
  `-datadir` to the launcher only when it differs from the default. *Verified by:* `simulator: intro-first-run`,
  `simulator: intro-choosedatadir`.
- **GU-203** GUI-local settings MUST use the key names of the "Window state" row and of §3, so a reviewer can map each
  to Qt. *Verified by:* `probe: gui-settings-keys` (keys in the file after a scripted session, compared with the list
  in this document).
- **GU-204** Options that Bitcoin-Qt stores in `settings.json` MUST be stored there, under the same names and value
  encodings (`dbcache`, `par` and `prune` as strings; `proxy`, `onion` as `host:port` strings), by the launcher.
  *Verified by:* `against-core: settings-json-roundtrip` (a `settings.json` written by our stack loads in Bitcoin-Qt
  32.1 showing the same Options values, and the reverse).
- **GU-205** "Start on system login" MUST write an XDG autostart file in Qt's directory with Qt's keys, `-min`, and
  the chain argument, named `<product>.desktop` or `<product>-<chain>.desktop`, never `bitcoin*.desktop`; `Hidden=true`
  MUST read as off. *Verified by:* `simulator: autostart` (file content and name checked; Bitcoin-Qt's file
  untouched).
- **GU-206** `bitcoin:` URIs MUST follow `parseBitcoinURI`: the scheme without `//`, `amount` in BTC, `label`,
  `message`; an unknown `req-` parameter makes the URI invalid; other unknown parameters are ignored; BIP70
  (`r=`) is refused as in Core, and `bitcoin://` gets Core's error (`core:src/qt/paymentserver.cpp:184-238`). A URI is only ever a prefill for the Send
  tab; the GUI MUST NOT send without the user's confirmation. *Verified by:* `simulator: uri-corpus` (Core's
  `src/qt/test/uritests.cpp` cases ported, plus a fuzz target per SE-030).
- **GU-207** The single-instance socket MUST be a unix socket in `$XDG_RUNTIME_DIR` named with the product prefix and a
  hash of the net datadir, never `BitcoinQt…`. A second start sends its URIs within 1000 ms and exits; a stale socket
  is removed by the instance that will listen. Messages over 64 KiB are dropped. *Verified by:*
  `simulator: single-instance` (second start hands over a URI; a running Bitcoin-Qt never receives it).
- **GU-208** The package MUST ship a `.desktop` file declaring `MimeType=x-scheme-handler/bitcoin;` and MUST NOT make
  itself the default handler; choosing it is the user's or the desktop's act. *Verified by:* `probe: package-desktop`.
- **GU-209** `-resetguisettings` MUST behave as Reset Options (§3.4) and then show the intro. `-choosedatadir`,
  `-lang`, `-min` and `-splash` MUST behave as in Qt. *Verified by:* `simulator: cli-gui-args`.
- **GU-210** A wrong-typed `settings.json` value MUST give Qt's "Could not read setting" error; an unreadable file
  Qt's reset-or-abort question; an unwritable one Qt's fatal message (`core:src/qt/bitcoin.cpp:154-184`,
  `core:src/qt/optionsmodel.cpp:226`). *Verified by:* `simulator: settings-errors`.
- **GU-211** Closing the main window MUST follow Qt: minimize on close when that option is on, minimize to tray when
  that option is on and a tray exists, otherwise quit (`core:src/qt/bitcoingui.cpp:1346-1399`). *Verified by:*
  `simulator: close-minimize`.
- **GU-212** The console history MUST stay in memory only. *Verified by:* `probe: gui-settings-keys` (no history key
  or file).

## 3. Options the Core way

### 3.1 Every option

"Restart" is Qt's: whether the option sets the restart flag (`core:src/qt/optionsmodel.cpp:504-694`) and the warning
(`core:src/qt/optionsdialog.cpp:247-265`). "Here" is where our value goes, or why the control is disabled. Persistence
"QS" means Qt's `QSettings` key, kept as a GUI-local key (D4).

| Tab | Option (Qt label) | Type | Qt default | Qt persistence | Restart | Here: rbitcoin key or reason |
|---|---|---|---|---|---|---|
| Main | Start %1 on system login | bool | off (no file) | XDG autostart file (`core:src/qt/guiutil.cpp:581-654`) | no | same file, own name (GU-205) |
| Main | Prune block storage to | bool | off | `settings.json` `prune` (`core:src/qt/optionsmodel.cpp:80-108`) | yes | `prune_seqsigwit=1`; once the datadir is pruned the box is checked and disabled: "This node cannot stop pruning once it has pruned." (`rbitcoin:crates/rbitcoin-query/src/lib.rs:1447-1450`) |
| Main | (prune size) GB | int | 2 GB (`core:src/qt/guiconstants.h:61`) | `settings.json` `prune` in MiB | yes | no equivalent, disabled: "rbitcoin prunes witness data older than 288 blocks and has no size target." (`rbitcoin:docs/operator/operations.md:97`; `07` D11) |
| Main | Size of database cache (MiB) | int | per `core:src/node/caches.cpp:30-45` | `settings.json` `dbcache` | yes | no equivalent, disabled: "rbitcoin has no database cache setting." (no such key, `rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2163`) |
| Main | Number of script verification threads | int | 0, auto (`core:src/node/chainstatemanager_args.h:14`) | `settings.json` `par` | yes | no equivalent, disabled: "rbitcoin has no script thread setting." (same; `rbitcoin:scripts/core-functional/bitcoind:177-179`) |
| Main | Enable RPC server | bool | off | `settings.json` `server` | yes | the GUI's own link is always on; the box controls the edge's TCP listener for other clients (`01`) |
| Wallet | Subtract fee from amount by default | bool | off | QS `SubFeeFromAmount` | no | GUI-local |
| Wallet | Enable coin control features | bool | off | QS `fCoinControlFeatures` | no | GUI-local |
| Wallet | Spend unconfirmed change | bool | on (`core:src/wallet/wallet.h:126`) | `settings.json` `spendzeroconfchange` | yes | `rbw-walletd` option, via the launcher |
| Wallet | Enable PSBT controls | bool | off | QS `enable_psbt_controls` | no | GUI-local |
| Wallet | External signer script path | path | empty | `settings.json` `signer` | yes | the launcher's exec broker runs it (SE-012) |
| Network | Map port using PCP or NAT-PMP | bool | on (`core:src/mapport.h:8`) | `settings.json` `natpmp` | no, applied at once | no equivalent, disabled: "rbitcoin does not map ports." (no such key; `07` D12) |
| Network | Allow incoming connections | bool | on (`core:src/net.h:79`) | `settings.json` `listen` | yes | off writes `no_listen=1` (`rbitcoin:docs/operator/operations.md:70`) |
| Network | Connect through SOCKS5 proxy (default proxy) + Proxy IP + Port | bool, host, port | off, 127.0.0.1:9050 (`core:src/qt/optionsmodel.cpp:31`) | `settings.json` `proxy` | yes | `proxy=HOST:PORT` (`rbitcoin:docs/operator/operations.md:78`) |
| Network | Used for reaching peers via: IPv4, IPv6, Tor | read-only | | | | `getnetworkinfo.networks[].proxy` (`rbitcoin:docs/rpc.md:171`) |
| Network | Use separate SOCKS5 proxy to reach peers via Tor onion services + IP + Port | bool, host, port | off, 127.0.0.1:9050 | `settings.json` `onion` | yes | `onion=HOST:PORT` (`rbitcoin:docs/operator/operations.md:79`) |
| Window | Show tray icon | bool | on | QS `fHideTrayIcon` (inverted) | no | GUI-local |
| Window | Minimize to the tray instead of the taskbar | bool | off | QS `fMinimizeToTray` | no | GUI-local |
| Window | Minimize on close | bool | off | QS `fMinimizeOnClose` | no | GUI-local |
| Display | User Interface language | enum | system | `settings.json` `lang` | yes | `lang`, via the launcher |
| Display | Unit to show amounts in | enum | BTC | QS `DisplayBitcoinUnit` | no | GUI-local |
| Display | Third-party transaction URLs | string | empty | QS `strThirdPartyTxUrls` | yes | GUI-local; restart of the GUI only |
| Display | Font in the Overview tab | enum | embedded (`core:src/qt/optionsmodel.h:133`) | QS `FontForMoney` | no | GUI-local |
| (menu) | Settings > Mask values | bool | off | QS `mask_values` | no | GUI-local |

QSettings defaults: `core:src/qt/optionsmodel.cpp:175-257`. Tray rows are only mapped when a tray exists
(`core:src/qt/optionsdialog.cpp:310-311`). The Wallet tab is hidden without a wallet (`:134-139`); G0 builds have none.

### 3.2 The restart flow

Bitcoin-Qt does not restart anything when an option changes:

1. Changing a restart option shows, in red, "This change would require a client restart." for 10 seconds
   (`core:src/qt/optionsdialog.cpp:408-431`).
2. After OK, the model's restart flag is set (`core:src/qt/optionsmodel.cpp:705-715`) and every later opening of the
   dialog shows "Client restart required to activate changes." until the program restarts
   (`core:src/qt/optionsdialog.cpp:222-226`).
3. Only Reset Options asks to confirm and then quits (§3.4).

- **GU-301** The Options dialog MUST reproduce steps 1-3 with Qt's strings and timing, for exactly the options Qt
  flags. It MUST NOT restart the node on OK. *Verified by:* `simulator: options-restart-flow`.
- **GU-302** A restart that the user wants is Quit and start again, as in Qt. The GUI MUST NOT offer a control
  that restarts the node, on the Node tab or anywhere else (D9). *Verified by:* `simulator: options-restart-flow`.
- **GU-303** In attached mode every launcher-backed option MUST be read-only with the tooltip "Set by the running
  node's own configuration." *Verified by:* `against-core: g0-g1-session`.

### 3.3 Overridden by the command line

Qt lists every option whose `settings.json` value is ignored because the command line sets it, as
"Options set in this dialog are overridden by the command line:" followed by `-name=value` entries or "none"
(`core:src/qt/forms/optionsdialog.ui:814`, `core:src/qt/optionsmodel.cpp:154-157`, `:216-229`).

- **GU-304** The launcher MUST report, for every option of §3.1 and every Node-tab key, whether its stored value is
  ignored and which argument overrides it, with Core's precedence (`07` D4); the GUI shows Qt's line, with the
  Node-tab keys as `-rbwnode-<key>=value`. *Verified by:* `simulator: options-overridden` (each option set on the
  command line and in the dialog).

### 3.4 Open Configuration File and Reset Options

- **GU-305** "Open Configuration File" MUST ask "Configuration options" / "The configuration file is used to specify
  advanced user options which override GUI settings. Additionally, any command-line options will override this
  configuration file." with Continue and Cancel, create the file if missing, open it with the desktop's handler, and
  on failure show "The configuration file could not be opened." (`core:src/qt/optionsdialog.cpp:355-377`,
  `core:src/qt/guiutil.cpp:440-462`). The file is the launcher's `bitcoin.conf`. A second entry, "Open node
  configuration", opens the generated node conf read-only. A file the GUI creates MUST be mode 0600. *Verified by:*
  `simulator: open-config`.
- **GU-306** "Reset Options" MUST ask "Confirm options reset" with "Client restart required to activate changes.",
  "Current settings will be backed up at "%1"." and "Client will be shut down. Do you want to proceed?"
  (`core:src/qt/optionsdialog.cpp:327-353`); on Yes it backs up the GUI settings to `guisettings.ini.bak`, asks the
  launcher to reset `settings.json` (Node-tab keys included), removes the autostart file and quits
  (`core:src/qt/optionsmodel.cpp:281-307`). *Verified by:* `simulator: options-reset`.

## 4. The Node tab

### 4.1 Rules

The Options dialog gains a sixth tab, "Node", for the node's own keys. The keys are the ones the node's conf parser
accepts (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2163`, 117 strings: 113 keys, two aliases and two refused
names). The node reads its conf once at start; CLI overrides conf (`rbitcoin:docs/operator/operations.md:163`); an
unknown key stops it (`rbitcoin:crates/rbitcoin-node/src/config.rs:1465-1470`); it has no reload, since SIGHUP is a
shutdown (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-242`).

- **GU-401** Node-tab values MUST be written through the launcher as `rbwnode-<key>` settings in `settings.json`
  (`07` D4, LA-184); the GUI never writes the node conf. Every key needs a node restart; the tab shows Qt's restart
  messages (§3.2) for every change. *Verified by:* `simulator: node-tab-write` (value set, `settings.json` and the
  generated conf inspected, node restarted, effect checked with the matching RPC or `/metrics`).
  Each value has one name. A key that a Core option sets has no `rbwnode-` name, and the tab does not show it: two
  names would need a rule about which one counts, and the user would have to know it.
- **GU-402** The key table below belongs to one node release and is built into the launcher and the GUI alike. The tab
  can only be used with a launcher of the same build (GU-407), which starts no other release than its table's (`07`
  LA-060), so it never meets a node that the table does not fit. *Verified by:* `simulator: node-tab-unknown-release`
  (the launcher's refusal, as the window shows it).
- **GU-403** Each table release MUST be checked against the node binary it names before it ships: a regtest conf that
  sets every key of the table to a valid value must start the node, and a conf with one made-up key must fail with
  the node's unknown-key error. A key the binary knows and the table lacks is found only by review until upstream
  publishes its keys (`11` U7). *Verified by:* `probe: node-conf-keys` (Kata VM, pinned binary).
- **GU-404** Values MUST be validated in the GUI with the node's rules before saving (ranges and forms of the
  table); a value the node would refuse is never saved. A setting that needs another one, such as an onion service
  without its listener, cannot be changed until that one is there, and the tab says what is missing. What only shows at
  the start (a busy port, an unreadable file) the launcher settles there (`07` LA-058). *Verified by:*
  `simulator: node-tab-validation`.
- **GU-405** "never" keys MUST NOT appear, be read back or be written by the GUI. Secret keys
  (`tor_control_password`, `sv2_tp_authority_sec`) MUST NOT be displayed even if set elsewhere. *Verified by:*
  `probe: gui-rpc-trace` and a review of the control-channel messages.
- **GU-406** Keys marked with a warning MUST show it before saving. No key of the tab is one-way: `-prune` is on the
  Main tab. *Verified by:* `simulator: node-tab-warnings`.
- **GU-407** In sidecar or attached mode the tab has, in place of the settings, "This node's configuration is managed
  outside this program."; the runtime actions (§4.3) stay. *Verified by:* `simulator: node-tab-sidecar`.
- **GU-408** Each value MUST have one editor. The tab does not show a key that a Core option sets, and says where those
  are: on the other tabs, and under Bitcoin Core's names in `bitcoin.conf`. *Verified by:* `simulator: node-tab-write`.

### 4.2 Key table

Shown: **shown** in the tab; **adv** behind an "Advanced" switch; **Core**: a Core option sets it (`07` §3), under that
option's name alone and not in the tab; **no**: not offered, see below; **never** (launcher-owned, secret, test or
alias). Restart: every key needs a node restart (§4.1). Defaults are the node's, from
`rbitcoin:docs/operator/operations.md` at the line given, unless another source is named. Types: bool, int, path,
addr (`IP:PORT`), list (repeatable), str, hex, btc (amount).

The keys with **shown** and **adv** are 35, and the program has them, with their limits, in one table that the launcher
and the interface share (`crates/rbw-node-keys`). Two keys that no Core option sets are not offered. `trust_peer` makes
of the node a follower of one peer that listens to nobody, takes no nodes from `-seednode` and refuses every other
`addnode`: under the options that the launcher writes beside it, it would mostly end the node's start. `relay` acts
only with `blocks_only`, which the launcher never writes (`07` `-blocksonly`).

| Key | Type | Default | Group | Restart | Warning | Shown |
|---|---|---|---|---|---|---|
| `listen` | list addr | node default bind (:69-70) | Network | node | | Core |
| `no_listen` | bool | off (:70) | Network | node | | Core |
| `no_discover` | bool | off: discover on (:72) | Network | node | | Core |
| `discover_from_peers` | bool | off (:73) | Network | node | announces our IP as peers see it (:73) | Core |
| `only_net` | list enum ipv4/ipv6/onion/i2p/cjdns | all (:74) | Network | node | can leave the node with no reachable peers | Core |
| `connect` | list addr | none (:76) | Network | node | | Core |
| `trust_peer` | addr | unset (:77) | Network | node | that peer becomes the only dial target; listen off, no inbound (:77) | no |
| `seed_node` | list host | none (:143) | Network | node | | Core |
| `no_seeds` | bool | off (:94) | Network | node | | Core |
| `external_ip` | list endpoint | empty (:142) | Network | node | | Core |
| `max_outbound` | int | 16 (:87) | Network | node | | Core |
| `max_inbound` | int | 200 (:88) | Network | node | | Core |
| `peer_timeout` | int s | net default; 0 refused (:141) | Network | node | | Core |
| `asmap` | path | `{datadir}/ip_asn.dat` if present (:93) | Network | node | | Core |
| `cjdns_reachable` | bool | off (:75) | Network | node | | Core |
| `ua_comment` | str | empty (:159) | Network | node | | Core |
| `proxy` | addr | unset (:78) | Proxy, Tor, I2P | node | | Core |
| `onion` | addr | unset (:79) | Proxy, Tor, I2P | node | | Core |
| `proxy_randomize` | bool | on (:80) | Proxy, Tor, I2P | node | | Core |
| `tor_control` | addr | unset; bare → 127.0.0.1:9051 (:81) | Proxy, Tor, I2P | node | | Core |
| `tor_control_cookie` | path | `/run/tor/control.authcookie` with `tor_control` and no password (:82) | Proxy, Tor, I2P | node | | Core |
| `tor_control_password` | str | unset (:83) | Proxy, Tor, I2P | node | secret | never |
| `listen_onion` | bool | off (:71) | Proxy, Tor, I2P | node | needs `tor_control` and `max_inbound` > 0 (:71) | Core |
| `i2p_sam` | addr | unset; bare → 127.0.0.1:7656 (:84) | Proxy, Tor, I2P | node | | Core |
| `i2p_accept_incoming` | bool | off (:85) | Proxy, Tor, I2P | node | | Core |
| `trusted` | bool | off (:132) | Permissions and relay | node | | adv |
| `always_relay` | bool | off (:133) | Permissions and relay | node | | adv |
| `relay` | bool | off (:134) | Permissions and relay | node | | no |
| `net_permission` | list spec | empty (:135) | Permissions and relay | node | | Core |
| `net_permission_bind` | list spec | empty (:136) | Permissions and relay | node | `v1` takes plaintext P2P; loopback preferred (:136) | Core |
| `net_permission_relay` | bool | on (:137) | Permissions and relay | node | | Core |
| `net_permission_force_relay` | bool | off (:138) | Permissions and relay | node | | Core |
| `blocks_only` | bool | off (:129) | Permissions and relay | node | loses its peers: `07` `-blocksonly`, `11` U30 | never |
| `prefill_compact` | bool | on (:130) | Permissions and relay | node | | adv |
| `mempool_size_mb` | int | 300, in 10^6 weight units, not MiB (:89) | Mempool and policy | node | unit is weight (:89) | Core |
| `mempool_expiry` | int h | hub default; min 1 (:128) | Mempool and policy | node | | Core |
| `min_relay_tx_fee` | btc | unset: 100 sat/kvB (:127, :717) | Mempool and policy | node | `0` removes the floor (:127) | Core |
| `persist_mempool` | bool | on (:131) | Mempool and policy | node | | Core |
| `limit_cluster_count` | int | hub default (:139); 64 (:722) | Mempool and policy | node | | Core |
| `limit_cluster_size` | int kvB | hub default (:140); 101 kvB (:722) | Mempool and policy | node | | Core |
| `bytes_per_sigop` | int | 20 (:148) | Mempool and policy | node | | Core |
| `block_reserved_sigops` | int 0-80000 | 400 (:149) | Mempool and policy | node | | adv |
| `block_min_tx_fee` | btc | unset (:147) | Mempool and policy | node | | Core |
| `datadir_cold` | path | unset (:65); `-blocksdir` sets it (`07` §3.2) | Storage and indexes | node | its files have to be moved by hand when it is set, changed or cleared later (`07` LA-055) | Core |
| `datadir_hdd` | bool | off (:98) | Storage and indexes | node | | shown |
| `prune_seqsigwit` | bool | off (:97) | Storage and indexes | node | one-way: "A datadir that is already pruned cannot turn prune off" (`rbitcoin:docs/operator/storage.md:387-388`); advertises `NETWORK_LIMITED` (:97) | Core |
| `prune_seqsigwit_ram_threshold_bytes` | int | 268435456 (:99) | Storage and indexes | node | | adv |
| `sh_index` | bool | off (:95) | Storage and indexes | node | enabling after sync is "often multi-hour"; disabling leaves the tables on disk; re-enabling may rebuild them (`rbitcoin:docs/operator/storage.md:333-337`) | shown |
| `block_filter_index` | bool | off (:96) | Storage and indexes | node | a later enable builds in the background after catch-up (:96) | Core |
| `sp_tweaks` | bool | off (:105) | Storage and indexes | node | with pruning, an enable can be refused, and a short index blocks turning pruning on (:105; `rbitcoin:docs/operator/storage.md:369-389`) | shown |
| `sp_tweaks_dust` | int sat | 1000 (:106) | Storage and indexes | node | | adv |
| `store_read_budget` | int | automatic (:124) | Storage and indexes | node | | adv |
| `inhibit_suspend` | bool | off (:161) | Storage and indexes | node | | shown |
| `electrum_listen` | addr | disabled; bare → 127.0.0.1:50001 (:107) | Electrum and Esplora | node | address methods need `sh_index` (:107) | shown |
| `esplora_listen` | addr or path | disabled; bare → 127.0.0.1:3000 (:108) | Electrum and Esplora | node | address methods need `sh_index` (:108) | shown |
| `electrum_onion` | bool | off (:109) | Electrum and Esplora | node | needs `tor_control` (:109) | shown |
| `esplora_onion` | bool | off (:110) | Electrum and Esplora | node | needs `tor_control` (:110) | shown |
| `electrum_i2p` | bool | off (:111) | Electrum and Esplora | node | needs `i2p_sam` (:111) | shown |
| `esplora_i2p` | bool | off (:112) | Electrum and Esplora | node | needs `i2p_sam` (:112) | shown |
| `electrum_max_subs` | int ≥ 1 | 10000 (:100) | Electrum and Esplora | node | | adv |
| `electrum_max_sp_subs` | int ≥ 1 | 16 (:102) | Electrum and Esplora | node | | adv |
| `electrum_idle_timeout` | int s 1-86400 | 600 (:101) | Electrum and Esplora | node | | adv |
| `max_sh_creates` | int | 10000 (:103) | Electrum and Esplora | node | | adv |
| `heavy_sh_creates` | int | 10000 (:104) | Electrum and Esplora | node | | adv |
| `esplora_max_inflight` | int ≥ 1 | 256 (:115) | Electrum and Esplora | node | | adv |
| `esplora_min_drain_rate` | int B/s ≥ 1 | 16384 (:116) | Electrum and Esplora | node | | adv |
| `esplora_block_template` | bool | off (:117) | Electrum and Esplora | node | | adv |
| `sv2_tp_listen` | addr | off (`rbitcoin:docs/operator/interfaces.md:320`) | Stratum v2 | node | needs an authority secret (`rbitcoin:docs/operator/interfaces.md:330`) | adv |
| `sv2_tp_authority_sec_file` | path | none (`rbitcoin:docs/operator/interfaces.md:321`) | Stratum v2 | node | | adv |
| `sv2_tp_authority_sec` | hex | none (`rbitcoin:docs/operator/interfaces.md:322`) | Stratum v2 | node | secret | never |
| `sv2_tp_cert_validity` | int s | 3600 (`rbitcoin:docs/operator/interfaces.md:323`) | Stratum v2 | node | | adv |
| `sv2_tp_stale_grace` | int s 0-86400 | 10 (`rbitcoin:docs/operator/interfaces.md:324`) | Stratum v2 | node | | adv |
| `sv2_tp_idle_timeout` | int s 0-86400 | 0 (`rbitcoin:docs/operator/interfaces.md:325`) | Stratum v2 | node | | adv |
| `sv2_tp_fee_delta` | int sat | 1000 (`rbitcoin:docs/operator/interfaces.md:326`) | Stratum v2 | node | | adv |
| `sv2_tp_template_interval` | int s | 5 (`rbitcoin:docs/operator/interfaces.md:327`) | Stratum v2 | node | | adv |
| `sv2_tp_netgroup_sessions` | int 1-8 | 4 (`rbitcoin:docs/operator/interfaces.md:328`) | Stratum v2 | node | | adv |
| `milestone` | int height | mainnet 966143 (:86) | Chain and validation | node | scripts below this height are not checked (`rbitcoin:docs/operator/storage.md:45`) | Core |
| `min_chain_work` | hex | Core's value on mainnet, testnet3, testnet4 (:157); on signet the launcher writes it (`07` §3.2) | Chain and validation | node | lowering it weakens the work floor for sync and relay (:157) | Core |
| `max_tip_age` | int s | 24 h (:145) | Chain and validation | node | | Core |
| `check_blocks` | int | 6; ≤ 0 whole chain (:158) | Chain and validation | node | ≤ 0 checks the whole chain at every start | Core |
| `log_level` | enum | info (:91) | Logging | node | | shown |
| `api_log` | path | off (:92) | Logging | node | records RPC, Electrum and Esplora calls, which can carry addresses (SE-001) | adv |
| `datadir` | path | `./datadir` (:64) | Launcher | | | never: `07` D5 |
| `network` | enum | mainnet (:66) | Launcher | | | never: Core's chain options |
| `regtest`, `signet`, `testnet`, `testnet4`, `testnet5` | bool | off (`rbitcoin:crates/rbitcoin-node/src/config.rs:2135-2163`) | Launcher | | | never |
| `signet_challenge` | hex | global signet (:67) | Launcher | | | never: `-signetchallenge` |
| `signet_block_time` | int s | 600 (:68) | Launcher | | | never |
| `rpc` | bool | off (:118) | Launcher | | | never: `07` D7 |
| `rpc_listen` | addr | disabled (:119) | Launcher | | | never |
| `rpc_socket` | path | unset (`rbitcoin:crates/rbitcoin-node/src/config.rs:1850-1856`) | Launcher | | | never |
| `rpc_token_file` | path | `{datadir}/rpc.token` (:121) | Launcher | | | never |
| `rpc_cookie_file` | path | disabled (:122) | Launcher | | | never |
| `rpc_cookie_perms` | enum | owner (:123) | Launcher | | | never |
| `rpc_work_queue` | int | 16 (:125) | Launcher | | | never |
| `rpc_client_version` | int | 190000 (:126) | Launcher | | | never: the edge presents Core's version |
| `rest` | bool | off (:120) | Launcher | | | never |
| `health_listen` | addr | disabled (:113) | Launcher | | | never: D11 |
| `metrics` | bool | off (:114) | Launcher | | | never: D11 |
| `alert_notify`, `startup_notify` | str | unset (:150-151) | Launcher | | | never: `07` D8 |
| `head_scale` | enum tiny/mainnet | mainnet (`rbitcoin:crates/rbitcoin-node/src/config.rs:1557-1567`; lab use, `rbitcoin:docs/core-functional.md:369-371`) | Test and lab | | | never |
| `test_activation_height` | list | empty (:152) | Test and lab | | | never |
| `test` | enum | unset, regtest only (:153) | Test and lab | | | never |
| `regtest_pow_bits` | hex | unset (:154) | Test and lab | | | never |
| `regtest_block_time` | int s | unset (:155) | Test and lab | | | never |
| `regtest_retarget_interval` | int | unset (:156) | Test and lab | | | never |
| `mock_time` | int | unset (:144) | Test and lab | | | never |
| `block_version` | int | unset (:146) | Test and lab | | | never |
| `max_run_secs` | int | unset (:160) | Test and lab | | | never |
| `trustpeer` | | alias of `trust_peer` (:77) | Alias | | | never |
| `net_permissions` | | alias of `net_permission` (`rbitcoin:crates/rbitcoin-node/src/config.rs:1480-2163`) | Alias | | | never |
| `rpcuser`, `rpcpassword` | | refused by the node (`rbitcoin:crates/rbitcoin-node/src/config.rs:1843-1849`) | Refused | | | never |

### 4.3 Runtime actions

These change the running node without a restart. Bitcoin-Qt reaches them only through the console, except
Disconnect; Core has the same RPCs, so they work in attached mode too.

| Action | Where | RPC | rbitcoin behaviour |
|---|---|---|---|
| Debug categories on/off | Node tab, "Runtime" group | `logging` | Core's 30 categories, answered and changed by the edge at run time; process-local, lost at restart. The node's own `logging` uses rbitcoin's prefixes and is not changed by this call (`rbitcoin:docs/rpc.md:165`) |
| Add or remove a peer, try once | Node tab and Peers tab | `addnode add/remove/onetry` | hostnames resolve at dial; `add` retries until live (`rbitcoin:docs/rpc.md:176`) |
| Disconnect a peer | Peers context menu | `disconnectnode` by `nodeid` | `rbitcoin:docs/rpc.md:176` |
| Prioritise a transaction | Node tab, "Runtime" group | `prioritisetransaction <txid> 0 <sat>` | local mining fee delta; dummy must be 0 (`rbitcoin:docs/rpc.md:189`) |

- **GU-409** Runtime actions MUST say that they last until the node restarts. *Verified by:* `simulator: runtime-actions`.

## 5. Node window and statistics

### 5.1 Information tab

| Field (`core:src/qt/forms/debugwindow.ui`) | Qt source | Core RPC | Stock rbitcoin |
|---|---|---|---|
| Client version (:65) | `core:src/qt/rpcconsole.cpp:726-731` | none: Qt's own binary | GUI version (D18) |
| User Agent (:88) | `core:src/qt/rpcconsole.cpp:726-731` | `getnetworkinfo.subversion` | `/rbitcoin:<semver>/` (`rbitcoin:docs/rpc.md:31`) |
| Datadir (:114) | `core:src/qt/rpcconsole.cpp:726-731` | none | launcher |
| Blocksdir (:143) | `core:src/qt/rpcconsole.cpp:726-731` | none | the blocks directory of `-blocksdir`, else "same as Datadir" (`07` §3.2) |
| Startup time (:172) | `core:src/qt/rpcconsole.cpp:726-731` | `uptime` (now minus uptime) | `uptime` (`rbitcoin:docs/rpc.md:164`) |
| Network Name (:208) | | `getblockchaininfo.chain` | same |
| Number of connections (:231) | `core:src/qt/rpcconsole.cpp:939-950` | `getnetworkinfo.connections_in/_out`, `networkactive` | same; `networkactive` is always true (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:455`) |
| Local Addresses (:254) | `core:src/qt/rpcconsole.cpp:952-962` | `getnetworkinfo.localaddresses` | same (`rbitcoin:docs/rpc.md:171`) |
| Current block height (:302) | `core:src/qt/rpcconsole.cpp:978-984` | `getblockchaininfo.blocks` | same |
| Last block time (:325) | `core:src/qt/rpcconsole.cpp:978-984` | `getblockchaininfo.time` | same |
| Current number of transactions (:361) | `core:src/qt/rpcconsole.cpp:986-996` | `getmempoolinfo.size` | same |
| Memory usage (:384) | `core:src/qt/rpcconsole.cpp:986-996` | `getmempoolinfo.usage` / `maxmempool` | virtual bytes, not memory (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:56`, `:60`): "Size (virtual bytes)" (D15) |
| Debug log file (:425) | `core:src/qt/rpcconsole.cpp:1124-1127` | `getrpcinfo.logpath` | launcher's `debug.log` plus `node.log` (D16) |

Data Bitcoin-Qt reads with no RPC behind it: its own version, Datadir, Blocksdir, "loading blocks from disk"
(`Node::isLoadingBlocks`, `core:src/qt/bitcoingui.cpp:1158-1274`), init messages (`core:src/qt/splashscreen.cpp:144-188`),
the dust relay fee (`core:src/qt/guiutil.cpp:241-247`), `isSettingIgnored` and the stored settings
(`core:src/qt/optionsmodel.cpp:154-157`). The launcher supplies the first three and the settings; the health
routes stand in for the loading and init states (§5.8); the dust fee is Core's default (`send.entry.dust`).

### 5.2 Network Traffic

| Element | Qt source | RPC | Stock rbitcoin |
|---|---|---|---|
| Graph, in and out kB/s | `core:src/qt/trafficgraphwidget.cpp:17`, `:74` | `getnettotals` deltas | raw TCP bytes on live sessions (`rbitcoin:docs/rpc.md:172`) |
| Range slider, 30 min initial, Reset | `core:src/qt/rpcconsole.cpp:56-59`, `:1135-1146` | | GUI-local |
| Totals Received / Sent | `core:src/qt/rpcconsole.cpp:1148-1152` | `getnettotals` | same |

### 5.3 Peers table

Columns (`core:src/qt/peertablemodel.h:48-59`, data `core:src/qt/peertablemodel.cpp:68-91`), all served by
rbitcoin's `getpeerinfo` (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:75-146`):

| Column | Qt field | `getpeerinfo` field |
|---|---|---|
| Peer | `nodeid` | `id` |
| Age | `m_connected` | `conntime` |
| Address | `m_addr_name` | `addr` |
| Direction | `fInbound` | `inbound` |
| Type | `m_conn_type` | `connection_type` |
| Network | `m_network` | `network` |
| Ping | `m_min_ping_time` | `minping` |
| Sent | `nSendBytes` | `bytessent` |
| Received | `nRecvBytes` | `bytesrecv` |
| User Agent | `cleanSubVer` | `subver` |

### 5.4 Peer detail

| Detail (`debugwindow.ui`) | Qt source (`rpcconsole.cpp`) | `getpeerinfo` field | Stock rbitcoin |
|---|---|---|---|
| heading "addr (peer: id)" | :1168 | `addr`, `id` | works |
| "via" local address | :1168 | `addrlocal` | absent: suffix omitted |
| Permissions (:1151) | :1199-1205 | `permissions` | works |
| Direction/Type | :1187 | `inbound`, `connection_type` | works |
| Transport | :1188 | `transport_protocol_type` | v1 or v2 (`rbitcoin:docs/rpc.md:171`) |
| Session ID | :1190-1195 | `session_id` | absent: row hidden, as Qt hides it for v1 |
| Network | :1197 | `network` | works |
| Version | :1185 | `version` | works |
| User Agent | :1186 | `subver` | works |
| Services | :1213 | `servicesnames` | works |
| Transaction Relay (:1353) | :1230 | `relaytxes` | works |
| High Bandwidth (:1379) | :1173 | `bip152_hb_to`, `bip152_hb_from` | works |
| Synced Headers (:1402) | :1216-1218 | `synced_headers` | works |
| Synced Blocks (:1425) | :1222-1224 | `synced_blocks` | the peer's best height when on our chain, else -1 (`rbitcoin:docs/rpc.md:171`): tooltip says so |
| Connection Time (:1448) | :1176 | `conntime` | works |
| Last Block (:1474) | :1177 | `last_block` | works |
| Last Transaction (:1500) | :1178 | `last_transaction` | works |
| Last Send, Last Receive (:1523, :1546) | :1179-1180 | `lastsend`, `lastrecv` | include BIP324 handshake bytes; 0 is never (`rbitcoin:docs/rpc.md:171`) |
| Sent, Received (:1569, :1592) | :1181-1182 | `bytessent`, `bytesrecv` | works |
| Ping Time, Ping Wait, Min Ping (:1615-1664) | :1183-1184, :1226 | `pingtime`, `pingwait`, `minping` | present when known |
| Time Offset (:1687) | :1212 | `timeoffset` | the peer's VERSION time minus ours at that moment (`rbitcoin:docs/rpc.md:171`) |
| Mapped AS (:1713) | :1207 | `mapped_as` | only with an asmap |
| Address Relay (:1739) | :1227 | `addr_relay_enabled` | absent: "N/A" |
| Addresses Processed, Rate-Limited (:1765, :1791) | :1228-1229 | `addr_processed`, `addr_rate_limited` | works |

### 5.5 Console

- **GU-501** Node-window polling MUST keep at most one call of each kind in flight and MUST NOT poll faster than:
  peers 1 s while the Peers tab is visible (Qt: 250 ms, `core:src/qt/peertablemodel.cpp:24`); Information and
  traffic 2 s; balances 2 s; `/progress` 1 s; `/readyz` 5 s; `/metrics` 5 s. A poll of the RPC endpoint MUST NOT be
  sent while two node calls are in flight, a command of the console included. The three routes of the health listener
  are no node calls: they are other connections to another listener, take no place of the RPC endpoint's, and go on
  while its calls wait, since they are what says why. The command itself does not wait for polls, so that for the time
  of their answers there may be three calls. After each thing that the user does to the node in the window, whether an
  answer came or not, and after a command of the console, the peers, the bans and the network are asked for once
  without waiting for their time, so that what came of it is seen: the peers and the bans as soon as their tab is the
  one that is shown. *Verified by:* `probe: gui-rpc-trace` (concurrency and rate per method over a 10-minute session
  with every window open), unit tests of `rbw-gui-core`.
- **GU-502** The console MUST implement Qt's parser: nested calls in parentheses, comma or space separated arguments,
  quotes and escapes, `[key]` and `[index]` result queries, "Parse error: unbalanced ' or \"", errors as
  "message (code N)", `help-console` (`core:src/qt/rpcconsole.cpp:122-436`). All calls of one line MUST go over one
  connection, and the line ends with it: at the same address there may be another node by then, and an address that the
  first one gave is no address for a payment of the second. In Bitcoin-Qt the node is the program itself. *Verified by:*
  `simulator: console-parser` (Core's `src/qt/test/rpcnestedtests.cpp` cases ported), unit tests of `rbw-gui-link`.
- **GU-503** The console MUST apply the history filter of Core (`createwallet`, `createwalletdescriptor`,
  `migratewallet`, `signmessagewithprivkey`, `signrawtransactionwithkey`, `walletpassphrase`,
  `walletpassphrasechange`, `encryptwallet`; `core:src/qt/rpcconsole.cpp:75-83`) plus `importdescriptors` and
  `descriptorprocesspsbt` (D14), including inside nested calls: the arguments become `(…)` in history and in the echoed
  line. Two things are hidden that Core shows: the arguments of a command that the line leaves open, by a backslash at
  its end or a bracket that is missing, and an argument that is no JSON, which Core's error repeats. *Verified by:*
  `simulator: console-history-filter`, unit tests of `rbw-gui-core`.
- **GU-504** The console MUST keep Qt's 50-entry history, 16 MiB input limit, font size range 4-40 with its keys,
  Ctrl+L clear, the welcome text with the scam warning, the wallet selector with `/wallet/<name>` routing, "stop"
  allowed while another command runs, and autocompletion from `help` (`core:src/qt/rpcconsole.cpp:56-59`,
  `:302-305`, `:522-538`, `:733-789`, `:872-894`, `:1018-1047`). rbitcoin's argument-less `help` is a flat list
  (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:834-843`); the GUI completes from what the edge returns.
  *Verified by:* `simulator: console-behaviour`.

### 5.6 During catch-up

Before catch-up ends the node's RPC is not bound, unless the catch-up waits for peers
(`rbitcoin:docs/operator/operations.md:547-550`); the edge answers forwarded calls with -28 (TR-071). Only the
health listener answers (`rbitcoin:docs/operator/operations.md:552-560`).

- **GU-505** While node calls answer -28, the node window MUST show the fields it can take from `/metrics`
  (blocks, headers, tip time, connections in and out, peers per network, traffic totals, mempool size and bytes;
  `rbitcoin:docs/operator/operations.md:677-709`) and show every other field as "Not available until the node has
  caught up." The Peers tab shows that line in place of the table. *Verified by:* `simulator: catch-up-window`
  (signet node held in catch-up).

### 5.7 Disabled items and their texts

| Item | Qt source | Why disabled on rbitcoin | Text shown |
|---|---|---|---|
| Peers menu "Ban for" 1 hour, 1 day, 1 week, 1 year | `core:src/qt/rpcconsole.cpp:675-687`, `:1297-1312` | no `setban` (absent from `rbitcoin:docs/rpc.md:162-206`; `11` U4) | "This node has no ban list." |
| Banned peers table and its "Copy IP/Netmask", "Unban" | `core:src/qt/rpcconsole.cpp:708-717`, `:1338-1346` | no `listbanned` | none: Qt hides the table when empty, and it stays hidden |
| Network activity toggle (status-bar connections menu) | `core:src/qt/bitcoingui.cpp:1070-1127` | no `setnetworkactive` (`11` U5) | "This node cannot switch network activity off." |
| Mempool "Memory usage" | `core:src/qt/rpcconsole.cpp:986-996` | `usage` is virtual size | label "Size (virtual bytes)", tooltip "This node reports the transactions' virtual size, not memory." |
| Peer "via" address, Session ID, Address Relay | `core:src/qt/rpcconsole.cpp:1168`, `:1190-1195`, `:1227` | fields absent from `getpeerinfo` (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:75-146`) | omitted, hidden, "N/A" (§5.4) |
| Pre-syncing headers | `core:src/qt/modaloverlay.cpp:160-171` | no `presynced_headers` (Core has it, `core:src/rpc/net.cpp:190`) | line never shown |

Bitcoin-Qt has no `getmemoryinfo` field: "Memory usage" is the mempool's (`core:src/qt/rpcconsole.cpp:986-996`). The node's
process memory is an rbitcoin extra below.

- **GU-506** Each disabled item MUST show its text as a tooltip or in place, and MUST be enabled when the endpoint
  serves the RPC (attached to Core). *Verified by:* `against-core: g0-g1-session`, `simulator: disabled-items`.

### 5.8 rbitcoin extras

Shown in a "This node" group at the bottom of the Information tab, only when the health listener answers.

| Item | Source |
|---|---|
| Readiness: "Ready" or the `/readyz` reason (`opening`, `starting`, `catch-up`, `indexing`, `stopping`, `electrum listener down`, `initial block download`, `tip stale (…)`, `tip N blocks behind headers`, `scripthash index N blocks behind tip`) | `rbitcoin:docs/operator/operations.md:578-593` |
| Phase; current stage with percent and time left; last finished stage | `/progress`, `rbitcoin:docs/operator/operations.md:609-660` |
| Node memory (resident) | `process_resident_memory_bytes`, `rbitcoin:docs/operator/operations.md:707` |
| Peers per network | `rbitcoin_peers{network}`, `rbitcoin:docs/operator/operations.md:690` |
| Mempool minimum fee (sat/vB), orphans, unbroadcast | `rbitcoin:docs/operator/operations.md:695-698` |
| Mempool accepts and rejects since start | `rbitcoin:docs/operator/operations.md:706` |
| Tip age | `rbitcoin_tip_age_seconds`, `rbitcoin:docs/operator/operations.md:687` |
| Scripthash index lag (with `sh_index`) | `rbitcoin:docs/operator/operations.md:699` |
| Electrum and Esplora requests and time (when enabled) | `rbitcoin:docs/operator/operations.md:700-701` |
| Blocks served to peers | `rbitcoin:docs/operator/operations.md:703` |

- **GU-507** Extras MUST be read only from the health routes, never from logs, and MUST disappear (not show zeros)
  when a route is absent or 404. *Verified by:* `simulator: extras` (with and without `metrics`).

### 5.9 Sync overlay and status bar

Qt's overlay shows blocks left, last block time, progress, progress per hour and time left, with speed taken from
samples more than 500 s apart (`core:src/qt/modaloverlay.cpp:86-136`), and the status bar shows Qt's sync texts
(`core:src/qt/bitcoingui.cpp:1129-1274`).

- **GU-508** On rbitcoin the overlay MUST be driven by the health routes while RPC is unavailable: blocks left =
  `rbitcoin_headers` - `rbitcoin_blocks`; last block time = `rbitcoin_tip_time_seconds`; progress =
  `rbitcoin_verification_progress` (blocks over headers, not Core's transaction estimate;
  `rbitcoin:docs/rpc.md:167`); per hour and time left computed by Qt's method. During `opening` and `indexing`
  the overlay adds "%1: %2% (about %3 left)" from `/progress` `stage`, `percent` and `eta_secs`, and the status bar
  shows Qt's "Processing blocks on disk…" for `opening` and "Indexing blocks on disk…" for `indexing`. Once RPC
  answers, the overlay uses `getblockchaininfo` as Qt's would. *Verified by:* `simulator: overlay-catch-up`.
- **GU-509** The out-of-sync warnings of Overview, the overlay and the status bar MUST follow Qt's rule, which is the
  age of the last block: from 90 minutes on the node is behind (`core:src/qt/bitcoingui.cpp:79`, `:1214-1259`). On
  rbitcoin it is behind too while `/readyz` gives a reason that is about the chain: every one but `electrum listener
  down` and `scripthash index N blocks behind tip`; `busy` leaves what was known. `/readyz` alone MUST NOT decide: it
  calls the node ready until its last block is a day old (`rbitcoin:docs/operator/operations.md:578-593`).
  `getblockchaininfo.initialblockdownload` is not used: Qt does not use it for this, and on rbitcoin it means
  relay-inhibited (`rbitcoin:docs/rpc.md:167`). *Verified by:* `simulator: overlay-catch-up`,
  `against-core: g0-g1-session`, unit tests of `rbw-gui-core`.

## 6. Fee control

### 6.1 What Bitcoin-Qt offers

- A "Recommended" choice with a confirmation-target combo of 2, 4, 6, 12, 24, 48, 144, 504 and 1008 blocks
  (`core:src/qt/sendcoinsdialog.cpp:45-61`), and a "Custom" fee per kilobyte whose minimum is the wallet's required
  fee (`:183-188`). Choice, target and custom fee persist (`:119-133`, `:209-230`).
- The label shows `getMinimumFee` for 1000 vbytes with only the target set, and either "Estimated to begin
  confirmation within %n block(s)." or, on fallback, the "Smart fee not initialized" text and the fallback warning
  (`:835-867`).
- No economical/conservative choice and no RBF box. The wallet signals RBF by default (`core:src/wallet/wallet.h:132`),
  and that selects the economical estimate (`core:src/wallet/fees.cpp:53-59`).
- `GetMinimumFeeRate`: a custom rate is raised to the required rate; otherwise the estimate for the target, else the
  fallback fee (0 by default disables it, `core:src/wallet/wallet.h:106`), then floored at the mempool minimum fee and
  at the required rate, max(`mintxfee`, relay fee) (`core:src/wallet/fees.cpp:26-88`; `mintxfee` default 1000 sat/kvB,
  `core:src/wallet/wallet.h:110`).

### 6.2 What this node answers

| Qt element | rbitcoin | Source |
|---|---|---|
| Estimate for target N | a 10-minute inclusion frontier blended with recent block history, not Core's tracker | `rbitcoin:docs/mempool-fee-estimation.md:3-34`, `:195-202` |
| Targets offered (2…1008) | computed at depths 1, 2, 3, 4, 5, 6, 10, 20, 144, 504, 1008; 12, 24 and 48 are interpolated | `rbitcoin:docs/mempool-fee-estimation.md:80-96` |
| Target 1 | answered as 2 until mempool flow is warm (Qt never offers 1) | `rbitcoin:docs/rpc.md:184` |
| `estimate_mode` | checked and then not used | `rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1204-1225` |
| No estimate | `{errors, blocks}` with no `feerate`, Core's shape: Qt's fallback path | `rbitcoin:docs/rpc.md:184` |
| Floor of every estimate | at least max(`mempoolminfee`, 0.1 sat/vB) | `rbitcoin:docs/mempool-fee-estimation.md:182-187` |
| Relay floor | 0.1 sat/vB (`getnetworkinfo.relayfee`) | `rbitcoin:docs/operator/operations.md:725` |
| Replacement | full RBF: any unconfirmed transaction can be replaced by feerate | `rbitcoin:docs/operator/operations.md:728` |

- **GU-601** The GUI MUST compute the smart-fee label as `GetMinimumFeeRate` does with only the target set:
  `estimatesmartfee(target, "economical")` when the wallet signals RBF, else `"conservative"`; on no estimate the
  fallback fee; then the `mempoolminfee` floor; then the required rate max(`mintxfee`, `relayfee`). `fallbackfee`,
  `mintxfee`, `txconfirmtarget` and `walletrbf` come from the launcher in managed mode and are Core's defaults in
  attached mode, shown with "(default)" in the tooltip. *Verified by:* `against-core: fee-label` (label equals Qt's
  for the same node state on regtest, with and without fallback).
- **GU-602** The amount actually paid MUST come from the wallet, never from the GUI's own computation: the preview
  `walletcreatefundedpsbt` with `conf_target` and `estimate_mode`, or `fee_rate` for Custom, and the commit of D8
  with the previewed rate. *Verified by:* `against-core: send-matrix`.
- **GU-603** The GUI MUST keep Qt's controls and texts; it MUST NOT add a mode selector or an RBF box. Because the node
  replaces by feerate regardless of signalling, the send confirmation keeps Qt's "You can increase the fee later."
  (`core:src/qt/sendcoinsdialog.cpp:356-358`). *Verified by:* `simulator: send-confirm-texts`.
- **GU-604** On a fresh rbitcoin node with no estimate and no fallback fee, the Send tab MUST show Qt's
  not-initialized text and fallback warning, and a send with "Recommended" fails with the wallet's own error; the
  tooltip names Custom and `-fallbackfee` as the ways out. *Verified by:* `simulator: fresh-node-fee`.

## 7. `rbw_` extension methods

The GUI needs five methods, all served by `rbw-walletd` on `/wallet/<name>`, all for data Bitcoin-Qt reaches
through `interfaces::Wallet` with no RPC. The GUI needs nothing else: fees (§6), address validation and message
verification (D13), coin-control grouping and transaction-row decomposition are rebuilt from Core RPC. (Other
documents may define `rbw_` methods for their own purposes, e.g. `04` CS status.)

| Method | Params | Result | Qt interface it replaces; why no Core RPC suffices | Against real Core |
|---|---|---|---|---|
| `rbw_listreceiverequests` | none | array of hex strings, each the value of a stored request | `getAddressReceiveRequests` (`core:src/wallet/interfaces.cpp:214-217`); records are wallet "destdata" with key `("destdata", (address, "rr" + id))` (`core:src/wallet/walletdb.cpp:1263-1271`), no RPC reads them | GUI-local store keyed by wallet name and network; not in wallet backups; the Receive tab says so once |
| `rbw_setreceiverequest` | `address`, `id` (string), `value` (hex; empty erases) | bool: whether it was written; what is refused is in GU-701 | `setAddressReceiveRequest` (`interfaces.cpp:218-235`); same argument shape, including erase-by-empty | same GUI-local store |
| `rbw_deleteaddressbookentry` | `address` | null; error -8 for a receiving entry or an unknown address | `delAddressBook` (`core:src/qt/addresstablemodel.cpp:396-408`); Core's RPC can set a label but not delete an entry | Delete disabled: "Bitcoin Core has no RPC to delete an address book entry."; a sending entry's address is read-only |
| `rbw_gettxdetails` | `txid` | `credit`, `debit`, `change` (BTC; Qt's sums start from them), `txin_is_mine[]`, `txout_is_mine[]`, `txout_is_change[]`, `txout_address_is_mine[]`, `inputs[]` (`amount` and `address` when the wallet knows the prevout, `is_mine`), `from`, `message` (when stored), `messages[]`, `payment_requests[]` (hex), `confirmations`, `block_height` (of its block, or of the one it is in conflict with), `blocks_to_maturity`, `in_mempool`, `is_trusted`, `is_abandoned`, `can_abandon`, `can_bump`; error -5 for a transaction the wallet does not have | `getWalletTxDetails` and `MakeWalletTx` (`core:src/wallet/interfaces.cpp:56-86`, `:349-365`), `MakeWalletTxStatus` (`:89-108`), `transactionCanBeAbandoned`, `transactionCanBeBumped` (`:274-282`); `gettransaction` exposes only `comment` and `to` of the stored strings (`core:src/wallet/rpc/transactions.cpp:71-72`), not change marks, `in_mempool` or BIP21 messages | rebuilt: ownership and change from `gettransaction` (verbose) and `getaddressinfo` (`ischange`); `in_mempool` from `getmempoolentry`; `can_abandon` = 0 confirmations, not in the mempool and not abandoned; no `block_height` for a conflict; `can_bump` = 0 confirmations; `from`, `message`, `messages` and merchant hidden; Core's own error shown when an action fails |
| `rbw_settxmessages` | `txid`, `messages[]` | null; error -5 for a transaction the wallet does not have | `commitTransaction(tx, messages)` writes BIP21 messages to `m_messages` at commit (`core:src/wallet/interfaces.cpp:269-273`, `core:src/wallet/transaction.h:206-207`); `send` has no such parameter (`core:src/wallet/rpc/spend.cpp:1199-1228`) | GUI-local store keyed by wallet name and txid |

- **GU-701** `rbw_setreceiverequest` values MUST be the bytes Bitcoin-Qt writes: `RecentRequestEntry` (`nVersion`,
  `id`, date as unsigned seconds, `SendCoinsRecipient`) serialized as Qt does
  (`core:src/qt/recentrequeststablemodel.h:18-35`, `core:src/qt/sendcoinsrecipient.h:43-58`), new ids being the
  largest stored id plus one (`core:src/qt/recentrequeststablemodel.cpp:173-186`). Bitcoin-Qt reads all of them when it
  opens a wallet and does not catch what it cannot read (`:189-204`). So the method MUST refuse, with -8, a value that
  is not such an entry to its last byte, or whose id or address is another than the call's, an id below 1 or above
  2^53 - 1, an amount below 0 or above 21 million BTC, and an address that is not the wallet's; -5 is for what is no
  address. Bitcoin-Qt counts on from the largest id in 63 bits, so there are always numbers left for it. Our GUI gives a
  new request 2^53 - 1 as well when the largest is that or, after Bitcoin-Qt has counted on, a higher one: a request is
  known by its address and its id together, and has an address of its own. Erasing takes any id and is true when there
  was nothing. `rbw_listreceiverequests` gives all of them in one answer, so the method MUST refuse, with -4, one with
  which they would have more than 64 MiB together: an answer can have 256 MiB, and has two letters for each byte.
  Bitcoin-Qt has no such limit. In a wallet from there with more than 128 MiB of them they stay as they are, but cannot
  be listed; that is more than half a million requests of the usual size.
  *Verified by:* `against-core: receive-requests-roundtrip` (requests made by our GUI on our stack appear in Bitcoin-Qt
  32.1 after the wallet file is copied to Core, and the reverse); the records, Core's load and use of the wallet and the
  reverse: `conformance/oracles/own_methods.py`.
- **GU-702** `rbw-walletd` MUST store messages from `rbw_settxmessages` in the transaction record exactly where
  Core's commit puts them, so `05-wallet-file-format.md` round-trips them. They take the place of those that are there,
  also in the other transactions that make the same payment with other signatures, whose stored strings Core keeps equal
  (`core:src/wallet/wallet.cpp:765-787`). A crash between `send` and `rbw_settxmessages` loses the message only; the GUI
  says nothing more. *Verified by:* `against-core: tx-messages-roundtrip`; the record, before and after Core has written
  it anew: `conformance/oracles/own_methods.py`.
- **GU-703** `rbw_` methods MUST follow Core's wallet RPC conventions: wallet selection by path, -18 without a wallet,
  -13 where the wallet must be unlocked (never for these five), Core's error shapes, the checks of the parameters.
  `help` does not list them and knows each by its name (`01` TR-073); the GUI detects them per GU-102 and does not
  depend on `help`. *Verified by:* `probe: rbw-methods`.

## 8. Toolkit risks: spike questions

No fact about iced is stated here; each item is a question a G0 spike answers in writing, with a go or no-go
(`10-milestones.md`, `11` §4). A "no" that blocks parity returns to the owner as a question.

| # | Question | Done when |
|---|---|---|
| S1 | Long tables: can an iced table show 100,000 transaction rows and 1,000 peers with sorting, multi-select, header state save and restore, keyboard navigation, and redraw under 16 ms per frame on the reference laptop? | measured numbers recorded for both sizes |
| S2 | Single instance and URI hand-off: can the GUI own a unix socket before its window opens, accept a URI from a second start within 1000 ms, and raise its window under X11 and Wayland? | both sessions demonstrated |
| S3 | Tray and notifications: is there a maintained Rust StatusNotifierItem or XEmbed path with a menu and click-to-toggle, how is "no tray" detected, and do freedesktop notifications work from the GUI process? | GNOME (with and without the AppIndicator extension), KDE, XFCE, sway tried |
| S4 | Input methods and right-to-left text: do IBus and Fcitx compose into iced text fields, and do Arabic and Hebrew labels and fields render and edit correctly? | Core ships `ar`, `fa`, `he`, `ur` catalogues (`core:src/qt/locale/`); each tried |
| S5 | Screen readers: is there any accessibility bridge (AT-SPI) for iced on Linux? Without one, how does a blind user verify an address (`06` §12 item 6)? Note that Core itself sets no accessible names (no `setAccessibleName` in `core:src/qt/`). | Orca session recorded, or a written "no" with a fallback proposal |
| S6 | Fonts: can the GUI embed Roboto Mono for amounts (`core:src/qt/guiutil.cpp:100-106`), fall back for CJK, Devanagari and Arabic script, and follow the desktop's font and scale? | screenshots per script at 100 % and 200 % scale |
| S7 | File dialogs: native through the XDG desktop portal, or a toolkit dialog? Can it add the selected filter's suffix as Qt does (`core:src/qt/guiutil.cpp:315-355`)? | both Save and Open flows demonstrated |
| S8 | QR: encode a 255-character URI (`core:src/qt/qrimagewidget.h:12`) at 300 px with the address below, save as PNG, copy as image | output scanned by two phone apps |
| S9 | Clipboard: set both the clipboard and the primary selection (`core:src/qt/guiutil.cpp:663-670`) under X11 and Wayland; copy an image | demonstrated |
| S10 | Translations: Core ships 101 catalogues in `src/qt/locale` (100 languages plus the English source `bitcoin_en.ts`), all listed in `bitcoin_locale.qrc` (`core:src/qt/bitcoin_locale.qrc:3-103`), maintained on Transifex (`core:doc/translation_process.md:4-17`). Can Qt `.ts` files, with plural forms (`%n`) and disambiguation comments, be converted to the GUI's catalogue format, and is the result usable under Core's MIT licence? | converter run on all 101; plural and comment handling checked on 3 languages |

## 9. Security requirements

- **GU-901** In managed mode the GUI MUST get its RPC credential (`01` TR-029) from the launcher over the control
  channel and keep it only in memory; in attached mode it reads the cookie file as `bitcoin-cli` does and keeps only
  the value. The credential MUST NOT be written to disk, logged, or placed in argv or the environment. Where others
  have accounts on the machine, one of them can listen at an address that the node does not use, or not any more. So
  in attached mode the GUI MUST look up, for every connection and before it sends anything, whose program has taken
  it, in the kernel's tables (`/proc/net/tcp`, `/proc/net/tcp6`), and send neither the credential nor the call to a
  user other than its own, root, the owner of the data directory or the owner of the cookie file; `bitcoin-cli` does
  not look. When the other end is in no table, a rule of the system's leads the connection on, into a container for
  example, and only root makes those. In managed mode the listener belongs to the launcher that the GUI has started,
  for as long as it runs. *Verified by:* `probe: gui-secrets` (canary credential searched in the GUI's files, logs,
  `/proc/<pid>/cmdline` and `environ`), unit tests of `rbw-gui-link`.
- **GU-902** A passphrase MUST exist only in the dialog's buffer and the request in flight, be limited to 1024
  characters (`core:src/qt/guiconstants.h:19`, `core:src/qt/askpassphrasedialog.cpp:30-32`), be zeroized after use,
  never enter history, logs or crash reports, and Qt's mismatch, caps-lock and null-character messages apply
  (`core:src/qt/askpassphrasedialog.cpp:154-183`, `:252`). *Verified by:* `probe: gui-secrets` (canary passphrase),
  `simulator: passphrase-dialogs`.
- **GU-903** Addresses, descriptors, labels and wallet transaction ids are secret-grade (SE-001): the GUI MUST NOT log
  them, put them in window titles other than Qt's, in notifications beyond Qt's text, or in file names it chooses.
  *Verified by:* the SE-001 canary run over a scripted G1 GUI session (GUI log and the desktop notification log
  scanned).
- **GU-904** The GUI MUST stop the stack only by asking the launcher (control channel) or the endpoint (`stop`), and
  MUST NOT send SIGKILL, or any signal to the node. While shutdown runs it keeps Qt's shutdown window and shows the
  `/readyz` reason (`stopping`). rbitcoin survives hard kills (`rbitcoin:docs/crash-recovery.md:3`) but a kill can
  drop its last unflushed pages (`rbitcoin:docs/operator/mainnet.md:67-69`) and its operators are told to prefer
  SIGTERM (`rbitcoin:docs/operator/field-notes.md:8`); SIGHUP is a shutdown, not a reload (`07` LA-006). *Verified
  by:* `simulator: shutdown` (signals traced; none from the GUI to the node).
- **GU-905** The GUI MUST validate addresses itself and MUST NOT send wallet-derived data (addresses, descriptors,
  wallet txids, PSBTs of the wallet) to any method the endpoint forwards to the node. What the user types in the
  console is the user's own disclosure (SE-001). *Verified by:* the SE-001 canary run (node `api_log` on, scanned),
  `probe: gui-rpc-trace`.
- **GU-906** Input from outside (URIs, PSBT files and clipboard, wallet backups chosen for restore) MUST be
  size-limited as in Qt (PSBT files under 100 MiB, `core:src/qt/walletframe.cpp:205-212`; URIs over 255 characters
  get no QR, `core:src/qt/qrimagewidget.cpp:39-40`) and parsed only by fuzzed code (SE-030). *Verified by:* fuzz
  targets `uri`, `psbt-file`, `ipc-message`.
- **GU-907** The single-instance socket (GU-207) MUST live in a directory only the user can open, accept only
  `bitcoin:` URIs, and never act on them beyond prefilling the Send tab. *Verified by:* `simulator: single-instance`
  (another user's connect refused; a non-URI message dropped).
- **GU-908** The GUI process MUST be non-dumpable and write no core dumps, because it holds a credential and,
  briefly, a passphrase. *Verified by:* `probe: gui-secrets` (`/proc/<pid>/status` and `coredumpctl` after a forced
  crash).
- **GU-909** Opening a third-party transaction URL sends the txid to that host; the menu entry MUST name the host, as
  Qt's "Show in %1" does (`core:src/qt/transactionview.cpp:222-235`), and the GUI MUST NOT open one by itself.
  *Verified by:* `simulator: thirdparty-urls`.
- **GU-910** The GUI MUST NOT execute programs; the external signer runs in the launcher (SE-012). Opening a file or
  URL goes through the desktop's handler (portal or `xdg-open`) after a user action only. *Verified by:*
  `probe: gui-file-access` (no `execve` from the GUI except the desktop opener on a user click).
- **GU-911** Unlocking MUST call `walletpassphrase` with a timeout of at most 300 s and `walletlock` as soon as the
  operation that needed it ends, fails or is cancelled. If the wallet relocked before the keyed call, the GUI asks
  again; it MUST NOT keep the passphrase to retry. *Verified by:* `simulator: unlock-flows` (send, sign message,
  PSBT sign, change passphrase; `getwalletinfo.unlocked_until` checked after each).
- **GU-913** Restore and import flows MUST show the caller what the response's `warnings` say, and MUST require an
  explicit confirmation naming the consequence before `restorewallet` is called and before `importdescriptors` is
  called with any descriptor that carries a private key. The confirmation for a restore names the chosen file; the
  confirmation for a private-key import names the number of descriptors with private keys. The GUI MUST NOT start
  either silently from a file double-click or a drag-and-drop. A backup anywhere the user can read is restored: the
  launcher opens it for the confined wallet process (`06` SE-053). *Verified by:* `simulator: provenance-confirmations`.
- **GU-912** The GUI is in the GUI workspace with its own lockfile and dependency budget and the audits of SE-060 to
  SE-062. *Verified by:* CI (`cargo deny`; `cargo vet` from the first public release on, `11` Q14).
- **GU-914** Outside the console, a text that is not the GUI's own (a user agent, an address, a warning, an error, a
  reason of the health routes) MUST be shown without control characters, characters that change the direction of the
  text and characters that nobody sees (Unicode's `Default_Ignorable_Code_Point`); each is shown as U+FFFD, but for the
  U+FE0F that gives the picture sign before it its color. A peer's user agent is shown as in Bitcoin-Qt: Core leaves
  every character out of it that is not in `SAFE_CHARS_DEFAULT` before anyone sees it
  (`core:src/net_processing.cpp:3893`), and the GUI does the same and does not rely on a node for it. *Verified by:*
  unit tests of `rbw-gui-core`.

## 10. Unverified

Not confirmed in source; not normative.

1. Where Qt 6 puts the `QSettings` file on Linux for organisation `Bitcoin` and application `Bitcoin-Qt` (presumably
   `~/.config/Bitcoin/Bitcoin-Qt.conf`); `core:doc/files.md:101-103` defers to Qt's documentation.
2. How Qt decides that a system tray is available on Linux desktops, and its notification fallbacks beyond Core's
   own code (`core:src/qt/notificator.cpp`).
3. Settled: the intro's "needed" line has the figures of `07` LA-056, from `rbitcoin:docs/operator/mainnet.md:17-21`
   and `rbitcoin:SCHEMA.md:939-958`.
4. (Settled.) rbitcoin's `getpeerinfo.network` has Core's strings `ipv4`, `ipv6`, `onion`, `i2p` and `cjdns`
   (`rbitcoin:crates/rbitcoin-net/src/netaddr.rs:36-62`). A peer on the same machine is `ipv4` there, where Core says
   `not_publicly_routable`; on `master`, commit `6dff665d6`, it is Core's string too. The GUI shows either.
5. Whether Core's `walletcreatefundedpsbt` and `send` with the same fixed inputs, change position and fee rate
   always produce the same fee (D8 relies on it); to be shown by `against-core: send-matrix`.
6. The exact wording of Core's error when a send needs an estimate and `fallbackfee` is 0 (GU-604 shows whatever
   the wallet returns).
7. Settled: `datadir_cold` can be changed after its files exist, when they are moved by hand while the node is stopped
   (`rbitcoin:docs/operator/operations.md:384-400`; `07` LA-055).
8. How Linux distributions that package Bitcoin-Qt register the `bitcoin:` scheme (GU-208 assumes a `.desktop`
   `MimeType` entry).
9. Every iced capability in §8.
