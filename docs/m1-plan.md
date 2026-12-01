# M1: the wallet

M1 is the regtest and signet wallet of `spec/10-milestones.md`: wallet processes, the wallet file, descriptors, coin
selection, signing, and the RPCs of Core 32.1's wallet. Goal G9 (Core's 73 `no-wallet` tests pass unmodified) is the
measure. What M0 built and how work is done is `docs/m0-plan.md`; its rules hold here.

## 1. The processes

```text
clients -- TCP --> rbw-edge --(pair)--> rbw-walletd, one per loaded wallet --(pair)--> rbw-chain --> node
                      |                      |
                      +------ control -------+------ control ------> rbw-launcher
```

| Who | Knows | Does not know |
|---|---|---|
| `rbw-edge` | the names of the loaded wallets, in the order they were loaded | any wallet data |
| `rbw-launcher` | the table of wallets and their folders, `settings.json` | parameters of a call, wallet data |
| `rbw-walletd` | one wallet | the other wallets, the network |

### 1.1 A call to a wallet

The edge resolves the wallet (TR-050 to TR-052) and hands the call on as the client wrote it, as it does to
`rbw-util`. The wallet process applies Core's rules for arguments. When no wallet is found the edge applies them
itself, since Core's errors about arguments come before -18 and -19 (`core:src/rpc/util.cpp`, `HandleRequest`).

The edge answers `listwallets` from its table. `listwalletdir` is the launcher's (LA-202).

### 1.2 `createwallet`, `loadwallet`, `restorewallet`

1. The edge applies the argument rules and reads the name, nothing else (LA-203). It asks the launcher for a process:
   `wallet_start {id, name, purpose}`.
2. The launcher resolves the name (LA-202) and starts an `rbw-walletd`. What it found travels in `wallet_config`: the
   folder, or the error Core's `MakeWalletDatabase` or `LoadWallet` would give. Core's other checks come before that
   one, so the process runs Core's function and reaches the launcher's answer where Core reaches the disk.
3. The launcher gives the edge its end of the pair: `wallet_started {id, name}`, then `worker_link`. Or
   `wallet_start_failed {id, text}` when no process could be started.
4. The edge sends the call to the process. Only the process sees a passphrase.
5. The process opens the wallet and reports `wallet_opened {load_on_startup}`. The launcher updates `settings.json`
   and answers `settings_updated {ok}`. The process answers the call, with Core's warning if the update failed.
6. With a result in hand the edge puts the wallet in its table and answers the client. With an error it drops the
   pair and the process exits. Before it answers with the error it reports `wallet_closed`, which frees the name.

### 1.3 `unloadwallet`

The edge finds the wallet by path or parameter (`EnsureUniqueWalletName`, TR-052) and hands the call on. The process
closes the file, reports `wallet_closed {load_on_startup}`, waits for `settings_updated`, answers and exits. The launcher
frees the name at `wallet_closed`, so that a `loadwallet` after the answer finds it free.

### 1.4 At startup

`-wallet`, the `wallet` list of `settings.json` and an unnamed default wallet, as Core's `VerifyWallets` and
`LoadWallets` have them (`core:src/wallet/load.cpp`). The launcher starts these processes after `rbw-chain`, with
`open_at_start`, and the edge stays in warmup (-28) until `warmup_finished`, which comes after the last
`wallet_opened`. One that cannot be opened is an init error with Core's text. A wallet is verified and loaded in one
step; Core verifies all of them first.

### 1.5 A process that ends

An exit nobody asked for: the launcher logs it, frees the name and sends the edge `wallet_gone {name}`; the wallet's
calls answer -18 from then on (LA-206). The other wallets go on.

## 2. Steps

| Step | Crate | What |
|---|---|---|
| W1 | `rbw-ipc`, `rbw-edge-core` | the messages above (protocol 5), the edge's table, routing and lifecycle |
| W2 | `rbw-launcher-core`, `rbw-walletdir` | names to folders, `listwalletdir`, processes, startup wallets, the `wallet` list of `settings.json` |
| W3 | `rbw-walletproc`, `rbw-walletd` | the process: its life (control channel, links, what it says to the launcher) in the first, which the launcher's tests use with a stand-in for the engine; the engine put into it, and the thread that follows the chain, in the second |
| W4 | `rbw-chain`, `rbw-chainlink` | what the wallet asks of the node: headers with times, mempool, fees, broadcast, waiting for a tip |
| W5 | `rbw-walletdb` | the file |
| W6 | `rbw-wallet` | the engine: create, load, descriptors and keypool, encryption, address book, transactions and their states, sync with the chain, balances; the RPCs that read |
| W7 | `rbw-wallet` | coins, coin selection, creating transactions, fees, bumping; the RPCs that spend; PSBT |
| W8 | conformance | the inventory, row by row: `wallet_disable.py`, `wallet_startup.py`, `wallet_coinbase_category.py`, then by what each needs |

## 3. `rbw-wallet`

- It is a library without sockets, processes or threads of its own. `rbw_wallet::Wallet` is Core's `CWallet`: one mutex
  (`cs_wallet`), and the functions of Core with Core's names in Rust's spelling. A file of Core maps to a module:
  `wallet.cpp`, `transaction.cpp`, `scriptpubkeyman.cpp`, `crypter.cpp`, `receive.cpp`, `walletutil.cpp`, `coincontrol.cpp`,
  `fees.cpp`, `spend.cpp`, `feebumper.cpp`, and `rpc/*.cpp`.
- `rbw_wallet::chain::Chain` is the part of Core's `interfaces::Chain` the wallet calls. `rbw-walletd` implements it over
  `rbw-chain`; tests have a played one. What the chain tells the wallet (`blockConnected`, `blockDisconnected`,
  `transactionAddedToMempool`, `transactionRemovedFromMempool`, `updatedBlockTip`, `chainStateFlushed`) are methods of
  `Wallet`.
- `rbw_wallet::rpc::call(&Process, &Call)` answers one call: `Method::prepare`, then the method. `Process` holds the wallet or
  none, what the launcher resolved, and two callbacks: the load-on-startup report and the log.
- Keys are refused on `main` (`spec/10` M1): creating or importing one is an error with a text of ours. Watch-only wallets
  are not refused.
- Nothing of the wallet is in a log line, a `Debug` or an error but what the caller sent (SE-001).
