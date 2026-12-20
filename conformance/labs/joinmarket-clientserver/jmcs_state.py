"""One JoinMarket 0.9.12 wallet, synced the way its own programs sync it, summed up on one line.

Run by run.sh in JoinMarket's virtual environment, the wallet's password on stdin (as `--wallet-password-stdin`):

    python3 jmcs_state.py state <label> <JoinMarket data dir> [fast|recover]
    python3 jmcs_state.py fund <label> <JoinMarket data dir> <mixdepth> <count> <sats each> <funding wallet>

The data directory holds the participant's `joinmarket.cfg` and `wallets/wallet.jmdat`. Its configuration is loaded
with JoinMarket's `load_program_config`, which also starts JoinMarket's Bitcoin Core interface (`bitcoin-rpc`: loading
the node's wallet if it is not loaded), so nothing here talks to the node but JoinMarket.

`state` opens the wallet read-only and syncs it as every JoinMarket program does (`WalletService.sync_wallet`: `fast`
is their default, `recover` their `--recoversync`), counting unconfirmed outputs as `wallet-tool.py` does
(`listunspent_args = [0]`). It prints one line:

    STATE <label> height=<h> utxos=<n> confirmed=<n> total=<sats> md0=<utxos>/<confirmed>/<sats> ... txs=<n> digest=<12 hex>

`txs` is the number of transactions JoinMarket reads from the node's wallet (`listtransactions`, as its sync and
`wallet-tool.py history` walk it). `digest` covers every UTXO (mixdepth, outpoint, value, confirmed or not), so the
same wallet on the same chain prints the same digest.

`fund` takes `count` new addresses of the mixdepth from the wallet (JoinMarket imports each into the node's wallet as
it hands it out), pays `sats each` to each from the node's funding wallet, saves the wallet's indices, and prints
`FUNDED <label> md<m> <count> x <sats>`.

No address, outpoint, key, seed or descriptor is printed. Regtest test wallets only.
"""

import hashlib
import os
import sys
from decimal import Decimal

MIXDEPTHS = 5


class Restart(Exception):
    """JoinMarket asked to be started again (it imported addresses it had not imported before)."""


def open_service(datadir, read_only):
    from jmclient import WalletService, jm_single, load_program_config, open_test_wallet_maybe

    load_program_config(config_path=datadir)
    # As wallet-tool.py does for its displays when nothing is configured: unconfirmed outputs count.
    if "listunspent_args" not in jm_single().config.options("POLICY"):
        jm_single().config.set("POLICY", "listunspent_args", "[0]")
    path = os.path.join(datadir, "wallets", "wallet.jmdat")
    wallet = open_test_wallet_maybe(path, "wallet.jmdat", MIXDEPTHS - 1, wallet_password_stdin=True, read_only=read_only)
    service = WalletService(wallet)
    if service.rpc_error:
        raise SystemExit(f"the wallet service has no node: {service.rpc_error}")

    def restart(_msg):
        raise Restart()

    service.add_restart_callback(restart)
    return service


def sync(service, mode):
    for _ in range(3):
        try:
            while not service.synced:
                service.sync_wallet(fast=(mode == "fast"))
            return
        except Restart:
            # What a user does when JoinMarket says so: run it again (the imports are done now).
            service.synced = False
    raise SystemExit("JoinMarket still asked for a restart after 3 syncs")


def state(label, datadir, mode="fast"):
    service = open_service(datadir, read_only=True)
    sync(service, mode)
    by_md = service.get_utxos_by_mixdepth(include_disabled=True, includeconfs=True)
    txids = {tx["txid"] for tx in service.bci.yield_transactions() if "txid" in tx}
    height = service.current_blockheight
    digest = hashlib.sha256()
    parts = []
    utxos = confirmed = total = 0
    for md in range(MIXDEPTHS):
        rows = sorted(by_md.get(md, {}).items())
        md_conf = sum(1 for _, d in rows if d["confs"] > 0)
        md_sats = sum(d["value"] for _, d in rows)
        for (txid, vout), d in rows:
            digest.update(f"{md}:{txid.hex()}:{vout}:{d['value']}:{int(d['confs'] > 0)};".encode())
        parts.append(f"md{md}={len(rows)}/{md_conf}/{md_sats}")
        utxos += len(rows)
        confirmed += md_conf
        total += md_sats
    service.wallet.close()
    print(
        f"STATE {label} height={height} utxos={utxos} confirmed={confirmed} total={total} "
        + " ".join(parts)
        + f" txs={len(txids)} digest={digest.hexdigest()[:12]}"
    )


def fund(label, datadir, mixdepth, count, sats, funder):
    from jmclient.jsonrpc import JsonRpc

    service = open_service(datadir, read_only=False)
    sync(service, "fast")
    rpc = service.bci.jsonRpc
    user, password = rpc.authstr.split(":", 1)
    pay = JsonRpc(rpc.host, rpc.port, user, password, url="/wallet/" + funder)
    amount = float(Decimal(int(sats)) / Decimal(100_000_000))
    for _ in range(int(count)):
        pay.call("sendtoaddress", [service.get_external_addr(int(mixdepth)), amount])
    service.save_wallet()
    service.wallet.close()
    print(f"FUNDED {label} md{mixdepth} {count} x {sats}")


def main():
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "state":
        state(*args)
    elif mode == "fund":
        fund(*args)
    else:
        raise SystemExit(f"unknown mode {mode!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
