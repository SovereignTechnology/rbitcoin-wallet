"""One joinmarket-ng wallet, synced the way its taker syncs, summed up on one line.

Run by run.sh with joinmarket-ng installed:

    JMNG_MNEMONIC="<mnemonic>" python3 jmng_state.py <label> <rpc url> <scratch dir>

The sync is joinmarket-ng's own production path (`taker.Taker.sync_wallet`): import the wallet's descriptors with a
rescan if the node's wallet does not have them yet, then `sync_with_descriptor_wallet`. A rescan the import left
running in the background is waited out first, so that the UTXOs are read from a finished scan. The scratch
directory is joinmarket-ng's data directory for this one call (run.sh gives a new one each time), so nothing the
call reads comes from an earlier one: what it prints is what the node's wallet says.

Prints one line:

    STATE <label> height=<h> utxos=<n> confirmed=<n> total=<sats> md0=<utxos>/<confirmed>/<sats> ... digest=<12 hex>

`digest` covers every UTXO (mixdepth, outpoint, value, confirmed or not), so the same wallet on the same chain prints
the same digest. No address, outpoint, key or descriptor is printed. Regtest test wallets only.
"""

import asyncio
import hashlib
import os
import sys
import time
from pathlib import Path

MIXDEPTHS = 5
SCAN_WAIT = 900.0


async def main() -> int:
    label, rpc_url, scratch = sys.argv[1:4]

    from jmwallet.backends.descriptor_wallet import (
        DescriptorWalletBackend,
        generate_wallet_name,
        get_mnemonic_fingerprint,
    )
    from jmwallet.wallet.service import WalletService

    mnemonic = os.environ["JMNG_MNEMONIC"]
    backend = DescriptorWalletBackend(
        rpc_url=rpc_url,
        rpc_user=os.environ.get("JMNG_RPC_USER", "test"),
        rpc_password=os.environ.get("JMNG_RPC_PASSWORD", "test"),
        # The node's wallet the taker and the maker use for this mnemonic (taker.cli, maker.cli: one per wallet).
        wallet_name=generate_wallet_name(get_mnemonic_fingerprint(mnemonic), "regtest"),
    )
    data_dir = Path(scratch)
    data_dir.mkdir(parents=True, exist_ok=True)
    wallet = WalletService(
        mnemonic=mnemonic,
        backend=backend,
        network="regtest",
        mixdepth_count=MIXDEPTHS,
        data_dir=data_dir,
    )
    try:
        if not await wallet.is_descriptor_wallet_ready():
            await wallet.setup_descriptor_wallet(rescan=True)
            # The background rescan is started with a short client timeout and may not show yet (as joinmarket-ng's
            # own wait_for_rescan_complete allows for).
            await asyncio.sleep(3.0)
        deadline = time.monotonic() + SCAN_WAIT
        while True:
            status = await backend.get_rescan_status()
            if not status or not status.get("in_progress"):
                break
            if time.monotonic() > deadline:
                print(f"STATE {label} error=the node's wallet was still scanning after {SCAN_WAIT:.0f} s")
                return 1
            await asyncio.sleep(1.0)
        by_mixdepth = await wallet.sync_with_descriptor_wallet()
        height = await backend.get_block_height()
    finally:
        await wallet.close()

    digest = hashlib.sha256()
    parts = []
    utxos = confirmed = total = 0
    for mixdepth in range(MIXDEPTHS):
        rows = sorted(by_mixdepth.get(mixdepth, []), key=lambda u: (u.txid, u.vout))
        md_conf = sum(1 for u in rows if u.confirmations > 0)
        md_sats = sum(u.value for u in rows)
        for u in rows:
            digest.update(f"{mixdepth}:{u.txid}:{u.vout}:{u.value}:{int(u.confirmations > 0)};".encode())
        parts.append(f"md{mixdepth}={len(rows)}/{md_conf}/{md_sats}")
        utxos += len(rows)
        confirmed += md_conf
        total += md_sats
    print(
        f"STATE {label} height={height} utxos={utxos} confirmed={confirmed} total={total} "
        + " ".join(parts)
        + f" digest={digest.hexdigest()[:12]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
