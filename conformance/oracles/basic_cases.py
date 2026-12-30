#!/usr/bin/env python3
"""Core's own `wallet_basic.py` against ours, with the three steps changed that rbitcoin-node cannot do (spec/09 §6).

- The script sends an output of 0 to a node with `-dustrelayfee=0`. rbitcoin-node keeps such an output out of its
  mempool on purpose and has no setting for it (spec/11 U55), so the transaction goes into the block directly, by
  `generateblock`. What the step is about stays: the wallet lists the coin of 0.
- node0 mines its own two payments, and the script counts on their fees in the coinbase, there and further on.
  rbitcoin-node leaves them out (spec/11 U12), so that block is put together here, as Core's miner does it, and handed
  in with `submitblock`.
- The wallet's decoded transaction is compared with the node's `decoderawtransaction`, which has two fields more than
  Core's in rbitcoin-node 0.10.5: `hex`, and `n` in each input (spec/11 U18). They are left out of that comparison.

Everything else is the script as Core has it: it is read from the test tree, and a step that is not there word for word,
once, ends this one. So a new version of the script is seen here.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation.
"""
import inspect
import time

import wallet_basic
from test_framework.address import address_to_scriptpubkey
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN
from test_framework.util import assert_equal

STEPS = [
    ("""        self.nodes[1].sendrawtransaction(signed_raw_tx['hex'])

        self.sync_all()
        self.generate(self.nodes[1], 1)  # mine a block
""", """        self.generateblock(self.nodes[1], self.nodes[1].getnewaddress(), [signed_raw_tx['hex']])
"""),
    ("""        # Have node0 mine a block, thus it will collect its own fee.
        self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_all(self.nodes[0:3]))
""", """        self.mine_with_fees(self.nodes[0])
        self.sync_all(self.nodes[0:3])
"""),
    ("""        assert_equal(tx[verbose_field], self.nodes[0].decoderawtransaction(tx["hex"]))
""", """        assert_equal(tx[verbose_field], self.as_core_decodes(self.nodes[0].decoderawtransaction(tx["hex"])))
"""),
]


def changed(source):
    for core, ours in STEPS:
        found = source.count(core)
        if found != 1:
            raise SystemExit(f"wallet_basic.py has this step {found} times, not once:\n{core}")
        source = source.replace(core, ours)
    return source


# Under another name than `__main__`, so that the script's last lines do not start it.
script = {"__name__": "wallet_basic_changed", "__file__": wallet_basic.__file__}
exec(compile(changed(inspect.getsource(wallet_basic)), wallet_basic.__file__, "exec"), script)


class BasicCasesTest(script["WalletTest"]):
    def set_test_params(self):
        super().set_test_params()

    def mine_with_fees(self, node):
        """A block with everything in the node's mempool, whose coinbase pays the subsidy and the fees to the address
        that `generate` uses."""
        entries = sorted(node.getrawmempool(True).items(), key=lambda entry: entry[1]["ancestorcount"])
        fees = sum(entry["fees"]["base"] for _, entry in entries)
        assert fees > 0, "node0 has paid before this"
        tip = node.getblock(node.getbestblockhash())
        script = address_to_scriptpubkey(node.get_deterministic_priv_key().address)
        height = tip["height"] + 1
        block = create_block(int(tip["hash"], 16), create_coinbase(height, script_pubkey=script, fees=int(fees * COIN)),
                             ntime=max(tip["time"] + 1, int(time.time())),
                             txlist=[node.getrawtransaction(txid) for txid, _ in entries])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getrawmempool(), [])

    def as_core_decodes(self, decoded):
        decoded.pop("hex", None)
        for txin in decoded["vin"]:
            txin.pop("n", None)
        return decoded

    def run_test(self):
        super().run_test()
        self.log.info("CHECK basic_cases, all of Core's wallet_basic.py but its three steps for the node: ok")


if __name__ == "__main__":
    BasicCasesTest(__file__).main()
