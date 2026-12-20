#!/usr/bin/env python3
"""Oracle 4 of spec/09 §6, CF-044: the older Bitcoin Core releases still in maintenance read a wallet our stack wrote.

Node 0 is ours, node 1 the 32.1 release, and the others the older releases of `OLD` (`PREVIOUS_RELEASES_DIR`, which
`lab_gate.sh oracles` fills for this script). Our side makes a wallet and uses it as `wallet_files.py` does; node 1
makes a control wallet the same way. Each older release then opens a copy of each, and reads it as CF-041 does.

What an older release answers is not 32.1's answer field for field: fields came and went between the releases.
So a release's read-out of our wallet is compared with what our side read, and the paths where they differ are
held against the paths where the same release's read-out of Core's own control wallet differs from what 32.1 read.
A path that differs for our wallet and not for Core's is a CF-044 failure, as is a release that does not load ours.
The comparison is by path only, list positions and addresses masked, so it prints no value.

Runs ONLY inside a throwaway VM (conformance/harness/lab_gate.sh oracles), never on a workstation.
"""
import re

from test_framework.authproxy import JSONRPCException

from wallet_files import CORE, WalletFilesTest, differing_paths

# Bitcoin Core's release lifecycle (bitcoincore.org/en/lifecycle) at 2026-12: 32 is the maintained major, and 31 and
# 30 are still in maintenance (29's ended with 32.0's release). The newest point release of each, as pinned in
# conformance/pins.toml [[previous_release]]. Move this down the list when a major's maintenance ends.
OLD = {"v31.1": 310100, "v30.2": 300200}

ADDRESS_KEY = re.compile(r"^(\$\.labels\.[^.]+)\.[^ ]+")


def shape(path):
    """A difference's path without what depends on the wallet: list positions, list lengths and the addresses that
    key `getaddressesbylabel`'s answer. `differing_paths` is called with the older release's read-out first, so its
    "only ours" is a field only the older release has, and its "only Core's" one only the maker's read-out has."""
    path = path.replace(" (only ours)", " (only the older release's)").replace(" (only Core's)", " (only the maker's)")
    path = re.sub(r"\[\d+\]", "[]", path)
    path = re.sub(r" \(length \d+ vs \d+\)", " (length)", path)
    return ADDRESS_KEY.sub(r"\1.<address>", path)


class OldCoreTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 2 + len(OLD)
        self.extra_args = [["-keypool=100"] for _ in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        super().skip_test_if_missing_module()
        self.skip_if_no_previous_releases()

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args, versions=[None, CORE, *OLD.values()])
        self.start_nodes()

    def read(self, node, name, addresses):
        """`node` loads its copy of `name`, reads it and unloads it: None if it refused to load it."""
        try:
            node.loadwallet(name)
        except JSONRPCException as error:
            self.log.info(f"node {node.index} refused {name}: code {error.error['code']}")
            return None
        read = self.read_out(node.get_wallet_rpc(name), addresses)
        node.unloadwallet(name)
        return read

    def run_test(self):
        ours, core, *old = self.nodes
        core.createwallet(wallet_name="miner")
        miner = core.get_wallet_rpc("miner")
        self.generatetoaddress(core, 110, miner.getnewaddress())

        made, addresses = {}, {}
        for maker, name in ((ours, "made_by_ours"), (core, "control")):
            maker.createwallet(wallet_name=name)
            addresses[name] = self.use(maker.get_wallet_rpc(name), miner)
        self.sync_all()
        # Both are read at the same tip as every reader will read them.
        for maker, name in ((ours, "made_by_ours"), (core, "control")):
            made[name] = self.read_out(maker.get_wallet_rpc(name), addresses[name])
            maker.unloadwallet(name)
            for reader in old:
                self.move(maker, reader, name)

        for (tag, _), reader in zip(OLD.items(), old):
            control = self.read(reader, "control", addresses["control"])
            assert control is not None, f"{tag} did not load a wallet 32.1 made: the release, not ours, is wrong"
            noise = {shape(path) for path in differing_paths(control, made["control"])}
            self.log.info(f"NOTE CF-044 {tag}: its read-out of 32.1's wallet differs from 32.1's at "
                          f"{sorted(noise) or 'no path'}")
            read = self.read(reader, "made_by_ours", addresses["made_by_ours"])
            if read is None:
                self.check(f"CF-044 {tag} reads ours", [f"{tag} refused to load it"])
                continue
            ours_paths = {shape(path) for path in differing_paths(read, made["made_by_ours"])}
            self.check(f"CF-044 {tag} reads ours", sorted(ours_paths - noise))

        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    OldCoreTest(__file__).main()
