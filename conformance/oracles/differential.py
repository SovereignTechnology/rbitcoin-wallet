#!/usr/bin/env python3
"""Oracle 3 (spec/09 §5): the same spends on both sides, compared byte for byte. Node 0 is ours, node 1 is Bitcoin
Core 32.1, on one chain that Core mines.

CF-030 Both wallets import the same private descriptors, which Core makes in this run, and the wallet clock of both
       is one `setmocktime`. Every spend fixes its inputs, change position, fee rate and locktime. The results are
       compared whole: the transaction or PSBT, the fee, the change position. Then the read-out of both wallets is
       compared, with the spends in the mempool and again once they are mined.
CF-031 Normalisation: none. The fixed clock makes the times of receipt equal, so no field is set aside. Each spend
       is sent to both nodes, so this oracle does not cover a wallet learning of a spend from its node's mempool
       alone; Core's own two-node wallet tests in the lab do.
CF-032 Signing: both sides sign Core's funded transaction or PSBT, so a difference in funding does not hide one in
       signing. Legacy, P2SH-SegWit, SegWit and Taproot inputs are signed, with the default sighash and with
       ALL|ANYONECANPAY. Core grinds ECDSA signatures to low R and signs Schnorr with zero auxiliary randomness
       (core:src/script/sign.cpp:112-113), so equal keys must give equal bytes.
CF-034 For the imported descriptors only: `getdescriptorinfo` and `deriveaddresses` answer alike.
CF-030/031 The rbw-only private-keys warning on `importdescriptors` (spec/03a WK-310) is checked for once per result
       and set aside before the results compare; Core has no such warning.
CF-040 Dump equality: after the same operations, `bitcoin-wallet dump` of the two wallets is equal record for
       record. The list of records allowed to differ is empty: the wallet is not encrypted, and the clock is fixed.
       A control compares against a wallet with other records and must see a difference.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. A difference
is reported by field path, record type, fee or size only: the values hold addresses and descriptors (spec/06 SE-001).
"""
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException

from wallet_files import ADDRESS_TYPES, WalletFilesTest, differing_paths, record_type

NAME = "diff"
KEYPOOL = 20
# Three funded addresses of each type; a spend takes its coins by (type, index), and no coin is spent twice.
PER_TYPE = 3
# The rbw-only warning of spec/03a WK-310 that Core's importdescriptors results do not carry.
PRIVATE_KEYS_WARNING = "This descriptor contains private keys; anyone who sees it can spend this wallet's funds"


class DifferentialTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [[f"-keypool={KEYPOOL}"], [f"-keypool={KEYPOOL}"]]

    # -- calling both -----------------------------------------------------------------------------------------------

    def both(self, call):
        """`call` on our wallet and on Core's; a refusal becomes its code and message, so it compares too."""
        out = []
        for wallet in self.wallets:
            try:
                out.append(call(wallet))
            except JSONRPCException as e:
                out.append({"error": {"code": e.error["code"], "message": e.error["message"]}})
        return out

    def compare(self, name, ours, core):
        """CF-030: equal results. Where a transaction or PSBT differs, say where inside it, decoded by Core."""
        problems = differing_paths(ours, core)
        if isinstance(ours, dict) and isinstance(core, dict):
            if "fee" in ours and "fee" in core and ours["fee"] != core["fee"]:
                problems.append(f"fee: ours {ours['fee']}, Core's {core['fee']}")
            node = self.nodes[1]
            for field, decode in (("hex", node.decoderawtransaction), ("psbt", node.decodepsbt)):
                if field in ours and field in core and ours[field] != core[field]:
                    try:
                        a, b = decode(ours[field]), decode(core[field])
                    except JSONRPCException as e:
                        problems.append(f"{field}: Core cannot decode ours ({e.error['code']})")
                        continue
                    problems += [f"{field} -> {path}" for path in differing_paths(a, b)]
                    if field == "hex" and a.get("vsize") != b.get("vsize"):
                        problems.append(f"vsize: ours {a.get('vsize')}, Core's {b.get('vsize')}")
        self.check(name, problems)

    def without_private_keys_warning(self, results):
        """WK-310: check ours added its private-keys warning once to every result, and set it aside."""
        if not isinstance(results, list):
            return results, []
        problems, normalized = [], []
        for i, result in enumerate(results):
            if not isinstance(result, dict):
                normalized.append(result)
                problems.append(f"$[{i}]: not a result object")
                continue
            warnings = result.get("warnings")
            if not isinstance(warnings, list) or warnings.count(PRIVATE_KEYS_WARNING) != 1:
                normalized.append(result)
                problems.append(f"$[{i}].warnings: the private-keys warning is not there once")
                continue
            rest = [warning for warning in warnings if warning != PRIVATE_KEYS_WARNING]
            result = {key: value for key, value in result.items() if key != "warnings"}
            if rest:
                result["warnings"] = rest
            normalized.append(result)
        return normalized, problems

    def settle(self):
        """Both mempools hold the same transactions, and both wallets have seen them."""
        self.sync_mempools()
        for node in self.nodes:
            node.syncwithvalidationinterfacequeue()

    # -- the spends -------------------------------------------------------------------------------------------------

    def fund_raw(self, name, inputs, outputs, options):
        """fundrawtransaction of one raw transaction on both sides, then both sign Core's result."""
        raw = self.nodes[1].createrawtransaction(inputs, outputs, self.locktime)
        ours, core = self.both(lambda w: w.fundrawtransaction(raw, options))
        self.compare(f"CF-030 {name} fundrawtransaction", ours, core)
        if "hex" not in core:
            return None
        ours, core = self.both(lambda w: w.signrawtransactionwithwallet(core["hex"]))
        self.compare(f"CF-032 {name} signrawtransactionwithwallet", ours, core)
        return core.get("hex") if core.get("complete") else None

    def fund_psbt(self, name, inputs, outputs, options, sighash="DEFAULT"):
        """walletcreatefundedpsbt on both sides, then both sign and finalize Core's PSBT."""
        ours, core = self.both(lambda w: w.walletcreatefundedpsbt(inputs, outputs, self.locktime, options))
        self.compare(f"CF-030 {name} walletcreatefundedpsbt", ours, core)
        if "psbt" not in core:
            return None
        ours, core = self.both(lambda w: w.walletprocesspsbt(core["psbt"], True, sighash))
        self.compare(f"CF-032 {name} walletprocesspsbt ({sighash})", ours, core)
        return core.get("hex") if core.get("complete") else None

    def signed(self, name, call):
        """A call that funds and signs in one (send, sendall), not added to the wallet."""
        ours, core = self.both(call)
        self.compare(f"CF-030/032 {name}", ours, core)
        return core.get("hex") if core.get("complete") else None

    def dump_differences(self, ours, core):
        """CF-040: the records only one side has, or that differ in bytes, counted by record type."""
        mine, theirs = dict(ours), dict(core)
        counts = {}
        for key in set(mine) | set(theirs):
            if key not in theirs:
                kind = "only ours"
            elif key not in mine:
                kind = "only Core's"
            elif mine[key] != theirs[key]:
                kind = "other bytes"
            else:
                continue
            label = f"{record_type(key)}: {kind}"
            counts[label] = counts.get(label, 0) + 1
        return [f"{label} ({count})" for label, count in sorted(counts.items())]

    # -- the scenario -------------------------------------------------------------------------------------------

    def run_test(self):
        ours_node, core_node = self.nodes
        clock = int(time.time())
        for node in self.nodes:
            node.setmocktime(clock)

        core_node.createwallet(wallet_name="miner")
        miner = core_node.get_wallet_rpc("miner")
        self.generatetoaddress(core_node, 110, miner.getnewaddress())

        # The keys: made by Core in this run, never printed, imported alike into a blank wallet on each side.
        core_node.createwallet(wallet_name="keys")
        made = core_node.get_wallet_rpc("keys").listdescriptors(True)["descriptors"]
        core_node.unloadwallet("keys")
        requests = [{"desc": d["desc"], "timestamp": 0, "active": True, "internal": d["internal"],
                     "range": d["range"], "next_index": 0} for d in made]
        for node in self.nodes:
            node.createwallet(wallet_name=NAME, blank=True)
        self.wallets = [node.get_wallet_rpc(NAME) for node in self.nodes]
        ours, core = self.both(lambda w: w.importdescriptors(requests))
        ours, problems = self.without_private_keys_warning(ours)
        self.check("CF-030 importdescriptors WK-310 warning", problems)
        self.compare("CF-030 importdescriptors", ours, core)

        public = [d["desc"] for d in self.wallets[1].listdescriptors()["descriptors"]]
        problems = []
        for i, desc in enumerate(public):
            a, b = [], []
            for node, out in ((ours_node, a), (core_node, b)):
                out.append(node.getdescriptorinfo(desc))
                out.append(node.deriveaddresses(desc, [0, 4]))
            problems += [f"descriptor {i}: {path}" for path in differing_paths(a, b)]
        self.check(f"CF-034 the {len(public)} imported descriptors", problems)

        # Payments in: PER_TYPE addresses of each type, issued in the same order on both sides.
        addresses = {}
        issued = []
        problems = []
        for kind in ADDRESS_TYPES:
            for i in range(PER_TYPE):
                ours, core = self.both(lambda w: w.getnewaddress(label=f"in-{kind}-{i}", address_type=kind))
                if ours != core:
                    problems.append(f"{kind} {i}: the addresses differ")
                addresses[(kind, i)] = core
                issued.append(core)
        change = self.both(lambda w: w.getrawchangeaddress("bech32"))
        if change[0] != change[1]:
            problems.append("getrawchangeaddress: the addresses differ")
        issued.append(change[1])
        self.check(f"CF-030 the {len(issued)} addresses issued", problems)
        miner.sendmany("", {address: Decimal("1") + Decimal(n) / 100 for n, address in enumerate(issued)})
        self.generate(core_node, 1)
        self.settle()
        self.compare("CF-030 read-out after the payments in", self.read_out(self.wallets[0], issued),
                     self.read_out(self.wallets[1], issued))

        coins = {u["address"]: {"txid": u["txid"], "vout": u["vout"]} for u in self.wallets[1].listunspent()}
        coin = {key: coins[address] for key, address in addresses.items()}
        self.locktime = core_node.getblockcount()
        dest = miner.getnewaddress(address_type="bech32")
        dest2 = miner.getnewaddress(address_type="legacy")

        spends = []
        spends.append(self.fund_raw(
            "S1 legacy in, bech32 change", [coin[("legacy", 0)]], [{dest: Decimal("0.3")}],
            {"add_inputs": False, "changePosition": 1, "fee_rate": 7, "change_type": "bech32"}))
        spends.append(self.fund_psbt(
            "S2 p2sh-segwit + bech32 in, not replaceable", [coin[("p2sh-segwit", 0)], coin[("bech32", 0)]],
            [{dest: Decimal("0.5")}],
            {"add_inputs": False, "changePosition": 0, "fee_rate": Decimal("3.3"), "replaceable": False,
             "change_type": "p2sh-segwit"}))
        spends.append(self.signed(
            "S3 send, bech32m in and change",
            lambda w: w.send(outputs=[{dest: Decimal("0.25")}], options={
                "inputs": [coin[("bech32m", 0)]], "add_inputs": False, "change_position": 1, "fee_rate": 12,
                "locktime": self.locktime, "add_to_wallet": False, "change_type": "bech32m"})))
        spends.append(self.signed(
            "S4 sendall, bech32 in",
            lambda w: w.sendall(recipients=[dest], options={
                "inputs": [coin[("bech32", 1)]], "fee_rate": 5, "locktime": self.locktime,
                "add_to_wallet": False})))
        spends.append(self.fund_psbt(
            "S5 one input of each type, two outputs",
            [coin[("legacy", 1)], coin[("p2sh-segwit", 1)], coin[("bech32", 2)], coin[("bech32m", 1)]],
            [{dest: Decimal("1.5")}, {dest2: Decimal("0.7")}],
            {"add_inputs": False, "changePosition": 2, "fee_rate": Decimal("1.5")}))
        spends.append(self.fund_raw(
            "S6 fee from the output", [coin[("legacy", 2)]], [{dest2: Decimal("0.9")}],
            {"add_inputs": False, "fee_rate": 2, "subtractFeeFromOutputs": [0], "changePosition": 0}))
        spends.append(self.fund_psbt(
            "S7 p2sh-segwit in", [coin[("p2sh-segwit", 2)]], [{dest: Decimal("0.4")}],
            {"add_inputs": False, "changePosition": 1, "fee_rate": 4}, sighash="ALL|ANYONECANPAY"))
        spends.append(self.signed(
            "S8 send, bech32m in, default change",
            lambda w: w.send(outputs=[{dest2: Decimal("0.6")}], options={
                "inputs": [coin[("bech32m", 2)]], "add_inputs": False, "change_position": 0, "fee_rate": 9,
                "locktime": self.locktime, "add_to_wallet": False})))

        # Core's signed transactions go out, so both wallets go on from the same state even where a step above
        # differed. Each goes to both nodes, first to ours or to Core's in turn: with the clock fixed the nodes
        # relayed none of them in 240 s (run of 2026-12-07), and a relayed copy would arrive at another time.
        for n, spend in enumerate(spends):
            if spend is None:
                self.check(f"CF-030 spend {n + 1} broadcast", ["Core made no complete transaction"])
                continue
            for node in (self.nodes if n % 2 == 0 else self.nodes[::-1]):
                node.sendrawtransaction(spend)
        self.settle()
        self.compare("CF-030 read-out, spends in the mempool", self.read_out(self.wallets[0], issued),
                     self.read_out(self.wallets[1], issued))
        self.generate(core_node, 1)
        self.settle()
        self.compare("CF-030 read-out, spends mined", self.read_out(self.wallets[0], issued),
                     self.read_out(self.wallets[1], issued))

        # CF-040: the two files, record for record.
        for node in self.nodes:
            node.unloadwallet(NAME)
        ours_dump = self.dump(self.wallet_file(ours_node, NAME), "ours")
        core_dump = self.dump(self.wallet_file(core_node, NAME), "core")
        self.log.info(f"CHECK CF-040 records: ours {len(ours_dump)}, Core's {len(core_dump)}")
        self.check("CF-040 dump equality", self.dump_differences(ours_dump, core_dump))
        # The control: Core's wallet of the same keys before the import, which holds other records, must differ.
        keys_dump = self.dump(self.wallet_file(core_node, "keys"), "keys")
        seen = self.dump_differences(ours_dump, keys_dump)
        self.check("CF-040 control (a wallet with other records)", [] if seen else ["no difference was found"])

        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    DifferentialTest(__file__).main()
