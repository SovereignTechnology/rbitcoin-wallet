#!/usr/bin/env python3
"""The five methods that Core does not have (spec/08 section 7), beside Core 32.1: node 0 is ours, node 1 is Core.

detection     what a client sees of them on either side: by name in `help`, in no list, and -32601 from Core (GU-102,
              GU-703, probe:rbw-methods)
requests      a payment request, written here from Core's serialization: the record it makes in the file, Core's load
              and use of the wallet, and one that another program put there (GU-701)
address_book  an entry that is taken out is gone for Core too
messages      the messages of a transaction: their place in its record, and that they stay when Core writes the record
              anew (GU-702)
details       what `rbw_gettxdetails` says of transactions of every kind, and the same rebuilt from Core's own calls on
              a copy of the wallet, as the interface does where it is attached to Core (GU-102)

Each case is one line of the log, `CHECK own <case>: ok` or its differences. A difference is a field or the kind of a
record, never an address or a text. Run by conformance/harness/run_oracle.py with Core's framework on the path, never
on a workstation. With Core on both sides there is nothing to ask.
"""
import sqlite3
import struct
from decimal import Decimal

from probes import ProbesTest, Reader, compact, text_key
from wallet_files import differing_paths, record_type

NOT_FOUND = {"code": -32601, "text": "Method not found"}
# What keeps a fee from being raised, before anything is computed (core:src/wallet/feebumper.cpp:22-58).
# The calls look for the coins first (core:src/wallet/feebumper.cpp:188-202). Those of a transaction that is in a block,
# or that a block conflicts with, are gone.
NOT_BUMPED = ("is already spent", "descendants in the wallet", "descendants in the mempool",
              "has been mined, or is conflicted", "was already bumped", "don't belong to this wallet")
METHODS = ("rbw_deleteaddressbookentry", "rbw_gettxdetails", "rbw_listreceiverequests", "rbw_setreceiverequest",
           "rbw_settxmessages")


def string(data):
    """A string as Core serializes it."""
    return compact(len(data)) + data


def receive_request(number, address, label="", amount=0, message=""):
    """`RecentRequestEntry` (core:src/qt/recentrequeststablemodel.h:18-35) with its `SendCoinsRecipient`
    (core:src/qt/sendcoinsrecipient.h:43-58)."""
    recipient = (struct.pack("<i", 1) + string(address.encode()) + string(label.encode()) + struct.pack("<q", amount)
                 + string(message.encode()) + string(b"") + string(b""))
    return struct.pack("<iqI", 1, number, 1_700_000_000) + recipient


def order_form(value):
    """The pairs after the map of a `tx` record, where Core keeps the messages (core:src/wallet/transaction.h)."""
    reader = Reader(value)
    reader.transaction()
    reader.take(32)
    reader.compact()
    reader.take(4)
    reader.compact()
    for _ in range(reader.compact()):
        reader.string()
        reader.string()
    return [(reader.string().decode(), reader.string().decode()) for _ in range(reader.compact())]


class OwnMethodsTest(ProbesTest):
    def set_test_params(self):
        super().set_test_params()

    def expect(self, problems, what, found, wanted):
        """Two values that are to be the same. A value is named by its kind only."""
        if found != wanted:
            problems.append(what)

    def hand_over(self, source, target, name):
        """A wallet that is closed here is opened there."""
        source.unloadwallet(name)
        self.move(source, target, name)
        target.loadwallet(name)
        return target.get_wallet_rpc(name)

    # -- what a client sees --------------------------------------------------------------------------------------

    def detection(self):
        ours, core = self.nodes
        problems = []
        name, wallet = self.make(ours, "own")
        core_name, core_wallet = self.make(core, "own")
        params = {"rbw_deleteaddressbookentry": ["x"], "rbw_gettxdetails": ["00" * 32], "rbw_listreceiverequests": [],
                  "rbw_setreceiverequest": ["x", "1", ""], "rbw_settxmessages": ["00" * 32, []]}
        answers = {"rbw_deleteaddressbookentry": -5, "rbw_gettxdetails": -5, "rbw_listreceiverequests": None,
                   "rbw_setreceiverequest": -5, "rbw_settxmessages": -5}
        for method in METHODS:
            call = getattr(wallet, method)
            self.expect(problems, f"{method}: Core's answer",
                        self.refusal(getattr(core_wallet, method), *params[method]), NOT_FOUND)
            self.expect(problems, f"{method}: help of Core", core.help(method), f"help: unknown command: {method}")
            text = ours.help(method)
            self.expect(problems, f"{method}: help of ours", text.split("\n")[0].split(" ")[0], method)
            self.expect(problems, f"{method}: the answer", (self.refusal(call, *params[method]) or {}).get("code"),
                        answers[method])
            # One argument too many is Core's error of that: the help text.
            self.expect(problems, f"{method}: too many arguments",
                        self.refusal(call, *params[method], 1), {"code": -1, "text": self.clean(text)})
            missing = ours.get_wallet_rpc("nosuchwallet")
            self.expect(problems, f"{method}: a wallet that is not loaded",
                        (self.refusal(getattr(missing, method), *params[method]) or {}).get("code"), -18)
        self.expect(problems, "rbw_sent", self.refusal(wallet.rbw_sent, []), NOT_FOUND)
        for what, text in (("help", ours.help()), ("the argument map", str(ours.help("dump_all_command_conversions"))),
                           ("the OpenRPC document", str(ours.getopenrpcinfo()))):
            self.expect(problems, f"{what} names one of them", "rbw_" in text, False)

        second, _ = self.make(ours, "ownother")
        for method in METHODS:
            self.expect(problems, f"{method}: two wallets and none named",
                        (self.refusal(getattr(ours, method), *params[method]) or {}).get("code"), -19)
        for wallet_name in (name, second):
            ours.unloadwallet(wallet_name)
        core.unloadwallet(core_name)
        for method in METHODS:
            self.expect(problems, f"{method}: no wallet",
                        (self.refusal(getattr(ours, method), *params[method]) or {}).get("code"), -18)
        self.again(ours, "-disablewallet", alone=True)
        for method in METHODS:
            self.expect(problems, f"{method}: -disablewallet",
                        self.refusal(getattr(ours, method), *params[method]), NOT_FOUND)
            self.expect(problems, f"{method}: help with -disablewallet", ours.help(method),
                        f"help: unknown command: {method}")
        return problems

    # -- what is kept in the file --------------------------------------------------------------------------------

    def requests(self):
        ours, core = self.nodes
        problems = []
        name, wallet = self.make(ours, "requests")
        addresses = [wallet.getnewaddress(label="an address"), wallet.getnewaddress(address_type="legacy")]
        made = {
            (addresses[0], 1): receive_request(1, addresses[0], "a label", 12_345, "two chairs"),
            (addresses[0], 2): receive_request(2, addresses[0]),
            (addresses[1], 3): receive_request(3, addresses[1], "Café", 21 * 10**14, "x" * 300),
        }
        for (address, number), value in made.items():
            self.expect(problems, "the answer to a new request",
                        wallet.rbw_setreceiverequest(address, str(number), value.hex()), True)
        wanted = sorted(value.hex() for value in made.values())
        self.expect(problems, "the list", sorted(wallet.rbw_listreceiverequests()), wanted)
        ours.unloadwallet(name)

        def stored(node):
            """The requests among the records: by address and number, as Core's key has them."""
            return {key: value for key, value in self.records(node, name).items() if record_type(key) == "destdata"}

        records = {text_key("destdata", address.encode(), f"rr{number}".encode()).hex(): string(value).hex()
                   for (address, number), value in made.items()}
        self.expect(problems, "the records", stored(ours), records)

        # Core opens the wallet, uses it and closes it.
        self.move(ours, core, name)
        core.loadwallet(name)
        there = core.get_wallet_rpc(name)
        there.setlabel(addresses[0], "another label")
        self.pay(addresses[0])
        core.unloadwallet(name)
        self.expect(problems, "the records after Core", stored(core), records)

        # And back, where one is taken out.
        self.move(core, ours, name)
        ours.loadwallet(name)
        self.expect(problems, "the list after Core", sorted(wallet.rbw_listreceiverequests()), wanted)
        self.expect(problems, "the answer to one less", wallet.rbw_setreceiverequest(addresses[0], "1", ""), True)
        del made[addresses[0], 1]
        self.expect(problems, "the list with one less", sorted(wallet.rbw_listreceiverequests()),
                    sorted(value.hex() for value in made.values()))
        ours.unloadwallet(name)
        gone = text_key("destdata", addresses[0].encode(), b"rr1").hex()
        self.expect(problems, "the records with one less", stored(ours),
                    {key: value for key, value in records.items() if key != gone})

        # One that is in the file of a wallet of Core's, as Bitcoin-Qt puts it there.
        theirs, wallet = self.make(core, "requestsofcore")
        address = wallet.getnewaddress()
        core.unloadwallet(theirs)
        value = receive_request(7, address, "theirs")

        def put(con: sqlite3.Connection):
            con.execute("INSERT INTO main (key, value) VALUES (?, ?)",
                        (text_key("destdata", address.encode(), b"rr7"), string(value)))

        name = self.edited(core, theirs, "requestsput", put)
        self.expect(problems, "Core opens it", self.opens(core, name), "loaded")
        there = self.hand_over(core, ours, name)
        self.expect(problems, "the list of Core's wallet", there.rbw_listreceiverequests(), [value.hex()])
        ours.unloadwallet(name)
        return problems

    def address_book(self):
        ours, core = self.nodes
        problems = []
        name, wallet = self.make(ours, "book")
        mine, kept, gone = wallet.getnewaddress(label="mine"), self.miner.getnewaddress(), self.miner.getnewaddress()
        for address in (kept, gone):
            wallet.setlabel(address, "shop")
        self.expect(problems, "the answer", wallet.rbw_deleteaddressbookentry(gone), None)
        for what, address in (("again", gone), ("a receiving address", mine)):
            self.expect(problems, f"the answer to {what}",
                        (self.refusal(wallet.rbw_deleteaddressbookentry, address) or {}).get("code"), -8)
        ours.unloadwallet(name)
        naming = {what: sum(address.encode() in bytes.fromhex(key) for key in self.records(ours, name))
                  for what, address in (("gone", gone), ("kept", kept))}
        self.expect(problems, "the records that name an address", naming, {"gone": 0, "kept": 2})
        self.move(ours, core, name)
        core.loadwallet(name)
        there = core.get_wallet_rpc(name)
        self.expect(problems, "Core's list of the label", list(there.getaddressesbylabel("shop")), [kept])
        self.expect(problems, "Core's labels of it", there.getaddressinfo(gone)["labels"], [])
        core.unloadwallet(name)
        return problems

    def messages(self):
        ours, core = self.nodes
        problems = []
        name, wallet = self.make(ours, "messages")
        self.pay(wallet.getnewaddress())
        txid = wallet.sendtoaddress(address=self.miner.getnewaddress(), amount=Decimal("0.3"), comment="a comment")
        other = wallet.sendtoaddress(self.miner.getnewaddress(), Decimal("0.2"))
        self.sync_mempools()
        texts = ["two chairs", "Café", "x" * 300]
        self.expect(problems, "the answer", wallet.rbw_settxmessages(txid, texts), None)
        self.expect(problems, "the details", wallet.rbw_gettxdetails(txid)["messages"], texts)
        ours.unloadwallet(name)

        def stored(node, what):
            identity = bytes.fromhex(what)[::-1]
            return bytes.fromhex(self.records(node, name)[(text_key("tx") + identity).hex()])

        pairs = [("Message", text) for text in texts]
        before = stored(ours, txid)
        self.expect(problems, "the record", order_form(before), pairs)
        self.expect(problems, "the record of another", order_form(stored(ours, other)), [])

        # Core writes the record anew when the transaction gets into a block.
        self.move(ours, core, name)
        core.loadwallet(name)
        self.mine()
        there = core.get_wallet_rpc(name)
        self.expect(problems, "Core's confirmations", there.gettransaction(txid)["confirmations"], 1)
        core.unloadwallet(name)
        after = stored(core, txid)
        self.expect(problems, "Core wrote the record", after == before, False)
        self.expect(problems, "the record after Core", order_form(after), pairs)

        self.move(core, ours, name)
        ours.loadwallet(name)
        details = wallet.rbw_gettxdetails(txid)
        self.expect(problems, "the details after Core", (details["messages"], details["confirmations"]), (texts, 1))
        self.expect(problems, "the comment after Core", wallet.gettransaction(txid)["comment"], "a comment")
        ours.unloadwallet(name)
        return problems

    # -- the details of a transaction ----------------------------------------------------------------------------

    def rebuilt(self, wallet, txid):
        """`rbw_gettxdetails` from Core's own calls, which is what the interface has where it is attached to Core."""
        said = wallet.gettransaction(txid=txid, verbose=True)
        depth, tx = said["confirmations"], said["decoded"]

        def output(out):
            """An output's address, whether it is the wallet's and whether it is change."""
            address = out["scriptPubKey"].get("address")
            info = wallet.getaddressinfo(address) if address else {"ismine": False, "ischange": False}
            return {"amount": out["value"], "address": address, "is_mine": info["ismine"], "change": info["ischange"]}

        inputs = []
        for entry in tx["vin"]:
            known = None if "coinbase" in entry else self.known(wallet, entry["txid"])
            if known is None:
                inputs.append({"is_mine": False})
                continue
            spent = output(known["decoded"]["vout"][entry["vout"]])
            del spent["change"]
            inputs.append({key: value for key, value in spent.items() if value is not None})
        outputs = [output(out) for out in tx["vout"]]
        to_maturity = max(0, 101 - max(depth, 0)) if "coinbase" in tx["vin"][0] else 0
        in_mempool = self.refusal(self.nodes[1].getmempoolentry, txid) is None
        abandoned = any(entry.get("abandoned", False) for entry in said["details"])
        bump = (self.refusal(wallet.psbtbumpfee, txid) or {"text": ""})["text"]
        out = {
            "credit": Decimal(0) if to_maturity else sum((o["amount"] for o in outputs if o["is_mine"]), Decimal(0)),
            "debit": sum((i["amount"] for i in inputs if i["is_mine"]), Decimal(0)),
            "change": sum((o["amount"] for o in outputs if o["change"]), Decimal(0)),
            "txin_is_mine": [i["is_mine"] for i in inputs],
            "txout_is_mine": [o["is_mine"] for o in outputs],
            "txout_is_change": [o["change"] for o in outputs],
            "txout_address_is_mine": [o["is_mine"] for o in outputs],
            "inputs": inputs,
            "messages": [],
            "payment_requests": [],
            "confirmations": depth,
            "blocks_to_maturity": to_maturity,
            "in_mempool": in_mempool,
            "is_trusted": said.get("trusted", True),
            "is_abandoned": abandoned,
            "can_abandon": depth == 0 and not in_mempool and not abandoned,
            # `psbtbumpfee` commits nothing. It takes inputs of others, which `bumpfee` does not.
            "can_bump": all(i["is_mine"] for i in inputs) and not any(text in bump for text in NOT_BUMPED),
        }
        if "blockheight" in said:
            out["block_height"] = said["blockheight"]
        return out

    def known(self, wallet, txid):
        return None if self.refusal(wallet.gettransaction, txid) else wallet.gettransaction(txid=txid, verbose=True)

    def details(self):
        ours, core = self.nodes
        problems = []
        name, wallet = self.make(ours, "details")
        foreign = self.miner.getnewaddress()
        for kind in ("legacy", "p2sh-segwit", "bech32", "bech32m", "bech32", "bech32"):
            self.miner.sendtoaddress(wallet.getnewaddress(address_type=kind), 1)
        self.mine()
        txids = {"received": wallet.listtransactions()[0]["txid"]}
        [block] = self.generatetoaddress(core, 1, wallet.getnewaddress())
        txids["a young coinbase"] = core.getblock(block)["tx"][0]

        # One that is given up.
        ours.unloadwallet(name)
        self.again(ours, "-walletbroadcast=0")
        ours.loadwallet(name)
        wallet = ours.get_wallet_rpc(name)
        txids["abandoned"] = wallet.sendtoaddress(foreign, Decimal("0.21"))
        wallet.abandontransaction(txids["abandoned"])
        ours.unloadwallet(name)
        self.again(ours)
        ours.loadwallet(name)
        wallet = ours.get_wallet_rpc(name)

        # One that a block will conflict with, from a coin of its own.
        used = {(entry["txid"], entry["vout"])
                for entry in wallet.gettransaction(txid=txids["abandoned"], verbose=True)["decoded"]["vin"]}
        coins = [coin for coin in wallet.listunspent() if (coin["txid"], coin["vout"]) not in used]

        def spend(coin, amount):
            raw = wallet.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {foreign: amount})
            return wallet.signrawtransactionwithwallet(raw)["hex"]

        instead = spend(coins[0], Decimal("0.997"))
        txids["conflicted"] = ours.sendrawtransaction(spend(coins[0], Decimal("0.998")))
        # The others: paid in a block, replaced, to itself, spent again, all of it without change, and from others.
        txids["replaced"] = wallet.sendtoaddress(foreign, Decimal("0.3"))
        self.sync_mempools()
        txids["replacement"] = wallet.bumpfee(txids["replaced"])["txid"]
        txids["to itself"] = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("0.4"))
        txids["to change"] = wallet.sendtoaddress(wallet.getrawchangeaddress(), Decimal("0.1"))
        txids["received in the mempool"] = self.miner.sendtoaddress(wallet.getnewaddress(), Decimal("0.6"))
        self.sync_mempools()

        # The same wallet on both sides.
        ours.unloadwallet(name)
        self.move(ours, core, name)
        for node in (ours, core):
            node.loadwallet(name)
        there = core.get_wallet_rpc(name)
        seen = {}

        def compare(when):
            for what, txid in txids.items():
                found, wanted = wallet.rbw_gettxdetails(txid), self.rebuilt(there, txid)
                if found["confirmations"] < 0:
                    # Core's calls do not say which block it is in conflict with.
                    seen[what] = found.pop("block_height", None)
                paths = differing_paths(found, wanted)
                problems.extend(f"{what}, {when}: {path}" for path in paths)
                self.log.info(f"NOTE own {when}, {what}: " + ", ".join(
                    f"{key} {found[key]}" for key in ("confirmations", "in_mempool", "is_trusted", "is_abandoned",
                                                      "can_abandon", "can_bump")))

        compare("before a block")
        self.generateblock(core, foreign, [instead])
        height = core.getblockcount()
        compare("after a conflict")
        self.expect(problems, "the block of the conflict", seen.get("conflicted"), height)
        self.mine(2)
        compare("after blocks")
        for node in (ours, core):
            node.unloadwallet(name)
        return problems

    def run_test(self):
        self.begin()
        if self.control:
            self.log.info("NOTE own: nothing to ask with Core on both sides")
            return
        for case in (self.detection, self.requests, self.address_book, self.messages, self.details):
            try:
                problems = case()
            except Exception as error:
                self.log.exception(f"own {case.__name__}")
                problems = [f"it did not run: {self.clean(repr(error))[:300]}"]
            self.check(f"own {case.__name__}", problems)
            self.usual()
        self.finish()


if __name__ == "__main__":
    OwnMethodsTest(__file__).main()
