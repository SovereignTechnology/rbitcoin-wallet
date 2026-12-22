#!/usr/bin/env python3
"""CF-034 (spec/09 §5): descriptors over Core's whole grammar, answered by both sides. Node 0 is ours, node 1 is
Bitcoin Core 32.1.

A generator writes descriptors from Core's grammar (core:src/script/descriptor.cpp:2374-2796,
core:src/script/miniscript.h:1960-2090): every function, the key forms (hex, x-only, uncompressed, WIF, extended keys
with origin, path, hardened steps, wildcard and multipath, musig()), script trees, and miniscript in wsh() and tr().
Most are valid; some use a function where it is not allowed, or a key or a number it does not take, and each kind of
slip in the text is made on valid ones. Both sides are asked, and the answers, a refusal's code and message included,
must be equal:

  getdescriptorinfo    the canonical text, the checksum, ranged, solvable, private keys.
  deriveaddresses      the first addresses.
  importdescriptors    the private ones into a wallet with private keys, the public ones into one without.
  listdescriptors      the text each wallet writes back, public and private; and getaddressinfo of the addresses.
  bitcoin-wallet dump  the two files record for record: the descriptor ids, which are hashes of the text, the key
                       records and the caches (spec/05-wallet-file-format.md).

Half of the descriptors come from a fixed seed, so that a finding stays found; the other half from the run's own, which
the framework logs and this prints (--randomseed repeats it). A NOTE says which functions Core accepted; one it never
accepted from the fixed seed fails the oracle, for then the generator does not cover the grammar.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. A finding names the
descriptor by its shape: its text with keys, hashes and fingerprints taken out (spec/06 SE-001).
"""
import random
import re
import time

from test_framework.address import key_to_p2pkh, key_to_p2wpkh, script_to_p2sh, output_key_to_p2tr
from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.key import ECKey, ORDER
from test_framework.wallet_util import bytes_to_wif

from differential import DifferentialTest
from wallet_files import differing_paths

FIXED_SEED = 34
PER_SEED = 220
SLIPS_PER_SEED = 120
LAST_INDEX = 3
# Every name the grammar has. `musig` and the miniscript fragments are counted where they stand.
NAMES = ["pk", "pkh", "wpkh", "combo", "multi", "sortedmulti", "multi_a", "sortedmulti_a", "sh", "wsh", "tr", "rawtr",
         "addr", "raw", "unused", "musig", "older", "after", "sha256", "hash256", "ripemd160", "hash160", "andor",
         "and_v", "and_b", "and_n", "or_b", "or_c", "or_d", "or_i", "thresh", "pk_k", "pk_h"]


def shape(text):
    """A descriptor or an error message without what identifies a key: hex, Base58 and Bech32 strings, fingerprints."""
    text = re.sub(r"\[[0-9a-fA-F]{8}", "[F", text)
    return re.sub(r"[0-9A-Za-z]{17,}", "K", text)


class Grammar:
    """Writes descriptors. All it draws comes from `rng`."""

    def __init__(self, rng, private):
        self.rng = rng
        self.private = private
        self.multipath = 0

    # -- keys ---------------------------------------------------------------------------------------------------

    def secret(self):
        return self.rng.randrange(1, ORDER).to_bytes(32, "big")

    def path(self, hardened, most=3):
        """Steps below a key, hardened ones where they are allowed."""
        out = ""
        for _ in range(self.rng.randrange(most + 1)):
            out += "/" + str(self.rng.choice([0, 1, 44, 2147483647, self.rng.randrange(1 << 31)]))
            if hardened and self.rng.random() < 0.4:
                out += self.rng.choice("h'")
        return out

    def origin(self):
        if self.rng.random() < 0.6:
            return ""
        return f"[{self.rng.randbytes(4).hex()}{self.path(hardened=True)}]"

    def key(self, compressed=True, xonly=False, extended=None, ranged=True):
        """One key expression. `extended`: only an extended key (True) or never one (False). With `xonly` a public key
        may be 32 bytes, with `compressed` off a key may be uncompressed."""
        rng = self.rng
        private = self.private and rng.random() < 0.85
        if extended is None:
            extended = rng.random() < 0.55
        if not extended:
            key = ECKey()
            key.set(self.secret(), compressed=compressed or rng.random() < 0.5)
            if private:
                return self.origin() + bytes_to_wif(key.get_bytes(), key.is_compressed)
            public = key.get_pubkey().get_bytes().hex()
            return self.origin() + (public[2:] if xonly and rng.random() < 0.6 else public)
        key = ExtendedPrivateKey.from_seed(rng.randbytes(32))
        text = self.origin() + (key.to_string() if private else key.pubkey().to_string()) + self.path(private)
        if ranged and self.multipath and rng.random() < 0.7:
            steps = rng.sample(range(10), self.multipath)
            mark = rng.choice(["", "h"]) if private else ""
            text += "/<" + ";".join(f"{step}{mark}" for step in steps) + ">"
        if ranged and rng.random() < 0.7:
            text += "/*" + (rng.choice(["", "", "h", "'"]) if private else "")
        return text

    def taproot_key(self):
        """A key of tr() or rawtr(): one of its own, or musig()."""
        if self.rng.random() < 0.7:
            return self.key(xonly=True)
        count = self.rng.randrange(1, 4)
        if self.rng.random() < 0.5:
            keys = ",".join(self.key(extended=True, ranged=False) for _ in range(count))
            return f"musig({keys}){self.path(False)}" + self.rng.choice(["", "/*"])
        return f"musig({','.join(self.key() for _ in range(count))})"

    # -- scripts ------------------------------------------------------------------------------------------------

    def threshold(self, keys, name):
        """A multi() of any name, sometimes with a threshold it cannot have."""
        n = len(keys)
        k = self.rng.choice([0, n + 1]) if self.rng.random() < 0.04 else self.rng.randrange(1, n + 1)
        return f"{name}({k},{','.join(keys)})"

    def multi(self, most, compressed=True):
        keys = [self.key(compressed=compressed) for _ in range(self.rng.randrange(1, most + 1))]
        return self.threshold(keys, self.rng.choice(["multi", "sortedmulti"]))

    def multi_a(self):
        keys = [self.key(xonly=True) for _ in range(self.rng.randrange(1, 6))]
        return self.threshold(keys, self.rng.choice(["multi_a", "sortedmulti_a"]))

    def lock(self):
        rng = self.rng
        kind = rng.randrange(4)
        if kind == 0:
            return f"older({rng.choice([1, 144, 65535, 4194305, 4259839, rng.randrange(1, 1 << 31)])})"
        if kind == 1:
            return f"after({rng.choice([1, 500, 499999999, 500000000, 1700000000, rng.randrange(1, 1 << 31)])})"
        name, size = rng.choice([("sha256", 32), ("hash256", 32), ("ripemd160", 20), ("hash160", 20)])
        return f"{name}({rng.randbytes(size).hex()})"

    def ms_key(self, tap):
        return self.key(xonly=tap)

    def ms(self, kind, depth, tap):
        """Miniscript of one basic type, B, V, K or W. Each fragment stands where its type allows it; whether the whole
        is sane is for the two sides to say, alike."""
        rng = self.rng
        sub = lambda k: self.ms(k, depth - 1, tap)  # noqa: E731
        key = lambda: self.ms_key(tap)  # noqa: E731
        if kind == "K":
            if depth <= 0 or rng.random() < 0.7:
                return rng.choice([lambda: f"pk_k({key()})", lambda: f"pk_h({key()})"])()
            return rng.choice([
                lambda: f"and_v({sub('V')},{sub('K')})",
                lambda: f"or_i({sub('K')},{sub('K')})",
                lambda: f"andor({sub('B')},{sub('K')},{sub('K')})"])()
        if kind == "V":
            if depth <= 0 or rng.random() < 0.7:
                return "v:" + self.unwrapped(self.ms("B", depth - 1, tap))
            return rng.choice([
                lambda: f"and_v({sub('V')},{sub('V')})",
                lambda: f"or_c({sub('B')},{sub('V')})",
                lambda: f"or_i({sub('V')},{sub('V')})",
                lambda: f"andor({sub('B')},{sub('V')},{sub('V')})"])()
        if kind == "W":
            return rng.choice([lambda: f"s:pk({key()})", lambda: f"s:pk({key()})",
                               lambda: "a:" + self.unwrapped(sub("B")),
                               lambda: "sln:" + self.lock()])()
        if depth <= 0:
            return rng.choice([lambda: f"pk({key()})", lambda: f"pk({key()})", lambda: f"pkh({key()})", self.lock])()
        return rng.choice([
            lambda: f"and_v({sub('V')},{sub('B')})",
            lambda: f"and_v({sub('V')},{sub('B')})",
            lambda: f"and_b({sub('B')},{sub('W')})",
            lambda: f"and_n({sub('B')},{sub('B')})",
            lambda: f"or_b({sub('B')},{sub('W')})",
            lambda: f"or_d({sub('B')},{sub('B')})",
            lambda: f"or_i({sub('B')},{sub('B')})",
            lambda: f"andor({sub('B')},{sub('B')},{sub('B')})",
            lambda: self.thresh(sub),
            lambda: self.threshold([key() for _ in range(rng.randrange(1, 4))], "multi_a" if tap else "multi"),
            lambda: "c:" + self.unwrapped(sub("K")),
            lambda: rng.choice(["j", "n", "l", "u", "t", "dv"]) + ":" + self.unwrapped(sub("B")),
            lambda: f"pk({key()})"])()

    @staticmethod
    def unwrapped(text):
        """What can follow another wrapper's colon: wrappers are written together, as in `tv:X`."""
        wrappers = re.match(r"([asctdvjnlu]+):", text)
        return text if not wrappers else text[:wrappers.end() - 1] + ":" + text[wrappers.end():]

    def thresh(self, sub):
        count = self.rng.randrange(1, 4)
        subs = [sub("B")] + [sub("W") for _ in range(count)]
        return f"thresh({self.rng.randrange(1, len(subs) + 1)},{','.join(subs)})"

    def sane(self, tap):
        """Miniscript as people write it, which is nearly always sane."""
        rng = self.rng
        pk = lambda: f"pk({self.ms_key(tap)})"  # noqa: E731
        return rng.choice([
            lambda: f"and_v(v:{pk()},{self.lock()})",
            lambda: f"or_d({pk()},and_v(v:pkh({self.ms_key(tap)}),older({rng.randrange(1, 65536)})))",
            lambda: f"andor({pk()},{self.lock()},{pk()})",
            lambda: f"and_n({pk()},and_b(older({rng.randrange(1, 65536)}),a:{pk()}))",
            lambda: f"thresh(2,{pk()},s:{pk()},s:{pk()},sln:after({rng.randrange(1, 500000000)}))",
            lambda: f"or_i({pk()},and_v(v:{pk()},{self.lock()}))",
            lambda: f"or_b({pk()},s:{pk()})",
            lambda: f"and_b({pk()},a:{pk()})",
            lambda: f"and_v(or_c({pk()},v:{pk()}),{pk()})",
            lambda: f"c:or_i(pk_k({self.ms_key(tap)}),pk_h({self.ms_key(tap)}))",
            lambda: f"t:or_c({pk()},and_v(v:{pk()},v:{self.lock()}))"])()

    def miniscript(self, tap):
        if self.rng.random() < 0.6:
            return self.sane(tap)
        return self.ms("B", self.rng.randrange(1, 4), tap)

    def leaf(self):
        return self.rng.choice([lambda: f"pk({self.key(xonly=True)})", self.multi_a, lambda: self.miniscript(True)])()

    def tree(self, depth):
        if depth <= 0 or self.rng.random() < 0.4:
            return self.leaf()
        return "{" + self.tree(depth - 1) + "," + self.tree(depth - 1) + "}"

    def in_wsh(self):
        return self.rng.choice([
            lambda: f"pk({self.key()})", lambda: f"pkh({self.key()})", lambda: self.multi(5),
            lambda: self.miniscript(False), lambda: self.miniscript(False), lambda: self.miniscript(False)])()

    def address(self):
        key = ECKey()
        key.set(self.secret(), compressed=True)
        public = key.get_pubkey().get_bytes()
        return self.rng.choice([key_to_p2pkh(public), key_to_p2wpkh(public), script_to_p2sh(public),
                                output_key_to_p2tr(public[1:])])

    def misplaced(self):
        """A function, a key or a number where Core does not take it."""
        rng = self.rng
        return rng.choice([
            lambda: f"wsh(wpkh({self.key()}))",
            lambda: f"wsh(wsh(pk({self.key()})))",
            lambda: f"sh(sh(pk({self.key()})))",
            lambda: f"sh(tr({self.key()}))",
            lambda: f"wsh(combo({self.key()}))",
            lambda: f"sh(addr({self.address()}))",
            lambda: f"wsh(raw({rng.randbytes(4).hex()}))",
            lambda: f"sh(rawtr({self.key()}))",
            lambda: f"sh(unused({self.key(extended=False)}))",
            lambda: f"wsh(multi_a(1,{self.key()}))",
            lambda: f"tr({self.key()},multi(1,{self.key()}))",
            lambda: f"tr({self.key()},wpkh({self.key()}))",
            lambda: f"tr({self.key()},sh(pk({self.key()})))",
            lambda: f"wpkh({self.key(compressed=False, extended=False)})",
            lambda: f"wsh(pk({self.key(compressed=False, extended=False)}))",
            lambda: f"wpkh({self.taproot_key()})",
            lambda: f"multi(1,{','.join(self.key() for _ in range(4))})",
            lambda: f"sh(multi(1,{','.join(self.key(extended=False) for _ in range(16))}))",
            lambda: f"wsh(multi(1,{','.join(self.key(extended=False) for _ in range(21))}))",
            lambda: f"older({rng.randrange(1, 100)})",
            lambda: f"sh(older({rng.randrange(1, 100)}))",
            lambda: self.sane(False),
            lambda: f"unused({self.key(extended=True)})",
            lambda: f"wsh(older({rng.choice([0, 1 << 31])}))",
            lambda: f"wsh(and_v(v:pk({self.key()}),after({rng.choice([0, 1 << 31])})))",
            lambda: f"wsh(and_b(after(10),a:and_b(after(1700000000),a:pk({self.key()}))))"])()

    def descriptor(self):
        """One descriptor, without its checksum."""
        rng = self.rng
        self.multipath = rng.choice([0, 0, 0, 2, 3])
        if rng.random() < 0.12:
            return self.misplaced()
        return rng.choice([
            lambda: f"pk({self.key(compressed=False)})",
            lambda: f"pkh({self.key(compressed=False)})",
            lambda: f"wpkh({self.key()})",
            lambda: f"combo({self.key(compressed=False)})",
            lambda: self.multi(3, compressed=False),
            lambda: f"sh(pk({self.key(compressed=False)}))",
            lambda: f"sh(pkh({self.key(compressed=False)}))",
            lambda: f"sh(wpkh({self.key()}))",
            lambda: f"sh({self.multi(6)})",
            lambda: f"sh(wsh({self.in_wsh()}))",
            lambda: f"wsh({self.in_wsh()})",
            lambda: f"wsh({self.in_wsh()})",
            lambda: f"wsh({self.in_wsh()})",
            lambda: f"tr({self.taproot_key()})",
            lambda: f"tr({self.taproot_key()},{self.tree(3)})",
            lambda: f"tr({self.taproot_key()},{self.tree(3)})",
            lambda: f"tr({self.taproot_key()},{self.leaf()})",
            lambda: f"rawtr({self.taproot_key()})",
            lambda: f"addr({self.address()})",
            lambda: f"raw({rng.randbytes(rng.randrange(0, 40)).hex()})",
            lambda: f"unused({self.key(ranged=False)})"])()

    def slip(self, text):
        """`text`, a descriptor with its checksum, with one slip: what is done, and the result."""
        rng = self.rng
        at = rng.randrange(len(text))
        body, _, checksum = text.partition("#")
        return rng.choice([
            lambda: ("a character left out", text[:at] + text[at + 1:]),
            lambda: ("a character twice", text[:at] + text[at] + text[at:]),
            lambda: ("another character", text[:at] + rng.choice("0aZ(),/*<>[]{}h'#: ;~\t") + text[at + 1:]),
            lambda: ("a character without a checksum", body[:at] + rng.choice("0aZ(),/*<>[]{}h'") + body[at:]),
            lambda: ("cut off", body[:at]),
            lambda: ("another checksum", body + "#" + checksum[::-1]),
            lambda: ("a short checksum", text[:-1]),
            lambda: ("two checksums", text + "#" + checksum),
            lambda: ("a parenthesis more", body + ")"),
            lambda: ("a space before", " " + body),
            lambda: ("upper case", body.upper()),
            lambda: ("a hardened step", body.replace("/*", "/1h/*", 1)),
            lambda: ("a step too large", body.replace("/*", "/2147483648/*", 1)),
            lambda: ("another wildcard", body.replace("/*", "/*/*", 1)),
            lambda: ("a multipath of one", body.replace("/*", "/<0>/*", 1)),
            lambda: ("a multipath with a step twice", body.replace("/*", "/<1;1>/*", 1)),
            lambda: ("two multipaths", body.replace("/*", "/<0;1>/<2;3>/*", 1)),
            lambda: ("a comma more", body.replace(",", ",,", 1)),
            lambda: ("nothing in the parentheses", re.sub(r"\([^()]*\)", "()", body, count=1))])()


class DescriptorsTest(DifferentialTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [["-keypool=5"], ["-keypool=5"]]

    def ask(self, method, *params):
        """One call on both nodes."""
        out = []
        for node in self.nodes:
            try:
                out.append(getattr(node, method)(*params))
            except JSONRPCException as e:
                out.append({"error": {"code": e.error["code"], "message": e.error["message"]}})
        return out

    @staticmethod
    def difference(name, ours, core):
        """The problems of one question, with the two messages by shape where the messages are what differs."""
        problems = [f"{name}: {path}" for path in differing_paths(ours, core)]
        if problems:
            for side, answer in (("ours", ours), ("Core's", core)):
                if isinstance(answer, dict) and "error" in answer:
                    problems.append(f"{name}: {side} is {answer['error']['code']} {shape(answer['error']['message'])}")
        return problems

    def question(self, text):
        """getdescriptorinfo and deriveaddresses of one descriptor: the problems, Core's answer, and the addresses."""
        ours, core = self.ask("getdescriptorinfo", text)
        problems = self.difference("getdescriptorinfo", ours, core)
        if "error" in core:
            return problems, None, []
        params = [descsum_create(text) if "#" not in text else text]
        if core["isrange"]:
            params.append([0, LAST_INDEX])
        ours, core_addresses = self.ask("deriveaddresses", *params)
        problems += self.difference("deriveaddresses", ours, core_addresses)
        found = core_addresses if isinstance(core_addresses, list) else []
        flat = [a for entry in found for a in (entry if isinstance(entry, list) else [entry])]
        return problems, core, flat

    def wallet_round(self, label, private, accepted):
        """Import, read back, and the files."""
        name = f"cf034-{label}"
        for node in self.nodes:
            node.createwallet(wallet_name=name, disable_private_keys=not private, blank=True)
        self.wallets = [node.get_wallet_rpc(name) for node in self.nodes]
        requests = []
        for text, info, _ in accepted:
            request = {"desc": descsum_create(text), "timestamp": "now"}
            if info["isrange"]:
                request["range"] = [0, LAST_INDEX]
            requests.append(request)
        ours, core = self.both(lambda w: w.importdescriptors(requests))
        problems = []
        imported = 0
        for i, (text, _, _) in enumerate(accepted):
            problems += [f"{p} [{shape(text)}]" for p in self.difference("importdescriptors", ours[i], core[i])]
            imported += core[i]["success"]
        self.check(f"CF-034 {label}: importdescriptors of {len(requests)}, {imported} taken", problems)
        self.check(f"CF-034 {label}: some are taken", [] if imported * 4 > len(requests) else ["fewer than a quarter"])

        for with_keys in ([False, True] if private else [False]):
            ours, core = self.both(lambda w: w.listdescriptors(with_keys))
            what = "private" if with_keys else "public"
            self.check(f"CF-034 {label}: listdescriptors, {what}", differing_paths(ours, core))
        problems = []
        for text, _, addresses in accepted:
            for address in addresses[:2]:
                ours, core = self.both(lambda w: w.getaddressinfo(address))
                problems += [f"{p} [{shape(text)}]" for p in self.difference("getaddressinfo", ours, core)]
        self.check(f"CF-034 {label}: getaddressinfo", problems)

        for node in self.nodes:
            node.unloadwallet(name)
        dumps = [self.dump(self.wallet_file(node, name), f"{label}-{node.index}") for node in self.nodes]
        self.check(f"CF-034 {label}: dump equality of {len(dumps[1])} records", self.dump_differences(*dumps))

    def run_test(self):
        clock = int(time.time())
        for node in self.nodes:
            node.setmocktime(clock)
        core_node = self.nodes[1]
        core_node.createwallet(wallet_name="miner")
        self.generatetoaddress(core_node, 1, core_node.get_wallet_rpc("miner").getnewaddress())

        own_seed = random.randrange(1 << 32)
        self.log.info(f"NOTE the run's own seed is {own_seed}, from the framework's {self.options.randomseed}")
        for seed_name, seed in (("fixed", FIXED_SEED), ("own", own_seed)):
            covered = {}
            for private in (True, False):
                grammar = Grammar(random.Random(f"{seed}-{private}"), private)
                label = f"{seed_name} seed, {'private' if private else 'public'}"
                accepted, problems = [], []
                for _ in range(PER_SEED):
                    text = grammar.descriptor()
                    found, info, addresses = self.question(text)
                    problems += [f"{p} [{shape(text)}]" for p in found]
                    if info is not None:
                        accepted.append((text, info, addresses))
                        for function in set(re.findall(r"([a-z0-9_]+)\(", text)):
                            covered[function] = covered.get(function, 0) + 1
                self.check(f"CF-034 {label}: {PER_SEED} descriptors, Core takes {len(accepted)}", problems)
                self.check(f"CF-034 {label}: Core takes most", [] if len(accepted) * 2 > PER_SEED else ["it does not"])

                problems, refused = [], 0
                for _ in range(SLIPS_PER_SEED):
                    text = descsum_create(grammar.rng.choice(accepted)[0])
                    slip, slipped = grammar.slip(text)
                    found, info, _ = self.question(slipped)
                    refused += info is None
                    problems += [f"{p} [{slip}: {shape(slipped)}]" for p in found]
                self.check(f"CF-034 {label}: {SLIPS_PER_SEED} slips, Core refuses {refused}", problems)
                self.wallet_round(label.replace(" seed, ", "-"), private, accepted)
            self.log.info("NOTE accepted by Core, " + seed_name + " seed: "
                          + ", ".join(f"{name} {covered.get(name, 0)}" for name in NAMES))
            if seed_name == "fixed":
                missing = [name for name in NAMES if name not in covered]
                self.check("CF-034 every function of the grammar is among them", missing)

        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    DescriptorsTest(__file__).main()
