#!/usr/bin/env python3
"""Generate crates/rbw-rpc-model/src/table_gen.rs: Bitcoin Core 32.1's RPC surface as Rust data.

    python3 conformance/tools/gen_rpc_model.py <Core v32.1 checkout>            write the outputs
    python3 conformance/tools/gen_rpc_model.py <Core v32.1 checkout> --check    fail if a committed output is stale

Inputs:
  conformance/probes/core-32.1/results/help.json      `help` of every method, recorded from the release binary
  conformance/probes/core-32.1/results/openrpc.json   `getopenrpcinfo` of the release binary (public methods)
  spec/02-rpc-overlay.toml                            owner and milestone of each method (hand-kept)
  <Core checkout>/src/rpc/*.cpp, src/wallet/rpc/*.cpp, src/zmq/zmqrpc.cpp   the `RPCMethod` definitions

Outputs (deterministic; the table carries the sha256 of every input):
  crates/rbw-rpc-model/src/table_gen.rs                         the method table
  crates/rbw-rpc-model/tests/data/core-32.1-convert-params.tsv  `vRPCConvertParams` of src/rpc/client.cpp, the
                                                                oracle of Core's own test for the argument map
  crates/rbw-rpc-model/tests/data/core-32.1-help-restored.tsv   every masked run of the recorded help that was
                                                                restored: where, what, and from which source line

Where each fact comes from, and what proves it:

  method set, category        help.json. Proved equal to the registration tables in Core's source
                              (`{"category", &fn}`) and to the overlay; 176 methods or the run fails.
  owner, milestone            the overlay.
  help text                   help.json, with the probe's masking undone (see `unmask`): the probe replaced
                              key-shaped runs with `<KEY>`, `<addr>`, `[<fpr>`, `#<chk>`, method names such as
                              `signrawtransactionwithkey` among them. Each run is restored from a string literal of
                              the method's own definition in Core's source, and the result is accepted only if
                              masking it again gives the recorded text byte for byte. The restored bytes are
                              therefore Core's source text, not a recording of the binary.
  argument names and aliases, Core's source: the `RPCArg` initializers of each `RPCMethod`. Core checks arguments
  type kind, optional,        by `RPCArg::Type`, which no dump carries in full (help prints a label that several
  hidden, skip_type_check,    kinds share and that `type_str` can replace; OpenRPC lacks hidden methods and hidden
  also_positional,            arguments and prints OBJ and OBJ_NAMED_PARAMS alike). The parse is checked against
  named-only members          every record that carries the fact:
                                help.json, all 176: count, order, first name, label and required/optional of
                                  every argument that is not hidden, and of every named-only member;
                                openrpc.json, 157: name, required, aliases, also-positional, placeholder, the
                                  schema each kind produces, and the members of each options object;
                                src/rpc/client.cpp: the (method, position, name) set of arguments that are not
                                  strings equals `vRPCConvertParams` (the equality Core's rpc_help.py asserts
                                  against the running binary), which covers hidden methods, hidden arguments and
                                  aliases.
                              Left with Core's source as the only witness: for the 19 hidden methods, STR against
                              STR_HEX, `skip_type_check` and aliases of string arguments; for hidden arguments
                              (`stop wait`), the kind beyond "not a string" and optionality; for arguments with
                              `skip_type_check` (never type-checked, whatever the kind), the kind beyond "string
                              or not".

The generator stops at the first thing it cannot fully describe: an argument list it cannot evaluate, an
initializer of a shape it does not know, a disagreement with any of the records above, a masked run with no
source literal or with two. It never guesses.
"""
import hashlib
import json
import os
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
PROBE_DIR = os.path.join("conformance", "probes", "core-32.1", "results")
REPO_INPUTS = [os.path.join(PROBE_DIR, "help.json"), os.path.join(PROBE_DIR, "openrpc.json"),
               os.path.join("spec", "02-rpc-overlay.toml")]
CORE_DIRS = ["src/rpc", "src/wallet/rpc"]  # every .cpp of these, and:
CORE_FILES = ["src/zmq/zmqrpc.cpp"]
CLIENT_CPP = "src/rpc/client.cpp"
OUT_TABLE = os.path.join("crates", "rbw-rpc-model", "src", "table_gen.rs")
OUT_CONVERT = os.path.join("crates", "rbw-rpc-model", "tests", "data", "core-32.1-convert-params.tsv")
OUT_RESTORED = os.path.join("crates", "rbw-rpc-model", "tests", "data", "core-32.1-help-restored.tsv")
LISTING = ":listing"  # the name the restored-runs file gives the answer of `help` without an argument
EXPECTED_METHODS = 176

OWNERS = {"wallet": "Wallet", "gapfill": "Gapfill", "local": "Local", "rewrite": "Rewrite", "proxy": "Proxy",
          "proxy-observed": "ProxyObserved", "node-absent": "NodeAbsent"}
MILESTONES = {"M0": "M0", "M1": "M1", "M2": "M2", "M3": "M3", "M4": "M4", "late": "Late"}
# RPCArg::Type (core:src/rpc/util.h:187-204) -> (Rust variant, label of RPCArg::ToDescriptionString
# core:src/rpc/util.cpp:948-980, whether GetArgMap calls it a string core:src/rpc/util.cpp:851-852)
KINDS = {
    "OBJ": ("Obj", "json object", False),
    "ARR": ("Arr", "json array", False),
    "STR": ("Str", "string", True),
    "NUM": ("Num", "numeric", False),
    "BOOL": ("Bool", "boolean", False),
    "OBJ_NAMED_PARAMS": ("ObjNamedParams", "json object", False),
    "OBJ_USER_KEYS": ("ObjUserKeys", "json object", False),
    "AMOUNT": ("Amount", "numeric or string", False),
    "STR_HEX": ("StrHex", "string", True),
    "RANGE": ("Range", "numeric or array", False),
}
COMPOSITE = {"OBJ", "ARR", "OBJ_NAMED_PARAMS", "OBJ_USER_KEYS"}  # the RPCArg constructor with `inner`, util.h:247-262
OPTION_KEYS = {"skip_type_check", "oneline_description", "type_str", "placeholder", "hidden", "also_positional"}
NAMED_PARAMS_NOTE = " Options object that can be used to pass named arguments, listed below."  # util.cpp:1000


class Fail(Exception):
    """Something the generator cannot fully describe."""


def fail(msg):
    raise Fail(msg)


# ------------------------------------------------------------------------------------------------ C++ tokens
TOKEN = re.compile(r'''
  (?P<ws>\s+)
 |(?P<lc>//[^\n]*)
 |(?P<bc>/\*.*?\*/)
 |(?P<raw>R"(?P<delim>[^()\\\s]{0,16})\((?P<rawbody>.*?)\)(?P=delim)")
 |(?P<str>"(?:[^"\\\n]|\\.)*")
 |(?P<chr>'(?:[^'\\\n]|\\.)*')
 |(?P<id>[A-Za-z_][A-Za-z_0-9]*)
 |(?P<num>\d(?:[A-Za-z_0-9.]|'(?=\d))*)
 |(?P<op>::|->|==|.)
''', re.S | re.X)
SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b",
                  "f": "\f", "v": "\v", "?": "?"}


class Tok:
    """One C++ token. `val` is a string literal's value; `text` its source spelling."""
    __slots__ = ("kind", "text", "line", "val")

    def __init__(self, kind, text, line, val=None):
        self.kind, self.text, self.line, self.val = kind, text, line, val

    def __repr__(self):
        return f"{self.text}@{self.line}"


def unescape(body, where):
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in SIMPLE_ESCAPES:
            out.append(SIMPLE_ESCAPES[nxt])
            i += 2
        elif nxt == "x":
            m = re.match(r"[0-9a-fA-F]+", body[i + 2:])
            if not m:
                fail(f"{where}: bad \\x escape")
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        else:
            fail(f"{where}: escape \\{nxt} is not handled")
    return "".join(out)


def lex(path, text):
    toks, line = [], 1
    for m in TOKEN.finditer(text):
        kind, s = m.lastgroup, m.group(0)
        if kind in ("rawbody", "delim"):
            kind = "raw"
        if kind == "raw":
            toks.append(Tok("str", s, line, m.group("rawbody")))
        elif kind == "str":
            toks.append(Tok("str", s, line, unescape(s[1:-1], f"{path}:{line}")))
        elif kind not in ("ws", "lc", "bc"):
            toks.append(Tok(kind, s, line))
        line += s.count("\n")
    return toks


OPEN, CLOSE = {"{": "}", "(": ")", "[": "]"}, {"}", ")", "]"}


def close_of(toks, i):
    """Index of the bracket that closes the one at `i`."""
    depth = 0
    for j in range(i, len(toks)):
        t = toks[j].text
        if toks[j].kind == "op" and t in OPEN:
            depth += 1
        elif toks[j].kind == "op" and t in CLOSE:
            depth -= 1
            if depth == 0:
                if t != OPEN[toks[i].text]:
                    fail(f"line {toks[i].line}: bracket mismatch")
                return j
    fail(f"line {toks[i].line}: unclosed bracket")


def split_top(toks):
    """The comma-separated elements of a token list, at bracket depth 0. A trailing comma adds nothing."""
    parts, cur, depth = [], [], 0
    for t in toks:
        if t.kind == "op" and t.text in OPEN:
            depth += 1
        elif t.kind == "op" and t.text in CLOSE:
            depth -= 1
        if t.kind == "op" and t.text == "," and depth == 0:
            parts.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        parts.append(cur)
    return parts


def texts(toks):
    return [t.text for t in toks]


def literal(toks, where):
    """The value of an expression that is one or more adjacent string literals and nothing else."""
    if not toks or any(t.kind != "str" for t in toks):
        fail(f"{where}: expected a string literal, found `{' '.join(texts(toks))[:80]}`")
    return "".join(t.val for t in toks)


# --------------------------------------------------------------------------------------- Core's RPC sources
class Source:
    """One C++ file of Core, tokenized, with what the argument evaluator looks up in it."""

    def __init__(self, core, rel):
        self.rel = rel
        with open(os.path.join(core, rel), "rb") as f:
            self.raw = f.read()
        self.toks = lex(rel, self.raw.decode("utf-8"))
        self.functions = {}   # name -> (params tokens, body start index, body end index)
        self.arg_consts = {}  # `static const auto X = RPCArg{...};` -> tokens between the braces
        self.registered = []  # (category, function identifier, line)
        self._index()

    def _index(self):
        toks = self.toks
        for i, t in enumerate(toks):
            # `RPCMethod name(...) {` and `std::vector<RPCArg> name(...) {`
            if t.kind == "id" and i + 2 < len(toks) and toks[i + 1].text == "(" and i > 0:
                prev = toks[i - 1].text
                is_method = prev == "RPCMethod"
                is_args = prev == ">" and texts(toks[max(0, i - 6):i]) == ["std", "::", "vector", "<", "RPCArg", ">"]
                if is_method or is_args:
                    close = close_of(toks, i + 1)
                    if close + 1 < len(toks) and toks[close + 1].text == "{":
                        # `echo()` and `echo(const std::string& name)` are overloads: key by "has parameters"
                        key = (t.text, close > i + 2)
                        if key in self.functions:
                            fail(f"{self.rel}:{t.line}: {t.text} is defined twice")
                        self.functions[key] = (toks[i + 2:close], close + 1, close_of(toks, close + 1))
            # `static const auto name = RPCArg{...};`
            if t.kind == "id" and texts(toks[i + 1:i + 4]) == ["=", "RPCArg", "{"]:
                end = close_of(toks, i + 3)
                self.arg_consts[t.text] = toks[i + 4:end]
            # `{"category", &name},` in a CRPCCommand table
            if (t.text == "{" and i + 5 < len(toks) and toks[i + 1].kind == "str" and toks[i + 2].text == ","
                    and toks[i + 3].text == "&" and toks[i + 4].kind == "id" and toks[i + 5].text == "}"):
                self.registered.append((toks[i + 1].val, toks[i + 4].text, t.line))


class Core:
    def __init__(self, root):
        self.root = root
        rels = [f"{d}/{name}" for d in CORE_DIRS for name in sorted(os.listdir(os.path.join(root, d)))
                if name.endswith(".cpp")] + CORE_FILES
        self.files = {rel: Source(root, rel) for rel in rels}
        self.client_raw = self.files[CLIENT_CPP].raw

    def input_hashes(self):
        return [(rel, hashlib.sha256(src.raw).hexdigest()) for rel, src in sorted(self.files.items())]

    def find_function(self, name, prefer, with_params=None):
        """A function by identifier and, unless None, by whether it takes parameters: in `prefer` first
        (file-local statics), else in the one file that has it."""
        keys = [(name, w) for w in (False, True) if with_params in (None, w)]
        hits = [(prefer, prefer.functions[k]) for k in keys if k in prefer.functions]
        if not hits:
            hits = [(src, src.functions[k]) for src in self.files.values() for k in keys if k in src.functions]
        if len(hits) != 1:
            fail(f"function {name}: {len(hits)} definitions found, need exactly one")
        return hits[0]


def parse_fallback(toks, where):
    """RPCArg::Fallback (core:src/rpc/util.h:206-223) -> (optional, kind of fallback)."""
    t = texts(toks)
    if t == ["RPCArg", "::", "Optional", "::", "NO"]:
        return False, "required"
    if t == ["RPCArg", "::", "Optional", "::", "OMITTED"]:
        return True, "omitted"
    if t[:3] == ["RPCArg", "::", "Default"] or t[:3] == ["RPCArg", "::", "DefaultHint"]:
        if t[3] in ("{", "(") and close_of(toks, 3) == len(toks) - 1:
            return True, "default"
    fail(f"{where}: fallback `{' '.join(t)[:80]}` is not a form the generator knows")


def parse_options(toks, where):
    """`RPCArgOptions{.a = x, ...}` or `{.a = x, ...}` (core:src/rpc/util.h:168-183)."""
    t = texts(toks)
    if t[:1] == ["RPCArgOptions"]:
        toks, t = toks[1:], t[1:]
    if t[:1] != ["{"] or close_of(toks, 0) != len(toks) - 1:
        fail(f"{where}: options `{' '.join(t)[:80]}` are not a braced list")
    out = {}
    for part in split_top(toks[1:-1]):
        p = texts(part)
        if len(p) < 4 or p[0] != "." or p[2] != "=" or p[1] not in OPTION_KEYS:
            fail(f"{where}: option `{' '.join(p)[:80]}` is not `.name = value`")
        key, value = p[1], part[3:]
        if key in out:
            fail(f"{where}: option {key} given twice")
        if key == "type_str":
            if value[0].text != "{" or value[-1].text != "}":
                fail(f"{where}: type_str is not a braced pair")
            pair = [literal(e, where) for e in split_top(value[1:-1])]
            if len(pair) != 2:
                fail(f"{where}: type_str has {len(pair)} entries, Core allows 0 or 2")
            out[key] = pair
        elif key == "oneline_description":
            out[key] = literal(value, where)
        elif texts(value) == ["true"]:
            out[key] = True
        elif texts(value) == ["false"]:
            out[key] = False
        else:
            fail(f"{where}: option {key} = `{' '.join(texts(value))[:60]}` is not a literal")
    return out


class ArgEval:
    """Evaluates the C++ expressions that build `std::vector<RPCArg>` for the forms Core 32.1 uses."""

    def __init__(self, core, src, bools=None):
        self.core, self.src = core, src
        self.bools = bools or {}  # bool locals with a known value, for `flag ? list : list`

    def arg(self, toks, where):
        """One `RPCArg`: `{"names", RPCArg::Type::KIND, fallback, description[, inner][, options]}`."""
        if texts(toks[:1]) == ["RPCArg"]:
            toks = toks[1:]
        if len(toks) == 1 and toks[0].kind == "id":
            const = self.src.arg_consts.get(toks[0].text)
            if const is None:
                fail(f"{where}: `{toks[0].text}` is not an RPCArg constant of {self.src.rel}")
            return self.arg_fields(const, f"{self.src.rel}:{toks[0].line} ({toks[0].text})")
        if not toks or toks[0].text != "{" or close_of(toks, 0) != len(toks) - 1:
            fail(f"{where}: `{' '.join(texts(toks))[:80]}` is not an RPCArg initializer")
        return self.arg_fields(toks[1:-1], f"{self.src.rel}:{toks[0].line}")

    def arg_fields(self, toks, where):
        parts = split_top(toks)
        if len(parts) < 4:
            fail(f"{where}: RPCArg with {len(parts)} fields")
        names = literal(parts[0], where)
        kind_toks = texts(parts[1])
        if kind_toks[:4] != ["RPCArg", "::", "Type", "::"] or len(kind_toks) != 5 or kind_toks[4] not in KINDS:
            fail(f"{where}: `{' '.join(kind_toks)}` is not an RPCArg::Type")
        kind = kind_toks[4]
        optional, fallback = parse_fallback(parts[2], where)
        rest = parts[4:]
        inner_toks = None
        if kind in COMPOSITE:
            if not rest:
                fail(f"{where}: {kind} argument {names!r} without its inner list")
            inner_toks, rest = rest[0], rest[1:]
        if len(rest) > 1:
            fail(f"{where}: argument {names!r} has {len(rest)} trailing fields")
        opts = parse_options(rest[0], where) if rest else {}
        arg = {"names": names, "kind": kind, "optional": optional, "fallback": fallback, "where": where,
               "hidden": opts.get("hidden", False), "skip_type_check": opts.get("skip_type_check", False),
               "also_positional": opts.get("also_positional", False), "placeholder": opts.get("placeholder", False),
               "type_str": opts.get("type_str"), "members": []}
        if kind == "OBJ_NAMED_PARAMS":
            # GetArgNames (core:src/rpc/util.cpp:754-767) and GetArgMap (:842-872) read the members' names
            # and kinds, so they are evaluated; the inner lists of the other kinds matter to no check here.
            arg["members"] = self.list(inner_toks, where)
            for member in arg["members"]:
                if member["kind"] == "OBJ_NAMED_PARAMS":
                    fail(f"{where}: OBJ_NAMED_PARAMS inside OBJ_NAMED_PARAMS")
        return arg

    def list(self, toks, where):
        """An expression of type `std::vector<RPCArg>`."""
        t = texts(toks)
        if not toks:
            fail(f"{where}: empty argument list expression")
        depth, question, colon = 0, None, None
        for i, tok in enumerate(toks):  # `flag ? list : list` at bracket depth 0
            if tok.kind == "op" and tok.text in OPEN:
                depth += 1
            elif tok.kind == "op" and tok.text in CLOSE:
                depth -= 1
            elif depth == 0 and tok.text == "?" and question is None:
                question = i
            elif depth == 0 and tok.text == ":" and question is not None and colon is None:
                colon = i
        if question is not None:
            if question != 1 or colon is None or t[0] not in self.bools:
                fail(f"{where}: conditional `{' '.join(t)[:60]}` is not over a known bool")
            chosen = toks[2:colon] if self.bools[t[0]] else toks[colon + 1:]
            return self.list(chosen, where)
        if t[:6] == ["std", "::", "vector", "<", "RPCArg", ">"]:
            if t[6:] == ["(", ")"]:
                return []
            toks, t = toks[6:], t[6:]
        if t[0] == "{":
            if close_of(toks, 0) != len(toks) - 1:
                fail(f"{where}: unbalanced argument list")
            return [self.arg(e, where) for e in split_top(toks[1:-1])]
        if t[0] == "Cat":  # util/vector.h: concatenation
            open_at = t.index("(")
            if t[1:open_at] not in ([], ["<", "std", "::", "vector", "<", "RPCArg", ">", ">"]):
                fail(f"{where}: Cat with unexpected template arguments")
            if close_of(toks, open_at) != len(toks) - 1:
                fail(f"{where}: tokens after Cat(...)")
            halves = split_top(toks[open_at + 1:-1])
            if len(halves) != 2:
                fail(f"{where}: Cat with {len(halves)} arguments")
            return self.list(halves[0], where) + self.list(halves[1], where)
        if toks[0].kind == "id" and len(toks) >= 3 and t[1] == "(" and close_of(toks, 1) == len(toks) - 1:
            return self.call(toks[0].text, split_top(toks[2:-1]), where)
        fail(f"{where}: cannot evaluate argument list `{' '.join(t)[:100]}`")

    def call(self, name, call_args, where):
        """A helper returning `std::vector<RPCArg>`: `return {...};`, or a list built with one or more
        `if (<bool parameter>) { args.push_back({...}); }` before `return args;` (FundTxDoc)."""
        src, (params, start, end) = self.core.find_function(name, self.src)
        sub = ArgEval(self.core, src)
        where = f"{src.rel}:{src.toks[start].line} ({name})"
        bindings = {}
        for i, param in enumerate(split_top(params)):
            p = texts(param)
            if p[0] != "bool" or len(p) not in (2, 4) or (len(p) == 4 and (p[2] != "=" or p[3] not in ("true", "false"))):
                fail(f"{where}: parameter `{' '.join(p)}` is not a bool with an optional literal default")
            if i < len(call_args):
                given = texts(call_args[i])
                if given not in (["true"], ["false"]):
                    fail(f"{where}: called with `{' '.join(given)}`")
                bindings[p[1]] = given == ["true"]
            elif len(p) == 4:
                bindings[p[1]] = p[3] == "true"
            else:
                fail(f"{where}: parameter {p[1]} not given")
        if len(call_args) > len(bindings):
            fail(f"{where}: called with too many arguments")
        body = src.toks[start + 1:end]
        t = texts(body)
        if t[0] == "return" and t[-1] == ";" and ";" not in t[:-1]:
            return sub.list(body[1:-1], where)
        # std::vector<RPCArg> NAME = {...};
        if t[:8] != ["std", "::", "vector", "<", "RPCArg", ">", t[6], "="] or body[8].text != "{":
            fail(f"{where}: body is not a form the generator knows")
        var, close = t[6], close_of(body, 8)
        out = sub.list(body[8:close + 1], where)
        i = close + 1
        if t[i] != ";":
            fail(f"{where}: expected `;` after the initial list")
        i += 1
        while t[i] == "if":
            if t[i + 1] != "(" or t[i + 3] != ")" or t[i + 2] not in bindings or t[i + 4] != "{":
                fail(f"{where}: `if` is not over a bool parameter")
            block_end = close_of(body, i + 4)
            stmt = body[i + 5:block_end]
            s = texts(stmt)
            if s[:4] != [var, ".", "push_back", "("] or s[-2:] != [")", ";"] or close_of(stmt, 3) != len(stmt) - 2:
                fail(f"{where}: `if` block is not one push_back")
            if bindings[t[i + 2]]:
                out.append(sub.arg(stmt[4:-2], where))
            i = block_end + 1
        if t[i:] != ["return", var, ";"]:
            fail(f"{where}: body does not end in `return {var};`")
        return out


def extract_methods(core):
    """Every registered RPC: {name: {category, args, src, body tokens}}."""
    methods = {}
    for src in core.files.values():
        for category, ident, line in src.registered:
            where = f"{src.rel}:{line}"
            dsrc, (params, start, end) = core.find_function(ident, src, False)
            body = dsrc.toks[start + 1:end]
            name_override, bools = None, {}
            t = texts(body)
            # `RPCMethod bumpfee() { return bumpfee_helper("bumpfee"); }`
            if len(body) == 6 and t[0] == "return" and body[1].kind == "id" and t[2] == "(" and body[3].kind == "str" \
                    and t[4:] == [")", ";"]:
                name_override = body[3].val
                helper = body[1].text
                dsrc, (params, start, end) = core.find_function(helper, dsrc, True)
                p = texts(params)
                if p[:-1] not in (["std", "::", "string"], ["const", "std", "::", "string", "&"]):
                    fail(f"{where}: helper {helper} does not take one std::string")
                name_param = p[-1]
                body = dsrc.toks[start + 1:end]
                # `const bool want_psbt = method_name == "psbtbumpfee";`
                for i in range(len(body) - 7):
                    b = texts(body[i:i + 8])
                    if b[:2] == ["const", "bool"] and b[3:6] == ["=", name_param, "=="] and body[i + 6].kind == "str" \
                            and b[7] == ";":
                        bools[b[2]] = body[i + 6].val == name_override
            starts = [i for i in range(len(body) - 2) if texts(body[i:i + 3]) == ["return", "RPCMethod", "{"]]
            if len(starts) != 1:
                fail(f"{where}: {ident} has {len(starts)} `return RPCMethod{{`, need exactly one")
            open_at = starts[0] + 2
            fields = split_top(body[open_at + 1:close_of(body, open_at)])
            if len(fields) not in (5, 6):
                fail(f"{where}: RPCMethod of {ident} has {len(fields)} fields")
            if name_override is not None:
                if texts(fields[0]) != [name_param]:
                    fail(f"{where}: helper's RPCMethod is not named by its parameter")
                name = name_override
            else:
                name = literal(fields[0], where)
            def_where = f"{dsrc.rel}:{body[starts[0]].line}"
            args = ArgEval(core, dsrc, bools).list(fields[2], def_where)
            if name in methods:
                fail(f"{where}: {name} is registered twice")
            methods[name] = {"name": name, "category": category, "args": args, "src": dsrc, "body": body,
                             "where": def_where}
    return methods


def check_constructor_rules(name, args):
    """The checks of RPCMethod's constructor (core:src/rpc/util.cpp:563-589): names are unique, except that a
    named-only member with `also_positional` may share its name with a positional argument."""
    positional, named, named_only = 1, 2, 4
    seen = {}
    for arg in args:
        for n in arg["names"].split("|"):
            if seen.get(n, 0) & (positional | named_only):
                fail(f"{name}: argument name {n} is not unique")
            seen[n] = seen.get(n, 0) | positional
        for member in arg["members"]:
            for n in member["names"].split("|"):
                had = seen.get(n, 0)
                if (had & positional and not member["also_positional"]) or had & (named | named_only):
                    fail(f"{name}: named-only name {n} is not unique")
                seen[n] = had | (named if member["also_positional"] else named_only)
    hidden_seen = False
    for arg in args:
        # ToString stops at the first hidden argument, "any arg that follows is also hidden" (util.cpp:787)
        if hidden_seen and not arg["hidden"]:
            fail(f"{name}: a visible argument follows a hidden one")
        hidden_seen = hidden_seen or arg["hidden"]


# ------------------------------------------------------------------------------- cross-check: help.json
def description_prefix(arg):
    """How RPCArg::ToDescriptionString(is_named_arg=true) starts (core:src/rpc/util.cpp:941-1003)."""
    label = arg["type_str"][1] if arg["type_str"] else KINDS[arg["kind"]][1]
    tail = {"required": ", required)", "omitted": ", optional)", "default": ", optional, default="}[arg["fallback"]]
    text = "(" + label + tail
    if arg["kind"] == "OBJ_NAMED_PARAMS" and arg["fallback"] != "default":
        text += NAMED_PARAMS_NOTE
    return text


def help_sections(name, text):
    """The lines of the `Arguments:` and `Named Arguments:` sections of RPCMethod::ToString
    (core:src/rpc/util.cpp:779-840). Section headers follow an empty line and start in column 0."""
    lines = text.split("\n")
    heads = {}
    for i, line in enumerate(lines):
        if i > 0 and lines[i - 1] == "" and (line in ("Arguments:", "Named Arguments:", "Examples:")
                                              or re.fullmatch(r"Result(?: \(.*\))?:", line)):
            key = "Result" if line.startswith("Result") else line[:-1]
            if key in ("Arguments", "Named Arguments") and key in heads:
                fail(f"{name}: two `{line}` headers in the recorded help")
            heads.setdefault(key, i)
    order = sorted(heads.values()) + [len(lines)]

    def body(key):
        if key not in heads:
            return []
        return lines[heads[key] + 1:order[order.index(heads[key]) + 1]]
    return body("Arguments"), body("Named Arguments")


def check_help(name, method, text):
    if not (text == name or text.startswith(name + " ") or text.startswith(name + "\n")):
        fail(f"{name}: recorded help does not start with the method name")  # util.cpp:784
    arg_lines, named_lines = help_sections(name, text)
    visible = []
    for arg in method["args"]:
        if arg["hidden"]:
            break
        visible.append(arg)
    # Top-level lines start in column 0; nested and continuation lines are indented (util.cpp:453, :538).
    got = [line for line in arg_lines if line and not line.startswith(" ")]
    if len(got) != len(visible):
        fail(f"{name}: recorded help lists {len(got)} arguments, Core's source {len(visible)}")
    for i, (line, arg) in enumerate(zip(got, visible)):
        left = f"{i + 1}. {arg['names'].split('|')[0]}"
        m = re.match(re.escape(left) + r" +(?=\()", line)
        if not m or not line[m.end():].startswith(description_prefix(arg)):
            fail(f"{name}: argument {i + 1} is `{line[:90]}` in the recorded help, the source gives "
                 f"`{left}  {description_prefix(arg)}` ({arg['where']})")
    members = [m for arg in visible for m in arg["members"]]
    got = [line for line in named_lines if line and not line.startswith(" ")]
    if len(got) != len(members):
        fail(f"{name}: recorded help lists {len(got)} named arguments, Core's source {len(members)}")
    for line, member in zip(got, members):
        left = member["names"].split("|")[0]
        m = re.match(re.escape(left) + r" +(?=\()", line)
        if not m or not line[m.end():].startswith(description_prefix(member)):
            fail(f"{name}: named argument `{line[:90]}` in the recorded help, the source gives "
                 f"`{left}  {description_prefix(member)}` ({member['where']})")


# ---------------------------------------------------------------------------- cross-check: openrpc.json
NUMBER_OR_STRING = {"integer / string", "string or numeric"}  # core:src/rpc/server.cpp:312-315


def check_schema(where, arg, schema):
    """The parts of OpenRPCArgSchema's output (core:src/rpc/server.cpp:338-434) that depend on the kind."""
    kind = arg["kind"]
    label = arg["type_str"][1] if arg["type_str"] else ""
    one_of = [s.get("type") for s in schema.get("oneOf", [])]
    if arg["skip_type_check"]:
        if "type" in schema:
            fail(f"{where}: skip_type_check in the source, but OpenRPC gives it a type")
        if label in NUMBER_OR_STRING:
            ok = one_of == ["integer", "string"]
        elif label:
            ok = schema.get("x-bitcoin-type-override") == label
        elif kind == "ARR":
            ok = one_of == ["array", "object"]
        else:
            ok = "oneOf" not in schema
        if not ok:
            fail(f"{where}: OpenRPC schema does not match a skip_type_check {kind}")
        return
    if label in NUMBER_OR_STRING:
        if one_of != ["integer", "string"] or "type" in schema:
            fail(f"{where}: OpenRPC schema is not the integer-or-string override")
        return
    if label and schema.get("x-bitcoin-type-override") != label:
        fail(f"{where}: OpenRPC lacks the type override {label!r}")
    typ = schema.get("type")
    ok = {
        "STR": typ == "string" and "pattern" not in schema,
        "STR_HEX": typ == "string" and "pattern" in schema,
        "NUM": typ == "number",
        "BOOL": typ == "boolean",
        "AMOUNT": one_of == ["number", "string"],
        "RANGE": one_of == ["number", "array"],
        "ARR": typ == "array",
        "OBJ": typ == "object" and "properties" in schema,
        "OBJ_NAMED_PARAMS": typ == "object" and "properties" in schema,
        "OBJ_USER_KEYS": typ == "object" and "properties" not in schema,
    }[kind]
    if not ok:
        fail(f"{where}: {kind} in the source ({arg['where']}), OpenRPC schema is {json.dumps(schema)[:120]}")
    if kind == "OBJ_NAMED_PARAMS":
        members = [m for m in arg["members"] if not m["hidden"]]
        first_names = [m["names"].split("|")[0] for m in members]
        # the probe wrote its JSON with sorted keys, so the order of `properties` is not Core's
        if sorted(schema["properties"]) not in (sorted(first_names), sorted(mask(n) for n in first_names)):
            fail(f"{where}: members of the options object differ between the source and OpenRPC")
        for member, first_name in zip(members, first_names):
            prop = schema["properties"].get(first_name, schema["properties"].get(mask(first_name)))
            if bool(prop.get("x-bitcoin-also-positional")) != member["also_positional"]:
                fail(f"{where}: also_positional of {member['names']} differs")
            check_schema(f"{where}.{member['names']}", member, prop)
        required = [m["names"].split("|")[0] for m in members if not m["optional"]]
        if not same_names(schema.get("required", []), required):
            fail(f"{where}: required members differ")


def same_names(recorded, source):
    """Whether a list of names from openrpc.json is `source`. openrpc.json went through the probe's mask too,
    so a name may be recorded in its masked form."""
    return list(recorded) in (list(source), [mask(n) for n in source])


def check_openrpc(methods, openrpc):
    """Two method names mask to the same `<KEY>`; the document lists methods sorted by name
    (core:src/rpc/server.cpp:913), so entries are matched by position."""
    public = sorted((n for n, m in methods.items() if m["category"] != "hidden"), key=lambda n: n.encode())
    recorded = [m["name"] for m in openrpc["methods"]]
    if not same_names(recorded, public):
        fail(f"OpenRPC methods differ from the public methods: {sorted(set(recorded) ^ {mask(n) for n in public})}")
    for doc, name in zip(openrpc["methods"], public):
        method = methods[name]
        if doc["x-bitcoin-category"] != method["category"]:
            fail(f"{name}: category differs between OpenRPC and the source")
        visible = [a for a in method["args"] if not a["hidden"]]  # core:src/rpc/server.cpp:922
        if len(doc["params"]) != len(visible):
            fail(f"{name}: OpenRPC has {len(doc['params'])} params, the source {len(visible)}")
        for param, arg in zip(doc["params"], visible):
            where = f"{name}.{arg['names']}"
            names = arg["names"].split("|")
            if not same_names([param["name"]] + param.get("x-bitcoin-aliases", []), names):
                fail(f"{where}: OpenRPC names it {param['name']} {param.get('x-bitcoin-aliases', [])}")
            if param["required"] != (not arg["optional"]):
                fail(f"{where}: required differs between OpenRPC and the source")
            if bool(param.get("x-bitcoin-also-positional")) != arg["also_positional"]:
                fail(f"{where}: also_positional differs")
            if bool(param.get("x-bitcoin-placeholder")) != arg["placeholder"]:
                fail(f"{where}: placeholder differs")
            check_schema(where, arg, param["schema"])


# ------------------------------------------------------------------ cross-check: src/rpc/client.cpp
CONVERT_ROW = re.compile(r'\{ *"([^"]*)" *, *([0-9]+) *, *"([^"]*)" *(?:, *ParamFormat::(JSON_OR_STRING|JSON|STRING))? *\},?')


def parse_convert_table(raw):
    """`vRPCConvertParams` (core:src/rpc/client.cpp), read the way core:test/functional/rpc_help.py:20-55 does."""
    rows, inside = [], False
    for line in raw.decode("utf-8").split("\n"):
        line = line.rstrip()
        if not inside:
            inside = bool(re.match(r"static const CRPCConvertParam vRPCConvertParams\[\] =", line))
        elif line.startswith("};"):
            return rows
        elif "{" in line and '"' in line:
            m = CONVERT_ROW.search(line)
            if not m:
                fail(f"client.cpp: cannot read table row `{line.strip()}`")
            rows.append((m.group(1), int(m.group(2)), m.group(3), m.group(4) or "JSON"))
    fail("client.cpp: vRPCConvertParams not found or not closed")


def arg_map(name, args):
    """RPCMethod::GetArgMap (core:src/rpc/util.cpp:842-872): [method, position, name, is a string]."""
    rows = []
    for i, arg in enumerate(args):
        for arg_name in arg["names"].split("|"):
            rows.append((name, i, arg_name, KINDS[arg["kind"]][2]))
            for member in arg["members"]:
                for member_name in member["names"].split("|"):
                    rows.append((name, i, member_name, KINDS[member["kind"]][2]))
    return rows


def check_client_table(methods, table):
    server = [row for name in sorted(methods) for row in arg_map(name, methods[name]["args"])]
    # core:test/functional/rpc_help.py:68-81, with its one exception
    client_json = sorted(r[:3] for r in table if r[3] != "STRING" and r[0] != "echojson")
    server_json = sorted(r[:3] for r in server if not r[3])
    if client_json != server_json:
        diff = sorted(set(client_json) ^ set(server_json))
        fail(f"non-string arguments differ between client.cpp and the parsed sources: {diff[:12]}")
    # core:test/functional/rpc_help.py:96-116
    known = {r[:3] for r in server}
    stale = [r[:3] for r in table if r[3] == "STRING" and r[:3] not in known]
    if stale:
        fail(f"client.cpp lists string parameters the parsed sources lack: {stale[:12]}")


# ----------------------------------------------------------------------------------- the probe's mask
# conformance/probes/core-32.1/probe.py, `mask`: the five substitutions, in its order.
MASK_RULES = [
    (re.compile(r"\b(bcrt|tb|bc)1[0-9a-z]{20,}"), "<addr>"),
    (re.compile(r"\[[0-9a-f]{8}"), "[<fpr>"),
    (re.compile(r"[1-9A-HJ-NP-Za-km-z]{24,}"), "<KEY>"),
    (re.compile(r"\b[0-9a-f]{64,}\b"), "<HEX>"),
    (re.compile(r"#[0-9a-z]{8}"), "#<chk>"),
]
MASK_TOKEN = re.compile(r"<addr>|\[<fpr>|<KEY>|<HEX>|#<chk>")


def mask(text):
    for pattern, token in MASK_RULES:
        text = pattern.sub(token, text)
    return text


def mask_segments(text):
    """`mask(text)` as a list of (shown, original): equal for text the mask left alone, a token and the run it
    replaced otherwise. Fails if a later rule reaches into an earlier rule's token."""
    segs = [(text, text)]
    for pattern, token in MASK_RULES:
        shown = "".join(s for s, _ in segs)
        bounds, pos = [], 0
        for s, o in segs:
            bounds.append((pos, pos + len(s), s, o))
            pos += len(s)
        out, cursor = [], 0  # cursor: how far `shown` has been copied to `out`
        for m in pattern.finditer(shown):
            owner = [b for b in bounds if b[0] <= m.start() and m.end() <= b[1]]
            if len(owner) != 1 or owner[0][2] != owner[0][3]:
                fail("mask: a rule matched across an earlier token")
            for b in bounds:  # copy what lies between cursor and the match
                lo, hi = max(b[0], cursor), min(b[1], m.start())
                if lo < hi:
                    out.append((b[2], b[3]) if b[2] != b[3] else (b[2][lo - b[0]:hi - b[0]],) * 2)
            out.append((token, m.group(0)))
            cursor = m.end()
        for b in bounds:
            lo = max(b[0], cursor)
            if lo < b[1]:
                out.append((b[2], b[3]) if b[2] != b[3] else (b[2][lo - b[0]:],) * 2)
        segs = out
    return segs


def string_constants(toks, where):
    """`const std::string NAME = "...";`, `NAME{"..."}` and `NAME[N] = {"...", ...}` in a token list: the named
    strings Core's help examples are built from (EXAMPLE_ADDRESS, EXAMPLE_DESCRIPTOR, ...).
    {name: (values, is an array)}"""
    consts = {}
    for i in range(len(toks) - 6):
        if texts(toks[i:i + 4]) != ["const", "std", "::", "string"] or toks[i + 4].kind != "id":
            continue
        name, j = toks[i + 4].text, i + 5
        t = texts(toks[j:j + 5])
        entry = None
        if t[0] == "=" and toks[j + 1].kind == "str":
            k = j + 1
            while toks[k].kind == "str":
                k += 1
            if toks[k].text == ";":
                entry = (["".join(x.val for x in toks[j + 1:k])], False)
        elif t[0] == "{" and toks[j + 1].kind == "str" and t[2:4] == ["}", ";"]:
            entry = ([toks[j + 1].val], False)
        elif t[0] == "[" and t[2:5] == ["]", "=", "{"]:
            parts = split_top(toks[j + 5:close_of(toks, j + 4)])
            if all(len(p) == 1 and p[0].kind == "str" for p in parts):
                entry = ([p[0].val for p in parts], True)
        if entry is None:
            continue
        if name in consts and consts[name] != entry:
            fail(f"{where}: string constant {name} has two values")
        consts[name] = entry
    return consts


def literal_pool(body, consts):
    """Every string a method's definition holds: its literals, and the longer strings that `+`, adjacent
    literals and `strprintf` with only `%s` make of literals and named constants."""
    toks = []
    i = 0
    while i < len(body):  # named constants become literals
        t = body[i]
        if t.kind == "id" and t.text in consts and (i == 0 or body[i - 1].text not in (".", "::", "->")):
            values, is_array = consts[t.text]
            if is_array:
                if (i + 3 < len(body) and body[i + 1].text == "[" and body[i + 2].kind == "num"
                        and body[i + 3].text == "]" and int(body[i + 2].text) < len(values)):
                    toks.append(Tok("str", t.text, t.line, values[int(body[i + 2].text)]))
                    i += 4
                    continue
            else:
                toks.append(Tok("str", t.text, t.line, values[0]))
                i += 1
                continue
        toks.append(t)
        i += 1
    pool = {}

    def add(value, line):
        pool.setdefault(value, line)

    changed = True
    while changed:  # fold until nothing changes
        changed, out, i = False, [], 0
        while i < len(toks):
            t = toks[i]
            if t.kind == "str":
                add(t.val, t.line)
                j, value = i + 1, t.val
                while j < len(toks):
                    if toks[j].kind == "str":
                        value += toks[j].val
                        j += 1
                    elif toks[j].text == "+" and j + 1 < len(toks) and toks[j + 1].kind == "str":
                        value += toks[j + 1].val
                        j += 2
                    else:
                        break
                if j > i + 1:
                    changed = True
                out.append(Tok("str", t.text, t.line, value))
                add(value, t.line)
                i = j
                continue
            if t.text == "strprintf" and i + 1 < len(toks) and toks[i + 1].text == "(":
                close = close_of(toks, i + 1)
                parts = split_top(toks[i + 2:close])
                if all(len(p) == 1 and p[0].kind == "str" for p in parts):
                    fmt, values = parts[0][0].val, [p[0].val for p in parts[1:]]
                    if re.sub(r"%s", "", fmt).count("%") == 0 and fmt.count("%s") == len(values):
                        pieces = fmt.split("%s")
                        value = pieces[0] + "".join(v + p for v, p in zip(values, pieces[1:]))
                        out.append(Tok("str", "strprintf", t.line, value))
                        add(value, t.line)
                        changed = True
                        i = close + 1
                        continue
            out.append(t)
            i += 1
        toks = out
    return pool


def unmask(name, recorded, pool, rel):
    """Undo the probe's mask on one recorded text.

    Each masked run is replaced by the run that a string of the method's own definition has at that place: of
    all the definition's strings whose masked form occurs in the recorded text over the run, the longest decides,
    and two longest that disagree stop the generator. The result is accepted only if `mask` turns it back into
    the recorded text. Returns (text, [(byte offset in the recorded text, masked token, original, source)])."""
    tokens = {m.start(): m.group(0) for m in MASK_TOKEN.finditer(recorded)}
    if not tokens:
        return recorded, []
    best = {}  # token offset -> (length of the masked string that decided, {original: line})
    for value, line in pool.items():
        segs = mask_segments(value)
        if all(s == o for s, o in segs):
            continue
        shown = "".join(s for s, _ in segs)
        at = recorded.find(shown)
        while at != -1:
            offset = at
            for s, o in segs:
                if s != o:
                    if tokens.get(offset) != s:
                        fail(f"{name}: internal error aligning a masked literal")
                    size, originals = best.get(offset, (0, {}))
                    if len(shown) > size:
                        best[offset] = (len(shown), {o: line})
                    elif len(shown) == size:
                        originals.setdefault(o, line)
                offset += len(s)
            at = recorded.find(shown, at + 1)
    out, cursor, restored = [], 0, []
    for offset in sorted(tokens):
        token = tokens[offset]
        if offset not in best:
            fail(f"{name}: no string literal of its definition explains the masked `{token}` at offset {offset} "
                 f"(`{recorded[max(0, offset - 40):offset + 30]!r}`)")
        originals = best[offset][1]
        if len(originals) != 1:
            fail(f"{name}: the masked `{token}` at offset {offset} could be any of {sorted(originals)}")
        (original, line), = originals.items()
        out.append(recorded[cursor:offset])
        out.append(original)
        cursor = offset + len(token)
        if "\t" in original or "\n" in original:
            fail(f"{name}: a restored run holds a tab or a newline")
        restored.append((len(recorded[:offset].encode("utf-8")), token, original, f"core:{rel}:{line}"))
    out.append(recorded[cursor:])
    text = "".join(out)
    if mask(text) != recorded:
        fail(f"{name}: masking the restored help does not give the recorded text")
    return text, restored


# ------------------------------------------------------------------------------------------- output
def rust_str(text):
    """A Rust string literal for `text`, one line, ASCII only."""
    out = ['"']
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 0x20 <= ord(ch) < 0x7f:
            out.append(ch)
        else:
            out.append("\\u{%x}" % ord(ch))
    out.append('"')
    return "".join(out)


def rust_arg(arg, indent):
    pad = " " * indent
    flags = ", ".join(f"{key}: {'true' if arg[key] else 'false'}"
                      for key in ("optional", "hidden", "skip_type_check", "also_positional"))
    head = f"{pad}Arg {{ names: {rust_str(arg['names'])}, kind: ArgKind::{KINDS[arg['kind']][0]}, {flags}, members: "
    if not arg["members"]:
        return [head + "&[] },"]
    lines = [head + "&["]
    for member in arg["members"]:
        lines.extend(rust_arg(member, indent + 4))
    lines.append(f"{pad}] }},")
    return lines


def render_table(rows, hashes, core_hashes, restored_count):
    out = [
        "// GENERATED by conformance/tools/gen_rpc_model.py. Do not edit: edit the generator or its inputs and",
        "// run it again. `gen_rpc_model.py <Core v32.1 checkout> --check` fails when this file is stale, and",
        "// tests/table.rs fails when an input inside the repository no longer has the hash recorded below.",
        "//",
        "// Not formatted by rustfmt (`#[rustfmt::skip]` on the `mod` line in lib.rs): one method per block and",
        "// one help text per line keep the diff of a regeneration readable.",
        "",
        "use crate::table::{Arg, ArgKind, Method, Milestone, Owner};",
        "",
        "/// sha256 of each generator input inside the repository, by path from the repository root.",
        "pub(crate) const REPO_INPUTS: &[(&str, &str)] = &[",
    ]
    out += [f"    ({rust_str(path)}, {rust_str(digest)})," for path, digest in hashes]
    out += ["];", "",
            "/// sha256 of each file of Bitcoin Core v32.1 the generator read, by path from the checkout's root.",
            "pub(crate) const CORE_INPUTS: &[(&str, &str)] = &["]
    out += [f"    ({rust_str(path)}, {rust_str(digest)})," for path, digest in core_hashes]
    out += ["];", "",
            "/// How many masked runs of the recorded help texts were restored from Core's source.",
            f"pub(crate) const RESTORED_RUNS: usize = {restored_count};", "",
            "/// Every method of Bitcoin Core 32.1, in the order of `CRPCTable::mapCommands` (bytewise by name).",
            f"pub(crate) static METHODS: [Method; {len(rows)}] = ["]
    for row in rows:
        milestone = f"Some(Milestone::{MILESTONES[row['milestone']]})" if row["milestone"] else "None"
        out.append("    Method {")
        out.append(f"        name: {rust_str(row['name'])},")
        out.append(f"        category: {rust_str(row['category'])},")
        out.append(f"        owner: Owner::{OWNERS[row['owner']]},")
        out.append(f"        milestone: {milestone},")
        if row["args"]:
            out.append("        args: &[")
            for arg in row["args"]:
                out.extend(rust_arg(arg, 12))
            out.append("        ],")
        else:
            out.append("        args: &[],")
        out.append(f"        help: {rust_str(row['help'])},")
        out.append("    },")
    out += ["];", "",
            "/// Indexes into `METHODS` in the order `CRPCTable::help` visits them: bytewise by category followed",
            "/// by name (core:src/rpc/server.cpp:85-87).",
            f"pub(crate) static HELP_ORDER: [u16; {len(rows)}] = ["]
    order = sorted(range(len(rows)), key=lambda i: (rows[i]["category"] + rows[i]["name"]).encode())
    for start in range(0, len(order), 20):
        out.append("    " + ", ".join(str(i) for i in order[start:start + 20]) + ",")
    out += ["];", ""]
    return "\n".join(out)


def render_convert(table, client_hash):
    out = ["# GENERATED by conformance/tools/gen_rpc_model.py. Do not edit.",
           "# vRPCConvertParams of Bitcoin Core v32.1, core:src/rpc/client.cpp (sha256 " + client_hash + "),",
           "# read as core:test/functional/rpc_help.py reads it. Columns: method, position, name, format.",
           "# Used by tests/help.rs as the oracle of Core's rpc_help.py for `help dump_all_command_conversions`."]
    out += ["\t".join((m, str(i), n, f)) for m, i, n, f in table]
    return "\n".join(out) + "\n"


def render_restored(restored):
    out = ["# GENERATED by conformance/tools/gen_rpc_model.py. Do not edit.",
           "# The probe that recorded conformance/probes/core-32.1/results/help.json replaced key-shaped runs of the",
           "# help texts with <KEY>, <addr>, [<fpr> and #<chk>. Each row is one such run and the text the generator",
           "# put back, taken from a string literal of the method's definition in Bitcoin Core v32.1.",
           "# Columns: text (a method name, or " + LISTING + " for `help` without an argument), byte offset of the",
           "# masked token in the recorded text, the token, the restored text, where the restored text is in Core.",
           "# tests/table.rs applies these rows to the recording and requires the table's help texts to come out."]
    out += ["\t".join((name, str(offset), token, original, where)) for name, offset, token, original, where in restored]
    return "\n".join(out) + "\n"


def build(core_root):
    with open(os.path.join(ROOT, PROBE_DIR, "help.json"), "rb") as f:
        helpdump = json.loads(f.read())
    with open(os.path.join(ROOT, PROBE_DIR, "openrpc.json"), "rb") as f:
        openrpc = json.loads(f.read())
    with open(os.path.join(ROOT, "spec", "02-rpc-overlay.toml"), "rb") as f:
        overlay = tomllib.load(f)["rpc"]
    core = Core(core_root)
    methods = extract_methods(core)

    # The method set: the binary's help, Core's registration tables and the overlay must name the same methods.
    recorded = helpdump["help"]
    category = {}
    for cat, names in helpdump["categories"].items():
        for name in names:
            if name in category:
                fail(f"{name} is in two categories of help.json")
            category[name] = cat.lower()
    for label, other in (("help.json texts", set(recorded)), ("Core's registration tables", set(methods)),
                         ("the overlay", set(overlay))):
        if other != set(category):
            fail(f"method set of {label} differs from help.json categories: {sorted(other ^ set(category))}")
    if len(category) != EXPECTED_METHODS:
        fail(f"{len(category)} methods, expected {EXPECTED_METHODS}")
    for name, method in methods.items():
        if method["category"] != category[name]:
            fail(f"{name}: category {category[name]} in help.json, {method['category']} in the source")

    # Named strings: those of src/rpc/util.cpp, which util.h declares for all (EXAMPLE_ADDRESS), and for each
    # method the locals of its own definition (EXAMPLE_DESCRIPTOR has a different value in two functions).
    shared = string_constants(core.files["src/rpc/util.cpp"].toks, "src/rpc/util.cpp")
    rows, restored_all = [], []
    for name in sorted(methods, key=lambda n: n.encode()):
        method, entry = methods[name], overlay[name]
        if not isinstance(recorded[name], str):
            fail(f"{name}: no help text recorded")
        check_constructor_rules(name, method["args"])
        owner, milestone = entry.get("owner"), entry.get("milestone")
        if owner not in OWNERS:
            fail(f"{name}: unknown owner {owner!r}")
        if milestone is not None and milestone not in MILESTONES:
            fail(f"{name}: unknown milestone {milestone!r}")
        if (milestone is None) != (owner == "node-absent"):
            fail(f"{name}: a milestone is required unless the owner is node-absent")
        consts = {**shared, **string_constants(method["body"], method["where"])}
        pool = literal_pool(method["body"], consts)
        pool.setdefault(name, 0)  # RPCMethod::ToString starts with m_name (core:src/rpc/util.cpp:784)
        text, restored = unmask(name, recorded[name], pool, method["src"].rel)
        check_help(name, method, text)
        restored_all += [(name,) + r for r in restored]
        rows.append({"name": name, "category": method["category"], "owner": owner, "milestone": milestone,
                     "args": method["args"], "help": text})
    check_openrpc(methods, openrpc)
    table = parse_convert_table(core.client_raw)
    check_client_table(methods, table)

    # `help` with no argument is built from the first line of each help text; it must come out as recorded.
    listing = build_listing(rows)
    if helpdump["listing"] not in (listing, mask(listing)):
        fail("the listing built from the help texts differs from the recorded `help`")
    offset, at = 0, 0  # byte offset in the recorded listing, character offset in the restored one
    for shown, original in mask_segments(listing) if helpdump["listing"] != listing else []:
        if shown != original:
            usage = listing.split("\n")[listing.count("\n", 0, at)]
            restored_all.append((LISTING, offset, shown, original, f"first line of the help of {usage.split(' ')[0]}"))
        offset += len(shown.encode("utf-8"))
        at += len(original)

    hashes = []
    for rel in REPO_INPUTS:
        with open(os.path.join(ROOT, rel), "rb") as f:
            hashes.append((rel.replace(os.sep, "/"), hashlib.sha256(f.read()).hexdigest()))
    client_hash = hashlib.sha256(core.client_raw).hexdigest()
    outputs = {OUT_TABLE: render_table(rows, hashes, core.input_hashes(), len(restored_all)),
               OUT_CONVERT: render_convert(table, client_hash),
               OUT_RESTORED: render_restored(restored_all)}
    return outputs, rows, restored_all


def build_listing(rows):
    """CRPCTable::help with an empty command (core:src/rpc/server.cpp:77-125)."""
    out, category = "", ""
    for row in sorted(rows, key=lambda r: (r["category"] + r["name"]).encode()):
        if row["category"] == "hidden":
            continue
        if category != row["category"]:
            if category:
                out += "\n"
            category = row["category"]
            out += "== " + category[:1].upper() + category[1:] + " ==\n"
        out += row["help"].split("\n", 1)[0] + "\n"
    return out[:-1]


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = {a for a in argv[1:] if a.startswith("--")}
    if len(args) != 1 or flags - {"--check", "--report"}:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        outputs, rows, restored = build(args[0])
    except (Fail, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    if "--report" in flags:
        for name, offset, token, original, where in restored:
            print(f"{name}\t{offset}\t{token}\t{original}\t{where}")
    stale = []
    for rel, text in outputs.items():
        path = os.path.join(ROOT, rel)
        data = text.encode("utf-8")
        if "--check" in flags:
            if not os.path.exists(path) or open(path, "rb").read() != data:
                stale.append(rel)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
    if stale:
        print("ERROR stale, run the generator again: " + ", ".join(stale), file=sys.stderr)
        return 1
    kinds = {}
    for row in rows:
        for arg in row["args"]:
            kinds[arg["kind"]] = kinds.get(arg["kind"], 0) + 1
    verb = "checked" if "--check" in flags else "wrote"
    print(f"{verb} {len(rows)} methods, {sum(len(r['args']) for r in rows)} arguments "
          f"({', '.join(f'{k}={v}' for k, v in sorted(kinds.items()))}); "
          f"{len(restored)} masked runs restored in {len({r[0] for r in restored})} recorded texts")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
