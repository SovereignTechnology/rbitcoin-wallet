#!/usr/bin/env python3
"""Deterministic input corpus for the differential run of rbw-coreutil against Bitcoin Core's own sources.

One case per line on stdout: an operation name, then tab-separated arguments. Byte-string arguments are hex.
The random seed is fixed, so the corpus (and its sha256, which run.sh prints) is the same on every run.
"""
import base64
import random
import sys

R = random.Random(20261130)
out = sys.stdout
I64MAX, I64MIN = (1 << 63) - 1, -(1 << 63)
# First second for which C++'s `secs - days` does not overflow a signed 64-bit count.
SAFE_MIN = -9223372036854720000


def hx(b):
    return b.hex()


def emit(op, *args):
    out.write(op + "\t" + "\t".join(args) + "\n")


def toks(s):
    return [c.encode() for c in s]


def rnd(alpha, maxlen):
    return b"".join(R.choice(alpha) for _ in range(R.randint(0, maxlen)))


def rbytes(maxlen):
    return bytes(R.randrange(256) for _ in range(R.randint(0, maxlen)))


# --- hex -----------------------------------------------------------------------------------------------
HEXA = toks("0123456789abcdefABCDEF") * 3 + toks("gGxX \t\n\x0b\x0c\r\0\u00e9")
for _ in range(8000):
    s = rnd(HEXA, 10)
    emit("is_hex", hx(s))
    emit("parse_hex", hx(s))
WS = [" ", "\t", "\n", "\x0b", "\x0c", "\r"]
for _ in range(6000):
    parts = []
    for _ in range(R.randint(0, 6)):
        parts.append(R.choice(WS) * R.randint(0, 2) if R.random() < 0.5 else "")
        byte = "%02x" % R.randrange(256)
        if R.random() < 0.3:
            byte = byte.upper()
        if R.random() < 0.08:
            byte = byte[0] + R.choice(WS) + byte[1]
        if R.random() < 0.05:
            byte = byte[0]
        parts.append(byte)
    parts.append(R.choice(WS) if R.random() < 0.3 else "")
    s = "".join(parts).encode()
    emit("is_hex", hx(s))
    emit("parse_hex", hx(s))
for _ in range(3000):
    b = rbytes(24)
    emit("hex_str", hx(b))
    emit("enc64", hx(b))
for n in range(256):
    emit("hex_str", hx(bytes([n])))
    emit("enc64", hx(bytes([n])))
    emit("enc64", hx(bytes([n, 255 - n])))

# --- base64 decode -------------------------------------------------------------------------------------
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64A = toks(B64) + toks("=") * 14 + toks(" \n-_\0\u00e9")
for _ in range(12000):
    emit("dec64", hx(rnd(B64A, 12)))
for _ in range(12000):
    s = base64.b64encode(rbytes(9)).decode()
    r = R.random()
    if r < 0.25 and s:
        i = R.randrange(len(s))
        s = s[:i] + R.choice(B64 + "= \n-_") + s[i + 1:]
    elif r < 0.35:
        s = s.rstrip("=")
    elif r < 0.45:
        s += R.choice(["=", "==", "===", "====", "\n", " "])
    elif r < 0.55 and s:
        i = R.randrange(len(s))
        s = s[:i] + R.choice(["=", " ", "\n"]) + s[i:]
    emit("dec64", hx(s.encode()))
# Every pair and triple of final characters decides the left-over-bits rule.
for a in B64:
    for b in B64:
        emit("dec64", hx((a + b + "==").encode()))
        emit("dec64", hx(("AA" + a + b).encode()))
        emit("dec64", hx(("A" + a + b + "=").encode()))

# --- case ----------------------------------------------------------------------------------------------
CASEA = toks("aAzZmM@[`{ 09\0\u00e9\u00ff\u00df\u0130")
for _ in range(4000):
    s = rnd(CASEA, 8)
    emit("lower", hx(s))
    emit("upper", hx(s))
    emit("cap", hx(s))
for n in range(128):
    for op in ("lower", "upper", "cap"):
        emit(op, hx(bytes([n])))
        emit(op, hx(bytes([n, n])))

# --- trim ----------------------------------------------------------------------------------------------
TRIMA = [bytes([b]) for b in b" \t\n\x0b\x0c\r"] * 3 + [b"a", b"b", b"\0", b"\xa0", b"\xc2", b"\x85", b"\x1f", b"\x08"]
for _ in range(10000):
    emit("trim", hx(rnd(TRIMA, 8)))
for _ in range(10000):
    emit("trimw", hx(rnd(TRIMA, 8)), hx(rnd(TRIMA, 4)))
for n in range(256):
    emit("trim", hx(bytes([n])))
    emit("trim", hx(bytes([n, 0x61, n])))
    emit("trimw", hx(bytes([n, 0x61, n])), hx(bytes([n])))

# --- split and replace ---------------------------------------------------------------------------------
SPLA = toks("a,b;c: -\0\u00e9")
SEPS = ",;: -\0a"
for _ in range(8000):
    s = rnd(SPLA, 10)
    emit("split", hx(s), hx(R.choice(SEPS).encode()))
    emit("splitany", hx(s), hx("".join(R.sample(SEPS, R.randint(0, 3))).encode()))
REPA = toks("ab%s.\u00e9")
for _ in range(10000):
    emit("replace", hx(rnd(REPA, 12)), hx(rnd(REPA, 3)), hx(rnd(REPA, 4)))

# --- sanitize ------------------------------------------------------------------------------------------
for rule in range(4):
    for n in range(256):
        emit("san", hx(bytes([n])), str(rule))
    for _ in range(1500):
        emit("san", hx(rbytes(30)), str(rule))
    for _ in range(1500):
        emit("san", hx(rnd(toks("aZ09 .,;-_/:?@()!*'&=+$#[]~%<>\"\\^`{|}\t\n\0\u00e9\u2713"), 30)), str(rule))

# --- integers ------------------------------------------------------------------------------------------
TYPES = {
    "i8": (-(1 << 7), (1 << 7) - 1), "i16": (-(1 << 15), (1 << 15) - 1), "i32": (-(1 << 31), (1 << 31) - 1),
    "i64": (I64MIN, I64MAX), "u8": (0, (1 << 8) - 1), "u16": (0, (1 << 16) - 1), "u32": (0, (1 << 32) - 1),
    "u64": (0, (1 << 64) - 1),
}
INTA = toks("0123456789") * 4 + toks("-+ \t\n\x0b\x0c\rabcdefxABCDEF.\0\u00e9")
PRE = ["", " ", "+", "\t", "+ ", " +", "++", "+-", "-+", "\x0b", "\n \r", "-", "--", "0x", "\u00a0"]
SUF = ["", " ", "a", ".5", "x", "\n", "0", "f", "e3", "-1", "+1", "\0"]
for ty, (lo, hi) in TYPES.items():
    for _ in range(2500):
        s = rnd(INTA, 8)
        emit("toint", ty, "10", hx(s))
        emit("toint", ty, "16", hx(s))
        emit("atoi", ty, hx(s))
    for _ in range(2500):
        v = R.choice([lo, hi, 0, lo - 1, hi + 1, lo + 1, hi - 1, R.randint(lo * 3 - 3, hi * 3 + 3),
                      R.randint(-300, 300), hi * 10, lo * 10, (hi + 1) * 16, hi * 16 + 15, R.randint(lo, hi)])
        for base, digits in ((10, str(abs(v))), (16, "%x" % abs(v)), (16, "%X" % abs(v))):
            s = R.choice(PRE) if R.random() < 0.3 else ""
            s += "-" if v < 0 else ""
            s += R.choice(["", "", "0", "000", "0" * 25]) + digits
            s += R.choice(SUF) if R.random() < 0.3 else ""
            emit("toint", ty, str(base), hx(s.encode()))
            if base == 10:
                emit("atoi", ty, hx(s.encode()))

# --- fixed point ---------------------------------------------------------------------------------------
DECIMALS = [0, 1, 2, 3, 8, 8, 8, 10, 17, 18, 19, 30]
FIXA = toks("0123456789") * 3 + toks("..eE+-- a")
for _ in range(15000):
    emit("fixed", hx(rnd(FIXA, 14)), str(R.choice(DECIMALS)))
for _ in range(30000):
    s = "-" if R.random() < 0.3 else ""
    s += R.choice(["0", str(R.randint(1, 10 ** R.randint(1, 20))), "1" + "0" * R.randint(0, 20),
                   "9" * R.randint(1, 20), str(R.randint(1, 99)) + "0" * R.randint(0, 18)])
    if R.random() < 0.6:
        s += "." + "".join(R.choice("000000123456789") for _ in range(R.randint(1, 22)))
    if R.random() < 0.4:
        e = R.choice([R.randint(0, 25), R.randint(0, 25), R.randint(0, 3), 10 ** R.randint(1, 20) + R.randint(-1, 1)])
        s += R.choice("eE") + R.choice(["", "+", "-"]) + R.choice(["", "", "0", "000"]) + str(e)
    if R.random() < 0.1 and s:
        i = R.randrange(len(s) + 1)
        s = s[:i] + R.choice("0123456789.eE+- ") + s[i:]
    if R.random() < 0.05 and s:
        i = R.randrange(len(s))
        s = s[:i] + s[i + 1:]
    emit("fixed", hx(s.encode()), str(R.choice(DECIMALS)))

# --- dates ---------------------------------------------------------------------------------------------
def emit_t(t):
    if t < SAFE_MIN or t > I64MAX:
        return
    emit("iso", str(t))
    emit("rfc", str(t))


BOUNDS = [0, -62167219200, 253402300799, 971890963199, -1096225401600, 46383526022399, -46387767571200,
          1 << 31, 1 << 32, 951782400, 4107542400, -2203891200, I64MAX, SAFE_MIN, 1 << 62, -(1 << 62),
          86400 * (1 << 31), -86400 * (1 << 31), 86400 * (1 << 32), -86400 * (1 << 32)]
for b in BOUNDS:
    for d in list(range(-3, 4)) + [-86400, 86400, -86401, 86399]:
        emit_t(b + d)
for _ in range(40000):
    emit_t(R.choice([R.randint(-62167219200, 253402300799)] * 4 + [
        R.randint(-(1 << 40), 1 << 40), R.randint(-(1 << 47), 1 << 47), R.randint(SAFE_MIN, I64MAX),
        R.randint(0, 1 << 33), R.randint(-1096225401600, 971890963199)]))
# Every day of four centuries around the epoch, and one day in 97 across all 16-bit years.
for day in range(-146097, 2 * 146097):
    emit("iso", str(day * 86400 + (day * 7919) % 86400))
for day in range(-12687794, 11248738, 97):
    emit_t(day * 86400 + (day * 7919) % 86400)
# Where C++ itself overflows (undefined behaviour): reported apart.
for t in [I64MIN, I64MIN + 1, I64MIN + 30591, I64MIN + 30592, SAFE_MIN - 1]:
    emit("iso_ub", str(t))

# --- timing-resistant compare, URL decode ---------------------------------------------------------------
TREA = [b"a", b"b", b"\0", b"\xff"]
for _ in range(10000):
    emit("tre", hx(rnd(TREA, 5)), hx(rnd(TREA, 5)))
URLA = toks("%") * 7 + [bytes([c]) for c in b"0123456789abcdefABCDEFgG+ x-"] + [b"\0", b"\xff"]
for _ in range(20000):
    emit("url", hx(rnd(URLA, 10)))
for a in range(256):
    emit("url", hx(b"%" + bytes([a]) + b"1"))
    emit("url", hx(b"%1" + bytes([a])))
    emit("url", hx(b"%%" + bytes([a]) + b"A%"))

# --- host and port -------------------------------------------------------------------------------------
HPA = toks("[]::") * 3 + toks("ab.0123456789-+ ") + toks("\u00e9")
for _ in range(25000):
    emit("hostport", hx(rnd(HPA, 10)))
HOSTS = ["", "localhost", "127.0.0.1", "::1", "[::1]", "[]", "[", "]", "a:b", "[a:b]", "[[::1]]", "::", "[a]b", "x]"]
PORTS = ["", "0", "1", "80", "8332", "65535", "65536", "00080", "000000000000000000065535", "-1", "+1", " 1", "1 ",
         "1a", "0x50", "99999999999999999999", "\u00e9"]
for h in HOSTS:
    emit("hostport", hx(h.encode()))
    for p in PORTS:
        emit("hostport", hx((h + ":" + p).encode()))
        emit("hostport", hx((h + ":" + p + "]").encode()))

# --- line reader ---------------------------------------------------------------------------------------
LINA = [b"a", b"b", b"\r", b"\n", b"\n"]
OPS = ["L", "L", "L", "L", "R0", "R1", "R2", "R3", "R7", "R18446744073709551615"]
for _ in range(25000):
    script = ",".join(R.choice(OPS) for _ in range(R.randint(1, 10)))
    emit("lines", str(R.choice([0, 1, 2, 3, 5, 8, 18446744073709551615])), hx(rnd(LINA, 20)), script)
