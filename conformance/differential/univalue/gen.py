#!/usr/bin/env python3
"""The corpus for the UniValue differential (run.sh). Deterministic.

Records, one per line:  D <hex document>   N <hex number text>   F <hex bits of a double>   S <hex string bytes>
"""
import itertools
import os
import random
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
rng = random.Random(20261130)
out = []
seen = set()


def emit(kind, data):
    line = kind + " " + (data.hex() if isinstance(data, (bytes, bytearray)) else data)
    if line not in seen:
        seen.add(line)
        out.append(line)


def doc(data):
    emit("D", bytes(data))


# 1. Core's vector files
vec = os.path.join(ROOT, "crates", "rbw-json", "tests", "data", "core-32.1", "univalue")
for name in sorted(os.listdir(vec)):
    if name.endswith(".json"):
        doc(open(os.path.join(vec, name), "rb").read())

# 2. every string literal of the test file, as a document (inputs and expected outputs alike)
SIMPLE = {"n": b"\n", "r": b"\r", "t": b"\t", "0": b"\0", "\\": b"\\", '"': b'"', "'": b"'"}


def unescape(body):
    res = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            res += c.encode("utf-8")
            i += 1
            continue
        e = body[i + 1]
        if e == "x":
            res.append(int(body[i + 2:i + 4], 16))
            i += 4
        elif e == "u":
            j = body.index("}", i)
            res += chr(int(body[i + 3:j], 16)).encode("utf-8")
            i = j + 1
        elif e == "\n":
            i += 2
            while i < len(body) and body[i] in " \t\n":
                i += 1
        else:
            res += SIMPLE[e]
            i += 2
    return bytes(res)


test_rs = open(os.path.join(ROOT, "crates", "rbw-json", "tests", "core_vectors.rs"), encoding="utf-8").read()
literals = []
for m in re.finditer(r'b?"((?:[^"\\]|\\.)*)"', re.sub(r'r#".*?"#', "", test_rs, flags=re.S), flags=re.S):
    try:
        literals.append(unescape(m.group(1)))
    except (KeyError, ValueError, IndexError):
        pass
for m in re.finditer(r'r#"(.*?)"#', test_rs, flags=re.S):
    literals.append(m.group(1).encode("utf-8"))
for lit in literals:
    doc(lit)
    doc(b"[" + lit + b"]")
    doc(b'{"k":' + lit + b"}")
    doc(b"{" + lit + b":0}")
    doc(b'"' + lit + b'"')
    emit("S", lit)

# 3. every short document over a small alphabet
A1 = bytes(range(256))
A2 = b'{}[]:,"\\-+.eE019 \n\tnulltruefasx/\x00\x7f\x80\xc3\xa9'
A3 = b'{}[]:,"\\-+.eE01 \nntf\x00\x80'
A4 = b'{}[]:,"-.e01 n'
for n, alphabet in ((1, A1), (2, sorted(set(A2))), (3, sorted(set(A3))), (4, sorted(set(A4)))):
    for combo in itertools.product(alphabet, repeat=n):
        doc(bytes(combo))
for word in (b"null", b"true", b"false", b"0", b"-", b'""', b"[]", b"{}"):
    for a in sorted(set(A2)):
        doc(word + bytes([a]))
        doc(bytes([a]) + word)
        doc(b"[" + word + bytes([a]) + b"]")
        doc(b"[" + word + bytes([a]) + word + b"]")
        doc(b'{"a"' + bytes([a]) + word + b"}")
        doc(b'{"a":' + word + bytes([a]) + b'"b":' + word + b"}")

# 4. string bodies: bytes that matter to the UTF-8 filter and to the escapes
B3 = bytes([0x00, 0x1F, 0x20, 0x22, 0x5C, 0x2F, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xED,
            0xEF, 0xF0, 0xF4, 0xF5, 0xF7, 0xF8, 0xFF]) + b"aun0bd8"
for combo in itertools.product(B3, repeat=3):
    doc(b'"' + bytes(combo) + b'"')
B4 = bytes([0x22, 0x5C, 0x80, 0x8F, 0x90, 0xA0, 0xBF, 0xC2, 0xE0, 0xED, 0xF0, 0xF4, 0xF7]) + b"a"
for combo in itertools.product(B4, repeat=4):
    doc(b'"' + bytes(combo) + b'"')
for lead in range(0x80, 0x100):
    for c1 in (0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0):
        doc(b'"' + bytes([lead, c1]) + b'"')
        for c2 in (0x80, 0xBF):
            doc(b'"' + bytes([lead, c1, c2]) + b'"')
            doc(b'"' + bytes([lead, c1, c2, 0x80]) + b'"')
            doc(b'"' + bytes([lead, c1, c2, 0xBF]) + b'"')
            doc(b'"' + bytes([lead, c1, c2, 0xBF, 0x80]) + b'"')
UNITS = ["0000", "0022", "0041", "005c", "007f", "0080", "07ff", "0800", "d7ff", "d800", "d834", "d83f", "d840", "d87f", "d880",
         "d8c0", "dbff", "dc00", "dd1e", "dfff", "e000", "ffff", "D834", "DD1E", "00E9", "12G4", "123", "+041"]
for a in UNITS:
    doc(b'"\\u' + a.encode() + b'"')
    for b in UNITS:
        doc(b'"\\u' + a.encode() + b"\\u" + b.encode() + b'"')
        doc(b'"\\u' + a.encode() + b"A\\u" + b.encode() + b'"')
        doc(b'"\\u' + a.encode() + b"\\n\\u" + b.encode() + b'"')
        doc(b'"\\u' + a.encode() + b"\xc3\xa9\\u" + b.encode() + b'"')
        doc(b'"\\u' + a.encode() + b"\\u" + b.encode() + b"\\udc00" + b'"')
RAW_HALVES = [b"\xed\xa0\x80", b"\xed\xa0\xb4", b"\xed\xa1\x80", b"\xed\xaf\xbf", b"\xed\xb0\x80", b"\xed\xb4\x9e", b"\xed\xbf\xbf",
              b"\xed\x9f\xbf", b"\xee\x80\x80", b"\\ud834", b"\\udd1e", b"\\ud840", b"A", b"\xf0\x8d\xa0\x80", b"\xf0\x8d\xb0\x80"]
for a in RAW_HALVES:
    for b in RAW_HALVES:
        doc(b'"' + a + b + b'"')
        for c in RAW_HALVES:
            doc(b'"' + a + b + c + b'"')
for esc in range(256):
    doc(b'"\\' + bytes([esc]) + b'"')
    doc(b'"\\' + bytes([esc]) + b'0041"')

# 5. nesting depth
for n in (1, 2, 511, 512, 513, 514, 1000):
    doc(b"[" * n + b"]" * n)
    doc(b'{"a":' * (n - 1) + b"{}" + b"}" * (n - 1))
    doc(b"[" * n)
    doc(b"[" * n + b"1" + b"]" * n)
    doc(b'[{"a":' * (n // 2) + b"[]" + b"}]" * (n // 2))

# 6. random documents and edits of them
NUMBERS = ["0", "-0", "1", "-1", "17", "1.0", "1e3", "1E+2", "-0.0", "1.10000000", "0.00000001", "1e-7", "20999999.9769",
           "123456789012345678901234567890", "1e999", "-1E-999", "0e0", "2147483648", "-9223372036854775808", "18446744073709551615"]
PARTS = [b"a", b"method", b" ", b"0", b"/", b"\\n", b'\\"', b"\\\\", b"\\/", b"\\t", b"\\b", b"\\f", b"\\r", b"\\u0000", b"\\u00e9",
         b"\\u20AC", b"\\ud834\\udd1e", b"\\ud840\\udc00", b"\x7f", b"\xc3\xa9", b"\xe2\x82\xac", b"\xf0\x9d\x84\x9e",
         b"\xf4\x90\x80\x80", b"\xc0\x80", b"{", b"]", b",", b":"]
KEYS = [b'"a"', b'"b"', b'"id"', b'"method"', b'"params"', b'""', b'"a"', b'"\\u0061"', b'"k\xc3\xa9y"', b'"\x7f\\n"']
ALPHABET = b'{}[]:,""\\\\-+.eE0123456789 \t\n\rnulltruefalse/aAxX\x00\x1f\x7f\x80\xbf\xc0\xc3\xa9\xed\xa0\xb0\xf0\xf4\x90\xf8\xff'


def space():
    return bytes(rng.choice(b" \t\n\r") for _ in range(rng.randint(1, 3))) if rng.random() < 0.25 else b""


def value(depth):
    kind = rng.randrange(5 if depth >= 6 else 9)
    if kind == 0:
        return b"null"
    if kind == 1:
        return b"true"
    if kind == 2:
        return b"false"
    if kind == 3:
        return rng.choice(NUMBERS).encode()
    if kind == 4:
        return b'"' + b"".join(rng.choice(PARTS) for _ in range(rng.randrange(5))) + b'"'
    items = []
    for _ in range(rng.randrange(5)):
        item = value(depth + 1) + space()
        if kind > 6:
            item = rng.choice(KEYS) + space() + b":" + space() + item
        items.append(item)
    body = (b"," + space()).join(items)
    return (b"[" + space() + body + b"]") if kind <= 6 else (b"{" + space() + body + b"}")


def mutate(d):
    d = bytearray(d)
    for _ in range(rng.randint(1, 3)):
        at = rng.randrange(len(d) + 1)
        op = rng.randrange(7)
        if op == 0 and at < len(d):
            del d[at]
        elif op == 1:
            d.insert(at, rng.choice(ALPHABET))
        elif op == 2 and at < len(d):
            d[at] = rng.choice(ALPHABET)
        elif op == 3:
            del d[at:]
        elif op == 4 and at < len(d):
            d.insert(at, d[at])
        elif op == 5 and at + 1 < len(d):
            d[at], d[at + 1] = d[at + 1], d[at]
        elif op == 6 and at < len(d):
            piece = d[at:at + rng.randint(1, 6)]
            to = rng.randrange(len(d) + 1)
            d[to:to] = piece
    return bytes(d)


for _ in range(6000):
    d = space() + value(0) + space()
    doc(d)
    for _ in range(4):
        doc(mutate(d))
for _ in range(20000):
    doc(bytes(rng.choice(ALPHABET) for _ in range(rng.randrange(14))))

# 7. number texts: setNumStr, getInt<T>, get_real
for n in range(1, 6):
    for combo in itertools.product("-+019.eE x", repeat=n):
        emit("N", "".join(combo).encode())
LIMITS = [2 ** 7, 2 ** 8, 2 ** 15, 2 ** 16, 2 ** 31, 2 ** 32, 2 ** 63, 2 ** 64]
for limit in LIMITS:
    for delta in (-2, -1, 0, 1):
        for sign in ("", "-"):
            for lead in ("", "0", "000"):
                emit("N", (sign + lead + str(limit + delta)).encode())
SPECIAL = ["1e308", "1.7976931348623157e308", "1.7976931348623158e308", "1.7976931348623159e308", "1e309", "-1e309", "1e999",
           "2.2250738585072014e-308", "2.2250738585072011e-308", "2.225073858507201e-308", "4.9e-324", "5e-324",
           "2.4703282292062327e-324", "2.4703282292062328e-324", "2.5e-324", "1e-324", "1e-999", "-1e-999", "0e999", "-0e-999",
           "9007199254740993", "9007199254740992.5", "9007199254740993.0000000001", "0.1", "0.30000000000000004",
           "123456789012345678901234567890", "0." + "0" * 400 + "1", "1" + "0" * 400, "1" + "0" * 400 + "e-400",
           "0." + "0" * 30 + "1e+30", "1e+0000000000000000000000001", "1e-0000000000000000000000001", "1E5", "1e05", "-0", "-0.0",
           "0x10", "-0x10", "1 ", " 1", "\t1", "1\n", "1abc", "1,2", "1e5e5", "1.5.5", "-", "- 1", "inf", "nan", "infinity", "1f", "1d",
           "1L", "0b1", "1_0", "1\x00", "1\x002", "0\x00", "-0x1p3", "0x1p3", "1e5f", "1.5e+3x", "0e", "0.", "-0.", "0.e1", "0e+", "12e", "1e1.5", "1e1e1",
           "0 1", "0\t", "0,", "0]", "0}", "0:", "0\"", "0n", "00", "-00", "0.0.0", "1.0e0.0", "1E+00000", "-1E-00000", "1e+", "1e-", "1e+x", "١", "1e5 ", "1.0 ", "1\x0b", "\x0b1", "1\x0c", "100000000000000000000", "-100000000000000000000"]
for s in SPECIAL:
    try:
        emit("N", s.encode("ascii"))
    except UnicodeEncodeError:
        pass
for _ in range(60000):
    digits = "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 25))).lstrip("0") or "0"
    text = rng.choice(["", "-"]) + digits
    if rng.random() < 0.6:
        text += "." + "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 25)))
    if rng.random() < 0.6:
        text += rng.choice("eE") + rng.choice(["", "+", "-"]) + str(rng.choice([rng.randint(0, 30), rng.randint(280, 340), rng.randint(0, 400)]))
    emit("N", text.encode())

# 8. doubles: setFloat
def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


FLOATS = [0.0, -0.0, 0.1, 1e21, 1e-7, 123456789.123456789, 5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 1e15, 1e16, 1e17,
          1e22, 1e23, 1234567890123456.5, 1234567890123457.5, 2251799813685248.5, 0.0001, 0.00001, 0.3, 0.1 + 0.2, 4.35, -7.21,
          float("inf"), float("-inf"), float("nan"), 9999999999999998.0, 999999999999999.9, 99999999999999.99, 0.5, 1.5, 2.5]
for x in FLOATS:
    emit("F", "%016x" % bits(x))
emit("F", "fff8000000000000")
emit("F", "7ff0000000000001")
for e in range(-330, 310):
    for m in (1.0, 9.999999999999999, 9.9999999999999995, 1.0000000000000002, 5.0, 2.5, 1.2345678901234565, 9.5):
        try:
            emit("F", "%016x" % bits(float("%re%d" % (m, e))))
        except OverflowError:
            pass
for k in range(0, 54):
    for odd in range(1, 200, 2):
        emit("F", "%016x" % bits((2 ** 53 - odd) / 2.0 ** k))
for _ in range(60000):
    emit("F", "%016x" % rng.getrandbits(64))
for _ in range(40000):
    x = rng.choice([rng.uniform(-1e6, 1e6), rng.randint(-10 ** 17, 10 ** 17) / rng.choice([1, 2, 4, 8, 10, 100, 1e8]),
                    rng.randint(0, 21 * 10 ** 14) / 1e8, float(rng.randint(0, 10 ** 16)) + 0.5])
    emit("F", "%016x" % bits(x))

# 9. strings to write
for b in range(256):
    emit("S", bytes([b]))
for _ in range(3000):
    emit("S", bytes(rng.randrange(256) for _ in range(rng.randrange(12))))

sys.stdout.write("\n".join(out) + "\n")
