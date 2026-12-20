"""The test results of lightning-transaction-sync's `cargo test --features <feature>` logs, and the comparison of two
runs. Used by run.sh:

    python3 -I txsync_results.py list <log> <feature>              the tests `-- --list` named, one per line
    python3 -I txsync_results.py parse <log> <target> <feature>    one `TEST <target> <result> <name>` line per test
    python3 -I txsync_results.py summary <results> <known> <logs> <target>...

The crate's tests run once per client feature, as rust-lightning's CI runs them (esplora-blocking, esplora-async,
esplora-async-https, electrum), and the same test function is built under several of them, so a test is named
`<feature>/<test binary>::<test>`. The test binary is the one cargo says it is running (`Running ... (.../deps/
<binary>-<hash>)`), `doc-<crate>` for the crate's doc tests: `electrum/integration_tests::test_electrum_syncs` is in
tests/integration_tests.rs, built with `--features electrum`.

A result is passed, failed or ignored as libtest prints it, or missing: listed, but no result was printed (its binary
was stopped by the per-binary timeout, or crashed). The log of a target and feature is `<logs>/<target>-<feature>.log`.
Prints nothing that is not a test name, a count or a line of a failure's message; run.sh passes the output through its
redaction filter.
"""

import re
import sys
from pathlib import Path

RUNNING = re.compile(r"^\s*Running (?:unittests )?\S+ \((?:.*/)?([A-Za-z0-9_]+?)(?:-[0-9a-f]{16})?\)\s*$")
DOCTESTS = re.compile(r"^\s*Doc-tests (\S+)\s*$")
RESULT = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)\b")
LISTED = re.compile(r"^(.+): test$")
FEATURE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


def segments(log):
    """(binary, [lines]) for each test binary of the log, in the order cargo ran them."""
    binary, lines, out = None, [], []
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        m = RUNNING.match(line) or DOCTESTS.match(line)
        if m:
            if binary is not None:
                out.append((binary, lines))
            binary = m.group(1) if RUNNING.match(line) else f"doc-{m.group(1)}"
            lines = []
            continue
        if binary is not None:
            lines.append(line)
    if binary is not None:
        out.append((binary, lines))
    return out


def checked(feature):
    if not FEATURE.match(feature):
        raise SystemExit(f"bad feature name {feature!r}")
    return feature


def listed(log, feature):
    feature = checked(feature)
    return [f"{feature}/{binary}::{m.group(1)}" for binary, lines in segments(log) for m in map(LISTED.match, lines) if m]


def parse(log, target, feature):
    feature = checked(feature)
    for binary, lines in segments(log):
        for line in lines:
            m = RESULT.match(line)
            if m:
                result = {"ok": "passed", "FAILED": "failed"}.get(m.group(2), m.group(2))
                print(f"TEST {target} {result} {feature}/{binary}::{m.group(1)}")


def why_failed(logs, target, name):
    """The panic message of a failed test, or the error it returned, from its `---- <test> stdout ----` block."""
    feature, rest = name.split("/", 1)
    binary, test = rest.split("::", 1)
    log = logs / f"{target}-{feature}.log"
    if not log.is_file():
        return "no log"
    for b, lines in segments(log):
        if b != binary:
            continue
        try:
            start = lines.index(f"---- {test} stdout ----")
        except ValueError:
            continue
        for i in range(start + 1, min(start + 40, len(lines))):
            if lines[i].startswith("---- ") or lines[i] in ("failures:", "successes:"):
                break
            if " panicked at " in lines[i] and i + 1 < len(lines):
                return lines[i + 1].strip()[:240]
            if lines[i].startswith("Error: "):
                return lines[i].strip()[:240]
        return "no panic or error line"
    return "no output block"


def summary(results, known_file, logs, targets):
    def covers(entry, name):
        """A KNOWN entry names one test, or with a trailing `::` every test of a binary. A leading `*/` stands for every
        feature."""
        if entry.startswith("*/"):
            entry, name = entry[2:], name.split("/", 1)[1]
        return name == entry or (entry.endswith("::") and name.startswith(entry))

    known = [line.split("|", 1) for line in known_file.read_text().splitlines() if line]
    outcome = {}
    for t in targets:
        for line in (results / f"{t}.txt").read_text().splitlines():
            _, target, result, name = line.split(" ", 3)
            outcome[(target, name)] = result
        for name in filter(None, (results / f"{t}.list").read_text().splitlines()):
            outcome.setdefault((t, name), "missing")
    kinds = ("passed", "failed", "ignored", "missing")
    for t in targets:
        counts = {}
        for (target, _), result in outcome.items():
            if target == t:
                counts[result] = counts.get(result, 0) + 1
        print(f"{t:<5} " + " ".join(f"{k}={counts.get(k, 0)}" for k in kinds))
    # Per feature and binary: passed/failed/ignored/missing on each side, so that a binary that went quiet shows.
    groups = sorted({n.split("::", 1)[0] for (_, n) in outcome})
    print(f"{'feature/binary':<52} " + " ".join(f"{t + ' p/f/i/m':<16}" for t in targets))
    for g in groups:
        cells = []
        for t in targets:
            c = [sum(1 for (tt, n), r in outcome.items() if tt == t and n.split("::", 1)[0] == g and r == k) for k in kinds]
            cells.append("/".join(map(str, c)))
        print(f"  {g:<50} " + " ".join(f"{c:<16}" for c in cells))
    if len(targets) != 2:
        return 0
    core, ours = targets
    tests = sorted({n for (_, n) in outcome})
    differ = [n for n in tests if outcome.get((core, n), "-") != outcome.get((ours, n), "-")]
    unexplained = []
    print(f"tests with another outcome on {ours} than on {core}: {len(differ)}")
    for n in differ:
        why = next((reason for name, reason in known if covers(name, n)), None)
        a, b = outcome.get((core, n), "-"), outcome.get((ours, n), "-")
        print(f"  {n}: {a} -> {b}" + (f" (known: {why})" if why else ""))
        if a == "failed":
            print(f"      {core}: {why_failed(logs, core, n)}")
        if not why and b not in ("passed", "ignored"):
            unexplained.append(n)
            if b == "failed":
                print(f"      {ours}: {why_failed(logs, ours, n)}")
    failed_both = [n for n in tests if outcome.get((core, n)) == "failed" and outcome.get((ours, n)) == "failed"]
    if failed_both:
        print(f"tests that fail on both: {len(failed_both)}" + (" (the first 20)" if len(failed_both) > 20 else ""))
        for n in failed_both[:20]:
            print(f"  {n}")
            print(f"      {core}: {why_failed(logs, core, n)}")
            print(f"      {ours}: {why_failed(logs, ours, n)}")
    stale = [name for name, _ in known if not any(covers(name, n) for n in differ)]
    if stale:
        print(f"KNOWN entries with no difference this run: {len(stale)}")
        for name in stale:
            print(f"  {name}")
    print(f"differences not in KNOWN: {len(unexplained)}")
    return 1 if unexplained else 0


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "list":
        for name in listed(args[0], args[1]):
            print(name)
        return 0
    if cmd == "parse":
        parse(args[0], args[1], args[2])
        return 0
    if cmd == "summary":
        return summary(Path(args[0]), Path(args[1]), Path(args[2]), args[3:])
    raise SystemExit(f"unknown command {cmd!r}")


if __name__ == "__main__":
    sys.exit(main())
