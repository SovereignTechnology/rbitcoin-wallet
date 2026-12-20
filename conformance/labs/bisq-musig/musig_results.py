"""The test results of a `cargo test --workspace` log, and the comparison of two runs. Used by run.sh:

    python3 -I musig_results.py list <log>                       the tests `-- --list` named, one per line
    python3 -I musig_results.py parse <log> <target>             one `TEST <target> <result> <name>` line per test
    python3 -I musig_results.py summary <results> <known> <logs> <target>...

A test is named `<test binary>::<test>`. The test binary is the one cargo says it is running (`Running ... (.../deps/
<binary>-<hash>)`), `doc-<crate>` for a crate's doc tests: `testenv::tests::test_mining` is a unit test of the testenv
crate, `wallet_integration_test::test_cbf_imported` a test in wallet/tests/wallet_integration_test.rs.

A result is passed, failed or ignored as libtest prints it, or missing: listed, but no result was printed (its binary
was stopped by the per-binary timeout, or crashed). Prints nothing that is not a test name, a count or a line of a
failure's message; run.sh passes the output through its redaction filter.
"""

import re
import sys
from pathlib import Path

RUNNING = re.compile(r"^\s*Running (?:unittests )?\S+ \((?:.*/)?([A-Za-z0-9_]+?)(?:-[0-9a-f]{16})?\)\s*$")
DOCTESTS = re.compile(r"^\s*Doc-tests (\S+)\s*$")
RESULT = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)\b")
LISTED = re.compile(r"^(.+): test$")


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


def listed(log):
    return [f"{binary}::{m.group(1)}" for binary, lines in segments(log) for m in map(LISTED.match, lines) if m]


def parse(log, target):
    for binary, lines in segments(log):
        for line in lines:
            m = RESULT.match(line)
            if m:
                result = {"ok": "passed", "FAILED": "failed"}.get(m.group(2), m.group(2))
                print(f"TEST {target} {result} {binary}::{m.group(1)}")


def why_failed(logs, target, name):
    """The panic message of a failed test, or the error it returned, from its `---- <test> stdout ----` block."""
    binary, test = name.split("::", 1)
    for b, lines in segments(logs / f"{target}.log"):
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
        """A KNOWN entry names one test, or with a trailing `::` every test of a binary."""
        return name == entry or (entry.endswith("::") and name.startswith(entry))

    known = [line.split("|", 1) for line in known_file.read_text().splitlines() if line]
    outcome = {}
    for t in targets:
        for line in (results / f"{t}.txt").read_text().splitlines():
            _, target, result, name = line.split(" ", 3)
            outcome[(target, name)] = result
        for name in (results / f"{t}.list").read_text().splitlines():
            outcome.setdefault((t, name), "missing")
    for t in targets:
        counts = {}
        for (target, _), result in outcome.items():
            if target == t:
                counts[result] = counts.get(result, 0) + 1
        print(f"{t:<5} " + " ".join(f"{k}={counts.get(k, 0)}" for k in ("passed", "failed", "ignored", "missing")))
    if len(targets) != 2:
        return 0
    core, ours = targets
    # Per binary: passed/failed/ignored/missing on each side, so that a binary that went quiet shows.
    binaries = sorted({n.split("::", 1)[0] for (_, n) in outcome})
    print(f"{'binary':<28} {core + ' p/f/i/m':<16} {ours + ' p/f/i/m'}")
    for b in binaries:
        cells = []
        for t in targets:
            c = [sum(1 for (tt, n), r in outcome.items() if tt == t and n.split("::", 1)[0] == b and r == k)
                 for k in ("passed", "failed", "ignored", "missing")]
            cells.append("/".join(map(str, c)))
        print(f"  {b:<26} {cells[0]:<16} {cells[1]}")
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
        print("\n".join(listed(args[0])))
        return 0
    if cmd == "parse":
        parse(args[0], args[1])
        return 0
    if cmd == "summary":
        return summary(Path(args[0]), Path(args[1]), Path(args[2]), args[3:])
    raise SystemExit(f"unknown command {cmd!r}")


if __name__ == "__main__":
    sys.exit(main())
