#!/usr/bin/env python3
"""What the JoinMarket labs make of a run of their consumer's own pytest suite (labs/joinmarket-clientserver,
labs/joinmarket-ng).

    suite_report.py suite TARGET NAME ROOT REPORT STATUS

prints a `TEST <target> <name> <outcome> <test> <why>` line per test of the junit report and a `TESTS` line with the
counts. ROOT is the directory the suite ran in, STATUS the exit status of its run. Exit 0 only for a run that came to
its end by itself (status 0) with at least one test passed and none failed: one that a time limit cut off still writes
a report of what ran until then, and in it the test that hung has no name and no fault.

    suite_report.py summary RESULTS TARGET...

prints the table of the steps from RESULTS/<target>.txt and the tests of RESULTS/<target>-tests.txt that do not end
alike on both targets. Exit 0 only when every step passed on every target and every test that passed on the first one
passed on the second as well.
"""

import hashlib
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# One outcome per test. One that fails and then errors in its teardown is in the report twice: the first of these wins.
RANK = ("failed", "error", "skipped", "passed")


def node_id(root: Path, classname: str, name: str) -> str:
    """pytest's id of a test from the report's dotted class name: the file, then any class in it. Long parameters (some
    are upstream's test vectors: a mnemonic, PSBTs) print as a digest."""
    if "[" in name and name.endswith("]"):
        base, param = name[:-1].split("[", 1)
        if len(param) > 60 or " " in param:
            name = f"{base}[#{hashlib.sha256(param.encode()).hexdigest()[:12]}]"
    parts = classname.split(".")
    for n in range(len(parts), 0, -1):
        path = "/".join(parts[:n]) + ".py"
        if (root / path).is_file():
            return "::".join([path, *parts[n:], name])
    return f"{classname}::{name}"


def suite(target: str, suite_name: str, root: str, report: str, status: str) -> int:
    try:
        cases = list(ET.parse(report).getroot().iter("testcase"))
    except (OSError, ET.ParseError) as error:
        print(f"TESTS {target} {suite_name} error=no junit report ({type(error).__name__}) exit={status}")
        return 1
    tests, cut_off = {}, 0
    for case in cases:
        if not case.get("name"):
            cut_off += 1
            continue
        test = node_id(Path(root), case.get("classname", ""), case.get("name"))
        outcome, why = "passed", ""
        for kind in ("failure", "error", "skipped"):
            node = case.find(kind)
            if node is not None:
                outcome = {"failure": "failed"}.get(kind, kind)
                why = " ".join((node.get("message") or node.text or "").split())[:200]
                break
        if test not in tests or RANK.index(outcome) < RANK.index(tests[test][0]):
            tests[test] = (outcome, why)
    counts = dict.fromkeys(("passed", "failed", "error", "skipped"), 0)
    for test, (outcome, why) in tests.items():
        counts[outcome] += 1
        print(f"TEST {target} {suite_name} {outcome} {test} {why}".rstrip())
    print(f"TESTS {target} {suite_name} " + " ".join(f"{k}={v}" for k, v in counts.items())
          + (f" cut_off={cut_off}" if cut_off else "") + f" exit={status}")
    good = counts["passed"] > 0 and counts["failed"] == counts["error"] == cut_off == 0
    return 0 if good and status == "0" else 1


def summary(results: str, *targets: str) -> int:
    steps, verdict = [], {}
    for target in targets:
        for line in Path(results, f"{target}.txt").read_text().splitlines():
            _, _, step, word, *_ = line.split(" ", 4) + [""]
            if step not in steps:
                steps.append(step)
            # A step that failed once has failed, whatever is said of it later.
            if verdict.get((target, step), "PASS") == "PASS":
                verdict[(target, step)] = word
    print(f"{'step':<22}" + "".join(f"{target:<8}" for target in targets))
    for step in steps:
        print(f"{step:<22}" + "".join(f"{verdict.get((target, step), '-'):<8}" for target in targets))
    # A step that one target did not come to is no pass.
    good = bool(steps) and all(verdict.get((target, step)) == "PASS" for target in targets for step in steps)
    if len(targets) == 2:
        first, second = targets
        outcomes = {target: {} for target in targets}
        for target in targets:
            path = Path(results, f"{target}-tests.txt")
            for line in path.read_text().splitlines() if path.exists() else []:
                if line.startswith("TEST "):
                    _, _, name, outcome, test, *_ = line.split(" ", 5) + [""]
                    outcomes[target][(name, test)] = outcome
        differ = [key for key in sorted({*outcomes[first], *outcomes[second]})
                  if outcomes[first].get(key) != outcomes[second].get(key)]
        print(f"tests with another outcome on {second} than on {first}: {len(differ)}")
        for key in differ:
            print(f"  {' '.join(key)}: {outcomes[first].get(key, '-')} -> {outcomes[second].get(key, '-')}")
        if any(outcomes[first].get(key) == "passed" for key in differ):
            print(f"a test that passed on {first} did not on {second}")
            good = False
    return 0 if good else 1


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "suite":
        sys.exit(suite(*sys.argv[2:]))
    if len(sys.argv) in (4, 5) and sys.argv[1] == "summary":
        sys.exit(summary(*sys.argv[2:]))
    sys.exit(__doc__)
