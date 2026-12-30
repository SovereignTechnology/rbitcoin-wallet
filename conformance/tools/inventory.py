"""The inventory of Core's functional tests: loading, the schema's rules, and selection.

Shared by check_inventory.py, select_tests.py and conformance/harness/run_functional.py. Standard library only.
The schema is described at the top of conformance/inventory.toml.
"""

import tomllib
from pathlib import Path

CONFORMANCE = Path(__file__).resolve().parent.parent
INVENTORY = CONFORMANCE / "inventory.toml"
PINS = CONFORMANCE / "pins.toml"
PROFILES = CONFORMANCE / "harness" / "profiles.toml"
# The recorded oracle runs: Core's own release binaries under our runner (spec/09 CF-029).
BASELINE = CONFORMANCE / "baseline"

TREES = ("v32_1", "nodepin")
# In the order they are reached. A gate runs its own rows and those of every earlier gate.
GATES = ("G-a", "G-b", "G-c", "M1", "M2", "M3", "M4")
MILESTONES = ("M0", "M1", "M2", "M3", "M4")
# spec/09 §4: the first tranche of oracle 2 (M1 exit gate). The lab runs its `run` rows through the fault
# proxy (spec/09 CF-061); `validate` keeps every name an inventory row in the v32_1 tree.
FIRST_TRANCHE = (
    "wallet_basic.py",
    "wallet_balance.py",
    "wallet_createwallet.py",
    "wallet_multiwallet.py",
    "wallet_startup.py",
    "wallet_descriptor.py",
    "wallet_listdescriptors.py",
    "wallet_importdescriptors.py",
    "wallet_keypool.py",
    "wallet_keypool_topup.py",
    "wallet_labels.py",
    "wallet_listtransactions.py",
    "wallet_listsinceblock.py",
    "wallet_listreceivedby.py",
    "wallet_address_types.py",
    "wallet_change_address.py",
    "wallet_coinbase_category.py",
    "wallet_txn_clone.py",
    "wallet_txn_doublespend.py",
    "wallet_abandonconflict.py",
    "wallet_conflicts.py",
    "wallet_reorgsrestore.py",
    "wallet_fallbackfee.py",
    "wallet_create_tx.py",
    "wallet_sendmany.py",
    "wallet_signrawtransactionwithwallet.py",
    "wallet_fundrawtransaction.py",
    "wallet_blank.py",
    "wallet_disable.py",
    "wallet_fast_rescan.py",
    "wallet_rescan_unconfirmed.py",
    "wallet_resendwallettransactions.py",
    "wallet_encryption.py",
    "rpc_users.py",
    "rpc_whitelist.py",
    "interface_rpc.py",
    "interface_http.py",
    "interface_bitcoin_cli.py",
    "rpc_help.py",
    "rpc_named_arguments.py",
    "rpc_createmultisig.py",
    "rpc_deriveaddresses.py",
    "rpc_getdescriptorinfo.py",
    "rpc_signrawtransactionwithkey.py",
    "rpc_rawtransaction.py",
    "rpc_psbt.py",
    "feature_filelock.py",
    "feature_settings.py",
)
# spec/09 CF-024. `not-yet` needs a gate, every other reason a note.
CLOSED_REASONS = (
    "node-gap",
    "node-dialect",
    "pin-skew",
    "core-tool",
    "previous-releases",
    "legacy-wallet",
    "harness",
    "gui",
)
# spec/09 CF-022: gaps of the node (spec/11 §2) that fail a script in some runs and not in others, each with the
# words the node writes to its log when it was the gap. Without them a failure is not put down to it.
BY_CHANCE = {
    "U54": "decode queue full",
}
FIELDS = {
    "name",
    "upstream",
    "trees",
    "same",
    "profile",
    "variants",
    "status",
    "reason",
    "gate",
    "by_chance",
    "milestone",
    "tree_skip",
    "nodepin_needs",
    "needs",
    "note",
}


def load_toml(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def load_rows(path=INVENTORY):
    """The rows of the inventory, in file order."""
    return load_toml(path)["test"]


def milestone_of(row):
    """The milestone at which the whole script is green with a wallet; None for a closed skip."""
    if "milestone" in row:
        return row["milestone"]
    gate = row.get("gate")
    if gate is None:
        return None
    return "M0" if gate.startswith("G-") else gate


def gate_uses_wallet(gate):
    """M0's three gates run with no wallet compiled into the test configuration; later gates with one."""
    return not gate.startswith("G-")


def required(row):
    """Whether the row is in scope: green already, or expected green at a named gate."""
    return row["status"] == "run" or row.get("reason") == "not-yet"


def in_tree(row, tree):
    """Whether the script exists in `tree` and no closed reason excludes it there."""
    return tree in row["trees"] and tree not in row.get("tree_skip", {})


def select(rows, *, tree, gate=None, names=None, skip_same=False, scope="required"):
    """Rows to run in `tree`.

    gate       rows whose gate is `gate` or an earlier one
    names      exactly these scripts, whatever their status (a name not in the inventory raises KeyError)
    skip_same  leave out rows whose script is byte-identical in both trees (they ran in the other tree)
    scope      "required": run and not-yet rows; "run": only rows that must be green today; "all": every row
    """
    by_name = {r["name"]: r for r in rows}
    if names:
        picked = []
        for name in names:
            name = name if name.endswith(".py") else name + ".py"
            picked.append(by_name[name])
        chosen = picked
    else:
        chosen = list(rows)
        if scope == "required":
            chosen = [r for r in chosen if required(r)]
        elif scope == "run":
            chosen = [r for r in chosen if r["status"] == "run"]
        if gate is not None:
            limit = GATES.index(gate)
            chosen = [r for r in chosen if "gate" in r and GATES.index(r["gate"]) <= limit]
    chosen = [r for r in chosen if tree in r["trees"]]
    if not names:
        chosen = [r for r in chosen if in_tree(r, tree)]
    if skip_same:
        chosen = [r for r in chosen if not r.get("same")]
    return chosen


def runner_tokens(row):
    """What to hand Core's test_runner.py for this row: the bare name runs every variant the runner lists
    (`--usecli`, `--v1transport`, ...); a row with `variants` runs only those."""
    if "variants" in row:
        return [f"{row['name']} {v}" for v in row["variants"]]
    return [row["name"]]


def validate(rows, profiles=None):
    """Schema errors of the inventory, as a list of strings."""
    errors = []
    names = [r.get("name", "?") for r in rows]
    if len(set(names)) != len(names):
        errors.append("duplicate test names")
    if names != sorted(names):
        errors.append("rows are not sorted by name")
    for row in rows:
        name = row.get("name", "?")

        def err(msg, name=name):
            errors.append(f"{name}: {msg}")

        unknown = set(row) - FIELDS
        if unknown:
            err(f"unknown fields {sorted(unknown)}")
        for key in ("name", "upstream", "trees", "status"):
            if key not in row:
                err(f"missing `{key}`")
        trees = row.get("trees", [])
        if not trees or any(t not in TREES for t in trees) or len(set(trees)) != len(trees):
            err(f"`trees` must name one or both of {list(TREES)}")
        if ("same" in row) != (len(trees) == 2):
            err("`same` is set exactly when the script is in both trees")
        status, reason = row.get("status"), row.get("reason")
        if status == "run":
            if reason is not None:
                err("a run row carries no reason")
            if row.get("gate") not in GATES:
                err(f"a run row names its gate, one of {list(GATES)}")
        elif status == "skip" and reason == "not-yet":
            if row.get("gate") not in GATES:
                err(f"not-yet needs a gate, one of {list(GATES)}")
        elif status == "skip" and reason in CLOSED_REASONS:
            if not row.get("note"):
                err("a closed skip needs a note naming what is missing")
            if "gate" in row or "milestone" in row:
                err("a closed skip has no gate and no milestone")
        else:
            err(f"status/reason {status!r}/{reason!r} is not allowed")
        if "by_chance" in row:
            if row["by_chance"] not in BY_CHANCE:
                err(f"by_chance must be one of {sorted(BY_CHANCE)}")
            if status != "run":
                err("`by_chance` is for a run row: a skip is not required to pass")
            if not row.get("note"):
                err("`by_chance` needs a note that says what in the script meets the gap")
        if "milestone" in row:
            if row["milestone"] not in MILESTONES:
                err(f"milestone must be one of {list(MILESTONES)}")
            elif "gate" in row and row["gate"] in GATES:
                derived = "M0" if row["gate"].startswith("G-") else row["gate"]
                if MILESTONES.index(row["milestone"]) < MILESTONES.index(derived):
                    err("the milestone cannot come before the gate")
                if row["milestone"] == derived:
                    err("`milestone` is only written where it differs from the gate")
        for tree, why in row.get("tree_skip", {}).items():
            if tree not in trees:
                err(f"tree_skip names {tree}, which does not have the script")
            if why not in CLOSED_REASONS:
                err(f"tree_skip reason {why!r} is not in the closed list")
            if not row.get("note"):
                err("a tree_skip needs a note")
        if "nodepin_needs" in row:
            if "nodepin" not in trees or row.get("same") is True:
                err("`nodepin_needs` is for a script whose node-pin copy differs from the v32.1 one")
            if not required(row):
                err("`nodepin_needs` only makes sense on a row that is in scope")
        if profiles is not None and row.get("profile", "default") not in profiles:
            err(f"profile {row.get('profile')!r} is not in profiles.toml")
        variants = row.get("variants")
        if variants is not None and (not variants or any(not v.startswith("--") for v in variants)):
            err("`variants` is a non-empty list of runner flags such as --v2transport")
    if len(FIRST_TRANCHE) != 48:
        errors.append(f"FIRST_TRANCHE: 48 names, not {len(FIRST_TRANCHE)}")
    by_name = {row.get("name"): row for row in rows}
    seen = set()
    for name in FIRST_TRANCHE:
        if not name.endswith(".py"):
            errors.append(f"FIRST_TRANCHE: {name!r} is not a .py name")
        if name in seen:
            errors.append(f"FIRST_TRANCHE: {name} is listed twice")
        seen.add(name)
        row = by_name.get(name)
        if row is None:
            errors.append(f"FIRST_TRANCHE: {name} has no inventory row")
        elif "v32_1" not in row.get("trees", []):
            errors.append(f"FIRST_TRANCHE: {name} is not in tree v32_1")
    return errors
