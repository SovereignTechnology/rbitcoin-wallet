#!/usr/bin/env python3
"""Fetch what a functional-test run needs, each item checked against conformance/pins.toml.

    fetch.py --dest DIR [--release] [--previous-releases] [--tree v32_1] [--tree nodepin] [--node] [--lab NAME]

--release   the Bitcoin Core release tarball, sha256-checked before it is unpacked, into DIR/core-release
--previous-releases
            the old releases of [[previous_release]], each sha256-checked before it is unpacked, into
            DIR/releases/<tag> (PREVIOUS_RELEASES_DIR is DIR/releases)
--tree T    Core's source at that tree's pinned commit, into DIR/tree-T (a depth-1 fetch of the commit)
--node      rbitcoin's source at the pinned node commit, into DIR/rbitcoin (built by build_node.sh)
--lab NAME  a consumer lab's consumer at the commit of its [lab.NAME] pin, into DIR/lab-NAME, and each file of its
            [[lab.NAME.file]] pins, sha256-checked before it is unpacked, into DIR/lab-NAME-files/<name>

This step downloads and unpacks; it executes nothing it fetched. Runs only inside a throwaway VM.
Standard library and git only.
"""

import argparse
import hashlib
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import inventory as inv  # noqa: E402


def fetch_tarball(label, pin, target, dl):
    """Download `pin["url"]` into `dl`, check its sha256, and unpack the files below `pin["dir"]` into `target`."""
    marker = target / ".sha256"
    if marker.exists() and marker.read_text().strip() == pin["sha256"]:
        print(f"{label}: already unpacked")
        return
    dl.mkdir(parents=True, exist_ok=True)
    tarball = dl / pin["url"].rsplit("/", 1)[1]
    request = urllib.request.Request(pin["url"], headers={"User-Agent": "conformance-fetch"})
    with urllib.request.urlopen(request, timeout=120) as response, open(tarball, "wb") as f:
        shutil.copyfileobj(response, f)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != pin["sha256"]:
        raise SystemExit(f"{label}: sha256 is {digest}, the pin is {pin['sha256']}")
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    prefix = pin["dir"] + "/"
    with tarfile.open(tarball) as tar:
        skipped = 0
        for member in tar.getmembers():
            # Only plain files and directories below the one expected top directory.
            name = member.name.rstrip("/")
            if name == pin["dir"]:
                continue
            if not name.startswith(prefix) or ".." in Path(name).parts:
                raise SystemExit(f"{label}: unexpected member {member.name!r}")
            if not (member.isfile() or member.isdir()):
                # Links and special files are not needed and are never created.
                skipped += 1
                continue
            rel = name[len(prefix):]
            path = target / rel
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, open(path, "wb") as out:
                shutil.copyfileobj(src, out)
            path.chmod(0o755 if member.mode & 0o100 else 0o644)
    if not (target / "bin" / "bitcoind").is_file():
        raise SystemExit(f"{label}: no bin/bitcoind after unpacking")
    marker.write_text(pin["sha256"] + "\n")
    print(f"{label}: sha256 ok, unpacked to {target}"
          + (f" ({skipped} links or special files left out)" if skipped else ""))


def fetch_release(pin, dest):
    fetch_tarball(f"release {pin['version']}", pin, dest / "core-release", dest / "dl")


def fetch_previous_releases(pins, dest):
    """The layout of Core's `test/get_previous_releases.py`: releases/<tag>/bin/bitcoind."""
    for pin in pins:
        tag = pin["tag"]
        if not tag.startswith("v") or "/" in tag or ".." in tag:
            raise SystemExit(f"previous release: bad tag {tag!r}")
        fetch_tarball(f"previous release {tag}", pin, dest / "releases" / tag, dest / "dl")


def fetch_commit(label, repo, commit, target):
    """A depth-1 checkout of exactly `commit` in `target`."""

    def git(*args):
        return subprocess.run(["git", "-C", str(target), *args], check=True, capture_output=True, text=True).stdout

    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        git("init", "-q")
    if subprocess.run(["git", "-C", str(target), "rev-parse", "-q", "--verify", "HEAD"],
                      capture_output=True, text=True).stdout.strip() != commit:
        git("fetch", "-q", "--depth", "1", repo, commit)
        git("checkout", "-q", "--detach", "FETCH_HEAD")
    head = git("rev-parse", "HEAD").strip()
    if head != commit:
        raise SystemExit(f"{label}: fetched {head}, the pin is {commit}")
    print(f"{label}: at {head[:12]} in {target}")


def fetch_lab_file(label, pin, target, dl):
    """Download `pin["url"]` into `dl`, check its sha256, and take the one regular file `pin["member"]` out of the zip
    into `target`, executable."""
    marker = target.parent / f".{target.name}.sha256"
    if marker.exists() and marker.read_text().strip() == pin["sha256"] and target.is_file():
        print(f"{label}: already unpacked")
        return
    if not pin["url"].endswith(".zip"):
        raise SystemExit(f"{label}: only a .zip is unpacked here, not {pin['url']}")
    dl.mkdir(parents=True, exist_ok=True)
    archive = dl / pin["url"].rsplit("/", 1)[1]
    request = urllib.request.Request(pin["url"], headers={"User-Agent": "conformance-fetch"})
    with urllib.request.urlopen(request, timeout=120) as response, open(archive, "wb") as f:
        shutil.copyfileobj(response, f)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != pin["sha256"]:
        raise SystemExit(f"{label}: sha256 is {digest}, the pin is {pin['sha256']}")
    with zipfile.ZipFile(archive) as z:
        member = z.getinfo(pin["member"])
        # A regular file only: the high 16 bits of external_attr are the Unix mode when the zip was made on Unix.
        mode = member.external_attr >> 16
        if member.is_dir() or (mode and (mode & 0o170000) != 0o100000):
            raise SystemExit(f"{label}: {pin['member']!r} is not a regular file in the zip")
        target.parent.mkdir(parents=True, exist_ok=True)
        with z.open(member) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out)
    target.chmod(0o755)
    marker.write_text(pin["sha256"] + "\n")
    print(f"{label}: sha256 ok, {pin['member']} unpacked to {target}")


def fetch_tree(name, pin, dest):
    fetch_commit(f"tree {name}", pin["repo"], pin["commit"], dest / f"tree-{name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dest", required=True, type=Path)
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--previous-releases", action="store_true",
                    help="the old releases of [[previous_release]], into DIR/releases/<tag>")
    ap.add_argument("--tree", action="append", default=[], choices=inv.TREES)
    ap.add_argument("--node", action="store_true", help="rbitcoin's source at the pinned node commit, into DIR/rbitcoin")
    ap.add_argument("--lab", action="append", default=[], metavar="NAME",
                    help="a consumer lab's consumer at its pinned commit, into DIR/lab-NAME")
    args = ap.parse_args()
    pins = inv.load_toml(inv.PINS)
    dest = args.dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if args.release:
        fetch_release(pins["core_release"], dest)
    if args.previous_releases:
        fetch_previous_releases(pins["previous_release"], dest)
    for name in args.tree:
        fetch_tree(name, pins["tree"][name], dest)
    if args.node:
        fetch_commit("node", pins["rbitcoin"]["repo"], pins["rbitcoin"]["node_commit"], dest / "rbitcoin")
    for name in args.lab:
        labs = pins.get("lab", {})
        if name not in labs:
            raise SystemExit(f"lab {name!r}: no [lab.{name}] in pins.toml (there are: {', '.join(sorted(labs)) or 'none'})")
        pin = labs[name]
        # A release tag where the consumer has one, else the branch the commit was taken from.
        fetch_commit(f"lab {name} {pin.get('tag') or pin['branch']}", pin["repo"], pin["commit"], dest / f"lab-{name}")
        for f in pin.get("file", []):
            if "/" in f["name"] or f["name"] in ("", ".", ".."):
                raise SystemExit(f"lab {name}: bad file name {f['name']!r}")
            fetch_lab_file(f"lab {name} file {f['name']}", f, dest / f"lab-{name}-files" / f["name"], dest / "dl")
    return 0


if __name__ == "__main__":
    sys.exit(main())
