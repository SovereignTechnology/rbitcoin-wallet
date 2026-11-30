#!/usr/bin/env python3
"""Pre-build the 199-block chain cache of Core's functional tests through OUR binaries.

    build_cache.py --tree-dir CORE --cachedir DIR --configfile BUILD/test/config.ini --tmpdir DIR

Core's framework builds this cache itself the first time a test needs it, and then deletes everything in the
cache datadir except Core's own three directories, entry by entry
(core:test/functional/test_framework/test_framework.py:965-969). Our datadir has other entries (the node's
store lives in `rbitcoin/`), so that clean-up fails. A cache directory that already exists is copied whole
(`:915`, `:975`), so the lab builds it once here and hands it to every test with `--cachedir`.

Nothing of Core's is copied or edited: this runs the framework's own `_initialize_chain` (same keys, same mock
time, same 199 blocks, through the same RPCs) and only keeps its clean-up from failing on directories and on
Core's own directories that we do not have. Afterwards the node's run-time files are removed from the cached
store. Runs ONLY in a throwaway VM. The binaries come from the BITCOIND and BITCOINCLI environment variables,
as for any functional test.
"""

import argparse
import os
import pathlib
import shutil
import sys

# Files the node (and we) create at run time inside the node's datadir; a copy of them must not start a test.
NODE_RUNTIME = (".lock", "rpc.sock", "rpc.token", "node.log", "run")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tree-dir", required=True, type=pathlib.Path)
    known, rest = ap.parse_known_args()
    sys.path.insert(0, str(known.tree_dir / "test" / "functional"))
    from test_framework.test_framework import BitcoinTestFramework

    class BuildCache(BitcoinTestFramework):
        # As Core's create_cache.py: no nodes of its own; `setup_chain` builds the cache.
        def set_test_params(self):
            self.num_nodes = 0

        def setup_network(self):
            pass

        def setup_chain(self):
            real_rmdir, real_unlink, real_rmtree = pathlib.Path.rmdir, pathlib.Path.unlink, shutil.rmtree

            def rmdir(path):
                if path.is_dir():
                    real_rmdir(path)

            def unlink(path, missing_ok=False):
                if path.is_dir() and not path.is_symlink():
                    return
                real_unlink(path, missing_ok=missing_ok)

            def rmtree(path, *args, **kwargs):
                if os.path.isdir(path):
                    real_rmtree(path, *args, **kwargs)

            pathlib.Path.rmdir, pathlib.Path.unlink, shutil.rmtree = rmdir, unlink, rmtree
            try:
                self._initialize_chain()
            finally:
                pathlib.Path.rmdir, pathlib.Path.unlink, shutil.rmtree = real_rmdir, real_unlink, real_rmtree

            kept = []
            for chain_dir in sorted(pathlib.Path(self.options.cachedir).glob("node0/*")):
                if not chain_dir.is_dir():
                    continue
                for name in NODE_RUNTIME:
                    for path in chain_dir.glob(f"*/{name}"):
                        if path.is_dir() and not path.is_symlink():
                            real_rmtree(path)
                        else:
                            real_unlink(path)
                kept += sorted(str(p.relative_to(self.options.cachedir)) for p in chain_dir.rglob("*") if p.is_dir())[:40]
            self.log.info("cache built; directories kept: %s", ", ".join(kept) or "(none)")

        def run_test(self):
            pass

    sys.argv = [sys.argv[0], *rest]
    BuildCache(__file__).main()


if __name__ == "__main__":
    main()
