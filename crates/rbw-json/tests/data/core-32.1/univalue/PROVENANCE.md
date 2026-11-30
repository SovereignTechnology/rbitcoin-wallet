# Provenance

The 55 `*.json` files in this directory are copies of Bitcoin Core's UniValue test vectors, byte for byte.

| | |
|---|---|
| Project | Bitcoin Core, https://github.com/bitcoin/bitcoin |
| Tag | `v32.1` |
| Commit | `f0de87f040621468b956f01f526a43a010310501` |
| Path | `src/univalue/test/` |
| Licence | MIT (Core's `COPYING`; the UniValue files carry "Copyright 2014 BitPay Inc." and "The Bitcoin Core developers") |

Core's own runner for them is `src/univalue/test/unitester.cpp`: a `fail*.json` must not parse, a `pass*.json`
must parse, and a `round*.json` must parse and write back to its own bytes less trailing whitespace. Our port
of that runner is `crates/rbw-json/tests/core_vectors.rs`.

Do not edit these files; several depend on exact bytes (a NUL in `fail42.json`, broken UTF-8 in
`fail40.json` and `fail41.json`, no final newline in `fail44.json`). To check them against a Core checkout:

    python3 conformance/tools/check_vendored.py --core <path to bitcoin v32.1>

## Files

44 that must be refused:

`fail1.json` `fail2.json` `fail3.json` `fail4.json` `fail5.json` `fail6.json` `fail7.json` `fail8.json` `fail9.json` `fail10.json` `fail11.json` `fail12.json` `fail13.json` `fail14.json` `fail15.json` `fail16.json` `fail17.json` `fail18.json` `fail19.json` `fail20.json` `fail21.json` `fail22.json` `fail23.json` `fail24.json` `fail25.json` `fail26.json` `fail27.json` `fail28.json` `fail29.json` `fail30.json` `fail31.json` `fail32.json` `fail33.json` `fail34.json` `fail35.json` `fail36.json` `fail37.json` `fail38.json` `fail39.json` `fail40.json` `fail41.json` `fail42.json` `fail44.json` `fail45.json`

4 that must be accepted:

`pass1.json` `pass2.json` `pass3.json` `pass4.json`

7 that must be accepted and written back unchanged:

`round1.json` `round2.json` `round3.json` `round4.json` `round5.json` `round6.json` `round7.json`

Core has no `fail43.json`.
