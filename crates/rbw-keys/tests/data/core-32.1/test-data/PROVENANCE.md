# Provenance

The seven `*.json` files in this directory are copies of Bitcoin Core's test vectors, byte for byte.

| | |
|---|---|
| Project | Bitcoin Core, https://github.com/bitcoin/bitcoin |
| Tag | `v32.1` |
| Commit | `f0de87f040621468b956f01f526a43a010310501` |
| Path | `src/test/data/` |
| Licence | MIT (Core's `COPYING`) |

| File | Core's test | Ours | sha256 |
|---|---|---|---|
| `base58_encode_decode.json` | `src/test/base58_tests.cpp` | `tests/suite/base58.rs` | `20d51011f49339714c28b9244cc5238f4c78bb9206dc8fc61500aed6fc2682ca` |
| `bip341_wallet_vectors.json` | `src/test/script_tests.cpp`, `src/test/script_standard_tests.cpp` | `tests/suite/taproot.rs` | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |
| `key_io_invalid.json` | `src/test/key_io_tests.cpp` | `tests/suite/key_io.rs` | `c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d` |
| `key_io_valid.json` | `src/test/key_io_tests.cpp` | `tests/suite/key_io.rs` | `90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe` |
| `sighash.json` | `src/test/sighash_tests.cpp` | `tests/suite/sighash.rs` | `52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924` |
| `tx_invalid.json` | `src/test/transaction_tests.cpp` | `tests/suite/transactions.rs` (serialization only) | `0c02ce44ff3a880458f9569a25589315a07f924fcaadac828613d4615776ca52` |
| `tx_valid.json` | `src/test/transaction_tests.cpp` | `tests/suite/transactions.rs` (serialization), `tests/suite/sighash.rs` (signatures of the standard forms) | `f8a9e275c581aa24650695bd2b1c718d30f948452934accee83cb32331a9a7a0` |

The tests check the sha256 of a file before they read it (`tests/suite/vectors.rs`). The vectors that Core keeps
inside its test sources are copied into the files of `tests/suite/`, with the source and line.

Do not edit these files. To check them against a Core checkout:

    python3 conformance/tools/check_vendored.py --core <path to bitcoin v32.1>
