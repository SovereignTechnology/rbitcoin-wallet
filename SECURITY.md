# Security Policy

`rbitcoin-wallet` is a Rust wallet (daemon plus GUI) that looks like Bitcoin Core's `bitcoind` with
its wallet to clients. It handles descriptors, PSBTs, signing, wallet files and RPC; a flaw in key,
script or wallet-file handling can lose funds or leak keys. **Unofficial, experimental, no audit**:
use regtest/signet, never real money.

## Supported Versions

Security fixes land on `main`; there are no tagged releases yet, so no backports. Report against
the latest `main` commit.

## Reporting a Vulnerability

**Do not open a public issue.** Report it privately, either on GitHub (Security tab, then
[Report a vulnerability](https://github.com/SovereignTechnology/rbitcoin-wallet/security/advisories/new))
or by email to <services@sovtech.pro>, with:

- the issue and its impact;
- steps to reproduce, or a proof of concept (regtest/signet preferred);
- the affected commit and crate/area (`rbw-keys`, `rbw-sign`, `rbw-walletdb`, `rbw-launcher`, …);
- any suggested remediation.

You should get an acknowledgement within 7 days. Please allow a reasonable window for a fix before
public disclosure; reporters are credited unless they ask not to be.

## Scope

In scope: `crates/`, `tools/`, `conformance/` scan/verify logic, the daemon launcher and sandbox
(`rbw-sandbox`), wallet file/dump/backup handling, and the CI/check scripts.

Out of scope: the rbitcoin node and Bitcoin Core itself (report upstream); third-party crates not
reachable through this wallet; bugs that require an already-compromised host. Mainnet private keys
are refused by design until M3 (spec/06 SE-082); a bypass is in scope.

## What CI enforces

`.github/workflows/security.yml` runs `cargo fmt --check` plus `tools/check.sh quick` on the fast
lower-layer crates, `cargo deny --locked check` (pinned 0.20.2), gitleaks (`.gitleaks.toml`),
`shellcheck -x tools/*.sh`, Python syntax over `tools/` and `conformance/`, and CodeQL `rust`
(`build-mode: none`). The full 35-crate gate is `bash tools/check.sh ci`. Dependabot watches cargo
and GitHub Actions.
