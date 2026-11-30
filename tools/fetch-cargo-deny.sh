#!/usr/bin/env bash
# Download the pinned, prebuilt cargo-deny and verify its sha256. Never compiled on the runner.
# Prints the path of the binary on stdout.
set -euo pipefail

CARGO_DENY_VERSION="0.20.2"
# Matches the release's own .sha256 file and GitHub's asset digest (the pin vortex-ng and nutflix use).
CARGO_DENY_SHA256="9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f"

dir="${TMPDIR:-/tmp}/cargo-deny-${CARGO_DENY_VERSION}"
bin="${dir}/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl/cargo-deny"
if [[ ! -x "${bin}" ]]; then
    mkdir -p "${dir}"
    curl -sSfL --retry 8 --retry-all-errors -o "${dir}/deny.tgz" \
        "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"
    echo "${CARGO_DENY_SHA256}  ${dir}/deny.tgz" | sha256sum -c - >&2
    tar -xzf "${dir}/deny.tgz" -C "${dir}"
fi
printf '%s\n' "${bin}"
