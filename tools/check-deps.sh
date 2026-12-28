#!/usr/bin/env bash
# Per-binary dependency budget (spec/06 SE-061): the normal dependency tree of each binary must equal its
# allow-list in deps/<bin>.allow (one crate name per line, sorted). A crate that appears without a reviewed
# line there fails the gate. With no allow-list files (no binaries yet) this checks nothing. A library that has an
# allow-list is checked the same way: `rbw-keys`, `rbw-descriptor`, `rbw-spkm` and `rbw-walletdb`, so that what handles
# private keys grows only by review, and `rbw-walletdir`, which must stay free of SQLite.
#
# deps/<bin>.licences is the list that the program itself shows (spec/08 `menu.help`): each crate that is not ours, its
# version and its licence, with a tab between. It must be the tree's as well.
#
#   tools/check-deps.sh [gui]    the daemon's workspace, or the GUI's
set -euo pipefail
cd "$(dirname "$0")/../${1:-}"

status=0
shopt -s nullglob
for allow in deps/*.allow; do
    bin="$(basename "${allow}" .allow)"
    got="$(cargo tree --color never --locked -e normal -p "${bin}" --prefix none --format '{p}' | awk '{print $1}' | sort -u)"
    want="$(grep -v '^#' "${allow}" | sed '/^$/d' | sort -u)"
    if [[ "${got}" != "${want}" ]]; then
        echo "check-deps: ${bin} differs from ${allow}:" >&2
        diff <(printf '%s\n' "${want}") <(printf '%s\n' "${got}") >&2 || true
        status=1
    fi
done
for licences in deps/*.licences; do
    bin="$(basename "${licences}" .licences)"
    # Ours are those with a path; a star marks a crate that was listed before.
    got="$(cargo tree --color never --locked -e normal -p "${bin}" --prefix none --format $'{p}\t{l}' \
        | sed -E -e '/ \(\//d' -e 's/ \(\*\)$//' -e 's/ \(proc-macro\)//' -e 's/ v/ /' | LC_ALL=C sort -u)"
    if [[ "${got}" != "$(grep -v '^#' "${licences}")" ]]; then
        echo "check-deps: ${licences} is not what is in ${bin}. It should be:" >&2
        printf '%s\n' "${got}" >&2
        status=1
    fi
done
exit "${status}"
