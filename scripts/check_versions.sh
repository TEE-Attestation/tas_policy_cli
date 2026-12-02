#!/usr/bin/env bash
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Checks that every place this workspace states its version agrees: the
# workspace Cargo.toml, both crates' Cargo.lock entries and the newest
# CHANGELOG.md entry. On a tag build (or with a tag argument) the tag must
# match as well. Run it before opening a release PR; CI runs it on every push.
#
# Usage: scripts/check_versions.sh [vX.Y.Z]
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
fail() { echo "error: $*" >&2; status=1; }

where=()
value=()
add() { where+=("$1"); value+=("${2:-<missing>}"); }
lock_version() {
    awk -v crate="$1" '$0 == "name = \"" crate "\"" { getline; sub(/^version = "/, ""); sub(/"$/, ""); print; exit }' Cargo.lock
}

add "Cargo.toml (workspace)"      "$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
add "Cargo.lock tas-policy"       "$(lock_version tas-policy)"
add "Cargo.lock tas_policy_lib"   "$(lock_version tas_policy_lib)"
add "CHANGELOG.md (newest entry)" "$(sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' CHANGELOG.md | head -1)"

tag=${1:-}
if [[ -z "$tag" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
    tag=$GITHUB_REF_NAME
fi
if [[ -n "$tag" ]]; then
    add "tag ${tag}" "${tag#v}"
fi

version=${value[0]}
echo "tas_policy_cli version:"
for i in "${!where[@]}"; do
    printf '  %-30s %s\n' "${where[$i]}" "${value[$i]}"
    [[ "${value[$i]}" == "$version" ]] || fail "${where[$i]} has '${value[$i]}', expected '${version}'"
done
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.+-]*)?$ ]]; then
    fail "Cargo.toml version '${version}' is not X.Y.Z"
fi

if [[ $status -eq 0 ]]; then
    echo "ok: tas_policy_cli ${version}"
fi
exit $status
