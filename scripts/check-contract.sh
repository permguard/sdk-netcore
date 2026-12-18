#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that this SDK's copies of Permguard's contract are those of the Permguard commit or release
# PERMGUARD_CONTRACT names, byte for byte: `pdp.proto`, once the language's own `option` lines are left
# out (BUG-0077), and, under contracts/, the stable codes and the shared vectors of identifiers,
# references, resources, selectors and DPoP proofs. With PERMGUARD_SOURCE naming a checkout of Permguard, the copies
# are read from its git history instead of from GitHub.
# Usage: scripts/check-contract.sh <the SDK's pdp.proto>
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
copy="$1"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
pinned="$(mktemp)"
trap 'rm -f "$pinned"' EXIT

fetch() {
  if [[ -n "${PERMGUARD_SOURCE:-}" ]]; then
    git -C "$PERMGUARD_SOURCE" show "${pin}:$1" > "$pinned"
  else
    curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/$1" -o "$pinned"
  fi
}

failed=0
fetch contracts/proto/permguard/data/v1/pdp.proto
if ! grep -v '^option ' "$copy" | diff -u "$pinned" -; then
  echo "${copy} is not the pdp.proto of Permguard ${pin}: copy it again and regenerate" >&2
  failed=1
fi
for file in codes.json vectors/identifiers.json vectors/selectors.json vectors/dpop.json; do
  fetch "contracts/${file}"
  if ! diff -u "$pinned" "$root/contracts/${file}"; then
    echo "contracts/${file} is not the one of Permguard ${pin}: copy it again" >&2
    failed=1
  fi
done
if [[ "$failed" != 0 ]]; then
  exit 1
fi
echo "pdp.proto and contracts/ are the contract of Permguard ${pin}"
