#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# bump-versions.sh must report what its child bumpers found, and stop when one
# of them could not check. The children are stubs driven by the environment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

mkdir -p "$work/ci/tools" "$work/.github/scripts"
cp "$ROOT/ci/tools/bump-versions.sh" "$work/ci/tools/"
echo same >"$work/.github/versions.env"
echo 'echo same >.github/versions.env' >"$work/.github/scripts/compute-versions.sh"
cat >"$work/ci/tools/bump-actions.sh" <<'STUB'
[ -n "${ACTIONS_SILENT:-}" ] || echo "ACTIONS_CHANGED=${ACTIONS:-0}"
exit "${ACTIONS_EXIT:-0}"
STUB
cat >"$work/ci/tools/bump-tools.sh" <<'STUB'
echo "TOOLS_CHANGED=${TOOLS:-0}"
exit "${TOOLS_EXIT:-0}"
STUB
git -C "$work" init -q

# expect <exit> <last line> [VAR=value...]
expect() {
    local want_rc="$1" want_last="$2" rc=0 out
    shift 2
    out="$(cd "$work" && env "$@" bash ci/tools/bump-versions.sh --dry-run 2>&1)" || rc=$?
    if [ "$rc" -ne "$want_rc" ] || [ "$(tail -1 <<<"$out")" != "$want_last" ]; then
        printf 'FAIL [%s]: exit %s, last line %s; want exit %s, %s\n%s\n' \
            "$*" "$rc" "$(tail -1 <<<"$out")" "$want_rc" "$want_last" "$out" >&2
        exit 1
    fi
}

expect 0  CHANGED=0
expect 0  CHANGED=1 ACTIONS=1
expect 0  CHANGED=1 TOOLS=1
# A child that could not check keeps its own exit status through the pipe, and
# no CHANGED line is printed for a caller to act on.
expect 17 ACTIONS_CHANGED=0 ACTIONS_EXIT=17
expect 19 TOOLS_CHANGED=1 TOOLS=1 TOOLS_EXIT=19
expect 1  "FATAL: ci/tools/bump-actions.sh printed no ACTIONS_CHANGED verdict" ACTIONS_SILENT=1

echo "test-bump-versions: pass"
