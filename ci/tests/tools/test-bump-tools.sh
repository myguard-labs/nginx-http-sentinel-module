#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# bump-tools.sh must move every copy of a pin together, and must notice a copy
# that already lags. pypi.org is a curl stub that says 2.0.0 is newest.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
[ -z "${PYPI_DOWN:-}" ] || exit 6
echo '{"info": {"version": "2.0.0"}}'
STUB
chmod +x "$work/bin/curl"

repo="$work/repo"
SEC=.github/workflows/security-scanners.yml
INST=ci/linter/install-linters.sh
LINTC=ci/linter/lint-c.sh

# tree <security-scanners> <install-linters> <lint-c>: the semgrep pin in each
tree() {
    rm -rf "${repo:?}"
    mkdir -p "$repo/.github/workflows" "$repo/ci/linter" "$repo/ci/tools"
    cp "$ROOT/ci/tools/bump-tools.sh" "$repo/ci/tools/"
    echo "semgrep==$1" >"$repo/$SEC"
    printf 'semgrep==%s\nruff==2.0.0\nzizmor==1.0.0\n' "$2" >"$repo/$INST"
    echo "semgrep==$3" >"$repo/$LINTC"
}
rc=0
run() { rc=0; out="$(PATH="$work/bin:$PATH" bash "$repo/ci/tools/bump-tools.sh" "$@" 2>&1)" || rc=$?; }
fail() { printf 'FAIL %s (exit %s)\n%s\n' "$1" "$rc" "$out" >&2; exit 1; }

tree 1.0.0 1.0.0 1.0.0
run --dry-run
[ "$rc" -eq 0 ] && [ "$(tail -1 <<<"$out")" = TOOLS_CHANGED=1 ] || fail "dry-run reports the bump"
grep -qx 'semgrep==1.0.0' "$repo/$SEC" || fail "dry-run writes nothing"

run
[ "$rc" -eq 0 ] || fail "bump succeeds"
for f in "$SEC" "$INST" "$LINTC"; do
    grep -qx 'semgrep==2.0.0' "$repo/$f" || fail "semgrep moved in $f"
done
grep -qx 'zizmor==2.0.0' "$repo/$INST" || fail "zizmor moved"

run
[ "$rc" -eq 0 ] && [ "$(tail -1 <<<"$out")" = TOOLS_CHANGED=0 ] || fail "second run is a no-op"

# A copy nobody listed stops the bump; the same text in a vendored tree or a
# test fixture is not a pin and does not.
tree 1.0.0 1.0.0 1.0.0
mkdir -p "$repo/ci/vendor/x" "$repo/ci/tests/tools"
echo 'semgrep==1.0.0' | tee "$repo/ci/vendor/x/a.sh" >"$repo/ci/tests/tools/a.sh"
run
[ "$rc" -eq 0 ] || fail "vendored trees and fixtures are not pins"
for f in ci/tools/unlisted.sh .github/actions/vendor/action.yml; do
    tree 1.0.0 1.0.0 1.0.0
    mkdir -p "$repo/${f%/*}"
    echo 'semgrep==1.0.0' >"$repo/$f"
    run
    [ "$rc" -eq 1 ] && grep -q 'pins disagree after bump' <<<"$out" || fail "an unlisted copy in $f is an error"
    rm "$repo/$f"
done

# The same when the listed copies are already newest.
tree 2.0.0 2.0.0 2.0.0
echo 'semgrep==1.0.0' >"$repo/ci/tools/unlisted.sh"
run
[ "$rc" -eq 1 ] && grep -q 'pins disagree after bump' <<<"$out" || fail "a lagging unlisted copy is an error"
rm "$repo/ci/tools/unlisted.sh"

# The first listed file is already newest; the lagging copy is in the last one.
tree 2.0.0 2.0.0 1.0.0
run
[ "$rc" -eq 1 ] && grep -q 'semgrep: pins disagree' <<<"$out" || fail "lagging copy is an error"

tree 2.0.0 2.0.0 2.0.0
rm "$repo/$LINTC"
run
[ "$rc" -eq 1 ] && grep -q "no semgrep== pin readable in $LINTC" <<<"$out" \
    || fail "missing listed file is an error"

tree 1.0.0 1.0.0 1.0.0
export PYPI_DOWN=1
run
[ "$rc" -eq 1 ] && grep -qx 'semgrep==1.0.0' "$repo/$SEC" || fail "unreachable index is an error"

echo "test-bump-tools: pass"
