#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# fetch-actionlint.sh must install nothing when the archive is not the pinned
# one. curl is a stub that writes a well-formed archive of a different binary.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/bin" "$work/dest" "$work/src"

echo 'not the pinned build' >"$work/src/actionlint"
tar -czf "$work/evil.tgz" -C "$work/src" actionlint
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
[ -z "${NET_DOWN:-}" ] || exit 6
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then cp "$ARCHIVE" "$2"; fi
    shift
done
STUB
chmod +x "$work/bin/curl"
export PATH="$work/bin:$PATH" ARCHIVE="$work/evil.tgz"

rc=0
fetch() { rc=0; out="$(bash "${1:-$ROOT/ci/linter/fetch-actionlint.sh}" "$work/dest" 2>&1)" || rc=$?; }
fail() { printf 'FAIL %s (exit %s)\n%s\n' "$1" "$rc" "$out" >&2; exit 1; }

fetch
[ "$rc" -eq 1 ] && grep -q 'sha256 mismatch' <<<"$out" || fail "a foreign archive is refused"
[ ! -e "$work/dest/actionlint" ] || fail "nothing is installed on a mismatch"

NET_DOWN=1 fetch
[ "$rc" -eq 1 ] && grep -q 'download failed' <<<"$out" || fail "a failed download is an error"

# Control: the same archive installs once it is the pinned one, so the refusal
# above is the digest check and not a stub that can never succeed.
sha="$(sha256sum "$work/evil.tgz" | cut -d' ' -f1)"
sed "s/^sha=.*/sha=\"$sha\"/" "$ROOT/ci/linter/fetch-actionlint.sh" >"$work/repinned.sh"
fetch "$work/repinned.sh"
[ "$rc" -eq 0 ] && [ -x "$work/dest/actionlint" ] || fail "the pinned archive installs"

echo "test-fetch-actionlint: pass"
