#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh with stub targets: a crash in the corpus or in a reproducer must
# be red, a target that was not built must not be passed over, and 0 seconds must
# not start a fuzzing run.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
cp "$root/ci/fuzz/run.sh" "$work/"
cd "$work"
mkdir -p corpus/fuzz_a corpus/fuzz_b regressions
touch fuzz_a.c fuzz_b.c corpus/fuzz_a/01 corpus/fuzz_b/01 regressions/README.md

# The stub logs its arguments and crashes on an argument that matches $CRASH_ON.
stub() {
    cat >"$1" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >>calls
[ -z "${CRASH_ON:-}" ] || ! grep -q -- "$CRASH_ON" <<<"$(basename "$0") $*"
STUB
    chmod +x "$1"
}
want() {
    local rc=0
    : >calls
    ./run.sh "${@:3}" >out 2>&1 || rc=$?
    [ "$rc" -eq "$2" ] || { echo "FAIL $1: exit $rc, want $2" >&2; cat out >&2; exit 1; }
}

stub fuzz_a
want "a missing binary" 2
stub fuzz_b
want "clean replay" 0
[ "$(grep -c -- -runs=0 calls)" -eq 2 ] || { echo "FAIL: replay every target" >&2; exit 1; }
! grep -q max_total_time calls || { echo "FAIL: 0 seconds must not fuzz" >&2; exit 1; }
! grep -q README calls || { echo "FAIL: README is not a reproducer" >&2; exit 1; }

touch regressions/crash-1
want "clean reproducer" 0
[ "$(grep -c regressions/crash-1 calls)" -eq 2 ] || { echo "FAIL: reproducer not replayed" >&2; exit 1; }
CRASH_ON=regressions/crash-1 want "crashing reproducer" 1
CRASH_ON='fuzz_b -runs=0' want "crash in one corpus" 1
want "fuzzing" 0 5
[ "$(grep -c -- '-max_total_time=5 ' calls)" -eq 2 ] || { echo "FAIL: every target must fuzz" >&2; exit 1; }
grep -q 'dict' calls && { echo "FAIL: no dictionary exists" >&2; exit 1; }
touch fuzz.dict fuzz_b.dict
want "dictionaries" 0 5
grep -q 'fuzz_a .*-dict=fuzz.dict ' calls && grep -q 'fuzz_b .*-dict=fuzz_b.dict ' calls \
    || { echo "FAIL: wrong dictionary" >&2; cat calls >&2; exit 1; }
touch fuzz_feed.c; stub fuzz_feed
want "the feed target" 0 5
! grep -q 'fuzz_feed .*-dict' calls || { echo "FAIL: User-Agent tokens for the feed parser" >&2; exit 1; }
rm fuzz_feed fuzz_feed.c
CRASH_ON='fuzz_a -max_total_time' want "crash while fuzzing" 1 5
mkdir regressions/fuzz_a
want "a reproducer in a subdirectory" 2
rmdir regressions/fuzz_a
want "bad duration" 2 '5;id'
echo "fuzz run: ok"
