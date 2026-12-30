#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh -- replay what is known, then look for something new.
#
#   ci/fuzz/run.sh [SECONDS]    0 (default) replays only; more also fuzzes every
#                               target that long, all of them at the same time
#
# Replay runs every file in regressions/ and the whole committed corpus once, so
# a reintroduced crash fails in seconds. A target is a fuzz_*.c with a binary
# beside it (build.sh). Its dictionary is <target>.dict, or else fuzz.dict. A new
# crash is left here as crash-<target>-*: commit it to regressions/ with the fix.
# New corpus units go to corpus-min/<target>/.
#
# Exit: 0 clean, 1 a target crashed, 2 nothing to run or bad usage.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
secs="${1:-0}"
[[ "$secs" =~ ^[0-9]{1,5}$ ]] || { echo "usage: run.sh [SECONDS, at most 99999]" >&2; exit 2; }

shopt -s nullglob
targets=()
for src in fuzz_*.c; do
    [ -x "${src%.c}" ] || { echo "${src%.c} is not built, run ci/fuzz/build.sh" >&2; exit 2; }
    targets+=("${src%.c}")
done
[ "${#targets[@]}" -gt 0 ] || { echo "no fuzz targets in $PWD" >&2; exit 2; }

repros=()
for f in regressions/*; do
    [ "$f" != regressions/README.md ] || continue
    # libFuzzer reads a directory as a corpus, so its files would not be replayed.
    [ -f "$f" ] || { echo "$f is not a file, put reproducers directly in regressions/" >&2; exit 2; }
    repros+=("$f")
done

logs="$(mktemp -d)" || exit 2
trap 'rm -rf "${logs:?}"' EXIT
seeds=() dict=()
inputs_of() {
    seeds=() dict=()
    [ ! -d "corpus/$1" ] || seeds=("corpus/$1")
    # fuzz.dict holds User-Agent tokens, of no use to the feed parser.
    if [ -f "$1.dict" ]; then
        dict=(-dict="$1.dict")
    elif [ -f fuzz.dict ] && [ "$1" != fuzz_feed ]; then
        dict=(-dict=fuzz.dict)
    fi
}

replay() {
    inputs_of "$1"
    # Every reproducer goes to every target: one parser's crash is a good input
    # for its neighbour, and the file name need not say which one it belongs to.
    "./$1" -runs=0 -artifact_prefix="crash-$1-" "${seeds[@]}" || return 1
    [ "${#repros[@]}" -eq 0 ] || "./$1" "${repros[@]}"
}

discover() {
    inputs_of "$1"
    mkdir -p "work/$1" "corpus-min/$1"
    "./$1" -max_total_time="$secs" -max_len=16384 "${dict[@]}" -print_final_stats=1 \
        -artifact_prefix="crash-$1-" "work/$1" "${seeds[@]}" || return 1
    "./$1" -merge=1 "corpus-min/$1" "${seeds[@]}" "work/$1"
}

# all <replay|discover> <text>: every target at the same time; 1 if one failed.
all() {
    local i t pids=() rc=0
    for t in "${targets[@]}"; do
        "$1" "$t" >"$logs/$t" 2>&1 &
        pids+=("$!")
    done
    for i in "${!targets[@]}"; do
        t="${targets[$i]}"
        if wait "${pids[$i]}"; then
            echo "ok   $t: $2"
            grep -E '^stat::|^Done|^INFO: seed corpus' "$logs/$t" | sed 's/^/     /'
        else
            echo "FAIL $t: $2"
            tail -n 200 "$logs/$t" | sed 's/^/     | /'
            rc=1
        fi
    done
    return "$rc"
}

# All replays first: a known crash is reported now, not after hours of fuzzing.
all replay "corpus and ${#repros[@]} reproducers" || exit 1
[ "$secs" -eq 0 ] || all discover "${secs}s of fuzzing" || exit 1
