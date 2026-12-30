#!/usr/bin/env bash
# Build and run the unit tests of the production scan and score sources.
#
# Usage: ci/tests/unit/run.sh [clean]
# Environment: CC (default cc), NGINX_VERSION, NGINX_BUILD_MODE (default debug),
# COVERAGE=1. The nginx tree supplies the real ngx_string.c; no decoder shim is
# permitted even though the current bot-UA seam itself does not decode input.
#
# SEEN RED (2026-08-10):
# - good-list loop disabled: known-good and precedence assertions failed.
# - bad-list comparison inverted: sqlmap and exact-length assertions failed.
# - minimum changed from 5 to 4: four-byte suspicious-UA assertion failed.
# - substring bound changed from <= to <: exact-token assertion failed.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
BIN="$DIR/test_scan"
SCORE="$DIR/test_score"

if [ "${1:-}" = clean ]; then
    rm -f "$BIN" "$SCORE" "$DIR"/*.o "$DIR"/*.gcda "$DIR"/*.gcno
    exit 0
fi

if [ -x "$ROOT/ci/tools/nginx-tree.sh" ]; then
    NGX_SRC="$(sh "$ROOT/ci/tools/nginx-tree.sh" "${NGINX_BUILD_MODE:-debug}")"
else
    version="${NGINX_VERSION:-}"
    if [ -z "$version" ]; then
        version=$(find "$ROOT/.build" -maxdepth 1 -type d -name 'nginx-*' \
            -printf '%f\n' | sed 's/^nginx-//' | sort -V | tail -1)
    fi
    NGX_SRC="$ROOT/.build/nginx-$version"
fi

test -f "$NGX_SRC/src/core/ngx_string.c"
test -f "$NGX_SRC/objs/ngx_auto_config.h"

NGX_INCS=(
    -I"$NGX_SRC/src/core" -I"$NGX_SRC/src/event"
    -I"$NGX_SRC/src/event/modules" -I"$NGX_SRC/src/os/unix"
    -I"$NGX_SRC/objs" -I"$NGX_SRC/src/http" -I"$NGX_SRC/src/http/modules"
)
OWN_CFLAGS=(-std=c99 -g -O1 -Wall -Wextra -Wshadow -Wstrict-prototypes -Werror)
NGX_CFLAGS=(-std=c99 -g -O1 -Wall)
LINK_EXTRA=()
if [ "${COVERAGE:-0}" = 1 ]; then
    OWN_CFLAGS+=(--coverage)
    NGX_CFLAGS+=(--coverage)
    LINK_EXTRA+=(--coverage)
fi
CC="${CC:-cc}"

# shellcheck disable=SC2086 # CC may intentionally contain driver flags.
$CC "${OWN_CFLAGS[@]}" -I"$ROOT/src" -c "$DIR/test_scan.c" -o "$DIR/test_scan.o"
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -I"$ROOT/src" -c "$ROOT/src/sentinel_scan.c" -o "$DIR/sentinel_scan.o"
# Link the real nginx string implementation and its fail-loud support stubs.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" "${NGX_INCS[@]}" -c "$ROOT/ci/fuzz/ngx_stubs.c" -o "$DIR/ngx_stubs.o"
# shellcheck disable=SC2086
$CC "${NGX_CFLAGS[@]}" "${NGX_INCS[@]}" -c "$NGX_SRC/src/core/ngx_string.c" -o "$DIR/ngx_string.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$BIN" "$DIR/test_scan.o" "$DIR/sentinel_scan.o" \
    "$DIR/ngx_stubs.o" "$DIR/ngx_string.o"

# test_score.c includes the production sentinel_score.c and brings its own stubs.
# shellcheck disable=SC2086
$CC "${OWN_CFLAGS[@]}" -I"$ROOT/src" -c "$DIR/test_score.c" -o "$DIR/test_score.o"
# shellcheck disable=SC2086
$CC "${LINK_EXTRA[@]}" -o "$SCORE" "$DIR/test_score.o"

"$BIN"
"$SCORE"
