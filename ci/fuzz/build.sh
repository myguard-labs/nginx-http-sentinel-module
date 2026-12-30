#!/bin/sh
# Copyright (c) 2026 Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/build.sh -- Build all libFuzzer targets for ngx_http_sentinel_module.
#
# Usage:
#   bash ci/fuzz/build.sh             # build all targets into ci/fuzz/
#   bash ci/fuzz/build.sh clean       # remove built fuzz binaries
#
# Requirements: clang with -fsanitize=fuzzer support, libssl-dev.
# The nginx source tree must be present at .build/nginx-<VER>/ (as populated
# by ci/tools/ci-build.sh or a prior module build).

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Fuzz binaries build INTO the top-level ci/fuzz/ directory (directory
# normalisation: every module keeps its fuzz_* binaries next to their corpora).
BIN_DIR="$REPO_ROOT/ci/fuzz"

if [ "${1:-}" = "clean" ]; then
    rm -f "$BIN_DIR/fuzz_feed" "$BIN_DIR/fuzz_botua" "$BIN_DIR/fuzz_ja4h_canon"
    echo "fuzz binaries removed"
    exit 0
fi

# --- Locate nginx source headers. ------------------------------------------
# Fuzz workflows build module mode, whose tree suffix is part of the cache
# correctness boundary. One helper owns the version/suffix parsing.
NGX_SRC="$(NGINX_BUILD_MODE=module sh "$REPO_ROOT/ci/tools/nginx-tree.sh" module)"

echo "Using nginx source: $NGX_SRC"
echo "Building into: $BIN_DIR"
mkdir -p "$BIN_DIR"

# --- Compiler flags. --------------------------------------------------------
CC="${CC:-clang}"
SANITIZERS="-fsanitize=fuzzer,address,undefined"
COMMON_CFLAGS="-std=c99 -g -O1 $SANITIZERS -fno-omit-frame-pointer"

# fuzz_feed does not need OpenSSL SHA256 (uses a no-op stub).
# fuzz_ja4h links against OpenSSL for the real SHA256 call.
OPENSSL_CFLAGS=""
OPENSSL_LDFLAGS="-lssl -lcrypto"

# --- Build fuzz_feed (CrowdSec feed parser). --------------------------------
# Standalone: all nginx types are stubbed in the target file itself;
# no nginx headers are included.
echo
echo "==> Building fuzz_feed ..."
"$CC" $COMMON_CFLAGS \
    -I "$REPO_ROOT/src" \
    -o "$BIN_DIR/fuzz_feed" \
    "$REPO_ROOT/ci/fuzz/fuzz_feed.c"
echo "    OK: $BIN_DIR/fuzz_feed"

# --- Build fuzz_botua (bot-UA substring scanner). ---------------------------
# Standalone: no OpenSSL, no nginx headers.
echo
echo "==> Building fuzz_botua ..."
"$CC" $COMMON_CFLAGS \
    -I "$REPO_ROOT/src" \
    -o "$BIN_DIR/fuzz_botua" \
    "$REPO_ROOT/ci/fuzz/fuzz_botua.c" \
    "$REPO_ROOT/src/sentinel_scan.c"
echo "    OK: $BIN_DIR/fuzz_botua"

# --- Build fuzz_ja4h_canon (JA4H canonical-string builder). ----------------
# Needs OpenSSL SHA256.
echo
echo "==> Building fuzz_ja4h_canon ..."
"$CC" $COMMON_CFLAGS \
    -I "$REPO_ROOT/src" \
    $OPENSSL_CFLAGS \
    -o "$BIN_DIR/fuzz_ja4h_canon" \
    "$REPO_ROOT/ci/fuzz/fuzz_ja4h_canon.c" \
    $OPENSSL_LDFLAGS
echo "    OK: $BIN_DIR/fuzz_ja4h_canon"

echo
echo "Build complete. Binaries in $BIN_DIR/"
echo
echo "Quick smoke-run (each target 15 s):"
echo "  $BIN_DIR/fuzz_feed    -max_total_time=15 $REPO_ROOT/ci/fuzz/corpus/fuzz_feed"
echo "  $BIN_DIR/fuzz_botua   -max_total_time=15 $REPO_ROOT/ci/fuzz/corpus/fuzz_botua"
echo "  $BIN_DIR/fuzz_ja4h_canon -max_total_time=15 $REPO_ROOT/ci/fuzz/corpus/fuzz_ja4h_canon"
