#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/clang-tidy.sh BUILD_TREE -- clang-tidy over src/*.c, every finding is
# an error. Needs a configured tree, for ngx_auto_config.h:
#
#   bash ci/tools/ci-build.sh nginx "" module
#   ci/tools/clang-tidy.sh .build/nginx-1.31.1-module
#
# Checks every file before it fails. Exit: 0 clean, 1 findings, 2 no build tree.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tree="${1:?usage: clang-tidy.sh BUILD_TREE}"
[ -f "$tree/objs/ngx_auto_config.h" ] || { echo "no configured tree in $tree" >&2; exit 2; }

incs=()
for d in src/core src/event src/event/modules src/os/unix objs src/http \
         src/http/modules src/http/v2; do
    incs+=("-I$tree/$d")
done

rc=0
for src in "$root"/src/*.c; do
    echo "--- clang-tidy: $(basename "$src") ---"
    clang-tidy "$src" --warnings-as-errors='*' \
        --checks='-*,cert-*,clang-analyzer-security.*,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling' \
        -- "${incs[@]}" "-I$root/src" || rc=1
done
exit "$rc"
