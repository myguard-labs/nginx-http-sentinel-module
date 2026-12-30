#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# lint-nginx.sh and the include order: <ngx_config.h> may come first through the
# module's own headers, but a chain that starts with another nginx header, or
# ends at a missing one, is a finding.
set -euo pipefail
# A commit hook exports GIT_DIR: without this the fixture commits go to the real repository.
# shellcheck disable=SC2046 # one name for each word
unset $(git rev-parse --local-env-vars)

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/ci" "$work/src"
cp -a "$root/ci/linter" "$work/ci/"
cd "$work"
git init -q

printf '#include <ngx_config.h>\n#include <ngx_core.h>\n' >src/ngx_m.h
printf '#include "ngx_m.h"\n' >src/ngx_part.h
printf '#include "ngx_part.h"\n#include <ngx_http.h>\n' >src/ngx_two_levels.c
printf '#include <ngx_core.h>\n' >src/ngx_bad.h
mkdir src/sub
printf '#include "ngx_config.h"\n' >src/sub/ngx_near.h
printf '#include "ngx_near.h"\n#include <ngx_http.h>\n' >src/sub/ngx_beside.c
git add src
for f in src/ngx_two_levels.c src/sub/ngx_beside.c; do
    ci/linter/lint-nginx.sh "$f" >out 2>&1 || { echo "FAIL: a correct chain was refused: $f" >&2; cat out >&2; exit 1; }
done

refused() {
    printf '%b' "$2" >src/ngx_x.c
    git add src
    if ci/linter/lint-nginx.sh src/ngx_x.c >out 2>&1; then
        echo "FAIL: $1 was accepted" >&2
        exit 1
    fi
    grep -q 'ngx_config.h must be the first' out || { echo "FAIL: $1: wrong finding" >&2; cat out >&2; exit 1; }
}
refused "a wrong first include" '#include <ngx_core.h>\n#include <ngx_config.h>\n'
refused "a wrong first include in the own header" '#include "ngx_bad.h"\n#include <ngx_config.h>\n'
refused "a comment that names ngx_config.h" '#include <ngx_core.h> /* not "ngx_config.h" */\n'
refused "a missing own header" '#include "ngx_gone.h"\n#include <ngx_http.h>\n'
echo "lint-nginx: ok"
