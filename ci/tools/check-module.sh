#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-module.sh BUILD_TREE -- what a compile alone does not prove:
# the .so loads, its directives survive a merged config, a bad value is refused,
# and the module's own sources are clean under strict warnings.
#
#   ci/tools/check-module.sh .build/nginx-1.31.1-debug
#
# Starts no server (`nginx -t` and `-T` only). Exit: 0 all passed, 1 one failed,
# 2 no usable build tree.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build="$(cd "${1:?usage: check-module.sh BUILD_TREE}" && pwd)" || exit 2
so="$build/objs/ngx_http_sentinel_module.so"
# angie names its binary objs/angie.
server="$build/objs/nginx"
[ -x "$server" ] || server="$build/objs/angie"
[ -x "$server" ] && [ -f "$so" ] || { echo "no server and module in $build/objs" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp:?}"' EXIT
mkdir "$tmp/logs"

# conf BODY: a config that loads the module, with BODY inside http {}.
conf() {
    printf 'load_module %s;\npid %s/nginx.pid;\nevents {}\nhttp {\nsentinel_zone check:1m;\n%s\n}\n' \
        "$so" "$tmp" "$1" >"$tmp/nginx.conf"
}
run() { "$server" "$1" -p "$tmp" -c "$tmp/nginx.conf"; }

# An undefined symbol (a source missing from `config`) only fails at dlopen.
echo "== the module loads"
conf 'server { listen 18099; location /t { sentinel on; sentinel_mode enforce; } }'
run -t

echo "== directives survive a merged multi-context config"
conf 'server {
        listen 18097;
        location /a { sentinel on; sentinel_threshold challenge=10 tarpit=20 block=40; }
        location /b { sentinel on; location /b/inner { sentinel_mode shadow; } }
    }
    server { listen 18096; location /c { sentinel off; } }'
dump="$(run -T)"
for want in "location /a" "location /b/inner" "location /c"; do
    grep -qF "$want" <<<"$dump" || { echo "FAIL: -T lost '$want'" >&2; exit 1; }
done

# A typo in a mode must not quietly mean "shadow".
echo "== an invalid value is refused"
conf 'server { listen 18098; location /t { sentinel on; sentinel_mode bogus; } }'
if run -t 2>"$tmp/out"; then
    echo "FAIL: 'sentinel_mode bogus' was accepted" >&2
    exit 1
fi
grep -q "invalid" "$tmp/out" \
    || { echo "FAIL: refused for another reason:" >&2; cat "$tmp/out" >&2; exit 1; }

# Separate from the module build, which uses nginx's own laxer flags.
echo "== strict compile"
makevar() {
    awk -v var="$1" '
        $0 ~ "^" var "[ \t]*=" { on = 1; sub(/^[^=]*=[ \t]*/, "") }
        on { more = sub(/\\$/, ""); printf "%s ", $0; if (!more) exit }' "$build/objs/Makefile"
}
# CC may have arguments, as ci-build.sh allows.
read -ra cc <<<"${CC:-cc}"
read -ra cflags <<<"$(makevar CFLAGS)"
read -ra incs <<<"$(makevar ALL_INCS)"
[ "${#incs[@]}" -gt 0 ] || { echo "FAIL: no ALL_INCS in $build/objs/Makefile" >&2; exit 1; }
cd "$build"
for src in "$root"/src/*.c; do
    echo "   $(basename "$src")"
    "${cc[@]}" -c -fPIC "${cflags[@]}" -Wall -Wextra -Wshadow -Wstrict-prototypes \
        -Wstrict-aliasing -Wunreachable-code -Werror -Wno-unused-parameter \
        -I "$root/src" "${incs[@]}" "$src" -o "$tmp/$(basename "$src" .c).o"
done
echo "check-module: ok"
