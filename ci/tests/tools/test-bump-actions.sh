#!/usr/bin/env bash
# Regression tests for ci/tools/bump-actions.sh. Network calls are replaced by
# a deterministic gh stub so CI proves rewriting and exit behavior.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/repo/ci/tools" "$work/repo/.github/workflows" "$work/bin"
cp "$ROOT/ci/tools/bump-actions.sh" "$work/repo/ci/tools/"

cat >"$work/repo/.github/workflows/test.yml" <<'EOF'
steps:
  - uses: actions/example@1111111111111111111111111111111111111111 # v1
  - uses: actions/example@2222222222222222222222222222222222222222 # v2
  - uses: actions/held@3333333333333333333333333333333333333333 # v1
EOF

# Actions/Held is pinned by an external policy: it must survive every bump.
# The last entry deliberately has no trailing newline: `read` returns non-zero
# on it, and a loop that stops there would bump the held action.
printf '%s\n\n%s' '# comment lines and blanks are ignored' \
    'Actions/Held  allowed-actions policy pins the exact sha' \
    >"$work/repo/ci/tools/bump-actions.hold"

cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1 $2" = "release list" ]; then
    printf '%s\n' ${GH_TAGS:-v1.2.0 v2.1.0}
elif [ "$1" = api ] && [ "${*: -2:1}" = -q ]; then
    query="${*: -1}"
    [ "$query" = '.object | .type + " " + .sha' ] || exit 1
    sha() { printf "$1%.0s" {1..40}; echo; }
    # An annotated tag, c..., names commit a...
    if [[ "$*" = */git/tags/cccc* ]]; then
        echo "${GH_TAG_OF:-commit} $(sha a)"
    elif [[ "$*" = */git/ref/tags/*1.2.0* ]]; then
        echo "tag $(sha c)"
    elif [[ "$*" = */git/ref/tags/v2.1.0* ]]; then
        echo "commit $(sha b)"
    elif [[ "$*" = */git/ref/tags/v1.9* ]]; then
        echo "commit $(sha d)"
    else
        exit 1
    fi
else
    exit 1
fi
EOF
chmod +x "$work/bin/gh"

output="$(cd "$work/repo" && PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh)"
printf '%s\n' "$output" | grep -q '^ACTIONS_CHANGED=1$'
grep -q 'actions/held@3333333333333333333333333333333333333333 # v1$' \
    "$work/repo/.github/workflows/test.yml"
printf '%s\n' "$output" \
    | grep -q '^note: held actions/held at 333333333333 (v1): allowed-actions policy pins the exact sha$'
grep -q 'actions/example@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v1.2.0' \
    "$work/repo/.github/workflows/test.yml"
grep -q 'actions/example@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb # v2.1.0' \
    "$work/repo/.github/workflows/test.yml"

output="$(cd "$work/repo" && PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh)"
printf '%s\n' "$output" | grep -q '^ACTIONS_CHANGED=0$'

# The stub lists v1.2.0 first: a backport newer by date than v2.1.0. The v1 pin
# is told about v2; the v2 pin must not be told v1 is a "newer MAJOR".
[ "$(printf '%s\n' "$output" | grep -c 'newer MAJOR available')" -eq 1 ]
printf '%s\n' "$output" | grep -q '^note: actions/example: newer MAJOR available (v2.1.0)'

# Control: without the hold entry the same pin moves, so the assertion above
# is held-list behavior and not a stub that never resolves actions/held.
rm "$work/repo/ci/tools/bump-actions.hold"
output="$(cd "$work/repo" && PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh)"
printf '%s\n' "$output" | grep -q '^ACTIONS_CHANGED=1$'
grep -q 'actions/held@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v1.2.0' \
    "$work/repo/.github/workflows/test.yml"

# One sha labelled both v1 and v1.1: each line is rewritten on its own turn. A
# prefix match would take both on the first, and the second would find nothing.
cp "$work/repo/.github/workflows/test.yml" "$work/test.yml.orig"
printf '      - uses: actions/twin@4444444444444444444444444444444444444444 # %s\n' v1 v1.1 \
    >>"$work/repo/.github/workflows/test.yml"
(cd "$work/repo" && PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh >/dev/null)
[ "$(grep -c 'actions/twin@a\{40\} # v1.2.0$' "$work/repo/.github/workflows/test.yml")" -eq 2 ]
mv "$work/test.yml.orig" "$work/repo/.github/workflows/test.yml"

# The comment scan fails after the pins were rewritten: fatal too, or the comment
# would keep the old sha beside a new pin.
sed -i 's/@a\{40\} # v1.2.0/@1111111111111111111111111111111111111111 # v1/' \
    "$work/repo/.github/workflows/test.yml"
mkdir -p "$work/badcomment"
cat >"$work/badcomment/grep" <<EOF
#!/usr/bin/env bash
case "\$1" in -rlE) echo "grep: Input/output error" >&2; exit 2 ;; esac
exec $(command -v grep) "\$@"
EOF
chmod +x "$work/badcomment/grep"
if output="$(cd "$work/repo" && PATH="$work/badcomment:$work/bin:$PATH" \
        bash ci/tools/bump-actions.sh 2>&1)"; then
    echo "FAIL: comment scan error reported success"; exit 1
fi
printf '%s\n' "$output" | grep -q '^FATAL: scanning .github/ for actions/'

# A failing pin scan is fatal; it must not read as "nothing to bump".
mkdir -p "$work/badgrep"
cat >"$work/badgrep/grep" <<'EOF'
#!/usr/bin/env bash
echo "grep: .github/x.yml: Input/output error" >&2
exit 2
EOF
chmod +x "$work/badgrep/grep"
if output="$(cd "$work/repo" && PATH="$work/badgrep:$work/bin:$PATH" \
        bash ci/tools/bump-actions.sh 2>&1)"; then
    echo "FAIL: scan error reported success"; exit 1
fi
printf '%s\n' "$output" | grep -q '^FATAL: scanning .github/ for action pins failed (rc=2)$'

# A tag that names no commit fails the bump, and a release tag with characters that
# perl would run is passed over.
printf 'steps:\n  - uses: actions/example@%s # v1\n' 1111111111111111111111111111111111111111 \
    >"$work/repo/.github/workflows/test.yml"
cp "$work/repo/.github/workflows/test.yml" "$work/one.yml"
for env in GH_TAG_OF=tree 'GH_TAGS=v1.9};system("touch\x20pwned");#'; do
    if output="$(cd "$work/repo" && env "$env" PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh)"; then
        echo "FAIL: $env reported success"; exit 1
    fi
    cmp "$work/one.yml" "$work/repo/.github/workflows/test.yml"
    [ ! -e "$work/repo/pwned" ]
done

# 1.2.0 is the higher one: not v1.1.9, a newer backport, nor its own candidate, and
# the "v" does not count.
(cd "$work/repo" && GH_TAGS="v1.1.9 1.2.0 v1.2.0-rc.1" PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh >/dev/null)
grep -q 'actions/example@a\{40\} # 1.2.0$' "$work/repo/.github/workflows/test.yml"

# No pins at all is a clean no-op (grep's "no match" exit 1 is not an error).
rm "$work/repo/.github/workflows/test.yml"
printf 'steps: []\n' >"$work/repo/.github/workflows/empty.yml"
output="$(cd "$work/repo" && PATH="$work/bin:$PATH" bash ci/tools/bump-actions.sh)"
printf '%s\n' "$output" | grep -q '^no sha-pinned actions found$'
printf '%s\n' "$output" | grep -q '^ACTIONS_CHANGED=0$'

echo "test-bump-actions: pass"
