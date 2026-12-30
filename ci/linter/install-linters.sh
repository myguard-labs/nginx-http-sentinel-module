#!/usr/bin/env bash
# ci/linter/install-linters.sh -- install every linter ci/linter/ needs.
#
# Order of preference, per tool: apt-get (distro-managed, no PEP 668 fight)
# -> pipx/pip (Python tools apt does not carry) -> cpan (Perl modules apt does
# not carry) -> upstream binary (actionlint). Nothing here is a silent
# skip: a tool that fails to install prints why and the script exits non-zero,
# so a half-installed toolchain cannot masquerade as a working gate.
#
# Usage:
#   ci/linter/install-linters.sh            install what is missing
#   ci/linter/install-linters.sh --check    report only, install nothing
#   ci/linter/install-linters.sh --force    reinstall even if present
#
# Needs sudo for the apt-get and cpan steps; the pipx step installs into
# ~/.local/bin (make sure it is on PATH).
#
# Side effects: apt-get install, pipx install, cpanm install, and one curl of
# the actionlint release tarball into /usr/local/bin.
#
# Extend: add a line to the APT/PIPX/CPAN lists. Anything needing a bespoke
# install gets its own function at the bottom, next to install_actionlint.

set -uo pipefail

CHECK=0 FORCE=0
case "${1:-}" in
    --check) CHECK=1 ;;
    --force) FORCE=1 ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    "") ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
esac

SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

# tool<TAB>apt package -- checked with command -v <tool>
APT_TOOLS=(
    "shellcheck:shellcheck"      # sh/bash
    "cppcheck:cppcheck"          # C
    "flawfinder:flawfinder"      # C, risky-API scan
    "yamllint:yamllint"          # YAML
    "clang-tidy:clang-tidy"      # C, CI-only (needs a configured nginx tree)
    "bear:bear"                  # records the build's real compiler argv into
                                 # compile_commands.json, so clang-tidy parses
                                 # the same TU that ships instead of a
                                 # hand-kept -I list that drifts from configure
    "perlcritic:libperl-critic-perl"  # Perl test suite
    "perl:perl"
)
# Python IMPORTS, not executables, so `command -v` cannot see them and they
# need their own list -- checked with `python3 -c "import <mod>"`.
#
# PyYAML is a hard requirement of ci/linter/workflow_policy.py, which refuses
# to run without it rather than falling back to a regex scan. Every policy
# check it makes was bypassable by valid YAML while it parsed workflows by
# regex, so "degrade quietly to the old behaviour" is the one option that is
# worse than failing the job.
PY_MODULES=(
    "yaml:python3-yaml"          # ci/linter/workflow_policy.py
)
# Not in Debian/Ubuntu at the versions this repo targets -> Python packaging.
# pipx, not pip: PEP 668 marks the system interpreter externally-managed, so a
# bare `pip3 install` fails on Debian 12+ and `--break-system-packages` is a
# worse answer than an isolated venv per tool.
PIPX_TOOLS=(
    "ruff:ruff==0.16.1"                # Python lint + format check, pinned:
                                      # an unpinned ruff changes findings under
                                      # you and local stops matching CI, same
                                      # reasoning as the semgrep pin below.
    "zizmor:zizmor==1.33.1"            # GitHub Actions security audit, pinned.
                                      # Unpinned, a release that added one rule
                                      # turned every open PR red on lines nobody
                                      # had touched. bump-tools.sh moves the pin
                                      # weekly, so new rules still arrive, on a
                                      # PR of their own where they get triaged.
    "semgrep:semgrep==1.169.0"        # C, pinned to the CI version on purpose:
                                      # an unpinned semgrep changes findings
                                      # under you and local stops matching CI.
    "codespell:codespell"             # ci/linter/lint-spelling.sh. Unpinned: the
                                      # dictionary is the point, and a new entry
                                      # going red is one typo to fix, not drift.
    "pre-commit:pre-commit"           # .githooks/pre-commit runs the
                                      # .pre-commit-config.yaml hooks too, and
                                      # treats its absence as exit 2 rather than
                                      # skipping the secret and C SAST gates.
)
# apt has no libtest-nginx-perl on every target release; cpan always does.
#
# "Test::Nginx" IS the openresty test suite -- there is no separately-named
# openresty distribution to look for. The CPAN dist is AGENT/Test-Nginx-*.tar.gz
# (AGENT = agentzh / Yichun Zhang, openresty's author); confirm with
# `cpanm --info Test::Nginx`. The giveaway in an installed tree is the
# Test::Nginx::Socket::Lua* modules, which only that dist ships.
CPAN_MODULES=(
    "Test::Nginx::Socket"        # the ci/t/*.t suite; also makes `perl -c` work
    "Perl::Critic"               # fallback if libperl-critic-perl was missing
)

have() { command -v "$1" >/dev/null 2>&1; }
step() { printf '\n== %s\n' "$*"; }
rc=0

report() {
    local path
    if path=$(command -v "$1" 2>/dev/null); then
        printf '%-14s %s\n' "$1" "$path"
    else
        printf '%-14s MISSING\n' "$1"
        rc=1
    fi
}

have_mod() { python3 -c "import $1" >/dev/null 2>&1; }

if [ "$CHECK" -eq 1 ]; then
    step "linter status"
    for e in "${APT_TOOLS[@]}" "${PIPX_TOOLS[@]}"; do report "${e%%:*}"; done
    report actionlint
    for e in "${PY_MODULES[@]}"; do
        mod="${e%%:*}"
        if have_mod "$mod"; then
            printf '%-14s ok (python module)\n' "$mod"
        else
            printf '%-14s MISSING (apt: %s)\n' "$mod" "${e##*:}"
            rc=1
        fi
    done
    perl -MTest::Nginx::Socket -e1 2>/dev/null \
        && printf '%-14s ok\n' 'Test::Nginx' \
        || { printf '%-14s MISSING\n' 'Test::Nginx'; rc=1; }
    exit "$rc"
fi

step "apt-get"
NEED=()
for e in "${APT_TOOLS[@]}"; do
    tool="${e%%:*}"; pkg="${e##*:}"
    if [ "$FORCE" -eq 1 ] || ! have "$tool"; then NEED+=("$pkg"); fi
done
for e in "${PY_MODULES[@]}"; do
    mod="${e%%:*}"; pkg="${e##*:}"
    if [ "$FORCE" -eq 1 ] || ! have_mod "$mod"; then NEED+=("$pkg"); fi
done
if [ "${#NEED[@]}" -gt 0 ]; then
    echo "installing: ${NEED[*]}"
    $SUDO apt-get update -qq || rc=1
    $SUDO apt-get install -y --no-install-recommends "${NEED[@]}" || rc=1
else
    echo "nothing to do"
fi

step "pipx"
# pipx installs into ~/.local/bin, which a fresh account may not have on PATH yet.
# Last, not first: an older copy that shadows the pin must still be noticed below.
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "note: add $HOME/.local/bin to PATH; the linters are installed there"
       PATH="$PATH:$HOME/.local/bin" ;;
esac
have pipx || $SUDO apt-get install -y --no-install-recommends pipx || rc=1
# A pinned spec (tool==version) must end up at THAT version, so presence of the
# binary is not enough to skip the install: `have semgrep` is true for any
# version, including the one the pin was just bumped away from. Compare the
# installed version against the pin and reinstall when it differs.
#
# --force is required on the reinstall path. A bare `pipx install` against an
# existing venv prints "already seems to be installed", keeps the old version
# and exits 0 -- so the previous `pipx install || pipx install --force` fallback
# could never fire, and the pin silently never moved.
for e in "${PIPX_TOOLS[@]}"; do
    tool="${e%%:*}"; spec="${e#*:}"
    want="" ; case "$spec" in *==*) want="${spec##*==}" ;; esac
    need=0
    if [ "$FORCE" -eq 1 ] || ! have "$tool"; then
        need=1
    elif [ -n "$want" ]; then
        # Unpinned tools (codespell) have no target version to compare against and
        # are intentionally left at whatever is installed.
        got="$("$tool" --version 2>/dev/null | head -1)"
        # --version output varies (bare "1.2.3" vs "tool 1.2.3"); match the
        # version as a whole word rather than assuming a format.
        case " $got " in *" $want "*) ;; *) need=1 ;; esac
    fi
    if [ "$need" -eq 1 ]; then
        echo "installing: $spec"
        pipx install --force "$spec" || rc=1
        # An older copy earlier on PATH would still be the one the linters run.
        hash -r
        if [ -n "$want" ]; then
            got="$("$tool" --version 2>/dev/null | head -1)"
            case " $got " in
                *" $want "*) ;;
                *) echo "$tool: want $want, but PATH finds '${got:-nothing}' at $(command -v "$tool" || echo '-')" >&2
                   rc=1 ;;
            esac
        fi
    fi
done

step "cpan"
have cpanm || $SUDO apt-get install -y --no-install-recommends cpanminus || rc=1
for m in "${CPAN_MODULES[@]}"; do
    if [ "$FORCE" -eq 1 ] || ! perl -M"$m" -e1 2>/dev/null; then
        echo "installing: $m"
        # --notest: Test::Nginx's own suite wants a live nginx binary and a
        # free port, which is not something an install step should demand.
        $SUDO cpanm --notest "$m" || rc=1
    fi
done

install_actionlint() {
    # No apt package on the target releases and no pip/cpan equivalent: a Go
    # binary from the upstream release. Version and digest are pinned in the
    # script.
    local tmp
    tmp="$(mktemp -d)"
    if ! "$(dirname "$0")/fetch-actionlint.sh" "$tmp" \
       || ! $SUDO install -m0755 "$tmp/actionlint" /usr/local/bin/actionlint; then
        rm -rf "${tmp:?}"
        return 1
    fi
    rm -rf "${tmp:?}"
}

step "actionlint"
if [ "$FORCE" -eq 1 ] || ! have actionlint; then
    install_actionlint || { echo "actionlint install failed" >&2; rc=1; }
else
    echo "present: $(command -v actionlint)"
fi

step "result"
if [ "$rc" -ne 0 ]; then
    echo "one or more installs FAILED -- ci/linter/ is not fully armed" >&2
    exit 1
fi
echo "all linters installed; verify with: ci/linter/install-linters.sh --check"
