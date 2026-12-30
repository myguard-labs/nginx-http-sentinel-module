#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/bump-tools.sh -- move the pinned PyPI linter versions to their newest
# release, in EVERY file that names them.
#
#   ci/tools/bump-tools.sh [--dry-run]
#
# WHY THIS IS NOT A ONE-LINE sed
#
# The semgrep pin appears in three files that must agree: the CI gate
# (.github/workflows/security-scanners.yml), the local installer
# (ci/linter/install-linters.sh) and the error message that tells you how to
# install it (ci/linter/lint-c.sh). They are pinned to the same version ON
# PURPOSE -- the whole point of the pin is that local lint predicts remote CI.
# Bumping one and missing another does not fail loudly; it just means local and
# CI quietly disagree about what "clean" means, which is the exact failure the
# pin exists to prevent. So this rewrites every occurrence repo-wide and
# asserts afterwards that one version is left.
#
# zizmor is here too: its rule set grows with every release, so an unpinned copy
# reddens whichever PR happens to run next. Pinned and bumped weekly, a new rule
# lands on the bump PR, which is the place to triage it.
#
# Deliberately NOT bumped here:
#   codespell -- unpinned by design: the dictionary is the point, and a new
#                entry going red is one typo to fix. Pinning it is a policy
#                change, not a bump.
#
# Requires: curl, python3. Network: pypi.org.

set -euo pipefail

DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

cd "$(dirname "$0")/../.."

CHANGED=0
# See bump-actions.sh: "could not check" must never be reported as "up to
# date", or an outage/rename leaves the pins rotting behind a green job.
FAILED=0

# Package name -> the files allowed to carry its pin. Listing them rather than
# globbing keeps a stray match in a .md or a lockfile from being rewritten.
TOOLS=(
    "semgrep:.github/workflows/security-scanners.yml ci/linter/install-linters.sh ci/linter/lint-c.sh"
    "ruff:ci/linter/install-linters.sh"
    "zizmor:ci/linter/install-linters.sh"
)

newest_on_pypi() {
    # /json returns every release; info.version is the newest NON-prerelease,
    # which is what a CI pin wants. Fail loudly rather than emit an empty
    # string that a later sed would happily write into the file.
    local pkg="$1" body
    body="$(curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 60 \
              "https://pypi.org/pypi/${pkg}/json")" || return 1
    printf '%s' "$body" | python3 -c '
import json,sys
v = json.load(sys.stdin)["info"]["version"]
if not v:
    sys.exit(1)
print(v)
'
}

for entry in "${TOOLS[@]}"; do
    pkg="${entry%%:*}"
    files="${entry#*:}"

    # Read the pin from EVERY listed file before the "already newest" shortcut
    # below. Taking it from the first file alone let a second file lag behind
    # for as long as the first was current. A listed file that is missing or
    # carries no pin is an error too: it was renamed, or this list is wrong.
    pins=""
    for f in $files; do
        if ! p="$(grep -hoE "${pkg}==[0-9]+(\.[0-9]+)*" "$f")"; then
            echo "FAILED ${pkg}: no ${pkg}== pin readable in ${f}" >&2
            FAILED=1
            continue 2
        fi
        pins+="$p"$'\n'
    done
    cur="$(printf '%s' "$pins" | sort -u)"
    if [ "$(printf '%s\n' "$cur" | wc -l)" -ne 1 ]; then
        echo "FAILED ${pkg}: pins disagree before any bump: ${cur//$'\n'/ }" >&2
        echo "  in: ${files}" >&2
        FAILED=1
        continue
    fi
    cur="${cur#*==}"

    if ! new="$(newest_on_pypi "$pkg")"; then
        echo "FAILED ${pkg}: could not reach pypi.org, ${cur} left alone" >&2
        FAILED=1
        continue
    fi

    if [ "$new" = "$cur" ]; then
        echo "${pkg}: already newest (${cur})"
    else
        echo "bump ${pkg}: ${cur} -> ${new}"
        CHANGED=1
        [ "$DRY_RUN" = 1 ] && continue

        for f in $files; do
            perl -pi -e "s{\Q${pkg}==${cur}\E}{${pkg}==${new}}g" "$f"
        done
    fi

    # The sync IS the feature -- assert it rather than assume the loop above
    # covered every copy. A pin that reappears somewhere unlisted must fail the
    # bump, not ship a split-brain version. Checked on an unchanged pin too: a copy
    # added since the last bump may already lag.
    #
    # ci/tools/bump-{tools,actions,versions}.sh are excluded because they are
    # ABOUT pins: any version literal in them is prose in a comment, not a pin
    # to keep in step. Without this the check matched its own documentation and
    # aborted the first real bump halfway through the rewrite -- and --dry-run
    # never reproduced it, because the assertion does not run on a dry-run bump.
    # ci/vendor is somebody else's repository and ci/tests holds fixture pins; they
    # are dropped by path below, since --exclude-dir would match the name anywhere.
    #
    # grep exits 1 for "no match" and 2 for "could not read"; the second must not
    # pass for "nothing stray".
    scan_rc=0
    found="$(grep -roE "${pkg}==[0-9]+(\.[0-9]+)*" \
                --include='*.yml' --include='*.yaml' --include='*.sh' \
                --exclude='bump-tools.sh' --exclude='bump-actions.sh' \
                --exclude='bump-versions.sh' \
                .github ci)" || scan_rc=$?
    if [ "$scan_rc" -gt 1 ]; then
        echo "FATAL: ${pkg}: scan for stray pins failed (rc=$scan_rc)" >&2
        exit 1
    fi
    stray="$(printf '%s\n' "$found" | sed -E '\#^ci/(vendor|tests)/#d; s/^[^:]*://' | sort -u | grep -vxF -e "${pkg}==${new}" -e '' || true)"
    if [ -n "$stray" ]; then
        echo "FATAL: ${pkg} pins disagree after bump:" >&2
        printf '  %s\n' "$stray" >&2
        echo "  add the file holding it to TOOLS[] in $0" >&2
        exit 1
    fi
done

if [ "$FAILED" = 1 ]; then
    echo "FATAL: at least one tool pin could not be checked -- refusing to" >&2
    echo "  report success (see bump-actions.sh for why)." >&2
    echo "TOOLS_CHANGED=$CHANGED"
    exit 1
fi

[ "$CHANGED" = 0 ] && echo "tools: every pin already newest"
echo "TOOLS_CHANGED=$CHANGED"
