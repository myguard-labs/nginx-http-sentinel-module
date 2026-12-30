#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/bump-actions.sh -- move every `uses: owner/repo@<sha> # <tag>` pin in
# .github/ to the newest release of the tag's MAJOR line, rewriting both the sha
# and the trailing tag comment.
#
#   ci/tools/bump-actions.sh [--dry-run]
#
# WHY A SHA AND A COMMENT, AND WHY BOTH MUST MOVE TOGETHER
#
# A tag is mutable: whoever owns the action can repoint v5 at any commit, so a
# tag-pinned workflow runs whatever they push. The 40-char sha is the actual
# supply-chain control. But a bare sha is unreadable, so the convention is
# `@<sha> # v5` -- and that makes the comment a second copy of the truth. If a
# bump moves one and not the other, the file says v5 while running v4's code,
# and every later reader (including this script) trusts the lie. So the two are
# always rewritten as a unit, or not at all.
#
# MAJOR-LINE ONLY, ON PURPOSE
#
# v5 -> v6 is a breaking change by semver, and an unattended PR that silently
# crosses it turns a green CI into a debugging session nobody scheduled. This
# resolves the newest release WITHIN the pinned major (v5 -> newest v5.x) and
# reports a waiting major bump as a note for a human to do deliberately.
#
# HELD ACTIONS
#
# ci/tools/bump-actions.hold lists actions whose exact sha is pinned somewhere
# this script cannot edit (the Actions allowed-actions policy). They are skipped
# and reported as `note: held ...`; see that file for the format.
#
# Requires: gh (authenticated), git. Network: api.github.com.

set -euo pipefail

DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

cd "$(dirname "$0")/../.."

command -v gh >/dev/null || { echo "FATAL: gh not on PATH" >&2; exit 1; }

CHANGED=0
NOTES=()
# Distinguishes "checked, nothing newer" from "could not check". Without this
# the two look identical in the log, and an expired token turns the weekly bump
# into a no-op that reports success every week -- the pins rot in place while
# the job stays green. Any failure to resolve a pin is fatal at the end.
FAILED=0

# One cache entry per repo@major: the same action is pinned in several
# workflows and each lookup is a rate-limited API call. A repo can have two
# major lines in use at once, which must resolve independently.
declare -A RESOLVED_SHA RESOLVED_TAG

declare -A HELD
HOLD_FILE="ci/tools/bump-actions.hold"
if [ -f "$HOLD_FILE" ]; then
    # `|| [ -n ... ]`: read fails on a last line with no newline but still
    # fills the variables; without it that entry would silently be bumped.
    while read -r held_repo held_reason || [ -n "${held_repo:-}" ]; do
        case "$held_repo" in "" | "#"*) continue ;; esac
        # GitHub ignores case in owner/repo, so the lookup has to as well.
        HELD[${held_repo,,}]="${held_reason:-no reason given}"
    done < "$HOLD_FILE"
fi

# Collect every distinct owner/repo@sha # tag triple across .github/.
# `uses:` values may carry a subpath (github/codeql-action/init), which is NOT
# part of the repo for API purposes -- strip it to the first two segments.
# Captured, not read through `< <(...)`: process substitution drops the
# producer's exit status, so an unreadable .github/ file would leave a
# truncated list that bumps only the pins grep reached. grep exits 1 for "no
# match" (handled below) and 2 for an error (fatal).
scan_rc=0
pins_raw="$(grep -rhoE 'uses: [^ ]+@[0-9a-f]{40} # [^ ]+' .github/ \
    | sed -E 's/^uses: //' | sort -u)" || scan_rc=$?
if [ "$scan_rc" -gt 1 ]; then
    echo "FATAL: scanning .github/ for action pins failed (rc=$scan_rc)" >&2
    exit 1
fi
PINS=()
[ -z "$pins_raw" ] || mapfile -t PINS <<<"$pins_raw"

if [ "${#PINS[@]}" -eq 0 ]; then
    echo "no sha-pinned actions found"
    echo "ACTIONS_CHANGED=0"
    exit 0
fi

for pin in "${PINS[@]}"; do
    ref="${pin%% # *}"          # owner/repo[/sub]@sha
    tag="${pin##* # }"          # v5
    path="${ref%@*}"            # owner/repo[/sub]
    sha="${ref##*@}"
    repo="$(printf '%s' "$path" | cut -d/ -f1,2)"

    major="$(printf '%s' "$tag" | sed -E 's/^v?([0-9]+).*/\1/')"
    if ! printf '%s' "$major" | grep -qE '^[0-9]+$'; then
        NOTES+=("skip $path: tag '$tag' has no numeric major")
        continue
    fi

    if [ -n "${HELD[${repo,,}]:-}" ]; then
        NOTES+=("held $path at ${sha:0:12} ($tag): ${HELD[${repo,,}]}")
        continue
    fi

    key="${repo}@${major}"

    if [ -z "${RESOLVED_SHA[$key]:-}" ]; then
        # Releases, newest first. --exclude-pre-releases keeps an -rc out of a
        # production pin. A release whose tag is not vN.* is not on this line.
        newest_in_major=""
        # "Newest first" is by date, and a backport to an old line is often the
        # latest release there is, so a higher major is found by number.
        newest_major=""
        top="$major"
        while read -r t; do
            # Numbers only: the tag goes into a perl expression below, and `sort -V`
            # puts a -rc after its release.
            [[ "$t" =~ ^v?([0-9]+)(\.[0-9]+)*$ ]] || continue
            if [ "$((10#${BASH_REMATCH[1]}))" -gt "$((10#$top))" ]; then
                top="${BASH_REMATCH[1]}"
                newest_major="$t"
            elif [ "${BASH_REMATCH[1]}" = "$major" ]; then
                # By number here too: a backport to v4.2 must not replace v4.3.
                : "${newest_in_major:=$t}"
                newest_in_major="$(printf '%s %s\n' "${newest_in_major#v}" "$newest_in_major" "${t#v}" "$t" |
                    sort -V | tail -n 1 | cut -d' ' -f2)"
            fi
        done < <(gh release list --repo "$repo" --limit 200 \
                    --exclude-pre-releases --json tagName -q '.[].tagName' 2>/dev/null || true)

        if [ -z "$newest_in_major" ]; then
            NOTES+=("FAILED $repo: no release resolved on the v${major} line (auth? rate limit? renamed repo?)")
            FAILED=1
            RESOLVED_SHA[$key]="-"; RESOLVED_TAG[$key]="-"
            continue
        fi

        # Resolve the tag to a COMMIT sha. A tag object's own sha is not the
        # commit; ^{} dereferences an annotated tag, which most actions use.
        # Getting this wrong pins a sha the runner cannot check out.
        # Sha and type come from one answer, so a tag cannot pass for a commit.
        object="$(gh api "repos/$repo/git/ref/tags/$newest_in_major" \
                    -q '.object | .type + " " + .sha' 2>/dev/null || true)"
        if [ "${object%% *}" = tag ]; then
            object="$(gh api "repos/$repo/git/tags/${object#* }" \
                        -q '.object | .type + " " + .sha' 2>/dev/null || true)"
        fi
        new_sha=
        [ "${object%% *}" != commit ] || new_sha="${object#* }"
        if ! printf '%s' "$new_sha" | grep -qE '^[0-9a-f]{40}$'; then
            NOTES+=("FAILED $repo: could not resolve $newest_in_major to a commit sha")
            FAILED=1
            RESOLVED_SHA[$key]="-"; RESOLVED_TAG[$key]="-"
            continue
        fi

        RESOLVED_SHA[$key]="$new_sha"
        RESOLVED_TAG[$key]="$newest_in_major"

        if [ -n "$newest_major" ]; then
            NOTES+=("$repo: newer MAJOR available ($newest_major) -- bump by hand, it may break")
        fi
    fi

    new_sha="${RESOLVED_SHA[$key]}"
    new_tag="${RESOLVED_TAG[$key]}"
    [ "$new_sha" = "-" ] && continue
    [ "$new_sha" = "$sha" ] && continue

    echo "bump $path: ${sha:0:12} ($tag) -> ${new_sha:0:12} ($new_tag)"
    CHANGED=1
    [ "$DRY_RUN" = 1 ] && continue

    # Rewrite sha AND comment as one unit. Anchored on the exact old sha so a
    # second action pinned to a different sha in the same file is untouched, and on
    # the whole tag, so "# v5" leaves a "# v5.1" line for its own turn.
    # The pin was read from these files a moment ago, so no match is as wrong as
    # a read error: both would announce a bump that was never written.
    if ! files="$(grep -rlF -- "$path@$sha" .github/)"; then
        echo "FATAL: cannot find $path@$sha to rewrite" >&2
        exit 1
    fi
    while IFS= read -r f; do
        perl -pi -e "s{\Q$path\E\@\Q$sha\E # \Q$tag\E(?!\S)}{$path\@$new_sha # $new_tag}g" "$f"
    done <<<"$files"
done

# The header comments in several workflows repeat the pin as documentation
# ("actions/checkout@v5 -> <sha>"). Those are the same second-copy hazard as the
# trailing tag comment, so keep them in step.
if [ "$DRY_RUN" = 0 ] && [ "$CHANGED" = 1 ]; then
    for key in "${!RESOLVED_SHA[@]}"; do
        s="${RESOLVED_SHA[$key]}"; t="${RESOLVED_TAG[$key]}"
        repo="${key%@*}"
        key_major="${key##*@}"
        [ "$s" = "-" ] && continue
        # The comment spells the action the way `uses:` does -- owner/repo, and
        # for codeql-action a subpath too ("github/codeql-action/init@v4 -> ...").
        # Matching on the bare repo name silently updates nothing.
        #
        # The tag pattern must accept a FULL tag, not a bare major. The
        # replacement writes the resolved tag (v4.37.4), so a `@v?[0-9]+`
        # selector matches the file once and never again: the next bump moves
        # the `uses:` line (anchored on the sha) while the comment stays frozen
        # at the previous week's tag and sha. Verified by running two bumps
        # against a copy -- second pass selected zero files.
        #
        # Most actions have no such comment: grep's exit 1 is normal, 2 is not.
        scan_rc=0
        files="$(grep -rlE "# ${repo}(/[A-Za-z0-9._-]+)?@v?${key_major}(\.[0-9A-Za-z._-]+)? +-> +[0-9a-f]{40}" .github/)" || scan_rc=$?
        if [ "$scan_rc" -gt 1 ]; then
            echo "FATAL: scanning .github/ for $repo comments failed (rc=$scan_rc)" >&2
            exit 1
        fi
        [ -n "$files" ] || continue
        while IFS= read -r f; do
            perl -pi -e "s{(# \Q$repo\E(?:/[A-Za-z0-9._-]+)?\@)v?\Q$key_major\E(\.[0-9A-Za-z._-]+)?( +-> +)[0-9a-f]{40}}{\${1}$t\${3}$s}g" "$f"
        done <<<"$files"
    done
fi

for n in "${NOTES[@]:-}"; do [ -n "$n" ] && echo "note: $n"; done

if [ "$FAILED" = 1 ]; then
    echo "FATAL: at least one action pin could not be checked -- refusing to" >&2
    echo "  report success. An unreachable API and an up-to-date pin must not" >&2
    echo "  look the same, or the weekly bump rots silently. Check gh auth." >&2
    echo "ACTIONS_CHANGED=$CHANGED"
    exit 1
fi

[ "$CHANGED" = 0 ] && echo "actions: every pin already newest on its major line"
echo "ACTIONS_CHANGED=$CHANGED"
