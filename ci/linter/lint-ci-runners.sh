#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-runners.sh -- every job runs on a GitHub-hosted runner or on the
# pool in the POOL variable, and nothing uses `pull_request_target`.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `runners`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-runners selects it, like every other checker here.
#
# The pool is persistent and shared with the Debian package builds, so
# `pull_request_target` would run a stranger's code there with our secrets. An
# inlined label set is refused because a typo in one is a job that never starts,
# and actionlint checks labels only for a literal `runs-on`.
#
# Usage: ci/linter/lint-ci-runners.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the approved runner selector is APPROVED_SELECTOR in workflow_policy.py.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

FILES=()
lint_files_into FILES '^\.github/workflows/.*\.ya?ml$' "$@"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-runners: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# The check is whole-tree by nature -- a runner policy is a property of the SET
# of workflows, not of one file -- so the file list above is only used to decide
# whether this checker is RELEVANT to the change, never to narrow what it reads.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" runners
