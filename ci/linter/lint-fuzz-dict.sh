#!/usr/bin/env bash
# Gate the generated libFuzzer dictionary against production scan tokens.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

mapfile -t FILES < <(lint_files '^(src/sentinel_scan\.c|ci/fuzz/(fuzz\.dict|generate-dictionary\.py))$' "$@")
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-fuzz-dict: no dictionary inputs to check"; exit 0; }

need python3 "apt-get install python3"
ci/fuzz/generate-dictionary.py --check
