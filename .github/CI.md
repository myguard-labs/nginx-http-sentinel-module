# CI

Two workflows start on their own, plus the weekly version bump. Everything else is
a `workflow_call` file that both of them use, so no job exists twice.

- **`ci.yml`, on a pull request:** quick checks of what the change touches, on nginx
  mainline. A documentation change runs only the linters.
- **`ci-deep.yml`, monthly and by hand:** everything slow, on every supported
  server. Run it on a branch before a release or a risky merge:
  `gh workflow run ci-deep.yml --ref BRANCH`, with `-f part=fuzz` for one part.

| Workflow | Pull request | CI Deep |
|---|---|---|
| `lint.yml` | always: the `ci/linter/` checks and the tests of the CI tooling | |
| `build-test.yml` | nginx mainline: build, the module loads, bad config is refused, strict `-Werror` compile, unit tests, Test::Nginx, runtime suite (scoring, tarpit, CrowdSec feed, Redis, reload under load) | also nginx stable and Angie |
| `security-scanners.yml` | cppcheck, flawfinder (4 and up), clang-tidy, semgrep (WARNING and up); all block | the same, with newer rules |
| `asan.yml` | source changes: the runtime suite under ASan and UBSan | and a 600s request storm |
| `fuzzing.yml` | source changes: replay past crashes and the corpus, seconds | and an hour per target |
| `valgrind.yml` | | 600s request storms under Memcheck and Helgrind |
| `codeql.yml` | | CodeQL, the module's own sources only; a finding blocks |
| in `ci-deep.yml` | | coverage report, never a gate |
| `bump.yml` | | weekly instead: opens a pull request with newer pins |

`ci/tools/ci-changes.sh` decides what a change touches; a path it does not know runs
everything. Require only the check `gate` in branch protection: it is red when a
selected job did not pass or did not run, and its name stays when jobs change.

A fuzz crash and the scanner reports are uploaded as artifacts. A failed monthly CI
Deep also sends one Discord message.

Build caches are separated by toolchain mode (`debug`, `asan`, `module`,
`coverage`) so incompatible objects cannot mix.
