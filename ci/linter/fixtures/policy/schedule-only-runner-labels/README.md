# fixture: schedule-only-runner-labels

Encodes the bypass: **a drifted runner selector in a workflow that no pull
request can reach was checked by nothing at all.**

`check_runners` used to `continue` past any workflow whose triggers did not
include `pull_request` or `workflow_call`, because the fork-trust question only
applies to a job a fork can cause to run. That skipped the exact-string
membership test with it, and that membership test is the only thing in this
toolchain that reads the pool labels.

actionlint does not cover the gap. It validates runner labels for a LITERAL
`runs-on` only; every selector in this repo is a `fromJSON(...)` expression,
which it walks past without a word. A quiet linter and a clean linter print the
same thing.

The failure mode is why it is worth a gate: a selector naming a pool this repo
does not own is not a lint error and not a dispatch error. It is a queued job
that never picks up a runner, on a weekly schedule nobody is watching.

`nightly.yml` here is that shape — schedule-only, with the pool inlined into
`runs-on` instead of read from `vars.POOL`. Expected: `runners` exit 1.

The pool label itself lives in the `POOL` variable, which no linter here can see.
What can still go wrong in the tree is a selector that drifted from the approved
form: an inlined label set, a resurrected fork ternary, a hand-edited fallback.

The GREEN half of this control is the sibling fixture
`schedule-only-runner-labels-ok` — the same file using the approved selector,
which must stay silent. Without it, a red here could be "non-PR-reachable
workflows are now always flagged" rather than "the drift is caught".
