# Fuzz regressions

Put the minimized input of every crash here, directly in this directory, named for
the bug: `ci/fuzz/regressions/<target>-<bug>`. A subdirectory is refused.

`ci/fuzz/run.sh` replays every file here on every target, on each pull request that
changes the source, so a returning crash fails in seconds. By hand:

    bash ci/tools/ci-build.sh nginx "" module
    bash ci/fuzz/build.sh
    ci/fuzz/run.sh

Do not place ordinary seeds here; those belong in `ci/fuzz/corpus/<target>/`.
