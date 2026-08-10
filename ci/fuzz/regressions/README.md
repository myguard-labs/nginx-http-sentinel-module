# Fuzz regressions

Place each minimized crash under a directory named for its target, for example
`ci/fuzz/regressions/fuzz_botua/<sha256>`. The PR fuzz lane replays every file
here before spending time on fresh mutation, so a returning crash fails in
seconds. No historical Sentinel crashes were available at adoption time.

Do not place ordinary seeds here; those belong in `ci/fuzz/corpus/<target>/`.
