#!/usr/bin/env python3
"""Gate new nginx C lines over 80 columns against an exact legacy baseline.

Usage:
  ci/linter/nginx_width_policy.py
  ci/linter/nginx_width_policy.py --write-baseline

The baseline records a multiset of (path, SHA-256 of exact line) entries. This
does not disable the rule: any new text, file, or extra duplicate is a finding.
Write mode updates only ci/linter/nginx-width-baseline.tsv, with no network or
privilege side effects. Remove entries as legacy lines are reformatted.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASELINE = pathlib.Path(__file__).with_name("nginx-width-baseline.tsv")


def source_files() -> list[pathlib.Path]:
    result = subprocess.run(
        ["git", "ls-files", "src/*.c", "src/*.h"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return [ROOT / line for line in result.stdout.splitlines() if line]


def key(path: pathlib.Path, line: str) -> tuple[str, str]:
    relative = path.relative_to(ROOT).as_posix()
    digest = hashlib.sha256(line.encode()).hexdigest()
    return relative, digest


def findings() -> tuple[
    collections.Counter[tuple[str, str]], dict[tuple[str, str], list[int]]
]:
    counts: collections.Counter[tuple[str, str]] = collections.Counter()
    locations: dict[tuple[str, str], list[int]] = collections.defaultdict(list)
    for path in source_files():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if len(line) > 80 and "NOLINT-nginx" not in line:
                item = key(path, line)
                counts[item] += 1
                locations[item].append(number)
    return counts, locations


def load_baseline() -> collections.Counter[tuple[str, str]]:
    allowed: collections.Counter[tuple[str, str]] = collections.Counter()
    if not BASELINE.exists():
        return allowed
    for raw in BASELINE.read_text(encoding="utf-8").splitlines():
        count, path, digest = raw.split("\t")
        allowed[(path, digest)] = int(count)
    return allowed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-baseline", action="store_true")
    args = parser.parse_args()
    current, locations = findings()
    if args.write_baseline:
        rows = [
            f"{count}\t{path}\t{digest}"
            for (path, digest), count in sorted(current.items())
        ]
        BASELINE.write_text("\n".join(rows) + "\n", encoding="utf-8")
        return 0

    allowed = load_baseline()
    failed = False
    for item, count in sorted((current - allowed).items()):
        path, _digest = item
        for number in locations[item][-count:]:
            print(f"  {path}:{number}: width: new line exceeds 80 columns")
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
