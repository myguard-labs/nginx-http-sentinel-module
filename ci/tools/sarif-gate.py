#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Fail when a scan left findings, or left no report at all.

    ci/tools/sarif-gate.py DIR

Reads every DIR/*.sarif. Uploading a report to code scanning does not turn a run
red, so codeql.yml calls this as well.

Exit: 0 no findings, 1 findings, 2 no report or an unusable one.
"""

import json
import pathlib
import sys


def results(report):
    """All results in one parsed SARIF report.

    `results: null` or no `results` means that the analysis never began; a clean
    scan has an empty list.
    """
    if not report["runs"]:
        raise ValueError("no runs")
    if not all(isinstance(run["results"], list) for run in report["runs"]):
        raise TypeError("results is not a list")
    return [r for run in report["runs"] for r in run["results"]]


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    files = sorted(pathlib.Path(argv[0]).glob("*.sarif"))
    if not files:
        print(f"::error::no SARIF in {argv[0]}, the analysis did not finish")
        return 2
    total = 0
    for path in files:
        try:
            found = results(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"::error::{path}: not a SARIF report: {exc!r}")
            return 2
        for r in found:
            print(f"::error::{r.get('ruleId')}: {r.get('message', {}).get('text')}")
        total += len(found)
    print(f"sarif-gate: {total} finding(s) in {len(files)} report(s)")
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
