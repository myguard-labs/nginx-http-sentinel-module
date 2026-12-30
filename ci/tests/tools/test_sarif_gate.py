#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""sarif-gate.py: a finding is red, and so is a scan that wrote no report."""

import json
import pathlib
import subprocess
import tempfile
import unittest

TOOL = pathlib.Path(__file__).resolve().parents[3] / "ci/tools/sarif-gate.py"
CLEAN = json.dumps({"runs": [{"results": []}]})
DIRTY = json.dumps(
    {"runs": [{"results": [{"ruleId": "cpp/x", "message": {"text": "bad"}}]}]}
)


class Gate(unittest.TestCase):
    def verdict(self, *reports):
        with tempfile.TemporaryDirectory() as tmp:
            for i, text in enumerate(reports):
                pathlib.Path(tmp, f"{i}.sarif").write_text(text, encoding="utf-8")
            done = subprocess.run([TOOL, tmp], capture_output=True, check=False)
            return done.returncode

    def test_verdicts(self):
        self.assertEqual(self.verdict(CLEAN), 0)
        self.assertEqual(self.verdict(DIRTY), 1)
        self.assertEqual(self.verdict(CLEAN, DIRTY), 1)

    def test_no_usable_report(self):
        self.assertEqual(self.verdict(), 2)
        never_began = (
            '{"runs": []}',
            '{"runs": [{"results": null}]}',
            '{"runs": [{}]}',
            '{"runs": [{"results": {}}]}',
            '{"runs": [{"results": ""}]}',
        )
        for text in ("", "not json", "[]", "{}", *never_began):
            self.assertEqual(self.verdict(text), 2, text)


if __name__ == "__main__":
    unittest.main()
