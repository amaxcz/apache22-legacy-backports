#!/usr/bin/env python3
"""Focused tests for the Heaptrack allocation-count gate."""

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_heaptrack_profile.py"
SPEC = importlib.util.spec_from_file_location("check_heaptrack_profile", SCRIPT)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class HeaptrackProfileTests(unittest.TestCase):
    def check_report(self, contents):
        with tempfile.TemporaryDirectory() as temp_dir:
            report = Path(temp_dir) / "heaptrack.txt"
            report.write_text(contents, encoding="utf-8")
            return CHECKER.main(str(report))

    def test_positive_allocation_count_passes(self):
        self.assertEqual(
            self.check_report("MEMORY LEAKS\ncalls to allocation functions: 10373257 (326562/s)\n"),
            0,
        )

    def test_zero_allocation_count_fails(self):
        self.assertEqual(
            self.check_report("calls to allocation functions: 0 (0/s)\n"),
            1,
        )

    def test_missing_allocation_count_fails(self):
        self.assertEqual(self.check_report("profile has no summary\n"), 1)

    def test_comma_separated_count_is_not_accepted(self):
        self.assertEqual(
            self.check_report("calls to allocation functions: 10,000 (100/s)\n"),
            1,
        )

    def test_missing_report_fails_with_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = Path(temp_dir) / "missing.txt"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                result = CHECKER.main(str(missing))
            self.assertEqual(result, 1)
            self.assertIn(str(missing), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
