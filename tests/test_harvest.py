#!/usr/bin/env python3
"""Regression tests for harvest.py summary logging (issue #2).

Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "..", "scripts"))

import harvest  # noqa: E402


class FormatHarvestDoneTest(unittest.TestCase):
    def test_summary_line_formats_without_type_error(self):
        stats = {"candidates": 42, "alive": 10, "ip_pass": 8,
                 "admitted": 7, "pool": 6, "pinned": "203.0.113.7"}
        self.assertEqual(
            harvest.format_harvest_done("JP", stats),
            "harvest done[JP]: candidates=42 alive=10 ip_pass=8 "
            "admitted=7 pool=6 pinned=203.0.113.7")

    def test_country_does_not_mutate_stats(self):
        stats = {"candidates": 1, "alive": 1, "ip_pass": 1,
                 "admitted": 1, "pool": 1, "pinned": "198.51.100.2"}
        harvest.format_harvest_done("KR", stats)
        self.assertNotIn("cc", stats)


if __name__ == "__main__":
    unittest.main()
