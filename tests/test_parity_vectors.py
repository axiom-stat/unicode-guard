"""Parity vector runner over tests/parity_vectors.json."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from unicode_guard import inspect, sanitize

VECTORS_PATH = Path(__file__).resolve().parent / "parity_vectors.json"


class TestParityVectors(unittest.TestCase):
    def test_all_parity_vectors_match_engine(self) -> None:
        vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(vectors), 10)

        for entry in vectors:
            text = entry["input"]
            for policy, expected in entry["policies"].items():
                with self.subTest(vector=entry["id"], policy=policy):
                    res = sanitize(text, policy=policy)
                    report = inspect(text, policy=policy)

                    self.assertEqual(res.sanitized, expected["sanitized"])
                    self.assertEqual(res.changed, expected["changed"])
                    self.assertEqual(list(res.decoded_tags), expected["decoded_tags"])
                    self.assertEqual(res.risk_score, expected["risk_score"])
                    self.assertEqual(res.stats, expected["stats"])

                    actual_findings = [f.to_dict() for f in res.findings]
                    self.assertEqual(actual_findings, expected["findings"])

                    self.assertEqual(report.risk_score, expected["risk_score"])
                    self.assertEqual(list(report.decoded_tags), expected["decoded_tags"])
                    self.assertEqual(
                        [f.to_dict() for f in report.findings], expected["findings"]
                    )
