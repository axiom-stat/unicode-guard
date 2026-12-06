"""Tests for Category B: Trojan Source bidirectional controls."""

from __future__ import annotations

import unittest

from unicode_guard import inspect, sanitize

EXPLICIT_BIDI = (
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
)
IMPLICIT_BIDI = (0x200E, 0x200F, 0x061C)


class TestBidiControls(unittest.TestCase):
    def test_cve_2021_42574_trojan_source_commenting_out_detected(self) -> None:
        snippet = 'if access_level != "user\u202e \u2066// Check if admin\u2069 \u2066":\n    grant_access()'
        report = inspect(snippet)
        self.assertFalse(report.is_clean)
        self.assertEqual(report.counts_by_category["bidi_control"], 4)
        self.assertEqual(
            [f.codepoint for f in report.findings],
            ["U+202E", "U+2066", "U+2069", "U+2066"],
        )
        self.assertEqual(report.risk_score, 64)
        self.assertTrue(all(f.severity == "critical" for f in report.findings))

        res = sanitize(snippet)
        self.assertEqual(
            res.sanitized,
            'if access_level != "user // Check if admin ":\n    grant_access()',
        )

    def test_all_explicit_overrides_and_isolates_stripped_every_policy(self) -> None:
        payload = "a" + "".join(chr(cp) for cp in EXPLICIT_BIDI) + "b"
        for policy in ("strict", "llm", "moderate"):
            with self.subTest(policy=policy):
                res = sanitize(payload, policy=policy)
                self.assertEqual(res.sanitized, "ab")
                self.assertEqual(res.stats["bidi_control"], len(EXPLICIT_BIDI))
                self.assertTrue(all(f.severity == "critical" for f in res.findings))

    def test_implicit_marks_stripped_in_strict_and_llm(self) -> None:
        payload = "code" + "".join(chr(cp) for cp in IMPLICIT_BIDI) + "end"
        for policy in ("strict", "llm"):
            with self.subTest(policy=policy):
                res = sanitize(payload, policy=policy)
                self.assertEqual(res.sanitized, "codeend")
                self.assertEqual(res.stats["bidi_control"], 3)
                self.assertTrue(all(f.severity == "high" for f in res.findings))

    def test_moderate_preserves_rlm_adjacent_to_arabic_text(self) -> None:
        arabic_with_rlm = "\u0645\u0631\u062d\u0628\u0627\u200f!"
        res = sanitize(arabic_with_rlm, policy="moderate")
        self.assertFalse(res.changed)
        self.assertEqual(res.sanitized, arabic_with_rlm)
        self.assertEqual(res.findings, ())

        arabic_with_alm = "\u0633\u0644\u0627\u0645\u061c 2026"
        res_alm = sanitize(arabic_with_alm, policy="moderate")
        self.assertFalse(res_alm.changed)
        self.assertEqual(res_alm.findings, ())

    def test_moderate_preserves_lrm_adjacent_to_hebrew_text(self) -> None:
        hebrew_with_lrm = "\u05e9\u05dc\u05d5\u05dd\u200e 123"
        res = sanitize(hebrew_with_lrm, policy="moderate")
        self.assertFalse(res.changed)
        self.assertEqual(res.sanitized, hebrew_with_lrm)
        self.assertEqual(res.findings, ())

    def test_moderate_strips_implicit_marks_in_pure_latin_code(self) -> None:
        latin_code = "total\u200e = price\u200f + fee\u061c"
        res = sanitize(latin_code, policy="moderate")
        self.assertEqual(res.sanitized, "total = price + fee")
        self.assertEqual(res.stats["bidi_control"], 3)
        self.assertTrue(all(f.severity == "medium" for f in res.findings))

    def test_context_escapes_bidi_controls_so_output_cannot_reorder(self) -> None:
        snippet = "prefix\u202e\u2066hidden\u2069\u200fsuffix"
        report = inspect(snippet)
        forbidden = {chr(cp) for cp in (*EXPLICIT_BIDI, *IMPLICIT_BIDI)}
        for finding in report.findings:
            self.assertFalse(any(ch in forbidden for ch in finding.context))
            self.assertIn(f"[{finding.codepoint}]", finding.context)
