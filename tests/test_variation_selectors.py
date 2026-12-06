"""Tests for Category D: Variation selectors and smuggling chains."""

from __future__ import annotations

import unittest

from unicode_guard import inspect, sanitize


class TestVariationSelectors(unittest.TestCase):
    def test_chained_glassworm_style_vs_payload_flagged_critical_and_stripped(self) -> None:
        smuggled = "const x = 1;" + "".join(chr(0xE0100 + i) for i in range(6))
        for policy in ("strict", "llm", "moderate"):
            with self.subTest(policy=policy):
                res = sanitize(smuggled, policy=policy)
                self.assertEqual(res.sanitized, "const x = 1;")
                self.assertEqual(res.stats["variation_selector"], 6)
                self.assertTrue(all(f.severity == "critical" for f in res.findings))
                self.assertEqual(res.risk_score, 60)

    def test_isolated_vs_after_ascii_or_space_flagged_and_stripped(self) -> None:
        poisoned = "A\ufe00 B\ufe0f \ufe0e"
        res = sanitize(poisoned, policy="llm")
        self.assertEqual(res.sanitized, "A B ")
        self.assertEqual(res.stats["variation_selector"], 3)
        self.assertTrue(all(f.severity == "high" for f in res.findings))

    def test_single_emoji_fe0f_and_keycap_preserved_in_llm_and_moderate(self) -> None:
        sample = "check \u2764\ufe0f keycap 1\ufe0f\u20e3 text\u270c\ufe0e"
        for policy in ("llm", "moderate"):
            with self.subTest(policy=policy):
                res = sanitize(sample, policy=policy)
                self.assertFalse(res.changed)
                self.assertEqual(res.sanitized, sample)
                self.assertEqual(res.findings, ())

    def test_single_emoji_fe0f_stripped_in_strict(self) -> None:
        sample = "1\ufe0f\u20e3 \u2764\ufe0f"
        res = sanitize(sample, policy="strict")
        self.assertEqual(res.sanitized, "1\u20e3 \u2764")
        self.assertEqual(res.stats["variation_selector"], 2)

    def test_chained_vs_attached_to_emoji_fully_stripped_in_llm(self) -> None:
        poisoned = "\U0001f600\ufe0f\ufe00\U000e0100\U000e0101"
        res = sanitize(poisoned, policy="llm")
        self.assertEqual(res.sanitized, "\U0001f600")
        self.assertEqual(res.stats["variation_selector"], 4)
        self.assertTrue(all(f.severity == "critical" for f in res.findings))

    def test_moderate_preserves_single_cjk_ivs_but_strips_chained_ivs(self) -> None:
        valid_ivs = "\u8fbb\U000e0100"
        chained_ivs = "\u8fbb\U000e0100\U000e0101"

        mod_valid = sanitize(valid_ivs, policy="moderate")
        self.assertFalse(mod_valid.changed)
        self.assertEqual(mod_valid.findings, ())

        llm_valid = inspect(valid_ivs, policy="llm")
        self.assertEqual(llm_valid.counts_by_category["variation_selector"], 1)

        mod_chained = sanitize(chained_ivs, policy="moderate")
        self.assertEqual(mod_chained.sanitized, "\u8fbb")
        self.assertEqual(mod_chained.stats["variation_selector"], 2)
