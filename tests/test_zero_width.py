"""Tests for Category C: Zero-width and invisible format controls."""

from __future__ import annotations

import unittest

from unicode_guard import inspect, sanitize

ALL_EIGHT_ZW = (0x200B, 0x200C, 0x200D, 0xFEFF, 0x00AD, 0x2060, 0x034F, 0x180E)


class TestZeroWidthControls(unittest.TestCase):
    def test_all_eight_zero_width_controls_stripped_in_strict(self) -> None:
        text = "a" + "".join(chr(cp) for cp in ALL_EIGHT_ZW) + "b"
        res = sanitize(text, policy="strict")
        self.assertEqual(res.sanitized, "ab")
        self.assertEqual(res.stats["zero_width"], 8)
        self.assertTrue(all(f.severity == "high" for f in res.findings))

    def test_emoji_zwj_family_preserved_in_llm_and_moderate(self) -> None:
        family = "team \U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466 ready"
        for policy in ("llm", "moderate"):
            with self.subTest(policy=policy):
                res = sanitize(family, policy=policy)
                self.assertFalse(res.changed)
                self.assertEqual(res.sanitized, family)
                self.assertEqual(res.findings, ())

    def test_emoji_zwj_family_stripped_in_strict(self) -> None:
        family = "\U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466"
        res = sanitize(family, policy="strict")
        self.assertEqual(res.sanitized, "\U0001f468\U0001f469\U0001f467\U0001f466")
        self.assertEqual(res.stats["zero_width"], 3)
        self.assertTrue(all(f.severity == "high" for f in res.findings))

    def test_emoji_zwj_with_skin_tone_and_rainbow_flag_preserved_in_llm(self) -> None:
        skin_tech = "\U0001f469\U0001f3fd\u200d\U0001f4bb"
        rainbow = "\U0001f3f3\ufe0f\u200d\U0001f308"
        heart_fire = "\u2764\ufe0f\u200d\U0001f525"
        sample = f"{skin_tech} {rainbow} {heart_fire}"
        res = sanitize(sample, policy="llm")
        self.assertFalse(res.changed)
        self.assertEqual(res.sanitized, sample)
        self.assertEqual(res.findings, ())

    def test_attack_zwj_between_emoji_and_ascii_stripped_in_llm(self) -> None:
        poisoned = "\U0001f600\u200dignore"
        res = sanitize(poisoned, policy="llm")
        self.assertEqual(res.sanitized, "\U0001f600ignore")
        self.assertEqual(res.stats["zero_width"], 1)
        self.assertEqual(res.findings[0].severity, "medium")

    def test_double_consecutive_zwj_between_emojis_stripped_in_llm(self) -> None:
        poisoned = "\U0001f468\u200d\u200d\U0001f469"
        res = sanitize(poisoned, policy="llm")
        self.assertEqual(res.sanitized, "\U0001f468\U0001f469")
        self.assertEqual(res.stats["zero_width"], 2)

    def test_moderate_preserves_persian_arabic_zwnj_but_strips_latin_zwnj(self) -> None:
        persian = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"
        latin_sneak = "pass\u200cword"
        combined = f"{persian} {latin_sneak}"

        mod_res = sanitize(combined, policy="moderate")
        self.assertEqual(mod_res.sanitized, f"{persian} password")
        self.assertEqual(mod_res.stats["zero_width"], 1)

        llm_res = sanitize(combined, policy="llm")
        self.assertEqual(
            llm_res.sanitized, "\u0645\u06cc\u062e\u0648\u0627\u0647\u0645 password"
        )
        self.assertEqual(llm_res.stats["zero_width"], 2)

    def test_soft_hyphen_and_bom_stripped_across_all_policies(self) -> None:
        poisoned = "\ufeffsys\u00adtem"
        for policy in ("strict", "llm", "moderate"):
            with self.subTest(policy=policy):
                report = inspect(poisoned, policy=policy)
                self.assertEqual(report.counts_by_category["zero_width"], 2)
                self.assertEqual(sanitize(poisoned, policy=policy).sanitized, "system")
