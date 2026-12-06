"""Tests for Category E: Context-aware mixed-script homoglyph detection."""

from __future__ import annotations

import unittest

from unicode_guard import inspect, sanitize


class TestHomoglyphs(unittest.TestCase):
    def test_latin_token_with_cyrillic_homoglyph_normalized_paypal(self) -> None:
        spoofed = "Verify login at p\u0430ypal.com"
        res = sanitize(spoofed)
        self.assertEqual(res.sanitized, "Verify login at paypal.com")
        self.assertEqual(res.stats["homoglyph"], 1)
        self.assertEqual(res.stats["normalized"], 1)
        self.assertEqual(res.findings[0].replacement, "a")

    def test_cyrillic_token_with_latin_homoglyph_normalized_privet(self) -> None:
        spoofed = "\u043fp\u0438\u0432\u0435\u0442"
        res = sanitize(spoofed)
        self.assertEqual(res.sanitized, "\u043f\u0440\u0438\u0432\u0435\u0442")
        self.assertEqual(res.stats["homoglyph"], 1)
        self.assertEqual(res.findings[0].replacement, "\u0440")

    def test_majority_spoofed_token_unifies_to_only_valid_script(self) -> None:
        # 5 Cyrillic lookalikes + 1 Latin 'l' still resolves unambiguously to Latin 'paypal'.
        spoofed = (
            "\u0440\u0430\u0443\u0440\u0430l "
            "g\u043e\u043egl\u0435 "
            "\u0430m\u0430z\u043en"
        )
        res = sanitize(spoofed)
        self.assertEqual(res.sanitized, "paypal google amazon")
        self.assertEqual(res.stats["homoglyph"], 11)

    def test_greek_homoglyph_in_latin_and_latin_in_greek_normalized(self) -> None:
        spoofed = "\u03b1dmin \u0391\u03b8\u03ae\u03bda"
        res = sanitize(spoofed)
        self.assertEqual(res.sanitized, "admin \u0391\u03b8\u03ae\u03bd\u03b1")
        self.assertEqual(res.stats["homoglyph"], 2)

    def test_pure_multilingual_text_zero_false_positives(self) -> None:
        clean = (
            "Release v2.4: \u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440! "
            "\u0391\u03b8\u03ae\u03bd\u03b1 API-\u043a\u043b\u044e\u0447 "
            "user@\u043f\u043e\u0447\u0442\u0430.\u0440\u0444 Python3\u0442\u0435\u0441\u0442"
        )
        for policy in ("strict", "llm", "moderate"):
            with self.subTest(policy=policy):
                report = inspect(clean, policy=policy)
                self.assertTrue(report.is_clean)
                self.assertEqual(report.findings, ())

    def test_pure_cyrillic_lookalike_words_untouched(self) -> None:
        # Every letter in these Russian words has a Latin lookalike, yet the tokens are pure Cyrillic.
        words = "\u0441\u043e\u043d \u0440\u043e\u0442 \u0442\u043e\u0440 \u043f\u0430\u0440\u043a \u043e\u0440\u0435\u0445"
        for policy in ("strict", "llm", "moderate"):
            with self.subTest(policy=policy):
                res = sanitize(words, policy=policy)
                self.assertFalse(res.changed)
                self.assertEqual(res.findings, ())

    def test_scientific_greek_units_and_compound_tokens_untouched(self) -> None:
        text = "50 \u03bcs, 12 \u03a9m, \u0394t=4ms, Test\u041f\u0440\u0438\u0432\u0435\u0442, Docker\u043f\u0440\u043e"
        report = inspect(text)
        self.assertTrue(report.is_clean)
        self.assertEqual(report.findings, ())

        # Interleaved non-unifiable scripts with embedded lookalikes still get flagged without mutating.
        interleaved = "p\u0430y\u0416pal"
        inter_res = sanitize(interleaved)
        self.assertEqual(inter_res.sanitized, interleaved)
        self.assertEqual(inter_res.stats["homoglyph"], 1)
        self.assertEqual(inter_res.stats["kept"], 1)
        self.assertEqual(inter_res.findings[0].severity, "medium")
        self.assertIsNone(inter_res.findings[0].replacement)

    def test_ambiguous_50_50_tie_normalized_in_llm_kept_flagged_in_moderate(self) -> None:
        tie = "a\u0430 C\u041e"
        llm_res = sanitize(tie, policy="llm")
        self.assertEqual(llm_res.sanitized, "aa CO")
        self.assertEqual(llm_res.stats["normalized"], 2)

        mod_res = sanitize(tie, policy="moderate")
        self.assertEqual(mod_res.sanitized, tie)
        self.assertFalse(mod_res.changed)
        self.assertEqual(mod_res.stats["homoglyph"], 2)
        self.assertEqual(mod_res.stats["kept"], 2)
        self.assertTrue(all(f.severity == "medium" for f in mod_res.findings))

    def test_homoglyph_hidden_behind_zero_width_char_still_caught(self) -> None:
        sneaky = "p\u200b\u0430ypal"
        res = sanitize(sneaky)
        self.assertEqual(res.sanitized, "paypal")
        self.assertEqual(res.stats["zero_width"], 1)
        self.assertEqual(res.stats["homoglyph"], 1)
        self.assertEqual([f.index for f in res.findings], [1, 2])
