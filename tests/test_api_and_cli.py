"""Tests for typed Python API validation, JSON serialization, and CLI contracts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from unicode_guard import inspect, sanitize

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"


def run_cli(
    args: list[str], *, stdin_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    )
    return subprocess.run(
        [sys.executable, "-m", "unicode_guard", *args],
        input=stdin_bytes,
        capture_output=True,
        env=env,
        check=False,
    )


class TestApiAndCli(unittest.TestCase):
    def test_invalid_policy_and_non_str_raise_errors(self) -> None:
        with self.assertRaises(TypeError):
            inspect(123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sanitize(b"bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            inspect("hello", policy="relaxed")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sanitize("hello", policy="unknown")  # type: ignore[arg-type]

    def test_report_and_sanitize_result_json_serializable(self) -> None:
        poisoned = "p\u0430ypal" + chr(0xE0001) + chr(0xE0068) + chr(0xE0069) + chr(0xE007F)
        report = inspect(poisoned)
        res = sanitize(poisoned)

        report_json = json.dumps(report.to_dict(), ensure_ascii=False)
        res_json = json.dumps(res.to_dict(), ensure_ascii=False)

        parsed_report = json.loads(report_json)
        parsed_res = json.loads(res_json)

        self.assertEqual(parsed_report["decoded_tags"], ["hi"])
        self.assertEqual(parsed_res["sanitized"], "paypal")
        self.assertEqual(
            set(parsed_res["stats"].keys()),
            {
                "total_findings",
                "stripped",
                "normalized",
                "kept",
                "unicode_tag",
                "bidi_control",
                "zero_width",
                "variation_selector",
                "homoglyph",
            },
        )

    def test_cli_inspect_clean_and_poisoned_exit_codes(self) -> None:
        clean_proc = run_cli(
            ["inspect", "--json", "--fail-on-findings"],
            stdin_bytes="Clean ASCII prompt".encode("utf-8"),
        )
        self.assertEqual(clean_proc.returncode, 0)
        clean_data = json.loads(clean_proc.stdout.decode("utf-8"))
        self.assertTrue(clean_data["is_clean"])
        self.assertEqual(clean_data["risk_score"], 0)

        poisoned_proc = run_cli(
            ["inspect", "--json", "--fail-on-findings"],
            stdin_bytes=("hello\u202eworld").encode("utf-8"),
        )
        self.assertEqual(poisoned_proc.returncode, 1)
        poisoned_data = json.loads(poisoned_proc.stdout.decode("utf-8"))
        self.assertFalse(poisoned_data["is_clean"])
        self.assertEqual(poisoned_data["findings"][0]["codepoint"], "U+202E")

    def test_cli_sanitize_stdin_stdout_pipe_clean(self) -> None:
        raw = "Check p\u0430ypal\u200b token"
        proc = run_cli(["sanitize", "-"], stdin_bytes=raw.encode("utf-8"))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.decode("utf-8"), "Check paypal token")
        self.assertEqual(proc.stderr, b"")

    def test_cli_file_input_and_missing_file_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            src_file = tmp_root / "input.txt"
            out_file = tmp_root / "clean.txt"
            src_file.write_text("hi\u200b" + chr(0xE0061) + "!", encoding="utf-8")

            proc = run_cli(
                ["sanitize", str(src_file), "-o", str(out_file), "--fail-on-findings"]
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "hi!")

            missing = run_cli(["inspect", str(tmp_root / "does_not_exist.txt")])
            self.assertEqual(missing.returncode, 2)
            self.assertIn(b"input error", missing.stderr)

            bad_utf8 = tmp_root / "bad.bin"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            invalid_enc = run_cli(["inspect", str(bad_utf8)])
            self.assertEqual(invalid_enc.returncode, 2)
