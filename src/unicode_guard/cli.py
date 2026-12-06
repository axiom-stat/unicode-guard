"""Command-line interface for unicode-guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import AuditReport, VALID_POLICIES, inspect, risk_band, sanitize


def _write_stdout(text: str) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def _write_stderr(text: str) -> None:
    buf = getattr(sys.stderr, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stderr.write(text)
        sys.stderr.flush()


def _read_input(file_arg: str | None) -> str:
    if file_arg is None or file_arg == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            return buf.read().decode("utf-8")
        return sys.stdin.read()
    path = Path(file_arg)
    if path.is_dir():
        raise IsADirectoryError(f"Expected a file path, got directory: {file_arg}")
    return path.read_bytes().decode("utf-8")


def _write_atomic(path: Path, content: str) -> None:
    parent = path.parent
    if not parent.exists():
        raise FileNotFoundError(f"Output directory does not exist: {parent}")
    fd, tmp_name = tempfile.mkstemp(prefix=".unicode-guard-", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except (OSError, UnicodeEncodeError):
        tmp_path.unlink(missing_ok=True)
        raise


def _format_human_report(report: AuditReport) -> str:
    band = risk_band(report.risk_score)
    lines: list[str] = [
        f"Policy:     {report.policy}",
        f"Risk Score: {report.risk_score}/100 ({band})",
        f"Length:     {report.text_length} codepoints",
        f"Findings:   {len(report.findings)}",
    ]
    if report.decoded_tags:
        lines.append("Decoded Hidden Tags:")
        for idx, tag in enumerate(report.decoded_tags, start=1):
            escaped = tag.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
            lines.append(f"  [{idx}] {escaped}")
    if report.findings:
        lines.append("")
        lines.append("Idx    Sev       Category            Codepoint  Name / Context")
        lines.append("-----  --------  ------------------  ---------  ------------------------------")
        for f in report.findings:
            lines.append(
                f"{f.index:<5}  {f.severity:<8}  {f.category:<18}  {f.codepoint:<9}  {f.char_name} | {f.context}"
            )
    else:
        lines.append("Status:     No hidden payloads or mixed-script homoglyphs detected.")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unicode-guard",
        description=(
            "Detect, decode, and sanitize invisible Unicode tags, Trojan Source "
            "bidirectional controls, zero-width obfuscators, chained variation "
            "selectors, and mixed-script homoglyphs."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect text and emit an audit report without mutating input.",
    )
    inspect_parser.add_argument(
        "file",
        nargs="?",
        default=None,
        help="Input UTF-8 file path, or '-' / omitted for stdin.",
    )
    inspect_parser.add_argument(
        "--policy",
        choices=VALID_POLICIES,
        default="llm",
        help="Detection policy (default: llm).",
    )
    inspect_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit AuditReport JSON to stdout.",
    )
    inspect_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more findings are detected.",
    )

    sanitize_parser = subparsers.add_parser(
        "sanitize",
        help="Sanitize input text and emit cleaned UTF-8 output.",
    )
    sanitize_parser.add_argument(
        "file",
        nargs="?",
        default=None,
        help="Input UTF-8 file path, or '-' / omitted for stdin.",
    )
    sanitize_parser.add_argument(
        "--policy",
        choices=VALID_POLICIES,
        default="llm",
        help="Sanitization policy (default: llm).",
    )
    sanitize_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit SanitizeResult JSON to stdout.",
    )
    sanitize_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write sanitized text atomically to OUTPUT file.",
    )
    sanitize_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more findings are detected.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        text = _read_input(args.file)
    except (OSError, UnicodeDecodeError) as exc:
        _write_stderr(f"unicode-guard: input error: {exc}\n")
        return 2

    if args.command == "inspect":
        report = inspect(text, policy=args.policy)
        if args.json:
            _write_stdout(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n")
        else:
            _write_stdout(_format_human_report(report))
        if args.fail_on_findings and report.findings:
            return 1
        return 0

    result = sanitize(text, policy=args.policy)
    if args.output is not None:
        try:
            _write_atomic(Path(args.output), result.sanitized)
        except (OSError, UnicodeEncodeError) as exc:
            _write_stderr(f"unicode-guard: output error: {exc}\n")
            return 2

    if args.json:
        _write_stdout(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n")
    elif args.output is None:
        _write_stdout(result.sanitized)

    if args.fail_on_findings and result.findings:
        return 1
    return 0
