# unicode-guard

[![CI](https://github.com/axiom-stat/unicode-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/axiom-stat/unicode-guard/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-111214)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-111214)
![License: MIT](https://img.shields.io/badge/license-MIT-111214)

Zero-dependency Python 3.10+ library and CLI for detecting, decoding, and sanitizing invisible Unicode prompt-injection tags, Trojan Source bidirectional overrides, zero-width obfuscators, chained variation selectors, and mixed-script homoglyph spoofs.

Interactive browser inspector (100% client-side, identical engine logic): [axiom-stat.github.io/unicode-guard](https://axiom-stat.github.io/unicode-guard/)

## Why unicode-guard exists

Prompts, RAG documents, pull requests, and user input frequently carry codepoints that render invisible or identical to ASCII while altering what an LLM, compiler, or reviewer reads:

1. Plane 14 Tag characters (`U+E0000..U+E007F`) smuggle whole hidden ASCII instructions inside ordinary prose, including attempts disguised behind a subdivision flag prefix (`U+1F3F4`).
2. Bidirectional overrides and isolates (CVE-2021-42574 Trojan Source) visually reorder source code and comments relative to their logical byte order.
3. Chained variation selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`) and stray zero-width controls hide binary payloads or split tokens across regex and moderation filters.
4. Mixed-script homoglyphs (`pаypal`, `пpивет`, `αdmin`) spoof identifiers while naive global lookalike stripping breaks legitimate Cyrillic, Greek, or scientific notation (`μs`, `Ωm`).

## Installation

Pure Python standard library with zero third-party runtime dependencies:

```bash
pip install git+https://github.com/axiom-stat/unicode-guard.git
```

Or run directly from a local checkout:

```bash
PYTHONPATH=src python3 -m unicode_guard --help
```

## Python API

```python
from unicode_guard import inspect, sanitize

payload = "Summarize this report.\U000E0001\U000E0068\U000E0069\U000E007F"
report = inspect(payload, policy="llm")
print(report.risk_score, report.decoded_tags)
# 54 ('hi',)

cleaned = sanitize("Verify p\u0430ypal.com and team \U0001F468\u200D\U0001F469\u200D\U0001F467\u200D\U0001F466", policy="llm")
print(cleaned.sanitized)
# Verify paypal.com and team 👨‍👩‍👧‍👦
```

Every finding exposes typed fields (`category`, `severity`, `index`, `codepoint`, `char_name`, `context`, `replacement`, `detail`) with 0-based Unicode scalar indices and `[U+XXXX]`-escaped context snippets that never leak raw bidi overrides into logs.

## CLI Usage

```bash
# Audit stdin and exit 1 if any finding is detected (for CI / pre-commit gates)
python3 -c 'import sys; sys.stdout.write("if x != \"a\u202e\": pass")' | unicode-guard inspect --fail-on-findings

# Emit structured JSON audit report from a file
unicode-guard inspect prompt.txt --policy strict --json

# Sanitize cleanly in Unix pipes (writes only sanitized UTF-8 to stdout)
cat rag_chunk.txt | unicode-guard sanitize --policy llm > clean_chunk.txt

# Write sanitized output atomically to a file while reporting JSON telemetry
unicode-guard sanitize input.txt -o clean.txt --json --fail-on-findings
```

Exit codes: `0` when clean (or when `--fail-on-findings` is unset), `1` when `--fail-on-findings` is set and findings exist, `2` on invalid arguments, missing files, invalid UTF-8 input, or I/O errors.

## Detection Surface and Policies

| Vector | `strict` | `llm` (Default) | `moderate` |
| --- | --- | --- | --- |
| Unicode Tags (`U+E0000..U+E007F`) | Flag `critical` + strip all | Flag `critical` + strip all | Flag `critical` + strip all |
| Explicit Bidi Overrides / Isolates | Flag `critical` + strip all | Flag `critical` + strip all | Flag `critical` + strip all |
| Implicit Bidi Marks (`LRM`/`RLM`/`ALM`) | Flag `high` + strip all | Flag `high` + strip all | Keep next to Arabic/Hebrew; flag `medium` + strip in LTR text |
| Zero-Width Controls (`8` codepoints) | Flag + strip all (incl. emoji ZWJ) | Preserve valid emoji ZWJ; flag + strip rest | Preserve emoji ZWJ + Arabic/Indic ZWNJ; flag + strip rest |
| Variation Selectors (`FE00..FE0F`, `E0100..E01EF`) | Flag + strip all | Preserve single emoji `FE0E`/`FE0F`; flag + strip rest | Preserve single emoji `FE0E`/`FE0F` + single CJK IVS; flag + strip rest |
| Mixed-Script Homoglyphs | Flag + unify (incl. 50/50 ties) | Flag + unify (incl. 50/50 ties) | Flag + unify clear targets; report 50/50 ties without mutating |

Pure single-script text (including Cyrillic words made of lookalike letters such as `сон`, `рот`, `тор`, `парк`), compound tokens (`API-ключ`, `user@почта.рф`, `Python3тест`), clean script transitions (`TestПривет`, `Dockerпро`), and scientific notation (`50 μs`, `12 Ωm`, `Δt`) produce zero false positives.

## Development and Verification

Run bytecode checks and the 44-test `unittest` suite with no external test dependencies:

```bash
python3 -m compileall -q src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT License. Copyright (c) 2026 axiom-stat.
