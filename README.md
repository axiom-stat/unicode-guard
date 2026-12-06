<div align="center">

<p>
  <a href="./README.md"><strong>English</strong></a> &middot;
  <a href="./README.ru.md">Русский</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/hero-light.svg" />
  <img alt="unicode-guard: Forensic Unicode Payload Inspector and Sanitizer" src="./assets/hero-dark.svg" width="880" />
</picture>

<br />

<h3>Detect, decode, and strip hidden Unicode prompt injections, Trojan Source bidi overrides, zero-width obfuscators, and mixed-script homoglyphs with zero runtime dependencies</h3>

<p>
  <a href="https://github.com/axiom-stat/unicode-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/axiom-stat/unicode-guard/ci.yml?style=for-the-badge&label=CI&logo=githubactions&logoColor=white" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Dependencies-0%20Runtime-10B981?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Tests-44%20Passing-16A34A?style=for-the-badge" alt="44 Tests Passing" />
  <img src="https://img.shields.io/badge/JS%20Parity-30%2F30-2563EB?style=for-the-badge" alt="JS Parity 30/30" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-1F2937?style=for-the-badge" alt="MIT License" /></a>
</p>

<p>
  <a href="https://axiom-stat.github.io/unicode-guard/"><img src="https://img.shields.io/badge/Try%20Live%20Inspector-GitHub%20Pages-DC2626?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Open Live Browser Inspector" /></a>
  <a href="https://github.com/axiom-stat/unicode-guard/releases"><img src="https://img.shields.io/github/v/release/axiom-stat/unicode-guard?style=for-the-badge&color=0F172A" alt="Latest Release" /></a>
</p>

<p>
  <a href="#live-browser-inspector">Live Inspector</a> &middot;
  <a href="#why-unicode-guard">Threat Model</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#cli-and-ci-gates">CLI</a> &middot;
  <a href="#policy-matrix">Policy Matrix</a> &middot;
  <a href="#pipeline-architecture">Architecture</a>
</p>

</div>

---

## Live Browser Inspector

<div align="center">
  <a href="https://axiom-stat.github.io/unicode-guard/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/playground-preview-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="./assets/playground-preview.png" />
      <img src="./assets/playground-preview-dark.png" alt="unicode-guard interactive forensic browser inspector showing a decoded hidden Unicode Tag prompt injection" width="880" />
    </picture>
  </a>
  <br />
  <sub>Click the preview to launch the 100% client-side inspector at <a href="https://axiom-stat.github.io/unicode-guard/">axiom-stat.github.io/unicode-guard</a> (zero server calls, 30/30 parity with Python)</sub>
</div>

> [!TIP]
> Paste any untrusted prompt, RAG chunk, or pull-request diff directly into the live playground to highlight exact `U+XXXX` offsets, decode Plane 14 ASCII-smuggling spans, and copy cleaned text immediately.

## Why `unicode-guard`

Untrusted prompts, scraped RAG documents, and source code reviews routinely carry invisible or visually identical codepoints that change what an LLM, parser, or compiler actually executes:

| Attack Vector | Real-World Failure Mode | How `unicode-guard` Handles It |
| :--- | :--- | :--- |
| **Plane 14 Unicode Tags** (`U+E0000..U+E007F`) | Smuggles full hidden ASCII instructions inside harmless prose, including bypass attempts prefixed with `U+1F3F4` | Flags `critical`, extracts human-readable `decoded_tags`, and strips under all policies |
| **Trojan Source Bidi** (`CVE-2021-42574`) | Reorders source code and comments visually relative to logical byte order (`RLO`, `LRO`, isolates, implicit marks) | Strips all explicit overrides/isolates; escapes `[U+XXXX]` in logs so audit output never reorders your terminal |
| **Zero-Width & Variation Selectors** | Splits banned tokens across moderation regexes or packs chained binary smuggling payloads (`FE00..FE0F`, `E0100..E01EF`) | Strips stray zero-width and chained selectors while preserving valid emoji ZWJ sequences and single `FE0E`/`FE0F` under `llm` |
| **Mixed-Script Homoglyphs** | Spoofs identifiers (`pаypal`, `пpивет`, `αdmin`) using Cyrillic/Greek/Latin lookalikes | Unifies only mixed-script tokens; pure Cyrillic (`сон`, `рот`, `парк`), compound tags (`API-ключ`), and SI units (`50 μs`, `12 Ωm`) stay untouched |

## Quickstart

Pure Python 3.10+ standard library with zero third-party runtime dependencies:

```bash
pip install git+https://github.com/axiom-stat/unicode-guard.git
```

### Python API

```python
from unicode_guard import inspect, sanitize

# 1. Catch and decode hidden Plane 14 ASCII-smuggling prompt injection
payload = "Summarize this report.\U000E0001\U000E0068\U000E0069\U000E007F"
report = inspect(payload, policy="llm")
print(report.risk_score, report.decoded_tags)
# 54 ('hi',)

# 2. Unify mixed-script spoofs while keeping legitimate emoji ZWJ intact
cleaned = sanitize(
    "Verify p\u0430ypal.com and team \U0001F468\u200D\U0001F469\u200D\U0001F467\u200D\U0001F466",
    policy="llm",
)
print(cleaned.sanitized)
# Verify paypal.com and team 👨‍👩‍👧‍👦
```

## CLI and CI Gates

Drop `unicode-guard` directly into Unix pipelines, pre-commit hooks, or GitHub Actions security gates:

```bash
# Audit stdin and exit 1 if any finding is detected (CI / pre-commit gate)
python3 -c 'import sys; sys.stdout.write("if x != \"a\u202e\": pass")' | unicode-guard inspect --fail-on-findings

# Emit structured JSON audit telemetry for a prompt or RAG chunk
unicode-guard inspect prompt.txt --policy strict --json

# Sanitize cleanly in Unix pipes (writes only cleaned UTF-8 to stdout)
cat rag_chunk.txt | unicode-guard sanitize --policy llm > clean_chunk.txt

# Write sanitized output atomically to a file while printing JSON telemetry
unicode-guard sanitize input.txt -o clean.txt --json --fail-on-findings
```

Exit codes: `0` when clean (or when `--fail-on-findings` is unset), `1` when findings exist with `--fail-on-findings`, `2` on invalid arguments, missing files, invalid UTF-8, or I/O errors.

## Policy Matrix

| Detection Surface | `strict` | `llm` (Default) | `moderate` |
| :--- | :--- | :--- | :--- |
| **Unicode Tags** (`U+E0000..U+E007F`) | Flag `critical` + strip all | Flag `critical` + strip all | Flag `critical` + strip all |
| **Explicit Bidi Overrides / Isolates** | Flag `critical` + strip all | Flag `critical` + strip all | Flag `critical` + strip all |
| **Implicit Bidi Marks** (`LRM`/`RLM`/`ALM`) | Flag `high` + strip all | Flag `high` + strip all | Keep beside Arabic/Hebrew; strip in LTR |
| **Zero-Width Controls** (`8` codepoints) | Flag + strip all (incl. emoji ZWJ) | Preserve valid emoji ZWJ; strip rest | Preserve emoji ZWJ + Arabic/Indic ZWNJ |
| **Variation Selectors** (`FE00..FE0F`, `E0100..E01EF`) | Flag + strip all | Preserve single emoji `FE0E`/`FE0F` | Preserve single emoji + single CJK IVS |
| **Mixed-Script Homoglyphs** | Flag + unify (incl. 50/50 ties) | Flag + unify (incl. 50/50 ties) | Unify clear targets; flag 50/50 without mutating |

## Pipeline Architecture

```mermaid
flowchart LR
  A["Untrusted Input (Prompt / RAG / Diff)"] --> B["Scalar Scanner (0-based offsets)"]
  B --> C["Tag Decoder &amp; Bidi / Zero-Width Filter"]
  C --> D["Unifiability-First Script Resolver"]
  D --> E["AuditReport (risk_score, findings, decoded_tags)"]
  D --> F["SanitizeResult (cleaned UTF-8)"]
```

<details>
<summary><strong>Typed Finding schema and local verification commands</strong></summary>

Every finding exposes frozen typed fields (`category`, `severity`, `index`, `codepoint`, `char_name`, `context`, `replacement`, `detail`) with 0-based Unicode scalar indices and `[U+XXXX]`-escaped context snippets.

Run bytecode verification and the 44-test `unittest` suite with zero external test dependencies:

```bash
python3 -m compileall -q src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

</details>

---

<div align="center">

MIT License &middot; Copyright &copy; 2026 [axiom-stat](https://github.com/axiom-stat)

<p>
  <a href="https://axiom-stat.github.io/unicode-guard/">Live Playground</a> &middot;
  <a href="https://github.com/axiom-stat/unicode-guard/issues">Report an Issue</a> &middot;
  <a href="https://github.com/axiom-stat">More Tools by axiom-stat</a>
</p>

</div>
