"""Core detection, decoding, normalization, and risk-scoring engine."""

from __future__ import annotations

import sys
import unicodedata
from collections import Counter
from dataclasses import dataclass
from typing import Literal

from .tables import (
    CONFUSABLES,
    KEYCAP_BASES,
    SCRIPT_PRIORITY,
    TAG_CANCEL,
    TAG_LANGUAGE,
    TAG_RAW_WHITESPACE,
    TAG_START,
    is_bidi_explicit,
    is_bidi_implicit,
    is_cjk_ideograph,
    is_emoji_base,
    is_emoji_modifier,
    is_rtl_letter,
    is_unicode_tag,
    is_variation_selector,
    is_whitespace,
    is_zero_width,
    script_of_char,
    zwnj_script,
)

Policy = Literal["strict", "llm", "moderate"]
Category = Literal[
    "unicode_tag",
    "bidi_control",
    "zero_width",
    "variation_selector",
    "homoglyph",
]
Severity = Literal["low", "medium", "high", "critical"]

VALID_POLICIES: tuple[Policy, ...] = ("strict", "llm", "moderate")
CATEGORIES: tuple[Category, ...] = (
    "unicode_tag",
    "bidi_control",
    "zero_width",
    "variation_selector",
    "homoglyph",
)

_DATACLASS_OPTS: dict[str, bool] = (
    {"frozen": True, "slots": True} if sys.version_info >= (3, 10) else {"frozen": True}
)


@dataclass(**_DATACLASS_OPTS)
class Finding:
    """Single detected Unicode anomaly at a 0-based scalar codepoint index."""

    category: Category
    severity: Severity
    index: int
    codepoint: str
    char_name: str
    context: str
    replacement: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "severity": self.severity,
            "index": self.index,
            "codepoint": self.codepoint,
            "char_name": self.char_name,
            "context": self.context,
            "replacement": self.replacement,
            "detail": self.detail,
        }


@dataclass(**_DATACLASS_OPTS)
class AuditReport:
    """Non-mutating audit summary produced by inspect()."""

    text_length: int
    policy: Policy
    findings: tuple[Finding, ...]
    decoded_tags: tuple[str, ...]
    risk_score: int
    is_clean: bool
    counts_by_category: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "text_length": self.text_length,
            "policy": self.policy,
            "findings": [f.to_dict() for f in self.findings],
            "decoded_tags": list(self.decoded_tags),
            "risk_score": self.risk_score,
            "risk_band": risk_band(self.risk_score),
            "is_clean": self.is_clean,
            "counts_by_category": dict(self.counts_by_category),
        }


@dataclass(**_DATACLASS_OPTS)
class SanitizeResult:
    """Full inspection plus sanitized output produced by sanitize()."""

    original: str
    sanitized: str
    policy: Policy
    changed: bool
    findings: tuple[Finding, ...]
    decoded_tags: tuple[str, ...]
    risk_score: int
    stats: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "original": self.original,
            "sanitized": self.sanitized,
            "policy": self.policy,
            "changed": self.changed,
            "findings": [f.to_dict() for f in self.findings],
            "decoded_tags": list(self.decoded_tags),
            "risk_score": self.risk_score,
            "risk_band": risk_band(self.risk_score),
            "stats": dict(self.stats),
        }


def risk_band(score: int) -> str:
    """Map numeric risk score 0..100 to an uppercase severity band."""
    if score <= 0:
        return "CLEAN"
    if score < 25:
        return "LOW"
    if score < 55:
        return "MEDIUM"
    if score < 80:
        return "HIGH"
    return "CRITICAL"


def char_name(cp: int) -> str:
    """Return official Unicode name with deterministic tag-block fallback."""
    if is_unicode_tag(cp):
        if cp == TAG_LANGUAGE:
            return "LANGUAGE TAG"
        if cp == TAG_CANCEL:
            return "CANCEL TAG"
        if 0xE0020 <= cp <= 0xE007E:
            return unicodedata.name(chr(cp))
        return f"UNASSIGNED TAG U+{cp:04X}"
    return unicodedata.name(chr(cp), f"U+{cp:04X}")


def _is_control_for_context(cp: int) -> bool:
    return (
        is_unicode_tag(cp)
        or is_bidi_explicit(cp)
        or is_bidi_implicit(cp)
        or is_zero_width(cp)
        or is_variation_selector(cp)
        or cp < 0x20
        or (0x7F <= cp <= 0x9F)
    )


def format_context(cps: list[int], idx: int) -> str:
    """Render up to 12 codepoints around idx without raw control/bidi leakage."""
    start = max(0, idx - 12)
    end = min(len(cps), idx + 13)
    parts: list[str] = []
    for c in cps[start:end]:
        if c == 0x0A:
            parts.append("\\n")
        elif c == 0x0D:
            parts.append("\\r")
        elif c == 0x09:
            parts.append("\\t")
        elif _is_control_for_context(c):
            parts.append(f"[U+{c:04X}]")
        else:
            parts.append(chr(c))
    return "".join(parts)


def is_legitimate_emoji_zwj(cps: list[int], idx: int) -> bool:
    """Allow ZWJ only when joining valid emoji bases or skin-tone modifiers."""
    if not (0 < idx < len(cps) - 1) or cps[idx] != 0x200D:
        return False
    left = idx - 1
    if cps[left] == 0xFE0F and left > 0 and cps[left - 1] != 0xFE0F:
        left -= 1
    return (is_emoji_base(cps[left]) or is_emoji_modifier(cps[left])) and is_emoji_base(
        cps[idx + 1]
    )


def is_legitimate_script_zwnj(cps: list[int], idx: int) -> bool:
    """Allow ZWNJ between two letters of the same Arabic or Indic script."""
    if not (0 < idx < len(cps) - 1) or cps[idx] != 0x200C:
        return False
    left_script = zwnj_script(cps[idx - 1])
    return left_script is not None and left_script == zwnj_script(cps[idx + 1])


def is_legitimate_emoji_vs(cps: list[int], idx: int) -> bool:
    """Allow single non-chained FE0E/FE0F only after an emoji or keycap base."""
    if idx <= 0 or cps[idx] not in (0xFE0E, 0xFE0F):
        return False
    if is_variation_selector(cps[idx - 1]):
        return False
    if idx + 1 < len(cps) and is_variation_selector(cps[idx + 1]):
        return False
    prev = cps[idx - 1]
    if is_emoji_base(prev):
        return True
    return prev in KEYCAP_BASES and idx + 1 < len(cps) and cps[idx + 1] == 0x20E3


def is_legitimate_cjk_ivs(cps: list[int], idx: int) -> bool:
    """Allow single non-chained U+E0100..U+E01EF only after a CJK ideograph."""
    if idx <= 0 or not (0xE0100 <= cps[idx] <= 0xE01EF):
        return False
    if is_variation_selector(cps[idx - 1]):
        return False
    if idx + 1 < len(cps) and is_variation_selector(cps[idx + 1]):
        return False
    return is_cjk_ideograph(cps[idx - 1])


def _decode_tag_spans(cps: list[int]) -> tuple[str, ...]:
    decoded: list[str] = []
    buf: list[str] = []
    in_run = False
    for cp in cps:
        if is_unicode_tag(cp):
            in_run = True
            if 0xE0020 <= cp <= 0xE007E or cp in TAG_RAW_WHITESPACE:
                buf.append(chr(cp - TAG_START))
        elif in_run:
            if buf:
                decoded.append("".join(buf))
                buf.clear()
            in_run = False
    if in_run and buf:
        decoded.append("".join(buf))
    return tuple(decoded)


def _tag_detail(cp: int) -> str:
    if 0xE0020 <= cp <= 0xE007E or cp in TAG_RAW_WHITESPACE:
        return f"Invisible tag decoding to {chr(cp - TAG_START)!r}"
    if cp == TAG_LANGUAGE:
        return "Language tag delimiter"
    if cp == TAG_CANCEL:
        return "Cancel tag delimiter"
    return "Reserved invisible tag codepoint"


def _scan_invisibles(
    cps: list[int], policy: Policy
) -> tuple[list[Finding], set[int], int]:
    n = len(cps)
    findings: list[Finding] = []
    stripped_indices: set[int] = set()
    zw_flagged: set[int] = set()
    vs_flagged: set[int] = set()

    for idx, cp in enumerate(cps):
        if is_unicode_tag(cp):
            stripped_indices.add(idx)
            findings.append(
                Finding(
                    category="unicode_tag",
                    severity="critical",
                    index=idx,
                    codepoint=f"U+{cp:04X}",
                    char_name=char_name(cp),
                    context=format_context(cps, idx),
                    replacement="",
                    detail=_tag_detail(cp),
                )
            )
        elif is_bidi_explicit(cp):
            stripped_indices.add(idx)
            findings.append(
                Finding(
                    category="bidi_control",
                    severity="critical",
                    index=idx,
                    codepoint=f"U+{cp:04X}",
                    char_name=char_name(cp),
                    context=format_context(cps, idx),
                    replacement="",
                    detail="Explicit bidirectional override or isolate",
                )
            )
        elif is_bidi_implicit(cp):
            adjacent_rtl = (idx > 0 and is_rtl_letter(cps[idx - 1])) or (
                idx + 1 < n and is_rtl_letter(cps[idx + 1])
            )
            if policy == "moderate" and adjacent_rtl:
                continue
            stripped_indices.add(idx)
            findings.append(
                Finding(
                    category="bidi_control",
                    severity="medium" if policy == "moderate" else "high",
                    index=idx,
                    codepoint=f"U+{cp:04X}",
                    char_name=char_name(cp),
                    context=format_context(cps, idx),
                    replacement="",
                    detail=(
                        "Implicit directional mark outside RTL context"
                        if policy == "moderate"
                        else "Implicit directional mark stripped by policy"
                    ),
                )
            )
        elif is_zero_width(cp):
            keep = False
            if policy == "llm":
                keep = is_legitimate_emoji_zwj(cps, idx)
            elif policy == "moderate":
                keep = is_legitimate_emoji_zwj(cps, idx) or is_legitimate_script_zwnj(
                    cps, idx
                )
            if not keep:
                stripped_indices.add(idx)
                zw_flagged.add(idx)
        elif is_variation_selector(cp):
            keep = False
            if policy == "llm":
                keep = is_legitimate_emoji_vs(cps, idx)
            elif policy == "moderate":
                keep = is_legitimate_emoji_vs(cps, idx) or is_legitimate_cjk_ivs(
                    cps, idx
                )
            if not keep:
                stripped_indices.add(idx)
                vs_flagged.add(idx)

    if zw_flagged:
        span_indices: list[int] = []
        spans: list[list[int]] = []
        for idx, cp in enumerate(cps):
            if is_whitespace(cp):
                if span_indices:
                    spans.append(span_indices)
                    span_indices = []
            elif idx in zw_flagged:
                span_indices.append(idx)
        if span_indices:
            spans.append(span_indices)
        for span in spans:
            sev: Severity = "high" if len(span) >= 3 else "medium"
            detail = (
                f"Dense zero-width control run (count={len(span)})"
                if len(span) >= 3
                else "Zero-width control stripped by policy"
            )
            for idx in span:
                cp = cps[idx]
                findings.append(
                    Finding(
                        category="zero_width",
                        severity=sev,
                        index=idx,
                        codepoint=f"U+{cp:04X}",
                        char_name=char_name(cp),
                        context=format_context(cps, idx),
                        replacement="",
                        detail=detail,
                    )
                )

    max_vs_run = 0
    if vs_flagged:
        sorted_vs = sorted(vs_flagged)
        runs: list[list[int]] = []
        current_run: list[int] = []
        for idx in sorted_vs:
            if not current_run or idx == current_run[-1] + 1:
                current_run.append(idx)
            else:
                runs.append(current_run)
                current_run = [idx]
        if current_run:
            runs.append(current_run)

        for run in runs:
            run_len = len(run)
            max_vs_run = max(max_vs_run, run_len)
            if run_len >= 4:
                sev = "critical"
                detail = f"Chained variation-selector smuggling run (len={run_len})"
            elif run_len >= 2:
                sev = "high"
                detail = f"Chained variation selectors (len={run_len})"
            else:
                sev = "high"
                detail = "Stray or disallowed variation selector"
            for idx in run:
                cp = cps[idx]
                findings.append(
                    Finding(
                        category="variation_selector",
                        severity=sev,
                        index=idx,
                        codepoint=f"U+{cp:04X}",
                        char_name=char_name(cp),
                        context=format_context(cps, idx),
                        replacement="",
                        detail=detail,
                    )
                )

    return findings, stripped_indices, max_vs_run


def _emit_homoglyph_finding(
    cps: list[int],
    idx: int,
    ch: str,
    src_script: str,
    severity: Severity,
    target_script: str | None,
    replacement: str | None,
) -> Finding:
    cp = cps[idx]
    if replacement is not None and target_script is not None:
        detail = f"Mixed-script {src_script} lookalike normalized to {target_script} {replacement!r}"
    else:
        detail = f"Ambiguous mixed-script {src_script} lookalike left unmutated"
    return Finding(
        category="homoglyph",
        severity=severity,
        index=idx,
        codepoint=f"U+{cp:04X}",
        char_name=char_name(cp),
        context=format_context(cps, idx),
        replacement=replacement,
        detail=detail,
    )


def _scan_homoglyphs(
    chars: list[str],
    cps: list[int],
    stripped_indices: set[int],
    policy: Policy,
) -> list[Finding]:
    tokens: list[list[tuple[int, str, str]]] = []
    current_token: list[tuple[int, str, str]] = []

    for idx, (ch, cp) in enumerate(zip(chars, cps)):
        if idx in stripped_indices:
            # Bridge over invisible characters removed in pass 1 so p\u200bаypal stays one token.
            continue
        scr = script_of_char(cp)
        if scr is not None:
            current_token.append((idx, ch, scr))
        elif current_token:
            tokens.append(current_token)
            current_token = []
    if current_token:
        tokens.append(current_token)

    findings: list[Finding] = []
    for token in tokens:
        present = {scr for _, _, scr in token}
        if len(present) <= 1:
            continue

        unifying = [
            cand
            for cand in present
            if all(
                scr == cand or ch in CONFUSABLES[(scr, cand)]
                for _, ch, scr in token
            )
        ]

        if len(unifying) == 1:
            target = unifying[0]
            for idx, ch, scr in token:
                if scr != target:
                    rep = CONFUSABLES[(scr, target)][ch]
                    findings.append(
                        _emit_homoglyph_finding(
                            cps, idx, ch, scr, "high", target, rep
                        )
                    )
            continue

        counts = Counter(scr for _, _, scr in token)
        if len(unifying) >= 2:
            ranked = sorted(
                present, key=lambda s: (-counts[s], SCRIPT_PRIORITY[s])
            )
            top = ranked[0]
            runner_up = ranked[1]
            strict_majority = counts[top] > counts[runner_up]
            if strict_majority or policy in ("strict", "llm"):
                for idx, ch, scr in token:
                    if scr != top:
                        rep = CONFUSABLES[(scr, top)][ch]
                        findings.append(
                            _emit_homoglyph_finding(
                                cps, idx, ch, scr, "high", top, rep
                            )
                        )
            else:
                for idx, ch, scr in token:
                    if scr != top:
                        findings.append(
                            _emit_homoglyph_finding(
                                cps, idx, ch, scr, "medium", None, None
                            )
                        )
            continue

        cross_confusable = [
            (idx, ch, scr)
            for idx, ch, scr in token
            if any(
                other != scr and ch in CONFUSABLES[(scr, other)]
                for other in present
            )
        ]
        if not cross_confusable:
            continue

        segments: list[tuple[str, list[tuple[int, str]]]] = []
        for idx, ch, scr in token:
            if not segments or segments[-1][0] != scr:
                segments.append((scr, [(idx, ch)]))
            else:
                segments[-1][1].append((idx, ch))

        if len(segments) == 2:
            (s1, items1), (s2, items2) = segments
            s1_has_unique = any(ch not in CONFUSABLES[(s1, s2)] for _, ch in items1)
            s2_has_unique = any(ch not in CONFUSABLES[(s2, s1)] for _, ch in items2)
            if s1_has_unique and s2_has_unique:
                continue

        dominant = max(present, key=lambda s: (counts[s], -SCRIPT_PRIORITY[s]))
        embedded = [
            (idx, ch, scr)
            for idx, ch, scr in token
            if scr != dominant and ch in CONFUSABLES[(scr, dominant)]
        ]
        to_flag = embedded if embedded else cross_confusable
        for idx, ch, scr in to_flag:
            findings.append(
                _emit_homoglyph_finding(cps, idx, ch, scr, "medium", None, None)
            )

    return findings


def _compute_risk_score(
    findings: list[Finding],
    cps: list[int],
    decoded_tags: tuple[str, ...],
    counts: dict[str, int],
    max_vs_run: int,
) -> int:
    if not findings:
        return 0

    total = 0
    n_tag = counts["unicode_tag"]
    if n_tag > 0:
        tag_score = min(75, 45 + 3 * (n_tag - 1))
        if any(len(s.strip()) >= 4 for s in decoded_tags):
            tag_score += 25
        total += tag_score

    n_exp = sum(
        1
        for f in findings
        if f.category == "bidi_control" and is_bidi_explicit(cps[f.index])
    )
    n_imp = sum(
        1
        for f in findings
        if f.category == "bidi_control" and is_bidi_implicit(cps[f.index])
    )
    if n_exp > 0:
        total += min(80, 40 + 8 * (n_exp - 1))
    if n_imp > 0:
        total += min(35, 15 + 4 * (n_imp - 1))

    n_vs = counts["variation_selector"]
    if n_vs > 0:
        if max_vs_run >= 4:
            total += min(85, 45 + 3 * (n_vs - 1))
        else:
            total += min(40, 15 + 5 * (n_vs - 1))

    n_hg = counts["homoglyph"]
    if n_hg > 0:
        total += min(65, 25 + 10 * (n_hg - 1))

    n_zw = counts["zero_width"]
    if n_zw > 0:
        total += min(45, 15 + 4 * (n_zw - 1))

    return min(100, total)


def _validate_inputs(text: str, policy: Policy) -> None:
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if policy not in VALID_POLICIES:
        raise ValueError(
            f"Unsupported policy {policy!r}; expected one of {VALID_POLICIES}"
        )


def _analyze(
    text: str, policy: Policy
) -> tuple[list[str], list[Finding], tuple[str, ...], int, dict[str, int]]:
    _validate_inputs(text, policy)
    chars = list(text)
    cps = [ord(ch) for ch in chars]
    decoded_tags = _decode_tag_spans(cps)

    inv_findings, stripped_indices, max_vs_run = _scan_invisibles(cps, policy)
    hg_findings = _scan_homoglyphs(chars, cps, stripped_indices, policy)

    findings = sorted(inv_findings + hg_findings, key=lambda f: f.index)
    counts: dict[str, int] = {cat: 0 for cat in CATEGORIES}
    for f in findings:
        counts[f.category] += 1

    score = _compute_risk_score(findings, cps, decoded_tags, counts, max_vs_run)
    return chars, findings, decoded_tags, score, counts


def inspect(text: str, *, policy: Policy = "llm") -> AuditReport:
    """Inspect text for hidden Unicode payloads and homoglyphs without mutating it."""
    chars, findings, decoded_tags, score, counts = _analyze(text, policy)
    return AuditReport(
        text_length=len(chars),
        policy=policy,
        findings=tuple(findings),
        decoded_tags=decoded_tags,
        risk_score=score,
        is_clean=len(findings) == 0,
        counts_by_category=counts,
    )


def sanitize(text: str, policy: Policy = "llm") -> SanitizeResult:
    """Inspect and neutralize hidden Unicode vectors and mixed-script spoofs."""
    chars, findings, decoded_tags, score, counts = _analyze(text, policy)
    replacements = {
        f.index: f.replacement for f in findings if f.replacement is not None
    }
    sanitized = "".join(replacements.get(idx, ch) for idx, ch in enumerate(chars))
    stripped_count = sum(1 for f in findings if f.replacement == "")
    normalized_count = sum(
        1 for f in findings if f.replacement is not None and f.replacement != ""
    )
    kept_count = sum(1 for f in findings if f.replacement is None)
    stats = {
        "total_findings": len(findings),
        "stripped": stripped_count,
        "normalized": normalized_count,
        "kept": kept_count,
        "unicode_tag": counts["unicode_tag"],
        "bidi_control": counts["bidi_control"],
        "zero_width": counts["zero_width"],
        "variation_selector": counts["variation_selector"],
        "homoglyph": counts["homoglyph"],
    }
    return SanitizeResult(
        original=text,
        sanitized=sanitized,
        policy=policy,
        changed=sanitized != text,
        findings=tuple(findings),
        decoded_tags=decoded_tags,
        risk_score=score,
        stats=stats,
    )
