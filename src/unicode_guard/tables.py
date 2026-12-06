"""Immutable Unicode lookup tables and pure codepoint predicates."""

from __future__ import annotations

TAG_START = 0xE0000
TAG_END = 0xE007F
TAG_LANGUAGE = 0xE0001
TAG_CANCEL = 0xE007F
TAG_RAW_WHITESPACE: frozenset[int] = frozenset({0xE0009, 0xE000A, 0xE000D})

BIDI_EXPLICIT: frozenset[int] = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)
BIDI_IMPLICIT: frozenset[int] = frozenset({0x200E, 0x200F, 0x061C})

ZERO_WIDTH_CONTROLS: frozenset[int] = frozenset(
    {0x200B, 0x200C, 0x200D, 0xFEFF, 0x00AD, 0x2060, 0x034F, 0x180E}
)

EMOJI_SINGLETONS: frozenset[int] = frozenset(
    {
        0x00A9,
        0x00AE,
        0x203C,
        0x2049,
        0x2122,
        0x2139,
        0x2194,
        0x2195,
        0x2196,
        0x2197,
        0x2198,
        0x2199,
        0x21A9,
        0x21AA,
        0x25AA,
        0x25AB,
        0x25B6,
        0x25C0,
        0x25FB,
        0x25FC,
        0x25FD,
        0x25FE,
        0x3030,
        0x303D,
        0x3297,
        0x3299,
    }
)

KEYCAP_BASES: frozenset[int] = frozenset({0x0023, 0x002A, *range(0x0030, 0x003A)})

WHITESPACE_CPS: frozenset[int] = frozenset(
    {
        0x0009,
        0x000A,
        0x000B,
        0x000C,
        0x000D,
        0x0020,
        0x0085,
        0x00A0,
        0x1680,
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    }
)

GREEK_NON_LETTERS: frozenset[int] = frozenset(
    {
        0x0375,
        0x0378,
        0x0379,
        0x037E,
        0x0380,
        0x0381,
        0x0382,
        0x0383,
        0x0384,
        0x0385,
        0x0387,
        0x038B,
        0x038D,
        0x03A2,
        0x03F6,
    }
)
CYRILLIC_NON_LETTERS: frozenset[int] = frozenset(range(0x0482, 0x048A))

SCRIPT_PRIORITY: dict[str, int] = {"latin": 0, "cyrillic": 1, "greek": 2}

CYRILLIC_TO_LATIN: dict[str, str] = {
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u0408": "J",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u0405": "S",
    "\u0422": "T",
    "\u0425": "X",
    "\u04ae": "Y",
    "\u051c": "W",
    "\u0430": "a",
    "\u0441": "c",
    "\u0501": "d",
    "\u0435": "e",
    "\u04bb": "h",
    "\u0456": "i",
    "\u0458": "j",
    "\u04cf": "l",
    "\u043e": "o",
    "\u0440": "p",
    "\u0455": "s",
    "\u0475": "v",
    "\u051d": "w",
    "\u0445": "x",
    "\u0443": "y",
}

LATIN_TO_CYRILLIC: dict[str, str] = {
    "A": "\u0410",
    "B": "\u0412",
    "C": "\u0421",
    "E": "\u0415",
    "H": "\u041d",
    "K": "\u041a",
    "M": "\u041c",
    "O": "\u041e",
    "P": "\u0420",
    "T": "\u0422",
    "X": "\u0425",
    "a": "\u0430",
    "c": "\u0441",
    "e": "\u0435",
    "o": "\u043e",
    "p": "\u0440",
    "x": "\u0445",
    "y": "\u0443",
}

GREEK_TO_LATIN: dict[str, str] = {
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03b1": "a",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u03c7": "x",
}

LATIN_TO_GREEK: dict[str, str] = {v: k for k, v in GREEK_TO_LATIN.items()}

CYRILLIC_TO_GREEK: dict[str, str] = {
    "\u0410": "\u0391",
    "\u0412": "\u0392",
    "\u0415": "\u0395",
    "\u041d": "\u0397",
    "\u041a": "\u039a",
    "\u041c": "\u039c",
    "\u041e": "\u039f",
    "\u0420": "\u03a1",
    "\u0422": "\u03a4",
    "\u0425": "\u03a7",
    "\u0430": "\u03b1",
    "\u043e": "\u03bf",
    "\u0440": "\u03c1",
    "\u0445": "\u03c7",
}

GREEK_TO_CYRILLIC: dict[str, str] = {v: k for k, v in CYRILLIC_TO_GREEK.items()}

CONFUSABLES: dict[tuple[str, str], dict[str, str]] = {
    ("cyrillic", "latin"): CYRILLIC_TO_LATIN,
    ("latin", "cyrillic"): LATIN_TO_CYRILLIC,
    ("greek", "latin"): GREEK_TO_LATIN,
    ("latin", "greek"): LATIN_TO_GREEK,
    ("cyrillic", "greek"): CYRILLIC_TO_GREEK,
    ("greek", "cyrillic"): GREEK_TO_CYRILLIC,
}


def is_unicode_tag(cp: int) -> bool:
    return TAG_START <= cp <= TAG_END


def is_bidi_explicit(cp: int) -> bool:
    return cp in BIDI_EXPLICIT


def is_bidi_implicit(cp: int) -> bool:
    return cp in BIDI_IMPLICIT


def is_zero_width(cp: int) -> bool:
    return cp in ZERO_WIDTH_CONTROLS


def is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def is_emoji_modifier(cp: int) -> bool:
    return 0x1F3FB <= cp <= 0x1F3FF


def is_emoji_base(cp: int) -> bool:
    if is_emoji_modifier(cp):
        return False
    return (
        (0x1F300 <= cp <= 0x1FAFF)
        or (0x1F1E6 <= cp <= 0x1F1FF)
        or (0x2600 <= cp <= 0x27BF)
        or (0x2300 <= cp <= 0x23FF)
        or (0x2B00 <= cp <= 0x2BFF)
        or cp in EMOJI_SINGLETONS
    )


def is_cjk_ideograph(cp: int) -> bool:
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0x20000 <= cp <= 0x2A6DF)
    )


def is_rtl_letter(cp: int) -> bool:
    return (
        (0x0590 <= cp <= 0x05FF)
        or (0x0606 <= cp <= 0x06FF and cp != 0x061C)
        or (0x0750 <= cp <= 0x077F)
        or (0x08A0 <= cp <= 0x08FF)
    )


def zwnj_script(cp: int) -> str | None:
    if 0x0600 <= cp <= 0x06FF and cp != 0x061C:
        return "arabic"
    if 0x0900 <= cp <= 0x097F:
        return "devanagari"
    if 0x0980 <= cp <= 0x09FF:
        return "bengali"
    if 0x0D00 <= cp <= 0x0D7F:
        return "malayalam"
    if 0x0D80 <= cp <= 0x0DFF:
        return "sinhala"
    return None


def is_whitespace(cp: int) -> bool:
    return cp in WHITESPACE_CPS or (0x2000 <= cp <= 0x200A)


def script_of_char(cp: int) -> str | None:
    if (0x0041 <= cp <= 0x005A) or (0x0061 <= cp <= 0x007A):
        return "latin"
    if 0x0400 <= cp <= 0x052F and cp not in CYRILLIC_NON_LETTERS:
        return "cyrillic"
    if 0x0370 <= cp <= 0x03FF and cp not in GREEK_NON_LETTERS:
        return "greek"
    return None
