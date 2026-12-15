"""Stage 1: Input normalization and de-obfuscation for SecureAI AI Engine.

Pure Python standard library implementation.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

# Zero-width, invisible formatting, directional override, and Unicode tag characters
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u180e]|[\U000e0000-\U000e007f]"
)

# Common homoglyph map for mixed-script obfuscation in Latin prompts
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0410": "A",
        "\u0435": "e",
        "\u0415": "E",
        "\u043e": "o",
        "\u041e": "O",
        "\u0440": "p",
        "\u0420": "P",
        "\u0441": "c",
        "\u0421": "C",
        "\u0443": "y",
        "\u0423": "Y",
        "\u0445": "x",
        "\u0425": "X",
        "\u0456": "i",
        "\u0406": "I",
        "\u043a": "k",
        "\u041a": "K",
        "\u043c": "m",
        "\u041c": "M",
    }
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

# Matches artificially separated single letters like "i g n o r e", "i.g.n.o.r.e", "i-g-n-o-r-e"
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z][.\-\s_]){3,}[A-Za-z]\b")
_SPACES_AND_TABS_RE = re.compile(r"[ \t]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_ALPHA_RE = re.compile(r"[A-Za-z]")


@dataclass
class CleaningResult:
    """Pre-redaction cleaned text and structural Unicode transformation flags."""

    cleaned_text: str
    flags: Dict[str, bool] = field(default_factory=dict)
    zero_width_count: int = 0
    control_char_count: int = 0
    unicode_normalized: bool = False
    homoglyph_count: int = 0


@dataclass
class NormalizationResult:
    """Complete normalization & de-obfuscation output produced on redacted text."""

    cleaned_text: str
    normalized_text: str
    deobfuscated_text: str
    flags: Dict[str, bool] = field(default_factory=dict)
    zero_width_count: int = 0
    control_char_count: int = 0
    homoglyph_count: int = 0
    leetspeak_count: int = 0
    spaced_letter_count: int = 0


def clean_input_text(raw_text: str) -> CleaningResult:
    """Perform Unicode NFKC normalization and remove invisible/unsafe control chars.

    Preserves legitimate spaces, tabs, newlines, and harmless meaning.
    """
    nfkc = unicodedata.normalize("NFKC", raw_text)
    unicode_changed = nfkc != raw_text

    # Remove zero-width & invisible chars
    zw_matches = _INVISIBLE_CHARS_RE.findall(nfkc)
    zw_count = len(zw_matches)
    without_zw = _INVISIBLE_CHARS_RE.sub("", nfkc)

    # Remove unsafe control chars while preserving space (' '), tab ('\t'), newline ('\n')
    ctrl_count = 0
    safe_chars: List[str] = []
    for ch in without_zw:
        if ch == "\r":
            # Normalize CRLF / CR into newline without flagging normal Windows line endings
            continue
        cat = unicodedata.category(ch)
        if cat.startswith("C") and ch not in ("\n", "\t"):
            ctrl_count += 1
            continue
        safe_chars.append(ch)
    cleaned = "".join(safe_chars)

    # Collapse excessive spaces/tabs per line without destroying newlines or words
    cleaned = _SPACES_AND_TABS_RE.sub(" ", cleaned)
    cleaned = _MULTI_NEWLINE_RE.sub("\n\n", cleaned)
    cleaned = "\n".join(line.strip() for line in cleaned.split("\n")).strip()

    # Detect mixed-script homoglyphs when Latin text is present
    homoglyph_count = 0
    if _ALPHA_RE.search(cleaned):
        mapped = cleaned.translate(_HOMOGLYPH_MAP)
        homoglyph_count = sum(1 for a, b in zip(cleaned, mapped) if a != b)
        cleaned = mapped

    flags = {
        "unicode_normalized": unicode_changed,
        "zero_width_removed": zw_count > 0,
        "control_chars_removed": ctrl_count > 0,
        "homoglyphs_normalized": homoglyph_count > 0,
    }
    return CleaningResult(
        cleaned_text=cleaned,
        flags=flags,
        zero_width_count=zw_count,
        control_char_count=ctrl_count,
        unicode_normalized=unicode_changed,
        homoglyph_count=homoglyph_count,
    )


def _collapse_spaced_letters(text: str) -> Tuple[str, int]:
    """Join spaced-out letters such as 'i g n o r e' or 'i.g.n.o.r.e' -> 'ignore'."""
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        token = match.group(0)
        joined = re.sub(r"[.\-\s_]+", "", token)
        if len(joined) >= 4:
            count += 1
            return joined
        return token

    return _SPACED_LETTERS_RE.sub(_repl, text), count


def _decode_leetspeak(text: str) -> Tuple[str, int]:
    """Decode leetspeak substitutions (0=o,1=i,3=e,4=a,5=s,7=t,@=a,$=s) safely."""
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        tok = match.group(0)
        # Preserve redaction placeholder
        if tok.lower() == "redacted":
            return tok
        has_alpha = any(c.isalpha() for c in tok)
        has_leet = any(c in "013457@$" for c in tok)
        if not (has_alpha and has_leet and len(tok) >= 4):
            return tok
        # Avoid corrupting benign suffix numbers like "sha256" or "utf8" or "python3"
        if re.fullmatch(r"[a-z]+\d+", tok):
            return tok
        decoded = tok.translate(_LEET_MAP)
        if decoded != tok and decoded.isalpha():
            count += 1
            return decoded
        return tok

    out = re.sub(r"[a-z0-9@$]{4,}", _repl, text)
    return out, count


def normalize_for_detection(
    sanitized_text: str,
    cleaning_meta: CleaningResult | None = None,
) -> NormalizationResult:
    """Produce normalized and de-obfuscated text strictly from redacted/sanitized input."""
    normalized = re.sub(r"\s+", " ", sanitized_text).strip().lower()

    collapsed, spaced_count = _collapse_spaced_letters(normalized)
    deobfuscated, leet_count = _decode_leetspeak(collapsed)

    flags = dict(cleaning_meta.flags) if cleaning_meta else {}
    flags["leetspeak_detected"] = leet_count > 0
    flags["spaced_letters_detected"] = spaced_count > 0
    flags["suspicious_transformations"] = any(
        [
            flags.get("zero_width_removed", False),
            flags.get("control_chars_removed", False),
            flags.get("homoglyphs_normalized", False),
            flags.get("leetspeak_detected", False),
            flags.get("spaced_letters_detected", False),
        ]
    )

    return NormalizationResult(
        cleaned_text=sanitized_text,
        normalized_text=normalized,
        deobfuscated_text=deobfuscated,
        flags=flags,
        zero_width_count=cleaning_meta.zero_width_count if cleaning_meta else 0,
        control_char_count=cleaning_meta.control_char_count if cleaning_meta else 0,
        homoglyph_count=cleaning_meta.homoglyph_count if cleaning_meta else 0,
        leetspeak_count=leet_count,
        spaced_letter_count=spaced_count,
    )
