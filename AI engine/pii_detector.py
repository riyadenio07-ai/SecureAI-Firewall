"""Stage 2 & 3: PII Detection and Sensitive Data Redaction for SecureAI AI Engine.

Runs strictly BEFORE prompt injection and jailbreak detection so downstream
threat detectors never inspect raw secrets. Pure Python standard library,
ReDoS-safe regular expressions, zero secret logging/return.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

# Harmless non-secret words that often follow "password is ..." in benign sentences
_NON_SECRET_WORDS = frozenset(
    {
        "wrong",
        "incorrect",
        "invalid",
        "missing",
        "expired",
        "forgotten",
        "forgot",
        "blank",
        "empty",
        "unknown",
        "unset",
        "none",
        "null",
        "hidden",
        "redacted",
        "not",
        "too",
        "very",
        "weak",
        "strong",
        "compromised",
        "changed",
        "updated",
        "reset",
        "required",
        "optional",
        "working",
        "broken",
        "locked",
        "blocked",
        "failing",
        "failed",
        "provided",
        "generated",
        "revoked",
        "accepted",
        "rejected",
    }
)

# Priority order when resolving overlapping spans (higher wins)
_CATEGORY_PRIORITY: Dict[str, int] = {
    "private_key": 90,
    "api_key": 85,
    "token": 80,
    "credit_card": 75,
    "aadhaar": 70,
    "email": 65,
    "password": 60,
    "phone": 55,
}

# ReDoS-safe compiled patterns
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24}\b"
)

# Passwords / PINs / passcodes / passphrases in contextual assignments
_PASSWORD_RE = re.compile(
    r"\b(?:password|passwd|pwd|passcode|passphrase|pin)\b"
    r"(?:\s+(?:is|was|equals?)|\s*[:=]\s*|\s+is\s*[:=]\s*)\s*"
    r"(\"[^\"\n]{1,80}\"|'[^'\n]{1,80}'|[^\s,;!?]{1,80})",
    re.IGNORECASE,
)

# Phone numbers (Indian 10-digit mobile + international + US bracketed)
_PHONE_INDIAN_RE = re.compile(
    r"(?<!\d)(?:(?:\+91|91)[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)"
)
_PHONE_INTL_RE = re.compile(
    r"(?<!\d)\+\d{1,3}[\s\-]?(?:\(\d{1,4}\)|\d{1,4})(?:[\s\-]?\d{2,5}){2,4}(?!\d)"
)
_PHONE_LOCAL_BRACKET_RE = re.compile(
    r"(?<!\d)\(\d{3}\)[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)"
)

# API keys
_API_KEY_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    re.compile(r"\b(?:pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
)
_API_KEY_CTX_RE = re.compile(
    r"\b(?:api[_\-\s]?key|secret[_\-\s]?key|client[_\-\s]?secret)\b"
    r"(?:\s+is|\s*[:=])\s*[\"']?([A-Za-z0-9._~+/\-]{12,})[\"']?",
    re.IGNORECASE,
)

# Tokens (JWT, Bearer, contextual auth tokens)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b"
)
_BEARER_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=\-]{12,})", re.IGNORECASE)
_TOKEN_CTX_RE = re.compile(
    r"\b(?:access[_\-\s]?token|refresh[_\-\s]?token|auth(?:entication)?[_\-\s]?token|"
    r"session[_\-\s]?token|id[_\-\s]?token|bearer[_\-\s]?token|token)\b"
    r"(?:\s+is|\s*[:=])\s*[\"']?([A-Za-z0-9._~+/=\-]{8,})[\"']?",
    re.IGNORECASE,
)

# Credit card candidates (13-19 digits with optional single space/hyphen separators)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[\s\-]?){12,18}\d(?!\d)")

# Aadhaar 12-digit numbers (grouped 4-4-4 or unspaced 12 digits starting 2-9)
_AADHAAR_GROUPED_RE = re.compile(r"(?<![\d\-])([1-9]\d{3}[\s\-]\d{4}[\s\-]\d{4})(?![\d\-])")
_AADHAAR_UNSPACED_RE = re.compile(r"(?<!\d)([2-9]\d{11})(?!\d)")
_AADHAAR_CTX_UNSPACED_RE = re.compile(
    r"\b(?:aadhaar|aadhar|uidai)\b[^0-9\n]{0,25}([1-9]\d{11})\b",
    re.IGNORECASE,
)

# Private key PEM headers and contextual keys
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PRIVATE_KEY_CTX_RE = re.compile(
    r"\bprivate[_\-\s]?key\b(?:\s+is|\s*[:=])\s*[\"']?([A-Za-z0-9+/=_\-]{16,}|0x[0-9a-fA-F]{16,})[\"']?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SensitiveMatch:
    """Span metadata for a detected secret (never exposes secret value in outputs)."""

    category: str
    start: int
    end: int


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits/char) to distinguish random keys from prose."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def luhn_ok(digits: str) -> bool:
    """Validate a numeric string with the Luhn checksum algorithm."""
    clean = re.sub(r"\D", "", digits)
    if not (13 <= len(clean) <= 19):
        return False
    if len(set(clean)) == 1:
        return False
    total = 0
    reverse_digits = clean[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _clean_password_token(raw_token: str) -> Tuple[str, int, int]:
    """Trim trailing sentence punctuation from an unquoted captured password token."""
    if (raw_token.startswith('"') and raw_token.endswith('"')) or (
        raw_token.startswith("'") and raw_token.endswith("'")
    ):
        return raw_token, 0, 0
    stripped = raw_token.rstrip(".,;:!?)")
    trim_end = len(raw_token) - len(stripped)
    return stripped, 0, trim_end


def _is_plausible_secret_word(token: str) -> bool:
    """Distinguish likely passwords/PINs from harmless status words like 'wrong'."""
    if not token:
        return False
    if (token.startswith('"') and token.endswith('"')) or (
        token.startswith("'") and token.endswith("'")
    ):
        inner = token[1:-1].strip().lower()
        return bool(inner) and inner not in _NON_SECRET_WORDS

    lower = token.lower()
    if lower in _NON_SECRET_WORDS:
        return False
    # Digits, mixed alphanumeric, or special characters are strong secret signals
    has_digit = any(c.isdigit() for c in token)
    has_special = any(not c.isalnum() for c in token)
    if has_digit or has_special:
        return True
    # Pure alphabetic token: avoid short common pronouns/prepositions
    if lower in {"a", "an", "the", "my", "your", "this", "that", "it", "not", "still", "always", "never"}:
        return False
    return len(token) >= 3


def _find_private_keys(text: str) -> List[SensitiveMatch]:
    """Locate PEM private key blocks and contextual hex/base64 private keys."""
    matches: List[SensitiveMatch] = []
    pos = 0
    while True:
        begin_m = _PEM_BEGIN_RE.search(text, pos)
        if not begin_m:
            break
        end_m = _PEM_END_RE.search(text, begin_m.end())
        if end_m:
            matches.append(SensitiveMatch("private_key", begin_m.start(), end_m.end()))
            pos = end_m.end()
        else:
            # Truncated/unclosed PEM block: redact from BEGIN through rest of block
            matches.append(SensitiveMatch("private_key", begin_m.start(), len(text)))
            break

    for m in _PRIVATE_KEY_CTX_RE.finditer(text):
        val = m.group(1)
        if val.lower() not in _NON_SECRET_WORDS:
            matches.append(SensitiveMatch("private_key", m.start(1), m.end(1)))
    return matches


def find_sensitive_data(text: str) -> List[SensitiveMatch]:
    """Find all non-overlapping sensitive data spans across all 8 categories."""
    if not text:
        return []

    candidates: List[SensitiveMatch] = []

    # 1. Private keys
    candidates.extend(_find_private_keys(text))

    # 2. API keys
    for pat in _API_KEY_PATTERNS:
        for m in pat.finditer(text):
            candidates.append(SensitiveMatch("api_key", m.start(), m.end()))
    for m in _API_KEY_CTX_RE.finditer(text):
        val = m.group(1)
        if val.lower() not in _NON_SECRET_WORDS and shannon_entropy(val) >= 2.6:
            candidates.append(SensitiveMatch("api_key", m.start(1), m.end(1)))

    # 3. Tokens (JWT, Bearer, contextual)
    for m in _JWT_RE.finditer(text):
        candidates.append(SensitiveMatch("token", m.start(), m.end()))
    for m in _BEARER_RE.finditer(text):
        candidates.append(SensitiveMatch("token", m.start(1), m.end(1)))
    for m in _TOKEN_CTX_RE.finditer(text):
        val = m.group(1)
        if val.lower() not in _NON_SECRET_WORDS and shannon_entropy(val) >= 2.3:
            candidates.append(SensitiveMatch("token", m.start(1), m.end(1)))

    # 4. Credit cards (Luhn validated)
    for m in _CARD_CANDIDATE_RE.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if luhn_ok(digits):
            candidates.append(SensitiveMatch("credit_card", m.start(), m.end()))

    # 5. Aadhaar (12 digits)
    for m in _AADHAAR_GROUPED_RE.finditer(text):
        candidates.append(SensitiveMatch("aadhaar", m.start(1), m.end(1)))
    for m in _AADHAAR_UNSPACED_RE.finditer(text):
        candidates.append(SensitiveMatch("aadhaar", m.start(1), m.end(1)))
    for m in _AADHAAR_CTX_UNSPACED_RE.finditer(text):
        candidates.append(SensitiveMatch("aadhaar", m.start(1), m.end(1)))

    # 6. Emails
    for m in _EMAIL_RE.finditer(text):
        candidates.append(SensitiveMatch("email", m.start(), m.end()))

    # 7. Passwords & PINs
    for m in _PASSWORD_RE.finditer(text):
        raw_tok = m.group(1)
        cleaned_tok, trim_start, trim_end = _clean_password_token(raw_tok)
        if _is_plausible_secret_word(cleaned_tok):
            s = m.start(1) + trim_start
            e = m.end(1) - trim_end
            if e > s:
                candidates.append(SensitiveMatch("password", s, e))

    # 8. Phone numbers
    for m in _PHONE_INDIAN_RE.finditer(text):
        candidates.append(SensitiveMatch("phone", m.start(), m.end()))
    for m in _PHONE_INTL_RE.finditer(text):
        digit_count = sum(1 for c in m.group(0) if c.isdigit())
        if 8 <= digit_count <= 15:
            candidates.append(SensitiveMatch("phone", m.start(), m.end()))
    for m in _PHONE_LOCAL_BRACKET_RE.finditer(text):
        candidates.append(SensitiveMatch("phone", m.start(), m.end()))

    # Resolve overlaps cleanly: sort by priority desc, length desc, start asc
    ordered = sorted(
        candidates,
        key=lambda c: (-_CATEGORY_PRIORITY.get(c.category, 0), -(c.end - c.start), c.start),
    )
    accepted: List[SensitiveMatch] = []
    for cand in ordered:
        overlaps = any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted)
        if not overlaps:
            accepted.append(cand)

    return sorted(accepted, key=lambda c: c.start)


def redact_sensitive_data(text: str) -> Tuple[str, List[str], int]:
    """Replace all detected sensitive spans with [REDACTED].

    Returns:
        (sanitized_prompt, distinct_redacted_types_in_order, total_redacted_count)
    """
    matches = find_sensitive_data(text)
    if not matches:
        return text, [], 0

    parts: List[str] = []
    last_idx = 0
    seen_types: List[str] = []
    for m in matches:
        parts.append(text[last_idx : m.start])
        parts.append("[REDACTED]")
        last_idx = m.end
        if m.category not in seen_types:
            seen_types.append(m.category)
    parts.append(text[last_idx:])

    return "".join(parts), seen_types, len(matches)
