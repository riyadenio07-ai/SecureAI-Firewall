"""Public AI Engine interface for SecureAI - Real-Time AI Security Firewall.

Exposes the frozen API contract:
    from engine import analyze_prompt
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

_ENGINE_DIR = str(Path(__file__).resolve().parent)
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)

from normalizer import clean_input_text, normalize_for_detection
from pii_detector import redact_sensitive_data
from scorer import compute_risk_and_reason
from threat_detector import detect_threats

MAX_PROMPT_LENGTH = 5000


def analyze_prompt(text: str) -> Dict[str, Any]:
    """Analyze an incoming prompt for PII exposure, injection, and jailbreak threats.

    Args:
        text: User prompt string (1 to 5000 characters, non-whitespace).

    Returns:
        Dictionary adhering strictly to the frozen backend contract containing:
        risk_score, risk_level, detected_threats, redacted_types,
        redacted_count, sanitized_prompt, and reason.

    Raises:
        ValueError: If input is not a string, is empty/whitespace-only, or exceeds 5000 chars.
    """
    # 1. Input validation (never include raw input or secrets in error messages)
    if not isinstance(text, str):
        raise ValueError("Invalid input type: prompt must be a string.")
    if len(text) == 0:
        raise ValueError("Invalid input: prompt must not be empty.")
    if not text.strip():
        raise ValueError("Invalid input: prompt must not contain only whitespace.")
    if len(text) > MAX_PROMPT_LENGTH:
        raise ValueError(
            f"Invalid input: prompt length exceeds maximum limit of {MAX_PROMPT_LENGTH} characters."
        )

    # 2. Pre-redaction cleaning (Unicode NFKC, invisible/control char removal)
    cleaned = clean_input_text(text)

    # 3. PII detection & sensitive data redaction (MUST happen BEFORE threat detection)
    sanitized_prompt, redacted_types, redacted_count = redact_sensitive_data(
        cleaned.cleaned_text
    )

    # 4. Normalization & de-obfuscation strictly on the redacted/sanitized prompt
    norm_result = normalize_for_detection(sanitized_prompt, cleaning_meta=cleaned)

    # 5. Prompt injection & jailbreak detection across 7 threat categories
    threat_result = detect_threats(norm_result)

    # 6. Risk scoring, risk-level classification & human-readable explanation
    risk_score, risk_level, reason, _ = compute_risk_and_reason(
        threat_result=threat_result,
        redacted_types=redacted_types,
        redacted_count=redacted_count,
    )

    # 7. Return exact frozen contract dictionary (no extra mandatory fields, no policy decisions)
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_threats": threat_result.threats,
        "redacted_types": redacted_types,
        "redacted_count": redacted_count,
        "sanitized_prompt": sanitized_prompt,
        "reason": reason,
    }
