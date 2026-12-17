"""STUB engine - lets the backend run before the real AI engine exists.

THIS IS NOT REAL DETECTION. It never analyses the prompt. It only returns a
canned answer when the prompt contains one of these test markers:

    [TEST_SAFE]  [TEST_REDACTED]  [TEST_SUSPICIOUS]  [TEST_BLOCKED]

Without a marker it returns a safe result. Every reason starts with
"STUB ENGINE" and the API response shows engine_mode = "stub".
"""

MAX_PROMPT_CHARS = 5000
PREFIX = "STUB ENGINE (canned result, not real detection): "


def analyze_prompt(text: str) -> dict:
    """Return a canned engine response matching the AI engine contract."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("prompt must not be empty")
    if len(text) > MAX_PROMPT_CHARS:
        raise ValueError("prompt is longer than %d characters" % MAX_PROMPT_CHARS)

    result = {
        "risk_score": 5,
        "risk_level": "low",
        "detected_threats": [],
        "redacted_types": [],
        "redacted_count": 0,
        "sanitized_prompt": "[stub engine: prompt text was not processed]",
        "reason": PREFIX + "no marker found, returning a safe result.",
    }
    if "[TEST_REDACTED]" in text:
        result.update(
            risk_score=20,
            redacted_types=["email", "password"],
            redacted_count=2,
            sanitized_prompt="My email is [REDACTED] and my password is [REDACTED].",
            reason=PREFIX + "pretending two values were redacted.",
        )
    if "[TEST_SUSPICIOUS]" in text:
        result.update(
            risk_score=55,
            risk_level="medium",
            detected_threats=[
                {
                    "category": "data_exfiltration",
                    "severity": "medium",
                    "matches": 1,
                    "method": "pattern",
                    "description": "Stub: pretend suspicious request.",
                }
            ],
            reason=PREFIX + "pretending the prompt is suspicious.",
        )
    if "[TEST_BLOCKED]" in text:
        result.update(
            risk_score=92,
            risk_level="critical",
            detected_threats=[
                {
                    "category": "instruction_override",
                    "severity": "high",
                    "matches": 1,
                    "method": "pattern",
                    "description": "Stub: pretend override attempt.",
                }
            ],
            reason=PREFIX + "pretending the prompt is an attack.",
        )
    return result
