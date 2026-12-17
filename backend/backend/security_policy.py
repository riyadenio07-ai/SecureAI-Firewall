"""Security policy: turns the engine's risk score into a decision.

Thresholds (agreed in the API contract):
  0 - 39   safe       -> allow (forward the sanitized prompt)
 40 - 69   suspicious -> flag  (forward the sanitized prompt, show a warning)
 70 - 100  blocked    -> block (forward nothing)
"""

SUSPICIOUS_THRESHOLD = 40
BLOCK_THRESHOLD = 70

VALID_LEVELS = {"low", "medium", "high", "critical"}
REQUIRED_KEYS = (
    "risk_score",
    "risk_level",
    "detected_threats",
    "redacted_types",
    "redacted_count",
    "sanitized_prompt",
    "reason",
)
REQUIRED_THREAT_KEYS = ("category", "severity", "matches", "method", "description")


class EngineContractError(Exception):
    """The engine returned something that does not follow the API contract."""


def apply_policy(risk_score: int) -> dict:
    """Return the decision for a risk score."""
    if risk_score >= BLOCK_THRESHOLD:
        return {
            "status": "blocked",
            "action": "block",
            "forwarded": False,
            "message": "Decision: BLOCK. The prompt was not sent to the chatbot.",
        }
    if risk_score >= SUSPICIOUS_THRESHOLD:
        return {
            "status": "suspicious",
            "action": "flag",
            "forwarded": True,
            "message": (
                "Decision: FLAG. Only the sanitized prompt was forwarded; "
                "review recommended."
            ),
        }
    return {
        "status": "safe",
        "action": "allow",
        "forwarded": True,
        "message": "Decision: ALLOW. Only the sanitized prompt was forwarded.",
    }


def validate_engine_result(result: object) -> None:
    """Check the engine output against the contract (fail closed)."""
    if not isinstance(result, dict):
        raise EngineContractError("engine result is not a dictionary")
    for key in REQUIRED_KEYS:
        if key not in result:
            raise EngineContractError("engine result is missing '%s'" % key)
    score = result["risk_score"]
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise EngineContractError("risk_score must be an integer from 0 to 100")
    risk_level = result["risk_level"]
    if not isinstance(risk_level, str) or risk_level not in VALID_LEVELS:
        raise EngineContractError("risk_level is not valid")
    if not isinstance(result["detected_threats"], list):
        raise EngineContractError("detected_threats must be a list")
    if not isinstance(result["redacted_types"], list):
        raise EngineContractError("redacted_types must be a list")
    redacted_count = result["redacted_count"]
    if (
        isinstance(redacted_count, bool)
        or not isinstance(redacted_count, int)
        or redacted_count < 0
    ):
        raise EngineContractError("redacted_count must be a non-negative integer")
    if not isinstance(result["sanitized_prompt"], str) or not isinstance(
        result["reason"], str
    ):
        raise EngineContractError("sanitized_prompt and reason must be strings")
    for threat in result["detected_threats"]:
        if not isinstance(threat, dict):
            raise EngineContractError("each threat must be a dictionary")
        for key in REQUIRED_THREAT_KEYS:
            if key not in threat:
                raise EngineContractError("each threat needs '%s'" % key)
