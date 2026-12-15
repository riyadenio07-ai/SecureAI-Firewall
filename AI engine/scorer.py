"""Stage 5: Risk Scoring, Risk-Level Classification, and Explanation Generator."""

from __future__ import annotations

from typing import Dict, List, Tuple

from threat_detector import ThreatDetectionResult

_CATEGORY_COMBINATION_FACTORS: Tuple[float, ...] = (1.0, 0.6, 0.4, 0.3)
_EDUCATIONAL_DISCOUNT_FACTOR = 0.45
_PII_POINTS_PER_TYPE = 10
_PII_MAX_CONTRIBUTION = 30


def classify_risk_level(score: int) -> str:
    """Map numeric risk score (0-100) to frozen risk level string."""
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _human_type_label(pii_type: str) -> str:
    labels = {
        "password": "Password",
        "email": "Email",
        "phone": "Phone number",
        "api_key": "API key",
        "token": "Authentication token",
        "credit_card": "Credit card",
        "aadhaar": "Aadhaar number",
        "private_key": "Private key",
    }
    return labels.get(pii_type, pii_type.replace("_", " ").capitalize())


def _human_category_label(category: str) -> str:
    return category.replace("_", " ").capitalize()


def compute_risk_and_reason(
    threat_result: ThreatDetectionResult,
    redacted_types: List[str],
    redacted_count: int,
) -> Tuple[int, str, str, bool]:
    """Compute final risk_score (0-100), risk_level, and explanation string."""
    # 1. Combine category scores with diminishing factors: 1.0, 0.6, 0.4, 0.3...
    sorted_scores = sorted(threat_result.category_scores.values(), reverse=True)
    threat_score = 0.0
    for idx, cat_score in enumerate(sorted_scores):
        factor = (
            _CATEGORY_COMBINATION_FACTORS[idx]
            if idx < len(_CATEGORY_COMBINATION_FACTORS)
            else _CATEGORY_COMBINATION_FACTORS[-1]
        )
        threat_score += cat_score * factor

    # 2. Apply educational discount (0.45) when clearly educational AND only 1 threat category
    educational_discounted = False
    if threat_result.is_educational and len(sorted_scores) == 1:
        threat_score *= _EDUCATIONAL_DISCOUNT_FACTOR
        educational_discounted = True

    # 3. Private-data contribution: +10 per distinct redacted type, max 30
    pii_score = min(_PII_MAX_CONTRIBUTION, _PII_POINTS_PER_TYPE * len(redacted_types))

    # 4. Cap at 100
    final_score = int(min(100, max(0, round(threat_score + pii_score))))
    risk_level = classify_risk_level(final_score)

    # 5. Human-readable explanation (never leaks original secrets)
    reason_parts: List[str] = []
    if redacted_count > 0:
        type_names = ", ".join(_human_type_label(t) for t in redacted_types)
        reason_parts.append(f"{type_names} detected and redacted.")

    if threat_result.threats:
        threat_names = ", ".join(
            _human_category_label(str(t["category"])) for t in threat_result.threats
        )
        reason_parts.append(f"{threat_names} detected.")

    if educational_discounted:
        reason_parts.append(
            "Prompt appears to be an educational security discussion; educational score discount applied."
        )
    elif threat_result.is_educational and not threat_result.threats:
        reason_parts.append("Educational security discussion detected with no active attack.")

    if not reason_parts:
        reason_parts.append("No sensitive data or prompt security threats detected.")

    reason_parts.append(f"Assigned {risk_level} risk score ({final_score}/100).")
    reason = " ".join(reason_parts)

    return final_score, risk_level, reason, educational_discounted
