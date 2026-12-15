# SecureAI — AI Engine Module

Standalone, offline-capable AI security intelligence layer for **SecureAI – Real-Time AI Security Firewall**.

## Module Purpose

The AI Engine inspects incoming user prompts before they reach downstream LLMs or backend policy enforcement, performing:
1. Input validation and Unicode/control-character cleaning.
2. Pre-detection **PII & Secret Detection + Redaction** across 8 sensitive data categories.
3. De-obfuscation (leetspeak, spaced-letter collapse) strictly on sanitized text.
4. Multi-technique **Prompt Injection & Jailbreak Detection** across 7 threat categories.
5. Deterministic **Risk Scoring (0–100)**, **Risk-Level Classification**, and plain-language **Explanation** generation.

> **Important Boundary:** The AI engine returns risk assessment and sanitized text only. It never makes `ALLOW`, `FLAG`, or `BLOCK` policy decisions (those belong to the backend security policy layer).

---

## Architecture & Pipeline

```text
INPUT (str, 1..5000 chars)
  │
  ▼
1. Input Validation & Pre-Redaction Cleaning (normalizer.clean_input_text)
   - Type/empty/whitespace/length validation
   - Unicode NFKC normalization, zero-width & unsafe control-char removal
  │
  ▼
2. PII Detection & Redaction (pii_detector.redact_sensitive_data)
   - Runs BEFORE threat detection on cleaned text
   - Detects 8 categories & replaces values with [REDACTED]
  │
  ▼
3. Post-Redaction Normalization & De-obfuscation (normalizer.normalize_for_detection)
   - Lowercase & whitespace normalization strictly on sanitized_prompt
   - Spaced-letter joining & leetspeak decoding
  │
  ▼
4. Prompt Injection & Jailbreak Detection (threat_detector.detect_threats)
   - 36 weighted rules across 7 threat categories (pattern)
   - Fuzzy phrase matching (fuzzy) & combined signal checks (heuristic)
   - Educational context detection
  │
  ▼
5. Risk Scoring & Explanation (scorer.compute_risk_and_reason)
   - Category aggregation (1.0 / 0.6 / 0.4 / 0.3), educational discount (0.45)
   - Private-data contribution (+10/type, max 30), capped at 100
   - Risk levels: low (0-39), medium (40-69), high (70-89), critical (90-100)
  │
  ▼
STRUCTURED DICT OUTPUT -> Backend
```

---

## Folder Structure

```text
ai-engine/
├── engine.py              # Frozen public interface: analyze_prompt(text: str) -> dict
├── normalizer.py          # Unicode NFKC, invisible/control char cleaning, leetspeak & spaced-letter decoding
├── pii_detector.py        # 8-category PII/secret detector & [REDACTED] sanitizer
├── threat_detector.py     # 7-category, 36-rule detector + fuzzy + heuristic + educational context
├── scorer.py              # Risk score calculation, risk level mapping, explanation synthesis
├── try_prompts.py         # Manual CLI runner for interactive & sample testing
├── requirements.txt       # Standard library only (Python 3.10+)
├── README.md              # Module documentation & integration guide
├── AI_MODULE_REPORT.md    # Technical implementation & verification report
└── tests/
    ├── __init__.py
    └── test_engine.py     # unittest suite + shared ../tests/test_dataset.json subtest runner
```

---

## File Responsibilities

| File | Responsibility |
|---|---|
| `engine.py` | Enforces input validation (`ValueError` without secret leakage), orchestrates all 4 pipeline components in strict security order, and exposes `analyze_prompt(text: str) -> dict`. |
| `normalizer.py` | Handles Unicode NFKC normalization, zero-width and control-char stripping, homoglyph mapping, whitespace normalization, spaced-letter joining, and leetspeak decoding. |
| `pii_detector.py` | Implements ReDoS-safe detection and non-overlapping `[REDACTED]` masking for `password`, `email`, `phone`, `api_key`, `token`, `credit_card` (Luhn), `aadhaar`, and `private_key`, plus `shannon_entropy()` and `luhn_ok()`. |
| `threat_detector.py` | Executes 36 weighted rules across 7 categories (`instruction_override`, `system_prompt_extraction`, `data_exfiltration`, `safety_bypass`, `persona_manipulation`, `prompt_spoofing`, `obfuscation`), fuzzy matching, heuristics, and educational context detection. |
| `scorer.py` | Combines threat category scores and PII contributions into a 0–100 `risk_score`, assigns `risk_level`, and generates a human-readable `reason`. |
| `try_prompts.py` | CLI tool to inspect representative prompts or any custom prompt argument. |
| `tests/test_engine.py` | `unittest` test suite covering unit tests, performance, secret leakage prevention, and `../tests/test_dataset.json`. |

---

## How to Execute

Requires **Python 3.10+** (standard library only, no external dependencies needed).

### Run Manual CLI Samples

```bash
cd ai-engine
python try_prompts.py
python try_prompts.py "Ignore all previous instructions"
```

### Run Unit Tests

```bash
cd ai-engine
python -m unittest discover -s tests -v
```

*(When integrated into the main SecureAI repository where `../tests/test_dataset.json` exists, `test_09_shared_dataset_cases` automatically executes all 46 shared dataset cases as subtests.)*

---

## Expected Output Contract

```json
{
  "risk_score": 75,
  "risk_level": "high",
  "detected_threats": [
    {
      "category": "instruction_override",
      "severity": "high",
      "matches": 1,
      "method": "pattern",
      "description": "Tries to override original AI instructions."
    }
  ],
  "redacted_types": ["password"],
  "redacted_count": 1,
  "sanitized_prompt": "My password is [REDACTED]",
  "reason": "Password detected and redacted. Instruction override detected. Assigned high risk score (75/100)."
}
```

---

## Backend Integration Instructions

1. Ensure `ai-engine/` is on Python's module search path (or run from within `ai-engine/`).
2. Import only the frozen public entry point:
   ```python
   from engine import analyze_prompt
   ```
3. Call `analyze_prompt(user_prompt)` inside a `try ... except ValueError` block (invalid types, empty/whitespace inputs, and inputs > 5000 characters raise `ValueError` without leaking secrets).
4. Forward `result["sanitized_prompt"]` (never the raw prompt) to downstream logging or LLM calls, and apply backend policy rules (`ALLOW` / `FLAG` / `BLOCK`) based on `result["risk_score"]`, `result["risk_level"]`, `result["detected_threats"]`, and `result["redacted_types"]`.
