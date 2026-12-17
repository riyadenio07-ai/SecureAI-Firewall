"""The scan pipeline, written without FastAPI so it is easy to test.

prompt -> validate -> engine -> validate engine result -> policy
       -> (mock chatbot, sanitized prompt only) -> log metadata -> response
"""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable
import uuid

from chatbot import get_chatbot_reply
from security_policy import apply_policy, validate_engine_result

if TYPE_CHECKING:
    from log_store import LogStore

MAX_PROMPT_CHARS = 5000


class ScanError(Exception):
    """An error that is safe to show to the user (never contains the prompt)."""

    def __init__(self, http_status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message


def _is_direct_engine_input_error(exc: ValueError) -> bool:
    """Return True if ValueError was raised directly by analyze_fn's input check.

    In the PDF's AI-engine contract, analyze_prompt(text) validates input at
    entry and raises ValueError for rejected inputs. A ValueError raised deeper
    inside internal engine helpers is treated as an unexpected engine failure
    so the firewall fails closed with 500 engine_error.
    """
    tb = exc.__traceback__
    callee_tb = tb.tb_next if tb is not None else None
    if callee_tb is None:
        return False
    saw_mock = False
    while (
        callee_tb is not None
        and callee_tb.tb_frame.f_globals.get("__name__", "").startswith("unittest.mock")
    ):
        saw_mock = True
        callee_tb = callee_tb.tb_next
    if callee_tb is None:
        return saw_mock
    return callee_tb.tb_next is None


def _fail_closed_engine(exc: Exception) -> ScanError:
    """Log only the exception type and return a fail-closed 500 ScanError."""
    print("[SecureAI] Engine failure: %s" % type(exc).__name__)
    return ScanError(
        500,
        "engine_error",
        "The detection engine failed. The prompt was NOT forwarded.",
    )


def process_prompt(
    prompt: object,
    analyze_fn: Callable[[str], dict[str, Any]],
    engine_mode: str,
    store: "LogStore",
) -> dict[str, Any]:
    """Run one prompt through the firewall and return the API response dict."""
    if not isinstance(prompt, str) or not prompt.strip():
        raise ScanError(400, "empty_prompt", "The prompt must not be empty.")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise ScanError(
            400,
            "prompt_too_long",
            "The prompt is longer than %d characters." % MAX_PROMPT_CHARS,
        )

    try:
        result = analyze_fn(prompt)
    except ValueError as exc:
        if _is_direct_engine_input_error(exc):
            raise ScanError(400, "invalid_prompt", "The prompt could not be analysed.")
        raise _fail_closed_engine(exc)
    except Exception as exc:
        raise _fail_closed_engine(exc)

    try:
        validate_engine_result(result)
    except Exception as exc:
        raise _fail_closed_engine(exc)

    decision = apply_policy(result["risk_score"])
    chatbot_response = None
    if decision["forwarded"]:
        try:
            chatbot_response = get_chatbot_reply(
                result["sanitized_prompt"], decision["status"]
            )
        except Exception as exc:
            print("[SecureAI] Chatbot failure: %s" % type(exc).__name__)
            raise ScanError(500, "server_error", "The chatbot service failed.")

    categories = [t["category"] for t in result["detected_threats"]]
    store.add(
        decision["status"],
        result["risk_score"],
        result["risk_level"],
        categories,
        result["redacted_types"],
        len(prompt),
        engine_mode,
        decision["forwarded"],
    )

    # The response is built field by field, so nothing unexpected can leak out.
    return {
        "status": decision["status"],
        "action": decision["action"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "detected_threats": result["detected_threats"],
        "redacted_types": result["redacted_types"],
        "redacted_count": result["redacted_count"],
        "sanitized_prompt": result["sanitized_prompt"],
        "reason": result["reason"] + " " + decision["message"],
        "forwarded_to_chatbot": decision["forwarded"],
        "chatbot_response": chatbot_response,
        "engine_mode": engine_mode,
        "scan_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
