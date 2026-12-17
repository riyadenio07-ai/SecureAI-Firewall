"""Startup, health-check, and centralized error handling tests."""

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.exceptions import SecureAIError
from app.main import app, create_app


def test_health_check_returns_ok() -> None:
    """Verify the `/health` endpoint returns HTTP 200 and expected metadata."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "SecureAI – Real-Time AI Security Firewall"
    assert payload["version"] == "0.1.0"
    assert payload["environment"] == "development"


def test_unknown_route_uses_centralized_http_error_format() -> None:
    """Verify HTTP 404 responses follow the centralized error envelope."""
    with TestClient(app) as client:
        response = client.get("/does-not-exist")

    assert response.status_code == 404
    payload = response.json()
    assert payload["error"]["code"] == "http_error"
    assert "message" in payload["error"]


def test_custom_secureai_error_handler() -> None:
    """Verify custom `SecureAIError` exceptions map to structured JSON responses."""
    test_app = create_app(Settings(app_env="test", debug=False))

    @test_app.get("/_test-error")
    async def trigger_error() -> None:
        raise SecureAIError(
            "Sample firewall configuration error",
            status_code=400,
            error_code="bad_request",
            details={"field": "prompt"},
        )

    with TestClient(test_app) as client:
        response = client.get("/_test-error")

    assert response.status_code == 400
    assert response.json() == {
        "error": {
            "code": "bad_request",
            "message": "Sample firewall configuration error",
            "details": {"field": "prompt"},
        }
    }
