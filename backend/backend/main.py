"""SecureAI backend - FastAPI server.

Run (from the backend folder):
    uvicorn main:app --reload --port 8000

Interactive test page: http://127.0.0.1:8000/docs
"""

import os

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from engine_loader import load_engine
from log_store import LogStore
from scan_service import ScanError, process_prompt

analyze_prompt, ENGINE_MODE = load_engine()
store = LogStore()

app = FastAPI(title="SecureAI Firewall API", version="1.0.0")

# CORS: which web pages may call this API. "null" is what the browser sends
# when index.html is opened by double-click (file://).
DEFAULT_ORIGINS = (
    "http://127.0.0.1:5500,http://localhost:5500,http://127.0.0.1:8080,null"
)
ORIGINS = [
    o.strip()
    for o in os.getenv("ALLOWED_ORIGINS", DEFAULT_ORIGINS).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class ScanRequest(BaseModel):
    """Request body schema for prompt scanning."""

    prompt: str


def error_response(http_status: int, code: str, message: str) -> JSONResponse:
    """Return a contract-compliant JSON error response."""
    return JSONResponse(
        status_code=http_status,
        content={"error": {"code": code, "message": message}},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # FastAPI's default 422 message repeats the user's input (it could contain
    # a secret). We return a fixed message instead.
    return error_response(
        400,
        "invalid_request",
        'Send JSON like {"prompt": "your text"}.',
    )


@app.exception_handler(Exception)
async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
    print("[SecureAI] Unexpected error: %s" % type(exc).__name__)
    return error_response(500, "server_error", "Unexpected server error.")


@app.get("/api/health")
def health() -> dict[str, str]:
    """Return backend liveness, active engine mode, and API version."""
    return {"status": "ok", "engine_mode": ENGINE_MODE, "version": "1.0.0"}


@app.post("/api/scan")
def scan(request: ScanRequest):
    """Scan a user prompt through the SecureAI firewall pipeline."""
    try:
        return process_prompt(request.prompt, analyze_prompt, ENGINE_MODE, store)
    except ScanError as err:
        return error_response(err.http_status, err.code, err.message)


@app.get("/api/stats")
def stats() -> dict[str, int]:
    """Return aggregate scan statistics for the dashboard."""
    return store.stats()


@app.get("/api/logs")
def logs(limit: int = Query(20, ge=1, le=200)) -> dict[str, list]:
    """Return the newest metadata-only scan log entries."""
    return {"logs": store.recent(limit)}
