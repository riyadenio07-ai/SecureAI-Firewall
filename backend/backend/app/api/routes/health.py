"""Health-check endpoints for verifying backend startup and availability."""

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings
from app.schemas.health import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health check",
    description="Returns basic service metadata confirming the SecureAI backend is running.",
)
async def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return current backend health and environment metadata."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
    )
