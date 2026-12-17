"""Central API router aggregating all route modules."""

from fastapi import APIRouter

from app.api.routes import health

api_router = APIRouter()
api_router.include_router(health.router)


def build_v1_router() -> APIRouter:
    """Create the versioned `/api/v1` router for upcoming feature modules."""
    v1_router = APIRouter()
    # Future modules (e.g., scan, policies, audit) will be registered here.
    return v1_router
