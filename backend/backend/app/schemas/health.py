"""Response schemas for service health checks."""

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Basic service health status payload."""

    status: str = Field(default="ok", description="Overall service health indicator.")
    service: str = Field(description="Configured application name.")
    version: str = Field(description="Backend API version.")
    environment: str = Field(description="Active runtime environment.")
