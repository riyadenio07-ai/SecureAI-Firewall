"""FastAPI application entry point for the SecureAI backend."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router, build_v1_router
from app.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import setup_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Handle application startup and shutdown lifecycle events."""
    settings: Settings = app.state.settings
    logger = app.state.logger
    logger.info(
        "Starting %s v%s in '%s' mode (debug=%s)",
        settings.app_name,
        settings.app_version,
        settings.app_env,
        settings.debug,
    )
    try:
        # Future modules will initialize shared detector models/resources here.
        yield
    finally:
        # Future modules will release shared resources cleanly here.
        logger.info("Shutting down %s", settings.app_name)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    logger = setup_logging(resolved_settings)

    application = FastAPI(
        title=resolved_settings.app_name,
        description=resolved_settings.app_description,
        version=resolved_settings.app_version,
        debug=resolved_settings.debug,
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.logger = logger

    # Enable CORS for local frontend development.
    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=resolved_settings.cors_allow_credentials,
        allow_methods=resolved_settings.cors_allow_methods,
        allow_headers=resolved_settings.cors_allow_headers,
    )

    # Register centralized exception handlers.
    register_exception_handlers(application, resolved_settings)

    # Register modular API routers.
    application.include_router(api_router)
    application.include_router(
        build_v1_router(),
        prefix=resolved_settings.api_v1_prefix,
    )

    return application


app = create_app()
