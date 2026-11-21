"""FastAPI application factory."""

from __future__ import annotations

import logging

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import auth, billing, detections, events, ingest, orgs, sensors, stream
from app.config import get_settings
from app.middleware import BodySizeLimitMiddleware, CSRFMiddleware, SecurityHeadersMiddleware

API_PREFIX = "/api/v1"


def create_app() -> FastAPI:
    settings = get_settings()
    settings.assert_production_safe()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)

    is_prod = settings.env == "prod"
    app = FastAPI(
        title="HoneyNest API",
        version="0.1.0",
        openapi_url=f"{API_PREFIX}/openapi.json",
        docs_url=None if is_prod else "/docs",
        redoc_url=None,
    )

    api = APIRouter(prefix=API_PREFIX)
    api.include_router(auth.router)
    api.include_router(orgs.router)
    api.include_router(orgs.invites_router)
    api.include_router(sensors.router)
    api.include_router(ingest.router)
    api.include_router(events.router)
    api.include_router(stream.router)
    api.include_router(detections.router)
    api.include_router(billing.router)
    app.include_router(api)

    @app.get("/healthz", tags=["meta"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # Middleware order: last added runs first (outermost).
    app.add_middleware(CSRFMiddleware, allowed_origins=settings.cors_origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["content-type", "x-csrf-token", "authorization"],
        max_age=600,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.ingest_max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.cookie_secure)
    return app


app = create_app()
