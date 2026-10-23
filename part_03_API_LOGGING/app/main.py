"""FastAPI application factory for Part 3."""

from __future__ import annotations

from pathlib import Path
from time import perf_counter

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import Settings
from app.cache import SummaryCache
from app.database import Base, build_engine, build_session_factory
from app.metrics import ApiMetrics
from app.routers import events, stats


def create_app(settings: Settings | None = None) -> FastAPI:
    active_settings = settings or Settings()
    database_url = active_settings.resolved_database_url()
    if database_url.startswith("sqlite:///./"):
        database_path = Path(database_url.removeprefix("sqlite:///./"))
        database_path.parent.mkdir(parents=True, exist_ok=True)

    engine = build_engine(database_url)
    Base.metadata.create_all(engine)

    application = FastAPI(
        title=active_settings.app_name,
        version="0.1.0",
        description="Central ingestion, query and statistics API for authorized honeypot sensors.",
        root_path=active_settings.root_path,
    )
    application.state.settings = active_settings
    application.state.engine = engine
    application.state.session_factory = build_session_factory(engine)
    application.state.cache = SummaryCache(
        active_settings.resolved_redis_url(), active_settings.redis_cache_ttl_seconds
    )
    application.state.metrics = ApiMetrics()
    application.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "X-API-Key", "Content-Type"],
    )
    application.include_router(events.router)
    application.include_router(stats.router)
    application.mount("/metrics", application.state.metrics.asgi_app())

    @application.middleware("http")
    async def observe_requests(request, call_next):
        started = perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        route_path = getattr(route, "path", "unmatched")
        labels = {"method": request.method, "route": route_path}
        application.state.metrics.requests.labels(
            **labels, status=str(response.status_code)
        ).inc()
        application.state.metrics.latency.labels(**labels).observe(perf_counter() - started)
        return response

    @application.get("/healthz", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "honeypot-event-api"}

    return application


app = create_app()
