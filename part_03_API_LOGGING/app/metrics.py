"""Application-owned Prometheus registry and bounded-cardinality metrics."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram, make_asgi_app


class ApiMetrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests = Counter(
            "honeypot_api_requests_total",
            "FastAPI requests by method, route and response status.",
            ["method", "route", "status"],
            registry=self.registry,
        )
        self.latency = Histogram(
            "honeypot_api_request_duration_seconds",
            "FastAPI request latency by method and route.",
            ["method", "route"],
            registry=self.registry,
        )
        self.ingested = Counter(
            "honeypot_events_ingested_total",
            "Accepted and duplicate telemetry events.",
            ["result"],
            registry=self.registry,
        )

    def asgi_app(self):
        return make_asgi_app(registry=self.registry)
