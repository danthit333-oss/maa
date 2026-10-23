FROM ghcr.io/astral-sh/uv:0.11.7 AS uv
FROM python:3.11-slim

COPY --from=uv /uv /uvx /bin/
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_CACHE_DIR=/tmp/uv-cache PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY honeypot ./honeypot
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --home-dir /app app \
    && mkdir -p /app/runtime/quarantine && chown -R app:app /app
USER 10001:10001
EXPOSE 8080
CMD ["uv", "run", "--no-sync", "python", "-m", "honeypot"]
