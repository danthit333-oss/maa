FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
ENV UV_CACHE_DIR=/tmp/uv-cache UV_NO_DEV=1
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY ids_bridge ./ids_bridge
ENTRYPOINT ["uv", "run", "--no-sync", "python", "-m", "ids_bridge.collector"]
