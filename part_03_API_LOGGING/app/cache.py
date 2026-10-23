"""Small fault-tolerant Redis cache used for dashboard aggregates."""

from __future__ import annotations

import json
import logging
from typing import Any

from redis import Redis
from redis.exceptions import RedisError

LOGGER = logging.getLogger(__name__)


class SummaryCache:
    def __init__(self, url: str | None, ttl_seconds: int) -> None:
        self.client = Redis.from_url(url, decode_responses=True) if url else None
        self.ttl_seconds = ttl_seconds

    def get(self, key: str) -> dict[str, Any] | None:
        if self.client is None:
            return None
        try:
            value = self.client.get(key)
            return json.loads(value) if value else None
        except (RedisError, json.JSONDecodeError) as exc:
            LOGGER.warning("Redis cache read failed: %s", exc)
            return None

    def set(self, key: str, value: dict[str, Any]) -> None:
        if self.client is None:
            return
        try:
            self.client.setex(key, self.ttl_seconds, json.dumps(value))
        except RedisError as exc:
            LOGGER.warning("Redis cache write failed: %s", exc)

    def invalidate_summaries(self) -> None:
        if self.client is None:
            return
        try:
            keys = list(self.client.scan_iter(match="summary:*") )
            if keys:
                self.client.delete(*keys)
        except RedisError as exc:
            LOGGER.warning("Redis cache invalidation failed: %s", exc)
