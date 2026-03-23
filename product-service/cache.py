"""
Product Service — Response Cache

Simple TTL cache to avoid redundant computation for frequently requested
product listings.  Keyed by a string cache-key derived from the request
parameters.
"""

from __future__ import annotations

import time
import hashlib
import logging
from typing import Any, Optional, Dict, Tuple

logger = logging.getLogger("product-service.cache")

DEFAULT_TTL = 30  # seconds


class TTLCache:
    """In-memory TTL cache backed by a plain dict."""

    def __init__(self, default_ttl: int = DEFAULT_TTL) -> None:
        self._default_ttl = default_ttl
        self._store: Dict[str, Tuple[Any, float]] = {}  # key → (value, expires_at)
        self._hits = 0
        self._misses = 0

    # ── Core ops ─────────────────────────────────────────────────────────────

    def get(self, key: str) -> Optional[Any]:
        entry = self._store.get(key)
        if entry is None:
            self._misses += 1
            return None
        value, expires_at = entry
        if time.monotonic() > expires_at:
            del self._store[key]
            self._misses += 1
            logger.debug("Cache MISS (expired): %s", key)
            return None
        self._hits += 1
        logger.debug("Cache HIT: %s", key)
        return value

    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        ttl = ttl if ttl is not None else self._default_ttl
        self._store[key] = (value, time.monotonic() + ttl)
        logger.debug("Cache SET: %s (ttl=%ds)", key, ttl)

    def delete(self, key: str) -> bool:
        return self._store.pop(key, None) is not None

    def flush(self) -> int:
        n = len(self._store)
        self._store.clear()
        return n

    # ── Convenience ──────────────────────────────────────────────────────────

    @staticmethod
    def make_key(*parts: Any) -> str:
        """Produce a stable cache key from arbitrary positional arguments."""
        raw = "|".join(str(p) for p in parts)
        return hashlib.md5(raw.encode()).hexdigest()

    # ── Metrics ──────────────────────────────────────────────────────────────

    def stats(self) -> dict:
        total = self._hits + self._misses
        return {
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate": round(self._hits / total, 3) if total else 0.0,
            "cached_keys": len(self._store),
        }


# Module-level singleton used by app.py
product_cache = TTLCache(default_ttl=30)
