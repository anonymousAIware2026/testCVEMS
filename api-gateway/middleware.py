"""
Middleware components for the API Gateway.

Provides:
* LoggingMiddleware  — structured request/response logging
* RateLimitMiddleware — per-IP sliding-window rate limiter
* RequestTransformer  — header enrichment before upstream forwarding
* SecurityAuditLogger — records anomalous path patterns for forensics
"""

from __future__ import annotations

import logging
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List

from flask import Request

logger = logging.getLogger("api-gateway.middleware")


# ── Logging ──────────────────────────────────────────────────────────────────


class LoggingMiddleware:
    """Structured logging for every inbound request."""

    @staticmethod
    def log_request(request: Request) -> None:
        """Emit an INFO log line with key request fields."""
        logger.info(
            "REQUEST method=%s raw_path=%s decoded_path=%s "
            "remote=%s role=%s user_agent=%s",
            request.method,
            request.environ.get("RAW_URI", request.path),
            request.path,
            request.remote_addr,
            request.headers.get("X-User-Role", "anonymous"),
            request.headers.get("User-Agent", "-"),
        )

    @staticmethod
    def log_response(decoded_path: str, status: int, duration_ms: float) -> None:
        """Emit an INFO log line for the outgoing response."""
        logger.info(
            "RESPONSE status=%d path=%s duration_ms=%.1f",
            status,
            decoded_path,
            duration_ms,
        )

    @staticmethod
    def log_auth_decision(
        raw_path: str, role: str, allowed: bool, status: int
    ) -> None:
        level = logging.DEBUG if allowed else logging.WARNING
        logger.log(
            level,
            "AUTH decision=%s raw_path=%s role=%s http_status=%d",
            "ALLOW" if allowed else "DENY",
            raw_path,
            role,
            status,
        )


# ── Rate limiting ─────────────────────────────────────────────────────────────


class RateLimitMiddleware:
    """Simple in-memory sliding-window rate limiter keyed by client IP."""

    _windows: Dict[str, List[datetime]] = defaultdict(list)
    _MAX_REQUESTS = 200  # per minute

    @classmethod
    def check(cls, client_ip: str) -> bool:
        """Return True if the request is within quota, False if rate-limited."""
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=1)
        cls._windows[client_ip] = [
            ts for ts in cls._windows[client_ip] if ts > cutoff
        ]
        if len(cls._windows[client_ip]) >= cls._MAX_REQUESTS:
            logger.warning("Rate limit exceeded for %s", client_ip)
            return False
        cls._windows[client_ip].append(now)
        return True


# ── Header enrichment ─────────────────────────────────────────────────────────


class RequestTransformer:
    """Enriches forwarded requests with tracing and gateway metadata headers."""

    # Headers that should not be forwarded to backend services
    _DROP_HEADERS = frozenset(
        ["host", "content-length", "transfer-encoding", "connection"]
    )

    @classmethod
    def prepare_headers(cls, original_headers: dict) -> dict:
        """
        Produce a sanitized, enriched header dict for the upstream call.

        * Drops hop-by-hop headers.
        * Injects X-Correlation-ID and X-Gateway-Timestamp for tracing.
        """
        forwarded = {
            k: v
            for k, v in original_headers.items()
            if k.lower() not in cls._DROP_HEADERS
        }
        forwarded["X-Correlation-ID"] = str(uuid.uuid4())
        forwarded["X-Gateway-Timestamp"] = str(int(time.time() * 1000))
        forwarded["X-Forwarded-By"] = "api-gateway"
        return forwarded


# ── Security audit ────────────────────────────────────────────────────────────


class SecurityAuditLogger:
    """
    Detects and records suspicious path patterns that may indicate exploitation
    attempts, including the CVE-2021-39156 fragment-injection pattern.
    """

    SUSPICIOUS_INDICATORS = ["#", "%23", "%2F", "%5C", "../", "%2e%2e"]

    @classmethod
    def inspect(cls, raw_path: str, decoded_path: str, role: str) -> None:
        """Log a warning whenever a suspicious indicator appears in the path."""
        for indicator in cls.SUSPICIOUS_INDICATORS:
            if indicator.lower() in raw_path.lower():
                logger.warning(
                    "SECURITY_ANOMALY indicator=%r raw_path=%s "
                    "decoded_path=%s role=%s  "
                    "— possible CVE-2021-39156 exploitation attempt",
                    indicator,
                    raw_path,
                    decoded_path,
                    role,
                )
                break
