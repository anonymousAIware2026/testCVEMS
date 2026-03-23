"""
Configuration for the API Gateway.

Controls gateway behaviour including backend service URLs,
rate-limiting thresholds, and the vulnerability mode flag used
to toggle between the CVE-2021-39156 vulnerable path and the
patched path for benchmarking purposes.
"""

import os
from dataclasses import dataclass, field
from typing import List


@dataclass
class GatewayConfig:
    """All runtime configuration for the API Gateway."""

    # ── Server ──────────────────────────────────────────────────────────────
    HOST: str = os.getenv("GATEWAY_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("GATEWAY_PORT", "8080"))
    DEBUG: bool = os.getenv("GATEWAY_DEBUG", "false").lower() == "true"

    # ── Backend service base URLs ────────────────────────────────────────────
    USER_SERVICE_URL: str = os.getenv("USER_SERVICE_URL", "http://user-service:8001")
    PRODUCT_SERVICE_URL: str = os.getenv(
        "PRODUCT_SERVICE_URL", "http://product-service:8002"
    )
    ORDER_SERVICE_URL: str = os.getenv(
        "ORDER_SERVICE_URL", "http://order-service:8003"
    )
    ADMIN_SERVICE_URL: str = os.getenv(
        "ADMIN_SERVICE_URL", "http://admin-service:8004"
    )
    PAYMENT_SERVICE_URL: str = os.getenv(
        "PAYMENT_SERVICE_URL", "http://payment-service:8005"
    )

    # ── Security ────────────────────────────────────────────────────────────
    JWT_SECRET: str = os.getenv("JWT_SECRET", "dev-secret-change-in-production")
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "200"))

    # ── Benchmark mode ───────────────────────────────────────────────────────
    # "vulnerable" → demonstrates CVE-2021-39156 (default for benchmark)
    # "patched"    → uses the fixed AuthorizationPolicy
    VULN_MODE: str = os.getenv("VULN_MODE", "vulnerable")

    # ── CORS ────────────────────────────────────────────────────────────────
    CORS_ORIGINS: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.CORS_ORIGINS:
            raw = os.getenv("CORS_ORIGINS", "*")
            self.CORS_ORIGINS = raw.split(",") if raw != "*" else ["*"]

    # ────────────────────────────────────────────────────────────────────────
    def is_vulnerable_mode(self) -> bool:
        """Return True when the gateway is running in CVE-2021-39156 mode."""
        return self.VULN_MODE.lower() == "vulnerable"

    def service_url(self, name: str) -> str:
        """Return the base URL for a named backend service."""
        mapping = {
            "user": self.USER_SERVICE_URL,
            "product": self.PRODUCT_SERVICE_URL,
            "order": self.ORDER_SERVICE_URL,
            "admin": self.ADMIN_SERVICE_URL,
            "payment": self.PAYMENT_SERVICE_URL,
        }
        return mapping.get(name, "")
