"""
Service Router — API Gateway

Maps incoming request paths to backend microservice base URLs.
The router uses the *decoded* PATH_INFO (from Flask's request.path) so that
percent-encoded slashes (%2F) and fragments that have already been stripped
by the WSGI layer are handled correctly at the routing stage.

NOTE: The authorization check (auth_policy.py) intentionally operates on the
*raw* URI (RAW_URI environ key) to reproduce CVE-2021-39156 — the router is
not the vulnerable component.
"""

from __future__ import annotations

import logging
from typing import Dict, Optional

import requests as http_client

from config import GatewayConfig

logger = logging.getLogger("api-gateway.router")


class ServiceRouter:
    """Routes requests to the correct backend microservice."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        # Ordered list of (prefix, service_url) — longest prefix wins
        self._routes: Dict[str, str] = {
            "/api/users": config.USER_SERVICE_URL,
            "/api/products": config.PRODUCT_SERVICE_URL,
            "/api/orders": config.ORDER_SERVICE_URL,
            "/api/payments": config.PAYMENT_SERVICE_URL,
            "/admin": config.ADMIN_SERVICE_URL,
            "/internal": config.ADMIN_SERVICE_URL,
            "/system": config.ADMIN_SERVICE_URL,
        }

    # ── Public API ───────────────────────────────────────────────────────────

    def get_target_url(self, decoded_path: str) -> Optional[str]:
        """
        Return the base URL of the backend service that should handle
        *decoded_path*, or ``None`` if no route matches.

        Uses *longest-prefix-wins* semantics identical to Kubernetes Ingress.
        """
        for prefix in sorted(self._routes, key=len, reverse=True):
            if decoded_path.startswith(prefix):
                return self._routes[prefix]
        return None

    def add_route(self, prefix: str, service_url: str) -> None:
        """Register a new routing rule at runtime."""
        self._routes[prefix] = service_url
        logger.info("Route added: %s → %s", prefix, service_url)

    def remove_route(self, prefix: str) -> bool:
        """Deregister a routing rule. Returns True if it existed."""
        if prefix in self._routes:
            del self._routes[prefix]
            logger.info("Route removed: %s", prefix)
            return True
        return False

    def list_routes(self) -> Dict[str, str]:
        """Return a snapshot of the current routing table."""
        return dict(self._routes)

    # ── Health probes ────────────────────────────────────────────────────────

    def health_check_services(self) -> Dict[str, dict]:
        """
        Probe the ``/health`` endpoint of every registered backend service.

        Returns a dict keyed by service URL containing status information.
        """
        results: Dict[str, dict] = {}
        for service_url in set(self._routes.values()):
            try:
                resp = http_client.get(f"{service_url}/health", timeout=3)
                results[service_url] = {
                    "status": "healthy" if resp.status_code == 200 else "degraded",
                    "http_status": resp.status_code,
                }
            except http_client.exceptions.RequestException as exc:
                results[service_url] = {
                    "status": "unreachable",
                    "error": str(exc),
                }
        return results
