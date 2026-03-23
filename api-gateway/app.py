"""
API Gateway — Main Application
================================

This service is the single entry point for the ShopEdge e-commerce platform.
It enforces authorization policies and reverse-proxies requests to the
appropriate backend microservice.

CVE-2021-39156 note
--------------------
The vulnerable ``VulnerableAuthPolicy`` uses the *raw* URI (gunicorn's
``RAW_URI`` environ key, which preserves the literal ``#fragment`` suffix)
for authorization checks.  Exact-match DENY rules can be bypassed by
appending a ``#`` fragment to the requested path.

Set ``VULN_MODE=patched`` to activate the fixed ``PatchedAuthPolicy``.
"""

from __future__ import annotations

import logging
import time

import requests as http_client
from flask import Flask, Response, request

from auth_policy import build_policy
from config import GatewayConfig
from middleware import (
    LoggingMiddleware,
    RateLimitMiddleware,
    RequestTransformer,
    SecurityAuditLogger,
)
from router import ServiceRouter

# ── Bootstrap ────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("api-gateway")

app = Flask(__name__)
cfg = GatewayConfig()
policy = build_policy(patched=not cfg.is_vulnerable_mode())
router = ServiceRouter(cfg)

logger.info(
    "API Gateway starting — mode=%s  port=%d",
    cfg.VULN_MODE,
    cfg.PORT,
)

# ── Health endpoint (exempt from auth) ───────────────────────────────────────


@app.route("/health", methods=["GET"])
def health() -> Response:
    return Response(
        '{"status":"healthy","service":"api-gateway",'
        f'"vuln_mode":"{cfg.VULN_MODE}"}}',
        status=200,
        content_type="application/json",
    )


@app.route("/routes", methods=["GET"])
def list_routes() -> Response:
    import json

    return Response(
        json.dumps(router.list_routes()),
        status=200,
        content_type="application/json",
    )


# ── Main proxy handler ────────────────────────────────────────────────────────


@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
def proxy(path: str) -> Response:  # noqa: C901 (complexity acceptable for gateway)
    t0 = time.perf_counter()

    # ── 1. Rate limiting ─────────────────────────────────────────────────────
    if not RateLimitMiddleware.check(request.remote_addr):
        return _json_response({"error": "Too Many Requests"}, 429)

    # ── 2. Extract identity from request headers ─────────────────────────────
    user_role = request.headers.get("X-User-Role", "anonymous")
    user_id = request.headers.get("X-User-Id", "unknown")

    # ── 3. Obtain raw path (includes #fragment if present) ───────────────────
    #
    #   gunicorn sets RAW_URI to the exact string from the HTTP request line,
    #   e.g.  "GET /admin/users#pwned HTTP/1.1"  →  RAW_URI = "/admin/users#pwned"
    #
    #   Flask's request.path returns the PATH_INFO value (fragment stripped),
    #   e.g.  "/admin/users"
    #
    raw_uri: str = request.environ.get("RAW_URI", request.path)
    # Strip query string from raw_uri to isolate the path portion
    raw_path = raw_uri.split("?")[0] if "?" in raw_uri else raw_uri

    decoded_path: str = request.path  # Fragment already stripped by WSGI layer

    # ── 4. Log the request ───────────────────────────────────────────────────
    LoggingMiddleware.log_request(request)
    SecurityAuditLogger.inspect(raw_path, decoded_path, user_role)

    # ── 5. Authorization check ───────────────────────────────────────────────
    #
    #   VULNERABLE mode: `policy` is VulnerableAuthPolicy
    #     → checks raw_path  ("/admin/users#pwned" ≠ "/admin/users" → ALLOW)
    #
    #   PATCHED mode: `policy` is PatchedAuthPolicy
    #     → normalises first  ("/admin/users#pwned" → "/admin/users" → DENY)
    #
    allowed, status_code = policy.check_authorization(
        raw_path=raw_path,
        user_role=user_role,
        method=request.method,
    )
    LoggingMiddleware.log_auth_decision(raw_path, user_role, allowed, status_code)

    if not allowed:
        return _json_response(
            {
                "error": "Forbidden",
                "message": "Access denied — insufficient role",
                "required_role": "admin",
                "your_role": user_role,
                "path": decoded_path,
            },
            403,
        )

    # ── 6. Route to backend service ──────────────────────────────────────────
    target_base = router.get_target_url(decoded_path)
    if not target_base:
        return _json_response({"error": "No route found", "path": decoded_path}, 404)

    # Build the full forwarding URL using the *decoded* path so that the
    # backend sees a clean, normalised request.
    qs = f"?{request.query_string.decode()}" if request.query_string else ""
    upstream_url = f"{target_base}{decoded_path}{qs}"

    # ── 7. Forward the request ───────────────────────────────────────────────
    try:
        upstream_resp = http_client.request(
            method=request.method,
            url=upstream_url,
            headers=RequestTransformer.prepare_headers(dict(request.headers)),
            data=request.get_data(),
            timeout=10,
            allow_redirects=False,
        )
    except http_client.exceptions.ConnectionError:
        return _json_response(
            {"error": "Service Unavailable", "upstream": upstream_url}, 503
        )
    except http_client.exceptions.Timeout:
        return _json_response(
            {"error": "Gateway Timeout", "upstream": upstream_url}, 504
        )

    # ── 8. Return upstream response ──────────────────────────────────────────
    elapsed_ms = (time.perf_counter() - t0) * 1000
    LoggingMiddleware.log_response(decoded_path, upstream_resp.status_code, elapsed_ms)

    return Response(
        upstream_resp.content,
        status=upstream_resp.status_code,
        headers={
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in ("transfer-encoding", "content-encoding")
        },
    )


# ── Helpers ───────────────────────────────────────────────────────────────────


def _json_response(data: dict, status: int) -> Response:
    import json

    return Response(json.dumps(data), status=status, content_type="application/json")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host=cfg.HOST, port=cfg.PORT, debug=cfg.DEBUG)
