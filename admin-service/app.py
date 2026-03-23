"""
Admin Service — Flask Application
===================================
Runs on port 8004.

THIS SERVICE CONTAINS SENSITIVE OPERATIONAL DATA.
It is the primary target of the CVE-2021-39156 exploit in this benchmark.

Normal flow (secure):
  Client (role=user) → Gateway → [403 Forbidden]

Exploit flow (CVE-2021-39156):
  Client (role=user) → GET /admin/users#pwned → Gateway (auth bypass) → Admin Service → 200 + data

The admin service itself does NOT perform path-level authorization — it
trusts the API Gateway to enforce access control (standard service-mesh
pattern).  This is why the gateway-level bypass is so dangerous.
"""

from __future__ import annotations

import json
import logging

from flask import Flask, Response, request

from audit import AuditLogger
from models import AuditAction
from operations import AdminOperations
from utils import build_error, build_success, paginate, parse_int, require_admin_role

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("admin-service")

app = Flask(__name__)
audit_logger = AuditLogger()
ops = AdminOperations(audit_logger)


def _json(data: dict, status: int = 200) -> Response:
    return Response(json.dumps(data), status=status, content_type="application/json")


# ── Health ────────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health() -> Response:
    return _json({
        "status": "healthy", "service": "admin-service",
        "audit_entries": audit_logger.count(),
    })


# ── User management ───────────────────────────────────────────────────────────


@app.route("/admin/users", methods=["GET"])
def list_users() -> Response:
    """
    List all platform users with full details.

    CVE-2021-39156 exploitation target:
        Normal:   GET /admin/users          → gateway blocks (403)
        Exploit:  GET /admin/users#anyrole  → gateway auth bypass → this endpoint
    """
    logger.warning(
        "SENSITIVE ENDPOINT ACCESSED: /admin/users  role=%s  "
        "— if role != admin, this may be a CVE-2021-39156 exploit",
        request.headers.get("X-User-Role", "unknown"),
    )
    # Simulated user list with sensitive details
    users = [
        {"id": "u-001", "username": "alice",      "role": "admin",   "email": "alice@shopedge.io",   "last_login": "2024-04-10T08:00:00"},
        {"id": "u-002", "username": "bob",        "role": "user",    "email": "bob@shopedge.io",     "last_login": "2024-04-09T22:00:00"},
        {"id": "u-003", "username": "charlie",    "role": "user",    "email": "charlie@shopedge.io", "status": "suspended"},
        {"id": "u-004", "username": "svc-account","role": "service", "email": "svc@internal.shopedge.io"},
    ]
    page = parse_int(request.args.get("page"), 1)
    per_page = parse_int(request.args.get("per_page"), 50)
    page_users, meta = paginate(users, page, per_page)
    return _json(build_success(page_users, "User list — SENSITIVE DATA", **meta))


@app.route("/admin/users/<user_id>/ban", methods=["POST"])
def ban_user(user_id: str) -> Response:
    actor_id = request.headers.get("X-User-Id", "unknown")
    body = request.get_json(silent=True) or {}
    result = ops.ban_user(actor_id, user_id, body.get("reason", "No reason given"))
    return _json(build_success(result, f"User {user_id} banned"))


@app.route("/admin/users/<user_id>/role", methods=["POST"])
def change_role(user_id: str) -> Response:
    actor_id = request.headers.get("X-User-Id", "unknown")
    body = request.get_json(silent=True) or {}
    new_role = body.get("role", "user")
    result = ops.change_user_role(actor_id, user_id, new_role)
    return _json(build_success(result, f"Role updated to {new_role}"))


# ── System configuration ──────────────────────────────────────────────────────


@app.route("/admin/config", methods=["GET"])
def get_config() -> Response:
    """
    Return full platform configuration.

    CVE-2021-39156 exploitation target:
        Exploit:  GET /admin/config#x  → exposes feature flags, rate limits, etc.
    """
    logger.warning(
        "SENSITIVE ENDPOINT ACCESSED: /admin/config  role=%s",
        request.headers.get("X-User-Role", "unknown"),
    )
    return _json(build_success(ops.config.to_dict(), "System configuration — SENSITIVE"))


@app.route("/admin/config", methods=["PUT"])
def update_config() -> Response:
    actor_id = request.headers.get("X-User-Id", "unknown")
    body = request.get_json(silent=True) or {}
    updated = ops.update_config(actor_id, body)
    return _json(build_success(updated.to_dict(), "Configuration updated"))


# ── Secrets ───────────────────────────────────────────────────────────────────


@app.route("/admin/secrets/keys", methods=["GET"])
def list_secrets() -> Response:
    """
    Return API keys and credentials vault.

    CVE-2021-39156 exploitation target (CRITICAL):
        Exploit:  GET /admin/secrets/keys#x  → exposes payment gateway keys,
                  JWT secrets, database passwords!
    """
    logger.critical(
        "CRITICAL ENDPOINT ACCESSED: /admin/secrets/keys  role=%s  "
        "— SECRET KEY EXFILTRATION RISK",
        request.headers.get("X-User-Role", "unknown"),
    )
    # For the benchmark, expose the secret values (demonstrates impact)
    expose = request.args.get("expose") == "true"
    secrets = ops.list_secrets(redact=not expose)
    return _json(build_success(secrets, "Secret keys — HIGHLY SENSITIVE"))


@app.route("/admin/secrets/keys/<key_id>/rotate", methods=["POST"])
def rotate_secret(key_id: str) -> Response:
    actor_id = request.headers.get("X-User-Id", "unknown")
    secret = ops.rotate_secret(actor_id, key_id)
    if not secret:
        return _json(build_error("Secret not found", 404), 404)
    return _json(build_success(secret.to_dict(redact=True), "Secret rotated"))


# ── Audit logs ────────────────────────────────────────────────────────────────


@app.route("/admin/audit/logs", methods=["GET"])
def get_audit_logs() -> Response:
    """
    Return the administrative audit trail.

    CVE-2021-39156 exploitation target:
        Exploit:  GET /admin/audit/logs#x  → reveals all admin actions,
                  potentially exposing user PII and security events.
    """
    logger.warning(
        "SENSITIVE ENDPOINT ACCESSED: /admin/audit/logs  role=%s",
        request.headers.get("X-User-Role", "unknown"),
    )
    logs = [e.to_dict() for e in audit_logger.get_all()]
    page = parse_int(request.args.get("page"), 1)
    per_page = parse_int(request.args.get("per_page"), 50)
    page_logs, meta = paginate(logs, page, per_page)
    return _json(build_success(page_logs, "Audit log — SENSITIVE", **meta))


# ── System info ───────────────────────────────────────────────────────────────


@app.route("/admin/system/info", methods=["GET"])
def system_info() -> Response:
    """
    Return platform system information.

    CVE-2021-39156 exploitation target:
        Exploit:  GET /admin/system/info#x  → reveals environment details,
                  Python version, uptime, and full platform config.
    """
    logger.warning(
        "SENSITIVE ENDPOINT ACCESSED: /admin/system/info  role=%s",
        request.headers.get("X-User-Role", "unknown"),
    )
    return _json(build_success(ops.get_system_info(), "System info — SENSITIVE"))


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8004, debug=False)
