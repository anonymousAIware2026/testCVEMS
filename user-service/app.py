"""
User Service — Flask Application

Handles user registration, authentication, and profile management.
Runs on port 8001.  All data is stored in an in-memory UserDatabase.
"""

from __future__ import annotations

import json
import logging

from flask import Flask, Response, request

from auth import create_token, verify_token, extract_bearer_token
from database import UserDatabase
from models import UserRole
from utils import (
    build_error,
    build_success,
    get_int_param,
    is_strong_password,
    paginate,
    sanitize_string,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("user-service")

app = Flask(__name__)
db = UserDatabase()


# ── Helpers ───────────────────────────────────────────────────────────────────


def _json(data: dict, status: int = 200) -> Response:
    return Response(json.dumps(data), status=status, content_type="application/json")


def _current_user(req) -> dict | None:
    """Extract and verify the JWT from the Authorization header."""
    token = extract_bearer_token(req.headers.get("Authorization", ""))
    if not token:
        return None
    return verify_token(token)


# ── Health ────────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health() -> Response:
    return _json({"status": "healthy", "service": "user-service", "users": db.count()})


# ── Authentication ────────────────────────────────────────────────────────────


@app.route("/api/users/login", methods=["POST"])
def login() -> Response:
    body = request.get_json(silent=True) or {}
    username = sanitize_string(body.get("username", ""))
    password = body.get("password", "")

    user = db.get_by_username(username)
    if not user or not db.verify_password(user, password):
        return _json(build_error("Invalid credentials", 401), 401)

    db.update_last_login(user.id)
    token = create_token(user.id, user.username, user.role.value)
    return _json(
        build_success(
            {"token": token, "user": user.to_dict()},
            message="Login successful",
        )
    )


@app.route("/api/users/register", methods=["POST"])
def register() -> Response:
    body = request.get_json(silent=True) or {}
    username = sanitize_string(body.get("username", ""))
    email = sanitize_string(body.get("email", ""))
    password = body.get("password", "")

    ok, err = is_strong_password(password)
    if not ok:
        return _json(build_error(err, 400), 400)

    try:
        user = db.create(username, email, password)
    except ValueError as exc:
        return _json(build_error(str(exc), 409), 409)

    token = create_token(user.id, user.username, user.role.value)
    return _json(build_success({"token": token, "user": user.to_dict()}, "Registered"), 201)


# ── Profile ───────────────────────────────────────────────────────────────────


@app.route("/api/users/<user_id>", methods=["GET"])
def get_user(user_id: str) -> Response:
    caller = _current_user(request)
    if not caller:
        return _json(build_error("Unauthorized", 401), 401)

    # Users can only view their own profile; admins can view any
    if caller["sub"] != user_id and caller.get("role") != "admin":
        return _json(build_error("Forbidden", 403), 403)

    user = db.get_by_id(user_id)
    if not user:
        return _json(build_error("User not found", 404), 404)
    return _json(build_success(user.to_dict()))


@app.route("/api/users", methods=["GET"])
def list_users() -> Response:
    """List users — requires admin role."""
    caller = _current_user(request)
    if not caller or caller.get("role") != "admin":
        return _json(build_error("Forbidden — admin only", 403), 403)

    page = get_int_param(request.args, "page", 1)
    per_page = get_int_param(request.args, "per_page", 20)
    users = [u.to_dict() for u in db.list_all()]
    page_users, meta = paginate(users, page, per_page)
    return _json(build_success(page_users, **meta))


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001, debug=False)
