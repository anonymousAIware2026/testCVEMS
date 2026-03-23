"""
User Service — Utility Functions

Small helpers used across the user-service that don't belong to a specific
domain module.
"""

from __future__ import annotations

import re
import logging
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("user-service.utils")


def paginate(items: list, page: int = 1, per_page: int = 20) -> Tuple[list, dict]:
    """
    Slice *items* for the requested page and return (page_items, meta).

    Meta dict contains: total, page, per_page, total_pages.
    """
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start = (page - 1) * per_page
    end = start + per_page
    return items[start:end], {
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
    }


def sanitize_string(value: str, max_len: int = 255) -> str:
    """Strip leading/trailing whitespace and truncate to *max_len*."""
    return value.strip()[:max_len]


def is_strong_password(password: str) -> Tuple[bool, Optional[str]]:
    """
    Validate password strength.

    Returns (is_valid, error_message).
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter"
    if not re.search(r"[0-9]", password):
        return False, "Password must contain a digit"
    if not re.search(r"[!@#$%^&*()_+\-=]", password):
        return False, "Password must contain a special character"
    return True, None


def build_error(message: str, code: int = 400, **extra: Any) -> Dict[str, Any]:
    """Return a standardised error response dict."""
    payload: Dict[str, Any] = {"error": message, "code": code}
    payload.update(extra)
    return payload


def build_success(data: Any, message: str = "OK", **meta: Any) -> Dict[str, Any]:
    """Return a standardised success response dict."""
    payload: Dict[str, Any] = {"message": message, "data": data}
    payload.update(meta)
    return payload


def get_int_param(params: dict, key: str, default: int, min_val: int = 1) -> int:
    """Safely extract an integer query parameter with a floor of *min_val*."""
    try:
        return max(min_val, int(params.get(key, default)))
    except (TypeError, ValueError):
        return default
