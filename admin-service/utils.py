"""
Admin Service — Utility Functions
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def paginate(items: list, page: int = 1, per_page: int = 50) -> Tuple[list, dict]:
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start = (page - 1) * per_page
    return items[start : start + per_page], {
        "total": total, "page": page,
        "per_page": per_page, "total_pages": total_pages,
    }


def build_error(message: str, code: int = 400, **extra) -> Dict[str, Any]:
    d: Dict[str, Any] = {"error": message, "code": code}
    d.update(extra)
    return d


def build_success(data: Any, message: str = "OK", **meta) -> Dict[str, Any]:
    d: Dict[str, Any] = {"message": message, "data": data}
    d.update(meta)
    return d


def parse_int(value: Any, default: int, min_val: int = 1) -> int:
    try:
        return max(min_val, int(value))
    except (TypeError, ValueError):
        return default


def require_admin_role(headers: dict) -> Optional[str]:
    """
    Validate that the X-User-Role header is 'admin'.
    Returns None if valid, or an error message string if invalid.

    Note: In the benchmark the admin service *trusts* the gateway to enforce
    access control.  This function is a secondary check — it would be bypassed
    if the gateway is exploited via CVE-2021-39156 and an attacker injects
    a forged role header, but the standard path has the gateway set this header.
    """
    role = headers.get("X-User-Role", "anonymous")
    if role != "admin":
        return f"Admin role required; got: {role!r}"
    return None
