"""
Product Service — Utility Functions
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def paginate(items: list, page: int = 1, per_page: int = 20) -> Tuple[list, dict]:
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start = (page - 1) * per_page
    return items[start : start + per_page], {
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
    }


def parse_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def parse_int(value: Any, default: int = 1, min_val: int = 1) -> int:
    try:
        return max(min_val, int(value))
    except (TypeError, ValueError):
        return default


def build_error(message: str, code: int = 400, **extra) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"error": message, "code": code}
    payload.update(extra)
    return payload


def build_success(data: Any, message: str = "OK", **meta) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"message": message, "data": data}
    payload.update(meta)
    return payload


def filter_by_tags(products: list, tags: List[str]) -> list:
    """Return products that contain ALL of the requested tags."""
    if not tags:
        return products
    tag_set = set(t.lower() for t in tags)
    return [p for p in products if tag_set.issubset(set(t.lower() for t in p.tags))]
