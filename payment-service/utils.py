"""
Payment Service — Utility Functions
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def paginate(items: list, page: int = 1, per_page: int = 20) -> Tuple[list, dict]:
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


def mask_card_number(pan: str) -> str:
    """Return a masked version of a card number, e.g. '411111******1111'."""
    if len(pan) < 8:
        return "****"
    return pan[:4] + "*" * (len(pan) - 8) + pan[-4:]


def format_amount(amount: float, currency: str = "USD") -> str:
    symbols = {"USD": "$", "EUR": "€", "GBP": "£", "JPY": "¥"}
    symbol = symbols.get(currency, currency + " ")
    return f"{symbol}{amount:,.2f}"


def parse_float(value: Any, default: float = 0.0, min_val: float = 0.0) -> float:
    try:
        return max(min_val, float(value))
    except (TypeError, ValueError):
        return default
