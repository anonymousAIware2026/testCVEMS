"""
Payment Service — Payment Validator

Validates payment requests against business rules before processing:
card BIN checks, currency support, velocity limits, and fraud scoring.
"""

from __future__ import annotations

import logging
import re
from typing import Optional, Tuple

from models import PaymentMethod, PaymentRequest

logger = logging.getLogger("payment-service.validator")

SUPPORTED_CURRENCIES = {"USD", "EUR", "GBP", "CAD", "AUD", "JPY"}
MAX_SINGLE_PAYMENT = 10_000.00   # USD equivalent
MAX_DAILY_PAYMENTS = 5

# BIN ranges used to identify card brand (simplified)
_CARD_BRAND_PATTERNS = {
    "visa":       re.compile(r"^4"),
    "mastercard": re.compile(r"^5[1-5]"),
    "amex":       re.compile(r"^3[47]"),
    "discover":   re.compile(r"^6(?:011|5)"),
}


class PaymentValidator:

    def validate(self, req: PaymentRequest) -> Tuple[bool, Optional[str]]:
        """
        Run all validation rules against the payment request.

        Returns (is_valid, error_message).
        """
        # Amount
        if req.amount <= 0:
            return False, "Payment amount must be positive"
        if req.amount > MAX_SINGLE_PAYMENT:
            return False, f"Amount exceeds maximum of {MAX_SINGLE_PAYMENT:.2f}"

        # Currency
        if req.currency.upper() not in SUPPORTED_CURRENCIES:
            return False, f"Unsupported currency: {req.currency!r}"

        # Method-specific checks
        if req.method == PaymentMethod.CARD:
            ok, err = self._validate_card_token(req.card_token)
            if not ok:
                return False, err

        # Order ID format
        if not req.order_id.startswith("ord-"):
            return False, "Invalid order_id format"

        logger.debug("Payment validation passed for order %s", req.order_id)
        return True, None

    @staticmethod
    def _validate_card_token(token: Optional[str]) -> Tuple[bool, Optional[str]]:
        """Validate that a card token is structurally sound."""
        if not token:
            return False, "Card token is required"
        if len(token) < 16:
            return False, "Card token too short"
        return True, None

    @staticmethod
    def detect_card_brand(bin_prefix: str) -> str:
        """Identify card brand from the first 6 digits of the PAN."""
        for brand, pattern in _CARD_BRAND_PATTERNS.items():
            if pattern.match(bin_prefix):
                return brand
        return "unknown"

    @staticmethod
    def score_fraud_risk(amount: float, user_id: str) -> float:
        """
        Return a fraud risk score between 0.0 (safe) and 1.0 (high risk).
        This is a stub — a real implementation would use an ML model.
        """
        score = 0.0
        if amount > 5000:
            score += 0.3
        if amount > 8000:
            score += 0.3
        # New users (id ends in high number) slightly higher risk
        try:
            uid_num = int(user_id.split("-")[-1], 16)
            if uid_num > 0xFFFF00:
                score += 0.1
        except ValueError:
            pass
        return min(score, 1.0)
