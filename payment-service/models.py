"""
Payment Service — Data Models
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class PaymentMethod(str, Enum):
    CARD = "card"
    PAYPAL = "paypal"
    BANK_TRANSFER = "bank_transfer"


class PaymentState(str, Enum):
    PENDING = "pending"
    AUTHORIZED = "authorized"
    CAPTURED = "captured"
    FAILED = "failed"
    REFUNDED = "refunded"
    PARTIALLY_REFUNDED = "partially_refunded"


@dataclass
class CardDetails:
    """Tokenized card — never store raw PANs."""
    token: str          # Payment processor token (e.g. Stripe token)
    last_four: str
    brand: str          # visa, mastercard, amex
    exp_month: int
    exp_year: int

    def to_dict(self) -> dict:
        return {
            "token": "***",
            "last_four": self.last_four,
            "brand": self.brand,
            "exp_month": self.exp_month,
            "exp_year": self.exp_year,
        }


@dataclass
class Payment:
    id: str
    order_id: str
    user_id: str
    amount: float
    currency: str = "USD"
    method: PaymentMethod = PaymentMethod.CARD
    state: PaymentState = PaymentState.PENDING
    card_details: Optional[CardDetails] = None
    processor_ref: Optional[str] = None  # External payment processor reference
    failure_reason: Optional[str] = None
    refund_amount: float = 0.0
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "order_id": self.order_id,
            "user_id": self.user_id,
            "amount": self.amount,
            "currency": self.currency,
            "method": self.method.value,
            "state": self.state.value,
            "card_details": self.card_details.to_dict() if self.card_details else None,
            "processor_ref": self.processor_ref,
            "failure_reason": self.failure_reason,
            "refund_amount": self.refund_amount,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass
class PaymentRequest:
    order_id: str
    user_id: str
    amount: float
    currency: str
    method: PaymentMethod
    card_token: Optional[str] = None

    def validate(self) -> None:
        if self.amount <= 0:
            raise ValueError("amount must be positive")
        if len(self.currency) != 3:
            raise ValueError("currency must be a 3-letter ISO code")
        if self.method == PaymentMethod.CARD and not self.card_token:
            raise ValueError("card_token required for card payments")
