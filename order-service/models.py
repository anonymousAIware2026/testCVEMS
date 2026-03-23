"""
Order Service — Data Models
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class OrderStatus(str, Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    PROCESSING = "processing"
    SHIPPED = "shipped"
    DELIVERED = "delivered"
    CANCELLED = "cancelled"
    REFUNDED = "refunded"


class PaymentStatus(str, Enum):
    UNPAID = "unpaid"
    PAID = "paid"
    FAILED = "failed"
    REFUNDED = "refunded"


@dataclass
class OrderItem:
    product_id: str
    product_name: str
    quantity: int
    unit_price: float

    @property
    def subtotal(self) -> float:
        return round(self.quantity * self.unit_price, 2)

    def to_dict(self) -> dict:
        return {
            "product_id": self.product_id,
            "product_name": self.product_name,
            "quantity": self.quantity,
            "unit_price": self.unit_price,
            "subtotal": self.subtotal,
        }


@dataclass
class Order:
    id: str
    user_id: str
    items: List[OrderItem] = field(default_factory=list)
    status: OrderStatus = OrderStatus.PENDING
    payment_status: PaymentStatus = PaymentStatus.UNPAID
    shipping_address: str = ""
    notes: str = ""
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    payment_id: Optional[str] = None

    @property
    def total(self) -> float:
        return round(sum(item.subtotal for item in self.items), 2)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "items": [i.to_dict() for i in self.items],
            "total": self.total,
            "status": self.status.value,
            "payment_status": self.payment_status.value,
            "shipping_address": self.shipping_address,
            "notes": self.notes,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "payment_id": self.payment_id,
        }


@dataclass
class CreateOrderRequest:
    user_id: str
    items: List[dict]
    shipping_address: str
    notes: str = ""

    def validate(self) -> None:
        if not self.items:
            raise ValueError("Order must contain at least one item")
        if not self.shipping_address:
            raise ValueError("shipping_address is required")
        for item in self.items:
            if "product_id" not in item or "quantity" not in item:
                raise ValueError("Each item needs product_id and quantity")
            if int(item["quantity"]) < 1:
                raise ValueError("Quantity must be >= 1")
