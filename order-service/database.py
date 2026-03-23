"""
Order Service — In-memory Database
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Dict, List, Optional

from models import Order, OrderItem, OrderStatus, PaymentStatus


class OrderDatabase:

    def __init__(self) -> None:
        self._store: Dict[str, Order] = {}
        self._user_index: Dict[str, List[str]] = {}  # user_id → [order_ids]
        self._seed()

    def _seed(self) -> None:
        o1 = Order(
            id="ord-001", user_id="u-002",
            items=[
                OrderItem("p-001", "Laptop Pro 15", 1, 1299.99),
                OrderItem("p-002", "Wireless Headphones", 2, 249.99),
            ],
            status=OrderStatus.DELIVERED,
            payment_status=PaymentStatus.PAID,
            shipping_address="42 Main St, Springfield",
            payment_id="pay-001",
            created_at=datetime(2024, 1, 5),
        )
        o2 = Order(
            id="ord-002", user_id="u-002",
            items=[OrderItem("p-004", "Python Cookbook", 1, 39.99)],
            status=OrderStatus.PROCESSING,
            payment_status=PaymentStatus.PAID,
            shipping_address="42 Main St, Springfield",
            payment_id="pay-002",
        )
        o3 = Order(
            id="ord-003", user_id="u-003",
            items=[OrderItem("p-003", "Running Shoes X", 1, 89.99)],
            status=OrderStatus.CANCELLED,
            payment_status=PaymentStatus.REFUNDED,
            shipping_address="7 Oak Ave, Shelbyville",
        )
        for order in [o1, o2, o3]:
            self._store[order.id] = order
            self._user_index.setdefault(order.user_id, []).append(order.id)

    # ── Queries ──────────────────────────────────────────────────────────────

    def get(self, order_id: str) -> Optional[Order]:
        return self._store.get(order_id)

    def list_by_user(self, user_id: str) -> List[Order]:
        ids = self._user_index.get(user_id, [])
        return [self._store[oid] for oid in ids if oid in self._store]

    def list_all(self) -> List[Order]:
        return list(self._store.values())

    # ── Mutations ────────────────────────────────────────────────────────────

    def create(self, user_id: str, items: List[OrderItem],
               shipping_address: str, notes: str = "") -> Order:
        order = Order(
            id=f"ord-{uuid.uuid4().hex[:8]}",
            user_id=user_id,
            items=items,
            shipping_address=shipping_address,
            notes=notes,
        )
        self._store[order.id] = order
        self._user_index.setdefault(user_id, []).append(order.id)
        return order

    def update_status(self, order_id: str, status: OrderStatus) -> Optional[Order]:
        o = self._store.get(order_id)
        if o:
            o.status = status
            o.updated_at = datetime.utcnow()
        return o

    def set_payment(self, order_id: str, payment_id: str,
                    payment_status: PaymentStatus) -> Optional[Order]:
        o = self._store.get(order_id)
        if o:
            o.payment_id = payment_id
            o.payment_status = payment_status
            o.updated_at = datetime.utcnow()
        return o

    def count(self) -> int:
        return len(self._store)
