"""
Product Service — In-memory Database
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Dict, List, Optional

from models import Product, ProductCategory, ProductSearchQuery, ProductStatus


class ProductDatabase:

    def __init__(self) -> None:
        self._store: Dict[str, Product] = {}
        self._seed()

    def _seed(self) -> None:
        products = [
            Product("p-001", "Laptop Pro 15", "High-performance laptop", 1299.99, 45,
                    ProductCategory.ELECTRONICS, tags=["laptop", "tech"]),
            Product("p-002", "Wireless Headphones", "Noise-cancelling BT headphones", 249.99, 120,
                    ProductCategory.ELECTRONICS, tags=["audio", "wireless"]),
            Product("p-003", "Running Shoes X", "Lightweight trail runners", 89.99, 200,
                    ProductCategory.SPORTS, tags=["shoes", "running"]),
            Product("p-004", "Python Cookbook", "Advanced Python recipes", 39.99, 80,
                    ProductCategory.BOOKS, tags=["python", "programming"]),
            Product("p-005", "Smart Watch Ultra", "Fitness & health tracker", 349.99, 60,
                    ProductCategory.ELECTRONICS, tags=["wearable", "health"]),
            Product("p-006", "Yoga Mat Pro", "Non-slip premium mat", 49.99, 150,
                    ProductCategory.SPORTS, tags=["yoga", "fitness"]),
            Product("p-007", "Coffee Maker Deluxe", "12-cup programmable brewer", 79.99, 90,
                    ProductCategory.HOME, tags=["kitchen", "coffee"]),
            Product("p-008", "Winter Jacket", "Waterproof insulated jacket", 149.99, 0,
                    ProductCategory.CLOTHING, ProductStatus.OUT_OF_STOCK,
                    tags=["jacket", "outdoor"]),
        ]
        for p in products:
            self._store[p.id] = p

    # ── Queries ──────────────────────────────────────────────────────────────

    def get(self, product_id: str) -> Optional[Product]:
        return self._store.get(product_id)

    def list_all(self) -> List[Product]:
        return list(self._store.values())

    def search(self, query: ProductSearchQuery) -> List[Product]:
        results = list(self._store.values())

        if query.keyword:
            kw = query.keyword.lower()
            results = [
                p for p in results
                if kw in p.name.lower() or kw in p.description.lower()
                or any(kw in t for t in p.tags)
            ]
        if query.category:
            results = [p for p in results if p.category == query.category]
        if query.min_price is not None:
            results = [p for p in results if p.price >= query.min_price]
        if query.max_price is not None:
            results = [p for p in results if p.price <= query.max_price]
        if query.in_stock_only:
            results = [p for p in results if p.stock_qty > 0]

        return results

    # ── Mutations ────────────────────────────────────────────────────────────

    def create(self, name: str, description: str, price: float,
               stock_qty: int, category: ProductCategory) -> Product:
        p = Product(
            id=f"p-{uuid.uuid4().hex[:8]}",
            name=name,
            description=description,
            price=price,
            stock_qty=stock_qty,
            category=category,
        )
        self._store[p.id] = p
        return p

    def update_stock(self, product_id: str, delta: int) -> Optional[Product]:
        """Adjust stock by *delta* (negative to decrement)."""
        p = self._store.get(product_id)
        if p is None:
            return None
        p.stock_qty = max(0, p.stock_qty + delta)
        p.status = ProductStatus.OUT_OF_STOCK if p.stock_qty == 0 else ProductStatus.ACTIVE
        p.updated_at = datetime.utcnow()
        return p

    def count(self) -> int:
        return len(self._store)
