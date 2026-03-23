"""
Product Service — Flask Application
Runs on port 8002.
"""

from __future__ import annotations

import json
import logging

from flask import Flask, Response, request

from cache import product_cache, TTLCache
from database import ProductDatabase
from models import ProductCategory, ProductSearchQuery
from utils import build_error, build_success, paginate, parse_float, parse_int

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("product-service")

app = Flask(__name__)
db = ProductDatabase()


def _json(data: dict, status: int = 200) -> Response:
    return Response(json.dumps(data), status=status, content_type="application/json")


# ── Health ────────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health() -> Response:
    return _json({"status": "healthy", "service": "product-service",
                  "products": db.count(), "cache": product_cache.stats()})


# ── Products ──────────────────────────────────────────────────────────────────


@app.route("/api/products", methods=["GET"])
def list_products() -> Response:
    page = parse_int(request.args.get("page"), 1)
    per_page = parse_int(request.args.get("per_page"), 20)
    category_str = request.args.get("category")
    keyword = request.args.get("q")
    min_price = request.args.get("min_price")
    max_price = request.args.get("max_price")
    in_stock = request.args.get("in_stock", "false").lower() == "true"

    # Build cache key from query params
    cache_key = TTLCache.make_key(page, per_page, category_str, keyword,
                                   min_price, max_price, in_stock)
    cached = product_cache.get(cache_key)
    if cached:
        return _json(cached)

    category = None
    if category_str:
        try:
            category = ProductCategory(category_str)
        except ValueError:
            return _json(build_error(f"Unknown category: {category_str!r}"), 400)

    query = ProductSearchQuery(
        keyword=keyword,
        category=category,
        min_price=parse_float(min_price) if min_price else None,
        max_price=parse_float(max_price) if max_price else None,
        in_stock_only=in_stock,
        page=page,
        per_page=per_page,
    )
    items = db.search(query)
    page_items, meta = paginate([p.to_dict() for p in items], page, per_page)
    result = build_success(page_items, **meta)
    product_cache.set(cache_key, result)
    return _json(result)


@app.route("/api/products/<product_id>", methods=["GET"])
def get_product(product_id: str) -> Response:
    cache_key = TTLCache.make_key("product", product_id)
    cached = product_cache.get(cache_key)
    if cached:
        return _json(cached)

    product = db.get(product_id)
    if not product:
        return _json(build_error("Product not found", 404), 404)

    result = build_success(product.to_dict())
    product_cache.set(cache_key, result, ttl=60)
    return _json(result)


@app.route("/api/products", methods=["POST"])
def create_product() -> Response:
    body = request.get_json(silent=True) or {}
    try:
        product = db.create(
            name=body["name"],
            description=body.get("description", ""),
            price=float(body["price"]),
            stock_qty=int(body.get("stock_qty", 0)),
            category=ProductCategory(body.get("category", "other")),
        )
    except (KeyError, ValueError) as exc:
        return _json(build_error(str(exc)), 400)

    product_cache.flush()
    return _json(build_success(product.to_dict(), "Product created"), 201)


@app.route("/api/products/<product_id>/stock", methods=["PATCH"])
def update_stock(product_id: str) -> Response:
    body = request.get_json(silent=True) or {}
    delta = body.get("delta", 0)
    updated = db.update_stock(product_id, int(delta))
    if not updated:
        return _json(build_error("Product not found", 404), 404)
    product_cache.delete(TTLCache.make_key("product", product_id))
    return _json(build_success(updated.to_dict(), "Stock updated"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8002, debug=False)
