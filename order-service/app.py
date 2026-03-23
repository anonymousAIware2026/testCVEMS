"""
Order Service — Flask Application
Runs on port 8003.
"""

from __future__ import annotations

import json
import logging

from flask import Flask, Response, request

from database import OrderDatabase
from models import CreateOrderRequest, OrderStatus
from processor import OrderProcessor
from utils import build_error, build_success, paginate, parse_int

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("order-service")

app = Flask(__name__)
db = OrderDatabase()
processor = OrderProcessor()


def _json(data: dict, status: int = 200) -> Response:
    return Response(json.dumps(data), status=status, content_type="application/json")


@app.route("/health", methods=["GET"])
def health() -> Response:
    return _json({"status": "healthy", "service": "order-service", "orders": db.count()})


@app.route("/api/orders", methods=["GET"])
def list_orders() -> Response:
    user_id = request.headers.get("X-User-Id")
    role = request.headers.get("X-User-Role", "anonymous")

    if role == "admin":
        orders = db.list_all()
    elif user_id:
        orders = db.list_by_user(user_id)
    else:
        return _json(build_error("User identity required", 401), 401)

    page = parse_int(request.args.get("page"), 1)
    per_page = parse_int(request.args.get("per_page"), 20)
    page_items, meta = paginate([o.to_dict() for o in orders], page, per_page)
    return _json(build_success(page_items, **meta))


@app.route("/api/orders/<order_id>", methods=["GET"])
def get_order(order_id: str) -> Response:
    user_id = request.headers.get("X-User-Id")
    role = request.headers.get("X-User-Role", "anonymous")
    order = db.get(order_id)
    if not order:
        return _json(build_error("Order not found", 404), 404)
    if role != "admin" and order.user_id != user_id:
        return _json(build_error("Forbidden", 403), 403)
    return _json(build_success(order.to_dict()))


@app.route("/api/orders", methods=["POST"])
def create_order() -> Response:
    body = request.get_json(silent=True) or {}
    user_id = request.headers.get("X-User-Id", body.get("user_id", ""))

    req = CreateOrderRequest(
        user_id=user_id,
        items=body.get("items", []),
        shipping_address=body.get("shipping_address", ""),
        notes=body.get("notes", ""),
    )
    try:
        req.validate()
    except ValueError as exc:
        return _json(build_error(str(exc)), 400)

    items, err = processor.build_order_items(req.items)
    if err:
        return _json(build_error(err, 422), 422)

    order = db.create(req.user_id, items, req.shipping_address, req.notes)
    return _json(build_success(order.to_dict(), "Order created"), 201)


@app.route("/api/orders/<order_id>/cancel", methods=["POST"])
def cancel_order(order_id: str) -> Response:
    order = db.get(order_id)
    if not order:
        return _json(build_error("Order not found", 404), 404)
    if not processor.can_cancel(order):
        return _json(build_error(f"Cannot cancel order in status: {order.status.value}"), 409)
    if order.payment_id:
        processor.initiate_refund(order)
    db.update_status(order_id, OrderStatus.CANCELLED)
    return _json(build_success(order.to_dict(), "Order cancelled"))


@app.route("/api/orders/<order_id>/advance", methods=["POST"])
def advance_order(order_id: str) -> Response:
    """Admin-only: advance order to next status."""
    if request.headers.get("X-User-Role") != "admin":
        return _json(build_error("Forbidden — admin only", 403), 403)
    order = db.get(order_id)
    if not order:
        return _json(build_error("Order not found", 404), 404)
    next_status = processor.advance_status(order)
    if not next_status:
        return _json(build_error(f"No transition from {order.status.value}"), 409)
    db.update_status(order_id, next_status)
    return _json(build_success(order.to_dict(), f"Order advanced to {next_status.value}"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8003, debug=False)
