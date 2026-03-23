"""
Payment Service — Flask Application
Runs on port 8005.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Dict

from flask import Flask, Response, request

from models import Payment, PaymentMethod, PaymentRequest, PaymentState
from processor import PaymentProcessor
from utils import build_error, build_success, format_amount, paginate, parse_float
from validator import PaymentValidator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("payment-service")

app = Flask(__name__)
processor = PaymentProcessor()
validator = PaymentValidator()

# In-memory payment store
_payments: Dict[str, Payment] = {}


def _json(data: dict, status: int = 200) -> Response:
    return Response(json.dumps(data), status=status, content_type="application/json")


# ── Health ────────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health() -> Response:
    return _json({"status": "healthy", "service": "payment-service",
                  "payments": len(_payments)})


# ── Payments ──────────────────────────────────────────────────────────────────


@app.route("/api/payments", methods=["POST"])
def create_payment() -> Response:
    body = request.get_json(silent=True) or {}
    try:
        req = PaymentRequest(
            order_id=body["order_id"],
            user_id=body.get("user_id", request.headers.get("X-User-Id", "unknown")),
            amount=float(body["amount"]),
            currency=body.get("currency", "USD").upper(),
            method=PaymentMethod(body.get("method", "card")),
            card_token=body.get("card_token"),
        )
        req.validate()
    except (KeyError, ValueError) as exc:
        return _json(build_error(str(exc)), 400)

    ok, err = validator.validate(req)
    if not ok:
        return _json(build_error(err, 422), 422)

    fraud_score = validator.score_fraud_risk(req.amount, req.user_id)
    if fraud_score >= 0.8:
        return _json(build_error(f"Payment blocked: high fraud risk ({fraud_score:.2f})", 403), 403)

    payment, err = processor.authorize(req)
    _payments[payment.id] = payment

    if err:
        return _json(build_error(err, 402), 402)

    # Auto-capture on authorization
    processor.capture(payment)
    return _json(build_success(payment.to_dict(), "Payment processed"), 201)


@app.route("/api/payments/<payment_id>", methods=["GET"])
def get_payment(payment_id: str) -> Response:
    payment = _payments.get(payment_id)
    if not payment:
        return _json(build_error("Payment not found", 404), 404)

    user_id = request.headers.get("X-User-Id")
    role = request.headers.get("X-User-Role", "anonymous")
    if role != "admin" and payment.user_id != user_id:
        return _json(build_error("Forbidden", 403), 403)

    return _json(build_success(payment.to_dict()))


@app.route("/api/payments/<payment_id>/refund", methods=["POST"])
def refund_payment(payment_id: str) -> Response:
    payment = _payments.get(payment_id)
    if not payment:
        return _json(build_error("Payment not found", 404), 404)

    body = request.get_json(silent=True) or {}
    amount = parse_float(body.get("amount")) or None

    success, message = processor.refund(payment, amount)
    if not success:
        return _json(build_error(message, 409), 409)
    return _json(build_success(payment.to_dict(), message))


@app.route("/api/payments", methods=["GET"])
def list_payments() -> Response:
    """Admin-only endpoint to list all payments."""
    if request.headers.get("X-User-Role") != "admin":
        return _json(build_error("Forbidden — admin only", 403), 403)
    all_payments = [p.to_dict() for p in _payments.values()]
    page_items, meta = paginate(all_payments)
    return _json(build_success(page_items, **meta))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8005, debug=False)
