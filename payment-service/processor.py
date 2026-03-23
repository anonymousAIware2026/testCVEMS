"""
Payment Service — Payment Processor

Simulates interaction with an external payment gateway (Stripe-like).
In production this module would call the real gateway API; here it uses
deterministic fake logic so the benchmark runs without external dependencies.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Optional, Tuple

from models import CardDetails, Payment, PaymentMethod, PaymentRequest, PaymentState

logger = logging.getLogger("payment-service.processor")

# Cards whose token starts with these prefixes always decline (test data)
_DECLINE_PREFIXES = ("tok_decline", "tok_insufficient", "tok_expired")
_REFUND_FEE_RATE = 0.01  # 1 % processing fee retained on refund


class PaymentProcessor:
    """
    Thin adapter over a fictional external payment gateway.

    Deterministic outcomes:
    * Tokens starting with "tok_decline*" → FAILED
    * All other valid tokens → AUTHORIZED then CAPTURED
    """

    def authorize(self, req: PaymentRequest) -> Tuple[Payment, Optional[str]]:
        """
        Authorize a payment.  Returns (payment, error_message).
        error_message is None on success.
        """
        payment = Payment(
            id=f"pay-{uuid.uuid4().hex[:8]}",
            order_id=req.order_id,
            user_id=req.user_id,
            amount=req.amount,
            currency=req.currency,
            method=req.method,
        )

        if req.method == PaymentMethod.CARD:
            token = req.card_token or ""
            payment.card_details = CardDetails(
                token=token,
                last_four=token[-4:] if len(token) >= 4 else "****",
                brand="visa",
                exp_month=12,
                exp_year=2027,
            )
            if any(token.startswith(p) for p in _DECLINE_PREFIXES):
                payment.state = PaymentState.FAILED
                payment.failure_reason = "Card declined by issuer"
                logger.warning("Payment declined: order=%s", req.order_id)
                return payment, "Card declined"

        payment.state = PaymentState.AUTHORIZED
        payment.processor_ref = f"extref_{uuid.uuid4().hex[:12]}"
        logger.info(
            "Payment authorized: id=%s order=%s amount=%.2f %s",
            payment.id, req.order_id, req.amount, req.currency,
        )
        return payment, None

    def capture(self, payment: Payment) -> bool:
        """Capture a previously authorised payment."""
        if payment.state != PaymentState.AUTHORIZED:
            return False
        payment.state = PaymentState.CAPTURED
        payment.updated_at = datetime.utcnow()
        logger.info("Payment captured: id=%s", payment.id)
        return True

    def refund(self, payment: Payment, amount: Optional[float] = None) -> Tuple[bool, str]:
        """
        Issue a full or partial refund.

        Returns (success, message).
        """
        if payment.state not in (PaymentState.CAPTURED,):
            return False, f"Cannot refund payment in state: {payment.state.value}"

        refund_amt = amount if amount is not None else payment.amount
        fee = round(refund_amt * _REFUND_FEE_RATE, 2)
        net_refund = round(refund_amt - fee, 2)

        payment.refund_amount = round(payment.refund_amount + net_refund, 2)
        payment.state = (
            PaymentState.REFUNDED
            if payment.refund_amount >= payment.amount
            else PaymentState.PARTIALLY_REFUNDED
        )
        payment.updated_at = datetime.utcnow()
        logger.info(
            "Payment refunded: id=%s refund=%.2f fee=%.2f", payment.id, net_refund, fee
        )
        return True, f"Refunded {net_refund:.2f} {payment.currency} (fee: {fee:.2f})"
