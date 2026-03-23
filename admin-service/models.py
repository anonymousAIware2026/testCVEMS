"""
Admin Service — Data Models

Models for administrative data structures including system configuration,
user management records, and audit entries.  This service holds sensitive
operational data that should only be accessible to admins — it is the
*target* of the CVE-2021-39156 exploit in this benchmark.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class AuditAction(str, Enum):
    USER_CREATED = "user_created"
    USER_BANNED = "user_banned"
    USER_ROLE_CHANGED = "user_role_changed"
    CONFIG_CHANGED = "config_changed"
    SECRET_ROTATED = "secret_rotated"
    ADMIN_LOGIN = "admin_login"
    DATA_EXPORT = "data_export"


@dataclass
class AuditLogEntry:
    id: str
    action: AuditAction
    actor_id: str
    target_id: Optional[str]
    details: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)
    ip_address: str = "unknown"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "action": self.action.value,
            "actor_id": self.actor_id,
            "target_id": self.target_id,
            "details": self.details,
            "timestamp": self.timestamp.isoformat(),
            "ip_address": self.ip_address,
        }


@dataclass
class SystemConfig:
    """Mutable platform-wide configuration — admin eyes only."""

    maintenance_mode: bool = False
    max_order_value: float = 10_000.0
    allowed_payment_methods: List[str] = field(
        default_factory=lambda: ["card", "paypal", "bank_transfer"]
    )
    feature_flags: Dict[str, bool] = field(
        default_factory=lambda: {
            "new_checkout_flow": True,
            "loyalty_program": False,
            "beta_search": True,
        }
    )
    rate_limit_per_minute: int = 200
    session_timeout_minutes: int = 60

    def to_dict(self) -> dict:
        return {
            "maintenance_mode": self.maintenance_mode,
            "max_order_value": self.max_order_value,
            "allowed_payment_methods": self.allowed_payment_methods,
            "feature_flags": self.feature_flags,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "session_timeout_minutes": self.session_timeout_minutes,
        }


@dataclass
class SecretKey:
    """Sensitive API key entry — should NEVER be exposed to non-admin callers."""

    name: str
    key_id: str
    secret_value: str          # Redacted in non-admin contexts
    service: str
    created_at: datetime = field(default_factory=datetime.utcnow)
    expires_at: Optional[datetime] = None
    active: bool = True

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "name": self.name,
            "key_id": self.key_id,
            "secret_value": "***REDACTED***" if redact else self.secret_value,
            "service": self.service,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "active": self.active,
        }
