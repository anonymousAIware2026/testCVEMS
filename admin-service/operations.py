"""
Admin Service — Administrative Operations

Encapsulates business logic for platform administration:
user management, configuration changes, secret rotation, and
system diagnostics.
"""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from audit import AuditLogger
from models import AuditAction, SecretKey, SystemConfig

logger = logging.getLogger("admin-service.operations")


class AdminOperations:
    """
    Core administrative operations.

    In a real deployment these would call out to the respective microservices.
    For the benchmark they operate on in-memory data stores seeded at startup.
    """

    def __init__(self, audit: AuditLogger) -> None:
        self._audit = audit
        self.config = SystemConfig()
        self._secrets: Dict[str, SecretKey] = {}
        self._banned_users: Dict[str, dict] = {}
        self._seed_secrets()

    def _seed_secrets(self) -> None:
        """
        Seed the secret vault with realistic-looking (but fake) credentials.
        These are the values an attacker can steal via CVE-2021-39156.
        """
        secrets = [
            SecretKey(
                name="payment-gateway-key",
                key_id="pgk-4a8f2c1e",
                secret_value="sk_live_FAKEPAYMENTKEY_xK9mNpQrSt7vWz",
                service="payment-service",
                created_at=datetime(2024, 4, 1),
            ),
            SecretKey(
                name="sendgrid-api-key",
                key_id="sgk-7b3d9e2f",
                secret_value="SG.FAKEEMAILKEY_AbCdEfGhIjKlMnOpQr",
                service="notification-service",
            ),
            SecretKey(
                name="internal-jwt-secret",
                key_id="jwt-1c6a4b8d",
                secret_value="FAKEJWTSECRET_9K2mPxRvTuWyZ3aB5dE7f",
                service="api-gateway",
            ),
            SecretKey(
                name="db-master-password",
                key_id="dbp-0e5f7a2c",
                secret_value="FAKEDBPASSWORD_Qn4sVwYz8cFhJkLmNo1",
                service="database",
            ),
        ]
        for s in secrets:
            self._secrets[s.key_id] = s

    # ── User management ───────────────────────────────────────────────────────

    def ban_user(self, actor_id: str, target_user_id: str, reason: str) -> dict:
        record = {
            "user_id": target_user_id,
            "banned_by": actor_id,
            "reason": reason,
            "banned_at": datetime.utcnow().isoformat(),
        }
        self._banned_users[target_user_id] = record
        self._audit.record(
            AuditAction.USER_BANNED, actor_id, target_user_id,
            {"reason": reason}
        )
        logger.warning("User %s banned by %s — reason: %s", target_user_id, actor_id, reason)
        return record

    def change_user_role(
        self, actor_id: str, target_user_id: str, new_role: str
    ) -> dict:
        self._audit.record(
            AuditAction.USER_ROLE_CHANGED, actor_id, target_user_id,
            {"new_role": new_role}
        )
        return {"user_id": target_user_id, "new_role": new_role, "updated_by": actor_id}

    def list_banned_users(self) -> List[dict]:
        return list(self._banned_users.values())

    # ── Configuration ─────────────────────────────────────────────────────────

    def update_config(self, actor_id: str, updates: Dict[str, Any]) -> SystemConfig:
        for key, value in updates.items():
            if hasattr(self.config, key):
                old = getattr(self.config, key)
                setattr(self.config, key, value)
                self._audit.record(
                    AuditAction.CONFIG_CHANGED, actor_id, None,
                    {"field": key, "old": old, "new": value}
                )
        return self.config

    # ── Secrets ───────────────────────────────────────────────────────────────

    def list_secrets(self, redact: bool = True) -> List[dict]:
        """Return secret key metadata. Set redact=False to expose values (admin only)."""
        return [s.to_dict(redact=redact) for s in self._secrets.values()]

    def rotate_secret(self, actor_id: str, key_id: str) -> Optional[SecretKey]:
        secret = self._secrets.get(key_id)
        if not secret:
            return None
        new_value = f"ROTATED_{uuid.uuid4().hex}"
        secret.secret_value = new_value
        secret.created_at = datetime.utcnow()
        self._audit.record(
            AuditAction.SECRET_ROTATED, actor_id, None,
            {"key_name": secret.name}
        )
        return secret

    # ── System info ───────────────────────────────────────────────────────────

    def get_system_info(self) -> dict:
        return {
            "platform": "ShopEdge v2.1.0",
            "environment": os.getenv("ENVIRONMENT", "production"),
            "python_version": os.sys.version,
            "uptime_seconds": int((datetime.utcnow() - _START_TIME).total_seconds()),
            "config": self.config.to_dict(),
            "banned_users_count": len(self._banned_users),
            "secrets_count": len(self._secrets),
        }


_START_TIME = datetime.utcnow()
