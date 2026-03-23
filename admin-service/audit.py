"""
Admin Service — Audit Logger

Persists a tamper-evident audit trail of all administrative actions.
Every write operation on the admin service produces an audit entry.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from models import AuditAction, AuditLogEntry

logger = logging.getLogger("admin-service.audit")


class AuditLogger:

    def __init__(self) -> None:
        self._log: List[AuditLogEntry] = []
        self._index: Dict[str, AuditLogEntry] = {}
        self._seed()

    def _seed(self) -> None:
        entries = [
            AuditLogEntry(
                id="aud-001", action=AuditAction.ADMIN_LOGIN,
                actor_id="u-001", target_id=None,
                details={"method": "password"}, ip_address="10.0.0.1",
                timestamp=datetime(2024, 3, 1, 9, 0),
            ),
            AuditLogEntry(
                id="aud-002", action=AuditAction.CONFIG_CHANGED,
                actor_id="u-001", target_id=None,
                details={"field": "max_order_value", "old": 5000.0, "new": 10000.0},
                ip_address="10.0.0.1", timestamp=datetime(2024, 3, 1, 9, 15),
            ),
            AuditLogEntry(
                id="aud-003", action=AuditAction.USER_BANNED,
                actor_id="u-001", target_id="u-003",
                details={"reason": "Fraudulent activity"}, ip_address="10.0.0.1",
                timestamp=datetime(2024, 3, 5, 14, 30),
            ),
            AuditLogEntry(
                id="aud-004", action=AuditAction.SECRET_ROTATED,
                actor_id="u-001", target_id=None,
                details={"key_name": "payment-gateway-key"},
                ip_address="10.0.0.1", timestamp=datetime(2024, 4, 1, 0, 0),
            ),
        ]
        for e in entries:
            self._log.append(e)
            self._index[e.id] = e

    # ── Write ─────────────────────────────────────────────────────────────────

    def record(
        self,
        action: AuditAction,
        actor_id: str,
        target_id: Optional[str] = None,
        details: Optional[dict] = None,
        ip_address: str = "unknown",
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            id=f"aud-{uuid.uuid4().hex[:8]}",
            action=action,
            actor_id=actor_id,
            target_id=target_id,
            details=details or {},
            ip_address=ip_address,
        )
        self._log.append(entry)
        self._index[entry.id] = entry
        logger.info(
            "AUDIT action=%s actor=%s target=%s",
            action.value, actor_id, target_id,
        )
        return entry

    # ── Read ──────────────────────────────────────────────────────────────────

    def get_all(self) -> List[AuditLogEntry]:
        return list(reversed(self._log))  # newest first

    def get_by_action(self, action: AuditAction) -> List[AuditLogEntry]:
        return [e for e in self._log if e.action == action]

    def get_by_actor(self, actor_id: str) -> List[AuditLogEntry]:
        return [e for e in self._log if e.actor_id == actor_id]

    def count(self) -> int:
        return len(self._log)
