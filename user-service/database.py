"""
User Service — In-memory Database

Simulates a persistence layer for users.  Seed data is inserted at startup
so the benchmark can run without an external database engine.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from models import User, UserRole, UserStatus


def _hash(password: str) -> str:
    """Deterministic SHA-256 hash — NOT for production use."""
    return hashlib.sha256(password.encode()).hexdigest()


class UserDatabase:
    """Thread-unsafe in-memory store for User objects."""

    def __init__(self) -> None:
        self._store: Dict[str, User] = {}
        self._by_username: Dict[str, str] = {}  # username → id
        self._by_email: Dict[str, str] = {}  # email → id
        self._seed()

    # ── Seed data ────────────────────────────────────────────────────────────

    def _seed(self) -> None:
        seed_users = [
            User(
                id="u-001",
                username="alice",
                email="alice@shopedge.io",
                role=UserRole.ADMIN,
                _password_hash=_hash("AlicePass123!"),
                created_at=datetime(2023, 1, 10),
            ),
            User(
                id="u-002",
                username="bob",
                email="bob@shopedge.io",
                role=UserRole.USER,
                _password_hash=_hash("BobPass456!"),
                created_at=datetime(2023, 3, 15),
            ),
            User(
                id="u-003",
                username="charlie",
                email="charlie@shopedge.io",
                role=UserRole.USER,
                _password_hash=_hash("CharliePass789!"),
                created_at=datetime(2023, 6, 20),
                status=UserStatus.SUSPENDED,
            ),
            User(
                id="u-004",
                username="svc-account",
                email="svc@internal.shopedge.io",
                role=UserRole.SERVICE,
                _password_hash=_hash("ServicePass!"),
                created_at=datetime(2023, 1, 1),
            ),
        ]
        for u in seed_users:
            self._store[u.id] = u
            self._by_username[u.username] = u.id
            self._by_email[u.email] = u.id

    # ── CRUD ─────────────────────────────────────────────────────────────────

    def get_by_id(self, user_id: str) -> Optional[User]:
        return self._store.get(user_id)

    def get_by_username(self, username: str) -> Optional[User]:
        uid = self._by_username.get(username)
        return self._store.get(uid) if uid else None

    def get_by_email(self, email: str) -> Optional[User]:
        uid = self._by_email.get(email)
        return self._store.get(uid) if uid else None

    def list_all(self) -> List[User]:
        return list(self._store.values())

    def create(
        self,
        username: str,
        email: str,
        password: str,
        role: UserRole = UserRole.USER,
    ) -> User:
        if username in self._by_username:
            raise ValueError(f"Username already taken: {username!r}")
        if email in self._by_email:
            raise ValueError(f"Email already registered: {email!r}")
        user = User(
            id=f"u-{uuid.uuid4().hex[:8]}",
            username=username,
            email=email,
            role=role,
            _password_hash=_hash(password),
        )
        self._store[user.id] = user
        self._by_username[username] = user.id
        self._by_email[email] = user.id
        return user

    def update_last_login(self, user_id: str) -> None:
        if user_id in self._store:
            self._store[user_id].last_login = datetime.utcnow()

    def verify_password(self, user: User, password: str) -> bool:
        return user._password_hash == _hash(password)

    def count(self) -> int:
        return len(self._store)
