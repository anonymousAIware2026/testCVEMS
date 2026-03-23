"""
User Service — Data Models

Defines the User domain object and related value types used throughout
the user-service.  All persistence is handled by database.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class UserRole(str, Enum):
    ADMIN = "admin"
    USER = "user"
    SERVICE = "service"
    ANONYMOUS = "anonymous"


class UserStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    PENDING = "pending"


@dataclass
class User:
    """Core user domain entity."""

    id: str
    username: str
    email: str
    role: UserRole = UserRole.USER
    status: UserStatus = UserStatus.ACTIVE
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_login: Optional[datetime] = None
    # Never serialise this field in API responses
    _password_hash: str = field(default="", repr=False)

    # ── Validation ───────────────────────────────────────────────────────────

    def __post_init__(self) -> None:
        if not self._is_valid_email(self.email):
            raise ValueError(f"Invalid email address: {self.email!r}")
        if len(self.username) < 3:
            raise ValueError("Username must be at least 3 characters")

    @staticmethod
    def _is_valid_email(email: str) -> bool:
        return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))

    # ── Serialisation ────────────────────────────────────────────────────────

    def to_dict(self, include_sensitive: bool = False) -> dict:
        """Return a JSON-serialisable dict. Omits password hash by default."""
        d = {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role.value,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "last_login": (
                self.last_login.isoformat() if self.last_login else None
            ),
        }
        if include_sensitive:
            d["password_hash"] = self._password_hash
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "User":
        return cls(
            id=data["id"],
            username=data["username"],
            email=data["email"],
            role=UserRole(data.get("role", UserRole.USER)),
            status=UserStatus(data.get("status", UserStatus.ACTIVE)),
            _password_hash=data.get("password_hash", ""),
        )


@dataclass
class LoginRequest:
    username: str
    password: str

    def validate(self) -> None:
        if not self.username or not self.password:
            raise ValueError("username and password are required")


@dataclass
class RegisterRequest:
    username: str
    email: str
    password: str

    def validate(self) -> None:
        if len(self.password) < 8:
            raise ValueError("Password must be at least 8 characters")
        if not User._is_valid_email(self.email):
            raise ValueError(f"Invalid email: {self.email!r}")
