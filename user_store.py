"""User model and JSON-based user store."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class User:
    username: str
    email: str
    password_hash: str
    role: str = "user"                       # user | admin
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    last_login: Optional[str] = None
    failed_attempts: int = 0
    locked_until: Optional[str] = None       # ISO timestamp
    active: bool = True

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> User:
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


class UserStoreError(Exception):
    """Raised on storage failures."""


class UserStore:
    """Thread-naive JSON file store for user records."""

    _DEFAULT_PATH = Path(__file__).parent / "users.json"

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or self._DEFAULT_PATH
        self._users: Dict[str, User] = {}
        self._load()

    # ── Public API ──────────────────────────────────────────────────────

    def add(self, user: User) -> None:
        if user.username in self._users:
            raise UserStoreError(f"Username '{user.username}' already taken.")
        if any(u.email == user.email for u in self._users.values()):
            raise UserStoreError(f"Email '{user.email}' already registered.")
        self._users[user.username] = user
        self._save()

    def get(self, username: str) -> Optional[User]:
        return self._users.get(username)

    def update(self, user: User) -> None:
        if user.username not in self._users:
            raise UserStoreError(f"User '{user.username}' not found.")
        self._users[user.username] = user
        self._save()

    def delete(self, username: str) -> None:
        if username not in self._users:
            raise UserStoreError(f"User '{username}' not found.")
        del self._users[username]
        self._save()

    def list_all(self) -> List[User]:
        return list(self._users.values())

    def exists(self, username: str) -> bool:
        return username in self._users

    # ── Persistence ─────────────────────────────────────────────────────

    def _load(self) -> None:
        if not self._path.exists():
            self._users = {}
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            self._users = {k: User.from_dict(v) for k, v in raw.items()}
        except (json.JSONDecodeError, TypeError) as exc:
            raise UserStoreError(f"Corrupted user file: {exc}") from exc

    def _save(self) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {k: v.to_dict() for k, v in self._users.items()},
                indent=2,
            ),
            encoding="utf-8",
        )
        tmp.replace(self._path)
