"""Session management — tracks who is currently logged in."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Optional

from security import generate_token


SESSION_LIFETIME = timedelta(minutes=30)


@dataclass
class Session:
    username: str
    token: str
    created_at: datetime = field(default_factory=datetime.now)
    last_activity: datetime = field(default_factory=datetime.now)

    @property
    def is_expired(self) -> bool:
        return datetime.now() - self.last_activity > SESSION_LIFETIME

    def touch(self) -> None:
        """Refresh the last-activity timestamp."""
        self.last_activity = datetime.now()


class SessionManager:
    """In-memory session store (single-process)."""

    def __init__(self) -> None:
        self._sessions: Dict[str, Session] = {}   # token → Session

    def create(self, username: str) -> Session:
        """Create a new session for *username*, invalidating any prior one."""
        # revoke existing sessions for this user
        self._sessions = {
            t: s for t, s in self._sessions.items() if s.username != username
        }
        token = generate_token()
        session = Session(username=username, token=token)
        self._sessions[token] = session
        return session

    def get(self, token: str) -> Optional[Session]:
        session = self._sessions.get(token)
        if session is None:
            return None
        if session.is_expired:
            self.revoke(token)
            return None
        session.touch()
        return session

    def revoke(self, token: str) -> None:
        self._sessions.pop(token, None)

    def revoke_user(self, username: str) -> None:
        self._sessions = {
            t: s for t, s in self._sessions.items() if s.username != username
        }

    def active_sessions(self) -> list[Session]:
        self._cleanup()
        return list(self._sessions.values())

    def _cleanup(self) -> None:
        self._sessions = {
            t: s for t, s in self._sessions.items() if not s.is_expired
        }
