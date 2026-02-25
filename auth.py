"""Authentication service — ties together users, security, and sessions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from security import (
    hash_password,
    verify_password,
    validate_username,
    validate_email,
    evaluate_password,
)
from session import Session, SessionManager
from user_store import User, UserStore, UserStoreError


MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)


@dataclass
class AuthResult:
    success: bool
    message: str
    session: Optional[Session] = None
    user: Optional[User] = None


class AuthService:
    """Coordinates registration, login, logout, and account management."""

    def __init__(
        self,
        store: Optional[UserStore] = None,
        sessions: Optional[SessionManager] = None,
    ) -> None:
        self._store = store or UserStore()
        self._sessions = sessions or SessionManager()

    # ── Registration ────────────────────────────────────────────────────

    def register(
        self, username: str, email: str, password: str, role: str = "user"
    ) -> AuthResult:
        ok, msg = validate_username(username)
        if not ok:
            return AuthResult(False, msg)

        ok, msg = validate_email(email)
        if not ok:
            return AuthResult(False, msg)

        strength = evaluate_password(password)
        if strength.score < 2:
            tips = " ".join(strength.feedback)
            return AuthResult(False, f"Password too weak ({strength.label}). {tips}")

        user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role=role,
        )
        try:
            self._store.add(user)
        except UserStoreError as exc:
            return AuthResult(False, str(exc))

        return AuthResult(True, "Registration successful.", user=user)

    # ── Login / Logout ──────────────────────────────────────────────────

    def login(self, username: str, password: str) -> AuthResult:
        user = self._store.get(username)
        if user is None:
            return AuthResult(False, "Invalid username or password.")

        if not user.active:
            return AuthResult(False, "Account is deactivated. Contact an admin.")

        # check lockout
        if user.locked_until:
            lock_end = datetime.fromisoformat(user.locked_until)
            if datetime.now() < lock_end:
                remaining = (lock_end - datetime.now()).seconds // 60 + 1
                return AuthResult(
                    False,
                    f"Account locked due to too many failed attempts. "
                    f"Try again in ~{remaining} min.",
                )
            # lockout expired – reset
            user.failed_attempts = 0
            user.locked_until = None

        if not verify_password(password, user.password_hash):
            user.failed_attempts += 1
            if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                user.locked_until = (
                    datetime.now() + LOCKOUT_DURATION
                ).isoformat()
                self._store.update(user)
                return AuthResult(
                    False,
                    f"Account locked for {LOCKOUT_DURATION.seconds // 60} minutes "
                    f"after {MAX_FAILED_ATTEMPTS} failed attempts.",
                )
            self._store.update(user)
            remaining = MAX_FAILED_ATTEMPTS - user.failed_attempts
            return AuthResult(
                False,
                f"Invalid username or password. {remaining} attempt(s) remaining.",
            )

        # success
        user.failed_attempts = 0
        user.locked_until = None
        user.last_login = datetime.now().isoformat()
        self._store.update(user)

        session = self._sessions.create(username)
        return AuthResult(True, f"Welcome back, {username}!", session=session, user=user)

    def logout(self, token: str) -> AuthResult:
        session = self._sessions.get(token)
        if session is None:
            return AuthResult(False, "No active session.")
        self._sessions.revoke(token)
        return AuthResult(True, f"User '{session.username}' logged out.")

    # ── Account management ──────────────────────────────────────────────

    def change_password(
        self, token: str, old_password: str, new_password: str
    ) -> AuthResult:
        session = self._sessions.get(token)
        if session is None:
            return AuthResult(False, "Not authenticated.")

        user = self._store.get(session.username)
        if user is None:
            return AuthResult(False, "User not found.")

        if not verify_password(old_password, user.password_hash):
            return AuthResult(False, "Current password is incorrect.")

        strength = evaluate_password(new_password)
        if strength.score < 2:
            tips = " ".join(strength.feedback)
            return AuthResult(False, f"New password too weak ({strength.label}). {tips}")

        user.password_hash = hash_password(new_password)
        self._store.update(user)
        return AuthResult(True, "Password changed successfully.")

    def deactivate(self, token: str, target_username: str) -> AuthResult:
        """Admin-only: deactivate another user's account."""
        session = self._sessions.get(token)
        if session is None:
            return AuthResult(False, "Not authenticated.")
        admin = self._store.get(session.username)
        if admin is None or admin.role != "admin":
            return AuthResult(False, "Admin privileges required.")

        target = self._store.get(target_username)
        if target is None:
            return AuthResult(False, f"User '{target_username}' not found.")
        target.active = False
        self._store.update(target)
        self._sessions.revoke_user(target_username)
        return AuthResult(True, f"User '{target_username}' deactivated.")

    def delete_account(self, token: str, password: str) -> AuthResult:
        session = self._sessions.get(token)
        if session is None:
            return AuthResult(False, "Not authenticated.")
        user = self._store.get(session.username)
        if user is None:
            return AuthResult(False, "User not found.")
        if not verify_password(password, user.password_hash):
            return AuthResult(False, "Password is incorrect.")
        self._sessions.revoke_user(session.username)
        self._store.delete(session.username)
        return AuthResult(True, "Account deleted permanently.")

    def list_users(self, token: str) -> AuthResult:
        """Admin-only: list all users."""
        session = self._sessions.get(token)
        if session is None:
            return AuthResult(False, "Not authenticated.")
        admin = self._store.get(session.username)
        if admin is None or admin.role != "admin":
            return AuthResult(False, "Admin privileges required.")
        return AuthResult(True, "User list retrieved.")

    # ── Helpers ─────────────────────────────────────────────────────────

    def get_current_user(self, token: str) -> Optional[User]:
        session = self._sessions.get(token)
        if session is None:
            return None
        return self._store.get(session.username)

    @property
    def store(self) -> UserStore:
        return self._store
