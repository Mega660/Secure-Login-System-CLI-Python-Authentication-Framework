"""
Security utilities — password hashing, token generation, input validation.

Uses PBKDF2-HMAC-SHA256 with a random salt (stdlib only, no external deps).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import string
from dataclasses import dataclass


# ── Password hashing ───────────────────────────────────────────────────

HASH_ALGO = "sha256"
ITERATIONS = 600_000  # OWASP 2023 recommendation for PBKDF2-SHA256
SALT_BYTES = 32


def hash_password(password: str) -> str:
    """Return a storable string: algorithm$iterations$salt_hex$hash_hex."""
    salt = os.urandom(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac(HASH_ALGO, password.encode(), salt, ITERATIONS)
    return f"{HASH_ALGO}${ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time comparison of a plaintext password against a stored hash."""
    try:
        algo, iters_str, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            algo, password.encode(), bytes.fromhex(salt_hex), int(iters_str)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


# ── Token generation ────────────────────────────────────────────────────

def generate_token(length: int = 48) -> str:
    """URL-safe random token for sessions / password resets."""
    return secrets.token_urlsafe(length)


# ── Password strength ──────────────────────────────────────────────────

@dataclass
class PasswordStrength:
    score: int          # 0-5
    label: str          # Weak / Fair / Good / Strong / Very Strong
    feedback: list[str]


def evaluate_password(password: str) -> PasswordStrength:
    """Score a password's strength and give feedback."""
    feedback: list[str] = []
    score = 0

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters.")

    if len(password) >= 12:
        score += 1

    if re.search(r"[A-Z]", password) and re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Mix uppercase and lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Add at least one digit.")

    if re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]", password):
        score += 1
    else:
        feedback.append("Include a special character (!@#$%...).")

    labels = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong"]
    return PasswordStrength(score=score, label=labels[score], feedback=feedback)


# ── Input validation ───────────────────────────────────────────────────

USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{2,29}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


def validate_username(username: str) -> tuple[bool, str]:
    if not USERNAME_RE.match(username):
        return False, (
            "Username must start with a letter, contain only letters/digits/underscores, "
            "and be 3-30 characters."
        )
    return True, ""


def validate_email(email: str) -> tuple[bool, str]:
    if not EMAIL_RE.match(email):
        return False, "Invalid email format."
    return True, ""
