#!/usr/bin/env python3
"""
Login System CLI Application
─────────────────────────────
A secure authentication system with:
  • Registration with input validation & password-strength meter
  • Login with brute-force lockout protection
  • Session management with automatic expiry
  • Password change, account deletion
  • Admin role: list users, deactivate accounts

Usage:
    python app.py
"""

from __future__ import annotations

import getpass
import sys
from typing import Optional

from auth import AuthService, AuthResult
from security import evaluate_password


# ── ANSI helpers ────────────────────────────────────────────────────────

def _c(code: str, t: str) -> str:
    return f"\033[{code}m{t}\033[0m"

def bold(t: str) -> str:    return _c("1", t)
def dim(t: str) -> str:     return _c("2", t)
def red(t: str) -> str:     return _c("31", t)
def green(t: str) -> str:   return _c("32", t)
def yellow(t: str) -> str:  return _c("33", t)
def cyan(t: str) -> str:    return _c("36", t)
def magenta(t: str) -> str: return _c("35", t)

STRENGTH_COLORS = {
    "Very Weak": red,
    "Weak":      red,
    "Fair":      yellow,
    "Good":      cyan,
    "Strong":    green,
    "Very Strong": green,
}


# ── Display helpers ─────────────────────────────────────────────────────

def banner() -> None:
    print(bold(cyan("\n╔══════════════════════════════════════════╗")))
    print(bold(cyan("║          Secure Login System             ║")))
    print(bold(cyan("╚══════════════════════════════════════════╝")))


def show_result(result: AuthResult) -> None:
    fn = green if result.success else red
    symbol = "✓" if result.success else "✗"
    print(f"\n  {fn(f'{symbol} {result.message}')}\n")


def prompt(text: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"  {text}{suffix}: ").strip()
    return raw or default


def secure_prompt(text: str) -> str:
    """Prompt that hides input (for passwords)."""
    try:
        return getpass.getpass(f"  {text}: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def show_strength_bar(password: str) -> None:
    """Inline password-strength indicator."""
    strength = evaluate_password(password)
    bar = "█" * strength.score + "░" * (5 - strength.score)
    color_fn = STRENGTH_COLORS.get(strength.label, dim)
    print(f"  Strength: {color_fn(bar)} {color_fn(strength.label)}")
    for tip in strength.feedback:
        print(f"    {dim('•')} {tip}")


# ── Menu definitions ────────────────────────────────────────────────────

GUEST_MENU = {
    "register": "Create a new account",
    "login":    "Log in to your account",
    "quit":     "Exit",
}

USER_MENU = {
    "profile":  "View my profile",
    "password": "Change password",
    "delete":   "Delete my account",
    "logout":   "Log out",
}

ADMIN_MENU = {
    **USER_MENU,
    "users":      "List all users (admin)",
    "deactivate": "Deactivate a user (admin)",
}


def show_menu(menu: dict, title: str = "Menu") -> None:
    print(f"\n  {bold(title)}")
    for key, desc in menu.items():
        print(f"    {bold(key):<16s} {desc}")
    print()


# ── Command handlers ────────────────────────────────────────────────────

def cmd_register(auth: AuthService) -> None:
    print(f"\n  {bold('— Registration —')}")
    username = prompt("Username")
    email = prompt("Email")
    password = secure_prompt("Password")
    if password:
        show_strength_bar(password)
    confirm = secure_prompt("Confirm password")
    if password != confirm:
        print(red("\n  ✗ Passwords do not match.\n"))
        return
    result = auth.register(username, email, password)
    show_result(result)


def cmd_login(auth: AuthService) -> Optional[str]:
    print(f"\n  {bold('— Login —')}")
    username = prompt("Username")
    password = secure_prompt("Password")
    result = auth.login(username, password)
    show_result(result)
    if result.session:
        return result.session.token
    return None


def cmd_profile(auth: AuthService, token: str) -> None:
    user = auth.get_current_user(token)
    if not user:
        print(red("  Session expired."))
        return
    print(f"\n  {bold('— Profile —')}")
    print(f"  Username   : {bold(user.username)}")
    print(f"  Email      : {user.email}")
    print(f"  Role       : {magenta(user.role)}")
    print(f"  Created    : {dim(user.created_at)}")
    print(f"  Last login : {dim(user.last_login or 'N/A')}")
    print(f"  Status     : {green('Active') if user.active else red('Deactivated')}")
    print()


def cmd_change_password(auth: AuthService, token: str) -> None:
    print(f"\n  {bold('— Change Password —')}")
    old = secure_prompt("Current password")
    new = secure_prompt("New password")
    if new:
        show_strength_bar(new)
    confirm = secure_prompt("Confirm new password")
    if new != confirm:
        print(red("\n  ✗ Passwords do not match.\n"))
        return
    result = auth.change_password(token, old, new)
    show_result(result)


def cmd_delete_account(auth: AuthService, token: str) -> bool:
    print(f"\n  {bold(red('— Delete Account —'))}")
    print(yellow("  WARNING: This action is permanent and cannot be undone."))
    confirmation = prompt("Type 'DELETE' to confirm")
    if confirmation != "DELETE":
        print(dim("  Cancelled."))
        return False
    password = secure_prompt("Enter your password")
    result = auth.delete_account(token, password)
    show_result(result)
    return result.success


def cmd_list_users(auth: AuthService, token: str) -> None:
    result = auth.list_users(token)
    if not result.success:
        show_result(result)
        return
    users = auth.store.list_all()
    print(f"\n  {bold('— All Users —')}")
    print(f"  {'Username':<20s} {'Email':<30s} {'Role':<8s} {'Active':<8s}")
    print(f"  {'─'*20} {'─'*30} {'─'*8} {'─'*8}")
    for u in users:
        active = green("Yes") if u.active else red("No")
        print(f"  {u.username:<20s} {u.email:<30s} {u.role:<8s} {active}")
    print()


def cmd_deactivate(auth: AuthService, token: str) -> None:
    target = prompt("Username to deactivate")
    result = auth.deactivate(token, target)
    show_result(result)


# ── Main loop ───────────────────────────────────────────────────────────

def main() -> None:
    auth = AuthService()
    token: Optional[str] = None

    banner()

    while True:
        if token is None:
            # Guest mode
            show_menu(GUEST_MENU, "Welcome")
            choice = prompt("Command").lower()

            if choice == "register":
                cmd_register(auth)
            elif choice == "login":
                token = cmd_login(auth)
            elif choice in ("quit", "q", "exit"):
                print(cyan("\n  Goodbye!\n"))
                break
            else:
                print(red(f"  Unknown command: '{choice}'"))

        else:
            # Logged-in mode
            user = auth.get_current_user(token)
            if user is None:
                print(yellow("  Session expired. Please log in again."))
                token = None
                continue

            menu = ADMIN_MENU if user.role == "admin" else USER_MENU
            show_menu(menu, f"Logged in as {bold(user.username)} ({user.role})")
            choice = prompt("Command").lower()

            if choice == "profile":
                cmd_profile(auth, token)
            elif choice == "password":
                cmd_change_password(auth, token)
            elif choice == "delete":
                if cmd_delete_account(auth, token):
                    token = None
            elif choice == "logout":
                result = auth.logout(token)
                show_result(result)
                token = None
            elif choice == "users" and user.role == "admin":
                cmd_list_users(auth, token)
            elif choice == "deactivate" and user.role == "admin":
                cmd_deactivate(auth, token)
            else:
                print(red(f"  Unknown command: '{choice}'"))


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print(cyan("\n  Goodbye!\n"))
