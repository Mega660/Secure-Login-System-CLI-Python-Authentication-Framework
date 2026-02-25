# Secure Login System

A full-featured command-line authentication system with secure password hashing, brute-force protection, session management, and role-based access control. Built in pure Python.

## Features

- **Secure password hashing** — PBKDF2-HMAC-SHA256 with 600,000 iterations and random salt
- **Password strength meter** — Real-time scoring with actionable feedback
- **Brute-force protection** — Account locks for 15 minutes after 5 failed attempts
- **Session management** — Token-based sessions with 30-minute auto-expiry
- **Role-based access** — User and Admin roles with separate menus
- **Account management** — Change password, delete account
- **Admin tools** — List all users, deactivate accounts
- **Input validation** — Username format and email checks
- **Persistent storage** — User data saved to `users.json` with atomic writes

## Project Structure

```
LoginSystem/
├── app.py          # CLI entry point — guest/user/admin menus
├── auth.py         # AuthService — registration, login, account ops
├── security.py     # Password hashing, strength scoring, validation
├── session.py      # Token-based session management
├── user_store.py   # JSON-based user persistence
└── users.json      # Auto-generated user database
```

## How to Run

```bash
cd LoginSystem
python app.py
```

No external dependencies required — uses only the Python standard library (Python 3.10+).

## Usage

### Guest Menu (not logged in)

| Command    | Description            |
|------------|------------------------|
| `register` | Create a new account   |
| `login`    | Log in                 |
| `quit`     | Exit                   |

### User Menu (logged in)

| Command    | Description            |
|------------|------------------------|
| `profile`  | View your profile      |
| `password` | Change password        |
| `delete`   | Delete your account    |
| `logout`   | Log out                |

### Admin Menu (additional commands)

| Command      | Description               |
|--------------|---------------------------|
| `users`      | List all registered users |
| `deactivate` | Deactivate a user account |

## Security Details

| Feature             | Implementation                          |
|---------------------|------------------------------------------|
| Hashing algorithm   | PBKDF2-HMAC-SHA256                       |
| Iterations          | 600,000 (OWASP 2023 recommendation)     |
| Salt                | 32 bytes, cryptographically random       |
| Comparison          | Constant-time (`hmac.compare_digest`)    |
| Session tokens      | `secrets.token_urlsafe` (48 bytes)       |
| Lockout threshold   | 5 failed attempts → 15-minute lock       |
| Session lifetime    | 30 minutes of inactivity                 |

## Example

```
╔══════════════════════════════════════════╗
║          Secure Login System             ║
╚══════════════════════════════════════════╝

  Command: register
  Username: alice
  Email: alice@example.com
  Password: ********
  Strength: █████ Very Strong
  Confirm password: ********

  ✓ Registration successful.

  Command: login
  Username: alice
  Password: ********

  ✓ Welcome back, alice!
```
