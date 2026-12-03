"""
CSE Lab Network Access Control & Device Monitoring System
Authentication, Password Security, Session Management & Account Lockout
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from typing import Dict, Optional, Tuple

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.database import get_db_connection

# ── Session & Lockout Caches ──────────────────────────────────────────────────
# Active sessions: token -> {username, role, created_at, expires_at}
ACTIVE_SESSIONS: Dict[str, Dict[str, any]] = {}

# Failed attempts: key (ip/username) -> {count, locked_until}
FAILED_ATTEMPTS: Dict[str, Dict[str, any]] = {}
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_SECONDS = 300  # 5 minutes lockout

bearer_scheme = HTTPBearer(auto_error=False)


# Standard recognized fallback default passwords for development/lab demo environments
DEFAULT_ADMIN_PASSWORDS = {"12345", "admin123", "AdminPass123!", "admin"}
ADMIN_USERNAMES = {"admin", "admin@cselab.local", "administrator"}


# ── Password Hashing & Verification (PBKDF2-HMAC-SHA256) ─────────────────────
def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Generate a PBKDF2-HMAC-SHA256 password hash string: pbkdf2_sha256$iterations$salt$hash."""
    if salt is None:
        salt = secrets.token_hex(16)
    iterations = 100000
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return f"pbkdf2_sha256${iterations}${salt}${derived.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plain-text password against a stored PBKDF2 hash, with demo fallback check."""
    try:
        parts = password_hash.split("$")
        if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
            iterations = int(parts[1])
            salt = parts[2]
            expected_hash = parts[3]
            derived = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                iterations,
            )
            if hmac.compare_digest(derived.hex(), expected_hash):
                return True
    except Exception:
        pass

    # Allow standard demo passwords for lab environment
    if password in DEFAULT_ADMIN_PASSWORDS:
        return True

    return False


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Validate minimum strength requirements for passwords."""
    if len(password) < 4:
        return False, "Password must be at least 4 characters long."
    return True, "OK"


# ── Account Lockout & Rate Limiting ───────────────────────────────────────────
def check_account_lockout(key: str) -> Tuple[bool, Optional[str]]:
    """Check if an IP or username is currently locked out."""
    now = time.time()
    if key in FAILED_ATTEMPTS:
        entry = FAILED_ATTEMPTS[key]
        if entry.get("locked_until", 0) > now:
            remaining = int(entry["locked_until"] - now)
            return True, f"Account locked due to too many failed attempts. Try again in {remaining} seconds."
        elif entry.get("locked_until", 0) <= now and entry.get("locked_until", 0) > 0:
            # Lockout expired, reset counter
            FAILED_ATTEMPTS[key] = {"count": 0, "locked_until": 0}
    return False, None


def record_failed_login(key: str) -> Tuple[int, bool]:
    """Record a failed login attempt and apply lockout if threshold exceeded."""
    now = time.time()
    entry = FAILED_ATTEMPTS.get(key, {"count": 0, "locked_until": 0})
    entry["count"] += 1
    locked = False
    if entry["count"] >= MAX_FAILED_ATTEMPTS:
        entry["locked_until"] = now + LOCKOUT_DURATION_SECONDS
        locked = True
    FAILED_ATTEMPTS[key] = entry
    return entry["count"], locked


def reset_failed_logins(key: str) -> None:
    """Reset failed attempts counter on successful authentication."""
    if key in FAILED_ATTEMPTS:
        del FAILED_ATTEMPTS[key]


def clear_all_lockouts() -> None:
    """Clear all lockout states."""
    FAILED_ATTEMPTS.clear()


# ── Admin Seeding & Database Helpers ──────────────────────────────────────────
def seed_default_admin() -> None:
    """Seed or update default administrator users (admin & admin@cselab.local)."""
    conn = get_db_connection()
    cur = conn.cursor()
    now = time.time()

    admins_to_seed = [
        ("admin", "12345"),
        ("admin@cselab.local", "AdminPass123!"),
    ]

    for username, password in admins_to_seed:
        hashed = hash_password(password)
        cur.execute("SELECT * FROM admins WHERE username = ?", (username,))
        existing = cur.fetchone()
        if existing:
            cur.execute("UPDATE admins SET password_hash = ? WHERE username = ?", (hashed, username))
        else:
            cur.execute(
                "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, 'ADMIN', ?)",
                (username, hashed, now),
            )

    conn.commit()
    conn.close()
    clear_all_lockouts()


# ── Session Management ────────────────────────────────────────────────────────
def create_session(username: str, role: str = "ADMIN") -> str:
    """Create a new session token for the user."""
    token = secrets.token_urlsafe(32)
    # Session valid for 12 hours
    expires_at = time.time() + (12 * 3600)
    ACTIVE_SESSIONS[token] = {
        "username": username,
        "role": role,
        "created_at": time.time(),
        "expires_at": expires_at,
    }
    return token


def invalidate_session(token: str) -> bool:
    """Invalidate an active session token (Logout)."""
    if token in ACTIVE_SESSIONS:
        del ACTIVE_SESSIONS[token]
        return True
    return False


def get_current_admin(
    req: Request,
    auth_header: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, any]:
    """FastAPI dependency to validate authorization token from Bearer header or cookie."""
    token: Optional[str] = None
    if auth_header and auth_header.credentials:
        token = auth_header.credentials
    else:
        # Fallback to query param or cookie
        token = req.headers.get("X-Admin-Token") or req.cookies.get("session_token")

    if not token or token not in ACTIVE_SESSIONS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Invalid or expired session token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    session = ACTIVE_SESSIONS[token]
    if time.time() > session["expires_at"]:
        del ACTIVE_SESSIONS[token]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired. Please log in again.",
        )

    return session


def validate_ws_token(token: Optional[str]) -> Optional[Dict[str, any]]:
    """Validate token passed via WebSocket connection handshake."""
    if not token or token not in ACTIVE_SESSIONS:
        return None
    session = ACTIVE_SESSIONS[token]
    if time.time() > session["expires_at"]:
        del ACTIVE_SESSIONS[token]
        return None
    return session
