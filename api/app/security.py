"""Password hashing, JWT tokens and login brute-force protection."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
import uuid
from dataclasses import dataclass

import jwt

PBKDF2_ITERATIONS = 310_000
ROLES = ("admin", "analyst", "viewer")

# v1.4 RBAC: every endpoint names the permission it needs; roles are bundles of permissions.
_VIEWER = {"alerts:read", "events:read", "rules:read", "assets:read", "iocs:read", "suppressions:read",
           "groups:read", "sensors:read", "models:read", "incidents:read", "cases:read", "response:read", "reports:read"}
_ANALYST = _VIEWER | {"reports:write", "response:request", "cases:write", "pcap:read", "hunt:run", "groups:triage", "alerts:label", "rules:write", "assets:write", "iocs:write", "suppressions:write"}
_ADMIN = _ANALYST | {"rules:delete", "assets:delete", "iocs:delete", "suppressions:delete", "users:manage",
                     "notifications:read", "audit:read", "sensors:manage", "models:manage", "response:approve",
                     "pii:read"}                       # v4.4: clear-text personal data (audited)
PERMISSIONS: dict[str, frozenset] = {"viewer": frozenset(_VIEWER), "analyst": frozenset(_ANALYST),
                                     "admin": frozenset(_ADMIN)}
ALL_PERMISSIONS = frozenset(_ADMIN)


def has_perm(role: str, perm: str) -> bool:
    if perm not in ALL_PERMISSIONS:
        raise ValueError(f"unknown permission {perm!r}")      # typo guard at import time
    return perm in PERMISSIONS.get(role, frozenset())


# ------------------------------------------------------------------ passwords
def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"pbkdf2_sha256${iterations}${b64(salt)}${b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt_b64), int(iters))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except (ValueError, TypeError):
        return False


# Used to keep login timing similar for unknown users.
DUMMY_HASH = hash_password(secrets.token_hex(16))


# ------------------------------------------------------------------ tokens
class TokenError(Exception):
    pass


def create_token(username: str, role: str, secret: str, issuer: str, ttl_min: int,
                 now: float | None = None, idp: str | None = None) -> str:
    now = int(now if now is not None else time.time())
    claims = {"sub": username, "role": role, "iss": issuer, "iat": now,
              "exp": now + ttl_min * 60, "jti": uuid.uuid4().hex}
    if idp:                                       # v4.3: a session for a user of an external identity provider
        claims["idp"] = idp
    return jwt.encode(claims, secret, algorithm="HS256")


def decode_token(token: str, secret: str, issuer: str) -> dict:
    try:
        return jwt.decode(token, secret, algorithms=["HS256"], issuer=issuer,
                          options={"require": ["sub", "role", "exp", "iat", "iss"]})
    except jwt.PyJWTError as e:
        raise TokenError(str(e)) from e


# ------------------------------------------------------------------ brute force
@dataclass
class _Entry:
    failures: list
    locked_until: float = 0.0


class LoginLimiter:
    """Locks a username after N failed logins within the lock window. In-memory (single API
    instance); moves to Redis when the API is scaled out."""

    def __init__(self, max_failures: int = 5, lock_seconds: int = 300):
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self._d: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def retry_after(self, username: str, now: float | None = None) -> int:
        now = now or time.time()
        with self._lock:
            e = self._d.get(username.lower())
            return max(0, int(e.locked_until - now) + 1) if e and e.locked_until > now else 0

    def failure(self, username: str, now: float | None = None) -> None:
        now = now or time.time()
        with self._lock:
            e = self._d.setdefault(username.lower(), _Entry(failures=[]))
            e.failures = [t for t in e.failures if now - t < self.lock_seconds] + [now]
            if len(e.failures) >= self.max_failures:
                e.locked_until = now + self.lock_seconds
                e.failures = []

    def success(self, username: str) -> None:
        with self._lock:
            self._d.pop(username.lower(), None)
