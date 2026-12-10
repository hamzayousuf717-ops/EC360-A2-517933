"""
QuickCart Microservices - Authentication Service
Jira Story: QM-5 - Customer Registration with Email Verification

Implements customer registration with salted password hashing (PBKDF2-SHA256)
and single-use, time-limited email verification tokens.
"""

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass, field

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 8
PBKDF2_ITERATIONS = 200_000
TOKEN_TTL_SECONDS = 24 * 60 * 60  # verification link valid for 24 hours


class RegistrationError(Exception):
    """Raised when a registration or verification request is invalid."""


@dataclass
class Customer:
    email: str
    password_hash: str
    salt: str
    is_verified: bool = False
    created_at: float = field(default_factory=time.time)


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Return (hash_hex, salt_hex) using PBKDF2-HMAC-SHA256."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS
    )
    return digest.hex(), salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, password_hash)


class AuthService:
    """In-memory registration service (stands in for the DB + email worker)."""

    def __init__(self, email_sender=None):
        self._customers: dict[str, Customer] = {}
        self._tokens: dict[str, tuple[str, float]] = {}  # token -> (email, expiry)
        # The email sender is injected so the async worker can be mocked in tests.
        self._send_email = email_sender or (lambda to, token: None)

    def register(self, email: str, password: str) -> str:
        """POST /api/v1/auth/register - returns the verification token issued."""
        email = (email or "").strip().lower()
        if not EMAIL_PATTERN.match(email):
            raise RegistrationError("Invalid email address")
        if len(password or "") < MIN_PASSWORD_LENGTH:
            raise RegistrationError(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
            )
        if email in self._customers:
            raise RegistrationError("Email is already registered")

        password_hash, salt = hash_password(password)
        self._customers[email] = Customer(email, password_hash, salt)

        token = secrets.token_urlsafe(32)
        self._tokens[token] = (email, time.time() + TOKEN_TTL_SECONDS)
        self._send_email(email, token)
        return token

    def verify_email(self, token: str, now: float | None = None) -> bool:
        """GET /api/v1/auth/verify?token=... - activates the account."""
        now = time.time() if now is None else now
        record = self._tokens.pop(token, None)  # single-use token
        if record is None:
            raise RegistrationError("Invalid or already-used verification token")
        email, expiry = record
        if now > expiry:
            raise RegistrationError("Verification token has expired")
        self._customers[email].is_verified = True
        return True

    def login(self, email: str, password: str) -> bool:
        customer = self._customers.get((email or "").strip().lower())
        if customer is None or not verify_password(
            password, customer.password_hash, customer.salt
        ):
            return False
        if not customer.is_verified:
            raise RegistrationError("Email address not yet verified")
        return True

    def get_customer(self, email: str) -> Customer | None:
        return self._customers.get(email.strip().lower())
