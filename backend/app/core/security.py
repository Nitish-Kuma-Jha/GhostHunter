"""Password hashing, JWT, Fernet field encryption, redaction, log sanitisation."""

import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .config import get_settings

_ph = PasswordHasher()
ROLES = {"viewer": 1, "analyst": 2, "admin": 3}


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except (VerificationError, InvalidHashError):
        return False


_dev_secret = secrets.token_urlsafe(48)  # ephemeral dev fallback; tokens die on restart
_dev_fernet = Fernet.generate_key().decode()


def _secret() -> str:
    s = get_settings()
    if s.secret_key:
        return s.secret_key
    if s.is_prod:
        raise RuntimeError("SENTINELX_SECRET_KEY is required in production")
    return _dev_secret


def create_token(sub: str, role: str) -> str:
    exp = datetime.now(UTC) + timedelta(minutes=get_settings().token_minutes)
    return jwt.encode({"sub": sub, "role": role, "exp": exp, "iat": int(datetime.now(UTC).timestamp())}, _secret(), algorithm="HS256")


revoked_before: float = 0.0  # set by signed containment command (agents/control.py)


def decode_token(tok: str) -> dict | None:
    try:
        p = jwt.decode(tok, _secret(), algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    return None if int(p.get("iat", 0)) <= int(revoked_before) else p


def sign_blob(text: str) -> str:
    return hmac.new(_secret().encode(), b"task|" + text.encode(), hashlib.sha256).hexdigest()


def _fernet() -> MultiFernet:
    s = get_settings()
    keys = [k.strip() for k in s.fernet_keys.split(",") if k.strip()]
    if not keys:
        if s.is_prod:
            raise RuntimeError("SENTINELX_FERNET_KEYS is required in production")
        keys = [_dev_fernet]
    return MultiFernet([Fernet(k) for k in keys])


def encrypt_text(t: str) -> str:
    return _fernet().encrypt(t.encode()).decode()


def decrypt_text(t: str) -> str:
    try:
        return _fernet().decrypt(t.encode()).decode()
    except InvalidToken as e:
        raise ValueError("Invalid or tampered ciphertext, or wrong key") from e


def new_api_key() -> tuple[str, str, str]:
    """Returns (plaintext shown once, prefix, sha256 hash). Keys are high-entropy so SHA-256 suffices."""
    key = "sx_" + secrets.token_urlsafe(32)
    return key, key[:10], hash_api_key(key)


def hash_api_key(k: str) -> str:
    return hashlib.sha256(k.encode()).hexdigest()


def const_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


_REDACT = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization)(\"?\s*[=:]\s*\"?)(Bearer\s+)?[^\s,;\"&]+"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD]"),
]
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def redact(text: str) -> str:
    for rx, rep in _REDACT:
        text = rx.sub(rep, text)
    return text


def sanitize_line(text: str, limit: int = 4096) -> str:
    """Prevents log injection: newlines/control chars neutralised, then sensitive data redacted."""
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return redact(_CTRL.sub("", text))[:limit]


def csv_safe(v: object) -> str:
    """Neutralise spreadsheet formula injection in exports."""
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t") else s
