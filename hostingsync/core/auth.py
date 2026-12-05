"""Password hashing, signed session cookies, and CSRF token utilities."""
import base64
import hashlib
import hmac
import os
import time
from typing import Optional

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
DEFAULT_SESSION_TTL = 12 * 3600


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
    )
    return f"scrypt${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash."""
    try:
        scheme, b64_salt, b64_dk = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(b64_salt.encode())
        expected_dk = base64.urlsafe_b64decode(b64_dk.encode())
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=len(expected_dk),
        )
        return hmac.compare_digest(dk, expected_dk)
    except Exception:
        return False


def create_session_token(user_id: int, username: str, signing_key: bytes,
                         ttl_seconds: int = DEFAULT_SESSION_TTL) -> str:
    """Create an HMAC-SHA256 signed session token."""
    exp = int(time.time()) + ttl_seconds
    payload = f"{user_id}:{username}:{exp}".encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(signing_key, b64_payload.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).decode("ascii")
    return f"{b64_payload}.{b64_sig}"


def verify_session_token(token: str, signing_key: bytes) -> Optional[dict]:
    """Validate signature and expiry of a session token; return claims or None."""
    try:
        b64_payload, b64_sig = token.split(".", 1)
        expected_sig = hmac.new(signing_key, b64_payload.encode("ascii"), hashlib.sha256).digest()
        provided_sig = base64.urlsafe_b64decode(b64_sig.encode("ascii"))
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = base64.urlsafe_b64decode(b64_payload.encode("ascii")).decode("utf-8")
        uid_str, username, exp_str = payload.rsplit(":", 2)
        exp = int(exp_str)
        if exp < int(time.time()):
            return None
        return {"user_id": int(uid_str), "username": username, "exp": exp}
    except Exception:
        return None


def create_csrf_token(session_token: str, signing_key: bytes) -> str:
    """Derive a per-session CSRF token."""
    mac = hmac.new(signing_key, f"csrf:{session_token}".encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode("ascii")


def verify_csrf_token(session_token: str, csrf_token: str, signing_key: bytes) -> bool:
    """Verify a submitted CSRF token against the current session token."""
    if not session_token or not csrf_token:
        return False
    expected = create_csrf_token(session_token, signing_key)
    return hmac.compare_digest(expected, csrf_token)
