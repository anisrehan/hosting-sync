import time
from hostingsync.core.auth import (
    create_csrf_token,
    create_session_token,
    hash_password,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)


def test_scrypt_password_hashing():
    h = hash_password("correct-horse-battery")
    assert h.startswith("scrypt$")
    assert verify_password("correct-horse-battery", h) is True
    assert verify_password("wrong-password", h) is False
    assert verify_password("anything", "bad-format") is False


def test_session_and_csrf_tokens():
    key = b"k" * 32
    tok = create_session_token(7, "rehan", key, ttl_seconds=60)
    claims = verify_session_token(tok, key)
    assert claims is not None
    assert claims["user_id"] == 7
    assert claims["username"] == "rehan"

    # Tampered token rejected
    assert verify_session_token(tok + "x", key) is None
    assert verify_session_token(tok, b"other" * 6) is None

    # Expired token rejected
    expired = create_session_token(7, "rehan", key, ttl_seconds=-10)
    assert verify_session_token(expired, key) is None

    csrf = create_csrf_token(tok, key)
    assert verify_csrf_token(tok, csrf, key) is True
    assert verify_csrf_token(tok, "wrong", key) is False
