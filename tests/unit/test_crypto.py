import os
import stat
from hostingsync.core.crypto import CryptoBox, redact_secrets


def test_encrypt_decrypt_roundtrip_and_key_permissions(tmp_path):
    box = CryptoBox(data_dir=tmp_path)
    secret = "s3cr3t-passphrase!@#"
    token = box.encrypt(secret)
    assert token != secret
    assert box.decrypt(token) == secret
    assert box.encrypt("") == ""
    assert box.decrypt("") == ""
    assert box.decrypt("not-valid-fernet") == ""

    mode = stat.S_IMODE(os.stat(box.key_file).st_mode)
    assert mode == 0o600


def test_redact_secrets():
    text = "Failed auth for user with pass=MySecretPass123 and token=tok_abc_999"
    masked = redact_secrets(text, ["MySecretPass123", "tok_abc_999", ""])
    assert "MySecretPass123" not in masked
    assert "tok_abc_999" not in masked
    assert "***REDACTED***" in masked
