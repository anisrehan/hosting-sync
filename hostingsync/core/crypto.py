"""Fernet encryption at rest, signing key derivation, and secret redaction."""
import hashlib
import os
from pathlib import Path
from typing import Iterable, Optional
from cryptography.fernet import Fernet, InvalidToken


def get_data_dir() -> Path:
    """Return the configured runtime data directory."""
    env_dir = os.environ.get("HOSTING_SYNC_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".config" / "hosting-sync"


class CryptoBox:
    """Manages symmetric encryption and signing keys inside a data directory."""

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = Path(data_dir) if data_dir is not None else get_data_dir()
        self.key_file = self.data_dir / "secret.key"

    def get_or_create_key(self) -> bytes:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.key_file.exists():
            return self.key_file.read_bytes().strip()
        key = Fernet.generate_key()
        self.key_file.write_bytes(key)
        self.key_file.chmod(0o600)
        return key

    def _fernet(self) -> Fernet:
        return Fernet(self.get_or_create_key())

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except (InvalidToken, Exception):
            return ""

    def get_signing_key(self) -> bytes:
        return hashlib.sha256(self.get_or_create_key() + b":session-signing").digest()


def encrypt(plaintext: str, data_dir: Optional[Path] = None) -> str:
    return CryptoBox(data_dir).encrypt(plaintext)


def decrypt(ciphertext: str, data_dir: Optional[Path] = None) -> str:
    return CryptoBox(data_dir).decrypt(ciphertext)


def get_signing_key(data_dir: Optional[Path] = None) -> bytes:
    return CryptoBox(data_dir).get_signing_key()


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Mask any non-empty secret values appearing in text."""
    result = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        if len(secret) >= 3:
            result = result.replace(secret, "***REDACTED***")
    return result
