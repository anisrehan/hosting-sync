"""SQLite state store with Fernet-encrypted credentials at rest."""
import json
import sqlite3
from pathlib import Path
from typing import Optional

from hostingsync.core.auth import hash_password, verify_password
from hostingsync.core.crypto import CryptoBox, get_data_dir
from hostingsync.core.models import (
    Capabilities,
    PasswordFallbackPolicy,
    ServerAuth,
    ServerRecord,
    SshConfig,
)

DEFAULT_SETTINGS = {
    "password_fallback_policy": "pause_and_ask",
}


class StateStore:
    """Manages persistent users, settings, and encrypted server profiles in SQLite."""

    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            data_dir = get_data_dir()
            self.db_path = data_dir / "hosting_sync.db"
            self.crypto = CryptoBox(data_dir)
        else:
            self.db_path = Path(db_path)
            self.crypto = CryptoBox(self.db_path.parent)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    username      TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS servers (
                    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    name                  TEXT NOT NULL,
                    panel_type            TEXT NOT NULL,
                    host                  TEXT NOT NULL,
                    port                  INTEGER NOT NULL,
                    verify_ssl            INTEGER NOT NULL DEFAULT 0,
                    auth_method           TEXT NOT NULL DEFAULT 'login',
                    username              TEXT NOT NULL DEFAULT '',
                    password_enc          TEXT NOT NULL DEFAULT '',
                    api_token_enc         TEXT NOT NULL DEFAULT '',
                    ssh_enabled           INTEGER NOT NULL DEFAULT 0,
                    ssh_host              TEXT NOT NULL DEFAULT '',
                    ssh_port              INTEGER NOT NULL DEFAULT 22,
                    ssh_username          TEXT NOT NULL DEFAULT 'root',
                    ssh_auth_type         TEXT NOT NULL DEFAULT 'password',
                    ssh_password_enc      TEXT NOT NULL DEFAULT '',
                    ssh_private_key_enc   TEXT NOT NULL DEFAULT '',
                    last_capabilities_json TEXT,
                    last_probed_at        TIMESTAMP,
                    created_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            for key, val in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (key, val),
                )
            conn.commit()

    # ------------------------------------------------------------------
    # Users & Settings
    # ------------------------------------------------------------------
    def has_users(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
            return bool(row and row["c"] > 0)

    def create_user(self, username: str, password: str) -> int:
        pw_hash = hash_password(password)
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username.strip(), pw_hash),
            )
            conn.commit()
            return int(cur.lastrowid)

    def authenticate_user(self, username: str, password: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return {"id": int(row["id"]), "username": row["username"]}

    def update_user_password(self, user_id: int, new_password: str) -> None:
        pw_hash = hash_password(new_password)
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (pw_hash, user_id),
            )
            conn.commit()

    def get_setting(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            conn.commit()

    def get_password_fallback_policy(self) -> PasswordFallbackPolicy:
        val = self.get_setting("password_fallback_policy", "pause_and_ask")
        return "auto_generate" if val == "auto_generate" else "pause_and_ask"

    # ------------------------------------------------------------------
    # Servers
    # ------------------------------------------------------------------
    def _row_to_server(self, row: sqlite3.Row) -> ServerRecord:
        caps = None
        if row["last_capabilities_json"]:
            try:
                caps = Capabilities.model_validate_json(row["last_capabilities_json"])
            except Exception:
                caps = None

        auth = ServerAuth(
            panel_type=row["panel_type"],
            host=row["host"],
            port=int(row["port"]),
            verify_ssl=bool(row["verify_ssl"]),
            auth_method=row["auth_method"],
            username=row["username"],
            password=self.crypto.decrypt(row["password_enc"]),
            api_token=self.crypto.decrypt(row["api_token_enc"]),
            ssh=SshConfig(
                enabled=bool(row["ssh_enabled"]),
                host=row["ssh_host"],
                port=int(row["ssh_port"]),
                username=row["ssh_username"],
                auth_type=row["ssh_auth_type"],
                password=self.crypto.decrypt(row["ssh_password_enc"]),
                private_key=self.crypto.decrypt(row["ssh_private_key_enc"]),
            ),
        )
        return ServerRecord(
            id=int(row["id"]),
            name=row["name"],
            auth=auth,
            last_capabilities=caps,
            last_probed_at=row["last_probed_at"],
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )

    def list_servers(self) -> list[ServerRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM servers ORDER BY name COLLATE NOCASE, id").fetchall()
        return [self._row_to_server(r) for r in rows]

    def get_server(self, server_id: int) -> Optional[ServerRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM servers WHERE id = ?", (server_id,)).fetchone()
        return self._row_to_server(row) if row else None

    def create_server(self, name: str, auth: ServerAuth) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO servers (
                    name, panel_type, host, port, verify_ssl, auth_method,
                    username, password_enc, api_token_enc,
                    ssh_enabled, ssh_host, ssh_port, ssh_username,
                    ssh_auth_type, ssh_password_enc, ssh_private_key_enc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name.strip(),
                    auth.panel_type,
                    auth.host.strip(),
                    int(auth.port),
                    1 if auth.verify_ssl else 0,
                    auth.auth_method,
                    auth.username.strip(),
                    self.crypto.encrypt(auth.password),
                    self.crypto.encrypt(auth.api_token),
                    1 if auth.ssh.enabled else 0,
                    auth.ssh.host.strip(),
                    int(auth.ssh.port),
                    auth.ssh.username.strip() or "root",
                    auth.ssh.auth_type,
                    self.crypto.encrypt(auth.ssh.password),
                    self.crypto.encrypt(auth.ssh.private_key),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def update_server(self, server_id: int, name: str, auth: ServerAuth) -> bool:
        existing = self.get_server(server_id)
        if existing is None:
            return False

        password = auth.password if auth.password else existing.auth.password
        api_token = auth.api_token if auth.api_token else existing.auth.api_token
        ssh_password = auth.ssh.password if auth.ssh.password else existing.auth.ssh.password
        ssh_key = auth.ssh.private_key if auth.ssh.private_key else existing.auth.ssh.private_key

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE servers SET
                    name = ?, panel_type = ?, host = ?, port = ?, verify_ssl = ?,
                    auth_method = ?, username = ?, password_enc = ?, api_token_enc = ?,
                    ssh_enabled = ?, ssh_host = ?, ssh_port = ?, ssh_username = ?,
                    ssh_auth_type = ?, ssh_password_enc = ?, ssh_private_key_enc = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    name.strip(),
                    auth.panel_type,
                    auth.host.strip(),
                    int(auth.port),
                    1 if auth.verify_ssl else 0,
                    auth.auth_method,
                    auth.username.strip(),
                    self.crypto.encrypt(password),
                    self.crypto.encrypt(api_token),
                    1 if auth.ssh.enabled else 0,
                    auth.ssh.host.strip(),
                    int(auth.ssh.port),
                    auth.ssh.username.strip() or "root",
                    auth.ssh.auth_type,
                    self.crypto.encrypt(ssh_password),
                    self.crypto.encrypt(ssh_key),
                    server_id,
                ),
            )
            conn.commit()
            return True

    def delete_server(self, server_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            conn.commit()

    def save_server_capabilities(self, server_id: int, caps: Capabilities) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE servers
                SET last_capabilities_json = ?,
                    last_probed_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (caps.model_dump_json(), server_id),
            )
            conn.commit()
