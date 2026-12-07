"""SQLite state store with Fernet-encrypted credentials at rest."""
import json
import secrets
import sqlite3
from pathlib import Path
from typing import Optional

from hostingsync.core.auth import hash_password, verify_password
from hostingsync.core.crypto import CryptoBox, get_data_dir
from hostingsync.core.models import (
    Capabilities,
    DnsCutoverPlan,
    MigrationJobRecord,
    MigrationPlan,
    MigrationStepRecord,
    PasswordFallbackPolicy,
    ServerAuth,
    ServerRecord,
    SshConfig,
    VerificationReport,
)

DEFAULT_SETTINGS = {
    "password_fallback_policy": "pause_and_ask",
}

MIGRATION_STEP_NAMES = [
    "create_account",
    "transfer_files",
    "provision_databases",
    "transfer_databases",
    "create_mailboxes",
    "sync_mail",
    "verify",
    "dns_cutover",
]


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

                CREATE TABLE IF NOT EXISTS migration_jobs (
                    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_server_id          INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    target_server_id          INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    source_account            TEXT NOT NULL,
                    target_username           TEXT NOT NULL,
                    target_domain             TEXT NOT NULL,
                    target_plan               TEXT NOT NULL DEFAULT '',
                    password_policy           TEXT NOT NULL DEFAULT 'pause_and_ask',
                    status                    TEXT NOT NULL DEFAULT 'planned',
                    plan_json                 TEXT,
                    credentials_enc           TEXT NOT NULL DEFAULT '',
                    generated_credentials_enc TEXT NOT NULL DEFAULT '',
                    report_json               TEXT,
                    dns_cutover_json          TEXT,
                    created_at                TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at                TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS migration_steps (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id       INTEGER NOT NULL REFERENCES migration_jobs(id) ON DELETE CASCADE,
                    step_name    TEXT NOT NULL,
                    step_order   INTEGER NOT NULL,
                    status       TEXT NOT NULL DEFAULT 'pending',
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    message      TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    started_at   TIMESTAMP,
                    finished_at  TIMESTAMP,
                    UNIQUE(job_id, step_name)
                );

                CREATE TABLE IF NOT EXISTS migration_logs (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id     INTEGER NOT NULL REFERENCES migration_jobs(id) ON DELETE CASCADE,
                    step_name  TEXT NOT NULL DEFAULT '',
                    level      TEXT NOT NULL DEFAULT 'info',
                    message    TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS migration_file_checkpoints (
                    job_id INTEGER PRIMARY KEY REFERENCES migration_jobs(id) ON DELETE CASCADE,
                    stage_id TEXT NOT NULL,
                    published INTEGER NOT NULL DEFAULT 0,
                    source_archive TEXT NOT NULL DEFAULT '',
                    target_archive TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS migration_file_batches (
                    job_id INTEGER NOT NULL REFERENCES migration_file_checkpoints(job_id) ON DELETE CASCADE,
                    batch_id INTEGER NOT NULL,
                    details_enc TEXT NOT NULL,
                    PRIMARY KEY (job_id, batch_id)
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

    # ------------------------------------------------------------------
    # Migration Jobs, Steps & Logs
    # ------------------------------------------------------------------
    def _decrypt_json_dict(self, enc_val: str) -> dict:
        if not enc_val:
            return {}
        raw = self.crypto.decrypt(enc_val)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _encrypt_json_dict(self, payload: dict) -> str:
        if not payload:
            return ""
        return self.crypto.encrypt(json.dumps(payload))

    def _row_to_job(self, row: sqlite3.Row) -> MigrationJobRecord:
        plan = None
        if row["plan_json"]:
            try:
                plan = MigrationPlan.model_validate_json(row["plan_json"])
            except Exception:
                plan = None
        report = None
        if row["report_json"]:
            try:
                report = VerificationReport.model_validate_json(row["report_json"])
            except Exception:
                report = None
        dns_cut = None
        if row["dns_cutover_json"]:
            try:
                dns_cut = DnsCutoverPlan.model_validate_json(row["dns_cutover_json"])
            except Exception:
                dns_cut = None
        policy: PasswordFallbackPolicy = (
            "auto_generate" if row["password_policy"] == "auto_generate" else "pause_and_ask"
        )
        return MigrationJobRecord(
            id=int(row["id"]),
            source_server_id=int(row["source_server_id"]),
            target_server_id=int(row["target_server_id"]),
            source_account=row["source_account"],
            target_username=row["target_username"],
            target_domain=row["target_domain"],
            target_plan=row["target_plan"] or "",
            password_policy=policy,
            status=row["status"],
            plan=plan,
            credentials_map=self._decrypt_json_dict(row["credentials_enc"]),
            generated_credentials=self._decrypt_json_dict(row["generated_credentials_enc"]),
            report=report,
            dns_cutover=dns_cut,
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )

    def create_migration_job(
        self,
        source_server_id: int,
        target_server_id: int,
        source_account: str,
        target_username: str,
        target_domain: str,
        target_plan: str,
        password_policy: PasswordFallbackPolicy,
        plan: MigrationPlan,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO migration_jobs (
                    source_server_id, target_server_id, source_account,
                    target_username, target_domain, target_plan,
                    password_policy, status, plan_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'planned', ?)
                """,
                (
                    source_server_id,
                    target_server_id,
                    source_account,
                    target_username,
                    target_domain,
                    target_plan,
                    password_policy,
                    plan.model_dump_json(),
                ),
            )
            job_id = int(cur.lastrowid)
            for idx, sname in enumerate(MIGRATION_STEP_NAMES):
                conn.execute(
                    """
                    INSERT INTO migration_steps (job_id, step_name, step_order, status)
                    VALUES (?, ?, ?, 'pending')
                    """,
                    (job_id, sname, idx),
                )
            conn.commit()
            return job_id

    def get_migration_job(self, job_id: int) -> Optional[MigrationJobRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM migration_jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_job(row) if row else None

    def list_migration_jobs(self) -> list[MigrationJobRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM migration_jobs ORDER BY id DESC").fetchall()
        return [self._row_to_job(r) for r in rows]

    def update_migration_job_status(self, job_id: int, status_val: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_jobs SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (status_val, job_id),
            )
            conn.commit()

    def save_migration_credentials(self, job_id: int, creds: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_jobs SET credentials_enc = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (self._encrypt_json_dict(creds), job_id),
            )
            conn.commit()

    def save_generated_credentials(self, job_id: int, generated: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_jobs SET generated_credentials_enc = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (self._encrypt_json_dict(generated), job_id),
            )
            conn.commit()

    def save_migration_report(self, job_id: int, report: VerificationReport) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_jobs SET report_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (report.model_dump_json(), job_id),
            )
            conn.commit()

    def save_migration_dns_cutover(self, job_id: int, cutover: DnsCutoverPlan) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_jobs SET dns_cutover_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (cutover.model_dump_json(), job_id),
            )
            conn.commit()

    def delete_migration_job(self, job_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM migration_jobs WHERE id = ?", (job_id,))
            conn.commit()

    def get_file_checkpoint(self, job_id: int, *, create: bool = False) -> Optional[dict]:
        with self._connect() as conn:
            if create:
                conn.execute(
                    "INSERT OR IGNORE INTO migration_file_checkpoints (job_id, stage_id) VALUES (?, ?)",
                    (job_id, secrets.token_hex(16)),
                )
            checkpoint = conn.execute(
                "SELECT * FROM migration_file_checkpoints WHERE job_id = ?", (job_id,)
            ).fetchone()
            if checkpoint is None:
                return None
            rows = conn.execute(
                "SELECT batch_id, details_enc FROM migration_file_batches WHERE job_id = ? ORDER BY batch_id",
                (job_id,),
            ).fetchall()
            return {
                "stage_id": checkpoint["stage_id"],
                "published": bool(checkpoint["published"]),
                "source_archive": checkpoint["source_archive"],
                "target_archive": checkpoint["target_archive"],
                "batches": {r["batch_id"]: self._decrypt_json_dict(r["details_enc"]) for r in rows},
            }

    def save_file_checkpoint_archives(self, job_id: int, source_archive: str, target_archive: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE migration_file_checkpoints SET source_archive = ?, target_archive = ? WHERE job_id = ?",
                (source_archive, target_archive, job_id),
            )

    def has_file_checkpoint_batches(self, job_id: int) -> bool:
        with self._connect() as conn:
            return conn.execute(
                "SELECT 1 FROM migration_file_batches WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone() is not None

    def save_file_batch(self, job_id: int, batch_id: int, details: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO migration_file_batches (job_id, batch_id, details_enc) VALUES (?, ?, ?)
                   ON CONFLICT (job_id, batch_id) DO UPDATE SET details_enc = excluded.details_enc""",
                (job_id, batch_id, self._encrypt_json_dict(details)),
            )

    def delete_file_batch(self, job_id: int, batch_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM migration_file_batches WHERE job_id = ? AND batch_id = ?", (job_id, batch_id))

    def mark_file_checkpoint_published(self, job_id: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE migration_file_checkpoints SET published = 1 WHERE job_id = ?", (job_id,))

    def get_steps(self, job_id: int) -> list[MigrationStepRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM migration_steps WHERE job_id = ? ORDER BY step_order",
                (job_id,),
            ).fetchall()
        out: list[MigrationStepRecord] = []
        for r in rows:
            try:
                details = json.loads(r["details_json"] or "{}")
            except Exception:
                details = {}
            out.append(
                MigrationStepRecord(
                    id=int(r["id"]),
                    job_id=int(r["job_id"]),
                    step_name=r["step_name"],
                    step_order=int(r["step_order"]),
                    status=r["status"],
                    progress_pct=int(r["progress_pct"] or 0),
                    message=r["message"] or "",
                    details=details if isinstance(details, dict) else {},
                    started_at=r["started_at"],
                    finished_at=r["finished_at"],
                )
            )
        return out

    def update_step(
        self,
        job_id: int,
        step_name: str,
        *,
        status: Optional[str] = None,
        progress_pct: Optional[int] = None,
        message: Optional[str] = None,
        details: Optional[dict] = None,
        mark_started: bool = False,
        mark_finished: bool = False,
    ) -> None:
        sets: list[str] = []
        vals: list = []
        if status is not None:
            sets.append("status = ?")
            vals.append(status)
        if progress_pct is not None:
            sets.append("progress_pct = ?")
            vals.append(int(progress_pct))
        if message is not None:
            sets.append("message = ?")
            vals.append(message)
        if details is not None:
            sets.append("details_json = ?")
            vals.append(json.dumps(details))
        if mark_started:
            sets.append("started_at = CURRENT_TIMESTAMP")
        if mark_finished:
            sets.append("finished_at = CURRENT_TIMESTAMP")
        if not sets:
            return
        vals.extend([job_id, step_name])
        with self._connect() as conn:
            conn.execute(
                f"UPDATE migration_steps SET {', '.join(sets)} WHERE job_id = ? AND step_name = ?",
                tuple(vals),
            )
            if step_name == "transfer_files" and status == "done":
                conn.execute("DELETE FROM migration_file_checkpoints WHERE job_id = ?", (job_id,))
            conn.commit()

    def append_log(self, job_id: int, message: str, step_name: str = "", level: str = "info") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO migration_logs (job_id, step_name, level, message) VALUES (?, ?, ?, ?)",
                (job_id, step_name, level, message),
            )
            conn.commit()

    def get_logs(self, job_id: int, after_id: int = 0) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, step_name, level, message, created_at FROM migration_logs "
                "WHERE job_id = ? AND id > ? ORDER BY id ASC",
                (job_id, after_id),
            ).fetchall()
        return [dict(r) for r in rows]

    def recover_interrupted_jobs(self) -> int:
        """Reset any stale 'running' jobs/steps (left behind by server restart) to 'stopped'."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE migration_jobs SET status = 'stopped', updated_at = CURRENT_TIMESTAMP "
                "WHERE status = 'running'"
            )
            conn.execute(
                "UPDATE migration_steps SET status = 'stopped', "
                "message = 'Interrupted by server restart — click Start / Resume', "
                "finished_at = CURRENT_TIMESTAMP "
                "WHERE status = 'running'"
            )
            conn.commit()
            return int(cur.rowcount or 0)
