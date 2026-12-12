"""Resumable 8-step migration orchestrator with SSE event bus."""
import asyncio
from datetime import datetime, timezone
import inspect
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
from typing import Any, Callable, Optional

from hostingsync.core.crypto import redact_secrets
from hostingsync.core.models import (
    AccountDetail,
    MigrationPlan,
    PasswordFallbackPolicy,
    ServerAuth,
    VerificationReport,
)
from hostingsync.core.state import StateStore
from hostingsync.dns.cutover import build_cutover_plan
from hostingsync.mail.imap_engine import sync_account as default_imap_sync
from hostingsync.panels.base import PanelAdapter, get_adapter
from hostingsync.transport.config_scan import extract_db_credentials, rewrite_config_db_credentials
from hostingsync.transport.ftp_relay import FtpClient, relay_files as default_relay_files
from hostingsync.transport.php_helper import (
    DatabaseAuthenticationError,
    PhpHelperClient,
    PhpHelperBusyError,
    PhpHelperRetryableError,
    PhpHelperWebServerForbidden,
    SourceZipWriteError,
    TargetZipWriteError,
)
from hostingsync.verify.checker import (
    file_needs_copy,
    verify_databases,
    verify_file_manifests,
    verify_mailboxes_imap as default_imap_verify,
)


class _FastZipUnavailable(RuntimeError):
    """The migration can safely switch from the ZIP workflow to the FTP relay."""


_ZIP_PULL_SLICE_BYTES = 16 * 1024 * 1024
_ZIP_BATCH_MAX_ENTRIES = 20_000
_ZIP_CREATE_BATCH_BYTES = 384 * 1024 * 1024
_ZIP_EXTRACT_WINDOW = 64
_ZIP_LARGE_EXTRACT_WINDOW = 1024
_ZIP_EXTRACT_BUSY_WAIT = 300


async def _pause(stop_ev: threading.Event, seconds: float) -> None:
    await asyncio.to_thread(stop_ev.wait, seconds)


def _format_exc(exc: Exception, secrets_list: list[Optional[str]]) -> str:
    raw = str(exc).strip()
    if raw and isinstance(exc, RuntimeError):
        msg = raw
    elif raw:
        msg = f"{type(exc).__name__}: {raw}"
    else:
        msg = type(exc).__name__
    return redact_secrets(msg, secrets_list)


def _map_cpanel_db_name(username: str, raw: str, max_len: int) -> str:
    prefix = f"{username}_"
    clean = "".join(c if (c.isalnum() or c == "_") else "_" for c in raw)
    if not clean.startswith(prefix):
        clean = f"{prefix}{clean}"
    return clean[:max_len]


class MigrationOrchestrator:
    """Coordinates dry-run planning, background migration execution, pause/resume, and SSE events."""

    def __init__(
        self,
        store: StateStore,
        adapter_factory: Optional[Callable[[ServerAuth], PanelAdapter]] = None,
        relay_fn: Optional[Callable] = None,
        php_helper_factory: Optional[Callable] = None,
        imap_sync_fn: Optional[Callable] = None,
        imap_verify_fn: Optional[Callable] = None,
        ftp_client_factory: Optional[Callable] = None,
    ):
        self.store = store
        self._adapter_factory = adapter_factory or (lambda auth: get_adapter(auth))
        self._relay_fn = relay_fn or default_relay_files
        self._php_helper_factory = php_helper_factory or (
            lambda ftp_creds, domain, server_ip="": PhpHelperClient(ftp_creds, domain, server_ip=server_ip)
        )
        self._imap_sync_fn = imap_sync_fn or default_imap_sync
        self._imap_verify_fn = imap_verify_fn or default_imap_verify
        self._ftp_client_factory = ftp_client_factory or FtpClient

        self._tasks: dict[int, asyncio.Task] = {}
        self._stops: dict[int, threading.Event] = {}
        self._subscribers: dict[int, list[asyncio.Queue]] = {}
        self._pull_unavailable: set[int] = set()

    def subscribe(self, job_id: int) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self._subscribers.setdefault(job_id, []).append(q)
        return q

    def unsubscribe(self, job_id: int, q: asyncio.Queue) -> None:
        subs = self._subscribers.get(job_id)
        if subs and q in subs:
            subs.remove(q)

    def _emit(self, job_id: int, event_type: str, data: dict) -> None:
        for q in list(self._subscribers.get(job_id, [])):
            try:
                q.put_nowait({"event": event_type, "data": data})
            except Exception:
                pass

    def _log(self, job_id: int, message: str, step_name: str = "", level: str = "info", secrets_list: list[str] = ()) -> None:
        safe = redact_secrets(message, secrets_list)
        self.store.append_log(job_id, safe, step_name=step_name, level=level)
        self._emit(job_id, "log", {"step": step_name, "level": level, "message": safe})

    def _set_step(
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
        self.store.update_step(
            job_id,
            step_name,
            status=status,
            progress_pct=progress_pct,
            message=message,
            details=details,
            mark_started=mark_started,
            mark_finished=mark_finished,
        )
        self._emit(
            job_id,
            "step",
            {
                "step": step_name,
                "status": status,
                "progress_pct": progress_pct,
                "message": message or "",
            },
        )

    async def build_plan(
        self,
        source_server_id: int,
        target_server_id: int,
        source_account: str,
        target_username: str,
        target_domain: str,
        target_plan: str = "",
        password_policy: Optional[PasswordFallbackPolicy] = None,
    ) -> int:
        src_srv = self.store.get_server(source_server_id)
        dst_srv = self.store.get_server(target_server_id)
        if not src_srv or not dst_srv:
            raise ValueError("Both source and target servers must exist.")

        src_adapter = self._adapter_factory(src_srv.auth)
        detail: AccountDetail = await src_adapter.describe_account(source_account)

        db_name_map: dict[str, str] = {}
        db_user_map: dict[str, str] = {}
        for db in detail.databases:
            if dst_srv.auth.panel_type == "cpanel":
                db_name_map[db.name] = _map_cpanel_db_name(target_username, db.name, 63)
                for u in db.users:
                    db_user_map[u.username] = _map_cpanel_db_name(target_username, u.username, 32)
            else:
                db_name_map[db.name] = db.name
                for u in db.users:
                    db_user_map[u.username] = u.username

        warnings: list[str] = []
        if detail.summary.suspended:
            warnings.append("The source account is suspended. Confirm that its files and databases are accessible before starting.")
        if dst_srv.last_capabilities and not dst_srv.last_capabilities.can_create_accounts:
            warnings.append(
                "Target server probe indicates account creation privilege may be missing."
            )
        if dst_srv.last_capabilities and dst_srv.last_capabilities.tier == "api_only":
            warnings.append(
                "Target is in API-only mode: file transfer uses FTPS relay and DB sync uses a temporary PHP helper."
            )
        if detail.databases:
            warnings.append(
                "Database passwords will be auto-extracted from site config files during file copy when possible."
            )
        if detail.mailboxes:
            warnings.append(
                "IMAP mail sync requires per-mailbox source passwords (supply them below or select Auto-Generate policy for new mailboxes)."
            )

        policy = password_policy or self.store.get_password_fallback_policy()
        plan = MigrationPlan(
            source_detail=detail,
            source_panel=src_srv.auth.panel_type,
            target_panel=dst_srv.auth.panel_type,
            target_username=target_username.strip(),
            target_domain=target_domain.strip(),
            target_plan=target_plan.strip(),
            db_name_map=db_name_map,
            db_user_map=db_user_map,
            warnings=warnings,
        )
        return self.store.create_migration_job(
            source_server_id=source_server_id,
            target_server_id=target_server_id,
            source_account=source_account,
            target_username=target_username.strip(),
            target_domain=target_domain.strip(),
            target_plan=target_plan.strip(),
            password_policy=policy,
            plan=plan,
        )

    def is_running(self, job_id: int) -> bool:
        t = self._tasks.get(job_id)
        return t is not None and not t.done()

    def start_job(self, job_id: int) -> None:
        if self.is_running(job_id):
            return
        stop_ev = threading.Event()
        self._stops[job_id] = stop_ev
        task = asyncio.create_task(self._execute_job(job_id, stop_ev))
        self._tasks[job_id] = task

    def stop_job(self, job_id: int) -> None:
        ev = self._stops.get(job_id)
        if ev:
            ev.set()

    def retry_step(self, job_id: int, step_name: str, *, use_ftps: bool = False) -> None:
        if self.is_running(job_id):
            return
        step = next((s for s in self.store.get_steps(job_id) if s.step_name == step_name), None)
        if step is None:
            return
        if use_ftps:
            if step_name != "transfer_files":
                return
            if step.status not in ("failed", "stopped", "pending"):
                return
        self.store.update_step(
            job_id, step_name, status="pending", progress_pct=0,
            message="Queued for retry via FTPS" if use_ftps else "Queued for retry",
            details={**step.details, "use_ftps": use_ftps} if step_name == "transfer_files" else None,
        )
        self.start_job(job_id)

    def skip_step(self, job_id: int, step_name: str) -> None:
        self.store.update_step(job_id, step_name, status="skipped", progress_pct=100, message="Skipped by user", mark_finished=True)
        self._emit(job_id, "step", {"step": step_name, "status": "skipped", "progress_pct": 100, "message": "Skipped by user"})

    def run_delta_sync(self, job_id: int, *, mail_only: bool = False) -> None:
        if self.is_running(job_id):
            return
        steps = {s.step_name: s for s in self.store.get_steps(job_id)}
        if not steps:
            return
        if mail_only:
            if steps["sync_mail"].status == "skipped":
                return
            for sname in ("sync_mail", "verify"):
                if steps[sname].status == "skipped":
                    continue
                self.store.update_step(
                    job_id, sname, status="pending", progress_pct=0, message="Queued for email-only delta sync"
                )
            self.start_job(job_id)
            return
        if steps["transfer_files"].status not in ("done", "skipped"):
            return
        files = steps["transfer_files"]
        self.store.update_step(
            job_id, "transfer_files", status="pending", progress_pct=0, message="Queued for delta sync",
            details={**files.details, "delta": True, "use_ftps": False},
        )
        for sname in ("transfer_databases", "sync_mail", "verify"):
            if steps[sname].status == "skipped":
                continue
            self.store.update_step(job_id, sname, status="pending", progress_pct=0, message="Queued for delta sync")
        self.start_job(job_id)

    def mark_complete(self, job_id: int) -> None:
        self.store.update_step(job_id, "dns_cutover", status="done", progress_pct=100, message="Cutover marked complete", mark_finished=True)
        self.store.update_migration_job_status(job_id, "completed")
        self._emit(job_id, "job", {"status": "completed"})

    async def _execute_job(self, job_id: int, stop_ev: threading.Event) -> None:
        job = self.store.get_migration_job(job_id)
        if not job or not job.plan:
            return
        src_srv = self.store.get_server(job.source_server_id)
        dst_srv = self.store.get_server(job.target_server_id)
        if not src_srv or not dst_srv:
            self.store.update_migration_job_status(job_id, "failed")
            return

        src_adapter = self._adapter_factory(src_srv.auth)
        dst_adapter = self._adapter_factory(dst_srv.auth)
        plan = job.plan
        detail = plan.source_detail
        steps_by_name = {s.step_name: s for s in self.store.get_steps(job_id)}
        provisioned = steps_by_name["provision_databases"].details
        plan.db_name_map.update(provisioned.get("db_name_map", {}))
        plan.db_user_map.update(provisioned.get("db_user_map", {}))
        creds = dict(job.credentials_map)
        creds.setdefault("db_passwords", {})
        target_db_passwords = creds.setdefault("target_db_passwords", {})
        creds.setdefault("mailboxes", {})
        creds.pop("waiting_for", None)
        skipped_databases = set(creds.get("skip_databases", []))
        skipped_mailboxes = set(creds.get("skip_mailboxes", []))
        databases = [db for db in detail.databases if db.name not in skipped_databases]
        mailboxes = [mb for mb in detail.mailboxes if mb.email not in skipped_mailboxes]
        generated = dict(job.generated_credentials)
        generated.setdefault("db_passwords", {})
        generated.setdefault("mailboxes", {})

        all_secrets = [
            src_srv.auth.password,
            src_srv.auth.api_token,
            dst_srv.auth.password,
            dst_srv.auth.api_token,
        ]

        self.store.update_migration_job_status(job_id, "running")
        self._emit(job_id, "job", {"status": "running"})

        src_account_id = (
            detail.summary.primary_domain
            if src_srv.auth.panel_type == "plesk"
            else detail.summary.username
        )
        dst_account_id = (
            job.target_domain
            if dst_srv.auth.panel_type == "plesk"
            else job.target_username
        )

        try:
            # 1. create_account
            st = steps_by_name["create_account"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                self._set_step(job_id, "create_account", status="running", progress_pct=20, message="Creating target account...", mark_started=True)
                acct_pw = creds.get("account_password")
                if not acct_pw:
                    acct_pw = secrets.token_urlsafe(16)
                    creds["account_password"] = acct_pw
                    generated["account_password"] = acct_pw
                    self.store.save_migration_credentials(job_id, creds)
                    self.store.save_generated_credentials(job_id, generated)
                all_secrets.append(acct_pw)
                res = await dst_adapter.create_account(
                    job.target_username,
                    job.target_domain,
                    acct_pw,
                    job.target_plan,
                    email=detail.summary.email,
                )
                msg = "Account already existed on target (reused)" if res.get("existing") else "Target account created"
                self._log(job_id, msg, "create_account", secrets_list=all_secrets)
                self._set_step(job_id, "create_account", status="done", progress_pct=100, message=msg, details=res, mark_finished=True)

            # 2. transfer_files
            st = steps_by_name["transfer_files"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                self._set_step(job_id, "transfer_files", status="running", progress_pct=5, message="Preparing file transfer...", mark_started=True)
                src_docroot = detail.domains[0].docroot if detail.domains else ""
                use_ftps = bool(st.details.get("use_ftps"))
                delta = bool(st.details.get("delta")) or "src_manifest" in st.details
                if use_ftps and self.store.has_file_checkpoint_batches(job_id):
                    raise RuntimeError("Use the regular Retry button to resume the saved ZIP batches.")
                ftp_holder: dict[str, Any] = {"src": None, "dst": None}
                try:
                    relay_res = None
                    try:
                        if not use_ftps:
                            relay_res = await self._try_fast_zip_transfer(
                                job_id=job_id,
                                src_adapter=src_adapter,
                                dst_adapter=dst_adapter,
                                src_account_id=src_account_id,
                                dst_account_id=dst_account_id,
                                src_docroot=src_docroot,
                                ftp_holder=ftp_holder,
                                src_domain=detail.summary.primary_domain,
                                dst_domain=job.target_domain,
                                src_ip_hint=detail.summary.ip or "",
                                stop_ev=stop_ev,
                                all_secrets=all_secrets,
                                previous_manifest=st.details.get("src_manifest", {}) if delta else None,
                            )
                    except InterruptedError:
                        raise
                    except (_FastZipUnavailable, TargetZipWriteError) as zip_exc:
                        if self.store.has_file_checkpoint_batches(job_id):
                            raise RuntimeError(
                                f"Cannot resume the saved ZIP batches right now. {zip_exc}"
                            ) from zip_exc
                        self._log(
                            job_id,
                            f"Fast PHP zip transfer unavailable ({_format_exc(zip_exc, all_secrets)}). "
                            "Switching to file-by-file FTP relay without a destination ZIP.",
                            "transfer_files",
                            level="warning",
                            secrets_list=all_secrets,
                        )
                        relay_res = None

                    if relay_res is None:
                        if stop_ev.is_set():
                            raise InterruptedError("Stopped")
                        if ftp_holder["src"] is None:
                            self._set_step(job_id, "transfer_files", progress_pct=6, message="Creating source FTP relay...")
                            ftp_holder["src"] = await src_adapter.create_temp_ftp(
                                src_account_id, domain=detail.summary.primary_domain, docroot=src_docroot
                            )
                            all_secrets.append(ftp_holder["src"].password)
                        if ftp_holder["dst"] is None:
                            self._set_step(job_id, "transfer_files", progress_pct=8, message="Source FTP ready; creating target FTP relay...")
                            ftp_holder["dst"] = await dst_adapter.create_temp_ftp(
                                dst_account_id, domain=job.target_domain, docroot=""
                            )
                            all_secrets.append(ftp_holder["dst"].password)

                        def _ftp_prog(done_cnt: int, tot_cnt: int, msg: str) -> None:
                            pct = max(15, min(99, 15 + int((done_cnt / tot_cnt) * 84))) if tot_cnt > 0 else 10
                            self._set_step(job_id, "transfer_files", progress_pct=pct, message=msg)

                        src_ftp, dst_ftp = ftp_holder["src"], ftp_holder["dst"]
                        if use_ftps:
                            tls_only = {"use_tls": True, "allow_plaintext_fallback": False}
                            src_ftp = src_ftp.model_copy(update=tls_only)
                            dst_ftp = dst_ftp.model_copy(update=tls_only)
                            self._log(job_id, "Copying site files via FTPS", "transfer_files")
                        relay_options = {}
                        if self._relay_fn is default_relay_files:
                            relay_options["inventory_cb"] = lambda manifest: self._save_file_inventory(job_id, manifest)
                            relay_options["available_bytes"] = await self._destination_free_bytes(
                                dst_adapter, dst_account_id, dst_helper=None, job_id=job_id, all_secrets=all_secrets,
                                ftp_creds=dst_ftp, domain=job.target_domain,
                            )
                        if delta:
                            relay_options["previous_manifest"] = st.details.get("src_manifest", {})
                        relay_res = await asyncio.to_thread(self._relay_fn, src_ftp, dst_ftp, _ftp_prog, stop_ev, **relay_options)
                finally:
                    if ftp_holder["src"] and ftp_holder["src"].temporary:
                        await src_adapter.delete_temp_ftp(
                            src_account_id, ftp_holder["src"].username, detail.summary.primary_domain
                        )
                    if ftp_holder["dst"] and ftp_holder["dst"].temporary:
                        await dst_adapter.delete_temp_ftp(
                            dst_account_id, ftp_holder["dst"].username, job.target_domain
                        )

                configs: dict[str, str] = relay_res.get("configs") or {}
                known_users = {(db.name, user.username) for db in detail.databases for user in db.users}
                for cfg_path in sorted(configs, key=lambda path: (path.count("/"), path)):
                    for entry in extract_db_credentials(cfg_path, configs[cfg_path]):
                        if (entry["db"], entry["user"]) in known_users and entry["password"]:
                            creds["db_passwords"].setdefault(entry["user"], entry["password"])
                            creds.setdefault("source_db_hosts", {}).setdefault(entry["db"], entry["host"] or "localhost")
                            all_secrets.append(entry["password"])
                self.store.save_migration_credentials(job_id, creds)

                file_details = next(step.details for step in self.store.get_steps(job_id)
                                    if step.step_name == "transfer_files")
                manifest = relay_res.get("manifest", {})
                inventory = file_details.get("pending_manifest", manifest)
                if delta or "pending_manifest" in file_details:
                    manifest = {**inventory, **{
                        path: {**inventory.get(path, {}), **info} for path, info in manifest.items()
                    }}
                rewrite_paths = (set(configs) | set(file_details.get("pending_config_paths", []))) & manifest.keys()
                if delta and rewrite_paths and databases and steps_by_name["provision_databases"].status == "done":
                    self.store.update_step(job_id, "transfer_files", details={
                        **file_details, "pending_config_paths": sorted(rewrite_paths),
                    })
                    await self._rewrite_copied_configs(dst_adapter, dst_account_id, job.target_domain, rewrite_paths,
                                                       plan, target_db_passwords, skipped_databases)
                summary_msg = f"Copied {relay_res['files_copied']} file(s) ({relay_res['bytes_copied']} bytes)"
                self._log(job_id, summary_msg, "transfer_files", secrets_list=all_secrets)
                self._set_step(
                    job_id,
                    "transfer_files",
                    status="done",
                    progress_pct=100,
                    message=summary_msg,
                    details={
                        "files_copied": relay_res["files_copied"],
                        "bytes_copied": relay_res["bytes_copied"],
                        "initial_manifest": file_details.get("initial_manifest", inventory),
                        "src_manifest": manifest,
                        "dst_manifest": relay_res.get("dst_manifest", manifest) if not delta else manifest,
                        "config_paths": sorted(rewrite_paths | (set(st.details.get("config_paths", [])) & manifest.keys())),
                    },
                    mark_finished=True,
                )

            # 3. provision_databases
            st = steps_by_name["provision_databases"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                self._set_step(job_id, "provision_databases", status="running", progress_pct=10, message="Checking database credentials...", mark_started=True)

                tf_details = next(step.details for step in self.store.get_steps(job_id) if step.step_name == "transfer_files")
                cfg_paths = set(tf_details.get("config_paths") or [])
                # Older runs copied OpenCart files without recognizing them as configs.
                unscanned_configs = sorted(
                    (path for path, info in tf_details.get("src_manifest", {}).items()
                     if path not in cfg_paths and path.rsplit("/", 1)[-1].lower() == "config.php"
                     and 0 < info.get("size", 0) <= 1024 * 1024),
                    key=lambda path: (path.count("/"), path),
                )
                if unscanned_configs:
                    copied_configs = await self._read_copied_configs(
                        dst_adapter, dst_account_id, job.target_domain, unscanned_configs,
                    )
                    known_users = {(db.name, user.username) for db in detail.databases for user in db.users}
                    recovered = set()
                    for path, content in copied_configs.items():
                        for entry in extract_db_credentials(path, content):
                            db_name, user, password = entry["db"], entry["user"], entry["password"]
                            if (db_name, user) not in known_users or not password:
                                continue
                            cfg_paths.add(path)
                            if not creds["db_passwords"].get(user):
                                creds["db_passwords"][user] = password
                                recovered.add(user)
                                all_secrets.append(password)
                            creds.setdefault("source_db_hosts", {}).setdefault(db_name, entry["host"] or "localhost")
                    self.store.save_migration_credentials(job_id, creds)
                    self.store.update_step(job_id, "transfer_files", details={**tf_details, "config_paths": sorted(cfg_paths)})
                    if recovered:
                        self._log(job_id, f"Recovered {len(recovered)} database password(s) from copied OpenCart configuration.",
                                  "provision_databases")

                if creds.pop("use_available_db_passwords", False):
                    skipped_databases.update(
                        db.name for db in databases if not db.is_empty
                        and not any(creds["db_passwords"].get(u.username) for u in db.users)
                    )
                    creds["skip_databases"] = sorted(skipped_databases)
                    creds["allow_missing_db_users"] = True
                    databases = [db for db in databases if db.name not in skipped_databases]
                    self.store.save_migration_credentials(job_id, creds)

                copy_databases = [db for db in databases if not db.is_empty]
                no_user = [db.name for db in copy_databases if not db.users]
                missing_db_users = {
                    u.username
                    for db in copy_databases
                    if not (creds.get("allow_missing_db_users")
                            and any(creds["db_passwords"].get(u.username) for u in db.users))
                    for u in db.users if not creds["db_passwords"].get(u.username)
                }
                if no_user or (missing_db_users and job.password_policy == "pause_and_ask"):
                    waiting = {"type": "db", "items": sorted(missing_db_users)}
                    if no_user:
                        waiting["unavailable_databases"] = no_user
                    creds["waiting_for"] = waiting
                    self.store.save_migration_credentials(job_id, creds)
                    msg = "Waiting for database credentials or skip selections"
                    self._log(job_id, msg, "provision_databases", level="warning", secrets_list=all_secrets)
                    self._set_step(job_id, "provision_databases", status="waiting_input", message=msg)
                    self.store.update_migration_job_status(job_id, "waiting_input")
                    self._emit(job_id, "job", {"status": "waiting_input"})
                    return

                for uname in sorted(missing_db_users):
                    pw = secrets.token_urlsafe(16)
                    creds["db_passwords"][uname] = pw
                    mapped_u = plan.db_user_map.get(uname, uname)
                    generated["db_passwords"][mapped_u] = pw
                    all_secrets.append(pw)
                self.store.save_migration_credentials(job_id, creds)
                self.store.save_generated_credentials(job_id, generated)

                for db in databases:
                    target_db = plan.db_name_map.get(db.name, db.name)
                    created_db = await dst_adapter.create_database(dst_account_id, target_db)
                    plan.db_name_map[db.name] = created_db
                    for u in db.users:
                        if not creds["db_passwords"].get(u.username):
                            continue
                        target_u = plan.db_user_map.get(u.username, u.username)
                        pw = target_db_passwords.setdefault(u.username, creds["db_passwords"][u.username])
                        created_u = await dst_adapter.create_db_user(dst_account_id, target_u, pw)
                        plan.db_user_map[u.username] = created_u
                        await dst_adapter.grant_db_user(dst_account_id, created_db, created_u, u.privileges)
                self.store.save_migration_credentials(job_id, creds)

                if cfg_paths and databases:
                    await self._rewrite_copied_configs(dst_adapter, dst_account_id, job.target_domain, cfg_paths,
                                                       plan, target_db_passwords, skipped_databases)

                empty_databases = [db.name for db in databases if db.is_empty]
                msg = f"Provisioned {len(databases)} database(s)"
                if empty_databases:
                    msg += f". Empty databases need no data copy: {', '.join(empty_databases)}"
                self._log(job_id, msg, "provision_databases", secrets_list=all_secrets)
                self._set_step(
                    job_id, "provision_databases", status="done", progress_pct=100, message=msg,
                    details={"db_name_map": plan.db_name_map, "db_user_map": plan.db_user_map,
                             "empty_databases": empty_databases}, mark_finished=True,
                )

            # 4. transfer_databases
            st = steps_by_name["transfer_databases"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                copy_databases = [db for db in databases if not db.is_empty]
                if not copy_databases:
                    self._set_step(job_id, "transfer_databases", status="done", progress_pct=100, message="No databases to copy", details={}, mark_started=True, mark_finished=True)
                else:
                    self._set_step(job_id, "transfer_databases", status="running", progress_pct=10, message="Deploying DB transfer helpers...", mark_started=True)
                    src_docroot = detail.domains[0].docroot if detail.domains else ""
                    src_ftp = (
                        None
                        if hasattr(src_adapter, "write_webroot_file")
                        else await src_adapter.create_temp_ftp(src_account_id, domain=detail.summary.primary_domain, docroot=src_docroot)
                    )
                    dst_ftp = (
                        None
                        if hasattr(dst_adapter, "write_webroot_file")
                        else await dst_adapter.create_temp_ftp(dst_account_id, domain=job.target_domain, docroot="")
                    )
                    src_ip = detail.summary.ip or await src_adapter.get_server_ip()
                    dst_ip = await dst_adapter.get_server_ip()
                    src_helper = self._php_helper_factory(src_ftp, detail.summary.primary_domain, server_ip=src_ip)
                    dst_helper = self._php_helper_factory(dst_ftp, job.target_domain, server_ip=dst_ip)
                    src_stats: dict[str, dict] = {}
                    dst_stats: dict[str, dict] = {}
                    try:
                        await self._deploy_helper(src_adapter, src_account_id, src_helper, docroot=src_docroot)
                        await self._deploy_helper(dst_adapter, dst_account_id, dst_helper, docroot="")
                        total_dbs = len(copy_databases)
                        for idx, db in enumerate(copy_databases, start=1):
                            if stop_ev.is_set():
                                raise InterruptedError("Stopped")
                            src_u = next((u.username for u in db.users if creds["db_passwords"].get(u.username)), None)
                            if not src_u:
                                raise RuntimeError(f"Database '{db.name}' has no source credentials available.")
                            src_pw = creds["db_passwords"][src_u]
                            dst_db = plan.db_name_map.get(db.name, db.name)
                            dst_u = plan.db_user_map.get(src_u, src_u)
                            dst_pw = target_db_passwords.setdefault(src_u, generated["db_passwords"].get(dst_u) or src_pw)
                            self.store.save_migration_credentials(job_id, creds)
                            all_secrets.extend([src_pw, dst_pw])

                            src_host = creds.get("source_db_hosts", {}).get(db.name, "localhost")
                            self._set_step(
                                job_id,
                                "transfer_databases",
                                progress_pct=int(((idx - 1) / total_dbs) * 100),
                                message=f"Dumping {db.name} on source ({idx}/{total_dbs})...",
                            )
                            try:
                                gz_sql = await src_helper.dump_db(db.name, src_u, src_pw, host=src_host)
                            except DatabaseAuthenticationError:
                                gz_sql, src_pw, src_host = await self._recover_source_db_dump(
                                    src_helper, src_adapter, src_account_id, src_docroot, src_ftp,
                                    steps_by_name["transfer_files"].details.get("config_paths", []),
                                    db.name, src_u, src_pw, src_host, all_secrets,
                                )
                                creds["db_passwords"][src_u] = src_pw
                                creds.setdefault("source_db_hosts", {})[db.name] = src_host
                                self.store.save_migration_credentials(job_id, creds)
                                self._log(job_id, "Recovered the source database password from its site config.", "transfer_databases")
                            if "progress_cb" in inspect.signature(dst_helper.import_db).parameters:
                                def _imp_prog(done_b: int, total_b: int, _db: str = db.name, _idx: int = idx) -> None:
                                    self._set_step(
                                        job_id,
                                        "transfer_databases",
                                        progress_pct=int(((_idx - 1) + (done_b / total_b if total_b else 0)) / total_dbs * 100),
                                        message=f"Importing {_db}: {done_b // 1048576:,} / {max(1, total_b // 1048576):,} MB ({_idx}/{total_dbs})",
                                    )

                                await dst_helper.import_db(
                                    dst_db, dst_u, dst_pw, gz_sql, progress_cb=_imp_prog, stop_event=stop_ev
                                )
                            else:
                                await dst_helper.import_db(dst_db, dst_u, dst_pw, gz_sql)
                            src_stats[db.name] = await src_helper.verify_db(db.name, src_u, src_pw, host=src_host)
                            dst_stats[dst_db] = await dst_helper.verify_db(dst_db, dst_u, dst_pw)
                            self._set_step(
                                job_id,
                                "transfer_databases",
                                progress_pct=int((idx / total_dbs) * 100),
                                message=f"Transferred {db.name} -> {dst_db} ({idx}/{total_dbs})",
                            )
                    finally:
                        await self._cleanup_helper(src_adapter, src_account_id, src_helper, docroot=src_docroot)
                        await self._cleanup_helper(dst_adapter, dst_account_id, dst_helper, docroot="")
                        if src_ftp and src_ftp.temporary:
                            await src_adapter.delete_temp_ftp(src_account_id, src_ftp.username, detail.summary.primary_domain)
                        if dst_ftp and dst_ftp.temporary:
                            await dst_adapter.delete_temp_ftp(dst_account_id, dst_ftp.username, job.target_domain)

                    msg = f"Copied {len(copy_databases)} database(s)"
                    self._log(job_id, msg, "transfer_databases", secrets_list=all_secrets)
                    self._set_step(
                        job_id,
                        "transfer_databases",
                        status="done",
                        progress_pct=100,
                        message=msg,
                        details={"src_db_stats": src_stats, "dst_db_stats": dst_stats},
                        mark_finished=True,
                    )

            # 5. create_mailboxes
            st = steps_by_name["create_mailboxes"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                self._set_step(job_id, "create_mailboxes", status="running", progress_pct=10, message="Provisioning mailboxes...", mark_started=True)
                missing_mbs: list[str] = []
                for mb in mailboxes:
                    mb_entry = creds["mailboxes"].get(mb.email) or {}
                    if not (mb_entry.get("dst_password") or mb_entry.get("src_password") or mb_entry.get("password_hash")):
                        missing_mbs.append(mb.email)

                if missing_mbs and job.password_policy == "pause_and_ask":
                    creds["waiting_for"] = {"type": "mailbox", "items": missing_mbs}
                    self.store.save_migration_credentials(job_id, creds)
                    msg = f"Waiting for mailbox password(s): {', '.join(missing_mbs)}"
                    self._log(job_id, msg, "create_mailboxes", level="warning", secrets_list=all_secrets)
                    self._set_step(job_id, "create_mailboxes", status="waiting_input", message=msg)
                    self.store.update_migration_job_status(job_id, "waiting_input")
                    self._emit(job_id, "job", {"status": "waiting_input"})
                    return

                for email_addr in missing_mbs:
                    pw = secrets.token_urlsafe(16)
                    creds["mailboxes"][email_addr] = {"dst_password": pw}
                    generated["mailboxes"][email_addr] = pw
                    all_secrets.append(pw)
                self.store.save_migration_credentials(job_id, creds)
                self.store.save_generated_credentials(job_id, generated)

                for mb in mailboxes:
                    mb_entry = creds["mailboxes"].get(mb.email) or {}
                    pw = mb_entry.get("dst_password") or mb_entry.get("src_password") or ""
                    pwhash = mb_entry.get("password_hash") or ""
                    await dst_adapter.create_mailbox(
                        dst_account_id, mb.email, password=pw, password_hash=pwhash, quota_mb=mb.quota_mb
                    )
                for fw in detail.forwarders:
                    await dst_adapter.create_forwarder(dst_account_id, fw.source, fw.destination)

                msg = f"Created {len(mailboxes)} mailbox(es) and {len(detail.forwarders)} forwarder(s)"
                self._log(job_id, msg, "create_mailboxes", secrets_list=all_secrets)
                self._set_step(job_id, "create_mailboxes", status="done", progress_pct=100, message=msg, mark_finished=True)

            # 6. sync_mail
            st = steps_by_name["sync_mail"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                if not mailboxes:
                    self._set_step(job_id, "sync_mail", status="done", progress_pct=100, message="No mailboxes to sync", mark_started=True, mark_finished=True)
                else:
                    self._set_step(job_id, "sync_mail", status="running", progress_pct=0, message="Syncing IMAP mailboxes...", mark_started=True)
                    synced = 0
                    skipped_mbs: list[str] = []
                    total_copied = 0
                    total_skipped = 0
                    total_failed = 0
                    per_mailbox: dict[str, dict] = {}
                    incomplete_mbs: list[str] = []
                    total_mbs = len(mailboxes)
                    for idx, mb in enumerate(mailboxes, start=1):
                        if stop_ev.is_set():
                            raise InterruptedError("Stopped")
                        mb_entry = creds["mailboxes"].get(mb.email) or {}
                        src_pw = mb_entry.get("src_password") or ""
                        dst_pw = mb_entry.get("dst_password") or src_pw
                        if not src_pw or not dst_pw:
                            skipped_mbs.append(mb.email)
                            continue
                        acct_dict = {
                            "id": idx,
                            "src_host": src_srv.auth.host,
                            "src_port": 993,
                            "src_ssl": 1,
                            "src_email": mb.email,
                            "src_password": src_pw,
                            "dst_host": dst_srv.auth.host,
                            "dst_port": 993,
                            "dst_ssl": 1,
                            "dst_email": mb.email,
                            "dst_password": dst_pw,
                        }
                        stats = await asyncio.to_thread(self._imap_sync_fn, acct_dict, None, stop_ev)
                        if isinstance(stats, dict):
                            per_mailbox[mb.email] = stats
                            if stats.get("error"):
                                incomplete_mbs.append(mb.email)
                                self._log(
                                    job_id,
                                    f"{mb.email}: IMAP sync failed ({stats['error']})",
                                    "sync_mail",
                                    level="warning",
                                    secrets_list=all_secrets,
                                )
                                step_msg = f"Failed {mb.email} ({idx}/{total_mbs})"
                            else:
                                copied = int(stats.get("copied") or 0)
                                skipped = int(stats.get("skipped") or 0)
                                failed = int(stats.get("failed") or 0)
                                total_copied += copied
                                total_skipped += skipped
                                total_failed += failed
                                folder_errors = stats.get("folder_errors") or {}
                                incomplete = bool(failed or folder_errors)
                                if incomplete:
                                    incomplete_mbs.append(mb.email)
                                else:
                                    synced += 1
                                mb_msg = f"{copied:,} new message(s) copied, {skipped:,} already up to date"
                                if failed:
                                    mb_msg += f", {failed:,} failed"
                                if folder_errors:
                                    mb_msg += f", {len(folder_errors):,} folder(s) failed"
                                self._log(job_id, f"{mb.email}: {mb_msg}", "sync_mail",
                                          level="warning" if incomplete else "info", secrets_list=all_secrets)
                                step_msg = f"{mb.email}: {mb_msg} ({idx}/{total_mbs})"
                        else:
                            synced += 1
                            step_msg = f"Synced {mb.email} ({idx}/{total_mbs})"
                        self._set_step(
                            job_id,
                            "sync_mail",
                            progress_pct=int((idx / total_mbs) * 100),
                            message=step_msg,
                        )
                    msg = f"Synced {synced}/{total_mbs} mailbox(es)"
                    if per_mailbox:
                        msg += f" — {total_copied:,} new message(s) copied, {total_skipped:,} already up to date"
                        if total_failed:
                            msg += f", {total_failed:,} failed"
                    if incomplete_mbs:
                        msg += f" ({len(incomplete_mbs)} mailbox(es) incomplete)"
                    if skipped_mbs:
                        msg += f" (skipped without source IMAP password: {', '.join(skipped_mbs)})"
                    self._log(job_id, msg, "sync_mail", secrets_list=all_secrets)
                    self._set_step(
                        job_id,
                        "sync_mail",
                        status="done",
                        progress_pct=100,
                        message=msg,
                        details={
                            "synced": synced,
                            "skipped_mailboxes": skipped_mbs,
                            "copied": total_copied,
                            "skipped": total_skipped,
                            "failed": total_failed,
                            "mailboxes": per_mailbox,
                        },
                        mark_finished=True,
                    )

            # 7. verify
            st = steps_by_name["verify"]
            if st.status not in ("done", "skipped"):
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                self._set_step(job_id, "verify", status="running", progress_pct=20, message="Running integrity verification...", mark_started=True)
                cur_steps = {s.step_name: s for s in self.store.get_steps(job_id)}
                src_manifest = cur_steps["transfer_files"].details.get("src_manifest", {})
                dst_manifest = cur_steps["transfer_files"].details.get("dst_manifest", {})
                file_res = verify_file_manifests(src_manifest, dst_manifest or src_manifest)

                src_db_stats = cur_steps["transfer_databases"].details.get("src_db_stats", {})
                dst_db_stats = cur_steps["transfer_databases"].details.get("dst_db_stats", {})
                db_res = verify_databases(src_db_stats, dst_db_stats, plan.db_name_map) if src_db_stats else {"ok": True, "databases": {}}

                mb_creds = [
                    {"email": mb.email, **(creds["mailboxes"].get(mb.email) or {})}
                    for mb in mailboxes
                    if (creds["mailboxes"].get(mb.email) or {}).get("src_password")
                ]
                mail_res = (
                    await asyncio.to_thread(self._imap_verify_fn, src_srv.auth.host, dst_srv.auth.host, mb_creds)
                    if mb_creds
                    else {"ok": False, "mailboxes": {}}
                )
                sync_step = cur_steps["sync_mail"]
                sync_results = sync_step.details.get("mailboxes", {})
                skipped_for_report = (
                    skipped_mailboxes
                    | set(sync_step.details.get("skipped_mailboxes", []))
                    | ({mb.email for mb in mailboxes} - {mb["email"] for mb in mb_creds})
                )
                sync_issues = any(
                    stats.get("error") or stats.get("failed") or stats.get("folder_errors")
                    for stats in sync_results.values()
                ) or bool(sync_step.details.get("failed"))
                verified = mail_res["mailboxes"]
                if not mailboxes and not skipped_for_report:
                    mail_status = "Not applicable"
                elif not mb_creds:
                    mail_status = "Not verified"
                elif (skipped_for_report or sync_issues or not mail_res["ok"]
                      or not all(verified.get(mb["email"], {}).get("ok") for mb in mb_creds)):
                    mail_status = "Partial"
                else:
                    mail_status = "OK"

                report = VerificationReport(
                    files_ok=file_res["ok"],
                    files_checked=file_res["checked"],
                    files_mismatched=file_res["mismatched"],
                    db_ok=db_res["ok"],
                    db_tables=db_res["databases"],
                    mail_ok=mail_status == "OK",
                    mail_status=mail_status,
                    mail_folders=mail_res["mailboxes"],
                    skipped_databases=sorted(skipped_databases),
                    skipped_mailboxes=sorted(skipped_for_report),
                    summary=(
                        f"Files: {'OK' if file_res['ok'] else 'WARN'} ({file_res['checked']} checked) | "
                        f"DBs: {'OK' if db_res['ok'] else 'WARN'} | "
                        f"Mail: {mail_status}"
                    ),
                    generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
                )
                self.store.save_migration_report(job_id, report)
                self._log(job_id, report.summary, "verify", secrets_list=all_secrets)
                self._set_step(job_id, "verify", status="done", progress_pct=100, message=report.summary, mark_finished=True)

            # 8. dns_cutover
            st = steps_by_name["dns_cutover"]
            if st.status not in ("done", "skipped"):
                self._set_step(job_id, "dns_cutover", status="running", progress_pct=50, message="Computing DNS cutover plan...", mark_started=True)
                src_ip = detail.summary.ip or await src_adapter.get_server_ip()
                dst_ip = await dst_adapter.get_server_ip()
                cutover = build_cutover_plan(job.target_domain, detail.dns_records, src_ip, dst_ip)
                self.store.save_migration_dns_cutover(job_id, cutover)
                msg = f"Ready for DNS cutover ({len(cutover.records_to_update)} record change(s))"
                self._log(job_id, msg, "dns_cutover", secrets_list=all_secrets)
                self._set_step(job_id, "dns_cutover", status="waiting_input", progress_pct=100, message=msg)

            self.store.update_migration_job_status(job_id, "ready_for_cutover")
            self._emit(job_id, "job", {"status": "ready_for_cutover"})

        except InterruptedError:
            self._log(job_id, "Migration stopped by user.", level="warning", secrets_list=all_secrets)
            self.store.update_migration_job_status(job_id, "stopped")
            self._emit(job_id, "job", {"status": "stopped"})
        except Exception as exc:
            err_msg = _format_exc(exc, all_secrets)
            self._log(job_id, f"Migration failed: {err_msg}", level="error", secrets_list=all_secrets)
            for s in self.store.get_steps(job_id):
                if s.status == "running":
                    self._set_step(job_id, s.step_name, status="failed", message=err_msg, mark_finished=True)
                    break
            self.store.update_migration_job_status(job_id, "failed")
            self._emit(job_id, "job", {"status": "failed", "error": err_msg})

    async def _rewrite_copied_configs(
        self, adapter, account_id, domain, paths, plan, target_passwords, skipped_databases,
    ) -> None:
        pass_map = {
            **target_passwords,
            **{plan.db_user_map.get(user, user): password for user, password in target_passwords.items()},
        }

        def rewrite(path, raw):
            entries = extract_db_credentials(path, raw)
            if not entries or entries[0]["db"] in skipped_databases:
                return raw, False
            return rewrite_config_db_credentials(path, raw, plan.db_name_map, plan.db_user_map, pass_map)

        if hasattr(adapter, "read_webroot_file") and hasattr(adapter, "write_webroot_file"):
            for path in sorted(paths):
                raw = await adapter.read_webroot_file(account_id, path, docroot="")
                updated, changed = rewrite(path, raw)
                if changed:
                    await adapter.write_webroot_file(account_id, path, updated, docroot="")
            return

        ftp_creds = await adapter.create_temp_ftp(account_id, domain=domain, docroot="")
        try:
            def rewrite_via_ftp():
                with self._ftp_client_factory(ftp_creds) as ftp:
                    for path in sorted(paths):
                        raw = ftp.download_bytes(path).decode("utf-8", errors="replace")
                        updated, changed = rewrite(path, raw)
                        if changed:
                            ftp.upload_bytes(path, updated.encode("utf-8"))

            await asyncio.to_thread(rewrite_via_ftp)
        finally:
            if ftp_creds.temporary:
                await adapter.delete_temp_ftp(account_id, ftp_creds.username, domain)

    def _save_file_inventory(self, job_id: int, manifest: dict) -> None:
        details = next(step.details for step in self.store.get_steps(job_id) if step.step_name == "transfer_files")
        details.setdefault("initial_manifest", details.get("src_manifest", manifest))
        details["pending_manifest"] = manifest
        self.store.update_step(job_id, "transfer_files", details=details)

    async def _read_copied_configs(self, adapter, account_id: str, domain: str, paths: list[str]) -> dict[str, str]:
        configs = {}
        if hasattr(adapter, "read_webroot_file"):
            for path in paths:
                try:
                    configs[path] = await adapter.read_webroot_file(account_id, path)
                except Exception:
                    continue
            return configs

        ftp_creds = await adapter.create_temp_ftp(account_id, domain=domain)
        try:
            def read_configs() -> dict[str, str]:
                with self._ftp_client_factory(ftp_creds) as ftp:
                    for path in paths:
                        try:
                            configs[path] = ftp.download_bytes(path).decode("utf-8", errors="replace")
                        except Exception:
                            continue
                return configs

            return await asyncio.to_thread(read_configs)
        finally:
            if ftp_creds.temporary:
                await adapter.delete_temp_ftp(account_id, ftp_creds.username, domain)

    async def _recover_source_db_dump(
        self, helper, adapter, account_id: str, docroot: str, ftp_creds, config_paths: list[str],
        db: str, user: str, rejected_password: str, rejected_host: str, all_secrets: list[Optional[str]],
    ) -> tuple[bytes, str, str]:
        def read_from_ftp(path: str) -> str:
            with self._ftp_client_factory(ftp_creds) as ftp:
                return ftp.download_bytes(path).decode("utf-8", errors="replace")

        tried = {(rejected_password, rejected_host)}
        for path in sorted(config_paths, key=lambda name: (name.count("/"), name)):
            try:
                if hasattr(adapter, "read_webroot_file"):
                    content = await adapter.read_webroot_file(account_id, path, docroot=docroot)
                else:
                    content = await asyncio.to_thread(read_from_ftp, path)
            except Exception:
                continue
            for entry in extract_db_credentials(path, content):
                password, host = entry["password"], entry["host"] or "localhost"
                if (entry["db"], entry["user"]) != (db, user) or not password or (password, host) in tried:
                    continue
                tried.add((password, host))
                all_secrets.append(password)
                try:
                    return await helper.dump_db(db, user, password, host=host), password, host
                except DatabaseAuthenticationError:
                    continue
        raise DatabaseAuthenticationError(f"Source MySQL rejected the credentials for {user} on {db}. Update the source database password.")

    async def _deploy_helper(self, adapter, account_id: str, helper, docroot: str = "") -> None:
        if hasattr(adapter, "write_webroot_file") and hasattr(helper, "render_script"):
            await adapter.write_webroot_file(account_id, helper.filename, helper.render_script(), docroot=docroot)
            helper.mark_deployed()
        else:
            await asyncio.to_thread(helper.deploy)

    async def _cleanup_helper(self, adapter, account_id: str, helper, docroot: str = "") -> None:
        try:
            await helper.cleanup()
        except Exception:
            pass
        if hasattr(adapter, "delete_webroot_file") and hasattr(helper, "filename"):
            try:
                await adapter.delete_webroot_file(account_id, helper.filename, docroot=docroot)
            except Exception:
                pass

    async def _destination_free_bytes(
        self, adapter, account_id: str, dst_helper, job_id: int, all_secrets, *, ftp_creds=None, domain: str = ""
    ) -> int:
        temporary_helper = dst_helper is None
        if temporary_helper:
            dst_helper = self._php_helper_factory(ftp_creds, domain, server_ip=await adapter.get_server_ip())
        free = None
        if hasattr(dst_helper, "prepare_destination"):
            try:
                if temporary_helper:
                    await self._deploy_helper(adapter, account_id, dst_helper)
                result = await dst_helper.prepare_destination()
                free = result.get("free_bytes")
                if result.get("removed_archives"):
                    self._log(job_id, f"Removed {result['removed_archives']} expired transfer artifact(s) on target", "transfer_files")
            except Exception as exc:
                if not temporary_helper:
                    raise
                self._log(job_id, f"Could not check target filesystem space: {_format_exc(exc, all_secrets)}",
                          "transfer_files", level="warning", secrets_list=all_secrets)
            finally:
                if temporary_helper:
                    await self._cleanup_helper(adapter, account_id, dst_helper)
        quota_free = await self._zip_account_free_bytes(adapter, account_id, job_id, all_secrets)
        available = [amount for amount in (free, quota_free) if amount is not None]
        if not available:
            raise RuntimeError("Could not determine available destination disk space or account quota.")
        return int(min(available))

    async def _zip_account_free_bytes(self, adapter, account_id: str, job_id: int, all_secrets) -> Optional[int]:
        if hasattr(adapter, "get_account_free_bytes"):
            try:
                return await adapter.get_account_free_bytes(account_id)
            except Exception as exc:
                self._log(job_id, f"Could not read account quota: {_format_exc(exc, all_secrets)}",
                          "transfer_files", level="warning", secrets_list=all_secrets)
        return None

    async def _try_fast_zip_transfer(
        self,
        *,
        job_id: int,
        src_adapter: PanelAdapter,
        dst_adapter: PanelAdapter,
        src_account_id: str,
        dst_account_id: str,
        src_docroot: str,
        ftp_holder: dict[str, Any],
        src_domain: str,
        dst_domain: str,
        src_ip_hint: str,
        stop_ev: threading.Event,
        all_secrets: list[Optional[str]],
        previous_manifest: Optional[dict] = None,
    ) -> Optional[dict]:
        src_ip = src_ip_hint or await src_adapter.get_server_ip()
        dst_ip = await dst_adapter.get_server_ip()
        self._pull_unavailable.discard(job_id)

        if not hasattr(src_adapter, "write_webroot_file") and ftp_holder["src"] is None:
            ftp_holder["src"] = await src_adapter.create_temp_ftp(
                src_account_id, domain=src_domain, docroot=src_docroot
            )
            all_secrets.append(ftp_holder["src"].password)

        src_helper = self._php_helper_factory(ftp_holder["src"], src_domain, server_ip=src_ip)
        dst_helper = self._php_helper_factory(ftp_holder["dst"], dst_domain, server_ip=dst_ip)
        if not (hasattr(src_helper, "create_zip") and hasattr(dst_helper, "extract_zip")):
            return None

        if not hasattr(dst_adapter, "write_webroot_file") and ftp_holder["dst"] is None:
            ftp_holder["dst"] = await dst_adapter.create_temp_ftp(
                dst_account_id, domain=dst_domain, docroot=""
            )
            all_secrets.append(ftp_holder["dst"].password)
            dst_helper = self._php_helper_factory(ftp_holder["dst"], dst_domain, server_ip=dst_ip)

        checkpoint = None
        if (hasattr(src_helper, "zip_inventory") and hasattr(src_helper, "use_zip_checkpoint")
                and hasattr(dst_helper, "use_zip_checkpoint")):
            checkpoint = self.store.get_file_checkpoint(job_id, create=True)
            src_helper.use_zip_checkpoint(checkpoint["stage_id"])
            dst_helper.use_zip_checkpoint(checkpoint["stage_id"])

        src_deployed = False
        dst_deployed = False
        try:
            self._set_step(job_id, "transfer_files", progress_pct=10, message="Deploying PHP zip helpers on source and target...")
            try:
                await self._deploy_helper(src_adapter, src_account_id, src_helper, docroot=src_docroot)
                src_deployed = True
                await self._deploy_helper(dst_adapter, dst_account_id, dst_helper, docroot="")
                dst_deployed = True

                src_ping = await src_helper.ping()
                dst_ping = await dst_helper.ping()
                if not (src_ping.get("has_zip") and dst_ping.get("has_zip")):
                    raise RuntimeError("ZipArchive unavailable on source or target PHP")
            except InterruptedError:
                raise
            except Exception as exc:
                raise _FastZipUnavailable(_format_exc(exc, all_secrets)) from exc

            if hasattr(src_helper, "zip_inventory") and hasattr(dst_helper, "publish_zip_batches"):
                return await self._transfer_zip_batches(
                    job_id, src_helper, dst_helper, src_adapter, dst_adapter, src_account_id, dst_account_id,
                    dst_domain, ftp_holder, stop_ev, all_secrets, checkpoint=checkpoint,
                    previous_manifest=previous_manifest,
                )

            if previous_manifest is not None:
                return None
            self._set_step(job_id, "transfer_files", progress_pct=20, message="Creating zip archive on source server...")
            zip_info = await src_helper.create_zip()
            zip_size = int(zip_info.get("zip_size") or 0)
            if hasattr(dst_helper, "prepare_destination"):
                self._set_step(job_id, "transfer_files", progress_pct=35, message="Checking target disk space...")
                free = await self._destination_free_bytes(dst_adapter, dst_account_id, dst_helper, job_id, all_secrets)
                unpacked_size = int(zip_info.get("bytes") or 0)
                if free < unpacked_size:
                    raise RuntimeError(
                        f"Insufficient target disk space: need {unpacked_size:,} bytes for the staged files, "
                        f"have {free:,} bytes available."
                    )
                required = zip_size + max(unpacked_size, min(zip_size, _ZIP_PULL_SLICE_BYTES))
                if free < required:
                    raise _FastZipUnavailable(
                        f"Insufficient target disk space: need {required:,} bytes for the ZIP "
                        f"and unpacking, have {free:,} bytes available."
                    )

            dst_manifest = await self._transfer_zip_archive(
                job_id, src_helper, dst_helper, dst_adapter, dst_account_id, dst_domain,
                ftp_holder, zip_info, stop_ev, all_secrets,
            )

            self._log(
                job_id,
                f"Fast zip transfer completed ({zip_info['files']} files, {zip_info['zip_size']} bytes compressed)",
                "transfer_files",
                secrets_list=all_secrets,
            )
            return {
                "files_copied": zip_info["files"],
                "bytes_copied": zip_info["bytes"],
                "manifest": zip_info.get("manifest", {}),
                "dst_manifest": dst_manifest,
                "configs": zip_info.get("configs", {}),
            }
        finally:
            if src_deployed:
                await self._cleanup_helper(src_adapter, src_account_id, src_helper, docroot=src_docroot)
            if dst_deployed:
                await self._cleanup_helper(dst_adapter, dst_account_id, dst_helper, docroot="")

    async def _transfer_zip_batches(
        self,
        job_id: int,
        src_helper,
        dst_helper,
        src_adapter: PanelAdapter,
        dst_adapter: PanelAdapter,
        src_account_id: str,
        dst_account_id: str,
        dst_domain: str,
        ftp_holder: dict[str, Any],
        stop_ev: threading.Event,
        all_secrets: list[Optional[str]],
        *,
        checkpoint: Optional[dict] = None,
        previous_manifest: Optional[dict] = None,
    ) -> dict:
        saved_batches = checkpoint["batches"] if checkpoint else {}
        if checkpoint:
            if checkpoint["published"]:
                return await self._finish_zip_checkpoint(job_id, dst_helper, saved_batches, all_secrets)
            self._set_step(job_id, "transfer_files", progress_pct=12, message="Checking saved ZIP batches on target...")
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 90
            while True:
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                try:
                    target_state = await dst_helper.zip_checkpoint_status(checkpoint["target_archive"])
                    break
                except PhpHelperRetryableError as exc:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise RuntimeError(f"Target checkpoint check timed out. {_format_exc(exc, all_secrets)}") from exc
                    message = ("Destination ZIP worker is busy" if isinstance(exc, PhpHelperBusyError)
                               else "Destination checkpoint request timed out")
                    self._set_step(job_id, "transfer_files", progress_pct=12,
                                   message=f"{message}. Checking again in five seconds...")
                    await asyncio.to_thread(stop_ev.wait, min(5, remaining))
            if target_state["published"]:
                return await self._finish_zip_checkpoint(job_id, dst_helper, saved_batches, all_secrets)
            if checkpoint["source_archive"]:
                await src_helper.release_source_zip(checkpoint["source_archive"])
            self.store.save_file_checkpoint_archives(job_id, src_helper.source_zip_name, dst_helper.target_zip_name)

        self._set_step(job_id, "transfer_files", progress_pct=20, message="Listing files on the source server...")
        if previous_manifest is None:
            source_space = await src_helper.zip_inventory(with_hashes=True)
            target_inventory = {}
            target_hashes = {}
        else:
            source_space, target = await asyncio.gather(
                src_helper.zip_inventory(with_hashes=True),
                dst_helper.zip_inventory(with_hashes=True),
            )
            target_inventory = target["entries"]
            target_hashes = target.get("hashes", {})
        inventory = source_space["entries"]
        fingerprints = source_space.get("fingerprints", {})
        hashes = source_space.get("hashes", {})
        manifest = {
            path: {"size": size, "sha256": hashes[path]}
            for path, size in inventory.items() if size >= 0
        }
        self._save_file_inventory(job_id, manifest)
        if previous_manifest is not None:
            inventory = {
                path: size for path, size in inventory.items()
                if (size < 0 and target_inventory.get(path) != -1)
                or (size >= 0 and file_needs_copy(
                    manifest[path],
                    {"size": target_inventory[path], "sha256": target_hashes.get(path)}
                    if target_inventory.get(path, -1) >= 0 else {},
                    previous_manifest.get(path, {}),
                ))
            }
        batches: dict[int, dict] = {}
        if checkpoint:
            receipts = {int(batch): receipt for batch, receipt in target_state["batches"].items()}
            for batch_id, saved in saved_batches.items():
                if receipts.get(batch_id) != saved["sha256"]:
                    continue
                if all(inventory.get(path) == size and fingerprints.get(path) == fingerprint
                       and (not saved.get("hashes") or saved["hashes"].get(path) == hashes.get(path))
                       for path, (size, fingerprint) in saved["entries"].items()):
                    batches[batch_id] = saved

            discard = sorted(receipts.keys() - batches.keys())
            if discard:
                await dst_helper.discard_zip_batches(discard)
            for batch_id in saved_batches.keys() - batches.keys():
                self.store.delete_file_batch(job_id, batch_id)

        completed_paths = {path for batch in batches.values() for path in batch["entries"]}
        if batches:
            self._log(
                job_id,
                f"Resuming file transfer with {len(batches):,} verified ZIP batches already staged "
                f"({len(completed_paths):,} entries).",
                "transfer_files", secrets_list=all_secrets,
            )
        entries = sorted(
            ((path, size) for path, size in inventory.items() if path not in completed_paths),
            key=lambda entry: (-entry[1], entry[0]),
        )
        total_bytes = sum(max(size, 0) for _, size in entries)
        # Allow for compression overhead, ZIP headers, and each path in the archive index.
        entry_costs = [
            max(size, 0) + max(size, 0) // 100 + 256 + 2 * len(path.encode("utf-8"))
            for path, size in entries
        ]
        src_quota = None
        if source_space["zip_on_docroot_device"]:
            src_quota = await self._zip_account_free_bytes(src_adapter, src_account_id, job_id, all_secrets)
        staged_bytes = 0
        batch_id = max(batches, default=-1) + 1
        cursor = 0
        target_ceiling = None
        archive_budget = None
        while cursor < len(entries):
            if stop_ev.is_set():
                raise InterruptedError("Stopped")
            target_free = await self._destination_free_bytes(dst_adapter, dst_account_id, dst_helper, job_id, all_secrets)
            if target_ceiling is not None:
                target_free = min(target_free, target_ceiling)
            remaining_bytes = total_bytes - staged_bytes
            if target_free < remaining_bytes:
                raise RuntimeError(
                    f"Insufficient target disk space: need {remaining_bytes:,} bytes for the remaining files, "
                    f"have {target_free:,} bytes available."
                )
            source_limits = [amount for amount in (source_space["zip_free_bytes"], src_quota) if amount is not None]
            source_free = int(min(source_limits)) if source_limits else None
            if source_free is None:
                raise RuntimeError("Could not determine available space for a temporary ZIP on the source server.")

            # Estimate the ZIP and staged files using their raw sizes. Check the actual
            # compressed size before sending, since a single large file may compress well.
            planning_limit = min(source_free, archive_budget or _ZIP_CREATE_BATCH_BYTES)
            count = 0
            estimated_zip = 0
            unpacked = 0
            batch_end = min(cursor + _ZIP_BATCH_MAX_ENTRIES, len(entries))
            for index in range(cursor, batch_end):
                size = max(entries[index][1], 0)
                next_estimate = estimated_zip + entry_costs[index]
                if count and (next_estimate > planning_limit or next_estimate + unpacked + size > target_free):
                    break
                count += 1
                estimated_zip = next_estimate
                unpacked += size

            reduced = False
            busy_retries = 0
            while True:
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                selected = entries[cursor:cursor + count]
                expected = {path: {"size": size} for path, size in selected if size >= 0}
                batch_bytes = sum(file["size"] for file in expected.values())
                start_pct = 25 + 72 * (len(completed_paths) + cursor) // len(inventory)
                end_pct = 25 + 72 * (len(completed_paths) + cursor + count) // len(inventory)
                self._set_step(
                    job_id, "transfer_files", progress_pct=start_pct,
                    message=f"Compressing ZIP batch {batch_id + 1} ({count:,} entries, {batch_bytes:,} source bytes)...",
                )
                zip_info = None
                try:
                    zip_info = await src_helper.create_zip([path for path, _ in selected])
                    if zip_info["manifest"] != expected:
                        raise RuntimeError("Source files changed after the inventory. Retry the file transfer.")
                    zip_size = zip_info["zip_size"]
                    if not zip_size or not zip_info["zip_sha256"]:
                        raise RuntimeError("Source helper returned an incomplete ZIP archive.")
                    if zip_size > source_free or zip_size + batch_bytes > target_free:
                        raise TargetZipWriteError(
                            f"ZIP batch needs {zip_size:,} source bytes and {zip_size + batch_bytes:,} target bytes. "
                            f"Available space is {source_free:,} source bytes and {target_free:,} target bytes."
                        )
                    record = {
                        "entries": {path: [size, fingerprints.get(path)] for path, size in selected},
                        "hashes": {path: hashes[path] for path in expected},
                        "configs": zip_info["configs"],
                        "zip_size": zip_size,
                        "sha256": zip_info["zip_sha256"],
                    }
                    # Save the intent before uploading. A completed target receipt can
                    # then recover a batch even if the response never reached the app.
                    if checkpoint:
                        self.store.save_file_batch(job_id, batch_id, record)
                    staged = await self._transfer_zip_archive(
                        job_id, src_helper, dst_helper, dst_adapter, dst_account_id, dst_domain,
                        ftp_holder, zip_info, stop_ev, all_secrets, stage_batch=batch_id,
                        pull_slice_bytes=min(_ZIP_PULL_SLICE_BYTES, target_free - zip_size) or 1,
                        progress_range=(start_pct, end_pct),
                    )
                    if staged != expected:
                        if checkpoint:
                            await dst_helper.discard_zip_batches([batch_id])
                            self.store.delete_file_batch(job_id, batch_id)
                        raise RuntimeError(f"Staged ZIP batch {batch_id + 1} does not match the source inventory.")
                except PhpHelperBusyError:
                    if zip_info is not None or busy_retries >= 5:
                        raise
                    await asyncio.to_thread(stop_ev.wait, min(2 ** busy_retries, 8))
                    busy_retries += 1
                    continue
                except (SourceZipWriteError, TargetZipWriteError, PhpHelperRetryableError) as exc:
                    timed_out = isinstance(exc, PhpHelperRetryableError)
                    if timed_out and zip_info is not None:
                        raise
                    if count == 1:
                        raise RuntimeError(f"Cannot stage {selected[0][0]} in a one-entry ZIP. {exc}") from exc
                    if not timed_out:
                        source_space = await src_helper.release_source_zip()
                    # After a gateway timeout the old PHP request can still hold
                    # the lock. The next create replaces its ZIP once it releases it.
                    busy_retries = 0
                    count //= 2
                    reduced = True
                    self._log(
                        job_id, f"Retrying ZIP batch {batch_id + 1} with {count:,} entries. {_format_exc(exc, all_secrets)}",
                        "transfer_files", level="warning", secrets_list=all_secrets,
                    )
                    continue
                source_space = await src_helper.release_source_zip()
                break

            if reduced:
                archive_budget = min(planning_limit, sum(entry_costs[cursor:cursor + count]))
            batches[batch_id] = record
            staged_bytes += batch_bytes
            target_ceiling = target_free - batch_bytes
            batch_id += 1
            cursor += count

        if stop_ev.is_set():
            raise InterruptedError("Stopped")
        if batches:
            self._set_step(job_id, "transfer_files", progress_pct=98, message="Publishing staged files on target...")
            await dst_helper.publish_zip_batches(sorted(batches) if checkpoint else len(batches))
        if checkpoint:
            return await self._finish_zip_checkpoint(job_id, dst_helper, batches, all_secrets)
        return self._zip_batch_result(job_id, batches, all_secrets)

    async def _finish_zip_checkpoint(self, job_id, dst_helper, batches, all_secrets) -> dict:
        self.store.mark_file_checkpoint_published(job_id)
        try:
            await dst_helper.release_zip_checkpoint()
        except Exception as exc:
            self._log(
                job_id, f"Could not release published ZIP staging. {_format_exc(exc, all_secrets)}",
                "transfer_files", level="warning", secrets_list=all_secrets,
            )
        return self._zip_batch_result(job_id, batches, all_secrets)

    def _zip_batch_result(self, job_id, batches, all_secrets) -> dict:
        manifest = {}
        configs = {}
        compressed_bytes = 0
        for batch in batches.values():
            manifest.update({path: {"size": size} for path, (size, _) in batch["entries"].items() if size >= 0})
            configs.update(batch["configs"])
            compressed_bytes += batch["zip_size"]
        self._log(
            job_id, f"Transferred {len(manifest):,} files in {len(batches):,} ZIP batches ({compressed_bytes:,} bytes compressed)",
            "transfer_files", secrets_list=all_secrets,
        )
        return {
            "files_copied": len(manifest),
            "bytes_copied": sum(file["size"] for file in manifest.values()),
            "manifest": manifest,
            "dst_manifest": manifest,
            "configs": configs,
        }

    async def _transfer_zip_archive(
        self,
        job_id,
        src_helper,
        dst_helper,
        dst_adapter,
        dst_account_id,
        dst_domain,
        ftp_holder,
        zip_info,
        stop_ev,
        all_secrets,
        *,
        stage_batch: Optional[int] = None,
        pull_slice_bytes: int = _ZIP_PULL_SLICE_BYTES,
        progress_range: tuple[int, int] = (45, 99),
    ) -> dict:
        remote_zip_name = getattr(dst_helper, "target_zip_name", None) or f"_hs_{secrets.token_hex(8)}.zip"
        zip_size = int(zip_info.get("zip_size") or 0)
        zip_sha256 = str(zip_info.get("zip_sha256") or "")
        pulled = False
        last_progress = progress_range[0]

        def progress(pct: int, message: str) -> None:
            nonlocal last_progress
            low, high = progress_range
            mapped = low + (high - low) * (pct - 45) // 54
            if stage_batch is not None:
                mapped = max(mapped, last_progress)
                message = f"ZIP batch {stage_batch + 1}. {message}"
            last_progress = mapped
            self._set_step(job_id, "transfer_files", progress_pct=mapped, message=message)

        pull_attempted = False
        last_pull_error: Optional[Exception] = None
        if job_id not in self._pull_unavailable and hasattr(dst_helper, "pull_zip") and hasattr(src_helper, "get_download_targets"):
            pull_attempted = True
            progress(45, f"Transferring zip directly server-to-server ({zip_size} bytes, {zip_info['files']} files)...")
            pull_supports_slices = "offset" in inspect.signature(dst_helper.pull_zip).parameters
            for pull_url, pull_tok, pull_host in src_helper.get_download_targets():
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                if pull_supports_slices and zip_size > 0:
                    pull_chunk = pull_slice_bytes
                    offset = 0
                    while offset < zip_size:
                        if stop_ev.is_set():
                            raise InterruptedError("Stopped")
                        slice_len = min(pull_chunk, zip_size - offset)
                        sep = "&" if "?" in pull_url else "?"
                        slice_url = f"{pull_url}{sep}offset={offset}&length={slice_len}"
                        slice_ok = False
                        for _attempt in range(3):
                            try:
                                await dst_helper.pull_zip(
                                    slice_url,
                                    pull_tok,
                                    remote_zip_name,
                                    host_header=pull_host,
                                    offset=offset,
                                    expected_len=slice_len,
                                )
                                slice_ok = True
                                break
                            except InterruptedError:
                                raise
                            except Exception as exc:
                                last_pull_error = exc
                        if not slice_ok:
                            break
                        offset += slice_len
                        pct = 45 + int((offset / zip_size) * 38)
                        progress(min(83, pct), f"Pulling zip server-to-server: {offset // (1024 * 1024)} / {max(1, zip_size // (1024 * 1024))} MB...")
                    if offset < zip_size:
                        continue
                else:
                    try:
                        await dst_helper.pull_zip(pull_url, pull_tok, remote_zip_name, host_header=pull_host)
                    except InterruptedError:
                        raise
                    except Exception as exc:
                        last_pull_error = exc
                        continue

                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                if hasattr(dst_helper, "verify_zip"):
                    try:
                        await dst_helper.verify_zip(
                            remote_zip_name, expected_sha256=zip_sha256, expected_size=zip_size
                        )
                    except InterruptedError:
                        raise
                    except Exception as exc:
                        last_pull_error = exc
                        self._log(
                            job_id,
                            f"Direct server-to-server zip verification failed: {_format_exc(exc, all_secrets)}",
                            "transfer_files",
                            level="warning",
                            secrets_list=all_secrets,
                        )
                        continue
                pulled = True
                self._log(
                    job_id,
                    f"Direct server-to-server zip transfer completed ({zip_size} bytes)",
                    "transfer_files",
                    secrets_list=all_secrets,
                )
                break
        if pull_attempted and not pulled:
            self._pull_unavailable.add(job_id)
            detail_msg = _format_exc(last_pull_error, all_secrets) if last_pull_error else "verification failed"
            self._log(
                job_id,
                f"Direct server-to-server ZIP pull failed ({detail_msg}); using download/upload relay for the remaining batches.",
                "transfer_files",
                level="warning",
                secrets_list=all_secrets,
            )

        if not pulled:
            progress(45, f"Downloading zip archive ({zip_size} bytes, {zip_info['files']} files)...")
            with tempfile.TemporaryDirectory() as tmpdir:
                local_free = shutil.disk_usage(tmpdir).free
                if local_free < zip_size:
                    raise RuntimeError(
                        f"Insufficient space for the local ZIP relay: need {zip_size:,} bytes, "
                        f"have {local_free:,} bytes available."
                    )
                local_zip = Path(tmpdir) / "bundle.zip"
                dl_params = inspect.signature(src_helper.download_zip).parameters
                if "expected_size" in dl_params and zip_size > 0:
                    def _dl_prog(done_b: int, tot_b: int) -> None:
                        pct = 45 + int((done_b / tot_b) * 19) if tot_b > 0 else 55
                        progress(min(64, pct), f"Downloading zip: {done_b // (1024 * 1024)} / {max(1, tot_b // (1024 * 1024))} MB...")

                    await src_helper.download_zip(
                        local_zip,
                        progress_cb=_dl_prog,
                        stop_event=stop_ev,
                        expected_size=zip_size,
                        expected_sha256=zip_sha256,
                    )
                else:
                    await src_helper.download_zip(local_zip, stop_event=stop_ev)

                if hasattr(dst_helper, "upload_zip_chunked"):
                    progress(65, "Uploading zip archive to target via HTTPS chunks...")

                    def _up_prog(sent: int, total: int) -> None:
                        pct = 65 + int((sent / total) * 19) if total > 0 else 80
                        progress(min(84, pct), f"Uploading zip via HTTPS ({sent}/{total} bytes)...")

                    await dst_helper.upload_zip_chunked(
                        remote_zip_name, local_zip, progress_cb=_up_prog, stop_event=stop_ev
                    )
                else:
                    progress(65, "Uploading zip archive to target via FTP...")
                    if ftp_holder["dst"] is None:
                        ftp_holder["dst"] = await dst_adapter.create_temp_ftp(
                            dst_account_id, domain=dst_domain, docroot=""
                        )
                        all_secrets.append(ftp_holder["dst"].password)

                    def _upload_zip() -> None:
                        with self._ftp_client_factory(ftp_holder["dst"]) as ftp:
                            ftp.upload_file(remote_zip_name, local_zip)

                    await asyncio.to_thread(_upload_zip)

        progress(85, "Extracting archive on target server...")
        extract_params = inspect.signature(dst_helper.extract_zip).parameters
        if "start" in extract_params:
            dst_manifest: dict = {}
            extract_errors: list[str] = []
            start_idx = 0
            batch_limit = (
                max(_ZIP_EXTRACT_WINDOW, min(zip_info["files"], _ZIP_LARGE_EXTRACT_WINDOW))
                if stage_batch is not None else 1000
            )
            initial_limit = batch_limit
            extract_retries = 0
            partial_bytes = 0
            busy_until = None
            forbidden_retries = 0
            has_exp_size = "expected_size" in extract_params
            while True:
                if stop_ev.is_set():
                    raise InterruptedError("Stopped")
                ext_kwargs: dict[str, Any] = {
                    "start": start_idx,
                    "limit": batch_limit,
                    "expected_sha256": zip_sha256 if start_idx == 0 or stage_batch is not None else "",
                }
                if has_exp_size:
                    ext_kwargs["expected_size"] = zip_size if start_idx == 0 else 0
                if stage_batch is not None:
                    ext_kwargs["batch"] = stage_batch
                try:
                    batch = await dst_helper.extract_zip(remote_zip_name, **ext_kwargs)
                except PhpHelperBusyError as exc:
                    if stage_batch is None:
                        raise
                    now = asyncio.get_running_loop().time()
                    context = f"ZIP batch {stage_batch + 1}, entry {start_idx + 1:,}"
                    if busy_until is None:
                        busy_until = now + _ZIP_EXTRACT_BUSY_WAIT
                        self._log(job_id, f"{context}. Waiting for the previous PHP request to release the archive.",
                                  "transfer_files", level="warning", secrets_list=all_secrets)
                        progress(85, "Waiting for the destination PHP worker to release the archive...")
                    if now >= busy_until:
                        raise RuntimeError(f"{context}. The destination archive remained locked for "
                                           f"{_ZIP_EXTRACT_BUSY_WAIT} seconds.") from exc
                    await _pause(stop_ev, min(5, busy_until - now))
                    continue
                except PhpHelperWebServerForbidden as exc:
                    if stage_batch is None:
                        raise
                    context = f"ZIP batch {stage_batch + 1}, entry {start_idx + 1:,}"
                    forbidden_retries += 1
                    if forbidden_retries > 3:
                        raise RuntimeError(f"{context}. {exc}") from exc
                    wait = [15, 30, 60][forbidden_retries - 1]
                    self._log(
                        job_id,
                        f"{context}. Web server returned 403; retrying in {wait}s (attempt {forbidden_retries}/3).",
                        "transfer_files", level="warning", secrets_list=all_secrets,
                    )
                    await _pause(stop_ev, wait)
                    continue
                except PhpHelperRetryableError as exc:
                    if stage_batch is None or extract_retries >= 8:
                        raise
                    status = getattr(exc, "status_code", None)
                    if status in (429, 502, 503):
                        wait = min(60, 5 * (2 ** extract_retries))
                        self._log(
                            job_id,
                            f"Destination returned HTTP {status} while extracting ZIP batch {stage_batch + 1} "
                            f"at entry {start_idx + 1:,}; waiting {wait}s. {_format_exc(exc, all_secrets)}",
                            "transfer_files", level="warning", secrets_list=all_secrets,
                        )
                    else:
                        batch_limit = max(1, batch_limit // 2)
                        wait = 2 ** extract_retries
                        self._log(
                            job_id,
                            f"Retrying extraction of ZIP batch {stage_batch + 1} at entry {start_idx + 1:,} "
                            f"with up to {batch_limit:,} entries per request. {_format_exc(exc, all_secrets)}",
                            "transfer_files", level="warning", secrets_list=all_secrets,
                        )
                    await _pause(stop_ev, wait)
                    extract_retries += 1
                    continue
                extract_retries = 0
                forbidden_retries = 0
                busy_until = None
                batch_limit = min(initial_limit, batch_limit * 2)
                dst_manifest.update(batch.get("manifest") or {})
                if batch.get("errors"):
                    extract_errors.extend(str(e) for e in batch["errors"])
                next_idx = int(batch.get("next_index") or 0)
                total_entries = int(batch.get("total") or 0)
                next_partial = int(batch.get("partial_bytes") or 0)
                if total_entries > 0:
                    pct = 85 + int((next_idx / total_entries) * 14)
                    if next_partial:
                        progress(min(99, pct), f"Extracting entry {next_idx + 1}/{total_entries}: "
                                 f"{next_partial / (1024 * 1024):,.1f} MiB staged...")
                    else:
                        progress(min(99, pct), f"Extracting archive: {next_idx}/{total_entries} entries...")
                if batch.get("done", True):
                    break
                if next_idx < start_idx or (next_idx == start_idx and next_partial <= partial_bytes):
                    raise RuntimeError("Zip batch extraction did not advance.")
                start_idx = next_idx
                partial_bytes = next_partial
            if extract_errors:
                self._log(
                    job_id,
                    f"Skipped {len(extract_errors)} unwritable file(s) during extraction: {', '.join(extract_errors[:10])}",
                    "transfer_files",
                    level="warning",
                    secrets_list=all_secrets,
                )
        else:
            ext_info = await dst_helper.extract_zip(remote_zip_name)
            dst_manifest = ext_info.get("manifest", {})

        return dst_manifest
