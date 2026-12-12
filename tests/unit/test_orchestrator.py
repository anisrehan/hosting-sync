import asyncio
import threading
import pytest

from hostingsync.core.models import (
    AccountDetail,
    AccountSummary,
    DatabaseInfo,
    DatabaseUser,
    DnsRecord,
    DomainInfo,
    ForwarderInfo,
    FtpCredentials,
    MailboxInfo,
    ServerAuth,
)
from hostingsync.core.orchestrator import MigrationOrchestrator
from hostingsync.core.state import StateStore
from hostingsync.transport.php_helper import (
    DatabaseAuthenticationError,
    PhpHelperRetryableError,
    PhpHelperWebServerForbidden,
    TargetZipWriteError,
)


class MockMigrationAdapter:
    calls: list[tuple] = []

    def __init__(self, auth: ServerAuth):
        self.auth = auth

    async def list_plans(self) -> list[str]:
        return ["Basic"]

    async def get_server_ip(self) -> str:
        return "198.51.100.20" if self.auth.panel_type == "cpanel" else "116.202.213.58"

    async def describe_account(self, identifier: str) -> AccountDetail:
        return AccountDetail(
            summary=AccountSummary(username="arp", primary_domain="arp.pk", ip="116.202.213.58"),
            domains=[DomainInfo(name="arp.pk", role="primary", docroot="/var/www/arp.pk/httpdocs")],
            databases=[DatabaseInfo(name="wp_arp", users=[DatabaseUser(username="wp_u1", privileges=["ALL"])])],
            mailboxes=[MailboxInfo(email="info@arp.pk")],
            forwarders=[ForwarderInfo(source="sales@arp.pk", destination="info@arp.pk")],
            dns_records=[DnsRecord(name="arp.pk.", rtype="A", value="116.202.213.58")],
        )

    async def create_account(self, username, domain, password, plan, email=""):
        MockMigrationAdapter.calls.append(("create_account", username, domain))
        return {"created": True, "existing": False}

    async def create_database(self, account_id, db_name):
        MockMigrationAdapter.calls.append(("create_database", account_id, db_name))
        return db_name

    async def create_db_user(self, account_id, db_user, password):
        MockMigrationAdapter.calls.append(("create_db_user", account_id, db_user))
        return db_user

    async def grant_db_user(self, account_id, db_name, db_user, privileges):
        MockMigrationAdapter.calls.append(("grant_db_user", db_name, db_user))

    async def create_mailbox(self, account_id, email_addr, password="", password_hash="", quota_mb=None):
        MockMigrationAdapter.calls.append(("create_mailbox", email_addr))

    async def create_forwarder(self, account_id, source, destination):
        MockMigrationAdapter.calls.append(("create_forwarder", source, destination))

    async def create_temp_ftp(self, account_id, domain="", docroot=""):
        return FtpCredentials(host=self.auth.host, username="tmp_u", password="tmp_p", temporary=True)

    async def delete_temp_ftp(self, account_id, ftp_user, domain=""):
        MockMigrationAdapter.calls.append(("delete_temp_ftp", ftp_user))


class MockPhpHelper:
    def __init__(self, ftp_creds, domain, server_ip=""):
        self.domain = domain
        self.cleaned = False

    def deploy(self):
        pass

    async def dump_db(self, db, user, password, host="localhost"):
        return b"SQLDUMP"

    async def import_db(self, db, user, password, gz_sql, host="localhost"):
        return {"ok": True}

    async def verify_db(self, db, user, password, host="localhost"):
        return {"wp_posts": {"rows": 5, "checksum": "777"}}

    async def cleanup(self):
        self.cleaned = True


def _fake_relay(src_ftp, dst_ftp, progress_cb=None, stop_event=None):
    return {
        "manifest": {"index.php": {"size": 42, "sha256": "abc"}},
        "configs": {},
        "files_copied": 1,
        "bytes_copied": 42,
    }


def _fake_relay_with_wp(src_ftp, dst_ftp, progress_cb=None, stop_event=None):
    return {
        "manifest": {"wp-config.php": {"size": 100, "sha256": "def"}},
        "configs": {
            "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
        },
        "files_copied": 1,
        "bytes_copied": 100,
    }


def _fake_imap_sync(acct_dict, progress_cb, stop_ev):
    MockMigrationAdapter.calls.append(("imap_sync", acct_dict["src_email"]))


def _fake_imap_verify(src_host, dst_host, mb_creds):
    return {"ok": True, "mailboxes": {m["email"]: {"ok": True, "src_total": 3, "dst_total": 3} for m in mb_creds}}


class MockFtpClient:
    files = {"wp-config.php": b"define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"}

    def __init__(self, creds):
        self.creds = creds

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def download_bytes(self, path):
        return MockFtpClient.files[path]

    def upload_bytes(self, path, data):
        MockFtpClient.files[path] = data


@pytest.mark.asyncio
async def test_opencart_retry_recovers_from_already_copied_configs(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "opencart.db")
    src = store.create_server("Source", ServerAuth(panel_type="plesk", host="src.example"))
    dst = store.create_server("Target", ServerAuth(panel_type="cpanel", host="dst.example"))
    config = (b"define('DB_DATABASE','wp_arp'); define('DB_USERNAME','wp_u1'); "
              b"define('DB_PASSWORD','SourcePassword'); define('DB_HOSTNAME','localhost');")
    paths = ["config.php", "admin2/config.php"]
    monkeypatch.setattr(MockFtpClient, "files", dict.fromkeys(paths, config))
    orch = MigrationOrchestrator(
        store, adapter_factory=MockMigrationAdapter, php_helper_factory=MockPhpHelper,
        ftp_client_factory=MockFtpClient,
    )
    job_id = await orch.build_plan(src, dst, "arp.pk", "arp", "arp.pk")
    store.update_step(job_id, "transfer_files", status="done", details={
        "src_manifest": {path: {"size": len(config)} for path in paths}, "config_paths": [],
    })
    for step in ("create_account", "create_mailboxes", "sync_mail"):
        store.update_step(job_id, step, status="done")
    store.update_step(job_id, "provision_databases", status="waiting_input")
    orch.retry_step(job_id, "provision_databases")
    await orch._tasks[job_id]
    job = store.get_migration_job(job_id)
    assert job.status == "ready_for_cutover"
    assert job.credentials_map["db_passwords"]["wp_u1"] == "SourcePassword"
    for path in paths:
        assert b"DB_DATABASE','arp_wp_arp'" in MockFtpClient.files[path]
        assert b"DB_USERNAME','arp_wp_u1'" in MockFtpClient.files[path]


@pytest.mark.asyncio
async def test_db_retry_recovers_source_credentials_and_preserves_target_password(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "migration.db")
    src = store.create_server("Source", ServerAuth(panel_type="plesk", host="src.example"))
    dst = store.create_server("Target", ServerAuth(panel_type="cpanel", host="dst.example"))
    calls = []

    class DbHelper(MockPhpHelper):
        async def dump_db(self, db, user, password, host="localhost"):
            calls.append(("dump", password, host))
            if password != "SourcePassword":
                raise DatabaseAuthenticationError("Access denied")
            return b"sql"

        async def import_db(self, db, user, password, gz_sql, host="localhost"):
            calls.append(("import", password, host))
            return {"ok": True}

    monkeypatch.setattr(MockFtpClient, "files", {
        "wp-config.php": (
            b"define('DB_NAME','wp_arp'); define('DB_USER','wp_u1'); "
            b"define('DB_PASSWORD','SourcePassword'); define('DB_HOST','db.internal');"
        ),
        "demo/wp-config.php": (
            b"define('DB_NAME','wp_arp'); define('DB_USER','wp_u1'); define('DB_PASSWORD','DemoPassword');"
        ),
    })
    orch = MigrationOrchestrator(
        store, adapter_factory=MockMigrationAdapter, php_helper_factory=DbHelper,
        ftp_client_factory=MockFtpClient,
    )
    job_id = await orch.build_plan(src, dst, "arp.pk", "arp", "arp.pk")
    store.save_migration_credentials(job_id, {"db_passwords": {"wp_u1": "TargetPassword"}})
    store.update_step(job_id, "transfer_files", status="done", details={"config_paths": ["demo/wp-config.php", "wp-config.php"]})
    for step in ("create_account", "provision_databases", "create_mailboxes", "sync_mail"):
        store.update_step(job_id, step, status="done")
    orch.retry_step(job_id, "transfer_databases")
    await orch._tasks[job_id]

    job = store.get_migration_job(job_id)
    assert job.status == "ready_for_cutover"
    assert calls == [
        ("dump", "TargetPassword", "localhost"),
        ("dump", "SourcePassword", "db.internal"),
        ("import", "TargetPassword", "localhost"),
    ]
    assert job.credentials_map["db_passwords"]["wp_u1"] == "SourcePassword"
    assert job.credentials_map["target_db_passwords"]["wp_u1"] == "TargetPassword"


@pytest.mark.asyncio
@pytest.mark.parametrize("use_ftps", [False, True])
async def test_orchestrator_auto_generate_end_to_end(tmp_path, monkeypatch, use_ftps):
    MockMigrationAdapter.calls = []
    MockFtpClient.files = {
        "wp-config.php": b"define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
    }
    store = StateStore(db_path=tmp_path / "orch1.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    def relay(src, dst, progress_cb, stop_event):
        assert src.temporary and dst.temporary
        assert src.use_tls and dst.use_tls
        assert src.allow_plaintext_fallback is not use_ftps
        assert dst.allow_plaintext_fallback is not use_ftps
        return _fake_relay_with_wp(src, dst, progress_cb, stop_event)

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MockMigrationAdapter,
        relay_fn=relay,
        php_helper_factory=MockPhpHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
        ftp_client_factory=MockFtpClient,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    job = store.get_migration_job(job_id)
    assert job is not None
    assert job.plan.db_name_map["wp_arp"] == "arp_wp_arp"
    assert job.plan.db_user_map["wp_u1"] == "arp_wp_u1"

    if use_ftps:
        async def unexpected_zip_transfer(**kwargs):
            pytest.fail("An FTPS retry should bypass ZIP transfer")

        monkeypatch.setattr(orch, "_try_fast_zip_transfer", unexpected_zip_transfer)
        store.update_step(job_id, "transfer_files", status="failed")
        orch.retry_step(job_id, "transfer_files", use_ftps=True)
    else:
        orch.start_job(job_id)
    await orch._tasks[job_id]

    done_job = store.get_migration_job(job_id)
    assert done_job.status == "ready_for_cutover"
    assert done_job.report is not None
    assert done_job.report.files_ok is True
    assert done_job.report.db_ok is True
    assert done_job.dns_cutover is not None
    assert done_job.dns_cutover.target_ip == "198.51.100.20"
    assert "info@arp.pk" in done_job.generated_credentials["mailboxes"]
    rewritten_wp = MockFtpClient.files["wp-config.php"].decode("utf-8")
    assert "arp_wp_arp" in rewritten_wp
    assert "arp_wp_u1" in rewritten_wp

    # Ensure recovered DB password never appears in logs
    logs = store.get_logs(job_id)
    assert all("RecoveredPw!" not in ln["message"] for ln in logs)
    if use_ftps:
        assert any(log["message"] == "Copying site files via FTPS" for log in logs)

    orch.mark_complete(job_id)
    assert store.get_migration_job(job_id).status == "completed"


@pytest.mark.asyncio
async def test_orchestrator_pause_and_ask_then_resume(tmp_path):
    MockMigrationAdapter.calls = []
    store = StateStore(db_path=tmp_path / "orch2.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_fake_relay,
        php_helper_factory=MockPhpHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "pause_and_ask")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    # Pauses on missing DB password
    paused1 = store.get_migration_job(job_id)
    assert paused1.status == "waiting_input"
    assert paused1.credentials_map["waiting_for"] == {"type": "db", "items": ["wp_u1"]}

    # Supply DB password and resume -> pauses next on mailbox password
    creds = dict(paused1.credentials_map)
    creds["db_passwords"]["wp_u1"] = "DbPass123"
    creds.pop("waiting_for", None)
    store.save_migration_credentials(job_id, creds)
    store.update_step(job_id, "provision_databases", status="pending")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    paused2 = store.get_migration_job(job_id)
    assert paused2.status == "waiting_input"
    assert paused2.credentials_map["waiting_for"] == {"type": "mailbox", "items": ["info@arp.pk"]}

    # Supply mailbox password and resume -> completes through dns_cutover
    creds2 = dict(paused2.credentials_map)
    creds2["mailboxes"]["info@arp.pk"] = {"src_password": "MailPw!", "dst_password": "MailPw!"}
    creds2.pop("waiting_for", None)
    store.save_migration_credentials(job_id, creds2)
    store.update_step(job_id, "create_mailboxes", status="pending")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    fin = store.get_migration_job(job_id)
    assert fin.status == "ready_for_cutover"
    assert ("imap_sync", "info@arp.pk") in MockMigrationAdapter.calls


@pytest.mark.asyncio
async def test_partial_credentials_and_empty_database_reach_cutover(tmp_path):
    class AccountWithMixedCredentials(MockMigrationAdapter):
        async def describe_account(self, identifier):
            detail = await super().describe_account(identifier)
            detail.databases[0].users.insert(0, DatabaseUser(username="unused_wp_user"))
            detail.databases.extend([
                DatabaseInfo(name="empty_db", size_bytes=0, table_count=0),
                DatabaseInfo(name="other_db", users=[DatabaseUser(username="other_user")]),
                DatabaseInfo(name="no_user_db", table_count=1),
            ])
            detail.mailboxes.append(MailboxInfo(email="later@arp.pk"))
            return detail

    MockMigrationAdapter.calls = []
    store = StateStore(tmp_path / "partial.db")
    source = store.create_server("Source", ServerAuth(panel_type="plesk", host="source.example"))
    target = store.create_server("Target", ServerAuth(panel_type="cpanel", host="target.example"))
    orch = MigrationOrchestrator(
        store, adapter_factory=AccountWithMixedCredentials, relay_fn=_fake_relay,
        php_helper_factory=MockPhpHelper, imap_sync_fn=_fake_imap_sync, imap_verify_fn=_fake_imap_verify,
    )
    job_id = await orch.build_plan(source, target, "arp.pk", "arp", "arp.pk")
    orch.start_job(job_id)
    await orch._tasks[job_id]
    creds = store.get_migration_job(job_id).credentials_map
    assert creds["waiting_for"]["unavailable_databases"] == ["no_user_db"]
    creds["db_passwords"]["wp_u1"] = "DbPassword"
    creds["use_available_db_passwords"] = True
    store.save_migration_credentials(job_id, creds)
    orch.start_job(job_id)
    await orch._tasks[job_id]

    creds = store.get_migration_job(job_id).credentials_map
    assert creds["waiting_for"]["type"] == "mailbox"
    creds["mailboxes"]["info@arp.pk"] = {"src_password": "MailPassword"}
    creds["skip_mailboxes"] = ["later@arp.pk"]
    store.save_migration_credentials(job_id, creds)
    orch.start_job(job_id)
    await orch._tasks[job_id]

    job = store.get_migration_job(job_id)
    assert job.status == "ready_for_cutover"
    assert job.report.skipped_databases == ["no_user_db", "other_db"]
    assert job.report.skipped_mailboxes == ["later@arp.pk"]
    assert set(job.report.db_tables) == {"wp_arp -> arp_wp_arp"}
    assert ("create_database", "arp", "arp_empty_db") in MockMigrationAdapter.calls
    assert ("imap_sync", "info@arp.pk") in MockMigrationAdapter.calls


@pytest.mark.asyncio
async def test_orchestrator_logs_empty_exception_type(tmp_path):
    import httpx

    class TimeoutCreateAdapter(MockMigrationAdapter):
        async def create_account(self, username, domain, password, plan, email=""):
            raise httpx.ReadTimeout("")

    store = StateStore(db_path=tmp_path / "orch_err.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=TimeoutCreateAdapter,
        relay_fn=_fake_relay,
        php_helper_factory=MockPhpHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    failed_job = store.get_migration_job(job_id)
    assert failed_job.status == "failed"
    steps = store.get_steps(job_id)
    assert steps[0].status == "failed"
    assert "ReadTimeout" in steps[0].message
    logs = store.get_logs(job_id)
    assert any("ReadTimeout" in ln["message"] for ln in logs)


@pytest.mark.asyncio
async def test_orchestrator_fast_zip_transfer_and_manifest_verify(tmp_path):
    from pathlib import Path

    MockMigrationAdapter.calls = []
    MockFtpClient.files = {
        "wp-config.php": b"define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
    }

    class ZipFtpClient(MockFtpClient):
        def upload_file(self, remote_path, local_path):
            MockFtpClient.files[remote_path] = Path(local_path).read_bytes()

    class ZipPhpHelper(MockPhpHelper):
        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def create_zip(self):
            return {
                "files": 2,
                "bytes": 250,
                "zip_size": 120,
                "zip_name": "_hs_bundle_abc.zip",
                "manifest": {
                    "index.php": {"size": 50, "sha256": "111"},
                    "wp-config.php": {"size": 200, "sha256": "222"},
                },
                "configs": {
                    "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
                },
            }

        async def download_zip(self, dest_path, progress_cb=None, stop_event=None):
            data = b"PK\x03\x04zipbytes"
            Path(dest_path).write_bytes(data)
            return len(data)

        async def extract_zip(self, zip_name):
            assert zip_name.startswith("_hs_") and zip_name.endswith(".zip")
            return {
                "files": 2,
                "manifest": {
                    "index.php": {"size": 50, "sha256": "111"},
                    "wp-config.php": {"size": 200, "sha256": "222"},
                },
            }

    def _forbidden_relay(*_args, **_kwargs):
        raise AssertionError("relay_fn should not be called when fast zip transfer succeeds")

    store = StateStore(db_path=tmp_path / "orch_zip.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_forbidden_relay,
        php_helper_factory=ZipPhpHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
        ftp_client_factory=ZipFtpClient,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    done_job = store.get_migration_job(job_id)
    assert done_job.status == "ready_for_cutover"
    assert done_job.report is not None
    assert done_job.report.files_ok is True
    assert done_job.report.files_checked == 2
    assert any(k.startswith("_hs_") and k.endswith(".zip") for k in MockFtpClient.files)
    rewritten_wp = MockFtpClient.files["wp-config.php"].decode("utf-8")
    assert "arp_wp_arp" in rewritten_wp
    logs = store.get_logs(job_id)
    assert all("RecoveredPw!" not in ln["message"] for ln in logs)


@pytest.mark.asyncio
async def test_state_store_recover_interrupted_jobs(tmp_path):
    store = StateStore(db_path=tmp_path / "recover.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))
    orch = MigrationOrchestrator(store=store, adapter_factory=MockMigrationAdapter)
    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")

    store.update_migration_job_status(job_id, "running")
    store.update_step(job_id, "transfer_files", status="running", progress_pct=25, message="Working...")

    recovered = store.recover_interrupted_jobs()
    assert recovered == 1
    assert store.get_migration_job(job_id).status == "stopped"
    steps = {s.step_name: s for s in store.get_steps(job_id)}
    assert steps["transfer_files"].status == "stopped"
    assert "server restart" in steps["transfer_files"].message.lower()


@pytest.mark.asyncio
async def test_orchestrator_direct_zip_pull_and_uapi_target(tmp_path):
    from pathlib import Path

    MockMigrationAdapter.calls = []
    target_webroot: dict[str, str] = {}
    events_seen: list[str] = []

    class UapiTargetAdapter(MockMigrationAdapter):
        async def create_temp_ftp(self, account_id, domain="", docroot=""):
            if self.auth.panel_type == "cpanel":
                raise AssertionError("create_temp_ftp should not be called on UAPI-capable cPanel target")
            return await super().create_temp_ftp(account_id, domain=domain, docroot=docroot)

        async def write_webroot_file(self, account_id, rel_path, content, docroot=""):
            target_webroot[rel_path] = content

        async def read_webroot_file(self, account_id, rel_path, docroot=""):
            return target_webroot[rel_path]

        async def delete_webroot_file(self, account_id, rel_path, docroot=""):
            target_webroot.pop(rel_path, None)

    def _adapter_factory(auth):
        return UapiTargetAdapter(auth) if auth.panel_type == "cpanel" else MockMigrationAdapter(auth)

    class DirectZipHelper(MockPhpHelper):
        def __init__(self, ftp_creds, domain, server_ip=""):
            super().__init__(ftp_creds, domain, server_ip=server_ip)
            self.token = "tok_" + server_ip
            self.filename = "_hs_direct.php"

        def render_script(self):
            return "<?php // helper"

        def mark_deployed(self):
            events_seen.append(f"mark_deployed:{self.domain}")

        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def create_zip(self):
            return {
                "files": 1,
                "bytes": 100,
                "zip_size": 50,
                "zip_name": "_hs_b.zip",
                "manifest": {"wp-config.php": {"size": 100, "sha256": "aaa"}},
                "configs": {
                    "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
                },
            }

        def get_download_targets(self):
            return [(f"https://{self.domain}/{self.filename}?action=zip_download", self.token, "")]

        async def pull_zip(self, src_url, src_token, zip_name, host_header=""):
            events_seen.append(f"pull_zip:{zip_name}")
            return {"ok": True, "bytes": 50}

        async def download_zip(self, dest_path, progress_cb=None, stop_event=None):
            raise AssertionError("download_zip should be skipped when pull_zip succeeds")

        async def upload_zip_chunked(self, zip_name, local_path, progress_cb=None, stop_event=None):
            raise AssertionError("upload_zip_chunked should be skipped when pull_zip succeeds")

        async def extract_zip(self, zip_name):
            target_webroot["wp-config.php"] = "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
            return {"files": 1, "manifest": {"wp-config.php": {"size": 100, "sha256": "aaa"}}}

    store = StateStore(db_path=tmp_path / "orch_uapi_pull.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=_adapter_factory,
        php_helper_factory=DirectZipHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    done_job = store.get_migration_job(job_id)
    assert done_job.status == "ready_for_cutover"
    assert any(e.startswith("pull_zip:") for e in events_seen)
    assert "mark_deployed:arp.pk" in events_seen
    assert "arp_wp_arp" in target_webroot["wp-config.php"]
    assert "arp_wp_u1" in target_webroot["wp-config.php"]


@pytest.mark.asyncio
async def test_orchestrator_chunked_https_upload_when_pull_fails(tmp_path):
    from pathlib import Path

    MockMigrationAdapter.calls = []
    target_webroot: dict[str, str] = {}
    events_seen: list[str] = []

    class UapiTargetAdapter(MockMigrationAdapter):
        async def create_temp_ftp(self, account_id, domain="", docroot=""):
            if self.auth.panel_type == "cpanel":
                raise AssertionError("create_temp_ftp should not be called on UAPI-capable cPanel target")
            return await super().create_temp_ftp(account_id, domain=domain, docroot=docroot)

        async def write_webroot_file(self, account_id, rel_path, content, docroot=""):
            target_webroot[rel_path] = content

        async def read_webroot_file(self, account_id, rel_path, docroot=""):
            return target_webroot[rel_path]

        async def delete_webroot_file(self, account_id, rel_path, docroot=""):
            target_webroot.pop(rel_path, None)

    def _adapter_factory(auth):
        return UapiTargetAdapter(auth) if auth.panel_type == "cpanel" else MockMigrationAdapter(auth)

    class ChunkFallbackHelper(MockPhpHelper):
        def __init__(self, ftp_creds, domain, server_ip=""):
            super().__init__(ftp_creds, domain, server_ip=server_ip)
            self.token = "tok_" + server_ip
            self.filename = "_hs_chunk.php"

        def render_script(self):
            return "<?php // helper"

        def mark_deployed(self):
            pass

        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def create_zip(self):
            return {
                "files": 1,
                "bytes": 100,
                "zip_size": 50,
                "zip_name": "_hs_b.zip",
                "manifest": {"wp-config.php": {"size": 100, "sha256": "aaa"}},
                "configs": {
                    "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
                },
            }

        def get_download_targets(self):
            return [(f"https://{self.domain}/{self.filename}?action=zip_download", self.token, "")]

        async def pull_zip(self, src_url, src_token, zip_name, host_header=""):
            raise RuntimeError("curl outbound blocked")

        async def download_zip(self, dest_path, progress_cb=None, stop_event=None):
            Path(dest_path).write_bytes(b"PK\x03\x04zipbytes")
            events_seen.append("download_zip")
            return 12

        async def upload_zip_chunked(self, zip_name, local_path, progress_cb=None, stop_event=None):
            events_seen.append(f"upload_zip_chunked:{zip_name}")
            if progress_cb:
                progress_cb(12, 12)
            return Path(local_path).stat().st_size

        async def extract_zip(self, zip_name):
            target_webroot["wp-config.php"] = "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
            return {"files": 1, "manifest": {"wp-config.php": {"size": 100, "sha256": "aaa"}}}

    store = StateStore(db_path=tmp_path / "orch_chunk_fallback.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=_adapter_factory,
        php_helper_factory=ChunkFallbackHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    done_job = store.get_migration_job(job_id)
    assert done_job.status == "ready_for_cutover"
    assert "download_zip" in events_seen
    assert any(e.startswith("upload_zip_chunked:") for e in events_seen)
    assert "arp_wp_arp" in target_webroot["wp-config.php"]


@pytest.mark.asyncio
async def test_orchestrator_batched_extract_zip_and_sha_first_batch_only(tmp_path):
    MockMigrationAdapter.calls = []
    extract_calls: list[tuple[int, str]] = []
    target_webroot: dict[str, str] = {}

    class UapiTargetAdapter(MockMigrationAdapter):
        async def create_temp_ftp(self, account_id, domain="", docroot=""):
            if self.auth.panel_type == "cpanel":
                raise AssertionError("create_temp_ftp should not be called on cPanel UAPI target")
            return await super().create_temp_ftp(account_id, domain=domain, docroot=docroot)

        async def write_webroot_file(self, account_id, rel_path, content, docroot=""):
            target_webroot[rel_path] = content

        async def read_webroot_file(self, account_id, rel_path, docroot=""):
            return target_webroot[rel_path]

        async def delete_webroot_file(self, account_id, rel_path, docroot=""):
            target_webroot.pop(rel_path, None)

    class BatchedZipHelper(MockPhpHelper):
        def __init__(self, ftp_creds, domain, server_ip=""):
            super().__init__(ftp_creds, domain, server_ip=server_ip)
            self.token = "tok_batch"
            self.filename = "_hs_batch.php"

        def render_script(self):
            return "<?php // batch helper"

        def mark_deployed(self):
            pass

        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def create_zip(self):
            return {
                "files": 2,
                "bytes": 300,
                "zip_size": 90,
                "zip_sha256": "batchzipsha256",
                "zip_name": "_hs_b.zip",
                "manifest": {"index.php": {"size": 200}, "wp-config.php": {"size": 100}},
                "configs": {
                    "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
                },
            }

        def get_download_targets(self):
            return [(f"https://{self.domain}/{self.filename}?action=zip_download", self.token, "")]

        async def pull_zip(self, src_url, src_token, zip_name, host_header=""):
            return {"ok": True, "bytes": 90}

        async def extract_zip(self, zip_name, *, start=0, limit=0, expected_sha256=""):
            extract_calls.append((start, expected_sha256))
            if start == 0:
                return {
                    "files": 1,
                    "extracted": 1,
                    "next_index": 500,
                    "total": 750,
                    "done": False,
                    "manifest": {"index.php": {"size": 200}},
                }
            target_webroot["wp-config.php"] = "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
            return {
                "files": 1,
                "extracted": 1,
                "next_index": 750,
                "total": 750,
                "done": True,
                "manifest": {"wp-config.php": {"size": 100}},
            }

    store = StateStore(db_path=tmp_path / "orch_batched.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    def _adapter_factory(auth):
        return UapiTargetAdapter(auth) if auth.panel_type == "cpanel" else MockMigrationAdapter(auth)

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=_adapter_factory,
        php_helper_factory=BatchedZipHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )
    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    done_job = store.get_migration_job(job_id)
    assert done_job.status == "ready_for_cutover"
    assert extract_calls == [(0, "batchzipsha256"), (500, "")]
    assert done_job.report.files_ok is True
    assert done_job.report.files_checked == 2


@pytest.mark.asyncio
async def test_orchestrator_extract_failure_does_not_fallback_while_ping_failure_does(tmp_path):
    MockMigrationAdapter.calls = []
    relay_calls: list[str] = []

    def _recording_relay(src_ftp, dst_ftp, progress_cb=None, stop_event=None):
        relay_calls.append("ran")
        return _fake_relay_with_wp(src_ftp, dst_ftp, progress_cb, stop_event)

    class FailExtractHelper(MockPhpHelper):
        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def create_zip(self):
            return {"files": 1, "bytes": 10, "zip_size": 10, "zip_sha256": "abc", "manifest": {"a.txt": {"size": 10}}, "configs": {}}

        def get_download_targets(self):
            return [("https://arp.pk/_hs.php?action=zip_download", "tok", "")]

        async def pull_zip(self, src_url, src_token, zip_name, host_header=""):
            return {"ok": True, "bytes": 10}

        async def extract_zip(self, zip_name, *, start=0, limit=0, expected_sha256=""):
            raise RuntimeError("Zip archive corrupted")

    store1 = StateStore(db_path=tmp_path / "orch_no_fallback.db")
    src_id = store1.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store1.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch1 = MigrationOrchestrator(
        store=store1,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_recording_relay,
        php_helper_factory=FailExtractHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
        ftp_client_factory=MockFtpClient,
    )
    job1 = await orch1.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch1.start_job(job1)
    await orch1._tasks[job1]
    assert store1.get_migration_job(job1).status == "failed"
    assert "Zip archive corrupted" in store1.get_steps(job1)[1].message
    assert relay_calls == []

    # Conversely, ping failure raises _FastZipUnavailable -> falls back to relay_fn cleanly
    class FailPingHelper(FailExtractHelper):
        async def ping(self):
            raise RuntimeError("No ZipArchive")

    store2 = StateStore(db_path=tmp_path / "orch_ping_fallback.db")
    src_id2 = store2.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id2 = store2.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))
    orch2 = MigrationOrchestrator(
        store=store2,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_recording_relay,
        php_helper_factory=FailPingHelper,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
        ftp_client_factory=MockFtpClient,
    )
    job2 = await orch2.build_plan(src_id2, dst_id2, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch2.start_job(job2)
    await orch2._tasks[job2]
    assert store2.get_migration_job(job2).status == "ready_for_cutover"
    assert relay_calls == ["ran"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "direct_zip_corrupt, quota_free, unpack_write_fails",
    [(False, None, False), (True, None, False), (False, 10, False), (False, 1024, False), (False, None, True)],
    ids=["direct", "corrupt-pull", "files-too-large", "zip-too-large", "unpack-write-failure"],
)
async def test_orchestrator_sliced_zip_pull_and_expected_size(tmp_path, direct_zip_corrupt, quota_free, unpack_write_fails):
    MockMigrationAdapter.calls = []
    pull_slices: list[tuple[int, int, str]] = []
    extract_seen: list[tuple[int, int, str]] = []
    transfer_events: list[str] = []
    target_webroot: dict[str, str] = {}
    prepared_helpers = []
    relay_expected = quota_free == 1024 or unpack_write_fails

    class UapiTargetAdapter(MockMigrationAdapter):
        async def get_account_free_bytes(self, account_id):
            return quota_free

        async def create_temp_ftp(self, account_id, domain="", docroot=""):
            if self.auth.panel_type == "cpanel" and not relay_expected:
                raise AssertionError("create_temp_ftp should not be called on UAPI target")
            return await super().create_temp_ftp(account_id, domain=domain, docroot=docroot)

        async def write_webroot_file(self, account_id, rel_path, content, docroot=""):
            target_webroot[rel_path] = content

        async def read_webroot_file(self, account_id, rel_path, docroot=""):
            return target_webroot[rel_path]

        async def delete_webroot_file(self, account_id, rel_path, docroot=""):
            target_webroot.pop(rel_path, None)

    total_zip = 20 * 1024 * 1024

    class SlicedHelper(MockPhpHelper):
        def __init__(self, ftp_creds, domain, server_ip=""):
            super().__init__(ftp_creds, domain, server_ip=server_ip)
            self.token = "tok_slice"
            self.filename = "_hs_slice.php"

        def render_script(self):
            return "<?php // slice helper"

        def mark_deployed(self):
            pass

        async def ping(self):
            return {"ok": True, "has_zip": True}

        async def prepare_destination(self):
            prepared_helpers.append(self)
            return {"free_bytes": 100 * 1024 * 1024, "removed_archives": 0}

        async def create_zip(self):
            return {
                "files": 1,
                "bytes": 100,
                "zip_size": total_zip,
                "zip_sha256": "slicessha256",
                "zip_name": "_hs_b.zip",
                "manifest": {"wp-config.php": {"size": 100}},
                "configs": {
                    "wp-config.php": "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
                },
            }

        def get_download_targets(self):
            return [(f"https://{self.domain}/{self.filename}?action=zip_download", self.token, "")]

        async def pull_zip(self, src_url, src_token, zip_name, host_header="", *, offset=0, expected_len=0):
            pull_slices.append((offset, expected_len, src_url))
            return {"ok": True, "written": expected_len, "bytes": offset + expected_len}

        async def verify_zip(self, zip_name, *, expected_sha256, expected_size):
            assert (expected_sha256, expected_size) == ("slicessha256", total_zip)
            transfer_events.append("verify direct")
            if direct_zip_corrupt:
                raise RuntimeError("Zip archive SHA-256 mismatch")

        async def download_zip(self, local_path, *, progress_cb, stop_event, expected_sha256, expected_size):
            assert (expected_sha256, expected_size) == ("slicessha256", total_zip)
            transfer_events.append("download relay")
            local_path.write_bytes(b"verified archive")

        async def upload_zip_chunked(self, zip_name, local_path, *, progress_cb, stop_event):
            assert local_path.read_bytes() == b"verified archive"
            transfer_events.append("upload relay")

        async def extract_zip(self, zip_name, *, start=0, limit=0, expected_sha256="", expected_size=0):
            transfer_events.append("extract")
            extract_seen.append((start, expected_size, expected_sha256))
            if unpack_write_fails:
                raise TargetZipWriteError("Incomplete write while unpacking: wp-config.php")
            target_webroot["wp-config.php"] = "define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
            return {
                "files": 1,
                "extracted": 1,
                "next_index": 1,
                "total": 1,
                "done": True,
                "manifest": {"wp-config.php": {"size": 100}},
                "errors": [],
            }

    def relay(src_ftp, dst_ftp, progress_cb, stop_event):
        assert relay_expected
        assert len(prepared_helpers) == 1 and prepared_helpers[0].cleaned
        transfer_events.append("file relay")
        result = _fake_relay_with_wp(src_ftp, dst_ftp, progress_cb, stop_event)
        target_webroot.update(result["configs"])
        return result

    store = StateStore(db_path=tmp_path / "orch_sliced.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=lambda auth: UapiTargetAdapter(auth) if auth.panel_type == "cpanel" else MockMigrationAdapter(auth),
        php_helper_factory=SlicedHelper,
        relay_fn=relay,
        imap_sync_fn=_fake_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )
    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    orch.start_job(job_id)
    await orch._tasks[job_id]

    if quota_free == 10:
        assert store.get_migration_job(job_id).status == "failed"
        step = next(s for s in store.get_steps(job_id) if s.step_name == "transfer_files")
        assert "Insufficient target disk space" in step.message
        assert "need 100 bytes for the staged files, have 10 bytes available" in step.message
        assert not pull_slices and not transfer_events and not extract_seen
        assert not target_webroot
        return

    assert store.get_migration_job(job_id).status == "ready_for_cutover"
    messages = [log["message"] for log in store.get_logs(job_id)]
    if relay_expected:
        assert any("Switching to file-by-file FTP relay" in msg for msg in messages)
    if quota_free == 1024:
        assert not pull_slices and not extract_seen
        assert transfer_events == ["file relay"]
        return

    assert [(o, ln) for o, ln, _ in pull_slices] == [
        (0, 16 * 1024 * 1024),
        (16 * 1024 * 1024, 4 * 1024 * 1024),
    ]
    assert "offset=0&length=16777216" in pull_slices[0][2]
    assert extract_seen == [(0, total_zip, "slicessha256")]
    if unpack_write_fails:
        assert transfer_events == ["verify direct", "extract", "file relay"]
    elif direct_zip_corrupt:
        assert transfer_events == ["verify direct", "download relay", "upload relay", "extract"]
        assert any("zip verification failed: Zip archive SHA-256 mismatch" in msg for msg in messages)
        assert not any("Direct server-to-server zip transfer completed" in msg for msg in messages)
    else:
        assert transfer_events == ["verify direct", "extract"]
        assert any("Direct server-to-server zip transfer completed" in msg for msg in messages)


@pytest.mark.asyncio
async def test_extract_loop_recovers_from_503_and_repeated_403(tmp_path, monkeypatch):
    async def _noop_pause(_stop_ev, _seconds):
        return None

    monkeypatch.setattr("hostingsync.core.orchestrator._pause", _noop_pause)

    store = StateStore(db_path=tmp_path / "orch_503_403.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(store=store, adapter_factory=MockMigrationAdapter)
    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")

    class SrcHelper:
        async def download_zip(self, dest, progress_cb=None, stop_event=None, *, expected_size=0, expected_sha256=""):
            dest.write_bytes(b"zip!")
            return 4

    class DstHelper:
        def __init__(self):
            self.call_num = 0
            self.first_limit = None

        async def upload_zip_chunked(self, zip_name, local_path, progress_cb=None, stop_event=None):
            return 4

        async def extract_zip(self, zip_name, *, start=0, limit=0, expected_sha256="", expected_size=0, batch=None):
            self.call_num += 1
            if self.call_num == 1:
                self.first_limit = limit
                err = PhpHelperRetryableError("HTTP 503")
                err.status_code = 503
                raise err
            if self.call_num == 2:
                assert limit == self.first_limit
                return {"files": 10, "extracted": 10, "next_index": 10, "total": 30, "done": False, "manifest": {}}
            if self.call_num == 3:
                raise PhpHelperWebServerForbidden("HTTP 403")
            if self.call_num == 4:
                return {"files": 10, "extracted": 10, "next_index": 20, "total": 30, "done": False, "manifest": {}}
            if self.call_num == 5:
                raise PhpHelperWebServerForbidden("HTTP 403")
            return {
                "files": 1,
                "extracted": 10,
                "next_index": 30,
                "total": 30,
                "done": True,
                "manifest": {"a": {"size": 1}},
            }

    manifest = await orch._transfer_zip_archive(
        job_id,
        SrcHelper(),
        DstHelper(),
        None,
        "",
        "",
        {"src": None, "dst": None},
        {"files": 30, "zip_size": 4, "zip_sha256": "ab"},
        threading.Event(),
        [],
        stage_batch=0,
    )
    assert manifest == {"a": {"size": 1}}


@pytest.mark.asyncio
@pytest.mark.parametrize("case, expected_status", [
    ("verified_zero_new", "OK"),
    ("no_source_password", "Not verified"),
    ("explicit_skip", "Not verified"),
    ("one_skipped", "Partial"),
    ("folder_error", "Partial"),
    ("message_failure", "Partial"),
    ("verification_failed", "Partial"),
])
async def test_run_delta_sync_mail_only_skips_files_and_databases(tmp_path, case, expected_status):
    MockMigrationAdapter.calls = []
    store = StateStore(db_path=tmp_path / "orch_mail_only.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    def _forbidden_relay(*_args, **_kwargs):
        raise AssertionError("files should not be re-transferred during email-only delta sync")

    class StrictDbHelper(MockPhpHelper):
        async def dump_db(self, db, user, password, host="localhost"):
            raise AssertionError("databases should not be re-dumped during email-only delta sync")

        async def import_db(self, db, user, password, gz_sql, host="localhost"):
            raise AssertionError("databases should not be re-imported during email-only delta sync")

    def _sync(acct, progress_cb, stop_ev):
        _fake_imap_sync(acct, progress_cb, stop_ev)
        result = {"copied": 0, "skipped": 3, "failed": 0}
        if case == "folder_error":
            result["folder_errors"] = {"Archive": "Cannot select source folder"}
        if case == "message_failure":
            result["failed"] = 1
        return result

    def _verify(src, dst, creds):
        assert case not in ("no_source_password", "explicit_skip")
        if case == "verification_failed":
            return {"ok": False, "mailboxes": {"info@arp.pk": {"ok": False}}}
        return _fake_imap_verify(src, dst, creds)

    class MailAdapter(MockMigrationAdapter):
        async def describe_account(self, account_id):
            detail = await super().describe_account(account_id)
            if case == "one_skipped":
                detail.mailboxes.append(MailboxInfo(email="later@arp.pk"))
            return detail

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MailAdapter,
        relay_fn=_forbidden_relay,
        php_helper_factory=StrictDbHelper,
        imap_sync_fn=_sync,
        imap_verify_fn=_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    credentials = {"mailboxes": {"info@arp.pk": {"src_password": "test-password"}}}
    if case == "no_source_password":
        credentials = {"mailboxes": {}}
    if case == "explicit_skip":
        credentials["skip_mailboxes"] = ["info@arp.pk"]
    store.save_migration_credentials(job_id, credentials)
    for step_name in (
        "create_account",
        "provision_databases",
        "transfer_databases",
        "create_mailboxes",
        "sync_mail",
        "verify",
    ):
        store.update_step(job_id, step_name, status="done", progress_pct=100)
    store.update_step(
        job_id,
        "transfer_files",
        status="done",
        progress_pct=100,
        details={"src_manifest": {"wp-config.php": {"size": 10}}},
    )
    store.update_step(job_id, "dns_cutover", status="waiting_input", progress_pct=100)
    store.update_migration_job_status(job_id, "ready_for_cutover")

    orch.run_delta_sync(job_id, mail_only=True)
    await orch._tasks[job_id]

    job = store.get_migration_job(job_id)
    assert job.status == "ready_for_cutover"
    skipped = case in ("no_source_password", "explicit_skip")
    assert (("imap_sync", "info@arp.pk") in MockMigrationAdapter.calls) is not skipped
    assert job.report.mail_status == expected_status
    assert job.report.mail_ok == (expected_status == "OK")
    assert job.report.summary.endswith(f"Mail: {expected_status}")
    assert job.report.skipped_mailboxes == (
        ["info@arp.pk"] if skipped else ["later@arp.pk"] if case == "one_skipped" else []
    )
    steps = {s.step_name: s for s in store.get_steps(job_id)}
    assert steps["transfer_files"].status == "done"
    assert steps["transfer_databases"].status == "done"
    assert steps["sync_mail"].status == "done"
    assert steps["verify"].status == "done"


@pytest.mark.asyncio
async def test_sync_mail_reports_copied_and_skipped_message_counts(tmp_path):
    MockMigrationAdapter.calls = []
    store = StateStore(db_path=tmp_path / "orch_mail_counts.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    def _counting_imap_sync(acct_dict, progress_cb, stop_ev):
        return {"copied": 3, "skipped": 10, "failed": 0, "folders": 2, "error": ""}

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_fake_relay,
        php_helper_factory=MockPhpHelper,
        imap_sync_fn=_counting_imap_sync,
        imap_verify_fn=_fake_imap_verify,
    )

    job_id = await orch.build_plan(src_id, dst_id, "arp.pk", "arp", "arp.pk", "Basic", "auto_generate")
    store.save_migration_credentials(
        job_id,
        {"mailboxes": {"info@arp.pk": {"src_password": "MailPw!", "dst_password": "MailPw!"}}},
    )
    for step_name in ("create_account", "transfer_files", "provision_databases", "transfer_databases", "create_mailboxes"):
        store.update_step(job_id, step_name, status="done", progress_pct=100)
    orch.start_job(job_id)
    await orch._tasks[job_id]

    sync_step = next(s for s in store.get_steps(job_id) if s.step_name == "sync_mail")
    assert "3 new message(s) copied, 10 already up to date" in sync_step.message
    assert sync_step.details["copied"] == 3
    assert sync_step.details["skipped"] == 10
    assert sync_step.details["failed"] == 0
    assert sync_step.details["mailboxes"]["info@arp.pk"]["copied"] == 3
    logs = [ln["message"] for ln in store.get_logs(job_id)]
    assert any("info@arp.pk: 3 new message(s) copied, 10 already up to date" in msg for msg in logs)
