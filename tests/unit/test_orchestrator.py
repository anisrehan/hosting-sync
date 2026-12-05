import asyncio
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
async def test_orchestrator_auto_generate_end_to_end(tmp_path):
    MockMigrationAdapter.calls = []
    MockFtpClient.files = {
        "wp-config.php": b"define('DB_NAME', 'wp_arp');\ndefine('DB_USER', 'wp_u1');\ndefine('DB_PASSWORD', 'RecoveredPw!');"
    }
    store = StateStore(db_path=tmp_path / "orch1.db")
    src_id = store.create_server("Plesk", ServerAuth(panel_type="plesk", host="s7.example.com", port=8443, username="webcare", password="pw"))
    dst_id = store.create_server("cPanel", ServerAuth(panel_type="cpanel", host="s75.example.com", port=2087, username="webcare", password="pw"))

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=MockMigrationAdapter,
        relay_fn=_fake_relay_with_wp,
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
