import re
from fastapi.testclient import TestClient

from hostingsync.core.models import (
    AccountDetail,
    AccountSummary,
    Capabilities,
    DatabaseInfo,
    DatabaseUser,
    DnsCutoverPlan,
    DomainInfo,
    FtpCredentials,
    MailboxInfo,
    ServerAuth,
    VerificationReport,
)
from hostingsync.core.orchestrator import MigrationOrchestrator
from hostingsync.web.app import create_app


class FakeAdapter:
    def __init__(self, auth: ServerAuth):
        self.auth = auth

    async def probe(self) -> Capabilities:
        return Capabilities(
            panel_reachable=True,
            panel_version="18.0.61",
            auth_resolved_as="plesk_basic (admin)",
            privilege_level="admin",
            can_list_accounts=True,
            can_create_accounts=True,
            tier="hybrid_ssh" if self.auth.ssh.enabled else "api_only",
        )

    async def list_accounts(self) -> list[AccountSummary]:
        return [
            AccountSummary(
                username="webcare",
                primary_domain="webcare.pk",
                plan="Default",
                ip="192.0.2.10",
                disk_used_mb=128.0,
            )
        ]

    async def list_plans(self) -> list[str]:
        return ["Default"]

    async def get_server_ip(self) -> str:
        return "192.0.2.10"

    async def describe_account(self, identifier: str) -> AccountDetail:
        return AccountDetail(
            summary=AccountSummary(username=identifier, primary_domain="webcare.pk", ip="192.0.2.10"),
            domains=[DomainInfo(name="webcare.pk", role="primary", docroot="/var/www/vhosts/webcare.pk/httpdocs")],
            databases=[DatabaseInfo(name="wc_db", users=[DatabaseUser(username="wc_u", privileges=["ALL"])])],
            mailboxes=[MailboxInfo(email="rehan@webcare.pk")],
        )

    async def create_account(self, username, domain, password, plan, email=""):
        return {"created": True, "existing": False}

    async def create_database(self, account_id, db_name):
        return db_name

    async def create_db_user(self, account_id, db_user, password):
        return db_user

    async def grant_db_user(self, account_id, db_name, db_user, privileges):
        pass

    async def create_mailbox(self, account_id, email_addr, password="", password_hash="", quota_mb=None):
        pass

    async def create_forwarder(self, account_id, source, destination):
        pass

    async def create_temp_ftp(self, account_id, domain="", docroot=""):
        return FtpCredentials(host=self.auth.host, username="u", password="p", temporary=True)

    async def delete_temp_ftp(self, account_id, ftp_user, domain=""):
        pass


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token missing from HTML"
    return m.group(1)


def test_web_app_full_phase1_flow(tmp_path):
    app = create_app(db_path=tmp_path / "web_test.db", adapter_factory=FakeAdapter)
    client = TestClient(app)

    # First run redirects to /setup
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/setup"

    # Complete setup
    r = client.post(
        "/setup",
        data={"username": "admin", "password": "SuperSecret123", "confirm_password": "SuperSecret123"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Migration Dashboard" in r.text

    # Logout and login back
    csrf = _extract_csrf(r.text)
    r = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
    assert "Sign In" in r.text

    r = client.post("/login", data={"username": "admin", "password": "SuperSecret123"}, follow_redirects=True)
    assert "Migration Dashboard" in r.text

    # Add server
    servers_html = client.get("/servers").text
    csrf = _extract_csrf(servers_html)
    r = client.post(
        "/servers",
        data={
            "csrf_token": csrf,
            "name": "Plesk Source",
            "panel_type": "plesk",
            "host": "s7.example.com",
            "port": "8443",
            "auth_method": "login",
            "username": "admin",
            "password": "my-panel-password",
        },
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Plesk Source" in r.text
    # Ensure secret is never echoed back in HTML
    assert "my-panel-password" not in r.text

    # Edit server with blank password preserves original secret
    csrf = _extract_csrf(r.text)
    r = client.post(
        "/servers/1/edit",
        data={
            "csrf_token": csrf,
            "name": "Plesk Source Updated",
            "panel_type": "plesk",
            "host": "s7.example.com",
            "port": "8443",
            "auth_method": "login",
            "username": "admin",
            "password": "",
            "ssh_enabled": "1",
        },
        follow_redirects=True,
    )
    assert "Plesk Source Updated" in r.text
    stored = app.state.store.get_server(1)
    assert stored.auth.password == "my-panel-password"

    # Probe server via API
    csrf = _extract_csrf(r.text)
    probe_resp = client.post("/api/servers/1/probe", headers={"X-CSRF-Token": csrf})
    assert probe_resp.status_code == 200
    assert probe_resp.json()["tier"] == "hybrid_ssh"

    # Browse accounts and inspect account detail
    accts_resp = client.get("/servers/1/accounts")
    assert accts_resp.status_code == 200
    assert "webcare.pk" in accts_resp.text

    detail_resp = client.get("/servers/1/accounts/webcare")
    assert detail_resp.status_code == 200
    assert "wc_db" in detail_resp.text
    assert "rehan@webcare.pk" in detail_resp.text

    # Settings toggle
    settings_html = client.get("/settings").text
    csrf = _extract_csrf(settings_html)
    r = client.post(
        "/settings",
        data={"csrf_token": csrf, "password_fallback_policy": "auto_generate"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert app.state.store.get_password_fallback_policy() == "auto_generate"

    # Delete server
    csrf = _extract_csrf(client.get("/servers").text)
    r = client.post("/servers/1/delete", data={"csrf_token": csrf}, follow_redirects=True)
    assert "Plesk Source Updated" not in r.text


def test_web_app_migration_plan_and_runner(tmp_path, monkeypatch):
    from hostingsync.core.state import StateStore

    db_path = tmp_path / "mig_web.db"
    store = StateStore(db_path=db_path)

    class FakePhp:
        def __init__(self, ftp_creds, domain, server_ip=""):
            pass
        def deploy(self):
            pass
        async def dump_db(self, db, user, password, host="localhost"):
            return b"SQL"
        async def import_db(self, db, user, password, gz_sql, host="localhost"):
            return {"ok": True}
        async def verify_db(self, db, user, password, host="localhost"):
            return {"t1": {"rows": 1, "checksum": "1"}}
        async def cleanup(self):
            pass

    orch = MigrationOrchestrator(
        store=store,
        adapter_factory=FakeAdapter,
        relay_fn=lambda s, d, p=None, e=None: {
            "manifest": {"index.php": {"size": 10, "sha256": "111"}},
            "configs": {"wp-config.php": "define('DB_NAME','wc_db');define('DB_USER','wc_u');define('DB_PASSWORD','pw');"},
            "files_copied": 1,
            "bytes_copied": 10,
        },
        php_helper_factory=FakePhp,
        imap_sync_fn=lambda a, p, e: None,
        imap_verify_fn=lambda sh, dh, mbs: {"ok": True, "mailboxes": {}},
    )
    app = create_app(db_path=db_path, adapter_factory=FakeAdapter, orchestrator=orch)
    client = TestClient(app)

    client.post(
        "/setup",
        data={"username": "admin", "password": "SuperSecret123", "confirm_password": "SuperSecret123"},
    )
    csrf = _extract_csrf(client.get("/servers").text)
    client.post(
        "/servers",
        data={"csrf_token": csrf, "name": "Src Plesk", "panel_type": "plesk", "host": "s7.example.com", "port": "8443", "username": "webcare", "password": "p"},
    )
    client.post(
        "/servers",
        data={"csrf_token": csrf, "name": "Dst cPanel", "panel_type": "cpanel", "host": "s75.example.com", "port": "2087", "username": "webcare", "password": "p"},
    )

    accounts = client.get("/api/servers/1/accounts-json").json()
    assert accounts[0]["suspended"] is False
    assert accounts[0]["disk_used_mb"] == 128
    assert accounts[0]["plan"] == "Default"
    assert client.get("/api/servers/2/plans-json").json() == ["Default"]
    assert client.get("/api/servers/2/plans-json?details=true").json() == [
        {"name": "Default", "disk_quota_mb": None, "unlimited": False}
    ]

    r = client.post(
        "/migrations/new",
        data={
            "csrf_token": csrf,
            "source_server_id": "1",
            "source_account": "webcare.pk",
            "target_server_id": "2",
            "target_username": "webcare",
            "target_domain": "webcare.pk",
            "target_plan": "Default",
            "password_policy": "auto_generate",
        },
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Dry-Run Plan #1" in r.text
    assert "webcare_wc_db" in r.text

    # Confirm & start migration
    csrf2 = _extract_csrf(r.text)
    run_resp = client.post("/migrations/1/start", data={"csrf_token": csrf2}, follow_redirects=True)
    assert run_resp.status_code == 200
    assert "Migration #1" in run_resp.text

    rep = client.get("/api/migrations/1/report.json")
    assert rep.status_code == 200
    assert rep.json()["job_id"] == 1

    store.update_step(1, "transfer_files", status="failed")
    store.update_migration_job_status(1, "failed")
    run_html = client.get("/migrations/1").text
    assert "Retry via FTPS" in run_html
    started = []
    monkeypatch.setattr(orch, "start_job", started.append)
    retry = client.post(
        "/migrations/1/retry/transfer_files",
        data={"csrf_token": _extract_csrf(run_html), "use_ftps": "true"},
        follow_redirects=False,
    )
    assert retry.status_code == 303
    step = next(step for step in store.get_steps(1) if step.step_name == "transfer_files")
    assert step.status == "pending"
    assert step.details["use_ftps"] is True
    assert started == [1]

    skipped_run = client.post(
        "/migrations/1/skip/transfer_files",
        data={"csrf_token": _extract_csrf(run_html)},
        follow_redirects=True,
    )
    assert skipped_run.status_code == 200
    skipped_card = skipped_run.text.split('id="step-transfer_files"', 1)[1].split('class="step-card"', 1)[0]
    assert 'data-status="skipped"' in skipped_card
    assert 'action="/migrations/1/retry/transfer_files"' in skipped_card
    assert "Retry via FTPS" not in skipped_card
    assert started == [1]

    retry = client.post(
        "/migrations/1/retry/transfer_files",
        data={"csrf_token": _extract_csrf(skipped_run.text)},
        follow_redirects=False,
    )
    assert retry.status_code == 303
    step = next(step for step in store.get_steps(1) if step.step_name == "transfer_files")
    assert step.status == "pending"
    assert step.details["use_ftps"] is False
    assert started == [1, 1]

    store.update_step(1, "transfer_files", status="failed")
    store.get_file_checkpoint(1, create=True)
    store.save_file_batch(1, 0, {"sha256": "test-receipt"})
    run_html = client.get("/migrations/1").text
    assert "Retry will resume from the verified ZIP batches." in run_html
    assert "Retry via FTPS" not in run_html

    store.update_step(1, "transfer_files", status="done", details={
        "initial_manifest": {"index.php": {"size": 10}},
        "src_manifest": {"index.php": {"size": 12}},
    })
    manifest = client.get("/api/migrations/1/file-manifest.json")
    assert manifest.json() == {
        "initial": {"index.php": {"size": 10}},
        "latest_successful": {"index.php": {"size": 12}},
    }

    store.save_migration_credentials(1, {"waiting_for": {"type": "db", "items": ["wc_u"]}})
    store.update_migration_job_status(1, "waiting_input")
    run_html = client.get("/migrations/1").text
    assert "Skip wc_db" in run_html
    assert "Continue with available passwords" in run_html
    result = client.post("/migrations/1/credentials", data={
        "csrf_token": _extract_csrf(run_html), "skip_db": "wc_db", "resume": "1",
    }, follow_redirects=False)
    assert result.status_code == 303
    assert store.get_migration_job(1).credentials_map["skip_databases"] == ["wc_db"]

    creds = store.get_migration_job(1).credentials_map
    creds["waiting_for"] = {"type": "mailbox", "items": ["rehan@webcare.pk"]}
    store.save_migration_credentials(1, creds)
    run_html = client.get("/migrations/1").text
    assert "Skip rehan@webcare.pk" in run_html
    result = client.post("/migrations/1/credentials", data={
        "csrf_token": _extract_csrf(run_html), "continue_available": "1", "resume": "1",
    }, follow_redirects=False)
    assert result.status_code == 303
    assert store.get_migration_job(1).credentials_map["skip_mailboxes"] == ["rehan@webcare.pk"]

    store.save_migration_dns_cutover(
        1,
        DnsCutoverPlan(domain="webcare.pk", source_ip="1.2.3.4", target_ip="5.6.7.8", records_to_update=[]),
    )
    for step_name in ("transfer_files", "transfer_databases", "sync_mail", "verify"):
        store.update_step(1, step_name, status="done", progress_pct=100)
    store.update_migration_job_status(1, "ready_for_cutover")
    run_html = client.get("/migrations/1").text
    assert "Sync Emails Only" in run_html


    store.save_migration_report(
        1, VerificationReport(
            mail_status="Not verified",
            skipped_mailboxes=["mail@example.test"],
            summary="Files: OK | DBs: OK | Mail: Not verified",
        ),
    )
    run_html = client.get("/migrations/1").text
    assert "<strong>Mail:</strong> Not verified" in run_html
    assert "Skipped mailboxes mail@example.test" in run_html
    report_json = client.get("/api/migrations/1/report.json").json()
    assert report_json["report"]["mail_status"] == "Not verified"
    assert report_json["report"]["mail_ok"] is False

    started_before = len(started)
    mail_only_resp = client.post(
        "/migrations/1/delta-sync",
        data={"csrf_token": _extract_csrf(run_html), "mail_only": "true"},
        follow_redirects=False,
    )
    assert mail_only_resp.status_code == 303
    steps_after = {s.step_name: s for s in store.get_steps(1)}
    assert steps_after["transfer_files"].status == "done"
    assert steps_after["transfer_databases"].status == "done"
    assert steps_after["sync_mail"].status == "pending"
    assert steps_after["verify"].status == "pending"
    assert started[started_before:] == [1]
