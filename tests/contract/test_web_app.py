import re
from fastapi.testclient import TestClient

from hostingsync.core.models import (
    AccountDetail,
    AccountSummary,
    Capabilities,
    DatabaseInfo,
    DomainInfo,
    MailboxInfo,
    ServerAuth,
)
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

    async def describe_account(self, identifier: str) -> AccountDetail:
        return AccountDetail(
            summary=AccountSummary(username=identifier, primary_domain="webcare.pk", ip="192.0.2.10"),
            domains=[DomainInfo(name="webcare.pk", role="primary", docroot="/var/www/vhosts/webcare.pk/httpdocs")],
            databases=[DatabaseInfo(name="wc_db")],
            mailboxes=[MailboxInfo(email="rehan@webcare.pk")],
        )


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
