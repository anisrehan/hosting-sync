import httpx
import pytest

from hostingsync.core.models import ServerAuth
from hostingsync.panels.plesk import PleskAdapter


def _make_plesk_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v2/server":
            return httpx.Response(200, json={"panel_version": "18.0.61", "platform": "Unix"})

        if path == "/api/v2/cli/commands":
            return httpx.Response(200, json=["subscription", "mail", "dns", "ftpsubaccount"])

        if path == "/api/v2/domains":
            if request.url.params.get("name") == "webcare.pk":
                return httpx.Response(
                    200,
                    json=[{"id": 12, "name": "webcare.pk", "ip_addresses": ["198.51.100.5"], "www_root": "/var/www/vhosts/webcare.pk/httpdocs"}],
                )
            return httpx.Response(
                200,
                json=[
                    {"id": 12, "name": "webcare.pk", "ip_addresses": ["198.51.100.5"], "status": "0"},
                    {"id": 13, "name": "sub.webcare.pk", "parent_domain_id": 12, "www_root": "/var/www/vhosts/webcare.pk/sub"},
                ],
            )

        if path == "/api/v2/databases":
            return httpx.Response(200, json=[{"id": 5, "name": "webcare_db", "type": "mysql"}])

        if path == "/api/v2/dbusers":
            return httpx.Response(200, json=[{"id": 9, "login": "wc_user", "database_id": 5}])

        if path == "/api/v2/cli/subscription/call":
            return httpx.Response(
                200,
                json={"code": 0, "stdout": "Owner: rehan\nPHP version: 8.2.15\nWWW-Root: /var/www/vhosts/webcare.pk/httpdocs\n"},
            )

        if path == "/api/v2/cli/mail/call":
            return httpx.Response(
                200,
                json={"code": 0, "stdout": "rehan@webcare.pk\nadmin@webcare.pk\n"},
            )

        if path == "/api/v2/cli/dns/call":
            return httpx.Response(
                200,
                json={"code": 0, "stdout": "webcare.pk. A 198.51.100.5\nwebcare.pk. MX 10 mail.webcare.pk.\n"},
            )

        return httpx.Response(404, json={"error": f"Unhandled {path}"})

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_plesk_basic_and_token_probe_and_inspect():
    auth_login = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="admin",
        password="plesk-password",
    )
    adapter = PleskAdapter(auth_login, transport=_make_plesk_transport())
    caps = await adapter.probe()
    assert caps.panel_reachable is True
    assert caps.panel_version == "18.0.61"
    assert caps.can_create_accounts is True
    assert caps.can_manage_mailboxes is True
    assert caps.can_read_dns is True
    assert caps.tier == "api_only"

    accts = await adapter.list_accounts()
    assert len(accts) == 1
    assert accts[0].primary_domain == "webcare.pk"

    detail = await adapter.describe_account("webcare.pk")
    assert detail.summary.username == "rehan"
    assert [d.name for d in detail.domains] == ["webcare.pk", "sub.webcare.pk"]
    assert detail.domains[0].php_version == "8.2.15"
    assert detail.databases[0].name == "webcare_db"
    assert detail.databases[0].users[0].username == "wc_user"
    assert [m.email for m in detail.mailboxes] == ["rehan@webcare.pk", "admin@webcare.pk"]
    assert len(detail.dns_records) == 2

    # API key mode
    auth_token = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="token",
        api_token="plesk-key-xyz",
    )
    caps_tok = await PleskAdapter(auth_token, transport=_make_plesk_transport()).probe()
    assert caps_tok.auth_resolved_as == "plesk_api_key"
