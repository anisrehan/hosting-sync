import httpx
import pytest

from hostingsync.core.models import ServerAuth
from hostingsync.panels.cpanel import CPanelAdapter


def _make_cpanel_transport(*, fail_uapi_mail: bool = False):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/":
            return httpx.Response(200, json={"status": 1, "security_token": "/cpsess99887766"})

        if path.endswith("/json-api/version"):
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"version": "11.120.0.12"}})

        if path.endswith("/json-api/myprivs"):
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"privs": [{"all": 1}]}})

        if path.endswith("/json-api/listaccts"):
            return httpx.Response(
                200,
                json={
                    "metadata": {"result": 1},
                    "data": {
                        "acct": [
                            {
                                "user": "webcare",
                                "domain": "webcare.pk",
                                "email": "rehan@webcare.pk",
                                "plan": "unlimited",
                                "ip": "192.0.2.10",
                                "diskused": "256M",
                                "suspended": 0,
                            }
                        ]
                    },
                },
            )

        if path.endswith("/json-api/accountsummary"):
            return httpx.Response(
                200,
                json={
                    "metadata": {"result": 1},
                    "data": {
                        "acct": [
                            {
                                "user": "webcare",
                                "domain": "webcare.pk",
                                "email": "rehan@webcare.pk",
                                "plan": "unlimited",
                                "ip": "192.0.2.10",
                                "diskused": "256M",
                                "suspended": 0,
                            }
                        ]
                    },
                },
            )

        if path.endswith("/json-api/dumpzone"):
            return httpx.Response(
                200,
                json={
                    "metadata": {"result": 1},
                    "data": {
                        "zone": [
                            {
                                "record": [
                                    {"name": "webcare.pk.", "type": "A", "ttl": 3600, "address": "192.0.2.10"},
                                    {"name": "webcare.pk.", "type": "MX", "ttl": 3600, "preference": 10, "exchange": "mail.webcare.pk."},
                                ]
                            }
                        ]
                    },
                },
            )

        if path.endswith("/json-api/cpanel"):
            mod = request.url.params.get("cpanel_jsonapi_module")
            func = request.url.params.get("cpanel_jsonapi_func")
            if mod == "LangPHP" and func == "php_get_vhost_versions":
                return httpx.Response(200, json={"result": {"status": 1, "data": [{"vhost": "webcare.pk", "version": "ea-php82"}]}})
            if mod == "DomainInfo" and func == "domains_data":
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "status": 1,
                            "data": {
                                "main_domain": {"domain": "webcare.pk", "documentroot": "/home/webcare/public_html"},
                                "sub_domains": [{"domain": "app.webcare.pk", "documentroot": "/home/webcare/app"}],
                            },
                        }
                    },
                )
            if mod == "Mysql" and func == "list_databases":
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "status": 1,
                            "data": [{"database": "webcare_wp", "disk_usage": 4096, "users": ["webcare_u1"]}],
                        }
                    },
                )
            if mod == "Mysql" and func == "get_privileges_on_database":
                return httpx.Response(200, json={"result": {"status": 1, "data": ["SELECT", "INSERT", "UPDATE"]}})
            if mod == "Email" and func == "list_pops_with_disk":
                if fail_uapi_mail:
                    return httpx.Response(200, json={"result": {"status": 0, "errors": ["Permission denied"]}})
                return httpx.Response(
                    200,
                    json={"result": {"status": 1, "data": [{"email": "rehan@webcare.pk", "_diskquota": 500, "_diskused": 10240}]}},
                )
            if mod == "Email" and func == "list_forwarders":
                return httpx.Response(
                    200,
                    json={"result": {"status": 1, "data": [{"dest": "info@webcare.pk", "forward": "rehan@webcare.pk"}]}},
                )

        return httpx.Response(404, json={"error": f"Unhandled {path}"})

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_cpanel_login_probe_and_inspect():
    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="root",
        password="secret",
    )
    adapter = CPanelAdapter(auth, transport=_make_cpanel_transport())
    caps = await adapter.probe()
    assert caps.panel_reachable is True
    assert caps.tier == "api_only"
    assert caps.privilege_level == "root"
    assert caps.panel_version == "11.120.0.12"
    assert caps.can_list_accounts is True
    assert caps.can_create_accounts is True

    accts = await adapter.list_accounts()
    assert len(accts) == 1
    assert accts[0].username == "webcare"
    assert accts[0].disk_used_mb == 256.0

    detail = await adapter.describe_account("webcare")
    assert [d.name for d in detail.domains] == ["webcare.pk", "app.webcare.pk"]
    assert detail.domains[0].php_version == "ea-php82"
    assert detail.databases[0].name == "webcare_wp"
    assert detail.databases[0].users[0].privileges == ["SELECT", "INSERT", "UPDATE"]
    assert detail.mailboxes[0].email == "rehan@webcare.pk"
    assert detail.forwarders[0].source == "info@webcare.pk"
    assert len(detail.dns_records) == 2


@pytest.mark.asyncio
async def test_cpanel_token_and_partial_uapi_resilience():
    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="token",
        username="reseller1",
        api_token="TOK123",
    )
    adapter = CPanelAdapter(auth, transport=_make_cpanel_transport(fail_uapi_mail=True))
    caps = await adapter.probe()
    assert caps.panel_reachable is True
    assert "whm_token" in caps.auth_resolved_as

    detail = await adapter.describe_account("webcare")
    assert detail.summary.username == "webcare"
    assert any("Mailbox listing unavailable" in n for n in detail.notes)
