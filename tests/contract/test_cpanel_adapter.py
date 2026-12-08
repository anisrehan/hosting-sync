import httpx
import pytest

from hostingsync.core.models import ServerAuth
from hostingsync.panels.cpanel import CPanelAdapter


def _make_cpanel_transport(*, fail_uapi_mail: bool = False, reseller_privileges: bool = False):
    calls: list[tuple] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/":
            return httpx.Response(200, json={"status": 1, "security_token": "/cpsess99887766"})

        if path.endswith("/json-api/version"):
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"version": "11.120.0.12"}})

        if path.endswith("/json-api/myprivs"):
            if reseller_privileges:
                return httpx.Response(
                    200,
                    json={"metadata": {"result": 1}, "data": {"privileges": [{"all": 0, "create-acct": 1, "edit-dns": 1}]}},
                )
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"privs": [{"all": 1}]}})

        if path.endswith("/json-api/listpkgs"):
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"pkg": [{"name": "Basic_500MB", "QUOTA": "500"}]}})

        if path.endswith("/json-api/get_shared_ip"):
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"ip": "192.0.2.10"}})

        if path.endswith("/json-api/createacct"):
            calls.append(("createacct", request.url.params.get("username"), request.url.params.get("domain")))
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {}})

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
            if request.url.params.get("user") == "newacct":
                return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"acct": []}})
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
                                "disklimit": "512M",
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
            if mod == "Mysql" and func in ("create_database", "create_user", "set_privileges_on_database"):
                calls.append((mod, func, dict(request.url.params)))
                return httpx.Response(200, json={"result": {"status": 1, "data": None}})
            if mod == "Email" and func in ("add_pop", "add_forwarder"):
                calls.append((mod, func, dict(request.url.params)))
                return httpx.Response(200, json={"result": {"status": 1, "data": None}})
            if mod == "Ftp" and func in ("add_ftp", "delete_ftp"):
                calls.append((mod, func, dict(request.url.params)))
                return httpx.Response(200, json={"result": {"status": 1, "data": None}})

        return httpx.Response(404, json={"error": f"Unhandled {path}"})

    transport = httpx.MockTransport(handler)
    transport.calls = calls  # type: ignore[attr-defined]
    return transport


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
    assert await adapter.get_account_free_bytes("webcare") == 256 * 1024 * 1024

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


@pytest.mark.asyncio
async def test_cpanel_reseller_privileges_and_write_methods():
    transport = _make_cpanel_transport(reseller_privileges=True)
    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="webcare",
        password="secret",
    )
    adapter = CPanelAdapter(auth, transport=transport)
    caps = await adapter.probe()
    assert caps.privilege_level == "reseller"
    assert caps.can_create_accounts is True
    assert caps.can_read_dns is True

    assert await adapter.list_plans() == ["Basic_500MB"]
    assert (await adapter.list_plan_details())[0].disk_quota_mb == 500
    assert await adapter.get_server_ip() == "192.0.2.10"

    res = await adapter.create_account("newacct", "newacct.pk", "Pw123!", "Basic_500MB")
    assert res["created"] is True

    db = await adapter.create_database("newacct", "wp_db")
    assert db == "newacct_wp_db"
    u = await adapter.create_db_user("newacct", "wp_u", "DbPw123!")
    assert u == "newacct_wp_u"
    await adapter.grant_db_user("newacct", db, u, ["ALL"])
    await adapter.create_mailbox("newacct", "info@newacct.pk", password="MailPw!", quota_mb=500)
    await adapter.create_forwarder("newacct", "sales@newacct.pk", "info@newacct.pk")
    ftp = await adapter.create_temp_ftp("newacct", domain="newacct.pk", docroot="/home/newacct/public_html")
    assert ftp.temporary is True
    assert ftp.username.endswith("@newacct.pk")
    assert ftp.root_path == "."
    ftp_calls = [c for c in transport.calls if c[:2] == ("Ftp", "add_ftp")]
    assert ftp_calls[-1][2]["homedir"] == "public_html"
    await adapter.delete_temp_ftp("newacct", ftp.username)


@pytest.mark.asyncio
async def test_cpanel_create_account_recovers_after_read_timeout(monkeypatch):
    async def _fast_sleep(_sec):
        return None

    monkeypatch.setattr("hostingsync.panels.cpanel.asyncio.sleep", _fast_sleep)
    created_flag = {"done": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/":
            return httpx.Response(200, json={"status": 1, "security_token": "/cpsess99887766"})
        if path.endswith("/json-api/accountsummary"):
            if created_flag["done"]:
                return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"acct": [{"user": "newacct"}]}})
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"acct": []}})
        if path.endswith("/json-api/createacct"):
            created_flag["done"] = True
            raise httpx.ReadTimeout("", request=request)
        return httpx.Response(404)

    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="webcare",
        password="secret",
    )
    adapter = CPanelAdapter(auth, transport=httpx.MockTransport(handler))
    res = await adapter.create_account("newacct", "newacct.pk", "Pw123!", "Basic_500MB")
    assert res == {
        "created": True,
        "existing": False,
        "username": "newacct",
        "verified_after_timeout": True,
    }


@pytest.mark.asyncio
async def test_cpanel_uapi_fileman_webroot_ops():
    from urllib.parse import parse_qs

    recorded: list[tuple[str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/":
            return httpx.Response(200, json={"status": 1, "security_token": "/cpsess99887766"})
        if path.endswith("/json-api/cpanel"):
            assert request.method == "POST"
            form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8"), keep_blank_values=True).items()}
            mod = form.get("cpanel_jsonapi_module")
            func = form.get("cpanel_jsonapi_func")
            recorded.append((f"{mod}::{func}", form))
            if mod == "Fileman" and func == "get_file_content":
                return httpx.Response(200, json={"result": {"status": 1, "data": {"content": "<?php // wp"}}})
            return httpx.Response(200, json={"result": {"status": 1, "data": {}}})
        return httpx.Response(404)

    auth = ServerAuth(
        panel_type="cpanel",
        host="s75b.example.com",
        port=2087,
        auth_method="login",
        username="webcare",
        password="secret",
    )
    adapter = CPanelAdapter(auth, transport=httpx.MockTransport(handler))
    await adapter.write_webroot_file("newacct", "app/etc/env.php", "<?php return [];", docroot="/home/newacct/public_html")
    content = await adapter.read_webroot_file("newacct", "wp-config.php")
    await adapter.delete_webroot_file("newacct", "_hs_tmp.php")

    assert content == "<?php // wp"
    assert recorded[0][0] == "Fileman::save_file_content"
    assert recorded[0][1]["dir"] == "public_html/app/etc"
    assert recorded[0][1]["file"] == "env.php"
    assert recorded[1][0] == "Fileman::get_file_content"
    assert recorded[1][1]["dir"] == "public_html"
    assert recorded[1][1]["file"] == "wp-config.php"
    assert recorded[2][0] == "Fileman::trash"
    assert recorded[2][1]["path"] == "public_html/_hs_tmp.php"
