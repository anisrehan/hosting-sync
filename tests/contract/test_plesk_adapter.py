from xml.etree import ElementTree as ET

import httpx
import pytest

from hostingsync.core.models import ServerAuth
from hostingsync.panels.plesk import PleskAdapter


def _make_plesk_transport(role: str = "admin", with_xml: bool = False):
    """Simulate Plesk REST API v2 (and optional XML API) responses."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path

        if role == "blocked":
            return httpx.Response(403, json={"code": 0, "message": "Remote API is disabled"})

        if path == "/enterprise/control/agent.php":
            if not with_xml:
                return httpx.Response(404, text="Not enabled in mock")
            body = request.content.decode("utf-8", errors="replace")
            if "<webspace><add>" in body or "<customer><add>" in body:
                return httpx.Response(200, text='<packet><webspace><add><result><status>ok</status><id>999</id></result></add></webspace></packet>')
            if "<webspace><get><filter><name>newsite.pk</name>" in body:
                return httpx.Response(200, text='<packet><webspace><get><result><status>error</status><errcode>1013</errcode></result></get></webspace></packet>')
            if "<webspace>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><webspace><get><result>'
                        '<status>ok</status><id>119</id>'
                        '<data><gen_info>'
                        '<name>arpackages.com.pk</name><status>0</status>'
                        '<real_size>10485760</real_size><owner-id>105</owner-id>'
                        '<dns_ip_address>116.202.213.58</dns_ip_address>'
                        '</gen_info>'
                        '<hosting><vrt_hst>'
                        '<property><name>www_root</name><value>/var/www/vhosts/arpackages.com.pk/httpdocs</value></property>'
                        '<property><name>php_handler_id</name><value>plesk-php83-fpm</value></property>'
                        '<property><name>ftp_login</name><value>site_login</value></property>'
                        '<property><name>ftp_quota</name><value>52428800</value></property>'
                        '<property><name>ftp_password</name><value>should_never_leak</value></property>'
                        '</vrt_hst></hosting><subscriptions><subscription><plan><plan-guid>plan-guid-1</plan-guid>'
                        '</plan></subscription></subscriptions></data>'
                        '</result></get></webspace></packet>'
                    ),
                )
            if "<customer>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><customer><get><result>'
                        '<status>ok</status><id>105</id>'
                        '<data><gen_info><login>arpackages4531</login><email>info@arpackages.com.pk</email></gen_info></data>'
                        '</result></get></customer></packet>'
                    ),
                )
            if "<site>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><site><get><result>'
                        '<status>ok</status><id>487</id>'
                        '<data><gen_info><name>shop.arpackages.com.pk</name></gen_info>'
                        '<hosting><vrt_hst>'
                        '<property><name>www_root</name><value>/var/www/vhosts/arpackages.com.pk/shop</value></property>'
                        '<property><name>php_handler_id</name><value>plesk-php82-fpm</value></property>'
                        '</vrt_hst></hosting></data>'
                        '</result></get></site></packet>'
                    ),
                )
            if "<get-db>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><database><get-db><result>'
                        '<status>ok</status><id>108</id><name>wp_vttod</name>'
                        '</result></get-db></database></packet>'
                    ),
                )
            if "<get-db-users>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><database><get-db-users><result>'
                        '<status>ok</status><id>201</id><login>wp_user_1</login>'
                        '</result></get-db-users></database></packet>'
                    ),
                )
            if "<mail>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><mail><get_info>'
                        '<result><status>ok</status><mailname><name>accounts</name>'
                        '<mailbox><enabled>true</enabled><quota>52428800</quota></mailbox>'
                        '<forwarding><enabled>true</enabled><address>owner@arpackages.com.pk</address></forwarding>'
                        '</mailname></result>'
                        '</get_info></mail></packet>'
                    ),
                )
            if "<service-plan>" in body:
                return httpx.Response(
                    200,
                    text=('<packet><service-plan><get><result><status>ok</status><name>Default Domain</name>'
                          '<guid>plan-guid-1</guid><limits><limit><name>disk_space</name><value>1073741824</value>'
                          '</limit></limits></result></get></service-plan></packet>'),
                )
            if "<ip>" in body:
                return httpx.Response(
                    200,
                    text='<packet><ip><get><result><status>ok</status><addresses><ip_info><ip_address>116.202.213.58</ip_address></ip_info></addresses></result></get></ip></packet>',
                )
            if "<add-db>" in body:
                return httpx.Response(200, text='<packet><database><add-db><result><status>ok</status><id>109</id></result></add-db></database></packet>')
            if "<add-db-user>" in body:
                return httpx.Response(200, text='<packet><database><add-db-user><result><status>ok</status><id>202</id></result></add-db-user></database></packet>')
            if "<mail><create>" in body or "<mail><update>" in body:
                return httpx.Response(200, text='<packet><mail><create><result><status>ok</status></result></mail></packet>')
            if "<ftp-user><add>" in body:
                add = ET.fromstring(body).find("./ftp-user/add")
                assert add is not None and [element.tag for element in add] == [
                    "name", "password", "home", "webspace-id",
                ]
                assert add.findtext("home") == ""
                return httpx.Response(200, text='<packet><ftp-user><add><result><status>ok</status></result></add></ftp-user></packet>')
            if "<ftp-user><del>" in body:
                return httpx.Response(200, text='<packet><ftp-user><add><result><status>ok</status></result></add></ftp-user></packet>')
            if "<dns>" in body:
                return httpx.Response(
                    200,
                    text=(
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<packet version="1.6.9.1"><dns><get_rec><result>'
                        '<status>ok</status><data>'
                        '<type>MX</type><host>arpackages.com.pk.</host><value>mail.arpackages.com.pk.</value><opt>10</opt>'
                        '</data></result></get_rec></dns></packet>'
                    ),
                )
            return httpx.Response(200, text='<packet><system><status>error</status></system></packet>')

        if path == "/api/v2/server":
            if role == "admin":
                return httpx.Response(200, json={"panel_version": "18.0.61", "platform": "Unix"})
            return httpx.Response(403, json={"code": 0, "message": "Permission denied"})

        if path == "/api/v2/clients":
            if role in ("admin", "reseller"):
                return httpx.Response(200, json=[{"id": 105, "login": "arpackages4531", "email": "info@arpackages.com.pk"}])
            return httpx.Response(403, json={"code": 0, "message": "Permission denied"})

        if path == "/api/v2/cli/commands":
            if role == "admin":
                return httpx.Response(200, json=["subscription", "mail", "dns", "ftpsubaccount"])
            return httpx.Response(403, json={"code": 0, "message": "CLI requires admin"})

        if path == "/api/v2/domains":
            if role == "reseller":
                return httpx.Response(200, json=[])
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
async def test_plesk_admin_probe_and_inspect():
    auth_login = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="admin",
        password="plesk-password",
    )
    adapter = PleskAdapter(auth_login, transport=_make_plesk_transport("admin"))
    caps = await adapter.probe()
    assert caps.panel_reachable is True
    assert caps.privilege_level == "admin"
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
    caps_tok = await PleskAdapter(auth_token, transport=_make_plesk_transport("admin")).probe()
    assert caps_tok.auth_resolved_as == "plesk_api_key"


@pytest.mark.asyncio
async def test_plesk_reseller_and_customer_levels():
    reseller_auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="reseller1",
        password="pw",
    )
    res_adapter = PleskAdapter(reseller_auth, transport=_make_plesk_transport("reseller"))
    res_caps = await res_adapter.probe()
    assert res_caps.panel_reachable is True
    assert res_caps.privilege_level == "reseller"
    assert res_caps.tier == "api_only"
    assert res_caps.can_list_accounts is True
    assert res_caps.can_create_accounts is True
    assert res_caps.can_manage_databases is True
    assert res_caps.can_manage_mailboxes is False

    user_auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="customer1",
        password="pw",
    )
    user_caps = await PleskAdapter(user_auth, transport=_make_plesk_transport("user")).probe()
    assert user_caps.panel_reachable is True
    assert user_caps.privilege_level == "user"
    assert user_caps.tier == "api_only"
    assert user_caps.can_list_accounts is True
    assert user_caps.can_create_accounts is False


@pytest.mark.asyncio
async def test_plesk_reseller_xml_api_list_and_describe():
    auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="webcare",
        password="pw",
    )
    adapter = PleskAdapter(auth, transport=_make_plesk_transport("reseller", with_xml=True))
    caps = await adapter.probe()
    assert caps.panel_reachable is True
    assert caps.privilege_level == "reseller"
    assert "xml_api" in caps.auth_resolved_as
    assert caps.can_list_accounts is True
    assert caps.can_manage_databases is True
    assert caps.can_manage_mailboxes is True
    assert caps.can_read_dns is True

    accts = await adapter.list_accounts()
    assert len(accts) == 1
    assert accts[0].primary_domain == "arpackages.com.pk"
    assert accts[0].username == "arpackages4531"
    assert accts[0].email == "info@arpackages.com.pk"
    assert accts[0].disk_used_mb == 10.0
    assert await adapter.get_account_free_bytes("arpackages.com.pk") == 40 * 1024 * 1024

    detail = await adapter.describe_account("arpackages.com.pk")
    assert detail.summary.username == "arpackages4531"
    assert [d.name for d in detail.domains] == ["arpackages.com.pk", "shop.arpackages.com.pk"]
    assert detail.domains[0].php_version == "plesk-php83-fpm"
    assert detail.domains[0].docroot == "/var/www/vhosts/arpackages.com.pk/httpdocs"
    assert detail.databases[0].name == "wp_vttod"
    assert detail.databases[0].users[0].username == "wp_user_1"
    assert detail.mailboxes[0].email == "accounts@arpackages.com.pk"
    assert detail.mailboxes[0].quota_mb == 50
    assert detail.forwarders[0].destination == "owner@arpackages.com.pk"
    assert detail.dns_records[0].rtype == "MX"
    assert detail.dns_records[0].priority == 10


@pytest.mark.asyncio
async def test_plesk_fully_forbidden_surfaces_json_error():
    auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="user1",
        password="pw",
    )
    caps = await PleskAdapter(auth, transport=_make_plesk_transport("blocked")).probe()
    assert caps.panel_reachable is False
    assert caps.tier == "unavailable"
    assert caps.error is not None
    assert "Remote API is disabled" in caps.error


@pytest.mark.asyncio
async def test_plesk_write_methods():
    auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="webcare",
        password="pw",
    )
    adapter = PleskAdapter(auth, transport=_make_plesk_transport("reseller", with_xml=True))
    assert await adapter.list_plans() == ["Default Domain"]
    assert (await adapter.list_plan_details())[0].disk_quota_mb == 1024
    account = (await adapter.list_accounts())[0]
    assert account.hosting_username == "site_login"
    assert account.plan == "Default Domain"
    assert await adapter.get_server_ip() == "116.202.213.58"
    res = await adapter.create_account("newuser", "newsite.pk", "SecretPw1!", "Default Domain")
    assert res["created"] is True
    assert await adapter.create_database("arpackages.com.pk", "new_db") == "new_db"
    assert await adapter.create_db_user("arpackages.com.pk", "new_u", "DbPw!") == "new_u"
    await adapter.grant_db_user("arpackages.com.pk", "wp_vttod", "new_u", ["ALL"])
    await adapter.create_mailbox("arpackages.com.pk", "sales@arpackages.com.pk", password="MailPw!", quota_mb=100)
    await adapter.create_forwarder("arpackages.com.pk", "alias@arpackages.com.pk", "sales@arpackages.com.pk")
    ftp = await adapter.create_temp_ftp(
        "arpackages.com.pk",
        domain="arpackages.com.pk",
        docroot="/var/www/vhosts/arpackages.com.pk/httpdocs",
    )
    assert ftp.temporary is True
    assert ftp.root_path == "httpdocs"
    await adapter.delete_temp_ftp("arpackages.com.pk", ftp.username)


@pytest.mark.asyncio
async def test_plesk_create_account_recovers_after_read_timeout(monkeypatch):
    async def _fast_sleep(_sec):
        return None

    monkeypatch.setattr("hostingsync.panels.plesk.asyncio.sleep", _fast_sleep)
    created_flag = {"done": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/enterprise/control/agent.php":
            body = request.content.decode("utf-8", errors="replace")
            if "<webspace><get>" in body:
                if created_flag["done"]:
                    return httpx.Response(
                        200,
                        text="<packet><webspace><get><result><status>ok</status><id>55</id></result></get></webspace></packet>",
                    )
                return httpx.Response(
                    200,
                    text="<packet><webspace><get><result><status>error</status></result></get></webspace></packet>",
                )
            if "<customer><get>" in body:
                return httpx.Response(
                    200,
                    text="<packet><customer><get><result><status>ok</status><id>9</id></result></get></customer></packet>",
                )
            if "<ip><get" in body:
                return httpx.Response(
                    200,
                    text="<packet><ip><get><result><status>ok</status><addresses><ip_info><ip_address>116.202.213.58</ip_address></ip_info></addresses></result></get></ip></packet>",
                )
            if "<webspace><add>" in body:
                created_flag["done"] = True
                raise httpx.ReadTimeout("", request=request)
        return httpx.Response(404)

    auth = ServerAuth(
        panel_type="plesk",
        host="s7.example.com",
        port=8443,
        auth_method="login",
        username="webcare",
        password="pw",
    )
    adapter = PleskAdapter(auth, transport=httpx.MockTransport(handler))
    res = await adapter.create_account("newuser", "newsite.pk", "SecretPw1!", "Default Domain")
    assert res == {
        "created": True,
        "existing": False,
        "domain": "newsite.pk",
        "verified_after_timeout": True,
    }
