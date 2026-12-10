"""Plesk REST API v2 + XML API panel adapter (Basic Auth / API key + CLI wrapper + optional SSH)."""
import asyncio
import re
import secrets
from typing import Any, Optional
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape
import httpx

from hostingsync.core.crypto import redact_secrets
from hostingsync.core.models import (
    AccountDetail,
    AccountSummary,
    Capabilities,
    DatabaseInfo,
    DatabaseUser,
    DnsRecord,
    DomainInfo,
    ForwarderInfo,
    FtpCredentials,
    HostingPlan,
    MailboxInfo,
    ServerAuth,
)
from hostingsync.transport.ssh import probe_ssh


def _parse_kv_lines(stdout: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        result[k.strip().lower()] = v.strip()
    return result


def _extract_error(resp: httpx.Response) -> str:
    """Extract a readable error message from a Plesk REST API error response."""
    detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            raw = body.get("message") or body.get("detail") or body.get("error") or body.get("errors")
            if isinstance(raw, list):
                detail = "; ".join(str(x) for x in raw if x)
            elif raw:
                detail = str(raw)
    except Exception:
        pass

    if not detail:
        text = (resp.text or "").strip()
        if text:
            detail = " ".join(text.split())[:300]

    return f"HTTP {resp.status_code}: {detail}" if detail else f"HTTP {resp.status_code}"


def _parse_bytes_to_mb(raw: Optional[str]) -> Optional[float]:
    if not raw:
        return None
    try:
        return round(int(raw) / (1024.0 * 1024.0), 2)
    except Exception:
        return None


def _extract_vrt_hst_props(node: ET.Element) -> tuple[str, str]:
    """Extract (docroot, php_handler_id) from Plesk XML vrt_hst properties, ignoring secrets."""
    docroot = ""
    php_ver = ""
    for prop in node.findall(".//vrt_hst/property"):
        pname = (prop.findtext("name") or "").strip().lower()
        if "pass" in pname:
            continue
        pval = (prop.findtext("value") or "").strip()
        if pname == "www_root" and pval:
            docroot = pval
        elif pname == "php_handler_id" and pval:
            php_ver = pval
    return docroot, php_ver


class PleskAdapter:
    """Adapter for Plesk servers using REST API v2, XML API, and optional SSH."""

    def __init__(self, auth: ServerAuth, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.auth = auth
        self._transport = transport
        self._pending_db_passwords: dict[tuple[str, str], str] = {}

    def _secrets(self) -> list[str]:
        return [
            self.auth.password,
            self.auth.api_token,
            self.auth.ssh.password,
            self.auth.ssh.private_key,
        ]

    def _base_url(self) -> str:
        return f"https://{self.auth.host}:{self.auth.port}/api/v2"

    def _xml_url(self) -> str:
        return f"https://{self.auth.host}:{self.auth.port}/enterprise/control/agent.php"

    def _client(self, timeout: float = 30.0) -> httpx.AsyncClient:
        headers = {"Accept": "application/json"}
        auth_obj = None
        if self.auth.auth_method == "token":
            if not self.auth.api_token:
                raise RuntimeError("Plesk API key authentication requires an API token.")
            headers["X-API-Key"] = self.auth.api_token
        else:
            if not self.auth.username or not self.auth.password:
                raise RuntimeError("Plesk login authentication requires username and password.")
            auth_obj = (self.auth.username, self.auth.password)

        return httpx.AsyncClient(
            base_url=self._base_url(),
            headers=headers,
            auth=auth_obj,
            verify=self.auth.verify_ssl,
            timeout=httpx.Timeout(connect=20.0, read=timeout, write=30.0, pool=30.0),
            transport=self._transport,
        )

    def _xml_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "text/xml", "Accept": "text/xml"}
        if self.auth.auth_method == "token":
            headers["KEY"] = self.auth.api_token
        else:
            headers["HTTP_AUTH_LOGIN"] = self.auth.username
            headers["HTTP_AUTH_PASSWD"] = self.auth.password
        return headers

    async def _xml_call(self, client: httpx.AsyncClient, packet_inner: str) -> Optional[ET.Element]:
        """Execute a Plesk XML API call; return parsed root Element or None on error."""
        payload = f'<?xml version="1.0" encoding="UTF-8"?><packet>{packet_inner}</packet>'
        try:
            resp = await client.post(
                self._xml_url(),
                headers=self._xml_headers(),
                content=payload.encode("utf-8"),
            )
            if resp.status_code >= 400:
                return None
            root = ET.fromstring(resp.text)
            if root.findtext("./system/status") == "error":
                return None
            return root
        except Exception:
            return None

    def _raise_for_api_error(self, resp: httpx.Response) -> None:
        if resp.status_code >= 400:
            raise RuntimeError(redact_secrets(_extract_error(resp), self._secrets()))

    async def _cli_call(self, client: httpx.AsyncClient, command: str, params: list[str]) -> str:
        resp = await client.post(
            f"/cli/{command}/call",
            json={"params": params},
        )
        self._raise_for_api_error(resp)
        data = resp.json()
        if isinstance(data, dict) and data.get("code", 0) not in (0, None):
            raise RuntimeError(data.get("stderr") or f"CLI {command} failed with code {data.get('code')}")
        return str(data.get("stdout") or "") if isinstance(data, dict) else ""

    async def _fetch_cli_commands(self, client: httpx.AsyncClient) -> tuple[list[str], Optional[int]]:
        resp = await client.get("/cli/commands")
        if resp.status_code >= 400:
            return [], resp.status_code
        raw = resp.json()
        if not isinstance(raw, list):
            return [], resp.status_code
        cmds: list[str] = []
        for item in raw:
            if isinstance(item, str):
                cmds.append(item)
            elif isinstance(item, dict):
                name = item.get("name") or item.get("id")
                if name:
                    cmds.append(str(name))
        return cmds, resp.status_code

    async def _fetch_xml_customers(self, client: httpx.AsyncClient) -> dict[str, tuple[str, str]]:
        """Map customer id -> (login, email) via XML API."""
        customers: dict[str, tuple[str, str]] = {}
        root = await self._xml_call(
            client,
            "<customer><get><filter/><dataset><gen_info/></dataset></get></customer>",
        )
        if root is None:
            return customers
        for res in root.findall("./customer/get/result"):
            if res.findtext("status") != "ok":
                continue
            cid = res.findtext("id") or ""
            gi = res.find("data/gen_info")
            if cid and gi is not None:
                customers[cid] = (
                    (gi.findtext("login") or "").strip(),
                    (gi.findtext("email") or "").strip(),
                )
        return customers

    async def probe(self) -> Capabilities:
        caps = Capabilities()
        server_403_detail = ""
        xml_ok = False
        try:
            async with self._client() as client:
                srv_resp = await client.get("/server")
                if srv_resp.status_code == 401:
                    raise RuntimeError(f"Plesk authentication failed ({_extract_error(srv_resp)}).")
                if srv_resp.status_code == 200:
                    srv_data = srv_resp.json()
                    caps.panel_reachable = True
                    caps.privilege_level = "admin"
                    caps.panel_version = str(
                        srv_data.get("panel_version")
                        or srv_data.get("version")
                        or ""
                    )
                elif srv_resp.status_code == 403:
                    server_403_detail = _extract_error(srv_resp)
                elif srv_resp.status_code >= 400:
                    raise RuntimeError(_extract_error(srv_resp))

                dom_resp = await client.get("/domains")
                if dom_resp.status_code == 401:
                    raise RuntimeError(f"Plesk authentication failed ({_extract_error(dom_resp)}).")
                if dom_resp.status_code == 200:
                    caps.panel_reachable = True
                    caps.can_list_accounts = True

                xml_ws = await self._xml_call(
                    client,
                    "<webspace><get><filter/><dataset><gen_info/></dataset></get></webspace>",
                )
                xml_ok = xml_ws is not None and xml_ws.find("./webspace/get") is not None
                if xml_ok:
                    caps.panel_reachable = True
                    caps.can_list_accounts = True

                if not caps.panel_reachable:
                    raise RuntimeError(
                        f"Plesk API access denied ({_extract_error(dom_resp)}). "
                        "Check that Remote API is enabled, reseller/customer API permissions "
                        "are granted, and IP restrictions allow this host."
                    )

                auth_label = (
                    "plesk_api_key"
                    if self.auth.auth_method == "token"
                    else f"plesk_basic ({self.auth.username})"
                )
                caps.auth_resolved_as = f"{auth_label} + xml_api" if xml_ok else auth_label

                if caps.privilege_level != "admin":
                    cli_resp = await client.get("/clients")
                    caps.privilege_level = "reseller" if cli_resp.status_code == 200 else "user"
                    if server_403_detail:
                        caps.warnings.append(
                            f"/api/v2/server restricted ({server_403_detail}); "
                            f"detected '{caps.privilege_level}' access level."
                        )

                cli_cmds, cli_status = await self._fetch_cli_commands(client)
                caps.can_plesk_cli = cli_cmds
                if cli_status == 403 and not xml_ok:
                    caps.warnings.append(
                        "/api/v2/cli/* requires administrator access; mailbox/DNS CLI discovery "
                        "is unavailable without Admin API or SSH."
                    )

                db_resp = await client.get("/databases")
                caps.can_manage_databases = (db_resp.status_code == 200) or xml_ok
                caps.can_create_accounts = (
                    ("subscription" in cli_cmds)
                    or xml_ok
                    or (caps.privilege_level in ("admin", "reseller") and caps.can_list_accounts)
                )
                caps.can_manage_mailboxes = ("mail" in cli_cmds) or xml_ok
                caps.can_manage_ftp = ("ftpsubaccount" in cli_cmds) or ("subscription" in cli_cmds) or xml_ok
                caps.can_read_dns = ("dns" in cli_cmds) or xml_ok
        except Exception as exc:
            caps.error = redact_secrets(str(exc), self._secrets())
            caps.tier = "unavailable"
            return caps

        if self.auth.ssh.enabled:
            ssh_res = await probe_ssh(self.auth.ssh, self.auth.host)
            caps.ssh_reachable = bool(ssh_res["reachable"])
            caps.ssh_is_root = bool(ssh_res["is_root"])
            caps.ssh_tools = list(ssh_res["tools"])
            if not caps.ssh_reachable and ssh_res["error"]:
                caps.warnings.append(f"SSH enabled but unreachable: {ssh_res['error']}")

        if caps.panel_reachable and caps.ssh_reachable:
            caps.tier = "hybrid_ssh"
        elif caps.panel_reachable:
            caps.tier = "api_only"
            if caps.privilege_level == "user":
                caps.warnings.append(
                    "Customer/user-level API access: cannot provision new accounts or read admin CLI endpoints; "
                    "suitable as a scoped source account."
                )
            caps.warnings.append(
                "API-only mode: Plesk REST/XML API does not expose plaintext mailbox passwords "
                "or raw file checksums; file transfer uses FTPS relay and mail sync uses IMAP credentials."
            )
        else:
            caps.tier = "unavailable"
        return caps

    async def list_accounts(self) -> list[AccountSummary]:
        async with self._client() as client:
            # Prefer XML API first so resellers get all customer subscriptions cleanly
            ws_root = await self._xml_call(
                client,
                "<webspace><get><filter/><dataset><gen_info/><hosting/><subscriptions/></dataset></get></webspace>",
            )
            if ws_root is not None and ws_root.find("./webspace/get") is not None:
                customers = await self._fetch_xml_customers(client)
                plan_names = {}
                if ws_root.find(".//subscriptions/subscription/plan/plan-guid") is not None:
                    plan_names = {plan.guid: plan.name for plan in await self.list_plan_details() if plan.guid}
                accounts: list[AccountSummary] = []
                for res in ws_root.findall("./webspace/get/result"):
                    if res.findtext("status") != "ok":
                        continue
                    gi = res.find("data/gen_info")
                    if gi is None:
                        continue
                    name = (gi.findtext("name") or gi.findtext("ascii-name") or "").strip()
                    if not name:
                        continue
                    owner_id = (gi.findtext("owner-id") or "").strip()
                    owner_login, owner_email = customers.get(owner_id, ("", ""))
                    status_val = (gi.findtext("status") or "").strip()
                    login = next(
                        ((prop.findtext("value") or "").strip()
                         for prop in res.findall("data/hosting/vrt_hst/property") if prop.findtext("name") == "ftp_login"),
                        "",
                    )
                    plan_guids = res.findall("data/subscriptions/subscription/plan/plan-guid")
                    accounts.append(
                        AccountSummary(
                            username=owner_login or name,
                            hosting_username=login,
                            primary_domain=name,
                            email=owner_email,
                            plan=next((plan_names[g.text] for g in plan_guids if g.text in plan_names), ""),
                            ip=(gi.findtext("dns_ip_address") or "").strip(),
                            disk_used_mb=_parse_bytes_to_mb(gi.findtext("real_size")),
                            suspended=status_val.lower() not in ("0", "active") if status_val else None,
                        )
                    )
                if accounts:
                    return sorted(accounts, key=lambda a: a.primary_domain.lower())

            # Fallback to REST API v2 (/domains + /clients/{id}/domains for resellers)
            resp = await client.get("/domains")
            self._raise_for_api_error(resp)
            raw_domains = resp.json() if isinstance(resp.json(), list) else []

            seen: set[str] = set()
            accounts = []

            def _add_rest_domains(items: list[Any], owner_login: str = "", owner_email: str = "") -> None:
                for dom in items:
                    if not isinstance(dom, dict):
                        continue
                    if dom.get("parent_domain_id") or dom.get("base_domain_id"):
                        continue
                    name = str(dom.get("name") or dom.get("ascii_name") or "").strip()
                    if not name or name in seen:
                        continue
                    seen.add(name)
                    ips = dom.get("ip_addresses") or []
                    ip_str = str(ips[0]) if isinstance(ips, list) and ips else ""
                    accounts.append(
                        AccountSummary(
                            username=owner_login or name,
                            primary_domain=name,
                            email=owner_email,
                            plan=str(dom.get("plan") or ""),
                            ip=ip_str,
                            disk_used_mb=None,
                            suspended=str(dom["status"]).lower() not in ("0", "active") if dom.get("status") is not None else None,
                        )
                    )

            _add_rest_domains(raw_domains)

            if not accounts:
                cli_resp = await client.get("/clients")
                if cli_resp.status_code == 200 and isinstance(cli_resp.json(), list):
                    for cl in cli_resp.json():
                        if not isinstance(cl, dict) or not cl.get("id"):
                            continue
                        cid = cl["id"]
                        cd_resp = await client.get(f"/clients/{cid}/domains")
                        if cd_resp.status_code == 200 and isinstance(cd_resp.json(), list):
                            _add_rest_domains(
                                cd_resp.json(),
                                owner_login=str(cl.get("login") or ""),
                                owner_email=str(cl.get("email") or ""),
                            )

            return sorted(accounts, key=lambda a: a.primary_domain.lower())

    async def _describe_via_xml(
        self, client: httpx.AsyncClient, identifier: str
    ) -> Optional[AccountDetail]:
        esc_id = xml_escape(identifier)
        ws_root = await self._xml_call(
            client,
            f"<webspace><get><filter><name>{esc_id}</name></filter>"
            "<dataset><gen_info/><hosting/><disk_usage/></dataset></get></webspace>",
        )
        ws_res = None
        if ws_root is not None:
            for r in ws_root.findall("./webspace/get/result"):
                if r.findtext("status") == "ok":
                    ws_res = r
                    break

        if ws_res is None:
            cust_root = await self._xml_call(
                client,
                f"<customer><get><filter><login>{esc_id}</login></filter>"
                "<dataset><gen_info/></dataset></get></customer>",
            )
            if cust_root is not None:
                c_res = cust_root.find("./customer/get/result")
                if c_res is not None and c_res.findtext("status") == "ok":
                    cid = c_res.findtext("id") or ""
                    if cid:
                        ws2 = await self._xml_call(
                            client,
                            f"<webspace><get><filter><owner-id>{xml_escape(cid)}</owner-id></filter>"
                            "<dataset><gen_info/><hosting/><disk_usage/></dataset></get></webspace>",
                        )
                        if ws2 is not None:
                            for r in ws2.findall("./webspace/get/result"):
                                if r.findtext("status") == "ok":
                                    ws_res = r
                                    break

        if ws_res is None:
            return None

        ws_id = (ws_res.findtext("id") or "").strip()
        gi = ws_res.find("data/gen_info")
        if gi is None or not ws_id:
            return None

        name = (gi.findtext("name") or gi.findtext("ascii-name") or identifier).strip()
        owner_id = (gi.findtext("owner-id") or "").strip()
        customers = await self._fetch_xml_customers(client)
        owner_login, owner_email = customers.get(owner_id, ("", ""))
        status_val = (gi.findtext("status") or "0").strip()

        summary = AccountSummary(
            username=owner_login or name,
            primary_domain=name,
            email=owner_email,
            ip=(gi.findtext("dns_ip_address") or "").strip(),
            disk_used_mb=_parse_bytes_to_mb(gi.findtext("real_size")),
            suspended=status_val not in ("0", "active", ""),
        )

        docroot, php_ver = _extract_vrt_hst_props(ws_res)
        domains: list[DomainInfo] = [
            DomainInfo(name=name, role="primary", docroot=docroot, php_version=php_ver)
        ]

        notes: list[str] = []
        site_root = await self._xml_call(
            client,
            f"<site><get><filter><webspace-id>{xml_escape(ws_id)}</webspace-id></filter>"
            "<dataset><gen_info/><hosting/></dataset></get></site>",
        )
        if site_root is not None:
            for sres in site_root.findall("./site/get/result"):
                if sres.findtext("status") != "ok":
                    continue
                sgi = sres.find("data/gen_info")
                if sgi is None:
                    continue
                dname = (sgi.findtext("name") or "").strip()
                if not dname or dname == name:
                    continue
                s_docroot, s_php = _extract_vrt_hst_props(sres)
                role = "subdomain" if dname.endswith(f".{name}") else "addon"
                domains.append(
                    DomainInfo(
                        name=dname,
                        role=role,  # type: ignore[arg-type]
                        docroot=s_docroot,
                        php_version=s_php,
                    )
                )

        databases: list[DatabaseInfo] = []
        db_root = await self._xml_call(
            client,
            f"<database><get-db><filter><webspace-id>{xml_escape(ws_id)}</webspace-id></filter></get-db></database>",
        )
        if db_root is not None:
            for db_res in db_root.findall("./database/get-db/result"):
                if db_res.findtext("status") != "ok":
                    continue
                db_id = (db_res.findtext("id") or "").strip()
                db_name = (db_res.findtext("name") or "").strip()
                if not db_name:
                    continue
                db_users: list[DatabaseUser] = []
                if db_id:
                    u_root = await self._xml_call(
                        client,
                        f"<database><get-db-users><filter><db-id>{xml_escape(db_id)}</db-id></filter></get-db-users></database>",
                    )
                    if u_root is not None:
                        for u_res in u_root.findall("./database/get-db-users/result"):
                            if u_res.findtext("status") == "ok":
                                ulogin = (u_res.findtext("login") or "").strip()
                                if ulogin:
                                    db_users.append(DatabaseUser(username=ulogin, privileges=["ALL"]))
                databases.append(DatabaseInfo(name=db_name, users=db_users))
        self._apply_database_usage(databases, ws_res)

        mailboxes: list[MailboxInfo] = []
        forwarders: list[ForwarderInfo] = []
        mail_root = await self._xml_call(
            client,
            f"<mail><get_info><filter><site-id>{xml_escape(ws_id)}</site-id></filter>"
            "<mailbox/><forwarding/></get_info></mail>",
        )
        if mail_root is not None:
            for m_res in mail_root.findall("./mail/get_info/result"):
                if m_res.findtext("status") != "ok":
                    continue
                mn = m_res.find("mailname")
                if mn is None:
                    continue
                local = (mn.findtext("name") or "").strip()
                if not local:
                    continue
                addr = f"{local}@{name}"
                if (mn.findtext("mailbox/enabled") or "").lower() == "true":
                    q_raw = (mn.findtext("mailbox/quota") or "").strip()
                    quota_mb = None
                    if q_raw:
                        try:
                            q_int = int(q_raw)
                            if q_int > 0:
                                quota_mb = max(1, round(q_int / (1024 * 1024)))
                        except Exception:
                            quota_mb = None
                    mailboxes.append(MailboxInfo(email=addr, quota_mb=quota_mb, has_password_hash=False))
                if (mn.findtext("forwarding/enabled") or "").lower() == "true":
                    for dst_el in mn.findall("forwarding/address"):
                        dst_addr = (dst_el.text or "").strip()
                        if dst_addr:
                            forwarders.append(ForwarderInfo(source=addr, destination=dst_addr))

        dns_records: list[DnsRecord] = []
        dns_root = await self._xml_call(
            client,
            f"<dns><get_rec><filter><site-id>{xml_escape(ws_id)}</site-id></filter></get_rec></dns>",
        )
        if dns_root is not None:
            for d_res in dns_root.findall("./dns/get_rec/result"):
                if d_res.findtext("status") != "ok":
                    continue
                data_el = d_res.find("data")
                if data_el is None:
                    continue
                rtype = (data_el.findtext("type") or "").strip().upper()
                if not rtype:
                    continue
                rhost = (data_el.findtext("host") or "").strip()
                rval = (data_el.findtext("value") or "").strip()
                ropt = (data_el.findtext("opt") or "").strip()
                prio = int(ropt) if (rtype == "MX" and ropt.isdigit()) else None
                dns_records.append(DnsRecord(name=rhost, rtype=rtype, value=rval, priority=prio))

        return AccountDetail(
            summary=summary,
            domains=domains,
            databases=databases,
            mailboxes=mailboxes,
            forwarders=forwarders,
            dns_records=dns_records,
            notes=notes,
        )

    @staticmethod
    def _apply_database_usage(databases: list[DatabaseInfo], webspace: Optional[ET.Element]) -> None:
        # The XML API reports subscription-wide usage. Only a zero total is
        # informative for an individual database without its own size.
        if webspace is not None and webspace.findtext("data/disk_usage/dbases") == "0":
            for db in databases:
                if not db.users and db.size_bytes is None:
                    db.size_bytes = 0

    async def describe_account(self, identifier: str) -> AccountDetail:
        async with self._client() as client:
            dom_resp = await client.get("/domains", params={"name": identifier})
            self._raise_for_api_error(dom_resp)
            dom_list = dom_resp.json()
            cli_cmds, cli_status = await self._fetch_cli_commands(client)

            # Use XML API whenever REST /domains returns empty (reseller) or CLI is forbidden
            if not isinstance(dom_list, list) or not dom_list or cli_status == 403:
                xml_detail = await self._describe_via_xml(client, identifier)
                if xml_detail is not None:
                    return xml_detail

            if not isinstance(dom_list, list) or not dom_list:
                raise RuntimeError(f"Plesk domain '{identifier}' not found.")

            main_dom = dom_list[0]
            domain_id = main_dom.get("id")
            name = str(main_dom.get("name") or identifier)
            ips = main_dom.get("ip_addresses") or []
            ip_str = str(ips[0]) if isinstance(ips, list) and ips else ""

            notes: list[str] = []
            if cli_status == 403:
                notes.append("CLI endpoints unavailable (403 Forbidden — requires admin access).")

            docroot = str(main_dom.get("www_root") or "")
            php_ver = ""
            owner = ""
            if "subscription" in cli_cmds:
                try:
                    sub_out = await self._cli_call(client, "subscription", ["--info", name])
                    kv = _parse_kv_lines(sub_out)
                    docroot = docroot or kv.get("www-root") or kv.get("document root") or ""
                    php_ver = kv.get("php version") or kv.get("php handler") or ""
                    owner = kv.get("owner") or kv.get("subscriber") or ""
                    ip_str = ip_str or kv.get("ip address") or ""
                except Exception as exc:
                    notes.append(f"Subscription CLI info unavailable: {exc}")

            summary = AccountSummary(
                username=owner or name,
                primary_domain=name,
                ip=ip_str,
                plan=str(main_dom.get("plan") or ""),
                suspended=str(main_dom.get("status") or "0") not in ("0", "active", ""),
            )

            domains: list[DomainInfo] = [
                DomainInfo(name=name, role="primary", docroot=docroot, php_version=php_ver)
            ]
            try:
                all_doms = await client.get("/domains")
                if all_doms.status_code == 200 and isinstance(all_doms.json(), list):
                    for d in all_doms.json():
                        if isinstance(d, dict) and d.get("parent_domain_id") == domain_id:
                            dname = str(d.get("name") or "")
                            if dname:
                                role = "subdomain" if "." in dname and dname.endswith(f".{name}") else "addon"
                                domains.append(
                                    DomainInfo(
                                        name=dname,
                                        role=role,  # type: ignore[arg-type]
                                        docroot=str(d.get("www_root") or ""),
                                    )
                                )
            except Exception:
                pass

            databases: list[DatabaseInfo] = []
            try:
                db_resp = await client.get("/databases", params={"domain": name})
                self._raise_for_api_error(db_resp)
                db_raw = db_resp.json()
                users_by_db: dict[Any, list[DatabaseUser]] = {}
                try:
                    u_resp = await client.get("/dbusers")
                    if u_resp.status_code == 200 and isinstance(u_resp.json(), list):
                        for u in u_resp.json():
                            if isinstance(u, dict) and u.get("database_id") is not None:
                                users_by_db.setdefault(u["database_id"], []).append(
                                    DatabaseUser(username=str(u.get("login") or ""), privileges=["ALL"])
                                )
                except Exception:
                    pass

                for db_item in (db_raw if isinstance(db_raw, list) else []):
                    if not isinstance(db_item, dict):
                        continue
                    dbname = str(db_item.get("name") or "")
                    if dbname:
                        databases.append(
                            DatabaseInfo(
                                name=dbname,
                                users=users_by_db.get(db_item.get("id"), []),
                                size_bytes=int(db_item["size_bytes"]) if str(db_item.get("size_bytes")).isdigit() else None,
                                table_count=int(db_item["table_count"]) if str(db_item.get("table_count")).isdigit() else None,
                            )
                        )
            except Exception as exc:
                notes.append(f"Databases unavailable: {exc}")

            if any(not db.users and db.size_bytes is None and db.table_count is None for db in databases):
                usage = await self._xml_call(
                    client,
                    f"<webspace><get><filter><name>{xml_escape(name)}</name></filter>"
                    "<dataset><disk_usage/></dataset></get></webspace>",
                )
                if usage is not None:
                    self._apply_database_usage(databases, usage.find("./webspace/get/result"))

            mailboxes: list[MailboxInfo] = []
            if "mail" in cli_cmds:
                try:
                    mail_out = await self._cli_call(client, "mail", ["--list", "-domain", name])
                    for line in mail_out.splitlines():
                        m = re.search(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", line)
                        if m:
                            mailboxes.append(MailboxInfo(email=m.group(1), has_password_hash=False))
                except Exception as exc:
                    notes.append(f"Mailboxes unavailable: {exc}")
            elif cli_status != 403:
                notes.append("Plesk 'mail' CLI endpoint not exposed; mailbox list skipped.")

            dns_records: list[DnsRecord] = []
            if "dns" in cli_cmds:
                try:
                    dns_out = await self._cli_call(client, "dns", ["--info", name])
                    for line in dns_out.splitlines():
                        parts = line.split()
                        if len(parts) >= 3 and parts[1].upper() in ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV"):
                            rtype = parts[1].upper()
                            prio = None
                            val = " ".join(parts[2:])
                            if rtype == "MX" and len(parts) >= 4 and parts[2].isdigit():
                                prio = int(parts[2])
                                val = " ".join(parts[3:])
                            dns_records.append(
                                DnsRecord(name=parts[0], rtype=rtype, value=val, priority=prio)
                            )
                except Exception as exc:
                    notes.append(f"DNS records unavailable: {exc}")

            return AccountDetail(
                summary=summary,
                domains=domains,
                databases=databases,
                mailboxes=mailboxes,
                forwarders=[],
                dns_records=dns_records,
                notes=notes,
            )

    # ------------------------------------------------------------------
    # Write-side provisioning methods
    # ------------------------------------------------------------------
    async def _xml_call_checked(self, client: httpx.AsyncClient, packet_inner: str) -> ET.Element:
        payload = f'<?xml version="1.0" encoding="UTF-8"?><packet>{packet_inner}</packet>'
        resp = await client.post(
            self._xml_url(),
            headers=self._xml_headers(),
            content=payload.encode("utf-8"),
        )
        self._raise_for_api_error(resp)
        root = ET.fromstring(resp.text)
        if root.findtext("./system/status") == "error":
            errtext = root.findtext("./system/errtext") or "Plesk XML system error"
            raise RuntimeError(redact_secrets(errtext, self._secrets()))
        for result in root.findall(".//result"):
            if result.findtext("status") == "error":
                errtext = result.findtext("errtext") or "Plesk XML operation failed"
                raise RuntimeError(redact_secrets(errtext, self._secrets()))
        return root

    async def _find_webspace(
        self, client: httpx.AsyncClient, account_id: str
    ) -> tuple[str, str, ET.Element]:
        esc = xml_escape(account_id)
        ws_root = await self._xml_call(
            client,
            f"<webspace><get><filter><name>{esc}</name></filter>"
            "<dataset><gen_info/><hosting/></dataset></get></webspace>",
        )
        if ws_root is not None:
            for r in ws_root.findall("./webspace/get/result"):
                if r.findtext("status") == "ok":
                    ws_id = (r.findtext("id") or "").strip()
                    dname = (r.findtext("data/gen_info/name") or account_id).strip()
                    if ws_id:
                        return ws_id, dname, r
        cust_root = await self._xml_call(
            client,
            f"<customer><get><filter><login>{esc}</login></filter><dataset><gen_info/></dataset></get></customer>",
        )
        if cust_root is not None:
            c_res = cust_root.find("./customer/get/result")
            if c_res is not None and c_res.findtext("status") == "ok":
                cid = (c_res.findtext("id") or "").strip()
                if cid:
                    ws2 = await self._xml_call(
                        client,
                        f"<webspace><get><filter><owner-id>{xml_escape(cid)}</owner-id></filter>"
                        "<dataset><gen_info/><hosting/></dataset></get></webspace>",
                    )
                    if ws2 is not None:
                        for r in ws2.findall("./webspace/get/result"):
                            if r.findtext("status") == "ok":
                                ws_id = (r.findtext("id") or "").strip()
                                dname = (r.findtext("data/gen_info/name") or account_id).strip()
                                if ws_id:
                                    return ws_id, dname, r
        raise RuntimeError(f"Plesk webspace '{account_id}' not found.")

    async def list_plans(self) -> list[str]:
        return [plan.name for plan in await self.list_plan_details()]

    async def list_plan_details(self) -> list[HostingPlan]:
        async with self._client() as client:
            root = await self._xml_call(
                client, "<service-plan><get><filter/></get></service-plan>"
            )
            plans: list[HostingPlan] = []
            if root is not None:
                for res in root.findall("./service-plan/get/result"):
                    if res.findtext("status") == "ok":
                        pname = (res.findtext("name") or "").strip()
                        if pname:
                            quota = next(
                                (limit.findtext("value") for limit in res.findall("limits/limit")
                                 if limit.findtext("name") == "disk_space"),
                                None,
                            )
                            unlimited = (quota or "").strip() == "-1"
                            plans.append(HostingPlan(
                                name=pname, guid=(res.findtext("guid") or "").strip(),
                                disk_quota_mb=None if unlimited else _parse_bytes_to_mb(quota), unlimited=unlimited,
                            ))
            return plans

    async def get_server_ip(self) -> str:
        async with self._client() as client:
            root = await self._xml_call(client, "<ip><get/></ip>")
            if root is not None:
                for el in root.findall(".//ip_address"):
                    val = (el.text or "").strip()
                    if val:
                        return val
        accts = await self.list_accounts()
        for acct in accts:
            if acct.ip:
                return acct.ip
        return ""

    async def create_account(
        self,
        username: str,
        domain: str,
        password: str,
        plan: str,
        email: str = "",
    ) -> dict:
        async with self._client(timeout=180.0) as client:
            existing = await self._xml_call(
                client,
                f"<webspace><get><filter><name>{xml_escape(domain)}</name></filter>"
                "<dataset><gen_info/></dataset></get></webspace>",
            )
            if existing is not None:
                for r in existing.findall("./webspace/get/result"):
                    if r.findtext("status") == "ok":
                        return {"created": False, "existing": True, "domain": domain}

            cust_check = await self._xml_call(
                client,
                f"<customer><get><filter><login>{xml_escape(username)}</login></filter>"
                "<dataset><gen_info/></dataset></get></customer>",
            )
            cust_exists = (
                cust_check is not None
                and any(r.findtext("status") == "ok" for r in cust_check.findall("./customer/get/result"))
            )
            if not cust_exists:
                contact_email = email or f"admin@{domain}"
                await self._xml_call_checked(
                    client,
                    "<customer><add><gen_info>"
                    f"<cname>{xml_escape(username)}</cname>"
                    f"<pname>{xml_escape(username)}</pname>"
                    f"<login>{xml_escape(username)}</login>"
                    f"<passwd>{xml_escape(password)}</passwd>"
                    f"<email>{xml_escape(contact_email)}</email>"
                    "</gen_info></add></customer>",
                )

            ip_addr = await self.get_server_ip()
            ip_xml = f"<ip_address>{xml_escape(ip_addr)}</ip_address>" if ip_addr else ""
            plan_xml = f"<plan-name>{xml_escape(plan)}</plan-name>" if plan else ""
            ftp_login = f"{re.sub(r'[^a-zA-Z0-9]', '', username)[:8]}_{secrets.token_hex(3)}"
            try:
                await self._xml_call_checked(
                    client,
                    "<webspace><add><gen_info>"
                    f"<name>{xml_escape(domain)}</name>"
                    f"<owner-login>{xml_escape(username)}</owner-login>"
                    "<htype>vrt_hst</htype>"
                    f"{ip_xml}"
                    "<status>0</status>"
                    "</gen_info>"
                    "<hosting><vrt_hst>"
                    f"<property><name>ftp_login</name><value>{xml_escape(ftp_login)}</value></property>"
                    f"<property><name>ftp_password</name><value>{xml_escape(password)}</value></property>"
                    "</vrt_hst></hosting>"
                    f"{plan_xml}"
                    "</add></webspace>",
                )
                return {"created": True, "existing": False, "domain": domain}
            except httpx.ReadTimeout:
                for attempt in range(3):
                    if attempt > 0:
                        await asyncio.sleep(3)
                    try:
                        async with self._client() as poll_client:
                            ws_check = await self._xml_call(
                                poll_client,
                                f"<webspace><get><filter><name>{xml_escape(domain)}</name></filter>"
                                "<dataset><gen_info/></dataset></get></webspace>",
                            )
                            if ws_check is not None and any(
                                r.findtext("status") == "ok"
                                for r in ws_check.findall("./webspace/get/result")
                            ):
                                return {
                                    "created": True,
                                    "existing": False,
                                    "domain": domain,
                                    "verified_after_timeout": True,
                                }
                    except Exception:
                        pass
                raise RuntimeError(
                    f"Plesk webspace creation timed out and '{domain}' was not found on target."
                )

    async def create_database(self, account_id: str, db_name: str) -> str:
        async with self._client() as client:
            ws_id, _, _ = await self._find_webspace(client, account_id)
            existing = await self._xml_call(
                client,
                f"<database><get-db><filter><webspace-id>{xml_escape(ws_id)}</webspace-id></filter></get-db></database>",
            )
            if existing is not None:
                for res in existing.findall("./database/get-db/result"):
                    if res.findtext("status") == "ok" and (res.findtext("name") or "").strip() == db_name:
                        return db_name

            await self._xml_call_checked(
                client,
                "<database><add-db>"
                f"<webspace-id>{xml_escape(ws_id)}</webspace-id>"
                f"<name>{xml_escape(db_name)}</name>"
                "<type>mysql</type>"
                "</add-db></database>",
            )
            return db_name

    async def create_db_user(self, account_id: str, db_user: str, password: str) -> str:
        self._pending_db_passwords[(account_id, db_user)] = password
        async with self._client() as client:
            ws_id, _, _ = await self._find_webspace(client, account_id)
            db_root = await self._xml_call(
                client,
                f"<database><get-db><filter><webspace-id>{xml_escape(ws_id)}</webspace-id></filter></get-db></database>",
            )
            if db_root is not None:
                for res in db_root.findall("./database/get-db/result"):
                    if res.findtext("status") == "ok" and res.findtext("id"):
                        db_id = res.findtext("id") or ""
                        try:
                            await self._xml_call_checked(
                                client,
                                "<database><add-db-user>"
                                f"<db-id>{xml_escape(db_id)}</db-id>"
                                f"<login>{xml_escape(db_user)}</login>"
                                f"<password>{xml_escape(password)}</password>"
                                "</add-db-user></database>",
                            )
                        except Exception as exc:
                            if "already exists" not in str(exc).lower():
                                raise
                        break
        return db_user

    async def grant_db_user(
        self,
        account_id: str,
        db_name: str,
        db_user: str,
        privileges: list[str],
    ) -> None:
        async with self._client() as client:
            ws_id, _, _ = await self._find_webspace(client, account_id)
            db_root = await self._xml_call(
                client,
                f"<database><get-db><filter><webspace-id>{xml_escape(ws_id)}</webspace-id></filter></get-db></database>",
            )
            target_db_id = ""
            if db_root is not None:
                for res in db_root.findall("./database/get-db/result"):
                    if res.findtext("status") == "ok" and (res.findtext("name") or "").strip() == db_name:
                        target_db_id = (res.findtext("id") or "").strip()
                        break
            if not target_db_id:
                return

            u_root = await self._xml_call(
                client,
                f"<database><get-db-users><filter><db-id>{xml_escape(target_db_id)}</db-id></filter></get-db-users></database>",
            )
            exists = False
            if u_root is not None:
                for u_res in u_root.findall("./database/get-db-users/result"):
                    if u_res.findtext("status") == "ok" and (u_res.findtext("login") or "").strip() == db_user:
                        exists = True
                        break
            if not exists:
                pwd = self._pending_db_passwords.get((account_id, db_user), "")
                if pwd:
                    try:
                        await self._xml_call_checked(
                            client,
                            "<database><add-db-user>"
                            f"<db-id>{xml_escape(target_db_id)}</db-id>"
                            f"<login>{xml_escape(db_user)}</login>"
                            f"<password>{xml_escape(pwd)}</password>"
                            "</add-db-user></database>",
                        )
                    except Exception as exc:
                        if "already exists" not in str(exc).lower():
                            raise

    async def create_mailbox(
        self,
        account_id: str,
        email_addr: str,
        password: str = "",
        password_hash: str = "",
        quota_mb: Optional[int] = None,
    ) -> None:
        local, domain = email_addr.split("@", 1)
        plain_pwd = password or secrets.token_urlsafe(16)
        quota_bytes = str(quota_mb * 1024 * 1024) if quota_mb and quota_mb > 0 else "-1"
        async with self._client() as client:
            ws_id, _, _ = await self._find_webspace(client, domain or account_id)
            try:
                await self._xml_call_checked(
                    client,
                    "<mail><create><filter>"
                    f"<site-id>{xml_escape(ws_id)}</site-id>"
                    "<mailname>"
                    f"<name>{xml_escape(local)}</name>"
                    f"<mailbox><enabled>true</enabled><quota>{quota_bytes}</quota></mailbox>"
                    f"<password><value>{xml_escape(plain_pwd)}</value><type>plain</type></password>"
                    "</mailname>"
                    "</filter></create></mail>",
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower():
                    raise

    async def create_forwarder(self, account_id: str, source: str, destination: str) -> None:
        local, domain = source.split("@", 1)
        async with self._client() as client:
            ws_id, _, _ = await self._find_webspace(client, domain or account_id)
            try:
                await self._xml_call_checked(
                    client,
                    "<mail><update><set><filter>"
                    f"<site-id>{xml_escape(ws_id)}</site-id>"
                    "<mailname>"
                    f"<name>{xml_escape(local)}</name>"
                    f"<forwarding><enabled>true</enabled><address>{xml_escape(destination)}</address></forwarding>"
                    "</mailname>"
                    "</filter></set></update></mail>",
                )
            except Exception:
                await self._xml_call_checked(
                    client,
                    "<mail><create><filter>"
                    f"<site-id>{xml_escape(ws_id)}</site-id>"
                    "<mailname>"
                    f"<name>{xml_escape(local)}</name>"
                    "<mailbox><enabled>false</enabled></mailbox>"
                    f"<forwarding><enabled>true</enabled><address>{xml_escape(destination)}</address></forwarding>"
                    "</mailname>"
                    "</filter></create></mail>",
                )

    async def get_account_free_bytes(self, account_id: str) -> Optional[int]:
        async with self._client() as client:
            _, _, result = await self._find_webspace(client, account_id)
        used = (result.findtext("data/gen_info/real_size") or "").strip()
        quota = next(
            ((prop.findtext("value") or "").strip()
             for prop in result.findall("data/hosting/vrt_hst/property") if prop.findtext("name") == "ftp_quota"),
            "",
        )
        if used.isdecimal() and quota.isdecimal() and int(quota) > 0:
            return max(0, int(quota) - int(used))
        return None

    async def create_temp_ftp(
        self, account_id: str, domain: str = "", docroot: str = ""
    ) -> FtpCredentials:
        async with self._client() as client:
            ws_id, dname, ws_res = await self._find_webspace(client, domain or account_id)
            raw_doc = (docroot or "").strip()
            marker = f"/{dname}/"
            if marker in raw_doc:
                rel_docroot = raw_doc.split(marker, 1)[1].strip("/") or "httpdocs"
            elif raw_doc.startswith("/var/www/") or raw_doc.startswith("/srv/"):
                rel_docroot = "httpdocs"
            else:
                rel_docroot = raw_doc.strip("/") or "httpdocs"

            ftp_user = f"hs_{secrets.token_hex(4)}"
            ftp_pwd = secrets.token_urlsafe(18)
            try:
                await self._xml_call_checked(
                    client,
                    "<ftp-user><add>"
                    f"<name>{xml_escape(ftp_user)}</name>"
                    f"<password>{xml_escape(ftp_pwd)}</password>"
                    "<home/>"
                    f"<webspace-id>{xml_escape(ws_id)}</webspace-id>"
                    "</add></ftp-user>",
                )
                return FtpCredentials(
                    host=self.auth.host,
                    port=21,
                    username=ftp_user,
                    password=ftp_pwd,
                    root_path=rel_docroot,
                    use_tls=True,
                    temporary=True,
                )
            except Exception:
                # Fallback to subscription's existing primary FTP credentials (non-temporary)
                props = {
                    (p.findtext("name") or "").strip().lower(): (p.findtext("value") or "").strip()
                    for p in ws_res.findall(".//vrt_hst/property")
                }
                existing_user = props.get("ftp_login", "")
                existing_pwd = props.get("ftp_password", "")
                if not existing_user or not existing_pwd:
                    raise RuntimeError(
                        f"Could not create temporary FTP user or read primary FTP credentials for {dname}."
                    )
                return FtpCredentials(
                    host=self.auth.host,
                    port=21,
                    username=existing_user,
                    password=existing_pwd,
                    root_path=rel_docroot,
                    use_tls=True,
                    temporary=False,
                )

    async def delete_temp_ftp(
        self, account_id: str, ftp_user: str, domain: str = ""
    ) -> None:
        async with self._client() as client:
            try:
                await self._xml_call(
                    client,
                    f"<ftp-user><del><filter><name>{xml_escape(ftp_user)}</name></filter></del></ftp-user>",
                )
            except Exception:
                pass
