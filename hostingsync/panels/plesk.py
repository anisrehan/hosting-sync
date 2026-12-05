"""Plesk REST API v2 panel adapter (Basic Auth / API key + CLI wrapper + optional SSH)."""
import re
from typing import Any, Optional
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


class PleskAdapter:
    """Adapter for Plesk servers using REST API v2 and optional SSH."""

    def __init__(self, auth: ServerAuth, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.auth = auth
        self._transport = transport

    def _secrets(self) -> list[str]:
        return [
            self.auth.password,
            self.auth.api_token,
            self.auth.ssh.password,
            self.auth.ssh.private_key,
        ]

    def _base_url(self) -> str:
        return f"https://{self.auth.host}:{self.auth.port}/api/v2"

    def _client(self) -> httpx.AsyncClient:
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
            timeout=20.0,
            transport=self._transport,
        )

    async def _cli_call(self, client: httpx.AsyncClient, command: str, params: list[str]) -> str:
        resp = await client.post(
            f"/cli/{command}/call",
            json={"params": params},
        )
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict) and data.get("code", 0) not in (0, None):
            raise RuntimeError(data.get("stderr") or f"CLI {command} failed with code {data.get('code')}")
        return str(data.get("stdout") or "") if isinstance(data, dict) else ""

    async def _fetch_cli_commands(self, client: httpx.AsyncClient) -> list[str]:
        resp = await client.get("/cli/commands")
        if resp.status_code >= 400:
            return []
        raw = resp.json()
        if not isinstance(raw, list):
            return []
        cmds: list[str] = []
        for item in raw:
            if isinstance(item, str):
                cmds.append(item)
            elif isinstance(item, dict):
                name = item.get("name") or item.get("id")
                if name:
                    cmds.append(str(name))
        return cmds

    async def probe(self) -> Capabilities:
        caps = Capabilities()
        try:
            async with self._client() as client:
                srv_resp = await client.get("/server")
                if srv_resp.status_code == 401:
                    raise RuntimeError("Plesk authentication failed (HTTP 401).")
                srv_resp.raise_for_status()
                srv_data = srv_resp.json()

                caps.panel_reachable = True
                caps.panel_version = str(
                    srv_data.get("panel_version")
                    or srv_data.get("version")
                    or ""
                )
                caps.auth_resolved_as = (
                    "plesk_api_key"
                    if self.auth.auth_method == "token"
                    else f"plesk_basic ({self.auth.username})"
                )
                caps.privilege_level = "admin" if self.auth.username in ("admin", "") else "reseller"

                cli_cmds = await self._fetch_cli_commands(client)
                caps.can_plesk_cli = cli_cmds

                dom_resp = await client.get("/domains")
                caps.can_list_accounts = dom_resp.status_code == 200
                caps.can_create_accounts = "subscription" in cli_cmds or caps.can_list_accounts
                caps.can_manage_databases = True
                caps.can_manage_mailboxes = "mail" in cli_cmds
                caps.can_manage_ftp = "ftpsubaccount" in cli_cmds or "subscription" in cli_cmds
                caps.can_read_dns = "dns" in cli_cmds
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
            caps.warnings.append(
                "API-only mode: Plesk REST API does not expose plaintext mailbox passwords "
                "or raw file checksums; file transfer uses FTPS relay and mail sync uses IMAP credentials."
            )
        else:
            caps.tier = "unavailable"
        return caps

    async def list_accounts(self) -> list[AccountSummary]:
        async with self._client() as client:
            resp = await client.get("/domains")
            resp.raise_for_status()
            raw = resp.json()
            if not isinstance(raw, list):
                return []

            accounts: list[AccountSummary] = []
            for dom in raw:
                if not isinstance(dom, dict):
                    continue
                if dom.get("parent_domain_id"):
                    continue
                name = str(dom.get("name") or dom.get("ascii_name") or "")
                if not name:
                    continue
                ips = dom.get("ip_addresses") or []
                ip_str = str(ips[0]) if isinstance(ips, list) and ips else ""
                accounts.append(
                    AccountSummary(
                        username=name,
                        primary_domain=name,
                        email="",
                        plan=str(dom.get("plan") or ""),
                        ip=ip_str,
                        disk_used_mb=None,
                        suspended=str(dom.get("status") or "0") not in ("0", "active", ""),
                    )
                )
            return accounts

    async def describe_account(self, identifier: str) -> AccountDetail:
        async with self._client() as client:
            dom_resp = await client.get("/domains", params={"name": identifier})
            dom_resp.raise_for_status()
            dom_list = dom_resp.json()
            if not isinstance(dom_list, list) or not dom_list:
                raise RuntimeError(f"Plesk domain '{identifier}' not found.")

            main_dom = dom_list[0]
            domain_id = main_dom.get("id")
            name = str(main_dom.get("name") or identifier)
            ips = main_dom.get("ip_addresses") or []
            ip_str = str(ips[0]) if isinstance(ips, list) and ips else ""

            notes: list[str] = []
            cli_cmds = await self._fetch_cli_commands(client)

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
                db_resp.raise_for_status()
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
                            )
                        )
            except Exception as exc:
                notes.append(f"Databases unavailable: {exc}")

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
            else:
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
