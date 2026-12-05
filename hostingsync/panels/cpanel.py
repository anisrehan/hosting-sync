"""cPanel / WHM panel adapter (WHM API 1 + UAPI + optional SSH)."""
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
    ForwarderInfo,
    MailboxInfo,
    ServerAuth,
)
from hostingsync.transport.ssh import probe_ssh


def _parse_disk_mb(raw: Any) -> Optional[float]:
    if raw is None:
        return None
    text = str(raw).strip().upper()
    if not text:
        return None
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)", text)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2)
    if unit == "K":
        return round(val / 1024.0, 2)
    if unit == "G":
        return round(val * 1024.0, 2)
    if unit == "T":
        return round(val * 1024.0 * 1024.0, 2)
    return round(val, 2)


class CPanelAdapter:
    """Adapter for cPanel/WHM servers supporting WHM login, API token, and optional SSH."""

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

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            verify=self.auth.verify_ssl,
            timeout=20.0,
            transport=self._transport,
            follow_redirects=False,
        )

    async def _authenticate(self, client: httpx.AsyncClient) -> tuple[str, dict[str, str], str]:
        base_host = f"https://{self.auth.host}:{self.auth.port}"
        if self.auth.auth_method == "token":
            if not self.auth.username or not self.auth.api_token:
                raise RuntimeError("WHM API token authentication requires both username and API token.")
            headers = {"Authorization": f"whm {self.auth.username}:{self.auth.api_token}"}
            return f"{base_host}/json-api", headers, f"whm_token ({self.auth.username})"

        if not self.auth.username or not self.auth.password:
            raise RuntimeError("WHM login authentication requires username and password.")

        resp = await client.post(
            f"{base_host}/login/?login_only=1",
            data={"user": self.auth.username, "pass": self.auth.password},
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"WHM login returned HTTP {resp.status_code}.")
        payload = resp.json()
        if payload.get("status") != 1 or not payload.get("security_token"):
            msg = payload.get("message") or payload.get("redirect") or "Invalid WHM credentials or 2FA enabled."
            raise RuntimeError(f"WHM login failed: {msg}")
        token_path = str(payload["security_token"]).rstrip("/")
        return f"{base_host}{token_path}/json-api", {}, f"whm_session ({self.auth.username})"

    async def _whm_call(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        headers: dict[str, str],
        func: str,
        params: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        query = {"api.version": "1", **(params or {})}
        resp = await client.get(f"{base_url}/{func}", params=query, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        meta = body.get("metadata") or {}
        if meta.get("result") == 0:
            raise RuntimeError(meta.get("reason") or f"WHM call {func} failed.")
        return body.get("data") if isinstance(body.get("data"), dict) else body

    async def _uapi_call(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        headers: dict[str, str],
        cpanel_user: str,
        module: str,
        func: str,
        params: Optional[dict[str, Any]] = None,
    ) -> Any:
        query = {
            "api.version": "1",
            "cpanel_jsonapi_user": cpanel_user,
            "cpanel_jsonapi_apiversion": "3",
            "cpanel_jsonapi_module": module,
            "cpanel_jsonapi_func": func,
            **(params or {}),
        }
        resp = await client.get(f"{base_url}/cpanel", params=query, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        result = body.get("result")
        if not isinstance(result, dict):
            result = (body.get("data") or {}).get("uapi") or {}
        if result.get("status") == 0:
            errs = result.get("errors") or ["UAPI call failed"]
            raise RuntimeError(f"{module}::{func}: {'; '.join(str(e) for e in errs)}")
        return result.get("data")

    async def probe(self) -> Capabilities:
        caps = Capabilities()
        try:
            async with self._client() as client:
                base_url, headers, auth_desc = await self._authenticate(client)
                caps.panel_reachable = True
                caps.auth_resolved_as = auth_desc

                try:
                    ver = await self._whm_call(client, base_url, headers, "version")
                    caps.panel_version = str(ver.get("version") or "")
                except Exception as exc:
                    caps.warnings.append(f"Could not read WHM version: {exc}")

                priv_dict: dict[str, Any] = {}
                try:
                    priv_data = await self._whm_call(client, base_url, headers, "myprivs")
                    raw_privs = priv_data.get("privs")
                    if isinstance(raw_privs, list) and raw_privs:
                        priv_dict = raw_privs[0] if isinstance(raw_privs[0], dict) else {}
                    elif isinstance(raw_privs, dict):
                        priv_dict = raw_privs
                except Exception as exc:
                    caps.warnings.append(f"Could not query privileges: {exc}")

                if priv_dict.get("all") == 1 or self.auth.username == "root":
                    caps.privilege_level = "root"
                elif priv_dict:
                    caps.privilege_level = "reseller"

                try:
                    await self._whm_call(client, base_url, headers, "listaccts")
                    caps.can_list_accounts = True
                except Exception as exc:
                    caps.warnings.append(f"Account listing unavailable: {exc}")

                caps.can_create_accounts = bool(
                    priv_dict.get("all") == 1 or priv_dict.get("create-acct") == 1
                )
                caps.can_manage_databases = caps.panel_reachable
                caps.can_manage_mailboxes = caps.panel_reachable
                caps.can_manage_ftp = caps.panel_reachable
                caps.can_read_dns = bool(
                    priv_dict.get("all") == 1 or priv_dict.get("edit-dns") == 1 or caps.can_list_accounts
                )
                caps.can_fileman = caps.panel_reachable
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
                "API-only mode: DB passwords will be discovered from app configs; "
                "cross-panel mailbox passwords without SSH will use configured fallback policy."
            )
        else:
            caps.tier = "unavailable"
        return caps

    async def list_accounts(self) -> list[AccountSummary]:
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            data = await self._whm_call(client, base_url, headers, "listaccts")
            accts = data.get("acct") or []
            result: list[AccountSummary] = []
            for item in accts:
                if not isinstance(item, dict):
                    continue
                result.append(
                    AccountSummary(
                        username=str(item.get("user") or ""),
                        primary_domain=str(item.get("domain") or ""),
                        email=str(item.get("email") or ""),
                        plan=str(item.get("plan") or ""),
                        ip=str(item.get("ip") or ""),
                        disk_used_mb=_parse_disk_mb(item.get("diskused")),
                        suspended=bool(int(item.get("suspended") or 0)),
                    )
                )
            return result

    async def describe_account(self, identifier: str) -> AccountDetail:
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            sum_data = await self._whm_call(
                client, base_url, headers, "accountsummary", {"user": identifier}
            )
            accts = sum_data.get("acct") or []
            if not accts:
                raise RuntimeError(f"cPanel account '{identifier}' not found.")
            acct = accts[0]
            summary = AccountSummary(
                username=str(acct.get("user") or identifier),
                primary_domain=str(acct.get("domain") or ""),
                email=str(acct.get("email") or ""),
                plan=str(acct.get("plan") or ""),
                ip=str(acct.get("ip") or ""),
                disk_used_mb=_parse_disk_mb(acct.get("diskused")),
                suspended=bool(int(acct.get("suspended") or 0)),
            )

            notes: list[str] = []
            php_by_domain: dict[str, str] = {}
            try:
                vhosts = await self._uapi_call(
                    client, base_url, headers, summary.username,
                    "LangPHP", "php_get_vhost_versions",
                )
                if isinstance(vhosts, list):
                    for vh in vhosts:
                        if isinstance(vh, dict) and vh.get("vhost"):
                            php_by_domain[str(vh["vhost"])] = str(vh.get("version") or "")
            except Exception as exc:
                notes.append(f"PHP versions unavailable: {exc}")

            domains: list[DomainInfo] = []
            try:
                dom_data = await self._uapi_call(
                    client, base_url, headers, summary.username, "DomainInfo", "domains_data"
                )
                if isinstance(dom_data, dict):
                    main_dom = dom_data.get("main_domain")
                    if isinstance(main_dom, dict) and main_dom.get("domain"):
                        dname = str(main_dom["domain"])
                        domains.append(
                            DomainInfo(
                                name=dname,
                                role="primary",
                                docroot=str(main_dom.get("documentroot") or ""),
                                php_version=php_by_domain.get(dname, ""),
                            )
                        )
                    for key, role in (
                        ("addon_domains", "addon"),
                        ("sub_domains", "subdomain"),
                        ("parked_domains", "alias"),
                    ):
                        for item in dom_data.get(key) or []:
                            if isinstance(item, dict) and item.get("domain"):
                                dname = str(item["domain"])
                                domains.append(
                                    DomainInfo(
                                        name=dname,
                                        role=role,  # type: ignore[arg-type]
                                        docroot=str(item.get("documentroot") or ""),
                                        php_version=php_by_domain.get(dname, ""),
                                    )
                                )
            except Exception as exc:
                notes.append(f"Domain details unavailable: {exc}")

            if not domains and summary.primary_domain:
                domains.append(
                    DomainInfo(
                        name=summary.primary_domain,
                        role="primary",
                        php_version=php_by_domain.get(summary.primary_domain, ""),
                    )
                )

            databases: list[DatabaseInfo] = []
            try:
                db_list = await self._uapi_call(
                    client, base_url, headers, summary.username, "Mysql", "list_databases"
                )
                for db_item in (db_list or []):
                    if not isinstance(db_item, dict):
                        continue
                    dbname = str(db_item.get("database") or db_item.get("db") or "")
                    if not dbname:
                        continue
                    users_raw = db_item.get("users") or []
                    db_users: list[DatabaseUser] = []
                    for u in users_raw:
                        uname = str(u.get("user") if isinstance(u, dict) else u)
                        privs: list[str] = []
                        try:
                            priv_resp = await self._uapi_call(
                                client, base_url, headers, summary.username,
                                "Mysql", "get_privileges_on_database",
                                {"user": uname, "database": dbname},
                            )
                            if isinstance(priv_resp, list):
                                privs = [str(p) for p in priv_resp]
                        except Exception:
                            pass
                        db_users.append(DatabaseUser(username=uname, privileges=privs))
                    size_val = db_item.get("disk_usage")
                    databases.append(
                        DatabaseInfo(
                            name=dbname,
                            size_bytes=int(size_val) if size_val is not None else None,
                            users=db_users,
                        )
                    )
            except Exception as exc:
                notes.append(f"Database details unavailable: {exc}")

            mailboxes: list[MailboxInfo] = []
            try:
                pops = await self._uapi_call(
                    client, base_url, headers, summary.username, "Email", "list_pops_with_disk"
                )
                for pop in (pops or []):
                    if not isinstance(pop, dict):
                        continue
                    email_addr = str(pop.get("email") or "")
                    if not email_addr or email_addr == summary.username:
                        continue
                    quota_raw = pop.get("_diskquota") or pop.get("diskquota")
                    used_raw = pop.get("_diskused") or pop.get("diskused")
                    quota_mb = None
                    if quota_raw not in (None, "", "unlimited", 0, "0"):
                        try:
                            quota_mb = int(int(quota_raw) / (1024 * 1024)) if int(quota_raw) > 100000 else int(quota_raw)
                        except Exception:
                            quota_mb = None
                    used_bytes = None
                    if used_raw not in (None, ""):
                        try:
                            used_bytes = int(float(used_raw))
                        except Exception:
                            used_bytes = None
                    mailboxes.append(
                        MailboxInfo(
                            email=email_addr,
                            quota_mb=quota_mb,
                            used_bytes=used_bytes,
                            has_password_hash=True,
                        )
                    )
            except Exception as exc:
                notes.append(f"Mailbox listing unavailable: {exc}")

            forwarders: list[ForwarderInfo] = []
            try:
                fwds = await self._uapi_call(
                    client, base_url, headers, summary.username, "Email", "list_forwarders"
                )
                for f in (fwds or []):
                    if isinstance(f, dict) and f.get("dest") and f.get("forward"):
                        forwarders.append(
                            ForwarderInfo(source=str(f["dest"]), destination=str(f["forward"]))
                        )
            except Exception as exc:
                notes.append(f"Forwarders unavailable: {exc}")

            dns_records: list[DnsRecord] = []
            if summary.primary_domain:
                try:
                    zone_data = await self._whm_call(
                        client, base_url, headers, "dumpzone", {"domain": summary.primary_domain}
                    )
                    zones = zone_data.get("zone") or []
                    records = zones[0].get("record") or [] if zones and isinstance(zones[0], dict) else []
                    for rec in records:
                        if not isinstance(rec, dict):
                            continue
                        rtype = str(rec.get("type") or "").upper()
                        if not rtype or rtype.startswith(":") or rtype == "SOA":
                            continue
                        val = (
                            rec.get("address")
                            or rec.get("cname")
                            or rec.get("exchange")
                            or rec.get("nsdname")
                            or rec.get("txtdata")
                            or rec.get("record")
                            or ""
                        )
                        prio = rec.get("preference")
                        dns_records.append(
                            DnsRecord(
                                name=str(rec.get("name") or summary.primary_domain),
                                rtype=rtype,
                                value=str(val),
                                ttl=int(rec.get("ttl") or 3600),
                                priority=int(prio) if prio is not None else None,
                            )
                        )
                except Exception as exc:
                    notes.append(f"DNS zone unavailable: {exc}")

            return AccountDetail(
                summary=summary,
                domains=domains,
                databases=databases,
                mailboxes=mailboxes,
                forwarders=forwarders,
                dns_records=dns_records,
                notes=notes,
            )
