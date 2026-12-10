"""cPanel / WHM panel adapter (WHM API 1 + UAPI + optional SSH)."""
import asyncio
import posixpath
import re
import secrets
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
    FtpCredentials,
    HostingPlan,
    MailboxInfo,
    ServerAuth,
)
from hostingsync.transport.ssh import probe_ssh


def _priv_true(val: Any) -> bool:
    return val in (1, "1", True, "true", "yes")


def _normalize_homedir(docroot: str) -> str:
    raw = (docroot or "").strip()
    return re.sub(r"^/home[^/]*/[^/]+/?", "", raw).lstrip("/") or "public_html"


def _resolve_webroot_target(docroot: str, rel_path: str) -> tuple[str, str]:
    base_dir = _normalize_homedir(docroot)
    clean_rel = rel_path.lstrip("/")
    sub_dir = posixpath.dirname(clean_rel)
    fname = posixpath.basename(clean_rel)
    target_dir = posixpath.join(base_dir, sub_dir) if sub_dir else base_dir
    return target_dir, fname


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


def _cpanel_prefixed(account_id: str, raw_name: str, max_len: int) -> str:
    prefix = f"{account_id}_"
    clean = re.sub(r"[^A-Za-z0-9_]", "_", raw_name)
    if not clean.startswith(prefix):
        clean = f"{prefix}{clean}"
    return clean[:max_len]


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

    def _client(self, timeout: float = 30.0) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            verify=self.auth.verify_ssl,
            timeout=httpx.Timeout(connect=30.0, read=timeout, write=30.0, pool=30.0),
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
        method: str = "GET",
    ) -> Any:
        query = {
            "api.version": "1",
            "cpanel_jsonapi_user": cpanel_user,
            "cpanel_jsonapi_apiversion": "3",
            "cpanel_jsonapi_module": module,
            "cpanel_jsonapi_func": func,
            **(params or {}),
        }
        if method.upper() == "POST":
            resp = await client.post(f"{base_url}/cpanel", data=query, headers=headers)
        else:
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
                    raw_privs = priv_data.get("privileges") or priv_data.get("privs")
                    if isinstance(raw_privs, list) and raw_privs:
                        priv_dict = raw_privs[0] if isinstance(raw_privs[0], dict) else {}
                    elif isinstance(raw_privs, dict):
                        priv_dict = raw_privs
                except Exception as exc:
                    caps.warnings.append(f"Could not query privileges: {exc}")

                if _priv_true(priv_dict.get("all")) or self.auth.username == "root":
                    caps.privilege_level = "root"
                elif priv_dict:
                    caps.privilege_level = "reseller"

                try:
                    await self._whm_call(client, base_url, headers, "listaccts")
                    caps.can_list_accounts = True
                except Exception as exc:
                    caps.warnings.append(f"Account listing unavailable: {exc}")

                caps.can_create_accounts = bool(
                    _priv_true(priv_dict.get("all")) or _priv_true(priv_dict.get("create-acct"))
                )
                caps.can_manage_databases = caps.panel_reachable
                caps.can_manage_mailboxes = caps.panel_reachable
                caps.can_manage_ftp = caps.panel_reachable
                caps.can_read_dns = bool(
                    _priv_true(priv_dict.get("all"))
                    or _priv_true(priv_dict.get("edit-dns"))
                    or caps.can_list_accounts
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

    async def list_plans(self) -> list[str]:
        return [plan.name for plan in await self.list_plan_details()]

    async def list_plan_details(self) -> list[HostingPlan]:
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            data = await self._whm_call(client, base_url, headers, "listpkgs")
            pkgs = data.get("pkg") or []
        plans = []
        for pkg in pkgs:
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            quota = pkg.get("QUOTA", pkg.get("quota"))
            unlimited = str(quota).strip().lower() in {"0", "unlimited"}
            plans.append(HostingPlan(
                name=str(pkg["name"]), disk_quota_mb=None if unlimited else _parse_disk_mb(quota),
                unlimited=unlimited,
            ))
        return plans

    async def get_server_ip(self) -> str:
        import ipaddress

        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            shared_ip = ""
            try:
                data = await self._whm_call(client, base_url, headers, "get_shared_ip")
                if data.get("ip"):
                    shared_ip = str(data["ip"])
                    if not ipaddress.ip_address(shared_ip).is_private:
                        return shared_ip
            except Exception:
                pass
            try:
                accts = await self._whm_call(client, base_url, headers, "listaccts")
                for acct in accts.get("acct") or []:
                    if isinstance(acct, dict) and acct.get("ip"):
                        acct_ip = str(acct["ip"])
                        if not ipaddress.ip_address(acct_ip).is_private:
                            return acct_ip
                        shared_ip = shared_ip or acct_ip
            except Exception:
                pass
            return shared_ip

    async def get_account_free_bytes(self, account_id: str) -> Optional[int]:
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            data = await self._whm_call(client, base_url, headers, "accountsummary", {"user": account_id})
        account = next(iter(data.get("acct") or []), {})
        used = _parse_disk_mb(account.get("diskused"))
        limit = _parse_disk_mb(account.get("disklimit"))
        if used is None or limit is None:
            return None
        return max(0, int((limit - used) * 1024 * 1024))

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
                            table_count=(
                                int(db_item["table_count"]) if str(db_item.get("table_count")).isdigit() else None
                            ),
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

    # ------------------------------------------------------------------
    # Write-side provisioning methods
    # ------------------------------------------------------------------
    async def create_account(
        self,
        username: str,
        domain: str,
        password: str,
        plan: str,
        email: str = "",
    ) -> dict:
        async with self._client(timeout=180.0) as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                existing = await self._whm_call(
                    client, base_url, headers, "accountsummary", {"user": username}
                )
                if existing.get("acct"):
                    return {"created": False, "existing": True, "username": username}
            except Exception:
                pass

            params: dict[str, Any] = {
                "username": username,
                "domain": domain,
                "password": password,
            }
            if plan:
                params["plan"] = plan
            if email:
                params["contactemail"] = email

            try:
                await self._whm_call(client, base_url, headers, "createacct", params)
                return {"created": True, "existing": False, "username": username}
            except httpx.ReadTimeout:
                for attempt in range(3):
                    if attempt > 0:
                        await asyncio.sleep(3)
                    try:
                        async with self._client() as poll_client:
                            p_base, p_headers, _ = await self._authenticate(poll_client)
                            existing = await self._whm_call(
                                poll_client, p_base, p_headers, "accountsummary", {"user": username}
                            )
                            if existing.get("acct"):
                                return {
                                    "created": True,
                                    "existing": False,
                                    "username": username,
                                    "verified_after_timeout": True,
                                }
                    except Exception:
                        pass
                raise RuntimeError(
                    f"WHM createacct timed out waiting for response and account '{username}' was not found on target."
                )

    async def create_database(self, account_id: str, db_name: str) -> str:
        target_db = _cpanel_prefixed(account_id, db_name, 63)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Mysql", "create_database", {"name": target_db},
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower():
                    raise
        return target_db

    async def create_db_user(self, account_id: str, db_user: str, password: str) -> str:
        target_user = _cpanel_prefixed(account_id, db_user, 32)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Mysql", "create_user", {"name": target_user, "password": password},
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower():
                    raise
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Mysql", "set_password", {"user": target_user, "password": password},
                )
        return target_user

    async def grant_db_user(
        self,
        account_id: str,
        db_name: str,
        db_user: str,
        privileges: list[str],
    ) -> None:
        if not privileges or any(p.upper() in ("ALL", "ALL PRIVILEGES") for p in privileges):
            priv_str = "ALL PRIVILEGES"
        else:
            priv_str = ",".join(privileges)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            await self._uapi_call(
                client, base_url, headers, account_id,
                "Mysql", "set_privileges_on_database",
                {"user": db_user, "database": db_name, "privileges": priv_str},
            )

    async def create_mailbox(
        self,
        account_id: str,
        email_addr: str,
        password: str = "",
        password_hash: str = "",
        quota_mb: Optional[int] = None,
    ) -> None:
        local, domain = email_addr.split("@", 1)
        params: dict[str, Any] = {
            "email": local,
            "domain": domain,
            "quota": str(quota_mb if quota_mb is not None else 0),
        }
        if password_hash:
            params["password_hash"] = password_hash
        else:
            params["password"] = password

        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Email", "add_pop", params,
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower():
                    raise

    async def create_forwarder(self, account_id: str, source: str, destination: str) -> None:
        local, domain = source.split("@", 1)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Email", "add_forwarder",
                    {"domain": domain, "email": local, "fwdopt": "fwd", "fwdemail": destination},
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower():
                    raise

    async def create_temp_ftp(
        self, account_id: str, domain: str = "", docroot: str = ""
    ) -> FtpCredentials:
        suffix = f"hs{secrets.token_hex(4)}"
        pwd = secrets.token_urlsafe(18)
        homedir = _normalize_homedir(docroot)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            target_domain = domain
            if not target_domain:
                sum_data = await self._whm_call(
                    client, base_url, headers, "accountsummary", {"user": account_id}
                )
                accts = sum_data.get("acct") or []
                target_domain = str(accts[0].get("domain") or "") if accts else ""

            params: dict[str, Any] = {
                "user": suffix,
                "pass": pwd,
                "homedir": homedir,
                "quota": "0",
            }
            if target_domain:
                params["domain"] = target_domain
            await self._uapi_call(
                client, base_url, headers, account_id, "Ftp", "add_ftp", params
            )
            full_user = f"{suffix}@{target_domain}" if target_domain else suffix
            return FtpCredentials(
                host=self.auth.host,
                port=21,
                username=full_user,
                password=pwd,
                root_path=".",
                use_tls=True,
                temporary=True,
            )

    async def delete_temp_ftp(
        self, account_id: str, ftp_user: str, domain: str = ""
    ) -> None:
        user_part, dom_part = ftp_user.split("@", 1) if "@" in ftp_user else (ftp_user, domain)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client, base_url, headers, account_id,
                    "Ftp", "delete_ftp",
                    {"user": user_part, "domain": dom_part, "destroy": "0"},
                )
            except Exception:
                pass

    async def write_webroot_file(
        self, account_id: str, rel_path: str, content: str, docroot: str = ""
    ) -> None:
        target_dir, fname = _resolve_webroot_target(docroot, rel_path)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            await self._uapi_call(
                client,
                base_url,
                headers,
                account_id,
                "Fileman",
                "save_file_content",
                {
                    "dir": target_dir,
                    "file": fname,
                    "content": content,
                    "from_charset": "UTF-8",
                    "to_charset": "UTF-8",
                },
                method="POST",
            )

    async def read_webroot_file(
        self, account_id: str, rel_path: str, docroot: str = ""
    ) -> str:
        target_dir, fname = _resolve_webroot_target(docroot, rel_path)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            res = await self._uapi_call(
                client,
                base_url,
                headers,
                account_id,
                "Fileman",
                "get_file_content",
                {"dir": target_dir, "file": fname},
                method="POST",
            )
            return str((res or {}).get("content") or "")

    async def delete_webroot_file(
        self, account_id: str, rel_path: str, docroot: str = ""
    ) -> None:
        target_dir, fname = _resolve_webroot_target(docroot, rel_path)
        async with self._client() as client:
            base_url, headers, _ = await self._authenticate(client)
            try:
                await self._uapi_call(
                    client,
                    base_url,
                    headers,
                    account_id,
                    "Fileman",
                    "trash",
                    {"path": posixpath.join(target_dir, fname)},
                    method="POST",
                )
            except Exception:
                pass
