"""FastAPI application factory and routes for hosting-sync."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from hostingsync import __version__
from hostingsync.core.auth import (
    create_csrf_token,
    create_session_token,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)
from hostingsync.core.models import ServerAuth, SshConfig
from hostingsync.core.orchestrator import MigrationOrchestrator
from hostingsync.core.state import StateStore
from hostingsync.dns.cutover import check_propagation
from hostingsync.panels.base import PanelAdapter, get_adapter

_WEB_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _WEB_DIR / "templates"
_STATIC_DIR = _WEB_DIR / "static"
_SESSION_COOKIE = "hs_session"


def create_app(
    db_path: Optional[Path] = None,
    adapter_factory: Optional[Callable[[ServerAuth], PanelAdapter]] = None,
    orchestrator: Optional[MigrationOrchestrator] = None,
) -> FastAPI:
    """Create and configure the hosting-sync FastAPI web application."""
    store = StateStore(db_path=db_path)
    store.recover_interrupted_jobs()
    make_adapter = adapter_factory or (lambda auth: get_adapter(auth))
    orch = orchestrator or MigrationOrchestrator(store=store, adapter_factory=make_adapter)

    # Optional headless admin bootstrap
    env_user = os.environ.get("HOSTING_SYNC_ADMIN_USER", "").strip()
    env_pass = os.environ.get("HOSTING_SYNC_ADMIN_PASS", "")
    if not store.has_users() and env_user and env_pass:
        store.create_user(env_user, env_pass)

    app = FastAPI(title="hosting-sync", version=__version__)
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    templates.env.globals["asset_revision"] = hashlib.sha256(
        (_STATIC_DIR / "app.css").read_bytes() + (_STATIC_DIR / "app.js").read_bytes()
    ).hexdigest()[:12]
    app.state.store = store
    app.state.orchestrator = orch

    def _signing_key() -> bytes:
        return store.crypto.get_signing_key()

    def _session_user(request: Request) -> Optional[dict]:
        raw_cookie = request.cookies.get(_SESSION_COOKIE, "")
        if not raw_cookie:
            return None
        claims = verify_session_token(raw_cookie, _signing_key())
        if not claims:
            return None
        claims["raw_token"] = raw_cookie
        claims["csrf_token"] = create_csrf_token(raw_cookie, _signing_key())
        return claims

    def _auth_redirect(request: Request) -> Optional[RedirectResponse]:
        if not store.has_users():
            return RedirectResponse("/setup", status_code=status.HTTP_303_SEE_OTHER)
        if _session_user(request) is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        return None

    def _require_csrf(request: Request, session: dict, submitted_token: str) -> None:
        token = submitted_token or request.headers.get("X-CSRF-Token", "")
        if not verify_csrf_token(session["raw_token"], token, _signing_key()):
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")

    def _render(request: Request, template: str, ctx: dict, status_code: int = 200) -> HTMLResponse:
        session = _session_user(request)
        base_ctx = {
            "request": request,
            "version": __version__,
            "current_user": session["username"] if session else None,
            "csrf_token": session["csrf_token"] if session else "",
            **ctx,
        }
        return templates.TemplateResponse(request, template, base_ctx, status_code=status_code)

    # ------------------------------------------------------------------
    # Setup & Authentication
    # ------------------------------------------------------------------
    @app.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request):
        if store.has_users():
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        return _render(request, "setup.html", {"error": ""})

    @app.post("/setup", response_class=HTMLResponse)
    async def setup_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        confirm_password: str = Form(...),
    ):
        if store.has_users():
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        username = username.strip()
        if len(username) < 2:
            return _render(request, "setup.html", {"error": "Username must be at least 2 characters."}, 400)
        if len(password) < 8:
            return _render(request, "setup.html", {"error": "Password must be at least 8 characters."}, 400)
        if password != confirm_password:
            return _render(request, "setup.html", {"error": "Passwords do not match."}, 400)

        uid = store.create_user(username, password)
        token = create_session_token(uid, username, _signing_key())
        resp = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(_SESSION_COOKIE, token, httponly=True, samesite="lax")
        return resp

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        if not store.has_users():
            return RedirectResponse("/setup", status_code=status.HTTP_303_SEE_OTHER)
        if _session_user(request):
            return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        return _render(request, "login.html", {"error": ""})

    @app.post("/login", response_class=HTMLResponse)
    async def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ):
        if not store.has_users():
            return RedirectResponse("/setup", status_code=status.HTTP_303_SEE_OTHER)
        user = store.authenticate_user(username, password)
        if not user:
            return _render(request, "login.html", {"error": "Invalid username or password."}, 401)
        token = create_session_token(user["id"], user["username"], _signing_key())
        resp = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(_SESSION_COOKIE, token, httponly=True, samesite="lax")
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf_token: str = Form("")):
        session = _session_user(request)
        if session:
            _require_csrf(request, session, csrf_token)
        resp = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        resp.delete_cookie(_SESSION_COOKIE)
        return resp

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        redir = _auth_redirect(request)
        if redir:
            return redir
        servers = store.list_servers()
        policy = store.get_password_fallback_policy()
        jobs = store.list_migration_jobs()[:5]
        return _render(
            request,
            "dashboard.html",
            {
                "active_nav": "dashboard",
                "servers": servers,
                "policy": policy,
                "jobs": jobs,
            },
        )

    # ------------------------------------------------------------------
    # Server Profiles
    # ------------------------------------------------------------------
    def _parse_server_auth(
        panel_type: str,
        host: str,
        port: int,
        verify_ssl: Optional[str],
        auth_method: str,
        username: str,
        password: str,
        api_token: str,
        ssh_enabled: Optional[str],
        ssh_host: str,
        ssh_port: int,
        ssh_username: str,
        ssh_auth_type: str,
        ssh_password: str,
        ssh_private_key: str,
    ) -> ServerAuth:
        return ServerAuth(
            panel_type="plesk" if panel_type == "plesk" else "cpanel",
            host=host.strip(),
            port=int(port),
            verify_ssl=bool(verify_ssl),
            auth_method="token" if auth_method == "token" else "login",
            username=username.strip(),
            password=password,
            api_token=api_token.strip(),
            ssh=SshConfig(
                enabled=bool(ssh_enabled),
                host=ssh_host.strip(),
                port=int(ssh_port or 22),
                username=ssh_username.strip() or "root",
                auth_type="key" if ssh_auth_type == "key" else "password",
                password=ssh_password,
                private_key=ssh_private_key.strip(),
            ),
        )

    @app.get("/servers", response_class=HTMLResponse)
    async def servers_page(request: Request, notice: str = "", error: str = ""):
        redir = _auth_redirect(request)
        if redir:
            return redir
        servers = store.list_servers()
        return _render(
            request,
            "servers.html",
            {
                "active_nav": "servers",
                "servers": servers,
                "notice": notice,
                "error": error,
            },
        )

    @app.post("/servers")
    async def create_server_route(
        request: Request,
        csrf_token: str = Form(""),
        name: str = Form(...),
        panel_type: str = Form(...),
        host: str = Form(...),
        port: int = Form(2087),
        verify_ssl: Optional[str] = Form(None),
        auth_method: str = Form("login"),
        username: str = Form(""),
        password: str = Form(""),
        api_token: str = Form(""),
        ssh_enabled: Optional[str] = Form(None),
        ssh_host: str = Form(""),
        ssh_port: int = Form(22),
        ssh_username: str = Form("root"),
        ssh_auth_type: str = Form("password"),
        ssh_password: str = Form(""),
        ssh_private_key: str = Form(""),
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)

        auth = _parse_server_auth(
            panel_type, host, port, verify_ssl, auth_method,
            username, password, api_token,
            ssh_enabled, ssh_host, ssh_port, ssh_username,
            ssh_auth_type, ssh_password, ssh_private_key,
        )
        store.create_server(name, auth)
        return RedirectResponse(
            f"/servers?notice={quote('Server profile saved.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/servers/{server_id}/edit")
    async def edit_server_route(
        request: Request,
        server_id: int,
        csrf_token: str = Form(""),
        name: str = Form(...),
        panel_type: str = Form(...),
        host: str = Form(...),
        port: int = Form(2087),
        verify_ssl: Optional[str] = Form(None),
        auth_method: str = Form("login"),
        username: str = Form(""),
        password: str = Form(""),
        api_token: str = Form(""),
        ssh_enabled: Optional[str] = Form(None),
        ssh_host: str = Form(""),
        ssh_port: int = Form(22),
        ssh_username: str = Form("root"),
        ssh_auth_type: str = Form("password"),
        ssh_password: str = Form(""),
        ssh_private_key: str = Form(""),
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)

        auth = _parse_server_auth(
            panel_type, host, port, verify_ssl, auth_method,
            username, password, api_token,
            ssh_enabled, ssh_host, ssh_port, ssh_username,
            ssh_auth_type, ssh_password, ssh_private_key,
        )
        if not store.update_server(server_id, name, auth):
            raise HTTPException(status_code=404, detail="Server not found.")
        return RedirectResponse(
            f"/servers?notice={quote('Server profile updated.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/servers/{server_id}/delete")
    async def delete_server_route(
        request: Request,
        server_id: int,
        csrf_token: str = Form(""),
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        store.delete_server(server_id)
        return RedirectResponse(
            f"/servers?notice={quote('Server profile deleted.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/api/servers/{server_id}/probe", response_class=JSONResponse)
    async def probe_server_api(request: Request, server_id: int):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        _require_csrf(request, session, "")

        srv = store.get_server(server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found.")

        caps = await make_adapter(srv.auth).probe()
        store.save_server_capabilities(server_id, caps)
        return JSONResponse(caps.model_dump())

    # ------------------------------------------------------------------
    # Live Account Browser & Inspector (Read-Only)
    # ------------------------------------------------------------------
    @app.get("/servers/{server_id}/accounts", response_class=HTMLResponse)
    async def server_accounts(request: Request, server_id: int):
        redir = _auth_redirect(request)
        if redir:
            return redir
        srv = store.get_server(server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found.")

        accounts = []
        error = ""
        try:
            accounts = await make_adapter(srv.auth).list_accounts()
        except Exception as exc:
            error = str(exc)

        return _render(
            request,
            "accounts.html",
            {
                "active_nav": "servers",
                "server": srv,
                "accounts": accounts,
                "error": error,
            },
        )

    @app.get("/servers/{server_id}/accounts/{identifier:path}", response_class=HTMLResponse)
    async def account_detail(request: Request, server_id: int, identifier: str):
        redir = _auth_redirect(request)
        if redir:
            return redir
        srv = store.get_server(server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found.")

        detail = None
        error = ""
        try:
            detail = await make_adapter(srv.auth).describe_account(identifier)
        except Exception as exc:
            error = str(exc)

        return _render(
            request,
            "account_detail.html",
            {
                "active_nav": "servers",
                "server": srv,
                "identifier": identifier,
                "detail": detail,
                "error": error,
            },
        )

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request, notice: str = "", error: str = ""):
        redir = _auth_redirect(request)
        if redir:
            return redir
        return _render(
            request,
            "settings.html",
            {
                "active_nav": "settings",
                "policy": store.get_password_fallback_policy(),
                "notice": notice,
                "error": error,
            },
        )

    @app.post("/settings", response_class=HTMLResponse)
    async def settings_submit(
        request: Request,
        csrf_token: str = Form(""),
        password_fallback_policy: str = Form("pause_and_ask"),
        current_password: str = Form(""),
        new_password: str = Form(""),
        confirm_password: str = Form(""),
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)

        policy_val = "auto_generate" if password_fallback_policy == "auto_generate" else "pause_and_ask"
        store.set_setting("password_fallback_policy", policy_val)

        if current_password or new_password or confirm_password:
            user = store.authenticate_user(session["username"], current_password)
            if not user:
                return _render(
                    request,
                    "settings.html",
                    {
                        "active_nav": "settings",
                        "policy": policy_val,
                        "notice": "",
                        "error": "Current password is incorrect.",
                    },
                    400,
                )
            if len(new_password) < 8 or new_password != confirm_password:
                return _render(
                    request,
                    "settings.html",
                    {
                        "active_nav": "settings",
                        "policy": policy_val,
                        "notice": "",
                        "error": "New password must be at least 8 characters and match confirmation.",
                    },
                    400,
                )
            store.update_user_password(user["id"], new_password)

        return RedirectResponse(
            f"/settings?notice={quote('Settings saved.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    # ------------------------------------------------------------------
    # Server JSON helpers for Migration Wizard
    # ------------------------------------------------------------------
    @app.get("/api/servers/{server_id}/accounts-json", response_class=JSONResponse)
    async def server_accounts_json(request: Request, server_id: int):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        srv = store.get_server(server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found.")
        try:
            accts = await make_adapter(srv.auth).list_accounts()
            return JSONResponse(
                [
                    {
                        "identifier": a.primary_domain if srv.auth.panel_type == "plesk" else a.username,
                        "username": a.username,
                        "hosting_username": a.hosting_username,
                        "domain": a.primary_domain,
                        "plan": a.plan,
                        "disk_used_mb": a.disk_used_mb,
                        "suspended": a.suspended,
                    }
                    for a in accts
                ]
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))

    @app.get("/api/servers/{server_id}/plans-json", response_class=JSONResponse)
    async def server_plans_json(request: Request, server_id: int, details: bool = False):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        srv = store.get_server(server_id)
        if not srv:
            raise HTTPException(status_code=404, detail="Server not found.")
        try:
            adapter = make_adapter(srv.auth)
            if details and hasattr(adapter, "list_plan_details"):
                plans = await adapter.list_plan_details()
                return JSONResponse([
                    {"name": p.name, "disk_quota_mb": p.disk_quota_mb, "unlimited": p.unlimited}
                    for p in plans
                ])
            names = await adapter.list_plans()
            return JSONResponse(
                [{"name": name, "disk_quota_mb": None, "unlimited": False} for name in names] if details else names
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))

    # ------------------------------------------------------------------
    # Migrations (Dry-Run Plan, Runner, Verification, DNS Cutover)
    # ------------------------------------------------------------------
    @app.get("/migrations", response_class=HTMLResponse)
    async def migrations_list(request: Request, notice: str = ""):
        redir = _auth_redirect(request)
        if redir:
            return redir
        servers_by_id = {s.id: s for s in store.list_servers()}
        jobs = store.list_migration_jobs()
        return _render(
            request,
            "migrations.html",
            {
                "active_nav": "migrations",
                "jobs": jobs,
                "servers_by_id": servers_by_id,
                "notice": notice,
            },
        )

    @app.get("/migrations/new", response_class=HTMLResponse)
    async def migration_new_page(request: Request, error: str = ""):
        redir = _auth_redirect(request)
        if redir:
            return redir
        servers = store.list_servers()
        policy = store.get_password_fallback_policy()
        return _render(
            request,
            "migration_new.html",
            {
                "active_nav": "migrations",
                "servers": servers,
                "policy": policy,
                "error": error,
            },
        )

    @app.post("/migrations/new", response_class=HTMLResponse)
    async def migration_new_submit(
        request: Request,
        csrf_token: str = Form(""),
        source_server_id: int = Form(...),
        source_account: str = Form(...),
        target_server_id: int = Form(...),
        target_username: str = Form(...),
        target_domain: str = Form(...),
        target_plan: str = Form(""),
        password_policy: str = Form("pause_and_ask"),
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)

        policy_val = "auto_generate" if password_policy == "auto_generate" else "pause_and_ask"
        try:
            job_id = await orch.build_plan(
                source_server_id=source_server_id,
                target_server_id=target_server_id,
                source_account=source_account.strip(),
                target_username=target_username.strip(),
                target_domain=target_domain.strip(),
                target_plan=target_plan.strip(),
                password_policy=policy_val,
            )
            return RedirectResponse(
                f"/migrations/{job_id}/plan",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        except Exception as exc:
            return _render(
                request,
                "migration_new.html",
                {
                    "active_nav": "migrations",
                    "servers": store.list_servers(),
                    "policy": policy_val,
                    "form_values": {
                        "source_server_id": source_server_id, "target_server_id": target_server_id,
                        "source_account": source_account, "target_username": target_username,
                        "target_domain": target_domain, "target_plan": target_plan,
                    },
                    "error": f"Could not build migration plan: {exc}",
                },
                400,
            )

    @app.get("/migrations/{job_id}/plan", response_class=HTMLResponse)
    async def migration_plan_page(request: Request, job_id: int, notice: str = ""):
        redir = _auth_redirect(request)
        if redir:
            return redir
        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")
        src_srv = store.get_server(job.source_server_id)
        dst_srv = store.get_server(job.target_server_id)
        return _render(
            request,
            "migration_plan.html",
            {
                "active_nav": "migrations",
                "job": job,
                "src_srv": src_srv,
                "dst_srv": dst_srv,
                "notice": notice,
            },
        )

    @app.post("/migrations/{job_id}/credentials")
    async def migration_save_credentials(request: Request, job_id: int):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        form = await request.form()
        _require_csrf(request, session, str(form.get("csrf_token") or ""))

        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")

        if orch.is_running(job_id):
            return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)
        creds = dict(job.credentials_map)
        creds.setdefault("db_passwords", {})
        creds.setdefault("mailboxes", {})

        for k, v in form.items():
            val = str(v)
            if not val:
                continue
            if k.startswith("db_pw_"):
                uname = k[6:]
                creds["db_passwords"][uname] = val
            elif k.startswith("mb_pw_"):
                email_addr = k[6:]
                entry = dict(creds["mailboxes"].get(email_addr) or {})
                entry["src_password"] = val
                entry["dst_password"] = val
                creds["mailboxes"][email_addr] = entry

        csv_text = str(form.get("mailbox_csv") or "").strip()
        if csv_text:
            for line in csv_text.splitlines():
                parts = [p.strip() for p in line.split(",", 1)]
                if len(parts) == 2 and "@" in parts[0] and parts[1]:
                    entry = dict(creds["mailboxes"].get(parts[0]) or {})
                    entry["src_password"] = parts[1]
                    entry["dst_password"] = parts[1]
                    creds["mailboxes"][parts[0]] = entry

        waiting = creds.pop("waiting_for", None) or {}
        continue_available = form.get("continue_available") == "1"
        if job.status == "waiting_input" and job.plan:
            detail = job.plan.source_detail
            if waiting.get("type") == "db":
                items = set(waiting["items"])
                selectable = set(waiting.get("unavailable_databases", []))
                selectable.update(db.name for db in detail.databases
                                  if not db.is_empty and any(u.username in items for u in db.users))
                skipped = set(creds.get("skip_databases", []))
                creds["skip_databases"] = sorted(skipped | (set(form.getlist("skip_db")) & selectable))
                if continue_available:
                    creds["use_available_db_passwords"] = True
            elif waiting.get("type") == "mailbox":
                items = set(waiting["items"])
                skipped = set(creds.get("skip_mailboxes", [])) | (set(form.getlist("skip_mailbox")) & items)
                if continue_available:
                    skipped.update(email for email in items if not any(
                        (creds["mailboxes"].get(email) or {}).get(field)
                        for field in ("src_password", "dst_password", "password_hash")
                    ))
                creds["skip_mailboxes"] = sorted(skipped)
        store.save_migration_credentials(job_id, creds)

        if str(form.get("resume") or "") == "1" or job.status == "waiting_input":
            for s in store.get_steps(job_id):
                if s.status == "waiting_input" and s.step_name != "dns_cutover":
                    store.update_step(job_id, s.step_name, status="pending", message="Credential choices saved")
            orch.start_job(job_id)
            return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

        return RedirectResponse(
            f"/migrations/{job_id}/plan?notice={quote('Credentials saved.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/migrations/{job_id}/start")
    async def migration_start(request: Request, job_id: int, csrf_token: str = Form("")):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.start_job(job_id)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/stop")
    async def migration_stop(request: Request, job_id: int, csrf_token: str = Form("")):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.stop_job(job_id)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/retry/{step_name}")
    async def migration_retry_step(
        request: Request, job_id: int, step_name: str, csrf_token: str = Form(""), use_ftps: bool = Form(False)
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.retry_step(job_id, step_name, use_ftps=use_ftps)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/skip/{step_name}")
    async def migration_skip_step(request: Request, job_id: int, step_name: str, csrf_token: str = Form("")):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.skip_step(job_id, step_name)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/delta-sync")
    async def migration_delta_sync(
        request: Request, job_id: int, csrf_token: str = Form(""), mail_only: bool = Form(False)
    ):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.run_delta_sync(job_id, mail_only=mail_only)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/complete")
    async def migration_complete(request: Request, job_id: int, csrf_token: str = Form("")):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.mark_complete(job_id)
        return RedirectResponse(f"/migrations/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/migrations/{job_id}/delete")
    async def migration_delete(request: Request, job_id: int, csrf_token: str = Form("")):
        session = _session_user(request)
        if not session:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        _require_csrf(request, session, csrf_token)
        orch.stop_job(job_id)
        store.delete_migration_job(job_id)
        return RedirectResponse(
            f"/migrations?notice={quote('Migration job deleted.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.get("/migrations/{job_id}", response_class=HTMLResponse)
    async def migration_run_page(request: Request, job_id: int):
        redir = _auth_redirect(request)
        if redir:
            return redir
        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")
        steps = store.get_steps(job_id)
        logs = store.get_logs(job_id)
        src_srv = store.get_server(job.source_server_id)
        dst_srv = store.get_server(job.target_server_id)
        return _render(
            request,
            "migration_run.html",
            {
                "active_nav": "migrations",
                "job": job,
                "steps": steps,
                "has_file_checkpoint": store.has_file_checkpoint_batches(job_id),
                "logs": logs,
                "src_srv": src_srv,
                "dst_srv": dst_srv,
            },
        )

    @app.get("/api/migrations/{job_id}/events")
    async def migration_sse(request: Request, job_id: int):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")

        q = orch.subscribe(job_id)

        async def event_stream():
            try:
                cur_job = store.get_migration_job(job_id)
                cur_steps = [s.model_dump() for s in store.get_steps(job_id)]
                snap = json.dumps({"status": cur_job.status if cur_job else "unknown", "steps": cur_steps})
                yield f"event: snapshot\ndata: {snap}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        evt = await asyncio.wait_for(q.get(), timeout=15.0)
                        yield f"event: {evt['event']}\ndata: {json.dumps(evt['data'])}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                orch.unsubscribe(job_id, q)

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    @app.post("/api/migrations/{job_id}/dns-check", response_class=JSONResponse)
    async def migration_dns_check(request: Request, job_id: int):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        _require_csrf(request, session, "")
        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")
        target_ip = job.dns_cutover.target_ip if job.dns_cutover else ""
        res = await asyncio.to_thread(check_propagation, job.target_domain, target_ip)
        return JSONResponse(res)

    @app.get("/api/migrations/{job_id}/file-manifest.json", response_class=JSONResponse)
    async def migration_file_manifest(request: Request, job_id: int):
        if not _session_user(request):
            raise HTTPException(status_code=401, detail="Authentication required.")
        step = next((s for s in store.get_steps(job_id) if s.step_name == "transfer_files"), None)
        if step is None or not any(key in step.details for key in ("initial_manifest", "src_manifest")):
            raise HTTPException(status_code=404, detail="File inventory is unavailable.")
        return JSONResponse(
            {
                "initial": step.details.get("initial_manifest", step.details.get("src_manifest", {})),
                "latest_successful": step.details.get("src_manifest"),
            },
            headers={"Content-Disposition": f'attachment; filename="migration-{job_id}-files.json"'},
        )

    @app.get("/api/migrations/{job_id}/report.json", response_class=JSONResponse)
    async def migration_report_json(request: Request, job_id: int):
        session = _session_user(request)
        if not session:
            raise HTTPException(status_code=401, detail="Authentication required.")
        job = store.get_migration_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Migration job not found.")
        return JSONResponse(
            {
                "job_id": job.id,
                "source_account": job.source_account,
                "target_username": job.target_username,
                "target_domain": job.target_domain,
                "status": job.status,
                "report": job.report.model_dump() if job.report else None,
                "dns_cutover": job.dns_cutover.model_dump() if job.dns_cutover else None,
            }
        )

    return app
