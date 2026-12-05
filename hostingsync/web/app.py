"""FastAPI application factory and routes for hosting-sync."""
import os
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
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
from hostingsync.core.state import StateStore
from hostingsync.panels.base import PanelAdapter, get_adapter

_WEB_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _WEB_DIR / "templates"
_STATIC_DIR = _WEB_DIR / "static"
_SESSION_COOKIE = "hs_session"


def create_app(
    db_path: Optional[Path] = None,
    adapter_factory: Optional[Callable[[ServerAuth], PanelAdapter]] = None,
) -> FastAPI:
    """Create and configure the hosting-sync FastAPI web application."""
    store = StateStore(db_path=db_path)
    make_adapter = adapter_factory or (lambda auth: get_adapter(auth))

    # Optional headless admin bootstrap
    env_user = os.environ.get("HOSTING_SYNC_ADMIN_USER", "").strip()
    env_pass = os.environ.get("HOSTING_SYNC_ADMIN_PASS", "")
    if not store.has_users() and env_user and env_pass:
        store.create_user(env_user, env_pass)

    app = FastAPI(title="hosting-sync", version=__version__)
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))
    app.state.store = store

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
        return _render(
            request,
            "dashboard.html",
            {
                "active_nav": "dashboard",
                "servers": servers,
                "policy": policy,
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

    return app
