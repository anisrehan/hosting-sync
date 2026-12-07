"""CLI entrypoint for hosting-sync (`probe` and `serve`)."""
import argparse
import asyncio
import getpass
import json
from pathlib import Path
import sys
from typing import Optional

import uvicorn

from hostingsync.core.models import ServerAuth, SshConfig
from hostingsync.panels.base import get_adapter


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hosting-sync",
        description="Cross-panel hosting migration tool (cPanel/WHM <-> Plesk).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    probe_p = sub.add_parser("probe", help="Run a read-only capability probe against a server.")
    probe_p.add_argument("--panel", required=True, choices=("cpanel", "plesk"))
    probe_p.add_argument("--host", required=True, help="Panel hostname or IP.")
    probe_p.add_argument("--port", type=int, default=None, help="Panel port (default: 2087 cPanel, 8443 Plesk).")
    probe_p.add_argument("--user", default="", help="Panel username (e.g. root or admin).")
    probe_p.add_argument("--password", default="", help="Panel password (prompts if omitted and no --token).")
    probe_p.add_argument("--token", default="", help="Panel API token/key (uses token auth instead of login).")
    probe_p.add_argument("--verify-ssl", action="store_true", help="Verify panel TLS certificate.")
    probe_p.add_argument("--ssh-host", default="", help="Optional SSH host (defaults to --host if --ssh-user set).")
    probe_p.add_argument("--ssh-port", type=int, default=22)
    probe_p.add_argument("--ssh-user", default="", help="Enable optional SSH probe with this username.")
    probe_p.add_argument("--ssh-password", default="", help="SSH password.")
    probe_p.add_argument("--ssh-key-file", default="", help="Path to SSH private key file.")
    probe_p.add_argument("--json", action="store_true", dest="as_json", help="Print capability report as JSON.")

    serve_p = sub.add_parser("serve", help="Start the hosting-sync web interface.")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    serve_p.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")
    serve_p.add_argument("--reload", action="store_true", help="Enable auto-reload for development.")

    return parser


def _run_probe(args: argparse.Namespace) -> int:
    port = args.port or (2087 if args.panel == "cpanel" else 8443)
    auth_method = "token" if args.token else "login"
    password = args.password
    if auth_method == "login" and not password and sys.stdin.isatty():
        password = getpass.getpass(f"{args.panel} password for {args.user or 'user'}: ")

    ssh_enabled = bool(args.ssh_user or args.ssh_host or args.ssh_password or args.ssh_key_file)
    ssh_private_key = ""
    ssh_auth_type = "password"
    if args.ssh_key_file:
        ssh_auth_type = "key"
        ssh_private_key = Path(args.ssh_key_file).expanduser().read_text(encoding="utf-8")

    ssh_password = args.ssh_password
    if ssh_enabled and ssh_auth_type == "password" and not ssh_password and sys.stdin.isatty():
        ssh_password = getpass.getpass(f"SSH password for {args.ssh_user or 'root'}@{args.ssh_host or args.host}: ")

    auth = ServerAuth(
        panel_type=args.panel,
        host=args.host,
        port=port,
        verify_ssl=bool(args.verify_ssl),
        auth_method=auth_method,
        username=args.user,
        password=password,
        api_token=args.token,
        ssh=SshConfig(
            enabled=ssh_enabled,
            host=args.ssh_host or args.host,
            port=args.ssh_port,
            username=args.ssh_user or "root",
            auth_type=ssh_auth_type,  # type: ignore[arg-type]
            password=ssh_password,
            private_key=ssh_private_key,
        ),
    )

    caps = asyncio.run(get_adapter(auth).probe())
    if args.as_json:
        print(caps.model_dump_json(indent=2))
    else:
        print(f"Panel:       {args.panel} ({args.host}:{port})")
        print(f"Reachable:   {'yes' if caps.panel_reachable else 'NO'}")
        print(f"Tier:        {caps.tier}")
        if caps.panel_version:
            print(f"Version:     {caps.panel_version}")
        if caps.auth_resolved_as:
            print(f"Auth:        {caps.auth_resolved_as} [{caps.privilege_level}]")
        print(
            "API flags:   "
            f"list_accounts={caps.can_list_accounts}, "
            f"create_accounts={caps.can_create_accounts}, "
            f"databases={caps.can_manage_databases}, "
            f"mailboxes={caps.can_manage_mailboxes}, "
            f"ftp={caps.can_manage_ftp}, "
            f"dns={caps.can_read_dns}"
        )
        if caps.can_plesk_cli:
            print(f"Plesk CLI:   {', '.join(caps.can_plesk_cli[:12])}" + (" ..." if len(caps.can_plesk_cli) > 12 else ""))
        if ssh_enabled:
            print(
                f"SSH:         reachable={caps.ssh_reachable}, is_root={caps.ssh_is_root}, "
                f"tools={', '.join(caps.ssh_tools) or 'none'}"
            )
        if caps.warnings:
            print("Warnings:")
            for w in caps.warnings:
                print(f"  - {w}")
        if caps.error:
            print(f"Error:       {caps.error}")

    return 0 if caps.panel_reachable else 1


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "probe":
        return _run_probe(args)
    if args.command == "serve":
        uvicorn.run(
            "hostingsync.web.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            reload=args.reload,
            # Open migration event streams should not hold a shutdown open indefinitely.
            timeout_graceful_shutdown=5,
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
