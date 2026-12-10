"""CLI entrypoint for hosting-sync (`probe`, `serve`, and `stop`)."""
import argparse
import asyncio
import getpass
import json
import os
from pathlib import Path
import signal
import sys
import time
from typing import Optional

import uvicorn

from hostingsync.core.crypto import get_data_dir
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

    sub.add_parser("stop", help="Stop a running hosting-sync web server.")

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


def _pid_file() -> Path:
    return get_data_dir() / "hosting-sync.pid"


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _find_serve_pids() -> list[int]:
    pids: list[int] = []
    pid_path = _pid_file()
    if pid_path.is_file():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if pid != os.getpid() and _is_pid_running(pid):
                pids.append(pid)
        except ValueError:
            pass

    if not pids and Path("/proc").is_dir():
        self_pid = os.getpid()
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == self_pid:
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            args = [a for a in raw.decode("utf-8", errors="ignore").split("\0") if a]
            if not args:
                continue
            joined = " ".join(args)
            if ("hosting-sync" in joined or "hostingsync.cli" in joined) and "serve" in args:
                pids.append(pid)
    return pids


def _run_stop(timeout: float = 8.0) -> int:
    pids = _find_serve_pids()
    pid_path = _pid_file()
    if not pids:
        pid_path.unlink(missing_ok=True)
        print("hosting-sync is not running.")
        return 0

    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            print(f"Cannot stop hosting-sync (PID {pid}): {exc}", file=sys.stderr)
            return 1

    deadline = time.monotonic() + timeout
    alive = [pid for pid in pids if _is_pid_running(pid)]
    while alive and time.monotonic() < deadline:
        time.sleep(0.1)
        alive = [pid for pid in alive if _is_pid_running(pid)]

    for pid in alive:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    pid_path.unlink(missing_ok=True)
    pid_list = ", ".join(str(p) for p in pids)
    print(f"Stopped hosting-sync (PID {pid_list}).")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "probe":
        return _run_probe(args)
    if args.command == "stop":
        return _run_stop()
    if args.command == "serve":
        pid_path = _pid_file()
        pid_path.parent.mkdir(parents=True, exist_ok=True)
        my_pid = os.getpid()
        pid_path.write_text(str(my_pid), encoding="utf-8")
        try:
            uvicorn.run(
                "hostingsync.web.app:create_app",
                factory=True,
                host=args.host,
                port=args.port,
                reload=args.reload,
                # Open migration event streams should not hold a shutdown open indefinitely.
                timeout_graceful_shutdown=5,
            )
        finally:
            try:
                if pid_path.is_file() and pid_path.read_text(encoding="utf-8").strip() == str(my_pid):
                    pid_path.unlink(missing_ok=True)
            except OSError:
                pass
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
