"""FTPS/FTP streaming file relay with on-the-fly SHA-256 manifest and config capture."""
import ftplib
import hashlib
import io
from pathlib import Path
import posixpath
import secrets
import ssl
import threading
from typing import Callable, Optional

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.config_scan import is_known_config_path
from hostingsync.verify.checker import file_needs_copy

ProgressCallback = Callable[[int, int, str], None]
_MAX_CONFIG_BYTES = 1024 * 1024
_SKIPPED_ROOT_ENTRIES = {".cagefs", ".ftpquota", ".well-known", "cgi-bin", "plesk-stat"}


class _ReusedFTP_TLS(ftplib.FTP_TLS):
    """FTP_TLS subclass reusing control TLS session and avoiding conn.unwrap() deadlocks on Pure-FTPd."""

    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            conn = self.context.wrap_socket(
                conn,
                server_hostname=self.host,
                session=getattr(self.sock, "session", None),
            )
        return conn, size

    def storbinary(self, cmd, fp, blocksize=8192, callback=None, rest=None):
        self.voidcmd("TYPE I")
        with self.transfercmd(cmd, rest) as conn:
            while buf := fp.read(blocksize):
                conn.sendall(buf)
                if callback:
                    callback(buf)
        return self.voidresp()

    def retrbinary(self, cmd, callback, blocksize=8192, rest=None):
        self.voidcmd("TYPE I")
        with self.transfercmd(cmd, rest) as conn:
            while data := conn.recv(blocksize):
                callback(data)
            if isinstance(conn, ssl.SSLSocket):
                try:
                    conn.settimeout(2.0)
                    conn.unwrap()
                except Exception:
                    pass
        return self.voidresp()

    def retrlines(self, cmd, callback=None):
        if callback is None:
            callback = print
        self.sendcmd("TYPE A")
        with self.transfercmd(cmd) as conn, conn.makefile("r", encoding=self.encoding) as fp:
            while True:
                line = fp.readline(self.maxline + 1)
                if len(line) > self.maxline:
                    raise ftplib.Error(f"got more than {self.maxline} bytes")
                if not line:
                    break
                if line.endswith("\r\n"):
                    line = line[:-2]
                elif line.endswith("\n"):
                    line = line[:-1]
                callback(line)
            if isinstance(conn, ssl.SSLSocket):
                try:
                    conn.settimeout(2.0)
                    conn.unwrap()
                except Exception:
                    pass
        return self.voidresp()


class FtpClient:
    """Wrapper around ftplib.FTP_TLS (with plain FTP fallback) for file relay and helper upload."""

    def __init__(self, creds: FtpCredentials, timeout: float = 60.0):
        self.creds = creds
        self.timeout = timeout
        self._ftp: Optional[ftplib.FTP] = None

    def _chdir_root(self, ftp: ftplib.FTP) -> None:
        target = (self.creds.root_path or "").strip()
        if target and target not in (".", "/"):
            try:
                ftp.cwd(target)
            except Exception:
                if target.startswith("/"):
                    ftp.cwd(target.lstrip("/"))
                else:
                    raise

    def connect(self) -> None:
        endpoint = f"{self.creds.host}:{self.creds.port or 21}"
        if self.creds.use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ftp = _ReusedFTP_TLS(context=ctx, timeout=self.timeout)
            phase = "connecting"
            try:
                ftp.connect(self.creds.host, int(self.creds.port or 21))
                phase = "negotiating TLS"
                ftp.auth()
                phase = "logging in"
                ftp.login(self.creds.username, self.creds.password)
                phase = "protecting the data channel"
                ftp.prot_p()
                ftp.set_pasv(True)
                phase = "opening the document root"
                self._chdir_root(ftp)
                self._ftp = ftp
                return
            except ftplib.all_errors as exc:
                ftp.close()
                # Older servers may explicitly reject AUTH TLS as unsupported. Once
                # TLS negotiates, retrying a login or data failure in plain FTP
                # can expose credentials and obscure the original error.
                tls_unsupported = (
                    phase == "negotiating TLS"
                    and isinstance(exc, ftplib.error_perm)
                    and str(exc)[:3] in {"500", "502", "504"}
                )
                if not (tls_unsupported and self.creds.allow_plaintext_fallback):
                    detail = str(exc).strip() or type(exc).__name__
                    raise RuntimeError(f"FTPS failed on {endpoint} while {phase}: {detail}") from exc
        ftp_plain = ftplib.FTP(timeout=self.timeout)
        try:
            ftp_plain.connect(self.creds.host, int(self.creds.port or 21))
            ftp_plain.login(self.creds.username, self.creds.password)
            ftp_plain.set_pasv(True)
            self._chdir_root(ftp_plain)
            self._ftp = ftp_plain
        except ftplib.all_errors:
            ftp_plain.close()
            raise

    def close(self) -> None:
        if self._ftp is not None:
            try:
                self._ftp.quit()
            except Exception:
                try:
                    self._ftp.close()
                except Exception:
                    pass
            self._ftp = None

    def __enter__(self) -> "FtpClient":
        self.connect()
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    @property
    def ftp(self) -> ftplib.FTP:
        if self._ftp is None:
            raise RuntimeError("FTP client not connected.")
        return self._ftp

    def _list_dir(self, remote_dir: str) -> list[tuple[str, bool, int]]:
        """Return list of (name, is_dir, size) inside remote_dir."""
        entries: list[tuple[str, bool, int]] = []
        try:
            for name, facts in self.ftp.mlsd(remote_dir):
                if name in (".", ".."):
                    continue
                ftype = str(facts.get("type", "")).lower()
                if ftype in ("cdir", "pdir"):
                    continue
                is_dir = ftype == "dir"
                try:
                    size = int(facts.get("size", 0))
                except Exception:
                    size = 0
                entries.append((name, is_dir, size))
            return entries
        except Exception:
            pass

        lines: list[str] = []
        self.ftp.dir(remote_dir, lines.append)
        for line in lines:
            parts = line.split(None, 8)
            if len(parts) < 9:
                continue
            perms, _, _, _, size_str, _, _, _, name = parts
            if name in (".", ".."):
                continue
            is_dir = perms.startswith("d")
            try:
                size = int(size_str)
            except Exception:
                size = 0
            entries.append((name, is_dir, size))
        return entries

    def walk_files(
        self,
        base_dir: str = ".",
        progress_cb: Optional[ProgressCallback] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> list[tuple[str, int]]:
        """Recursively collect (relative_path, size) for all files under base_dir."""
        results: list[tuple[str, int]] = []
        dirs_scanned = 0
        last_reported_files = 0

        def _walk(cur_dir: str, rel_prefix: str) -> None:
            nonlocal dirs_scanned, last_reported_files
            if stop_event and stop_event.is_set():
                raise InterruptedError("File transfer stopped by user.")
            dirs_scanned += 1
            for name, is_dir, size in self._list_dir(cur_dir):
                if not rel_prefix and (name in _SKIPPED_ROOT_ENTRIES or name.startswith("_hs_")):
                    continue
                child_remote = posixpath.join(cur_dir, name) if cur_dir != "." else name
                child_rel = posixpath.join(rel_prefix, name) if rel_prefix else name
                if is_dir:
                    _walk(child_remote, child_rel)
                else:
                    results.append((child_rel, size))
            if progress_cb and (
                dirs_scanned == 1
                or dirs_scanned % 5 == 0
                or len(results) - last_reported_files >= 50
            ):
                last_reported_files = len(results)
                progress_cb(
                    0,
                    0,
                    f"Scanning source files: {len(results)} files in {dirs_scanned} folders...",
                )

        _walk(base_dir, "")
        return results

    def ensure_dir(
        self, remote_dir: str, created_cache: Optional[set[str]] = None, created_dirs: Optional[list[str]] = None
    ) -> None:
        if not remote_dir or remote_dir in (".", "/"):
            return
        parts = [p for p in remote_dir.strip("/").split("/") if p]
        cur = "/" if remote_dir.startswith("/") else ""
        for part in parts:
            cur = f"{cur}/{part}" if cur and cur != "/" else (f"/{part}" if cur == "/" else part)
            if created_cache is not None and cur in created_cache:
                continue
            try:
                self.ftp.mkd(cur)
                if created_dirs is not None:
                    created_dirs.append(cur)
            except Exception:
                pass
            if created_cache is not None:
                created_cache.add(cur)

    def download_bytes(self, remote_path: str) -> bytes:
        buf = io.BytesIO()
        self.ftp.retrbinary(f"RETR {remote_path}", buf.write)
        return buf.getvalue()

    def upload_bytes(self, remote_path: str, data: bytes, created_cache: Optional[set[str]] = None) -> None:
        parent = posixpath.dirname(remote_path)
        if parent:
            self.ensure_dir(parent, created_cache=created_cache)
        self.ftp.storbinary(f"STOR {remote_path}", io.BytesIO(data))

    def upload_file(self, remote_path: str, local_path: Path, created_cache: Optional[set[str]] = None) -> None:
        parent = posixpath.dirname(remote_path)
        if parent:
            self.ensure_dir(parent, created_cache=created_cache)
        with Path(local_path).open("rb") as fh:
            self.ftp.storbinary(f"STOR {remote_path}", fh, blocksize=65536)

    def download_file(self, remote_path: str, local_path: Path) -> None:
        with Path(local_path).open("wb") as fh:
            self.ftp.retrbinary(f"RETR {remote_path}", fh.write, blocksize=65536)

    def delete_file(self, remote_path: str) -> None:
        try:
            self.ftp.delete(remote_path)
        except Exception:
            pass


def relay_files(
    src_creds: FtpCredentials,
    dst_creds: FtpCredentials,
    progress_cb: Optional[ProgressCallback] = None,
    stop_event: Optional[threading.Event] = None,
    *,
    available_bytes: Optional[int] = None,
    inventory_cb: Optional[Callable[[dict], None]] = None,
    previous_manifest: Optional[dict] = None,
) -> dict:
    """Stream all files from src FTP to dst FTP, building a SHA-256 manifest and capturing DB configs."""
    manifest: dict[str, dict] = {}
    configs: dict[str, str] = {}
    bytes_copied = 0
    files_copied = 0

    if progress_cb:
        progress_cb(0, 0, "Connecting to source FTP...")

    with FtpClient(src_creds) as src_ftp:
        files = src_ftp.walk_files(".", progress_cb=progress_cb, stop_event=stop_event)
        if inventory_cb:
            inventory_cb({path: {"size": size} for path, size in files})
        total = len(files)
        required_bytes = sum(size for _, size in files)
        if previous_manifest is None and available_bytes is not None and required_bytes > available_bytes:
            raise RuntimeError(
                f"Insufficient target disk space: need {required_bytes:,} bytes "
                f"for the staged files, have {available_bytes:,} bytes available."
            )
        if progress_cb:
            progress_cb(0, total, f"Found {total} file(s); connecting to target FTP...")

        with FtpClient(dst_creds) as dst_ftp:
            target_files = (
                dict(dst_ftp.walk_files(".", stop_event=stop_event)) if previous_manifest is not None else {}
            )
            stage = f"_hs_{secrets.token_hex(16)}.unpack"
            dst_ftp.ftp.mkd(stage)
            staged: list[tuple[str, str]] = []
            backups: dict[str, str] = {}
            published: list[str] = []
            created_dirs: list[str] = []
            try:
                try:
                    dst_ftp.ftp.voidcmd(f"SITE CHMOD 700 {stage}")
                except ftplib.error_perm:
                    pass
                for idx, (rel_path, _reported_size) in enumerate(files, start=1):
                    if stop_event and stop_event.is_set():
                        raise InterruptedError("File transfer stopped by user.")
                    data = src_ftp.download_bytes(rel_path)
                    source_info = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    manifest[rel_path] = source_info
                    if previous_manifest is not None and rel_path in target_files:
                        previous = previous_manifest.get(rel_path, {})
                        target_info = {"size": target_files[rel_path]}
                        if file_needs_copy(source_info, target_info, previous) and len(data) == target_info["size"]:
                            target_info["sha256"] = hashlib.sha256(dst_ftp.download_bytes(rel_path)).hexdigest()
                        if not file_needs_copy(source_info, target_info, previous):
                            continue
                    if available_bytes is not None and bytes_copied + len(data) > available_bytes:
                        raise RuntimeError("Insufficient target disk space for the staged files.")
                    temporary = f"{stage}/file.{idx}"
                    staged.append((rel_path, temporary))
                    dst_ftp.upload_bytes(temporary, data, created_cache={stage})
                    bytes_copied += len(data)
                    files_copied += 1
                    if is_known_config_path(rel_path) and len(data) <= _MAX_CONFIG_BYTES:
                        configs[rel_path] = data.decode("utf-8", errors="replace")
                    if progress_cb:
                        progress_cb(idx, total, f"Staged {rel_path} ({idx}/{total})")

                dir_cache: set[str] = set()
                entries_by_dir: dict[str, dict[str, bool]] = {}
                for idx, (rel_path, temporary) in enumerate(staged, start=1):
                    if stop_event and stop_event.is_set():
                        raise InterruptedError("File transfer stopped by user.")
                    parent, filename = posixpath.split(rel_path)
                    dst_ftp.ensure_dir(parent, created_cache=dir_cache, created_dirs=created_dirs)
                    if parent not in entries_by_dir:
                        entries_by_dir[parent] = {name: is_dir for name, is_dir, _ in dst_ftp._list_dir(parent or ".")}
                    entries = entries_by_dir[parent]
                    if filename in entries:
                        if entries[filename]:
                            raise RuntimeError(f"Target directory conflicts with file: {rel_path}")
                        backup = f"{stage}/backup.{idx}"
                        dst_ftp.ftp.rename(rel_path, backup)
                        backups[rel_path] = backup
                    dst_ftp.ftp.rename(temporary, rel_path)
                    published.append(rel_path)
            except Exception as exc:
                # A failed transfer can leave the original FTP control connection out of sync.
                try:
                    dst_ftp.close()
                    with FtpClient(dst_creds) as cleanup:
                        for path in reversed(published):
                            cleanup.ftp.delete(path)
                        for path, backup in backups.items():
                            cleanup.ftp.rename(backup, path)
                        for _, temporary in staged:
                            cleanup.delete_file(temporary)
                        cleanup.ftp.rmd(stage)
                        for path in reversed(created_dirs):
                            cleanup.ftp.rmd(path)
                except Exception as cleanup_error:
                    raise RuntimeError(f"{exc}. FTPS cleanup failed for {stage}: {cleanup_error}") from exc
                raise
            else:
                for backup in backups.values():
                    dst_ftp.ftp.delete(backup)
                dst_ftp.ftp.rmd(stage)

    return {
        "manifest": manifest,
        "configs": configs,
        "files_copied": files_copied,
        "bytes_copied": bytes_copied,
    }
