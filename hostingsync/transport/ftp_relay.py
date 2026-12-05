"""FTPS/FTP streaming file relay with on-the-fly SHA-256 manifest and config capture."""
import ftplib
import hashlib
import io
import posixpath
import ssl
import threading
from typing import Callable, Optional

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.config_scan import is_known_config_path

ProgressCallback = Callable[[int, int, str], None]
_MAX_CONFIG_BYTES = 1024 * 1024


class FtpClient:
    """Wrapper around ftplib.FTP_TLS (with plain FTP fallback) for file relay and helper upload."""

    def __init__(self, creds: FtpCredentials, timeout: float = 30.0):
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
        if self.creds.use_tls:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ftp = ftplib.FTP_TLS(context=ctx, timeout=self.timeout)
                ftp.connect(self.creds.host, int(self.creds.port or 21))
                ftp.login(self.creds.username, self.creds.password)
                ftp.prot_p()
                self._ftp = ftp
                self._chdir_root(self._ftp)
                return
            except Exception:
                if self._ftp is not None:
                    raise
        ftp_plain = ftplib.FTP(timeout=self.timeout)
        ftp_plain.connect(self.creds.host, int(self.creds.port or 21))
        ftp_plain.login(self.creds.username, self.creds.password)
        self._ftp = ftp_plain
        self._chdir_root(self._ftp)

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

    def walk_files(self, base_dir: str = ".") -> list[tuple[str, int]]:
        """Recursively collect (relative_path, size) for all files under base_dir."""
        results: list[tuple[str, int]] = []

        def _walk(cur_dir: str, rel_prefix: str) -> None:
            for name, is_dir, size in self._list_dir(cur_dir):
                child_remote = posixpath.join(cur_dir, name) if cur_dir != "." else name
                child_rel = posixpath.join(rel_prefix, name) if rel_prefix else name
                if is_dir:
                    _walk(child_remote, child_rel)
                else:
                    results.append((child_rel, size))

        _walk(base_dir, "")
        return results

    def ensure_dir(self, remote_dir: str, created_cache: Optional[set[str]] = None) -> None:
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
) -> dict:
    """Stream all files from src FTP to dst FTP, building a SHA-256 manifest and capturing DB configs."""
    manifest: dict[str, dict] = {}
    configs: dict[str, str] = {}
    bytes_copied = 0
    files_copied = 0
    dir_cache: set[str] = set()

    with FtpClient(src_creds) as src_ftp, FtpClient(dst_creds) as dst_ftp:
        files = src_ftp.walk_files(".")
        total = len(files)
        for idx, (rel_path, _reported_size) in enumerate(files, start=1):
            if stop_event and stop_event.is_set():
                raise InterruptedError("File transfer stopped by user.")

            data = src_ftp.download_bytes(rel_path)
            sha256 = hashlib.sha256(data).hexdigest()
            dst_ftp.upload_bytes(rel_path, data, created_cache=dir_cache)

            manifest[rel_path] = {"size": len(data), "sha256": sha256}
            bytes_copied += len(data)
            files_copied += 1

            if is_known_config_path(rel_path) and len(data) <= _MAX_CONFIG_BYTES:
                configs[rel_path] = data.decode("utf-8", errors="replace")

            if progress_cb:
                progress_cb(idx, total, f"Copied {rel_path} ({idx}/{total})")

    return {
        "manifest": manifest,
        "configs": configs,
        "files_copied": files_copied,
        "bytes_copied": bytes_copied,
    }
