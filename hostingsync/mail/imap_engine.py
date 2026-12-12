"""
IMAP sync engine.

Copies all messages from every selectable folder on the source server to the
destination server, preserving flags, internal dates, and folder structure.

Progress is reported via a callback so the GUI can update in real-time.
Each sync job runs in its own thread so the UI stays responsive.
"""
from dataclasses import dataclass
from datetime import timezone
import email
import email.message
import email.utils
import hashlib
import imaplib
import re
import threading
import time
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# Progress callback type: (account_id, folder, done, total, status_msg)
# ---------------------------------------------------------------------------
ProgressCallback = Callable[[int, str, int, int, str], None]

_SPECIAL_USE_FLAGS = ("\\sent", "\\drafts", "\\trash", "\\junk", "\\archive")
_STANDARD_FLAGS = ("\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft")
_HEADER_FETCH_CHUNK_SIZE = 200

_LIST_LINE_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:\\.|[^"\\])*"|NIL)\s+(?P<name>.+)$'
)
_LIST_LITERAL_HEADER_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:\\.|[^"\\])*"|NIL)\s+\{\d+\}\s*$'
)
_NAMESPACE_RE = re.compile(
    r'\(\(\s*"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)"\s*\)'
)


@dataclass(frozen=True)
class FolderInfo:
    name: str
    delimiter: str
    flags: tuple[str, ...]

    def has_flag(self, flag: str) -> bool:
        target = flag.lower()
        return any(f.lower() == target for f in self.flags)


def _unescape_imap_quoted(value: str) -> str:
    """Strip surrounding IMAP double quotes and unescape \\\" and \\\\."""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        inner = stripped[1:-1]
        return re.sub(r'\\(["\\])', r'\1', inner)
    return stripped


def _quote_mailbox(name: str) -> str:
    """Quote an IMAP mailbox name per RFC 3501."""
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _decode_bytes(data) -> str:
    if isinstance(data, memoryview):
        data = data.tobytes()
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", errors="replace")
    if isinstance(data, str):
        return data
    return ""


def _parse_list_entry(item) -> Optional[FolderInfo]:
    """Parse a single entry returned by imaplib.IMAP4.list()."""
    if item is None:
        return None

    if isinstance(item, tuple) and len(item) >= 2:
        header = _decode_bytes(item[0]).strip()
        m_lit = _LIST_LITERAL_HEADER_RE.match(header)
        if m_lit:
            flags = tuple(m_lit.group("flags").split())
            raw_delim = m_lit.group("delim")
            delim = "" if raw_delim.upper() == "NIL" else _unescape_imap_quoted(raw_delim)
            name = _decode_bytes(item[1])
            if not name:
                return None
            return FolderInfo(name=name, delimiter=delim, flags=flags)
        line = " ".join(_decode_bytes(part) for part in item if part is not None).strip()
    else:
        line = _decode_bytes(item).strip()

    if not line:
        return None

    m = _LIST_LINE_RE.match(line)
    if not m:
        return None

    flags = tuple(m.group("flags").split())
    raw_delim = m.group("delim")
    delim = "" if raw_delim.upper() == "NIL" else _unescape_imap_quoted(raw_delim)
    name = _unescape_imap_quoted(m.group("name"))
    if not name:
        return None

    return FolderInfo(name=name, delimiter=delim, flags=flags)


def _connect(host: str, port: int, use_ssl: bool,
             username: str, password: str) -> imaplib.IMAP4:
    if use_ssl:
        conn = imaplib.IMAP4_SSL(host, port)
    else:
        conn = imaplib.IMAP4(host, port)
    conn.login(username, password)
    return conn


def _list_folders(conn: imaplib.IMAP4, *, include_noselect: bool = False,
                  strict: bool = False) -> list[FolderInfo]:
    """Return parsed FolderInfo entries from the server, preserving order."""
    status, folder_list = conn.list()
    if status != "OK" or not folder_list:
        if strict:
            raise RuntimeError("IMAP folder list unavailable")
        return []
    folders: list[FolderInfo] = []
    seen: set[str] = set()
    for item in folder_list:
        info = _parse_list_entry(item)
        if info is None:
            if strict and item is not None:
                raise RuntimeError("Invalid IMAP folder listing")
            continue
        if not include_noselect and info.has_flag("\\Noselect"):
            continue
        if info.name not in seen:
            seen.add(info.name)
            folders.append(info)
    return folders


def _get_personal_namespace(conn: imaplib.IMAP4,
                            folders: list[FolderInfo]) -> tuple[str, str]:
    """Return (prefix, delimiter) for the personal IMAP namespace."""
    fallback_delim = next((f.delimiter for f in folders if f.delimiter), "")
    try:
        status, data = conn.namespace()
        if status == "OK" and data and data[0]:
            text = _decode_bytes(data[0])
            m = _NAMESPACE_RE.search(text)
            if m:
                prefix = re.sub(r'\\(["\\])', r'\1', m.group(1))
                delim = re.sub(r'\\(["\\])', r'\1', m.group(2)) or fallback_delim
                return (prefix, delim)
    except Exception:
        pass
    return ("", fallback_delim)


def _map_folder_name(src_folder: FolderInfo,
                     src_ns: tuple[str, str],
                     dst_ns: tuple[str, str],
                     dst_folders: list[FolderInfo]) -> str:
    """Map a source FolderInfo onto the destination server's namespace and special-use folders."""
    if src_folder.name.upper() == "INBOX":
        return "INBOX"

    dst_special_use: dict[str, str] = {}
    for df in dst_folders:
        if df.has_flag("\\Noselect"):
            continue
        for flag in _SPECIAL_USE_FLAGS:
            if flag not in dst_special_use and df.has_flag(flag):
                dst_special_use[flag] = df.name

    for flag in _SPECIAL_USE_FLAGS:
        if src_folder.has_flag(flag) and flag in dst_special_use:
            return dst_special_use[flag]

    src_prefix, src_delim = src_ns
    dst_prefix, dst_delim = dst_ns
    eff_src_delim = src_delim or src_folder.delimiter

    name = src_folder.name
    if src_prefix:
        if src_prefix.upper() == "INBOX." and name[:len(src_prefix)].upper() == "INBOX.":
            rel = name[len(src_prefix):]
        elif name.startswith(src_prefix):
            rel = name[len(src_prefix):]
        else:
            rel = name
    else:
        rel = name

    if eff_src_delim:
        segments = rel.split(eff_src_delim)
    else:
        segments = [rel]

    if dst_delim and dst_delim != eff_src_delim:
        segments = [seg.replace(dst_delim, "_") for seg in segments]
        mapped_rel = dst_delim.join(segments)
    elif eff_src_delim:
        mapped_rel = eff_src_delim.join(segments)
    else:
        mapped_rel = rel

    if dst_prefix:
        if dst_prefix.upper() == "INBOX." and mapped_rel.upper().startswith("INBOX."):
            return mapped_rel
        return f"{dst_prefix}{mapped_rel}"
    return mapped_rel


def _sort_folders(folders: list[FolderInfo], default_delim: str = "") -> list[FolderInfo]:
    """Sort folders so INBOX is first and parent mailboxes precede children."""
    def sort_key(f: FolderInfo) -> tuple[int, int, str]:
        if f.name.upper() == "INBOX":
            return (0, 0, "")
        delim = f.delimiter or default_delim
        depth = len(f.name.split(delim)) if delim else 1
        return (1, depth, f.name.lower())

    return sorted(folders, key=sort_key)


def _ensure_folder(conn: imaplib.IMAP4, folder: str) -> bool:
    """Create and subscribe folder on destination if needed; return True if selectable."""
    quoted = _quote_mailbox(folder)
    status, _ = conn.select(quoted)
    if status == "OK":
        return True
    conn.create(quoted)
    try:
        conn.subscribe(quoted)
    except Exception:
        pass
    status, _ = conn.select(quoted)
    return status == "OK"


def _normalize_header(value: str) -> str:
    unfolded = re.sub(r'\r?\n[ \t]+', ' ', value)
    return " ".join(unfolded.split())


def _message_dedup_key(msg: email.message.Message) -> Optional[str]:
    """Return a stable deduplication key from Message-ID or fallback headers."""
    mid = _normalize_header(str(msg.get("Message-ID") or ""))
    if mid:
        return f"mid:{mid.lower()}"

    date_val = _normalize_header(str(msg.get("Date") or ""))
    from_val = _normalize_header(str(msg.get("From") or ""))
    to_val = _normalize_header(str(msg.get("To") or ""))
    subj_val = _normalize_header(str(msg.get("Subject") or ""))
    if any((date_val, from_val, to_val, subj_val)):
        payload = f"{date_val}|{from_val}|{to_val}|{subj_val}".lower().encode("utf-8", errors="replace")
        return "hdr:" + hashlib.sha256(payload).hexdigest()
    return None


def _extract_flags_and_internaldate(msg_data, raw_message: bytes) -> tuple[str, str]:
    """Extract IMAP FLAGS string and INTERNALDATE from FETCH response (with Date fallback)."""
    meta_parts: list[str] = []
    for part in msg_data:
        if isinstance(part, tuple):
            if part[0]:
                meta_parts.append(_decode_bytes(part[0]))
        else:
            text = _decode_bytes(part)
            if text:
                meta_parts.append(text)
    meta = " ".join(meta_parts)

    m_flags = re.search(r'FLAGS\s*\(([^)]*)\)', meta, re.IGNORECASE)
    flags_str = m_flags.group(1) if m_flags else ""
    flag_tokens = {tok.lower() for tok in flags_str.split()}
    final_flags = [flag for flag in _STANDARD_FLAGS if flag.lower() in flag_tokens]
    imap_flags = "(" + " ".join(final_flags) + ")"

    internaldate: Optional[str] = None
    m_date = re.search(r'INTERNALDATE\s+"([^"]+)"', meta, re.IGNORECASE)
    if m_date:
        internaldate = f'"{m_date.group(1)}"'
    else:
        try:
            parsed = email.message_from_bytes(raw_message)
            date_hdr = parsed.get("Date")
            if date_hdr:
                dt = email.utils.parsedate_to_datetime(date_hdr)
                if dt is not None:
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    internaldate = imaplib.Time2Internaldate(dt.timestamp())
        except Exception:
            internaldate = None

    if not internaldate:
        internaldate = imaplib.Time2Internaldate(time.time())

    return imap_flags, internaldate


def _fetch_existing_dedup_keys(dst: imaplib.IMAP4) -> set[str]:
    """Collect deduplication keys for all messages already in the selected dst folder."""
    existing_keys: set[str] = set()
    dst_status, dst_uid_data = dst.uid("SEARCH", "ALL")
    if dst_status != "OK" or not dst_uid_data or dst_uid_data[0] is None:
        raise ValueError("Cannot obtain destination message UIDs")
    if not dst_uid_data[0]:
        return existing_keys

    dst_uids = dst_uid_data[0].split()
    for i in range(0, len(dst_uids), _HEADER_FETCH_CHUNK_SIZE):
        chunk = dst_uids[i:i + _HEADER_FETCH_CHUNK_SIZE]
        fetch_range = b",".join(chunk).decode("ascii", errors="ignore")
        if not fetch_range:
            continue
        hdr_status, hdr_data = dst.uid(
            "FETCH",
            fetch_range,
            "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE FROM TO SUBJECT)])",
        )
        if hdr_status != "OK" or not hdr_data:
            raise ValueError("Cannot read destination headers for deduplication")
        for part in hdr_data:
            if isinstance(part, tuple) and len(part) >= 2 and part[1]:
                raw_hdr = bytes(part[1]) if isinstance(part[1], (bytes, bytearray, memoryview)) else b""
                if raw_hdr:
                    msg = email.message_from_bytes(raw_hdr)
                    key = _message_dedup_key(msg)
                    if key:
                        existing_keys.add(key)
    return existing_keys


def _sync_folder(src: imaplib.IMAP4, dst: imaplib.IMAP4,
                 src_folder: str, dst_folder: Optional[str],
                 account_id: int,
                 progress_cb: Optional[ProgressCallback],
                 stop_event: threading.Event) -> dict:
    """Copy all messages from one source folder to one destination folder."""
    copied = 0
    skipped = 0
    failed = 0
    target_folder = dst_folder if dst_folder is not None else src_folder
    display_folder = src_folder if src_folder == target_folder else f"{src_folder} -> {target_folder}"

    def folder_failure(reason: str) -> dict:
        if progress_cb:
            progress_cb(account_id, src_folder, 0, 0, f"{display_folder}: {reason}")
        return {"copied": copied, "skipped": skipped, "failed": failed, "folder_error": reason}

    src_quoted = _quote_mailbox(src_folder)
    dst_quoted = _quote_mailbox(target_folder)

    # Select folder on source
    status, data = src.select(src_quoted, readonly=True)
    if status != "OK":
        return folder_failure("Cannot select source folder")
    try:
        total = int(data[0])
        if total < 0:
            raise ValueError
    except (TypeError, ValueError, IndexError):
        return folder_failure("Invalid source message count")

    # Ensure even an empty source folder exists at the destination.
    if not _ensure_folder(dst, target_folder):
        return folder_failure("Cannot select destination folder")

    if total == 0:
        if progress_cb:
            progress_cb(account_id, src_folder, 0, 0, f"Empty folder: {display_folder}")
        return {"copied": copied, "skipped": skipped, "failed": failed}

    # Fetch all message UIDs from source
    status, uid_data = src.uid("SEARCH", "ALL")
    if status != "OK" or not uid_data or not uid_data[0] or not uid_data[0].split():
        return folder_failure("Cannot obtain source message UIDs")

    uids = uid_data[0].split()
    total = len(uids)

    try:
        existing_keys = _fetch_existing_dedup_keys(dst)
    except ValueError as exc:
        return folder_failure(str(exc))

    done = 0
    for uid in uids:
        if stop_event.is_set():
            if progress_cb:
                progress_cb(account_id, src_folder, done, total, "Cancelled")
            return {"copied": copied, "skipped": skipped, "failed": failed}

        # Fetch full message with flags and original internal date
        status, msg_data = src.uid("FETCH", uid, "(FLAGS INTERNALDATE BODY.PEEK[])")
        if status != "OK" or not msg_data or msg_data[0] is None:
            failed += 1
            done += 1
            continue

        raw_message = b""
        for part in msg_data:
            if isinstance(part, tuple) and len(part) >= 2 and part[1]:
                if isinstance(part[1], (bytes, bytearray, memoryview)):
                    raw_message = bytes(part[1])
                    break

        if not raw_message:
            failed += 1
            done += 1
            continue

        # Check deduplication
        try:
            parsed = email.message_from_bytes(raw_message)
            dedup_key = _message_dedup_key(parsed)
        except Exception:
            dedup_key = None

        if dedup_key and dedup_key in existing_keys:
            skipped += 1
            done += 1
            if progress_cb:
                progress_cb(account_id, src_folder, done, total,
                            f"Syncing {display_folder} ({done}/{total})")
            continue

        imap_flags, internaldate = _extract_flags_and_internaldate(msg_data, raw_message)

        # Append message to destination preserving original delivery date
        try:
            append_status, _ = dst.append(dst_quoted, imap_flags, internaldate, raw_message)
            if append_status == "OK":
                copied += 1
                if dedup_key:
                    existing_keys.add(dedup_key)
            else:
                failed += 1
        except Exception:
            failed += 1  # Do not abort the whole folder on a single message failure

        done += 1
        if progress_cb:
            progress_cb(account_id, src_folder, done, total,
                        f"Syncing {display_folder} ({done}/{total})")

    if progress_cb:
        progress_cb(account_id, src_folder, total, total,
                    f"Completed {display_folder} ({total} messages)")
    return {"copied": copied, "skipped": skipped, "failed": failed}


def sync_account(account: dict,
                 progress_cb: Optional[ProgressCallback],
                 stop_event: threading.Event) -> dict:
    """
    Sync a single account dict (as returned by database.get_account or
    database.get_accounts) from source to destination.

    account keys used:
        id, src_host, src_port, src_ssl, src_email, src_password,
              dst_host, dst_port, dst_ssl, dst_email, dst_password
    """
    account_id = account["id"]
    totals: dict = {"copied": 0, "skipped": 0, "failed": 0, "folders": 0, "error": ""}
    src = dst = None
    try:
        if progress_cb:
            progress_cb(account_id, "", 0, 0, "Connecting to source…")

        src = _connect(
            account["src_host"], account["src_port"],
            bool(account["src_ssl"]),
            account["src_email"], account["src_password"]
        )

        if progress_cb:
            progress_cb(account_id, "", 0, 0, "Connecting to destination…")

        dst = _connect(
            account["dst_host"], account["dst_port"],
            bool(account["dst_ssl"]),
            account["dst_email"], account["dst_password"]
        )

        if stop_event.is_set():
            return totals

        src_folders = _list_folders(src, strict=True)
        if not src_folders:
            raise RuntimeError("No selectable source folders")
        dst_folders = _list_folders(dst, strict=True)

        src_ns = _get_personal_namespace(src, src_folders)
        dst_ns = _get_personal_namespace(dst, dst_folders)

        # Sort so INBOX is first and parent folders always precede children
        src_folders = _sort_folders(src_folders, default_delim=src_ns[1])

        if progress_cb:
            progress_cb(account_id, "", 0, len(src_folders),
                        f"Found {len(src_folders)} folder(s)")

        for src_folder in src_folders:
            if stop_event.is_set():
                break
            dst_folder = _map_folder_name(src_folder, src_ns, dst_ns, dst_folders)
            res = _sync_folder(src, dst, src_folder.name, dst_folder, account_id, progress_cb, stop_event)
            totals["copied"] += res["copied"]
            totals["skipped"] += res["skipped"]
            totals["failed"] += res["failed"]
            if res.get("folder_error"):
                totals.setdefault("folder_errors", {})[src_folder.name] = res["folder_error"]
            else:
                totals["folders"] += 1

        if progress_cb:
            if stop_event.is_set():
                progress_cb(account_id, "", 0, 0, "Stopped")
            elif totals["failed"] or totals.get("folder_errors"):
                progress_cb(account_id, "", 0, 0, "Done with mail sync warnings")
            else:
                progress_cb(account_id, "", 0, 0, "Done ✓")

    except Exception as e:
        totals["error"] = str(e)
        if progress_cb:
            progress_cb(account_id, "", 0, 0, f"Error: {e}")
    finally:
        for conn in (src, dst):
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    return totals


class SyncManager:
    """Manages concurrent sync jobs, one thread per account."""

    def __init__(self):
        self._threads: dict[int, threading.Thread] = {}
        self._stops: dict[int, threading.Event] = {}

    def start(self, account: dict, progress_cb: ProgressCallback) -> None:
        account_id = account["id"]
        if account_id in self._threads and self._threads[account_id].is_alive():
            return  # Already running

        stop_event = threading.Event()
        self._stops[account_id] = stop_event

        t = threading.Thread(
            target=sync_account,
            args=(account, progress_cb, stop_event),
            daemon=True,
        )
        self._threads[account_id] = t
        t.start()

    def stop(self, account_id: int) -> None:
        if account_id in self._stops:
            self._stops[account_id].set()

    def stop_all(self) -> None:
        for ev in self._stops.values():
            ev.set()

    def is_running(self, account_id: int) -> bool:
        t = self._threads.get(account_id)
        return t is not None and t.is_alive()

    def running_count(self) -> int:
        self._prune_finished()
        return sum(1 for thread in self._threads.values() if thread.is_alive())

    def _prune_finished(self) -> None:
        finished_ids = [
            account_id
            for account_id, thread in self._threads.items()
            if not thread.is_alive()
        ]
        for account_id in finished_ids:
            self._threads.pop(account_id, None)
            self._stops.pop(account_id, None)
