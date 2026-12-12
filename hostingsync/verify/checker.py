"""Verification helpers for migrated files, databases, and mailboxes."""
from contextlib import ExitStack

from hostingsync.mail.imap_engine import (
    _connect, _get_personal_namespace, _list_folders, _map_folder_name, _quote_mailbox,
)


def file_needs_copy(source: dict, target: dict, previous: dict) -> bool:
    if not target:
        return True
    digest = source.get("sha256")
    if not digest:
        return True
    return digest != previous.get("sha256") and digest != target.get("sha256")


def verify_file_manifests(src_manifest: dict, dst_manifest: dict) -> dict:
    """Compare source and destination SHA-256/size manifests."""
    mismatched: list[str] = []
    checked = 0
    for rel_path, src_info in src_manifest.items():
        checked += 1
        dst_info = dst_manifest.get(rel_path)
        if not dst_info:
            mismatched.append(f"MISSING: {rel_path}")
            continue
        src_sha = src_info.get("sha256")
        dst_sha = dst_info.get("sha256")
        if src_info.get("size") != dst_info.get("size"):
            mismatched.append(f"MISMATCH: {rel_path}")
        elif src_sha and dst_sha and src_sha != dst_sha:
            mismatched.append(f"MISMATCH: {rel_path}")

    return {
        "ok": len(mismatched) == 0,
        "checked": checked,
        "mismatched": mismatched,
    }


def verify_databases(
    src_db_stats: dict[str, dict],
    dst_db_stats: dict[str, dict],
    db_name_map: dict[str, str],
) -> dict:
    """Compare per-table row counts and CHECKSUM TABLE values between source and destination DBs."""
    all_ok = True
    details: dict[str, dict] = {}

    for src_db, src_tables in src_db_stats.items():
        dst_db = db_name_map.get(src_db, src_db)
        dst_tables = dst_db_stats.get(dst_db, {})
        diffs: list[str] = []

        for tbl, s_meta in src_tables.items():
            d_meta = dst_tables.get(tbl)
            if not d_meta:
                diffs.append(f"Missing table: {tbl}")
                continue
            if s_meta.get("rows") != d_meta.get("rows"):
                diffs.append(
                    f"Row count mismatch on {tbl}: src={s_meta.get('rows')} vs dst={d_meta.get('rows')}"
                )
            elif s_meta.get("checksum") and d_meta.get("checksum") and s_meta["checksum"] != d_meta["checksum"]:
                diffs.append(f"Checksum mismatch on {tbl}")

        if diffs:
            all_ok = False
        details[f"{src_db} -> {dst_db}"] = {
            "ok": len(diffs) == 0,
            "src_table_count": len(src_tables),
            "dst_table_count": len(dst_tables),
            "diffs": diffs,
        }

    return {"ok": all_ok, "databases": details}


def _logout(conn) -> None:
    try:
        conn.logout()
    except Exception:
        pass


def _folder_count(conn, name: str) -> int:
    status, data = conn.select(_quote_mailbox(name), readonly=True)
    if status != "OK":
        raise ValueError("Cannot select folder")
    try:
        count = int(data[0])
        if count < 0:
            raise ValueError
        return count
    except (TypeError, ValueError, IndexError):
        raise ValueError("Invalid folder message count") from None


def verify_mailboxes_imap(
    src_host: str,
    dst_host: str,
    mailbox_creds: list[dict],
    port: int = 993,
    use_ssl: bool = True,
) -> dict:
    """Check each source folder against its mapped destination using counts only."""
    results: dict[str, dict] = {}
    for mb in mailbox_creds:
        addr = mb["email"]
        src_pw = mb.get("src_password", "")
        dst_pw = mb.get("dst_password") or src_pw
        if not src_pw or not dst_pw:
            results[addr] = {"ok": False, "error": "Missing credentials for verification"}
            continue
        try:
            with ExitStack() as cleanup:
                src = _connect(src_host, port, use_ssl, addr, src_pw)
                cleanup.callback(_logout, src)
                dst = _connect(dst_host, port, use_ssl, addr, dst_pw)
                cleanup.callback(_logout, dst)
                src_folders = _list_folders(src, strict=True)
                dst_folders = _list_folders(dst, strict=True)
                if not src_folders:
                    raise RuntimeError("No selectable source folders")
                src_ns = _get_personal_namespace(src, src_folders)
                dst_ns = _get_personal_namespace(dst, dst_folders)
                issues = {}
                seen_targets = set()
                src_total = dst_total = checked = 0
                for folder in src_folders:
                    target = _map_folder_name(folder, src_ns, dst_ns, dst_folders)
                    try:
                        if target in seen_targets:
                            raise ValueError(f"Multiple source folders map to {target}")
                        seen_targets.add(target)
                        src_count = _folder_count(src, folder.name)
                    except ValueError as exc:
                        issues[folder.name] = f"Source: {exc}"
                        continue
                    try:
                        dst_count = _folder_count(dst, target)
                    except ValueError as exc:
                        issues[folder.name] = f"Destination ({target}): {exc}"
                        continue
                    src_total += src_count
                    dst_total += dst_count
                    checked += 1
                    if dst_count < src_count:
                        issues[folder.name] = f"Destination ({target}): {dst_count} vs {src_count} source messages"
                results[addr] = {
                    "ok": not issues,
                    "src_total": src_total,
                    "dst_total": dst_total,
                    "src_folders": len(src_folders),
                    "dst_folders": len(dst_folders),
                    "folders_checked": checked,
                    "folder_issues": issues,
                }
        except Exception as exc:
            results[addr] = {"ok": False, "error": str(exc)}

    return {"ok": bool(results) and all(result["ok"] for result in results.values()), "mailboxes": results}
