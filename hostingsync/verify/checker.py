"""Verification helpers for migrated files, databases, and mailboxes."""
from hostingsync.mail.imap_engine import _connect, _list_folders, _quote_mailbox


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


def _folder_counts(host: str, port: int, ssl: bool, email_addr: str, password: str) -> dict[str, int]:
    conn = _connect(host, port, ssl, email_addr, password)
    counts: dict[str, int] = {}
    try:
        for folder in _list_folders(conn):
            st, data = conn.select(_quote_mailbox(folder.name), readonly=True)
            if st == "OK" and data and data[0]:
                try:
                    counts[folder.name] = int(data[0].decode("utf-8", errors="replace"))
                except ValueError:
                    counts[folder.name] = 0
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return counts


def verify_mailboxes_imap(
    src_host: str,
    dst_host: str,
    mailbox_creds: list[dict],
    port: int = 993,
    use_ssl: bool = True,
) -> dict:
    """Compare per-folder message counts between source and destination mailboxes read-only."""
    all_ok = True
    results: dict[str, dict] = {}
    for mb in mailbox_creds:
        addr = mb["email"]
        src_pw = mb.get("src_password", "")
        dst_pw = mb.get("dst_password") or src_pw
        if not src_pw or not dst_pw:
            results[addr] = {"ok": False, "error": "Missing credentials for verification"}
            all_ok = False
            continue
        try:
            src_counts = _folder_counts(src_host, port, use_ssl, addr, src_pw)
            dst_counts = _folder_counts(dst_host, port, use_ssl, addr, dst_pw)
            src_total = sum(src_counts.values())
            dst_total = sum(dst_counts.values())
            ok = dst_total >= src_total
            if not ok:
                all_ok = False
            results[addr] = {
                "ok": ok,
                "src_total": src_total,
                "dst_total": dst_total,
                "src_folders": len(src_counts),
                "dst_folders": len(dst_counts),
            }
        except Exception as exc:
            all_ok = False
            results[addr] = {"ok": False, "error": str(exc)}

    return {"ok": all_ok, "mailboxes": results}
