import base64
import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from urllib.parse import parse_qs
import httpx
import pytest

from hostingsync.core.models import AccountDetail, AccountSummary, FtpCredentials, MigrationPlan, ServerAuth
from hostingsync.core.orchestrator import MigrationOrchestrator
from hostingsync.core.state import StateStore
from hostingsync.transport.php_helper import (
    DatabaseAuthenticationError, PhpHelperBusyError, PhpHelperClient, PhpHelperRetryableError, PhpHelperWebServerForbidden,
    SourceZipWriteError, TargetZipWriteError, render_php_helper,
)


def test_render_php_helper_embeds_token_and_expiry():
    script = render_php_helper("tok_abc_123", ttl_seconds=600)
    assert "define('HS_TOKEN', 'tok_abc_123');" in script
    m = re.search(r"define\('HS_EXPIRES', (\d+)\);", script)
    assert m is not None
    assert int(m.group(1)) > 0
    assert "hash_equals(HS_TOKEN, $hdr)" in script
    assert "unlink(__FILE__)" in script
    assert "zip_create" in script
    assert "zip_download" in script
    assert "zip_extract" in script
    assert "zip_pull" in script
    assert "zip_upload_chunk" in script
    assert "zip_sha256" in script
    assert "expected_sha256" in script
    assert "has_zip" in script


@pytest.mark.asyncio
async def test_php_helper_client_zip_roundtrip_and_sni(tmp_path):
    seen_sni: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(str(request.extensions.get("sni_hostname") or ""))
        action = request.url.params.get("action")
        if action == "ping":
            return httpx.Response(200, json={"ok": True, "has_zip": True})
        if action == "zip_create":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "files": 2,
                    "bytes": 120,
                    "zip_size": 80,
                    "zip_sha256": "deadbeef1234",
                    "zip_name": "_hs_bundle_tok.zip",
                    "manifest": {"wp-config.php": {"size": 20}},
                    "configs_b64": {
                        "wp-config.php": base64.b64encode(b"DB_PASSWORD='secret'").decode("ascii")
                    },
                },
            )
        if action == "zip_download":
            payload = b"PK\x03\x04dummyzip"
            return httpx.Response(200, content=payload, headers={"Content-Length": str(len(payload))})
        if action == "zip_extract":
            body = json.loads(request.content.decode("utf-8"))
            assert body["zip_name"] == "_hs_up_1234.zip"
            assert body["start"] == 500
            assert body["limit"] == 500
            assert body["expected_sha256"] == "deadbeef1234"
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "files": 1,
                    "extracted": 1,
                    "next_index": 501,
                    "total": 501,
                    "done": True,
                    "manifest": {"wp-config.php": {"size": 20}},
                },
            )
        return httpx.Response(404)

    ftp = FtpCredentials(host="198.51.100.1", username="u", password="p")
    client = PhpHelperClient(
        ftp, domain="example.com", server_ip="198.51.100.1", transport=httpx.MockTransport(handler)
    )
    assert (await client.ping())["has_zip"] is True
    created = await client.create_zip()
    assert created["files"] == 2
    assert created["zip_sha256"] == "deadbeef1234"
    assert created["configs"]["wp-config.php"] == "DB_PASSWORD='secret'"

    dl_path = tmp_path / "bundle.zip"
    size = await client.download_zip(dl_path)
    assert size == len(b"PK\x03\x04dummyzip")
    assert dl_path.read_bytes() == b"PK\x03\x04dummyzip"

    ext = await client.extract_zip(
        "_hs_up_1234.zip", start=500, limit=500, expected_sha256="deadbeef1234"
    )
    assert ext["files"] == 1
    assert ext["done"] is True
    assert ext["next_index"] == 501
    assert seen_sni and all(s == "example.com" for s in seen_sni)


@pytest.mark.asyncio
async def test_php_helper_pull_zip_and_chunked_upload(tmp_path):
    chunks: list[tuple[int, bytes, str]] = []
    pull_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        action = request.url.params.get("action")
        sni = str(request.extensions.get("sni_hostname") or "")
        if action == "zip_pull":
            payload = json.loads(request.content.decode("utf-8"))
            pull_payloads.append(payload)
            return httpx.Response(200, json={"ok": True, "bytes": 1024})
        if action == "zip_upload_chunk":
            assert request.headers.get("content-type") == "application/octet-stream"
            offset = int(request.url.params["offset"])
            chunks.append((offset, request.content, sni))
            if offset == 4 and len(chunks) == 2:
                return httpx.Response(200, json={"ok": True, "written": 2, "size": 6})
            return httpx.Response(200, json={"ok": True, "written": len(request.content), "size": offset + len(request.content)})
        return httpx.Response(404)

    client = PhpHelperClient(
        None, domain="example.com", server_ip="198.51.100.1", transport=httpx.MockTransport(handler)
    )
    res = await client.pull_zip("https://src.example.com/_hs_s.php?action=zip_download", "tok1", "_hs_abc123.zip")
    assert res == {"ok": True, "bytes": 1024}
    assert pull_payloads[0]["zip_name"] == "_hs_abc123.zip"

    src_zip = tmp_path / "local.zip"
    src_zip.write_bytes(b"0123456789")
    total_sent = await client.upload_zip_chunked("_hs_abc123.zip", src_zip, chunk_size=4)
    assert total_sent == 10
    assert chunks == [
        (0, b"0123", "example.com"),
        (4, b"4567", "example.com"),
        (4, b"4567", "example.com"),
        (8, b"89", "example.com"),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("write_failed", [False, True])
async def test_php_helper_http500_after_ping_reports_helper_failure(write_failed):
    def handler(request: httpx.Request) -> httpx.Response:
        action = request.url.params.get("action")
        if action == "ping":
            return httpx.Response(200, json={"ok": True, "has_zip": True})
        if action == "zip_extract":
            payload = {"ok": False, "error": "Disk full"}
            if write_failed:
                payload["code"] = "target_zip_write_failed"
            return httpx.Response(500, json=payload)
        return httpx.Response(404)

    client = PhpHelperClient(
        None, domain="example.com", server_ip="198.51.100.1", transport=httpx.MockTransport(handler)
    )
    await client.ping()
    with pytest.raises(RuntimeError) as exc_info:
        await client.extract_zip("_hs_x.zip")
    assert isinstance(exc_info.value, TargetZipWriteError) is write_failed
    msg = str(exc_info.value)
    assert "PHP helper zip_extract failed on example.com (HTTP 500): Disk full" in msg
    assert "Could not reach PHP helper" not in msg


@pytest.mark.asyncio
async def test_php_helper_stops_upload_after_target_write_failure(tmp_path):
    source_zip = tmp_path / "source.zip"
    source_zip.write_bytes(b"0123456789")

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.params["offset"])
        return httpx.Response(500, json={
            "ok": False,
            "error": "Incomplete zip chunk write",
            "code": "target_zip_write_failed",
        })

    calls = []
    client = PhpHelperClient(None, domain="example.com", transport=httpx.MockTransport(handler))

    with pytest.raises(TargetZipWriteError, match="Incomplete zip chunk write"):
        await client.upload_zip_chunked(client.target_zip_name, source_zip, chunk_size=4)
    assert calls == ["0"]


@pytest.mark.asyncio
async def test_db_helper_preserves_mysql_error_without_following_redirects():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.host, request.url.params["action"]))
        if request.url.params["action"] == "ping":
            assert not request.content
            return httpx.Response(200, json={"ok": True, "has_mysqli": True})
        if request.url.host != "192.0.2.1":
            return httpx.Response(301, headers={"Location": "https://example.com/"})
        return httpx.Response(500, json={"error": "Access denied", "code": "db_auth_failed"})

    client = PhpHelperClient(None, "example.com", server_ip="192.0.2.1", transport=httpx.MockTransport(handler))
    with pytest.raises(DatabaseAuthenticationError, match="Access denied"):
        await client.dump_db("database", "user", "secret")
    assert calls == [("192.0.2.1", "ping"), ("192.0.2.1", "dump")]


@pytest.mark.asyncio
@pytest.mark.parametrize("html_block", [True, False])
async def test_zip_helper_distinguishes_web_server_and_php_forbidden(html_block):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["action"] == "ping":
            return httpx.Response(200, json={"ok": True})
        if html_block:
            return httpx.Response(403, text="<html>Forbidden</html>", headers={"Content-Type": "text/html"})
        return httpx.Response(403, json={"ok": False, "error": "Forbidden"})

    client = PhpHelperClient(None, "example.com", transport=httpx.MockTransport(handler))
    await client.ping()
    with pytest.raises(RuntimeError, match=r"(returned HTTP 403|HTTP 403\): Forbidden)") as exc:
        await client.extract_zip(client.target_zip_name)
    assert isinstance(exc.value, PhpHelperWebServerForbidden) is html_block


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["zip_create", "zip_extract"])
async def test_zip_gateway_timeout_is_retryable(action):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["action"] == action
        return httpx.Response(504, text="Gateway Time-out")

    client = PhpHelperClient(None, domain="example.com", transport=httpx.MockTransport(handler))
    with pytest.raises(PhpHelperRetryableError, match=rf"{action} failed.*HTTP 504"):
        if action == "zip_create":
            await client.create_zip(["index.php"])
        else:
            await client.extract_zip(client.target_zip_name)


@pytest.mark.asyncio
async def test_zip_extract_timeout_identifies_the_failed_action():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.extensions["timeout"]["read"] == 60.0
        raise httpx.ReadTimeout("")

    client = PhpHelperClient(None, domain="example.com", transport=httpx.MockTransport(handler))
    client.use_zip_checkpoint("0" * 32)
    with pytest.raises(PhpHelperRetryableError, match="for zip_extract: ReadTimeout"):
        await client.extract_zip(client.target_zip_name, batch=0)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"PHP built-in server did not listen on 127.0.0.1:{port}")


@pytest.mark.asyncio
@pytest.mark.parametrize("source_error", [SourceZipWriteError("Source quota exceeded"), PhpHelperRetryableError("HTTP 504")])
async def test_real_php_zip_create_and_batched_stream_extract(tmp_path, monkeypatch, source_error):
    php_bin = shutil.which("php")
    if not php_bin:
        pytest.skip("php binary not installed")
    zip_check = subprocess.run([php_bin, "-r", "exit(class_exists('ZipArchive') ? 0 : 1);"])
    if zip_check.returncode != 0:
        pytest.skip("PHP ZipArchive extension not available")

    src_dir = tmp_path / "src_docroot"
    dst_dir = tmp_path / "dst_docroot"
    src_temp = tmp_path / "src_temp"
    src_dir.mkdir()
    dst_dir.mkdir()
    src_temp.mkdir()

    # Source site files + panel-managed entries
    (src_dir / ".htaccess").write_text("RewriteEngine On\n")
    (src_dir / "index.php").write_text("<?php echo 'hello';\n")
    (src_dir / "wp-config.php").write_text("<?php define('DB_NAME', 'site_db');\n")
    (src_dir / "wp-content" / "uploads").mkdir(parents=True)
    (src_dir / "wp-content" / "uploads" / "a.txt").write_text("asset payload")
    (src_dir / ".well-known").mkdir()
    (src_dir / ".well-known" / "test.txt").write_text("panel ssl challenge")
    (src_dir / ".ftpquota").write_text("999")
    (src_dir / "cgi-bin").mkdir()
    (src_dir / "cgi-bin" / "x.cgi").write_text("#!/bin/sh\n")
    cagefs = src_dir / ".cagefs" / "opt" / "alt" / "php44" / "link"
    cagefs.mkdir(parents=True)
    outside_config = tmp_path / "outside.conf"
    outside_config.write_text("Host configuration")
    (cagefs / "conf").symlink_to(outside_config)

    # Pre-existing read-only .htaccess and panel .well-known on target
    (dst_dir / ".htaccess").write_text("# default read-only htaccess")
    os.chmod(dst_dir / ".htaccess", 0o444)
    (dst_dir / ".well-known").mkdir()
    (dst_dir / ".well-known" / "keep.txt").write_text("keep")

    src_helper = PhpHelperClient(None, domain="127.0.0.1")
    dst_helper = PhpHelperClient(None, domain="127.0.0.1")
    (src_dir / src_helper.filename).write_text(src_helper.render_script())
    (dst_dir / dst_helper.filename).write_text(dst_helper.render_script())

    src_port = _free_port()
    dst_port = _free_port()
    src_proc = subprocess.Popen(
        [
            php_bin, "-d", f"open_basedir={src_dir}{os.pathsep}{src_temp}",
            "-d", f"sys_temp_dir={src_temp}", "-S", f"127.0.0.1:{src_port}", "-t", str(src_dir),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    dst_proc = subprocess.Popen(
        [php_bin, "-S", f"127.0.0.1:{dst_port}", "-t", str(dst_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_port(src_port)
        _wait_for_port(dst_port)
        src_helper.domain = f"127.0.0.1:{src_port}"
        dst_helper.domain = f"127.0.0.1:{dst_port}"

        assert (await src_helper.ping())["has_zip"] is True
        assert (await dst_helper.ping())["has_zip"] is True

        expired_zip = dst_dir / "_hs_0123456789abcdef.zip"
        expired_zip.write_bytes(b"abandoned")
        os.utime(expired_zip, (time.time() - 7300, time.time() - 7300))
        fresh_zip = dst_dir / "_hs_fedcba9876543210.zip"
        fresh_zip.write_bytes(b"active")
        capacity = await dst_helper.prepare_destination()
        assert capacity["free_bytes"] > 0
        assert capacity["removed_archives"] == 1
        assert not expired_zip.exists()
        assert fresh_zip.exists()

        created = await src_helper.create_zip()
        assert created["zip_sha256"]
        assert ".htaccess" in created["manifest"]
        assert "index.php" in created["manifest"]
        assert "wp-config.php" in created["manifest"]
        assert "wp-content/uploads/a.txt" in created["manifest"]
        # Panel-managed entries were excluded from archive
        assert all(
            not k.startswith((".cagefs", ".well-known", "cgi-bin", ".ftpquota"))
            for k in created["manifest"]
        )

        # Sliced download from src with SHA-256 verification and chunked upload to dst
        local_zip = tmp_path / "downloaded.zip"
        dl_bytes = await src_helper.download_zip(
            local_zip,
            expected_size=created["zip_size"],
            expected_sha256=created["zip_sha256"],
            chunk_size=128,
        )
        assert dl_bytes == created["zip_size"]
        remote_zip = "_hs_deadbeef1234.zip"
        await dst_helper.upload_zip_chunked(remote_zip, local_zip, chunk_size=128)

        # Also exercise sliced server-to-server pull directly from src_port -> dst_port
        remote_pulled = "_hs_cafe1234.zip"
        off = 0
        pull_slices = 0
        while off < created["zip_size"]:
            slen = min(128, created["zip_size"] - off)
            res = await dst_helper.pull_zip(
                f"http://127.0.0.1:{src_port}/{src_helper.filename}?action=zip_download&offset={off}&length={slen}",
                src_helper.token,
                remote_pulled,
                offset=off,
                expected_len=slen,
            )
            assert res["written"] == slen
            off += slen
            pull_slices += 1
        assert pull_slices >= 2
        await dst_helper.verify_zip(
            remote_pulled, expected_sha256=created["zip_sha256"], expected_size=created["zip_size"]
        )

        pulled_path = dst_dir / remote_pulled
        archive = pulled_path.read_bytes()
        corrupted = bytes([archive[0] ^ 1]) + archive[1:]
        pulled_path.write_bytes(corrupted)
        with pytest.raises(RuntimeError, match="HTTP 422.*SHA-256 mismatch") as bad_exc:
            await dst_helper.verify_zip(
                remote_pulled, expected_sha256=created["zip_sha256"], expected_size=created["zip_size"]
            )
        assert f"actual_size={created['zip_size']}, expected_size={created['zip_size']}" in str(bad_exc.value)
        assert not pulled_path.exists()

        # A publish conflict must restore any pre-existing files and remove the failed attempt.
        conflict_zip = dst_helper.target_zip_name
        await dst_helper.upload_zip_chunked(conflict_zip, local_zip)
        (dst_dir / "index.php").mkdir()
        with pytest.raises(RuntimeError, match="Target path conflicts with archive"):
            await dst_helper.extract_zip(conflict_zip, expected_sha256=created["zip_sha256"])
        assert (dst_dir / ".htaccess").read_text() == "# default read-only htaccess"
        assert not (dst_dir / "wp-config.php").exists()
        assert not (dst_dir / conflict_zip).exists()
        assert not (dst_dir / f"{conflict_zip}.unpack").exists()
        (dst_dir / "index.php").rmdir()

        pulled_path.write_bytes(corrupted)
        with pytest.raises(RuntimeError, match="HTTP 422.*SHA-256 mismatch"):
            await dst_helper.extract_zip(
                remote_pulled,
                start=0,
                limit=2,
                expected_sha256=created["zip_sha256"],
                expected_size=created["zip_size"],
            )
        assert not pulled_path.exists()

        # Batched extraction (limit=2 forces multiple batches)
        dst_manifest = {}
        start = 0
        batches = 0
        while True:
            batches += 1
            batch = await dst_helper.extract_zip(
                remote_zip,
                start=start,
                limit=2,
                expected_sha256=created["zip_sha256"] if start == 0 else "",
                expected_size=created["zip_size"] if start == 0 else 0,
            )
            assert batch["errors"] == []
            dst_manifest.update(batch["manifest"])
            if batch["done"]:
                break
            start = batch["next_index"]

        assert batches >= 2
        assert not (dst_dir / remote_zip).exists()
        assert (dst_dir / ".htaccess").read_text() == "RewriteEngine On\n"
        assert (dst_dir / "index.php").read_text() == "<?php echo 'hello';\n"
        assert (dst_dir / "wp-config.php").read_text() == "<?php define('DB_NAME', 'site_db');\n"
        assert (dst_dir / "wp-content" / "uploads" / "a.txt").read_text() == "asset payload"
        assert (dst_dir / ".well-known" / "keep.txt").read_text() == "keep"
        assert not (dst_dir / ".well-known" / "test.txt").exists()
        assert dst_manifest == created["manifest"]

        # The source and target budgets both rule out a single archive. A transient
        # source write failure forces the planner to shrink its first selection.
        (src_dir / "a.txt").write_bytes(b"a" * 800)
        (src_dir / "b.txt").write_bytes(b"b" * 800)
        (src_dir / "c.txt").write_bytes(b"c" * 600)
        (src_dir / "d.txt").write_bytes(b"d" * 600)
        (src_dir / "empty-dir").mkdir()
        inventory = await src_helper.zip_inventory()
        assert inventory["entries"]["empty-dir"] == -1
        assert ".well-known" not in inventory["entries"]
        assert all(not path.startswith(".cagefs") for path in inventory["entries"])
        site_size = sum(max(size, 0) for size in inventory["entries"].values())

        class QuotaAdapter:
            def __init__(self, available):
                self.available = available

            async def get_account_free_bytes(self, account_id):
                return self.available

        db_path = tmp_path / "orchestrator.db"
        store = StateStore(db_path)
        server = store.create_server("Test", ServerAuth(panel_type="cpanel", host="test.example"))
        plan = MigrationPlan(
            source_detail=AccountDetail(summary=AccountSummary(username="site", primary_domain="test.example")),
            source_panel="cpanel", target_panel="cpanel", target_username="site", target_domain="test.example",
        )
        job_id = store.create_migration_job(server, server, "site", "site", "test.example", "", "auto_generate", plan)
        stage_id = store.get_file_checkpoint(job_id, create=True)["stage_id"]
        stage = dst_dir / f"_hs_stage_{stage_id}"

        def deploy_target_helper():
            helper = PhpHelperClient(None, dst_helper.domain)
            helper.use_zip_checkpoint(stage_id)
            (dst_dir / helper.filename).write_text(helper.render_script())
            return helper

        # A response can be lost after PHP has staged only part of an archive.
        partial_receiver = deploy_target_helper()
        await partial_receiver.ping()
        await partial_receiver.upload_zip_chunked(partial_receiver.target_zip_name, local_zip)
        extraction = {"batch": 99, "expected_sha256": created["zip_sha256"], "expected_size": created["zip_size"]}
        first_window = await partial_receiver.extract_zip(partial_receiver.target_zip_name, limit=1, **extraction)
        assert not first_window["done"]
        replay = await partial_receiver.extract_zip(partial_receiver.target_zip_name, limit=2, **extraction)
        assert replay["next_index"] == 2
        assert replay["manifest"].items() >= first_window["manifest"].items()
        await partial_receiver.discard_zip_batches([99])
        await partial_receiver.cleanup()

        messages = []
        original_create = src_helper.create_zip
        selections = []
        published_batches = []

        async def create_batch(paths):
            selections.append(paths)
            if len(selections) == 1:
                assert len(paths) > 1
                raise source_error
            return await original_create(paths)

        async def run_transfer(orchestrator, receiver):
            await receiver.ping()
            monkeypatch.setattr(orchestrator, "_log", lambda job_id, message, *args, **kwargs: messages.append(message))
            return await orchestrator._transfer_zip_batches(
                job_id, src_helper, receiver, QuotaAdapter(2700), QuotaAdapter(site_size + 1050),
                "source", "target", receiver.domain, {"src": None, "dst": None}, threading.Event(), [],
                checkpoint=orchestrator.store.get_file_checkpoint(job_id),
            )

        first_receiver = deploy_target_helper()
        await first_receiver.ping()
        with (dst_dir / "_hs_zip_staging.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with pytest.raises(PhpHelperBusyError, match="409"):
                await first_receiver.zip_checkpoint_status()
        assert not (await first_receiver.zip_checkpoint_status())["published"]
        original_extract = first_receiver.extract_zip
        extract_limits = []

        async def lose_extract_response(zip_name, *, start=0, limit=0, expected_sha256="", expected_size=0, batch=None):
            response = await original_extract(
                zip_name, start=start, limit=limit, expected_sha256=expected_sha256,
                expected_size=expected_size, batch=batch,
            )
            extract_limits.append(limit)
            if len(extract_limits) == 1:
                assert response["done"]
                if isinstance(source_error, SourceZipWriteError):
                    raise PhpHelperWebServerForbidden("Web server HTTP 403")
                raise PhpHelperRetryableError("Lost the completed extraction response")
            return response

        monkeypatch.setattr(first_receiver, "extract_zip", lose_extract_response)
        first_app = MigrationOrchestrator(store)
        original_transfer = first_app._transfer_zip_archive

        async def lose_batch_response(*args, **kwargs):
            await original_transfer(*args, **kwargs)
            raise httpx.ReadTimeout("Lost the response after staging")

        monkeypatch.setattr(src_helper, "create_zip", create_batch)
        monkeypatch.setattr(first_app, "_transfer_zip_archive", lose_batch_response)
        with pytest.raises(httpx.ReadTimeout, match="after staging"):
            await run_transfer(first_app, first_receiver)
        if isinstance(source_error, SourceZipWriteError):
            assert extract_limits == [64, 64]
            assert any("Web server returned 403; retrying" in message for message in messages)
        else:
            assert extract_limits == [64, 32]
            assert any("Retrying extraction of ZIP batch" in message for message in messages)
        await first_receiver.cleanup()
        assert not (dst_dir / first_receiver.filename).exists()
        assert (stage / "batch.0" / "index").is_file()
        assert not (dst_dir / "a.txt").exists()
        orphan_archive = dst_dir / first_receiver.target_zip_name
        orphan_part = dst_dir / (first_receiver.target_zip_name + ".part")
        orphan_archive.write_bytes(b"An archive left behind by an interrupted worker")
        orphan_part.write_bytes(b"An incomplete slice")

        second_receiver = deploy_target_helper()
        original_publish = second_receiver.publish_zip_batches

        async def lose_publish_response(batch_ids):
            assert not (dst_dir / "a.txt").exists()
            assert not (dst_dir / "b.txt").exists()
            assert not (dst_dir / second_receiver.target_zip_name).exists()
            assert not orphan_archive.exists() and not orphan_part.exists()
            assert (stage / "batch.0" / "index").is_file()
            published_batches.extend(batch_ids)
            await original_publish(batch_ids)
            raise httpx.ReadTimeout("Lost the response after publishing")

        monkeypatch.setattr(second_receiver, "publish_zip_batches", lose_publish_response)
        with pytest.raises(httpx.ReadTimeout, match="after publishing"):
            await run_transfer(MigrationOrchestrator(StateStore(db_path)), second_receiver)
        await second_receiver.cleanup()
        assert (stage / "published").is_file()
        assert len(selections[1]) == len(selections[0]) // 2
        assert len(published_batches) == len(selections) - 1
        assert len(published_batches) > 1
        assert not set(selections[1]).intersection(path for paths in selections[2:] for path in paths)
        assert any("Retrying ZIP batch" in message for message in messages)
        assert any("Resuming file transfer with 1 verified ZIP batches" in message for message in messages)

        third_receiver = deploy_target_helper()
        before = len(selections)
        relayed = await run_transfer(MigrationOrchestrator(StateStore(db_path)), third_receiver)
        await third_receiver.cleanup()
        assert len(selections) == before
        assert not stage.exists()
        assert relayed["manifest"] == relayed["dst_manifest"]
        assert relayed["bytes_copied"] == site_size
        assert "wp-config.php" in relayed["configs"]
        assert (dst_dir / "a.txt").read_bytes() == b"a" * 800
        assert (dst_dir / "b.txt").read_bytes() == b"b" * 800
        assert (dst_dir / "empty-dir").is_dir()
        file_step = next(step for step in store.get_steps(job_id) if step.step_name == "transfer_files")
        baseline = file_step.details["pending_manifest"]
        assert file_step.details["initial_manifest"]["a.txt"]["sha256"] == baseline["a.txt"]["sha256"]
        store.update_step(job_id, "transfer_files", status="done")
        assert store.get_file_checkpoint(job_id) is None

        # Simulate cutover with a same-size source edit, a destination customization,
        # a removed source file, a missing destination file, and a new source file.
        (src_dir / "a.txt").write_bytes(b"x" * 800)
        (dst_dir / "b.txt").write_bytes(b"destination edit")
        (src_dir / "c.txt").unlink()
        (dst_dir / "d.txt").unlink()
        (src_dir / "new.txt").write_bytes(b"new")
        store.get_file_checkpoint(job_id, create=True)
        stage_id = store.get_file_checkpoint(job_id)["stage_id"]
        delta_receiver = deploy_target_helper()
        delta = await MigrationOrchestrator(store)._transfer_zip_batches(
            job_id, src_helper, delta_receiver, QuotaAdapter(100000), QuotaAdapter(100000),
            "source", "target", delta_receiver.domain, {"src": None, "dst": None}, threading.Event(), [],
            checkpoint=store.get_file_checkpoint(job_id), previous_manifest=baseline,
        )
        await delta_receiver.cleanup()
        assert set(delta["manifest"]) == {"a.txt", "d.txt", "new.txt"}
        assert (dst_dir / "a.txt").read_bytes() == b"x" * 800
        assert (dst_dir / "b.txt").read_bytes() == b"destination edit"
        assert (dst_dir / "c.txt").read_bytes() == b"c" * 600
        assert (dst_dir / "d.txt").read_bytes() == b"d" * 600

        if isinstance(source_error, SourceZipWriteError):
            class ImmediateWait(threading.Event):
                def wait(self, timeout=None):
                    return self.is_set()

            large_file = src_dir / "error.log"
            size = 70 * 1024 * 1024
            with large_file.open("wb") as log:
                log.write(b"start")
                log.seek(size - 3)
                log.write(b"end")
            file_step = next(step for step in store.get_steps(job_id) if step.step_name == "transfer_files")
            baseline = file_step.details["pending_manifest"]
            store.update_step(job_id, "transfer_files", status="done")
            checkpoint = store.get_file_checkpoint(job_id, create=True)
            stage_id = checkpoint["stage_id"]
            receiver = deploy_target_helper()
            original_extract = receiver.extract_zip
            busy_limits = []
            offsets = []
            with (dst_dir / "_hs_zip_staging.lock").open("r") as lock:
                async def extract_large(zip_name, *, start=0, limit=0, expected_sha256="", expected_size=0, batch=None):
                    if not busy_limits:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    try:
                        result = await original_extract(
                            zip_name, start=start, limit=limit, expected_sha256=expected_sha256,
                            expected_size=expected_size, batch=batch,
                        )
                    except PhpHelperBusyError:
                        busy_limits.append(limit)
                        if len(busy_limits) == 5:
                            fcntl.flock(lock, fcntl.LOCK_UN)
                        raise
                    if result["partial_bytes"]:
                        offsets.append(result["partial_bytes"])
                        assert result["next_index"] == start == 0
                        assert not (dst_dir / "error.log").exists()
                    return result

                monkeypatch.setattr(receiver, "extract_zip", extract_large)
                await receiver.ping()
                quota = QuotaAdapter(size * 3)
                result = await MigrationOrchestrator(store)._transfer_zip_batches(
                    job_id, src_helper, receiver, quota, quota, "source", "target", receiver.domain,
                    {"src": None, "dst": None}, ImmediateWait(), [],
                    checkpoint=checkpoint, previous_manifest=baseline,
                )
            await receiver.cleanup()
            assert result["manifest"] == {"error.log": {"size": size}}
            assert busy_limits == [64] * 5
            assert len(offsets) >= 2 and offsets == sorted(set(offsets))
            with large_file.open("rb") as source, (dst_dir / "error.log").open("rb") as target:
                assert hashlib.file_digest(source, "sha256").digest() == hashlib.file_digest(target, "sha256").digest()

        # An interrupted batch leaves only attempt-owned staging, which cleanup removes.
        await dst_helper.upload_zip_chunked(conflict_zip, local_zip)
        first = await dst_helper.extract_zip(conflict_zip, limit=1, expected_sha256=created["zip_sha256"])
        assert not first["done"]
        assert (dst_dir / f"{conflict_zip}.unpack").is_dir()
        await src_helper.cleanup()
        await dst_helper.cleanup()
        assert not (dst_dir / conflict_zip).exists()
        assert not (dst_dir / f"{conflict_zip}.unpack").exists()
        assert (dst_dir / "index.php").read_text() == "<?php echo 'hello';\n"
    finally:
        for p in (src_proc, dst_proc):
            p.terminate()
            p.wait(timeout=5)


@pytest.mark.asyncio
async def test_import_db_uploads_chunks_and_resumes_after_503(monkeypatch):
    async def _noop_sleep(_delay):
        return None

    monkeypatch.setattr("hostingsync.transport.php_helper.asyncio.sleep", _noop_sleep)

    uploaded_chunks: list[tuple[int, int]] = []
    resets: list[str] = []
    step_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal step_calls
        action = request.url.params.get("action")
        if action == "ping":
            return httpx.Response(200, json={"ok": True, "has_mysqli": True})
        if action == "db_upload_chunk":
            offset = int(request.url.params["offset"])
            size = len(request.content)
            uploaded_chunks.append((offset, size))
            return httpx.Response(200, json={"ok": True, "written": size, "size": offset + size})
        if action == "db_import_step":
            form = parse_qs(request.content.decode("utf-8"))
            resets.append(form["reset"][0])
            step_calls += 1
            if step_calls == 1:
                return httpx.Response(
                    503,
                    text="<html><body>503 Service Unavailable</body></html>",
                    headers={"Content-Type": "text/html"},
                )
            if step_calls == 2:
                return httpx.Response(200, json={"ok": True, "offset": 50, "total": 100, "done": False})
            return httpx.Response(200, json={"ok": True, "offset": 100, "total": 100, "done": True})
        return httpx.Response(404)

    gz_sql = gzip.compress(os.urandom(2_500_000))
    progress_calls: list[tuple[int, int]] = []
    client = PhpHelperClient(None, domain="example.com", transport=httpx.MockTransport(handler))
    res = await client.import_db(
        "target_db",
        "target_user",
        "pw",
        gz_sql,
        progress_cb=lambda done, total: progress_calls.append((done, total)),
    )

    assert res["done"] is True
    assert len(uploaded_chunks) >= 3
    assert all(offset % 1048576 == 0 and 0 < size <= 1048576 for offset, size in uploaded_chunks)
    assert resets == ["1", "0", "0"]
    assert (100, 100) in progress_calls


@pytest.mark.asyncio
async def test_dump_db_rejects_empty_dump():
    def handler(request: httpx.Request) -> httpx.Response:
        action = request.url.params.get("action")
        if action == "ping":
            return httpx.Response(200, json={"ok": True, "has_mysqli": True})
        if action == "dump":
            return httpx.Response(200, content=gzip.compress(b""))
        return httpx.Response(404)

    client = PhpHelperClient(None, domain="example.com", transport=httpx.MockTransport(handler))
    with pytest.raises(RuntimeError, match="empty"):
        await client.dump_db("src_db", "src_user", "pw")


def test_rendered_helper_is_valid_php(tmp_path):
    php_bin = shutil.which("php")
    if not php_bin:
        pytest.skip("php binary not installed")
    helper_file = tmp_path / "helper.php"
    helper_file.write_text(render_php_helper("a" * 48), encoding="utf-8")
    proc = subprocess.run([php_bin, "-l", str(helper_file)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout
