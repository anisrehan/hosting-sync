import base64
import json
import os
import re
import shutil
import socket
import subprocess
import time
import httpx
import pytest

from hostingsync.core.models import FtpCredentials
from hostingsync.transport.php_helper import PhpHelperClient, render_php_helper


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
        (8, b"89", "example.com"),
    ]


@pytest.mark.asyncio
async def test_php_helper_http500_after_ping_reports_helper_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        action = request.url.params.get("action")
        if action == "ping":
            return httpx.Response(200, json={"ok": True, "has_zip": True})
        if action == "zip_extract":
            return httpx.Response(500, json={"ok": False, "error": "Disk full"})
        return httpx.Response(404)

    client = PhpHelperClient(
        None, domain="example.com", server_ip="198.51.100.1", transport=httpx.MockTransport(handler)
    )
    await client.ping()
    with pytest.raises(RuntimeError) as exc_info:
        await client.extract_zip("_hs_x.zip")
    msg = str(exc_info.value)
    assert "PHP helper zip_extract failed on example.com (HTTP 500): Disk full" in msg
    assert "Could not reach PHP helper" not in msg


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
async def test_real_php_zip_create_and_batched_stream_extract(tmp_path):
    php_bin = shutil.which("php")
    if not php_bin:
        pytest.skip("php binary not installed")
    zip_check = subprocess.run([php_bin, "-r", "exit(class_exists('ZipArchive') ? 0 : 1);"])
    if zip_check.returncode != 0:
        pytest.skip("PHP ZipArchive extension not available")

    src_dir = tmp_path / "src_docroot"
    dst_dir = tmp_path / "dst_docroot"
    src_dir.mkdir()
    dst_dir.mkdir()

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
        [php_bin, "-S", f"127.0.0.1:{src_port}", "-t", str(src_dir)],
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

        created = await src_helper.create_zip()
        assert created["zip_sha256"]
        assert ".htaccess" in created["manifest"]
        assert "index.php" in created["manifest"]
        assert "wp-config.php" in created["manifest"]
        assert "wp-content/uploads/a.txt" in created["manifest"]
        # Panel-managed entries were excluded from archive
        assert all(
            not k.startswith((".well-known", "cgi-bin", ".ftpquota"))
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
        assert (dst_dir / remote_pulled).stat().st_size == created["zip_size"]

        # Verify SHA-256 mismatch error reports actual_size and expected_size
        with pytest.raises(RuntimeError) as bad_exc:
            await dst_helper.extract_zip(
                remote_pulled,
                start=0,
                limit=2,
                expected_sha256="0" * 64,
                expected_size=created["zip_size"],
            )
        assert f"actual_size={created['zip_size']}, expected_size={created['zip_size']}" in str(bad_exc.value)
        assert not (dst_dir / remote_pulled).exists()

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

        await src_helper.cleanup()
        await dst_helper.cleanup()
    finally:
        for p in (src_proc, dst_proc):
            p.terminate()
            p.wait(timeout=5)
