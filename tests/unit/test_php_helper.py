import base64
import json
import re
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
