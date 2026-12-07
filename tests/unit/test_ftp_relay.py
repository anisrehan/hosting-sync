import ftplib
from unittest.mock import MagicMock

import pytest

from hostingsync.core.models import FtpCredentials
from hostingsync.transport import ftp_relay


@pytest.mark.parametrize(
    ("phase", "response", "allow_fallback", "falls_back"),
    [
        ("login", "530 Login incorrect.", True, False),
        ("auth", "550 SSL/TLS required on the control channel", True, False),
        ("auth", "502 AUTH not implemented.", True, True),
        ("auth", "502 AUTH not implemented.", False, False),
    ],
)
def test_ftps_fallback_requires_explicit_tls_rejection(monkeypatch, phase, response, allow_fallback, falls_back):
    secure = MagicMock()
    getattr(secure, phase).side_effect = ftplib.error_perm(response)
    plain = MagicMock()
    monkeypatch.setattr(ftp_relay, "_ReusedFTP_TLS", MagicMock(return_value=secure))
    plain_factory = MagicMock(return_value=plain)
    monkeypatch.setattr(ftp_relay.ftplib, "FTP", plain_factory)
    creds = FtpCredentials(host="source", username="site", password="test", allow_plaintext_fallback=allow_fallback)

    if falls_back:
        with ftp_relay.FtpClient(creds) as client:
            assert client.ftp is plain
        plain.login.assert_called_once_with("site", "test")
    else:
        with pytest.raises(RuntimeError, match=f"FTPS failed on source:21 .*{response[:3]}"):
            ftp_relay.FtpClient(creds).connect()
        plain_factory.assert_not_called()
    secure.auth.assert_called_once()
    secure.close.assert_called_once()


def test_walk_prunes_hosting_directories_before_listing_them(monkeypatch):
    client = ftp_relay.FtpClient(FtpCredentials(host="source", username="site", password="test"))
    list_dir = MagicMock(side_effect={
        ".": [(".cagefs", True, 0), ("_hs_stage_previous", True, 0), ("assets", True, 0), (".htaccess", False, 6)],
        "assets": [("style.css", False, 20)],
    }.__getitem__)
    monkeypatch.setattr(client, "_list_dir", list_dir)

    assert client.walk_files() == [("assets/style.css", 20), (".htaccess", 6)]
    assert [call.args[0] for call in list_dir.call_args_list] == [".", "assets"]


@pytest.mark.parametrize("available, error", [(5, "Insufficient target disk space"), (20, "Disk quota exceeded")])
def test_relay_preserves_existing_files_and_removes_failed_upload(tmp_path, monkeypatch, available, error):
    source = MagicMock()
    source.__enter__.return_value = source
    source.walk_files.return_value = [("index.php", 4), ("other.php", 4)]
    source.download_bytes.return_value = b"new!"

    target = MagicMock()
    target.__enter__.return_value = target
    target.ftp.mkd.side_effect = lambda path: (tmp_path / path).mkdir()
    target.ftp.rmd.side_effect = lambda path: (tmp_path / path).rmdir()
    target.delete_file.side_effect = lambda path: (tmp_path / path).unlink(missing_ok=True)
    (tmp_path / "index.php").write_bytes(b"existing")

    def upload(path: str, data: bytes, *, created_cache):
        failing = path.endswith("file.2")
        (tmp_path / path).write_bytes(data[:1] if failing else data)
        if failing:
            raise OSError("Disk quota exceeded")

    target.upload_bytes.side_effect = upload
    monkeypatch.setattr(ftp_relay, "FtpClient", lambda creds: source if creds.host == "source" else target)
    src = FtpCredentials(host="source", username="site", password="test")
    dst = FtpCredentials(host="target", username="site", password="test")

    with pytest.raises((RuntimeError, OSError), match=error):
        ftp_relay.relay_files(src, dst, available_bytes=available)

    assert sorted(path.name for path in tmp_path.iterdir()) == ["index.php"]
    assert (tmp_path / "index.php").read_bytes() == b"existing"
    target.ftp.rename.assert_not_called()
    if available == 5:
        target.ftp.mkd.assert_not_called()
