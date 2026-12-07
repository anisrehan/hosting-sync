from unittest.mock import MagicMock

import pytest

from hostingsync.core.models import FtpCredentials
from hostingsync.transport import ftp_relay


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
