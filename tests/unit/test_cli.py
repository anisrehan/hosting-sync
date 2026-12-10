import signal
import sys
import time
import subprocess

from hostingsync import cli


def test_stop_reports_not_running_and_cleans_stale_pidfile(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOSTING_SYNC_DATA_DIR", str(tmp_path))
    pid_file = tmp_path / "hosting-sync.pid"
    pid_file.write_text("999999", encoding="utf-8")
    monkeypatch.setattr(cli, "_find_serve_pids", lambda: [])

    rc = cli.main(["stop"])
    assert rc == 0
    assert not pid_file.exists()
    assert "not running" in capsys.readouterr().out


def test_stop_terminates_running_pid_from_pidfile(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOSTING_SYNC_DATA_DIR", str(tmp_path))
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        pid_file = tmp_path / "hosting-sync.pid"
        pid_file.write_text(str(proc.pid), encoding="utf-8")

        rc = cli.main(["stop"])
        assert rc == 0
        assert not pid_file.exists()
        assert f"PID {proc.pid}" in capsys.readouterr().out
        proc.wait(timeout=2)
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=2)


def test_serve_writes_and_removes_pidfile(tmp_path, monkeypatch):
    monkeypatch.setenv("HOSTING_SYNC_DATA_DIR", str(tmp_path))
    pid_file = tmp_path / "hosting-sync.pid"
    seen_pid = {}

    def fake_run(*args, **kwargs):
        seen_pid["text"] = pid_file.read_text(encoding="utf-8")

    monkeypatch.setattr(cli.uvicorn, "run", fake_run)
    rc = cli.main(["serve", "--host", "127.0.0.1", "--port", "8080"])
    assert rc == 0
    assert seen_pid["text"].isdigit()
    assert not pid_file.exists()
