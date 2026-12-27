"""Focused checks for cloud-login startup diagnostics."""

import os
import time

from app.services import cloud_login_service


def test_startup_failure_names_process_and_exit_code(monkeypatch):
    monkeypatch.setattr(cloud_login_service, "_stderr_tail", lambda *_args: "display unavailable")

    class ExitedProcess:
        def poll(self):
            return 7

    try:
        cloud_login_service._wait_ready(ExitedProcess(), "Xvfb", lambda: False, "unused", timeout=0.1)
    except RuntimeError as error:
        assert "Xvfb" in str(error)
        assert "退出码 7" in str(error)
        assert "display unavailable" in str(error)
    else:
        raise AssertionError("expected startup diagnostic")


def test_stderr_capture_adds_timestamp_and_process_name(tmp_path):
    read_fd, write_fd = os.pipe()
    proc = type("Proc", (), {"stderr": os.fdopen(read_fd, "rb")})()
    log_path = tmp_path / "cloud.log"
    cloud_login_service._capture_stderr(proc, "Xvfb", str(log_path))
    os.write(write_fd, b"fatal display error\n")
    os.close(write_fd)
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        if log_path.exists() and "fatal display error" in log_path.read_text(encoding="utf-8"):
            break
        time.sleep(0.01)
    content = log_path.read_text(encoding="utf-8")
    assert "[Xvfb] fatal display error" in content
    assert content[:4].isdigit()
