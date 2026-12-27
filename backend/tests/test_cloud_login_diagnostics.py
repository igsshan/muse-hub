"""Focused checks for cloud-login startup diagnostics."""

import asyncio
import logging
import os
import time
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from fastapi import WebSocketDisconnect

from app.routes import cloud_login
from app.services import cloud_login_service


def test_vnc_probe_distinguishes_connection_and_fragmented_banner(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.side_effect = [TimeoutError(), b'RFB ', b'003.008\n']
    connect = Mock(side_effect=[ConnectionRefusedError(), sock, sock])
    monkeypatch.setattr(cloud_login_service.socket, 'create_connection', connect)
    assert not cloud_login_service._vnc_ready(5927)
    assert not cloud_login_service._vnc_ready(5927)
    assert cloud_login_service._vnc_ready(5927)
    assert all(call.args[0] == ('127.0.0.1', 5927) for call in connect.call_args_list)
    assert 'connect=ConnectionRefusedError' in caplog.text
    assert 'recv=TimeoutError' in caplog.text and 'RFB 003.008' in caplog.text


def test_vnc_timeout_only_fails_on_confirmed_exit(monkeypatch, caplog):
    proc = Mock(pid=17)
    proc.poll.return_value = None
    monkeypatch.setattr(cloud_login_service, '_stderr_tail', lambda *_: 'test')
    wait = cloud_login_service._wait_ready
    wait(proc, 'x11vnc', lambda: False, 'unused', timeout=0, advisory=True)
    assert 'WS bridge' in caplog.text
    with pytest.raises(RuntimeError, match='启动超时'):
        wait(proc, 'Chromium CDP', lambda: False, 'unused', timeout=0)
    proc.poll.return_value = 1
    with pytest.raises(RuntimeError, match='退出码 1'):
        wait(proc, 'x11vnc', lambda: False, 'unused', timeout=0, advisory=True)


def test_x_socket_must_accept_connections(monkeypatch, tmp_path):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.connect.side_effect = [ConnectionRefusedError(), None]
    monkeypatch.setattr(cloud_login_service.socket, 'socket', Mock(return_value=sock))
    assert not cloud_login_service._x_ready(tmp_path)
    assert cloud_login_service._x_ready(tmp_path)


def test_spawn_uses_selected_port_and_continues_after_silent_vnc(monkeypatch, tmp_path, caplog):
    service = cloud_login_service
    monkeypatch.setattr(service, 'find_chromium_binary', lambda: 'chrome')
    monkeypatch.setattr(service.shutil, 'which', lambda name: name if name != 'openbox' else None)
    monkeypatch.setattr(service, 'profile_dir', lambda _: tmp_path / 'profile')
    monkeypatch.setattr(service, 'Path', lambda _: tmp_path / 'X11')
    monkeypatch.setattr(service, '_cloud_log_path', lambda _: 'unused')
    monkeypatch.setattr(service, '_capture_stderr', Mock())
    monkeypatch.setattr(service, '_x_ready', lambda _: True)
    monkeypatch.setattr(service, '_cdp_ready', lambda _: True)
    probe = Mock(return_value=False)
    monkeypatch.setattr(service, '_vnc_ready', probe)
    clock = Mock(monotonic=Mock(side_effect=range(20)))
    monkeypatch.setattr(service, 'time', clock)
    spawn = Mock(side_effect=lambda args, **kw: Mock(args=args, pid=17, poll=Mock(return_value=None)))
    monkeypatch.setattr(service.subprocess, 'Popen', spawn)
    caplog.set_level(logging.INFO)
    _, vnc, chrome = service._spawn_browser_stack(90, 5927, 9222, 2, '')
    assert vnc.args[vnc.args.index('-rfbport') + 1] == '5927'
    assert vnc.args[vnc.args.index('-listen') + 1] == '127.0.0.1'
    assert '-no6' in vnc.args and '-nolookup' in vnc.args
    probe.assert_called_once_with(5927)
    assert 'requested listen=127.0.0.1:5927' in caplog.text
    assert chrome.args[0] == 'chrome' and not vnc.terminate.called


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


def test_chromium_cdp_tail_uses_actual_tag_and_redacts(tmp_path):
    path = str(tmp_path / 'cloud.log')
    (tmp_path / 'cloud.log').write_text('[Chromium] previous session\n')
    read_fd, write_fd = os.pipe()
    proc = Mock(stderr=os.fdopen(read_fd, 'rb'))
    cloud_login_service._capture_stderr(proc, 'Chromium', path)
    assert cloud_login_service._stderr_tail('Chromium CDP', path) == '暂无输出'
    os.write(write_fd, b'Cookie: a=private; b=private\npassword=private\nDevTools listening on ws://localhost/private\n')
    os.close(write_fd)
    for _ in range(100):
        tail = cloud_login_service._stderr_tail('Chromium CDP', path)
        if 'DevTools' in tail:
            break
        time.sleep(0.01)
    assert 'DevTools' in tail and 'private' not in tail


def test_bridge_binary_handshake_and_status(monkeypatch, caplog):
    session = cloud_login_service.CloudLoginSession('private-token', 2, 'mock', 90, 5910, 9222)
    monkeypatch.setitem(cloud_login_service._by_token, session.token, session)
    monkeypatch.setitem(cloud_login_service._by_agent, 2, session)
    monkeypatch.setattr(cloud_login_service, 'has_profile', lambda _: False)
    caplog.set_level(logging.INFO)

    async def run():
        reader = asyncio.StreamReader()
        writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
        connect = AsyncMock(return_value=(reader, writer))
        monkeypatch.setattr(asyncio, 'open_connection', connect)
        ws = AsyncMock(headers={'sec-websocket-protocol': 'base64, binary'})
        version = b'RFB 003.008\n'
        init = b'\x01\x01' + bytes(4) + bytes(24) + b'\x03' + bytes(7)
        frame = b'\x00\x00\x00\x01\xff\x80'
        reader.feed_data(version[:5])
        reader.feed_data(version[5:] + init + frame)
        client = version + b'\x01\x01\x00\xff'

        async def receive():
            if not writer.write.called:
                return client
            while session.bridge_stage != 'first_frame':
                await asyncio.sleep(0)
            raise WebSocketDisconnect(1006)

        ws.receive_bytes.side_effect = receive
        await asyncio.wait_for(cloud_login.cloud_login_vnc_ws(ws, session.token), 2)
        connect.assert_awaited_once_with('127.0.0.1', 5910)
        ws.accept.assert_awaited_once_with(subprotocol='binary')
        assert b''.join(call.args[0] for call in ws.send_bytes.await_args_list) == version + init + frame
        writer.write.assert_called_once_with(client)
        writer.close.assert_called_once()

    asyncio.run(run())
    status = cloud_login.cloud_login_status(2)['data']
    assert status['active'] and status['bridge_stage'] == 'error'
    assert 'first_frame' in status['error'] and 'WebSocketDisconnect' in status['error']
    assert 'RFB 003.008' in caplog.text and 'private-token' not in caplog.text
    session.status, session.message = 'failed', 'CDP timeout'
    assert cloud_login.cloud_login_status(2)['data']['error'] == 'CDP timeout'


def test_cloud_access_log_redaction():
    record = logging.makeLogRecord({'msg': 'WebSocket %s', 'args': ('/api/cloud-login/ws/private',)})
    assert cloud_login._redact_cloud_path(record)
    assert 'private' not in record.getMessage()


def test_missing_ws_and_silent_rfb_are_distinct(monkeypatch):
    session = cloud_login_service.CloudLoginSession('mock', 2, 'mock', 90, 5910, 9222)
    session.ws_deadline = time.monotonic() - 1
    monkeypatch.setitem(cloud_login_service._by_token, session.token, session)
    monkeypatch.setattr(cloud_login_service, 'has_profile', lambda _: False)
    assert '未收到' in cloud_login_service._session_dict(session, 2)['error']

    async def run():
        writer = Mock(wait_closed=AsyncMock())
        monkeypatch.setattr(asyncio, 'open_connection', AsyncMock(return_value=(asyncio.StreamReader(), writer)))
        monkeypatch.setattr(asyncio, 'wait', AsyncMock(return_value=(set(), set())))
        ws = AsyncMock(headers={})
        await cloud_login.cloud_login_vnc_ws(ws, 'mock')
        ws.accept.assert_awaited_once_with(subprotocol=None)
        writer.close.assert_called_once()

    asyncio.run(run())
    status = cloud_login_service._session_dict(session, 2)
    assert status['bridge_stage'] == 'error' and '首帧超时' in status['error']
