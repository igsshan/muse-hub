"""Focused checks for cloud-login startup diagnostics."""

import asyncio
import logging
import os
import time
from unittest.mock import MagicMock, Mock

import pytest
from starlette.websockets import WebSocket

from app.routes import cloud_login
from app.services import cloud_login_service


def test_cdp_readiness_is_still_required():
    proc = Mock(poll=Mock(return_value=None))
    with pytest.raises(RuntimeError, match='启动超时'):
        cloud_login_service._wait_ready(proc, 'Chromium CDP', lambda: False, 'unused', timeout=0)


def test_x_socket_must_accept_connections(monkeypatch, tmp_path):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.connect.side_effect = [ConnectionRefusedError(), None]
    monkeypatch.setattr(cloud_login_service.socket, 'socket', Mock(return_value=sock))
    assert not cloud_login_service._x_ready(tmp_path)
    assert cloud_login_service._x_ready(tmp_path)


def test_spawn_leaves_first_vnc_connection_to_bridge(monkeypatch, tmp_path, caplog):
    service = cloud_login_service
    monkeypatch.setattr(service, 'find_chromium_binary', lambda: 'chrome')
    monkeypatch.setattr(service.shutil, 'which', lambda name: name if name != 'openbox' else None)
    monkeypatch.setattr(service, 'profile_dir', lambda _: tmp_path / 'profile')
    monkeypatch.setattr(service, 'Path', lambda _: tmp_path / 'X11')
    monkeypatch.setattr(service, '_cloud_log_path', lambda _: 'unused')
    monkeypatch.setattr(service, '_capture_stderr', Mock())
    monkeypatch.setattr(service, '_x_ready', lambda _: True)
    monkeypatch.setattr(service, '_cdp_ready', lambda _: True)
    probe = Mock(side_effect=AssertionError('unexpected startup probe'))
    monkeypatch.setattr(service.socket, 'create_connection', probe)
    spawn = Mock(side_effect=lambda args, **kw: Mock(args=args, pid=17, poll=Mock(return_value=None)))
    monkeypatch.setattr(service.subprocess, 'Popen', spawn)
    caplog.set_level(logging.INFO)
    _, vnc, chrome = service._spawn_browser_stack(90, 5927, 9222, 2, '')
    assert vnc.args[vnc.args.index('-rfbport') + 1] == '5927'
    assert vnc.args[vnc.args.index('-listen') + 1] == '127.0.0.1'
    assert '-no6' in vnc.args and '-nolookup' in vnc.args
    assert vnc.args[vnc.args.index('-allow') + 1] == '127.0.0.1'
    assert vnc.args[vnc.args.index('-display') + 1] == spawn.call_args_list[1].kwargs['env']['DISPLAY'] == ':90'
    probe.assert_not_called()
    assert 'requested listen=127.0.0.1:5927' in caplog.text
    assert chrome.args[0] == 'chrome' and not vnc.terminate.called

    # x11vnc may exit while Chromium is starting, after the initial poll.
    vnc.poll.side_effect = [None, 7, 7]
    spawn.side_effect = [Mock(poll=Mock(return_value=None)), vnc, chrome]
    monkeypatch.setattr(service, '_stderr_tail', lambda *_: 'display unavailable')
    with pytest.raises(RuntimeError, match='x11vnc.*退出码 7.*display unavailable'):
        service._spawn_browser_stack(90, 5927, 9222, 2, '')
    chrome.terminate.assert_called_once()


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


def test_bridge_rfb_server_sends_banner_and_first_frame(monkeypatch, caplog):
    session = cloud_login_service.CloudLoginSession('private-token', 2, 'mock', 90, 5910, 9222)
    monkeypatch.setitem(cloud_login_service._by_token, session.token, session)
    monkeypatch.setitem(cloud_login_service._by_agent, 2, session)
    monkeypatch.setattr(cloud_login_service, 'has_profile', lambda _: False)
    caplog.set_level(logging.INFO)

    async def run():
        version = b'RFB 003.008\n'
        security = b'\x01\x01'
        server_init = bytes(20) + (4).to_bytes(4, 'big') + b'mock'
        frame = b'\x00\x00\x00\x00'
        reader = asyncio.StreamReader()
        reader.feed_data(version[:4])
        asyncio.get_running_loop().call_later(0.01, reader.feed_data, version[4:])

        class FakeRfbWriter:
            def __init__(self):
                self.writes = []
                self.closed = False

            def write(self, data):
                self.writes.append(data)
                if data == version:
                    reader.feed_data(security)
                elif data == b'\x01':
                    reader.feed_data(bytes(4) + server_init[:11])
                    reader.feed_data(server_init[11:] + frame)

            async def drain(self):
                pass

            def close(self):
                self.closed = True

            async def wait_closed(self):
                pass

        fake_writer = FakeRfbWriter()

        async def open_fake_rfb(*args):
            assert args == ('127.0.0.1', session.vnc_port)
            return reader, fake_writer

        monkeypatch.setattr(asyncio, 'open_connection', open_fake_rfb)
        client_messages = asyncio.Queue()
        client_messages.put_nowait({'type': 'websocket.connect'})
        sent = []

        async def receive_asgi():
            return await client_messages.get()

        async def send_asgi(message):
            sent.append(message)
            if message['type'] == 'websocket.send' and message.get('bytes') == version:
                await client_messages.put({'type': 'websocket.receive', 'bytes': version})
            elif message['type'] == 'websocket.send' and message.get('bytes') == security:
                await client_messages.put({'type': 'websocket.receive', 'bytes': b'\x01'})
            elif message['type'] == 'websocket.send' and frame in message.get('bytes', b''):
                async def disconnect_after_stage():
                    while session.bridge_stage != 'first_frame':
                        await asyncio.sleep(0)
                    await client_messages.put({'type': 'websocket.disconnect', 'code': 1000})

                asyncio.create_task(disconnect_after_stage())

        scope = {
            'type': 'websocket', 'asgi': {'version': '3.0', 'spec_version': '2.3'},
            'http_version': '1.1', 'scheme': 'ws', 'path': '/api/cloud-login/ws/private-token',
            'raw_path': b'/api/cloud-login/ws/private-token', 'query_string': b'',
            'headers': [(b'sec-websocket-protocol', b'raw')], 'client': ('127.0.0.1', 12345),
            'server': ('127.0.0.1', 80), 'subprotocols': ['raw'], 'state': {},
            'app': None, 'path_params': {'session_token': session.token},
        }
        ws = WebSocket(scope, receive_asgi, send_asgi)
        await asyncio.wait_for(cloud_login.cloud_login_vnc_ws(ws, session.token), 2)
        assert fake_writer.writes == [version, b'\x01']
        assert fake_writer.closed
        forwarded = b''.join(message.get('bytes', b'') for message in sent if message['type'] == 'websocket.send')
        assert forwarded == version + security + bytes(4) + server_init + frame
        assert any(message['type'] == 'websocket.accept' for message in sent)

    asyncio.run(run())
    status = cloud_login.cloud_login_status(2)['data']
    assert status['active'] and status['bridge_stage'] == 'waiting_vnc'
    assert 'RFB 003.008' in caplog.text and 'banner bytes=' in caplog.text
    assert 'RFB ServerInit' in caplog.text and 'first_frame bytes=4' in caplog.text
    assert 'client first type=bytes' in caplog.text and 'private-token' not in caplog.text
    session.status, session.message = 'failed', 'CDP timeout'
    assert cloud_login.cloud_login_status(2)['data']['error'] == 'CDP timeout'


def test_cloud_access_log_redaction():
    record = logging.makeLogRecord({'msg': 'WebSocket %s', 'args': ('/api/cloud-login/ws/private',)})
    assert cloud_login._redact_cloud_path(record)
    assert 'private' not in record.getMessage()


def test_missing_ws_deadline_is_distinct_from_bridge_errors(monkeypatch):
    session = cloud_login_service.CloudLoginSession('mock', 2, 'mock', 90, 5910, 9222)
    session.ws_deadline = time.monotonic() - 1
    monkeypatch.setitem(cloud_login_service._by_token, session.token, session)
    monkeypatch.setattr(cloud_login_service, 'has_profile', lambda _: False)
    assert '未收到' in cloud_login_service._session_dict(session, 2)['error']

    status = cloud_login_service._session_dict(session, 2)
    assert status['bridge_stage'] == 'error' and '未收到' in status['error']
