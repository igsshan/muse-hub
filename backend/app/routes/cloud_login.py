"""Admin routes and noVNC WebSocket bridge for cloud isolated Muse login."""

import asyncio
import base64
import contextlib
import logging
import re
import struct

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from app.core.exceptions import ConflictError
from app.models import User
from app.routes.deps import require_admin
from app.schemas.common import Data
from app.services import cloud_login_cdp, cloud_login_service

router = APIRouter(tags=["cloud-login"])
logger = logging.getLogger("muse.cloud_login.ws")
RFB_BANNER_TIMEOUT = 30
RFB_HANDSHAKE_TIMEOUT = 20
RFB_FRAME_TIMEOUT = 30
RFB_PREFIX_LIMIT = 1024 * 1024
RFB_VERSION = re.compile(rb'RFB [0-9]{3}\.[0-9]{3}\n')


class _BridgeError(Exception):
    """A bounded diagnostic safe to send as a WS close reason."""


def _redact_cloud_path(record: logging.LogRecord) -> bool:
    # Uvicorn includes the WS path and start URL query in its access logs.
    if isinstance(record.args, tuple):
        record.args = tuple(
            re.sub(r'(/api/cloud-login/ws/|/cloud-login/start\?).*', r'\1[redacted]', arg)
            if isinstance(arg, str) and '/cloud-login/' in arg else arg for arg in record.args
        )
    return True


for _name in ('uvicorn.error', 'uvicorn.access'):
    logging.getLogger(_name).addFilter(_redact_cloud_path)


@router.post("/api/agents/{agent_id}/cloud-login/start", response_model=Data[dict])
async def start_cloud_login(
    agent_id: int,
    mode: str = "login",
    reset_profile: bool = False,
    url: str | None = None,
    _admin: User = Depends(require_admin),
):
    """Spawn an isolated Chromium + noVNC session ('login' or persistent 'browse')."""
    return {"data": await cloud_login_service.start_session(agent_id, mode=mode, reset_profile=reset_profile, start_url=url)}


@router.get("/api/agents/{agent_id}/cloud-login/status", response_model=Data[dict])
def cloud_login_status(agent_id: int, _admin: User = Depends(require_admin)):
    """Check whether a cloud login session is active or has captured cookies."""
    return {"data": cloud_login_service.get_status(agent_id)}


@router.post("/api/agents/{agent_id}/cloud-login/stop", response_model=Data[dict])
async def stop_cloud_login(agent_id: int, _admin: User = Depends(require_admin)):
    """Close an active cloud login browser window."""
    return {"data": await cloud_login_service.stop_session(agent_id)}


class CloudTypeIn(BaseModel):
    text: str = Field(min_length=1, max_length=512)
    press_enter: bool = False


@router.post("/api/agents/{agent_id}/cloud-login/type", response_model=Data[dict])
async def type_cloud_login(agent_id: int, payload: CloudTypeIn, _admin: User = Depends(require_admin)):
    """Type text directly into the active cloud Chromium input box."""
    return {"data": await cloud_login_service.type_text(agent_id, payload.text, payload.press_enter)}


@router.post("/api/agents/{agent_id}/cloud-login/refresh", response_model=Data[dict])
async def refresh_cloud_login(agent_id: int, _admin: User = Depends(require_admin)):
    """Attempt headless cookie renewal from the agent's saved Chromium profile."""
    ok = await cloud_login_cdp.headless_refresh(agent_id)
    if not ok:
        raise ConflictError("无头续期未拿到有效 Cookie，请点击「云端登录」重新登录一次")
    return {"data": {"ok": True, "agent_id": agent_id}}


async def _pipe_ws_to_tcp(websocket: WebSocket, writer: asyncio.StreamWriter,
                          session: cloud_login_service.CloudLoginSession, encoded: bool) -> None:
    first = True
    while True:
        message = await websocket.receive()
        if message['type'] == 'websocket.disconnect':
            raise WebSocketDisconnect(message['code'])
        binary = message.get('bytes') is not None
        payload = message['bytes'] if binary else message['text']
        if first:
            logger.info('VNC agent=%s client first type=%s length=%d', session.agent_id,
                        'bytes' if binary else 'text', len(payload))
            first = False
        if encoded:
            if binary:
                raise _BridgeError('base64 需要文本帧')
            try:
                payload = base64.b64decode(payload, validate=True)
            except ValueError as exc:
                raise _BridgeError('无效 base64 帧') from exc
        elif not binary:
            raise _BridgeError('RFB 需要二进制帧，收到文本帧')
        writer.write(payload)
        await writer.drain()


async def _pipe_tcp_to_ws(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, websocket: WebSocket,
                          session: cloud_login_service.CloudLoginSession, encoded: bool) -> None:
    async def send(chunk: bytes) -> None:
        if encoded:
            await websocket.send_text(base64.b64encode(chunk).decode('ascii'))
        else:
            await websocket.send_bytes(chunk)

    loop = asyncio.get_running_loop()
    started = loop.time()
    version = b''
    logger.info('VNC agent=%s waiting RFB first byte timeout=%ss', session.agent_id, RFB_BANNER_TIMEOUT)
    try:
        async with asyncio.timeout(RFB_BANNER_TIMEOUT):
            while len(version) < 12:
                part = await reader.read(12 - len(version))
                if not part:
                    raise _BridgeError(f'RFB banner EOF ({len(version)}/12)')
                version += part
                logger.info('VNC agent=%s banner bytes=%d/12 prefix=%r elapsed=%.3fs',
                            session.agent_id, len(version), version, loop.time() - started)
    except TimeoutError as exc:
        raise _BridgeError(f'RFB banner 超时 ({len(version)}/12)') from exc
    if not RFB_VERSION.fullmatch(version):
        raise _BridgeError('无效 RFB banner')

    phase = '发送 RFB banner 到 WS'
    try:
        async with asyncio.timeout(RFB_HANDSHAKE_TIMEOUT):
            await send(version)
            logger.info('VNC agent=%s server=%s bytes=%s', session.agent_id, version.decode().strip(), len(version))
            phase = '等待 RFB ServerInit'
            pending, width, height = await _forward_server_init(reader, send)
            # noVNC sometimes waits for a change before requesting; force a full frame.
            writer.write(struct.pack('>BBHHHH', 3, 0, 0, 0, width, height))
            await writer.drain()
            logger.info('VNC agent=%s RFB ServerInit elapsed=%.3fs', session.agent_id, loop.time() - started)
        phase = 'RFB 首帧'
        async with asyncio.timeout(RFB_FRAME_TIMEOUT):
            size = await _forward_first_update(reader, send, pending)
    except TimeoutError as exc:
        raise _BridgeError(f'{phase}超时') from exc
    session.bridge_stage = 'first_frame'
    logger.info('VNC agent=%s first_frame bytes=%d elapsed=%.3fs', session.agent_id, size, loop.time() - started)
    while chunk := await reader.read(65536):
        await send(chunk)
    raise EOFError


async def _forward_server_init(reader: asyncio.StreamReader, send) -> tuple[bytearray, int, int]:
    # RFB 3.8 / None (-nopw): SecurityTypes, SecurityResult, ServerInit.
    # Forward each fragment immediately so the client can answer each step.
    prefix = bytearray()
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            raise _BridgeError('RFB ServerInit 前 EOF')
        await send(chunk)
        prefix.extend(chunk)
        init = 1 + prefix[0] + 4
        if len(prefix) < init + 24:
            continue
        end = init + 24 + int.from_bytes(prefix[init + 20:init + 24], 'big')
        if end > RFB_PREFIX_LIMIT:
            raise _BridgeError('RFB ServerInit 过长')
        if len(prefix) >= end:
            width, height = struct.unpack_from('>HH', prefix, init)
            return prefix[end:], width, height  # Already sent, possibly including the first update.


async def _forward_first_update(reader: asyncio.StreamReader, send, prefix: bytearray) -> int:
    offset = 0
    while True:
        while len(prefix) >= offset + 4:
            kind = prefix[offset]
            if kind == 0:  # FramebufferUpdate, including a valid empty update.
                return len(prefix) - offset
            elif kind == 2:  # Bell
                offset += 1
            elif kind == 3 and len(prefix) >= offset + 8:  # ServerCutText
                offset += 8 + abs(int.from_bytes(prefix[offset + 4:offset + 8], 'big', signed=True))
            else:
                break
        if len(prefix) > RFB_PREFIX_LIMIT:
            raise _BridgeError('RFB 首帧前数据过长')
        chunk = await reader.read(65536)
        if not chunk:
            raise _BridgeError('RFB 首帧前 EOF')
        await send(chunk)
        prefix.extend(chunk)


@router.websocket("/api/cloud-login/ws/{session_token}")
async def cloud_login_vnc_ws(websocket: WebSocket, session_token: str):
    """Token-gated RFB binary WebSocket proxy to the agent's localhost x11vnc."""
    session = cloud_login_service.get_session_by_token(session_token)
    if session is None:
        await websocket.close(code=4401)
        return
    requested = websocket.headers.get("sec-websocket-protocol", "")
    offered = [p.strip() for p in requested.split(',')]
    subprotocol = next((p for p in ('binary', 'base64') if p in offered), None)
    await websocket.accept(subprotocol=subprotocol)
    session.ws_deadline = None
    session.bridge_stage, session.bridge_error = 'waiting_vnc', None
    logger.info('VNC agent=%s waiting_vnc port=%s protocol=%s', session.agent_id, session.vnc_port, subprotocol or 'raw')
    reader = writer = None
    last_error = None
    # Include the startup grace previously spent probing x11vnc before WS.
    for _ in range(24):
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", session.vnc_port), 1)
            break
        except OSError as error:
            last_error = error
            await asyncio.sleep(0.25)
    if reader is None or writer is None:
        proc = next((proc for proc in session.procs if proc.args and "x11vnc" in str(proc.args[0])), None)
        exit_code = proc.poll() if proc else None
        reason = f"x11vnc 端口 {session.vnc_port} 不可达"
        if exit_code is not None:
            reason += f"（进程退出码 {exit_code}）"
        elif last_error:
            reason += f"（{type(last_error).__name__}）"
        logger.warning("VNC bridge unavailable for agent %s: %s", session.agent_id, reason)
        session.bridge_stage, session.bridge_error = 'error', reason
        await websocket.close(code=1013 if exit_code is None else 1011, reason=reason[:123])
        return
    session.bridge_stage = 'connected'
    logger.info('VNC agent=%s connected port=%s', session.agent_id, session.vnc_port)
    encoded = subprotocol == 'base64'
    tasks = [asyncio.create_task(_pipe_ws_to_tcp(websocket, writer, session, encoded)),
             asyncio.create_task(_pipe_tcp_to_ws(reader, writer, websocket, session, encoded))]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except Exception as error:
        stage = session.bridge_stage
        if isinstance(error, WebSocketDisconnect) and error.code in (1000, 1001) and stage == 'first_frame':
            session.bridge_stage = 'waiting_vnc'
            return
        detail = str(error) if isinstance(error, _BridgeError) else type(error).__name__
        reason = f'VNC 画面连接失败（{stage}，端口 {session.vnc_port}）：{detail}'
        session.bridge_stage, session.bridge_error = 'error', reason
        logger.warning('VNC agent=%s %s', session.agent_id, reason)
        with contextlib.suppress(RuntimeError, OSError, WebSocketDisconnect):
            await websocket.close(code=1011, reason=detail)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
