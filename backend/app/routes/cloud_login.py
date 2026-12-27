"""Admin routes and noVNC WebSocket bridge for cloud isolated Muse login."""

import asyncio
import base64
import contextlib
import logging
import re

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from app.core.exceptions import ConflictError
from app.models import User
from app.routes.deps import require_admin
from app.schemas.common import Data
from app.services import cloud_login_cdp, cloud_login_service

router = APIRouter(tags=["cloud-login"])
logger = logging.getLogger("muse.cloud_login.ws")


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
        if encoded:
            data = base64.b64decode(await websocket.receive_text(), validate=True)
        else:
            data = await websocket.receive_bytes()
        writer.write(data)
        await writer.drain()
        if first:
            logger.info('VNC agent=%s client first bytes=%s', session.agent_id, len(data))
            first = False


async def _pipe_tcp_to_ws(reader: asyncio.StreamReader, websocket: WebSocket,
                          session: cloud_login_service.CloudLoginSession, encoded: bool) -> None:
    async def send(chunk):
        if encoded:
            await websocket.send_text(base64.b64encode(chunk).decode('ascii'))
        else:
            await websocket.send_bytes(chunk)

    version = await reader.readexactly(12)
    if not cloud_login_service.RFB_VERSION.fullmatch(version):
        raise ValueError('invalid RFB version')
    await send(version)
    logger.info('VNC agent=%s server=%s bytes=%s', session.agent_id, version.decode().strip(), len(version))

    # Observe the RFB 3.8 / None exchange used by x11vnc -nopw. Forward
    # every chunk unchanged, including fragmented or coalesced handshakes.
    prefix = bytearray()
    offset = None
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            raise EOFError
        await send(chunk)
        if prefix is None:
            continue
        prefix.extend(chunk)
        if offset is None:
            # SecurityTypes, SecurityResult, ServerInit (24 bytes + desktop name).
            init = 1 + prefix[0] + 4
            if len(prefix) < init + 24:
                continue
            offset = init + 24 + int.from_bytes(prefix[init + 20:init + 24], 'big')
            logger.info('VNC agent=%s RFB ServerInit', session.agent_id)
        while len(prefix) >= offset + 4:
            kind = prefix[offset]
            if kind == 0:  # FramebufferUpdate
                logger.info('VNC agent=%s first_frame bytes=%s', session.agent_id, len(prefix) - offset)
                session.bridge_stage = 'first_frame'
                prefix = None
                break
            if kind == 2:  # Bell
                offset += 1
            elif kind == 3 and len(prefix) >= offset + 8:  # ServerCutText
                offset += 8 + abs(int.from_bytes(prefix[offset + 4:offset + 8], 'big', signed=True))
            else:
                break
        if prefix is not None and len(prefix) > 1024 * 1024:
            raise ValueError('invalid RFB handshake')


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
    for _ in range(15):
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
             asyncio.create_task(_pipe_tcp_to_ws(reader, websocket, session, encoded))]
    try:
        done, _ = await asyncio.wait(tasks, timeout=12, return_when=asyncio.FIRST_COMPLETED)
        if not done:
            if session.bridge_stage != 'first_frame':
                raise TimeoutError
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except Exception as error:
        stage = session.bridge_stage
        if isinstance(error, WebSocketDisconnect) and error.code in (1000, 1001) and stage == 'first_frame':
            session.bridge_stage = 'waiting_vnc'
            return
        detail = 'RFB 握手或首帧超时' if isinstance(error, TimeoutError) else type(error).__name__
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
