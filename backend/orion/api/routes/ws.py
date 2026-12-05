import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from orion.api.routes.scans import TERMINAL
from orion.db import SessionLocal
from orion.models import Scan, User
from orion.permissions import has_permission
from orion.security import decode_token

router = APIRouter(tags=["ws"])


def _authorized(token, scan_id: str) -> bool:
    payload = decode_token(token) if isinstance(token, str) else None
    if not payload or payload.get("typ") != "access":
        return False
    with SessionLocal() as db:
        user = db.get(User, payload["sub"])
        if (user is None or not user.is_active or user.must_change_password
                or user.token_version != payload.get("tv") or user.org_id != payload.get("org")
                or not has_permission(user.role, "scans:read")):
            return False
        scan = db.get(Scan, scan_id)
        return scan is not None and scan.org_id == user.org_id


def _snapshot(scan_id: str) -> dict:
    with SessionLocal() as db:
        s = db.get(Scan, scan_id)
        if s is None:
            return {"status": "cancelled", "progress": 0, "current_step": "Deleted", "error": "Scan deleted."}
        return {"status": s.status, "progress": s.progress, "current_step": s.current_step, "error": s.error}


@router.websocket("/api/ws/scans/{scan_id}")
async def scan_progress(websocket: WebSocket, scan_id: str):
    """Live progress. The token is sent as the FIRST MESSAGE (never in the URL, so it can't end up in logs)."""
    await websocket.accept()
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=5)
        token = first.get("token") if isinstance(first, dict) else None
        if not await asyncio.to_thread(_authorized, token, scan_id):
            await websocket.close(code=4401)
            return
        tick = 0
        while True:
            tick += 1
            if tick % 5 == 0 and not await asyncio.to_thread(_authorized, token, scan_id):
                await websocket.close(code=4401)
                return
            data = await asyncio.to_thread(_snapshot, scan_id)
            await websocket.send_json(data)
            if data["status"] in TERMINAL:
                break
            await asyncio.sleep(1)
        await websocket.close()
    except (WebSocketDisconnect, asyncio.TimeoutError):
        return
    except Exception:  # noqa: BLE001
        await websocket.close(code=1011)
