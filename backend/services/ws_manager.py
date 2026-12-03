"""
CSE Lab Network Access Control & Device Monitoring System
WebSocket Connection & Real-Time Event Broadcast Service
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Dict, List, Any, Optional
from fastapi import WebSocket

logger = logging.getLogger("WebSocketManager")


class ConnectionManager:
    """Manages active administrative WebSocket connections and pushes real-time telemetry updates."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket client connected. Total active connections: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket client disconnected. Remaining active connections: {len(self.active_connections)}")

    async def broadcast(self, message: Dict[str, Any]):
        """Send JSON payload to all connected clients."""
        if not self.active_connections:
            return

        payload = json.dumps(message)
        disconnected = []
        for connection in list(self.active_connections):
            try:
                await connection.send_text(payload)
            except Exception as e:
                logger.warning(f"Error broadcasting to client, removing: {e}")
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn)

    async def broadcast_new_device(self, device: Dict[str, Any]):
        await self.broadcast({"type": "NEW_DEVICE_CONNECTED", "data": device})

    async def broadcast_device_update(self, device: Dict[str, Any]):
        await self.broadcast({"type": "DEVICE_UPDATE", "data": device})

    async def broadcast_alert(self, alert: Dict[str, Any]):
        await self.broadcast({"type": "SECURITY_ALERT", "data": alert})

    async def broadcast_quarantine_update(self, session: Dict[str, Any]):
        await self.broadcast({"type": "QUARANTINE_UPDATE", "data": session})

    async def broadcast_audit_log(self, audit: Dict[str, Any]):
        await self.broadcast({"type": "AUDIT_LOG", "data": audit})

    async def broadcast_stats(self, stats: Dict[str, Any]):
        await self.broadcast({"type": "STATS_UPDATE", "data": stats})


# Global WebSocket Manager Instance
ws_manager = ConnectionManager()
