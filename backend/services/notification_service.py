"""
CSE Lab Network Access Control & Device Monitoring System
Windows Desktop Notification Service

Sends Windows Toast Notifications whenever a new device is detected
joining the monitored Wi-Fi network.
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger("NotificationService")

# ── Icon Path (use a static image from the project, fallback gracefully) ──────
_BASE_DIR = Path(__file__).parent.parent.parent.resolve()
_ICON_PATH = str(_BASE_DIR / "static" / "images" / "soc_black_bg.jpg")


def _send_toast(
    title: str,
    message: str,
    icon_path: Optional[str] = None,
    duration: str = "long",
) -> None:
    """
    Internal helper - runs in a daemon thread so it never blocks the async event loop.
    Uses winotify for Windows 10/11 Toast Notifications.
    """
    try:
        from winotify import Notification, audio  # type: ignore

        toast = Notification(
            app_id="CSE Lab NAC Monitor",
            title=title,
            msg=message,
            duration=duration,
            icon=icon_path or "",
        )
        toast.set_audio(audio.Default, loop=False)
        toast.show()
    except ImportError:
        logger.warning(
            "winotify is not installed. Run `pip install winotify` to enable "
            "Windows desktop notifications."
        )
    except Exception as e:
        logger.error(f"Failed to send Windows notification: {e}")


def notify_device_connected(device: Dict[str, Any]) -> None:
    """
    Fire a Windows Toast Notification for a newly discovered device.
    Call this whenever a brand-new MAC appears on the network.

    Args:
        device: The full device record dict returned by correlate_device_identity().
    """
    mac = device.get("mac_address", "Unknown MAC")
    ip = device.get("current_ip", "Unknown IP")
    hostname = device.get("hostname") or "-"
    vendor = device.get("vendor") or "Unknown Vendor"
    auth = device.get("authorization_status", "UNKNOWN")
    dev_name = device.get("device_name", "Unknown Device")

    if auth == "AUTHORIZED":
        title = "Authorized Device Connected"
    else:
        title = "New Unknown Device on Network!"

    body = (
        f"{dev_name}\n"
        f"MAC: {mac}   IP: {ip}\n"
        f"Vendor: {vendor}   Host: {hostname}"
    )

    thread = threading.Thread(
        target=_send_toast,
        args=(title, body, _ICON_PATH),
        daemon=True,
        name=f"toast-{mac}",
    )
    thread.start()
    logger.info(f"[Notification] Queued toast for new device: {mac} ({ip})")


def notify_device_disconnected(device: Dict[str, Any]) -> None:
    """
    Fire a Windows Toast Notification when a device goes OFFLINE.

    Args:
        device: The full device record dict.
    """
    mac = device.get("mac_address", "Unknown MAC")
    ip = device.get("current_ip", "Unknown IP")
    dev_name = device.get("device_name", "Unknown Device")

    title = "Device Disconnected"
    body = f"{dev_name}\nMAC: {mac}   Last IP: {ip}"

    thread = threading.Thread(
        target=_send_toast,
        args=(title, body, _ICON_PATH, "short"),
        daemon=True,
        name=f"toast-disc-{mac}",
    )
    thread.start()
    logger.info(f"[Notification] Queued disconnect toast for: {mac}")
