"""
auth — Native Y2K Alt & 3D Orbital Desktop Application
======================================================
Launches the local `auth_api` OSINT backend and renders `auth_ui.html`
inside a native Windows desktop application window via `pywebview`
(Edge WebView2, 60 FPS hardware-accelerated <canvas> + backdrop-filter).
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time

import uvicorn
import webview

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_API_DIR = os.path.join(_APP_DIR, "api")
for _p in (_API_DIR, _APP_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth_api  # noqa: E402


def _find_free_port(preferred: int = 8765) -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", preferred))
            return preferred
    except OSError:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])


def _wait_for_server(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.08)


def main() -> None:
    port = _find_free_port(8765)
    server_thread = threading.Thread(
        target=lambda: uvicorn.run(auth_api.app, host="127.0.0.1", port=port, log_level="warning"),
        daemon=True,
    )
    server_thread.start()
    _wait_for_server(port)

    webview.create_window(
        title="auth // OSINT Terminal",
        url=f"http://127.0.0.1:{port}/ui",
        width=1480,
        height=920,
        min_size=(1060, 700),
        background_color="#0e1015",
    )
    webview.start()


if __name__ == "__main__":
    main()
