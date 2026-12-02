"""
collectors/profiler/nodecdp.py - profile a running Node.js process through the V8 inspector.

Node has a CPU profiler built in; it is reached over the inspector protocol. A running
process opens its inspector on 127.0.0.1:9229 when it receives SIGUSR1 (Linux / Unix; on
Windows `process._debugProcess(pid)` does the same). The agent:

    1. checks that nothing listens on the inspector port (another debugger -> refuse),
    2. signals the process, waits for the port, and confirms the listener IS that process,
    3. Profiler.enable / setSamplingInterval / start ... Profiler.stop -> the .cpuprofile,
    4. closes the inspector again (process._debugEnd()), so the port is open only for the
       length of the profile, and only on the loopback address.

The WebSocket client is the few lines of RFC 6455 this needs (stdlib only, text frames).
"""
from __future__ import annotations

import base64
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from typing import Callable, Optional

IS_WIN = sys.platform == "win32"
PORT = 9229


class InspectorError(RuntimeError):
    pass


class WS:
    """A minimal WebSocket client: text frames out (masked), text / continuation frames in."""

    def __init__(self, host: str, port: int, path: str, timeout: float = 10.0):
        self.s = socket.create_connection((host, port), timeout=timeout)
        k = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.s.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            c = self.s.recv(4096)
            if not c:
                raise InspectorError("the inspector closed the connection during the handshake")
            head += c
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise InspectorError("the inspector refused the WebSocket: " + head.split(b"\r\n", 1)[0].decode("ascii", "replace"))
        self.buf = head.split(b"\r\n\r\n", 1)[1]

    def send(self, text: str):
        data = text.encode()
        n = len(data)
        head = bytes([0x81])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            c = self.s.recv(65536)
            if not c:
                raise InspectorError("the inspector closed the connection")
            self.buf += c
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, timeout: float = 30.0) -> str:
        self.s.settimeout(timeout)
        parts = []
        while True:
            b0, b1 = self._read(2)
            op, fin = b0 & 0x0F, b0 & 0x80
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b1 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x8:
                raise InspectorError("the inspector closed the session")
            if op == 0x9:                       # ping -> pong
                self.s.sendall(bytes([0x8A, 0x80]) + os.urandom(4))
                continue
            if op in (0x0, 0x1, 0x2):
                parts.append(data)
                if fin:
                    return b"".join(parts).decode("utf-8", "replace")

    def close(self):
        try:
            self.s.sendall(bytes([0x88, 0x80]) + os.urandom(4))
        except OSError:
            pass
        try:
            self.s.close()
        except OSError:
            pass


class Session:
    def __init__(self, ws: WS):
        self.ws, self.n = ws, 0

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 30.0) -> dict:
        self.n += 1
        mid = self.n
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        end = time.time() + timeout
        while time.time() < end:
            msg = json.loads(self.ws.recv(max(0.5, end - time.time())))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise InspectorError(f"{method}: {msg['error'].get('message')}")
                return msg.get("result") or {}
        raise InspectorError(f"{method}: no answer from the inspector")


def port_open(port: int = PORT) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


def _targets(port: int) -> list:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=3) as r:
        return json.loads(r.read().decode())


def open_inspector(pid: int, node_exe: Optional[str] = None, port: int = PORT, wait: float = 8.0):
    """Ask the process to open its inspector. Raises InspectorError when the port is taken."""
    if port_open(port):
        raise InspectorError(f"port {port} is already in use on this machine (a debugger or another profile); "
                             "nothing was sent to the process")
    if IS_WIN:
        exe = node_exe or "node"
        p = subprocess.run([exe, "-e", f"process._debugProcess({int(pid)})"], capture_output=True, text=True, timeout=15)
        if p.returncode != 0:
            raise InspectorError("could not open the inspector: " + (p.stderr or p.stdout).strip()[:300])
    else:
        os.kill(pid, signal.SIGUSR1)
    end = time.time() + wait
    while time.time() < end:
        if port_open(port):
            return
        time.sleep(0.2)
    raise InspectorError(f"process {pid} did not open the inspector on 127.0.0.1:{port} "
                         "(started with --inspect-port set to another port, or SIGUSR1 is handled by the application)")


def profile(pid: int, seconds: float, interval_us: int = 10000, node_exe: Optional[str] = None,
            port: int = PORT, stop: Optional[Callable[[], bool]] = None) -> dict:
    """The .cpuprofile of `pid` over `seconds`. The inspector is closed again in every case."""
    open_inspector(pid, node_exe, port)
    ws = None
    try:
        t = _targets(port)
        if not t:
            raise InspectorError("the inspector lists no target")
        url = t[0].get("webSocketDebuggerUrl") or ""
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        ws = WS("127.0.0.1", port, path)
        s = Session(ws)
        got = s.call("Runtime.evaluate", {"expression": "process.pid", "returnByValue": True})
        if int((got.get("result") or {}).get("value") or -1) != int(pid):
            raise InspectorError(f"the process listening on port {port} is not {pid}; nothing was profiled")
        s.call("Profiler.enable")
        s.call("Profiler.setSamplingInterval", {"interval": int(interval_us)})
        s.call("Profiler.start")
        end = time.time() + seconds
        while time.time() < end:
            if stop and stop():
                break
            time.sleep(min(0.5, max(0.0, end - time.time())))
        prof = s.call("Profiler.stop", timeout=120.0).get("profile") or {}
        try:
            s.call("Profiler.disable", timeout=5)
        except InspectorError:
            pass
        return prof
    finally:
        try:
            if ws is None:
                t = _targets(port)
                url = (t[0].get("webSocketDebuggerUrl") or "") if t else ""
                if url:
                    ws = WS("127.0.0.1", port, "/" + url.split("/", 3)[3])
            if ws is not None:
                try:
                    Session(ws).call("Runtime.evaluate", {"expression": "process._debugEnd()"}, timeout=5)
                except (InspectorError, OSError, ValueError):
                    pass
                ws.close()
        except (OSError, ValueError, InspectorError):
            pass
