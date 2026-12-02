"""Minimal HTTP/1.1 client over a Unix socket or a Windows named pipe (v9.4 containers).

The Docker Engine API and Podman's Docker-compatible API listen on

    unix:///var/run/docker.sock                    Docker Engine (Linux)
    npipe:////./pipe/docker_engine                 Docker Engine / Docker Desktop (Windows)
    unix:///run/podman/podman.sock                 Podman, rootful service (podman.socket)
    unix:///run/user/<uid>/podman/podman.sock      Podman, rootless service of user <uid>

The standard library has no client for either transport, so this module speaks just enough
HTTP/1.1: one request per connection (`Connection: close`), Content-Length or chunked bodies,
a byte cap so a huge log or listing can never exhaust the agent's memory, and a timeout.
Nothing here writes to disk or logs request bodies.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from typing import Optional
from urllib.parse import urlencode

IS_WIN = sys.platform == "win32"
DEFAULT_MAX = 8 * 1024 * 1024


class HttpError(Exception):
    """Transport failure or a non-2xx answer (status 0 = could not connect / read)."""

    def __init__(self, status: int, message: str, body: bytes = b""):
        super().__init__(message)
        self.status = status
        self.body = body

    def detail(self) -> str:
        """The daemon's own message ({"message": ...}) when it sent one, else the HTTP reason."""
        try:
            d = json.loads(self.body.decode("utf-8", "replace") or "{}")
            if isinstance(d, dict) and d.get("message"):
                return str(d["message"])[:300]
        except ValueError:
            pass
        return str(self)[:300]


class _Sock:
    def __init__(self, path: str, timeout: float):
        self._s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._s.settimeout(timeout)
        self._s.connect(path)

    def send(self, data: bytes) -> None:
        self._s.sendall(data)

    def recv(self, n: int) -> bytes:
        return self._s.recv(n)

    def close(self) -> None:
        try:
            self._s.close()
        except OSError:
            pass


class _Pipe:
    """A Windows named pipe opened as a file (\\\\.\\pipe\\docker_engine). Reads block; the
    daemon answers quickly and `Connection: close` ends the stream."""

    def __init__(self, path: str, timeout: float):
        deadline = time.monotonic() + max(1.0, timeout)
        while True:
            try:
                self._f = open(path, "r+b", buffering=0)
                return
            except OSError as e:          # ERROR_PIPE_BUSY: every instance in use - retry briefly
                if time.monotonic() > deadline or getattr(e, "winerror", None) not in (231,):
                    raise
                time.sleep(0.1)

    def send(self, data: bytes) -> None:
        self._f.write(data)

    def recv(self, n: int) -> bytes:
        return self._f.read(n)

    def close(self) -> None:
        try:
            self._f.close()
        except OSError:
            pass


def endpoint_path(endpoint: str) -> tuple[str, str]:
    """('unix'|'npipe', filesystem path) for unix:///x or npipe:////./pipe/x (or a bare path)."""
    if endpoint.startswith("unix://"):
        return "unix", endpoint[len("unix://"):]
    if endpoint.startswith("npipe://"):
        p = endpoint[len("npipe://"):].replace("/", "\\")
        return "npipe", p if p.startswith("\\\\") else "\\\\" + p.lstrip("\\")
    if endpoint.startswith("\\\\"):
        return "npipe", endpoint
    return "unix", endpoint


def exists(endpoint: str) -> bool:
    kind, path = endpoint_path(endpoint)
    if kind == "npipe":
        if not IS_WIN:
            return False
        try:
            return os.path.exists(path)
        except OSError:
            return False
    try:
        import stat
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def _connect(endpoint: str, timeout: float):
    kind, path = endpoint_path(endpoint)
    if kind == "npipe":
        return _Pipe(path, timeout)
    return _Sock(path, timeout)


def _read_until_headers(conn, buf: bytearray, limit: int = 65536) -> int:
    while True:
        i = buf.find(b"\r\n\r\n")
        if i >= 0:
            return i
        chunk = conn.recv(65536)
        if not chunk:
            raise HttpError(0, "connection closed before the response headers")
        buf += chunk
        if len(buf) > limit:
            raise HttpError(0, "response headers too large")


def _dechunk(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    out = bytearray()
    i = 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        size_s = data[i:j].split(b";", 1)[0].strip()
        try:
            size = int(size_s or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        start = j + 2
        out += data[start:start + size]
        if len(out) >= max_bytes:
            return bytes(out[:max_bytes]), True
        i = start + size + 2
    return bytes(out), False


def request(endpoint: str, method: str, path: str, *, query: Optional[dict] = None, body=None,
            timeout: float = 10.0, max_bytes: int = DEFAULT_MAX, connect=None) -> tuple[int, dict, bytes, bool]:
    """One HTTP request. Returns (status, headers, body, truncated). Raises HttpError(0, ...) when the
    endpoint cannot be reached. `connect` (tests) replaces the transport factory."""
    q = {k: v for k, v in (query or {}).items() if v is not None}
    target = path + (("?" + urlencode(q)) if q else "")
    payload = b""
    headers = ["Host: localhost", "User-Agent: guardlynx-agent", "Connection: close", "Accept: application/json"]
    if body is not None:
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers.append("Content-Type: application/json")
    headers.append(f"Content-Length: {len(payload)}")
    raw = f"{method} {target} HTTP/1.1\r\n" + "\r\n".join(headers) + "\r\n\r\n"
    try:
        conn = (connect or _connect)(endpoint, timeout)
    except (OSError, ValueError) as e:
        raise HttpError(0, f"cannot connect to {endpoint}: {type(e).__name__}: {e}") from None
    try:
        conn.send(raw.encode("ascii") + payload)
        buf = bytearray()
        hend = _read_until_headers(conn, buf)
        head = bytes(buf[:hend]).decode("iso-8859-1")
        rest = bytearray(buf[hend + 4:])
        lines = head.split("\r\n")
        parts = lines[0].split(" ", 2)
        try:
            status = int(parts[1])
        except (IndexError, ValueError):
            raise HttpError(0, f"bad status line {lines[0][:80]!r}") from None
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        chunked = "chunked" in hdrs.get("transfer-encoding", "").lower()
        length = int(hdrs["content-length"]) if hdrs.get("content-length", "").isdigit() else None
        truncated = False
        if method == "HEAD" or status in (204, 304):
            data = b""
        else:
            # read the raw body (chunk framing included) up to a little over the cap
            raw_cap = max_bytes + 65536 if chunked else max_bytes
            while True:
                if length is not None and not chunked and len(rest) >= length:
                    break
                if chunked and rest.endswith(b"0\r\n\r\n"):
                    break
                if len(rest) >= raw_cap:
                    truncated = True
                    break
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    if chunked or length is not None:
                        raise HttpError(0, "timed out reading the response body") from None
                    break
                if not chunk:
                    break
                rest += chunk
            data = bytes(rest)
            if chunked:
                data, t = _dechunk(data, max_bytes)
                truncated = truncated or t
            elif length is not None:
                data = data[:length]
            if len(data) > max_bytes:
                data, truncated = data[:max_bytes], True
    except socket.timeout:
        raise HttpError(0, f"timed out talking to {endpoint}") from None
    except OSError as e:
        raise HttpError(0, f"{endpoint}: {type(e).__name__}: {e}") from None
    finally:
        conn.close()
    if status >= 400:
        raise HttpError(status, f"HTTP {status} from {endpoint}{path}", data)
    return status, hdrs, data, truncated


def get_json(endpoint: str, path: str, *, query: Optional[dict] = None, timeout: float = 10.0,
             max_bytes: int = DEFAULT_MAX, connect=None):
    _s, _h, data, truncated = request(endpoint, "GET", path, query=query, timeout=timeout, max_bytes=max_bytes, connect=connect)
    if truncated:
        raise HttpError(0, f"answer of {path} larger than {max_bytes} bytes")
    try:
        return json.loads(data.decode("utf-8", "replace") or "null")
    except ValueError:
        raise HttpError(0, f"{path} did not answer JSON") from None
