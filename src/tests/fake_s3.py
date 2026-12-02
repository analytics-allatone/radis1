"""A tiny S3-compatible server for the backup tests and the local end-to-end run (path-style only).

It VERIFIES every presigned request (SigV4 query auth: recomputes the canonical request from the raw
URL it received, the signed headers and UNSIGNED-PAYLOAD with its own code, checks X-Amz-Expires) and
Content-MD5 when sent, and implements PUT / GET / HEAD / DELETE object, ListObjectsV2, multipart
(POST ?uploads, PUT ?partNumber&uploadId, POST ?uploadId with <CompleteMultipartUpload>, DELETE ?uploadId).
`fail` injects failures: {("PUT", part number or 0): [status, ...]} pops one status per matching request.

    python3 fake_s3.py --port 18977 --bucket backups --access-key AKIAFAKEFAKEFAKE0000 --secret fakesecret
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape


def _enc(s: str) -> str:
    return quote(s, safe="-_.~")


class FakeS3:
    def __init__(self, bucket="backups", access_key="AKIAFAKEFAKEFAKE0000", secret="fakesecret", region="us-east-1"):
        self.bucket, self.access_key, self.secret, self.region = bucket, access_key, secret, region
        self.objects: dict[str, bytes] = {}
        self.uploads: dict[str, dict] = {}
        self.requests: list[tuple[str, str]] = []
        self.fail: dict = {}
        self.sig_errors: list[str] = []
        self._srv = None

    # ── signature check (independent of backup/signing.py) ──
    def verify(self, method: str, raw_path: str, raw_query: str, headers) -> str | None:
        params = []
        sig = None
        for part in raw_query.split("&"):
            if not part:
                continue
            k, _, v = part.partition("=")
            k, v = unquote(k), unquote(v)
            if k == "X-Amz-Signature":
                sig = v
                continue
            params.append((k, v))
        p = dict(params)
        if not sig or p.get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256":
            return "missing or unknown signature"
        cred = p.get("X-Amz-Credential", "").split("/")
        if len(cred) != 5 or cred[0] != self.access_key:
            return f"InvalidAccessKeyId {cred[0] if cred else ''}"
        stamp = p.get("X-Amz-Date", "")
        t = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        if time.time() > t.timestamp() + int(p.get("X-Amz-Expires", "0")):
            return "Request has expired"
        signed = p.get("X-Amz-SignedHeaders", "").split(";")
        ch = "".join(f"{h}:{' '.join(str(headers.get(h, '')).split())}\n" for h in signed)
        cq = "&".join(f"{_enc(k)}={_enc(v)}" for k, v in sorted(params))
        curi = _enc(unquote(raw_path)).replace("%2F", "/")
        creq = "\n".join([method, curi, cq, ch, ";".join(signed), "UNSIGNED-PAYLOAD"])
        scope = "/".join(cred[1:])
        sts = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(creq.encode()).hexdigest()])
        k = ("AWS4" + self.secret).encode()
        for x in cred[1:]:
            k = hmac.new(k, x.encode(), hashlib.sha256).digest()
        want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        return None if hmac.compare_digest(want, sig) else "SignatureDoesNotMatch"

    def start(self, port: int = 0) -> str:
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, code, body=b"", ctype="application/xml", extra=None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _err(self, code, c, msg):
                self._send(code, f"<Error><Code>{c}</Code><Message>{escape(msg)}</Message></Error>".encode())

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                    return None
                return self.rfile.read(n) if n else b""

            def handle_any(self):
                u = urlsplit(self.path)
                fake.requests.append((self.command, self.path))
                body = self._body() if self.command in ("PUT", "POST") else b""
                if body is None:
                    return self._err(411, "MissingContentLength", "chunked transfer encoding is not supported")
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                err = fake.verify(self.command, u.path, u.query, hdrs)
                if err:
                    fake.sig_errors.append(err)
                    return self._err(403, err.split()[0], err)
                q = {unquote(k): unquote(v) for k, _, v in (x.partition("=") for x in u.query.split("&") if x)}
                parts = unquote(u.path).lstrip("/").split("/", 1)
                if parts[0] != fake.bucket:
                    return self._err(404, "NoSuchBucket", f"bucket {parts[0]} does not exist")
                key = parts[1] if len(parts) > 1 else ""
                pn = int(q.get("partNumber") or 0)
                fl = fake.fail.get((self.command, pn))
                if fl:
                    code = fl.pop(0)
                    return self._err(code, "InternalError" if code >= 500 else "AccessDenied", "injected failure")
                if "content-md5" in hdrs and body is not None and self.command == "PUT":
                    if base64.b64encode(hashlib.md5(body).digest()).decode() != hdrs["content-md5"]:
                        return self._err(400, "BadDigest", "The Content-MD5 you specified did not match what we received.")
                if self.command == "GET" and not key:
                    pre = q.get("prefix", "")
                    items = "".join(f"<Contents><Key>{escape(k)}</Key><Size>{len(v)}</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>"
                                    for k, v in sorted(fake.objects.items()) if k.startswith(pre))
                    return self._send(200, f"<ListBucketResult><IsTruncated>false</IsTruncated>{items}</ListBucketResult>".encode())
                if self.command == "POST" and "uploads" in q:
                    uid = uuid.uuid4().hex
                    fake.uploads[uid] = {"key": key, "parts": {}}
                    return self._send(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode())
                if self.command == "PUT" and pn:
                    up = fake.uploads.get(q.get("uploadId"))
                    if not up:
                        return self._err(404, "NoSuchUpload", "no such upload")
                    etag = '"' + hashlib.md5(body).hexdigest() + '"'
                    up["parts"][pn] = (etag, body)
                    return self._send(200, extra={"ETag": etag})
                if self.command == "POST" and "uploadId" in q:
                    up = fake.uploads.pop(q["uploadId"], None)
                    if not up:
                        return self._err(404, "NoSuchUpload", "no such upload")
                    import re
                    want = re.findall(r"<PartNumber>(\d+)</PartNumber><ETag>([^<]+)</ETag>", body.decode())
                    data = b""
                    for n, et in want:
                        got = up["parts"].get(int(n))
                        if not got or got[0] != et.replace("&quot;", '"'):
                            return self._send(200, b"<Error><Code>InvalidPart</Code><Message>part missing or etag mismatch</Message></Error>")
                        data += got[1]
                    fake.objects[up["key"]] = data
                    return self._send(200, b"<CompleteMultipartUploadResult><ETag>x</ETag></CompleteMultipartUploadResult>")
                if self.command == "DELETE" and "uploadId" in q:
                    fake.uploads.pop(q["uploadId"], None)
                    return self._send(204)
                if self.command == "PUT":
                    fake.objects[key] = body
                    return self._send(200, extra={"ETag": '"' + hashlib.md5(body).hexdigest() + '"'})
                if self.command in ("GET", "HEAD"):
                    if key not in fake.objects:
                        return self._err(404, "NoSuchKey", "The specified key does not exist.")
                    data = fake.objects[key]
                    if self.command == "HEAD":
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("ETag", '"x"')
                        self.end_headers()
                        return
                    return self._send(200, data, "application/octet-stream")
                if self.command == "DELETE":
                    fake.objects.pop(key, None)
                    return self._send(204)
                return self._err(405, "MethodNotAllowed", self.command)

            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = handle_any

        self._srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self._srv.server_address[1]}"

    def stop(self):
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18977)
    ap.add_argument("--bucket", default="backups")
    ap.add_argument("--access-key", default="AKIAFAKEFAKEFAKE0000")
    ap.add_argument("--secret", default="fakesecret")
    a = ap.parse_args()
    f = FakeS3(a.bucket, a.access_key, a.secret)
    print("fake S3 at", f.start(a.port), "bucket", a.bucket, flush=True)
    while True:
        time.sleep(3600)
