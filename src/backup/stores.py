"""Bucket operations the SERVER performs for backups, per provider, over httpx (no SDKs).

Every store makes the short-lived URLs agents upload with (single PUT or multipart parts) and does
the privileged steps itself: create / complete / abort a multipart upload, verify (HEAD), write the
checksum manifest, list + delete for retention, presigned GET for restore downloads, and the
destination Test (write + read + delete a small object). Cloud credentials never leave the server.

    s3 / s3compat   presigned requests for everything (SigV4 query auth, signing.s3_presign);
                    multipart POST ?uploads / PUT ?partNumber&uploadId / POST ?uploadId; SSE AES256 or
                    aws:kms (+ key id) and x-amz-storage-class are signed headers the client sends.
    gcs             V4 signed URLs on the XML API (same multipart protocol); x-goog-storage-class,
                    x-goog-encryption-kms-key-name (CMEK).
    azure           service SAS (sv 2022-11-02): Put Blob (x-ms-blob-type: BlockBlob) or Put Block per
                    part + Put Block List by the server; x-ms-access-tier = storage class.
    oci             API-key signed requests (cloud/oci.py) for namespace / list / head / delete /
                    put / get and to create + delete object-scoped PARs; agents PUT through the PAR,
                    multipart through the PAR (opc-multipart: true), committed by the server.

Content-MD5 is sent by the uploader on every part where the provider checks it (S3, S3-compatible,
Azure, OCI), so a corrupted part is refused by the provider itself.

Nothing here was run against a real cloud account by RADIS: the tests use fake services.
"""
from __future__ import annotations

import base64
import json
import math
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from typing import Any, Optional
from urllib.parse import quote

import httpx

from backup import signing as S

MiB = 1024 * 1024
GiB = 1024 * MiB
PROVIDERS = ("oci", "s3", "azure", "gcs", "s3compat")
PROVIDER_LABEL = {"oci": "Oracle Cloud Object Storage", "s3": "Amazon S3", "azure": "Azure Blob Storage",
                  "gcs": "Google Cloud Storage", "s3compat": "S3-compatible (Linode, Wasabi, MinIO ...)"}
# provider -> (minimum part except the last, maximum part, maximum number of parts, maximum single PUT)
LIMITS = {"s3": (5 * MiB, 5 * GiB, 10000, 5 * GiB), "s3compat": (5 * MiB, 5 * GiB, 10000, 5 * GiB),
          "gcs": (5 * MiB, 5 * GiB, 10000, 5 * GiB), "azure": (1, 4000 * MiB, 50000, 5000 * MiB),
          "oci": (10 * MiB, 50 * GiB, 10000, 50 * GiB)}
MD5_CHECKED = {"s3": True, "s3compat": True, "azure": True, "oci": True, "gcs": False}
STORAGE_CLASSES = {
    "s3": ["STANDARD", "STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING", "GLACIER_IR", "GLACIER", "DEEP_ARCHIVE"],
    "s3compat": ["STANDARD"],
    "gcs": ["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"],
    "azure": ["Hot", "Cool", "Cold", "Archive"],
    "oci": ["Standard", "InfrequentAccess", "Archive"],
}
SSE_OPTIONS = {"s3": ["none", "AES256", "aws:kms"], "s3compat": ["none", "AES256"], "gcs": ["none", "kms"],
               "azure": ["none"], "oci": ["none", "kms"]}


class StoreError(Exception):
    """A bucket operation failed: `op` (put / get / delete / list / head / multipart-create ...),
    HTTP status, provider error code and message verbatim, plus what to fix (`hint`)."""

    def __init__(self, provider: str, op: str, status: Optional[int], code: str, message: str, hint: str = ""):
        self.provider, self.op, self.status, self.code, self.message, self.hint = provider, op, status, code, message, hint
        super().__init__(str(self))

    def __str__(self) -> str:
        head = f"{self.op}: HTTP {self.status} {self.code}" if self.status else f"{self.op}: {self.code}"
        return f"{head}: {self.message}" + (f" - {self.hint}" if self.hint else "")


# permission each operation needs (named in errors so the admin knows what to grant)
PERMS = {
    "s3": {"put": "s3:PutObject", "get": "s3:GetObject", "head": "s3:GetObject", "delete": "s3:DeleteObject",
           "list": "s3:ListBucket", "multipart-create": "s3:PutObject", "multipart-complete": "s3:PutObject",
           "multipart-abort": "s3:AbortMultipartUpload"},
    "gcs": {"put": "storage.objects.create", "get": "storage.objects.get", "head": "storage.objects.get",
            "delete": "storage.objects.delete", "list": "storage.objects.list", "multipart-create": "storage.multipartUploads.create",
            "multipart-complete": "storage.objects.create", "multipart-abort": "storage.multipartUploads.abort"},
    "oci": {"put": "OBJECT_CREATE / OBJECT_OVERWRITE", "get": "OBJECT_READ", "head": "OBJECT_READ", "delete": "OBJECT_DELETE",
            "list": "OBJECT_INSPECT", "par-create": "PAR_MANAGE", "par-delete": "PAR_MANAGE", "namespace": "OBJECTSTORAGE_NAMESPACE_READ"},
}
PERMS["s3compat"] = PERMS["s3"]


def plan_parts(size: int, part_size: int, provider: str) -> tuple[str, int, list[tuple[int, int, int]]]:
    """("single" | "multipart", part size, [(part number, offset, length)]). The part size is raised
    when the file would need more parts than the provider allows, and kept within its limits."""
    pmin, pmax, nmax, single_max = LIMITS[provider]
    size = max(0, int(size))
    part = max(int(part_size), pmin)
    if size <= part and size <= single_max:
        return "single", size, [(1, 0, size)]
    if math.ceil(size / part) > nmax:
        part = math.ceil(size / nmax / MiB) * MiB
    part = min(part, pmax)
    if math.ceil(size / part) > nmax:
        raise ValueError(f"{size} bytes do not fit in {nmax} parts of at most {pmax} bytes")
    parts, off, n = [], 0, 1
    while off < size:
        ln = min(part, size - off)
        parts.append((n, off, ln))
        off += ln
        n += 1
    return "multipart", part, parts


def join_key(*parts: str) -> str:
    out = "/".join(p.strip("/") for p in parts if p and p.strip("/"))
    return out


def _xml(text: str) -> Optional[ET.Element]:
    try:
        el = ET.fromstring(text)
    except ET.ParseError:
        return None
    for e in el.iter():
        if "}" in e.tag:
            e.tag = e.tag.split("}", 1)[1]
    return el


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Store:
    """Base class. `transport` is an httpx transport (tests plug MockTransport / a local fake)."""
    provider = ""

    def __init__(self, dest: dict, creds: dict, transport: Optional[httpx.AsyncBaseTransport] = None, timeout: float = 60.0):
        self.dest, self.creds = dest, creds
        self.bucket = dest.get("bucket") or ""
        self.prefix = (dest.get("prefix") or "").strip("/")
        self._http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(timeout, connect=15.0),
                                       headers={"user-agent": "GuardLynx-Backup/9.3"})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        await self._http.aclose()

    async def aclose(self):
        await self._http.aclose()

    @property
    def md5(self) -> bool:
        return MD5_CHECKED.get(self.provider, False)

    def full_key(self, *parts: str) -> str:
        return join_key(self.prefix, *parts)

    def put_headers(self) -> dict:
        """Headers a PUT / multipart-create of a backup object carries (storage class, SSE)."""
        return {}

    def _perm(self, op: str) -> str:
        p = PERMS.get(self.provider, {}).get(op)
        return f"the credential needs {p} on bucket '{self.bucket}'" if p else ""

    def _err(self, op: str, r: httpx.Response) -> StoreError:
        code, msg = f"HTTP{r.status_code}", (r.text or "")[:300]
        el = _xml(r.text) if r.text and r.text.lstrip().startswith("<") else None
        if el is not None:
            code = (el.findtext("Code") or code)
            msg = el.findtext("Message") or msg
        else:
            try:
                j = r.json()
                if isinstance(j, dict):
                    code, msg = str(j.get("code") or code), str(j.get("message") or msg)
            except Exception:  # noqa: BLE001
                pass
        hint = ""
        if r.status_code in (401, 403):
            hint = self._perm(op) or "check the credentials and this server's clock"
            if code in ("SignatureDoesNotMatch", "AuthenticationFailed", "InvalidAccessKeyId", "NotAuthenticated"):
                hint = "the credentials were refused (wrong key / secret, or this server's clock is more than 5 minutes off)"
        elif r.status_code == 404 and code in ("NoSuchBucket", "ContainerNotFound", "BucketNotFound"):
            hint = f"bucket / container '{self.bucket}' does not exist in this account / region"
        return StoreError(self.provider, op, r.status_code, code, msg.strip(), hint)

    async def send(self, op: str, method: str, url: str, headers: Optional[dict] = None, content: Optional[bytes] = None,
                   ok: tuple = (200, 201, 202, 204)) -> httpx.Response:
        try:
            r = await self._http.request(method, url, headers=headers or {}, content=content)
        except httpx.TransportError as e:
            host = httpx.URL(url).host
            raise StoreError(self.provider, op, None, "NetworkError", f"cannot reach {host}: {e.__class__.__name__}: {e}"[:300],
                             "check DNS / outbound HTTPS (443) from this server") from None
        if r.status_code not in ok:
            raise self._err(op, r)
        return r

    # interface (implemented per provider)
    async def presign_put(self, key: str, ttl: int) -> dict: raise NotImplementedError
    async def presign_get(self, key: str, ttl: int) -> str: raise NotImplementedError
    async def start_multipart(self, key: str, ttl: int) -> dict: raise NotImplementedError
    async def presign_parts(self, state: dict, key: str, numbers: list[int], ttl: int) -> list[dict]: raise NotImplementedError
    async def complete_multipart(self, state: dict, key: str, parts: dict) -> None: raise NotImplementedError
    async def abort_multipart(self, state: dict, key: str) -> None: raise NotImplementedError
    async def head(self, key: str) -> Optional[dict]: raise NotImplementedError
    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None: raise NotImplementedError
    async def get_bytes(self, key: str) -> bytes: raise NotImplementedError
    async def delete(self, key: str) -> None: raise NotImplementedError
    async def list(self, prefix: str) -> list[dict]: raise NotImplementedError

    async def finish(self, state: dict) -> None:
        """Clean up what an upload created besides the object (OCI: the PAR)."""
        return None

    async def test(self) -> list[dict]:
        """Write + read + delete a small object; every step with its exact result. Raises nothing."""
        steps: list[dict] = []
        key = self.full_key(".guardlynx-test", f"test-{int(_now().timestamp())}.txt")
        body = f"RADIS backup destination test {_now().isoformat()}\n".encode()
        for name, fn in (("write", lambda: self.put_bytes(key, body, "text/plain")),
                         ("read", lambda: self.get_bytes(key)),
                         ("delete", lambda: self.delete(key))):
            try:
                out = await fn()
                if name == "read" and out != body:
                    steps.append({"step": name, "ok": False, "detail": f"read back {len(out or b'')} bytes that differ from the {len(body)} written"})
                    break
                steps.append({"step": name, "ok": True, "detail": f"{name} {key} ({len(body)} bytes)" if name != "delete" else f"deleted {key}"})
            except StoreError as e:
                steps.append({"step": name, "ok": False, "detail": str(e)})
                if name == "read":       # still try to clean the test object up
                    try:
                        await self.delete(key)
                    except StoreError:
                        pass
                break
            except Exception as e:  # noqa: BLE001
                steps.append({"step": name, "ok": False, "detail": f"{e.__class__.__name__}: {e}"[:300]})
                break
        return steps


# ── S3 and S3-compatible ────────────────────────────────────────────────────
class S3Store(Store):
    provider = "s3"

    def __init__(self, dest: dict, creds: dict, transport=None, timeout: float = 60.0):
        super().__init__(dest, creds, transport, timeout)
        self.provider = dest.get("provider") or "s3"
        self.region = dest.get("region") or "us-east-1"
        self.endpoint = dest.get("endpoint") if self.provider == "s3compat" else None
        self.path_style = bool(dest.get("path_style"))

    def _url(self, method: str, key: str, ttl: int, query: Optional[dict] = None, headers: Optional[dict] = None) -> str:
        scheme, host, path = S.s3_host_path(bucket=self.bucket, key=key, region=self.region, endpoint=self.endpoint,
                                            path_style=self.path_style)
        signed = {k: v for k, v in (headers or {}).items() if k.lower().startswith("x-amz-")}
        return S.s3_presign(method, host=host, path=path, access_key=self.creds.get("access_key_id") or "",
                            secret_key=self.creds.get("secret_access_key") or "", region=self.region,
                            expires=max(1, min(int(ttl), S.MAX_EXPIRES)), query=query, headers=signed,
                            session_token=self.creds.get("session_token"), scheme=scheme)

    def put_headers(self) -> dict:
        h = {}
        sc = self.dest.get("storage_class")
        if sc and self.provider == "s3":
            h["x-amz-storage-class"] = sc
        sse = self.dest.get("sse")
        if sse in ("AES256", "aws:kms"):
            h["x-amz-server-side-encryption"] = sse
            if sse == "aws:kms" and self.dest.get("kms_key_id"):
                h["x-amz-server-side-encryption-aws-kms-key-id"] = self.dest["kms_key_id"]
        return h

    async def presign_put(self, key: str, ttl: int) -> dict:
        h = self.put_headers()
        return {"method": "PUT", "url": self._url("PUT", key, ttl, headers=h), "headers": h}

    async def presign_get(self, key: str, ttl: int) -> str:
        return self._url("GET", key, ttl)

    async def start_multipart(self, key: str, ttl: int) -> dict:
        h = self.put_headers()
        r = await self.send("multipart-create", "POST", self._url("POST", key, 300, {"uploads": ""}, h), headers=h)
        el = _xml(r.text)
        uid = el.findtext("UploadId") if el is not None else None
        if not uid:
            raise StoreError(self.provider, "multipart-create", r.status_code, "NoUploadId", (r.text or "")[:200])
        return {"upload_id": uid}

    async def presign_parts(self, state: dict, key: str, numbers: list[int], ttl: int) -> list[dict]:
        return [{"n": n, "method": "PUT", "url": self._url("PUT", key, ttl, {"partNumber": str(n), "uploadId": state["upload_id"]}),
                 "headers": {}} for n in numbers]

    async def complete_multipart(self, state: dict, key: str, parts: dict) -> None:
        body = "<CompleteMultipartUpload>" + "".join(
            f"<Part><PartNumber>{int(n)}</PartNumber><ETag>{_xml_escape(str(parts[n]))}</ETag></Part>"
            for n in sorted(parts, key=int)) + "</CompleteMultipartUpload>"
        r = await self.send("multipart-complete", "POST", self._url("POST", key, 300, {"uploadId": state["upload_id"]}),
                            headers={"content-type": "application/xml"}, content=body.encode())
        el = _xml(r.text or "")
        if el is not None and el.tag == "Error":      # S3 can answer 200 with an error body
            raise StoreError(self.provider, "multipart-complete", r.status_code, el.findtext("Code") or "Error", el.findtext("Message") or "")

    async def abort_multipart(self, state: dict, key: str) -> None:
        await self.send("multipart-abort", "DELETE", self._url("DELETE", key, 300, {"uploadId": state["upload_id"]}), ok=(200, 204, 404))

    async def head(self, key: str) -> Optional[dict]:
        r = await self.send("head", "HEAD", self._url("HEAD", key, 300), ok=(200, 404))
        if r.status_code == 404:
            return None
        return {"size": int(r.headers.get("content-length") or 0), "etag": (r.headers.get("etag") or "").strip('"')}

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        h = {**self.put_headers(), "content-type": content_type, "content-md5": base64.b64encode(_md5(data)).decode()}
        await self.send("put", "PUT", self._url("PUT", key, 300, headers=h), headers=h, content=data)

    async def get_bytes(self, key: str) -> bytes:
        return (await self.send("get", "GET", self._url("GET", key, 300))).content

    async def delete(self, key: str) -> None:
        await self.send("delete", "DELETE", self._url("DELETE", key, 300), ok=(200, 204, 404))

    async def list(self, prefix: str) -> list[dict]:
        out, token = [], None
        while True:
            q = {"list-type": "2", "prefix": prefix}
            if token:
                q["continuation-token"] = token
            scheme, host, path = S.s3_host_path(bucket=self.bucket, key="", region=self.region, endpoint=self.endpoint,
                                                path_style=self.path_style)
            url = S.s3_presign("GET", host=host, path=path if path != "/" else "/", access_key=self.creds.get("access_key_id") or "",
                               secret_key=self.creds.get("secret_access_key") or "", region=self.region, expires=300,
                               query=q, session_token=self.creds.get("session_token"), scheme=scheme)
            r = await self.send("list", "GET", url)
            el = _xml(r.text)
            if el is None:
                break
            for c in el.findall("Contents"):
                out.append({"key": c.findtext("Key"), "size": int(c.findtext("Size") or 0), "last_modified": c.findtext("LastModified")})
            if (el.findtext("IsTruncated") or "").lower() == "true" and el.findtext("NextContinuationToken"):
                token = el.findtext("NextContinuationToken")
            else:
                break
        return out


# ── Google Cloud Storage (XML API, V4 signed URLs) ──────────────────────────
class GcsStore(S3Store):
    provider = "gcs"

    def __init__(self, dest: dict, creds: dict, transport=None, timeout: float = 60.0):
        Store.__init__(self, dest, creds, transport, timeout)
        self.provider = "gcs"
        sa = creds.get("service_account") or {}
        self.email, self.pem = sa.get("client_email") or "", sa.get("private_key") or ""

    def _url(self, method: str, key: str, ttl: int, query: Optional[dict] = None, headers: Optional[dict] = None) -> str:
        signed = {k: v for k, v in (headers or {}).items() if k.lower().startswith("x-goog-")}
        return S.gcs_presign(method, bucket=self.bucket, key=key, client_email=self.email, private_key_pem=self.pem,
                             expires=max(1, min(int(ttl), S.MAX_EXPIRES)), query=query, headers=signed)

    def put_headers(self) -> dict:
        h = {}
        if self.dest.get("storage_class"):
            h["x-goog-storage-class"] = self.dest["storage_class"]
        if self.dest.get("sse") == "kms" and self.dest.get("kms_key_id"):
            h["x-goog-encryption-kms-key-name"] = self.dest["kms_key_id"]
        return h

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        h = {**self.put_headers(), "content-type": content_type}
        await self.send("put", "PUT", self._url("PUT", key, 300, headers=h), headers=h, content=data)

    async def list(self, prefix: str) -> list[dict]:
        out, marker = [], None
        while True:
            q = {"prefix": prefix}
            if marker:
                q["marker"] = marker
            url = S.gcs_presign("GET", bucket=self.bucket, key="", client_email=self.email, private_key_pem=self.pem, expires=300, query=q)
            el = _xml((await self.send("list", "GET", url)).text)
            if el is None:
                break
            for c in el.findall("Contents"):
                out.append({"key": c.findtext("Key"), "size": int(c.findtext("Size") or 0), "last_modified": c.findtext("LastModified")})
            if (el.findtext("IsTruncated") or "").lower() == "true" and (el.findtext("NextMarker") or out):
                marker = el.findtext("NextMarker") or out[-1]["key"]
            else:
                break
        return out


# ── Azure Blob ──────────────────────────────────────────────────────────────
class AzureStore(Store):
    provider = "azure"
    VERSION = S.AZURE_SAS_VERSION

    def __init__(self, dest: dict, creds: dict, transport=None, timeout: float = 60.0):
        super().__init__(dest, creds, transport, timeout)
        self.account = dest.get("account_name") or ""
        self.key = creds.get("account_key") or ""
        self.endpoint = dest.get("endpoint") or None

    def _sas(self, key: Optional[str], perms: str, ttl: int) -> str:
        return S.azure_sas(account=self.account, account_key_b64=self.key, container=self.bucket, blob=key,
                           permissions=perms, expires=ttl)

    def _url(self, key: Optional[str], perms: str, ttl: int, extra: str = "") -> str:
        base = S.azure_blob_url(self.account, self.bucket, key, self.endpoint)
        return f"{base}?{extra + '&' if extra else ''}{self._sas(key, perms, ttl)}"

    def put_headers(self) -> dict:
        h = {"x-ms-version": self.VERSION}
        if self.dest.get("storage_class"):
            h["x-ms-access-tier"] = self.dest["storage_class"]
        return h

    async def presign_put(self, key: str, ttl: int) -> dict:
        return {"method": "PUT", "url": self._url(key, "cw", ttl), "headers": {**self.put_headers(), "x-ms-blob-type": "BlockBlob"}}

    async def presign_get(self, key: str, ttl: int) -> str:
        return self._url(key, "r", ttl)

    async def start_multipart(self, key: str, ttl: int) -> dict:
        return {"blocks": True}

    async def presign_parts(self, state: dict, key: str, numbers: list[int], ttl: int) -> list[dict]:
        sas = self._sas(key, "w", ttl)
        base = S.azure_blob_url(self.account, self.bucket, key, self.endpoint)
        return [{"n": n, "method": "PUT", "url": f"{base}?comp=block&blockid={quote(S.azure_block_id(n), safe='')}&{sas}",
                 "headers": {"x-ms-version": self.VERSION}} for n in numbers]

    async def complete_multipart(self, state: dict, key: str, parts: dict) -> None:
        body = '<?xml version="1.0" encoding="utf-8"?><BlockList>' + "".join(
            f"<Latest>{S.azure_block_id(int(n))}</Latest>" for n in sorted(parts, key=int)) + "</BlockList>"
        h = {**self.put_headers(), "content-type": "application/xml"}
        await self.send("multipart-complete", "PUT", self._url(key, "w", 300, "comp=blocklist"), headers=h, content=body.encode())

    async def abort_multipart(self, state: dict, key: str) -> None:
        return None          # uncommitted blocks are discarded by Azure after a week

    async def head(self, key: str) -> Optional[dict]:
        r = await self.send("head", "HEAD", self._url(key, "r", 300), headers={"x-ms-version": self.VERSION}, ok=(200, 404))
        if r.status_code == 404:
            return None
        return {"size": int(r.headers.get("content-length") or 0), "etag": (r.headers.get("etag") or "").strip('"')}

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        h = {**self.put_headers(), "x-ms-blob-type": "BlockBlob", "content-type": content_type,
             "content-md5": base64.b64encode(_md5(data)).decode()}
        await self.send("put", "PUT", self._url(key, "cw", 300), headers=h, content=data)

    async def get_bytes(self, key: str) -> bytes:
        return (await self.send("get", "GET", self._url(key, "r", 300), headers={"x-ms-version": self.VERSION})).content

    async def delete(self, key: str) -> None:
        await self.send("delete", "DELETE", self._url(key, "d", 300), headers={"x-ms-version": self.VERSION}, ok=(200, 202, 404))

    async def list(self, prefix: str) -> list[dict]:
        out, marker = [], None
        while True:
            extra = f"restype=container&comp=list&prefix={quote(prefix, safe='')}" + (f"&marker={quote(marker, safe='')}" if marker else "")
            r = await self.send("list", "GET", self._url(None, "l", 300, extra), headers={"x-ms-version": self.VERSION})
            el = _xml(r.text)
            if el is None:
                break
            for b in el.findall("Blobs/Blob"):
                p = b.find("Properties")
                out.append({"key": b.findtext("Name"), "size": int((p.findtext("Content-Length") if p is not None else 0) or 0),
                            "last_modified": p.findtext("Last-Modified") if p is not None else None})
            marker = el.findtext("NextMarker")
            if not marker:
                break
        return out


# ── OCI Object Storage ──────────────────────────────────────────────────────
class OciStore(Store):
    provider = "oci"

    def __init__(self, dest: dict, creds: dict, transport=None, timeout: float = 60.0):
        super().__init__(dest, creds, transport, timeout)
        from cloud import oci as O
        self.O = O
        self.region = dest.get("region") or creds.get("region") or ""
        self.namespace = dest.get("oci_namespace") or ""
        key = O.load_private_key(creds.get("private_key") or "", creds.get("passphrase") or None)
        self.oci_creds = O.Credentials(creds.get("tenancy") or "", creds.get("user") or "", creds.get("fingerprint") or "", key, self.region)
        self.host = S.oci_os_host(self.region)

    async def _signed(self, op: str, method: str, path: str, *, body: Optional[bytes] = None, headers: Optional[dict] = None,
                      ok: tuple = (200, 201, 204), query: str = "") -> httpx.Response:
        url = f"https://{self.host}{path}{query}"
        req = self._http.build_request(method, url, content=body if body is not None else (b"" if method in ("POST", "PUT") else None),
                                       headers=headers or {})
        self.O.sign_request(req, self.oci_creds, date=formatdate(usegmt=True))
        try:
            r = await self._http.send(req)
        except httpx.TransportError as e:
            raise StoreError("oci", op, None, "NetworkError", f"cannot reach {self.host}: {e.__class__.__name__}"[:300]) from None
        if r.status_code not in ok:
            raise self._err(op, r)
        return r

    async def ns(self) -> str:
        if not self.namespace:
            r = await self._signed("namespace", "GET", "/n/")
            self.namespace = str(r.json()).strip('"')
        return self.namespace

    async def _obj(self, key: str) -> str:
        return S.oci_object_path(await self.ns(), self.bucket, key)

    def put_headers(self) -> dict:
        h = {}
        if self.dest.get("storage_class"):
            h["storage-tier"] = self.dest["storage_class"]
        if self.dest.get("sse") == "kms" and self.dest.get("kms_key_id"):
            h["opc-sse-kms-key-id"] = self.dest["kms_key_id"]
        return h

    async def create_par(self, key: str, access: str, ttl: int) -> dict:
        ns = await self.ns()
        body = S.oci_par_body(f"guardlynx-backup-{access.lower()}-{int(_now().timestamp())}", key, access,
                              _now() + timedelta(seconds=int(ttl)))
        r = await self._signed("par-create", "POST", f"/n/{quote(ns, safe='')}/b/{quote(self.bucket, safe='')}/p/",
                               body=json.dumps(body, separators=(",", ":")).encode(), headers={"content-type": "application/json"})
        d = r.json()
        return {"par_id": d.get("id"), "url": S.oci_par_url(self.region, d.get("accessUri") or "", key)}

    async def delete_par(self, par_id: str) -> None:
        ns = await self.ns()
        await self._signed("par-delete", "DELETE", f"/n/{quote(ns, safe='')}/b/{quote(self.bucket, safe='')}/p/{quote(par_id, safe='')}",
                           ok=(200, 204, 404))

    async def presign_put(self, key: str, ttl: int) -> dict:
        p = await self.create_par(key, "ObjectWrite", ttl)
        return {"method": "PUT", "url": p["url"], "headers": self.put_headers(), "par_id": p["par_id"]}

    async def presign_get(self, key: str, ttl: int) -> str:
        return (await self.create_par(key, "ObjectRead", ttl))["url"]

    async def start_multipart(self, key: str, ttl: int) -> dict:
        p = await self.create_par(key, "ObjectWrite", ttl)
        try:
            r = await self.send("multipart-create", "PUT", p["url"], headers={**self.put_headers(), "opc-multipart": "true"}, content=b"")
            uri = (r.json() or {}).get("accessUri")
        except Exception:
            await self.delete_par(p["par_id"])
            raise
        if not uri:
            raise StoreError("oci", "multipart-create", r.status_code, "NoAccessUri", (r.text or "")[:200])
        base = f"https://{self.host}{uri if uri.startswith('/') else '/' + uri}"
        return {"par_id": p["par_id"], "mp_uri": base if base.endswith("/") else base + "/", "upload_id": (r.json() or {}).get("uploadId")}

    async def presign_parts(self, state: dict, key: str, numbers: list[int], ttl: int) -> list[dict]:
        return [{"n": n, "method": "PUT", "url": f"{state['mp_uri']}{n}", "headers": {}} for n in numbers]

    async def complete_multipart(self, state: dict, key: str, parts: dict) -> None:
        await self.send("multipart-complete", "POST", state["mp_uri"], content=b"")

    async def abort_multipart(self, state: dict, key: str) -> None:
        await self.send("multipart-abort", "DELETE", state["mp_uri"], ok=(200, 204, 404))

    async def finish(self, state: dict) -> None:
        if state.get("par_id"):
            await self.delete_par(state["par_id"])

    async def head(self, key: str) -> Optional[dict]:
        r = await self._signed("head", "HEAD", await self._obj(key), ok=(200, 404))
        if r.status_code == 404:
            return None
        return {"size": int(r.headers.get("content-length") or 0), "etag": r.headers.get("etag") or ""}

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        await self._signed("put", "PUT", await self._obj(key), body=data,
                           headers={**self.put_headers(), "content-type": content_type, "content-md5": base64.b64encode(_md5(data)).decode()})

    async def get_bytes(self, key: str) -> bytes:
        return (await self._signed("get", "GET", await self._obj(key))).content

    async def delete(self, key: str) -> None:
        await self._signed("delete", "DELETE", await self._obj(key), ok=(200, 204, 404))

    async def list(self, prefix: str) -> list[dict]:
        ns = await self.ns()
        out, start = [], None
        while True:
            q = f"?prefix={quote(prefix, safe='')}&fields=name,size,timeCreated" + (f"&start={quote(start, safe='')}" if start else "")
            d = (await self._signed("list", "GET", f"/n/{quote(ns, safe='')}/b/{quote(self.bucket, safe='')}/o", query=q)).json()
            for o in d.get("objects") or []:
                out.append({"key": o.get("name"), "size": int(o.get("size") or 0), "last_modified": o.get("timeCreated")})
            start = d.get("nextStartWith")
            if not start:
                break
        return out


def _md5(b: bytes) -> bytes:
    import hashlib
    return hashlib.md5(b).digest()   # noqa: S324 — Content-MD5 is the providers' integrity header


def _xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


TRANSPORT: dict = {}          # tests: TRANSPORT["t"] = httpx.MockTransport(...) / a local fake


def make_store(dest: dict, creds: dict, transport=None) -> Store:
    """The Store for a destination dict ({provider, bucket, prefix, region, endpoint, path_style, storage_class,
    sse, kms_key_id, oci_namespace, account_name}) and its decrypted credentials."""
    t = transport or TRANSPORT.get("t")
    p = dest.get("provider")
    if p in ("s3", "s3compat"):
        return S3Store(dest, creds, t)
    if p == "gcs":
        return GcsStore(dest, creds, t)
    if p == "azure":
        return AzureStore(dest, creds, t)
    if p == "oci":
        return OciStore(dest, creds, t)
    raise ValueError(f"unknown provider {p!r}")


BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$")
