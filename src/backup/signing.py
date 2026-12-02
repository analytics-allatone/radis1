"""Short-lived signed URLs for backup uploads / downloads - pure functions, unit-tested.

Formats (verified against the providers' documentation while building v9.3):

S3 SigV4 query-string authentication ("presigned URL")
    https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
    Query parameters X-Amz-Algorithm=AWS4-HMAC-SHA256, X-Amz-Credential=<key id>/<yyyymmdd>/<region>/s3/aws4_request,
    X-Amz-Date=<yyyymmddTHHMMSSZ>, X-Amz-Expires (1..604800 s), X-Amz-SignedHeaders (host + every x-amz-* header
    sent), [X-Amz-Security-Token]. Canonical request = method, canonical URI (S3: the path URI-encoded once,
    '/' kept), canonical query (every parameter except X-Amz-Signature, sorted, RFC 3986 encoded), canonical
    headers, signed headers, the literal UNSIGNED-PAYLOAD. String to sign = AWS4-HMAC-SHA256, date, scope,
    hex(sha256(canonical request)); signing key = HMAC chain "AWS4"+secret -> date -> region -> s3 ->
    aws4_request. tests/test_backup_signing.py reproduces the page's worked example (GET /test.txt,
    signature aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404).
    The same signer serves S3-compatible stores (Linode Object Storage, Wasabi, MinIO) with their endpoint.

Google Cloud Storage V4 signed URL
    https://cloud.google.com/storage/docs/access-control/signing-urls-manually
    X-Goog-Algorithm=GOOG4-RSA-SHA256, X-Goog-Credential=<client_email>/<yyyymmdd>/auto/storage/goog4_request,
    X-Goog-Date, X-Goog-Expires (max 604800), X-Goog-SignedHeaders; canonical request as above with
    UNSIGNED-PAYLOAD; string to sign = GOOG4-RSA-SHA256, date, scope, hex(sha256(canonical request));
    signature = hex(RSA-SHA256 PKCS#1 v1.5 with the service account's private key); URL = host + path +
    "?" + canonical query + "&X-Goog-Signature=" + signature. Multipart uses the XML API (POST ?uploads,
    PUT ?partNumber&uploadId, POST ?uploadId with <CompleteMultipartUpload>):
    https://cloud.google.com/storage/docs/xml-api/post-object-multipart, .../post-object-complete

Azure Blob service SAS (version 2020-12-06 and later)
    https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas
    StringToSign = sp, st, se, canonicalizedResource (/blob/<account>/<container>[/<blob>]), si, sip, spr, sv,
    sr, signedSnapshotTime, ses, rscc, rscd, rsce, rscl, rsct - one per line, empty strings for unused
    fields, URL-decoded values. sig = Base64(HMAC-SHA256(UTF8(StringToSign), Base64.decode(account key)))
    (https://learn.microsoft.com/rest/api/storageservices/authorize-with-shared-key). Permissions in the
    order racwdxltmeop. Large blobs: Put Block (?comp=block&blockid=<base64, same length for every
    block>) + Put Block List (?comp=blocklist, <BlockList><Latest>id</Latest>...</BlockList>):
    https://learn.microsoft.com/rest/api/storageservices/put-block, .../put-block-list

OCI Object Storage pre-authenticated requests (PAR)
    https://docs.oracle.com/iaas/Content/Object/Tasks/usingpreauthenticatedrequests_topic-Working_with_PreAuthenticated_Requests.htm
    CreatePreauthenticatedRequestDetails {name, objectName, accessType ObjectRead | ObjectWrite | ...,
    timeExpires RFC 3339} (https://docs.oracle.com/iaas/tools/python/latest/api/object_storage/models/
    oci.object_storage.models.CreatePreauthenticatedRequestDetails.html) POSTed (signed with the API key)
    to /n/{namespace}/b/{bucket}/p/; the answer's accessUri is appended to
    https://objectstorage.{region}.oraclecloud.com. Multipart through a PAR: PUT the PAR URL with
    "opc-multipart: true" -> JSON with a new accessUri; PUT <accessUri><partNum> for each part; POST
    <accessUri> commits; DELETE <accessUri> aborts.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
from urllib.parse import quote, unquote

MAX_EXPIRES = 604800                      # S3 and GCS: seven days
AZURE_SAS_VERSION = "2022-11-02"
AZURE_PERM_ORDER = "racwdxyltmeopi"


def uri_encode(s: str, slash: bool = True) -> str:
    """RFC 3986 encoding as the V4 signers want it: unreserved A-Z a-z 0-9 - _ . ~ stay, '/' stays in paths."""
    return quote(s, safe="-_.~" + ("/" if slash else ""))


def _canonical_query(params: dict) -> str:
    items = sorted((uri_encode(str(k), False), uri_encode("" if v is None else str(v), False)) for k, v in params.items())
    return "&".join(f"{k}={v}" for k, v in items)


def _canonical_headers(headers: dict) -> tuple[str, str]:
    items = sorted((k.lower().strip(), " ".join(str(v).strip().split())) for k, v in headers.items())
    return "".join(f"{k}:{v}\n" for k, v in items), ";".join(k for k, _ in items)


def v4_presign(method: str, *, scheme: str, host: str, path: str, query: Optional[dict], headers: Optional[dict],
               when: datetime, expires: int, prefix: str, algorithm: str, credential: str, scope: str,
               sign: Callable[[str], str]) -> tuple[str, str, str]:
    """Shared V4 query-string signer (S3 and GCS differ in the prefix, algorithm, scope and the final
    signing step). `path` is the decoded object path ("/bucket/key" or "/key"). Returns
    (url, canonical_request, string_to_sign)."""
    if not 1 <= int(expires) <= MAX_EXPIRES:
        raise ValueError(f"expires must be 1..{MAX_EXPIRES} seconds")
    stamp = when.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    hdrs = {"host": host, **{k.lower(): v for k, v in (headers or {}).items()}}
    ch, signed = _canonical_headers(hdrs)
    params = dict(query or {})
    params.update({f"{prefix}-Algorithm": algorithm, f"{prefix}-Credential": credential, f"{prefix}-Date": stamp,
                   f"{prefix}-Expires": str(int(expires)), f"{prefix}-SignedHeaders": signed})
    cq = _canonical_query(params)
    curi = uri_encode(path or "/")
    creq = "\n".join([method.upper(), curi, cq, ch, signed, "UNSIGNED-PAYLOAD"])
    sts = "\n".join([algorithm, stamp, scope, hashlib.sha256(creq.encode()).hexdigest()])
    sig = sign(sts)
    url = f"{scheme}://{host}{curi}?{cq}&{prefix}-Signature={sig}"
    return url, creq, sts


# ── S3 / S3-compatible ──────────────────────────────────────────────────────
def s3_signing_key(secret: str, day: str, region: str, service: str = "s3") -> bytes:
    k = hmac.new(("AWS4" + secret).encode(), day.encode(), hashlib.sha256).digest()
    for part in (region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return k


def s3_presign(method: str, *, host: str, path: str, access_key: str, secret_key: str, region: str,
               expires: int, when: Optional[datetime] = None, query: Optional[dict] = None,
               headers: Optional[dict] = None, session_token: Optional[str] = None, scheme: str = "https",
               debug: bool = False):
    """Presigned S3 URL. `headers` are extra headers the client MUST send with exactly these values
    (x-amz-server-side-encryption, x-amz-storage-class ...): they are signed. Returns the URL (or
    (url, canonical request, string to sign) when debug)."""
    when = when or datetime.now(timezone.utc)
    day = when.astimezone(timezone.utc).strftime("%Y%m%d")
    scope = f"{day}/{region}/s3/aws4_request"
    q = dict(query or {})
    if session_token:
        q["X-Amz-Security-Token"] = session_token
    key = s3_signing_key(secret_key, day, region)
    out = v4_presign(method, scheme=scheme, host=host, path=path, query=q, headers=headers, when=when,
                     expires=expires, prefix="X-Amz", algorithm="AWS4-HMAC-SHA256",
                     credential=f"{access_key}/{scope}", scope=scope,
                     sign=lambda s: hmac.new(key, s.encode(), hashlib.sha256).hexdigest())
    return out if debug else out[0]


def s3_host_path(*, bucket: str, key: str, region: str, endpoint: Optional[str] = None,
                 path_style: bool = False) -> tuple[str, str, str]:
    """(scheme, host, path) of an object. AWS: virtual-hosted <bucket>.s3.<region>.amazonaws.com
    (path-style only when the bucket name has dots). S3-compatible: the endpoint, path-style or
    <bucket>.<endpoint host>."""
    k = "/" + key.lstrip("/") if key else "/"
    if endpoint:
        ep = endpoint.strip().rstrip("/")
        scheme, _, host = ep.partition("://") if "://" in ep else ("https", "", ep)
        if path_style:
            return scheme, host, f"/{bucket}{k if key else ''}" if key else f"/{bucket}"
        return scheme, f"{bucket}.{host}", k
    if "." in bucket or path_style:
        return "https", f"s3.{region}.amazonaws.com", f"/{bucket}{k if key else ''}" if key else f"/{bucket}"
    return "https", f"{bucket}.s3.{region}.amazonaws.com", k


# ── Google Cloud Storage ────────────────────────────────────────────────────
GCS_HOST = "storage.googleapis.com"


def gcs_presign(method: str, *, bucket: str, key: str, client_email: str, private_key_pem: str, expires: int,
                when: Optional[datetime] = None, query: Optional[dict] = None, headers: Optional[dict] = None,
                host: str = GCS_HOST, debug: bool = False):
    """V4 signed URL for the XML API, path-style https://storage.googleapis.com/<bucket>/<object>."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    when = when or datetime.now(timezone.utc)
    day = when.astimezone(timezone.utc).strftime("%Y%m%d")
    scope = f"{day}/auto/storage/goog4_request"
    pk = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    path = f"/{bucket}/{key.lstrip('/')}" if key else f"/{bucket}"
    out = v4_presign(method, scheme="https", host=host, path=path, query=query, headers=headers, when=when,
                     expires=expires, prefix="X-Goog", algorithm="GOOG4-RSA-SHA256",
                     credential=f"{client_email}/{scope}", scope=scope,
                     sign=lambda s: pk.sign(s.encode(), padding.PKCS1v15(), hashes.SHA256()).hex())
    return out if debug else out[0]


# ── Azure Blob SAS ──────────────────────────────────────────────────────────
def azure_permissions(p: str) -> str:
    """Letters in the order Azure requires (racwdxyltmeopi); unknown / repeated letters refused."""
    seen = []
    for ch in p:
        if ch not in AZURE_PERM_ORDER:
            raise ValueError(f"unknown SAS permission {ch!r}")
        if ch in seen:
            raise ValueError(f"SAS permission {ch!r} given twice")
        seen.append(ch)
    return "".join(c for c in AZURE_PERM_ORDER if c in seen)


def _azure_time(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def azure_string_to_sign(*, account: str, container: str, blob: Optional[str], permissions: str, start: str, expiry: str,
                         resource: str, version: str = AZURE_SAS_VERSION, protocol: str = "https", ip: str = "",
                         identifier: str = "", snapshot: str = "", encryption_scope: str = "",
                         rscc: str = "", rscd: str = "", rsce: str = "", rscl: str = "", rsct: str = "") -> str:
    res = f"/blob/{account}/{container}" + (f"/{blob}" if blob else "")
    return "\n".join([permissions, start, expiry, res, identifier, ip, protocol, version, resource, snapshot,
                      encryption_scope, rscc, rscd, rsce, rscl, rsct])


def azure_sas(*, account: str, account_key_b64: str, container: str, blob: Optional[str], permissions: str,
              expires: int, when: Optional[datetime] = None, version: str = AZURE_SAS_VERSION,
              encryption_scope: str = "", debug: bool = False):
    """Service SAS query string (without '?') for a blob (sr=b) or, blob None, its container (sr=c).
    Start is 5 minutes in the past (clock skew); HTTPS only."""
    when = when or datetime.now(timezone.utc)
    st, se = _azure_time(when - timedelta(minutes=5)), _azure_time(when + timedelta(seconds=int(expires)))
    sp = azure_permissions(permissions)
    sr = "b" if blob else "c"
    sts = azure_string_to_sign(account=account, container=container, blob=blob, permissions=sp, start=st, expiry=se,
                               resource=sr, version=version, encryption_scope=encryption_scope)
    try:
        key = base64.b64decode(account_key_b64, validate=True)
    except Exception:  # noqa: BLE001 — never echo the key
        raise ValueError("the storage account key is not valid base64 (copy key1 or key2 from Access keys)") from None
    sig = base64.b64encode(hmac.new(key, sts.encode("utf-8"), hashlib.sha256).digest()).decode()
    params = [("sv", version), ("sr", sr), ("sp", sp), ("st", st), ("se", se), ("spr", "https")]
    if encryption_scope:
        params.append(("ses", encryption_scope))
    params.append(("sig", sig))
    qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params)
    return (qs, sts) if debug else qs


def azure_blob_url(account: str, container: str, blob: Optional[str] = None, endpoint: Optional[str] = None) -> str:
    base = (endpoint or f"https://{account}.blob.core.windows.net").rstrip("/")
    return f"{base}/{container}" + (f"/{quote(blob, safe='/-_.~')}" if blob else "")


def azure_block_id(n: int) -> str:
    """Base64 block id of part n - every id of a blob has the same length (Put Block rule)."""
    return base64.b64encode(f"glx-{int(n):06d}".encode()).decode()


# ── OCI pre-authenticated requests ──────────────────────────────────────────
def oci_os_host(region: str) -> str:
    return f"objectstorage.{region}.oraclecloud.com"


def oci_par_body(name: str, object_name: str, access_type: str, expires_at: datetime) -> dict:
    """CreatePreauthenticatedRequestDetails for ONE object (object-scoped, short expiry)."""
    if access_type not in ("ObjectRead", "ObjectWrite", "ObjectReadWrite"):
        raise ValueError("backups only create object-scoped PARs (ObjectRead / ObjectWrite / ObjectReadWrite)")
    if not object_name:
        raise ValueError("a backup PAR always names its object")
    return {"name": name[:255], "objectName": object_name, "accessType": access_type,
            "timeExpires": expires_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")}


def oci_par_url(region: str, access_uri: str, object_name: Optional[str] = None) -> str:
    """Full PAR URL. An accessUri ending in /o/ (prefix PAR) gets the object name appended."""
    uri = access_uri if access_uri.startswith("/") else "/" + access_uri
    if object_name and uri.endswith("/o/"):
        uri += quote(object_name, safe="/-_.~")
    return f"https://{oci_os_host(region)}{uri}"


def oci_object_path(namespace: str, bucket: str, key: str) -> str:
    return f"/n/{quote(namespace, safe='')}/b/{quote(bucket, safe='')}/o/{quote(key, safe='')}"


def parse_presigned(url: str) -> dict:
    """The query parameters of a signed URL, decoded (tests / diagnostics)."""
    q = url.split("?", 1)[1] if "?" in url else ""
    out = {}
    for part in q.split("&"):
        if part:
            k, _, v = part.partition("=")
            out[unquote(k)] = unquote(v)
    return out
