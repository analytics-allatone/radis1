"""v9.3 backups: signed URL formats (no database needed).

    cd src && python -m pytest tests/test_backup_signing.py -q

S3 SigV4 presign reproduces the worked example of "Authenticating Requests: Using Query Parameters (AWS
Signature Version 4)" byte for byte; signed extra headers / session tokens / multipart parameters are
verified by an independent re-computation (tests/fake_s3.py). GCS V4 signed URLs are verified with the
public half of a generated RSA key after rebuilding the canonical request from the URL. Azure SAS
string-to-sign follows the documented 16-field order; OCI PAR bodies have the documented fields.
With BACKUP_XCHECK_LIBS=<dir holding botocore / azure-storage-blob> the S3 and Azure results are also
compared with the official SDKs (skipped otherwise).
"""
import base64
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import quote, unquote

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backup import signing as S  # noqa: E402
from backup import stores as ST  # noqa: E402

XLIBS = os.environ.get("BACKUP_XCHECK_LIBS")


# ── S3 ──────────────────────────────────────────────────────────────────────
def test_s3_presign_matches_the_aws_documented_example():
    url, creq, sts = S.s3_presign("GET", host="examplebucket.s3.amazonaws.com", path="/test.txt", access_key="AKIAIOSFODNN7EXAMPLE",
                                  secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", region="us-east-1", expires=86400,
                                  when=datetime(2013, 5, 24, tzinfo=timezone.utc), debug=True)
    assert creq == ("GET\n/test.txt\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
                    "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD")
    assert sts == "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n3bfa292879f6447bbcda7001decf97f4a54dc650c8942174ae0a9121cf58ad04"
    assert url == ("https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE"
                   "%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host"
                   "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404")


def test_s3_presign_expiry_limits():
    for bad in (0, 604801):
        with pytest.raises(ValueError):
            S.s3_presign("GET", host="h", path="/k", access_key="a", secret_key="s", region="us-east-1", expires=bad)


@pytest.mark.parametrize("method,query,headers,key", [
    ("PUT", None, {"x-amz-server-side-encryption": "aws:kms", "x-amz-server-side-encryption-aws-kms-key-id": "arn:aws:kms:x:1:key/abc",
                   "x-amz-storage-class": "STANDARD_IA"}, "db/2026/11/06/orders dump+v1.dump"),
    ("PUT", {"partNumber": "7", "uploadId": "VXBsb2FkIElE/+=="}, {}, "a/b/c.tar.gz.enc"),
    ("POST", {"uploads": ""}, {"x-amz-server-side-encryption": "AES256"}, "x.bin"),
    ("GET", {"list-type": "2", "prefix": "guardlynx/x y/"}, {}, ""),
])
def test_s3_presign_verified_independently(method, query, headers, key):
    """tests/fake_s3.FakeS3.verify recomputes the signature from the URL as received (its own encoder)."""
    from tests.fake_s3 import FakeS3
    f = FakeS3("bkt", "AKIAFAKEFAKEFAKE0000", "s3cr3t/with+chars")
    scheme, host, path = S.s3_host_path(bucket="bkt", key=key, region="us-east-1", endpoint="http://127.0.0.1:9", path_style=True)
    url = S.s3_presign(method, host=host, path=path, access_key=f.access_key, secret_key=f.secret, region="us-east-1", expires=600,
                       query=query, headers=headers, session_token="FwoGZXIvYXdzE//token+with/slash==", scheme=scheme)
    raw_path, _, raw_q = url.split(host, 1)[1].partition("?")
    assert f.verify(method, raw_path, raw_q, {"host": host, **headers}) is None
    # tampering with a signed header or the path breaks it
    if headers:
        assert f.verify(method, raw_path, raw_q, {"host": host, **{k: v + "x" for k, v in headers.items()}}) == "SignatureDoesNotMatch"
    assert f.verify(method, raw_path + "x", raw_q, {"host": host, **headers}) == "SignatureDoesNotMatch"
    p = S.parse_presigned(url)
    assert p["X-Amz-Security-Token"] == "FwoGZXIvYXdzE//token+with/slash=="
    assert p["X-Amz-SignedHeaders"] == ";".join(sorted(["host", *[h.lower() for h in headers]]))


def test_s3_host_path_styles():
    assert S.s3_host_path(bucket="b", key="k/x", region="ap-south-1") == ("https", "b.s3.ap-south-1.amazonaws.com", "/k/x")
    assert S.s3_host_path(bucket="my.bucket", key="k", region="ap-south-1") == ("https", "s3.ap-south-1.amazonaws.com", "/my.bucket/k")
    assert S.s3_host_path(bucket="b", key="k", region="us-east-1", endpoint="https://us-east-1.linodeobjects.com") == \
        ("https", "b.us-east-1.linodeobjects.com", "/k")
    assert S.s3_host_path(bucket="b", key="k", region="us-east-1", endpoint="http://minio:9000/", path_style=True) == ("http", "minio:9000", "/b/k")
    assert S.s3_host_path(bucket="b", key="", region="us-east-1", endpoint="http://minio:9000", path_style=True) == ("http", "minio:9000", "/b")


@pytest.mark.skipif(not XLIBS, reason="set BACKUP_XCHECK_LIBS to a folder with botocore to cross-check")
def test_s3_presign_equals_botocore(monkeypatch):
    sys.path.insert(0, XLIBS)
    import botocore.auth as BA
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    when = datetime(2026, 11, 6, 9, 30, 15, tzinfo=timezone.utc)
    monkeypatch.setattr(BA, "get_current_datetime", lambda *a, **k: when.replace(tzinfo=None))
    hdr = {"x-amz-server-side-encryption": "AES256"}
    url = "https://bkt.s3.eu-west-1.amazonaws.com/path/to/file%20name.dump?partNumber=3&uploadId=abc%2Fdef"
    req = AWSRequest(method="PUT", url=url, headers=dict(hdr))
    BA.S3SigV4QueryAuth(Credentials("AKIAEXAMPLEEXAMPLE00", "secret/key+x"), "s3", "eu-west-1", expires=900).add_auth(req)
    ours = S.s3_presign("PUT", host="bkt.s3.eu-west-1.amazonaws.com", path="/path/to/file name.dump", access_key="AKIAEXAMPLEEXAMPLE00",
                        secret_key="secret/key+x", region="eu-west-1", expires=900, when=when,
                        query={"partNumber": "3", "uploadId": "abc/def"}, headers=hdr)
    assert S.parse_presigned(ours)["X-Amz-Signature"] == S.parse_presigned(req.url)["X-Amz-Signature"]


# ── GCS ─────────────────────────────────────────────────────────────────────
def _rsa():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return k, pem


def test_gcs_v4_signed_url_verifies_with_the_public_key():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    k, pem = _rsa()
    when = datetime(2026, 11, 6, 21, 0, 0, tzinfo=timezone.utc)
    url = S.gcs_presign("PUT", bucket="glx-bk", key="db/x y+z.dump", client_email="bk@proj.iam.gserviceaccount.com", private_key_pem=pem,
                        expires=3600, when=when, query={"partNumber": "2", "uploadId": "ABC"}, headers={"x-goog-storage-class": "NEARLINE"})
    assert url.startswith("https://storage.googleapis.com/glx-bk/db/x%20y%2Bz.dump?")
    q = S.parse_presigned(url)
    assert q["X-Goog-Algorithm"] == "GOOG4-RSA-SHA256"
    assert q["X-Goog-Credential"] == "bk@proj.iam.gserviceaccount.com/20261106/auto/storage/goog4_request"
    assert q["X-Goog-Date"] == "20261106T210000Z" and q["X-Goog-Expires"] == "3600"
    assert q["X-Goog-SignedHeaders"] == "host;x-goog-storage-class"
    # rebuild the canonical request from the URL (independent code) and verify the RSA signature
    raw_path, _, raw_q = url.split("storage.googleapis.com", 1)[1].partition("?")
    pairs = [(unquote(a), unquote(b)) for a, _, b in (x.partition("=") for x in raw_q.split("&")) if a != "X-Goog-Signature"]
    cq = "&".join(f"{quote(a, safe='-_.~')}={quote(b, safe='-_.~')}" for a, b in sorted(pairs))
    creq = "\n".join(["PUT", raw_path, cq, "host:storage.googleapis.com\nx-goog-storage-class:NEARLINE\n", "host;x-goog-storage-class", "UNSIGNED-PAYLOAD"])
    sts = "\n".join(["GOOG4-RSA-SHA256", "20261106T210000Z", "20261106/auto/storage/goog4_request", hashlib.sha256(creq.encode()).hexdigest()])
    k.public_key().verify(bytes.fromhex(q["X-Goog-Signature"]), sts.encode(), padding.PKCS1v15(), hashes.SHA256())   # raises if wrong
    with pytest.raises(ValueError):
        S.gcs_presign("GET", bucket="b", key="k", client_email="e", private_key_pem=pem, expires=604801)


# ── Azure ───────────────────────────────────────────────────────────────────
KEY = base64.b64encode(b"azure-storage-account-key-0123456789-abcdef").decode()


def test_azure_sas_string_to_sign_and_signature():
    when = datetime(2026, 11, 6, 10, 0, 0, tzinfo=timezone.utc)
    qs, sts = S.azure_sas(account="glxbackup", account_key_b64=KEY, container="backups", blob="db/2026/x y.dump", permissions="wc",
                          expires=3600, when=when, debug=True)
    lines = sts.split("\n")
    assert len(lines) == 16
    assert lines == ["cw", "2026-11-06T09:55:00Z", "2026-11-06T11:00:00Z", "/blob/glxbackup/backups/db/2026/x y.dump", "", "", "https",
                     "2022-11-02", "b", "", "", "", "", "", "", ""]
    want = base64.b64encode(hmac.new(base64.b64decode(KEY), sts.encode(), hashlib.sha256).digest()).decode()
    q = dict(x.split("=", 1) for x in qs.split("&"))
    assert unquote(q["sig"]) == want and q["sr"] == "b" and q["sp"] == "cw" and q["spr"] == "https" and q["sv"] == "2022-11-02"
    # container SAS for list / delete
    qs2, sts2 = S.azure_sas(account="glxbackup", account_key_b64=KEY, container="backups", blob=None, permissions="ld", expires=60,
                            when=when, debug=True)
    assert sts2.split("\n")[3] == "/blob/glxbackup/backups" and "sr=c" in qs2 and "sp=dl" in qs2
    assert S.azure_permissions("lwcdra") == "racwdl"
    with pytest.raises(ValueError):
        S.azure_permissions("rr")
    with pytest.raises(ValueError):
        S.azure_sas(account="a", account_key_b64="not base64!!", container="c", blob="b", permissions="r", expires=60)


def test_azure_block_ids_have_one_length():
    ids = {len(S.azure_block_id(n)) for n in (1, 9, 10, 999, 50000)}
    assert ids == {len(S.azure_block_id(1))}
    assert base64.b64decode(S.azure_block_id(42)) == b"glx-000042"


@pytest.mark.skipif(not XLIBS, reason="set BACKUP_XCHECK_LIBS to a folder with azure-storage-blob to cross-check")
def test_azure_sas_equals_the_sdk():
    sys.path.insert(0, XLIBS)
    from azure.storage.blob import generate_blob_sas
    when = datetime(2026, 11, 6, 10, 0, 0, tzinfo=timezone.utc)
    got = []
    token = generate_blob_sas("glxbackup", "backups", "db/x.dump", account_key=KEY, permission="cw", start=when,
                              expiry=datetime(2026, 11, 6, 11, 0, 0, tzinfo=timezone.utc), protocol="https", sts_hook=got.append)
    q = {k: unquote(v) for k, v in (x.split("=", 1) for x in token.split("&"))}
    ours = S.azure_string_to_sign(account="glxbackup", container="backups", blob="db/x.dump", permissions="cw", start=q["st"],
                                  expiry=q["se"], resource="b", version=q["sv"])
    assert ours == got[0]
    assert base64.b64encode(hmac.new(base64.b64decode(KEY), ours.encode(), hashlib.sha256).digest()).decode() == q["sig"]


# ── OCI PAR ─────────────────────────────────────────────────────────────────
def test_oci_par_body_and_url():
    b = S.oci_par_body("guardlynx-backup-objectwrite-1", "db/2026/x.dump", "ObjectWrite", datetime(2026, 11, 6, 12, 0, tzinfo=timezone.utc))
    assert b == {"name": "guardlynx-backup-objectwrite-1", "objectName": "db/2026/x.dump", "accessType": "ObjectWrite",
                 "timeExpires": "2026-11-06T12:00:00.000Z"}
    with pytest.raises(ValueError):
        S.oci_par_body("n", "x", "AnyObjectWrite", datetime.now(timezone.utc))   # backups never create bucket-wide PARs
    with pytest.raises(ValueError):
        S.oci_par_body("n", "", "ObjectRead", datetime.now(timezone.utc))
    assert S.oci_par_url("ap-mumbai-1", "/p/TOKEN/n/ns/b/bk/o/db/x.dump") == "https://objectstorage.ap-mumbai-1.oraclecloud.com/p/TOKEN/n/ns/b/bk/o/db/x.dump"
    assert S.oci_par_url("ap-mumbai-1", "/p/TOKEN/n/ns/b/bk/o/", "db/x y.dump").endswith("/o/db/x%20y.dump")
    assert S.oci_object_path("ns", "bk", "a/b c.dump") == "/n/ns/b/bk/o/a%2Fb%20c.dump"


# ── part planning ───────────────────────────────────────────────────────────
def test_plan_parts():
    MiB, GiB = ST.MiB, ST.GiB
    assert ST.plan_parts(10, 64 * MiB, "s3") == ("single", 10, [(1, 0, 10)])
    assert ST.plan_parts(0, 64 * MiB, "s3") == ("single", 0, [(1, 0, 0)])
    mode, ps, parts = ST.plan_parts(130 * MiB, 64 * MiB, "s3")
    assert mode == "multipart" and ps == 64 * MiB and [p[2] for p in parts] == [64 * MiB, 64 * MiB, 2 * MiB]
    assert sum(p[2] for p in parts) == 130 * MiB and parts[1][1] == 64 * MiB
    # 1 TiB in 64 MiB parts would need 16384 parts: the part size grows to stay within 10000
    mode, ps, parts = ST.plan_parts(1024 * GiB, 64 * MiB, "s3")
    assert len(parts) <= 10000 and ps % MiB == 0 and ps > 64 * MiB
    # OCI parts are at least 10 MiB, S3 at least 5 MiB
    assert ST.plan_parts(30 * MiB, 5 * MiB, "oci")[1] == 10 * MiB
    assert ST.plan_parts(30 * MiB, 1 * MiB, "s3")[1] == 5 * MiB
    # beyond the single PUT limit even when the part size is huge
    assert ST.plan_parts(6 * GiB, 8 * GiB, "s3")[0] == "multipart"
    with pytest.raises(ValueError):
        ST.plan_parts(10000 * 5 * GiB + 1, 64 * MiB, "s3")


def test_iam_policies_are_scoped_to_the_bucket_and_prefix():
    from backup import iam
    p = json.loads(iam.policy("s3", "bk", "guardlynx/prod", "aws:kms", "arn:aws:kms:eu-west-1:1:key/k")["text"])
    res = {r for s in p["Statement"] for r in ([s["Resource"]] if isinstance(s["Resource"], str) else s["Resource"])}
    assert res == {"arn:aws:s3:::bk", "arn:aws:s3:::bk/guardlynx/prod/*", "arn:aws:kms:eu-west-1:1:key/k"}
    assert p["Statement"][0]["Condition"]["StringLike"]["s3:prefix"] == ["guardlynx/prod/*", "guardlynx/prod/"]
    assert "target.bucket.name = 'bk'" in iam.policy("oci", "bk")["text"] and "PAR_MANAGE" in iam.policy("oci", "bk")["text"]
    assert "gs://bk" in iam.policy("gcs", "bk", account="a@b")["text"]
