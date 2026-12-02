"""v9.3 backups: bucket operations per provider and the server-side uploader (no database).

    cd src && python -m pytest tests/test_backup_stores.py -q

S3 / S3-compatible run against tests/fake_s3.py over real HTTP (it verifies every presigned request):
Test (write / read / delete), multipart create -> signed parts -> complete, a part that fails once with
500 is retried, a corrupted part is refused by Content-MD5, a wrong secret gives the permission hint,
list / delete. Azure, GCS and OCI requests are checked with httpx.MockTransport fakes of the documented
protocols (Put Block ids, Put Block List XML, PAR creation body, opc-multipart, commit, PAR delete).
"""
import asyncio
import base64
import json
import os
import re
import sys
import tempfile
from urllib.parse import unquote, urlsplit

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backup import signing as S  # noqa: E402
from backup import stores as ST  # noqa: E402
from backup import uploader as UP  # noqa: E402
from tests.fake_s3 import FakeS3  # noqa: E402


@pytest.fixture()
def fake():
    f = FakeS3("backups", "AKIAFAKEFAKEFAKE0000", "fakesecret")
    url = f.start(0)
    yield f, url
    f.stop()


def _s3(url, secret="fakesecret"):
    return ST.make_store({"provider": "s3compat", "bucket": "backups", "prefix": "glx/test", "region": "us-east-1", "endpoint": url,
                          "path_style": True}, {"access_key_id": "AKIAFAKEFAKEFAKE0000", "secret_access_key": secret})


def test_s3_test_write_read_delete(fake):
    f, url = fake

    async def go():
        async with _s3(url) as s:
            steps = await s.test()
        assert [x["step"] for x in steps] == ["write", "read", "delete"] and all(x["ok"] for x in steps), steps
        assert f.objects == {} and not f.sig_errors
        async with _s3(url, "wrong") as s:
            steps = await s.test()
        assert steps[0]["ok"] is False and "SignatureDoesNotMatch" in steps[0]["detail"] and "clock" in steps[0]["detail"]
    asyncio.run(go())


def test_s3_multipart_with_retry_and_md5(fake):
    f, url = fake
    data = os.urandom(12 * ST.MiB + 123)
    with tempfile.NamedTemporaryFile(delete=False) as fh:
        fh.write(data)
    try:
        async def go():
            async with _s3(url) as s:
                key = s.full_key("db", "big.dump")
                mode, ps, ranges = ST.plan_parts(len(data), 5 * ST.MiB, "s3compat")
                assert mode == "multipart" and len(ranges) == 3
                mp = await s.start_multipart(key, 600)
                signed = await s.presign_parts(mp, key, [n for n, _, _ in ranges], 600)
                parts = [{**x, "offset": ranges[i][1], "length": ranges[i][2]} for i, x in enumerate(signed)]
                f.fail[("PUT", 2)] = [500]                          # part 2 fails once
                slept = []

                async def nosleep(t):
                    slept.append(t)
                res = await UP.upload_parts(fh.name, parts, md5=s.md5, threads=3, sleep=nosleep)
                assert all(r["ok"] for r in res.values()) and res[2]["attempts"] == 2 and slept == [2], res
                await s.complete_multipart(mp, key, {n: r["etag"] for n, r in res.items()})
                assert f.objects[key] == data
                h = await s.head(key)
                assert h["size"] == len(data)
                assert [o["key"] for o in await s.list("glx/test/db/")] == [key]
                await s.delete(key)
                assert key not in f.objects
                # a wrong etag list is refused although S3 answers 200 (error in the body)
                mp2 = await s.start_multipart(key, 600)
                with pytest.raises(ST.StoreError) as e:
                    await s.complete_multipart(mp2, key, {1: '"nope"'})
                assert "InvalidPart" in str(e.value)
                await s.abort_multipart(mp2, key)
                # Content-MD5: a part whose bytes differ from the digest is refused by the store itself
                one = (await s.presign_put(s.full_key("x.bin"), 600))
                r = httpx.put(one["url"], content=b"abc", headers={"content-md5": base64.b64encode(b"0" * 16).decode()})
                assert r.status_code == 400 and "BadDigest" in r.text
            assert not f.sig_errors
        asyncio.run(go())
    finally:
        os.remove(fh.name)


def test_uploader_does_not_retry_a_refused_url(fake):
    f, url = fake
    with tempfile.NamedTemporaryFile(delete=False) as fh:
        fh.write(b"x" * 1000)

    async def go():
        async with _s3(url) as s:
            pu = await s.presign_put(s.full_key("y.bin"), 600)
            f.fail[("PUT", 0)] = [403]
            res = await UP.upload_parts(fh.name, [{"n": 1, "offset": 0, "length": 1000, **pu}], md5=True, sleep=lambda t: asyncio.sleep(0))
            assert res[1]["ok"] is False and res[1]["status"] == 403 and res[1]["attempts"] == 1
    try:
        asyncio.run(go())
    finally:
        os.remove(fh.name)


# ── Azure (MockTransport) ───────────────────────────────────────────────────
def test_azure_blocks_and_block_list():
    seen = []

    def handler(req: httpx.Request):
        seen.append(req)
        q = dict(x.split("=", 1) for x in req.url.query.decode().split("&"))
        assert q["sv"] == "2022-11-02" and "sig" in q and q["spr"] == "https"
        if q.get("comp") == "blocklist":
            ids = re.findall(r"<Latest>([^<]+)</Latest>", req.content.decode())
            assert ids == [S.azure_block_id(n) for n in (1, 2, 3)]
            assert req.headers["x-ms-version"] == "2022-11-02" and req.headers["x-ms-access-tier"] == "Cool"
            return httpx.Response(201)
        return httpx.Response(201)

    async def go():
        s = ST.make_store({"provider": "azure", "bucket": "backups", "prefix": "glx", "account_name": "glxacct", "storage_class": "Cool"},
                          {"account_key": base64.b64encode(b"k" * 64).decode()}, transport=httpx.MockTransport(handler))
        async with s:
            key = s.full_key("db.dump")
            pu = await s.presign_put(key, 600)
            assert pu["headers"]["x-ms-blob-type"] == "BlockBlob" and "sp=cw" in pu["url"] and "sr=b" in pu["url"]
            assert pu["url"].startswith("https://glxacct.blob.core.windows.net/backups/glx/db.dump?")
            parts = await s.presign_parts(await s.start_multipart(key, 600), key, [1, 2, 3], 600)
            assert all("comp=block&blockid=" in p["url"] and "sp=w" in p["url"] for p in parts)
            ids = {unquote(re.search(r"blockid=([^&]+)", p["url"]).group(1)) for p in parts}
            assert len({len(i) for i in ids}) == 1
            await s.complete_multipart({}, key, {1: "", 2: "", 3: ""})
            assert (await s.presign_get(key, 900)).count("sp=r") == 1
    asyncio.run(go())


# ── GCS (MockTransport) ─────────────────────────────────────────────────────
def test_gcs_multipart_protocol():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.path, req.url.query.decode()))
        assert "X-Goog-Signature=" in req.url.query.decode() and req.url.host == "storage.googleapis.com"
        if req.method == "POST" and "uploads=" in req.url.query.decode():
            assert req.headers.get("x-goog-storage-class") == "NEARLINE"
            return httpx.Response(200, text="<InitiateMultipartUploadResult><UploadId>U1</UploadId></InitiateMultipartUploadResult>")
        if req.method == "POST":
            body = req.content.decode()
            assert "<PartNumber>1</PartNumber><ETag>&quot;e1&quot;</ETag>" in body
            return httpx.Response(200, text="<CompleteMultipartUploadResult/>")
        return httpx.Response(200)

    async def go():
        s = ST.make_store({"provider": "gcs", "bucket": "glx-bk", "prefix": "p", "storage_class": "NEARLINE"},
                          {"service_account": {"client_email": "bk@x.iam.gserviceaccount.com", "private_key": pem}},
                          transport=httpx.MockTransport(handler))
        async with s:
            assert s.md5 is False
            mp = await s.start_multipart("p/a.dump", 600)
            assert mp == {"upload_id": "U1"}
            parts = await s.presign_parts(mp, "p/a.dump", [1, 2], 600)
            assert "partNumber=1" in parts[0]["url"] and "uploadId=U1" in parts[0]["url"]
            await s.complete_multipart(mp, "p/a.dump", {1: '"e1"', 2: '"e2"'})
        assert calls[0][0] == "POST" and calls[0][1] == "/glx-bk/p/a.dump"
    asyncio.run(go())


# ── OCI (MockTransport) ─────────────────────────────────────────────────────
def _oci_creds():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cloud import oci as O
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"tenancy": "ocid1.tenancy.oc1..aaaa", "user": "ocid1.user.oc1..bbbb", "fingerprint": O.fingerprint(k), "private_key": pem,
            "region": "ap-mumbai-1"}


def test_oci_par_upload_multipart_and_cleanup():
    log = []
    host = "https://objectstorage.ap-mumbai-1.oraclecloud.com"

    def handler(req: httpx.Request):
        path = req.url.raw_path.decode()
        log.append((req.method, path, dict(req.headers)))
        if path == "/n/":
            assert req.headers["authorization"].startswith('Signature version="1"')
            return httpx.Response(200, json="glxns")
        if req.method == "POST" and path == "/n/glxns/b/backups/p/":
            body = json.loads(req.content)
            assert set(body) == {"name", "objectName", "accessType", "timeExpires"} and body["accessType"] == "ObjectWrite"
            assert body["objectName"] == "glx/a.dump" and "x-content-sha256" in req.headers
            return httpx.Response(200, json={"id": "par-1:glx/a.dump", "accessUri": "/p/TOK/n/glxns/b/backups/o/glx/a.dump"})
        if req.method == "PUT" and path == "/p/TOK/n/glxns/b/backups/o/glx/a.dump":
            assert req.headers["opc-multipart"] == "true" and req.headers["storage-tier"] == "InfrequentAccess"
            return httpx.Response(200, json={"uploadId": "UP", "accessUri": "/p/TOK/n/glxns/b/backups/u/glx/a.dump/id/UP/"})
        if req.method == "POST" and path == "/p/TOK/n/glxns/b/backups/u/glx/a.dump/id/UP/":
            return httpx.Response(200)
        if req.method == "DELETE" and path.startswith("/n/glxns/b/backups/p/"):
            assert unquote(path.rsplit("/", 1)[1]) == "par-1:glx/a.dump"
            return httpx.Response(204)
        return httpx.Response(404, json={"code": "NotFound", "message": path})

    async def go():
        s = ST.make_store({"provider": "oci", "bucket": "backups", "prefix": "glx", "region": "ap-mumbai-1", "storage_class": "InfrequentAccess"},
                          _oci_creds(), transport=httpx.MockTransport(handler))
        async with s:
            mp = await s.start_multipart("glx/a.dump", 3600)
            assert mp["mp_uri"] == host + "/p/TOK/n/glxns/b/backups/u/glx/a.dump/id/UP/"
            parts = await s.presign_parts(mp, "glx/a.dump", [1, 2], 3600)
            assert [p["url"] for p in parts] == [mp["mp_uri"] + "1", mp["mp_uri"] + "2"]
            await s.complete_multipart(mp, "glx/a.dump", {1: "a", 2: "b"})
            await s.finish(mp)
        assert [m for m, *_ in log] == ["GET", "POST", "PUT", "POST", "DELETE"]
    asyncio.run(go())


def test_oci_errors_name_the_permission():
    def handler(req: httpx.Request):
        if req.url.raw_path.decode() == "/n/":
            return httpx.Response(200, json="ns")
        return httpx.Response(404, json={"code": "BucketNotFound", "message": "Either the bucket named 'x' does not exist in the namespace"},
                              headers={"opc-request-id": "r1"})

    async def go():
        s = ST.make_store({"provider": "oci", "bucket": "x", "region": "ap-mumbai-1"}, _oci_creds(), transport=httpx.MockTransport(handler))
        async with s:
            steps = await s.test()
        assert steps[0]["ok"] is False and "BucketNotFound" in steps[0]["detail"] and "does not exist" in steps[0]["detail"]
    asyncio.run(go())


def test_self_backup_skips_unreadable_config_files(tmp_path, monkeypatch):
    """In Docker the API runs as uid 10001: a host file it cannot read is skipped with the fix, not a failed backup."""
    import tarfile
    from backup import selfbackup as SB
    cfg = tmp_path / "cfg"
    (cfg / "certs").mkdir(parents=True)
    (cfg / ".env").write_text("CRED_ENC_KEY=x\n")
    (cfg / "certs" / "server.crt").write_text("crt")
    (cfg / "certs" / "server.key").write_text("key")
    monkeypatch.setenv("BACKUP_STAGING_DIR", str(tmp_path / "st"))
    real = SB._sha

    def sha(p):
        if p.endswith("server.key"):
            raise PermissionError(13, "Permission denied")
        return real(p)
    monkeypatch.setattr(SB, "_sha", sha)
    logs = []
    art = asyncio.run(SB.build("glx-t", ["env", "certs", "compose"], lambda n, d: logs.append((n, d)), config_dir=str(cfg)))
    names = tarfile.open(art["path"]).getnames()
    assert {"config/.env", "config/certs/server.crt", "MANIFEST.txt"} <= set(names) and "config/certs/server.key" not in names
    text = " ".join(d for _, d in logs)
    assert "config/certs/server.key: cannot be read" in text and "uid 10001" in text and "compose: none of docker-compose.yml" in text
    SB.cleanup("glx-t")
