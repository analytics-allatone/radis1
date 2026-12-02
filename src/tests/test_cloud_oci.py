"""OCI client without the SDK (v9.0): request signing against Oracle's published test
vectors, key loading / fingerprint, request bodies field by field, error mapping and retries.

    cd src && python -m pytest tests/test_cloud_oci.py -q

Test vectors: the RSA test key, the GET / POST requests, their signing strings and the POST
x-content-sha256 are those on https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm
("Test Values"). The expected signatures are the values Oracle published with that key, which
the docs page now shows as "<your_signature>"; they are reproduced from Oracle's own SDK test
suite (github.com/oracle/oci-go-sdk, common/http_signer_test.go: expectedSignature /
expectedSignature2), byte for byte.
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloud import oci  # noqa: E402

DOC_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQDCFENGw33yGihy92pDjZQhl0C36rPJj+CvfSC8+q28hxA161QF
NUd13wuCTUcq0Qd2qsBe/2hFyc2DCJJg0h1L78+6Z4UMR7EOcpfdUE9Hf3m/hs+F
UR45uBJeDK1HSFHD8bHKD6kv8FPGfJTotc+2xjJwoYi+1hqp1fIekaxsyQIDAQAB
AoGBAJR8ZkCUvx5kzv+utdl7T5MnordT1TvoXXJGXK7ZZ+UuvMNUCdN2QPc4sBiA
QWvLw1cSKt5DsKZ8UETpYPy8pPYnnDEz2dDYiaew9+xEpubyeW2oH4Zx71wqBtOK
kqwrXa/pzdpiucRRjk6vE6YY7EBBs/g7uanVpGibOVAEsqH1AkEA7DkjVH28WDUg
f1nqvfn2Kj6CT7nIcE3jGJsZZ7zlZmBmHFDONMLUrXR/Zm3pR5m0tCmBqa5RK95u
412jt1dPIwJBANJT3v8pnkth48bQo/fKel6uEYyboRtA5/uHuHkZ6FQF7OUkGogc
mSJluOdc5t6hI1VsLn0QZEjQZMEOWr+wKSMCQQCC4kXJEsHAve77oP6HtG/IiEn7
kpyUXRNvFsDE0czpJJBvL/aRFUJxuRK91jhjC68sA7NsKMGg5OXb5I5Jj36xAkEA
gIT7aFOYBFwGgQAQkWNKLvySgKbAZRTeLBacpHMuQdl1DfdntvAyqpAZ0lY0RKmW
G6aFKaqQfOXKCyWoUiVknQJAXrlgySFci/2ueKlIE1QqIiLSZ8V8OlpFLRnb1pzI
7U1yQXnTAEFYM560yJlzUpOb1V4cScGd365tiSMvxLOvTA==
-----END RSA PRIVATE KEY-----"""
TENANCY = "ocid1.tenancy.oc1..aaaaaaaaba3pv6wkcr4jqae5f15p2b2m2yt2j6rx32uzr4h25vqstifsfdsq"
USER = "ocid1.user.oc1..aaaaaaaat5nvwcna5j6aqzjcaty5eqbb6qt2jvpkanghtgdaqedqw3rynjq"
FPR = "20:3b:97:13:55:1c:5b:0d:d3:37:d8:50:4e:c5:3a:34"
DATE = "Thu, 05 Jan 2014 21:31:40 GMT"
GET_URL = ("https://iaas.us-phoenix-1.oraclecloud.com/20160918/instances"
           "?availabilityDomain=Pjwf%3A%20PHX-AD-1&compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa"
           "&displayName=TeamXInstances&volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q")
GET_SIGNING_STRING = (
    "date: Thu, 05 Jan 2014 21:31:40 GMT\n"
    "(request-target): get /20160918/instances?availabilityDomain=Pjwf%3A%20PHX-AD-1&compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa&displayName=TeamXInstances&volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q\n"
    "host: iaas.us-phoenix-1.oraclecloud.com")
GET_SIGNATURE = ("GBas7grhyrhSKHP6AVIj/h5/Vp8bd/peM79H9Wv8kjoaCivujVXlpbKLjMPeDUhxkFIWtTtLBj3sUzaFj34XE6YZAHc9r2DmE4pMwOAy/"
                 "kiITcZxa1oHPOeRheC0jP2dqbTll8fmTZVwKZOKHYPtrLJIJQHJjNvxFWeHQjMaR7M=")
POST_URL = "https://iaas.us-phoenix-1.oraclecloud.com/20160918/volumeAttachments"
POST_BODY = """{
    "compartmentId": "ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa",
    "instanceId": "ocid1.instance.oc1.phx.abuw4ljrlsfiqw6vzzxb43vyypt4pkodawglp3wqxjqofakrwvou52gb6s5a",
    "volumeId": "ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q"
}"""
POST_SIGNING_STRING = ("date: Thu, 05 Jan 2014 21:31:40 GMT\n(request-target): post /20160918/volumeAttachments\n"
                       "host: iaas.us-phoenix-1.oraclecloud.com\ncontent-length: 316\ncontent-type: application/json\n"
                       "x-content-sha256: V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0=")
POST_SIGNATURE = ("Mje8vIDPlwIHmD/cTDwRxE7HaAvBg16JnVcsuqaNRim23fFPgQfLoOOxae6WqKb1uPjYEl0qIdazWaBy/Ml8DRhqlocMwoSXv0fbukP8J5N80L"
                  "CmzT/FFBvIvTB91XuXI3hYfP9Zt1l7S6ieVadHUfqBedWH0itrtPJBgKmrWso=")


def doc_creds():
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(DOC_KEY.encode(), None)    # the doc key is 1024-bit: load directly
    return oci.Credentials(TENANCY, USER, FPR, key, "us-phoenix-1")


def test_signing_get_matches_oracle_vector():
    req = httpx.Request("GET", GET_URL)
    oci.sign_request(req, doc_creds(), DATE)
    hdr = {"date": DATE, "host": "iaas.us-phoenix-1.oraclecloud.com"}
    assert oci.signing_string("GET", req.url.raw_path.decode(), hdr, ["date", "(request-target)", "host"]) == GET_SIGNING_STRING
    assert req.headers["authorization"] == (
        f'Signature version="1",headers="date (request-target) host",keyId="{TENANCY}/{USER}/{FPR}",'
        f'algorithm="rsa-sha256",signature="{GET_SIGNATURE}"')
    assert "x-content-sha256" not in req.headers and "content-length" not in req.headers


def test_signing_post_matches_oracle_vector():
    req = httpx.Request("POST", POST_URL, content=POST_BODY.encode(), headers={"content-type": "application/json"})
    oci.sign_request(req, doc_creds(), DATE)
    assert req.headers["content-length"] == "316"
    assert req.headers["x-content-sha256"] == "V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0="
    hdr = {k: req.headers[k] for k in ("date", "host", "content-length", "content-type", "x-content-sha256")}
    assert oci.signing_string("POST", "/20160918/volumeAttachments", hdr,
                              ["date", "(request-target)", "host", "content-length", "content-type", "x-content-sha256"]) == POST_SIGNING_STRING
    assert req.headers["authorization"] == (
        f'Signature version="1",headers="date (request-target) host content-length content-type x-content-sha256",'
        f'keyId="{TENANCY}/{USER}/{FPR}",algorithm="rsa-sha256",signature="{POST_SIGNATURE}"')


def test_empty_body_post_and_delete_headers():
    req = httpx.Request("POST", "https://iaas.ap-mumbai-1.oraclecloud.com/20160918/x", content=b"")
    oci.sign_request(req, doc_creds(), DATE)
    assert req.headers["content-length"] == "0"
    assert req.headers["x-content-sha256"] == "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="       # sha256("")
    req = httpx.Request("DELETE", "https://iaas.ap-mumbai-1.oraclecloud.com/20160918/instances/ocid1.instance.oc1..x?preserveBootVolume=false")
    oci.sign_request(req, doc_creds(), DATE)
    assert 'headers="date (request-target) host"' in req.headers["authorization"]


def _rsa_pem(bits=2048, password=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    return k, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


def test_key_loading_and_fingerprint(tmp_path):
    k, pem = _rsa_pem()
    assert oci.fingerprint(oci.load_private_key(pem)) == oci.fingerprint(k)
    fp = oci.fingerprint(k)
    assert oci.FPR_RE.match(fp)
    if shutil.which("openssl"):                                     # the command Oracle documents for the fingerprint
        p = tmp_path / "k.pem"
        p.write_text(pem)
        der = subprocess.run(["openssl", "rsa", "-pubout", "-outform", "DER", "-in", str(p)], capture_output=True, check=True).stdout
        out = subprocess.run(["openssl", "md5", "-c"], input=der, capture_output=True, check=True).stdout.decode()
        assert out.strip().split()[-1] == fp
    _, enc = _rsa_pem(password="s3cret-pass")
    with pytest.raises(oci.KeyError_, match="encrypted — enter its passphrase"):
        oci.load_private_key(enc)
    with pytest.raises(oci.KeyError_, match="passphrase is wrong"):
        oci.load_private_key(enc, "nope")
    assert oci.load_private_key(enc, "s3cret-pass")
    with pytest.raises(oci.KeyError_, match="not encrypted"):
        oci.load_private_key(pem, "x")
    with pytest.raises(oci.KeyError_, match="2048"):
        oci.load_private_key(DOC_KEY)
    with pytest.raises(oci.KeyError_, match="public key"):
        oci.load_private_key("-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----")
    with pytest.raises(oci.KeyError_, match="not a PEM"):
        oci.load_private_key("hello")
    with pytest.raises(oci.KeyError_) as e:
        oci.load_private_key(pem.replace("A", "B", 40))
    assert "MII" not in str(e.value)                                # never echoes key material


def test_launch_instance_body_fields():
    b = oci.launch_instance_body(compartment_id="ocid1.compartment.oc1..c", availability_domain="Uocm:AP-MUMBAI-1-AD-1",
                                 subnet_id="ocid1.subnet.oc1.ap-mumbai-1.s", shape="VM.Standard.E4.Flex",
                                 image_id="ocid1.image.oc1.ap-mumbai-1.i", display_name="edge-03", ocpus=2, memory_gb=16,
                                 boot_volume_gb=50, assign_public_ip=False, ssh_public_keys=["ssh-ed25519 AAA a@b", "ssh-rsa BBB"],
                                 user_data="#!/bin/bash\necho hi\n", tags={"guardlynx-group": "edge"})
    assert b == {
        "compartmentId": "ocid1.compartment.oc1..c", "availabilityDomain": "Uocm:AP-MUMBAI-1-AD-1", "displayName": "edge-03",
        "shape": "VM.Standard.E4.Flex",
        "sourceDetails": {"sourceType": "image", "imageId": "ocid1.image.oc1.ap-mumbai-1.i", "bootVolumeSizeInGBs": 50},
        "createVnicDetails": {"subnetId": "ocid1.subnet.oc1.ap-mumbai-1.s", "assignPublicIp": False, "displayName": "edge-03-vnic"},
        "metadata": {"ssh_authorized_keys": "ssh-ed25519 AAA a@b\nssh-rsa BBB", "user_data": "IyEvYmluL2Jhc2gKZWNobyBoaQo="},
        "freeformTags": {"guardlynx-group": "edge"}, "shapeConfig": {"ocpus": 2.0, "memoryInGBs": 16.0}}
    fixed = oci.launch_instance_body(compartment_id="c", availability_domain="a", subnet_id="s", shape="VM.Standard2.1",
                                     image_id="i", display_name="n", ocpus=2, memory_gb=16)
    assert "shapeConfig" not in fixed and "bootVolumeSizeInGBs" not in fixed["sourceDetails"]


def test_nlb_body_fields():
    b = oci.nlb_body(compartment_id="c", display_name="guardlynx-edge", subnet_id="s", backend_ips=["10.0.1.5", "10.0.1.6"],
                     tags={"guardlynx-group": "edge"})
    assert set(b) == {"compartmentId", "displayName", "subnetId", "isPrivate", "isPreserveSourceDestination", "listeners",
                      "backendSets", "freeformTags"}
    assert b["isPrivate"] is False and b["isPreserveSourceDestination"] is False
    assert b["listeners"] == {"http": {"name": "http", "defaultBackendSetName": "http", "port": 80, "protocol": "TCP"},
                              "https": {"name": "https", "defaultBackendSetName": "https", "port": 443, "protocol": "TCP"}}
    assert b["backendSets"]["https"] == {
        "policy": "FIVE_TUPLE", "isPreserveSource": True,
        "backends": [{"ipAddress": "10.0.1.5", "port": 443, "weight": 1}, {"ipAddress": "10.0.1.6", "port": 443, "weight": 1}],
        "healthChecker": {"protocol": "TCP", "port": 443, "intervalInMillis": 10000, "timeoutInMillis": 3000, "retries": 3}}
    assert oci.backend_body("10.0.1.7", 80) == {"ipAddress": "10.0.1.7", "port": 80, "weight": 1}
    assert oci.nlb_public_ip({"ipAddresses": [{"ipAddress": "10.0.0.3", "isPublic": False},
                                              {"ipAddress": "158.101.1.2", "isPublic": True}]}) == "158.101.1.2"


def test_security_rule_evaluation():
    rules = [{"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}}},
             {"protocol": "6", "source": "0.0.0.0/0", "tcpOptions": {"destinationPortRange": {"min": 80, "max": 80}}}]
    assert oci.ingress_allows(rules, 80) and not oci.ingress_allows(rules, 443)
    assert oci.ingress_allows([{"protocol": "all", "source": "0.0.0.0/0"}], 443)
    assert not oci.ingress_allows([{"protocol": "6", "source": "10.0.0.0/16"}], 443)      # not from the internet
    assert not oci.ingress_allows([{"protocol": "17", "source": "0.0.0.0/0"}], 443)       # UDP
    assert oci.egress_allows([{"protocol": "all", "destination": "0.0.0.0/0"}], "129.1.2.3", 8000)
    assert not oci.egress_allows([{"protocol": "6", "destination": "0.0.0.0/0",
                                   "tcpOptions": {"destinationPortRange": {"min": 443, "max": 443}}}], "129.1.2.3", 8000)
    assert oci.default_route([{"destination": "0.0.0.0/0", "networkEntityId": "ocid1.natgateway.oc1..n"}]).startswith("ocid1.natgateway")


def test_query_string_is_rfc3986():
    assert oci.qs({"availabilityDomain": "Pjwf: PHX-AD-1", "x": None, "flag": True}) == "?availabilityDomain=Pjwf%3A%20PHX-AD-1&flag=true"


def test_errors_and_retries():
    calls = {"n": 0}
    slept = []

    def handler(req: httpx.Request):
        calls["n"] += 1
        assert req.headers["authorization"].startswith('Signature version="1"')
        if req.url.path.endswith("/users/u1"):
            if calls["n"] == 1:
                return httpx.Response(429, json={"code": "TooManyRequests", "message": "slow down"}, headers={"retry-after": "2"})
            return httpx.Response(200, json={"id": "u1", "name": "glx"})
        if req.url.path.endswith("/instances"):
            return httpx.Response(400, json={"code": "LimitExceeded", "message": "Out of host capacity."},
                                  headers={"opc-request-id": "RID-1"})
        return httpx.Response(404, json={"code": "NotAuthorizedOrNotFound", "message": "Authorization failed or requested resource not found."})

    async def nosleep(s):
        slept.append(s)

    async def go():
        k, _ = _rsa_pem()
        async with oci.OciClient(oci.Credentials("t", "u", "f", k, "ap-mumbai-1"), transport=httpx.MockTransport(handler),
                                 sleep=nosleep) as c:
            assert (await c.get_user("u1"))["name"] == "glx"
            with pytest.raises(oci.OciError) as e:
                await c.launch_instance({"x": 1}, "tok")
            assert e.value.quota and e.value.status == 400 and "Out of host capacity." in str(e.value)
            assert "RID-1" in str(e.value) and "service limit" in str(e.value)
            with pytest.raises(oci.OciError) as e:
                await c.get_subnet("nope")
            assert e.value.code == "NotAuthorizedOrNotFound" and "IAM policy" in str(e.value)
    asyncio.run(go())
    assert slept == [2.0]


def test_endpoints():
    k, _ = _rsa_pem()
    c = oci.OciClient(oci.Credentials("t", "u", "f", k, "ap-mumbai-1"))
    assert c.url("core", "/instances") == "https://iaas.ap-mumbai-1.oraclecloud.com/20160918/instances"
    assert c.url("identity", "/users/x") == "https://identity.ap-mumbai-1.oci.oraclecloud.com/20160918/users/x"
    assert c.url("nlb", "/networkLoadBalancers") == "https://network-load-balancer-api.ap-mumbai-1.oci.oraclecloud.com/20200501/networkLoadBalancers"
    asyncio.run(c.aclose())


def test_ssh_key_parse():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    from cloud import sshkeys
    k = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    p = sshkeys.parse(k + " admin@bank")
    assert p["key_type"] == "ssh-ed25519" and p["fingerprint"].startswith("SHA256:") and p["comment"] == "admin@bank"
    if shutil.which("ssh-keygen"):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
            fh.write(k + " admin@bank\n")
        out = subprocess.run(["ssh-keygen", "-lf", fh.name], capture_output=True, text=True).stdout
        os.unlink(fh.name)
        assert p["fingerprint"] in out
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    with pytest.raises(sshkeys.SshKeyError, match="2048"):
        sshkeys.parse(small)
    with pytest.raises(sshkeys.SshKeyError, match="PRIVATE"):
        sshkeys.parse("-----BEGIN OPENSSH PRIVATE KEY-----")
    with pytest.raises(sshkeys.SshKeyError, match="unsupported key type"):
        sshkeys.parse("ssh-dss AAAAB3")
    with pytest.raises(sshkeys.SshKeyError):
        sshkeys.parse("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbroken")
    assert json.dumps(p)
