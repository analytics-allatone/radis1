"""v9.1 cloud launch images: every platform image grouped by OS family + Marketplace
(CentOS Stream / Rocky / AlmaLinux) listings with their subscription state.

    cd src && python -m pytest tests/test_cloud_images.py -q                                   # pure
    set -a && . ../../lists.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_cloud_images.py -q

Pure: grouping / ordering, Marketplace families, the image preflight check and the installer
scripts' apt / dnf branches (mocked package managers, no network). IT: GET /cloud/accounts/{id}/images
through the fake OCI (paged catalogue, forbidden catalogue → note), agreements + subscribe.
"""
import asyncio
import os
import shutil
import subprocess
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cloud import images as IM        # noqa: E402
import fake_oci as F                  # noqa: E402

IT = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def _clean(rows):
    return [{k: v for k, v in i.items() if not k.startswith("_")} for i in rows]


def test_platform_images_group_by_family_newest_first():
    fams = IM.group_platform(_clean(F.IMAGES))
    assert [f["label"] for f in fams] == ["Oracle Linux 9", "Oracle Linux 8", "Ubuntu 24.04", "Ubuntu 22.04",
                                          "Windows Server 2022 Standard", "Oracle Linux 9 (custom images)"]
    ol9 = fams[0]
    assert [i["id"] for i in ol9["images"]] == [F.IMAGE, F.IMAGE + "old"] and ol9["source"] == "platform" and ol9["supported"]
    assert fams[4]["supported"] is False and fams[5]["source"] == "custom" and fams[5]["images"][0]["id"] == F.IMAGE_CUSTOM
    flat = IM.flat(fams)
    assert flat[0]["id"] == F.IMAGE and flat[0]["family"] == "Oracle Linux 9" and flat[-1]["id"] == F.IMAGE_CUSTOM
    assert IM.family_label("Canonical Ubuntu", "24.04") == "Ubuntu 24.04"
    # version ordering is numeric (10 after 9, 24.04 after 22.04)
    rows = [{"id": str(i), "operatingSystem": "X", "operatingSystemVersion": v, "timeCreated": "t"} for i, v in enumerate(["9", "10", "8.4", "8.10"])]
    assert [f["version"] for f in IM.group_platform(rows)] == ["10", "9", "8.10", "8.4"]


def test_marketplace_families_filter_by_shape_and_flag_subscriptions():
    listings = [{"listingId": lid, "displayName": x["name"], "publisherName": x["publisher"], "summary": x["summary"]}
                for lid, x in F.LISTINGS.items() if IM.MARKETPLACE_FAMILIES.search(x["name"]) and not IM.UNSUPPORTED.search(x["name"])]
    assert [x["displayName"] for x in listings] == ["Rocky Linux 9", "AlmaLinux OS 9"]
    versions = {lid: [{"listingResourceVersion": v["version"], "listingResourceId": v["image"], "timePublished": v["published"]}
                      for v in F.LISTINGS[lid]["versions"]] for lid in (F.LISTING_ROCKY, F.LISTING_ALMA)}
    details = {(lid, v["version"]): {"compatibleShapes": v["shapes"]} for lid in versions for v in F.LISTINGS[lid]["versions"]}
    subs = [{"listingId": F.LISTING_ALMA, "listingResourceVersion": "9.4-20240805", "listingResourceId": F.IMAGE_ALMA}]
    fams = IM.group_marketplace(listings, versions, details, subs, shape="VM.Standard.E4.Flex")
    assert [f["label"] for f in fams] == ["AlmaLinux OS 9", "Rocky Linux 9"]
    alma, rocky = fams
    assert alma["images"][0]["subscribed"] and not alma["needs_agreement"]
    assert [i["id"] for i in rocky["images"]] == [F.IMAGE_ROCKY] and not rocky["images"][0]["subscribed"] and rocky["needs_agreement"]
    assert rocky["images"][0]["name"] == "Rocky Linux 9 9.4-2024.09.30" and rocky["images"][0]["listing_id"] == F.LISTING_ROCKY
    # no shape: the old Rocky version (Micro only) shows up too
    assert len(IM.group_marketplace(listings, versions, details, subs)[1]["images"]) == 2


def test_image_preflight_check():
    """The real preflight against the fake OCI: platform image ok, Windows refused, a Marketplace
    image refused until the compartment is subscribed."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cloud import oci, provision as PV
    from types import SimpleNamespace as NS

    async def nosleep(_s):
        return None
    fake = F.FakeOci()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    creds = oci.Credentials(tenancy=F.TENANCY, user=F.USER, fingerprint=oci.fingerprint(key), key=key, region="ap-mumbai-1")
    account = NS(compartment_ocid=F.COMP, user_ocid=F.USER, tenancy_ocid=F.TENANCY)

    async def run(image_id):
        async with oci.OciClient(creds, transport=fake.transport(), sleep=nosleep) as c:
            spec = {"subnet_id": F.SUBNET, "shape": "VM.Standard.E4.Flex", "ocpus": 2, "memory_gb": 16, "availability_domain": F.AD,
                    "image_id": image_id, "assign_public_ip": True}
            checks = await PV.preflight(c, account, spec, "http://140.238.1.1:8000", None, ssh_keys=1)
        return next(x for x in checks if x["check"] == "image")
    ok = asyncio.run(run(F.IMAGE))
    assert ok["level"] == "ok" and "Oracle Linux 9" in ok["message"]
    win = asyncio.run(run(F.IMAGE_WIN))
    assert win["level"] == "error" and "needs Linux" in win["message"]
    rocky = asyncio.run(run(F.IMAGE_ROCKY))
    assert rocky["level"] == "error" and "terms accepted" in rocky["fix"]
    fake.subscriptions.append({"listingId": F.LISTING_ROCKY, "listingResourceVersion": "9.4-2024.09.30", "listingResourceId": F.IMAGE_ROCKY,
                               "displayName": "Rocky Linux 9", "compartmentId": F.COMP})
    rocky = asyncio.run(run(F.IMAGE_ROCKY))
    assert rocky["level"] == "ok" and "terms accepted" in rocky["message"]


# ── installer scripts: dnf AND apt branches with mocked package managers ────
TOOLS = ("bash", "sh", "mktemp", "date", "tee", "sed", "tr", "tail", "head", "grep", "cat", "dirname", "hostname", "id", "mkdir",
         "rm", "sleep", "env", "chmod", "ls", "touch", "printf", "true", "false")


def _path(root, manager, with_curl: bool):
    """PATH with basic tools, a mocked package manager that 'installs' curl / podman stubs, and optionally no curl."""
    fake, tools = root / f"fake-{manager}", root / "tools"
    for d in (fake, tools):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir()
    for t in TOOLS:
        w = shutil.which(t)
        if w:
            os.symlink(w, tools / t)
    if with_curl:
        (tools / "curl").write_text('#!/bin/bash\necho "curl $*" >> "$GL_TEST_PM"\necho 200\n')
        (tools / "curl").chmod(0o755)
    (fake / manager).write_text(
        f'#!/bin/bash\necho "{manager} $*" >> "$GL_TEST_PM"\n'
        f'for p in "$@"; do case "$p" in curl) printf "#!/bin/bash\\necho \\"curl \\$*\\" >> \\"$GL_TEST_PM\\"\\necho 200\\n" > "{fake}/curl"; chmod +x "{fake}/curl";;\n'
        f'  podman) printf "#!/bin/bash\\necho podman-stub\\n" > "{fake}/podman"; chmod +x "{fake}/podman";;\n'
        f'  tar) printf "#!/bin/bash\\necho tar-stub\\n" > "{fake}/tar"; chmod +x "{fake}/tar";; esac; done\n')
    (fake / manager).chmod(0o755)
    return f"{fake}:{tools}"


@pytest.mark.parametrize("manager", ["dnf", "apt-get"])
def test_cloud_init_installs_curl_with_the_hosts_package_manager(tmp_path, manager):
    """Ubuntu minimal / Oracle Linux without curl: cloud-init installs it with apt-get or dnf before
    fetching the installer (the mocked curl answers HTTP 200 and 'downloads' an installer that
    just records it ran)."""
    from cloud import bootstrap as BS
    ud = tmp_path / "user-data.sh"
    ud.write_text(BS.cloud_init("http://127.0.0.1:9", "gbc_test"))
    path = _path(tmp_path, manager, with_curl=False)
    # the mocked curl writes nothing to -o; make the "installer" a no-op by pre-creating it is not possible
    # (mktemp) — so let bash run an empty file: exec bash <empty> exits 0
    env = {"PATH": path, "HOME": str(tmp_path), "GL_LOG": str(tmp_path / "boot.log"), "GL_TEST_PM": str(tmp_path / "pm.log"),
           "GL_WAIT_TRIES": "1", "GL_WAIT_SLEEP": "0"}
    r = subprocess.run(["bash", str(ud)], env=env, capture_output=True, text=True, timeout=60)
    pm = (tmp_path / "pm.log").read_text()
    assert r.returncode == 0, (tmp_path / "boot.log").read_text() + r.stderr
    if manager == "dnf":
        assert pm.splitlines()[0] == "dnf -y install curl"
    else:
        assert pm.splitlines()[0] == "apt-get update -q" and pm.splitlines()[1] == "apt-get install -y -q curl"
    assert "installer downloaded" in (tmp_path / "boot.log").read_text()


@pytest.mark.parametrize("manager", ["dnf", "apt-get"])
def test_installer_package_step_on_dnf_and_apt(tmp_path, manager):
    """The package phase of install-gateway.sh on its own (the rest needs a RADIS server —
    covered by test_cloud_scripts.py): podman, curl and tar are installed with the host's package
    manager, apt-get runs `update` first, and a host without any package manager fails with the
    exact hint."""
    from cloud import bootstrap as BS
    script = BS.installer("http://127.0.0.1:9", "gbc_x")
    start, end = script.index("# 2. container runtime + tools"), script.index("# 3. gateway package")
    part = ("#!/usr/bin/env bash\nset -uo pipefail\nLOG=\"$GL_LOG\"\nGL_KEY=\"\"\nPHASE=x\n"
            "say() { printf '%s\\n' \"$*\" | tee -a \"$LOG\" >&2; }\nreport() { :; }\n"
            "fail() { say \"FAILED ($PHASE): $*\"; exit 1; }\nphase() { PHASE=\"$1\"; say \"== $2\"; }\n"
            + script[start:end] + "\necho PACKAGES-OK\n")
    p = tmp_path / "pkg.sh"
    p.write_text(part)
    env = {"PATH": _path(tmp_path, manager, with_curl=True), "GL_LOG": str(tmp_path / "log"), "GL_TEST_PM": str(tmp_path / "pm.log")}
    r = subprocess.run(["bash", str(p)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "PACKAGES-OK" in r.stdout, r.stdout + r.stderr
    pm = (tmp_path / "pm.log").read_text().splitlines()
    if manager == "dnf":
        assert pm == ["dnf -y install --setopt=install_weak_deps=False --nodocs podman tar"]
    else:
        assert pm == ["apt-get update -q", "apt-get install -y -q --no-install-recommends podman tar"]
    # no package manager at all → the hint
    none = tmp_path / "none"
    none.mkdir()
    for t in TOOLS:
        w = shutil.which(t)
        if w:
            os.symlink(w, none / t)
    (none / "curl").write_text("#!/bin/bash\necho 200\n"); (none / "curl").chmod(0o755)
    env["PATH"] = str(none)
    r = subprocess.run(["bash", str(p)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "no dnf, yum or apt-get on this host" in r.stderr


# ── API through the fake OCI ────────────────────────────────────────────────
@IT
def test_images_endpoint_families_marketplace_and_subscribe():
    import httpx
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from sqlalchemy import delete
    from auth.jwt_auth import create_access_token
    from cloud import oci
    from db.db import create_db_and_tables, get_async_session
    from main import app
    from models.audit_log_model import AuditLogs
    from models.cloud_model import CloudAccounts

    async def nosleep(_s):
        return None
    tag = uuid.uuid4().hex[:6]
    me = f"it-{tag}@bank.in"
    H = {"Authorization": f"Bearer {create_access_token({'id': 1, 'email': me, 'role': 'super_admin'})}"}
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_key_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode() \
        if hasattr(key, "private_key_bytes") else key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                     serialization.NoEncryption()).decode()
    fp = oci.fingerprint(key)
    fake = F.FakeOci()
    oci.TRANSPORT.update(t=fake.transport(), sleep=nosleep)
    IM.clear_cache()

    async def cleanup():
        async with get_async_session() as db:
            await db.execute(delete(CloudAccounts).where(CloudAccounts.name.like(f"it-{tag}%")))
            await db.execute(delete(AuditLogs).where(AuditLogs.actor_email == me))
            await db.commit()

    async def go():
        await create_db_and_tables()
        await cleanup()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test", timeout=60) as c:
            r = await c.post("/api/v1/cloud/accounts", headers=H, json={"name": f"it-{tag}-oci", "region": "ap-mumbai-1", "tenancy_ocid": F.TENANCY,
                                                                      "user_ocid": F.USER, "fingerprint": fp, "compartment_ocid": F.COMP, "private_key": pem})
            assert r.status_code == 201, r.text
            aid = r.json()["data"]["id"]
            r = await c.get(f"/api/v1/cloud/accounts/{aid}/images", headers=H, params={"shape": "VM.Standard.E4.Flex"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            labels = [f["label"] for f in d["families"]]
            assert labels == ["Oracle Linux 9", "Oracle Linux 8", "Ubuntu 24.04", "Ubuntu 22.04", "Windows Server 2022 Standard",
                              "Oracle Linux 9 (custom images)", "AlmaLinux OS 9", "Rocky Linux 9"]
            assert d["note"] is None and d["images"][0]["id"] == F.IMAGE
            # the catalogue was paged (2 pages) and every image page too
            assert len(fake.requests("GET", r"/appCatalogListings$")) == 2 and len(fake.requests("GET", r"/images$")) == 2
            rocky = next(f for f in d["families"] if f["label"] == "Rocky Linux 9")
            assert rocky["source"] == "marketplace" and rocky["needs_agreement"] and rocky["images"][0]["subscribed"] is False
            assert [i["id"] for i in rocky["images"]] == [F.IMAGE_ROCKY]                       # 9.3 is Micro-only
            win = next(f for f in d["families"] if f["label"].startswith("Windows"))
            assert win["supported"] is False
            # terms → subscribe (audited); the next lookup shows it subscribed
            r = await c.get(f"/api/v1/cloud/accounts/{aid}/images/agreements", headers=H, params={"listing_id": F.LISTING_ROCKY, "version": "9.4-2024.09.30"})
            assert r.status_code == 200 and r.json()["data"]["eula_link"] == "https://example.invalid/eula"
            r = await c.post(f"/api/v1/cloud/accounts/{aid}/images/subscribe", headers=H, json={"listing_id": F.LISTING_ROCKY, "version": "9.4-2024.09.30"})
            assert r.status_code == 200, r.text
            assert r.json()["data"]["image_id"] == F.IMAGE_ROCKY and "terms accepted" in r.json()["message"]
            assert fake.calls["subscribe"] == 1 and fake.requests("POST", r"/appCatalogSubscriptions$")[0]["body"]["signature"] == "sig-9.4-2024.09.30"
            d = (await c.get(f"/api/v1/cloud/accounts/{aid}/images", headers=H, params={"shape": "VM.Standard.E4.Flex"})).json()["data"]
            rocky = next(f for f in d["families"] if f["label"] == "Rocky Linux 9")
            assert rocky["images"][0]["subscribed"] is True and not rocky["needs_agreement"]
            assert len(fake.requests("GET", r"/appCatalogListings$")) == 2                       # cached: no new catalogue walk
            # the launch default may be a Marketplace image (still an ocid1.image)
            r = await c.patch(f"/api/v1/cloud/accounts/{aid}", headers=H, json={"defaults": {"image_id": F.IMAGE_ROCKY, "shape": "VM.Standard.E4.Flex"}})
            assert r.status_code == 200 and r.json()["data"]["defaults"]["image_id"] == F.IMAGE_ROCKY
            # no catalogue permission: platform images still come back, with the note
            IM.clear_cache()
            fake.catalog_forbidden = True
            d = (await c.get(f"/api/v1/cloud/accounts/{aid}/images", headers=H)).json()["data"]
            assert [f["source"] for f in d["families"]].count("marketplace") == 0 and "read app-catalog-listing" in d["note"]
            # marketplace=false skips the catalogue entirely
            n = len(fake.requests("GET", r"/appCatalogListings$"))
            d = (await c.get(f"/api/v1/cloud/accounts/{aid}/images", headers=H, params={"marketplace": "false"})).json()["data"]
            assert d["note"] is None and len(fake.requests("GET", r"/appCatalogListings$")) == n
            async with get_async_session() as db:
                from sqlalchemy import select
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.actor_email == me, AuditLogs.action == "cloud.image.subscribe"))).scalars().all()
                assert len(rows) == 1 and rows[0].detail["listing_id"] == F.LISTING_ROCKY
        await cleanup()
    asyncio.run(go())
