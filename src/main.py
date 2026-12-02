from contextlib import asynccontextmanager
import asyncio
import os
import sys

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from core.settings import settings
from api.v1 import v1_api_router
from db.db import create_db_and_tables, async_engine
from bots.mqtt_consumer import mqtt_background_consumer
from bots.agent_activity_status import check_active_status
from utils import mqtt_dynsec
from syslog_ingest.server import ingest as syslog_ingest_server
from netmon.poller import poller as netmon_poller


settings.validate_for_runtime()

_background: list[asyncio.Task] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    await create_db_and_tables()
    from auth.rbac_bootstrap import run as rbac_bootstrap   # v9.3: Default organization, built-in roles, user mapping
    await rbac_bootstrap()
    await mqtt_dynsec.bootstrap()

    _background.append(asyncio.create_task(mqtt_background_consumer(), name="mqtt-consumer"))
    _background.append(asyncio.create_task(check_active_status(), name="agent-activity"))
    if settings.syslog_enabled:
        await syslog_ingest_server.start()
    if settings.netmon_enabled:
        _background.append(asyncio.create_task(netmon_poller.run(), name="netmon-poller"))
    from response.engine import run as response_engine
    _background.append(asyncio.create_task(response_engine(), name="response-engine"))
    from waf_engine.cert_manager import run as cert_sweeper
    _background.append(asyncio.create_task(cert_sweeper(), name="waf-cert-sweeper"))
    if os.environ.get("CLOUD_PROVISIONING", "1") != "0":
        # v9.0: WAF gateway node jobs (OCI VMs, NLB, one-line installer) + automatic node creation
        from cloud.provision import run as cloud_provisioner
        _background.append(asyncio.create_task(cloud_provisioner(), name="cloud-provisioning"))
    if os.environ.get("MONITOR_KEEPER", "1") != "0":
        # v9.5.1: DB inspectors come back after an agent restart (upgrade / reboot)
        from monitor_creds.keeper import run as inspector_keeper
        _background.append(asyncio.create_task(inspector_keeper(), name="inspector-keeper"))
    if os.environ.get("WAF_DNS_FAILOVER", "1") != "0":
        # v9.5: WAF groups with the DNS front door - healthy nodes in DNS, automatic failover
        from waf_engine.dns_failover import run as dns_failover
        _background.append(asyncio.create_task(dns_failover(), name="waf-dns-failover"))
    if os.environ.get("WAF_AUTOSCALE", "1") != "0":
        # v9.4: WAF HA groups scale out / in on load (policies, recommendations, OCI node add / drain / terminate)
        from waf_engine.autoscale import run as waf_autoscaler
        _background.append(asyncio.create_task(waf_autoscaler(), name="waf-autoscale"))
    if settings.detections_enabled:
        from detections.engine import run as detection_engine
        _background.append(asyncio.create_task(detection_engine(), name="detection-engine"))
    # v8.8: AI provider IP resolution, evidence-based compliance, scheduled reports
    from aiflows.resolver import run as ai_ip_resolver
    _background.append(asyncio.create_task(ai_ip_resolver(), name="ai-ip-resolver"))
    from compliance.evidence import run as compliance_engine
    _background.append(asyncio.create_task(compliance_engine(), name="compliance-engine"))
    if settings.scheduled_reports_enabled:
        from compliance.scheduler import run_loop as report_scheduler
        _background.append(asyncio.create_task(report_scheduler(), name="report-scheduler"))
    from threat.engine import run as threat_engine                      # v9.1: feeds, lookups, auto-block, custom policies
    _background.append(asyncio.create_task(threat_engine(), name="threat-engine"))
    # v9.1: antivirus detections sync (Integrations → Antivirus)
    from av.service import run as av_sync
    _background.append(asyncio.create_task(av_sync(), name="av-sync"))
    from email_security import service as email_service
    _background.extend(await email_service.start())   # M365/Gmail poller, mail-log sink, Postfix policy server
    # v9.1: site-to-site VPN manager (status refresh, auto-connect, VPN-DOWN input)
    from vpn.service import run as vpn_manager
    _background.append(asyncio.create_task(vpn_manager(), name="vpn-manager"))
    # v9.1: agent releases (bundled linux_agent registered at start) + one-click upgrade batches
    from agent_updates import releases as agent_releases, service as agent_update_service
    try:
        from db.db import get_async_session as _gs
        async with _gs() as _db:
            _reg = await agent_releases.register_bundled(_db)
        print(f"[agent-updates] bundled linux_agent: {_reg or agent_releases.STATS['bundled_error']}")
        async with _gs() as _db:   # v9.3.1: one folder (src/binaries) for every agent build
            print(f"[agent-updates] release store {agent_releases.host_path(agent_releases.RELEASES_DIR)}: "
                  f"{await agent_releases.migrate_store(_db)}")
    except Exception as _e:  # noqa: BLE001
        print(f"[agent-updates] bundled release registration failed: {_e!r}")
    _background.append(asyncio.create_task(agent_update_service.run(), name="agent-updates"))
    from patching import service as patch_job_service   # v9.3: patch install / rollback / OS upgrade jobs + schedules
    _background.append(asyncio.create_task(patch_job_service.run(), name="patch-jobs"))
    # v9.1.1: Entra ID sync (Identity → Entra ID connectors)
    from identity.entra import run as entra_sync
    _background.append(asyncio.create_task(entra_sync(), name="entra-sync"))
    # v9.23.0: phishing simulation scheduler (scheduled campaigns, planned sends, recurring programmes)
    from phish.schedule import run as phish_scheduler
    _background.append(asyncio.create_task(phish_scheduler(), name="phish-scheduler"))
    if os.environ.get("CLOUDMON_ENABLED", "1") != "0":
        # v9.2: cloud monitoring collector (OCI / AWS / Azure / GCP / Linode inventory, metrics, events, cost, flows)
        from cloudmon.collector import run as cloudmon_collector
        _background.append(asyncio.create_task(cloudmon_collector(), name="cloudmon-collector"))
    if os.environ.get("K8S_ENABLED", "1") != "0":   # v9.4: Kubernetes API collector (inventory, events, metrics.k8s.io)
        from k8s.collector import run as k8s_collector
        _background.append(asyncio.create_task(k8s_collector(), name="k8s-collector"))
    from allowlist.service import run as allowlist_counters                # v9.3 events allowlist hit counters
    _background.append(asyncio.create_task(allowlist_counters(), name="allowlist-counters"))
    if os.environ.get("VULN_MATCHING_ENABLED", "1") != "0":
        # v9.3: vulnerabilities — match agents' software inventories against OSV / NVD / MSRC, enrich with KEV / EPSS
        from vuln.service import run as vuln_service
        _background.append(asyncio.create_task(vuln_service(), name="vuln-matching"))
    if os.environ.get("BACKUP_ENABLED", "1") != "0":
        # v9.3: backups to cloud buckets (schedules, agent / self-backup runs, retention, BACKUP-* alerts)
        from backup.service import run as backup_loop
        _background.append(asyncio.create_task(backup_loop(), name="backups"))
    if os.environ.get("APM_WORKFLOW_RECORDER", "1") != "0":
        from apm.workflow import run as apm_workflow_recorder   # v9.4: APM process workflow snapshots (record workflow on)
        _background.append(asyncio.create_task(apm_workflow_recorder(), name="apm-workflow-recorder"))
    if os.environ.get("APM_PROFILING", "1") != "0":
        from apm.profiling import run as apm_profiling          # v9.6.2: code-level profiling (sessions, always-on pulls)
        _background.append(asyncio.create_task(apm_profiling(), name="apm-profiling"))
    # v9.5.3: build missing indexes in the background (CONCURRENTLY, one at a time, one builder per database)
    from db.indexes import run as index_builder
    _background.append(asyncio.create_task(index_builder(), name="db-index-builder"))
    if settings.is_saas:
        # v9.17.0 SaaS mode: this server starts and watches one RADIS per customer, and runs the trial clock
        from saas import clock as saas_clock, runtime as saas_runtime
        _background.append(asyncio.create_task(saas_runtime.run(), name="saas-keeper"))
        _background.append(asyncio.create_task(saas_clock.run(), name="saas-clock"))
    # v9.32.0: evaluate the license now and keep it current (so an expiry mid-run flips to reduced mode)
    from core import licensing as _lic
    _ls = _lic.refresh()
    print(f"[license] {_ls.status}: {_ls.reason} (machine={_ls.machine[:12] if _ls.machine else '?'}…)")

    async def _license_refresher():
        while True:
            await asyncio.sleep(1800)   # every 30 min
            s = _lic.refresh()
            if s.days_left is not None and s.allowed and s.days_left <= 14:
                print(f"[license] {s.status}: {s.days_left} day(s) left — {s.reason}")
            if not s.allowed:
                print(f"[license] reduced mode: {s.reason}")
    _background.append(asyncio.create_task(_license_refresher(), name="license-refresher"))

    print(f"[app] {settings.app_name} started (env={settings.app_env}, mode={settings.deploy_mode})")

    yield

    print("[app] shutting down...")
    await email_service.stop()
    if settings.syslog_enabled:
        await syslog_ingest_server.stop()
    for t in _background:
        t.cancel()
    await asyncio.gather(*_background, return_exceptions=True)
    if settings.is_saas:
        from saas import runtime as saas_runtime
        await saas_runtime.shutdown()             # the customers' RADIS processes stop with this server
    await async_engine.dispose()


app = FastAPI(
    title=settings.app_name,
    lifespan=lifespan,
    docs_url="/api/docs" if not settings.is_production else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if not settings.is_production else None,
)

# RADIS_SRC_DIR lets a compiled/relocated build point at the data dirs (scripts, binaries, downloadables) that
# ship alongside the app, since a native (Nuitka) binary's __file__ no longer sits next to them. Defaults to the
# directory of this module, so a normal source run is unchanged.
HERE = os.environ.get("RADIS_SRC_DIR") or os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(HERE, "scripts")
BINARIES_DIR = os.path.join(HERE, "binaries")
DOWNLOADABLES_DIR = os.path.join(HERE, "downloadables")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    # strict-origin-when-cross-origin, not same-origin: cross-origin requests carry only
    # the origin (no path/query), and map tile servers get the Referer their usage
    # policy requires — with same-origin, tile.openstreetmap.org answers every XDR
    # map tile with 403 "Referer is required" (the Streets layer failed in v8.7).
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
    if settings.is_production:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# every WAF change made from the console lands in the audit trail (WAF → Logs → Admin audit)
from api.v1.waf_audit import waf_change_audit  # noqa: E402
app.middleware("http")(waf_change_audit)
# v9.3 RBAC: module read/write, organization / scope limits and named-agent checks (auth/rbac.py)
from auth.rbac import rbac_guard  # noqa: E402
app.middleware("http")(rbac_guard)

# v9.32.0 licensing: when the license is expired / wrong-machine / missing past the trial, the product drops
# into reduced mode — health, the login flow and the license endpoints stay reachable so an admin can activate;
# everything else returns 403. Registered last here, so it runs OUTERMOST (before auth / rbac).
from core import licensing  # noqa: E402

_LICENSE_OPEN = ("/api/health", "/healthCheck", "/api/v1/license", "/api/v1/auth/", "/api/v1/me")


@app.middleware("http")
async def license_gate(request: Request, call_next):
    state = licensing.current()
    if state.allowed:
        return await call_next(request)
    path = request.url.path
    if not path.startswith("/api") or path.startswith(_LICENSE_OPEN):
        return await call_next(request)   # SPA, static, login and license endpoints stay open
    return JSONResponse(
        {"detail": state.reason, "code": "license_required", "license_status": state.status},
        status_code=403,
    )


if settings.is_saas:
    # v9.17.0 SaaS mode: the outermost layer passes a customer's requests on to that customer's own RADIS
    from saas.proxy import SaasProxy  # noqa: E402
    app.add_middleware(SaasProxy)

app.include_router(v1_api_router, prefix="/api")

# ACME HTTP-01 tokens must be public and registered before the SPA catch-all
from api.v1.waf_certs_api import acme_public_router  # noqa: E402
app.include_router(acme_public_router)


def _public_base(request: Request) -> str:
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    # honour reverse-proxy headers so install commands get the right scheme/host
    proto = request.headers.get("x-forwarded-proto")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if proto and host:
        return f"{proto}://{host}"
    return str(request.base_url).rstrip("/")


@app.get("/api/v1/scripts/{name}", response_class=PlainTextResponse)
def install_script(name: str, request: Request):
    """Installer and uninstaller scripts (`setup.sh`, `windows_install.ps1`, `uninstall-linux.sh`,
    `uninstall-windows.ps1`) and the uninstall guide `UNINSTALL.md`. `https://YOUR_HOST` is
    replaced with the public base URL."""
    safe = os.path.basename(name)
    if safe not in ("setup.sh", "windows_install.ps1", "uninstall-linux.sh", "uninstall-windows.ps1", "UNINSTALL.md"):
        raise HTTPException(status_code=404, detail="Unknown script")
    with open(os.path.join(SCRIPTS_DIR, safe), encoding="utf-8") as fh:
        text = fh.read()
    return text.replace("https://YOUR_HOST", _public_base(request))


@app.get("/api/v1/binaries/{name}", response_class=FileResponse)
async def get_binary(name: str):
    """Agent binary download for new installs (setup.sh / windows_install.ps1): the release marked
    *current* for that OS under Agent updates when there is one, else the copy bundled in src/binaries.
    Registration no longer happens here — the installer enrolls with POST /api/v1/agent-enroll
    using a one-time token."""
    safe = os.path.basename(name)
    if safe not in ("linux_agent", "window_agent.exe"):
        raise HTTPException(status_code=404, detail="Unknown binary")
    # v9.2.3: a release marked current under Administration → Agent updates wins over the copy in
    # src/binaries (read-only in docker-compose), so new installs get the same build that upgrades install
    path = os.path.join(BINARIES_DIR, safe)
    try:
        from agent_updates import releases as R
        from db.db import get_async_session as _session
        async with _session() as db:
            cur = (await R.current_by_os(db)).get("windows" if safe.endswith(".exe") else "linux")
        if cur is not None and cur.path and os.path.isfile(cur.path) and os.path.getsize(cur.path) == int(cur.size or 0):
            path = cur.path
    except Exception as e:  # noqa: BLE001  (no table yet / DB hiccup → the bundled copy)
        print(f"[binaries] current release lookup failed, serving the bundled {safe}: {e}")
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"Binary '{safe}' not found: upload a Windows build under Administration → Agent updates"
                            if safe.endswith(".exe") else f"Binary '{safe}' not found")
    return FileResponse(path, media_type="application/octet-stream", filename=safe)


@app.get("/api/v1/nssm", response_class=FileResponse)
async def get_nssm():
    """Serves the bundled nssm-2.24.zip Windows service helper as a file download. Raises 404 if the archive is not present on disk."""
    path = os.path.join(DOWNLOADABLES_DIR, "nssm-2.24.zip")
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="NSSM not found")
    return FileResponse(path, media_type="application/octet-stream", filename="nssm-2.24.zip")


@app.get("/healthCheck")
@app.get("/api/health")
async def health_check():
    """Liveness + readiness. Returns 503 if the database is unreachable."""
    from sqlalchemy import text
    try:
        async with async_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    body = {"status": "Success" if db_ok else "Degraded", "database": db_ok,
            "consumer": any(not t.done() for t in _background if t.get_name() == "mqtt-consumer")}
    return JSONResponse(body, status_code=200 if db_ok else 503)


# ── SPA ───────────────────────────────────────────────────────────────────────

def resource_path(rel):
    # RADIS_APP_ROOT lets a compiled/relocated build locate app data (e.g. frontend/build) at a fixed path, since
    # a native (Nuitka) binary's __file__ no longer sits under /app. Defaults preserve the normal source layout.
    base = os.environ.get("RADIS_APP_ROOT")
    if not base:
        if getattr(sys, "frozen", False):
            base = sys._MEIPASS
        else:
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel)


FRONTEND_DIR = resource_path(os.path.join("frontend", "build"))
STATIC_DIR = os.path.join(FRONTEND_DIR, "static")

if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
else:
    print(f"WARNING: frontend build not found at {FRONTEND_DIR}. Run `npm run build`.")


@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa(full_path: str):
    """Serves the built frontend: returns the matching static file under the build directory when one exists, otherwise index.html so the SPA handles routing, or a plain message when the frontend has not been built."""
    candidate = os.path.normpath(os.path.join(FRONTEND_DIR, full_path))
    if full_path and candidate.startswith(FRONTEND_DIR) and os.path.isfile(candidate):
        return FileResponse(candidate)
    index_file = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.isfile(index_file):
        return FileResponse(index_file)
    return {"detail": "Frontend not built yet. Run `npm run build` in the frontend folder."}
