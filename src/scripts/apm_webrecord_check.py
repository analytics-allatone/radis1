#!/usr/bin/env python3
"""
apm_webrecord_check.py — a REAL web-server health record, end to end (a TEST FIXTURE, not a seeder).

    cd src && DB_ENDPOINT=… DB_NAME=… python scripts/apm_webrecord_check.py [--keep] [--json out.json]

Starts the locally installed nginx (and Apache httpd when present) on loopback ports with
stub_status / server-status and an access log, sends a few requests, then builds the health
record with the agent's own inspector (agent/collectors/web_inspector.py → webprobe) exactly as
the agent does every minute, and stores it with db.db.push_data_to_db (what the MQTT ingest
calls). The DB-health engine page (/app/db-health?agent=apmchk-web-rec&engine=nginx) then has a
real nginx record to render. Rows use agent "apmchk-web-rec"; they are removed unless --keep.
--json writes the records as stored by /api/db/data for the Jest tests.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
AGENT = os.path.join(os.path.dirname(SRC), "agent")
AGENT_NAME = "apmchk-web-rec"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def hit(url, n=5):
    for _ in range(n):
        for _ in range(30):
            try:
                urllib.request.urlopen(url, timeout=3).read()
                break
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.1)


def agent_records(tmp: str) -> list[dict]:
    """Runs the servers and the agent's inspector in a child process (agent/ and src/ both have `utils`)."""
    code = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
from collectors.web_inspector import WebInspector, _build_params
out = []
w = WebInspector(lambda ev, mi: out.append(ev), {})
for spec in json.loads(sys.argv[2]):
    params = _build_params(spec["server"], spec)
    ev = w.inspect(spec["server"], params)
    w.send(ev)
print(json.dumps(out, default=str))
'''
    specs = []
    procs = []
    nginx = shutil.which("nginx")
    if nginx:
        port = free_port()
        d = os.path.join(tmp, "nginx")
        os.makedirs(d)
        conf = os.path.join(d, "nginx.conf")
        with open(conf, "w") as f:
            f.write(f"pid {d}/nginx.pid; error_log {d}/error.log; events {{}}\nhttp {{\n"
                    f"  client_body_temp_path {d}; proxy_temp_path {d}; fastcgi_temp_path {d}; uwsgi_temp_path {d}; "
                    f"scgi_temp_path {d};\n"
                    f"  access_log {d}/access.log;\n"
                    f"  server {{ listen 127.0.0.1:{port}; server_name hrms.example.in;\n"
                    f"    location = /nginx_status {{ stub_status; }}\n"
                    f"    location / {{ return 200 'ok'; }}\n    location /missing {{ return 404; }} }}\n}}\n")
        subprocess.run([nginx, "-p", d + "/", "-c", conf], check=True, capture_output=True)
        procs.append([nginx, "-p", d + "/", "-c", conf, "-s", "quit"])
        hit(f"http://127.0.0.1:{port}/api/notifications/unread-count")
        hit(f"http://127.0.0.1:{port}/missing", 2)
        specs.append({"server": "nginx", "service_name": "nginx-hrms", "host": "127.0.0.1", "port": port,
                      "status_url": f"http://127.0.0.1:{port}/nginx_status", "access_log": f"{d}/access.log",
                      "error_log": f"{d}/error.log", "bin": nginx})
    apache = shutil.which("apache2") or shutil.which("httpd")
    if apache:
        port = free_port()
        d = os.path.join(tmp, "apache")
        os.makedirs(d)
        mods = "/usr/lib/apache2/modules" if os.path.isdir("/usr/lib/apache2/modules") else "/usr/lib64/httpd/modules"
        builtin = subprocess.run([apache, "-l"], capture_output=True, text=True).stdout
        load = "".join(f"LoadModule {m}_module {mods}/mod_{m}.so\n" for m in ("mpm_event", "authz_core", "log_config",
                                                                            "status") if f"mod_{m}.c" not in builtin)
        conf = os.path.join(d, "httpd.conf")
        with open(conf, "w") as f:
            f.write(load + f"ServerName localhost\nListen 127.0.0.1:{port}\nPidFile {d}/httpd.pid\nErrorLog {d}/error.log\n"
                    f"DocumentRoot {d}\nExtendedStatus On\n<Location /server-status>\nSetHandler server-status\n"
                    f"Require all granted\n</Location>\n<Directory {d}>\nRequire all granted\n</Directory>\n"
                    f'LogFormat "%h %l %u %t \\"%r\\" %>s %b" common\nCustomLog {d}/access.log common\n')
        with open(os.path.join(d, "index.html"), "w") as f:
            f.write("ok")
        subprocess.run([apache, "-f", conf, "-k", "start"], check=True, capture_output=True)
        procs.append([apache, "-f", conf, "-k", "stop"])
        hit(f"http://127.0.0.1:{port}/index.html")
        specs.append({"server": "apache", "service_name": "apache-erp", "host": "127.0.0.1", "port": port,
                      "status_url": f"http://127.0.0.1:{port}/server-status?auto", "access_log": f"{d}/access.log",
                      "error_log": f"{d}/error.log", "bin": apache})
    try:
        time.sleep(0.5)
        r = subprocess.run([sys.executable, "-I", "-c", code, AGENT, json.dumps(specs)], capture_output=True, text=True,
                           timeout=120, cwd=AGENT)
        if r.returncode:
            raise SystemExit(r.stderr[-2000:])
        return json.loads(r.stdout.strip().splitlines()[-1])
    finally:
        for p in procs:
            subprocess.run(p, capture_output=True)


async def store(events: list[dict]):
    sys.path.insert(0, SRC)
    from db.db import push_data_to_db, async_engine
    await push_data_to_db({"meta_data": {"agent_name": AGENT_NAME, "main_ip": "127.0.0.1"}, "event_data": events})
    await async_engine.dispose()


async def read_back() -> list[dict]:
    sys.path.insert(0, SRC)
    from db.db import get_async_session, async_engine
    from api.v1.db_data_read import ENGINE_MODEL, _row_to_dict
    from sqlalchemy import select
    from models.web_server_events_model import WebServerEvents as WE
    out = []
    async with get_async_session() as s:
        for r in (await s.execute(select(WE).where(WE.agent_name == AGENT_NAME).order_by(WE.timestamp.desc()))).scalars():
            out.append(_row_to_dict(r, ENGINE_MODEL[r.server], False))
    await async_engine.dispose()
    return out


async def cleanup():
    sys.path.insert(0, SRC)
    from db.db import get_async_session, async_engine
    from sqlalchemy import text
    async with get_async_session() as s:
        await s.execute(text(f"DELETE FROM web_server_events WHERE agent_name = '{AGENT_NAME}'"))
        await s.commit()
    await async_engine.dispose()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="webrec")
    try:
        events = agent_records(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(events)} record(s) built by the agent inspector: " + ", ".join(
        f"{e.get('server')} running={e.get('running')} inspected={e.get('inspected')} error={e.get('inspect_error')}"
        for e in events))
    asyncio.run(cleanup())
    asyncio.run(store(events))
    rows = asyncio.run(read_back())
    print(f"{len(rows)} row(s) stored for {AGENT_NAME}: " + ", ".join(f"{r['server']}/{r['service_name']}" for r in rows))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f, indent=1, default=str)
    if not a.keep:
        asyncio.run(cleanup())
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
