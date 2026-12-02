"""APM setup guide: the snippets are valid for the real servers and produce the fields the agent needs.

    cd src && python -m pytest tests/test_apm_setup.py -q

The nginx checks run the installed nginx (skipped when there is none): `nginx -t` on a
config assembled exactly as the guide says, then real proxied requests whose access-log
lines are parsed by the agent's own parser (agent/collectors/apm_web.py).
"""
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import xml.etree.ElementTree as ET

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)

from apm import setup as S   # noqa: E402

NGINX = shutil.which("nginx")
APACHE = shutil.which("apache2") or shutil.which("httpd")


def agent_module(name, *path):
    """Load one of the agent's collector modules standalone. The collectors import the AGENT's
    utils package (agent_perf, tailer), so load with the agent directory first on sys.path and
    keep the server's own `utils` modules out of the way while doing so."""
    agent_dir = os.path.join(os.path.dirname(SRC), "agent")
    saved_path = list(sys.path)
    saved_mods = {k: v for k, v in sys.modules.items() if k == "utils" or k.startswith("utils.")}
    for k in saved_mods:
        del sys.modules[k]
    sys.path.insert(0, agent_dir)
    try:
        spec = importlib.util.spec_from_file_location(name, os.path.join(agent_dir, *path))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
    finally:
        sys.path[:] = saved_path
        for k in [k for k in sys.modules if k == "utils" or k.startswith("utils.")]:
            del sys.modules[k]
        sys.modules.update(saved_mods)
    return m


def agent_web():
    return agent_module("agent_apm_web_t", "collectors", "apm_web.py")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def code(guide, title_start):
    return next(st["code"] for st in guide["steps"] if st["title"].startswith(title_start))


class Family(unittest.TestCase):
    def test_family(self):
        self.assertEqual(S.family("linux", "ol", "fedora"), "rhel")
        self.assertEqual(S.family("linux", "ubuntu", "debian"), "debian")
        self.assertEqual(S.family("Windows"), "windows")
        self.assertEqual(S.family(None), "rhel")


class NginxGuide(unittest.TestCase):
    CUR = {"log_path": "/var/log/nginx/hrms.log", "format": "main", "site": "hrms.example.in",
           "config": {"file": "/etc/nginx/conf.d/hrms.conf", "context": "server", "conf_path": "/etc/nginx/nginx.conf",
                      "directive": "access_log /var/log/nginx/hrms.log main buffer=32k;",
                      "format_file": "/etc/nginx/nginx.conf"}}

    def test_where_and_access_line(self):
        g = S.nginx_guide("rhel", self.CUR)
        self.assertEqual(g["steps"][0]["where"], "/etc/nginx/nginx.conf → http { }")
        self.assertEqual(code(g, "2 ·"), "access_log /var/log/nginx/hrms.log guardlynx buffer=32k;")
        self.assertIn("/etc/nginx/conf.d/hrms.conf", g["steps"][1]["where"])
        self.assertIn("server_name hrms.example.in", g["steps"][1]["where"])
        self.assertEqual(code(g, "4 ·"), "sudo nginx -t && sudo systemctl reload nginx")

    def test_windows_paths(self):
        g = S.nginx_guide("windows", {"log_path": "C:\\nginx\\logs\\access.log"})
        self.assertIn("C:\\nginx\\conf\\nginx.conf", g["steps"][0]["where"])
        self.assertIn("nginx.exe -s reload", code(g, "4 ·"))
        self.assertIn("findstr", code(g, "2 ·"))

    @unittest.skipUnless(NGINX, "nginx not installed")
    def test_real_nginx_accepts_the_guide_and_logs_every_field(self):
        AW = agent_web()
        g = S.nginx_guide("debian", self.CUR)
        d = tempfile.mkdtemp(prefix="apmsetup")
        try:
            front, back = free_port(), free_port()
            log = os.path.join(d, "hrms.log")
            access = S._nginx_access_line(f"access_log {log} main buffer=4k flush=1s;")
            conf = f"""
pid {d}/nginx.pid;
error_log {d}/error.log;
events {{}}
http {{
    {code(g, "1 ·")}
    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent';
    access_log {d}/main.log main;
    client_body_temp_path {d}; proxy_temp_path {d}; fastcgi_temp_path {d}; uwsgi_temp_path {d}; scgi_temp_path {d};
    server {{
        listen 127.0.0.1:{back};
        access_log off;
        location / {{ return 200 "rid=$http_x_request_id"; }}
    }}
    server {{
        listen 127.0.0.1:{front};
        server_name hrms.example.in;
        {access}
        location / {{
            {code(g, "3 ·")}
            proxy_pass http://127.0.0.1:{back};
        }}
    }}
}}
"""
            cf = os.path.join(d, "nginx.conf")
            with open(cf, "w") as f:
                f.write(conf)
            t = subprocess.run([NGINX, "-t", "-p", d + "/", "-c", cf], capture_output=True, text=True)
            self.assertEqual(t.returncode, 0, t.stderr)
            subprocess.run([NGINX, "-p", d + "/", "-c", cf], check=True, capture_output=True)
            try:
                bodies = []
                for hdr in ({}, {"X-Request-ID": "0123456789abcdef0123456789abcdef"}):
                    req = urllib.request.Request(f"http://127.0.0.1:{front}/api/notifications/unread-count?x=1", headers=hdr)
                    for _ in range(50):
                        try:
                            with urllib.request.urlopen(req, timeout=5) as r:
                                bodies.append(r.read().decode())
                            break
                        except OSError:
                            time.sleep(0.1)
            finally:
                subprocess.run([NGINX, "-p", d + "/", "-c", cf, "-s", "quit"], capture_output=True)
                time.sleep(0.5)
            with open(log) as f:
                lines = [x for x in f.read().splitlines() if x]
            self.assertEqual(len(lines), 2, lines)
            # the agent compiles the format from the configuration exactly as nginx -T prints it
            fmts, _ = AW.parse_nginx_config(conf)
            parser = AW.compile_nginx(fmts["guardlynx"], "guardlynx")
            recs = [AW.normalize(parser.parse(x), "nginx", "hrms") for x in lines]
            for r in recs:
                self.assertIsNotNone(r["rt_ms"])
                self.assertIsNotNone(r["urt_ms"])
                self.assertIsNotNone(r["uct_ms"])
                self.assertEqual(r["upstream_addr"], f"127.0.0.1:{back}")
                self.assertRegex(r["request_id"] or "", r"^[0-9a-f]{32}$")
            # the gateway's id is kept, and the same id reaches the app server
            self.assertEqual(recs[1]["request_id"], "0123456789abcdef0123456789abcdef")
            self.assertEqual(bodies[1], "rid=0123456789abcdef0123456789abcdef")
            self.assertEqual(bodies[0], "rid=" + recs[0]["request_id"])
            st = AW.source_status("nginx", log, parser, None, 2, 2, 2, 2, 2, None)
            self.assertEqual(st["status"], "ok", st)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    @unittest.skipUnless(NGINX, "nginx not installed")
    def test_real_nginx_alternative_append_keeps_own_format(self):
        AW = agent_web()
        d = tempfile.mkdtemp(prefix="apmsetup")
        try:
            conf = (f"pid {d}/n.pid; error_log {d}/e.log; events {{}} http {{ {S.NGINX_RID_MAP}\n"
                    f"log_format main '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent "
                    f"{S.NGINX_APPEND}';\naccess_log {d}/a.log main; }}")
            cf = os.path.join(d, "nginx.conf")
            with open(cf, "w") as f:
                f.write(conf)
            t = subprocess.run([NGINX, "-t", "-p", d + "/", "-c", cf], capture_output=True, text=True)
            self.assertEqual(t.returncode, 0, t.stderr)
            fmts, _ = AW.parse_nginx_config(conf)
            self.assertTrue({"rt_s", "urt_s", "uct_s", "request_id"} <= AW.compile_nginx(fmts["main"]).fields)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class ApacheGuide(unittest.TestCase):
    def test_paths_per_family(self):
        self.assertIn("a2enmod unique_id headers", S.apache_guide("debian")["steps"][0]["code"])
        self.assertIn("systemctl reload httpd", S.apache_guide("rhel")["steps"][-1]["code"])
        self.assertIn("httpd.exe\" -k restart", S.apache_guide("windows")["steps"][-1]["code"])

    def test_modules_already_loaded_skip_the_step(self):
        g = S.apache_guide("rhel", {"config": {"modules": {"unique_id": True, "headers": True},
                                               "file": "/etc/httpd/conf.d/erp.conf",
                                               "directive": 'CustomLog "logs/erp_log" combined'}})
        self.assertTrue(g["steps"][0]["title"].startswith("1 · Define"))
        self.assertEqual(g["steps"][1]["code"], 'CustomLog "logs/erp_log" guardlynx')

    def test_log_format_parses_with_the_agent(self):
        AW = agent_web()
        fmt = S.APACHE_LOG_FORMAT.split('"', 1)[1].rsplit('" ', 1)[0]
        p = AW.compile_apache(fmt, "guardlynx")
        self.assertTrue({"rt_us", "request_id", "status"} <= p.fields)
        line = ('10.1.1.1 - - [30/Oct/2026:10:15:02 +0000] "GET /x HTTP/1.1" 200 12 "-" "curl/8" 692345 '
                'ZQf3cX8AAQEAAAkqLJMAAAAB')
        r = AW.normalize(p.parse(line), "apache", None)
        self.assertEqual(r["rt_ms"], 692.345)
        self.assertEqual(r["request_id"], "ZQf3cX8AAQEAAAkqLJMAAAAB")

    @unittest.skipUnless(APACHE, "Apache httpd not installed")
    def test_real_apache_accepts_the_guide_and_logs_every_field(self):
        AW = agent_web()
        d = tempfile.mkdtemp(prefix="apmsetup")
        port = free_port()
        mods = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(APACHE))), "lib", "apache2", "modules")
        if not os.path.isdir(mods):
            mods = "/usr/lib/apache2/modules" if os.path.isdir("/usr/lib/apache2/modules") else "/usr/lib64/httpd/modules"
        builtin = subprocess.run([APACHE, "-l"], capture_output=True, text=True).stdout
        load = [m for m in ("mpm_event", "authz_core", "log_config", "headers", "unique_id")
                if f"mod_{m}.c" not in builtin]
        try:
            cf = os.path.join(d, "httpd.conf")
            with open(cf, "w") as f:
                f.write("".join(f"LoadModule {m}_module {mods}/mod_{m}.so\n" for m in load)
                        + f"ServerName localhost\nListen 127.0.0.1:{port}\nPidFile {d}/httpd.pid\nErrorLog {d}/error.log\n"
                        f"DocumentRoot {d}\n<Directory {d}>\nRequire all granted\n</Directory>\n"
                        f"{S.APACHE_LOG_FORMAT}\n{S.APACHE_RID}\n"
                        + S.apache_guide("debian", {"config": {"modules": {"unique_id": True, "headers": True},
                                                               "file": cf, "directive": f'CustomLog "{d}/access.log" combined'}}
                                         )["steps"][1]["code"] + "\n")
            with open(os.path.join(d, "index.html"), "w") as f:
                f.write("ok")
            t = subprocess.run([APACHE, "-t", "-f", cf], capture_output=True, text=True)
            self.assertEqual(t.returncode, 0, t.stderr)
            subprocess.run([APACHE, "-f", cf, "-k", "start"], check=True, capture_output=True)
            try:
                for hdr in ({}, {"X-Request-ID": "0123456789abcdef0123456789abcdef"}):
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/index.html?x=1", headers=hdr)
                    for _ in range(50):
                        try:
                            urllib.request.urlopen(req, timeout=5).read()
                            break
                        except OSError:
                            time.sleep(0.1)
            finally:
                subprocess.run([APACHE, "-f", cf, "-k", "stop"], capture_output=True)
                time.sleep(0.5)
            with open(os.path.join(d, "access.log")) as f:
                lines = [x for x in f.read().splitlines() if x]
            self.assertEqual(len(lines), 2, lines)
            fmts, _ = AW.parse_apache_config([(cf, open(cf).read())])
            p = AW.compile_apache(fmts["guardlynx"], "guardlynx")
            recs = [AW.normalize(p.parse(x), "apache", None) for x in lines]
            self.assertTrue(all(r["rt_ms"] is not None and r["request_id"] for r in recs), recs)
            self.assertEqual(recs[1]["request_id"], "0123456789abcdef0123456789abcdef")      # the gateway's id is kept
            self.assertNotEqual(recs[0]["request_id"], "-")                                   # else mod_unique_id's
        finally:
            shutil.rmtree(d, ignore_errors=True)


class AppAndDbGuides(unittest.TestCase):
    def test_tomcat_valve_is_valid_xml_and_parses_with_the_agent(self):
        el = ET.fromstring(S.TOMCAT_VALVE)
        self.assertEqual(el.get("className"), "org.apache.catalina.valves.AccessLogValve")
        self.assertIn("app_ms=%{ms}T", el.get("pattern"))
        self.assertEqual(el.get("renameOnRotate"), "true")

    def test_app_access_lines_feed_the_evidence_extractor(self):
        AE = agent_module("agent_apm_ev_t", "collectors", "apm_evidence.py")
        # lines as WildFly (%D), Tomcat (%{ms}T), gunicorn (%(D)s µs) and morgan write them with the guide's formats
        rid = "0123456789abcdef0123456789abcdef"
        for line, ms in ((f'10.0.0.5 - - [30/Oct/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 5 app_ms=2650 rid={rid}', 2650.0),
                         (f'10.0.0.5 - - [30/Oct/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 5 app_us=1500 rid={rid}', 1.5),
                         (f'::1 - - [30/Oct/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 5 app_ms=12.345 rid={rid}', 12.345)):
            x = AE.extract(line)
            self.assertEqual((x["app_ms"], x["request_id"], x["status"]), (ms, rid, 200))

    def test_wildfly_cli_and_db_grants_use_the_reported_user(self):
        w = S.wildfly_guide("rhel", {"home": "/opt/wildfly"})
        cli = w["steps"][1]["code"]
        self.assertIn("record-request-start-time,value=true", cli)
        self.assertIn('setting=access-log:add(pattern="%h %l %u %t \\"%r\\" %s %b app_ms=%D rid=%{i,X-Request-ID}")', cli)
        pg = S.postgresql_guide("debian", {"conn": {"user": "hrms_mon", "dbname": "hrms"}})
        sql = next(s["code"] for s in pg["steps"] if s["lang"] == "sql")
        self.assertIn("GRANT pg_monitor TO hrms_mon;", sql)
        self.assertIn("/etc/postgresql/<version>/main/postgresql.conf", pg["steps"][0]["where"])
        self.assertIn("GRANT PROCESS ON *.* TO 'm'@'%';", S.mysql_guide("rhel", {"conn": {"user": "m"}})["steps"][2]["code"])
        self.assertIn("SELECT_CATALOG_ROLE TO APPMON", S.oracle_guide("rhel", {"conn": {"user": "appmon"}})["steps"][0]["code"])
        self.assertIn("setProfilingLevel(1", S.mongodb_guide("rhel")["steps"][0]["code"])

    def test_reference_has_every_component_for_every_family(self):
        ref = S.reference()
        self.assertEqual({r["engine"] for r in ref}, {"nginx", "apache", "iis", "wildfly", "tomcat", "gunicorn", "node",
                                                       "postgresql", "mysql", "oracle", "mongodb", "waf",
                                                       "weblogic", "forms", "reports"})       # v9.1
        for r in ref:
            self.assertEqual(set(r["variants"]), {"rhel", "debian", "windows"})
            for g in r["variants"].values():
                self.assertTrue(g["steps"] and g["confirm"])


class Current(unittest.TestCase):
    def test_what_it_logs_now(self):
        src = {"agent_name": "hrms01", "kind": "web", "engine": "nginx", "name": "/var/log/nginx/access.log",
               "status": "no_timing", "hint": "Add $request_time …", "site": None,
               "detail": {"format": "main", "missing": ["$request_time", "$upstream_response_time",
                                                        "$upstream_connect_time", "$request_id (or $http_x_request_id)"],
                          "fields": ["bytes", "client_ip", "referer", "request", "status", "time_local", "ua"],
                          "config": {"file": "/etc/nginx/nginx.conf", "context": "http", "os": "linux", "distro": "ol",
                                     "directive": "access_log /var/log/nginx/access.log main;"}}}
        c = S.web_component(src)
        self.assertEqual(c["state"], "red")
        self.assertEqual(c["guide"]["os"], "rhel")
        self.assertEqual({f["var"]: f["present"] for f in c["current"]["fields"]}["$request_time"], False)
        self.assertEqual(c["current"]["config_file"], "/etc/nginx/nginx.conf")
        self.assertTrue(c["anchor"].startswith("setup-web-hrms01-"))
        # an agent before v8.8 reports only what is missing
        old = dict(src, status="partial", detail={"format": "apm", "missing": ["$request_id (or $http_x_request_id)"]})
        present = {f["var"]: f["present"] for f in S.web_component(old)["current"]["fields"]}
        self.assertTrue(present["$request_time"])
        self.assertFalse(present["$request_id / X-Request-ID"])


if __name__ == "__main__":
    unittest.main()
