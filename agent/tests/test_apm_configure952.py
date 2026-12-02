"""v9.5.2 one-click configure for every web / app server on Linux, Windows and Unix:
nginx and Apache across the files they include, Apache modules, Tomcat, WildFly / JBoss,
where the servers are found, backups that an include wildcard cannot pick up, CRLF files.

    cd agent && python -m pytest tests/test_apm_configure952.py -q
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_configure as C            # noqa: E402
from collectors import apm_configure_web as W        # noqa: E402

NGINX = shutil.which("nginx")
APACHE = next((p for p in ("/usr/sbin/apache2", "/usr/sbin/httpd") if os.path.exists(p)), None)
MODS = next((d for d in ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/etc/httpd/modules") if os.path.isdir(d)), None)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="apm952"))
        self._patched = []

    def tearDown(self):
        for obj, name, old in reversed(self._patched):
            setattr(obj, name, old)
        shutil.rmtree(self.d, ignore_errors=True)

    def patch(self, obj, name, value):
        self._patched.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def w(self, rel, text, newline=None):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", newline=newline) as f:
            f.write(text)
        return p

    def r(self, rel):
        with open(os.path.join(self.d, rel), newline="") as f:
            return f.read()


# ── nginx ──────────────────────────────────────────────────────────────────────────
NGX_MAIN = """worker_processes 1;
pid %(d)s/nginx.pid;
error_log %(d)s/error.log;
events { worker_connections 64; }
http {
    access_log %(d)s/access.log;
    include %(d)s/sites/*;
    include %(d)s/conf.d/*.conf;
}
"""
NGX_SITE = """server {
    listen 127.0.0.1:18471;
    server_name shop.example;
    access_log %(d)s/shop.log combined buffer=8k;
    # access_log %(d)s/old.log;
    location /quiet { access_log off; return 204; }
}
"""


class Nginx(Tmp):
    def tree(self):
        main = self.w("nginx.conf", NGX_MAIN % {"d": self.d})
        self.w("sites/shop", NGX_SITE % {"d": self.d})
        self.w("conf.d/api.conf", "server { listen 127.0.0.1:18472; access_log %s/api.log; }\n" % self.d)
        return main

    def test_switch_leaves_off_comments_and_stream_alone(self):
        text = ("stream {\n    log_format basic '$remote_addr';\n    access_log /var/log/s.log basic;\n}\n"
                "http {\n    access_log /a.log main;\n    # access_log /b.log;\n"
                "    location /q { access_log off; return 204; }\n    access_log /c.log guardlynx;\n}\n")
        new, n = C.nginx_switch(text)
        self.assertEqual(n, 1)
        self.assertIn("access_log /a.log guardlynx;", new)
        self.assertIn("access_log /var/log/s.log basic;", new)
        self.assertIn("# access_log /b.log;", new)
        self.assertIn("{ access_log off; return 204; }", new)
        new, n = C.nginx_switch("access_log /x.log tcp;\naccess_log /y.log;\n", {"tcp"})
        self.assertEqual((n, new), (1, "access_log /x.log tcp;\naccess_log /y.log guardlynx;\n"))

    def test_main_and_included_files_apply_and_rollback(self):
        main = self.tree()
        before = {f: self.r(f) for f in ("nginx.conf", "sites/shop", "conf.d/api.conf")}
        pre = C.apm_configure({"component": "nginx", "action": "preview", "file": main})
        self.assertTrue(pre["success"], pre)
        self.assertEqual([os.path.basename(f["file"]) for f in pre["files"]], ["nginx.conf", "api.conf", "shop"])
        self.assertEqual(pre["main"], main)
        self.assertIn("3 access_log directive(s) switched to the guardlynx format in 3 file(s)", pre["notes"])
        self.assertEqual(before, {f: self.r(f) for f in before})                    # preview writes nothing
        if not NGINX:
            self.skipTest("nginx not installed")
        app = C.apm_configure({"component": "nginx", "action": "apply", "file": main})
        self.assertTrue(app["success"], app)
        self.assertTrue(app["tested"]["ok"], app["tested"])
        self.assertIn("shop.log guardlynx buffer=8k;", self.r("sites/shop"))
        self.assertIn("{ access_log off; return 204; }", self.r("sites/shop"))
        self.assertIn("api.log guardlynx;", self.r("conf.d/api.conf"))
        baks = {os.path.basename(f["file"]): f["backup_path"] for f in app["files"]}
        # `include sites/*` would read a backup written next to the site file: it goes to guardlynx-backups
        self.assertEqual(os.path.dirname(baks["shop"]), os.path.join(self.d, "guardlynx-backups"))
        self.assertEqual(os.listdir(os.path.join(self.d, "sites")), ["shop"])
        self.assertEqual(os.path.dirname(baks["api.conf"]), os.path.join(self.d, "conf.d"))    # *.conf does not match .bak
        self.assertTrue(C.apm_configure({"component": "nginx", "action": "preview", "file": main})["no_change"])
        rb = C.apm_configure({"component": "nginx", "action": "rollback", "backups": app["files"], "main": main})
        self.assertTrue(rb["success"], rb)
        self.assertEqual(before, {f: self.r(f) for f in before})
        self.assertEqual(os.listdir(os.path.join(self.d, "sites")), ["shop"])

    @unittest.skipUnless(NGINX, "nginx not installed")
    def test_only_a_site_file_changes_and_its_backup_rolls_back(self):
        main = self.tree()
        first = C.apm_configure({"component": "nginx", "action": "apply", "file": main})
        self.assertTrue(first["success"], first)
        site = self.w("sites/blog", "server { listen 127.0.0.1:18474; access_log %s/blog.log; }\n" % self.d)
        app = C.apm_configure({"component": "nginx", "action": "apply", "file": main})
        self.assertTrue(app["success"], app)
        self.assertEqual([f["file"] for f in app["files"]], [site])
        self.assertEqual((app["file"], app["main"]), (site, main))                  # the main file was not changed
        self.assertEqual(app["backup_path"], app["files"][0]["backup_path"])
        self.assertIn("guardlynx-backups", app["backup_path"])
        self.assertIn("log_format guardlynx already defined", " ".join(app["notes"]))
        rb = C.apm_configure({"component": "nginx", "action": "rollback", "file": app["file"], "backup_path": app["backup_path"],
                              "backups": app["files"], "main": app["main"]})
        self.assertTrue(rb["success"], rb)
        self.assertIn("blog.log; }", self.r("sites/blog"))
        self.assertEqual(sorted(os.listdir(os.path.join(self.d, "sites"))), ["blog", "shop"])

    @unittest.skipUnless(NGINX, "nginx not installed")
    def test_already_broken_configuration_is_not_touched(self):
        main = self.tree()
        self.w("conf.d/bad.conf", "server { listen 127.0.0.1:18473; no_such_directive on; }\n")
        before = self.r("nginx.conf")
        app = C.apm_configure({"component": "nginx", "action": "apply", "file": main})
        self.assertFalse(app["success"])
        self.assertIn("before any change", app["error"])
        self.assertEqual(self.r("nginx.conf"), before)
        self.assertFalse([f for f in os.listdir(self.d) if "guardlynx" in f])

    def test_windows_uses_the_exe_folder_as_prefix(self):
        exe = self.w("nginx/nginx.exe", "")
        conf = self.w("nginx/conf/nginx.conf", "http {\n    access_log logs/access.log;\n}\n", newline="\r\n")
        calls = []

        def run(args, timeout=30.0, cwd=None, env=None):
            calls.append((list(args), cwd))
            return True, "nginx version: nginx/1.26.2\nconfigure arguments: --conf-path=conf/nginx.conf --prefix="
        self.patch(W, "IS_WIN", True)
        self.patch(W, "run", run)
        self.patch(W, "procs", lambda m: [{"name": "nginx.exe", "exe": exe, "cmdline": [exe], "cwd": None, "env": None,
                                           "pid": 1, "ppid": 0}])
        self.patch(W, "which", lambda *a, **k: None)
        ctx = W.nginx_locate()
        self.assertEqual(os.path.realpath(ctx["main"]), conf)
        self.assertEqual(ctx["base"], [exe, "-p", os.path.dirname(exe) + os.sep])
        app = C.apm_configure({"component": "nginx", "action": "apply", "reload": True})
        self.assertTrue(app["success"], app)
        self.assertEqual(app["reload_output"], "nginx -s reload")
        self.assertIn(([exe, "-p", os.path.dirname(exe) + os.sep, "-t"], os.path.dirname(exe) + os.sep), calls)
        self.assertIn(([exe, "-p", os.path.dirname(exe) + os.sep, "-s", "reload"], os.path.dirname(exe) + os.sep), calls)
        raw = self.r("nginx/conf/nginx.conf")
        self.assertIn("log_format guardlynx", raw)
        self.assertEqual(raw.count("\n"), raw.count("\r\n"))                          # CRLF kept on every line

    def test_not_found_lists_what_to_do(self):
        self.patch(W, "procs", lambda m: [])
        self.patch(W, "which", lambda *a, **k: None)
        self.patch(W, "NGINX_CONF_GLOBS", (os.path.join(self.d, "nope", "nginx.conf"),))
        r = C.apm_configure({"component": "nginx", "action": "preview"})
        self.assertFalse(r["success"])
        self.assertIn("not found", r["error"])
        self.assertIn("nginx -V", r["hint"])
        self.assertEqual(r["candidates"], [])
        r = C.apm_configure({"component": "nginx", "action": "preview", "file": os.path.join(self.d, "typed.conf")})
        self.assertIn("typed.conf", r["error"])


# ── Apache ─────────────────────────────────────────────────────────────────────────
class ApachePure(unittest.TestCase):
    def test_insert_after_module_lines_at_server_level(self):
        rhel = 'ServerRoot "/etc/httpd"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\n<IfModule x>\n    LoadModule a b\n</IfModule>\n'
        new, where = W.apache_insert(rhel, "BLOCK")
        self.assertEqual(where, "after the module lines")
        self.assertIn("Include conf.modules.d/*.conf\n\nBLOCK\n\nUser apache\n", new)
        deb = "Mutex file\nIncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\n\nInclude ports.conf\n"
        self.assertIn("mods-enabled/*.conf\n\nBLOCK\n\nInclude ports.conf", W.apache_insert(deb, "BLOCK")[0])
        new, where = W.apache_insert("Listen 80\n<VirtualHost *:80>\n</VirtualHost>\n", "BLOCK")
        self.assertEqual((new, where), ("Listen 80\n<VirtualHost *:80>\n</VirtualHost>\n\nBLOCK\n", "at the end of the file"))

    def test_block_never_breaks_without_the_modules(self):
        b = W.apache_block("2.4.58", C.APACHE_LOG_FORMAT, C.APACHE_RID, None)
        self.assertEqual(b.splitlines()[1], C.APACHE_LOG_FORMAT)
        self.assertIn("<IfModule headers_module>\n    <IfModule unique_id_module>\n        " + C.APACHE_RID, b)
        old = W.apache_block("2.2.15", C.APACHE_LOG_FORMAT, C.APACHE_RID, 'CustomLog "logs/access_log" guardlynx')
        self.assertNotIn("setifempty", old)                                          # 2.4.7+
        self.assertIn('RequestHeader set X-Request-ID "%{UNIQUE_ID}e" env=guardlynx_no_rid', old)
        self.assertTrue(old.endswith('CustomLog "logs/access_log" guardlynx'))
        new, _ = C.plan_apache("Listen 80\nCustomLog logs/a combined\n")
        self.assertIn("<IfModule headers_module>", new)
        self.assertEqual(C.plan_apache(new)[0], new)                                 # idempotent

    def test_customlog_any_case_keeps_env(self):
        new, n = C.apache_switch('customlog logs/v common env=!dontlog\nCustomLog logs/i "%h %t"\nTransferLog logs/t\n')
        self.assertEqual(n, 1)
        self.assertIn("CustomLog logs/v guardlynx env=!dontlog\n", new)
        self.assertIn('CustomLog logs/i "%h %t"', new)


HTTPD_CONF = """ServerRoot "%(d)s"
Listen 127.0.0.1:18481
Include conf.modules.d/*.conf
ServerName localhost
PidFile run/httpd.pid
ErrorLog "logs/error_log"
<IfModule log_config_module>
    LogFormat "%%h %%l %%u %%t \\"%%r\\" %%>s %%b" common
    CustomLog "logs/access_log" common
</IfModule>
IncludeOptional conf.d/*.conf
"""


@unittest.skipUnless(APACHE and MODS and os.path.exists(os.path.join(MODS or "", "mod_headers.so")), "Apache httpd not installed")
class ApacheReal(Tmp):
    """A RHEL-style tree (ServerRoot, conf.modules.d, conf.d) tested with the real httpd -t."""

    def tree(self):
        os.symlink(MODS, os.path.join(self.d, "modules"))
        for sub in ("logs", "run"):
            os.makedirs(os.path.join(self.d, sub))
        main = self.w("conf/httpd.conf", HTTPD_CONF % {"d": self.d})
        self.w("conf.modules.d/00-base.conf", "LoadModule mpm_event_module modules/mod_mpm_event.so\n"
               "LoadModule authz_core_module modules/mod_authz_core.so\n#LoadModule headers_module modules/mod_headers.so\n"
               "# LoadModule unique_id_module modules/mod_unique_id.so\n")
        self.w("conf.d/vhost.conf", "<VirtualHost *:18481>\n    ServerName v.example\n    CustomLog logs/v_access_log common\n"
               "    CustomLog \"|/usr/bin/rotatelogs x 86400\" common\n</VirtualHost>\n")
        self.patch(W, "procs", lambda m: [])
        self.patch(W, "which", lambda *a, **k: APACHE)
        return main

    def test_modules_switched_on_vhosts_switched_and_rolled_back(self):
        main = self.tree()
        names = ("conf/httpd.conf", "conf.modules.d/00-base.conf", "conf.d/vhost.conf")
        before = {f: self.r(f) for f in names}
        app = C.apm_configure({"component": "httpd", "action": "apply", "file": main})        # httpd means apache
        self.assertTrue(app["success"], app)
        self.assertEqual(app["component"], "apache")
        self.assertIn("Syntax OK", app["tested"]["output"])
        self.assertEqual(len(app["files"]), 3)
        self.assertIn("\nLoadModule headers_module modules/mod_headers.so\nLoadModule unique_id_module", self.r(names[1]))
        self.assertIn('CustomLog "logs/access_log" guardlynx', self.r(names[0]))
        self.assertIn("Include conf.modules.d/*.conf\n\n" + C.MARK + "\n" + C.APACHE_LOG_FORMAT, self.r(names[0]))
        v = self.r(names[2])
        self.assertIn("CustomLog logs/v_access_log guardlynx", v)
        self.assertIn('CustomLog "|/usr/bin/rotatelogs x 86400" guardlynx', v)                 # v9.6.8: a rotator's log is switched too
        self.assertTrue(any("mod_headers switched on" in n for n in app["notes"]))
        self.assertTrue(C.apm_configure({"component": "apache", "action": "preview", "file": main})["no_change"])
        rb = C.apm_configure({"component": "apache", "action": "rollback", "backups": app["files"], "main": main})
        self.assertTrue(rb["success"], rb)
        self.assertEqual(before, {f: self.r(f) for f in names})

    def test_failed_test_restores_every_file_and_leaves_no_backup(self):
        main = self.tree()
        names = ("conf/httpd.conf", "conf.modules.d/00-base.conf", "conf.d/vhost.conf")
        before = {f: self.r(f) for f in names}
        self.patch(W, "apache_block", lambda *a, **k: "ThisIsNotADirective on")
        app = C.apm_configure({"component": "apache", "action": "apply", "file": main})
        self.assertFalse(app["success"])
        self.assertEqual(app["status"], "failed_restored")
        self.assertIn("ThisIsNotADirective", app["error"])
        self.assertEqual(before, {f: self.r(f) for f in names})
        left = [f for _, _, fs in os.walk(self.d) for f in fs if "guardlynx" in f]
        self.assertEqual(left, [])


class ApacheLocate(Tmp):
    def test_running_process_with_d_and_f_wins(self):
        """Oracle HTTP Server / IBM HTTP Server / a second instance: -d and -f of the running process."""
        conf = self.w("inst/httpd.conf", "Listen 7777\nCustomLog logs/access_log common\n")
        exe = self.w("ohs/bin/httpd", "")
        calls = []

        def run(args, timeout=30.0, cwd=None, env=None):
            calls.append((list(args), env))
            if "-V" in args:
                return True, 'Server version: Oracle-HTTP-Server-12.2.1.4.0 (Unix)\nServer based on Apache/2.4.39\n -D HTTPD_ROOT="/x"'
            if "-M" in args:
                return True, "Loaded Modules:\n headers_module (shared)\n unique_id_module (shared)\n"
            return True, "Syntax OK"
        env = {"ORACLE_HOME": "/u01/oracle", "LD_LIBRARY_PATH": "/u01/oracle/lib"}
        self.patch(W, "run", run)
        self.patch(W, "procs", lambda m: [
            {"name": "httpd", "exe": exe, "cmdline": [exe, "-d", os.path.join(self.d, "inst"), "-f", conf, "-k", "start"],
             "cwd": "/", "env": env, "pid": 10, "ppid": 1},
            {"name": "httpd", "exe": exe, "cmdline": [exe], "cwd": "/", "env": env, "pid": 11, "ppid": 10}])
        ctx = W.apache_locate()
        self.assertEqual((ctx["main"], ctx["version"], ctx["ctl"]), (conf, "2.4.39", None))
        self.assertEqual(ctx["base"], [exe, "-d", os.path.join(self.d, "inst"), "-f", conf])
        app = C.apm_configure({"component": "ohs", "action": "apply", "reload": True})
        self.assertTrue(app["success"], app)
        self.assertEqual(app["file"], conf)
        self.assertIn(([exe, "-d", os.path.join(self.d, "inst"), "-f", conf, "-t"], env), calls)        # its own environment
        self.assertIn(([exe, "-d", os.path.join(self.d, "inst"), "-f", conf, "-k", "graceful"], env), calls)
        self.assertIn("CustomLog logs/access_log guardlynx", self.r("inst/httpd.conf"))

    def test_windows_restart_and_crlf(self):
        exe = self.w("Apache24/bin/httpd.exe", "")
        conf = self.w("Apache24/conf/httpd.conf", 'Define SRVROOT "c:/Apache24"\nListen 80\n#LoadModule headers_module modules/mod_headers.so\n'
                      "LoadModule log_config_module modules/mod_log_config.so\n#LoadModule unique_id_module modules/mod_unique_id.so\n"
                      'CustomLog "logs/access.log" common\n', newline="\r\n")
        calls = []

        def run(args, timeout=30.0, cwd=None, env=None):
            calls.append(list(args))
            if "-V" in args:
                return True, 'Server version: Apache/2.4.62 (Win64)\n -D HTTPD_ROOT="%s"\n -D SERVER_CONFIG_FILE="conf/httpd.conf"' % os.path.join(self.d, "Apache24")
            if "-M" in args:
                return True, "Loaded Modules:\n core_module (static)\n log_config_module (shared)\n"
            return True, "Syntax OK"
        self.patch(W, "IS_WIN", True)
        self.patch(W, "run", run)
        self.patch(W, "_win_service", lambda exe: "Apache2.4")
        self.patch(W, "procs", lambda m: [{"name": "httpd.exe", "exe": exe, "cmdline": [exe, "-k", "runservice"], "cwd": None,
                                           "env": None, "pid": 5, "ppid": 1}])
        app = C.apm_configure({"component": "apache", "action": "apply", "reload": True})
        self.assertTrue(app["success"], app)
        self.assertEqual(os.path.realpath(app["file"]), conf)
        self.assertEqual(app["reload_output"], "httpd -k restart -n Apache2.4")
        self.assertIn([exe, "-k", "restart", "-n", "Apache2.4"], calls)
        raw = self.r("Apache24/conf/httpd.conf")
        self.assertIn("\r\nLoadModule headers_module modules/mod_headers.so\r\n", raw)
        self.assertIn("\r\nLoadModule unique_id_module modules/mod_unique_id.so\r\n", raw)
        self.assertIn('CustomLog "logs/access.log" guardlynx\r\n', raw)
        self.assertEqual(raw.count("\n"), raw.count("\r\n"))


# ── Tomcat ─────────────────────────────────────────────────────────────────────────
SERVER_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Server port="8005" shutdown="SHUTDOWN">
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" />
    <!-- <Host name="commented" appBase="x"></Host> -->
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost"  appBase="webapps"
            unpackWARs="true" autoDeploy="true">
        <Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs"
               prefix="localhost_access_log" suffix=".txt"
               pattern="%h %l %u %t &quot;%r&quot; %s %b" />
      </Host>
      <Host name="second.example" appBase="apps2"/>
    </Engine>
  </Service>
</Server>
"""


class Tomcat(Tmp):
    def test_valve_in_every_host_existing_valve_kept(self):
        new, notes = W.plan_tomcat(SERVER_XML, "10.1.16")
        self.assertTrue(C.xml_check(new)[0], C.xml_check(new))
        self.assertEqual(new.count('prefix="apm_access"'), 2)
        self.assertIn('prefix="localhost_access_log"', new)
        self.assertIn("app_ms=%{ms}T rid=%{X-Request-ID}i", new)
        self.assertIn('<!-- <Host name="commented" appBase="x"></Host> -->', new)       # a commented Host is not a Host
        self.assertIn("added to 2 <Host>", notes[0])
        self.assertTrue(any("RESTART" in n for n in notes))
        self.assertEqual(W.plan_tomcat(new, "10.1.16")[0], new)                           # idempotent
        self.assertIn("app_ms=%D ", W.plan_tomcat(SERVER_XML, "8.0.53")[0])               # before 8.5: %D is milliseconds

    def test_found_through_the_running_jvm_apply_rollback_crlf(self):
        conf = self.w("base/conf/server.xml", SERVER_XML, newline="\r\n")
        self.w("home/RELEASE-NOTES", "  Apache Tomcat Version 9.0.93\n")
        self.patch(W, "TOMCAT_GLOBS", ())
        self.patch(W, "procs", lambda m: [{"name": "java", "exe": "/usr/bin/java", "pid": 3, "ppid": 1, "cwd": None, "env": None,
                                           "cmdline": ["java", "-Dcatalina.base=" + os.path.join(self.d, "base"),
                                                       "-Dcatalina.home=" + os.path.join(self.d, "home"),
                                                       "org.apache.catalina.startup.Bootstrap", "start"]}])
        pre = C.apm_configure({"component": "tomcat", "action": "preview"})
        self.assertTrue(pre["success"], pre)
        self.assertEqual((pre["file"], pre["detected"]), (conf, {"version": "9.0.93", "running": True}))
        app = C.apm_configure({"component": "tomcat", "action": "apply", "reload": True})
        self.assertTrue(app["success"], app)
        self.assertEqual(app["status"], "applied_restart_required")
        self.assertTrue(app["restart_required"]) and self.assertFalse(app["reloaded"])
        raw = self.r("base/conf/server.xml")
        self.assertEqual(raw.count('prefix="apm_access"'), 2)
        self.assertEqual(raw.count("\n"), raw.count("\r\n"))
        rb = C.apm_configure({"component": "tomcat", "action": "rollback", "file": conf, "backup_path": app["backup_path"]})
        self.assertTrue(rb["success"], rb)
        self.assertEqual(self.r("base/conf/server.xml"), SERVER_XML.replace("\n", "\r\n"))


# ── WildFly / JBoss ────────────────────────────────────────────────────────────────
UNDERTOW = """<server xmlns="urn:jboss:domain:19.0">
    <profile>
        <subsystem xmlns="urn:jboss:domain:logging:8.0"><host name="not-undertow"/></subsystem>
        <subsystem xmlns="urn:jboss:domain:undertow:12.0" default-server="default-server">
            <server name="default-server">
                <http-listener name="default" socket-binding="http" enable-http2="true"/>
                <https-listener name="https" socket-binding="https" record-request-start-time="false"/>
                <ajp-listener name="ajp" socket-binding="ajp" record-request-start-time="true"/>
                <host name="default-host" alias="localhost">
                    <location name="/" handler="welcome-content"/>
                    <http-invoker http-authentication-factory="application-http-authentication"/>
                </host>
                <host name="logged" alias="a.example">
                    <access-log prefix="acc." pattern="common" worker="default"/>
                </host>
                <host name="empty"/>
            </server>
        </subsystem>
    </profile>
</server>
"""
EAP6 = """<server xmlns="urn:jboss:domain:1.7"><profile>
    <subsystem xmlns="urn:jboss:domain:web:2.2" default-virtual-server="default-host" native="false">
        <connector name="http" protocol="HTTP/1.1" scheme="http" socket-binding="http"/>
        <virtual-server name="default-host" enable-welcome-root="true">
            <alias name="localhost"/>
        </virtual-server>
    </subsystem>
</profile></server>
"""


class JBoss(Tmp):
    def test_undertow_hosts_and_listeners(self):
        new, notes = W.plan_jboss(UNDERTOW)
        self.assertTrue(C.xml_check(new)[0], C.xml_check(new))
        self.assertEqual(new.count("app_ms=%D rid=%{i,X-Request-ID}"), 3)
        self.assertEqual(new.count('record-request-start-time="true"'), 3)
        self.assertNotIn('record-request-start-time="false"', new)
        self.assertIn('<access-log prefix="acc." pattern="%h %l %u %t &quot;%r&quot; %s %b app_ms=%D rid=%{i,X-Request-ID}" worker="default"/>', new)
        self.assertIn('<host name="not-undertow"/>', new)                                 # another subsystem is not touched
        self.assertIn("set on 3 host(s)", notes[0])
        self.assertIn("2 listener(s)", notes[1])
        self.assertTrue(any("RESTART" in n for n in notes))
        again, n2 = W.plan_jboss(new)
        self.assertEqual(again, new)
        self.assertIn("already", n2[0])

    def test_eap6_web_subsystem_and_wrong_file(self):
        new, notes = W.plan_jboss(EAP6)
        self.assertTrue(C.xml_check(new)[0])
        self.assertIn('prefix="access_log.log" rotate="false"', new)
        self.assertIn('<directory path="." relative-to="jboss.server.log.dir"/>', new)
        self.assertIn("app_ms=%D rid=%{X-Request-ID}i", new)
        self.assertEqual(W.plan_jboss(new)[0], new)
        r = C.apm_configure({"component": "wildfly", "action": "preview", "file": self.w("x.xml", "<server/>")})
        self.assertFalse(r["success"])
        self.assertIn("standalone.xml", r["error"])

    def test_found_through_the_running_jvm(self):
        conf = self.w("wf/standalone/configuration/standalone-full.xml", UNDERTOW)
        self.w("wf/standalone/configuration/standalone.xml", "<server/>")
        self.patch(W, "JBOSS_GLOBS", ())
        self.patch(W, "procs", lambda m: [{"name": "java", "exe": "/usr/bin/java", "pid": 3, "ppid": 1, "cwd": None, "env": None,
                                           "cmdline": ["java", "-D[Standalone]", "-Djboss.home.dir=" + os.path.join(self.d, "wf"),
                                                       "-jar", "jboss-modules.jar", "org.jboss.as.standalone",
                                                       "--server-config=standalone-full.xml"]}])
        for name in ("jboss", "wildfly", "eap"):
            pre = C.apm_configure({"component": name, "action": "preview"})
            self.assertTrue(pre["success"], pre)
            self.assertEqual(pre["file"], conf)
        app = C.apm_configure({"component": "jboss", "action": "apply"})
        self.assertTrue(app["success"] and app["restart_required"], app)
        self.assertEqual(app["tested"], {"ok": True, "output": "the XML is well-formed"})
        rb = C.apm_configure({"component": "jboss", "action": "rollback", "file": conf, "backup_path": app["backup_path"]})
        self.assertTrue(rb["success"], rb)
        self.assertEqual(self.r("wf/standalone/configuration/standalone-full.xml"), UNDERTOW)


class Misc(Tmp):
    def test_components_and_ascii(self):
        for c in ("tomcat", "wildfly", "jboss", "nginx", "apache", "weblogic"):
            self.assertIn(c, C.COMPONENTS)
        with open(W.__file__, "rb") as f:
            f.read().decode("ascii")                                                  # every message of the new module is ASCII
        self.assertFalse(C.apm_configure({"component": "iis", "action": "preview"})["success"])

    def test_backup_dir(self):
        main = os.path.join(self.d, "nginx.conf")
        f = os.path.join(self.d, "sites", "a")
        self.assertEqual(W.backup_dir(f, main, [os.path.join(self.d, "sites", "*")]), os.path.join(self.d, "guardlynx-backups"))
        self.assertEqual(W.backup_dir(f, main, [os.path.join(self.d, "sites", "*.conf")]), os.path.join(self.d, "sites"))
        self.assertEqual(W.backup_dir(main, main, []), self.d)

    def test_rollback_refuses_what_is_not_a_backup(self):
        f = self.w("a.conf", "x\n")
        notbak = self.w("b.conf", "y\n")
        r = C.apm_configure({"component": "tomcat", "action": "rollback", "backups": [{"file": f, "backup_path": notbak}]})
        self.assertFalse(r["success"])
        other = self.w("zzz.guardlynx-20260101-000000.bak", "y\n")
        r = C.apm_configure({"component": "tomcat", "action": "rollback", "backups": [{"file": f, "backup_path": other}]})
        self.assertFalse(r["success"])
        self.assertEqual(self.r("a.conf"), "x\n")


if __name__ == "__main__":
    unittest.main()
