"""v9.6.6 - APM web tier for nginx / Apache in containers and pods (collectors/apm_containers.py).

Unit tests build a container's file system and the runtime's log files in a temporary folder; the last
test runs against a REAL Docker container when a Docker daemon is reachable and the image
glx-nginx-test:1 exists (GLX_DOCKER_IT=1), and is skipped otherwise.

    cd agent && python -m pytest tests/test_apm_containers966.py -q
"""
import json
import os
import subprocess
import sys
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import apm_containers as AC              # noqa: E402
from collectors import apm_web as AW                     # noqa: E402

CID = "ab" * 32
LINE = '203.0.113.9 - - [17/Nov/2026:10:15:02 +0000] "GET /orders?id=7 HTTP/1.1" 200 512 "-" "curl/8.5"'
TIMED = LINE + ' 0.240 0.201 0.001 0.150 10.0.0.5:8080 7f3a21c2aa55bb66cc77dd88ee99ff00'
NGINX_CONF = """
user nginx;
events { worker_connections 64; }
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"';
    access_log /var/log/nginx/access.log main;
    include /etc/nginx/conf.d/*.conf;
    include sites/extra.conf;
}
"""
SITE_CONF = """
log_format guardlynx '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" '
                     '$request_time $upstream_response_time $upstream_connect_time $upstream_header_time $upstream_addr $request_id';
server { listen 80; server_name shop.example.in; access_log /data/logs/shop.log guardlynx; }
"""


def _w(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Paths(unittest.TestCase):
    def test_links_stay_inside_the_container(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            _w(root + "/etc/nginx/real.conf", "x")
            os.symlink("/etc/nginx/real.conf", root + "/etc/nginx/nginx.conf")          # absolute target: the CONTAINER's /etc
            os.symlink("../nginx/real.conf", root + "/etc/nginx/rel.conf")
            os.makedirs(root + "/var/log/nginx")
            os.symlink("/dev/stdout", root + "/var/log/nginx/access.log")
            self.assertEqual(AC.in_root(root, "/etc/nginx/nginx.conf"), root + "/etc/nginx/real.conf")
            self.assertEqual(AC.in_root(root, "/etc/nginx/rel.conf"), root + "/etc/nginx/real.conf")
            self.assertEqual(AC.in_root(root, "/etc/../../../etc/nginx/real.conf"), root + "/etc/nginx/real.conf")   # cannot climb out
            self.assertEqual(AC.link_target(root, "/var/log/nginx/access.log"), "/dev/stdout")
            self.assertIsNone(AC.link_target(root, "/etc/nginx/real.conf"))
            self.assertEqual(AC._glob_in(root, "/etc/nginx/*.conf"), ["/etc/nginx/nginx.conf", "/etc/nginx/real.conf", "/etc/nginx/rel.conf"])


class Decoders(unittest.TestCase):
    def test_docker_json(self):
        ok = json.dumps({"log": LINE + "\n", "stream": "stdout", "time": "2026-11-17T10:15:02.1Z"})
        self.assertEqual(AC.decode_docker(ok), LINE)
        self.assertIsNone(AC.decode_docker(json.dumps({"log": "2026/11/17 [error] x\n", "stream": "stderr"})))   # the error log is not an access line
        self.assertEqual(AC.decode_docker(json.dumps({"log": "e\n", "stream": "stderr"}), "stderr"), "e")
        for junk in ("", "not json", "{broken", json.dumps({"stream": "stdout"}), json.dumps({"log": 5, "stream": "stdout"})):
            self.assertIsNone(AC.decode_docker(junk))

    def test_cri_with_partial_lines(self):
        d = AC.decoder_for("cri")
        self.assertEqual(d(f"2026-11-17T10:15:02.123456789Z stdout F {LINE}"), LINE)
        self.assertIsNone(d("2026-11-17T10:15:02.2Z stderr F an error line"))
        self.assertIsNone(d(f"2026-11-17T10:15:03.1Z stdout P {LINE[:40]}"))               # a long line arrives in pieces
        self.assertEqual(d(f"2026-11-17T10:15:03.1Z stdout F {LINE[40:]}"), LINE)
        self.assertIsNone(d("garbage"))
        self.assertEqual(d("2026-11-17T10:15:04Z stdout F "), "")
        self.assertIsNone(AC.decoder_for(None))


class Processes(unittest.TestCase):
    PROCS = [{"pid": 100, "name": "nginx", "exe": "/usr/sbin/nginx", "ppid": 1},        # host master
             {"pid": 101, "name": "nginx", "exe": "/usr/sbin/nginx", "ppid": 100},      # its worker
             {"pid": 900, "name": "nginx", "exe": "/usr/sbin/nginx", "ppid": 880},      # container A master
             {"pid": 901, "name": "nginx", "exe": "/usr/sbin/nginx", "ppid": 900},
             {"pid": 950, "name": "httpd", "exe": "/usr/local/apache2/bin/httpd", "ppid": 940},   # container B
             {"pid": 20, "name": "sshd", "exe": "/usr/sbin/sshd", "ppid": 1}]

    @staticmethod
    def _of(pid):
        return {900: {"container_id": CID, "runtime": "docker"}, 901: {"container_id": CID, "runtime": "docker"},
                950: {"container_id": "cd" * 32, "runtime": "containerd", "pod_uid": "1-2-3"}}.get(pid)

    def test_host_and_container_servers_are_told_apart(self):
        f = AC.web_processes(self.PROCS, self._of)
        self.assertEqual(f["host"], {"nginx": {"engine": "nginx", "pid": 100, "exe_path": "/usr/sbin/nginx"}})
        self.assertEqual([(c["engine"], c["pid"], c["runtime"]) for c in f["containers"]], [("nginx", 900, "docker"), ("apache", 950, "containerd")])
        # the detector kept the container's nginx as "the" nginx: the host's own replaces it; the pod's Apache is not a host server
        det = [{"engine": "nginx", "pid": 900, "exe_path": "/usr/sbin/nginx", "source": "process"}, {"engine": "apache", "pid": 950, "exe_path": "/x/httpd", "source": "process"}]
        self.assertEqual([(s["engine"], s["pid"]) for s in AC.host_servers(det, f)], [("nginx", 100)])
        only = AC.web_processes(self.PROCS[2:], self._of)
        self.assertEqual(AC.host_servers(det, only), [])                                   # no host server at all: nothing is looked for on the host
        self.assertEqual(AC.host_servers(det, {"host": {}, "containers": []}), det)        # nothing known: unchanged


class Discovery(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.t = self.tmp.name
        self.root = f"{self.t}/proc/900/root"
        _w(self.root + "/etc/nginx/nginx.conf", NGINX_CONF)
        _w(self.root + "/etc/nginx/conf.d/shop.conf", SITE_CONF)
        _w(self.root + "/etc/nginx/sites/extra.conf", "# nothing\n")
        os.makedirs(self.root + "/var/log/nginx")
        os.symlink("/dev/stdout", self.root + "/var/log/nginx/access.log")                 # like the official image
        _w(self.root + "/data/logs/shop.log", "")
        self.docker = f"{self.t}/docker"
        self.jlog = f"{self.docker}/containers/{CID}/{CID}-json.log"
        _w(self.jlog, "")
        _w(f"{self.docker}/containers/{CID}/config.v2.json", json.dumps({"Name": "/shop-web", "Config": {"Image": "nginx:1.27"}}))
        self.env = mock.patch.dict(os.environ, {"APM_DOCKER_ROOT": self.docker})
        self.env.start()
        self.found = {"host": {}, "containers": [{"engine": "nginx", "pid": 900, "container_id": CID, "runtime": "docker", "pod_uid": None}]}

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_stdout_log_and_file_log_of_one_container(self):
        d = AC.discover(self.found, names_of=lambda pid: None, proc=f"{self.t}/proc")
        by = {x["key"]: x for x in d}
        self.assertEqual(sorted(by), ["container shop-web: /data/logs/shop.log", "container shop-web: /var/log/nginx/access.log"])
        out = by["container shop-web: /var/log/nginx/access.log"]
        self.assertEqual((out["file"], out["decoder"], out["stream"], out["error"]), (self.jlog, "docker-json", "stdout", None))
        m = out["parser"].meta
        self.assertEqual(m["container"], {"id": CID[:12], "name": "shop-web", "runtime": "docker", "label": "shop-web", "image": "nginx:1.27", "namespace": None,
                                          "pod": None, "pod_container": None, "kubernetes": False, "log_path": "/var/log/nginx/access.log", "via": "stdout"})
        self.assertEqual((m["conf_path"], m["file"], m["context"], out["parser"].name), ("/etc/nginx/nginx.conf", "/etc/nginx/nginx.conf", "http", "main"))
        f = by["container shop-web: /data/logs/shop.log"]
        self.assertEqual((f["file"], f["decoder"], f["site"], f["parser"].name), (self.root + "/data/logs/shop.log", None, "shop.example.in", "guardlynx"))
        self.assertEqual(f["parser"].meta["container"]["via"], "file")
        self.assertEqual(f["parser"].meta["file"], "/etc/nginx/conf.d/shop.conf")           # the included file, by its path IN the container

    def test_collector_reads_both_and_follows_a_recreated_container(self):
        events = []
        c = AW.ApmWebCollector(lambda e: events.append(e), {"agent_name": "t"})
        real = AC.discover
        with mock.patch.object(AC, "PROC", f"{self.t}/proc"):
            with mock.patch.object(AC, "discover", lambda procs: real(procs, names_of=lambda pid: None, proc=f"{self.t}/proc")):
                c._discover_containers(self.found)
                k_out, k_file = "container shop-web: /var/log/nginx/access.log", "container shop-web: /data/logs/shop.log"
                self.assertEqual(sorted(c.sources), sorted([k_out, k_file]))
                for s in c.sources.values():
                    s.read()                                                               # tail -F: start at the end
                with open(self.jlog, "a") as f:
                    f.write(json.dumps({"log": LINE + "\n", "stream": "stdout"}) + "\n")
                    f.write(json.dumps({"log": "2026/11/17 10:15:02 [error] upstream timed out\n", "stream": "stderr"}) + "\n")
                    f.write(json.dumps({"log": LINE + "\n", "stream": "stdout"}) + "\n")
                with open(self.root + "/data/logs/shop.log", "a") as f:
                    f.write(TIMED + "\n")
                for s in c.sources.values():
                    c._consume(s, s.read())
                so, sf = c.sources[k_out].status(), c.sources[k_file].status()
                self.assertEqual((so["status"], so["lines"], so["parsed"]), ("no_timing", 2, 2))        # the stderr line is not counted
                self.assertIn("This server runs in a container (shop-web)", so["hint"])
                self.assertIn("docker exec) is lost at its next restart", so["hint"])
                self.assertEqual((sf["status"], sf["lines"], sf["with_request_time"], sf["with_request_id"]), ("ok", 1, 1, 1))
                self.assertEqual(so["log_path"], k_out)
                # the container is recreated: new id, new pid; the log keeps its name and its counters
                cid2 = "ef" * 32
                root2 = f"{self.t}/proc/1200/root"
                os.rename(f"{self.t}/proc/900", f"{self.t}/proc/1200")
                _w(f"{self.docker}/containers/{cid2}/{cid2}-json.log", "")
                _w(f"{self.docker}/containers/{cid2}/config.v2.json", json.dumps({"Name": "/shop-web", "Config": {"Image": "nginx:1.27"}}))
                c._discover_containers({"host": {}, "containers": [{"engine": "nginx", "pid": 1200, "container_id": cid2, "runtime": "docker", "pod_uid": None}]})
                self.assertEqual(sorted(c.sources), sorted([k_out, k_file]))
                self.assertEqual(c.sources[k_out].file, f"{self.docker}/containers/{cid2}/{cid2}-json.log")
                self.assertEqual(c.sources[k_file].file, root2 + "/data/logs/shop.log")
                self.assertEqual(c.sources[k_out].lines, 2)
                # the container is removed: its logs are no longer listed
                c._discover_containers({"host": {}, "containers": []})
                self.assertEqual(c.sources, {})

    def test_kubernetes_pod_log_and_names(self):
        os.remove(self.jlog)
        os.remove(f"{self.docker}/containers/{CID}/config.v2.json")
        pods = f"{self.t}/var/log/pods/shop_web-7d9f-abcde_uid/nginx/0.log"
        _w(pods, "")
        link = f"{self.t}/var/log/containers/web-7d9f-abcde_shop_nginx-{CID}.log"
        os.makedirs(os.path.dirname(link))
        os.symlink(pods, link)
        real_glob = AC.glob.glob
        with mock.patch.object(AC.glob, "glob", lambda p: real_glob(self.t + p) if p.startswith("/var/log/containers/") else real_glob(p)):
            self.assertEqual(AC.runtime_names(CID), {"k8s_pod": "web-7d9f-abcde", "k8s_namespace": "shop", "k8s_container": "nginx", "container_name": "nginx"})
            found = {"host": {}, "containers": [{"engine": "nginx", "pid": 900, "container_id": CID, "runtime": "containerd", "pod_uid": "uid"}]}
            d = {x["key"]: x for x in AC.discover(found, names_of=lambda pid: None, proc=f"{self.t}/proc")}
        out = d["container shop/web-7d9f-abcde (nginx): /var/log/nginx/access.log"]
        self.assertEqual((out["file"], out["decoder"]), (os.path.realpath(pods), "cri"))
        cm = out["parser"].meta["container"]
        self.assertEqual((cm["kubernetes"], cm["namespace"], cm["pod"], cm["pod_container"]), (True, "shop", "web-7d9f-abcde", "nginx"))

    def test_unreadable_log_driver_is_explained(self):
        os.remove(self.jlog)                                                               # e.g. --log-driver journald
        d = {x["key"]: x for x in AC.discover(self.found, names_of=lambda pid: None, proc=f"{self.t}/proc")}
        out = d["container shop-web: /var/log/nginx/access.log"]
        self.assertIsNone(out["file"])
        self.assertIn("--log-driver json-file", out["error"])
        src = AW.LogSource("nginx", out["key"], out["parser"], None, file=out["key"], fixed_error=out["error"])
        self.assertEqual(src.read(), [])
        st = src.status()
        self.assertEqual(st["status"], "unreadable")
        self.assertIn("or write the access log to a file on a mounted volume", st["hint"])

    def test_apache_in_a_container(self):
        root = f"{self.t}/proc/950/root"
        _w(root + "/usr/local/apache2/conf/httpd.conf",
           'LogFormat "%h %l %u %t \\"%r\\" %>s %b" common\nCustomLog /proc/self/fd/1 common\nErrorLog /proc/self/fd/2\n')
        cid = "cd" * 32
        _w(f"{self.docker}/containers/{cid}/{cid}-json.log", "")
        d = AC.discover({"host": {}, "containers": [{"engine": "apache", "pid": 950, "container_id": cid, "runtime": "docker", "pod_uid": None}]},
                        names_of=lambda pid: {"container_name": "legacy-web", "container_runtime": "docker"}, proc=f"{self.t}/proc")
        self.assertEqual(len(d), 1)
        self.assertEqual((d[0]["key"], d[0]["decoder"], d[0]["server"]), ("container legacy-web: /proc/self/fd/1", "docker-json", "apache"))
        self.assertEqual(d[0]["parser"].meta["conf_path"], "/usr/local/apache2/conf/httpd.conf")


def _docker_ready():
    if os.environ.get("GLX_DOCKER_IT") != "1":
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", "glx-nginx-test:1"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_docker_ready(), "needs a Docker daemon with the image glx-nginx-test:1 (GLX_DOCKER_IT=1)")
class RealDocker(unittest.TestCase):
    """A real nginx container that logs to its standard output, like the official image."""
    NAME, PORT = "glx-apm-it", 18480

    def _get(self, path):
        return urllib.request.urlopen(f"http://127.0.0.1:{self.PORT}{path}", timeout=5).read()

    def _run(self, *extra):
        subprocess.run(["docker", "rm", "-f", self.NAME], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", self.NAME, "--network", "host", *extra, "glx-nginx-test:1"], check=True, capture_output=True)
        for _ in range(40):
            try:
                self._get("/up")
                return
            except OSError:
                time.sleep(0.25)
        self.fail("the container did not start")

    def tearDown(self):
        subprocess.run(["docker", "rm", "-f", self.NAME], capture_output=True)

    def test_untimed_then_the_permanent_change_then_a_restart(self):
        import tempfile
        self._run()
        c = AW.ApmWebCollector(lambda e: None, {"agent_name": "t"})
        c._discover()
        key = f"container {self.NAME}: /var/log/nginx/access.log"
        self.assertIn(key, c.sources)
        s = c.sources[key]
        self.assertTrue(s.file.endswith("-json.log"))
        s.read()
        self._get("/a?id=1")
        time.sleep(0.4)
        c._consume(s, s.read())
        st = s.status()
        self.assertEqual((st["status"], st["lines"], st["parsed"]), ("no_timing", 1, 1))
        self.assertEqual(st["config"]["container"]["name"], self.NAME)
        self.assertEqual(st["config"]["conf_path"], "/etc/nginx/nginx.conf")
        # the documented way: copy the file out, change it, mount it, recreate
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "nginx.conf")
            subprocess.run(["docker", "cp", f"{self.NAME}:/etc/nginx/nginx.conf", conf], check=True, capture_output=True)
            text = open(conf).read()
            fmt = ("    map $http_x_request_id $guardlynx_rid { default $http_x_request_id; \"\" $request_id; }\n"
                   "    log_format guardlynx '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" '\n"
                   "                         '$request_time $upstream_response_time $upstream_connect_time $upstream_header_time $upstream_addr $guardlynx_rid';\n")
            self.assertIn("    access_log /var/log/nginx/access.log;", text)
            open(conf, "w").write(text.replace("    access_log /var/log/nginx/access.log;", fmt + "    access_log /var/log/nginx/access.log guardlynx;"))
            os.chmod(conf, 0o644)
            self._run("-v", f"{conf}:/etc/nginx/nginx.conf:ro")
            old = s.file
            c._discover()
            s = c.sources[key]
            self.assertNotEqual(s.file, old)                                               # a new container, the same log
            s.read()
            for i in range(3):
                self._get(f"/b{i}")
            time.sleep(0.4)
            c._consume(s, s.read())
            st = s.status()
            self.assertEqual((st["status"], st["format"], st["with_request_time"], st["with_request_id"]), ("ok", "guardlynx", 3, 3))
            self.assertIsNone(st["hint"])
            # a plain restart keeps the mounted file: still timed
            subprocess.run(["docker", "restart", self.NAME], check=True, capture_output=True)
            time.sleep(1.5)
            c._discover()
            s = c.sources[key]
            s.read()
            self._get("/c")
            time.sleep(0.4)
            c._consume(s, s.read())
            self.assertEqual(s.status()["status"], "ok")
        subprocess.run(["docker", "rm", "-f", self.NAME], capture_output=True)
        c._discover()
        self.assertNotIn(key, c.sources)


if __name__ == "__main__":
    unittest.main()
