"""Agent backups (collectors/backup_agent.py, collectors/backup_crypt.py).

    cd agent && python -m pytest tests/test_backup_agent.py -q

Dump command construction per database with FAKE tools on PATH (pg_dump, mysqldump, mongodump, expdp,
rman): the password never appears on a command line, the secret file the tool reads is 0600 and is
deleted afterwards; tar.gz / zip archives with excludes; the free-space pre-check; uploads to a local
HTTP server (byte ranges, Content-Length not chunked, Content-MD5, a 500 retried, a 403 not retried);
encryption round trip and the three copies of the crypto module being identical; status after a
restart (status.json); cancel deletes the staging folder; every log line is ASCII.
"""
import base64
import gzip
import hashlib
import http.server
import json
import os
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import backup_agent as BA      # noqa: E402
from collectors import backup_crypt as C       # noqa: E402
from utils import commands as REG              # noqa: E402

LINUX = sys.platform.startswith("linux")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SECRET = "S3cr3t:pa\\ss\"word"


def _fake_tool(bindir: str, name: str, body: str) -> str:
    """A fake tool: records argv, the secret file it was given and that file's mode, then runs `body` (sh)."""
    path = os.path.join(bindir, name)
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n"
                 f'echo "$@" > "{bindir}/{name}.argv"\n'
                 f'env > "{bindir}/{name}.env"\n'
                 "for a in \"$@\"; do case \"$a\" in --defaults-extra-file=*|--config=*|parfile=*) f=\"${a#*=}\";; esac; done\n"
                 '[ -n "$PGPASSFILE" ] && f="$PGPASSFILE"\n'
                 f'if [ -n "$f" ]; then cp "$f" "{bindir}/{name}.secret"; stat -c %a "$f" > "{bindir}/{name}.mode"; fi\n'
                 + body + "\n")
    os.chmod(path, 0o755)
    return path


def _wait(job_id, states=("ready", "failed", "cancelled", "batch_done"), timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        st = BA.backup_status({"job_id": job_id})
        if st.get("state") in states:
            return st
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} stuck: {BA.backup_status({'job_id': job_id})}")


@unittest.skipUnless(LINUX, "fake tools are POSIX shell scripts")
class DumpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.staging = os.path.join(self.tmp, "staging")
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = self.bin + os.pathsep + self.old_path
        self._est = BA.estimate_db
        BA.estimate_db = lambda *a, **k: 1024     # no live database here

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        BA.estimate_db = self._est
        BA.JOBS.clear()

    def _run(self, job, source, options=None, credential=None):
        src = {"staging_dir": self.staging, "host": "10.0.0.5", "port": 5432, "dbname": "orders", "tool_path": self.bin, **source}
        r = BA.backup_run({"job_id": job, "kind": "database", "source": src, "options": options or {"level": 6},
                           "credential": credential or {"user": "backup_user", "password": SECRET}})
        self.assertTrue(r["success"], r)
        return _wait(job)

    def _assert_secret_hygiene(self, name):
        argv = open(os.path.join(self.bin, f"{name}.argv")).read()
        self.assertNotIn("S3cr3t", argv, "password on the command line")
        self.assertNotIn("S3cr3t", open(os.path.join(self.bin, f"{name}.env")).read().replace("PGPASSFILE", ""))
        self.assertEqual(open(os.path.join(self.bin, f"{name}.mode")).read().strip(), "600")
        secret = open(os.path.join(self.bin, f"{name}.secret")).read()
        leftover = [f for f in os.listdir(os.path.join(self.staging, os.listdir(self.staging)[0]))
                    if f in ("pgpass", "client.cnf", "mongodump.yaml", "expdp.par")]
        self.assertEqual(leftover, [], "secret file left in staging")
        return argv, secret

    def test_pg_dump(self):
        _fake_tool(self.bin, "pg_dump", 'for a in "$@"; do [ "$prev" = "-f" ] && printf PGDMP-fake > "$a"; prev="$a"; done')
        st = self._run("glx-1", {"engine": "postgresql", "method": "pg_dump", "service_name": "orders-pg"})
        self.assertEqual(st["state"], "ready", st)
        argv, secret = self._assert_secret_hygiene("pg_dump")
        self.assertIn("-Fc -Z6 -h 10.0.0.5 -p 5432 -U backup_user -d orders -f", argv)
        self.assertIn("--no-password", argv)
        self.assertEqual(secret, '10.0.0.5:5432:*:backup_user:S3cr3t\\:pa\\\\ss"word\n')   # pgpass escaping of : and \
        a = st["artifact"]
        self.assertEqual(a["name"], "orders.dump")
        self.assertEqual(a["sha256"], hashlib.sha256(b"PGDMP-fake").hexdigest())
        self.assertNotIn("path", a)
        for e in st["log"]:
            e["detail"].encode("ascii")

    def test_mysqldump_gzip_and_defaults_file_first(self):
        _fake_tool(self.bin, "mysqldump", "echo 'CREATE TABLE t (id int);'")
        st = self._run("glx-2", {"engine": "mysql", "method": "mysqldump", "service_name": "m", "databases": ["shop", "crm"]})
        self.assertEqual(st["state"], "ready", st)
        argv, secret = self._assert_secret_hygiene("mysqldump")
        self.assertTrue(argv.startswith("--defaults-extra-file="), argv)            # must be the first option
        self.assertIn("--single-transaction --quick --routines --triggers --events --hex-blob", argv)
        self.assertTrue(argv.strip().endswith("--databases shop crm"))
        self.assertIn('password="S3cr3t:pa\\\\ss\\"word"', secret)
        self.assertIn('host="10.0.0.5"', secret)
        d = os.path.join(self.staging, "glx-2", "mysqldump.sql.gz")
        self.assertEqual(gzip.open(d).read(), b"CREATE TABLE t (id int);\n")

    def test_mongodump_config_file(self):
        _fake_tool(self.bin, "mongodump", 'for a in "$@"; do case "$a" in --archive=*) printf x > "${a#--archive=}";; esac; done')
        st = self._run("glx-3", {"engine": "mongodb", "method": "mongodump", "service_name": "mg", "port": 27017, "databases": ["app"]})
        self.assertEqual(st["state"], "ready", st)
        argv, secret = self._assert_secret_hygiene("mongodump")
        self.assertIn("--gzip", argv)
        self.assertIn("--username backup_user", argv)
        self.assertIn("--db app", argv)
        self.assertEqual(json.loads(secret.split(":", 1)[1]), SECRET)                # YAML double-quoted == JSON string

    def test_expdp_parfile_and_files_moved(self):
        dpdir = os.path.join(self.tmp, "dpdump")
        os.makedirs(dpdir)
        _fake_tool(self.bin, "expdp", f'printf DMP > "{dpdir}/glx_glx-4_01.dmp"; printf LOG > "{dpdir}/glx_glx-4.log"')
        st = self._run("glx-4", {"engine": "oracle", "method": "expdp", "service_name": "ORCLPDB", "port": 1521, "expdp_mode": "schemas",
                                 "schemas": ["hr", "sales"], "oracle_directory_path": dpdir})
        self.assertEqual(st["state"], "ready", st)
        argv, secret = self._assert_secret_hygiene("expdp")
        self.assertEqual(argv.strip().split("=")[0], "parfile")
        self.assertIn("userid='backup_user/\"S3cr3t:pa\\ssword\"@//10.0.0.5:1521/ORCLPDB'", secret)
        self.assertIn("schemas=HR,SALES", secret)
        self.assertIn("directory=DATA_PUMP_DIR", secret)
        self.assertEqual(os.listdir(dpdir), [])                                       # moved into staging
        names = tarfile.open(os.path.join(self.staging, "glx-4", "expdp.tar.gz")).getnames()
        self.assertEqual(sorted(os.path.basename(n) for n in names), ["glx_glx-4.log", "glx_glx-4_01.dmp"])

    def test_rman_os_auth(self):
        _fake_tool(self.bin, "rman", f'cp "${{3#cmdfile=}}" "{self.bin}/rman.script"; '
                                     'd=$(dirname "${3#cmdfile=}")/rman; printf piece > "$d/piece1"')
        BA_geteuid = getattr(os, "geteuid", None)
        os.geteuid = lambda: 1000                                # not root -> no runuser wrapper here
        try:
            st = self._run("glx-5", {"engine": "oracle", "method": "rman", "service_name": "ORCL", "oracle_sid": "ORCL"})
        finally:
            os.geteuid = BA_geteuid
        self.assertEqual(st["state"], "ready", st)
        argv = open(os.path.join(self.bin, "rman.argv")).read()
        self.assertTrue(argv.startswith("target / cmdfile="))
        self.assertNotIn("S3cr3t", argv)
        script = open(os.path.join(self.bin, "rman.script")).read()
        self.assertIn("BACKUP AS COMPRESSED BACKUPSET DATABASE PLUS ARCHIVELOG;", script)
        self.assertIn("BACKUP CURRENT CONTROLFILE", script)
        self.assertIn("ORACLE_SID=ORCL", open(os.path.join(self.bin, "rman.env")).read())
        self.assertEqual(BA.build_rman("/u01/bin/rman", "/s/c.rman", "/s/r.log", "oracle")[0:1], ["/u01/bin/rman"] if os.geteuid() != 0
                         else [BA.shutil.which("runuser") or "/sbin/runuser"])

    def test_tool_failure_and_missing_tool(self):
        _fake_tool(self.bin, "pg_dump", 'echo "pg_dump: error: connection to server failed: FATAL:  password authentication failed" >&2; exit 1')
        st = self._run("glx-6", {"engine": "postgresql", "method": "pg_dump", "service_name": "x"})
        self.assertEqual(st["state"], "failed")
        self.assertIn("exited with code 1", st["error"])
        self.assertIn("password authentication failed", st["error"])
        self.assertNotIn("S3cr3t", json.dumps(st))
        r = BA.backup_run({"job_id": "glx-7", "kind": "database", "source": {"engine": "mongodb", "method": "mongodump", "service_name": "x",
                                                                              "staging_dir": self.staging, "host": "h"}})
        self.assertFalse(r["success"])
        self.assertIn("mongodump not found", r["error"])
        self.assertIn("install the client tools or set the tool path", r["error"])

    def test_free_space_precheck(self):
        _fake_tool(self.bin, "pg_dump", "true")
        BA.estimate_db = lambda *a, **k: 10 ** 15            # a petabyte database
        r = BA.backup_run({"job_id": "glx-8", "kind": "database", "source": {"engine": "postgresql", "method": "pg_dump", "service_name": "x",
                                                                              "staging_dir": self.staging, "host": "h", "tool_path": self.bin},
                           "credential": {"user": "u", "password": "p"}})
        self.assertFalse(r["success"])
        self.assertIn("not enough free space", r["error"])
        self.assertIn("x 0.6 (pg_dump)", r["error"])
        r = BA.backup_run({"job_id": "glx-9", "kind": "database", "source": {"engine": "postgresql", "method": "pg_dump", "service_name": "x",
                                                                              "staging_dir": self.staging, "host": "h", "min_free_gb": 0.001, "tool_path": self.bin},
                           "credential": {"user": "u", "password": "p"}})
        self.assertTrue(r["success"], r)
        _wait("glx-9")

    def test_status_after_restart_and_cancel_cleanup(self):
        _fake_tool(self.bin, "pg_dump", "sleep 30")
        r = BA.backup_run({"job_id": "glx-10", "kind": "database", "source": {"engine": "postgresql", "method": "pg_dump", "service_name": "x",
                                                                               "staging_dir": self.staging, "host": "h", "tool_path": self.bin},
                           "credential": {"user": "u", "password": "p"}})
        self.assertTrue(r["success"])
        time.sleep(0.5)
        job = BA.JOBS.pop("glx-10")                          # "the agent restarted": only status.json is left
        st = BA.backup_status({"job_id": "glx-10", "staging_dir": self.staging})
        self.assertEqual(st["state"], "failed")
        self.assertIn("interrupted: the agent restarted", st["error"])
        BA.JOBS["glx-10"] = job
        c = BA.backup_cancel({"job_id": "glx-10"})
        self.assertEqual(c["state"], "cancelled")
        self.assertFalse(os.path.exists(os.path.join(self.staging, "glx-10")))
        self.assertEqual(BA.backup_status({"job_id": "glx-10", "staging_dir": self.staging})["state"], "unknown")


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        root = os.path.join(self.tmp, "domain")
        for rel in ("config/config.xml", "servers/AdminServer/tmp/x.tmp", "servers/AdminServer/logs/a.log",
                    "servers/AdminServer/security/boot.properties", "edit.lok", "lib/app.jar"):
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(rel)
        self.root = root
        self.ex = ["servers/*/tmp/*", "servers/*/logs/*", "*.lok"]

    def _names(self, names):
        return sorted(n.split("domain/", 1)[1] for n in names if "domain/" in n)

    def test_tar_gz_with_excludes(self):
        r = BA.make_archive([self.root], self.ex, os.path.join(self.tmp, "out"), "tar.gz")
        self.assertEqual(self._names(tarfile.open(r["path"]).getnames()),
                         ["config/config.xml", "lib/app.jar", "servers/AdminServer/security/boot.properties"])
        self.assertEqual(r["files"], 3)

    def test_zip_with_excludes(self):
        r = BA.make_archive([self.root], self.ex, os.path.join(self.tmp, "out"), "zip")
        self.assertTrue(r["path"].endswith(".zip"))
        self.assertEqual(self._names(zipfile.ZipFile(r["path"]).namelist()),
                         ["config/config.xml", "lib/app.jar", "servers/AdminServer/security/boot.properties"])

    def test_app_backup_command_with_quiesce(self):
        if not LINUX:
            self.skipTest("sh quiesce commands")
        staging = os.path.join(self.tmp, "st")
        mark = os.path.join(self.tmp, "quiesced")
        r = BA.backup_run({"job_id": "glx-app", "kind": "app", "options": {"encrypt": True, "key_b64": base64.b64encode(b"k" * 32).decode()},
                           "source": {"paths": [self.root, "/does/not/exist"], "excludes": self.ex, "staging_dir": staging,
                                      "quiesce_before": f"touch {mark}", "quiesce_after": f"rm {mark}"}})
        self.assertTrue(r["success"], r)
        st = _wait("glx-app")
        self.assertEqual(st["state"], "ready", st)
        self.assertFalse(os.path.exists(mark))
        a = st["artifact"]
        self.assertTrue(a["name"].endswith(".tar.gz.enc") and a["encrypted"])
        log = " ".join(e["step"] + " " + e["detail"] for e in st["log"])
        self.assertIn("path not found, skipped: /does/not/exist", log)
        self.assertIn("quiesce after", log)
        out = os.path.join(self.tmp, "dec.tar.gz")
        C.decrypt_file(os.path.join(staging, "glx-app", a["name"]), out, b"k" * 32)
        self.assertEqual(len(self._names(tarfile.open(out).getnames())), 3)
        self.assertNotIn("key_b64", json.dumps(BA.JOBS["glx-app"].get("options") or {}))   # the key is dropped after use
        BA.backup_cancel({"job_id": "glx-app", "cleanup_only": True})
        self.assertFalse(os.path.exists(os.path.join(staging, "glx-app")))


class _Up(http.server.BaseHTTPRequestHandler):
    got = {}
    fail = {}
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_PUT(self):
        n = int(self.path.rsplit("=", 1)[-1])
        if self.headers.get("Transfer-Encoding"):
            self.send_response(411)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        codes = _Up.fail.get(n)
        if codes:
            code = codes.pop(0)
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.headers.get("Content-MD5") != base64.b64encode(hashlib.md5(body).digest()).decode():
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        _Up.got[n] = (body, self.headers.get("x-amz-server-side-encryption"))
        self.send_response(200)
        self.send_header("ETag", '"%s"' % hashlib.md5(body).hexdigest())
        self.send_header("Content-Length", "0")
        self.end_headers()


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Up)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}/obj?partNumber="
        _Up.got, _Up.fail = {}, {}
        self.tmp = tempfile.mkdtemp()
        self.data = os.urandom(3 * 1024 * 1024 + 77)
        self.path = os.path.join(self.tmp, "a.dump")
        with open(self.path, "wb") as fh:
            fh.write(self.data)
        BA.JOBS["glx-up"] = {"id": "glx-up", "state": "ready", "dir": self.tmp, "log": [], "parts": {}, "bytes_done": 0,
                             "cancel": threading.Event(), "artifact": {"path": self.path, "size": len(self.data), "name": "a.dump"}}
        self._sleep = time.sleep

    def tearDown(self):
        self.srv.shutdown()
        BA.JOBS.clear()

    def test_parts_retry_and_refusal(self):
        mb = 1024 * 1024
        parts = [{"n": n, "offset": (n - 1) * mb, "length": min(mb, len(self.data) - (n - 1) * mb), "method": "PUT",
                  "url": self.base + str(n), "headers": {"x-amz-server-side-encryption": "AES256"}} for n in (1, 2, 3, 4)]
        _Up.fail = {2: [500], 4: [403]}
        BA.PART_TRIES_SLEEP = None
        orig = BA.upload_part

        def fast(job, part, path, md5, http=None, sleep=None):
            return orig(job, part, path, md5, http, sleep=lambda s: None)
        BA.upload_part = fast
        try:
            r = BA.backup_upload({"job_id": "glx-up", "parts": parts, "threads": 3, "md5": True})
            self.assertTrue(r["success"], r)
            st = _wait("glx-up", ("batch_done", "failed"))
        finally:
            BA.upload_part = orig
        self.assertEqual(st["state"], "batch_done", st)
        p = st["parts"]
        self.assertTrue(p["1"]["ok"] and p["2"]["ok"] and p["3"]["ok"])
        self.assertEqual(p["2"]["attempts"], 2)                         # 500 -> retried
        self.assertEqual((p["4"]["ok"], p["4"]["status"], p["4"]["attempts"]), (False, 403, 1))   # expired URL: the server re-signs
        self.assertEqual(p["1"]["etag"], '"%s"' % hashlib.md5(self.data[:mb]).hexdigest())
        self.assertEqual(b"".join(_Up.got[n][0] for n in (1, 2, 3)), self.data[:3 * mb])
        self.assertEqual(_Up.got[1][1], "AES256")
        # a second batch with only the refused part
        r = BA.backup_upload({"job_id": "glx-up", "parts": [{**parts[3], "url": self.base + "4"}], "md5": True})
        st = _wait("glx-up", ("batch_done", "failed"))
        self.assertEqual(list(st["parts"]), ["4"])                      # status carries the current batch only
        self.assertTrue(st["parts"]["4"]["ok"])
        self.assertEqual(_Up.got[4][0], self.data[3 * mb:])

    def test_refuses_ranges_outside_the_file(self):
        r = BA.backup_upload({"job_id": "glx-up", "parts": [{"n": 1, "offset": 0, "length": len(self.data) + 1, "url": "http://x"}]})
        self.assertFalse(r["success"])


class CryptoTests(unittest.TestCase):
    def test_three_identical_copies(self):
        a = open(os.path.join(ROOT, "agent", "collectors", "backup_crypt.py"), "rb").read()
        self.assertEqual(a, open(os.path.join(ROOT, "src", "backup", "cryptfile.py"), "rb").read())
        self.assertEqual(a, open(os.path.join(ROOT, "tools", "backup-decrypt.py"), "rb").read())
        a.decode("ascii")

    def test_round_trip_tamper_and_wrong_key(self):
        import io
        key = C.new_key()
        for n in (0, 1, 100, C.CHUNK, C.CHUNK + 1):
            data = os.urandom(n)
            out = io.BytesIO()
            r = C.encrypt_stream(io.BytesIO(data), out, key, chunk=C.CHUNK)
            self.assertEqual(r["sha256"], hashlib.sha256(out.getvalue()).hexdigest())
            back = io.BytesIO()
            C.decrypt_stream(io.BytesIO(out.getvalue()), back, key)
            self.assertEqual(back.getvalue(), data)
        enc = io.BytesIO()
        C.encrypt_stream(io.BytesIO(os.urandom(3000)), enc, key, chunk=1024)
        raw = enc.getvalue()
        with self.assertRaises(C.CryptError):
            C.decrypt_stream(io.BytesIO(raw[:-1040]), io.BytesIO(), key)        # a chunk dropped
        bad = bytearray(raw)
        bad[100] ^= 1
        with self.assertRaises(C.CryptError):
            C.decrypt_stream(io.BytesIO(bytes(bad)), io.BytesIO(), key)
        with self.assertRaises(C.CryptError) as e:
            C.decrypt_stream(io.BytesIO(raw), io.BytesIO(), C.new_key())
        self.assertIn("wrong key", str(e.exception))
        self.assertEqual(C.load_key("# key id x\nGLXKEY1:" + base64.b64encode(key).decode()), key)


class RegistryTests(unittest.TestCase):
    def test_commands_registered(self):
        REG.load()
        for c in ("backup_run", "backup_upload", "backup_status", "backup_cancel"):
            self.assertIn(c, REG.REGISTRY)
        r = REG.dispatch("backup_run", {"job_id": "bad id!", "kind": "app"})
        self.assertFalse(r["success"])

    def test_tool_lookup_is_os_aware(self):
        dirs = BA.tool_dirs("pg_dump", {})
        if os.name == "nt":
            self.assertTrue(all(":\\" in d for d in dirs))
        else:
            self.assertFalse(any(":\\" in d for d in dirs))
            self.assertNotIn("C:", BA.default_staging())


if __name__ == "__main__":
    unittest.main()
