"""v9.30.0 - the server-address tooling: a domain or IP for the server, and dynamic-DNS updates.

    cd src && python -m pytest tests/test_server_address9300.py -q

The three shell scripts run for real in a temporary RADIS folder. docker, systemctl, crontab and curl are
recording / scripted stand-ins on PATH, so nothing is installed and no network call leaves the machine.
"""
import os
import shutil
import subprocess
import sys
import types

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(SRC)


@pytest.fixture
def box(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("bash required")
    d = tmp_path / "radis"
    (d / "src" / "infra").mkdir(parents=True)
    shutil.copy(os.path.join(SRC, "infra", "I_setup.sh"), d / "src" / "infra" / "I_setup.sh")
    for f in ("set-address.sh", "ddns-update.sh", "install.sh", ".env.example"):
        shutil.copy(os.path.join(ROOT, f), d / f)
    (d / "docker-compose.yml").write_text("services: {}\n")
    binp = tmp_path / "bin"
    binp.mkdir()
    # a docker that records its calls and always succeeds; `compose version` must be 0 so the installer skips install
    (binp / "docker").write_text('#!/bin/bash\necho "docker $*" >> "$REC"\nexit 0\n')
    # a curl that returns a canned body per URL from a file the test writes, and records the request
    (binp / "curl").write_text(
        '#!/bin/bash\nargs="$*"\necho "curl $args" >> "$REC"\n'
        'url="${!#}"\n'
        'while read -r pfx body; do case "$url" in $pfx*) printf "%s" "$body"; exit 0;; esac; done < "$CURLMAP" 2>/dev/null\n'
        'exit 1\n')
    (binp / "systemctl").write_text('#!/bin/bash\necho "systemctl $*" >> "$REC"\nexit 0\n')
    (binp / "crontab").write_text('#!/bin/bash\necho "crontab $*" >> "$REC"\ncat >/dev/null 2>&1\nexit 0\n')
    # firewall tools: firewalld present and usable (records); iptables records; ufw declines so firewalld wins
    (binp / "firewall-cmd").write_text('#!/bin/bash\necho "firewall-cmd $*" >> "$REC"\n[ "$1" = --state ] && exit 0\nexit 0\n')
    (binp / "iptables").write_text('#!/bin/bash\necho "iptables $*" >> "$REC"\n[ "$1" = -C ] && exit 1\nexit 0\n')
    (binp / "ufw").write_text('#!/bin/bash\nexit 1\n')
    for n in ("docker", "curl", "systemctl", "crontab", "firewall-cmd", "iptables", "ufw"):
        (binp / n).chmod(0o755)
    rec = tmp_path / "rec.log"
    curlmap = tmp_path / "curlmap"
    curlmap.write_text("")
    env = {**os.environ, "PATH": f"{binp}:{os.environ['PATH']}", "REC": str(rec), "CURLMAP": str(curlmap),
           "RADIS_ALLOW_NONROOT": "1", "SYSTEMD_DIR": str(tmp_path / "systemd")}
    (tmp_path / "systemd").mkdir()

    def run(script, *args, inp=None):
        return subprocess.run(["bash", str(d / script), *args], cwd=str(d), env=env, capture_output=True, text=True,
                              input=inp, timeout=60)

    def envval(key):
        for line in (d / ".env").read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1]
        return None

    return types.SimpleNamespace(dir=d, run=run, env=envval, rec=rec, curlmap=curlmap,
                                 reclog=lambda: rec.read_text() if rec.exists() else "")


# ── I_setup.sh ────────────────────────────────────────────────────────────────
def test_install_with_a_domain(box):
    r = box.run("src/infra/I_setup.sh", "radis.example.com")
    assert r.returncode == 0, r.stderr + r.stdout
    assert box.env("MQTT_PUBLIC_HOST") == "radis.example.com"
    assert box.env("PUBLIC_BASE_URL") == "http://radis.example.com:8000"
    assert box.env("CORS_ORIGINS") == "http://radis.example.com:8000"
    assert box.env("SERVER_ADDRESS") == "radis.example.com" and box.env("SERVER_ADDRESS_KIND") == "domain"
    assert box.env("DDNS_DOMAIN") == "radis.example.com"
    assert box.env("APP_ENV") == "production"
    assert len(box.env("CRED_ENC_KEY")) > 20 and box.env("JWT_SECRET_KEY") != "dev-only-change-me-ASDFGHJKLLKJHGFDSA"
    assert "point an A record" in r.stdout.lower() or "point a" in r.stdout.lower()
    assert "ddns-update.sh install" in r.stdout
    assert oct(os.stat(box.dir / ".env").st_mode)[-3:] == "600"
    assert "docker compose up -d --build" in box.reclog()


def test_install_with_an_ip_warns_about_a_changing_ip(box):
    r = box.run("src/infra/I_setup.sh", "137.23.38.11")
    assert r.returncode == 0, r.stderr
    assert box.env("SERVER_ADDRESS_KIND") == "ip" and box.env("MQTT_PUBLIC_HOST") == "137.23.38.11"
    assert box.env("DDNS_DOMAIN") == ""                           # a domain field is empty for an IP install
    assert "domain" in r.stdout.lower()


def test_install_https_drops_the_port(box):
    assert box.run("src/infra/I_setup.sh", "radis.example.com", "--https").returncode == 0
    assert box.env("PUBLIC_BASE_URL") == "https://radis.example.com"
    assert box.env("CORS_ORIGINS") == "https://radis.example.com"
    assert box.env("COMPOSE_PROFILES") == "https"          # v9.35.0: --https turns on the Caddy profile


def test_install_https_serves_443_regardless_of_port(box):
    # v9.35.0: with the built-in Caddy proxy, --https always serves 443 - --port no longer changes the URL
    assert box.run("src/infra/I_setup.sh", "radis.example.com", "--https", "--port", "8443").returncode == 0
    assert box.env("PUBLIC_BASE_URL") == "https://radis.example.com"


def test_install_https_rejects_an_ip(box):
    # Let's Encrypt cannot certify a bare IP, so --https requires a domain
    assert box.run("src/infra/I_setup.sh", "203.0.113.9", "--https").returncode != 0


def test_install_strips_a_pasted_url_and_rejects_junk(box):
    assert box.run("src/infra/I_setup.sh", "https://radis.example.com:8000/app").returncode == 0
    assert box.env("MQTT_PUBLIC_HOST") == "radis.example.com"
    bad = box.run("src/infra/I_setup.sh", "--domain", "not a domain")
    assert bad.returncode != 0 and "not a valid domain" in bad.stderr


def test_install_auto_detects_the_public_ip(box):
    box.curlmap.write_text("https://api.ipify.org 203.0.113.55\n")
    r = box.run("src/infra/I_setup.sh")
    assert r.returncode == 0, r.stderr
    assert box.env("SERVER_ADDRESS") == "203.0.113.55" and box.env("SERVER_ADDRESS_KIND") == "ip"
    assert "203.0.113.55" in r.stdout


def test_install_keeps_an_existing_env(box):
    (box.dir / ".env").write_text("APP_ENV=production\nMQTT_PUBLIC_HOST=old.example.com\n")
    r = box.run("src/infra/I_setup.sh", "new.example.com")
    assert r.returncode == 0 and box.env("MQTT_PUBLIC_HOST") == "old.example.com"
    assert "leaving it untouched" in r.stdout and "set-address.sh" in r.stdout


# ── set-address.sh ────────────────────────────────────────────────────────────
def _installed(box, addr="radis.example.com"):
    assert box.run("src/infra/I_setup.sh", addr).returncode == 0
    box.rec.write_text("")


def test_set_address_switches_to_a_new_domain_and_restarts(box):
    _installed(box, "137.23.38.11")
    r = box.run("set-address.sh", "radis.example.com", "--yes")
    assert r.returncode == 0, r.stderr
    assert box.env("MQTT_PUBLIC_HOST") == "radis.example.com" and box.env("SERVER_ADDRESS_KIND") == "domain"
    assert box.env("PUBLIC_BASE_URL") == "http://radis.example.com:8000"
    assert "docker compose up -d" in box.reclog()
    assert any(p.name.startswith(".env.before-set-address.") for p in box.dir.iterdir())   # a backup was kept


def test_set_address_https_and_show(box):
    _installed(box)
    assert box.run("set-address.sh", "radis.example.com", "--https", "--yes").returncode == 0
    assert box.env("PUBLIC_BASE_URL") == "https://radis.example.com"
    show = box.run("set-address.sh", "--show")
    assert show.returncode == 0 and "radis.example.com" in show.stdout and "domain" in show.stdout


def test_set_address_refuses_junk_and_can_be_cancelled(box):
    _installed(box)
    bad = box.run("set-address.sh", "nope nope")
    assert bad.returncode != 0 and "not a valid domain" in bad.stderr
    cancel = box.run("set-address.sh", "other.example.com", inp="n\n")
    assert cancel.returncode != 0 and "cancelled" in cancel.stderr
    assert box.env("MQTT_PUBLIC_HOST") == "radis.example.com"             # unchanged


# ── ddns-update.sh ────────────────────────────────────────────────────────────
def _ddns(box, **kv):
    env = (box.dir / ".env").read_text().splitlines()
    keys = {k: v for k, v in (l.split("=", 1) for l in env if "=" in l)}
    keys.update(kv)
    (box.dir / ".env").write_text("\n".join(f"{k}={v}" for k, v in keys.items()) + "\n")


def test_ddns_generic_updates_only_when_the_ip_changes(box):
    _installed(box)
    _ddns(box, DDNS_DOMAIN="radis.example.com", DDNS_PROVIDER="generic", DDNS_UPDATE_URL="https://dyn.example/up?host=radis&ip={ip}")
    box.curlmap.write_text("https://api.ipify.org 203.0.113.9\nhttps://dyn.example good\n")
    r = box.run("ddns-update.sh", "run")
    assert r.returncode == 0, r.stderr
    assert "ip=203.0.113.9" in (box.dir / ".ddns-state").read_text() and "result=ok" in (box.dir / ".ddns-state").read_text()
    assert "https://dyn.example/up?host=radis&ip=203.0.113.9" in box.reclog()         # {ip} substituted
    box.rec.write_text("")
    r2 = box.run("ddns-update.sh", "run")                                              # same IP again
    assert r2.returncode == 0 and "unchanged" in r2.stdout
    assert "dyn.example" not in box.reclog()                                           # no provider call
    box.rec.write_text("")
    assert box.run("ddns-update.sh", "run", "--force").returncode == 0
    assert "dyn.example" in box.reclog()                                               # --force calls anyway


def test_ddns_cloudflare_puts_the_record(box):
    _installed(box)
    _ddns(box, DDNS_DOMAIN="radis.example.com", DDNS_PROVIDER="cloudflare", DDNS_CF_API_TOKEN="tok", DDNS_CF_ZONE_ID="zone1", DDNS_CF_RECORD_NAME="radis.example.com")
    box.curlmap.write_text('https://api.ipify.org 203.0.113.20\n'
                           'https://api.cloudflare.com {"result":[{"id":"0123456789abcdef0123456789abcdef"}],"success":true}\n')
    r = box.run("ddns-update.sh", "run")
    assert r.returncode == 0, r.stderr + r.stdout
    log = box.reclog()
    assert "api.cloudflare.com/client/v4/zones/zone1/dns_records/0123456789abcdef0123456789abcdef" in log
    assert "-X PUT" in log and "203.0.113.20" in log
    assert "result=ok" in (box.dir / ".ddns-state").read_text()


def test_ddns_needs_configuration(box):
    _installed(box, "137.23.38.11")
    r = box.run("ddns-update.sh", "run")
    assert r.returncode != 0 and "DDNS_DOMAIN is empty" in r.stderr
    _ddns(box, DDNS_DOMAIN="radis.example.com")
    r = box.run("ddns-update.sh", "run")
    assert r.returncode != 0 and "DDNS_PROVIDER is empty" in r.stderr


def test_ddns_reports_when_the_public_ip_cannot_be_found(box):
    _installed(box)
    _ddns(box, DDNS_DOMAIN="radis.example.com", DDNS_PROVIDER="generic", DDNS_UPDATE_URL="https://dyn.example/u")
    box.curlmap.write_text("")                                                         # every IP service fails
    r = box.run("ddns-update.sh", "run")
    assert r.returncode != 0 and "could not detect the public IP" in r.stderr


def test_ddns_status_and_install_sets_up_a_timer(box):
    _installed(box)
    _ddns(box, DDNS_DOMAIN="radis.example.com", DDNS_PROVIDER="generic", DDNS_UPDATE_URL="https://dyn.example/u")
    box.curlmap.write_text("https://api.ipify.org 203.0.113.9\nhttps://dyn.example ok\n")
    st = box.run("ddns-update.sh", "status")
    assert st.returncode == 0 and "radis.example.com" in st.stdout and "generic" in st.stdout
    ins = box.run("ddns-update.sh", "install")                                          # the test runs as root
    assert ins.returncode == 0, ins.stderr
    sysd = box.dir.parent / "systemd"
    assert (sysd / "radis-ddns.timer").exists() and "OnUnitActiveSec=5min" in (sysd / "radis-ddns.timer").read_text()
    assert "ExecStart" in (sysd / "radis-ddns.service").read_text()
    assert "enable --now radis-ddns.timer" in box.reclog()
    assert box.run("ddns-update.sh", "uninstall").returncode == 0
    assert not (sysd / "radis-ddns.timer").exists()


# ── install.sh (one command: stack + firewall) ────────────────────────────────
def test_install_one_command_brings_up_the_stack_and_opens_the_firewall(box):
    r = box.run("install.sh", "radis.example.com")
    assert r.returncode == 0, r.stderr + r.stdout
    assert box.env("MQTT_PUBLIC_HOST") == "radis.example.com"          # it ran the installer
    assert "docker compose up -d --build" in box.reclog()              # PG + MQTT + app come up together
    log = box.reclog()
    for port in ("8000", "1883", "8883"):
        assert f"firewall-cmd --permanent --add-port={port}/tcp" in log
    assert "firewall-cmd --reload" in log
    assert "/app/register" in r.stdout and "agent-tls.sh enable radis.example.com" in r.stdout
    assert "ddns-update.sh install" in r.stdout                        # domain -> dynamic-IP hint


def test_install_refuses_outside_the_radis_folder(tmp_path):
    shutil.copy(os.path.join(ROOT, "install.sh"), tmp_path / "install.sh")
    r = subprocess.run(["bash", str(tmp_path / "install.sh"), "x.example.com"], cwd=str(tmp_path),
                       env={**os.environ, "RADIS_ALLOW_NONROOT": "1"}, capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "unpacked RADIS folder" in r.stderr


# ── build-compiled.sh (source -> .so, no .py) ─────────────────────────────────
def test_compile_replaces_py_with_so_and_the_module_still_runs(tmp_path):
    if not shutil.which("cythonize"):
        pytest.skip("cythonize not installed")
    src = tmp_path / "app"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "__init__.py").write_text("")
    (src / "pkg" / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (src / "entry.py").write_text("from pkg.calc import add\n\ndef run():\n    return add(2, 3)\n")
    (src / "data.json").write_text('{"keep": true}')
    out = tmp_path / "out"
    r = subprocess.run(["bash", os.path.join(ROOT, "tools", "build-compiled.sh"), str(src), str(out)],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "compiled & stripped: 3" in r.stdout and "left as readable source: 0" in r.stdout
    # no .py remains, but the compiled modules are there and the non-code asset was kept
    assert list(out.rglob("*.py")) == []
    assert any(out.rglob("entry.*.so")) and any((out / "pkg").glob("calc.*.so"))
    assert (out / "data.json").read_text() == '{"keep": true}'
    # the stripped tree runs under a normal Python, proving the .so are real importable modules
    proof = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, '.'); import entry; print(entry.run())"],
                           cwd=str(out), capture_output=True, text=True, timeout=60)
    assert proof.returncode == 0 and proof.stdout.strip() == "5", proof.stderr
