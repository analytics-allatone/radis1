"""v9.31.0 - the one-command, download-and-go install: make-release.sh builds hostable artifacts (compiled
image + runtime bundle + client installer), and the generated install.sh downloads and starts everything.

    cd src && python -m pytest tests/test_oneclick9310.py -q

Docker is a recording stub; the "download" is a real curl over file://; tar is real. So the whole client flow
runs for real except the actual image build/load (no Docker daemon here).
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
def repo(tmp_path):
    for t in ("bash", "tar", "gzip", "curl"):
        if not shutil.which(t):
            pytest.skip(f"{t} required")
    r = tmp_path / "repo"
    (r / "tools").mkdir(parents=True)
    (r / "src" / "binaries").mkdir(parents=True)
    # real files make-release needs
    for f in ("Dockerfile", "Dockerfile.compiled", "Dockerfile.nuitka", "docker-compose.yml", ".env.example",
              "update.sh", "agent-tls.sh", "set-address.sh", "ddns-update.sh", "verify-no-source.sh", "Caddyfile"):
        shutil.copy(os.path.join(ROOT, f), r / f)
    for f in ("prod-setup.sh", "make-release.sh", "client-install.sh.tmpl", "fix-binaries-perms.sh"):
        shutil.copy(os.path.join(ROOT, "tools", f), r / "tools" / f)
    (r / "scripts").mkdir()                                   # v9.32.0 host fingerprint helper
    shutil.copy(os.path.join(ROOT, "scripts", "radis-machine-id.sh"), r / "scripts" / "radis-machine-id.sh")
    shutil.copytree(os.path.join(SRC, "infra", "postgres"), r / "src" / "infra" / "postgres")
    shutil.copytree(os.path.join(SRC, "infra", "mosquitto"), r / "src" / "infra" / "mosquitto")
    (r / "src" / "binaries" / "linux_agent").write_bytes(b"ELF-stub-agent")
    (r / "src" / "binaries" / "window_agent.exe").write_bytes(b"MZ-placeholder")  # tiny placeholder (no real Windows build here)
    (r / "src" / "binaries" / "releases").mkdir()
    (r / "src" / "binaries" / "releases" / "uploaded_build.bin").write_bytes(b"x")
    # a Python source file that must NEVER end up in the shipped bundle
    (r / "src" / "secret_logic.py").write_text("SECRET = 'do-not-ship-this-source'\n")

    binp = tmp_path / "bin"
    binp.mkdir()
    (binp / "docker").write_text(
        '#!/bin/bash\necho "docker $*" >> "$REC"\n'
        'case "$1 $2" in\n'
        '  "compose version") exit 0;;\n'
        '  "save"*|"save ") printf "FAKE-IMAGE-BYTES";;\n'
        '  "load"*) cat >/dev/null; echo "Loaded image: sentinel-application";;\n'
        '  "run "*)\n'                                # v9.38.2 Nuitka image checks + Cython source-verify
        '    for a in "$@"; do case "$a" in\n'
        '      *radis_main.bin*) echo yes; exit 0;;\n'  # native binary present
        '      *.py*) echo 0; exit 0;;\n'               # 0 readable .py in the image
        '    esac; done\n'
        '    case " $* " in *" -d "*) exit 0;; esac\n'  # detached boot test -> empty cid -> skipped
        '    echo 0;;\n'
        '  "inspect"*) echo healthy;;\n'              # v9.35.9 wait_healthy: app reports healthy at once
        'esac\nexit 0\n')
    (binp / "firewall-cmd").write_text('#!/bin/bash\necho "firewall-cmd $*" >> "$REC"\nexit 0\n')
    (binp / "ufw").write_text('#!/bin/bash\nexit 1\n')
    (binp / "iptables").write_text('#!/bin/bash\necho "iptables $*" >> "$REC"\n[ "$1" = -C ] && exit 1\nexit 0\n')
    for n in ("docker", "firewall-cmd", "ufw", "iptables"):
        (binp / n).chmod(0o755)
    rec = tmp_path / "rec.log"
    env = {**os.environ, "PATH": f"{binp}:{os.environ['PATH']}", "REC": str(rec), "RADIS_ALLOW_NONROOT": "1"}
    return types.SimpleNamespace(dir=r, env=env, rec=rec, tmp=tmp_path,
                                 reclog=lambda: rec.read_text() if rec.exists() else "")


def test_make_release_builds_artifacts_without_leaking_source(repo):
    host = repo.tmp / "host"
    r = subprocess.run(["bash", "tools/make-release.sh", "9.31.0", f"file://{host}", "--out", str(host)],
                       cwd=str(repo.dir), env=repo.env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr + r.stdout
    for f in ("radis-api-9.31.0.tar.gz", "radis-runtime-9.31.0.tar.gz", "install.sh"):
        assert (host / f).exists(), f
    # the runtime bundle carries configs and ops scripts but NO Python source
    listing = subprocess.run(["tar", "tzf", str(host / "radis-runtime-9.31.0.tar.gz")], capture_output=True, text=True).stdout
    assert "radis/docker-compose.yml" in listing and "radis/tools/prod-setup.sh" in listing
    assert "radis/agent-tls.sh" in listing and "radis/src/binaries/linux_agent" in listing
    assert "radis/src/binaries/window_agent.exe" in listing            # the Windows exe is bundled too
    assert "radis/src/binaries/releases/uploaded_build.bin" in listing  # and every uploaded build
    assert "radis/src/infra/mosquitto/mosquitto.conf" in listing
    assert "radis/scripts/radis-machine-id.sh" in listing               # v9.32.0 host fingerprint helper ships
    assert "radis/tools/fix-binaries-perms.sh" in listing               # v9.32.2 agent-upload perms helper ships
    assert "radis/Caddyfile" in listing                                 # v9.35.0 HTTPS (Caddy) config ships
    assert not any(line.endswith(".py") for line in listing.splitlines()), "source leaked into the bundle"
    assert "secret_logic.py" not in listing
    # the shipped compose does not build from source (image is pre-loaded): sentinel-api's whole build block,
    # single- OR multi-line, must be gone - a lingering `dockerfile:`/`context:` would make clients build
    compose = subprocess.run(["tar", "xzfO", str(host / "radis-runtime-9.31.0.tar.gz"), "radis/docker-compose.yml"],
                             capture_output=True, text=True).stdout
    assert not any(l.strip() == "build: ." for l in compose.splitlines())   # no single-line build: .
    assert "dockerfile:" not in compose     # the only dockerfile: is sentinel-api's multi-line build block - stripped
    assert "image: sentinel-application:latest" in compose
    # the installer has the version and base URL baked in
    inst = (host / "install.sh").read_text()
    assert 'VERSION="9.31.0"' in inst and f'BASE="file://{host}"' in inst
    assert "docker build" in repo.reclog() and "docker save" in repo.reclog()
    assert "window_agent.exe is missing or a placeholder" in r.stdout   # warns, does not fail


def test_generated_installer_downloads_loads_and_starts(repo):
    host = repo.tmp / "host"
    assert subprocess.run(["bash", "tools/make-release.sh", "9.31.0", f"file://{host}", "--out", str(host)],
                          cwd=str(repo.dir), env=repo.env, capture_output=True, text=True, timeout=120).returncode == 0
    repo.rec.write_text("")
    client = repo.tmp / "client"                       # a fresh machine's /opt/radis
    env = {**repo.env, "RADIS_DIR": str(client)}
    r = subprocess.run(["bash", str(host / "install.sh"), "radis.example.com"], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr + r.stdout
    # it unpacked the runtime (no source) and loaded the image
    assert (client / "docker-compose.yml").exists() and (client / "tools" / "prod-setup.sh").exists()
    assert not (client / "src").joinpath("secret_logic.py").exists()
    log = repo.reclog()
    assert "docker load" in log and "docker compose up -d" in log
    # v9.36.0: a DOMAIN auto-enables HTTPS (Caddy), so the console URL is https:// with no :8000 and the Caddy
    # profile + 80/443 are turned on; the database is still wired by hostname
    envtext = (client / ".env").read_text()
    assert "MQTT_PUBLIC_HOST=radis.example.com" in envtext and "PUBLIC_BASE_URL=https://radis.example.com" in envtext
    assert "COMPOSE_PROFILES=https" in envtext
    assert "SERVER_ADDRESS_KIND=domain" in envtext and "APP_ENV=production" in envtext
    assert "JWT_SECRET_KEY=dev-only" not in envtext
    assert "docker compose up -d --no-deps caddy" in log            # Caddy created as part of the one install
    for port in ("8000", "1883", "8883", "80", "443"):
        assert f"--add-port={port}/tcp" in log
    assert "/app/register" in r.stdout


def test_update_touches_only_app_when_db_and_broker_running(repo):
    """v9.35.9: a re-install where PostgreSQL + MQTT are already up must recreate ONLY the RADIS app
    container (docker compose up -d --no-deps sentinel-api) and never a full `up` that would restart the
    database/broker or recreate the one-shot sentinel-mqtt-init (the 'already in use' conflict)."""
    host = repo.tmp / "host"
    assert subprocess.run(["bash", "tools/make-release.sh", "9.31.0", f"file://{host}", "--out", str(host)],
                          cwd=str(repo.dir), env=repo.env, capture_output=True, text=True, timeout=120).returncode == 0
    # a docker stub that reports PostgreSQL + MQTT already running for `docker ps --format`
    binp = repo.tmp / "bin3"; binp.mkdir()
    (binp / "docker").write_text(
        '#!/bin/bash\necho "docker $*" >> "$REC"\n'
        'case "$1 $2" in\n'
        '  "compose version") exit 0;;\n'
        '  "ps --format") printf "sentinelpg\\nsentinelmqtt\\nradis-caddy\\n";;\n'   # DB+broker+Caddy already running
        '  "ps -a") printf "sentinelpg\\nsentinelmqtt\\nradis-caddy\\nradis\\n";;\n' # app container present too
        '  "inspect"*) echo healthy;;\n'                               # wait_healthy: radis is healthy
        '  "save"*|"save ") printf "FAKE-IMAGE-BYTES";;\n'
        '  "load"*) cat >/dev/null; echo "Loaded image: sentinel-application";;\n'
        '  "run "*) echo 0;;\n'
        'esac\nexit 0\n')
    (binp / "docker").chmod(0o755)
    repo.rec.write_text("")
    client = repo.tmp / "client3"
    env = {**repo.env, "RADIS_DIR": str(client), "PATH": f"{binp}:{repo.env['PATH']}"}
    r = subprocess.run(["bash", str(host / "install.sh"), "radis.example.com"], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr + r.stdout
    log = repo.reclog()
    assert "compose up -d --no-deps --force-recreate sentinel-api" in log   # only the app is recreated
    assert "rm -f sentinel-mqtt-init" in log                                # stale one-shot init cleared first
    # no full-stack `up` that would recreate/restart the database or broker
    assert not any(l.strip() == "docker compose up -d" for l in log.splitlines())
    # v9.36.0: Caddy is already running here, so it is left untouched - no caddy (re)create
    assert "up -d --no-deps caddy" not in log
    assert "Caddy (HTTPS) already running" in r.stdout


def test_installer_auto_detects_ip_when_no_address(repo):
    host = repo.tmp / "host"
    assert subprocess.run(["bash", "tools/make-release.sh", "9.31.0", f"file://{host}", "--out", str(host)],
                          cwd=str(repo.dir), env=repo.env, capture_output=True, text=True, timeout=120).returncode == 0
    # a curl that answers the public-IP services but still does file:// downloads for everything else
    binp = repo.tmp / "bin2"; binp.mkdir()
    (binp / "curl").write_text('#!/bin/bash\nfor a in "$@"; do case "$a" in https://api.ipify.org|https://ifconfig.me/ip|https://checkip.amazonaws.com) echo 198.51.100.77; exit 0;; esac; done\nexec /usr/bin/curl "$@"\n')
    (binp / "curl").chmod(0o755)
    client = repo.tmp / "client2"
    env = {**repo.env, "RADIS_DIR": str(client), "PATH": f"{binp}:{repo.env['PATH']}"}
    r = subprocess.run(["bash", str(host / "install.sh")], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "MQTT_PUBLIC_HOST=198.51.100.77" in (client / ".env").read_text()
