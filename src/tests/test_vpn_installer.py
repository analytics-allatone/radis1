"""Agent installers enrolling through the remote-access VPN (v9.1.x): src/scripts/setup.sh --vpn run for real in a
private mount namespace (tmpfs over /usr/local/bin, /etc/sentinel-agent, /etc/systemd/system, /etc/wireguard,
/etc/openvpn, /var/log/sentinel-agent) with fake curl / systemctl / dnf / apt-get / ping on PATH; the Windows script is
checked statically (no PowerShell here).

    cd src && python -m pytest tests/test_vpn_installer.py -q

* --vpn wireguard: profile fetched with the token BEFORE enrollment, wireguard-tools installed with dnf, the conf written
  0600 to /etc/wireguard/guardlynx.conf, wg-quick@guardlynx enabled, .env SERVER_IP = the server's tunnel address
* --vpn openvpn on an apt system: openvpn installed, /etc/openvpn/client/guardlynx.conf, openvpn-client@guardlynx
* a bad / used token stops the install before enrollment; without --vpn nothing VPN-related happens
* setup-vpn.sh --server writes VPN_SERVER_PORT + COMPOSE_FILE to .env (appending to an existing COMPOSE_FILE), the compose
  override publishes the UDP port and sets ip_forward on sentinel-api only
* windows_install.ps1: VPN block present, braces balanced, MSI URL, OpenVPN not automated (explicit message)
"""
import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SETUP = os.path.join(ROOT, "src", "scripts", "setup.sh")
WIN = os.path.join(ROOT, "src", "scripts", "windows_install.ps1")

PROFILE_WG = "[Interface]\nPrivateKey = CLIENT-PRIVATE-KEY=\nAddress = 10.89.0.5/24\n\n[Peer]\nPublicKey = SRV=\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 10.89.0.0/24\n"
PROFILE_OVPN = "client\ndev tun\nremote vpn.bank.example 1194\n<ca>\nX\n</ca>\n<key>\nCLIENT-KEY\n</key>\n"

FAKE_CURL = r'''#!/bin/sh
# fake curl: logs, answers the installer's endpoints
echo "curl $*" >> "$FAKE_LOG"
URL=""; BODY=""; OUT=""
while [ $# -gt 0 ]; do case "$1" in
  -d) BODY=$2; shift ;; -o) OUT=$2; shift ;; -X|-H) shift ;; -*) ;; *) URL=$1 ;;
esac; shift; done
case "$URL" in
  */vpn/server/profile-by-token)
    echo "$BODY" | grep -q '"token":"tok-good"' || { echo "401" >&2; exit 22; }
    echo "profile-fetched" >> "$FAKE_LOG"
    python3 -c 'import json,os,sys; print(json.dumps({"status":"success","data":{"protocol":os.environ["FAKE_PROTO"],"server_ip":"10.89.0.1","assigned_ip":"10.89.0.5","mqtt_port":1883,"profile":open(os.environ["FAKE_PROFILE"]).read()}}))' ;;
  */agent-enroll)
    echo "enrolled" >> "$FAKE_LOG"
    echo '{"status":"success","data":{"mqtt_host":"203.0.113.9","mqtt_port":1883,"mqtt_user":"agent-x","mqtt_pass":"pw","mqtt_tls":false}}' ;;
  */binaries/linux_agent) printf '#!/bin/sh\nexit 0\n' > "$OUT" ;;
  */scripts/uninstall-linux.sh) exit 22 ;;
  *) exit 22 ;;
esac
exit 0
'''
FAKE_SYSTEMCTL = r'''#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
exit 0
'''
FAKE_PKG = r'''#!/bin/sh
echo "PKGMGR $*" >> "$FAKE_LOG"
for p in "$@"; do case "$p" in
  wireguard-tools) printf '#!/bin/sh\nexit 0\n' > "$FAKE_BIN/wg-quick"; chmod 755 "$FAKE_BIN/wg-quick" ;;
  openvpn) printf '#!/bin/sh\nexit 0\n' > "$FAKE_BIN/openvpn"; chmod 755 "$FAKE_BIN/openvpn" ;;
esac; done
exit 0
'''
FAKE_PING = r'''#!/bin/sh
H=$(eval echo \${$#}); echo "ping $H" >> "$FAKE_LOG"; [ "$H" = "10.89.0.1" ]
'''

SANDBOX_DIRS = ("/usr/local/bin", "/etc/sentinel-agent", "/etc/systemd/system", "/etc/wireguard", "/etc/openvpn", "/var/log/sentinel-agent")


def _can_unshare() -> bool:
    if os.geteuid() != 0 or not shutil.which("unshare"):
        return False
    r = subprocess.run(["unshare", "-m", "sh", "-c", "mount -t tmpfs none /mnt && echo ok"], capture_output=True, text=True)
    return r.stdout.strip() == "ok"


NS = pytest.mark.skipif(not _can_unshare(), reason="needs root + unshare -m (private mount namespace) to run the installer safely")


def _env(tmp, proto, profile, pkg="dnf"):
    b = os.path.join(tmp, "bin")
    os.makedirs(b, exist_ok=True)
    fakes = {"curl": FAKE_CURL, "systemctl": FAKE_SYSTEMCTL, pkg: FAKE_PKG, "ping": FAKE_PING, "journalctl": "#!/bin/sh\nexit 0\n"}
    for n, body in fakes.items():
        with open(os.path.join(b, n), "w") as fh:
            fh.write(body)
        os.chmod(os.path.join(b, n), 0o755)
    pf = os.path.join(tmp, "profile.txt")
    with open(pf, "w") as fh:
        fh.write(profile)
    logf = os.path.join(tmp, "fake.log")
    env = {**os.environ, "PATH": b + ":" + os.environ.get("PATH", ""), "FAKE_LOG": logf, "FAKE_BIN": b, "FAKE_PROTO": proto, "FAKE_PROFILE": pf}
    # hide the real package managers so `command -v dnf` finds only the fake one we want
    for other in ("dnf", "yum", "apt-get", "zypper", "wg-quick", "openvpn"):
        if other != pkg and os.path.exists(os.path.join(b, other)):
            os.remove(os.path.join(b, other))
    return env, logf


def _run(tmp, env, args):
    for d in ("etc-sentinel", "etc-wg", "etc-ovpn"):
        shutil.rmtree(os.path.join(tmp, d), ignore_errors=True)
    mounts = " && ".join(f"mkdir -p {d} && mount -t tmpfs none {d}" for d in SANDBOX_DIRS)
    # hide real package managers / vpn tools that may exist on this machine
    hide = " && ".join(f"[ -e {p} ] && mount --bind /dev/null {p} || true" for p in
                       ("/usr/bin/dnf", "/usr/bin/yum", "/usr/bin/apt-get", "/usr/bin/zypper", "/usr/bin/wg-quick", "/usr/bin/openvpn", "/usr/sbin/openvpn"))
    cmd = f"{mounts} && {hide} && cp {SETUP} {tmp}/setup.sh && bash {tmp}/setup.sh {' '.join(args)}; rc=$?; " \
          f"cp -r /etc/sentinel-agent {tmp}/etc-sentinel 2>/dev/null; cp -r /etc/wireguard {tmp}/etc-wg 2>/dev/null; cp -r /etc/openvpn {tmp}/etc-ovpn 2>/dev/null; exit $rc"
    r = subprocess.run(["unshare", "-m", "bash", "-c", cmd], capture_output=True, text=True, env=env, timeout=120, stdin=subprocess.DEVNULL)
    return r


@NS
def test_linux_vpn_wireguard_dnf(tmp_path):
    env, logf = _env(str(tmp_path), "wireguard", PROFILE_WG, "dnf")
    r = _run(str(tmp_path), env, ["--server-url", "https://glx.bank.example:8000", "--agent-name", "srv1", "--token", "tok-good", "--vpn", "--group-name", "g1"])
    assert r.returncode == 0, r.stdout + r.stderr
    log = open(logf).read()
    assert log.index("profile-fetched") < log.index("PKGMGR install -y wireguard-tools") < log.index("systemctl enable --now wg-quick@guardlynx") < log.index("enrolled")
    assert "ping 10.89.0.1" in log
    conf = tmp_path / "etc-wg" / "guardlynx.conf"
    assert conf.read_text() == PROFILE_WG and oct(conf.stat().st_mode & 0o777) == "0o600"
    envf = (tmp_path / "etc-sentinel" / ".env").read_text()
    assert "SERVER_IP=10.89.0.1\n" in envf and "MQTT_PORT=1883" in envf and "SERVER_URL=https://glx.bank.example:8000" in envf
    assert "through the wireguard tunnel" in r.stdout and "CLIENT-PRIVATE-KEY" not in r.stdout + r.stderr + log


@NS
def test_linux_vpn_openvpn_apt(tmp_path):
    env, logf = _env(str(tmp_path), "openvpn", PROFILE_OVPN, "apt-get")
    r = _run(str(tmp_path), env, ["--server-url", "https://glx.bank.example:8000", "--agent-name", "srv2", "--token", "tok-good", "--vpn"])
    assert r.returncode == 0, r.stdout + r.stderr
    log = open(logf).read()
    assert "PKGMGR install -y openvpn" in log and "systemctl enable --now openvpn-client@guardlynx" in log and "wireguard" not in log
    conf = tmp_path / "etc-ovpn" / "client" / "guardlynx.conf"
    assert conf.read_text() == PROFILE_OVPN and oct(conf.stat().st_mode & 0o777) == "0o600"
    assert "SERVER_IP=10.89.0.1\n" in (tmp_path / "etc-sentinel" / ".env").read_text()


@NS
def test_linux_vpn_bad_token_stops_before_enrollment_and_plain_install_unchanged(tmp_path):
    env, logf = _env(str(tmp_path), "wireguard", PROFILE_WG, "dnf")
    r = _run(str(tmp_path), env, ["--server-url", "https://glx.bank.example:8000", "--agent-name", "srv3", "--token", "tok-used", "--vpn"])
    assert r.returncode != 0 and "Could not fetch the VPN profile" in r.stdout + r.stderr
    log = open(logf).read()
    assert "enrolled" not in log and "PKGMGR" not in log and not (tmp_path / "etc-wg" / "guardlynx.conf").exists()
    # without --vpn: no profile call, SERVER_IP is the advertised broker host
    os.remove(logf)
    env, logf = _env(str(tmp_path), "wireguard", PROFILE_WG, "dnf")
    r = _run(str(tmp_path), env, ["--server-url", "https://glx.bank.example:8000", "--agent-name", "srv4", "--token", "tok-good"])
    assert r.returncode == 0, r.stdout + r.stderr
    log = open(logf).read()
    assert "profile-by-token" not in log and "PKGMGR" not in log and "SERVER_IP=203.0.113.9\n" in (tmp_path / "etc-sentinel" / ".env").read_text()


def test_setup_vpn_server_mode_writes_env_and_override(tmp_path):
    work = tmp_path / "glx"
    (work / "vpn").mkdir(parents=True)
    for f in ("setup-vpn.sh", "docker-compose.vpn-server.yml"):
        shutil.copy(os.path.join(ROOT, "vpn", f), work / "vpn" / f)
    (work / "docker-compose.yml").write_text("services: {}\n")
    (work / ".env").write_text("DB_PASSWORD=x\nCOMPOSE_FILE=docker-compose.yml:extra.yml\n")
    b = tmp_path / "bin"
    b.mkdir()
    (b / "docker").write_text("#!/bin/sh\necho \"docker $*\" >> \"$FAKE_LOG\"\n[ \"$1 $2\" = \"compose version\" ] && echo 'Docker Compose version v2.29'\nexit 0\n")
    (b / "docker").chmod(0o755)
    for absent in ("firewall-cmd", "ufw", "curl"):
        (b / absent).write_text("#!/bin/sh\nexit 1\n")
        (b / absent).chmod(0o755)
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "docker.log")}
    if os.geteuid() != 0:
        pytest.skip("setup-vpn.sh needs root for the write path")
    r = subprocess.run(["bash", str(work / "vpn" / "setup-vpn.sh"), "--server", "--port", "1195"], capture_output=True, text=True, env=env, cwd=str(work))
    assert r.returncode == 0, r.stdout + r.stderr
    envt = (work / ".env").read_text()
    assert "VPN_SERVER_PORT=1195\n" in envt and "COMPOSE_FILE=docker-compose.yml:extra.yml:vpn/docker-compose.vpn-server.yml" in envt
    assert "VPN_CONTROL_TOKEN=" in envt
    assert "destination port 1195" in r.stdout and "no firewalld/ufw" in r.stdout
    assert "docker compose --profile vpn up -d --build sentinel-api sentinel-vpn" in (tmp_path / "docker.log").read_text()
    # running it again does not duplicate anything
    r = subprocess.run(["bash", str(work / "vpn" / "setup-vpn.sh"), "--server"], capture_output=True, text=True, env=env, cwd=str(work))
    assert r.returncode == 0 and (work / ".env").read_text().count("COMPOSE_FILE=") == 1 and (work / ".env").read_text().count("VPN_SERVER_PORT=") == 1
    assert "VPN_SERVER_PORT=1195\n" in (work / ".env").read_text()   # keeps the configured port when --port is omitted
    import yaml
    ov = yaml.safe_load(open(os.path.join(ROOT, "vpn", "docker-compose.vpn-server.yml")))
    assert list(ov["services"]) == ["sentinel-api"]
    assert ov["services"]["sentinel-api"]["ports"] == ["${VPN_SERVER_PORT:-1194}:${VPN_SERVER_PORT:-1194}/udp"]
    assert ov["services"]["sentinel-api"]["sysctls"] == ["net.ipv4.ip_forward=1"]
    base = yaml.safe_load(open(os.path.join(ROOT, "docker-compose.yml")))
    assert "ports" not in base["services"]["sentinel-vpn"] and "sysctls" not in base["services"]["sentinel-vpn"]
    assert not any("udp" in p and "1194" in p for p in base["services"]["sentinel-api"]["ports"])   # nothing changes without the override


def test_windows_installer_vpn_block_static():
    txt = open(WIN, encoding="utf-8").read()
    assert txt.count("{") == txt.count("}"), "unbalanced braces"
    assert "$env:VPN" in txt and "profile-by-token" in txt and "https://download.wireguard.com/windows-client/wireguard-amd64-0.5.3.msi" in txt
    assert "/installtunnelservice" in txt and "wireguard-amd64.msi" in txt and "DO_NOT_LAUNCH=1" in txt
    assert "config-auto" in txt and "OpenVPN is not installed" in txt and "installation stopped before enrollment" in txt
    assert txt.index("profile-by-token") < txt.index("$Enroll = Invoke-RestMethod")   # profile before enrollment burns the token
    assert 'if ($VpnServerIP) { $ServerIP = $VpnServerIP }' in txt


def _ps1():
    import pathlib
    return (pathlib.Path(__file__).resolve().parents[1] / "scripts" / "windows_install.ps1").read_text()


def test_windows_first_install_does_not_stop_on_missing_tunnel():
    """9.12.1: wireguard.exe never runs through the PowerShell pipeline (redirected stderr of a program is a
    terminating error in Windows PowerShell 5.1 under Stop); the earlier tunnel is removed only when it exists."""
    txt = _ps1()
    assert "& $WgExe" not in txt
    assert "2>$null" not in txt
    assert "Get-Service -Name $WgSvc -ErrorAction SilentlyContinue" in txt
    assert "Invoke-Quiet $WgExe @('/uninstalltunnelservice', 'guardlynx')" in txt
    assert "-RedirectStandardError $ErrF" in txt
    assert all(ord(c) < 128 for c in txt)


_WG = """#!/bin/sh
echo "$@" >> "$FAKE_LOG"
case "$1" in
 /uninstalltunnelservice) echo "Error: The specified service does not exist as an installed service." >&2; rm -f "$FAKE_SVC"; exit 1;;
 /installtunnelservice) if [ -n "$FAKE_FAIL" ]; then echo "Error: Access is denied." >&2; exit 5; fi; touch "$FAKE_SVC"; exit 0;;
esac
"""


def _run_wg_step(tmp_path, service_present, fail=""):
    """Runs the script's own helper and WireGuard step in PowerShell against a stand-in for wireguard.exe."""
    import os, shutil, subprocess
    pwsh = os.environ.get("GLX_PWSH") or shutil.which("pwsh")
    if not pwsh:
        pytest.skip("PowerShell (pwsh) is not installed")
    txt = _ps1()
    h0 = txt.index("function Invoke-Quiet"); h1 = txt.index("\n}", txt.index("return @{ Code = $Code; Text = $Text }")) + 2
    b0 = txt.index("$WgSvc = "); b1 = txt.index('Log "WireGuard tunnel service')
    wg = tmp_path / "fakewg"; wg.write_text(_WG); wg.chmod(0o755)
    svc = tmp_path / "svc"; log = tmp_path / "calls.txt"
    if service_present:
        svc.write_text("")
    case = tmp_path / "case.ps1"
    case.write_text("$ErrorActionPreference = 'Stop'\n$PSNativeCommandUseErrorActionPreference = $true\n"
                    "function Log { \"LOG $args\" }\nfunction Die { \"DIE $args\"; exit 1 }\n"
                    "function Get-Service { param($Name, $ErrorAction) if (Test-Path $env:FAKE_SVC) { 'svc' } }\nfunction Start-Sleep { }\n"
                    + txt[h0:h1] + f"\n$WgExe = '{wg}'; $Conf = '/tmp/guardlynx.conf'\n" + txt[b0:b1] + "\n\"REACHED END\"\n")
    env = dict(os.environ, FAKE_LOG=str(log), FAKE_SVC=str(svc), FAKE_FAIL=fail)
    r = subprocess.run([pwsh, "-NoProfile", "-File", str(case)], capture_output=True, text=True, env=env, timeout=90)
    return r.returncode, r.stdout + r.stderr, (log.read_text().splitlines() if log.exists() else [])


def test_windows_wireguard_step_runs_first_install(tmp_path):
    code, out, calls = _run_wg_step(tmp_path, service_present=False)
    assert code == 0 and "REACHED END" in out, out
    assert calls == ["/installtunnelservice /tmp/guardlynx.conf"]


def test_windows_wireguard_step_replaces_an_earlier_tunnel(tmp_path):
    code, out, calls = _run_wg_step(tmp_path, service_present=True)
    assert code == 0 and "REACHED END" in out, out
    assert calls == ["/uninstalltunnelservice guardlynx", "/installtunnelservice /tmp/guardlynx.conf"]


def test_windows_wireguard_step_reports_a_refused_install(tmp_path):
    code, out, calls = _run_wg_step(tmp_path, service_present=False, fail="1")
    assert code == 1 and "REACHED END" not in out
    assert "failed (exit 5). Error: Access is denied." in out
