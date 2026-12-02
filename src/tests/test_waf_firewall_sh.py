"""gateway/waf-firewall.sh (v9.0 container egress) against fake iptables / firewall-cmd /
podman / docker / ip on PATH (tests/fake_hostfw.py) — no real firewall is touched.

Reproduces the production incident: after a firewalld reload the container cannot reach
RADIS (errno 113) while the host can; `status` says so with the fix, `apply` repairs it
(trusted zone, egress FORWARD rules, Podman's rules restored, MASQUERADE only when none
exists), running it twice changes nothing, the watcher (`ensure`) re-applies after the next
reload, `install` writes the units, and the Docker / no-firewalld / no-iptables variants.
Also `bash -n` + shellcheck for every gateway script.

    cd src && python -m pytest tests/test_waf_firewall_sh.py -q
"""
import json
import os
import re
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(os.path.dirname(os.path.dirname(HERE)), "gateway")
FW = os.path.join(GW, "waf-firewall.sh")
TOOLS = ("iptables", "firewall-cmd", "podman", "docker", "ip", "getent", "timeout", "systemctl", "nft", "ufw", "id", "curl")


@pytest.fixture()
def env(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    for t in TOOLS:
        os.symlink(os.path.join(HERE, "fake_hostfw.py"), fake / t)
    (tmp_path / "etc").mkdir()
    conf = tmp_path / "etc" / "gateway.env"
    conf.write_text("URL=http://10.0.0.20:8000\nTOKEN=gwt_x\nHTTP=80\nHTTPS=443\nCT=podman\n"
                    "NET_SUBNET=10.89.250.0/24\nWAF_IP=10.89.250.10\nWAF_EXTERNAL_IF=enp0s5\n")
    return {"PATH": f"{fake}:/usr/bin:/bin", "FAKE_STATE": str(tmp_path), "WAF_CONF": str(conf),
            "WAF_FW_UNIT_DIR": str(tmp_path / "units"), "WAF_FW_SBIN": str(tmp_path / "sbin"),
            "WAF_FW_TRUST_MARK": str(tmp_path / "etc" / "trusted-if"), "WAF_FW_WAIT": "1", "HOME": str(tmp_path),
            "_tmp": tmp_path, "_fake": fake}


def run(env, *args, **extra):
    e = {k: v for k, v in env.items() if not k.startswith("_")}
    e.update(extra)
    p = subprocess.run(["bash", FW, *args], capture_output=True, text=True, env=e, timeout=120)
    return p.returncode, p.stdout + p.stderr


def state(env):
    return json.load(open(env["_tmp"] / "state.json"))


def fake(env, *argv, **extra):
    e = {k: v for k, v in env.items() if not k.startswith("_")}
    e.update(extra)
    return subprocess.run([str(env["_fake"] / argv[0]), *argv[1:]], capture_output=True, text=True, env=e)


def tagged(st, table="filter"):
    return [(c, r) for c, v in st["ipt"][table].items() for r in v["rules"] if "--comment sentinel-waf" in r]


def test_production_incident_status_apply_twice_reload_watch(env):
    # firewalld (iptables backend) was reloaded: Podman's rules are gone, the bridge is in no zone
    fake(env, "firewall-cmd", "--reload")
    rc, out = run(env, "status")
    assert rc != 0
    assert "from the host:      10.0.0.20:8000 reachable" in out
    assert "from the container: 10.0.0.20:8000 NOT reachable (OSError: [Errno 113] No route to host)" in out
    assert "the host firewall drops the container's" in out and "waf-firewall.sh apply" in out
    assert "Podman (netavark) rules for 10.89.250.10: MISSING" in out

    rc, out = run(env, "apply")
    assert rc == 0, out
    st = state(env)
    assert st["runtime_reloads"] == 1                                         # podman network reload restored Podman's rules
    assert st["fw"]["rt"]["iface"]["podman1"] == "trusted" and st["fw"]["perm"]["iface"]["podman1"] == "trusted"
    assert set(st["fw"]["perm"]["ports"]) == {"80/tcp", "443/tcp"} and st["fw"]["perm"]["masq"]
    assert st["fw"]["reloads"] == 1                                           # apply itself never reloads firewalld
    rules = tagged(st)
    assert len(rules) == 5
    assert ("FORWARD", "-i podman1 -o enp0s5 -s 10.89.250.0/24 -m conntrack --ctstate NEW,ESTABLISHED,RELATED "
                       "-m comment --comment sentinel-waf -j ACCEPT") in rules
    assert ("FORWARD", "-i enp0s5 -o podman1 -d 10.89.250.0/24 -m conntrack --ctstate ESTABLISHED,RELATED "
                       "-m comment --comment sentinel-waf -j ACCEPT") in rules
    assert [r for c, r in rules if c == "INPUT"] == ["-i enp0s5 -p tcp -m multiport --dports 80,443 -m conntrack --ctstate "
                                                    "NEW,ESTABLISHED -m comment --comment sentinel-waf -j ACCEPT"]
    assert tagged(st, "nat") == []                                            # Podman's MASQUERADE exists: none added
    assert st["ipt"]["filter"]["FORWARD"]["rules"][0].startswith("-i enp0s5 -o podman1 -d 10.89.250.10/32")   # ours first
    assert "NAT: the container subnet 10.89.250.0/24 is masqueraded" in out

    rc, out = run(env, "status")
    assert rc == 0, out
    assert "from the container: 10.0.0.20:8000 reachable" in out and "tagged rules present: 5 (expected 5)" in out

    rc, _ = run(env, "apply")                                                 # twice: nothing duplicated
    st2 = state(env)
    assert rc == 0 and tagged(st2) == tagged(st) and st2["fw"]["perm"] == st["fw"]["perm"]
    assert st2["runtime_reloads"] == 1                                        # Podman's rules were present this time

    rc, out = run(env, "ensure")                                              # watcher: all present → nothing to do
    assert rc == 0 and out.strip() == ""
    fake(env, "firewall-cmd", "--reload")                                     # the next reload wipes everything again
    assert tagged(state(env)) == []
    rc, out = run(env, "ensure")
    assert rc == 0 and "missing (firewall reload?) — re-applying" in out
    st3 = state(env)
    assert len(tagged(st3)) == 5 and st3["runtime_reloads"] == 2
    rc, out = run(env, "status")
    assert rc == 0 and "NOT reachable" not in out

    rc, out = run(env, "remove")
    st4 = state(env)
    assert rc == 0 and tagged(st4) == [] and "podman1" not in st4["fw"]["perm"]["iface"]


def test_masquerade_added_only_when_missing_and_removed(env):
    fake(env, "firewall-cmd", "--reload")
    rc, out = run(env, "apply", FAKE_RUNTIME_RELOAD_FAILS="1")
    assert rc == 0, out
    st = state(env)
    assert tagged(st, "nat") == [("POSTROUTING", "-s 10.89.250.0/24 ! -d 10.89.250.0/24 -m comment --comment sentinel-waf -j MASQUERADE")]
    rc, _ = run(env, "apply", FAKE_RUNTIME_RELOAD_FAILS="1")
    assert len(tagged(state(env), "nat")) == 1                                # still one
    run(env, "remove-rules")
    assert tagged(state(env)) == [] and tagged(state(env), "nat") == []


def test_guardlynx_behind_another_interface(env):
    rc, out = run(env, "apply", FAKE_GL_IF="enp1s0")
    assert rc == 0, out
    rules = [r for _, r in tagged(state(env))]
    assert len(rules) == 7 and any("-o enp1s0 -s 10.89.250.0/24" in r for r in rules)


def test_published_ports_differ_from_container_ports(env):
    rc, out = run(env, "apply", "--ports", "8080,8443")
    rules = [r for _, r in tagged(state(env))]
    assert any(r.startswith("-i enp0s5 -p tcp -m multiport --dports 8080,8443") for r in rules)       # INPUT: host ports
    assert any("-d 10.89.250.10/32 -p tcp -m multiport --dports 80,443" in r for r in rules)          # FORWARD: after DNAT
    assert run(env, "apply", "--ports", "80;rm")[0] == 2


def test_status_when_neither_host_nor_container_reach(env):
    fake(env, "firewall-cmd", "--reload")
    rc, out = run(env, "status", FAKE_HOST_REACH="1")
    assert rc != 0 and "neither the host nor the container reach 10.0.0.20:8000" in out and "security list" in out


def test_install_writes_units_once(env):
    for _ in range(2):
        rc, out = run(env, "install")
        assert rc == 0, out
    unit = (env["_tmp"] / "units" / "sentinel-waf-firewall.service").read_text()
    watch = (env["_tmp"] / "units" / "sentinel-waf-firewall-watch.service").read_text()
    assert "PartOf=firewalld.service" in unit and "ReloadPropagatedFrom=firewalld.service" in unit
    assert "ExecReload=" in unit and "ExecStop=" in unit and "remove-rules" in unit
    assert "ExecStartPre=-" in unit and "podman network reload --all" in unit
    assert "waf-firewall.sh watch" in watch and "Restart=always" in watch
    assert os.access(env["_tmp"] / "sbin" / "waf-firewall.sh", os.X_OK)
    calls = [c for c in state(env)["calls"] if c[0] == "systemctl"]
    assert ["systemctl", "reload-or-restart", "sentinel-waf-firewall.service"] in calls
    assert ["systemctl", "restart", "sentinel-waf-firewall-watch.service"] in calls
    conf = open(env["WAF_CONF"]).read()
    assert conf.count("WAF_IP=") == 1 and conf.count("NET_SUBNET=") == 1


def test_docker_without_firewalld(env, tmp_path):
    conf = tmp_path / "etc" / "docker.env"
    conf.write_text("URL=http://10.0.0.20:8000\nCT=docker\n")
    rc, out = run(env, "apply", WAF_CONF=str(conf), FAKE_FW="0", FAKE_DOCKER_NAT="1")
    assert rc == 0, out
    st = state(env)
    rules = [r for _, r in tagged(st)]
    assert len(rules) == 5 and any("-i br-1a2b3c -o enp0s5 -s 172.18.0.0/16" in r for r in rules)
    assert tagged(st, "nat") == [] and st["runtime_reloads"] == 0                # Docker's own MASQUERADE; no podman reload
    rc, out = run(env, "status", WAF_CONF=str(conf), FAKE_FW="0", FAKE_DOCKER_NAT="1")
    assert rc == 0 and "ufw: Status: active" in out and "from the container: 10.0.0.20:8000 reachable" in out


def test_without_iptables_firewalld_does_the_work(env):
    os.remove(env["_fake"] / "iptables")
    fake(env, "podman", "network", "reload")
    rc, out = run(env, "apply")
    assert rc == 0 and "iptables is not installed" in out
    assert state(env)["fw"]["rt"]["iface"]["podman1"] == "trusted"


# ── setup-waf.sh: after the container starts it must reach RADIS ───────────────
def run_script(env, script, *args, **extra):
    e = {k: v for k, v in env.items() if not k.startswith("_")}
    e.update({"FAKE_DOCKER_SHIM": "1", "WAF_CONF_DIR": str(env["_tmp"] / "etc"), "WAF_REACH_SLEEP": "0"}, **extra)
    p = subprocess.run(["bash", os.path.join(GW, script), *args], capture_output=True, text=True, env=e, timeout=300,
                       cwd=str(env["_tmp"]))
    return p.returncode, re.sub(r"\x1b\[[0-9;]*m", "", p.stdout + p.stderr)


SETUP = ("--url", "http://10.0.0.20:8000", "--token", "gwt_x", "--skip-build", "--image", "test",
         "--http-port", "18080", "--https-port", "18443")


def test_setup_repairs_container_egress_itself(env):
    fake(env, "firewall-cmd", "--reload")                                     # the production state
    rc, out = run_script(env, "setup-waf.sh", *SETUP, "--no-firewall-unit")
    assert rc == 0, out
    assert "this host reaches RADIS (HTTP 200) but the container does not — applying the container egress rules" in out
    assert "the gateway container reaches RADIS now (http://10.0.0.20:8000 answered HTTP 200)" in out
    assert state(env)["fw"]["rt"]["iface"]["podman1"] == "trusted"


def test_setup_installs_the_units_and_checks_egress(env):
    fake(env, "firewall-cmd", "--reload")
    rc, out = run_script(env, "setup-waf.sh", *SETUP)
    assert rc == 0, out
    assert "host firewall rules for 10.89.250.10 installed" in out
    assert "the gateway container reaches RADIS (http://10.0.0.20:8000 answered HTTP 200)" in out
    assert (env["_tmp"] / "units" / "sentinel-waf-firewall-watch.service").exists()


def test_setup_fails_loudly_when_the_container_stays_cut_off(env):
    rc, out = run_script(env, "setup-waf.sh", *SETUP, "--no-firewall-unit", FAKE_EGRESS_BLOCKED="1")
    assert rc == 1
    assert "✘ the gateway container CANNOT reach RADIS at http://10.0.0.20:8000" in out
    assert "cause: this host reaches RADIS but the container does not" in out and "waf-firewall.sh status" in out
    assert "sites added in the console will NOT reach it" in out and "Done." not in out


def test_diagnose_outbound_section(env):
    fake(env, "firewall-cmd", "--reload")
    rc, out = run_script(env, "diagnose-waf.sh")
    sec = out[out.index("5b. Outbound from the container"):out.index("== 6.")]
    assert "[ok] this host reaches 10.0.0.20:8000" in sec
    assert "[!!] the container cannot reach 10.0.0.20:8000 (OSError: [Errno 113] No route to host)" in sec
    assert "FORWARD policy: -P FORWARD DROP" in sec and "no MASQUERADE for 10.89.250.0/24" in sec
    assert "podman1 is in zone 'no zone'" in sec and "sudo bash waf-firewall.sh apply" in sec
    run(env, "apply")
    rc, out = run_script(env, "diagnose-waf.sh")
    sec = out[out.index("5b. Outbound from the container"):out.index("== 6.")]
    assert "[!!]" not in sec and "[ok] the container reaches 10.0.0.20:8000" in sec and "zone trusted" in sec


@pytest.mark.parametrize("script", ["waf-firewall.sh", "setup-waf.sh", "diagnose-waf.sh", "update-gateway.sh"])
def test_shell_syntax_and_shellcheck(script):
    path = os.path.join(GW, script)
    assert subprocess.run(["bash", "-n", path]).returncode == 0
    if shutil.which("shellcheck"):
        p = subprocess.run(["shellcheck", "-S", "warning", "-x", path], capture_output=True, text=True)
        assert p.returncode == 0, p.stdout
