#!/usr/bin/env python3
"""Fake host tools for testing gateway/waf-firewall.sh, setup-waf.sh and diagnose-waf.sh
without touching the real firewall: iptables, firewall-cmd, podman / docker, ip, getent,
timeout, systemctl, nft, ufw, id, curl — dispatched by the name this file is called as (symlinks).

State lives in $FAKE_STATE/state.json. A small model decides whether the container reaches
RADIS (podman/docker exec … python3 -c <tcp test>):
  * firewalld running → the bridge must be in an ACCEPT zone (trusted / docker), else
    firewalld's FORWARD chain rejects (errno 113);
  * the FORWARD policy is ACCEPT, or some FORWARD rule accepts the container subnet
    (ours, or Podman's NETAVARK_FORWARD chain);
  * the container subnet is masqueraded (iptables nat, or firewalld masquerade).
`firewall-cmd --reload` behaves like firewalld with the iptables backend: every iptables rule
(Podman's and ours) is flushed and the runtime zones are reset to the permanent ones.
Knobs (environment): FAKE_FW=0 (no firewalld), FAKE_RUNTIME_RELOAD_FAILS=1, FAKE_GL_IF=<dev>,
FAKE_HOST_REACH=1 (host cannot reach RADIS), FAKE_FORWARD_POLICY=DROP|ACCEPT,
FAKE_EGRESS_BLOCKED=1 (the container never gets out), FAKE_DOCKER_SHIM=1 (docker = podman-docker shim).
"""
import json
import os
import sys

STATE = os.path.join(os.environ["FAKE_STATE"], "state.json")
SUBNET, WAF_IP, BR = "10.89.250.0/24", "10.89.250.10", "podman1"
DOCKER_SUBNET, DOCKER_IP, DOCKER_BR = "172.18.0.0/16", "172.18.0.10", "br-1a2b3c"


def load():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        pol = os.environ.get("FAKE_FORWARD_POLICY", "DROP")
        s = {"ipt": {"filter": {"INPUT": {"policy": "ACCEPT", "rules": []}, "FORWARD": {"policy": pol, "rules": []},
                                "OUTPUT": {"policy": "ACCEPT", "rules": []}},
                     "nat": {"PREROUTING": {"policy": "ACCEPT", "rules": []}, "POSTROUTING": {"policy": "ACCEPT", "rules": []},
                             "OUTPUT": {"policy": "ACCEPT", "rules": []}}},
             "fw": {"running": os.environ.get("FAKE_FW", "1") == "1", "reloads": 0,
                    "rt": {"iface": {"enp0s5": "public"}, "ports": [], "masq": False},
                    "perm": {"iface": {"enp0s5": "public"}, "ports": [], "masq": False}},
             "calls": [], "runtime_reloads": 0}
        if os.environ.get("FAKE_DOCKER_NAT") == "1":     # Docker's own rules (Ubuntu)
            s["ipt"]["nat"]["POSTROUTING"]["rules"].append(f"-s {DOCKER_SUBNET} ! -o {DOCKER_BR} -j MASQUERADE")
            s["ipt"]["nat"]["DOCKER"] = {"policy": "-", "rules": [f"! -i {DOCKER_BR} -p tcp --dport 80 -j DNAT --to-destination {DOCKER_IP}:80"]}
        return s


def save(s):
    json.dump(s, open(STATE, "w"), indent=1)


def norm(tokens):
    out, i = [], 0
    while i < len(tokens):
        t = tokens[i]
        out.append(t)
        if t in ("-s", "-d") and i + 1 < len(tokens):
            v = tokens[i + 1]
            out.append(v if "/" in v else v + "/32")
            i += 2
            continue
        i += 1
    return " ".join(out)


def iptables(s, args):
    table = "filter"
    if args[:1] == ["-t"]:
        table, args = args[1], args[2:]
    t = s["ipt"].setdefault(table, {})
    op = args[0]
    if op == "-S":
        chains = [args[1]] if len(args) > 1 else list(t)
        for c in chains:
            if c not in t:
                print(f"iptables: No chain/target/match by that name.", file=sys.stderr)
                return 1
            print(f"-P {c} {t[c]['policy']}" if t[c]["policy"] != "-" else f"-N {c}")
        for c in chains:
            for r in t[c]["rules"]:
                print(f"-A {c} {r}")
        return 0
    chain = args[1]
    c = t.setdefault(chain, {"policy": "-", "rules": []})
    if op == "-I":
        pos, rest = (int(args[2]), args[3:]) if len(args) > 2 and args[2].isdigit() else (1, args[2:])
        c["rules"].insert(pos - 1, norm(rest))
    elif op == "-A":
        c["rules"].append(norm(args[2:]))
    elif op == "-D":
        r = norm(args[2:])
        if r not in c["rules"]:
            print("iptables: Bad rule (does a matching rule exist in that chain?).", file=sys.stderr)
            return 1
        c["rules"].remove(r)
    elif op == "-P":
        c["policy"] = args[2]
    return 0


def zone_of(fw, iface, perm):
    return fw["perm" if perm else "rt"]["iface"].get(iface)


def firewall_cmd(s, args):
    fw = s["fw"]
    perm = "--permanent" in args
    zone = next((a.split("=", 1)[1] for a in args if a.startswith("--zone=")), None)
    if "--state" in args:
        print("running" if fw["running"] else "not running")
        return 0 if fw["running"] else 252
    if not fw["running"]:
        print("FirewallD is not running", file=sys.stderr)
        return 252
    side = fw["perm" if perm else "rt"]
    for a in args:
        k, _, v = a.partition("=")
        if k == "--get-zone-of-interface":
            z = zone_of(fw, v, perm)
            print(z or "no zone")
            return 0 if z else 2
        if k in ("--add-interface", "--change-interface"):
            if k == "--add-interface" and side["iface"].get(v) and side["iface"][v] != zone:
                print(f"Error: ZONE_CONFLICT: '{v}' already bound to '{side['iface'][v]}'", file=sys.stderr)
                return 14
            side["iface"][v] = zone or "public"
        elif k == "--remove-interface":
            side["iface"].pop(v, None)
        elif k == "--add-port":
            if v not in side["ports"]:
                side["ports"].append(v)
        elif k == "--add-masquerade":
            side["masq"] = True
        elif k == "--query-masquerade":
            print("yes" if side["masq"] else "no")
            return 0 if side["masq"] else 1
        elif k == "--query-port":
            return 0 if v in side["ports"] else 1
        elif k == "--query-service":
            return 1
        elif k == "--list-ports":
            print(" ".join(side["ports"]))
        elif k == "--reload":
            fw["reloads"] += 1
            fw["rt"] = json.loads(json.dumps(fw["perm"]))
            for tb in s["ipt"].values():                  # iptables backend: everything flushed
                for name in list(tb):
                    if tb[name]["policy"] == "-":
                        tb.pop(name)
                    else:
                        tb[name]["rules"] = []
    return 0


def masq_ok(s, subnet):
    nat = s["ipt"]["nat"]
    for r in nat["POSTROUTING"]["rules"]:
        if f"-s {subnet}" in r:
            if "-j MASQUERADE" in r:
                return True
            tgt = r.split("-j ")[-1].split()[0]
            if any("-j MASQUERADE" in x for x in nat.get(tgt, {}).get("rules", [])):
                return True
    return s["fw"]["running"] and s["fw"]["rt"]["masq"]


def egress_ok(s, docker=False):
    subnet, br = (DOCKER_SUBNET, DOCKER_BR) if docker else (SUBNET, BR)
    fw = s["fw"]
    if os.environ.get("FAKE_EGRESS_BLOCKED") == "1":     # something no host rule can fix
        return False, "TimeoutError: timed out"
    if fw["running"] and zone_of(fw, br, False) not in ("trusted", "docker"):
        return False, "OSError: [Errno 113] No route to host"
    f = s["ipt"]["filter"]
    fwd = f["FORWARD"]["policy"] == "ACCEPT" or any(f"-s {subnet}" in r and "-j ACCEPT" in r for r in f["FORWARD"]["rules"]) \
        or (any("NETAVARK_FORWARD" in r for r in f["FORWARD"]["rules"])
            and any(f"-s {subnet}" in r for r in f.get("NETAVARK_FORWARD", {}).get("rules", []))) or docker
    if not fwd:
        return False, "TimeoutError: timed out"
    if not masq_ok(s, subnet):
        return False, "TimeoutError: timed out"
    return True, "ok"


def runtime(s, args, name):
    if name == "docker" and os.environ.get("FAKE_DOCKER_SHIM") == "1":   # Oracle Linux: podman-docker shim
        if args == ["--version"]:
            print("podman version 4.9.4-rhel")
            return 0
        name = "podman"
    docker = name == "docker"
    if args == ["--version"]:
        print("Docker version 24.0.7, build afdd53b" if docker else "podman version 4.9.4-rhel")
        return 0
    if args[:1] in (["info"], ["version"]):
        return 0
    if args[:1] == ["inspect"]:
        fmt = args[args.index("-f") + 1] if "-f" in args else ""
        if "State.Running" in fmt:
            print("true")
        elif "NetworkSettings" in fmt:
            print((DOCKER_IP if docker else WAF_IP) + " ")
        elif ".Config.Env" in fmt:
            print("GUARDLYNX_URL=http://10.0.0.20:8000")
        else:
            print("{}")
        return 0
    if args[:2] == ["network", "inspect"]:
        fmt = args[args.index("-f") + 1] if "-f" in args else ""
        if docker and "IPAM" in fmt:
            print(DOCKER_SUBNET + " ")
        elif not docker and "Subnets" in fmt:
            print(SUBNET + " ")
        return 0
    if args[:2] == ["network", "reload"]:
        s["runtime_reloads"] += 1
        if os.environ.get("FAKE_RUNTIME_RELOAD_FAILS") == "1":
            return 125
        f, nat = s["ipt"]["filter"], s["ipt"]["nat"]
        jump = '-m comment --comment "netavark firewall plugin rules" -j NETAVARK_FORWARD'
        if jump not in f["FORWARD"]["rules"]:
            f["FORWARD"]["rules"].append(jump)
        f["NETAVARK_FORWARD"] = {"policy": "-", "rules": [f"-d {SUBNET} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                                                          f"-s {SUBNET} -j ACCEPT"]}
        nat["NETAVARK-1D8721804F16F"] = {"policy": "-", "rules": [f"-d {SUBNET} -j ACCEPT", "! -d 224.0.0.0/4 -j MASQUERADE"]}
        r = f"-s {SUBNET} -j NETAVARK-1D8721804F16F"
        if r not in nat["POSTROUTING"]["rules"]:
            nat["POSTROUTING"]["rules"].append(r)
        nat["NETAVARK-HOSTPORT-DNAT"] = {"policy": "-", "rules": [f"-p tcp --dport 80 -j DNAT --to-destination {WAF_IP}:80",
                                                                  f"-p tcp --dport 443 -j DNAT --to-destination {WAF_IP}:443"]}
        return 0
    if args[:1] == ["exec"]:
        rest = args[2:]
        if rest[:1] == ["printenv"]:
            print("http://10.0.0.20:8000")
            return 0
        if rest[:1] == ["python3"]:
            ok, msg = egress_ok(s, docker)
            print(msg)
            return 0 if ok else 1
        if rest[:2] == ["sh", "-c"]:
            cmd = rest[2]
            if "curl" in cmd:
                ok, _ = egress_ok(s, docker)
                print("200" if ok else "000", end="")
            elif "GUARDLYNX_URL" in cmd:
                print("http://10.0.0.20:8000", end="")
            elif "GATEWAY_TOKEN" in cmd:
                print("gwt_x", end="")
            return 0
        if rest[:1] == ["curl"]:
            ok, _ = egress_ok(s, docker)
            print("200" if ok else "000", end="")             # curl -w '%{http_code}': no newline
            return 0 if ok else 7
        return 0
    if args[:1] == ["ps"]:
        print("sentinel-waf")
        return 0
    if args[:1] == ["logs"]:
        print("2026-11-02T10:00:00 [waf-gateway] applied configuration abc")
        return 0
    return 0


def ip(args):
    a = [x for x in args if x not in ("-o", "-4")]
    if a[:2] == ["route", "get"]:
        d = a[2]
        if d.startswith("10.89.250."):
            print(f"{d} dev {BR} src 10.89.250.1 uid 0")
        elif d.startswith("172.18."):
            print(f"{d} dev {DOCKER_BR} src 172.18.0.1 uid 0")
        elif d.startswith("127.") or d == "192.168.1.38":
            print(f"local {d} dev lo src 127.0.0.1 uid 0")
        else:
            print(f"{d} via 192.168.1.1 dev {os.environ.get('FAKE_GL_IF', 'enp0s5')} src 192.168.1.38 uid 0")
        return 0
    if a[:3] == ["route", "show", "default"]:
        print("default via 192.168.1.1 dev enp0s5 proto dhcp metric 100")
        return 0
    if a[:2] == ["addr", "show"]:
        dev = a[a.index("dev") + 1] if "dev" in a else BR
        print(f"5: {dev}    inet 10.89.250.1/24 brd 10.89.250.255 scope global {dev}")
        return 0
    return 0


def main():
    name = os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    s = load()
    s["calls"].append([name] + args)
    rc = 0
    if name == "iptables":
        rc = iptables(s, args)
    elif name == "firewall-cmd":
        rc = firewall_cmd(s, [a for a in args if a != "-q"])
    elif name in ("podman", "docker"):
        rc = runtime(s, args, name)
    elif name == "ip":
        rc = ip(args)
    elif name == "getent":
        print(f"10.0.0.20       STREAM {args[-1]}")
    elif name == "timeout":
        rc = int(os.environ.get("FAKE_HOST_REACH", "0"))
    elif name == "systemctl":
        if args[:1] == ["is-enabled"]:
            print("enabled")
        elif args[:1] == ["is-active"]:
            print("active")
    elif name == "nft":
        rc = 1
    elif name == "ufw":
        print("Status: active")
    elif name == "id":
        print("0")
    elif name == "curl":                                  # the HOST's view of RADIS
        reach = os.environ.get("FAKE_HOST_REACH", "0") == "0"
        print("200" if reach else "000", end="")
        rc = 0 if reach else 7
    save(s)
    return rc


if __name__ == "__main__":
    sys.exit(main())
