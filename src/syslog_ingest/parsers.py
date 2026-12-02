"""
syslog_ingest/parsers.py — vendor log lines → one normalised dict (FirewallEvents columns).

    parse(raw: str, sender_ip: str, vendor_hint: str | None) -> dict

Supported:
  cisco_asa / cisco_ftd  %ASA-6-302013 built/teardown, 106023/106100 deny, 113019 VPN, 605005 login…
  paloalto               CSV TRAFFIC / THREAT / SYSTEM logs (PAN-OS 9-11 field order)
  fortigate              key=value (FortiOS 6/7), logid, type=traffic|utm|event
  checkpoint / sonicwall key=value best effort
  generic                RFC3164 / RFC5424 header + key=value / "src=… dst=…" sniffing

Everything is best-effort and never raises: an unparseable line becomes
event_type="raw" with the text kept, so nothing is lost.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

_PRI = re.compile(r"^<(\d{1,3})>(\d\s)?")
_RFC3164_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$", re.S)
_RFC5424 = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})?)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>-|\[.*?\])\s*(?P<rest>.*)$", re.S)
_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_IPPORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,5}))?")

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

VENDORS = ("cisco_asa", "cisco_ftd", "paloalto", "fortigate", "checkpoint", "sonicwall", "generic")

# Mail servers (Postfix, Exchange tracking, Zimbra, Sendmail) are auto-detected and
# parsed by email_security.maillog; syslog_ingest.server routes them to email security.
from email_security.maillog import MAIL_VENDORS, detect_mail_vendor, parse_mail  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


def _is_private(ip: Optional[str]) -> Optional[bool]:
    if not ip:
        return None
    try:
        p = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return p.is_private or p.is_loopback or p.is_link_local


def direction_of(src: Optional[str], dst: Optional[str]) -> str:
    s, d = _is_private(src), _is_private(dst)
    if s is None or d is None:
        return "unknown"
    if s and not d:
        return "outbound"
    if not s and d:
        return "inbound"
    if s and d:
        return "internal"
    return "external"


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(s: str) -> str:
    """Drop NUL and other control characters (PostgreSQL rejects NUL in text, and an
    internet scanner hitting port 514 sends plenty of binary junk)."""
    return _CTRL.sub("", s) if s else s


def _zone(name: Optional[str]):
    if not name or ZoneInfo is None:
        return None
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001
        return None


def _parse_3164_ts(s: str, received: Optional[datetime] = None, tz: Optional[str] = None) -> Optional[datetime]:
    """RFC 3164 timestamps ("Oct 30 16:51:07") carry neither year nor time zone.

    * With the device's time zone configured (Firewall Logs → device → Time zone) the
      stamp is read in that zone.
    * Without it, a stamp that lies 10 min – 14 h in the FUTURE of the moment we received
      it is device local time east of UTC (e.g. IST, +05:30): the offset is inferred,
      rounded to 15 min. (Reading it as UTC used to push it into the future, and the
      "future means last December" rule then moved every IST line back one year.)
    * The year comes from the receive time; only a stamp more than two days ahead after
      zone handling is treated as last year's (December logs read in January).
    """
    try:
        mon, day, hms = s.split()
        h, m, sec = hms.split(":")
        rec = received or _now()
        naive = datetime(rec.year, MONTHS[mon], int(day), int(h), int(m), int(sec))
        zone = _zone(tz)
        if zone is not None:
            dt = naive.replace(tzinfo=zone).astimezone(timezone.utc)
        else:
            dt = naive.replace(tzinfo=timezone.utc)
            ahead = (dt - rec).total_seconds()
            if 600 <= ahead <= 14 * 3600:
                offset = round(ahead / 900) * 900
                dt = dt - timedelta(seconds=offset)
        if (dt - rec).total_seconds() > 2 * 86400:
            dt = dt.replace(year=dt.year - 1)
        return dt
    except Exception:  # noqa: BLE001
        return None


def _parse_iso(s: str) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        return None


def split_header(raw: str, received: Optional[datetime] = None, tz: Optional[str] = None) -> dict:
    """Strip PRI + timestamp + hostname. Returns {facility, severity, timestamp, host, msg}."""
    out = {"facility": None, "severity": None, "timestamp": None, "host": None, "msg": raw.strip()}
    m = _PRI.match(out["msg"])
    if m:
        pri = int(m.group(1))
        out["facility"], out["severity"] = pri // 8, pri % 8
        out["msg"] = out["msg"][m.end():].lstrip()
    m = _RFC5424.match(out["msg"])
    if m:
        out["timestamp"] = _parse_iso(m.group("ts"))
        out["host"] = m.group("host") if m.group("host") != "-" else None
        out["msg"] = m.group("rest")
        return out
    m = _RFC3164_TS.match(out["msg"])
    if m:
        out["timestamp"] = _parse_3164_ts(m.group("ts"), received, tz)
        out["host"] = m.group("host")
        out["msg"] = m.group("rest")
    return out


def detect_vendor(msg: str) -> str:
    mail = detect_mail_vendor(msg)
    if mail:
        return mail
    if "%ASA-" in msg or "%FTD-" in msg or "%PIX-" in msg:
        return "cisco_ftd" if "%FTD-" in msg else "cisco_asa"
    if ",TRAFFIC," in msg or ",THREAT," in msg or ",SYSTEM," in msg or ",CONFIG," in msg:
        return "paloalto"
    if "logid=" in msg and "devname=" in msg:
        return "fortigate"
    if "product=" in msg and ("CheckPoint" in msg or "VPN-1" in msg or "fw1" in msg):
        return "checkpoint"
    if "id=firewall" in msg and "sn=" in msg:
        return "sonicwall"
    return "generic"


# ── Cisco ASA / FTD ──────────────────────────────────────────────────────────

_ASA_ID = re.compile(r"%(?:ASA|FTD|PIX)-(\d)-(\d{6}):\s*(.*)$", re.S)
_ASA_CONN = re.compile(
    r"(?P<kind>Built|Teardown)\s+(?P<dir>inbound|outbound)?\s*(?P<proto>TCP|UDP|ICMP)\s+connection\s+(?P<id>\d+)\s+for\s+"
    r"(?P<szone>[\w-]+):(?P<sip>[\d.]+)/(?P<sport>\d+)\s*(?:\([\d./]+\))?\s*(?:\((?P<suser>[^)]+)\))?\s*to\s+"
    r"(?P<dzone>[\w-]+):(?P<dip>[\d.]+)/(?P<dport>\d+)(?:.*?duration\s+(?P<dur>[\d:]+)\s+bytes\s+(?P<bytes>\d+))?", re.S)
_ASA_DENY = re.compile(
    r"Deny\s+(?P<proto>\w+)\s+(?:src|from)\s+(?P<szone>[\w-]+):(?P<sip>[\d.]+)(?:/(?P<sport>\d+))?\s+"
    r"(?:dst|to)\s+(?P<dzone>[\w-]+):(?P<dip>[\d.]+)(?:/(?P<dport>\d+))?(?:.*?access-group\s+\"?(?P<acl>[\w-]+))?", re.S)
_ASA_106100 = re.compile(
    r"access-list\s+(?P<acl>\S+)\s+(?P<act>permitted|denied)\s+(?P<proto>\w+)\s+(?P<szone>[\w-]+)/(?P<sip>[\d.]+)\((?P<sport>\d+)\)\s+->\s+"
    r"(?P<dzone>[\w-]+)/(?P<dip>[\d.]+)\((?P<dport>\d+)\)", re.S)


def parse_cisco(msg: str, vendor: str) -> dict:
    ev = {"vendor": vendor, "event_type": "system", "action": None}
    m = _ASA_ID.search(msg)
    if not m:
        ev["event_type"] = "raw"
        return ev
    sev, mid, body = int(m.group(1)), m.group(2), m.group(3)
    ev["message_id"] = f"ASA-{sev}-{mid}"
    ev["severity"] = sev
    if mid in ("302013", "302014", "302015", "302016", "302020", "302021"):
        c = _ASA_CONN.search(body)
        if c:
            ev.update(event_type="traffic", action="allow" if c.group("kind") == "Built" else "teardown",
                      protocol=c.group("proto").lower(), src_zone=c.group("szone"), src_ip=c.group("sip"),
                      src_port=_int(c.group("sport")), dst_zone=c.group("dzone"), dst_ip=c.group("dip"),
                      dst_port=_int(c.group("dport")), user_name=c.group("suser"),
                      bytes_sent=_int(c.group("bytes")))
            if c.group("dir"):
                ev["direction"] = c.group("dir")
            return ev
    if mid in ("106023", "106001", "106006", "106007", "106010", "106015", "106021"):
        d = _ASA_DENY.search(body)
        ev.update(event_type="deny", action="deny")
        if d:
            ev.update(protocol=d.group("proto").lower(), src_zone=d.group("szone"), src_ip=d.group("sip"),
                      src_port=_int(d.group("sport")), dst_zone=d.group("dzone"), dst_ip=d.group("dip"),
                      dst_port=_int(d.group("dport")), rule=d.group("acl"))
        return ev
    if mid == "106100":
        a = _ASA_106100.search(body)
        if a:
            allowed = a.group("act") == "permitted"
            ev.update(event_type="traffic" if allowed else "deny", action="allow" if allowed else "deny",
                      protocol=a.group("proto").lower(), rule=a.group("acl"), src_zone=a.group("szone"),
                      src_ip=a.group("sip"), src_port=_int(a.group("sport")), dst_zone=a.group("dzone"),
                      dst_ip=a.group("dip"), dst_port=_int(a.group("dport")))
        return ev
    if mid.startswith("113") or mid.startswith("722") or mid.startswith("737"):
        ev.update(event_type="vpn", action="login" if "connected" in body.lower() or "authentication succeeded" in body.lower() else None)
        u = re.search(r"[Uu]ser\s*[=:<]?\s*<?([\w.@-]+)>?", body)
        if u:
            ev["user_name"] = u.group(1)
        ip = re.search(r"IP\s*[=:<]?\s*<?([\d.]+)", body)
        if ip:
            ev["src_ip"] = ip.group(1)
        return ev
    if mid in ("605005", "605004", "611101", "611102", "111008", "111010"):
        ev.update(event_type="auth" if mid.startswith("6") else "system",
                  action="login" if mid in ("605005", "611101") else "logout" if mid == "611102" else "config")
        u = re.search(r"user\s+['\"]?([\w.@-]+)['\"]?", body, re.I)
        if u:
            ev["user_name"] = u.group(1)
        ip = re.search(r"from\s+(?:[\w-]+:)?([\d.]+)", body)
        if ip:
            ev["src_ip"] = ip.group(1)
        return ev
    if mid.startswith("4") or mid.startswith("733") or mid.startswith("419"):
        ev.update(event_type="threat", action="alert", threat=body[:200])
        ips = _IPPORT.findall(body)
        if len(ips) >= 2:
            ev["src_ip"], ev["dst_ip"] = ips[0][0], ips[1][0]
        return ev
    return ev


# ── Palo Alto (CSV) ──────────────────────────────────────────────────────────

# PAN-OS traffic log fields (index after splitting on commas); positions are
# stable across 9.x–11.x for the columns we use.
_PAN_TRAFFIC = {"receive_time": 1, "serial": 2, "type": 3, "subtype": 4, "src": 7, "dst": 8, "natsrc": 9, "natdst": 10,
                "rule": 11, "srcuser": 12, "app": 14, "from_zone": 16, "to_zone": 17, "sport": 24, "dport": 25,
                "proto": 29, "action": 30, "bytes": 31, "bytes_sent": 32, "bytes_received": 33}
_PAN_THREAT = {"src": 7, "dst": 8, "rule": 11, "srcuser": 12, "app": 14, "from_zone": 16, "to_zone": 17, "sport": 24,
               "dport": 25, "proto": 29, "action": 30, "threat": 32, "severity": 34}


def parse_paloalto(msg: str) -> dict:
    ev = {"vendor": "paloalto", "event_type": "raw"}
    # drop any RFC3164 remnants before the CSV
    idx = msg.find(",")
    if idx < 0:
        return ev
    cols = [c.strip() for c in msg.split(",")]
    # the first column may contain "1" (future-use) or hostname text
    if len(cols) < 10:
        return ev
    ltype = cols[3].upper() if len(cols) > 3 else ""
    ev["message_id"] = f"PAN-{ltype}"
    g = lambda d, k: cols[d[k]] if len(cols) > d[k] else None  # noqa: E731
    if ltype == "TRAFFIC":
        act = (g(_PAN_TRAFFIC, "action") or "").lower()
        ev.update(event_type="deny" if act in ("deny", "drop", "reset-both", "reset-client", "reset-server") else "traffic",
                  action="deny" if act.startswith("deny") else "drop" if act == "drop" else "reset" if act.startswith("reset") else "allow",
                  src_ip=g(_PAN_TRAFFIC, "src"), dst_ip=g(_PAN_TRAFFIC, "dst"), nat_src_ip=g(_PAN_TRAFFIC, "natsrc"),
                  nat_dst_ip=g(_PAN_TRAFFIC, "natdst"), rule=g(_PAN_TRAFFIC, "rule"), user_name=g(_PAN_TRAFFIC, "srcuser") or None,
                  app=g(_PAN_TRAFFIC, "app"), src_zone=g(_PAN_TRAFFIC, "from_zone"), dst_zone=g(_PAN_TRAFFIC, "to_zone"),
                  src_port=_int(g(_PAN_TRAFFIC, "sport")), dst_port=_int(g(_PAN_TRAFFIC, "dport")),
                  protocol=g(_PAN_TRAFFIC, "proto"), bytes_sent=_int(g(_PAN_TRAFFIC, "bytes_sent")),
                  bytes_recv=_int(g(_PAN_TRAFFIC, "bytes_received")))
    elif ltype == "THREAT":
        ev.update(event_type="threat", action=(g(_PAN_THREAT, "action") or "alert").lower(),
                  src_ip=g(_PAN_THREAT, "src"), dst_ip=g(_PAN_THREAT, "dst"), rule=g(_PAN_THREAT, "rule"),
                  user_name=g(_PAN_THREAT, "srcuser") or None, app=g(_PAN_THREAT, "app"),
                  src_zone=g(_PAN_THREAT, "from_zone"), dst_zone=g(_PAN_THREAT, "to_zone"),
                  src_port=_int(g(_PAN_THREAT, "sport")), dst_port=_int(g(_PAN_THREAT, "dport")),
                  protocol=g(_PAN_THREAT, "proto"),
                  threat=next((c for c in (g(_PAN_THREAT, "threat"), cols[31] if len(cols) > 31 else None) if c and c.lower() != "any"), None),
                  threat_severity=(g(_PAN_THREAT, "severity") or "").lower() or None)
    elif ltype in ("SYSTEM", "CONFIG"):
        ev.update(event_type="system", action="config" if ltype == "CONFIG" else None)
    else:
        ev.update(event_type="system")
    return ev


# ── FortiGate (key=value) ────────────────────────────────────────────────────

def kv(msg: str) -> dict:
    """key=value pairs, keys lower-cased (UFW/iptables use SRC=, DPT=)."""
    return {k.lower(): (q if q is not None else v) for k, v, q in ((m.group(1), m.group(2), m.group(3)) for m in _KV.finditer(msg))}


def parse_fortigate(msg: str) -> dict:
    f = kv(msg)
    ev = {"vendor": "fortigate", "fields": {k: f[k] for k in ("devname", "vd", "logid", "type", "subtype", "level", "policyid", "policyname", "service", "srccountry", "dstcountry", "attack", "crscore", "crlevel") if k in f}}
    t, st = f.get("type", ""), f.get("subtype", "")
    ev["message_id"] = f"FGT-{f.get('logid', '')}"
    ev["device_name"] = f.get("devname")
    act = (f.get("action") or "").lower()
    base = dict(src_ip=f.get("srcip"), src_port=_int(f.get("srcport")), dst_ip=f.get("dstip"), dst_port=_int(f.get("dstport")),
                nat_src_ip=f.get("transip"), protocol={"6": "tcp", "17": "udp", "1": "icmp"}.get(f.get("proto"), f.get("proto")),
                src_zone=f.get("srcintf"), dst_zone=f.get("dstintf"), rule=f.get("policyname") or f.get("policyid"),
                app=f.get("app") or f.get("service"), user_name=f.get("user"), bytes_sent=_int(f.get("sentbyte")),
                bytes_recv=_int(f.get("rcvdbyte")))
    if t == "traffic":
        denied = act in ("deny", "blocked", "block", "dropped", "drop", "timeout" if st == "local" else "")
        ev.update(event_type="deny" if denied else "traffic", action="deny" if denied else "allow", **base)
    elif t == "utm":
        ev.update(event_type="threat", action="deny" if act in ("blocked", "block", "dropped", "deny") else "alert",
                  threat=f.get("attack") or f.get("virus") or f.get("msg") or st, threat_severity=f.get("crlevel") or f.get("level"), **base)
    elif t == "event":
        if st == "vpn":
            ev.update(event_type="vpn", action="login" if "up" in (f.get("action") or "") or "login" in (f.get("action") or "") else None,
                      user_name=f.get("user") or f.get("xauthuser"), src_ip=f.get("remip"))
        elif st in ("system", "user"):
            ev.update(event_type="auth" if "login" in (f.get("action") or "") else "system",
                      action="login" if f.get("status") == "success" and "login" in (f.get("action") or "") else
                      "config" if "config" in (f.get("action") or "") else None, user_name=f.get("user"), src_ip=f.get("srcip"))
        else:
            ev.update(event_type="system")
    else:
        ev.update(event_type="raw")
    return ev


# ── Check Point / SonicWall / generic ────────────────────────────────────────

def parse_kv_generic(msg: str, vendor: str) -> dict:
    f = kv(msg)
    ev = {"vendor": vendor, "event_type": "raw", "fields": {k: v for k, v in list(f.items())[:40]}}
    src = f.get("src") or f.get("srcip") or f.get("source") or f.get("src_ip")
    dst = f.get("dst") or f.get("dstip") or f.get("destination") or f.get("dst_ip")
    if not src or not dst:
        ips = _IPPORT.findall(msg)
        if len(ips) >= 2:
            src, dst = ips[0][0], ips[1][0]
    if src or dst:
        act = (f.get("action") or f.get("act") or f.get("fw_action") or "").lower()
        low = msg.lower()
        denied = any(w in act for w in ("deny", "drop", "block", "reject")) or any(w in low for w in (" deny ", " denied ", "blocked", " block]", " block ", " drop ", "reject"))
        ev.update(event_type="deny" if denied else "traffic", action="deny" if denied else ("allow" if act or "allow" in msg.lower() else None),
                  src_ip=src, dst_ip=dst, src_port=_int(f.get("spt") or f.get("sport") or f.get("s_port") or f.get("src_port")),
                  dst_port=_int(f.get("dpt") or f.get("dport") or f.get("service") or f.get("dst_port")),
                  protocol=(f.get("proto") or f.get("protocol") or "").lower() or None, rule=f.get("rule") or f.get("rule_name") or f.get("policy"),
                  user_name=f.get("user") or f.get("usr") or f.get("src_user"), bytes_sent=_int(f.get("sent") or f.get("bytes_out")),
                  bytes_recv=_int(f.get("rcvd") or f.get("bytes_in")))
    return ev


# ── Linux auth (sshd / sudo / su / PAM), pfSense filterlog, plain system lines ──

_SSH_FAIL = re.compile(r"(?:Failed (?:password|publickey|none|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+)"
                       r"|Invalid user (?P<user2>\S+)) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")
_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic) for (?P<user>\S+) "
                     r"from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")
_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:.*?(?:COMMAND=(?P<cmd>.*))?$")
_PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(?P<ip>[0-9a-fA-F:.]*)\s*(?:user=(?P<user>\S+))?")
_APP = re.compile(r"^(?P<app>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s")


def parse_linux(msg: str) -> Optional[dict]:
    """sshd / sudo / PAM lines → auth events; None when the line is not one of them."""
    m = _SSH_FAIL.search(msg)
    if m:
        return {"event_type": "auth", "action": "login_failed", "src_ip": m.group("ip"),
                "src_port": _int(m.group("port")), "dst_port": 22, "protocol": "tcp", "app": "sshd",
                "user_name": m.group("user") or m.group("user2"), "message_id": "sshd-fail"}
    m = _SSH_OK.search(msg)
    if m:
        return {"event_type": "auth", "action": "login", "src_ip": m.group("ip"), "src_port": _int(m.group("port")),
                "dst_port": 22, "protocol": "tcp", "app": "sshd", "user_name": m.group("user"), "message_id": "sshd-ok"}
    m = _PAM_FAIL.search(msg)
    if m:
        return {"event_type": "auth", "action": "login_failed", "src_ip": m.group("ip") or None,
                "user_name": m.group("user"), "message_id": "pam-fail"}
    m = _SUDO.search(msg)
    if m and "sudo" in msg[:40]:
        return {"event_type": "auth", "action": "privilege", "user_name": m.group("user"), "app": "sudo",
                "message_id": "sudo"}
    return None


def parse_filterlog(msg: str) -> Optional[dict]:
    """pfSense / OPNsense filterlog CSV: rule,sub,anchor,tracker,iface,reason,action,dir,ipver,...
    IPv4 TCP/UDP: ...,proto_id,proto,length,src,dst,sport,dport,..."""
    if "filterlog" not in msg[:80]:
        return None
    body = msg.split("filterlog", 1)[1]
    body = body.split(":", 1)[1] if ":" in body[:40] else body
    body = body.split(" - - ", 1)[-1].strip()           # RFC 5424 form: "filterlog 4242 - - <csv>"
    f = body.split(",")
    if len(f) < 9:
        return None
    action, direction, ipver = f[6].strip(), f[7].strip(), f[8].strip()
    ev = {"event_type": "deny" if action in ("block", "reject") else "traffic",
          "action": "deny" if action in ("block", "reject") else "allow" if action == "pass" else action or None,
          "rule": f[3].strip() or f[0].strip() or None, "src_zone": f[4].strip() or None,
          "direction": "inbound" if direction == "in" else "outbound" if direction == "out" else None,
          "message_id": "filterlog"}
    try:
        if ipver == "4" and len(f) >= 20:
            ev.update(protocol=f[16].strip().lower() or None, src_ip=f[18].strip(), dst_ip=f[19].strip())
            if len(f) >= 22 and f[16].strip().lower() in ("tcp", "udp"):
                ev.update(src_port=_int(f[20]), dst_port=_int(f[21]))
        elif ipver == "6" and len(f) >= 17:
            ev.update(protocol=f[12].strip().lower() or None, src_ip=f[15].strip(), dst_ip=f[16].strip())
            if len(f) >= 19 and f[12].strip().lower() in ("tcp", "udp"):
                ev.update(src_port=_int(f[17]), dst_port=_int(f[18]))
    except IndexError:
        pass
    if ev.get("direction") is None:
        ev.pop("direction")
    return ev


# ── entry point ──────────────────────────────────────────────────────────────

def parse(raw: str, sender_ip: str, vendor_hint: Optional[str] = None,
          received: Optional[datetime] = None, tz: Optional[str] = None) -> dict:
    """One syslog line → one FirewallEvents-shaped dict. Never raises.

    event_type: traffic | deny | threat | auth | vpn | system — or "raw" when the line
    claims a known vendor format (or that vendor was configured) but could not be parsed:
    only those count as parse errors. Plain operating-system lines (cron, systemd,
    kernel...) are "system" events, kept and searchable, not errors.
    """
    raw = clean_text(raw)
    hdr = split_header(raw, received, tz)
    msg = hdr["msg"]
    detected = detect_vendor(msg)
    vendor = vendor_hint if vendor_hint in VENDORS and vendor_hint != "generic" else detected
    try:
        if vendor in MAIL_VENDORS:
            ev = parse_mail(msg, vendor)
        elif vendor in ("cisco_asa", "cisco_ftd"):
            ev = parse_cisco(msg, vendor)
        elif vendor == "paloalto":
            ev = parse_paloalto(msg)
        elif vendor == "fortigate":
            ev = parse_fortigate(msg)
        else:
            ev = None
            special = parse_filterlog(msg) or parse_linux(msg)
            if special:
                ev = {"vendor": vendor, **special}
            if ev is None:
                ev = parse_kv_generic(msg, vendor)
                if ev.get("event_type") == "raw":
                    ev["event_type"] = "system"
                    a = _APP.match(msg)
                    if a:
                        ev["app"] = a.group("app")
    except Exception:  # noqa: BLE001 — never lose a line
        ev = {"vendor": vendor, "event_type": "raw"}

    ev.setdefault("vendor", vendor)
    ev.setdefault("event_type", "raw")
    ts = hdr["timestamp"]
    rec = received or _now()
    if ts is None or (ts - rec).total_seconds() > 600:   # still in the future: the device clock is wrong
        if ts is not None:
            ev.setdefault("fields", {})
            if isinstance(ev["fields"], dict):
                ev["fields"]["device_timestamp"] = ts.isoformat()
        ts = rec
    ev["timestamp"] = ts
    ev["facility"] = hdr["facility"]
    ev.setdefault("severity", hdr["severity"])
    ev["source_ip"] = sender_ip
    ev.setdefault("device_name", hdr["host"])
    if not ev.get("direction"):
        ev["direction"] = direction_of(ev.get("src_ip"), ev.get("dst_ip"))
    ev["raw"] = raw[:4000]
    return ev
