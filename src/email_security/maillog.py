"""Mail-server log parsers + correlator. Pure, no I/O.

Plugged into syslog_ingest.parsers: `detect_mail_vendor(msg)` recognises a mail
log line (after the syslog header has been stripped) and `parse_mail(msg, vendor)`
returns {"vendor", "event_type": "mail", "mail": {...}}. syslog_ingest.server
hands those to email_security.service.mail_sink instead of firewall_events.

Supported:
  postfix   smtpd client= / NOQUEUE reject / milter-reject, cleanup message-id /
            header warning|info|hold|discard, qmgr from= size= nrcpt=, smtp|lmtp|
            local|virtual|pipe to= relay= delay= delays= dsn= status=, removed;
            content-filter hand-off ("queued as …" via 127.0.0.1) is followed
  zimbra    the Postfix lines its MTA writes, amavis "Passed CLEAN / Blocked SPAM|
            INFECTED|BANNED …" lines, and mailbox.log LMTP "Delivering message"
  sendmail  from= / to= stat= / ruleset=check_* reject=
  exchange  on-premises message tracking log rows (CSV in the documented column
            order, or JSON with either the CSV or the Get-MessageTrackingLog names)

MailCorrelator turns the per-queue-id lines into one message record each.
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Optional

MAIL_VENDORS = ("postfix", "exchange", "zimbra", "sendmail")

_PFX = re.compile(r"^(?P<prog>postfix(?:-[\w.-]+)?/[\w/.-]+)\[(?P<pid>\d+)\]:\s*(?P<rest>.*)$", re.S)
_AMAVIS = re.compile(r"^amavisd?(?:-new)?\[(?P<pid>\d+)\]:\s*(?P<rest>.*)$", re.S)
_SENDMAIL = re.compile(r"^(?:sendmail|sm-mta|sm-msp-queue)\[(?P<pid>\d+)\]:\s*(?P<rest>.*)$", re.S)
_ZMBOX = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+\s+\w+\s+\[[^\]]*\]\s+\[(?P<ctx>[^\]]*)\]\s+lmtp\s+-\s+(?P<rest>.*)$", re.S)
_QID = re.compile(r"^(?P<qid>NOQUEUE|[0-9A-F]{6,14}|[0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-z]{10,16}):\s*(?P<body>.*)$", re.S)
_SM_QID = re.compile(r"^(?P<qid>[0-9A-Za-z]{12,16}):\s*(?P<body>.*)$", re.S)
_HOSTIP = re.compile(r"(?P<host>[^\s\[\]=,;]+)\[(?P<ip>[0-9a-fA-F:.]+)\]")
_ADDR = re.compile(r"<([^>]*)>")
_EX_EVENTS = ("RECEIVE", "DELIVER", "SEND", "FAIL", "DSN", "DEFER", "DROP", "EXPAND", "REDIRECT", "RESOLVE",
              "SUBMIT", "AGENTINFO", "HAREDIRECT", "HARECEIVE", "BADMAIL", "POISONMESSAGE", "TRANSFER",
              "PROCESS", "NOTIFYMAPI", "SUBMITDEFER", "SUBMITDROP", "AGENTBLOCK", "DUPLICATEDELIVER",
              "DUPLICATEEXPAND", "INITMESSAGECREATED", "MODERATIONEXPIRE", "THROTTLE", "AGENTDROP")
_EX_ROW = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z?,.*,(" + "|".join(_EX_EVENTS) + r"),", re.S)

# Exchange 2013/2016/2019 message tracking log column order (#Fields: header)
EXCHANGE_FIELDS = ["date-time", "client-ip", "client-hostname", "server-ip", "server-hostname", "source-context",
                   "connector-id", "source", "event-id", "internal-message-id", "message-id", "network-message-id",
                   "recipient-address", "recipient-status", "total-bytes", "recipient-count",
                   "related-recipient-address", "reference", "message-subject", "sender-address", "return-path",
                   "message-info", "directionality", "tenant-id", "original-client-ip", "original-server-ip",
                   "custom-data", "transport-traffic-type", "log-id", "schema-version"]
# Get-MessageTrackingLog property names → CSV column names
_EX_ALIAS = {"timestamp": "date-time", "clientip": "client-ip", "clienthostname": "client-hostname",
             "serverip": "server-ip", "serverhostname": "server-hostname", "sourcecontext": "source-context",
             "connectorid": "connector-id", "eventid": "event-id", "internalmessageid": "internal-message-id",
             "messageid": "message-id", "networkmessageid": "network-message-id", "recipients": "recipient-address",
             "recipientstatus": "recipient-status", "totalbytes": "total-bytes", "recipientcount": "recipient-count",
             "messagesubject": "message-subject", "sender": "sender-address", "returnpath": "return-path",
             "messageinfo": "message-info", "directionality": "directionality",
             "originalclientip": "original-client-ip"}


def _strip_tag(msg: str) -> str:
    """Forwarders prepend a program tag ("MSGTRK: ", "MSExchangeTransport[12]: ")."""
    m = re.match(r"^[\w.-]+(?:\[\d+\])?:\s+(?=[\[{\d])", msg)
    return msg[m.end():] if m else msg


def detect_mail_vendor(msg: str) -> Optional[str]:
    if not msg:
        return None
    head = msg[:200]
    if _PFX.match(msg):
        return "zimbra" if "zimbra" in head.lower() else "postfix"
    if _AMAVIS.match(msg):
        return "zimbra" if "zimbra" in msg.lower() else "postfix"
    if _ZMBOX.match(msg):
        return "zimbra"
    if _SENDMAIL.match(msg):
        return "sendmail"
    body = _strip_tag(msg)
    if _EX_ROW.match(body):
        return "exchange"
    if body.startswith("{") and re.search(r'"(event-id|EventId|eventid)"\s*:', body):
        return "exchange"
    return None


def _kv_list(s: str) -> dict:
    """postfix/sendmail "a=<x>, b=y, c=z (comment)" → dict."""
    out = {}
    for m in re.finditer(r"(\w[\w-]*)=(<[^>]*>|\[[^\]]*\]|[^,\s]+(?:\s\[[^\]]*\])?)", s):
        k, v = m.group(1).lower(), m.group(2)
        if k not in out:
            out[k] = v[1:-1] if v.startswith("<") and v.endswith(">") else v
    return out


def _paren(s: str) -> Optional[str]:
    i = s.find("(")
    if i < 0:
        return None
    return s[i + 1:s.rfind(")")] if s.rfind(")") > i else s[i + 1:]


def parse_postfix(msg: str) -> dict:
    m = _PFX.match(msg)
    if not m:
        return {"kind": "unknown"}
    prog = m.group("prog").split("/")[-1]
    rest = m.group("rest").strip()
    ev: dict = {"kind": "postfix", "program": prog, "queue_id": None}
    q = _QID.match(rest)
    if not q:
        if rest.startswith(("connect from", "disconnect from", "lost connection", "warning:", "statistics:",
                            "Anonymous TLS", "Trusted TLS", "Untrusted TLS", "Verified TLS")):
            ev["event"] = "noise"
        else:
            ev["event"] = "other"
        return ev
    qid, body = q.group("qid"), q.group("body").strip()
    ev["queue_id"] = None if qid == "NOQUEUE" else qid
    low = body.lower()
    if low.startswith(("reject:", "milter-reject:", "discard:", "hold:", "warning: header", "info: header",
                       "warning: body", "info: body", "reject_warning:", "filter:", "redirect:")):
        verb = body.split(":", 1)[0].lower()
        ev["event"] = {"reject": "reject", "milter-reject": "reject", "discard": "discard", "hold": "hold",
                       "reject_warning": "reject_warning", "filter": "filter", "redirect": "redirect"}.get(verb, "header")
        hi = _HOSTIP.search(body)
        if hi:
            ev["client_hostname"], ev["client_ip"] = hi.group("host"), hi.group("ip")
        tail = body.rsplit(";", 1)[-1] if ";" in body else ""
        kv = _kv_list(tail)
        ev["sender"] = kv.get("from")
        ev["recipient"] = kv.get("to")
        ev["helo"] = kv.get("helo")
        ev["proto"] = kv.get("proto")
        # the human reason: "...: 554 5.7.1 Service unavailable; Client host [x] blocked using zen.spamhaus.org"
        detail = body.split(":", 1)[1] if ":" in body else body
        if ";" in detail:
            detail = detail.rsplit(";", 1)[0]
        ev["detail"] = detail.strip()[:500]
        hm = re.search(r"\bheader\s+Subject:\s*(.*?)\s+from\s+\S+\[[\d.:a-fA-F]+\]", body, re.I)
        if hm:
            ev["subject"] = hm.group(1)[:500]
        if "blocked using" in low or "rbl" in low:
            ev["rbl"] = re.search(r"blocked using ([\w.-]+)", body).group(1) if re.search(r"blocked using ([\w.-]+)", body) else "rbl"
        return ev
    if low.startswith("client="):
        ev["event"] = "client"
        hi = _HOSTIP.search(body)
        if hi:
            ev["client_hostname"], ev["client_ip"] = hi.group("host"), hi.group("ip")
        kv = _kv_list(body)
        if kv.get("sasl_username"):
            ev["sasl_username"] = kv["sasl_username"]
        oc = re.search(r"orig_client=(\S+?)\[([\d.:a-fA-F]+)\]", body)
        if oc:
            ev["orig_client_hostname"], ev["orig_client_ip"] = oc.group(1), oc.group(2)
        return ev
    if low.startswith("message-id="):
        ev["event"] = "message_id"
        ev["message_id"] = body.split("=", 1)[1].strip()
        return ev
    if low == "removed":
        ev["event"] = "removed"
        return ev
    if low.startswith("from="):
        ev["event"] = "from"
        kv = _kv_list(body)
        ev["sender"] = kv.get("from", "")
        ev["size"] = int(kv["size"]) if kv.get("size", "").isdigit() else None
        ev["nrcpt"] = int(kv["nrcpt"]) if kv.get("nrcpt", "").isdigit() else None
        return ev
    if low.startswith("to="):
        ev["event"] = "to"
        kv = _kv_list(body)
        ev["recipient"] = kv.get("to")
        ev["orig_to"] = kv.get("orig_to")
        ev["relay"] = kv.get("relay")
        ev["delay"] = kv.get("delay")
        ev["delays"] = kv.get("delays")
        ev["dsn"] = kv.get("dsn")
        ev["status"] = kv.get("status")
        ev["detail"] = (_paren(body.split("status=", 1)[-1]) or "")[:500]
        qa = re.search(r"queued as ([0-9A-Za-z]{6,16})", ev["detail"])
        if qa:
            ev["queued_as"] = qa.group(1)
        return ev
    ev["event"] = "other"
    ev["detail"] = body[:300]
    return ev


_AMAVIS_LINE = re.compile(
    r"\((?P<tag>[\w-]+)\)\s+(?P<disp>Passed|Blocked|Not-Delivered|Discarded)\s+(?P<cat>[A-Z-]+)"
    r"(?:\s+\((?P<what>[^)]*)\))?(?:\s+\{(?P<flags>[^}]*)\})?,?\s*(?P<rest>.*)$", re.S)


def parse_amavis(msg: str) -> dict:
    m = _AMAVIS.match(msg)
    if not m:
        return {"kind": "unknown"}
    rest = m.group("rest")
    a = _AMAVIS_LINE.search(rest)
    if not a:
        return {"kind": "amavis", "event": "other"}
    tail = a.group("rest")
    ev = {"kind": "amavis", "event": "content_filter", "disposition": a.group("disp").lower(),
          "category": a.group("cat").upper(), "what": a.group("what"), "flags": a.group("flags")}
    ips = re.findall(r"\[([0-9a-fA-F:.]+)\]", tail)
    if ips:
        ev["client_ip"] = ips[-1] if len(ips) > 1 else ips[0]
    arrow = re.search(r"<([^>]*)>\s*->\s*((?:<[^>]*>,?)+)", tail)
    if arrow:
        ev["sender"] = arrow.group(1).lower()
        ev["recipients"] = [x.lower() for x in _ADDR.findall(arrow.group(2))]
    for key, rx in (("queue_id", r"Queue-ID:\s*([0-9A-Za-z]+)"), ("message_id", r"Message-ID:\s*(<[^>]*>)"),
                    ("hits", r"Hits:\s*(-?[\d.]+|-)"), ("size", r"size:\s*(\d+)"),
                    ("queued_as", r"queued_as:\s*([0-9A-Za-z]+)")):
        mm = re.search(rx, tail)
        if mm:
            ev[key] = mm.group(1)
    sub = re.search(r'Subject:\s*"((?:[^"\\]|\\.)*)"', tail)
    if sub:
        ev["subject"] = sub.group(1)[:500]
    return ev


def parse_zimbra_lmtp(msg: str) -> dict:
    m = _ZMBOX.match(msg)
    if not m:
        return {"kind": "unknown"}
    rest = m.group("rest")
    ctx = dict(p.split("=", 1) for p in m.group("ctx").split(";") if "=" in p)
    ev = {"kind": "zimbra_lmtp", "event": "other", "mailbox": ctx.get("name"), "timestamp": m.group("ts")}
    if "Delivering message" in rest:
        kv = _kv_list(rest.replace(" bytes", ""))
        ev.update(event="lmtp_deliver", sender=kv.get("sender"), message_id=kv.get("msgid"),
                  size=int(kv["size"]) if kv.get("size", "").isdigit() else None)
    elif "rejecting message" in rest.lower() or "lmtp delivery failed" in rest.lower():
        ev.update(event="lmtp_fail", detail=rest[:300])
    return ev


def parse_sendmail(msg: str) -> dict:
    m = _SENDMAIL.match(msg)
    if not m:
        return {"kind": "unknown"}
    rest = m.group("rest").strip()
    q = _SM_QID.match(rest)
    ev: dict = {"kind": "sendmail", "queue_id": None, "event": "other"}
    if not q:
        return ev
    ev["queue_id"], body = q.group("qid"), q.group("body")
    kv = _kv_list(body)
    relay = kv.get("relay") or ""
    rm = re.search(r"relay=([^\s,\[]*)\s*\[([0-9a-fA-F:.]+)\]", body)
    if body.startswith("from="):
        ev.update(event="from", sender=kv.get("from", ""), size=int(kv["size"]) if kv.get("size", "").isdigit() else None,
                  nrcpt=int(kv["nrcpts"]) if kv.get("nrcpts", "").isdigit() else None, message_id=kv.get("msgid"),
                  proto=kv.get("proto"), sasl_username=kv.get("auth") if kv.get("auth") not in (None, "") else None)
        if rm:
            ev["client_hostname"], ev["client_ip"] = rm.group(1) or None, rm.group(2)
    elif body.startswith("to="):
        stat = body.split("stat=", 1)[-1] if "stat=" in body else ""
        sl = stat.lower()
        status = "sent" if sl.startswith("sent") else "deferred" if sl.startswith("deferred") else \
            "bounced" if sl.startswith(("user unknown", "service unavailable", "host unknown")) or "bounce" in sl else sl.split()[0] if sl else None
        ev.update(event="to", recipient=(kv.get("to") or "").split(",")[0], delay=kv.get("delay"), dsn=kv.get("dsn"),
                  status=status, detail=stat[:500], relay=relay)
    elif "reject=" in body:
        ev.update(event="reject", detail=body.split("reject=", 1)[1][:500], recipient=kv.get("arg1"))
        if rm:
            ev["client_hostname"], ev["client_ip"] = rm.group(1) or None, rm.group(2)
    return ev


def _ex_norm(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        key = str(k).strip().lower()
        key = _EX_ALIAS.get(key.replace("-", "").replace("_", ""), key)
        if isinstance(v, list):
            v = ";".join(str(x) for x in v)
        out[key] = v
    return out


def parse_exchange(msg: str) -> dict:
    body = _strip_tag(msg).strip()
    row: dict = {}
    if body.startswith("{"):
        try:
            row = _ex_norm(json.loads(body))
        except ValueError:
            return {"kind": "unknown"}
    else:
        try:
            cols = next(csv.reader(io.StringIO(body)))
        except (csv.Error, StopIteration):
            return {"kind": "unknown"}
        row = {EXCHANGE_FIELDS[i]: c for i, c in enumerate(cols[:len(EXCHANGE_FIELDS)])}
    eid = (row.get("event-id") or "").upper()
    rcpts = [r.strip().lower() for r in re.split(r"[;,]", row.get("recipient-address") or "") if "@" in r]
    ev = {"kind": "exchange", "event": eid.lower() or "other", "timestamp": row.get("date-time"),
          "client_ip": row.get("original-client-ip") or row.get("client-ip") or None,
          "client_hostname": row.get("client-hostname") or None, "server_host": row.get("server-hostname"),
          "source": (row.get("source") or "").upper(), "message_id": row.get("message-id") or None,
          "internal_id": row.get("internal-message-id") or None, "recipients": rcpts,
          "recipient_status": (row.get("recipient-status") or "")[:500],
          "size": int(row["total-bytes"]) if str(row.get("total-bytes") or "").isdigit() else None,
          "subject": row.get("message-subject") or None, "sender": (row.get("sender-address") or "").lower() or None,
          "return_path": (row.get("return-path") or "").lower() or None,
          "directionality": row.get("directionality") or None, "connector": row.get("connector-id") or None}
    return ev


def parse_mail(msg: str, vendor: str) -> dict:
    """Entry point used by syslog_ingest.parsers.parse."""
    if _PFX.match(msg):
        mail = parse_postfix(msg)
    elif _AMAVIS.match(msg):
        mail = parse_amavis(msg)
    elif _ZMBOX.match(msg):
        mail = parse_zimbra_lmtp(msg)
    elif _SENDMAIL.match(msg):
        mail = parse_sendmail(msg)
    else:
        mail = parse_exchange(msg)
    return {"vendor": vendor, "event_type": "mail" if mail.get("kind") != "unknown" else "raw", "mail": mail}


# ── correlator ───────────────────────────────────────────────────────────

_STATUS_RANK = {"rejected": 6, "bounced": 5, "expired": 5, "discarded": 4, "held": 4, "deferred": 3,
                "sent": 2, "delivered": 2, "received": 1, None: 0}


def _lower(a):
    return (a or "").strip().lower() or None


def _parse_ts(v) -> Optional[datetime]:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if not v:
        return None
    try:
        s = str(v).replace("Z", "+00:00").replace(",", ".")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class MailCorrelator:
    """Groups log lines by (server, queue id) and emits one record per message:
    when Postfix logs "removed", when a NOQUEUE reject arrives, when an Exchange
    DELIVER/SEND/FAIL/DROP closes the message, or after `idle_seconds` silence."""

    def __init__(self, idle_seconds: int = 120, max_open: int = 20000):
        self.open: dict[tuple, dict] = {}
        self.alias: dict[tuple, tuple] = {}
        self.idle = idle_seconds
        self.max_open = max_open

    def _new(self, key, server, vendor, ts) -> dict:
        rec = {"source": "syslog", "vendor": vendor, "server_ip": server[0], "server_host": server[1],
               "queue_id": key[1], "received_at": ts, "sender": None, "recipients": [], "client_ip": None,
               "client_hostname": None, "helo": None, "size_bytes": None, "internet_message_id": None,
               "subject": None, "status": "received", "status_detail": None, "delay_seconds": None,
               "mta_verdict": None, "mta_detail": None, "authenticated": False, "rcpt_status": {},
               "_last": ts, "_handoff": None}
        self.open[key] = rec
        return rec

    def _get(self, key, server, vendor, ts, create=True) -> Optional[dict]:
        key = self.alias.get(key, key)
        rec = self.open.get(key)
        if rec is None and create:
            rec = self._new(key, server, vendor, ts)
        if rec is not None:
            rec["_last"] = ts
        return rec

    @staticmethod
    def _status(rec, status, detail=None):
        if _STATUS_RANK.get(status, 1) >= _STATUS_RANK.get(rec["status"], 0):
            rec["status"] = status
            if detail:
                rec["status_detail"] = detail[:500]

    def _finish(self, key) -> Optional[dict]:
        key = self.alias.get(key, key)
        rec = self.open.pop(key, None)
        for a in [a for a, k in self.alias.items() if k == key]:
            self.alias.pop(a, None)
        if rec is None:
            return None
        rec.pop("_last", None)
        rec.pop("_handoff", None)
        rec["recipients"] = list(dict.fromkeys(rec["recipients"]))
        return rec

    def feed(self, ev: dict, sender_ip: str = "", host: Optional[str] = None,
             ts: Optional[datetime] = None) -> list[dict]:
        """ev: the dict parse() produced (has "mail"). Returns finished records."""
        mail = ev.get("mail") or {}
        vendor = ev.get("vendor") or "postfix"
        ts = ts or ev.get("timestamp") or datetime.now(timezone.utc)
        server = (sender_ip or ev.get("source_ip") or "", host or ev.get("device_name"))
        kind = mail.get("kind")
        out: list[dict] = []
        if kind in ("postfix", "sendmail"):
            out += self._feed_mta(mail, server, vendor, ts)
        elif kind == "amavis":
            qid = mail.get("queue_id")
            if qid:
                rec = self._get((server[0], qid), server, vendor, ts)
                cat = mail.get("category", "")
                verdict = {"CLEAN": None, "SPAM": "spam", "SPAMMY": "spammy", "INFECTED": "infected",
                           "BANNED": "banned", "BAD-HEADER": None, "UNCHECKED": None}.get(cat)
                rec["mta_verdict"] = verdict or rec["mta_verdict"]
                rec["mta_detail"] = f"amavis {mail.get('disposition')} {cat}" + (f" ({mail['what']})" if mail.get("what") else "") \
                    + (f", hits {mail['hits']}" if mail.get("hits") not in (None, "-") else "")
                rec["sender"] = rec["sender"] or mail.get("sender")
                rec["recipients"] += mail.get("recipients") or []
                rec["internet_message_id"] = rec["internet_message_id"] or mail.get("message_id")
                rec["subject"] = rec["subject"] or mail.get("subject")
                if mail.get("disposition") in ("blocked", "discarded", "not-delivered"):
                    self._status(rec, "discarded", rec["mta_detail"])
                    if mail.get("queued_as") is None:
                        rec["_blocked"] = True
        elif kind == "zimbra_lmtp":
            if mail.get("event") == "lmtp_deliver":
                # mailbox.log has no queue id; correlate by Message-ID, else stand-alone record
                mid = mail.get("message_id")
                rec = next((r for r in self.open.values() if mid and r.get("internet_message_id") == mid), None)
                if rec is None:
                    rec = self._new((server[0], "lmtp:" + (mid or str(id(mail)))), server, vendor, _parse_ts(mail.get("timestamp")) or ts)
                    rec["queue_id"] = None
                    rec["internet_message_id"] = mid
                    rec["sender"] = _lower(mail.get("sender"))
                    rec["size_bytes"] = mail.get("size")
                    if mail.get("mailbox"):
                        rec["recipients"].append(mail["mailbox"].lower())
                    self._status(rec, "delivered", "LMTP delivery to mailbox store")
                    out.append(self._finish((server[0], "lmtp:" + (mid or str(id(mail))))))
                else:
                    if mail.get("mailbox"):
                        rec["recipients"].append(mail["mailbox"].lower())
                    self._status(rec, "delivered", "LMTP delivery to mailbox store")
        elif kind == "exchange":
            out += self._feed_exchange(mail, server, ts)
        return [r for r in out if r]

    def _feed_mta(self, mail, server, vendor, ts) -> list[dict]:
        out = []
        ev = mail.get("event")
        qid = mail.get("queue_id")
        if ev in ("reject", "discard", "hold", "reject_warning", "header", "filter", "redirect"):
            if not qid:
                # NOQUEUE: the message was refused during SMTP → record right away
                if ev in ("reject", "discard"):
                    rec = self._new((server[0], f"NOQUEUE:{id(mail)}"), server, vendor, ts)
                    rec["queue_id"] = None
                    self._fill_from_reject(rec, mail)
                    self._status(rec, "rejected", mail.get("detail"))
                    if mail.get("rbl"):
                        rec["mta_verdict"], rec["mta_detail"] = "rbl", f"blocked using {mail['rbl']}"
                    else:
                        rec["mta_verdict"], rec["mta_detail"] = "rejected", mail.get("detail")
                    out.append(self._finish((server[0], f"NOQUEUE:{id(mail)}")))
                return out
            rec = self._get((server[0], qid), server, vendor, ts)
            self._fill_from_reject(rec, mail)
            if mail.get("subject"):
                rec["subject"] = rec["subject"] or mail["subject"]
            if ev == "reject":
                self._status(rec, "rejected", mail.get("detail"))
                rec["mta_verdict"], rec["mta_detail"] = "rejected", mail.get("detail")
            elif ev == "discard":
                self._status(rec, "discarded", mail.get("detail"))
            elif ev == "hold":
                self._status(rec, "held", mail.get("detail"))
            return out
        if not qid:
            return out
        key = (server[0], qid)
        if ev == "client":
            rec = self._get(key, server, vendor, ts)
            if mail.get("client_ip") and not (rec["client_ip"] and mail["client_ip"] in ("127.0.0.1", "::1")):
                rec["client_ip"] = mail.get("orig_client_ip") or mail["client_ip"]
                rec["client_hostname"] = mail.get("orig_client_hostname") or mail.get("client_hostname")
            if mail.get("sasl_username"):
                rec["authenticated"] = True
        elif ev == "message_id":
            rec = self._get(key, server, vendor, ts)
            rec["internet_message_id"] = rec["internet_message_id"] or mail.get("message_id")
        elif ev == "from":
            rec = self._get(key, server, vendor, ts)
            if rec["sender"] is None:
                rec["sender"] = _lower(mail.get("sender")) or ""
            rec["size_bytes"] = rec["size_bytes"] or mail.get("size")
            if mail.get("client_ip") and not rec["client_ip"]:
                rec["client_ip"], rec["client_hostname"] = mail["client_ip"], mail.get("client_hostname")
            if mail.get("message_id"):
                rec["internet_message_id"] = rec["internet_message_id"] or mail["message_id"]
            if mail.get("sasl_username"):
                rec["authenticated"] = True
        elif ev == "to":
            rec = self._get(key, server, vendor, ts)
            rcpt = _lower(mail.get("orig_to")) or _lower(mail.get("recipient"))
            if rcpt:
                rec["recipients"].append(rcpt)
            relay = (mail.get("relay") or "").lower()
            handoff = mail.get("queued_as") and (relay.startswith(("127.0.0.1", "localhost", "[127.0.0.1]", "::1"))
                                                 or "127.0.0.1" in relay or relay.startswith("dovecot"))
            if handoff and mail.get("status") == "sent" and rec.get("_handoff") is None:
                # content filter (amavis / spamassassin) re-injects under a new queue id
                rec["_handoff"] = mail["queued_as"]
                self.alias[(server[0], mail["queued_as"])] = self.alias.get(key, key)
                return out
            st = mail.get("status")
            local = (mail.get("program") in ("lmtp", "local", "virtual", "pipe")
                     or relay.startswith(("local", "virtual", "private/", "dovecot")) or relay == "none")
            status = {"sent": "delivered" if local else "sent", "deferred": "deferred", "bounced": "bounced",
                      "expired": "expired"}.get(st, st)
            if rcpt:
                rec["rcpt_status"][rcpt] = status
            self._status(rec, status, mail.get("detail"))
            if mail.get("delays"):
                rec["delay_seconds"] = f"{mail.get('delay')} ({mail['delays']})" if mail.get("delay") else mail["delays"]
            elif mail.get("delay"):
                rec["delay_seconds"] = str(mail["delay"])
        elif ev == "removed":
            real = self.alias.get(key, key)
            rec = self.open.get(real)
            if rec is None:
                return out
            if real == key and rec.get("_handoff") and (server[0], rec["_handoff"]) in self.alias:
                return out           # wait for the re-injected copy to finish
            out.append(self._finish(key))
        return out

    @staticmethod
    def _fill_from_reject(rec, mail):
        rec["sender"] = rec["sender"] if rec["sender"] is not None else _lower(mail.get("sender"))
        if mail.get("recipient"):
            rec["recipients"].append(mail["recipient"].lower())
        rec["client_ip"] = rec["client_ip"] or mail.get("client_ip")
        rec["client_hostname"] = rec["client_hostname"] or mail.get("client_hostname")
        rec["helo"] = rec["helo"] or mail.get("helo")

    def _feed_exchange(self, mail, server, ts) -> list[dict]:
        out = []
        key_id = mail.get("message_id") or mail.get("internal_id")
        if not key_id:
            return out
        key = (server[0], "ex:" + key_id)
        ev = mail.get("event")
        when = _parse_ts(mail.get("timestamp")) or ts
        rec = self._get(key, (server[0], mail.get("server_host") or server[1]), "exchange", when)
        rec["queue_id"] = mail.get("internal_id") or rec["queue_id"]
        rec["internet_message_id"] = mail.get("message_id") or rec["internet_message_id"]
        rec["sender"] = rec["sender"] or mail.get("sender")
        rec["subject"] = rec["subject"] or mail.get("subject")
        rec["size_bytes"] = rec["size_bytes"] or mail.get("size")
        rec["recipients"] += mail.get("recipients") or []
        if ev == "receive":
            if rec["received_at"] is None or when < rec["received_at"]:
                rec["received_at"] = when
            if mail.get("source") == "SMTP":
                rec["client_ip"] = rec["client_ip"] or mail.get("client_ip")
                rec["client_hostname"] = rec["client_hostname"] or mail.get("client_hostname")
            if mail.get("directionality") == "Originating":
                rec["authenticated"] = True
        elif ev in ("deliver", "duplicatedeliver"):
            self._status(rec, "delivered", mail.get("recipient_status"))
            out.append(self._finish(key))
        elif ev == "send":
            self._status(rec, "sent", mail.get("recipient_status"))
            out.append(self._finish(key))
        elif ev in ("fail", "dsn"):
            self._status(rec, "bounced", mail.get("recipient_status"))
            out.append(self._finish(key))
        elif ev in ("drop", "agentblock", "agentdrop", "badmail", "poisonmessage", "submitdrop"):
            self._status(rec, "rejected" if ev.startswith("agent") else "discarded", mail.get("recipient_status"))
            rec["mta_verdict"] = "rejected" if ev.startswith("agent") else rec["mta_verdict"]
            rec["mta_detail"] = f"Exchange {ev.upper()}: {mail.get('recipient_status') or ''}".strip()
            out.append(self._finish(key))
        elif ev == "defer":
            self._status(rec, "deferred", mail.get("recipient_status"))
        return out

    def flush(self, now: Optional[datetime] = None, force: bool = False) -> list[dict]:
        """Records idle for longer than idle_seconds (or all, with force)."""
        now = now or datetime.now(timezone.utc)
        keys = [k for k, r in self.open.items() if force or (now - r["_last"]).total_seconds() >= self.idle]
        if len(self.open) - len(keys) > self.max_open:
            extra = sorted((k for k in self.open if k not in keys), key=lambda k: self.open[k]["_last"])
            keys += extra[:len(self.open) - len(keys) - self.max_open]
        return [r for r in (self._finish(k) for k in keys) if r and (r.get("sender") is not None or r.get("recipients"))]
