"""Mail-server log parsing through the real syslog parser entry point
(syslog_ingest.parsers.parse) and the queue-id correlator."""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from syslog_ingest.parsers import parse  # noqa: E402
from email_security.maillog import MailCorrelator, detect_mail_vendor  # noqa: E402

MX = "10.20.0.25"

POSTFIX_WITH_AMAVIS = [
    "<22>Oct 29 10:00:01 mx1 postfix/smtpd[21544]: connect from mail-ej1-f54.google.com[209.85.218.54]",
    "<22>Oct 29 10:00:02 mx1 postfix/smtpd[21544]: 4F2A81C0123: client=mail-ej1-f54.google.com[209.85.218.54]",
    "<22>Oct 29 10:00:02 mx1 postfix/cleanup[21550]: 4F2A81C0123: message-id=<CA+k3x9Q@mail.gmail.com>",
    "<22>Oct 29 10:00:02 mx1 postfix/cleanup[21550]: 4F2A81C0123: warning: header Subject: Invoice INV-20931 overdue "
    "from mail-ej1-f54.google.com[209.85.218.54]; from=<billing.dept@gmail.com> to=<finance@guardlynx.in> "
    "proto=ESMTP helo=<mail-ej1-f54.google.com>",
    "<22>Oct 29 10:00:02 mx1 postfix/qmgr[1201]: 4F2A81C0123: from=<billing.dept@gmail.com>, size=48213, nrcpt=1 (queue active)",
    "<22>Oct 29 10:00:03 mx1 amavis[3301]: (03301-07) Passed CLEAN {RelayedInbound}, [209.85.218.54]:41234 "
    "[209.85.218.54] <billing.dept@gmail.com> -> <finance@guardlynx.in>, Queue-ID: 4F2A81C0123, "
    "Message-ID: <CA+k3x9Q@mail.gmail.com>, mail_id: aB3dE5fG7hI9, Hits: -0.8, size: 48213, queued_as: 7B1C2D0456, 812 ms",
    "<22>Oct 29 10:00:03 mx1 postfix/smtp[21560]: 4F2A81C0123: to=<finance@guardlynx.in>, relay=127.0.0.1[127.0.0.1]:10024, "
    "delay=1.1, delays=0.2/0.01/0.01/0.88, dsn=2.0.0, status=sent (250 2.0.0 from MTA(smtp:[127.0.0.1]:10025): "
    "250 2.0.0 Ok: queued as 7B1C2D0456)",
    "<22>Oct 29 10:00:03 mx1 postfix/qmgr[1201]: 4F2A81C0123: removed",
    "<22>Oct 29 10:00:03 mx1 postfix/smtpd[21570]: 7B1C2D0456: client=localhost[127.0.0.1]",
    "<22>Oct 29 10:00:03 mx1 postfix/cleanup[21550]: 7B1C2D0456: message-id=<CA+k3x9Q@mail.gmail.com>",
    "<22>Oct 29 10:00:03 mx1 postfix/qmgr[1201]: 7B1C2D0456: from=<billing.dept@gmail.com>, size=48900, nrcpt=1 (queue active)",
    "<22>Oct 29 10:00:04 mx1 postfix/lmtp[21580]: 7B1C2D0456: to=<finance@guardlynx.in>, relay=mailstore.guardlynx.in[10.20.0.30]:7025, "
    "delay=0.31, delays=0.01/0.01/0.1/0.19, dsn=2.1.5, status=sent (250 2.1.5 Delivery OK)",
    "<22>Oct 29 10:00:04 mx1 postfix/qmgr[1201]: 7B1C2D0456: removed",
]


def _feed(lines, corr=None, ip=MX):
    corr = corr or MailCorrelator()
    out = []
    for ln in lines:
        ev = parse(ln, ip, "generic")
        if ev.get("event_type") == "mail":
            out += corr.feed(ev, ip, ev.get("device_name"), ev.get("timestamp"))
    return out, corr


def test_postfix_lines_are_recognised_by_the_syslog_parser():
    ev = parse(POSTFIX_WITH_AMAVIS[4], MX, "generic")
    assert ev["vendor"] == "postfix" and ev["event_type"] == "mail"
    m = ev["mail"]
    assert m["queue_id"] == "4F2A81C0123" and m["event"] == "from"
    assert m["sender"] == "billing.dept@gmail.com" and m["size"] == 48213 and m["nrcpt"] == 1
    to = parse(POSTFIX_WITH_AMAVIS[11], MX, "generic")["mail"]
    assert to["status"] == "sent" and to["dsn"] == "2.1.5" and to["delays"] == "0.01/0.01/0.1/0.19"
    # firewall lines still go to the firewall parsers
    fw = parse('<164>%ASA-4-106023: Deny tcp src outside:203.0.113.99/4444 dst inside:10.0.0.99/22 by access-group "X"', "1.1.1.1")
    assert fw["vendor"] == "cisco_asa"


def test_postfix_content_filter_handoff_becomes_one_message():
    out, corr = _feed(POSTFIX_WITH_AMAVIS)
    assert len(out) == 1, out
    r = out[0]
    assert r["queue_id"] == "4F2A81C0123"
    assert r["sender"] == "billing.dept@gmail.com"
    assert r["recipients"] == ["finance@guardlynx.in"]
    assert r["client_ip"] == "209.85.218.54" and r["client_hostname"] == "mail-ej1-f54.google.com"
    assert r["status"] == "delivered"          # final hop is LMTP into the mailbox store
    assert r["internet_message_id"] == "<CA+k3x9Q@mail.gmail.com>"
    assert r["subject"] == "Invoice INV-20931 overdue"
    assert r["size_bytes"] == 48213
    assert "Passed CLEAN" in (r["mta_detail"] or "") or "passed CLEAN" in (r["mta_detail"] or "")
    assert r["delay_seconds"].startswith("0.31")
    assert not corr.open


def test_postfix_noqueue_rbl_reject_and_amavis_infected():
    lines = [
        "<22>Oct 29 10:05:11 mx1 postfix/smtpd[21601]: NOQUEUE: reject: RCPT from unknown[185.234.219.12]: 554 5.7.1 "
        "Service unavailable; Client host [185.234.219.12] blocked using zen.spamhaus.org; "
        "https://www.spamhaus.org/query/ip/185.234.219.12; from=<info@promo-deals.top> to=<rahul@guardlynx.in> "
        "proto=ESMTP helo=<ylmf-pc>",
        "<22>Oct 29 10:06:00 mx1 postfix/smtpd[21610]: 9C3D4E0789: client=vps-31.contabo.host[185.244.25.13]",
        "<22>Oct 29 10:06:00 mx1 postfix/qmgr[1201]: 9C3D4E0789: from=<billing@quick-invoices.biz>, size=402999, nrcpt=1 (queue active)",
        "<22>Oct 29 10:06:01 mx1 amavis[3301]: (03301-08) Blocked INFECTED (Win.Trojan.Agent-1234) {DiscardedInbound,Quarantined}, "
        "[185.244.25.13]:50012 [185.244.25.13] <billing@quick-invoices.biz> -> <finance@guardlynx.in>, quarantine: virus-Hx2, "
        "Queue-ID: 9C3D4E0789, Message-ID: <x1@quick-invoices.biz>, mail_id: Hx2, Hits: -, size: 402999, 1430 ms",
        "<22>Oct 29 10:06:01 mx1 postfix/smtp[21612]: 9C3D4E0789: to=<finance@guardlynx.in>, relay=127.0.0.1[127.0.0.1]:10024, "
        "delay=1.5, delays=0.1/0/0/1.4, dsn=2.7.0, status=sent (250 2.7.0 Ok, discarded, id=03301-08 - INFECTED: Win.Trojan.Agent-1234)",
        "<22>Oct 29 10:06:01 mx1 postfix/qmgr[1201]: 9C3D4E0789: removed",
    ]
    out, _ = _feed(lines)
    assert len(out) == 2
    rej, inf = out
    assert rej["status"] == "rejected" and rej["mta_verdict"] == "rbl" and "zen.spamhaus.org" in rej["mta_detail"]
    assert rej["sender"] == "info@promo-deals.top" and rej["recipients"] == ["rahul@guardlynx.in"]
    assert rej["client_ip"] == "185.234.219.12" and rej["helo"] == "ylmf-pc"
    assert inf["mta_verdict"] == "infected" and "Win.Trojan.Agent-1234" in inf["mta_detail"]
    assert inf["status"] == "discarded"


def test_postfix_hold_and_sasl_and_idle_flush():
    lines = [
        "<22>Oct 29 11:00:00 mx1 postfix/submission/smtpd[3000]: A1B2C3D4E5: client=unknown[49.36.12.8], sasl_method=LOGIN, sasl_username=rahul@guardlynx.in",
        "<22>Oct 29 11:00:00 mx1 postfix/cleanup[3001]: A1B2C3D4E5: hold: header Subject: Wire details from unknown[49.36.12.8]; "
        "from=<rahul@guardlynx.in> to=<vendor@acme-supplies.com> proto=ESMTP helo=<[192.168.1.4]>",
        "<22>Oct 29 11:00:00 mx1 postfix/qmgr[1201]: A1B2C3D4E5: from=<rahul@guardlynx.in>, size=3120, nrcpt=1 (queue active)",
    ]
    out, corr = _feed(lines)
    assert out == []
    flushed = corr.flush(datetime.now(timezone.utc) + timedelta(days=400), force=True)
    assert len(flushed) == 1
    r = flushed[0]
    assert r["status"] == "held" and r["authenticated"] is True
    assert r["subject"] == "Wire details" and r["recipients"] == ["vendor@acme-supplies.com"]


def test_exchange_message_tracking_csv_and_json():
    receive = ("2026-10-29T10:12:01.123Z,203.0.113.45,mail.partner.com,10.20.0.40,EXCH01,"
               "08DCF1A2B3C4D5E6;250 2.0.0 OK,EXCH01\\Default Frontend EXCH01,SMTP,RECEIVE,77311428612,"
               "<b7c9e1f0@partner.com>,1a2b3c4d-0000-1111-2222-333344445555,anita@guardlynx.in,,25344,1,,,"
               "\"Revised PO, please confirm\",sales@partner.com,sales@partner.com,,Incoming,,203.0.113.45,10.20.0.40,,"
               "Email,8c2d7a4e-1111-2222-3333-444455556666,15.02.1258.012")
    deliver = ("2026-10-29T10:12:02.501Z,10.20.0.40,EXCH01,10.20.0.40,EXCH01,MDB:abcd,,STOREDRIVER,DELIVER,77311428612,"
               "<b7c9e1f0@partner.com>,1a2b3c4d-0000-1111-2222-333344445555,anita@guardlynx.in,,25344,1,,,"
               "\"Revised PO, please confirm\",sales@partner.com,sales@partner.com,,Incoming,,,,,Email,x,15.02.1258.012")
    assert detect_mail_vendor(receive) == "exchange"
    ev = parse("<134>Oct 29 10:12:01 EXCH01 MSGTRK: " + receive, "10.20.0.40", "generic")
    assert ev["vendor"] == "exchange" and ev["mail"]["event"] == "receive"
    assert ev["mail"]["subject"] == "Revised PO, please confirm"
    corr = MailCorrelator()
    assert corr.feed(ev, "10.20.0.40") == []
    out = corr.feed(parse(deliver, "10.20.0.40", "generic"), "10.20.0.40")
    assert len(out) == 1
    r = out[0]
    assert r["sender"] == "sales@partner.com" and r["recipients"] == ["anita@guardlynx.in"]
    assert r["client_ip"] == "203.0.113.45" and r["status"] == "delivered" and r["size_bytes"] == 25344
    js = ('{"Timestamp":"2026-10-29T10:20:00Z","ClientIp":"198.51.100.9","EventId":"AGENTBLOCK","Source":"AGENT",'
          '"MessageId":"<zz@bad.example>","Recipients":["ceo@guardlynx.in"],"Sender":"x@bad.example",'
          '"MessageSubject":"Payment","RecipientStatus":"550 5.7.1 Content Filter Agent rejected"}')
    ev2 = parse(js, "10.20.0.40", "generic")
    assert ev2["vendor"] == "exchange"
    out2 = MailCorrelator().feed(ev2, "10.20.0.40")
    assert out2[0]["status"] == "rejected" and out2[0]["recipients"] == ["ceo@guardlynx.in"]


def test_zimbra_mailbox_lmtp_and_sendmail():
    z = ("2026-10-29 10:30:00,412 INFO  [LmtpServer-7] [name=sunil@guardlynx.in;mid=14;ip=10.20.0.25;] lmtp - "
         "Delivering message: size=8812 bytes, nrcpts=1, sender=alerts@bank-alerts.co.in, msgid=<a9@bank-alerts.co.in>")
    ev = parse(z, "10.20.0.30", "generic")
    assert ev["vendor"] == "zimbra"
    out = MailCorrelator().feed(ev, "10.20.0.30")
    assert out[0]["recipients"] == ["sunil@guardlynx.in"] and out[0]["sender"] == "alerts@bank-alerts.co.in"
    assert out[0]["status"] == "delivered" and out[0]["size_bytes"] == 8812

    sm = [
        "<22>Oct 29 10:40:00 mail2 sendmail[8812]: 9ATA01aB012345: from=<ops@vendor.net>, size=2345, class=0, nrcpts=1, "
        "msgid=<20261029.abc@vendor.net>, proto=ESMTP, daemon=MTA, relay=mx.vendor.net [198.51.100.20]",
        "<22>Oct 29 10:40:01 mail2 sendmail[8813]: 9ATA01aB012345: to=<ravi@guardlynx.in>, delay=00:00:01, "
        "xdelay=00:00:01, mailer=local, pri=32345, dsn=2.0.0, stat=Sent",
    ]
    evs = [parse(x, "10.20.0.26", "generic") for x in sm]
    assert all(e["vendor"] == "sendmail" for e in evs)
    corr = MailCorrelator()
    for e in evs:
        corr.feed(e, "10.20.0.26")
    out = corr.flush(force=True)
    assert out[0]["sender"] == "ops@vendor.net" and out[0]["client_ip"] == "198.51.100.20"
    assert out[0]["recipients"] == ["ravi@guardlynx.in"] and out[0]["status"] == "sent"
