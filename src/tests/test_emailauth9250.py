"""v9.25.0 - E-mail authentication: SPF / DKIM / DMARC checks, DMARC aggregate reports, the sending report, the
reports mailbox and the placement test.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_emailauth9250.py -q
"""
import asyncio
import base64
import gzip
import io
import os
import sys
import time
import uuid
import zipfile

import httpx
import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from email_security import dmarcreport as R      # noqa: E402
from email_security import domainauth as A       # noqa: E402
from tests.test_phish9210 import _tok            # noqa: E402


class FakeDns:
    """TXT and MX answers from a dictionary; a name mapped to an Exception-like string "!x" fails the lookup."""
    def __init__(self, txt=None, mx=None, ptr=None, gone=()):
        self.t, self.m, self.p, self.asked, self.gone = txt or {}, mx or {}, ptr or {}, [], set(gone)

    async def txt(self, name):
        self.asked.append(name)
        v = self.t.get(name)
        if v == "!":
            return [], "error: Timeout"
        return (list(v), "ok") if v else ([], "nxdomain" if name in self.gone else "none")

    async def mx(self, name):
        return self.m.get(name, [])

    async def ptr(self, ip):
        return self.p.get(ip)


def _rsa_p(bits):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    return base64.b64encode(k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


KEY2048, KEY1024 = _rsa_p(2048), _rsa_p(1024)
run = lambda c: asyncio.run(c)                    # noqa: E731


def REPORT(org="google.com", rid="r1", domain="acme.test", begin=None, rows=""):
    begin = begin or int(time.time()) - 86400
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feedback><report_metadata><org_name>{org}</org_name><email>noreply@{org}</email><report_id>{rid}</report_id>
<date_range><begin>{begin}</begin><end>{begin + 86399}</end></date_range></report_metadata>
<policy_published><domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp><pct>100</pct></policy_published>
{rows}</feedback>""".encode()


def ROW(ip, count, disp="none", dkim="pass", spf="pass", frm="acme.test", dkim_d="acme.test", sel="s1", spf_d="acme.test", reason=""):
    why = f"<reason><type>{reason}</type></reason>" if reason else ""
    return f"""<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated><disposition>{disp}</disposition>
<dkim>{dkim}</dkim><spf>{spf}</spf>{why}</policy_evaluated></row><identifiers><header_from>{frm}</header_from></identifiers>
<auth_results><dkim><domain>{dkim_d}</domain><selector>{sel}</selector><result>{dkim}</result></dkim>
<spf><domain>{spf_d}</domain><result>{spf}</result></spf></auth_results></record>"""


# ── pure: input ───────────────────────────────────────────────────────────────
def test_domain_and_selector_input_is_cleaned():
    assert A.clean_domain(" https://Mail.Acme-Corp.com/x ") == "mail.acme-corp.com"
    assert A.clean_domain("user@allatone.in") == "allatone.in"
    for bad in ("", "localhost", "a b.com", "-x.com", "x..com", "1.2.3.4"):
        assert A.clean_domain(bad) is None
    assert A.clean_selectors(["Selector1", "s1._domainkey.acme.test", "bad sel", "s1", ""]) == ["selector1", "s1"]
    assert A.org_domain("mail.acme.co.in") == "acme.co.in" and A.org_domain("a.b.acme.com") == "acme.com" and A.org_domain("acme.com") == "acme.com"


# ── pure: SPF ─────────────────────────────────────────────────────────────────
def test_spf_is_judged_and_its_lookups_are_counted_through_includes():
    dns = FakeDns({"acme.test": ["v=spf1 include:_spf.a.test include:b.test mx ip4:203.0.113.5 -all", "google-site-verification=x"],
                   "_spf.a.test": ["v=spf1 include:c.test ip4:198.51.100.0/24 ~all"], "b.test": ["v=spf1 a ip6:2001:db8::/32 -all"],
                   "c.test": ["v=spf1 ip4:192.0.2.1 -all"]})
    s = run(A.check_spf(dns, "acme.test"))
    # include a (1) + its include c (1) + include b (1) + b's "a" (1) + mx (1)
    assert s["status"] == "ok" and s["all"] == "-all" and s["lookups"] == 5 and not s["issues"]
    assert [c["domain"] for c in s["tree"]["children"]] == ["_spf.a.test", "b.test"] and s["tree"]["children"][0]["children"][0]["domain"] == "c.test"

    assert run(A.check_spf(FakeDns({"x.test": ["hello"]}), "x.test"))["status"] == "missing"
    two = run(A.check_spf(FakeDns({"x.test": ["v=spf1 -all", "v=spf1 ~all"]}), "x.test"))
    assert two["status"] == "error" and "2 SPF records" in two["issues"][0]["title"]
    plus = run(A.check_spf(FakeDns({"x.test": ["v=spf1 +all"]}), "x.test"))
    assert plus["status"] == "error" and plus["issues"][0]["level"] == "critical"
    assert run(A.check_spf(FakeDns({"x.test": ["v=spf1 ip4:1.2.3.4 ?all"]}), "x.test"))["status"] == "weak"
    assert run(A.check_spf(FakeDns({"x.test": ["v=spf1 ip4:1.2.3.4"]}), "x.test"))["status"] == "weak"
    assert run(A.check_spf(FakeDns({"x.test": ["v=spf1 redirect=y.test"], "y.test": ["v=spf1 ip4:1.2.3.4 -all"]}), "x.test"))["status"] == "ok"
    failed = run(A.check_spf(FakeDns({"x.test": "!"}), "x.test"))
    assert failed["status"] == "unknown" and failed["lookup_failed"]            # a failed lookup is never reported as "no record"
    broken = run(A.check_spf(FakeDns({"x.test": ["v=spf1 include:gone.test -all"]}), "x.test"))
    assert any("gone.test" in i["title"] for i in broken["issues"])
    loop = run(A.check_spf(FakeDns({"x.test": ["v=spf1 include:y.test -all"], "y.test": ["v=spf1 include:x.test -all"]}), "x.test"))
    assert loop["lookups"] == 2                                                # and it ends


def test_spf_over_ten_lookups_is_an_error_and_a_flattened_record_is_offered_only_when_safe():
    txt = {"big.test": ["v=spf1 " + " ".join(f"include:i{n}.test" for n in range(11)) + " ~all"]}
    txt.update({f"i{n}.test": [f"v=spf1 ip4:198.51.100.{n} -all"] for n in range(11)})
    s = run(A.check_spf(FakeDns(txt), "big.test"))
    assert s["lookups"] == 11 and s["status"] == "error" and "11 DNS lookups" in s["issues"][0]["title"]
    assert s["flattened"] == "v=spf1 " + " ".join(f"ip4:198.51.100.{n}" for n in range(11)) + " ~all"
    txt["i3.test"] = ["v=spf1 a:mail.i3.test -all"]                            # an "a" cannot be flattened without guessing
    assert run(A.check_spf(FakeDns(txt), "big.test"))["flattened"] is None


# ── pure: DKIM ────────────────────────────────────────────────────────────────
def test_dkim_keys_are_found_measured_and_problems_named():
    dns = FakeDns({"s1._domainkey.acme.test": [f"v=DKIM1; k=rsa; p={KEY2048}"], "old._domainkey.acme.test": [f"v=DKIM1; p={KEY1024}; t=y"],
                   "gone._domainkey.acme.test": ["v=DKIM1; p="], "selector1._domainkey.acme.test": [f"k=rsa; p={KEY2048}"]})
    d = run(A.check_dkim(dns, "acme.test", ["old", "gone", "missing"]))
    by = {s["selector"]: s for s in d["selectors"]}
    assert d["status"] == "ok" and by["s1"]["bits"] == 2048 and by["selector1"]["found"] and not by["s1"]["named"]   # found among the usual names
    assert by["old"]["bits"] == 1024 and by["old"]["testing"] and by["gone"]["revoked"] and by["missing"]["found"] is False
    titles = " | ".join(i["title"] for i in d["issues"])
    assert "old is 1024 bits" in titles and "test mode" in titles and "No DKIM key at selector missing" in titles
    none = run(A.check_dkim(FakeDns({}), "acme.test", []))
    assert none["status"] == "unknown" and "No DKIM key found" in none["issues"][0]["title"] and none["tried"] == len(A.COMMON_SELECTORS)


# ── pure: DMARC ───────────────────────────────────────────────────────────────
def test_dmarc_policy_stage_reports_and_inheritance():
    none = run(A.check_dmarc(FakeDns({}), "acme.test"))
    assert none["status"] == "missing" and none["issues"][0]["level"] == "critical"
    mon = run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=none; rua=mailto:d@acme.test,mailto:x@agg.example!10m"],
                                     "acme.test._report._dmarc.agg.example": ["v=DMARC1"]}), "acme.test"))
    assert mon["status"] == "monitor" and mon["policy"] == "none" and mon["rua"] == ["d@acme.test", "x@agg.example"]
    assert [i["title"] for i in mon["issues"]] == ["DMARC is monitoring only (p=none)"]
    unauth = run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=none; rua=mailto:x@agg.example"]}), "acme.test"))
    assert any("not authorised" in i["title"] for i in unauth["issues"])
    part = run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=quarantine; pct=25; sp=none; adkim=s"]}), "acme.test"))
    assert part["status"] == "partial" and part["pct"] == 25 and part["adkim"] == "s"
    assert {"No address for DMARC reports (rua)", "Subdomains are not protected (sp=none)"} <= {i["title"] for i in part["issues"]}
    rej = run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=reject; rua=mailto:d@acme.test"]}), "acme.test"))
    assert rej["status"] == "ok" and not rej["issues"]
    sub = run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@acme.test"]}), "mail.acme.test"))
    assert sub["inherited_from"] == "acme.test" and sub["policy"] == "quarantine"                  # a subdomain gets the parent's sp
    assert run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=banana"]}), "acme.test"))["status"] == "error"
    assert run(A.check_dmarc(FakeDns({"_dmarc.acme.test": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]}), "acme.test"))["status"] == "error"
    assert run(A.check_dmarc(FakeDns({"_dmarc.acme.test": "!"}), "acme.test"))["status"] == "unknown"


def test_the_whole_check_grades_the_domain_and_gives_the_next_step():
    bare = run(A.check_domain("acme.test", [], FakeDns({})))
    assert bare["grade"] == "F" and bare["score"] == 0 and bare["stage"] == 0 and not bare["protected"]
    assert [s["title"] for s in bare["steps"]] == ["Publish an SPF record", "Switch on DKIM signing", "Publish a DMARC record in monitoring mode"]
    assert bare["steps"][2]["record"] == {"host": "_dmarc.acme.test", "type": "TXT", "value": "v=DMARC1; p=none; rua=mailto:dmarc-reports@acme.test; fo=1"}

    gone = run(A.check_domain("typo.test", [], FakeDns({}, gone=["typo.test"])))     # a name that does not exist is not "no SPF record"
    assert gone["resolvable"] is False and gone["grade"] is None and [i["title"] for i in gone["issues"]] == ["The domain was not found in DNS"]

    txt = {"acme.test": ["v=spf1 ip4:203.0.113.5 -all"], "s1._domainkey.acme.test": [f"v=DKIM1; p={KEY2048}"],
           "_dmarc.acme.test": ["v=DMARC1; p=none; rua=mailto:d@acme.test"]}
    mon = run(A.check_domain("acme.test", [], FakeDns(txt, mx={"acme.test": ["mx1.acme.test"]})))
    assert mon["score"] == 70 and mon["grade"] == "C" and mon["stage_label"] == "Monitoring" and mon["mx"] == ["mx1.acme.test"]
    assert mon["steps"][0]["title"] == "Collect reports for two to four weeks"
    low = run(A.check_domain("acme.test", [], FakeDns(txt), traffic={"messages": 5000, "pass_pct": 81.0}))
    assert low["steps"][0]["title"] == "Fix your failing senders before enforcing"       # never told to enforce while its own mail fails
    high = run(A.check_domain("acme.test", [], FakeDns(txt), traffic={"messages": 5000, "pass_pct": 99.2}))
    assert high["steps"][0]["title"] == "Move DMARC to quarantine" and high["steps"][0]["record"]["value"] == "v=DMARC1; p=quarantine; rua=mailto:d@acme.test"
    few = run(A.check_domain("acme.test", [], FakeDns(txt), traffic={"messages": 40, "pass_pct": 100.0}))
    assert few["steps"][0]["title"] != "Move DMARC to quarantine"                        # 40 messages is not evidence

    txt["_dmarc.acme.test"] = ["v=DMARC1; p=reject; rua=mailto:d@acme.test"]
    top = run(A.check_domain("acme.test", [], FakeDns(txt)))
    assert top["score"] == 100 and top["grade"] == "A" and top["protected"] and top["steps"] == [] and top["stage"] == 3


# ── pure: reports ─────────────────────────────────────────────────────────────
def test_reports_are_read_from_xml_gz_and_zip_and_hostile_files_are_refused():
    xml = REPORT(rows=ROW("203.0.113.5", 90) + ROW("198.51.100.7", 10, disp="quarantine", dkim="fail", spf="fail", dkim_d="evil.example", spf_d="evil.example")
                 + ROW("not-an-ip", 5) + ROW("192.0.2.9", 0))
    rep = R.parse(xml)
    assert (rep["org"], rep["domain"], rep["report_id"], rep["policy"]["p"]) == ("google.com", "acme.test", "r1", "none")
    assert [(r["ip"], r["count"], r["passed"], r["disposition"]) for r in rep["rows"]] == [("203.0.113.5", 90, True, "none"), ("198.51.100.7", 10, False, "quarantine")]
    assert rep["rows"][0]["dkim"] == [{"domain": "acme.test", "selector": "s1", "result": "pass"}]
    ns = xml.replace(b"<feedback>", b'<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">')
    assert len(R.parse(ns)["rows"]) == 2                                          # some receivers send a namespace

    assert R.extract("r.xml.gz", gzip.compress(xml)) == [xml]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.xml", xml); z.writestr("readme.txt", "x"); z.writestr("b.xml", xml)
    assert R.extract("r.zip", buf.getvalue()) == [xml, xml]

    for bad, say in ((b"", "empty"), (b"\x1f\x8bnot gzip", ".gz"), (b"PKnot zip", ".zip")):
        with pytest.raises(R.ReportError, match=say):
            R.extract("x", bad)
    bomb = gzip.compress(b"0" * (R.MAX_XML + 10))
    with pytest.raises(R.ReportError, match="20 MB"):
        R.extract("bomb.gz", bomb)
    xxe = b'<?xml version="1.0"?><!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]><feedback>&x;</feedback>'
    for bad, say in ((xxe, "DTD"), (b"<html></html>", "feedback"), (b"<feedback", "valid XML"), (b"<feedback></feedback>", "lacks")):
        with pytest.raises(R.ReportError, match=say):
            R.parse(bad)


# ── end to end, real PostgreSQL and the real app ──────────────────────────────
@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_domains_reports_sending_report_mailbox_and_placement_end_to_end(monkeypatch):
    from sqlalchemy import delete, select
    from db.db import create_db_and_tables, get_async_session
    from email_security import authservice as S
    from email_security import pipeline
    from main import app
    from models.email_model import (DmarcReports, DmarcRows, EmailAuthDomains, EmailAuthSettings, EmailAuthTests,
                                    EmailConnectors, EmailMessages)

    tag = uuid.uuid4().hex[:8]
    dom = f"acme-{tag}.test"
    txt = {dom: ["v=spf1 ip4:203.0.113.5 -all"], f"_dmarc.{dom}": [f"v=DMARC1; p=none; rua=mailto:dmarc@{dom}"]}
    dns = FakeDns(txt, ptr={"203.0.113.5": "mail.acme.test", "198.51.100.7": None})
    monkeypatch.setattr(A, "Dns", lambda *a, **k: dns)
    made = {"conn": []}

    async def go():
        await create_db_and_tables()
        admin, analyst, viewer = _tok(), _tok(role="analyst", email="an@v9250.test"), _tok(role="view_only", email="v@v9250.test")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            # ── add: checked at once; bad input and duplicates refused; a viewer cannot write ──
            assert (await c.post("/email/auth/domains", json={"domain": "not a domain"}, headers=admin)).status_code == 422
            assert (await c.post("/email/auth/domains", json={"domain": dom}, headers=viewer)).status_code == 403
            dns.gone.add(f"typo-{tag}.test")
            r = await c.post("/email/auth/domains", json={"domain": f"typo-{tag}.test"}, headers=admin)
            assert r.status_code == 422 and "not found in public DNS" in r.json()["detail"]
            r = await c.post("/email/auth/domains", json={"domain": f"https://{dom.upper()}/"}, headers=analyst)
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            did = d["id"]
            assert (d["domain"], d["spf"], d["dkim"], d["dmarc"], d["stage"], d["protected"]) == (dom, "ok", "unknown", "monitor", 1, False)
            assert d["next_step"] == "Switch on DKIM signing"
            assert (await c.post("/email/auth/domains", json={"domain": dom}, headers=admin)).status_code == 409

            # ── upload: stored once, a second upload is a duplicate, a foreign domain is skipped, junk is named ──
            day = int(time.time()) - 2 * 86400
            g = REPORT("google.com", f"g-{tag}", dom, day, ROW("203.0.113.5", 900, frm=dom, dkim_d=dom, spf_d=dom, sel="sel9")
                       + ROW("198.51.100.7", 60, disp="quarantine", dkim="fail", spf="fail", frm=dom, dkim_d="evil.example", spf_d="evil.example")
                       + ROW("192.0.2.44", 40, dkim="fail", spf="pass", frm=dom, dkim_d=dom, spf_d=dom))
            m = REPORT("Outlook.com", f"m-{tag}", f"news.{dom}", day + 86400, ROW("203.0.113.5", 100, frm=f"news.{dom}", dkim_d=dom, spf_d=dom)
                       + ROW("198.51.100.7", 20, disp="reject", dkim="fail", spf="fail", frm=f"news.{dom}", dkim_d="evil.example", spf_d="evil.example"))
            other = REPORT("google.com", f"o-{tag}", "someone-else.example", day, ROW("203.0.113.5", 5))
            files = [("files", ("g.xml.gz", gzip.compress(g), "application/gzip")), ("files", ("m.xml", m, "text/xml")),
                     ("files", ("o.xml", other, "text/xml")), ("files", ("junk.xml", b"<html/>", "text/xml"))]
            assert (await c.post("/email/auth/reports/upload", files=files, headers=viewer)).status_code == 403
            r = await c.post("/email/auth/reports/upload", files=files, headers=analyst)
            assert r.status_code == 200, r.text
            u = r.json()["data"]
            assert (u["imported"], u["duplicate"], u["skipped"], u["error"]) == (2, 0, 1, 1)
            assert [x["state"] for x in u["results"]] == ["imported", "imported", "skipped", "error"] and "feedback" in u["results"][3]["error"]
            u2 = (await c.post("/email/auth/reports/upload", files=files[:2], headers=analyst)).json()["data"]
            assert (u2["imported"], u2["duplicate"]) == (0, 2)

            # ── what the reports say ──
            r = await c.get(f"/email/auth/domains/{did}?days=30", headers=viewer)
            assert r.status_code == 200, r.text
            v = r.json()["data"]
            s = v["summary"]
            assert (s["messages"], s["passed"], s["failed"], s["pass_pct"]) == (1120, 1040, 80, 92.9)
            assert (s["delivered"], s["quarantined"], s["rejected"]) == (1040, 60, 20) and (s["sources"], s["failing_sources"], s["reports"], s["reporters"]) == (3, 1, 2, 2)
            assert s["spf_pct"] == 92.9 and s["dkim_pct"] == 89.3
            assert [(t["passed"], t["failed"]) for t in v["trend"]] == [(940, 60), (100, 20)]
            src = {x["ip"]: x for x in v["sources"]}
            assert [x["ip"] for x in v["sources"]] == ["203.0.113.5", "198.51.100.7", "192.0.2.44"]
            assert (src["203.0.113.5"]["kind"], src["203.0.113.5"]["messages"], src["203.0.113.5"]["host"]) == ("authorised", 1000, "mail.acme.test")
            assert (src["198.51.100.7"]["kind"], src["198.51.100.7"]["quarantined"], src["198.51.100.7"]["rejected"]) == ("unknown", 60, 20)
            assert src["192.0.2.44"]["kind"] == "authorised" and src["192.0.2.44"]["dkim_aligned"] == 0   # passes on SPF alone
            rec = {x["receiver"]: x for x in v["delivery"]["receivers"]}
            assert (rec["google.com"]["delivered"], rec["google.com"]["quarantined"], rec["google.com"]["delivered_pct"]) == (940, 60, 94.0)
            assert (rec["Outlook.com"]["delivered"], rec["Outlook.com"]["rejected"]) == (100, 20)
            # the next step now speaks from the reports, and the selector receivers saw is checked on the next check
            assert v["check"]["steps"][-1]["title"] == "Fix your failing senders before enforcing"
            txt[f"sel9._domainkey.{dom}"] = [f"v=DKIM1; p={KEY2048}"]
            chk = (await c.post(f"/email/auth/domains/{did}/check", headers=analyst)).json()["data"]
            assert chk["dkim"] == "ok" and chk["score"] == 70
            lst = (await c.get("/email/auth/domains", headers=viewer)).json()["data"]["domains"]
            assert [x for x in lst if x["id"] == did][0]["traffic"]["messages"] == 1120
            reps = (await c.get(f"/email/auth/reports?domain_id={did}", headers=viewer)).json()["data"]["reports"]
            assert [(x["receiver"], x["messages"], x["passed"]) for x in reps] == [("Outlook.com", 120, 100), ("google.com", 1000, 940)]

            # ── own mail server log joins the sending report ──
            async with get_async_session() as db:
                from datetime import datetime, timezone
                for st, det in (("sent", None), ("sent", None), ("bounced", "550 5.7.1 rejected as spam"), ("deferred", "451 try later")):
                    db.add(EmailMessages(received_at=datetime.now(timezone.utc), connector_kind="mailserver", source="syslog", direction="outbound",
                                         sender=f"a@{dom}", sender_domain=dom, recipients=["x@example.org"], status=st, status_detail=det, subject=f"t-{tag}"))
                await db.commit()
            ms = (await c.get(f"/email/auth/domains/{did}", headers=viewer)).json()["data"]["delivery"]["mail_server"]
            assert (ms["messages"], ms["accepted"], ms["bounced"], ms["deferred"], ms["accepted_pct"]) == (4, 2, 1, 1, 50.0)
            assert {p["status"] for p in ms["problems"]} == {"bounced", "deferred"} and "rejected as spam" in str(ms["problems"])

            # ── reports mailbox: Microsoft 365 through a stand-in for Graph ──
            calls = []
            newrep = REPORT("Yahoo", f"y-{tag}", dom, day + 2 * 86400, ROW("203.0.113.5", 50, frm=dom, dkim_d=dom, spf_d=dom))

            def graph(req: httpx.Request):
                calls.append(str(req.url))
                p = req.url.path
                if "oauth2" in p:
                    return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
                if "denied" in p:
                    return httpx.Response(403, json={"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})
                if p.endswith("/mailFolders/inbox/messages") and "contains" not in str(req.url):
                    return httpx.Response(200, json={"value": [{"id": "m1", "subject": "Report domain", "receivedDateTime": "2026-11-20T10:00:00Z", "hasAttachments": True},
                                                               {"id": "m2", "subject": "hello", "receivedDateTime": "2026-11-20T11:00:00Z", "hasAttachments": False}]})
                if p.endswith("/messages/m1/attachments"):
                    return httpx.Response(200, json={"value": [
                        {"name": "yahoo.xml.gz", "size": 400, "contentBytes": base64.b64encode(gzip.compress(newrep)).decode()},
                        {"name": "g.xml", "size": 400, "contentBytes": base64.b64encode(g).decode()},
                        {"name": "logo.png", "size": 10, "contentBytes": "AAAA"}]})
                if "junkemail" in p:
                    return httpx.Response(200, json={"value": [{"id": "j1", "subject": "x", "receivedDateTime": "2026-11-26T09:00:00Z",
                                                                "from": {"emailAddress": {"address": f"Sales@{dom}"}},
                                                                "internetMessageHeaders": [{"name": "Authentication-Results", "value": f"spf=pass smtp.mailfrom={dom}; dkim=fail; dmarc=pass action=none header.from={dom}"}]}]})
                if p.endswith("/mailFolders/inbox/messages"):
                    return httpx.Response(200, json={"value": []})
                return httpx.Response(403, json={"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})
            client = httpx.AsyncClient(transport=httpx.MockTransport(graph))
            monkeypatch.setattr(S.C, "http_client", lambda *a, **k: httpx.AsyncClient(transport=httpx.MockTransport(graph)))
            async with get_async_session() as db:
                conn = EmailConnectors(name=f"it-{tag}", kind="m365", enabled=False, poll_seconds=120, config={"tenant_id": "t", "client_id": "a", "mailboxes": [f"dmarc@{dom}"]},
                                       secret_enc=pipeline.seal({"client_secret": "s"}), state={}, status="never", messages_seen=0, mailboxes=0)
                gm = EmailConnectors(name=f"gm-{tag}", kind="gmail", enabled=False, poll_seconds=120, config={}, secret_enc=None, state={}, status="never", messages_seen=0, mailboxes=0)
                db.add_all([conn, gm])
                await db.commit()
                made["conn"] = [conn.id, gm.id]
            cid, gid = made["conn"]
            assert (await c.put("/email/auth/settings", json={"connector_id": cid, "mailbox": f"dmarc@{dom}"}, headers=analyst)).status_code == 403
            assert (await c.put("/email/auth/settings", json={"connector_id": cid, "mailbox": "nope"}, headers=admin)).status_code == 422
            assert (await c.put("/email/auth/settings", json={"connector_id": gid, "mailbox": f"dmarc@{dom}"}, headers=admin)).status_code == 422
            r = await c.put("/email/auth/settings", json={"connector_id": cid, "mailbox": f"DMARC@{dom}"}, headers=admin)
            assert r.status_code == 200 and r.json()["data"]["mailbox"] == f"dmarc@{dom}", r.text
            r = await c.post("/email/auth/mailbox/check", headers=admin)
            assert r.status_code == 200, r.text
            mb = r.json()["data"]
            assert (mb["mails"], mb["imported"], mb["duplicate"], mb["errors"]) == (1, 1, 1, 0) and "1 new report(s)" in r.json()["message"]
            assert (await c.get(f"/email/auth/domains/{did}", headers=viewer)).json()["data"]["summary"]["messages"] == 1170
            # the hourly pass does not read again before the hour is up, and never raises when Microsoft refuses
            async with get_async_session() as db:
                n = len(calls)
                assert (await S.tick(db, dns, client))["mailbox"] is None and len(calls) == n
                st = await S.get_settings(db)
                st.mailbox, st.last_check_at = f"denied@{dom}", None
                await db.commit()
                out = await S.tick(db, dns, client)
                assert out["mailbox"]["ok"] is False and "Access is denied" in out["mailbox"]["error"]
            assert "Access is denied" in (await c.get("/email/auth/settings", headers=viewer)).json()["data"]["last_error"]
            assert (await c.post("/email/auth/mailbox/check", headers=admin)).status_code == 400

            # ── placement test: RADIS sends nothing; it finds the mail a person sent ──
            assert (await c.post(f"/email/auth/domains/{did}/tests", json={"connector_id": cid, "mailbox": "x"}, headers=analyst)).status_code == 422
            r = await c.post(f"/email/auth/domains/{did}/tests", json={"connector_id": cid, "mailbox": f"inbox@{dom}"}, headers=analyst)
            assert r.status_code == 200, r.text
            t = r.json()["data"]
            assert t["code"].startswith("RADIS-") and t["result"] is None
            r = await c.get(f"/email/auth/tests/{t['id']}", headers=viewer)
            res = r.json()["data"]["result"]
            assert (res["placement"], res["spf"], res["dkim"], res["dmarc"], res["from_matches"], res["provider"]) == ("junk", "pass", "fail", "pass", True, "Microsoft 365")
            assert any(f"contains(subject,'{t['code']}')" in u.replace("%27", "'").replace("%28", "(").replace("%29", ")").replace("%2C", ",") for u in calls)
            n = len(calls)
            assert (await c.get(f"/email/auth/tests/{t['id']}", headers=viewer)).json()["data"]["result"]["placement"] == "junk" and len(calls) == n   # stored, not searched again
            assert len((await c.get(f"/email/auth/domains/{did}/tests", headers=viewer)).json()["data"]["tests"]) == 1

            # ── delete: admin only, and the reports go with it ──
            assert (await c.delete(f"/email/auth/domains/{did}", headers=analyst)).status_code == 403
            assert (await c.delete(f"/email/auth/domains/{did}", headers=admin)).status_code == 200
            async with get_async_session() as db:
                assert (await db.execute(select(DmarcRows.id).where(DmarcRows.domain_id == did))).first() is None
                assert (await db.execute(select(DmarcReports.id).where(DmarcReports.domain_id == did))).first() is None
        finally:
            async with get_async_session() as db:
                ids = (await db.execute(select(EmailAuthDomains.id).where(EmailAuthDomains.domain == dom))).scalars().all()
                for i in ids:
                    await db.execute(delete(DmarcRows).where(DmarcRows.domain_id == i))
                    await db.execute(delete(DmarcReports).where(DmarcReports.domain_id == i))
                    await db.execute(delete(EmailAuthTests).where(EmailAuthTests.domain_id == i))
                await db.execute(delete(EmailAuthDomains).where(EmailAuthDomains.domain == dom))
                await db.execute(delete(EmailMessages).where(EmailMessages.subject == f"t-{tag}"))
                if made["conn"]:
                    await db.execute(delete(EmailConnectors).where(EmailConnectors.id.in_(made["conn"])))
                st = await db.get(EmailAuthSettings, 1)
                if st:
                    st.connector_id = st.mailbox = st.last_check_at = st.last_ok_at = st.last_error = st.last_note = None
                await db.commit()
            await c.aclose()

    asyncio.run(go())
