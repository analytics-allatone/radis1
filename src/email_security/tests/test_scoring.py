"""Scorer tests with realistic headers and bodies.

    cd src && python -m pytest email_security/tests -q
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from email_security import mailparse as mp  # noqa: E402
from email_security.scoring import score_message, decide_action, lookalike_of  # noqa: E402

ORG = {"org_domains": ["guardlynx.in", "guardlynx.com"]}


def _h(*pairs):
    return [list(p) for p in pairs]


LEGIT = {
    "sender": "priya.sharma@infosys.com", "sender_name": "Priya Sharma",
    "recipients": ["rahul@guardlynx.in"],
    "subject": "Re: Q3 integration review notes",
    "headers": _h(
        ("Received", "from mail-pf1-f179.google.com (mail-pf1-f179.google.com [209.85.210.179]) by mx.guardlynx.in"),
        ("Authentication-Results", "mx.guardlynx.in; dkim=pass header.i=@infosys.com header.s=selector1 "
                                   "header.b=Kq3l9x2a; spf=pass (mx.guardlynx.in: domain of priya.sharma@infosys.com "
                                   "designates 209.85.210.179 as permitted sender) smtp.mailfrom=priya.sharma@infosys.com; "
                                   "dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=infosys.com"),
        ("From", "Priya Sharma <priya.sharma@infosys.com>"),
        ("Message-ID", "<CAF1x2y3@mail.infosys.com>"),
    ),
    "body_html": "<p>Hi Rahul,</p><p>Attached are the notes from today. The shared folder is at "
                 "<a href=\"https://infosys.sharepoint.com/sites/q3-review\">our SharePoint</a>.</p><p>Thanks, Priya</p>",
    "attachments": [{"name": "Q3-review-notes.pdf", "content_type": "application/pdf", "size": 184233}],
    "client_ip": "209.85.210.179",
}


def test_legitimate_message_is_clean():
    r = score_message(LEGIT, {**ORG, "sender_known": True})
    assert r["verdict"] == "clean", r
    assert r["score"] < 30
    assert r["auth"]["spf"] == "pass" and r["auth"]["dkim"] == "pass" and r["auth"]["dmarc"] == "pass"
    assert r["direction"] == "inbound"
    assert decide_action(r) == "deliver"


SPOOF = {
    "sender": "ceo@guardlynx.in", "sender_name": "Anil Mehta",
    "recipients": ["accounts@guardlynx.in"],
    "subject": "Urgent - wire transfer today",
    "headers": _h(
        ("Received", "from vps-31.contabo.host (unknown [185.244.25.13]) by mx.guardlynx.in"),
        ("Authentication-Results", "spf=fail (sender IP is 185.244.25.13) smtp.mailfrom=guardlynx.in; "
                                   "dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine "
                                   "header.from=guardlynx.in;compauth=fail reason=000"),
        ("Received-SPF", "Fail (protection.outlook.com: domain of guardlynx.in does not designate 185.244.25.13 as "
                         "permitted sender) receiver=protection.outlook.com; client-ip=185.244.25.13;"),
        ("Reply-To", "anil.mehta.ceo@gmail.com"),
    ),
    "reply_to": "anil.mehta.ceo@gmail.com",
    "body_text": "Are you at your desk? I need you to process a payment to a new vendor today. "
                 "Keep this confidential, I'm in a meeting. Reply with the remittance once done.",
    "client_ip": "185.244.25.13",
}


def test_spf_fail_spoof_of_own_domain_is_phish_and_bec():
    r = score_message(SPOOF, ORG)
    codes = {x["code"] for x in r["reasons"]}
    assert r["auth"]["spf"] == "fail" and r["auth"]["dmarc"] == "fail" and r["auth"]["compauth"] == "fail"
    assert "spoof_own_domain" in codes
    assert "reply_to_mismatch" in codes
    assert r["flags"]["spoof"] is True
    assert r["flags"]["bec"] is True
    assert r["verdict"] == "phish"
    assert r["score"] >= 80
    assert decide_action(r) == "quarantine"


LOOKALIKE = {
    "sender": "it-support@guardlynz.in", "sender_name": "RADIS IT Helpdesk",
    "recipients": ["meera@guardlynx.in"],
    "subject": "Your mailbox password expires today",
    "headers": _h(
        ("Authentication-Results", "mx.guardlynx.in; spf=pass smtp.mailfrom=guardlynz.in; dkim=pass "
                                   "header.d=guardlynz.in; dmarc=pass header.from=guardlynz.in"),
    ),
    "body_html": "<p>Your password will expire in 2 hours.</p>"
                 "<p><a href=\"https://guardlynz.in/owa/auth/login.aspx?u=meera\">Keep your account active</a></p>",
    "client_ip": "45.88.67.10",
}


def test_lookalike_domain_is_phish():
    assert lookalike_of("guardlynz.in", ORG["org_domains"])
    assert lookalike_of("guard1ynx.com", ORG["org_domains"])
    assert lookalike_of("guardlynx-secure.com", ORG["org_domains"])
    assert lookalike_of("guardlynx.co", ORG["org_domains"])
    assert lookalike_of("mail.guardlynx.in", ORG["org_domains"]) is None
    assert lookalike_of("infosys.com", ORG["org_domains"]) is None
    r = score_message(LOOKALIKE, {**ORG, "sender_known": False})
    codes = {x["code"] for x in r["reasons"]}
    assert "lookalike_domain" in codes and "url_lookalike" in codes
    assert "display_name_org" in codes
    assert "new_sender_domain" in codes
    assert r["verdict"] == "phish", r
    assert decide_action(r) == "quarantine"


CRED_PHISH = {
    "sender": "no-reply@m365-securemail.top", "sender_name": "Microsoft 365",
    "recipients": ["rahul@guardlynx.in"],
    "subject": "Unusual sign-in activity - verify your account",
    "headers": _h(("Authentication-Results", "mx.guardlynx.in; spf=softfail smtp.mailfrom=m365-securemail.top; "
                                             "dkim=none; dmarc=none")),
    "body_html": "<div>We detected unusual sign-in activity on your account. "
                 "To avoid suspension, verify your identity within 24 hours.</div>"
                 "<a href=\"http://185.234.219.12/office365/login.php?email=rahul@guardlynx.in\">"
                 "https://login.microsoftonline.com/</a> "
                 "<a href=\"https://bit.ly/3xYz9Q\">Review activity</a>",
    "client_ip": "185.234.219.12",
}


def test_credential_phish_with_ip_link_and_anchor_mismatch():
    r = score_message(CRED_PHISH, {**ORG, "sender_known": False})
    codes = {x["code"] for x in r["reasons"]}
    assert {"cred_phish_keywords", "url_ip_literal", "url_anchor_mismatch", "url_shortener"} <= codes
    assert r["verdict"] == "phish"
    assert r["score"] >= 70
    ip_link = next(u for u in r["urls"] if u["host"] == "185.234.219.12")
    assert "IP-literal host" in ip_link["flags"]


MALWARE = {
    "sender": "billing@quick-invoices.biz", "sender_name": "Accounts Receivable",
    "recipients": ["finance@guardlynx.in"],
    "subject": "Invoice INV-20931 overdue",
    "headers": _h(("Authentication-Results", "mx.guardlynx.in; spf=pass smtp.mailfrom=quick-invoices.biz; dkim=none; dmarc=none")),
    "body_text": "Please find the overdue invoice attached. The archive password is: 4471",
    "attachments": [
        {"name": "INV-20931.pdf.exe", "content_type": "application/x-msdownload", "size": 402112},
        {"name": "statement.zip", "content_type": "application/zip", "size": 22011},
        {"name": "Q3-orders.xlsm", "content_type": "application/vnd.ms-excel.sheet.macroEnabled.12", "size": 51200},
    ],
    "client_ip": "91.92.240.18",
}


def test_malware_attachment():
    r = score_message(MALWARE, ORG)
    codes = {x["code"] for x in r["reasons"]}
    assert {"att_double_ext", "att_encrypted_archive", "att_macro"} <= codes
    assert r["verdict"] == "malware"
    assert r["score"] >= 80
    att = {a["name"]: a for a in r["attachments"]}
    assert "double extension" in att["INV-20931.pdf.exe"]["flags"]
    assert "password-protected archive" in att["statement.zip"]["flags"]
    assert decide_action(r) == "quarantine"
    # malware stays malware even for an allow-listed sender
    r2 = score_message(MALWARE, {**ORG, "list_match": {"list": "allow", "kind": "domain", "value": "quick-invoices.biz"}})
    assert r2["verdict"] == "malware"


NEWSLETTER = {
    "sender": "news@email.zomato.com", "sender_name": "Zomato",
    "recipients": ["rahul@guardlynx.in"],
    "subject": "Your weekend food guide is here",
    "headers": _h(
        ("Authentication-Results", "mx.guardlynx.in; dkim=pass header.d=email.zomato.com; spf=pass "
                                   "smtp.mailfrom=bounce.email.zomato.com; dmarc=pass header.from=zomato.com"),
        ("List-Unsubscribe", "<https://email.zomato.com/unsub?u=abc>, <mailto:unsub@email.zomato.com>"),
        ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
        ("Precedence", "bulk"),
        ("Feedback-ID", "1:campaign-8812:zomato:sendgrid"),
        ("X-Mailer", "SendGrid"),
    ),
    "body_html": "<h1>Weekend picks</h1><a href=\"https://www.zomato.com/ncr/best-biryani\">Best biryani near you</a>"
                 "<p>You received this because you subscribed. <a href=\"https://email.zomato.com/unsub?u=abc\">Unsubscribe</a></p>",
}


def test_bulk_newsletter():
    r = score_message(NEWSLETTER, {**ORG, "sender_known": True})
    assert r["verdict"] == "bulk", r
    assert r["score"] < 50
    assert decide_action(r) == "deliver"
    assert decide_action(r, rules={"bulk": {"min_score": 0, "action": "tag"}}) == "tag"


def test_block_list_and_allow_list():
    blocked = score_message(LEGIT, {**ORG, "list_match": {"list": "block", "kind": "domain", "value": "infosys.com"}})
    assert blocked["flags"]["block_listed"] and blocked["score"] == 100
    assert decide_action(blocked, options={"block_action": "delete"}) == "delete"
    allowed = score_message(LOOKALIKE, {**ORG, "list_match": {"list": "allow", "kind": "address", "value": "it-support@guardlynz.in"}})
    assert allowed["verdict"] == "clean" and allowed["flags"]["allow_listed"]


def test_spam_header_and_keywords():
    msg = {"sender": "promo@deals4u.xyz", "recipients": ["a@guardlynx.in"], "subject": "YOU HAVE WON A PRIZE!!!",
           "headers": _h(("X-Spam-Flag", "YES"), ("X-Spam-Status", "Yes, score=9.1 required=5.0")),
           "body_text": "Claim your prize now, 100% free, act now. Casino bonus inside."}
    r = score_message(msg, ORG)
    assert r["verdict"] == "spam"
    assert decide_action(r) == "junk"


def test_mailparse_helpers():
    assert mp.split_addr("=?utf-8?B?UHJpeWEgU2hhcm1h?= <Priya@Infosys.com>") == ("Priya Sharma", "priya@infosys.com")
    assert mp.registrable("mail.corp.co.uk") == "corp.co.uk"
    assert mp.registrable("a.b.example.com") == "example.com"
    links = mp.extract_links('<a href="https://x.com/a">see <b>https://y.com</b></a> www.z.org/path.', None)
    assert [ln["host"] for ln in links] == ["x.com", "www.z.org"]
    assert links[0]["text"] == "see https://y.com"
    a = mp.parse_auth([["ARC-Authentication-Results", "i=1; mx.google.com; dkim=fail header.i=@x.com; spf=neutral; dmarc=fail"]])
    assert a == {**a, "spf": "neutral", "dkim": "fail", "dmarc": "fail"}
    assert mp.html_to_text("<style>p{}</style><p>Hello</p><script>x()</script><p>World</p>") == "Hello\nWorld"
