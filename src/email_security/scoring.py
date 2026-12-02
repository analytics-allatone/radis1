"""Email verdict engine — pure, no I/O.

    score_message(msg, ctx) -> {"verdict", "score", "reasons", "flags", "auth", "urls", "attachments"}

`msg` is the normalised message every connector produces:
    sender, sender_name, reply_to, return_path, recipients[], subject,
    headers [[name, value]], body_text, body_html, urls[] (optional, else
    extracted from the body), attachments [{name, content_type, size, encrypted?}],
    client_ip, client_hostname, helo, direction (optional), authenticated (bool,
    SASL/submission), mta_verdict (content filter result from the mail server log)

`ctx` carries what needs the database, looked up by the caller:
    org_domains[]          the organisation's own domains (spoof / lookalike / direction)
    sender_known           False when the sender domain has never been seen before
                           (None = unknown, not scored)
    sender_bad             count of earlier phish/malware/spam from this domain
    list_match             {"list": "allow"|"block", "kind", "value"} or None

Verdicts: clean | spam | bulk | phish | malware | suspicious, score 0–100.
Every point of score comes with a reason {code, label, weight, category, detail}.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Optional

from email_security import mailparse as mp

VERDICTS = ("clean", "bulk", "spam", "suspicious", "phish", "malware")

FREEMAIL = {"gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com", "outlook.com", "hotmail.com",
            "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com",
            "gmx.net", "mail.com", "yandex.ru", "yandex.com", "zoho.com", "rediffmail.com", "mail.ru", "tutanota.com"}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "short.io", "lnkd.in", "qrco.de",
              "v.gd", "x.co", "trib.al", "shorte.st", "adf.ly", "bitly.com", "tiny.one", "u.to"}

EXEC_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1",
            "psm1", "msi", "msp", "jar", "lnk", "cpl", "reg", "dll", "iso", "img", "vhd", "vhdx", "appx",
            "msix", "xll", "chm", "scf", "url", "application", "gadget", "inf", "sct", "apk"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppam", "ppsm", "sldm", "one"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tgz", "tar", "ace", "cab", "arj", "bz2", "xz", "lzh", "z"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
           "csv", "odt", "mp3", "mp4", "wav"}

CRED_PHRASES = (
    "verify your account", "verify your identity", "confirm your identity", "confirm your account",
    "your password will expire", "password expires", "password has expired", "reset your password",
    "unusual sign-in", "unusual sign in", "suspicious sign-in", "suspicious activity", "unusual activity",
    "mailbox is full", "mailbox storage", "storage quota", "account will be suspended", "account has been suspended",
    "account will be closed", "account will be locked", "account has been locked", "re-activate your account",
    "reactivate your account", "validate your account", "update your payment", "shared a document with you",
    "shared a file with you", "has shared", "view document", "review document", "sign in to view",
    "log in to view", "login to view", "click here to login", "click here to log in", "click here to verify",
    "keep your account active", "your account access", "voicemail", "new voice message", "kyc", "re-validate",
    "action required", "immediate action", "will be deactivated", "security alert", "docusign",
)
BEC_PHRASES = (
    "change of bank details", "change in bank details", "updated bank details", "update our bank",
    "new bank account", "new banking details", "bank account has changed", "banking information has changed",
    "change our banking", "remittance", "wire transfer", "urgent wire", "urgent payment", "outstanding invoice",
    "overdue invoice", "process the payment", "process a payment", "kindly process", "kindly make the payment",
    "iban", "swift code", "gift card", "gift cards", "itunes card", "are you available", "are you at your desk",
    "i need a favor", "i need you to", "quick task", "keep this confidential", "strictly confidential",
    "payment instructions", "beneficiary", "vendor master", "ach details", "neft", "rtgs",
)
SPAM_PHRASES = (
    "viagra", "cialis", "casino", "lottery", "you have won", "you've won", "claim your prize", "congratulations you",
    "work from home", "make money fast", "earn $", "earn money", "100% free", "risk-free", "no credit check",
    "crypto investment", "bitcoin investment", "double your", "weight loss", "miracle", "act now",
    "limited time offer", "cheap meds", "online pharmacy", "adult", "dating", "hot singles", "inheritance",
    "beneficiary of", "million dollars", "nigerian prince", "loan approved", "pre-approved",
)
ESP_MARKERS = ("mailchimp", "sendgrid", "mailgun", "amazonses", "sparkpost", "constant contact", "hubspot",
               "marketo", "salesforce marketing", "exacttarget", "sendinblue", "brevo", "klaviyo", "mailjet",
               "campaign monitor", "pardot", "mandrill", "postmark", "zoho campaigns", "moengage", "netcore")

# homoglyph / typo normalisation for lookalike detection
_GLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("|", "l"), ("3", "e"), ("5", "s"), ("$", "s"),
           ("@", "a"), ("4", "a"), ("7", "t"), ("8", "b"), ("i", "l")]


def _reason(code, label, weight, category, detail=None) -> dict:
    r = {"code": code, "label": label, "weight": int(weight), "category": category}
    if detail:
        r["detail"] = str(detail)[:300]
    return r


def _skeleton(label: str) -> str:
    s = unicodedata.normalize("NFKD", label.lower())
    s = "".join(c for c in s if not unicodedata.combining(c))
    for a, b in _GLYPHS:
        s = s.replace(a, b)
    return s.replace("-", "").replace("_", "")


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 3:
        return 99
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def lookalike_of(domain: str, org_domains) -> Optional[tuple[str, str]]:
    """(org_domain, how) when `domain` imitates one of the org's domains, else None.
    Exact matches and real subdomains are not lookalikes."""
    domain = (domain or "").lower().rstrip(".")
    if not domain or mp.in_domains(domain, org_domains):
        return None
    reg = mp.registrable(domain)
    label = reg.split(".")[0]
    tld = reg[len(label):]
    for org in org_domains:
        org = (org or "").lower().strip().lstrip("@")
        if not org:
            continue
        oreg = mp.registrable(org)
        olabel = oreg.split(".")[0]
        otld = oreg[len(olabel):]
        if len(olabel) < 3:
            continue
        if label == olabel and tld != otld:
            return org, f"same name, different TLD ({reg} vs {oreg})"
        if label.startswith("xn--") or domain.startswith("xn--") or ".xn--" in domain:
            try:
                uni = reg.encode("ascii").decode("idna")
                if _skeleton(uni.split(".")[0]) == _skeleton(olabel):
                    return org, f"punycode homoglyph of {oreg}"
            except Exception:  # noqa: BLE001
                pass
        if _skeleton(label) == _skeleton(olabel) and label != olabel:
            return org, f"homoglyph of {oreg} ({reg})"
        dist = _distance(label, olabel)
        if len(olabel) >= 5 and dist == 1 or len(olabel) >= 8 and dist == 2:
            return org, f"one-character typo of {oreg} ({reg})" if dist == 1 else f"near-typo of {oreg} ({reg})"
        if len(olabel) >= 4 and olabel in label and label != olabel and re.search(
                rf"(^|[-.]){re.escape(olabel)}([-.]|$)|^{re.escape(olabel)}|{re.escape(olabel)}$", label):
            return org, f"embeds the name {olabel} ({reg})"
        # org name used as a subdomain of someone else's domain: corp.com.evil.net
        if domain.startswith(oreg + ".") or f".{oreg}." in domain:
            return org, f"{oreg} used as a subdomain of {reg}"
    return None


def _lure(host: str) -> tuple[int, list[str]]:
    """detections.engine.lure_score (brand / lure wording / risky TLD heuristics).
    Imported lazily so the scorer stays importable without the database layer."""
    try:
        from detections.engine import lure_score
    except Exception:  # noqa: BLE001
        from waf_engine.url_inspect import _host_findings
        fs = _host_findings(host, None, "@" in host)
        return sum({"low": 10, "medium": 25, "high": 45, "critical": 70}[f["severity"]] for f in fs), [f["name"] for f in fs]
    return lure_score(host)


def _has(text: str, phrases) -> list[str]:
    return [p for p in phrases if p in text]


# ── individual checks ────────────────────────────────────────────────────

def check_auth(auth: dict, from_dom: str, org: list, inbound: bool) -> list[dict]:
    r = []
    spf, dkim, dmarc, comp = auth.get("spf"), auth.get("dkim"), auth.get("dmarc"), auth.get("compauth")
    if spf in ("fail", "permerror"):
        r.append(_reason("spf_fail", "SPF failed — sending server is not authorised for the domain", 20, "auth", f"spf={spf}"))
    elif spf == "softfail":
        r.append(_reason("spf_softfail", "SPF soft-fail", 10, "auth", "spf=softfail"))
    if dkim in ("fail", "permerror"):
        r.append(_reason("dkim_fail", "DKIM signature did not verify", 15, "auth", f"dkim={dkim}"))
    if dmarc == "fail":
        r.append(_reason("dmarc_fail", "DMARC failed — the From domain is not aligned", 30, "auth", "dmarc=fail"))
    if comp == "fail" and dmarc != "fail":
        r.append(_reason("compauth_fail", "Microsoft composite authentication failed", 20, "auth", "compauth=fail"))
    if dmarc == "pass" or (spf == "pass" and dkim == "pass"):
        r.append(_reason("auth_pass", "Sender authenticated (DMARC / SPF+DKIM pass)", -10, "auth"))
    return r


def check_spoof(msg: dict, from_addr: str, from_dom: str, org: list, auth: dict, inbound: bool) -> list[dict]:
    r = []
    name = (msg.get("sender_name") or "").strip()
    if not org:
        return r
    authed = bool(msg.get("authenticated"))
    ip = msg.get("client_ip")
    external_hop = (ip and not mp.is_private_ip(ip)) or inbound
    if mp.in_domains(from_dom, org) and external_hop and not authed:
        failed = auth.get("dmarc") == "fail" or auth.get("spf") in ("fail", "softfail", "permerror") \
            or auth.get("compauth") == "fail"
        unknown = all(auth.get(k) in (None, "none") for k in ("spf", "dkim", "dmarc"))
        if failed:
            r.append(_reason("spoof_own_domain", f"Spoofs our own domain {from_dom} from outside and fails authentication",
                             45, "spoof", f"client {ip or 'external'}"))
        elif unknown and ip and not mp.is_private_ip(ip):
            r.append(_reason("spoof_own_domain_unauth", f"Claims our domain {from_dom} from an external server without authentication",
                             35, "spoof", f"client {ip}"))
    if name and not mp.in_domains(from_dom, org):
        emb = re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name.lower())
        if any(mp.in_domains(d, org) for d in emb):
            r.append(_reason("display_name_spoof", "Display name shows one of our addresses but the mail comes from outside",
                             35, "spoof", f'"{name}" <{from_addr}>'))
        else:
            for o in org:
                lab = mp.registrable(o).split(".")[0]
                if len(lab) >= 4 and re.search(rf"\b{re.escape(lab)}\b", name.lower()):
                    r.append(_reason("display_name_org", f"Display name uses our name '{lab}' from an external domain",
                                     20, "spoof", f'"{name}" <{from_addr}>'))
                    break
    la = lookalike_of(from_dom, org)
    if la:
        r.append(_reason("lookalike_domain", f"Sender domain looks like our domain {la[0]}", 45, "spoof", la[1]))
    return r


def check_reply_to(msg: dict, from_dom: str, org: list) -> list[dict]:
    r = []
    rt = mp.split_addr(msg.get("reply_to"))[1] if msg.get("reply_to") else ""
    if not rt:
        return r
    rdom = mp.domain_of(rt)
    if rdom and from_dom and mp.registrable(rdom) != mp.registrable(from_dom) and not mp.in_domains(rdom, org):
        w = 25 if (rdom in FREEMAIL and from_dom not in FREEMAIL) else 15
        r.append(_reason("reply_to_mismatch", "Replies go to a different domain than the sender", w, "reply",
                         f"From {from_dom} → Reply-To {rdom}"))
    return r


def check_urls(links: list[dict], org: list) -> tuple[list[dict], list[dict]]:
    from waf_engine.url_inspect import inspect_url
    reasons: list[dict] = []
    out = []
    total = 0
    worst_insp = 0
    for ln in links[:60]:
        url, host, text = ln.get("url") or "", (ln.get("host") or mp.host_of(ln.get("url") or "")), ln.get("text") or ""
        flags = []
        low = url.lower()
        if low.startswith(("javascript:", "data:", "vbscript:", "file:")):
            flags.append("dangerous scheme")
            reasons.append(_reason("url_scheme", "Link uses a script/data scheme", 30, "url", url[:120]))
        if host and mp.is_ip(host):
            flags.append("IP-literal host")
            reasons.append(_reason("url_ip_literal", "Link points to a bare IP address", 20, "url", url[:120]))
        if host and (host in SHORTENERS or mp.registrable(host) in SHORTENERS):
            flags.append("URL shortener")
            reasons.append(_reason("url_shortener", "Link hidden behind a URL shortener", 10, "url", host))
        # anchor text that is itself a URL / domain different from the href's
        shown = re.search(r"((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,})", text.lower()) if text else None
        if shown and host:
            shost = mp.host_of(shown.group(1) if "://" in shown.group(1) else "http://" + shown.group(1))
            if shost and mp.registrable(shost) != mp.registrable(host):
                flags.append(f"anchor shows {shost}")
                reasons.append(_reason("url_anchor_mismatch", "Link text shows one site but goes to another", 25, "url",
                                       f"text {shost} → {host}"))
        if host and not mp.in_domains(host, org):
            la = lookalike_of(host, org) if org else None
            if la:
                flags.append("lookalike of our domain")
                reasons.append(_reason("url_lookalike", f"Link to a lookalike of {la[0]}", 40, "url", la[1]))
            ls, lr = _lure(host)
            if ls >= 35:
                flags.append("lure host")
                reasons.append(_reason("url_lure", "Phishing-style link domain", 20, "url", f"{host}: {', '.join(lr)}"))
        if url.lower().startswith(("http", "www", "ftp")):
            try:
                insp = inspect_url(url)
                if insp["score"] >= 25:
                    worst_insp = max(worst_insp, insp["score"])
                    flags += [f["name"] for f in insp["findings"]][:4]
            except Exception:  # noqa: BLE001
                pass
        out.append({"url": url[:2000], "host": host, "text": text[:200], "flags": sorted(set(flags))})
    if worst_insp:
        reasons.append(_reason("url_inspect", "URL inspection findings (WAF signatures)", min(30, worst_insp // 2), "url"))
    # collapse repeated reasons by code (count, not stack without limit)
    merged: dict[str, dict] = {}
    for r in reasons:
        if r["code"] in merged:
            merged[r["code"]]["weight"] = min(merged[r["code"]]["weight"] + r["weight"] // 3, r["weight"] * 2)
        else:
            merged[r["code"]] = dict(r)
    reasons = list(merged.values())
    for r in reasons:
        total += r["weight"]
    if total > 50:  # URL evidence alone is capped
        scale = 50 / total
        for r in reasons:
            r["weight"] = max(1, int(r["weight"] * scale))
    return reasons, out


def check_attachments(atts: list[dict], body: str, external: bool) -> tuple[list[dict], list[dict], bool]:
    reasons: list[dict] = []
    out = []
    malware = False
    password_hint = bool(re.search(r"\b(password|passcode|pwd|kennwort|mot de passe)\s*(is|:|-)?\s*\S+", body or "", re.I))
    for a in atts[:50]:
        name = (a.get("name") or "").strip()
        ext = mp.file_ext(name)
        ctype = (a.get("content_type") or "").lower()
        flags = []
        parts = [p for p in name.lower().split(".")[1:] if p]
        if len(parts) >= 2 and parts[-2] in DOC_EXT and (parts[-1] in EXEC_EXT or parts[-1] in HTML_EXT):
            flags.append("double extension")
            reasons.append(_reason("att_double_ext", "Attachment hides its real type behind a double extension", 70,
                                   "attachment", name))
            malware = True
        elif re.search(r"\s{5,}\.\w+$", name) or "‮" in name:
            flags.append("disguised extension")
            reasons.append(_reason("att_disguised", "Attachment name disguises its extension", 70, "attachment", name))
            malware = True
        elif ext in EXEC_EXT or ctype in ("application/x-msdownload", "application/x-msdos-program",
                                         "application/hta", "application/x-ms-shortcut"):
            flags.append("executable / script")
            reasons.append(_reason("att_executable", f"Executable or script attachment (.{ext or ctype})", 70,
                                   "attachment", name))
            malware = True
        elif ext in MACRO_EXT:
            flags.append("macro-enabled Office")
            reasons.append(_reason("att_macro", "Macro-enabled Office document", 40 if external else 15,
                                   "attachment", name))
        elif ext in HTML_EXT:
            flags.append("HTML attachment")
            reasons.append(_reason("att_html", "HTML/SVG attachment — common credential-phishing carrier", 30,
                                   "attachment", name))
        if ext in ARCHIVE_EXT or "zip" in ctype or "rar" in ctype or "7z" in ctype:
            if a.get("encrypted") or (password_hint and external):
                flags.append("password-protected archive")
                reasons.append(_reason("att_encrypted_archive",
                                       "Password-protected archive — content cannot be scanned", 45, "attachment", name))
            else:
                flags.append("archive")
                reasons.append(_reason("att_archive", "Archive attachment", 5, "attachment", name))
        out.append({"name": name[:255], "content_type": ctype[:120] or None, "size": a.get("size"),
                    "flags": flags})
    return reasons, out, malware


def check_bulk_spam(headers: list, text: str, subject: str) -> tuple[list[dict], int, bool]:
    reasons = []
    bulk = 0
    if mp.hget(headers, "List-Unsubscribe"):
        bulk += 1
        reasons.append(_reason("bulk_list_unsubscribe", "Mailing-list unsubscribe header", 6, "bulk"))
    prec = (mp.hget(headers, "Precedence") or "").lower()
    if prec in ("bulk", "list", "junk"):
        bulk += 1
        reasons.append(_reason("bulk_precedence", f"Precedence: {prec}", 6, "bulk"))
    if mp.hget(headers, "Feedback-ID") or mp.hget(headers, "X-Campaign") or mp.hget(headers, "X-CampaignID") \
            or mp.hget(headers, "X-Mailgun-Tag") or mp.hget(headers, "X-SG-EID"):
        bulk += 1
        reasons.append(_reason("bulk_campaign", "Campaign / feedback-loop headers", 6, "bulk"))
    mailer = " ".join(filter(None, [mp.hget(headers, "X-Mailer"), mp.hget(headers, "X-Sender"),
                                    mp.hget(headers, "Return-Path"), mp.hget(headers, "Received") or ""])).lower()
    if any(e.replace(" ", "") in mailer.replace(" ", "") for e in ESP_MARKERS):
        bulk += 1
        reasons.append(_reason("bulk_esp", "Sent through a bulk email service", 6, "bulk"))
    if re.search(r"\bunsubscribe\b|\bopt[- ]out\b|manage (your )?preferences|email preferences", text):
        bulk += 1
        reasons.append(_reason("bulk_unsubscribe_text", "Unsubscribe link in the body", 4, "bulk"))

    spam_hdr = False
    xsf = (mp.hget(headers, "X-Spam-Flag") or "").strip().lower()
    xss = (mp.hget(headers, "X-Spam-Status") or "").strip().lower()
    if xsf == "yes" or xss.startswith("yes"):
        spam_hdr = True
        reasons.append(_reason("spam_header", "Upstream filter marked it as spam (X-Spam-Flag / X-Spam-Status)", 40, "spam"))
    scl = mp.hget(headers, "X-MS-Exchange-Organization-SCL")
    if scl is None:
        m = re.search(r"\bSCL:(-?\d)", mp.hget(headers, "X-Forefront-Antispam-Report") or "")
        scl = m.group(1) if m else None
    try:
        if scl is not None and int(str(scl).strip()) >= 5:
            spam_hdr = True
            reasons.append(_reason("spam_scl", f"Exchange spam confidence level {scl}", 35, "spam"))
    except ValueError:
        pass
    hits = _has(text + " " + subject, SPAM_PHRASES)
    if hits:
        reasons.append(_reason("spam_keywords", "Spam wording", min(40, 15 * len(hits)), "spam", ", ".join(hits[:5])))
    if subject and len(subject) > 8 and sum(c.isupper() for c in subject) / max(1, sum(c.isalpha() for c in subject)) > 0.7:
        reasons.append(_reason("spam_caps", "Subject in capitals", 8, "spam", subject[:80]))
    if subject.count("!") >= 3 or "$$$" in subject:
        reasons.append(_reason("spam_punct", "Excessive !!! / $$$ in subject", 8, "spam"))
    return reasons, bulk, spam_hdr


# ── main entry ───────────────────────────────────────────────────────────

def direction_for(sender_dom: str, recipients: list[str], org: list) -> str:
    if not org:
        return "unknown"
    s_org = mp.in_domains(sender_dom, org)
    r_org = [mp.in_domains(mp.domain_of(r), org) for r in recipients or []]
    if s_org and r_org and all(r_org):
        return "internal"
    if s_org:
        return "outbound"
    if any(r_org) or not r_org:
        return "inbound"
    return "unknown"


def score_message(msg: dict, ctx: Optional[dict] = None) -> dict:
    ctx = ctx or {}
    org = [d.lower().strip().lstrip("@") for d in (ctx.get("org_domains") or []) if d]
    headers = mp.header_list(msg.get("headers"))
    name, from_addr = mp.split_addr(msg.get("sender"))
    name = (msg.get("sender_name") or name or "").strip()
    msg = {**msg, "sender_name": name}
    from_dom = mp.domain_of(from_addr)
    recipients = [r.lower() for r in (msg.get("recipients") or [])]
    direction = msg.get("direction") or direction_for(from_dom, recipients, org)
    auth = parse_auth_safe(headers, msg.get("auth"))
    cip = msg.get("client_ip")
    authas = (mp.hget(headers, "X-MS-Exchange-Organization-AuthAs") or "").strip().lower()
    if direction in ("internal", "outbound") and not msg.get("authenticated") and (
            (cip and not mp.is_private_ip(cip)) or authas == "anonymous"
            or auth.get("dmarc") == "fail" or auth.get("spf") in ("fail", "softfail")):
        direction = "inbound"    # claims to be from us but arrived from the internet unauthenticated
    inbound = direction == "inbound"
    external = not mp.in_domains(from_dom, org) if org else True

    body_html = msg.get("body_html") or ""
    body_text = msg.get("body_text") or (mp.html_to_text(body_html) if body_html else "")
    subject = mp.decode_mime(msg.get("subject") or "")
    text = (subject + "\n" + body_text).lower()

    reasons: list[dict] = []
    flags: dict = {"bec": False, "spoof": False, "allow_listed": False, "block_listed": False}

    lm = ctx.get("list_match")
    if lm and lm.get("list") == "block":
        flags["block_listed"] = True
        reasons.append(_reason("block_listed", f"Sender is on the block list ({lm.get('kind')}: {lm.get('value')})",
                               100, "list"))
    elif lm and lm.get("list") == "allow":
        flags["allow_listed"] = True

    if direction != "outbound" and direction != "internal":
        reasons += check_auth(auth, from_dom, org, inbound)
    spoof = check_spoof(msg, from_addr, from_dom, org, auth, inbound)
    reasons += spoof
    flags["spoof"] = any(r["code"] in ("spoof_own_domain", "spoof_own_domain_unauth", "display_name_spoof",
                                        "lookalike_domain") for r in spoof)
    if any(r["code"].startswith("spoof_own_domain") for r in spoof):
        external = True          # claims to be us, but came from outside
    reply = check_reply_to(msg, from_dom, org)
    reasons += reply

    if ctx.get("sender_known") is False and external and from_dom:
        reasons.append(_reason("new_sender_domain", "First message ever seen from this sender domain", 10,
                               "reputation", from_dom))
    if (ctx.get("sender_bad") or 0) >= 3 and external:
        reasons.append(_reason("bad_reputation", "Sender domain has sent malicious or spam mail before",
                               min(30, 5 * int(ctx["sender_bad"])), "reputation", f"{ctx['sender_bad']} earlier"))
    if from_dom and external:
        ls, lr = _lure(from_dom)
        if ls >= 35:
            reasons.append(_reason("sender_lure_domain", "Sender domain has phishing-style traits", min(30, ls // 2),
                                   "reputation", f"{from_dom}: {', '.join(lr)}"))

    links = msg.get("urls")
    if links is None:
        links = mp.extract_links(body_html, body_text if not body_html else None)
    url_reasons, url_out = check_urls(links, org)
    reasons += url_reasons

    att_reasons, att_out, malware = check_attachments(msg.get("attachments") or [], body_text, external)
    reasons += att_reasons

    bs_reasons, bulk_n, spam_hdr = check_bulk_spam(headers, text, subject)
    reasons += [r for r in bs_reasons if r["category"] != "bulk" or bulk_n >= 2]

    cred = _has(text, CRED_PHRASES)
    if cred and external:
        reasons.append(_reason("cred_phish_keywords", "Credential-phishing wording", min(30, 10 * len(cred)), "phish",
                               ", ".join(cred[:5])))
    bec = _has(text, BEC_PHRASES)
    bec_context = any(r["code"] in ("reply_to_mismatch", "lookalike_domain", "display_name_spoof", "display_name_org",
                                    "new_sender_domain", "spoof_own_domain", "spoof_own_domain_unauth") for r in reasons) \
        or (from_dom in FREEMAIL and bool(org))
    if bec and external:
        reasons.append(_reason("bec_keywords", "Payment / bank-change or urgent-request wording",
                               min(40, 15 * len(bec)) if bec_context else min(15, 5 * len(bec)), "bec", ", ".join(bec[:5])))

    # mail-server content filter (amavis / SpamAssassin / Exchange) said so
    mta = (msg.get("mta_verdict") or "").lower()
    if mta in ("infected", "malware", "virus", "banned"):
        malware = True
        reasons.append(_reason("mta_infected", "Mail server content filter found malware", 80, "attachment",
                               msg.get("mta_detail")))
    elif mta in ("spam", "spammy"):
        spam_hdr = True
        reasons.append(_reason("mta_spam", "Mail server content filter classified it as spam", 45, "spam",
                               msg.get("mta_detail")))
    elif mta in ("rbl", "rejected"):
        spam_hdr = True
        reasons.append(_reason("mta_rejected", "Rejected by the mail server", 50, "spam", msg.get("mta_detail")))

    raw = sum(r["weight"] for r in reasons)
    score = max(0, min(100, raw))
    cats: dict[str, int] = {}
    for r in reasons:
        cats[r["category"]] = cats.get(r["category"], 0) + r["weight"]

    flags["bec"] = bool(bec) and bec_context and external and cats.get("bec", 0) >= 15
    phish_signal = (cats.get("spoof", 0) >= 35 or cats.get("phish", 0) > 0 and (cats.get("url", 0) > 0 or cats.get("attachment", 0) >= 30)
                    or cats.get("url", 0) >= 40 or flags["bec"])

    if malware:
        verdict, score = "malware", max(score, 80)
    elif flags["block_listed"]:
        verdict = "phish" if phish_signal and raw - 100 >= 50 else "spam"
        score = 100
    elif phish_signal and score >= 50:
        verdict = "phish"
    elif (spam_hdr or cats.get("spam", 0) >= 30) and score >= 40:
        verdict = "spam"
    elif bulk_n >= 2 and score < 50:
        verdict = "bulk"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "clean"

    if flags["allow_listed"] and verdict != "malware":
        reasons.append(_reason("allow_listed", f"Sender is on the allow list ({lm.get('kind')}: {lm.get('value')})", 0, "list"))
        verdict = "clean"

    reasons.sort(key=lambda r: -abs(r["weight"]))
    return {"verdict": verdict, "score": int(score), "reasons": reasons, "flags": flags, "auth": auth,
            "urls": url_out, "attachments": att_out, "direction": direction, "sender": from_addr,
            "sender_name": msg.get("sender_name") or name or None, "sender_domain": from_dom}


def parse_auth_safe(headers, given: Optional[dict]) -> dict:
    a = mp.parse_auth(headers)
    for k, v in (given or {}).items():
        if v and not a.get(k):
            a[k] = v
    return a


# ── policy ───────────────────────────────────────────────────────────────

ACTIONS = ("deliver", "tag", "junk", "quarantine", "delete")
DEFAULT_RULES = {
    "malware": {"min_score": 0, "action": "quarantine"},
    "phish": {"min_score": 50, "action": "quarantine"},
    "spam": {"min_score": 40, "action": "junk"},
    "suspicious": {"min_score": 30, "action": "tag"},
    "bulk": {"min_score": 0, "action": "deliver"},
    "clean": {"min_score": 0, "action": "deliver"},
}
DEFAULT_OPTIONS = {"block_action": "quarantine", "alert_min_score": 50, "policy_reject_score": 90}


def decide_action(result: dict, rules: Optional[dict] = None, options: Optional[dict] = None) -> str:
    rules = {**DEFAULT_RULES, **(rules or {})}
    options = {**DEFAULT_OPTIONS, **(options or {})}
    if result["flags"].get("block_listed") and result["verdict"] != "malware":
        return options.get("block_action", "quarantine")
    rule = rules.get(result["verdict"]) or {"min_score": 0, "action": "deliver"}
    if result["score"] >= int(rule.get("min_score", 0)):
        a = rule.get("action", "deliver")
        return a if a in ACTIONS else "deliver"
    return "deliver"
