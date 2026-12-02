"""Threat feeds (v9.1): one parser per format, from samples written in each feed's published
layout (not downloaded), plus fetch() error handling through httpx.MockTransport.

    cd src && python -m pytest tests/test_threat_feeds.py -q
"""
import asyncio
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from threat import feeds as F  # noqa: E402

URLHAUS = '''################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)       #
# Last updated: 2026-11-04 09:00:04 (UTC)                       #
################################################################
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3400001","2026-11-04 08:55:02","http://198.51.100.23/bins/mirai.arm7","online","2026-11-04 08:55:02","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3400001/","anonymous"
"3400000","2026-11-04 08:51:11","https://evil-downloads.example/Setup.exe","offline","2026-11-03 22:11:00","malware_download","exe","https://urlhaus.abuse.ch/url/3400000/","zbetcheckin"
"3399999","2026-11-04 08:50:00","not a url at all","online","2026-11-04 08:50:00","malware_download","None","https://urlhaus.abuse.ch/url/3399999/","x"
'''

FEODO = '''################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)           #
################################################################
# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2026-10-30 14:02:07,203.0.113.77,443,online,2026-11-04,QakBot
2026-09-01 10:00:00,203.0.113.78,8080,offline,2026-10-01,Pikabot
2026-09-01 10:00:00,not.an.ip,8080,offline,2026-10-01,Pikabot
'''

THREATFOX = '''################################################################
# abuse.ch ThreatFox IOC export (CSV, recent)                    #
################################################################
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
"2026-11-04 08:12:00", "1500001", "198.51.100.5:4444", "ip:port", "botnet_cc", "win.cobalt_strike", "Agentemis,BEACON", "Cobalt Strike", "", "100", "https://example.test/report", "CobaltStrike,c2", "0", "abuse_ch"
"2026-11-04 08:11:00", "1500002", "login-verify.example", "domain", "payload_delivery", "win.lumma", "", "Lumma Stealer", "", "75", "", "lumma", "0", "abuse_ch"
"2026-11-04 08:10:00", "1500003", "http://198.51.100.9/x.php", "url", "payload_delivery", "win.lumma", "", "Lumma Stealer", "", "50", "", "None", "0", "abuse_ch"
"2026-11-04 08:09:00", "1500004", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256_hash", "payload", "win.lumma", "", "Lumma Stealer", "", "25", "", "", "0", "abuse_ch"
"2026-11-04 08:08:00", "1500005", "d41d8cd98f00b204e9800998ecf8427e", "md5_hash", "payload", "win.lumma", "", "Lumma Stealer", "", "90", "", "", "0", "abuse_ch"
"2026-11-04 08:07:00", "1500006", "something", "envelope", "payload", "", "", "", "", "90", "", "", "0", "abuse_ch"
'''

SSLBL = '''################################################################
# abuse.ch SSLBL Botnet C2 IP Blacklist (CSV)                    #
################################################################
# Firstseen,DstIP,DstPort
2026-11-01 06:00:00,203.0.113.200,443
2026-11-02 06:00:00,203.0.113.201,8443
'''

DROP = '''; Spamhaus DROP List 2026/11/04 - (c) 2026 The Spamhaus Project
; https://www.spamhaus.org/drop/drop.txt
; Last-Modified: Tue, 04 Nov 2026 02:00:00 GMT
; Expires: Wed, 05 Nov 2026 02:00:00 GMT
1.10.16.0/20 ; SBL256894
2.56.192.0/22 ; SBL459831
garbage line
'''

CINS = '''# CINS Army List -- Bad Guys
203.0.113.1
203.0.113.2

203.0.113.1
'''

ET = '''# Emerging Threats
# compromised IPs
203.0.113.50
203.0.113.51 # trailing comment
'''

TOR = '''203.0.113.60
203.0.113.61
2001:db8::1
'''


def _vals(items, t=None):
    return {i["value"] for i in items if t is None or i["type"] == t}


def test_urlhaus_parses_header_comment_and_skips_bad_urls():
    out = F.parse_urlhaus(URLHAUS)
    assert _vals(out) == {"http://198.51.100.23/bins/mirai.arm7", "https://evil-downloads.example/Setup.exe"}
    on = next(i for i in out if "mirai" in i["value"])
    assert on["type"] == "url" and on["verdict"] == "malicious" and on["score"] == 90 and "mirai" in on["tags"]
    assert on["raw"]["status"] == "online" and on["first_seen"].year == 2026
    off = next(i for i in out if "Setup.exe" in i["value"])
    assert off["score"] == 70 and off["categories"] == ["malware_download"]


def test_feodo_scores_online_c2_higher_and_keeps_family():
    out = F.parse_feodo(FEODO)
    assert _vals(out) == {"203.0.113.77", "203.0.113.78"}
    qb = next(i for i in out if i["value"] == "203.0.113.77")
    assert qb["malware_family"] == "QakBot" and qb["score"] == 95 and "c2" in qb["categories"] and qb["raw"]["port"] == "443"
    assert next(i for i in out if i["value"] == "203.0.113.78")["score"] == 75


def test_threatfox_maps_every_ioc_type_and_confidence():
    out = F.parse_threatfox(THREATFOX)
    by = {(i["type"], i["value"]): i for i in out}
    assert ("ip", "198.51.100.5") in by and by[("ip", "198.51.100.5")]["raw"]["port"] == "4444"
    assert by[("ip", "198.51.100.5")]["malware_family"] == "Cobalt Strike" and by[("ip", "198.51.100.5")]["score"] == 100
    assert ("domain", "login-verify.example") in by and by[("domain", "login-verify.example")]["verdict"] == "malicious"
    assert ("url", "http://198.51.100.9/x.php") in by
    sha = by[("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    assert sha["verdict"] == "suspicious" and sha["score"] == 40          # confidence 25 → suspicious, floor 40
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in by
    assert len(out) == 5                                                   # the envelope row is skipped


def test_sslbl_spamhaus_and_plain_ip_lists():
    s = F.parse_sslbl(SSLBL)
    assert _vals(s) == {"203.0.113.200", "203.0.113.201"} and all(i["categories"] == ["c2", "ssl_blacklist"] for i in s)
    d = F.parse_spamhaus_drop(DROP)
    assert [(i["type"], i["value"], i["raw"]["sbl"]) for i in d] == [("cidr", "1.10.16.0/20", "SBL256894"), ("cidr", "2.56.192.0/22", "SBL459831")]
    c = F.parse_cins(CINS)
    assert _vals(c) == {"203.0.113.1", "203.0.113.2"} and len(c) == 2                 # de-duplicated
    e = F.parse_et_compromised(ET)
    assert _vals(e) == {"203.0.113.50", "203.0.113.51"}
    t = F.parse_tor_exits(TOR)
    assert _vals(t) == {"203.0.113.60", "203.0.113.61", "2001:db8::1"} and all(i["verdict"] == "suspicious" for i in t)
    b = F.parse_blocklist_de("203.0.113.9\n203.0.113.10\n")
    assert _vals(b) == {"203.0.113.9", "203.0.113.10"} and b[0]["score"] == 70


def test_catalog_ids_fit_the_blocked_ips_source_column():
    for sid, meta in F.CATALOG.items():
        assert len("threat:" + sid) <= 16, sid
        assert sid in F.PARSERS and meta["url"].startswith("https://")


def test_classify_and_normalisation():
    assert F.classify("203.0.113.5") == ("ip", "203.0.113.5")
    assert F.classify("10.0.0.0/8") == ("cidr", "10.0.0.0/8")
    assert F.classify("Evil.Example.") == ("domain", "evil.example")
    assert F.classify("HTTP://Evil.Example/Path?A=1") == ("url", "http://evil.example/Path?A=1")
    assert F.classify("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")[0] == "sha256"
    assert F.classify("d41d8cd98f00b204e9800998ecf8427e")[0] == "md5"
    assert F.classify("not valid !!") == (None, None)
    assert F.host_of_url("https://user@evil.example:8443/x") == "evil.example"
    assert F.host_of_url("http://[2001:db8::1]/x") == "2001:db8::1"


def test_fetch_handles_http_errors_auth_and_empty(monkeypatch):
    calls = []

    def handler(req):
        calls.append((req.url.path, req.headers.get("Auth-Key")))
        if req.url.host == "feodotracker.abuse.ch":
            return httpx.Response(200, text=FEODO)
        if req.url.host == "cinsscore.com":
            return httpx.Response(403, text="forbidden")
        if req.url.host == "www.spamhaus.org":
            return httpx.Response(200, text="")
        return httpx.Response(500)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            inds, meta = await F.fetch("feodo", auth_key="abc123", client=c)
            assert len(inds) == 2 and meta["status"] == 200
            with pytest.raises(F.FeedError) as e:
                await F.fetch("cins", client=c)
            assert "HTTP 403" in str(e.value)
            with pytest.raises(F.FeedError) as e:
                await F.fetch("spamhaus", client=c)
            assert "empty" in str(e.value)
            with pytest.raises(F.FeedError):
                await F.fetch("et", client=c)
            with pytest.raises(F.FeedError):
                await F.fetch("nope", client=c)
    asyncio.run(go())
    assert calls[0] == ("/downloads/ipblocklist.csv", "abc123")      # abuse.ch feeds get the Auth-Key
    assert calls[1][1] is None                                       # others do not
