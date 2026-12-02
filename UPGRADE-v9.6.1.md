# GuardLynx 9.6.1 — WAF: the attack-test gaps closed, analytics click-through, requests per second

9.6.1 is a **server-only** update (console + API + gateway configuration). Agents stay on 9.6.0 and WAF
gateways stay on 9.5.0: the new protections travel to every gateway in its next configuration bundle
(about 10 s after the server restarts). 9.6.1 contains 9.6.0.

## 1. The WAF attack test (gl_waftest, 13 Nov 2026: 66.2 %, grade D)

The 26 payloads that reached the origin were replayed here against the same software the gateways run
(nginx 1.24, libmodsecurity 3.0.12, OWASP CRS 3.3.5) with a site on the default policy. The test was
accurate: every one of them passed. They fall into three groups.

### Real gaps — now blocked (21 of 26)

OWASP CRS 3.3 at paranoia level 1 simply has no rule for these. 9.6.1 adds GuardLynx's own rules
(`src/waf_engine/extra_rules.py`, rule ids 51xxxxx), rendered into every site's configuration next to
the CRS and following the same per-category action (block / alert / off on the site's Protection page):

| Category (site policy) | Added detection | Test payloads |
|---|---|---|
| Remote code execution | command word after a shell separator (`` `id` ``, `; id`, `a\nid`); Log4Shell / JNDI lookups in any header, parameter or body; server-side template injection (Jinja / Twig, ERB, FreeMarker, EL) | cmdi ×3, log4shell ×2, ssti ×4 |
| File inclusion | a URL in an include-style parameter (`file=`, `page=`, `template=` …, not `next=` / `url=`); XML external entities | rfi ×2, xxe ×2 |
| **SSRF (new category)** | URL parameters with `gopher:`, `dict:`, `file:`, `ldap:` … schemes; URLs to localhost, private / link-local addresses, cloud metadata, single-label or reserved hostnames (`.internal`, `.local`, `.invalid` …) | ssrf ×2 |
| SQL injection / XSS | the forwarded-for style headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP` …), which CRS never inspects | sqli in XFF |
| Vulnerability scanners | scanner request headers (`Acunetix-Aspect`, `X-Scanner`, Netsparker, Burp …); probes for sensitive files and debug endpoints (`/actuator`, `phpinfo.php`, `/server-status`, `.git`, `wp-config.php.bak`, `.aws/credentials`, `debug/pprof`, `backup.sql` …) | scanner header, sensitive ×3 |
| Protocol violations | a request header longer than 6 KB (alert-only on the default policy) | oversized header |
| JSON and XML request bodies | **were not parsed at all**: the ModSecurity body processors were missing, so no rule ever saw a JSON or XML value. 9.6.1 turns them on; a body that cannot be parsed scores as a protocol violation | sqli in JSON, xxe |

### Refused by the gateway before the WAF — not a gap (4 of 26)

nginx itself answers these and the request never reaches the site or its origin: `TRACE` (405), a path
that climbs above the root (`static/../../../../etc/passwd`, 400), a null byte in the path (400), a
`Host` header that is not a protected site (400 / connection closed). The test counts anything that is
not 403 as "PASSED"; these were not forwarded. They are also not logged as attacks (there is no
request to log by the time nginx rejects them).

### The rate-limit burst — a setting, not a gap

The site has no rate-limit rule enabled (every site gets one, switched off, at 300 requests per 60 s).
The burst of 300 requests in 1.8 s would not have been limited even with it on: 300 is exactly the
allowance. To see 429s: WAF → Protection → the site → **Global rate limit** → enable, e.g. 120 per 60 s,
then re-run with `--burst 400`.

### Expected result after the update

With the default policy, every payload that reached the origin on 13 Nov is now blocked except the
four the gateway refuses itself, so the run should show **0 reached the origin**; with the rate limit
on (120 per 60 s) the burst shows 429s after about 120 requests. The benign control
requests (a search, a JSON order, a SOAP body, `?sort=id`, `?next=/account`, a normal `X-Forwarded-For`,
`{{name}}` in text, a 3 KB cookie) still pass — they are part of the test suite
(`src/tests/test_waf_extra_rules961.py`, which runs the real nginx + ModSecurity + CRS).

Two things to know:

* **False positives.** Any new detection can hit a legitimate request. The URL detection page
  (WAF → URL detection) runs the same new signatures; if a real request is blocked, set that category to
  *alert* for the site and tell me the request — the rules are tuned with the attack test and the benign
  set above, not with your application's traffic.
* **The URL inspector** (WAF → URL detection) gained the same SSTI, JNDI and SSRF signatures.

## 2. WAF → Analytics

* **Requests per second** is a tile on the Requests and Performance dashboards (window average, and the
  busiest bucket with its time). It follows the site / gateway selection and the active filter.
* **Every number is now a link.** A KPI tile opens its metric: the series against the previous period,
  the busiest moment, an hour-of-day profile, the split per protected site and per gateway, and the top
  lists that explain the metric (mitigated paths / IPs / countries for *Mitigated*, paths by bytes for
  *Data transfer* …). A row of any list (an IP, a country, a path, an ASN, a referrer, a browser …)
  opens that value: its own request series, share of all requests, previous period, first and last
  seen, per-site / per-gateway split, and — for IPs, countries, paths, cities and hosts — the attacks
  carrying that value (categories, the other side, the last event) and whether the IP is on the
  blocklist. From the drawer: **Filter dashboard**, **Block** (in-page confirm) and **Attack drill-down**
  (the WAF → Overview drill with policy actions). Rows inside a metric go one level deeper; **Back**
  returns.
* The filter icon on a row still filters the dashboard directly, as before.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.1.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.1.zip` as
in `WINDOWS.md`. No database change. Each site gets the new **SSRF** managed category (block) the first
time its policy is opened; the gateways enforce it from their next bundle either way.

Then re-run the attack test (`python3 gl_waftest.py scan https://allatone.info/ --authorized --burst 400`)
and send me the summary if anything still reaches the origin.

## New in the API

`GET /waf/analytics/detail?dim=&key=`, `GET /waf/analytics/metric?metric=`; every dashboard's `kpis`
carries `rps`, `rps_peak`, `rps_peak_at` and each series point `rps`. WAF events may now have
`rule_kind = ssrf`. See `API-REFERENCE.md`.

## Tested

* The rule set under real nginx + ModSecurity + CRS 3.3.5: the 26 attack payloads blocked, the
  benign set passing, every GuardLynx rule firing at least once, `nginx -t` on the rendered bundle.
* The analytics endpoints and the console drawer against a seeded 24 h of traffic (desktop and phone,
  light and dark).
* Not run here: a real gateway syncing the new bundle (the gateway code is unchanged; the bundle is
  validated with `nginx -t` on the node before it is applied, and a failing bundle is rolled back).
