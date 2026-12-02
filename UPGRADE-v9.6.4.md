# GuardLynx 9.6.4 — the WAF inspects a request before the CAPTCHA asks

Server-only fix for 9.6.3. Gateways stay on 9.6.3, agents on 9.6.2. 9.6.4 contains 9.6.3.

## What was wrong

With the CAPTCHA switched on for a site, a request for a protected page **without a pass**
was answered with the redirect to the challenge (`302 /.glx/captcha`) *before* the WAF rules
and the rate limit looked at it. Nothing reached the website, but:

* attacks from visitors without a pass were **not blocked with 403 and not logged** as WAF events;
* the rate limit did not count those requests;
* an attack test (gl_waftest) saw `302` for almost every payload and reported them as
  "PASSED" — on a site with the CAPTCHA on `/*` the score fell to 2.6 %.

A visitor who had solved the CAPTCHA was inspected normally.

## What 9.6.4 does

The order is now: allow / deny list → WAF rules (ModSecurity, request line, headers and body)
→ rate limit → CAPTCHA → website. An attack gets `403` and a WAF event whether or not the
client has a pass; a clean request without a pass gets the challenge as before.

Only the configuration GuardLynx sends to the gateways changes (the redirect moved from
nginx's rewrite phase to its access phase, using `auth_request`). The gateways pick it up with
their next sync, within about a minute of the server update; nothing is installed on them.

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.4.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.4.zip`
as in `WINDOWS.md`. No database change.

Then check WAF → Gateways: every gateway shows the new configuration version as applied.

## Reading an attack test while the CAPTCHA is on

* Attacks the WAF recognises: `403` — counted as blocked.
* Requests the WAF does not block (a clean request, or a payload it misses): `302` to
  `/.glx/captcha`. They did **not** reach the website, but gl_waftest counts every `302` as
  "PASSED", so its score is lower than the real protection. To measure the WAF rules alone,
  switch the CAPTCHA rule off for the test (Policy → CAPTCHA challenge → off → Apply changes)
  and on again afterwards.
* "No rate limiting seen": the site's **Rate limit** rule is off by default. Switch it on in
  the same Policy dialog (for example 100 requests per 60 seconds per address); the burst
  test then gets `429` after the allowance.

## What was tested, and what was not

**Run for real** on Linux, nginx 1.24 + ModSecurity + CRS with the configuration GuardLynx
renders and the gateway's verifier: with the CAPTCHA on `/*` and no pass, SQL injection, XSS,
command injection, JNDI, path traversal, template injection, SSRF, remote file include,
sensitive files, scanner user agents and PUT / DELETE / TRACK all get `403`; a clean request
gets the challenge; 130 clean requests with a rate limit of 100 per minute get 100 challenges
and 30 × `429`; the whole CAPTCHA flow of 9.6.3 (solve, pass, expiry, address binding, allow
list) still works.

**Not run here:** your gateways and allatone.info itself; the gateway container image.
