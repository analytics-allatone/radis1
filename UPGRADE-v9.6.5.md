# GuardLynx 9.6.5 — protocol-relative URLs to internal hosts are blocked

Server-only. Gateways stay on 9.6.3, agents on 9.6.2. 9.6.5 contains 9.6.4.

## Why

The attack test of 15 Nov 2026 against allatone.info scored 93.5 % (72 of 77 blocked, rate
limiting active). One payload really reached the website:

    rfi  protocol-relative   query: //gl-canary.invalid/x   -> HTTP 200

A URL without a scheme (`//host/path`) was only recognised in parameters named like an include
(`file`, `page`, `template` ...). The SSRF rule (id 5120020) looked for `scheme://host` only.

## What changed

The SSRF host rule now also matches the protocol-relative form when the host is internal,
link-local, a cloud metadata address or a reserved name (`.invalid`, `.test`, `.local`,
`.internal` ...), in any parameter. An ordinary `//cdn.example.com/a.js` or text that starts
with `//` is not matched. The rule belongs to the **SSRF** category of the site policy
(block / alert / off as you set it).

## What you need to do

```bash
# bash, on the GuardLynx server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.5.zip --yes
```

Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.5.zip`
as in `WINDOWS.md`. No database change; the gateways take the rule with their next sync.

## The other four "PASSED" lines are not gaps

| Line | Status | What happened |
|---|---|---|
| traversal in path (`static/../../../../etc/passwd`) | 400 | nginx refuses a path that climbs above the root before the WAF rules run |
| null byte in path (`index%00.php`) | 400 | refused by nginx |
| host header injection (`Host: evil.example.com`) | 400 | no site with that name on the gateway; refused |
| TRACE | 405 | nginx does not allow TRACE |

None of them reached the website. The test tool counts only 403 / 406 / 501 / 429 as stopped,
so it lists them as passed. They are refused before the WAF rules run, so they do not appear in
WAF events either.

**"False positive: header Acunetix-Aspect".** The tool sends a harmless value in a header that
only the Acunetix scanner sends; GuardLynx blocks on the header's name (rule 5150010, category
Scanners). A browser or a normal client never sends it. To let it through, set the Scanners
category of the site to alert.

## Tested

The pattern against internal, reserved and ordinary hosts; and on real nginx 1.24 +
ModSecurity + CRS: `/?q=//gl-canary.invalid/x` gets 403, the benign controls of 9.6.1 still
pass, the CAPTCHA flow still works. Not run against your gateways.
