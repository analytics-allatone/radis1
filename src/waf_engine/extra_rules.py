"""GuardLynx's own ModSecurity rules (v9.6.1) — the gaps a WAF attack test found in OWASP CRS
3.3 at paranoia level 1, written as CRS-style anomaly-scoring rules so a site's per-category
action (block / alert / off) applies to them exactly as to the CRS families.

Rule ids are 7 digits: 5 + category code + 4 digits.  The first three digits name the
category (see EXTRA_CATEGORY); api.v1.waf_gateway_api.classify uses the same table.

    510xxxx  rce       command injection after a shell separator, Log4Shell / JNDI lookups,
                       server-side template injection (Jinja / Twig / ERB / FreeMarker / EL)
    511xxxx  lfi       remote file inclusion: a URL in a file / page / template parameter,
                       XML external entities (XXE)
    512xxxx  ssrf      URL parameters with gopher / dict / file / ldap … schemes, internal or
                       reserved hostnames, cloud metadata and link-local addresses
    513xxxx  sqli      SQL injection in forwarded-for style headers (CRS does not inspect them)
    514xxxx  xss       cross-site scripting in forwarded-for style headers
    515xxxx  scanner   scanner headers (Acunetix, Netsparker …), probes for sensitive files and
                       debug endpoints (actuator, phpinfo, server-status, .git, wp-config …)
    516xxxx  protocol  oversized request headers

The gateway needs nothing new: the files go into the bundle next to the CRS includes.
"""
from __future__ import annotations

EXTRA_CATEGORY = {"510": "rce", "511": "lfi", "512": "ssrf", "513": "sqli", "514": "xss", "515": "scanner", "516": "protocol"}
CATEGORY_PREFIX = {v: k for k, v in EXTRA_CATEGORY.items()}
# categories that have no CRS family of their own: a site without a rule row gets this action
CATEGORY_DEFAULT = {"ssrf": "block"}
FILE_PREFIX = "modsec/glx-"
INCLUDE_DIR = "/etc/nginx/sentinel/modsec"

_CRIT = "setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
_WARN = "setvar:'tx.anomaly_score_pl1=+%{tx.warning_anomaly_score}'"
_FWD = ("REQUEST_HEADERS:X-Forwarded-For|REQUEST_HEADERS:X-Real-IP|REQUEST_HEADERS:X-Client-IP|"
        "REQUEST_HEADERS:True-Client-IP|REQUEST_HEADERS:CF-Connecting-IP|REQUEST_HEADERS:Forwarded|"
        "REQUEST_HEADERS:X-Originating-IP|REQUEST_HEADERS:X-Remote-IP|REQUEST_HEADERS:X-Remote-Addr|"
        "REQUEST_HEADERS:X-Forwarded-Host|REQUEST_HEADERS:X-Host")

# ── the patterns (kept as module constants so tests can check them against payloads) ──
# a Unix / Windows command word right after a shell separator (not a bare word, so ?sort=id passes)
CMDI = (r"(?:[;&|`]|\$\(|\n|\r|%0a|%0d)\s*(?:id|whoami|uname|hostname|ifconfig|ipconfig|netstat|ping6?|nslookup|dig|curl|wget|"
        r"nc|ncat|netcat|bash|sh|zsh|ksh|dash|python[23]?|perl|ruby|php|node|cat|ls|dir|pwd|env|set|echo|sleep|timeout|rm|"
        r"chmod|chown|type|whoami\.exe|cmd(?:\.exe)?|powershell(?:\.exe)?|systeminfo|tasklist)(?:\s|$|[;&|`)])")
JNDI = r"\$\{\s*(?:jndi|ctx|env|sys|java|lower|upper|date|main|base64|k8s|spring|bundle|sd|docker|\$\{)"
SSTI = (r"\{\{[^}]*(?:__|\d\s*[*+/%-]\s*\d|\b(?:config|self|request|lipsum|cycler|joiner|namespace|url_for|get_flashed_messages|"
        r"popen|subprocess|import|os\.|class|mro|globals|builtins|dump|_self|_context|app|settings)\b)[^}]*\}\}"
        r"|<%=?[^%]*(?:\d\s*[*+/%-]\s*\d|system|exec|eval|`|IO\.|File\.|Kernel)[^%]*%>"
        r"|\$\{[^}]*(?:\d\s*[*+/%-]\s*\d|getClass|Runtime|new\s*\(|\?new|forName|ProcessBuilder)[^}]*\}"
        r"|#\{[^}]*(?:\d\s*[*+/%-]\s*\d|Runtime|getClass|exec|system)[^}]*\}")
# matched against the lower-cased MATCHED_VARS_NAMES entry, e.g. "args:file" or "args:data[page]"
INCLUDE_ARGS = (r"^args:(?:.*?[_\[])?(?:file|files|filename|page|pg|inc|incl|include|path|tpl|template|templ|doc|document|dir|folder|"
                r"load|module|mod|lang|language|locale|theme|skin|layout|view|content|conf|config|cfg|style|css|js|script|"
                r"src|source|action|cmd|cont|section|site|show|read|open|require)(?:$|[_\[\]])")
RFI_VALUE = r"^\s*(?:(?:[a-zA-Z][a-zA-Z0-9+.-]{1,9}:)?//[^/\s?#]+|[a-zA-Z][a-zA-Z0-9+.-]{1,9}:(?!//)[^\s]*//)"
XXE = r"<!(?:DOCTYPE|ENTITY)[^>]*(?:SYSTEM|PUBLIC)\s+[\x22']|<!ENTITY\s+%\s"     # \x22 = a double quote
SSRF_SCHEME = r"^\s*(?:gopher|dict|file|ftp|ftps|tftp|ldap|ldaps|jar|netdoc|php|data|expect|sftp|smb|smtp|imap|pop3|rtsp|rsync|zip|glob|phar|ogg|ssh2):"
_SSRF_NAMED = (r"localhost|localhost\.localdomain|\[::(?:1|ffff:[0-9a-fA-F.:]+)?\]|0+(?:\.0+){3}|127(?:\.\d{1,3}){3}|"
               r"10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|"
               r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}|0x[0-9a-fA-F]{8}|\d{8,10}|0\d+(?:\.\d+){3}|"
               r"metadata\.google\.internal|metadata\.internal|instance-data|"
               r"[^/\s:?#]+\.(?:invalid|test|example|localhost|local|internal|lan|home|corp|intranet|arpa|onion)")
# scheme://host: the hosts above or any single-label name. v9.6.5: also the protocol-relative form
# (//host/...) for the hosts above - not for single-label names, text that starts with "//word" is common.
SSRF_HOST = (r"^\s*(?:[a-zA-Z][a-zA-Z0-9+.-]{1,9}://(?:[^@/\s]*@)?(?:" + _SSRF_NAMED + r"|[^/\s:?#.]+)"
             r"|//(?:[^@/\s]*@)?(?:" + _SSRF_NAMED + r"))(?:[:/?#]|$)")
SCANNER_HEADERS = r"^(?:acunetix|x-scanner|x-wipp|x-scan-memo|x-ratproxy-loop|x-netsparker|x-arachni|x-w3af|x-burp|x-zap|x-nikto|x-vega)"
SENSITIVE_PATH = (r"(?:^|/)(?:actuator(?:/|$)|phpinfo\.php|info\.php|server-status|server-info|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|"
                  r"\.ds_store|\.env(?:\.[a-z]+)?$|wp-config\.php(?:\.(?:bak|old|save|orig|swp|txt|~)|~)?$|web\.config|\.htaccess|"
                  r"\.htpasswd|composer\.(?:json|lock)|\.aws(?:/|$)|\.ssh(?:/|$)|id_rsa|id_dsa|id_ed25519|\.bash_history|"
                  r"\.zsh_history|\.mysql_history|debug/pprof|_profiler(?:/|$)|_debugbar(?:/|$)|telescope/requests|"
                  r"jmx-console|jolokia(?:/|$)|elmah\.axd|trace\.axd|adminer\.php|\.idea(?:/|$)|\.vscode(?:/|$)|"
                  r"docker-compose\.ya?ml|dockerfile$|\.travis\.yml|\.gitlab-ci\.yml|\.circleci(?:/|$)|\.npmrc|\.pypirc|\.netrc|"
                  r"\.ftpconfig|sftp-config\.json|config\.php\.(?:bak|old|save|orig)|backup\.(?:sql|zip|tar|tgz|gz)|dump\.sql|"
                  r"database\.sql|\.sql\.gz|phpmyadmin/setup|pma/setup|wp-config\.bak)")
HEADER_MAX = 6144


def _rule(rid: int, variables: str, op: str, msg: str, tag: str, severity: str = "CRITICAL",
          transforms: str = "t:none,t:urlDecodeUni", extra: str = "", phase: int = 2, chain: str = "") -> str:
    """One CRS-style rule; `chain` adds a second condition (variables + operator) that must also match."""
    score = _CRIT if severity == "CRITICAL" else _WARN
    sev = "2" if severity == "CRITICAL" else "4"
    head = (f"SecRule {variables} \"{op}\" \\\n"
            f"    \"id:{rid},phase:{phase},block,capture,{transforms},msg:'{msg}',"
            f"logdata:'Matched Data: %{{TX.0}} found within %{{MATCHED_VAR_NAME}}: %{{MATCHED_VAR}}',"
            f"tag:'guardlynx/{tag}',tag:'OWASP_CRS',severity:'{sev}',"
            f"setvar:'tx.msg=%{{rule.msg}}'{',' + extra if extra else ''}")
    if not chain:
        return head + f",{score}\""
    # the score is set by the last rule of the chain, so it counts only when every part matched
    var, op = chain.split(" ", 1)
    return head + ",chain\"\n" + f"    SecRule {var} \"{op}\" \"t:none,t:lowercase,{score}\""


def _q(rx: str) -> str:
    """A regex as a ModSecurity operator argument: backslashes stay single (as in the CRS files).
    A double quote would end the argument — write \\x22 in the pattern instead."""
    assert '"' not in rx, rx
    return "@rx " + rx


def files() -> dict[str, str]:
    """{bundle path: content} — one file per category, included after that category's CRS families."""
    body = "ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|XML:/*|REQUEST_BODY"
    hdr = "REQUEST_HEADERS|REQUEST_LINE"
    out = {
        "rce": [
            _rule(5100010, body, _q(CMDI), "GuardLynx: OS command injection (command after a shell separator)", "rce/cmdi",
                  transforms="t:none,t:urlDecodeUni,t:lowercase"),
            _rule(5100020, f"{body}|{hdr}", _q(JNDI), "GuardLynx: Log4Shell / JNDI lookup", "rce/log4shell",
                  transforms="t:none,t:urlDecodeUni,t:lowercase,t:removeWhitespace"),
            _rule(5100030, body, _q(SSTI), "GuardLynx: server-side template injection", "rce/ssti",
                  transforms="t:none,t:urlDecodeUni"),
        ],
        "lfi": [
            # a URL in a parameter that names a file / page / template to load (RFI); plain redirect
            # and link parameters (next, return, url …) are not in the list
            _rule(5110010, "ARGS", _q(RFI_VALUE), "GuardLynx: remote file inclusion (URL in an include-style parameter)",
                  "lfi/rfi", chain=f"MATCHED_VARS_NAMES {_q(INCLUDE_ARGS)}"),
            _rule(5110020, "REQUEST_BODY|XML:/*|ARGS", _q(XXE), "GuardLynx: XML external entity (XXE)", "lfi/xxe",
                  transforms="t:none,t:urlDecodeUni"),
        ],
        "ssrf": [
            _rule(5120010, "ARGS|XML:/*", _q(SSRF_SCHEME), "GuardLynx: SSRF — URL with an internal-service scheme", "ssrf/scheme",
                  transforms="t:none,t:urlDecodeUni,t:lowercase"),
            _rule(5120020, "ARGS|XML:/*", _q(SSRF_HOST), "GuardLynx: SSRF — URL to an internal, link-local or reserved host", "ssrf/host",
                  transforms="t:none,t:urlDecodeUni,t:lowercase"),
        ],
        "sqli": [
            _rule(5130010, _FWD, "@detectSQLi", "GuardLynx: SQL injection in a forwarded-for style header", "sqli/header",
                  transforms="t:none,t:urlDecodeUni,t:removeNulls"),
        ],
        "xss": [
            _rule(5140010, _FWD, "@detectXSS", "GuardLynx: cross-site scripting in a forwarded-for style header", "xss/header",
                  transforms="t:none,t:urlDecodeUni,t:htmlEntityDecode"),
        ],
        "scanner": [
            _rule(5150010, "REQUEST_HEADERS_NAMES", _q(SCANNER_HEADERS), "GuardLynx: security scanner request header", "scanner/header",
                  transforms="t:none,t:lowercase", phase=1),
            _rule(5150020, "REQUEST_FILENAME", _q(SENSITIVE_PATH), "GuardLynx: probe for a sensitive file or debug endpoint", "scanner/probe",
                  transforms="t:none,t:urlDecodeUni,t:normalizePath,t:lowercase", phase=1),
        ],
        "protocol": [
            _rule(5160010, "REQUEST_HEADERS", _q(f"^.{{{HEADER_MAX + 1},}}"), "GuardLynx: oversized request header", "protocol/header-size",
                  transforms="t:none", phase=1),
        ],
    }
    return {f"{FILE_PREFIX}{cat}.conf": f"# GuardLynx rules (v9.6.1) — {cat}; ids {CATEGORY_PREFIX[cat]}xxxx\n" + "\n".join(lines) + "\n"
            for cat, lines in out.items()}


def include_line(cat: str) -> str:
    return f"Include {INCLUDE_DIR}/glx-{cat}.conf"


def id_range(cat: str) -> str:
    p = CATEGORY_PREFIX[cat]
    return f"{p}0000-{p}9999"


def category_of(rule_id) -> str | None:
    """Category of a GuardLynx rule id (None for CRS and other ids)."""
    s = str(rule_id or "")
    return EXTRA_CATEGORY.get(s[:3]) if len(s) == 7 else None


# ModSecurity body processors (modsecurity.conf-recommended 200000-200002): without them JSON and
# XML bodies are opaque to every rule — the attack test's "SQLi in JSON" and XXE passed for that reason.
BODY_PROCESSORS = [
    "SecRule REQUEST_HEADERS:Content-Type \"@rx ^(?:application(?:/soap\\+|/)|text/)xml\" "
    "\"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML,ctl:forceRequestBodyVariable=On\"",
    "SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/(?:[a-z0-9.+-]+\\+)?json\" "
    "\"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON,ctl:forceRequestBodyVariable=On\"",
    "SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,log,block,msg:'GuardLynx: request body could not be parsed',"
    "logdata:'%{reqbody_error_msg}',tag:'guardlynx/protocol/body',severity:'2'," + _CRIT + "\"",
]
