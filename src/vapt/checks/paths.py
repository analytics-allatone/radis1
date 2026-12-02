"""Exposed sensitive paths and directory listing. A path is reported only when the response
CONTENT matches the expected signature — a 200 status alone (soft-404 pages, SPA catch-all
routes) never produces a finding."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin

from .. import snippets
from ..client import Resp
from ..context import Ctx
from ..findings import Finding

REF_FILES = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
             "02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_"
             "Sensitive_Information"]
REF_ADMIN = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
             "02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_"
             "Interfaces"]
REF_DIR = ["https://cwe.mitre.org/data/definitions/548.html"]


def _html(r: Resp) -> bool:
    return r.is_html or r.body[:200].lstrip().lower().startswith((b"<!doctype", b"<html"))


def sig_git_head(r: Resp) -> bool:
    t = r.text.strip()
    return bool(re.fullmatch(r"ref: refs/[\w./-]+|[0-9a-f]{40}", t))


def sig_git_config(r: Resp) -> bool:
    return "[core]" in r.text and ("repositoryformatversion" in r.text or "bare =" in r.text)


def sig_env(r: Resp) -> bool:
    if _html(r):
        return False
    lines = [ln for ln in r.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    kv = [ln for ln in lines if re.match(r"^\s*(export\s+)?[A-Z][A-Z0-9_]{1,63}\s*=", ln)]
    return len(kv) >= 2 and len(kv) >= 0.6 * max(1, len(lines))


def sig_zip(r: Resp) -> bool:
    return r.body[:4] == b"PK\x03\x04"


def sig_gzip(r: Resp) -> bool:
    return r.body[:2] == b"\x1f\x8b"


def sig_tar(r: Resp) -> bool:
    return len(r.body) > 262 and r.body[257:262] == b"ustar"


def sig_archive(r: Resp) -> bool:
    return sig_zip(r) or sig_gzip(r) or sig_tar(r) or r.body[:6] == b"7z\xbc\xaf\x27\x1c" or r.body[:4] == b"Rar!"


def sig_sql(r: Resp) -> bool:
    if _html(r):
        return False
    t = r.text[:65536]
    return bool(re.search(r"^-- (MySQL|MariaDB) dump|^-- PostgreSQL database dump|CREATE TABLE [`\"\w]+|"
                          r"INSERT INTO [`\"\w]+", t, re.M | re.I)) or sig_gzip(r)


def sig_phpinfo(r: Resp) -> bool:
    return "<title>phpinfo()</title>" in r.text or ("PHP Version" in r.text and "PHP License" in r.text)


def sig_server_status(r: Resp) -> bool:
    return "Apache Server Status for" in r.text or "Apache Server Information" in r.text


def sig_nginx_status(r: Resp) -> bool:
    return bool(re.search(r"^Active connections:\s*\d+", r.text, re.M)) and "server accepts handled" in r.text


def sig_actuator(r: Resp) -> bool:
    return '"_links"' in r.text and ('"health"' in r.text or '"env"' in r.text or '"self"' in r.text)


def sig_openapi(r: Resp) -> bool:
    t = r.text[:4096]
    return bool(re.search(r'"(swagger|openapi)"\s*:\s*"\d', t)) or bool(re.search(r"^(swagger|openapi):\s*['\"]?\d",
                                                                                   t, re.M))


def sig_swagger_ui(r: Resp) -> bool:
    return _html(r) and ("swagger-ui" in r.text.lower() or "redoc" in r.text.lower()) and "<title>" in r.text.lower()


def sig_phpmyadmin(r: Resp) -> bool:
    return "phpMyAdmin" in r.text and ("pma_username" in r.text or "input_username" in r.text or "pmahomme" in r.text)


def sig_tomcat_manager(r: Resp) -> bool:
    return "Tomcat Manager" in (r.headers.get("www-authenticate") or "") or "Tomcat Web Application Manager" in r.text


def sig_wp_login(r: Resp) -> bool:
    return "wp-submit" in r.text and "user_login" in r.text


def sig_login_form(r: Resp) -> bool:
    return _html(r) and bool(re.search(r"<input[^>]+type=[\"']?password", r.text, re.I))


def sig_ds_store(r: Resp) -> bool:
    return r.body[:8] == b"\x00\x00\x00\x01Bud1"


def sig_svn(r: Resp) -> bool:
    return r.body[:16] == b"SQLite format 3\x00"


def sig_htpasswd(r: Resp) -> bool:
    return not _html(r) and bool(re.search(r"^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", r.text, re.M))


def sig_config_php(r: Resp) -> bool:
    return "<?php" in r.text and ("DB_PASSWORD" in r.text or "db_pass" in r.text.lower())


@dataclass
class P:
    path: str
    sig: Callable[[Resp], bool]
    title: str
    severity: str
    owasp: str
    impact: str
    remediation: str
    group: str
    snip: dict = field(default_factory=lambda: snippets.DENY_PATH)
    refs: list = field(default_factory=lambda: REF_FILES)
    statuses: tuple = (200, 206)


SECRET = "Remove the file from the web root, rotate every secret it contains, and block dot-files and backups."
PATHS: list[P] = [
    P("/.git/HEAD", sig_git_head, "Git repository exposed (/.git/)", "critical", "A05",
      "The whole source code and history (often with hard-coded secrets) can be downloaded with standard tools.",
      "Remove .git from the web root (deploy build artefacts, not checkouts) and deny dot-paths.", "source"),
    P("/.git/config", sig_git_config, "Git repository exposed (/.git/config)", "critical", "A05",
      "The repository configuration (remote URLs, sometimes with credentials) and source can be downloaded.",
      "Remove .git from the web root and deny dot-paths.", "source"),
    P("/.svn/wc.db", sig_svn, "Subversion metadata exposed (/.svn/)", "critical", "A05",
      "The SVN working-copy database lists every file and lets the source be reconstructed.",
      "Remove .svn directories from the web root.", "source"),
    P("/.env", sig_env, "Environment file exposed (/.env)", "critical", "A05",
      "Application secrets — database passwords, API keys, signing keys — are readable by anyone.", SECRET, "secret"),
    P("/.env.production", sig_env, "Environment file exposed (/.env.production)", "critical", "A05",
      "Production secrets are readable by anyone.", SECRET, "secret"),
    P("/.htpasswd", sig_htpasswd, "Password file exposed (/.htpasswd)", "critical", "A05",
      "Password hashes can be downloaded and cracked offline.", SECRET, "secret"),
    P("/wp-config.php.bak", sig_config_php, "WordPress configuration backup exposed", "critical", "A05",
      "Database credentials and authentication keys are readable.", SECRET, "secret"),
    P("/config.php.bak", sig_config_php, "PHP configuration backup exposed", "critical", "A05",
      "Database credentials are readable.", SECRET, "secret"),
    *[P(p, sig_archive, f"Backup archive downloadable ({p})", "critical", "A05",
        "A full copy of the site (source, configuration, possibly data) can be downloaded.",
        "Remove backups from the web root; store them outside the document root.", "backup")
      for p in ("/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip", "/html.zip", "/web.zip",
                "/public_html.zip", "/backup.tgz")],
    *[P(p, sig_sql, f"Database dump downloadable ({p})", "critical", "A05",
        "A database dump (tables, users, password hashes, personal data) can be downloaded.",
        "Remove dumps from the web root and treat the data as disclosed.", "backup")
      for p in ("/backup.sql", "/db.sql", "/database.sql", "/dump.sql", "/data.sql", "/backup.sql.gz")],
    P("/.DS_Store", sig_ds_store, "macOS .DS_Store file exposed", "low", "A05",
      "Lists file names in the directory, revealing unlinked files.", "Delete .DS_Store files and deny dot-files.",
      "listing"),
    P("/phpinfo.php", sig_phpinfo, "phpinfo() page exposed (/phpinfo.php)", "medium", "A05",
      "Shows PHP version, modules, paths, environment variables and sometimes secrets.",
      "Delete the phpinfo page from production.", "debug"),
    P("/info.php", sig_phpinfo, "phpinfo() page exposed (/info.php)", "medium", "A05",
      "Shows PHP version, modules, paths, environment variables and sometimes secrets.",
      "Delete the phpinfo page from production.", "debug"),
    P("/server-status", sig_server_status, "Apache server-status exposed", "medium", "A05",
      "Shows live requests (URLs with tokens, client IPs) and server internals.",
      "Restrict mod_status to localhost / admin networks.", "status", snip=snippets.STATUS_PAGE),
    P("/server-info", sig_server_status, "Apache server-info exposed", "medium", "A05",
      "Shows the full server configuration.", "Restrict or disable mod_info.", "status", snip=snippets.STATUS_PAGE),
    P("/nginx_status", sig_nginx_status, "nginx stub_status exposed", "low", "A05",
      "Shows connection counters — minor, but confirms internals.", "Restrict stub_status to localhost.", "status",
      snip=snippets.STATUS_PAGE),
    P("/actuator", sig_actuator, "Spring Boot Actuator endpoints exposed", "medium", "A05",
      "Actuator can expose environment, configuration, heap dumps and more.",
      "Expose only /actuator/health publicly (management.endpoints.web.exposure.include=health).", "debug"),
    P("/actuator/env", sig_actuator, "Spring Boot Actuator /env exposed", "high", "A05",
      "Environment and configuration properties are readable (secrets may be masked but often are not).",
      "Disable the env endpoint or require authentication.", "debug"),
    P("/phpmyadmin/", sig_phpmyadmin, "phpMyAdmin exposed", "medium", "A05",
      "A database administration console is reachable from the internet and invites password guessing.",
      "Restrict phpMyAdmin to admin networks or VPN.", "admin", snip=snippets.RESTRICT_ADMIN, refs=REF_ADMIN),
    P("/manager/html", sig_tomcat_manager, "Tomcat Manager exposed", "medium", "A05",
      "The Tomcat Manager deploys applications; with weak credentials it gives code execution.",
      "Restrict the manager app to localhost (RemoteAddrValve) or remove it.", "admin",
      snip=snippets.RESTRICT_ADMIN, refs=REF_ADMIN, statuses=(200, 401, 403)),
    P("/wp-login.php", sig_wp_login, "WordPress login page reachable", "info", "A07",
      "The WordPress admin login is public; expect credential-stuffing traffic.",
      "Protect with MFA, rate limiting / WAF rules, or restrict by IP.", "admin", snip=snippets.RESTRICT_ADMIN,
      refs=REF_ADMIN),
    P("/admin/", sig_login_form, "Administration login reachable (/admin/)", "low", "A07",
      "An admin login form is reachable from anywhere; it is a target for password guessing.",
      "Restrict admin interfaces by network/VPN, enforce MFA and rate limiting.", "admin",
      snip=snippets.RESTRICT_ADMIN, refs=REF_ADMIN),
    P("/administrator/", sig_login_form, "Administration login reachable (/administrator/)", "low", "A07",
      "An admin login form is reachable from anywhere; it is a target for password guessing.",
      "Restrict admin interfaces by network/VPN, enforce MFA and rate limiting.", "admin",
      snip=snippets.RESTRICT_ADMIN, refs=REF_ADMIN),
    *[P(p, sig_openapi, f"API specification exposed ({p})", "low", "A05",
        "The machine-readable API description lists every endpoint and parameter, including internal ones.",
        "Publish API documentation only where intended; require authentication for internal APIs.", "api")
      for p in ("/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api/openapi.json",
                "/swagger/v1/swagger.json")],
    *[P(p, sig_swagger_ui, f"Swagger / API documentation UI exposed ({p})", "low", "A05",
        "Interactive API documentation lets anyone explore and call the API.",
        "Disable the docs UI in production or put it behind authentication.", "api")
      for p in ("/swagger-ui.html", "/swagger-ui/", "/api/docs", "/docs", "/redoc")],
]

DIR_SIGNS = [re.compile(r"<title>\s*Index of /", re.I), re.compile(r"<h1>\s*Index of /", re.I),
             re.compile(r"Directory Listing For /", re.I), re.compile(r"\[To Parent Directory\]", re.I),
             re.compile(r"<title>\s*Directory listing for /", re.I)]
DIR_CANDIDATES = ["/", "/images/", "/uploads/", "/files/", "/static/", "/assets/", "/backup/", "/css/", "/js/",
                  "/media/", "/upload/", "/docs/"]


def is_dir_listing(r: Resp) -> bool:
    return r.status == 200 and any(rx.search(r.text[:20000]) for rx in DIR_SIGNS)


def matches(p: P, r: Resp) -> bool:
    return r.ok and r.status in p.statuses and p.sig(r)


async def run(ctx: Ctx):
    hits = ctx.summary.setdefault("paths", {"tested": [], "found": []})
    seen_groups: set[str] = set()
    for p in PATHS:
        url = urljoin(ctx.base_url, p.path.lstrip("/"))
        r = await ctx.client.request("GET", url, max_body=65536)
        hits["tested"].append(p.path)
        if not matches(p, r):
            continue
        hits["found"].append(p.path)
        if p.group in ("admin", "debug", "status"):
            ctx.want_shot(f"{p.title} — as rendered", url)
        if p.group == "api":
            ctx.summary.setdefault("api_paths", []).append(url)
            if "api" in seen_groups:
                continue                     # one API-docs finding is enough
        seen_groups.add(p.group)
        binary = p.sig in (sig_archive, sig_svn, sig_ds_store) or (p.sig is sig_sql and sig_gzip(r))
        excerpt = (f"<{len(r.body)} bytes read, starts with {r.body[:8]!r}>" if binary else
                   _redact(r.text[:400]) if p.group == "secret" else None)
        ctx.add(Finding(f"paths.{p.group}", p.title, p.severity, p.owasp, url, impact=p.impact,
                        remediation=p.remediation,
                        evidence=r.evidence("content matched the expected signature" +
                                            (" (secret values redacted)" if p.group == "secret" else ""),
                                            body_excerpt=excerpt, max_body=400),
                        snippets=p.snip, references=p.refs, discriminator=p.path))

    # directory listing
    dirs = []
    for d in DIR_CANDIDATES:
        url = urljoin(ctx.base_url, d.lstrip("/"))
        r = await ctx.client.request("GET", url, max_body=32768)
        if r.ok and is_dir_listing(r):
            dirs.append((url, r))
    ctx.summary["directory_listing"] = [u for u, _ in dirs]
    if dirs:
        ctx.want_shot("Directory listing as rendered", dirs[0][0])
    if dirs:
        url, r = dirs[0]
        ctx.add(Finding("paths.dirlist", "Directory listing enabled", "medium", "A05", url,
                        impact="Directory indexes reveal every file in " + ", ".join(u for u, _ in dirs[:6]) +
                               " — including backups, uploads and files never linked from the site.",
                        remediation="Disable automatic directory indexes on the web server.",
                        evidence=r.evidence(f"listing at {len(dirs)} location(s)", max_body=500),
                        snippets=snippets.DIRLIST, references=REF_DIR, discriminator="dirlist"))


def _redact(text: str) -> str:
    """KEY=value → KEY=<redacted>; user:hash → user:<redacted>."""
    out = []
    for ln in text.splitlines():
        m = re.match(r"^(\s*(?:export\s+)?[A-Za-z_][\w.]*\s*[=:]\s*)(.+)$", ln)
        if m:
            ln = m.group(1) + "<redacted>"
        elif re.search(r"pass|secret|key|token|pwd|salt", ln, re.I):
            ln = re.sub(r"(['\"])[^'\"]*\1(\s*\)\s*;)", r"'<redacted>'\2", ln)
        out.append(ln)
    return "\n".join(out)

