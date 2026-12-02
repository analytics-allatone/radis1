"""Small, sourced end-of-life table for software that announces its version.

A banner is reported as outdated ONLY when its release branch is listed here with an
end-of-support date that has passed on the scan date. Branches not listed (newer, or
unknown to this table) are never called outdated — they are reported as plain version
disclosure. No CVE is ever inferred from a version.

Table compiled 2026-10-30 from the sources given per product. Update it with each
RADIS release (dates are the upstream project's end of security support).

Linux distributions (RHEL, Ubuntu, Debian …) backport security fixes into old version
numbers; when the banner names a distribution the finding says so and is rated
Medium instead of High (see vapt/findings.py rubric).
"""
from __future__ import annotations

import re
from datetime import date
from typing import Optional

# product key → (display name, source URLs, {branch: eol date})
EOL: dict[str, tuple[str, list[str], dict[str, date]]] = {
    "nginx": ("nginx", ["https://endoflife.date/nginx", "https://nginx.org/en/download.html"], {
        **{f"1.{m}": d for m, d in {
            0: date(2012, 4, 23), 1: date(2012, 5, 15), 2: date(2013, 4, 24), 3: date(2013, 5, 7),
            4: date(2014, 4, 24), 5: date(2014, 4, 24), 6: date(2015, 4, 21), 7: date(2015, 4, 28),
            8: date(2016, 4, 26), 9: date(2016, 5, 24), 10: date(2017, 4, 12), 11: date(2017, 4, 25),
            12: date(2018, 4, 17), 13: date(2018, 6, 5), 14: date(2019, 4, 23), 15: date(2019, 5, 21),
            16: date(2020, 4, 20), 17: date(2020, 5, 26), 18: date(2021, 4, 20), 19: date(2021, 5, 25),
            20: date(2022, 5, 24), 21: date(2022, 6, 21), 22: date(2023, 4, 11), 23: date(2023, 5, 23),
            24: date(2024, 4, 23), 25: date(2024, 5, 29), 26: date(2025, 4, 23), 27: date(2025, 6, 24),
            28: date(2026, 4, 14), 29: date(2026, 5, 13)}.items()},
    }),
    "apache": ("Apache HTTP Server", ["https://archive.apache.org/dist/httpd/Announcement2.2.html",
                                      "https://httpd.apache.org/"], {
        "1.3": date(2010, 2, 3), "2.0": date(2013, 7, 10),
        # 2.2.34 (11 Jul 2017) was the final release; security patches through December 2017
        "2.2": date(2017, 12, 31),
    }),
    "php": ("PHP", ["https://www.php.net/eol.php"], {
        "5.3": date(2014, 8, 14), "5.4": date(2015, 9, 3), "5.5": date(2016, 7, 21), "5.6": date(2018, 12, 31),
        "7.0": date(2019, 1, 10), "7.1": date(2019, 12, 1), "7.2": date(2020, 11, 30), "7.3": date(2021, 12, 6),
        "7.4": date(2022, 11, 28), "8.0": date(2023, 11, 26), "8.1": date(2025, 12, 31),
    }),
    "openssl": ("OpenSSL", ["https://openssl-library.org/roadmap", "https://endoflife.date/openssl"], {
        "1.0.2": date(2019, 12, 31), "1.1.0": date(2019, 9, 11), "1.1.1": date(2023, 9, 11),
        "3.0": date(2026, 9, 7), "3.1": date(2025, 3, 14), "3.2": date(2025, 11, 23), "3.3": date(2026, 4, 9),
    }),
    "tomcat": ("Apache Tomcat", ["https://tomcat.apache.org/tomcat-85-eol.html",
                                 "https://tomcat.apache.org/whichversion.html"], {
        "7.0": date(2021, 3, 31), "8.0": date(2018, 6, 30), "8.5": date(2024, 3, 31),
    }),
    "iis": ("Microsoft IIS (Windows Server)", [
        "https://learn.microsoft.com/lifecycle/announcements/windows-server-2012-r2-end-of-support",
        "https://learn.microsoft.com/lifecycle/products/windows-server-2008-r2"], {
        "6.0": date(2015, 7, 14),           # Windows Server 2003
        "7.0": date(2020, 1, 14),           # Windows Server 2008
        "7.5": date(2020, 1, 14),           # Windows Server 2008 R2
        "8.0": date(2023, 10, 10),          # Windows Server 2012
        "8.5": date(2023, 10, 10),          # Windows Server 2012 R2
        # IIS 10.0 ships with Server 2016/2019/2022/2025 — not determinable from the banner
    }),
    "python": ("Python", ["https://devguide.python.org/versions/", "https://endoflife.date/python"], {
        "2.7": date(2020, 1, 1), "3.5": date(2020, 9, 30), "3.6": date(2021, 12, 23), "3.7": date(2023, 6, 27),
        "3.8": date(2024, 10, 7), "3.9": date(2025, 10, 31), "3.10": date(2026, 10, 1),
    }),
}

# banner token → product key
_PRODUCT = {
    "nginx": "nginx", "apache": "apache", "php": "php", "openssl": "openssl",
    "apache-coyote": None, "apache tomcat": "tomcat", "tomcat": "tomcat",
    "microsoft-iis": "iis", "python": "python", "cpython": "python",
}

VERSION_RE = re.compile(r"(?P<prod>Apache Tomcat|Apache|nginx|Microsoft-IIS|PHP|OpenSSL|Python|CPython|"
                        r"Werkzeug|gunicorn|Jetty|LiteSpeed|Express|Kestrel|Tomcat|lighttpd|"
                        r"Caddy|OpenResty|Phusion Passenger|mod_ssl|mod_perl|Perl|WordPress|Drupal|"
                        r"Joomla!?|ASP\.NET(?: MVC)?)[/ ](?P<ver>\d+(?:\.\d+){0,3}[a-z]?)", re.I)
DISTRO_RE = re.compile(r"\((?:Ubuntu|Debian|CentOS|Red Hat|Red Hat Enterprise Linux|RHEL|Oracle|Rocky|"
                       r"AlmaLinux|Fedora|SUSE|Amazon|Raspbian)[^)]*\)|-fips|\.el\d", re.I)


def extract_versions(text: str) -> list[tuple[str, str]]:
    """[('nginx', '1.18.0'), ('PHP', '7.4.3')] from a banner / error page (unique, in order)."""
    seen, out = set(), []
    for m in VERSION_RE.finditer(text or ""):
        prod, ver = m.group("prod"), m.group("ver")
        k = (prod.lower(), ver)
        if k not in seen:
            seen.add(k)
            out.append((prod, ver))
    return out


def _branch(key: str, ver: str, branches: dict) -> Optional[str]:
    parts = re.findall(r"\d+", ver)
    for n in (3, 2, 1):                      # longest branch that exists in the table
        if len(parts) >= n:
            b = ".".join(parts[:n])
            if b in branches:
                return b
    return None


def lookup(product: str, version: str, today: Optional[date] = None) -> Optional[dict]:
    """End-of-life entry for product/version when its branch's EOL date has passed, else None."""
    key = _PRODUCT.get(product.lower())
    if not key or key not in EOL:
        return None
    name, sources, branches = EOL[key]
    b = _branch(key, version, branches)
    if not b:
        return None
    eol = branches[b]
    if eol > (today or date.today()):
        return None
    return {"product": name, "version": version, "branch": b, "eol": eol.isoformat(), "sources": sources}


def has_distro_hint(banner: str) -> bool:
    return bool(DISTRO_RE.search(banner or ""))
