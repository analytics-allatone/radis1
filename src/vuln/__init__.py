"""Vulnerabilities (v9.3): fleet / site / group vulnerability management from the agents'
software inventories (agent/collectors/vuln_inventory.py) and the patch inventory.

  versions.py   rpm EVR, dpkg and generic version comparison (pure)
  cvss.py       CVSS v2 / v3.x base score from a vector, severity buckets (pure)
  http.py       shared HTTP plumbing: errors, 30-s / per-minute rate limiter, retries, offline detection
  osv.py        OSV.dev  POST /v1/querybatch + GET /v1/vulns/{id}          (Linux packages)
  nvd.py        NVD CVE API 2.0 (virtualMatchString / cveId) + CPE evaluation (Windows third-party software, CVSS)
  msrc.py       MSRC CVRF API v3.0 monthly documents                      (Windows OS build, KB -> CVEs)
  kev.py        CISA Known Exploited Vulnerabilities catalog              (KEV flag, due date)
  epss.py       FIRST EPSS API                                            (exploit probability)
  cpe_map.py    Windows installed program -> CPE vendor:product (curated + admin mappings; conservative)
  matcher.py    one agent's inventory -> candidate findings (pure given the source answers)
  service.py    background loop: what to (re)match, enrichment, accepted-risk expiry, source status
  store.py      findings upsert / fixed / accepted lifecycle
  query.py      overview, hosts, CVEs, missing patches, host and CVE drill-downs with site / group / OS filters
  report.py     CSV + PDF (fleet / site / group) + scheduled-report summary
"""
