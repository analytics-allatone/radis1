"""Threat intelligence (v9.1).

  feeds.py          free public feeds: catalogue, parsers for every format, fetch
  gti.py            Google Threat Intelligence (VirusTotal v3 API) client + IoC Stream
  safe_browsing.py  Google Safe Browsing v4 Lookup API client
  store.py          the local threat database: normalise, upsert, verdict, search, stats
  enrich.py         observables out of events → local DB match → bounded lookup queue
  autoblock.py      automatic blocking from the threat database (+ unblock lifecycle)
  policy.py         custom rules: validation, evaluation, actions, test-run
  engine.py         the background loop (feeds, lookups, sweeps)
"""
from datetime import timezone

THREAT_RULES = [
    {"rule_id": "THREAT-INTEL-MATCH", "name": "Threat intelligence match", "category": "threat",
     "severity": 4, "technique": "T1071",
     "description": "An event's address, domain, URL or file hash is a known malicious / suspicious indicator "
                    "(Google Threat Intelligence, Safe Browsing or a public feed) — seen, not blocked.",
     "params": {"window_minutes": 60}},
    {"rule_id": "THREAT-INTEL-BLOCK", "name": "Threat intelligence auto-block", "category": "threat",
     "severity": 5, "technique": "T1071",
     "description": "Automatic blocking put a known-bad indicator on the block lists (blocklist / WAF / software / email).",
     "params": {"window_minutes": 60}},
    {"rule_id": "THREAT-POLICY-MATCH", "name": "Custom policy matched", "category": "threat",
     "severity": 4, "technique": "",
     "description": "A custom rule on /app/threat → Policies matched an event (or a windowed count) and ran its actions.",
     "params": {"window_minutes": 30}},
]

UTC = timezone.utc
