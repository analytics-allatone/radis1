"""Identity monitoring (v9.1.1): Active Directory, Linux PAM and Microsoft Entra ID.

ingest.py   agent events (ad_event / pam_event) and snapshots (ad_inventory / pam_inventory) → tables + diffs
graph.py    Microsoft Graph client (client credentials, paging, throttling) for Entra ID
entra.py    Entra connectors: test, sync into entra_signins / entra_audit / entra_inventory, rules
queries.py  what the Identity page and the report read (overview, events, drill-downs)
report.py   the domain hygiene PDF
"""
