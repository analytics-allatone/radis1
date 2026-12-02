"""Antivirus / EDR integrations (v9.1).

    base.py        the AvConnector interface, capability flags, Detection / Host records
    vendors.py     catalogue (credential fields, options, capabilities, doc links) + connector()
    mde.py         Microsoft Defender for Endpoint (cloud API)
    defender_local.py  Microsoft Defender Antivirus on the endpoints, through the RADIS-Agent
    crowdstrike.py CrowdStrike Falcon
    trendmicro.py  Trend Vision One
    sophos.py      Sophos Central
    kaspersky.py   Kaspersky Security Center Open API
    eset.py        ESET PROTECT (ESET Connect)
    service.py     connector rows ↔ connectors, detection sync + AV-DETECTION alerts,
                   block fan-out (hash / ip / domain / url) and host ↔ agent matching
"""
