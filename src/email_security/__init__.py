"""Email security / spam management (XDR module).

    scoring.py         pure verdict engine (SPF/DKIM/DMARC, spoofing, URLs, attachments, BEC…)
    mailparse.py       pure helpers: addresses, headers, auth results, URL + text extraction
    maillog.py         pure mail-server log parsers (Postfix, Exchange tracking, Zimbra/amavis,
                       Sendmail) + a queue-id correlator that turns log lines into messages
    connectors/        Microsoft 365 (Graph) and Google Workspace (Gmail API) clients, mail-server actions
    pipeline.py        score → policy → persist → sender reputation → SOC alerts
    policy_server.py   Postfix SMTP access policy delegation server
    service.py         background poller, syslog mail sink, lifecycle (started from main.py)
"""
