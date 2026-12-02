"""v9.2 cloud monitoring: OCI / AWS / Azure / GCP / Linode inventory, metrics, audit events, security findings,
cost and network flows, collected without vendor SDKs (httpx + the signers in this package).

    base.py        errors, per-provider API budget, metric normalisation, the collected-data types
    ocimon.py      OCI on top of cloud/oci.py's signer: Monitoring MQL, Audit, Usage, object storage, LB/NLB, databases,
                   OKE, Functions, Queue, Cache, Cloud Guard, Logging search (VCN flow logs, service logs)
    aws.py         SigV4 (verified against the published vectors) + EC2 / RDS / ELBv2 / S3 / Lambda / SQS / ElastiCache /
                   EKS / IAM / CloudWatch / CloudWatch Logs / CloudTrail / GuardDuty / Security Hub / Cost Explorer / STS
    azure.py       client-credentials token → ARM, Azure Monitor metrics, Activity Log, Defender, Cost Management, Log Analytics
    gcp.py         service-account JWT → OAuth2: Compute, Cloud SQL, GCS, GKE, Cloud Monitoring, Cloud Logging, BigQuery billing export
    linode.py      token: Linodes + stats, volumes, NodeBalancers, managed databases, buckets, LKE, firewalls, events, invoices
    collector.py   the 30 s loop (advisory lock), per-feed schedules, budgets, upserts, derived findings, flows, retention
    analytics.py   linear forecast, cost delta + "why", month trend, insights (pure)
    capacity.py    capacity fits shared by Trends and CLOUD-CAPACITY-FORECAST
    cost_report.py the cost delta PDF (Cost tab export + scheduled report type cloud_cost)
"""
