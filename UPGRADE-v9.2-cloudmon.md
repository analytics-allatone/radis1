# RADIS v9.2 — Cloud monitoring and Dashboards

Two new pages under **Monitoring**: **Cloud monitoring** (`/app/cloud-monitoring`) and **Dashboards**
(`/app/dashboards`, replacing the old "Grafana Dashboard" placeholder; `/app/grafanaDashboard` redirects).

## What is new
* **Cloud monitoring** — Oracle Cloud, AWS, Azure, Google Cloud and Linode (Akamai) read through the providers'
  own APIs, no agent needed: Accounts (add / test / sync, schedules, API budget), Inventory, Resource / Service
  drill-down (Usage, CPU & RAM, Logs with live tail, Events & cost), Managed databases & services, Network flows
  with a clock (`?at=` shared with Identity / WAF / APM drill-downs), Security findings, Cost (summary, delta
  report with a plain "why" per line, CSV / PDF export, `CLOUD-COST-SPIKE` thresholds, 12-month trend), Trends
  (forecast tiles, charts, insights) and Events. Everything can be placed on a dashboard ("Add to dashboard").
* **Dashboards** — Grafana-like grids of panels saved per user or shared: Edit → drag / resize / add panel →
  panel editor with a no-code query builder (cloud metrics, agent metrics, Database health series, WAF / APM
  rollups, alerts, cloud costs, cloud inventory; admin-only read-only SQL) → Save / Cancel; variables, time
  picker, auto refresh, full screen + CSV, Explore, duplicate, export / import JSON, home, last-10 versions,
  "alert from this panel" (`DASHBOARD-THRESHOLD`). Starter dashboards ("Cloud overview", "Agents overview",
  "WAF overview", "Database health") are generated on the first visit only for sources that really have data.
* **Detection rules** (Policies → Detection rules, defaults installed on the first sweep): `CLOUD-RESOURCE-DOWN`,
  `CLOUD-CPU-HIGH`, `CLOUD-DISK-FULL`, `CLOUD-SECURITY-GROUP-OPEN`, `CLOUD-AUDIT-SENSITIVE`, `CLOUD-COST-SPIKE`,
  `CLOUD-SYNC-FAILED`, `CLOUD-DB-REPLICA-LAG`, `CLOUD-DB-STORAGE`, `CLOUD-DB-CONNECTIONS`, `CLOUD-DB-BACKUP-MISSED`,
  `CLOUD-DB-FAILOVER`, `CLOUD-LB-UNHEALTHY`, `CLOUD-QUEUE-BACKLOG`, `CLOUD-FUNCTION-ERRORS`, `CLOUD-K8S-PODS`,
  `CLOUD-FLOW-UNEXPECTED`, `CLOUD-CAPACITY-FORECAST`, `DASHBOARD-THRESHOLD`.
* **Scheduled reports**: new type `cloud_cost` (weekly = last 7 days vs the previous 7, monthly = this month vs last).

## Server
* New tables (created at startup by `create_all`; `tools/upgrade-sql.py` produces the SQL for DBAs):
  `cloud_mon_accounts`, `cloud_resources`, `cloud_events`, `cloud_findings`, `cloud_costs`, `cloud_flows`,
  `cloud_flow_baselines`, `dashboards`, `dashboard_versions`, `dashboard_homes` (+ `cloud_metrics` from 9.1.1).
  With TimescaleDB, `cloud_metrics`, `cloud_events` and `cloud_flows` become hypertables with the metrics retention.
* New env key: `CLOUDMON_ENABLED=0` disables the collector loop (default on). Per-account retention
  (`retention_days`) and schedules are edited in the account form.
* The collector runs inside the API process (one worker takes a PostgreSQL advisory lock); nothing else to deploy.
* Outbound HTTPS from the server to: `*.oraclecloud.com`, `*.amazonaws.com`, `login.microsoftonline.com`,
  `management.azure.com`, `api.loganalytics.io`, `oauth2.googleapis.com`, `*.googleapis.com`, `api.linode.com`.

## What to prepare in each cloud (read-only)
* **Oracle Cloud**: the API key already on Administration → Cloud & SSH keys; IAM policy for its group:
  `read all-resources`, `read metrics`, `read audit-events`, `read usage-reports`, `read log-content` (tenancy or
  the compartments to watch). VCN flow logs into Logging for the Network flows tab.
* **AWS**: an IAM user (or role with external id) with the policy shown in the console help panel (ReadOnly
  subset + `ce:GetCostAndUsage`, `iam:ListUsers/ListAccessKeys`, `logs:FilterLogEvents`,
  `rds:DescribeDBLogFiles/DownloadDBLogFilePortion`). Cost Explorer enabled once. VPC Flow Logs to a CloudWatch
  Logs group, named in the account's config as `flow_log_groups {"<region>": "<group>"}`.
* **Azure**: a service principal with Reader + Monitoring Reader + Cost Management Reader on the subscriptions;
  Log Analytics Reader and the workspace id (`log_analytics_workspace`) for NSG / VNet flow logs and diagnostics.
* **Google Cloud**: a service-account JSON key with Viewer, Monitoring Viewer, Logs Viewer (+ Cloud SQL Viewer);
  cost needs the Billing export to BigQuery and `billing_table` in the account config — without it the Cost tab
  says so.
* **Linode**: a personal access token with the `*:read_only` scopes listed in the help panel. Linode has no
  flow-log product and exposes invoices rather than daily cost.
