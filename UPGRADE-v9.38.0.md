# RADIS v9.38.0 — Log Analytics for firewall syslog

Adds a **Log Analytics** tab to **Firewall logs** (the syslog section): an interactive explorer, extra
breakdowns, CSV export, and anomaly/trend detection — on top of the existing overview dashboard.

## What you get

**Interactive explorer** — group firewall events by any field (action, event type, vendor, direction, protocol,
severity, source/destination IP, source/destination port, zones, device, rule, app, user, threat, message id),
measured by **event count or bytes**, over any window, with filters (action, protocol, event type, vendor) and a
**free-text search of the raw log line**. Shows the top values as a bar chart + table, plus a time-series that
you can **split into one line per value** of any field.

**Extra breakdowns** the overview didn't have — by protocol, by syslog severity, top source ports, top
destination ports, busiest devices, and a **this-window-vs-previous-window comparison** (total / denied / threats
with % change).

**Anomalies & trends** — per-bucket volume spikes (> mean + 3σ), **new source IPs** not seen in the previous
window, **newly-blocked destination ports**, and large period-over-period jumps in total and denied traffic,
ranked by severity.

**CSV export** — download the grouped totals, or the matching raw events, as CSV (honours the current filters).

## API (all under `/api/v1/syslog/analytics`, admin/auth as the rest of syslog)

| Endpoint | Purpose |
|---|---|
| `GET /analytics/fields` | fields you can group/split by, and the metrics |
| `GET /analytics/explore` | group by a field (+ filters), top values by count or bytes |
| `GET /analytics/timeseries` | volume over time, optional `split_by` into series |
| `GET /analytics/breakdowns` | protocol / severity / ports / per-device + period comparison |
| `GET /analytics/anomalies` | spikes, new talkers, new denied ports, trend jumps |
| `GET /analytics/export` | CSV (`kind=events` or `kind=aggregate`) |

Group-by/split fields are a strict whitelist (no user string ever reaches SQL).

## Files

Backend: `src/api/v1/syslog_api.py` (new analytics endpoints), tests in `src/tests/test_syslog_analytics.py`
(7 pass). Frontend: `src/Syslog/LogAnalytics.js` (new) + a tab in `src/Syslog/SyslogPage.js`, styles in
`src/Syslog/SyslogPage.css`; `frontend/build` rebuilt. No database migration needed — it reads the existing
`firewall_events`.

## Use it

Open **Firewall logs → Log Analytics**. Pick a window (top-right), choose what to group by and the measure, add
filters, and read the explorer, breakdowns, anomalies and comparison. Use the CSV buttons to export.
