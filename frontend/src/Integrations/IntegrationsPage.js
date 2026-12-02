import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  LuPlug, LuRefreshCw, LuUsers, LuMessageSquare, LuMail, LuFlame, LuRouter, LuBrickWall, LuMonitorCog,
  LuArrowRight, LuShieldCheck,
} from "react-icons/lu";

import api from "../api/api";
import { formatDateTime, formatAgo } from "../utils/timezone";
import "../Console/Console.css";
import "./IntegrationsPage.css";
import Antivirus from "./Antivirus";   // v9.1: antivirus / EDR connectors

const REFRESH_MS = 60_000;
const ICONS = {
  agents: LuUsers, channels: LuMessageSquare, email: LuMail, syslog: LuFlame,
  network: LuRouter, waf: LuBrickWall, grafana: LuMonitorCog, antivirus: LuShieldCheck,
};
const STATE_LABEL = { ok: "Healthy", warn: "Attention", error: "Failing", off: "Not configured" };
const STATE_BADGE = { ok: "cs-badge-success", warn: "cs-badge-warning", error: "cs-badge-danger", off: "" };

export function StatePill({ state, label }) {
  return (
    <span className={`cs-badge ig-pill ig-${state} ${STATE_BADGE[state] || ""}`}>
      {label || STATE_LABEL[state] || state}
    </span>
  );
}

function sectionNote(s) {
  if (s.id === "syslog" && s.listener) {
    return s.listener.enabled
      ? `Listener on UDP ${s.listener.udp_port} / TCP ${s.listener.tcp_port}`
      : `Listener is switched off on this server (SYSLOG_ENABLED=false) — sources cannot deliver.`;
  }
  if (s.id === "network" && s.polling === false) return "Device polling is switched off (NETMON_ENABLED=false).";
  if (s.id === "agents") {
    const parts = [`${s.agents_total || 0} agent(s) enrolled`];
    if (s.last_enrolled_at) parts.push(`last enrolment ${formatDateTime(s.last_enrolled_at, { mode: "short" })}`);
    return parts.join(" · ");
  }
  if (s.id === "grafana" && s.url) return `Checked at ${s.url}/api/health`;
  if (s.id === "antivirus" && s.configured) return `${s.detections || 0} detection(s) synced — manage the connectors in the Antivirus section below`;
  return null;
}

function Section({ s }) {
  const Icon = ICONS[s.id] || LuPlug;
  const note = sectionNote(s);
  return (
    <section className="cs-card ig-card" aria-labelledby={`ig-${s.id}`} data-integration={s.id}>
      <header className="ig-card-head">
        <h2 id={`ig-${s.id}`}><Icon aria-hidden="true" /> {s.label}</h2>
        <StatePill state={s.state} />
      </header>
      {note && <p className="cs-sub ig-note">{note}</p>}
      {s.error && <div className="cs-msg cs-msg-err" role="alert">Could not read this integration: {s.error}</div>}

      {s.items.length > 0 ? (
        <ul className="ig-items">
          {s.items.map((it, i) => (
            <li key={`${it.name}-${i}`} className="ig-item">
              <span className={`ig-dot ig-${it.state}`} aria-hidden="true" />
              <span className="ig-item-main">
                <strong>{it.name}</strong>
                <span className="cs-sub">
                  {[it.kind, it.target].filter(Boolean).join(" · ")}
                </span>
                <span className="ig-detail">{it.detail}</span>
              </span>
              <span className="ig-item-side">
                <StatePill state={it.state} />
                {it.last_seen && (
                  <span className="cs-sub" title={formatDateTime(it.last_seen)}>
                    seen {formatAgo(it.last_seen)}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        !s.error && s.empty_hint && <p className="cs-empty ig-empty">{s.empty_hint}</p>
      )}

      <footer className="ig-card-foot">
        <span className="cs-sub">
          {s.configured ? `${s.configured} configured` : "Nothing configured"}
          {s.counts?.error ? ` · ${s.counts.error} failing` : ""}
          {s.counts?.warn ? ` · ${s.counts.warn} need attention` : ""}
        </span>
        <span className="ig-links">
          {s.id === "agents" && (
            <Link className="cs-btn" to={s.enroll_page || "/app/installation"}>Deploy an agent</Link>
          )}
          {s.id === "antivirus" ? (
            <a className="cs-btn cs-btn-primary" href="#antivirus">Open <LuArrowRight aria-hidden="true" /></a>
          ) : (
            <Link className="cs-btn cs-btn-primary" to={s.page}>
              Open <LuArrowRight aria-hidden="true" />
            </Link>
          )}
        </span>
      </footer>
    </section>
  );
}

/**
 * Administration → Integrations: every integration the product has and its
 * live state, from GET /integrations/summary. Nothing here is static — an
 * empty section says exactly what to set up and links to the page that does it.
 */
export default function IntegrationsPage() {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.get("/integrations/summary", { skipGlobalLoader: true });
      setData(r.data?.data || null);
      setErr(null);
    } catch (e) {
      setErr(e?.response?.data?.detail || e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const sections = data?.sections || [];
  const failing = sections.filter((s) => s.state === "error").length;
  const attention = sections.filter((s) => s.state === "warn").length;

  return (
    <div className="cs-page ig-page">
      <header className="cs-head">
        <div>
          <h1><LuPlug aria-hidden="true" /> Integrations</h1>
          <p className="cs-lede">
            Everything RADIS is connected to — agents, notification channels, mail, firewalls, network
            devices, WAF gateways and Grafana — with its state right now.
          </p>
        </div>
        <div className="cs-filters">
          {data?.generated_at && (
            <span className="cs-sub">Checked {formatDateTime(data.generated_at, { mode: "time" })}</span>
          )}
          <button type="button" className="cs-btn" onClick={load} disabled={loading}>
            <LuRefreshCw aria-hidden="true" /> {loading ? "Checking…" : "Refresh"}
          </button>
        </div>
      </header>

      {err && <div className="cs-msg cs-msg-err" role="alert">Could not load integrations: {String(err)}</div>}
      {data && (
        <p className="cs-sub ig-summary" role="status">
          {sections.length} integration types · {failing} failing · {attention} need attention
        </p>
      )}
      {!data && !err && <p className="cs-sub">Loading…</p>}

      <div className="ig-grid">
        {sections.map((s) => <Section key={s.id} s={s} />)}
      </div>
      <Antivirus />
    </div>
  );
}
