/* Shared bits of the Identity page (v9.1.1). */
import React from "react";

export const Q = { skipGlobalLoader: true };
export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const hhmm = (iso) => {
  if (!iso) return "—";
  const d = new Date(iso);
  const sameDay = new Date().toDateString() === d.toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleDateString([], { day: "numeric", month: "short" }) + " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
};
export const n = (v) => (v == null ? "—" : Number(v).toLocaleString());
export const HOURS = [[1, "1 h"], [6, "6 h"], [24, "24 h"], [72, "3 d"], [168, "7 d"], [720, "30 d"]];

export const SEV_PILL = { critical: "wo-bad", high: "wo-bad", medium: "wo-warn", low: "wo-info", info: "" };
export const RULE_PILL = (sev) => (sev >= 5 ? "wo-bad" : sev >= 4 ? "wo-warn" : "wo-info");

export function Pill({ cls = "", children }) {
  return <span className={`wo-pill ${cls}`}>{children}</span>;
}

export function Kpi({ title, value, children, tone }) {
  return (
    <div className={`id-kpi ${tone || ""}`}>
      <div className="id-kpi-t">{title}</div>
      <div className="id-kpi-v">{value}</div>
      <div className="id-kpi-d">{children}</div>
    </div>
  );
}

export function HoursPicker({ hours, setHours }) {
  return (
    <div className="wo-seg" role="radiogroup" aria-label="Time window">
      {HOURS.map(([h, l]) => (
        <button key={h} type="button" role="radio" aria-checked={Number(hours) === h} className={`cs-btn id-seg ${Number(hours) === h ? "active" : ""}`} onClick={() => setHours(h)}>{l}</button>
      ))}
    </div>
  );
}

/** Two series (success / failure) as an SVG line chart, like the preview. */
export function LogonChart({ series, labels = ["successful", "failures"], title }) {
  const pts = series || [];
  if (!pts.length) return <p className="cs-sub">No data in the window.</p>;
  const W = 640; const H = 140; const pad = 6;
  const max = Math.max(1, ...pts.map((p) => Math.max(p.success || 0, p.failure || 0)));
  const x = (i) => pad + (i * (W - 2 * pad)) / Math.max(1, pts.length - 1);
  const y = (v) => H - pad - ((v || 0) * (H - 2 * pad)) / max;
  const line = (k) => pts.map((p, i) => `${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  const total = (k) => pts.reduce((a, p) => a + (p[k] || 0), 0);
  return (
    <div className="id-chart" role="img" aria-label={`${title || "Logons"}: ${total("success")} successful, ${total("failure")} failed`}>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
        <g className="id-grid"><line x1="0" y1={H / 4} x2={W} y2={H / 4} /><line x1="0" y1={H / 2} x2={W} y2={H / 2} /><line x1="0" y1={(3 * H) / 4} x2={W} y2={(3 * H) / 4} /></g>
        <polyline className="id-line-ok" fill="none" points={line("success")} />
        <polyline className="id-line-bad" fill="none" points={line("failure")} />
      </svg>
      <div className="id-legend">
        <span><i className="ok" /> {labels[0]} ({n(total("success"))})</span>
        <span><i className="bad" /> {labels[1]} ({n(total("failure"))})</span>
        <span className="cs-sub">{hhmm(pts[0].t)} → {hhmm(pts[pts.length - 1].t)} · peak {n(max)}</span>
      </div>
    </div>
  );
}

export function AlertsTable({ alerts, empty, actions }) {
  if (!alerts || !alerts.length) return <p className="cs-sub">{empty || "No alert in the window."}</p>;
  return (
    <div className="cs-table-wrap">
      <table className="cs-table id-alerts">
        <thead><tr><th>When</th><th>Rule</th><th>Detail</th>{actions ? <th aria-label="actions" /> : null}</tr></thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td className="wo-mono id-when">{hhmm(a.last_seen)}</td>
              <td><Pill cls={RULE_PILL(a.severity)}>{a.rule_id}</Pill>{a.event_count > 1 ? <div className="cs-sub">×{a.event_count}</div> : null}</td>
              <td className="wo-wrap">{a.detail}<div className="cs-sub">{a.agent_name}{a.entity ? ` · ${a.entity}` : ""}</div></td>
              {actions ? <td>{actions(a)}</td> : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Confirm({ text, action, onYes, onNo, danger = true, children }) {
  return (
    <div className="wv-confirm id-confirm" role="alertdialog" aria-label="Confirm">
      <span>{text}</span>
      {children}
      <button type="button" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} onClick={onYes}>{action}</button>
      <button type="button" className="cs-btn" onClick={onNo}>Cancel</button>
    </div>
  );
}

export function Pager({ total, page, pageSize, setPage }) {
  const pages = Math.max(1, Math.ceil((total || 0) / (pageSize || 50)));
  if (pages <= 1) return null;
  return (
    <div className="cs-pager">
      <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
      <span>page {page} of {pages} · {n(total)} rows</span>
      <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
    </div>
  );
}
