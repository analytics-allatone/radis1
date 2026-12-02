/* Vulnerabilities → Overview (v9.3): open findings by severity, KEV, trend, by site / group, most vulnerable hosts, top CVEs. */
import React from "react";

import { Counts, Kev, SEV_LABEL, Sev, n, pct } from "./vuln";

const FILL = ["critical", "high", "medium", "low"];

function Trend({ points }) {
  if (!points?.length) return <p className="cs-sub">No history yet — the trend starts with the first matched inventory.</p>;
  const W = 600; const H = 150; const pad = 4;
  const tot = (p) => FILL.reduce((a, s) => a + (p[s] || 0), 0);
  const max = Math.max(1, ...points.map(tot));
  const bw = (W - pad * 2) / points.length;
  const last = points[points.length - 1];
  return (
    <div className="vu-trend" role="img"
      aria-label={`Open findings per day: ${tot(points[0])} on ${points[0].day}, ${tot(last)} on ${last.day}`}>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
        {[0.25, 0.5, 0.75].map((f) => <line key={f} className="vu-gridline" x1="0" x2={W} y1={H * f} y2={H * f} />)}
        {points.map((p, i) => {
          let y = H - pad;
          return FILL.map((s) => {
            const h = ((p[s] || 0) * (H - pad * 2)) / max;
            y -= h;
            return h > 0 ? <rect key={`${p.day}-${s}`} className={`vu-fill-${s}`} x={pad + i * bw + 1} y={y} width={Math.max(1, bw - 2)} height={h}>
              <title>{`${p.day}: ${SEV_LABEL[s]} ${p[s]}`}</title></rect> : null;
          });
        })}
      </svg>
      <div className="vu-legend">
        {FILL.map((s) => <span key={s}><i className={`vu-fill-${s}`} />{SEV_LABEL[s]}</span>)}
        <span>{points[0].day} → {last.day} · peak {n(max)} open</span>
      </div>
    </div>
  );
}

function Breakdown({ rows, onPick, empty }) {
  const shown = (rows || []).filter((r) => r.hosts > 0);
  if (!shown.length) return <p className="cs-sub">{empty}</p>;
  const max = Math.max(1, ...shown.map((r) => FILL.reduce((a, s) => a + r[s], 0)));
  return (
    <div className="vu-bars">
      {shown.map((r) => {
        const total = FILL.reduce((a, s) => a + r[s], 0);
        return (
          <div className="vu-bar" key={r.id}>
            <button type="button" className="vu-link vu-wrap" onClick={() => onPick(r.id)} title={`Filter by ${r.label}`}>{r.label}</button>
            <span className="vu-bar-track" role="img" aria-label={`${r.label}: ${FILL.map((s) => `${r[s]} ${s}`).join(", ")}`}>
              {FILL.map((s) => r[s] > 0 && <i key={s} className={`vu-fill-${s}`} style={{ width: `${(r[s] * 100) / max}%` }} />)}
            </span>
            <span className="vu-num">{n(total)}{r.kev ? <Kev /> : null}</span>
          </div>
        );
      })}
      <p className="cs-sub">Open findings; {shown.reduce((a, r) => a + r.affected, 0)} of {shown.reduce((a, r) => a + r.hosts, 0)} hosts affected.</p>
    </div>
  );
}

export default function VulnOverview({ data, setF, openHost, openCve }) {
  if (!data) return <div className="cs-empty">Loading…</div>;
  const t = data.totals;
  const h = data.hosts;
  if (!h.in_scope) {
    return <div className="cs-empty">No enrolled agent matches these filters. Agents send their software inventory once a day (agent 9.3 or later);
      install agents from Agents → Add agent.</div>;
  }
  return (
    <>
      <div className="vu-kpis">
        {["critical", "high", "medium", "low"].map((s) => (
          <button type="button" key={s} className={`vu-kpi ${s}`} onClick={() => setF({ severity: s, view: "cves" })} title={`Show ${s} CVEs`}>
            <span className="vu-kpi-t">{SEV_LABEL[s]}</span><span className="vu-kpi-v">{n(t[s])}</span><span className="vu-kpi-d">open findings</span>
          </button>))}
        <button type="button" className="vu-kpi kev" onClick={() => setF({ kev: true, view: "cves" })} title="Show CVEs in the CISA KEV catalog">
          <span className="vu-kpi-t">Known exploited</span><span className="vu-kpi-v">{n(t.kev_cves)}</span>
          <span className="vu-kpi-d">CVEs in CISA KEV · {n(t.kev_findings)} findings</span>
        </button>
        <button type="button" className="vu-kpi" onClick={() => setF({ view: "hosts" })}>
          <span className="vu-kpi-t">Hosts affected</span><span className="vu-kpi-v">{n(h.affected)}</span>
          <span className="vu-kpi-d">of {n(h.in_scope)} in scope · {n(t.open_cves)} distinct CVEs{t.unknown ? ` · ${n(t.unknown)} unrated` : ""}{t.accepted ? ` · ${n(t.accepted)} accepted` : ""}</span>
        </button>
      </div>

      {h.without_inventory_count > 0 && (
        <div className="cs-card vu-card">
          <h2>{h.without_inventory_count} host(s) not assessed yet</h2>
          <ul className="vu-sources">
            {Object.entries(h.without_inventory.reduce((acc, x) => { (acc[x.reason] = acc[x.reason] || []).push(x.host); return acc; }, {})).map(([why, hosts]) => (
              <li key={why}><b>{hosts.length}</b><span className="cs-sub">{why}: {hosts.slice(0, 12).join(", ")}{hosts.length > 12 ? " …" : ""}</span></li>))}
          </ul>
          {h.without_inventory_count > h.without_inventory.length && <p className="cs-sub">First {h.without_inventory.length} listed.</p>}
        </div>)}

      <div className="vu-grid2">
        <section className="cs-card vu-card" aria-label="Trend">
          <h2>Open findings, last 30 days</h2>
          <Trend points={data.trend} />
        </section>
        <section className="cs-card vu-card" aria-label="By site">
          <h2>By site</h2>
          <Breakdown rows={data.by_site} onPick={(id) => setF({ site: id })}
            empty="No host has a site yet — set it on a host (Hosts → host → Site)." />
        </section>
        <section className="cs-card vu-card" aria-label="By group">
          <h2>By group</h2>
          <Breakdown rows={data.by_group} onPick={(id) => setF({ group: id })} empty="No agent groups — create them under Groups." />
        </section>
        <section className="cs-card vu-card" aria-label="Most vulnerable hosts">
          <h2>Most vulnerable hosts</h2>
          {data.top_hosts.length === 0 ? <p className="cs-sub">No open finding on the hosts in scope.</p> : (
            <div className="cs-table-wrap">
              <table className="cs-table vu-table">
                <thead><tr><th>Host</th><th>Critical · High · Medium · Low</th><th className="vu-num">KEV</th></tr></thead>
                <tbody>{data.top_hosts.map((x) => (
                  <tr key={x.agent_name}>
                    <td><button type="button" className="vu-link" onClick={() => openHost(x.agent_name)}>{x.host}</button>
                      <div className="cs-sub">{[x.site, x.group, x.os_name].filter(Boolean).join(" · ")}</div></td>
                    <td><Counts c={x} /></td><td className="vu-num">{x.kev || "—"}</td>
                  </tr>))}</tbody>
              </table>
            </div>)}
        </section>
      </div>

      <section className="cs-card vu-card" aria-label="Top CVEs">
        <h2>Top CVEs <button type="button" className="cs-btn" onClick={() => setF({ view: "cves" })}>All CVEs</button></h2>
        {data.top_cves.length === 0 ? <p className="cs-sub">No open CVE in scope.</p> : (
          <div className="cs-table-wrap">
            <table className="cs-table vu-table">
              <thead><tr><th>CVE</th><th>Severity</th><th className="vu-num">CVSS</th><th className="vu-num vu-hide-sm">EPSS</th><th className="vu-num">Hosts</th><th className="vu-hide-sm">Products</th></tr></thead>
              <tbody>{data.top_cves.map((c) => (
                <tr key={c.cve}>
                  <td className="vu-nowrap"><button type="button" className="vu-link vu-mono" onClick={() => openCve(c.cve)}>{c.cve}</button>{c.kev && <Kev due={c.kev_due} />}</td>
                  <td><Sev s={c.severity} /></td><td className="vu-num">{c.cvss ?? "—"}</td><td className="vu-num vu-hide-sm">{pct(c.epss)}</td>
                  <td className="vu-num">{c.hosts}</td><td className="vu-hide-sm"><span className="vu-products">{c.products.slice(0, 3).map((p) => <span key={p}>{p}</span>)}</span></td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </section>
      <p className="cs-sub">Severity: CVSS base score (NVD, or the advisory's vector), else the vendor's rating.</p>
    </>
  );
}
