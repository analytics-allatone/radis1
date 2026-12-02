/* Vulnerabilities → Hosts, CVEs and Missing patches tabs (v9.3). Everything from /api/v1/vuln/*. */
import React, { useState } from "react";

import { Conf, Counts, Kev, SOURCE_LABEL, Sev, ago, day, n, pct } from "./vuln";

export function HostsTab({ data, openHost }) {
  if (!data) return <div className="cs-empty">Loading…</div>;
  const rows = data.hosts || [];
  if (!rows.length) return <div className="cs-empty">No host matches these filters.</div>;
  return (
    <section className="cs-card" aria-label="Hosts">
      <div className="cs-table-wrap">
        <table className="cs-table vu-table">
          <thead><tr><th>Host</th><th className="vu-hide-sm">Site / group</th><th className="vu-hide-sm">OS</th>
            <th>Critical · High · Medium · Low</th><th className="vu-num">KEV</th><th className="vu-num vu-hide-sm">Accepted</th><th>Last inventory</th></tr></thead>
          <tbody>{rows.map((h) => (
            <tr key={h.agent_name}>
              <td><button type="button" className="vu-link" onClick={() => openHost(h.agent_name)}>{h.host}</button>
                {h.host !== h.agent_name && <div className="cs-sub vu-mono">{h.agent_name}</div>}</td>
              <td className="vu-hide-sm">{h.site || <span className="vu-muted">no site</span>}<div className="cs-sub">{h.group || "no group"}</div></td>
              <td className="vu-hide-sm vu-wrap">{h.os_name || "—"}{h.item_count != null && <div className="cs-sub">{n(h.item_count)} {h.os_family === "windows" ? "programs" : "packages"}</div>}</td>
              <td>{h.inventory ? <Counts c={h} /> : <span className="cs-sub">{h.no_inventory_reason}</span>}</td>
              <td className="vu-num">{h.kev || "—"}</td>
              <td className="vu-num vu-hide-sm">{h.accepted || "—"}</td>
              <td title={h.last_scan || ""}>{h.inventory ? ago(h.last_scan) : "—"}
                {h.match_complete === false && <div className="cs-sub">last match incomplete (a source was unreachable)</div>}</td>
            </tr>))}</tbody>
        </table>
      </div>
      <p className="cs-sub">{rows.length} host(s), most exposed first (critical × 10 + high × 5 + medium × 2 + low, KEV × 20).</p>
    </section>
  );
}

export function CvesTab({ data, f, setF, openCve, pageSize }) {
  const [q, setQ] = useState(f.q || "");
  if (!data) return <div className="cs-empty">Loading…</div>;
  const items = data.items || [];
  const page = Number(f.page) || 1;
  const pages = Math.max(1, Math.ceil((data.total || 0) / pageSize));
  return (
    <section className="cs-card" aria-label="CVEs">
      <form className="vu-row" onSubmit={(e) => { e.preventDefault(); setF({ q: q.trim(), page: 1 }); }}>
        <div className="cs-field"><label htmlFor="vu-q">Search CVE or product</label>
          <input id="vu-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2024- or openssl" /></div>
        <div className="cs-field"><label htmlFor="vu-sort">Sort</label>
          <select id="vu-sort" value={f.sort} onChange={(e) => setF({ sort: e.target.value, page: 1 })}>
            <option value="risk">Risk (KEV, severity, CVSS)</option><option value="hosts">Most hosts</option>
            <option value="epss">EPSS</option><option value="cvss">CVSS</option><option value="newest">Newest first seen</option>
          </select></div>
        <button type="submit" className="cs-btn">Search</button>
      </form>
      {items.length === 0 ? <div className="cs-empty">No CVE matches these filters.</div> : (
        <div className="cs-table-wrap">
          <table className="cs-table vu-table">
            <thead><tr><th>CVE</th><th>Severity</th><th className="vu-num">CVSS</th><th className="vu-num">EPSS</th><th className="vu-num">Hosts</th>
              <th>Products</th><th className="vu-hide-sm">Fixed in</th><th className="vu-hide-sm">Source</th><th className="vu-hide-sm">First seen</th></tr></thead>
            <tbody>{items.map((c) => (
              <tr key={c.cve}>
                <td><span className="vu-nowrap"><button type="button" className="vu-link vu-mono" onClick={() => openCve(c.cve)}>{c.cve}</button>{c.kev && <Kev due={c.kev_due} />}</span>
                  {c.summary && <div className="cs-sub vu-hide-sm">{c.summary.slice(0, 110)}{c.summary.length > 110 ? "…" : ""}</div>}</td>
                <td><Sev s={c.severity} /></td>
                <td className="vu-num">{c.cvss ?? "—"}</td>
                <td className="vu-num" title={c.epss_percentile != null ? `percentile ${pct(c.epss_percentile)}` : ""}>{pct(c.epss)}</td>
                <td className="vu-num">{c.hosts}</td>
                <td><span className="vu-products">{c.products.slice(0, 3).map((p) => <span key={p}>{p}</span>)}{c.products.length > 3 && <span>+{c.products.length - 3}</span>}</span></td>
                <td className="vu-hide-sm vu-mono">{(c.fix_refs.length ? c.fix_refs : c.fixed_versions).slice(0, 2).join(", ") || <span className="vu-muted">no fix published</span>}</td>
                <td className="vu-hide-sm">{c.sources.map((s) => SOURCE_LABEL[s] || s).join(", ")} <Conf c={c.confidence} /></td>
                <td className="vu-hide-sm">{day(c.first_seen)}</td>
              </tr>))}</tbody>
          </table>
        </div>)}
      <div className="cs-pager">
        <span>{n(data.total)} CVE(s) · page {page} of {pages}</span>
        <button type="button" className="cs-btn" disabled={page <= 1} onClick={() => setF({ page: page - 1 })}>Previous</button>
        <button type="button" className="cs-btn" disabled={page >= pages} onClick={() => setF({ page: page + 1 })}>Next</button>
      </div>
    </section>
  );
}

export function PatchesTab({ data, openHost, openCve }) {
  const [open, setOpen] = useState(null);
  if (!data) return <div className="cs-empty">Loading…</div>;
  const items = data.items || [];
  return (
    <section className="cs-card" aria-label="Missing patches">
      <p className="cs-sub">Pending updates from the patch inventory ({n(data.hosts_with_patch_inventory)} of {n(data.hosts_in_scope)} hosts reported one —
        Compliance → Patches → Scan now refreshes it). Windows KBs list the CVEs they fix from {n(data.msrc_months_cached)} cached month(s) of MSRC
        security updates; Linux packages list the CVEs of their vendor advisory.</p>
      {items.length === 0 ? <div className="cs-empty">No missing security patch in scope{data.hosts_with_patch_inventory ? "" : " — no host has sent a patch inventory yet"}.</div> : (
        <div className="cs-table-wrap">
          <table className="cs-table vu-table">
            <thead><tr><th>KB / package</th><th>Severity</th><th>CVEs fixed</th><th className="vu-num">Hosts</th><th className="vu-hide-sm">Pending since</th></tr></thead>
            <tbody>{items.map((p) => {
              const k = `${p.os_family}:${p.id}`;
              const isOpen = open === k;
              return (
                <React.Fragment key={k}>
                  <tr className={isOpen ? "vu-sel" : ""}>
                    <td><button type="button" className="vu-link vu-mono" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : k)}>{p.id}</button>
                      <div className="cs-sub vu-wrap">{p.title}{p.advisory ? ` · ${p.advisory}` : ""}</div></td>
                    <td><Sev s={p.severity} />{p.vendor_severity && <div className="cs-sub">{p.vendor_severity}</div>}</td>
                    <td className="vu-nowrap">{p.cves.length ? `${p.cves.length}` : <span className="vu-muted">not known</span>}{p.kev_cves.length > 0 && <> · {p.kev_cves.length}<Kev /></>}</td>
                    <td className="vu-num">{p.hosts}</td>
                    <td className="vu-hide-sm">{day(p.oldest)}{p.reboot_required && <div className="cs-sub">reboot required</div>}</td>
                  </tr>
                  {isOpen && (
                    <tr className="vu-sel"><td colSpan={5}>
                      <div className="vu-grid2">
                        <div><b>CVEs</b><div className="vu-products">{p.cves.length ? p.cves.map((c) => (
                          <span key={c}><button type="button" className="vu-link vu-mono" onClick={() => openCve(c)}>{c}</button>{p.kev_cves.includes(c) && <Kev />}</span>))
                          : <span>none known</span>}</div></div>
                        <div><b>Hosts</b><div className="vu-products">{p.agents.map((a) => (
                          <span key={a.agent_name}><button type="button" className="vu-link" onClick={() => openHost(a.agent_name)}>{a.host}</button></span>))}</div></div>
                      </div>
                    </td></tr>)}
                </React.Fragment>);
            })}</tbody>
          </table>
        </div>)}
    </section>
  );
}
