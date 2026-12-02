import React, { useCallback, useEffect, useState } from "react";
import { LuTriangleAlert } from "react-icons/lu";

import api from "../api/api";
import "./WafOpsViews.css";

const REFRESH_MS = 60_000;

/**
 * Configuration problems the gateways hit, as banners — from /waf/config-warnings:
 *   scope="overview"  every affected site + every gateway problem (WAF overview)
 *   scope="gateways"  gateway problems + render errors (Gateways tab)
 *   siteId={n}        only that site (policy editor)
 */
export default function WafConfigWarnings({ scope = "overview", siteId = null }) {
  const [d, setD] = useState(null);
  const [open, setOpen] = useState(false);
  const load = useCallback(async () => {
    try {
      const r = await api.get("/waf/config-warnings", { skipGlobalLoader: true });
      setD(r.data?.data || null);
    } catch { /* banner only: the page shows its own errors */ }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, REFRESH_MS); return () => clearInterval(t); }, [load]);
  if (!d) return null;

  if (siteId != null) {
    const s = (d.sites || []).find((x) => x.site_id === siteId);
    if (!s) return null;
    return (
      <div className="cs-msg wv-warn wv-banner" role="status">
        <LuTriangleAlert aria-hidden="true" />
        <div><b>The gateways cannot fully apply this site's configuration</b>
          <ul className="wl-list">{s.warnings.map((w) => <li key={w}>{w}</li>)}</ul></div>
      </div>
    );
  }
  const sites = scope === "overview" ? d.sites || [] : [];
  const gws = d.gateways || [];
  const renders = d.render_errors || [];
  const general = d.general || [];
  const n = sites.length + gws.length + renders.length + general.length;
  if (!n) return null;
  const shown = open ? sites : sites.slice(0, 4);
  return (
    <div className="cs-msg wv-warn wv-banner" role="status" aria-label="Gateway configuration problems">
      <LuTriangleAlert aria-hidden="true" />
      <div className="wv-banner-body">
        <b>{n} configuration problem{n === 1 ? "" : "s"} on the gateways</b>
        {renders.map((r) => <div key={r.group_id ?? "all"} className="wv-line"><b>{r.group ? `group ${r.group}` : "configuration"}:</b> {r.error}</div>)}
        {gws.map((g) => g.problems.map((p) => (
          <div key={`${g.id}-${p.kind}`} className="wv-line"><b>{g.name}</b> ({p.kind}): {p.message.split("\n")[0].slice(0, 300)}</div>)))}
        {shown.map((s) => (
          <div key={s.site_id ?? s.hostname} className="wv-line"><b>{s.hostname}</b>: {s.warnings.map((w) => w.replace(`${s.hostname}: `, "")).join(" · ")}</div>))}
        {general.map((w) => <div key={w} className="wv-line">{w}</div>)}
        {sites.length > 4 && <button type="button" className="wt-link" onClick={() => setOpen(!open)}>{open ? "show fewer" : `show all ${sites.length} sites`}</button>}
      </div>
    </div>
  );
}
