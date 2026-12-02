/* Routing rules of a hostname: match/action descriptions, the rule editor and the
   "where does it go?" simulator. Used by WafBackends (the Backends panel) — moved here
   from WafRouting.js in v8.9 so both files can share them without an import cycle. */
import React, { useState } from "react";
import { LuFlaskConical } from "react-icons/lu";

import api from "../api/api";
import "./WafOps.css";

const err = (e) => e?.response?.data?.detail || e?.message || String(e);
export const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
export const ACTION_LABEL = { forward: "Forward to pool", redirect: "Redirect", respond: "Fixed response", maintenance: "Maintenance page" };

export function describeMatch(m = {}) {
  const parts = [];
  if (m.path_prefix) parts.push(`path starts with ${m.path_prefix}`);
  if (m.path_regex) parts.push(`path ~ ${m.path_regex}`);
  if (m.methods?.length) parts.push(m.methods.join("/"));
  if (m.header) parts.push(m.header.mode === "present" ? `header ${m.header.name} present`
    : `header ${m.header.name} ${m.header.mode === "regex" ? "~" : "="} ${m.header.value}`);
  if (m.query) parts.push(m.query.value ? `?${m.query.name}=${m.query.value}` : `?${m.query.name} present`);
  if (m.client_cidrs?.length) parts.push(`from ${m.client_cidrs.join(", ")}`);
  return parts.length ? parts.join(" · ") : "every request";
}

export function describeAction(r, pools) {
  const name = (id) => pools.find((p) => p.id === id)?.name || `pool ${id}`;
  const o = r.options || {};
  if (r.action === "forward") {
    const bits = [];
    if (o.strip_prefix) bits.push("strip prefix");
    if (o.rewrite_prefix) bits.push(`rewrite to ${o.rewrite_prefix}`);
    if (o.add_headers && Object.keys(o.add_headers).length) bits.push(`+${Object.keys(o.add_headers).join(", ")}`);
    if (o.canary_pool_id) bits.push(`${o.canary_percent}% canary → ${name(o.canary_pool_id)}`);
    return `forward to ${name(r.pool_id)}${bits.length ? ` (${bits.join("; ")})` : ""}`;
  }
  if (r.action === "redirect") return `${o.code} redirect to ${o.url}${o.keep_path ? " + path" : ""}`;
  if (r.action === "maintenance") return `${o.status || 503} maintenance page`;
  return `respond ${o.status}${o.body ? ` “${o.body.slice(0, 40)}${o.body.length > 40 ? "…" : ""}”` : ""}`;
}

/* ── routes ─────────────────────────────────────────────────────────── */
export function RouteForm({ route, pools, siteId, onDone }) {
  const m = route?.match || {};
  const o = route?.options || {};
  const [f, setF] = useState({
    name: route?.name || "", action: route?.action || "forward", pool_id: route?.pool_id || pools[0]?.id || "",
    pathType: m.path_regex ? "regex" : m.path_prefix ? "prefix" : "none", path: m.path_regex || m.path_prefix || "",
    methods: m.methods || [], hname: m.header?.name || "", hmode: m.header?.mode || "equals", hval: m.header?.value || "",
    qname: m.query?.name || "", qval: m.query?.value || "", cidrs: (m.client_cidrs || []).join(", "),
    pathMode: o.rewrite_prefix ? "rewrite" : o.strip_prefix ? "strip" : "keep", rewrite: o.rewrite_prefix || "",
    headers: Object.entries(o.add_headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n"),
    canary: o.canary_pool_id || "", canaryPct: o.canary_percent || 10,
    url: o.url || "", code: o.code || 301, keep: !!o.keep_path,
    status: o.status || (route?.action === "maintenance" ? 503 : 200), ctype: o.content_type || "text/html", body: o.body || "",
  });
  const [error, setError] = useState(null);
  const set = (p) => setF({ ...f, ...p });

  const submit = async (ev) => {
    ev.preventDefault(); setError(null);
    const match = {};
    if (f.pathType === "prefix" && f.path) match.path_prefix = f.path.trim();
    if (f.pathType === "regex" && f.path) match.path_regex = f.path.trim();
    if (f.methods.length) match.methods = f.methods;
    if (f.hname.trim()) match.header = { name: f.hname.trim(), mode: f.hmode, value: f.hval };
    if (f.qname.trim()) match.query = { name: f.qname.trim(), value: f.qval };
    const cidrs = f.cidrs.split(/[\s,]+/).filter(Boolean);
    if (cidrs.length) match.client_cidrs = cidrs;
    let options = {};
    if (f.action === "forward") {
      if (f.pathMode === "strip") options.strip_prefix = true;
      if (f.pathMode === "rewrite") options.rewrite_prefix = f.rewrite.trim();
      const hdrs = {};
      f.headers.split("\n").map((l) => l.trim()).filter(Boolean).forEach((l) => {
        const i = l.indexOf(":"); if (i > 0) hdrs[l.slice(0, i).trim()] = l.slice(i + 1).trim();
      });
      if (Object.keys(hdrs).length) options.add_headers = hdrs;
      if (f.canary) { options.canary_pool_id = Number(f.canary); options.canary_percent = Number(f.canaryPct); }
    } else if (f.action === "redirect") options = { url: f.url.trim(), code: Number(f.code), keep_path: f.keep };
    else options = { status: Number(f.status), content_type: f.ctype, body: f.body };
    const body = { name: f.name.trim(), action: f.action, match, options, pool_id: f.action === "forward" ? Number(f.pool_id) : null };
    try {
      if (route) await api.patch(`/waf/routes/${route.id}`, body, { skipGlobalLoader: true });
      else await api.post(`/waf/sites/${siteId}/routes`, body, { skipGlobalLoader: true });
      onDone(true);
    } catch (e) { setError(err(e)); }
  };

  return (
    <form className="cs-card wo-form" onSubmit={submit} aria-label={route ? `Edit route ${route.name}` : "New route"}>
      <h3>{route ? `Edit “${route.name}”` : "New routing rule"}</h3>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      <div className="cs-field"><label htmlFor="rn">Name</label>
        <input id="rn" required value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="Core banking API" /></div>
      <b className="wo-hint">When the request matches ALL of these (leave empty to ignore)</b>
      <div className="wo-grid2">
        <div className="cs-field"><label htmlFor="pt">Path</label>
          <select id="pt" value={f.pathType} onChange={(e) => set({ pathType: e.target.value })}>
            <option value="none">any path</option><option value="prefix">starts with</option><option value="regex">matches regex</option></select></div>
        {f.pathType !== "none" && <div className="cs-field"><label htmlFor="pv">{f.pathType === "prefix" ? "Prefix" : "Regex"}</label>
          <input id="pv" value={f.path} onChange={(e) => set({ path: e.target.value })} placeholder={f.pathType === "prefix" ? "/api/" : "^/v[0-9]+/"} /></div>}
      </div>
      <div className="cs-field"><label>Methods</label>
        <div className="wo-actions">{METHODS.map((x) => (
          <label key={x} className="wo-mini"><input type="checkbox" checked={f.methods.includes(x)}
            onChange={(e) => set({ methods: e.target.checked ? [...f.methods, x] : f.methods.filter((y) => y !== x) })} />{x}</label>))}</div></div>
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor="hn">Header</label><input id="hn" value={f.hname} onChange={(e) => set({ hname: e.target.value })} placeholder="X-Canary" /></div>
        <div className="cs-field"><label htmlFor="hm">is</label>
          <select id="hm" value={f.hmode} onChange={(e) => set({ hmode: e.target.value })}>
            <option value="equals">equal to</option><option value="regex">matching regex</option><option value="present">present</option></select></div>
        {f.hmode !== "present" && <div className="cs-field"><label htmlFor="hv">Value</label><input id="hv" value={f.hval} onChange={(e) => set({ hval: e.target.value })} /></div>}
      </div>
      <div className="wo-grid2">
        <div className="cs-field"><label htmlFor="qn">Query parameter</label><input id="qn" value={f.qname} onChange={(e) => set({ qname: e.target.value })} placeholder="version" /></div>
        <div className="cs-field"><label htmlFor="qv">equals (empty = present)</label><input id="qv" value={f.qval} onChange={(e) => set({ qval: e.target.value })} /></div>
      </div>
      <div className="cs-field"><label htmlFor="cc">Client IPs / CIDRs</label>
        <input id="cc" value={f.cidrs} onChange={(e) => set({ cidrs: e.target.value })} placeholder="10.0.0.0/8, 192.168.10.5" /></div>

      <b className="wo-hint">Then</b>
      <div className="cs-field"><label htmlFor="ac">Action</label>
        <select id="ac" value={f.action} onChange={(e) => set({ action: e.target.value, status: e.target.value === "maintenance" ? 503 : f.status })}>
          {Object.entries(ACTION_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></div>
      {f.action === "forward" && (
        <>
          <div className="wo-grid2">
            <div className="cs-field"><label htmlFor="pl">Pool</label>
              <select id="pl" value={f.pool_id} onChange={(e) => set({ pool_id: e.target.value })}>
                {pools.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.scheme}, {p.servers.length} server{p.servers.length === 1 ? "" : "s"})</option>)}</select></div>
            <div className="cs-field"><label htmlFor="pm">Path sent to backend</label>
              <select id="pm" value={f.pathMode} onChange={(e) => set({ pathMode: e.target.value })} disabled={f.pathType !== "prefix"}>
                <option value="keep">unchanged</option><option value="strip">strip the prefix</option><option value="rewrite">replace prefix with…</option></select></div>
          </div>
          {f.pathMode === "rewrite" && f.pathType === "prefix" && <div className="cs-field"><label htmlFor="rw">New prefix</label>
            <input id="rw" value={f.rewrite} onChange={(e) => set({ rewrite: e.target.value })} placeholder="/v1/" /></div>}
          <div className="cs-field"><label htmlFor="ah">Extra request headers (one per line, Name: value)</label>
            <textarea id="ah" value={f.headers} onChange={(e) => set({ headers: e.target.value })} placeholder="X-Tenant: retail" /></div>
          <div className="wo-grid2">
            <div className="cs-field"><label htmlFor="cn">Canary pool (optional)</label>
              <select id="cn" value={f.canary} onChange={(e) => set({ canary: e.target.value })}>
                <option value="">— none —</option>{pools.filter((p) => String(p.id) !== String(f.pool_id)).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></div>
            {f.canary && <div className="cs-field"><label htmlFor="cp">Traffic to canary (%)</label>
              <input id="cp" type="number" min="1" max="99" value={f.canaryPct} onChange={(e) => set({ canaryPct: e.target.value })} /></div>}
          </div>
        </>
      )}
      {f.action === "redirect" && (
        <div className="wo-grid3">
          <div className="cs-field"><label htmlFor="ru">Target URL</label><input id="ru" required value={f.url} onChange={(e) => set({ url: e.target.value })} placeholder="https://www.bank.in" /></div>
          <div className="cs-field"><label htmlFor="rc">Code</label>
            <select id="rc" value={f.code} onChange={(e) => set({ code: e.target.value })}>
              <option value="301">301 permanent</option><option value="302">302 temporary</option><option value="307">307 temporary (keep method)</option><option value="308">308 permanent (keep method)</option></select></div>
          <label className="wo-check"><input type="checkbox" checked={f.keep} onChange={(e) => set({ keep: e.target.checked })} />append original path</label>
        </div>
      )}
      {(f.action === "respond" || f.action === "maintenance") && (
        <>
          <div className="wo-grid2">
            <div className="cs-field"><label htmlFor="rs">Status</label><input id="rs" type="number" min="200" max="599" value={f.status} onChange={(e) => set({ status: e.target.value })} /></div>
            <div className="cs-field"><label htmlFor="ct2">Content type</label>
              <select id="ct2" value={f.ctype} onChange={(e) => set({ ctype: e.target.value })}>
                <option value="text/html">text/html</option><option value="text/plain">text/plain</option><option value="application/json">application/json</option></select></div>
          </div>
          <div className="cs-field"><label htmlFor="rb">Body</label>
            <textarea id="rb" value={f.body} onChange={(e) => set({ body: e.target.value })}
              placeholder={f.action === "maintenance" ? "We are performing scheduled maintenance. Please try again shortly." : ""} /></div>
        </>
      )}
      <div className="wo-actions">
        <button type="submit" className="cs-btn cs-btn-primary">{route ? "Save route" : "Add route"}</button>
        <button type="button" className="cs-btn" onClick={() => onDone(false)}>Cancel</button>
      </div>
    </form>
  );
}

export function Simulator({ siteId }) {
  const [f, setF] = useState({ method: "GET", url: "/", headers: "", client_ip: "" });
  const [res, setRes] = useState(null);
  const [error, setError] = useState(null);
  const run = async (ev) => {
    ev.preventDefault(); setError(null);
    const headers = {};
    f.headers.split("\n").forEach((l) => { const i = l.indexOf(":"); if (i > 0) headers[l.slice(0, i).trim()] = l.slice(i + 1).trim(); });
    try {
      const r = await api.post(`/waf/sites/${siteId}/routing/test`, { method: f.method, url: f.url, headers, client_ip: f.client_ip || null },
        { skipGlobalLoader: true });
      setRes(r.data?.data);
    } catch (e) { setError(err(e)); }
  };
  return (
    <form className="cs-card wo-form" onSubmit={run}>
      <h3><LuFlaskConical aria-hidden="true" /> Test a request</h3>
      <div className="wo-grid3">
        <div className="cs-field"><label htmlFor="sm">Method</label>
          <select id="sm" value={f.method} onChange={(e) => setF({ ...f, method: e.target.value })}>{METHODS.map((x) => <option key={x}>{x}</option>)}</select></div>
        <div className="cs-field" style={{ gridColumn: "span 2" }}><label htmlFor="su">Path or URL</label>
          <input id="su" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="/api/v1/accounts?x=1" /></div>
      </div>
      <div className="wo-grid2">
        <div className="cs-field"><label htmlFor="sh">Headers (Name: value)</label>
          <textarea id="sh" value={f.headers} onChange={(e) => setF({ ...f, headers: e.target.value })} placeholder="X-Beta: 1" /></div>
        <div className="cs-field"><label htmlFor="si">Client IP</label>
          <input id="si" value={f.client_ip} onChange={(e) => setF({ ...f, client_ip: e.target.value })} placeholder="203.0.113.9" /></div>
      </div>
      <button type="submit" className="cs-btn cs-btn-primary">Where does it go?</button>
      {error && <div className="cs-msg cs-msg-err">{error}</div>}
      {res && (
        <div className="wo-sim-res" aria-live="polite">
          <dl className="wo-kv">
            <dt>Matched</dt><dd><b>{res.route}</b>{res.matched ? "" : " (no rule matched)"}</dd>
            <dt>Action</dt><dd>{ACTION_LABEL[res.action] || res.action}{res.status ? ` · ${res.status}` : ""}</dd>
            {res.pool && <><dt>Pool</dt><dd>{res.pool}</dd></>}
            {res.servers && <><dt>Backends</dt><dd className="wo-mono">{res.servers.join(", ") || "none"}</dd></>}
            {res.upstream_uri && <><dt>Backend path</dt><dd className="wo-mono">{res.upstream_uri}</dd></>}
            {res.location && <><dt>Location</dt><dd className="wo-mono">{res.location}</dd></>}
            {res.canary && <><dt>Canary</dt><dd>{res.canary.percent}% → {res.canary.pool}</dd></>}
            {res.add_headers && Object.keys(res.add_headers).length > 0 && <><dt>Adds headers</dt>
              <dd className="wo-mono">{Object.entries(res.add_headers).map(([k, v]) => `${k}: ${v}`).join(", ")}</dd></>}
          </dl>
        </div>
      )}
    </form>
  );
}
