import React, { useCallback, useEffect, useState } from "react";
import { LuArrowRightLeft, LuPlus, LuX, LuFlaskConical, LuArrowUp, LuArrowDown } from "react-icons/lu";

import api from "../api/api";

// eslint-disable-next-line no-template-curly-in-string -- ${n} is the capture placeholder the user types
const TARGET_HINT = "https://example.in/${1}/${2}";

/*
 * WAF → Redirect Rules (Cloudflare "Single Redirects" style).
 * A rule is saved as a draft or deployed; only deployed rules reach the gateways.
 * The editor has explicit Cancel / Save as Draft / Deploy buttons and a built-in
 * "Test a URL" that evaluates the rule being edited before it is saved.
 */

export const FIELDS = [
  ["host", "Hostname"], ["path", "URI path"], ["query", "Query string"], ["full_url", "Full URL"],
  ["method", "Request method"], ["scheme", "Scheme (http/https)"], ["user_agent", "User agent"],
  ["country", "Country (ISO code)"], ["ip", "Client IP / CIDR"],
];
export const OPS = [
  ["eq", "equals"], ["ne", "does not equal"], ["contains", "contains"], ["not_contains", "does not contain"],
  ["starts_with", "starts with"], ["ends_with", "ends with"], ["matches", "matches regex"],
  ["in", "is in list"], ["not_in", "is not in list"],
];
const IP_OPS = ["eq", "ne", "in", "not_in"];
const CODES = [[301, "301 — Permanent redirect"], [302, "302 — Temporary redirect"],
  [307, "307 — Temporary (keeps method)"], [308, "308 — Permanent (keeps method)"]];
const BLANK = { name: "", site_id: "", match_type: "wildcard", request_url: "", conditions: [{ field: "host", op: "eq", value: "" }],
  joiner: "and", target_url: "", status_code: 301, preserve_query: false, enabled: true };

/** Human summary of a rule's match, for the list. */
export function describeMatch(r) {
  if (r.match_type === "all") return "all incoming requests";
  if (r.match_type === "wildcard") return r.request_url || "";
  const ops = Object.fromEntries(OPS); const fields = Object.fromEntries(FIELDS);
  return (r.conditions || []).map((c) => `${fields[c.field] || c.field} ${ops[c.op] || c.op} ${Array.isArray(c.value) ? c.value.join(", ") : c.value}`)
    .join(` ${(r.joiner || "and").toUpperCase()} `);
}

function Tester({ draft, siteId }) {
  const [url, setUrl] = useState("");
  const [extra, setExtra] = useState({ ip: "", country: "", user_agent: "" });
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  const run = async (ev) => {
    ev?.preventDefault(); setErr(null); setRes(null);
    try {
      const body = { url, include_drafts: true, ...Object.fromEntries(Object.entries(extra).filter(([, v]) => v)) };
      if (draft) body.draft = { ...draft, site_id: undefined };
      const r = await api.post("/waf/redirects/test", body, { skipGlobalLoader: true });
      setRes(r.data);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };
  return (
    <form className="wr-test" onSubmit={run}>
      <div className="wr-test-row">
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://www.example.in/old/page?x=1" aria-label="URL to test" required />
        <button type="submit" className="cs-btn"><LuFlaskConical aria-hidden="true" /> Test</button>
      </div>
      <details><summary className="cs-sub">Client details (country, IP, user agent)</summary>
        <div className="wr-test-row">
          <input value={extra.country} onChange={(e) => setExtra({ ...extra, country: e.target.value })} placeholder="Country, e.g. IN" aria-label="Country" />
          <input value={extra.ip} onChange={(e) => setExtra({ ...extra, ip: e.target.value })} placeholder="Client IP" aria-label="Client IP" />
          <input value={extra.user_agent} onChange={(e) => setExtra({ ...extra, user_agent: e.target.value })} placeholder="User agent" aria-label="User agent" />
        </div></details>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {res && (
        <div className={`cs-msg ${res.data?.matched ? "cs-msg-ok" : ""}`} role="status">
          <b>{res.message}</b>{res.data?.matched && res.data.name ? <span className="cs-sub"> · rule “{res.data.name}”</span> : null}
          {res.data?.note && <div className="cs-sub">{res.data.note}</div>}
        </div>
      )}
    </form>
  );
}

function Editor({ initial, sites, onClose, onSaved }) {
  const [f, setF] = useState({ ...BLANK, ...initial, site_id: initial?.site_id ?? "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [templates, setTemplates] = useState([]);
  const isNew = !initial?.id;
  const dirty = JSON.stringify({ ...BLANK, ...initial, site_id: initial?.site_id ?? "" }) !== JSON.stringify(f);
  useEffect(() => { if (isNew) api.get("/waf/redirects/templates", { skipGlobalLoader: true }).then((r) => setTemplates(r.data?.data || [])).catch(() => {}); }, [isNew]);

  const setC = (i, patch) => setF({ ...f, conditions: f.conditions.map((c, j) => (j === i ? { ...c, ...patch } : c)) });
  const body = () => ({ ...f, site_id: f.site_id === "" ? null : Number(f.site_id),
    conditions: f.match_type === "expression" ? f.conditions.map((c) => ({ ...c, value: ["in", "not_in"].includes(c.op) && typeof c.value === "string" ? c.value.split(/[\s,]+/).filter(Boolean) : c.value })) : [],
    request_url: f.match_type === "wildcard" ? f.request_url : null });
  const save = async (deploy) => {
    setBusy(true); setErr(null);
    try {
      let r;
      if (isNew) r = await api.post("/waf/redirects", { ...body(), deploy }, { skipGlobalLoader: true });
      else {
        r = await api.patch(`/waf/redirects/${initial.id}`, body(), { skipGlobalLoader: true });
        if (deploy && r.data?.data?.status !== "deployed") r = await api.post(`/waf/redirects/${initial.id}/deploy`, null, { skipGlobalLoader: true });
        if (!deploy && r.data?.data?.status === "deployed") r = await api.post(`/waf/redirects/${initial.id}/undeploy`, null, { skipGlobalLoader: true });
      }
      onSaved(r.data?.message);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  return (
    <div className="cs-card wr-editor" role="dialog" aria-label={isNew ? "Create redirect rule" : `Edit ${initial.name}`}>
      <div className="cs-row"><h2>{isNew ? "Create new redirect" : `Edit “${initial.name}”`}</h2>
        <button type="button" className="cs-btn" onClick={onClose} aria-label="Close editor"><LuX aria-hidden="true" /></button></div>
      {isNew && templates.length > 0 && (
        <div className="wr-templates">
          {templates.map((t) => (
            <div key={t.key} className="wr-template">
              <b>{t.title}</b><p className="cs-sub">{t.description}</p>
              <button type="button" className="cs-btn" onClick={() => setF({ ...f, ...t.rule, conditions: t.rule.conditions?.length ? t.rule.conditions : f.conditions })}>Create from template</button>
            </div>
          ))}
        </div>
      )}
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}

      <div className="cs-field"><label htmlFor="wr-name">Rule name (required)</label>
        <input id="wr-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
        <span className="cs-sub">Give your rule a descriptive name.</span></div>
      <div className="cs-field"><label htmlFor="wr-site">Applies to</label>
        <select id="wr-site" value={f.site_id} onChange={(e) => setF({ ...f, site_id: e.target.value })}>
          <option value="">All proxied hosts</option>{sites.map((s) => <option key={s.id} value={s.id}>{s.hostname}</option>)}</select></div>

      <fieldset className="wr-fs"><legend>If incoming requests match…</legend>
        {[["wildcard", "Wildcard pattern", "Only apply the rule to requests matching the wildcard pattern"],
          ["expression", "Custom filter expression", "Only apply the rule to requests matching the custom filter expression"],
          ["all", "All incoming requests", "Apply the rule to all requests"]].map(([v, l, d]) => (
          <label key={v} className="wr-radio"><input type="radio" name="wr-match" value={v} checked={f.match_type === v} onChange={() => setF({ ...f, match_type: v })} />
            <span><b>{l}</b><br /><span className="cs-sub">{d}</span></span></label>
        ))}
        {f.match_type === "wildcard" && (
          <div className="cs-field"><label htmlFor="wr-req">Request URL</label>
            <input id="wr-req" value={f.request_url} onChange={(e) => setF({ ...f, request_url: e.target.value })} placeholder="https://*.example.in/files/*" required />
            <span className="cs-sub">Use the asterisk (*) to match many requests, e.g. <code>https://*.example.in/files/*</code>. Each * is available in the target as <code>${"{1}"}</code>, <code>${"{2}"}</code>… The query string is matched separately — tick “Preserve query string” below to keep it.</span></div>
        )}
        {f.match_type === "expression" && (
          <div className="wr-conds">
            {f.conditions.map((c, i) => (
              <div key={i} className="wr-cond">
                {i > 0 && <select aria-label="Join" value={f.joiner} onChange={(e) => setF({ ...f, joiner: e.target.value })} className="wr-join"><option value="and">AND</option><option value="or">OR</option></select>}
                <select aria-label={`Field ${i + 1}`} value={c.field} onChange={(e) => setC(i, { field: e.target.value, op: e.target.value === "ip" && !IP_OPS.includes(c.op) ? "eq" : c.op })}>
                  {FIELDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                <select aria-label={`Operator ${i + 1}`} value={c.op} onChange={(e) => setC(i, { op: e.target.value })}>
                  {OPS.filter(([v]) => c.field !== "ip" || IP_OPS.includes(v)).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
                <input aria-label={`Value ${i + 1}`} value={Array.isArray(c.value) ? c.value.join(", ") : c.value} onChange={(e) => setC(i, { value: e.target.value })}
                  placeholder={["in", "not_in"].includes(c.op) ? "a, b, c" : c.field === "ip" ? "203.0.113.0/24" : ""} />
                <button type="button" className="wo-x" aria-label={`Remove condition ${i + 1}`} disabled={f.conditions.length === 1}
                  onClick={() => setF({ ...f, conditions: f.conditions.filter((_, j) => j !== i) })}><LuX aria-hidden="true" /></button>
              </div>
            ))}
            <button type="button" className="cs-btn" disabled={f.conditions.length >= 10} onClick={() => setF({ ...f, conditions: [...f.conditions, { field: "path", op: "starts_with", value: "" }] })}>
              <LuPlus aria-hidden="true" /> Add condition</button>
          </div>
        )}
      </fieldset>

      <fieldset className="wr-fs"><legend>Then…</legend>
        <p className="cs-sub">Redirect to the target URL. It can be static or dynamic using a wildcard replacement <code>${"{1}"}</code>, <code>${"{2}"}</code>, etc.</p>
        <div className="wf-form-grid wr-then">
          <div className="cs-field"><label htmlFor="wr-target">Target URL</label>
            <input id="wr-target" value={f.target_url} onChange={(e) => setF({ ...f, target_url: e.target.value })} placeholder={TARGET_HINT} required /></div>
          <div className="cs-field"><label htmlFor="wr-code">Status code</label>
            <select id="wr-code" value={f.status_code} onChange={(e) => setF({ ...f, status_code: Number(e.target.value) })}>
              {CODES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
        </div>
        {[301, 302].includes(Number(f.status_code)) && (
          <div className="cs-msg"><b>Redirect POST requests?</b> To prevent the request method being changed to GET, use a 307/308 redirect instead.</div>
        )}
        <label className="xdr-check"><input type="checkbox" checked={f.preserve_query} onChange={(e) => setF({ ...f, preserve_query: e.target.checked })} /> Preserve query string</label>
      </fieldset>

      <details className="wr-fs"><summary>Test this rule against a URL (before saving)</summary><Tester draft={body()} /></details>

      <div className="wf-modal-actions wr-actions">
        <span className="cs-sub">{dirty ? "Unsaved changes" : !isNew ? `currently ${initial.status}` : ""}</span>
        <button type="button" className="cs-btn cs-btn-danger" onClick={onClose} disabled={busy}>Cancel</button>
        <button type="button" className="cs-btn" onClick={() => save(false)} disabled={busy}>Save as Draft</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => save(true)} disabled={busy}>{busy ? "Saving…" : "Deploy"}</button>
      </div>
    </div>
  );
}

export default function WafRedirectsTab({ sites = [] }) {
  const [rules, setRules] = useState([]);
  const [editing, setEditing] = useState(null);   // "new" | rule
  const [confirmDel, setConfirmDel] = useState(null);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 7000); };
  const load = useCallback(async () => {
    try { const r = await api.get("/waf/redirects", { skipGlobalLoader: true }); setRules(r.data?.data || []); setErr(null); }
    catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn) => { try { const r = await fn(); flash(r?.data?.message); load(); } catch (e) { setErr(e?.response?.data?.detail || e.message); } };
  const move = (i, d) => {
    const ids = rules.map((r) => r.id); const j = i + d; if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    act(() => api.post("/waf/redirects/reorder", { ids }, { skipGlobalLoader: true }));
  };

  return (
    <>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {editing && <Editor initial={editing === "new" ? null : editing} sites={sites} onClose={() => setEditing(null)}
        onSaved={(m) => { setEditing(null); flash(m); load(); }} />}

      <div className="cs-card">
        <div className="cs-row"><h2><LuArrowRightLeft aria-hidden="true" /> Redirect rules</h2>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => setEditing("new")}><LuPlus aria-hidden="true" /> Create rule</button></div>
        <p className="cs-lede">Rules are evaluated top to bottom; the first match redirects. Only <b>deployed</b> rules reach the
          gateways (within ~10 s). Drafts are kept for later. Certificate-validation paths are never redirected.</p>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th aria-label="order" /><th>Rule</th><th>Applies to</th><th>When</th><th>Redirect to</th><th>Status</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {rules.map((r, i) => (
                <tr key={r.id} className={r.enabled ? "" : "wo-row-dim"}>
                  <td><div className="wo-updown">
                    <button type="button" aria-label={`Move ${r.name} up`} disabled={i === 0} onClick={() => move(i, -1)}><LuArrowUp aria-hidden="true" /></button>
                    <button type="button" aria-label={`Move ${r.name} down`} disabled={i === rules.length - 1} onClick={() => move(i, 1)}><LuArrowDown aria-hidden="true" /></button></div></td>
                  <td><strong>{r.name}</strong><div className="cs-sub">{r.updated_by ? `by ${r.updated_by}` : ""}</div></td>
                  <td className="cs-sub">{r.site}
                    {r.site_served === false && <div className="wp-err">not served by the gateways (DNS only or deleted) — this rule never fires</div>}</td>
                  <td className="wo-mono wo-wrap">{describeMatch(r)}</td>
                  <td className="wo-mono wo-wrap">{r.status_code} → {r.target_url}{r.preserve_query ? <span className="cs-sub"> +query</span> : null}</td>
                  <td><span className={`wo-pill ${r.status === "deployed" ? "wo-ok" : "wo-warn"}`}>{r.status}</span></td>
                  <td><div className="wo-actions">
                    <button type="button" className="cs-btn" onClick={() => setEditing(r)}>Edit</button>
                    {r.status === "deployed"
                      ? <button type="button" className="cs-btn" onClick={() => act(() => api.post(`/waf/redirects/${r.id}/undeploy`, null, { skipGlobalLoader: true }))}>Undeploy</button>
                      : <button type="button" className="cs-btn cs-btn-primary" onClick={() => act(() => api.post(`/waf/redirects/${r.id}/deploy`, null, { skipGlobalLoader: true }))}>Deploy</button>}
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmDel(r)}>Delete</button>
                  </div></td>
                </tr>
              ))}
              {rules.length === 0 && <tr><td colSpan={7}><div className="cs-empty">No redirect rules yet. Create one, or start from a template.</div></td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="cs-card"><h2>Test a URL</h2>
        <p className="cs-lede">See which deployed rule (and drafts) would fire for a request.</p><Tester /></div>

      {confirmDel && (
        <div className="wf-modal-scrim" role="presentation" onClick={(e) => { if (e.target === e.currentTarget) setConfirmDel(null); }}>
          <div className="wf-modal" role="dialog" aria-modal="true" aria-labelledby="wr-del-t">
            <h2 id="wr-del-t">Delete “{confirmDel.name}”?</h2>
            <p className="cs-lede">{confirmDel.status === "deployed" ? "It is live — gateways stop redirecting on their next sync." : "This draft is removed."}</p>
            <div className="wf-modal-actions">
              <button type="button" className="cs-btn" onClick={() => setConfirmDel(null)}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" onClick={() => { act(() => api.delete(`/waf/redirects/${confirmDel.id}`, { skipGlobalLoader: true })); setConfirmDel(null); }}>Delete</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
