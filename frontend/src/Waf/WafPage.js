import React, { useCallback, useEffect, useState } from "react";
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend,
} from "recharts";
import { LuRefreshCw, LuPlus, LuX, LuBrickWall, LuScanSearch, LuShieldBan, LuLock, LuServerCog, LuTrash2, LuCloud, LuArrowRightLeft } from "react-icons/lu";
import { LuChartArea, LuScrollText } from "react-icons/lu";

import api from "../api/api";
import IpDrillDown from "../Response/IpDrillDown";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, directionLabel } from "../Response/BlockOptions";
import WafDrill, { WafEventPanel } from "./WafDrill";
import WafCertsTab, { daysTone, certCovers, AddCertDrawer } from "./WafCerts";
import SiteEditor from "./WafSiteEditor";
import { LivePill, DeploymentPanel, GatewayBanner, useDeployProgress, DeployLine } from "./WafDeploy";
import WafRouting from "./WafRouting";
import SiteGateways, { SiteGatewaysCell } from "./WafSiteGateways";   // v9.14
import WafGatewaysTab from "./WafGateways";
import WafProxyTab from "./WafProxy";
import WafRedirectsTab from "./WafRedirects";
import { CountryLabel, countryText, isUnknownCountry, UNKNOWN_COUNTRY } from "./country";
import WafAnalyticsTab from "./WafAnalytics";
import WafLogsTab from "./WafLogs";
import WafBlockingTab from "./WafBlocking";
import WafAdminTab from "./WafAdmin";
import WafConfigWarnings from "./WafConfigWarnings";
import ListEditor from "./ListEditor";
import { EXPIRY_OPTIONS } from "../Response/BlockOptions";
import "./WafOps.css";
import "../Console/Console.css";
import "./WafPage.css";
import Drawer from "../components/Drawer/Drawer";
import { formatChartTime, formatDateTime } from "../utils/timezone";
import useUrlFilters from "../hooks/useUrlFilters";

const REFRESH_MS = 30_000;

const MODE_LABEL = { enforce: "Enforcing", monitor: "Monitor only", off: "Off" };
const ACTIONS = ["block", "alert", "challenge", "off"];
const KIND_LABEL = {
  sqli: "SQL injection", xss: "Cross-site scripting", rce: "Remote code execution",
  lfi: "File inclusion", protocol: "Protocol violations", bot: "Bad bots",
  scanner: "Vuln scanners", rate_limit: "Rate limit", geo_block: "Geo block", captcha: "CAPTCHA",
  ip_acl: "IP ACL", custom: "Custom",
  ssrf: "SSRF", redirect: "Open redirect", reputation: "URL reputation",
};

export { certCovers };

function TopList({ title, rows, keyName, onItem, reason }) {
  if (!rows?.length) return null;
  const max = Math.max(...rows.map((r) => r.count));
  const label = (r) => (keyName === "country" ? <CountryLabel code={r.unknown ? null : r[keyName]} reason={reason} />
    : KIND_LABEL[r[keyName]] || String(r[keyName]));
  const text = (r) => (keyName === "country" ? countryText(r.unknown ? null : r[keyName]) : KIND_LABEL[r[keyName]] || r[keyName]);
  return (
    <div className="cs-card">
      <h2>{title}</h2>
      <ul className="wf-bars">
        {rows.slice(0, 8).map((r) => (
          <li key={String(r[keyName])}>
            {onItem ? (
              <button type="button" className="ip-link wf-bar-label" title={`Drill into ${text(r)}`}
                onClick={() => onItem(String(r[keyName]))}>
                {label(r)}
              </button>
            ) : (
            <span className="wf-bar-label" title={String(text(r))}>
              {label(r)}
            </span>
            )}
            <span className="wf-bar-track">
              <span className="wf-bar-fill" style={{ width: `${(100 * r.count) / max}%` }} />
            </span>
            <span className="wf-bar-n">{r.count}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ── per-site policy editor ──────────────────────────────────────────────── */
/*
 * Edits are staged in a draft and only sent when you press "Apply changes"
 * (one PUT /waf/sites/{id}/policy, validated and written in one transaction).
 * "Discard" throws the draft away; closing with unsaved changes asks first.
 * After applying, the bar shows when every gateway has picked the change up.
 */

const clone = (o) => JSON.parse(JSON.stringify(o ?? null));
const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

export function policySnapshot(data) {
  const all = [...data.rules.managed, ...data.rules.traffic, ...data.rules.custom];
  const s = data.site;
  return {
    site: { mode: s.mode },          // name, hostname, origin, TLS, owner: the site editor (v9.0)
    rules: Object.fromEntries(all.map((r) => [r.id, { enabled: !!r.enabled, action: r.action, config: clone(r.config) || {} }])),
    added: [],
    deleted: [],
  };
}

/** What changed between the server copy and the draft → {count, body, lines}. */
export function policyDiff(orig, draft, names = {}) {
  const lines = [];
  const body = { rules: [], add_custom: [], delete_rules: [...draft.deleted] };
  const site = {};
  for (const k of ["mode"]) {
    if (!same(orig.site[k], draft.site[k])) { site[k] = draft.site[k]; lines.push(`site ${k}`); }
  }
  if (Object.keys(site).length) body.site = site;
  for (const [id, d] of Object.entries(draft.rules)) {
    if (draft.deleted.includes(Number(id))) continue;
    const o = orig.rules[id];
    if (!o) continue;
    const ch = { id: Number(id) };
    for (const k of ["enabled", "action", "config"]) if (!same(o[k], d[k])) ch[k] = d[k];
    if (Object.keys(ch).length > 1) { body.rules.push(ch); lines.push(names[id] || `rule ${id}`); }
  }
  for (const a of draft.added) { body.add_custom.push({ name: a.name, pattern: a.pattern, action: a.action }); lines.push(`new rule ${a.name}`); }
  for (const id of draft.deleted) lines.push(`delete ${names[id] || `rule ${id}`}`);
  return { count: lines.length, body, lines };
}

export const CAPTCHA_PROVIDERS = { builtin: "RADIS picture", turnstile: "Cloudflare Turnstile", hcaptcha: "hCaptcha", recaptcha: "Google reCAPTCHA v2" };

function RuleRow({ rule, value, onChange, edited }) {
  const [open, setOpen] = useState(false);
  const cfg = value.config || {};
  const setCfg = (patch) => onChange({ config: { ...cfg, ...patch } });
  const editable = ["rate_limit", "geo_block", "ip_acl", "captcha"].includes(rule.kind);
  const isCaptcha = rule.kind === "captcha";
  const capPaths = Array.isArray(cfg.paths) ? cfg.paths.join("\n") : (cfg.paths ?? "/login");
  const summary = rule.kind === "ip_acl"
    ? `${(cfg.allow || []).length} allowed · ${(cfg.deny || []).length} denied`
    : isCaptcha ? `${CAPTCHA_PROVIDERS[cfg.provider || "builtin"]} on ${String(capPaths).split("\n").filter(Boolean).join(", ") || "—"} · valid ${cfg.ttl_minutes ?? 30} min`
    : rule.kind === "geo_block" ? `${(cfg.countries || []).length} countries`
    : rule.kind === "rate_limit" ? `${cfg.requests ?? 100} req / ${cfg.per_seconds ?? 60} s on ${cfg.path ?? "/*"}` : null;
  return (
    <li className={`wf-rule ${value.enabled ? "" : "wf-rule-off"} ${edited ? "wf-rule-edited" : ""}`}>
      <button type="button" role="switch" aria-checked={value.enabled}
        className={`wf-switch ${value.enabled ? "on" : ""}`}
        title={value.enabled ? `Disable ${rule.name}` : `Enable ${rule.name}`}
        onClick={() => onChange({ enabled: !value.enabled })}>
        <span className="wf-switch-knob" />
      </button>
      <span className="wf-rule-name">
        {rule.name}
        {summary && <span className="cs-sub">{summary}</span>}
        {edited && <span className="wf-edited" title="Changed — not applied yet">edited</span>}
        {editable && (
          <button type="button" className="wf-rule-cfg" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "hide settings" : "configure"}
          </button>
        )}
      </span>
      {isCaptcha ? <span className="wf-action wf-action-fixed" title="Visitors are asked to solve the CAPTCHA">challenge</span> : (
        <select className="wf-action" aria-label={`Action for ${rule.name}`}
          value={value.action} onChange={(e) => onChange({ action: e.target.value })}>
          {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
      )}
      {open && (
        <div className="wf-cfg wf-cfg-col">
          {isCaptcha && (
            <>
              <label className="wf-cap-paths">Pages that ask for the CAPTCHA
                <textarea rows={3} value={capPaths} spellCheck={false} onChange={(e) => setCfg({ paths: e.target.value })} />
                <span>One path per line, e.g. <code>/login</code> or <code>/account/*</code>. <code>{"/*"}</code> is the whole site.</span></label>
              <div className="wf-cfg-row">
                <label>A solved CAPTCHA stays valid (minutes)
                  <input type="number" min="1" max="1440" value={cfg.ttl_minutes ?? 30} onChange={(e) => setCfg({ ttl_minutes: Number(e.target.value) })} /></label>
                <label>CAPTCHA
                  <select value={cfg.provider || "builtin"} onChange={(e) => setCfg({ provider: e.target.value })}>
                    {Object.entries(CAPTCHA_PROVIDERS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select></label>
              </div>
              {(cfg.provider || "builtin") !== "builtin" && (
                <div className="wf-cfg-row">
                  <label>Site key <input value={cfg.site_key ?? ""} autoComplete="off" onChange={(e) => setCfg({ site_key: e.target.value })} /></label>
                  <label>Secret key <input type="password" autoComplete="new-password" value={cfg.provider_secret ?? ""}
                    placeholder={cfg.has_provider_secret ? "stored — leave empty to keep it" : "from the provider's dashboard"}
                    onChange={(e) => setCfg({ provider_secret: e.target.value })} /></label>
                </div>
              )}
              <label className="wf-cap-check"><input type="checkbox" checked={cfg.bind_ip !== false} onChange={(e) => setCfg({ bind_ip: e.target.checked })} />
                <span>Ask again when the visitor's IP address changes</span></label>
              <div className="wf-cfg-row">
                <label>Page heading (optional) <input maxLength={80} value={cfg.title ?? ""} placeholder="Confirm you are not a robot" onChange={(e) => setCfg({ title: e.target.value })} /></label>
                <label>Page text (optional) <input maxLength={240} value={cfg.text ?? ""} onChange={(e) => setCfg({ text: e.target.value })} /></label>
              </div>
              <span className="cs-sub">A visitor who opens one of these pages solves the CAPTCHA once, then browses normally until it expires. Clients on the site's
                allow list are never asked. It is shown only while the site is in <b>enforce</b> mode and only by gateways on <b>9.6.3</b> or later
                (older gateways are listed under Gateways with a warning). {(cfg.provider || "builtin") === "builtin"
                  ? "The built-in picture stops scripts that replay a login form; for a stronger check use one of the providers."
                  : "The gateways must be able to reach the provider over HTTPS to verify answers."}</span>
            </>
          )}
          {rule.kind === "rate_limit" && (
            <div className="wf-cfg-row">
              <label>Requests <input type="number" min="1" value={cfg.requests ?? 100}
                onChange={(e) => setCfg({ requests: Number(e.target.value) })} /></label>
              <label>per seconds <input type="number" min="1" value={cfg.per_seconds ?? 60}
                onChange={(e) => setCfg({ per_seconds: Number(e.target.value) })} /></label>
              <label>Path <input value={cfg.path ?? "/*"}
                onChange={(e) => setCfg({ path: e.target.value })} /></label>
            </div>
          )}
          {rule.kind === "geo_block" && (
            <ListEditor kind="country" label="Blocked countries" values={cfg.countries || []}
              onChange={(v) => setCfg({ countries: v })}
              hint="Add as many countries as you need — type a code (IN) or a name (India), paste a list, or Edit as text (one per line)." />
          )}
          {rule.kind === "ip_acl" && (
            <>
              <ListEditor kind="ip" label="Allow list (skip all checks)" values={cfg.allow || []}
                onChange={(v) => setCfg({ allow: v })}
                hint="IPv4/IPv6 addresses, CIDR ranges and IP ranges (10.0.0.1-10.0.0.50). Paste many at once, add them one by one, or Edit as text for a whole list (import .txt / .csv)." />
              <ListEditor kind="ip" label="Deny list (always blocked)" values={cfg.deny || []}
                onChange={(v) => setCfg({ deny: v })}
                hint="Every entry here is blocked on this site. Remove an entry to unblock it." />
            </>
          )}
          <span className="cs-sub">Changes here are part of the draft — press <b>Apply changes</b> to put them live.</span>
        </div>
      )}
    </li>
  );
}

export function SiteDeleteDialog({ site, onClose, onDeleted }) {
  const [typed, setTyped] = useState("");
  const [keep, setKeep] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const go = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.delete(`/waf/sites/${site.id}`, { params: { keep_events: keep }, skipGlobalLoader: true });
      onDeleted(r.data?.message || `${site.hostname} removed`);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); setBusy(false); }
  };
  return (
    <div className="wf-modal-scrim" role="presentation" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="wf-modal" role="dialog" aria-modal="true" aria-labelledby="wf-del-title"
        onKeyDown={(e) => { if (e.key === "Escape" && !busy) onClose(); }}>
        <h2 id="wf-del-title">Stop protecting {site.hostname}?</h2>
        <p className="cs-lede">This removes the site from every WAF gateway on their next sync, together with its
          policy and routing. Its certificates are kept in the certificate list, unbound.</p>
        {err && <div className="cs-msg cs-msg-err">{err}</div>}
        <label className="cs-field">Type <b>{site.hostname}</b> to confirm
          <input value={typed} autoFocus onChange={(e) => setTyped(e.target.value)} aria-label="Confirm hostname" /></label>
        <label className="xdr-check"><input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} />
          Keep this site's attack history</label>
        <div className="wf-modal-actions">
          <button type="button" className="cs-btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" disabled={busy || typed.trim().toLowerCase() !== site.hostname.toLowerCase()}
            onClick={go}>{busy ? "Removing…" : "Stop protecting"}</button>
        </div>
      </div>
    </div>
  );
}

function PolicyDrawer({ site, onClose, onChanged, onEvent, onDeleteSite, onEditSite }) {
  const [data, setData] = useState(null);
  const [orig, setOrig] = useState(null);
  const [draft, setDraft] = useState(null);
  const [events, setEvents] = useState([]);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [custom, setCustom] = useState(null); // {name, pattern, action}
  const [confirmClose, setConfirmClose] = useState(false);
  const sync = useDeployProgress();

  const load = useCallback(async () => {
    try {
      const [r, e] = await Promise.all([
        api.get(`/waf/sites/${site.id}/rules`, { skipGlobalLoader: true }),
        api.get("/waf/events", { params: { site_id: site.id, page_size: 8 }, skipGlobalLoader: true }),
      ]);
      const d = r.data?.data;
      setData(d); setOrig(policySnapshot(d)); setDraft(policySnapshot(d));
      setEvents(e.data?.data?.events || []);
      setErr(null);
    } catch (ex) { setErr(ex?.response?.data?.detail || ex.message); }
  }, [site.id]);
  useEffect(() => { load(); }, [load]);

  const allRules = data ? [...data.rules.managed, ...data.rules.traffic, ...data.rules.custom] : [];
  const names = Object.fromEntries(allRules.map((r) => [r.id, r.name]));
  const diff = orig && draft ? policyDiff(orig, draft, names) : { count: 0, lines: [], body: {} };
  const dirty = diff.count > 0;

  const setRule = (id, patch) => setDraft((d) => ({ ...d, rules: { ...d.rules, [id]: { ...d.rules[id], ...patch } } }));
  const setSite = (patch) => setDraft((d) => ({ ...d, site: { ...d.site, ...patch } }));
  const discard = () => { setDraft(clone(orig)); setCustom(null); setErr(null); setConfirmClose(false); };

  const apply = async () => {
    if (!dirty) return true;
    setBusy(true); setErr(null); setMsg(null);
    try {
      const r = await api.put(`/waf/sites/${site.id}/policy`, diff.body, { skipGlobalLoader: true });
      const d = r.data?.data;
      setData(d); setOrig(policySnapshot(d)); setDraft(policySnapshot(d)); setCustom(null);
      setMsg(r.data?.message || "Changes applied");
      sync.start(site.id, d?.deploy_since);
      onChanged();
      return true;
    } catch (ex) {
      setErr(ex?.response?.data?.detail || ex.message);
      return false;
    } finally { setBusy(false); }
  };

  const requestClose = () => { if (dirty) setConfirmClose(true); else onClose(); };
  const addCustom = (ev) => {
    ev.preventDefault();
    const pattern = custom.pattern.trim();
    if (!pattern.startsWith("/")) { setErr("A custom rule path must start with /"); return; }
    setDraft((d) => ({ ...d, added: [...d.added, { key: Date.now(), name: custom.name.trim(), pattern, action: custom.action || "block" }] }));
    setCustom(null); setErr(null);
  };

  const s = draft?.site || site;
  return (
    <Drawer className="wf-drawer wf-drawer-wide wf-drawer-apply" label={`Policy for ${site.name}`}
      onClose={requestClose} footer={false} bodyClassName="gl-drawer-body-flush-bottom">
      <div className="cs-row">
        <strong>{data?.site?.name || site.name} <span className="cs-sub">{site.hostname}</span></strong>
        <button type="button" className="cs-btn" onClick={requestClose} aria-label="Close policy editor"><LuX aria-hidden="true" /></button>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && !dirty && <div className="cs-msg cs-msg-ok">{msg}</div>}
      <WafConfigWarnings siteId={site.id} />

      {!draft ? <div className="cs-empty">Loading policy…</div> : (
        <>
          <div className="wf-mode-row">
            {["enforce", "monitor", "off"].map((m) => (
              <button key={m} type="button" aria-pressed={s.mode === m}
                className={`wf-mode ${s.mode === m ? "active" : ""} wf-mode-${m}`}
                onClick={() => setSite({ mode: m })}>
                {MODE_LABEL[m]}
              </button>
            ))}
            <span className="cs-sub">
              {s.mode === "enforce" ? "Attacks are blocked at the edge."
                : s.mode === "monitor" ? "Attacks are logged, nothing is blocked."
                : "The WAF passes all traffic through."}
              {orig.site.mode !== s.mode && <span className="wf-edited">edited</span>}
            </span>
          </div>

          <h3 className="wf-h3">Site settings</h3>
          {/* one place edits the site itself — the site editor — so the two can never disagree (v9.0) */}
          <div className="wf-site-summary">
            <span><span className="cs-sub">Name</span> {data.site.name}</span>
            <span><span className="cs-sub">Origin</span> {data.site.upstream || "—"}</span>
            <span><span className="cs-sub">TLS</span> {data.site.tls ? "on" : "off"}</span>
            <span><span className="cs-sub">Owner</span> {data.site.owner || "—"}</span>
            {onEditSite && <button type="button" className="cs-btn" onClick={() => onEditSite(data.site)}>Edit site settings…</button>}
          </div>

          <h3 className="wf-h3">Managed protections</h3>
          <ul className="wf-rules">
            {data.rules.managed.map((r) => <RuleRow key={r.id} rule={r} value={draft.rules[r.id]}
              edited={!same(orig.rules[r.id], draft.rules[r.id])} onChange={(p) => setRule(r.id, p)} />)}
          </ul>

          <h3 className="wf-h3">Traffic controls <span className="cs-sub">IP lists · countries · rate limit</span></h3>
          <ul className="wf-rules">
            {data.rules.traffic.map((r) => <RuleRow key={r.id} rule={r} value={draft.rules[r.id]}
              edited={!same(orig.rules[r.id], draft.rules[r.id])} onChange={(p) => setRule(r.id, p)} />)}
          </ul>

          <h3 className="wf-h3">Custom rules
            <button type="button" className="cs-btn" onClick={() => setCustom(custom ? null : { name: "", pattern: "", action: "block" })}>
              <LuPlus aria-hidden="true" /> Add
            </button>
          </h3>
          {custom && (
            <form className="wf-cfg" onSubmit={addCustom}>
              <label>Name <input value={custom.name} required autoFocus
                onChange={(e) => setCustom({ ...custom, name: e.target.value })} /></label>
              <label>Path pattern <input value={custom.pattern} required placeholder="/admin/*"
                onChange={(e) => setCustom({ ...custom, pattern: e.target.value })} /></label>
              <label>Action <select value={custom.action} onChange={(e) => setCustom({ ...custom, action: e.target.value })}>
                {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}</select></label>
              <button className="cs-btn cs-btn-primary" type="submit">Add to draft</button>
              <button className="cs-btn" type="button" onClick={() => setCustom(null)}>Cancel</button>
            </form>
          )}
          <ul className="wf-rules">
            {data.rules.custom.length === 0 && draft.added.length === 0 && !custom &&
              <li className="cs-sub">No custom rules on this site.</li>}
            {data.rules.custom.map((r) => {
              const gone = draft.deleted.includes(r.id);
              return (
                <li key={r.id} className={`wf-rule ${gone ? "wf-rule-deleted" : ""}`}>
                  <span className="wf-rule-name">{r.name}
                    <span className="cs-sub"> {r.config?.pattern}</span>
                    {gone && <span className="wf-edited">will be deleted</span>}</span>
                  <span className="cs-badge">{r.action}</span>
                  {gone ? (
                    <button type="button" className="cs-btn"
                      onClick={() => setDraft((d) => ({ ...d, deleted: d.deleted.filter((x) => x !== r.id) }))}>Undo</button>
                  ) : (
                    <button type="button" className="cs-btn cs-btn-danger"
                      onClick={() => setDraft((d) => ({ ...d, deleted: [...d.deleted, r.id] }))}>Delete</button>
                  )}
                </li>
              );
            })}
            {draft.added.map((a) => (
              <li key={a.key} className="wf-rule wf-rule-edited">
                <span className="wf-rule-name">{a.name}<span className="cs-sub"> {a.pattern}</span>
                  <span className="wf-edited">new</span></span>
                <span className="cs-badge">{a.action}</span>
                <button type="button" className="cs-btn"
                  onClick={() => setDraft((d) => ({ ...d, added: d.added.filter((x) => x.key !== a.key) }))}>Remove</button>
              </li>
            ))}
          </ul>

          <h3 className="wf-h3">Latest events on this site</h3>
          <ul className="wf-mini-events">
            {events.length === 0 && <li className="cs-sub">Nothing recorded yet.</li>}
            {events.map((e) => (
              <li key={e.id} className="wf-mini-row" onClick={() => onEvent?.(e)} title="Open event">
                <span className={`cs-badge ${e.action === "block" ? "cs-badge-danger" : e.action === "challenge" ? "cs-badge-warning" : ""}`}>{e.action}</span>
                <span className="wf-mini-path" title={e.path}>{KIND_LABEL[e.rule_kind] || e.rule_kind} · {e.path}</span>
                <span className="cs-sub">{e.src_ip} <CountryLabel code={e.src_country} compact /></span>
              </li>
            ))}
          </ul>

          <h3 className="wf-h3">Danger zone</h3>
          <div className="wf-danger-zone">
            <span>Stop protecting <b>{site.hostname}</b> and remove it from every gateway.</span>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => onDeleteSite(data.site)}>Stop protecting…</button>
          </div>
        </>
      )}

      <div className="wf-apply-bar" aria-live="polite">
        {confirmClose ? (
          <>
            <span className="wf-apply-state wf-apply-dirty">{diff.count} unsaved change{diff.count === 1 ? "" : "s"} — apply before closing?</span>
            <button type="button" className="cs-btn" onClick={() => setConfirmClose(false)}>Keep editing</button>
            <button type="button" className="cs-btn cs-btn-danger" onClick={() => { discard(); onClose(); }}>Discard &amp; close</button>
            <button type="button" className="cs-btn cs-btn-primary" disabled={busy}
              onClick={async () => { if (await apply()) onClose(); }}>Apply &amp; close</button>
          </>
        ) : (
          <>
            <span className={`wf-apply-state ${dirty ? "wf-apply-dirty" : ""}`}
              title={diff.lines.join("\n")}>
              {dirty ? `${diff.count} unsaved change${diff.count === 1 ? "" : "s"}`
                : sync.state ? <DeployLine progress={sync.state} /> : "No unsaved changes"}
            </span>
            <button type="button" className="cs-btn" onClick={discard} disabled={!dirty || busy}>Discard</button>
            <button type="button" className="cs-btn cs-btn-primary" onClick={apply} disabled={!dirty || busy}>
              {busy ? "Applying…" : "Apply changes"}</button>
            <button type="button" className="cs-btn" onClick={requestClose}>Close</button>
          </>
        )}
      </div>
    </Drawer>
  );
}

/* ── URL detection tab ───────────────────────────────────────────────────── */

const VERDICT_TONE = { clean: "success", suspicious: "warning", malicious: "danger" };
const VERDICT_TEXT = {
  clean: "No attack signatures or reputation flags — nothing a WAF would act on.",
  suspicious: "Some signatures matched — treat with care and review the findings.",
  malicious: "Strong attack / lure indicators — a WAF in enforcing mode would stop this.",
};
const SIM_TEXT = {
  block: "would be BLOCKED", challenge: "would be CHALLENGED",
  alert: "would be logged (alert)", pass: "would pass through",
};

const EXAMPLES = [
  "https://example.com/products?id=12",
  "http://shop.example.in/item?id=1' OR '1'='1",
  "http://host.tld/search?q=<script>alert(1)</script>",
  "https://secure-login-verify.tk/account/update?next=http://169.254.169.254/",
];

function UrlCheckTab() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [err, setErr] = useState(null);
  const [history, setHistory] = useState([]);

  const loadHistory = useCallback(async () => {
    try {
      const r = await api.get("/waf/url-checks", { params: { limit: 12 }, skipGlobalLoader: true });
      setHistory(r.data?.data || []);
    } catch { /* history is a convenience */ }
  }, []);
  useEffect(() => { loadHistory(); }, [loadHistory]);

  const analyse = async (value) => {
    const target = (value ?? url).trim();
    if (!target) return;
    setBusy(true); setErr(null);
    if (value != null) setUrl(value);
    try {
      const r = await api.post("/waf/url-check", { url: target }, { skipGlobalLoader: true });
      setResult(r.data?.data);
      loadHistory();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const removeCheck = async (id) => {
    await api.delete(`/waf/url-checks/${id}`, { skipGlobalLoader: true }).catch(() => {});
    loadHistory();
  };
  const [confirmClear, setConfirmClear] = useState(false);
  const clearAll = async () => {
    await api.delete("/waf/url-checks", { skipGlobalLoader: true }).catch(() => {});
    setConfirmClear(false); loadHistory();
  };

  const tone = result ? VERDICT_TONE[result.verdict] : null;
  return (
    <>
      <div className="cs-card">
        <h2>Analyse a web URL</h2>
        <p className="cs-lede">Paste any URL (or a <code>GET /path?query</code> request line). It runs the same
          signature set the WAF enforces — SQLi, XSS, RCE, file inclusion, traversal, scanner probes —
          plus phishing-style reputation checks on the host. If the hostname is one of your protected
          sites, the verdict also shows what that site's current policy would do with the request.</p>
        <form className="wf-urlform" onSubmit={(e) => { e.preventDefault(); analyse(); }}>
          <input id="wf-url-input" value={url} placeholder="https://example.com/page?param=value"
            onChange={(e) => setUrl(e.target.value)} aria-label="URL to analyse" />
          <button type="submit" className="cs-btn cs-btn-primary" disabled={busy || !url.trim()}>
            <LuScanSearch aria-hidden="true" /> {busy ? "Analysing…" : "Analyse"}
          </button>
        </form>
        <div className="wf-examples">
          <span className="cs-sub">Try:</span>
          {EXAMPLES.map((ex) => (
            <button key={ex} type="button" className="wf-example" title={ex}
              onClick={() => analyse(ex)}>{ex.length > 46 ? `${ex.slice(0, 46)}…` : ex}</button>
          ))}
        </div>
        {err && <div className="cs-msg cs-msg-err">{String(err)}</div>}
      </div>

      {result && (
        <div className={`cs-card wf-verdict wf-verdict-${tone}`}>
          <div className="wf-verdict-head">
            <span className={`wf-verdict-pill cs-badge cs-badge-${tone}`}>{result.verdict}</span>
            <div className="wf-score" role="img" aria-label={`Risk score ${result.score} of 100`}>
              <div className="wf-score-track"><i style={{ width: `${result.score}%` }} /></div>
              <b>{result.score}</b><span className="cs-sub">/100</span>
            </div>
            <span className="cs-sub wf-verdict-url" title={result.url}>{result.method} {result.url}</span>
          </div>
          <p className="wf-verdict-text">{VERDICT_TEXT[result.verdict]}</p>
          {result.matched_site && (
            <div className={`cs-msg ${result.simulated_action === "pass" ? "cs-msg-ok" : "cs-msg-err"}`}>
              This host is your protected site <b>{result.matched_site}</b> — under its current policy this
              request <b>{SIM_TEXT[result.simulated_action] || result.simulated_action}</b>.
            </div>
          )}
          {result.findings.length > 0 ? (
            <ul className="wf-findings">
              {result.findings.map((f, i) => (
                <li key={i} className={`wf-finding wf-sev-${f.severity}`}>
                  <span className="wf-finding-sev">{f.severity}</span>
                  <span className="wf-finding-main">
                    <b>{f.name}</b> <span className="cs-badge">{KIND_LABEL[f.kind] || f.kind}</span>
                    {f.evidence && <code className="wf-evidence">{f.evidence}</code>}
                    {f.note && <span className="cs-sub">{f.note}</span>}
                  </span>
                </li>
              ))}
            </ul>
          ) : <div className="cs-empty">No findings — decoded request target: <code>{result.decoded_target}</code></div>}
        </div>
      )}

      <div className="cs-card">
        <div className="cs-row"><h2>Recent checks</h2>
          <div className="wo-actions">
            {confirmClear ? (
              <>
                <span className="cs-sub">Delete the whole history?</span>
                <button type="button" className="cs-btn" onClick={() => setConfirmClear(false)}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-danger" onClick={clearAll}>Delete all</button>
              </>
            ) : history.length > 0 && (
              <button type="button" className="cs-btn" onClick={() => setConfirmClear(true)}>Clear history</button>
            )}
            <button type="button" className="cs-btn" onClick={loadHistory} aria-label="Refresh history"><LuRefreshCw aria-hidden="true" /></button>
          </div></div>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>When</th><th>URL</th><th>Verdict</th><th>Score</th><th>Categories</th><th>Policy sim</th><th aria-label="actions" /></tr></thead>
            <tbody>
              {history.map((h) => (
                <tr key={h.id} className="wf-hist-row" onClick={() => analyse(h.url)}
                  title="Analyse again">
                  <td className="cs-sub">{formatDateTime(h.timestamp, { seconds: false })}</td>
                  <td className="wf-path" title={h.url}>{h.url}</td>
                  <td><span className={`cs-badge cs-badge-${VERDICT_TONE[h.verdict] || ""}`}>{h.verdict}</span></td>
                  <td>{h.score}</td>
                  <td className="cs-sub">{(h.categories || []).map((c) => KIND_LABEL[c] || c).join(", ") || "—"}</td>
                  <td className="cs-sub">{h.matched_site ? `${h.matched_site}: ${h.simulated_action}` : "—"}</td>
                  <td><button type="button" className="wf-icon-btn" aria-label={`Delete ${h.url} from history`}
                    title="Delete from history" onClick={(e) => { e.stopPropagation(); removeCheck(h.id); }}>
                    <LuTrash2 aria-hidden="true" /></button></td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr><td colSpan={7}><div className="cs-empty">Nothing analysed yet.</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

/* ── the page ────────────────────────────────────────────────────────────── */

/* ── Response tab: automation policy + blocklist ─────────────────────────── */

function ResponseTab({ onDrill }) {
  const [policy, setPolicy] = useState(null);       // server copy
  const [pdraft, setPdraft] = useState(null);       // edited copy
  const [list, setList] = useState([]);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [toBlock, setToBlock] = useState([]);
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");                  // v9.1: hours, "" = until unblocked
  const [onSites, setOnSites] = useState(true);
  const [blockOpts, setBlockOpts] = useState(DEFAULT_BLOCK);   // v8.8 endpoint direction + scope
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState(() => new Set());
  const [confirmUnblock, setConfirmUnblock] = useState(false);

  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 6000); };
  const load = useCallback(async () => {
    try {
      const [p, b] = await Promise.all([
        api.get("/response/policy", { skipGlobalLoader: true }),
        api.get("/response/blocklist", { skipGlobalLoader: true }),
      ]);
      setPolicy(p.data?.data); setPdraft(p.data?.data); setList(b.data?.data || []); setErr(null);
      setSel(new Set());
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const policyDirty = policy && pdraft && ["auto_block_bots", "bot_threshold", "window_minutes", "raise_alert"]
    .some((k) => policy[k] !== pdraft[k]);
  const savePolicy = async () => {
    try {
      const { auto_block_bots, bot_threshold, window_minutes, raise_alert } = pdraft;
      const r = await api.put("/response/policy", { auto_block_bots, bot_threshold, window_minutes, raise_alert },
        { skipGlobalLoader: true });
      setPolicy(r.data?.data); setPdraft(r.data?.data); setErr(null);
      flash("Automatic-response policy saved");
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  const blockNow = async () => {
    if (!toBlock.length) return;
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/block", { ips: toBlock, reason: reason || undefined, deny_on_sites: onSites,
        expires_hours: expires ? Number(expires) : undefined, ...blockBody(blockOpts) }, { skipGlobalLoader: true });
      flash(r.data?.message); setToBlock([]); setReason(""); setExpires(""); setBlockOpts(DEFAULT_BLOCK); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  const unblock = async (ips) => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/unblock", { ips }, { skipGlobalLoader: true });
      flash(r.data?.message); setConfirmUnblock(false); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  const toggle = (ip) => setSel((s0) => { const s1 = new Set(s0); s1.has(ip) ? s1.delete(ip) : s1.add(ip); return s1; });
  const allSel = list.length > 0 && list.every((r) => sel.has(r.ip));

  return (
    <>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

      <div className="cs-card">
        <h2>Block addresses</h2>
        <p className="cs-lede">Add one address or many — IPv4, IPv6, CIDR ranges and IP ranges (10.0.0.1-10.0.0.50). Paste a
          whole list at once, use <b>Edit as text</b> for hundreds of lines (one per line, from Excel or a .txt / .csv file) or keep
          adding entries, then press <b>Block</b>. Gateways enforce it on their next sync (~10 s); endpoint agents in
          the chosen scope drop the chosen direction in their host firewall.</p>
        <ListEditor kind="ip" label="Addresses to block" values={toBlock} onChange={setToBlock} disabled={busy} />
        <div className="wf-form-grid wf-block-opts">
          <div className="cs-field"><label htmlFor="wf-reason">Reason (optional)</label>
            <input id="wf-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="SOC ticket, campaign…" /></div>
          <div className="cs-field"><label htmlFor="wf-expires">Expires</label>
            <select id="wf-expires" value={expires} onChange={(e) => setExpires(e.target.value)} disabled={busy}>
              {EXPIRY_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></div>
          <label className="xdr-check"><input type="checkbox" checked={onSites} onChange={(e) => setOnSites(e.target.checked)} />
            Also add to every protected site's deny list</label>
        </div>
        <BlockOptions value={blockOpts} onChange={setBlockOpts} disabled={busy} idPrefix="wf-blk" />
        <div className="wf-modal-actions">
          <button type="button" className="cs-btn" disabled={!toBlock.length || busy} onClick={() => setToBlock([])}>Cancel</button>
          <button type="button" className="cs-btn cs-btn-danger" disabled={!toBlock.length || busy || !blockValid(blockOpts)} onClick={blockNow}>
            <LuShieldBan aria-hidden="true" /> {busy ? "Blocking…" : `Block ${toBlock.length || ""} ${toBlock.length === 1 ? "address" : "addresses"}`}
          </button>
        </div>
      </div>

      <div className="cs-card">
        <div className="cs-row"><h2>Blocklist</h2>
          <div className="wo-actions">
            {sel.size > 0 && (confirmUnblock ? (
              <>
                <span className="cs-sub">Unblock {sel.size} {sel.size === 1 ? "address" : "addresses"} everywhere?</span>
                <button type="button" className="cs-btn" onClick={() => setConfirmUnblock(false)}>Cancel</button>
                <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => unblock([...sel])}>Apply unblock</button>
              </>
            ) : (
              <button type="button" className="cs-btn" onClick={() => setConfirmUnblock(true)}>Unblock selected ({sel.size})</button>
            ))}
            <button type="button" className="cs-btn" onClick={load} aria-label="Refresh blocklist"><LuRefreshCw aria-hidden="true" /></button>
          </div></div>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr>
              <th><input type="checkbox" aria-label="Select all" checked={allSel}
                onChange={() => setSel(allSel ? new Set() : new Set(list.map((r) => r.ip)))} /></th>
              <th>IP / range</th><th>Source</th><th>Reason</th><th>Endpoints</th><th>Also denied on</th><th>By</th><th>Since</th><th>Expires</th><th aria-label="actions" />
            </tr></thead>
            <tbody>
              {list.map((r) => (
                <tr key={r.ip}>
                  <td><input type="checkbox" aria-label={`Select ${r.ip}`} checked={sel.has(r.ip)} onChange={() => toggle(r.ip)} /></td>
                  <td><button type="button" className="ip-link" onClick={() => onDrill(r.ip.split("/")[0])}>{r.ip}</button></td>
                  <td><span className={`cs-badge ${r.source === "auto-bot" ? "cs-badge-warning" : ""}`}>{r.source}</span></td>
                  <td className="wf-path" title={r.reason}>{r.reason || "—"}</td>
                  <td className="cs-sub" title={r.endpoint ? `${r.endpoint.enforced || 0}/${r.endpoint.targeted || 0} agents enforce it` : ""}>
                    {r.scope === "none" || !r.direction ? "—" : `${directionLabel(r.direction)} · ${r.scope_label}`}
                    {r.endpoint?.targeted ? ` · ${r.endpoint.enforced || 0}/${r.endpoint.targeted} enforced` : ""}
                    {r.attempts_24h ? ` · ${r.attempts_24h} dropped` : ""}</td>
                  <td className="cs-sub" title={(r.sites || []).join(", ")}>{(r.sites || []).length ? `${r.sites.length} site${r.sites.length === 1 ? "" : "s"}` : "—"}</td>
                  <td className="cs-sub">{r.created_by || "—"}</td>
                  <td className="cs-sub">{formatDateTime(r.created_at, { seconds: false })}</td>
                  <td className="cs-sub">{r.expires_at ? formatDateTime(r.expires_at, { seconds: false }) : "—"}</td>
                  <td><button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => unblock([r.ip])}>Unblock</button></td>
                </tr>
              ))}
              {list.length === 0 && (
                <tr><td colSpan={10}><div className="cs-empty">Nothing blocked. Add addresses above, or drill into any IP and block it from there.</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
        <p className="cs-sub">Unblock removes the address from the blocklist <b>and</b> from every site's deny list.
          For perimeter devices, open any address for ready-made Cisco ASA / FortiGate / PAN-OS / iptables rules.</p>
      </div>

      <div className="cs-card">
        <h2>Automatic response</h2>
        <p className="cs-lede">When enabled, the response engine watches bot, scanner and
          rate-limit evidence per source address and blocks repeat offenders on its own,
          raising an <code>AUTO-IP-BLOCK</code> alert in the SOC feed. Admin-only.</p>
        {pdraft && (
          <div className="wf-resp-grid">
            <label className="xdr-check">
              <input type="checkbox" checked={pdraft.auto_block_bots}
                onChange={(e) => setPdraft({ ...pdraft, auto_block_bots: e.target.checked })} />
              Automatically block bot-type sources
            </label>
            <label className="xdr-check">Threshold
              <input type="number" min="3" className="wf-resp-num" value={pdraft.bot_threshold}
                onChange={(e) => setPdraft({ ...pdraft, bot_threshold: Number(e.target.value) })} />
              events
            </label>
            <label className="xdr-check">within
              <input type="number" min="5" className="wf-resp-num" value={pdraft.window_minutes}
                onChange={(e) => setPdraft({ ...pdraft, window_minutes: Number(e.target.value) })} />
              minutes
            </label>
            <label className="xdr-check">
              <input type="checkbox" checked={pdraft.raise_alert}
                onChange={(e) => setPdraft({ ...pdraft, raise_alert: e.target.checked })} />
              Raise a SOC alert on each auto-block
            </label>
          </div>
        )}
        <div className="wf-modal-actions">
          <span className="cs-sub">{policyDirty ? "Unsaved changes" : policy?.updated_by ? `Last changed by ${policy.updated_by}` : ""}</span>
          <button type="button" className="cs-btn" disabled={!policyDirty} onClick={() => setPdraft(policy)}>Discard</button>
          <button type="button" className="cs-btn cs-btn-primary" disabled={!policyDirty} onClick={savePolicy}>Save policy</button>
        </div>
      </div>
    </>
  );
}

export default function WafPage() {
  // tab, window and the events table's filter/page live in the address, so
  // reload, Back and a shared link return to the same view
  const [view, setView] = useUrlFilters({ tab: "overview", hours: 24, evpage: 1, kind: "" });
  const tab = view.tab;
  const setTab = (t) => setView({ tab: t });
  const [drillIp, setDrillIp] = useState(null);
  const [drill, setDrill] = useState(null);     // {dim, value, siteId?}
  const [evOpen, setEvOpen] = useState(null);   // event row opened in the side panel
  const [routingSite, setRoutingSite] = useState(null);
  const [certs, setCerts] = useState([]);
  const [certFocus, setCertFocus] = useState(null);
  const hours = view.hours;
  const setHours = (h) => setView({ hours: h });
  const [ov, setOv] = useState(null);
  const [err, setErr] = useState(null);
  const [drawer, setDrawer] = useState(null); // "add" | {site}
  const [editSite, setEditSite] = useState(null);   // v9.0 site editor (edit)
  const [depSite, setDepSite] = useState(null);     // v9.0 per-gateway deployment panel
  const [certReq, setCertReq] = useState(null);     // v9.0 "Request a new certificate" from the editor {site}
  const [delSite, setDelSite] = useState(null);
  const [pageMsg, setPageMsg] = useState(null);
  const [events, setEvents] = useState({ total: 0, events: [] });
  const evPage = Math.max(1, view.evpage);
  const evKind = view.kind;

  // v9.14: which gateways serve each site
  const [siteGw, setSiteGw] = useState(null);
  const [gwSite, setGwSite] = useState(null);
  const loadSiteGw = useCallback(() => api.get("/waf/sites/gateways", { skipGlobalLoader: true })
    .then((r) => { const d = r.data?.data; setSiteGw(d && d.sites && Array.isArray(d.groups) ? d : null); }).catch(() => setSiteGw(null)), []);
  const load = useCallback(async () => {
    try {
      const r = await api.get("/waf/overview", { params: { hours }, skipGlobalLoader: true });
      setOv(r.data?.data); setErr(null);
      api.get("/waf/certificates", { skipGlobalLoader: true }).then((c) => setCerts(c.data?.data || [])).catch(() => {});
      loadSiteGw();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [hours, loadSiteGw]);
  const loadEvents = useCallback(async (page = evPage, kind = evKind) => {
    const params = { page, page_size: 12 };
    if (kind) params.kind = kind;
    const r = await api.get("/waf/events", { params, skipGlobalLoader: true });
    setEvents(r.data?.data || { total: 0, events: [] });
  }, [evPage, evKind]);

  useEffect(() => { load(); loadEvents(); }, [load, loadEvents]);
  useEffect(() => {
    const t = setInterval(() => { load(); loadEvents(); }, REFRESH_MS);
    return () => clearInterval(t);
  }, [load, loadEvents]);

  const k = ov?.kpis;
  const timeline = (ov?.timeline || []).map((p) => ({
    ...p, label: formatChartTime(p.hour),
  }));

  return (
    <div className="cs-page wf-page">
      <div className="cs-head">
        <div>
          <h1><LuBrickWall aria-hidden="true" /> Web Application Firewall</h1>
          <p className="cs-lede">Protected applications, managed rule sets and attack analytics —
            onboard a site, pick its mode, and tune each protection's action.</p>
        </div>
        <div className="cs-filters">
          {tab === "overview" && (
            <>
              <select aria-label="Window" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                <option value={1}>Last hour</option>
                <option value={24}>Last 24 h</option>
                <option value={168}>Last 7 days</option>
              </select>
              <button type="button" className="cs-btn" onClick={() => { load(); loadEvents(); }}>
                <LuRefreshCw aria-hidden="true" /> Refresh
              </button>
              <button type="button" className="cs-btn cs-btn-primary" onClick={() => setDrawer("add")}>
                <LuPlus aria-hidden="true" /> Protect a site
              </button>
            </>
          )}
        </div>
      </div>

      <div className="wf-tabs" role="tablist" aria-label="WAF views">
        <button type="button" role="tab" aria-selected={tab === "overview"}
          className={`wf-tab ${tab === "overview" ? "active" : ""}`}
          onClick={() => setTab("overview")}>
          <LuBrickWall aria-hidden="true" /> Protection overview
        </button>
        <button type="button" role="tab" aria-selected={tab === "traffic"}
          className={`wf-tab ${tab === "traffic" ? "active" : ""}`}
          onClick={() => setTab("traffic")}>
          <LuChartArea aria-hidden="true" /> Analytics
        </button>
        <button type="button" role="tab" aria-selected={tab === "proxy"}
          className={`wf-tab ${tab === "proxy" ? "active" : ""}`}
          onClick={() => setTab("proxy")}>
          <LuCloud aria-hidden="true" /> Proxy
        </button>
        <button type="button" role="tab" aria-selected={tab === "redirects"}
          className={`wf-tab ${tab === "redirects" ? "active" : ""}`}
          onClick={() => setTab("redirects")}>
          <LuArrowRightLeft aria-hidden="true" /> Redirect rules
        </button>
        <button type="button" role="tab" aria-selected={tab === "url"}
          className={`wf-tab ${tab === "url" ? "active" : ""}`}
          onClick={() => setTab("url")}>
          <LuScanSearch aria-hidden="true" /> URL detection
        </button>
        <button type="button" role="tab" aria-selected={tab === "response"}
          className={`wf-tab ${tab === "response" ? "active" : ""}`}
          onClick={() => setTab("response")}>
          <LuShieldBan aria-hidden="true" /> Response &amp; blocklist
        </button>
        <button type="button" role="tab" aria-selected={tab === "blocking"}
          className={`wf-tab ${tab === "blocking" ? "active" : ""}`}
          onClick={() => setTab("blocking")}>
          <LuLock aria-hidden="true" /> Blocking
        </button>
        <button type="button" role="tab" aria-selected={tab === "certs"}
          className={`wf-tab ${tab === "certs" ? "active" : ""}`}
          onClick={() => { setCertFocus(null); setTab("certs"); }}>
          <LuLock aria-hidden="true" /> Certificates
        </button>
        <button type="button" role="tab" aria-selected={tab === "gateways"}
          className={`wf-tab ${tab === "gateways" ? "active" : ""}`}
          onClick={() => setTab("gateways")}>
          <LuServerCog aria-hidden="true" /> Gateways
        </button>
        <button type="button" role="tab" aria-selected={tab === "logs"}
          className={`wf-tab ${tab === "logs" ? "active" : ""}`}
          onClick={() => setTab("logs")}>
          <LuScrollText aria-hidden="true" /> Logs
        </button>
        <button type="button" role="tab" aria-selected={tab === "admin"}
          className={`wf-tab ${tab === "admin" ? "active" : ""}`}
          onClick={() => setTab("admin")}>
          <LuServerCog aria-hidden="true" /> Admin
        </button>
      </div>
      {tab === "admin" && <WafAdminTab />}

      {tab === "url" && <UrlCheckTab />}
      {tab === "proxy" && <WafProxyTab onPolicy={(siteId) => {
        const s = (ov?.sites || []).find((x) => x.id === siteId);
        if (s) setDrawer({ site: s }); else load().then(() => { const t = (ov?.sites || []).find((x) => x.id === siteId); if (t) setDrawer({ site: t }); });
      }} />}
      {tab === "redirects" && <WafRedirectsTab sites={ov?.sites || []} />}
      {tab === "response" && <ResponseTab onDrill={setDrillIp} />}
      {tab === "blocking" && <WafBlockingTab onDrill={setDrillIp} />}
      {tab === "certs" && <WafCertsTab key={certFocus ?? "all"} sites={ov?.sites || []} focusSite={certFocus} />}
      {tab === "gateways" && <WafGatewaysTab />}
      {tab === "traffic" && <WafAnalyticsTab onDrill={(dim, value) => setDrill({ dim, value })} />}
      {tab === "logs" && <WafLogsTab />}

      {tab === "overview" && (<>
      {err && <div className="cs-msg cs-msg-err">WAF feed error: {String(err)}</div>}
      {pageMsg && <div className="cs-msg cs-msg-ok" role="status">{pageMsg}</div>}
      <GatewayBanner alerts={ov?.gateway_alerts} onTab={setTab} />
      <WafConfigWarnings scope="overview" />

      <div className="xdr-kpis">
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k?.sites ?? "—"}</span><span className="cs-sub">Protected sites</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-in">{k?.enforcing ?? "—"}</span><span className="cs-sub">Enforcing</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k?.events?.toLocaleString() ?? "—"}</span><span className="cs-sub">Attack events</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n xdr-deny">{k?.blocked?.toLocaleString() ?? "—"}</span><span className="cs-sub">Blocked</span></div>
        <div className="cs-card xdr-kpi"><span className="xdr-kpi-n">{k ? `${k.block_rate_pct}%` : "—"}</span><span className="cs-sub">Block rate</span></div>
      </div>

      <div className="cs-card">
        <div className="cs-row"><h2>Attack traffic</h2><span className="cs-sub">last {hours} h</span></div>
        {timeline.length === 0 ? <div className="cs-empty">No WAF events in this window.</div> : (
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={timeline} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
              <defs>
                <linearGradient id="wfAll" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--warning)" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="var(--warning)" stopOpacity={0.04} />
                </linearGradient>
                <linearGradient id="wfBlk" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--danger)" stopOpacity={0.55} />
                  <stop offset="100%" stopColor="var(--danger)" stopOpacity={0.05} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
              <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted)" }} interval="preserveStartEnd" />
              <YAxis tick={{ fontSize: 11, fill: "var(--muted)" }} allowDecimals={false} />
              <Tooltip contentStyle={{ fontSize: 12, background: "var(--surface)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" }} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="count" name="events" stroke="var(--warning)" fill="url(#wfAll)" strokeWidth={2} />
              <Area type="monotone" dataKey="blocked" name="blocked" stroke="var(--danger)" fill="url(#wfBlk)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>

      <div className="cs-table-wrap">
        <table className="cs-table">
          <caption className="wf-caption">Protected applications</caption>
          <thead><tr>
            <th>Application</th><th>Live</th><th>Gateways</th><th>Mode</th><th>TLS</th><th>Events</th><th>Blocked</th><th>Owner</th><th aria-label="actions" />
          </tr></thead>
          <tbody>
            {(ov?.sites || []).map((s) => (
              <tr key={s.id}>
                <td><strong>{s.name}</strong><div className="cs-sub">{s.hostname}{s.upstream ? ` → ${s.upstream}` : ""}</div></td>
                <td><LivePill dep={s.deployment} hostname={s.hostname} onClick={() => setDepSite(s)} /></td>
                <td>{siteGw ? <SiteGatewaysCell info={siteGw.sites[s.id]} hostname={s.hostname} onOpen={() => setGwSite(s)} /> : <span className="cs-sub">not known</span>}</td>
                <td><span className={`cs-badge ${s.mode === "enforce" ? "cs-badge-success" : s.mode === "monitor" ? "cs-badge-warning" : ""}`}>{MODE_LABEL[s.mode]}</span></td>
                <td>{(() => {
                  // the site's own certificate, else the library one the gateway uses for this name (e.g. a wildcard)
                  const c = certs.find((x) => x.site_id === s.id && x.status === "active")
                    || certs.filter((x) => ["active", "inactive"].includes(x.status) && x.has_key && (x.days_left ?? 0) >= 0
                      && certCovers(x.domains, s.hostname)).sort((a, b) => (b.days_left ?? 0) - (a.days_left ?? 0))[0];
                  if (!s.tls) return <span className="cs-sub">HTTP only</span>;
                  if (!c) return <button type="button" className="wo-pill wo-bad" style={{ border: "none", cursor: "pointer" }}
                    onClick={() => { setCertFocus(s.id); setTab("certs"); }}>no certificate</button>;
                  return <span className={`wo-pill ${daysTone(c.days_left)}`} title={`${c.issuer} · ${c.domains.join(", ")}${c.site_id !== s.id ? " · shared from the certificate library" : ""}`}>{c.days_left} days</span>;
                })()}</td>
                <td><button type="button" className="ip-link" title={`Drill into ${s.hostname}`}
                  onClick={() => setDrill({ dim: "site", value: String(s.id) })}>{s.events.toLocaleString()}</button></td>
                <td className={s.blocked ? "wf-danger" : ""}>{s.blocked.toLocaleString()}</td>
                <td>{s.owner || "—"}</td>
                <td><div className="wo-actions">
                  <button type="button" className="cs-btn" onClick={() => setEditSite(s)} aria-label={`Edit ${s.hostname}`}>Edit</button>
                  <button type="button" className="cs-btn" onClick={() => setDrawer({ site: s })}>Policy</button>
                  <button type="button" className="cs-btn" onClick={() => setRoutingSite(s)}>Routing</button>
                  <button type="button" className="cs-btn cs-btn-danger" title={`Stop protecting ${s.hostname}`}
                    onClick={() => setDelSite(s)}>Delete</button>
                </div></td>
              </tr>
            ))}
            {(ov?.sites || []).length === 0 && (
              <tr><td colSpan={9}><div className="cs-empty">No sites protected yet — onboard the first one.</div></td></tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="cs-grid">
        <TopList title="Attack categories" rows={ov?.by_kind} keyName="kind"
          onItem={(v) => setDrill({ dim: "kind", value: v })} />
        <TopList title="Source countries" rows={ov?.by_country} keyName="country" reason={ov?.unknown_country_reason}
          onItem={(v) => setDrill({ dim: "country", value: v })} />
        <TopList title="Top attacking IPs" rows={ov?.top_ips} keyName="ip"
          onItem={(v) => setDrill({ dim: "ip", value: v })} />
      </div>

      <div className="cs-card">
        <div className="cs-row">
          <h2>Attack log</h2>
          <div className="cs-filters">
            <select aria-label="Category" value={evKind}
              onChange={(e) => setView({ kind: e.target.value, evpage: 1 })}>
              <option value="">All categories</option>
              {Object.entries(KIND_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
            <span className="cs-pager">
              <button type="button" className="cs-btn" disabled={evPage <= 1}
                onClick={() => setView({ evpage: evPage - 1 })}>‹</button>
              {evPage} / {Math.max(1, Math.ceil(events.total / 12))}
              <button type="button" className="cs-btn" disabled={evPage >= Math.ceil(events.total / 12)}
                onClick={() => setView({ evpage: evPage + 1 })}>›</button>
            </span>
          </div>
        </div>
        <div className="cs-table-wrap">
          <table className="cs-table">
            <thead><tr><th>When</th><th>Site</th><th>Category</th><th>Action</th><th>Source</th><th>Request</th></tr></thead>
            <tbody>
              {events.events.map((e) => (
                <tr key={e.id} className="wf-hist-row" onClick={() => setEvOpen(e)} title="Open event details">
                  <td className="cs-sub">{formatDateTime(e.timestamp, { seconds: false })}</td>
                  <td>{e.hostname}</td>
                  <td><button type="button" className="ip-link" onClick={(ev) => { ev.stopPropagation(); setDrill({ dim: "kind", value: e.rule_kind }); }}>
                    {KIND_LABEL[e.rule_kind] || e.rule_kind}</button></td>
                  <td><span className={`cs-badge ${e.action === "block" ? "cs-badge-danger" : e.action === "challenge" ? "cs-badge-warning" : ""}`}>{e.action}</span></td>
                  <td>
                    <button type="button" className="ip-link" title={`Drill into ${e.src_ip}`}
                      onClick={(ev) => { ev.stopPropagation(); setDrill({ dim: "ip", value: e.src_ip }); }}>{e.src_ip}</button>{" "}
                    <button type="button" className="ip-link cs-sub" title={`Drill into ${countryText(e.src_country)}`}
                      onClick={(ev) => { ev.stopPropagation(); setDrill({ dim: "country", value: isUnknownCountry(e.src_country) ? UNKNOWN_COUNTRY : e.src_country }); }}>
                      <CountryLabel code={e.src_country} compact /></button>
                  </td>
                  <td className="wf-path" title={e.path}><span className="cs-sub">{e.method}</span> {e.path}</td>
                </tr>
              ))}
              {events.events.length === 0 && (
                <tr><td colSpan={6}><div className="cs-empty">No events match this filter.</div></td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      </>)}

      {drawer === "add" && (
        <SiteEditor onClose={() => setDrawer(null)} onSaved={() => load()}
          onRequestCert={({ site }) => setCertReq({ site })} />
      )}
      {editSite && (
        <SiteEditor key={editSite.id} site={editSite} onClose={() => setEditSite(null)} onSaved={() => load()}
          onRouting={(s) => { setEditSite(null); setRoutingSite(s); }}
          onRequestCert={({ site }) => setCertReq({ site })} />
      )}
      {depSite && <DeploymentPanel site={depSite} onClose={() => setDepSite(null)} onTab={(t) => { setCertFocus(null); setTab(t); }} />}
      {certReq && (
        <AddCertDrawer sites={[...(ov?.sites || []).filter((x) => x.id !== certReq.site.id), certReq.site]}
          initialSite={certReq.site.id} initialMode="acme" initialDomains={certReq.site.hostname}
          onClose={() => setCertReq(null)} onDone={() => load()} />
      )}
      {drawer && drawer !== "add" && (
        <PolicyDrawer site={drawer.site} onClose={() => setDrawer(null)} onChanged={load} onEvent={setEvOpen}
          onDeleteSite={(site) => setDelSite(site)}
          onEditSite={(site) => { const full = (ov?.sites || []).find((x) => x.id === site.id) || site; setEditSite(full); }} />
      )}
      {delSite && (
        <SiteDeleteDialog site={delSite} onClose={() => setDelSite(null)}
          onDeleted={(m) => { setDelSite(null); setDrawer(null); setPageMsg(m); setTimeout(() => setPageMsg(null), 6000); load(); loadEvents(); }} />
      )}
      {drill && (
        <WafDrill dim={drill.dim} value={drill.value} siteId={drill.siteId ?? null}
          hours={Math.max(hours, 168)}
          onClose={() => setDrill(null)}
          onPivot={(dim, value) => setDrill({ dim, value })}
          onDrillIp={setDrillIp}
          onEvent={setEvOpen}
          onChanged={() => { load(); loadEvents(); }} />
      )}
      {evOpen && (
        <WafEventPanel event={evOpen} onClose={() => setEvOpen(null)}
          onDrill={(dim, value) => { setEvOpen(null); setDrill({ dim, value }); }}
          onDrillIp={(ip) => { setEvOpen(null); setDrillIp(ip); }}
          onChanged={() => { load(); loadEvents(); }} />
      )}
      {routingSite && <WafRouting site={routingSite} onClose={() => setRoutingSite(null)} />}
      {gwSite && siteGw && <SiteGateways site={gwSite} data={siteGw} canWrite onClose={() => setGwSite(null)} onSaved={loadSiteGw} />}
      {drillIp && <IpDrillDown ip={drillIp} onClose={() => setDrillIp(null)} />}
    </div>
  );
}
