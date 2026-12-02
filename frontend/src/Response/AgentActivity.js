/*
 * AgentActivity (v9.5) — Agents → full view → Activity.
 *
 * The agent's telemetry grouped by kind (processes, network connections, DNS lookups, files, logins,
 * USB devices) and, inside each kind, "same kind of events" folded into one group (same process,
 * same remote address + port, same DNS name, same file, same user + source, same USB device).
 * A click on a group expands it: counts per action / user / pid / process and the newest events;
 * a click on an event shows every field the agent sent. Every group has Allow (an allowlist entry for
 * this agent, counted before Save) and Block (software / IP / domain / deny list — each with its
 * in-page confirmation); process events keep Kill and Trace.
 *
 *   GET /agents/{name}/activity?hours=           GET /agents/{name}/activity/events?category=&<key>
 */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  LuChevronDown, LuChevronRight, LuCpu, LuFile, LuGlobe, LuKeyRound, LuNetwork, LuRefreshCw, LuShieldBan,
  LuShieldCheck, LuUsb,
} from "react-icons/lu";

import api from "../api/api";
import AllowlistDrawer from "../Events/Allowlist/AllowlistDrawer";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, EXPIRY_OPTIONS } from "./BlockOptions";
import { BlockSoftwareMenu, DenyListButtons } from "../Xdr/DesktopDrillDown";
import KillProcessButton from "./KillProcess";
import { TraceButton } from "./TraceDrawer";
import ActionHistory from "./ActionHistory";
import IsolateButton from "../Edr/IsolateButton";
import QuarantineButton from "../Edr/QuarantineButton";
import { DisableButton } from "./DisablePermanently";   // v9.27.0
import { when } from "./Enforcement";
import "./ResponseActions.css";
import "./BlockOptions.css";
import "./AgentActivity.css";

const Q = { skipGlobalLoader: true };
export const CAT_ICON = { process: LuCpu, network: LuNetwork, dns: LuGlobe, file: LuFile, authentication: LuKeyRound, usb: LuUsb };
const KEY_FIELDS = ["name", "exe", "ip", "port", "transport", "direction", "query", "path", "user", "src", "outcome", "vendor", "model", "serial"];
const errText = (e) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || String(e);

/** query parameters naming one group (null / "" → omitted = "empty" on the server) */
export function keyParams(key) {
  const out = {};
  KEY_FIELDS.forEach((k) => { if (key && key[k] !== null && key[k] !== undefined && key[k] !== "") out[k] = key[k]; });
  return out;
}

/** groups whose title / subtitle / users / processes contain the filter text */
export function filterGroups(groups, q) {
  const t = String(q || "").trim().toLowerCase();
  if (!t) return groups || [];
  return (groups || []).filter((g) => [g.title, g.subtitle, ...(g.users || []), ...(g.processes || []), ...(g.actions_seen || [])]
    .some((x) => String(x || "").toLowerCase().includes(t)));
}

const fmtN = (n) => (n == null ? "—" : Number(n).toLocaleString("en-IN"));
const fmtB = (n) => {
  if (!n) return null;
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
};

function GroupMeta({ cat, g }) {
  const bits = [];
  if (cat === "process") {
    if (g.pids) bits.push(`${g.pids} pid${g.pids === 1 ? "" : "s"}`);
    if (g.users?.length) bits.push(`user ${g.users.slice(0, 3).join(", ")}${g.users.length > 3 ? "…" : ""}`);
  } else if (cat === "network" || cat === "dns") {
    if (g.processes?.length) bits.push(`by ${g.processes.slice(0, 3).join(", ")}${g.processes.length > 3 ? "…" : ""}`);
    if (g.bytes_sent || g.bytes_recv) bits.push(`${fmtB(g.bytes_sent) || "0 B"} out · ${fmtB(g.bytes_recv) || "0 B"} in`);
    if (g.private === false) bits.push("internet");
  } else if (cat === "file") {
    if (g.users?.length) bits.push(`by ${g.users.slice(0, 3).join(", ")}`);
  } else if (cat === "authentication") {
    if (g.methods?.length) bits.push(g.methods.join(", "));
    if (g.reasons?.length) bits.push(g.reasons.slice(0, 2).join(", "));
  } else if (cat === "usb") {
    if (g.files) bits.push(`${g.files} file${g.files === 1 ? "" : "s"}`);
    if (g.bytes) bits.push(fmtB(g.bytes));
  }
  if (g.actions_seen?.length) bits.push(g.actions_seen.join(" · "));
  return bits.length ? <span className="aa-meta">{bits.join(" · ")}</span> : null;
}

/** The fields of one event as a key / value list (nulls left out). */
function EventFields({ row }) {
  const entries = Object.entries(row).filter(([k, v]) => v !== null && v !== undefined && v !== "" && k !== "create_time");
  return (
    <dl className="aa-fields">
      {entries.map(([k, v]) => (<React.Fragment key={k}><dt>{k.replace(/_/g, " ")}</dt>
        <dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></React.Fragment>))}
    </dl>
  );
}

function eventLine(cat, r) {
  if (cat === "process") return [r.pid != null ? `pid ${r.pid}` : null, r.user, r.command_line].filter(Boolean).join(" · ");
  if (cat === "network" || cat === "dns") return [r.dns_query, `${r.src} → ${r.dst}`, r.status, r.process_name].filter(Boolean).join(" · ");
  if (cat === "file") return [r.path, r.user, r.size != null ? fmtB(r.size) : null].filter(Boolean).join(" · ");
  if (cat === "authentication") return [r.user, r.src && `from ${r.src}`, r.method, r.reason].filter(Boolean).join(" · ");
  return [r.mount, r.path, r.bytes ? fmtB(r.bytes) : null].filter(Boolean).join(" · ");
}

/** Expanded group: facets + newest events (each expandable) with Kill / Trace on process rows. */
function GroupDrill({ agentName, cat, g, hours, onMsg }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [open, setOpen] = useState(null);
  const load = useCallback(() => {
    setErr(null);
    api.get(`/agents/${encodeURIComponent(agentName)}/activity/events`, { ...Q, params: { category: cat, hours, limit: 100, ...keyParams(g.key) } })
      .then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [agentName, cat, g.key, hours]);
  useEffect(() => { load(); }, [load]);
  if (err) return <div className="cs-msg cs-msg-err">{err}</div>;
  if (!d) return <div className="cs-sub aa-pad" role="status">Loading the events of this group…</div>;
  return (
    <div className="aa-drill">
      <div className="aa-facets">
        {Object.entries(d.facets || {}).filter(([, v]) => v.length).map(([name, vals]) => (
          <div className="aa-facet" key={name}><span className="aa-facet-name">{name}</span>
            {vals.map((v) => <span className="aa-chip" key={`${name}-${v.value}`}>{v.value ?? "—"} <b>{fmtN(v.events)}</b></span>)}</div>
        ))}
      </div>
      <div className="cs-sub">{fmtN(d.events)} event{d.events === 1 ? "" : "s"} in the window{d.events > d.rows.length ? ` — the newest ${d.rows.length} below` : ""}.</div>
      <ul className="aa-events" aria-label={`Events of ${g.title}`}>
        {d.rows.map((r) => (
          <li key={r.id} className={`aa-ev sev-${String(r.severity || "").toLowerCase()}`}>
            <div className="aa-ev-row">
              <button type="button" className="aa-ev-btn" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
                {open === r.id ? <LuChevronDown aria-hidden="true" /> : <LuChevronRight aria-hidden="true" />}
                <span className="aa-ev-when">{when(r.timestamp)}</span>
                <span className="aa-ev-action">{r.action}</span>
                <span className="aa-ev-line">{eventLine(cat, r)}</span>
              </button>
              {cat === "process" && r.pid != null && (
                <span className="ra-actions">
                  <TraceButton size="sm" agentName={agentName} pid={r.pid} createTime={r.create_time || undefined} processName={r.process_name || g.title} />
                  <KillProcessButton size="sm" agentName={agentName} pid={r.pid} createTime={r.create_time || undefined}
                    processName={r.process_name || g.title} path={r.process_executable} sha256={r.sha256} onDone={onMsg} />
                </span>)}
            </div>
            {open === r.id && <EventFields row={r} />}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Block an address (inbound / outbound, scope, expiry) — in-page confirmation, then POST /response/block. */
function BlockIp({ ip, title, onDone, onCancel }) {
  const [opts, setOpts] = useState(DEFAULT_BLOCK);
  const [exp, setExp] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/block", { ip, reason: reason || `blocked from agent activity (${title})`, ...blockBody(opts),
        ...(exp ? { expires_hours: Number(exp) } : {}) }, Q);
      onDone(r.data?.message || `${ip} blocked`);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <div className="ra-confirm aa-confirm" role="group" aria-label={`Block ${ip}`}>
      <strong className="ra-confirm-title">Block {ip}?</strong>
      <BlockOptions value={opts} onChange={setOpts} />
      <label className="aa-inline">Expires <select value={exp} onChange={(e) => setExp(e.target.value)} aria-label="Expires">
        {EXPIRY_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Reason (optional)" aria-label="Reason" maxLength={500} />
      {err && <span className="ipd-err">{err}</span>}
      <div className="bo-actions">
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy || !blockValid(opts)}>{busy ? "Blocking…" : "Apply"}</button>
      </div>
    </div>
  );
}

/** Add a domain to the deny list (threat policy engine) — in-page confirmation. */
function BlockDomain({ domain, agentName, onDone, onCancel }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const apply = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/response/deny-list", { type: "domain", value: domain, agent_name: agentName, reason: "blocked from agent activity" }, Q);
      onDone(r.data?.message || `${domain} added to the deny list`);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };
  return (
    <div className="ra-confirm aa-confirm" role="group" aria-label={`Block ${domain}`}>
      <strong className="ra-confirm-title">Add {domain} to the deny list?</strong>
      <span className="ra-hint">Hands the domain to the threat policy engine; when that module is not installed the console says so.</span>
      {err && <span className="ipd-err">{err}</span>}
      <div className="bo-actions">
        <button type="button" className="cs-btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="cs-btn cs-btn-danger" onClick={apply} disabled={busy}>{busy ? "Adding…" : "Apply"}</button>
      </div>
    </div>
  );
}

function GroupActions({ agentName, agentGroup, cat, g, onAllow, onMsg }) {
  const [ask, setAsk] = useState(null);
  const b = g.actions?.block;
  const done = (m) => { setAsk(null); onMsg(m); };
  return (
    <div className="aa-actions">
      <div className="ra-actions">
        <button type="button" className="cs-btn ra-btn-sm" onClick={() => onAllow(g)}><LuShieldCheck aria-hidden="true" /> Allow…</button>
        {b?.kind === "software" && <BlockSoftwareMenu agentName={agentName} group={agentGroup}
          ident={{ name: b.name, path: b.path, sha256: b.sha256 }} onDone={onMsg} />}
        {b?.kind === "software" && <DisableButton agentName={agentName} path={b.path} onMsg={onMsg} />}
        {b?.kind === "ip" && !ask && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk("ip")}>
          <LuShieldBan aria-hidden="true" /> Block {b.ip}</button>}
        {b?.kind === "domain" && !ask && <button type="button" className="cs-btn cs-btn-danger ra-btn-sm" onClick={() => setAsk("domain")}>
          <LuShieldBan aria-hidden="true" /> Block domain</button>}
        {b?.kind === "deny" && <DenyListButtons agentName={agentName} sha256={b.sha256} path={b.path} onDone={onMsg} />}
        {cat === "file" && g.key?.path && <QuarantineButton agentName={agentName} path={g.key.path} onMsg={onMsg} />}
        {!b && cat === "usb" && <span className="cs-sub">USB devices cannot be blocked from the console yet (no agent command for it).</span>}
      </div>
      {ask === "ip" && <BlockIp ip={b.ip} title={g.title} onDone={done} onCancel={() => setAsk(null)} />}
      {ask === "domain" && <BlockDomain domain={b.domain} agentName={agentName} onDone={done} onCancel={() => setAsk(null)} />}
    </div>
  );
}

export default function AgentActivity({ agentName, agentGroup }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [q, setQ] = useState("");
  const [cat, setCat] = useState(null);
  const [open, setOpen] = useState(null);           // "<cat>|<index>"
  const [allow, setAllow] = useState(null);         // {group, cat}
  const [options, setOptions] = useState(null);
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setErr(null);
    api.get(`/agents/${encodeURIComponent(agentName)}/activity`, { ...Q, params: { hours } })
      .then((r) => setD(r.data?.data)).catch((e) => setErr(errText(e)));
  }, [agentName, hours]);
  useEffect(() => { load(); }, [load, tick]);

  const cats = useMemo(() => (d?.categories || []), [d]);
  const current = cats.find((c) => c.key === cat) || cats.find((c) => c.events > 0) || cats[0];
  const groups = filterGroups(current?.groups, q);
  const total = cats.reduce((n, c) => n + c.events, 0);

  const startAllow = async (g) => {
    setAllow({ g, cat: current.key });
    if (!options) {
      try { const r = await api.get("/events/allowlist/options", Q); setOptions(r.data?.data || {}); }
      catch (e) { setErr(errText(e)); setAllow(null); }
    }
  };
  const onMsg = (m) => { setMsg(m); setTick((t) => t + 1); };

  return (
    <section className="aa" aria-label={`Activity on ${agentName}`}>
      <div className="ra-procs-head">
        <div className="services-title">
          <span className="services-title-icon" aria-hidden="true" />
          <span className="services-title-text">Activity<em>grouped by kind · click a group to drill down · Allow or Block</em></span>
          {d && <span className="services-count">{fmtN(total)}</span>}
        </div>
        <div className="cs-filters">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter groups…" aria-label="Filter groups" />
          <select value={hours} onChange={(e) => { setHours(Number(e.target.value)); setOpen(null); }} aria-label="Window">
            {[1, 6, 24, 168, 720].map((h) => <option key={h} value={h}>{h < 24 ? `${h} h` : `${h / 24} d`}</option>)}
          </select>
          <button type="button" className="cs-btn" onClick={() => setTick((t) => t + 1)}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          <IsolateButton agentName={agentName} onMsg={onMsg} />
        </div>
      </div>
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {err && <div className="cs-msg cs-msg-err">{err}</div>}
      {!d && !err && <div className="cs-sub aa-pad" role="status">Loading activity…</div>}
      {d && (
        <>
          <div className="aa-cats" role="tablist" aria-label="Kinds of activity">
            {cats.map((c) => {
              const Icon = CAT_ICON[c.key] || LuCpu;
              return (
                <button type="button" role="tab" key={c.key} aria-selected={current?.key === c.key}
                  className={`aa-cat${c.events ? "" : " is-empty"}`} onClick={() => { setCat(c.key); setOpen(null); }}>
                  <Icon aria-hidden="true" /><span>{c.label}</span>
                  <b>{fmtN(c.events)}</b>{c.groups_total > 0 && <small>{fmtN(c.groups_total)} group{c.groups_total === 1 ? "" : "s"}</small>}
                </button>);
            })}
          </div>
          {total === 0 && <div className="cs-empty">No event from {agentName} in the last {hours < 24 ? `${hours} h` : `${hours / 24} days`}.
            Processes, connections, files, logins and USB devices appear here as the agent reports them.</div>}
          {current && current.events > 0 && (
            <ul className="aa-groups" role="tabpanel" aria-label={current.label}>
              {groups.length === 0 && <li className="cs-empty">No group matches “{q}”.</li>}
              {groups.map((g, i) => {
                const id = `${current.key}|${g.title}|${g.subtitle}|${i}`;
                const isOpen = open === id;
                return (
                  <li key={id} className={`aa-group${isOpen ? " is-open" : ""}${g.high ? " has-high" : ""}`}>
                    <button type="button" className="aa-group-head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : id)}>
                      {isOpen ? <LuChevronDown aria-hidden="true" /> : <LuChevronRight aria-hidden="true" />}
                      <span className="aa-group-id"><strong>{g.title}</strong>{g.subtitle && <code>{g.subtitle}</code>}
                        <GroupMeta cat={current.key} g={g} /></span>
                      <span className="aa-group-nums">
                        <b className="aa-count">{fmtN(g.events)}</b>
                        {g.high > 0 && <span className="cs-badge cs-badge-danger">{g.high} high</span>}
                        {g.ioc && <span className="cs-badge cs-badge-danger" title="indicator match">IOC</span>}
                        <span className="aa-when">{when(g.last_seen)}</span>
                      </span>
                    </button>
                    {isOpen && (
                      <div className="aa-group-body">
                        <GroupActions agentName={agentName} agentGroup={agentGroup} cat={current.key} g={g} onAllow={startAllow} onMsg={onMsg} />
                        <GroupDrill agentName={agentName} cat={current.key} g={g} hours={hours} onMsg={onMsg} />
                      </div>)}
                  </li>);
              })}
              {current.truncated && <li className="cs-sub aa-pad">The {current.groups.length} most recent groups of {fmtN(current.groups_total)} are listed — shorten the window or filter.</li>}
            </ul>
          )}
        </>
      )}
      {allow && options && (
        <AllowlistDrawer mode="event" options={options} context={{ alert: { agent_name: agentName }, agent_group: agentGroup }}
          initial={{ name: `Allow ${allow.g.title} on ${agentName}`.slice(0, 255), reason: "", kind: "allowlist", action: "mute",
            scope: "agents", scope_agents: [agentName], matchers: allow.g.actions?.allow || {} }}
          onClose={() => setAllow(null)} onSaved={() => { setAllow(null); onMsg(`Allowlist entry saved for ${allow.g.title}`); }} />)}
      <ActionHistory agentName={agentName} compact refreshKey={tick} />
    </section>
  );
}
