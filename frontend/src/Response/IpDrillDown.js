import React, { useCallback, useEffect, useState } from "react";
import { LuX, LuShieldBan, LuShieldCheck, LuCopy, LuCrosshair, LuPencil, LuRefreshCw, LuArrowLeft } from "react-icons/lu";

import api from "../api/api";
import { copyText } from "../utils/clipboard";
import BlockOptions, { DEFAULT_BLOCK, blockBody, blockValid, directionLabel, resetTargetsCache } from "./BlockOptions";
import { EnforcementList, AttemptsChart, enfSummaryText } from "./Enforcement";
import SoftwareBlockDialog from "./SoftwareBlockDialog";
import KillProcessButton from "./KillProcess";
import { TraceButton } from "./TraceDrawer";
import "./ResponseActions.css";
import DrillHost from "../Xdr/DrillHost";
import { DesktopLink, PortLink, PortList, SubnetLink } from "./EntityLink";   // v9.3
import "./IpDrillDown.css";
import Drawer from "../components/Drawer/Drawer";
import "./BlockOptions.css";

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
const when = (iso) => (iso ? new Date(iso).toLocaleString("en-IN",
  { dateStyle: "medium", timeStyle: "short" }) : "—");

/**
 * IpDrillDown — the threat-hunting drawer. Open it with any IP and it pivots
 * through everything the platform knows: the processes that talked to it
 * (with hashes and command lines), files changed on those agents during the
 * connection window, WAF hits, AI flows and firewall verdicts — with Block /
 * Unblock (direction + scope, enforced on the endpoint agents since v8.8),
 * per-agent enforcement, the attempts the agents' firewalls dropped, and
 * pivots to the process and the country (back button returns here).
 */
export default function IpDrillDown({ ip, onClose }) {
  return <DrillHost initial={{ type: "ip", ip }} onClose={onClose} />;
}

export function IpDrillDownView({ ip, onClose, onPivot, onBack }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [fw, setFw] = useState(null);       // firewall command vendors
  const [copied, setCopied] = useState("");
  const [mode, setMode] = useState(null);   // null | "block" | "edit" | "unblock"
  const [opts, setOpts] = useState(DEFAULT_BLOCK);
  const [reason, setReason] = useState("");
  const [onSites, setOnSites] = useState(true);
  const [msg, setMsg] = useState(null);
  const [swFor, setSwFor] = useState(null); // process to block as software

  const load = useCallback(() => {
    setD(null); setErr(null); setFw(null);
    api.get(`/response/ip/${encodeURIComponent(ip)}`, { params: { hours: 720 }, skipGlobalLoader: true })
      .then((r) => setD(r.data?.data))
      .catch((e) => setErr(e?.response?.data?.detail || e.message));
  }, [ip]);
  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape" && !swFor) onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, swFor]);

  const openMode = (m) => {
    setMode(m); setErr(null);
    if (m === "edit" && d?.endpoint) {
      setOpts({ direction: d.endpoint.direction, scope: d.endpoint.scope,
        scope_groups: d.endpoint.scope_groups || [], scope_agents: d.endpoint.scope_agents || [] });
    } else if (m === "block") {
      setOpts(DEFAULT_BLOCK); setReason("");
    }
  };

  const act = async (path) => {
    setBusy(true);
    try {
      const target = path === "unblock" ? (d?.endpoint?.entry || ip) : ip;
      const body = path === "block"
        ? { ip: mode === "edit" && d?.endpoint ? d.endpoint.entry : ip, reason: reason || "blocked from IP drill-down",
            deny_on_sites: mode === "edit" ? false : onSites, ...blockBody(opts) }
        : { ip: target };
      const r = await api.post(`/response/${path}`, body, { skipGlobalLoader: true });
      setErr(null); setMode(null); setMsg(r.data?.message || null);
      resetTargetsCache();
      load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const resync = async () => {
    setBusy(true);
    try {
      const r = await api.post("/response/endpoint/push", {}, { skipGlobalLoader: true });
      setMsg(r.data?.message); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  const loadFw = async () => {
    const r = await api.get("/response/firewall-commands", { params: { ip }, skipGlobalLoader: true });
    setFw(r.data?.data?.vendors || []);
  };
  const copy = async (id, text) => {
    if (await copyText(text)) { setCopied(id); setTimeout(() => setCopied(""), 1500); }
  };

  const threat = d && (Object.keys(d.firewall).length || d.waf_events.length ||
    d.ai_flows.some((f) => !f.sanctioned));

  return (
    <>
    <Drawer className="ipd" label={`Drill-down for ${ip}`} onClose={onClose}>
        <header className="ipd-head">
          <div className="ipd-id">
            {onBack ? (
              <button type="button" className="ipd-close" onClick={onBack} aria-label="Back"><LuArrowLeft aria-hidden="true" /></button>
            ) : <LuCrosshair aria-hidden="true" />}
            <div>
              <strong className="ipd-ip">{ip}</strong>
              <span className="ipd-sub">
                {d ? (d.geo.city ? `${d.geo.city}, ` : "") : "…"}
                {d && d.geo.country && onPivot ? (
                  <button type="button" className="ipd-link" onClick={() => onPivot({ type: "country", cc: d.geo.country })}
                    title={`Drill into everything seen from ${d.geo.country}`}>{d.geo.country}</button>
                ) : d ? (d.geo.country || (!d.geo.city ? "location unknown" : "")) : ""}
                {threat ? " · threat indicators present" : ""}
                {d?.subnet && <> · in <SubnetLink cidr={d.subnet} onPivot={onPivot} /></>}
              </span>
            </div>
          </div>
          <div className="ipd-actions">
            <TraceButton ip={ip} label="Trace" title={`Trace everything seen for ${ip}: processes on agents, WAF hits, firewall verdicts, files`} />
            {d && (d.blocked ? (
              <>
                {d.endpoint && (
                  <button type="button" className="ipd-btn ipd-btn-plain" disabled={busy} onClick={() => openMode("edit")}
                    title="Change direction or scope"><LuPencil aria-hidden="true" /> Edit</button>
                )}
                <button type="button" className="ipd-btn ipd-btn-ok" disabled={busy} onClick={() => openMode("unblock")}>
                  <LuShieldCheck aria-hidden="true" /> Unblock
                </button>
              </>
            ) : (
              <button type="button" className="ipd-btn ipd-btn-danger" disabled={busy} onClick={() => openMode("block")}>
                <LuShieldBan aria-hidden="true" /> Block this IP
              </button>
            ))}
            <button type="button" className="ipd-close" onClick={onClose} aria-label="Close">
              <LuX aria-hidden="true" />
            </button>
          </div>
        </header>

        {(mode === "block" || mode === "edit") && (
          <section className="bo-panel" aria-label={mode === "edit" ? "Edit block" : "Block options"}>
            <h4>{mode === "edit" ? `Change how ${d?.endpoint?.entry || ip} is blocked` : `Block ${ip}`}</h4>
            <BlockOptions value={opts} onChange={setOpts} idPrefix="ipd" />
            {mode === "block" && (
              <>
                <div className="cs-field"><label htmlFor="ipd-reason">Reason (optional)</label>
                  <input id="ipd-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="SOC ticket, finding…" /></div>
                <label className="xdr-check"><input type="checkbox" checked={onSites} onChange={(e) => setOnSites(e.target.checked)} />
                  Also add to every protected WAF site's deny list</label>
              </>
            )}
            <div className="bo-actions">
              <span className="bo-hint">Agents in scope install the firewall rules within seconds; offline agents when they reconnect.</span>
              <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-danger" disabled={busy || !blockValid(opts)} onClick={() => act("block")}>
                {busy ? "Applying…" : mode === "edit" ? "Apply changes" : "Apply block"}
              </button>
            </div>
          </section>
        )}
        {mode === "unblock" && (
          <section className="bo-panel" aria-label="Confirm unblock">
            <h4>Unblock {d?.endpoint?.entry || ip} everywhere?</h4>
            <span className="bo-hint">Removes it from the blocklist, every WAF site deny list and the firewall rules on the agents.</span>
            <div className="bo-actions">
              <button type="button" className="cs-btn" onClick={() => setMode(null)} disabled={busy}>Cancel</button>
              <button type="button" className="cs-btn cs-btn-primary" disabled={busy} onClick={() => act("unblock")}>
                {busy ? "Releasing…" : "Apply unblock"}</button>
            </div>
          </section>
        )}
        {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}

        {d?.blocked && (
          <div className="ipd-banner">
            <LuShieldBan aria-hidden="true" />
            Blocked ({d.block?.source}) — {d.block?.reason}
            {d.endpoint && <span> · {directionLabel(d.endpoint.direction)} on {d.endpoint.scope_label}
              {d.endpoint.entry !== ip ? ` (range ${d.endpoint.entry})` : ""}</span>}
            {(d.denied_on_sites || []).length > 0 && (
              <span className="ipd-sites"> · denied on {d.denied_on_sites.map((x) => x.hostname).join(", ")}</span>
            )}
            <button type="button" className="ipd-link" onClick={loadFw}>
              firewall rules →
            </button>
          </div>
        )}
        {err && <div className="ipd-err">{String(err)}</div>}
        {!d && !err && <div className="ipd-empty">Pivoting through the telemetry…</div>}

        {fw && (
          <section className="ipd-sec">
            <h3>Apply at the perimeter</h3>
            {fw.map((v) => (
              <div key={v.id} className="ipd-fw">
                <div className="ipd-fw-head">
                  <strong>{v.label}</strong>
                  <button type="button" className="ipd-link" onClick={() => copy(v.id, v.commands)}>
                    <LuCopy aria-hidden="true" /> {copied === v.id ? "Copied" : "Copy"}
                  </button>
                </div>
                <pre>{v.commands}</pre>
              </div>
            ))}
          </section>
        )}

        {d?.endpoint && (
          <section className="ipd-sec">
            <h3>Endpoint enforcement <span>{enfSummaryText(d.endpoint.summary)}</span></h3>
            <EnforcementList rows={d.endpoint.enforcement}
              empty={d.endpoint.scope === "none" ? "Perimeter only — no endpoint rules for this entry." : "No agent is in this block's scope."} />
            <div className="bo-actions">
              <button type="button" className="ipd-link" disabled={busy} onClick={resync}><LuRefreshCw aria-hidden="true" /> Re-send lists to agents</button>
            </div>
          </section>
        )}
        {d?.endpoint && (
          <section className="ipd-sec">
            <h3>Blocked attempts since the block <span>in {d.endpoint.attempts.total.inbound} · out {d.endpoint.attempts.total.outbound}</span></h3>
            {d.endpoint.attempts.timeline.length === 0
              ? <div className="ipd-empty">No dropped connection reported by the agents yet.</div>
              : <AttemptsChart timeline={d.endpoint.attempts.timeline} />}
            {d.endpoint.attempts.by_process.map((p, i) => (
              <div key={i} className="ipd-row">
                <span className={`ipd-chip ipd-chip-${p.direction === "inbound" ? "in" : "out"}`}>{p.direction}</span>
                <span className="ipd-row-main">
                  {p.agent_name} → {p.process_name && onPivot ? (
                    <button type="button" className="ipd-link" onClick={() => onPivot({ type: "process", agent_name: p.agent_name,
                      process_name: p.process_name, process_executable: p.process_executable })}>{p.process_name}</button>
                  ) : (p.process_name || "process not identified")}
                  {p.user_name ? <span className="ipd-sub"> · {p.user_name}</span> : null}
                  {p.ports.length ? <span className="ipd-sub"> · port <PortList ports={p.ports} ip={ip} onPivot={onPivot} /></span> : null}
                </span>
                <span className="ipd-sub">{p.attempts}× · {when(p.last)}</span>
              </div>
            ))}
          </section>
        )}

        {d?.host_agents?.length > 0 && (
          <section className="ipd-sec">
            <h3>Machine at this address</h3>
            {d.host_agents.map((a) => (
              <div key={a.agent_name} className="ipd-row">
                <span className="ipd-row-main"><DesktopLink agentName={a.agent_name} label={a.host_name ? `${a.host_name} (${a.agent_name})` : a.agent_name} onPivot={onPivot} />
                  <span className="ipd-sub"> · {[a.os, a.release].filter(Boolean).join(" ")}{a.group ? ` · group ${a.group}` : ""}</span></span>
                <span className={`ra-live ${a.online ? "ra-live-on" : "ra-live-off"}`}>{a.online ? "online" : "offline"}</span>
              </div>
            ))}
          </section>
        )}
        {d?.ports?.length > 0 && (
          <section className="ipd-sec">
            <h3>Ports seen on it <span>{d.ports.length}</span></h3>
            <div className="ipd-fwv">
              {d.ports.map((p) => (
                <span key={p.port} className="ipd-chip"><PortLink port={p.port} ip={ip} onPivot={onPivot} />{p.service ? ` ${p.service}` : ""}
                  {p.listening ? " · listening" : ""} <b>{p.endpoint + p.firewall}</b></span>
              ))}
            </div>
          </section>
        )}

        {d && (
          <>
            <section className="ipd-sec">
              <h3>Processes that talked to it <span>{d.processes.length}</span></h3>
              {d.processes.length === 0 && <div className="ipd-empty">
                No endpoint telemetry — this address was only seen at the perimeter (WAF / firewall).
              </div>}
              {d.processes.map((p, i) => (
                <article key={i} className="ipd-proc">
                  <div className="ipd-proc-head">
                    <strong>{p.process_name}</strong>
                    <span className="ipd-chip">{onPivot ? <DesktopLink agentName={p.agent_name} onPivot={onPivot} /> : p.agent_name}</span>
                    <span className={`ipd-chip ipd-chip-${p.direction === "inbound" ? "in" : "out"}`}>{p.direction}</span>
                    {p.after_block && <span className="enf enf-blocked" title="seen after the block — attempts, or traffic before the agent enforced it">after block</span>}
                    {(p.software_blocks || []).map((b) => <span key={b.id} className="enf enf-blocked" title={b.scope_label}>software blocked: {b.summary}</span>)}
                    <span className="ipd-proc-n">{p.events}× · ↑{fmtBytes(p.bytes_out)} ↓{fmtBytes(p.bytes_in)}</span>
                  </div>
                  {p.process_executable && <code className="ipd-code">{p.process_executable}</code>}
                  {p.command_line && <code className="ipd-code ipd-code-dim">{p.command_line}</code>}
                  <div className="ipd-sub">
                    {p.sha256 ? `sha256 ${p.sha256.slice(0, 18)}… · ` : ""}
                    {p.user ? `user ${p.user} · ` : ""}
                    {when(p.first_seen)} → {when(p.last_seen)}
                  </div>
                  <div className="bo-actions">
                    {onPivot && (
                      <button type="button" className="ipd-link" onClick={() => onPivot({ type: "process", agent_name: p.agent_name,
                        process_name: p.process_name, process_executable: p.process_executable })}>Open process →</button>
                    )}
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => setSwFor(p)}>
                      <LuShieldBan aria-hidden="true" /> Block software</button>
                    <TraceButton size="sm" agentName={p.agent_name} processName={p.process_name} />
                    <KillProcessButton size="sm" agentName={p.agent_name} processName={p.process_name} path={p.process_executable} sha256={p.sha256}
                      onDone={(m) => { setMsg(m); load(); }} />
                  </div>
                </article>
              ))}
            </section>

            <section className="ipd-sec">
              <h3>Files changed during the connection window <span>{d.files.length}</span></h3>
              {d.files.length === 0 && <div className="ipd-empty">No file changes on the involved agents in that window.</div>}
              {d.files.map((f, i) => (
                <div key={i} className="ipd-row">
                  <span className={`ipd-chip ipd-chip-${f.action === "deleted" ? "bad" : "mid"}`}>{f.action}</span>
                  <span className="ipd-row-main" title={f.path}>{f.path || f.name}</span>
                  <span className="ipd-sub">{f.agent_name} · {when(f.timestamp)}</span>
                </div>
              ))}
            </section>

            {d.waf_events.length > 0 && (
              <section className="ipd-sec">
                <h3>WAF hits <span>{d.waf_events.length}</span></h3>
                {d.waf_events.map((w, i) => (
                  <div key={i} className="ipd-row">
                    <span className={`ipd-chip ${w.action === "block" ? "ipd-chip-bad" : "ipd-chip-mid"}`}>{w.action}</span>
                    <span className="ipd-row-main" title={w.path}>{w.rule_kind} · {w.path}</span>
                    <span className="ipd-sub">{w.hostname} · {when(w.timestamp)}</span>
                  </div>
                ))}
              </section>
            )}

            {d.ai_flows.length > 0 && (
              <section className="ipd-sec">
                <h3>AI flows</h3>
                {d.ai_flows.map((f, i) => (
                  <div key={i} className="ipd-row">
                    <span className={`ipd-chip ${f.sanctioned ? "" : "ipd-chip-bad"}`}>{f.sanctioned ? "sanctioned" : "shadow"}</span>
                    <span className="ipd-row-main">{f.process_name} @ {f.agent_name} → {f.provider_name}</span>
                    <span className="ipd-sub">{f.hits}× · {when(f.last_seen)}</span>
                  </div>
                ))}
              </section>
            )}

            {Object.keys(d.firewall).length > 0 && (
              <section className="ipd-sec">
                <h3>Firewall verdicts</h3>
                <div className="ipd-fwv">
                  {Object.entries(d.firewall).map(([a, n]) => (
                    <span key={a} className={`ipd-chip ${["deny", "drop", "block"].includes(a) ? "ipd-chip-bad" : ""}`}>
                      {a} <b>{n}</b>
                    </span>
                  ))}
                </div>
              </section>
            )}

            {d.recent_connections.length > 0 && (
              <section className="ipd-sec">
                <h3>Latest connections</h3>
                {d.recent_connections.map((c, i) => (
                  <div key={i} className="ipd-row">
                    <span className="ipd-chip">{c.transport || "tcp"}:{c.port ? <PortLink port={c.port} ip={ip} onPivot={onPivot} /> : "—"}</span>
                    <span className="ipd-row-main">{c.process_name || "?"} @ {onPivot ? <DesktopLink agentName={c.agent_name} onPivot={onPivot} /> : c.agent_name}</span>
                    <span className="ipd-sub">{when(c.timestamp)}</span>
                  </div>
                ))}
              </section>
            )}
          </>
        )}
      </Drawer>
      {swFor && (
        <SoftwareBlockDialog onClose={() => setSwFor(null)} onDone={(m) => { setMsg(m); load(); }}
          initial={{ name: swFor.process_name, path: swFor.process_executable, sha256: swFor.sha256,
            agent_name: swFor.agent_name, remote_ip: ip, country: d?.geo?.country }} />
      )}
    </>
  );
}
