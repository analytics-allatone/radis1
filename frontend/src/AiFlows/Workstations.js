import React, { useCallback, useEffect, useMemo, useState } from "react";
import { LuMonitor, LuShieldBan, LuEye, LuRefreshCw, LuX, LuSend } from "react-icons/lu";

import api from "../api/api";
import ListEditor from "../Waf/ListEditor";
import Drawer from "../components/Drawer/Drawer";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime } from "../utils/timezone";

/*
 * AI & Data Flows → Workstations: per-machine AI policy, enforced by the agent.
 *
 *   observe  the agent only reports AI traffic from that machine
 *   enforce  the agent blocks providers whose effective policy is "block" with the
 *            machine's own firewall and reports every attempt it stopped
 *
 * Effective policy = catalog policy, overridden per workstation. Edits are a draft
 * until "Apply to workstation", which saves and pushes the policy to the agent.
 */

const POL = ["allow", "monitor", "block"];
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function syncLabel(w) {
  if (w.mode !== "enforce") return { tone: "", text: "observing" };
  if (w.applied_detail?.error) return { tone: "wo-bad", text: `agent error: ${w.applied_detail.error}` };
  if (!w.is_active) return { tone: "wo-warn", text: "offline — applies on reconnect" };
  if (w.in_sync) return { tone: "wo-ok", text: `enforcing v${w.applied_version} · ${w.applied_detail?.rules ?? 0} firewall rules` };
  return { tone: "wo-warn", text: `v${w.version} pending (agent on v${w.applied_version ?? "—"})` };
}

function PolicyEditor({ agentName, catalog, onClose, onChanged }) {
  const [data, setData] = useState(null);
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get(`/aiflows/workstations/${encodeURIComponent(agentName)}`, { skipGlobalLoader: true });
      const d = r.data?.data;
      setData(d);
      setDraft({ mode: d.mode, overrides: { ...(d.overrides_map || {}) }, allowed_processes: [...(d.allowed_processes || [])], notes: d.notes || "" });
      setErr(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [agentName]);
  useEffect(() => { load(); }, [load]);

  const orig = data && { mode: data.mode, overrides: data.overrides_map || {}, allowed_processes: data.allowed_processes || [], notes: data.notes || "" };
  const dirty = draft && orig && !same(draft, orig);
  const effective = (p) => draft?.overrides[p.name] || p.policy;
  const blockedCount = catalog.filter((p) => effective(p) === "block").length;

  const apply = async (closeAfter) => {
    setBusy(true); setErr(null); setMsg(null);
    try {
      const body = { ...draft, push: true };
      // overrides equal to the catalog policy are not overrides
      body.overrides = Object.fromEntries(Object.entries(draft.overrides).map(([k, v]) => [k, (catalog.find((p) => p.name === k)?.policy === v) ? "" : v]));
      const r = await api.put(`/aiflows/workstations/${encodeURIComponent(agentName)}`, body, { skipGlobalLoader: true });
      setMsg(r.data?.message); onChanged();
      if (closeAfter) onClose(); else load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };
  const push = async () => {
    setBusy(true); setErr(null);
    try { const r = await api.post(`/aiflows/workstations/${encodeURIComponent(agentName)}/push`, null, { skipGlobalLoader: true }); setMsg(r.data?.message); load(); onChanged(); }
    catch (e) { setErr(e?.response?.data?.detail || e.message); }
    finally { setBusy(false); }
  };

  return (
    <Drawer className="wf-drawer wf-drawer-wide wf-drawer-apply" label={`AI policy for ${agentName}`}
      onClose={onClose} footer={false} bodyClassName="gl-drawer-body-flush-bottom" closeOnScrim={false}>
      <div className="cs-row"><strong><LuMonitor aria-hidden="true" /> {agentName}</strong>
        <button type="button" className="cs-btn" onClick={onClose} aria-label="Close policy editor"><LuX aria-hidden="true" /></button></div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && !dirty && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {!draft ? <div className="cs-empty">Loading…</div> : (
        <>
          <div className="wf-mode-row">
            <button type="button" aria-pressed={draft.mode === "observe"} className={`wf-mode ${draft.mode === "observe" ? "active" : ""} wf-mode-monitor`}
              onClick={() => setDraft({ ...draft, mode: "observe" })}><LuEye aria-hidden="true" /> Observe</button>
            <button type="button" aria-pressed={draft.mode === "enforce"} className={`wf-mode ${draft.mode === "enforce" ? "active" : ""} wf-mode-enforce`}
              onClick={() => setDraft({ ...draft, mode: "enforce" })}><LuShieldBan aria-hidden="true" /> Enforce</button>
            <span className="cs-sub">{draft.mode === "enforce"
              ? `The agent blocks ${blockedCount} provider${blockedCount === 1 ? "" : "s"} with this machine's firewall and reports each attempt.`
              : "The agent only reports AI traffic from this machine; nothing is blocked."}</span>
          </div>
          {data.applied_detail && Object.keys(data.applied_detail).length > 0 && (
            <div className={`cs-msg ${data.applied_detail.error ? "cs-msg-err" : ""}`}>
              Agent: {data.applied_detail.error ? data.applied_detail.error
                : `v${data.applied_version} via ${data.applied_detail.backend}, ${data.applied_detail.rules} firewall rule(s)` }
              {data.applied_at ? <span className="cs-sub"> · {formatDateTime(data.applied_at)}</span> : null}
              {(data.applied_detail.warnings || []).map((w, i) => <div key={i} className="cs-sub">⚠ {w}</div>)}
            </div>
          )}

          <h3 className="wf-h3">Providers <span className="cs-sub">catalog policy, overridden here</span></h3>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>Provider</th><th>Catalog</th><th>This workstation</th></tr></thead>
            <tbody>{catalog.map((p) => {
              const ov = draft.overrides[p.name];
              return (
                <tr key={p.id} className={ov && ov !== p.policy ? "wf-rule-edited" : ""}>
                  <td><strong>{p.name}</strong>{p.vendor ? <div className="cs-sub">{p.vendor}</div> : null}</td>
                  <td><span className={`cs-badge ${p.policy === "block" ? "cs-badge-danger" : p.policy === "allow" ? "cs-badge-success" : ""}`}>{p.policy}</span></td>
                  <td><select aria-label={`${p.name} on ${agentName}`} className="af-policy" value={ov || p.policy}
                    onChange={(e) => setDraft({ ...draft, overrides: { ...draft.overrides, [p.name]: e.target.value } })}>
                    {POL.map((v) => <option key={v} value={v}>{v}{v === p.policy ? " (catalog)" : ""}</option>)}
                  </select></td>
                </tr>);
            })}</tbody>
          </table></div>

          <h3 className="wf-h3">Allowed programs</h3>
          <ListEditor kind="text" label="Programs that may reach any provider even when enforcing" values={draft.allowed_processes}
            onChange={(v) => setDraft({ ...draft, allowed_processes: v })} placeholder="internal-tool.exe, python.exe …"
            hint="Executable names. Windows exempts them in the firewall; Linux reports their attempts instead of blocking." />
          <div className="cs-field"><label htmlFor="ws-notes">Notes</label>
            <input id="ws-notes" value={draft.notes} onChange={(e) => setDraft({ ...draft, notes: e.target.value })} /></div>

          <h3 className="wf-h3">Recent attempts on this machine</h3>
          <ul className="wf-mini-events">
            {(data.recent || []).length === 0 && <li className="cs-sub">Nothing reported yet.</li>}
            {(data.recent || []).slice(0, 12).map((e) => (
              <li key={e.id} className="wf-mini-row">
                <span className={`cs-badge ${e.action === "blocked" ? "cs-badge-danger" : "cs-badge-warning"}`}>{e.action}</span>
                <span className="wf-mini-path">{e.process_name || "?"} → {e.provider_name}{e.remote_ip ? ` (${e.remote_ip})` : ""}</span>
                <span className="cs-sub">{e.user_name || ""} · {e.timestamp ? formatDateTime(e.timestamp, { mode: "short" }) : ""}</span>
              </li>))}
          </ul>
        </>
      )}
      <div className="wf-apply-bar" aria-live="polite">
        <span className={`wf-apply-state ${dirty ? "wf-apply-dirty" : ""}`}>{dirty ? "Unsaved changes" : "No unsaved changes"}</span>
        <button type="button" className="cs-btn" onClick={push} disabled={busy || dirty} title="Send the saved policy to the agent again"><LuSend aria-hidden="true" /> Push again</button>
        <button type="button" className="cs-btn" onClick={() => setDraft(orig)} disabled={!dirty || busy}>Discard</button>
        <button type="button" className="cs-btn cs-btn-primary" onClick={() => apply(false)} disabled={!dirty || busy}>{busy ? "Applying…" : "Apply to workstation"}</button>
        <button type="button" className="cs-btn" onClick={() => (dirty ? apply(true) : onClose())}>{dirty ? "Apply & close" : "Close"}</button>
      </div>
    </Drawer>
  );
}

export default function Workstations({ catalog, hours }) {
  const [data, setData] = useState({ workstations: [], enforcing: 0 });
  const [blocks, setBlocks] = useState({ events: [], by_provider: [], by_process: [] });
  const [editing, setEditing] = useState(null);
  const [{ wsq: q }, setView] = useUrlFilters({ wsq: "" });
  const setQ = (v) => setView({ wsq: v }, { replace: true });
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);

  const load = useCallback(async () => {
    try {
      const [w, b] = await Promise.all([
        api.get("/aiflows/workstations", { params: { hours }, skipGlobalLoader: true }),
        api.get("/aiflows/blocks", { params: { hours, limit: 100 }, skipGlobalLoader: true }),
      ]);
      setData(w.data?.data || { workstations: [] }); setBlocks(b.data?.data || { events: [] }); setErr(null);
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  }, [hours]);
  useEffect(() => { load(); }, [load]);

  const rows = useMemo(() => data.workstations.filter((w) => !q || `${w.agent_name} ${w.host_name || ""} ${w.os || ""}`.toLowerCase().includes(q.toLowerCase())), [data, q]);
  const setMode = async (w, mode) => {
    try {
      const r = await api.put(`/aiflows/workstations/${encodeURIComponent(w.agent_name)}`, { mode, push: true }, { skipGlobalLoader: true });
      setMsg(r.data?.message); setTimeout(() => setMsg(null), 7000); load();
    } catch (e) { setErr(e?.response?.data?.detail || e.message); }
  };

  return (
    <>
      {err && <div className="cs-msg cs-msg-err" role="alert">{String(err)}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      <div className="cs-card">
        <div className="cs-row"><h2><LuMonitor aria-hidden="true" /> Workstations</h2>
          <span className="cs-sub">{data.enforcing} of {data.workstations.length} enforcing</span></div>
        <p className="cs-lede">Blocking happens <b>on the machine</b>: the agent turns the effective policy into firewall rules
          (Windows Firewall, nftables or iptables), so a blocked provider is unreachable from every program on that
          workstation, and every attempt is reported here with the program and user that made it.</p>
        <div className="wp-toolbar">
          <input type="search" aria-label="Search workstations" placeholder="Search workstations" value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="wp-spacer" />
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
        </div>
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Workstation</th><th>Mode</th><th>Enforcement</th><th>Blocked providers</th><th>Blocked</th><th>Observed</th><th>AI routes</th><th aria-label="actions" /></tr></thead>
          <tbody>
            {rows.map((w) => { const s = syncLabel(w); return (
              <tr key={w.agent_name}>
                <td><strong>{w.agent_name}</strong><div className="cs-sub">{w.host_name || ""}{w.os ? ` · ${w.os}` : ""} · <span className={w.is_active ? "xdr-in" : ""}>{w.is_active ? "online" : "offline"}</span></div></td>
                <td><div className="wo-seg" role="group" aria-label={`Mode for ${w.agent_name}`}>
                  <button type="button" className={w.mode === "observe" ? "on" : ""} aria-pressed={w.mode === "observe"} onClick={() => w.mode !== "observe" && setMode(w, "observe")}>Observe</button>
                  <button type="button" className={w.mode === "enforce" ? "on" : ""} aria-pressed={w.mode === "enforce"} onClick={() => w.mode !== "enforce" && setMode(w, "enforce")}>Enforce</button>
                </div></td>
                <td><span className={`wo-pill ${s.tone}`}>{s.text}</span></td>
                <td className="cs-sub">{w.blocked_providers.length ? w.blocked_providers.slice(0, 3).join(", ") + (w.blocked_providers.length > 3 ? ` +${w.blocked_providers.length - 3}` : "") : "—"}
                  {w.overrides ? <div className="cs-sub">{w.overrides} override{w.overrides === 1 ? "" : "s"}</div> : null}</td>
                <td className={w.blocked ? "wf-danger" : ""}>{w.blocked}</td>
                <td>{w.observed}</td>
                <td>{w.ai_routes}</td>
                <td><button type="button" className="cs-btn" onClick={() => setEditing(w.agent_name)}>Policy</button></td>
              </tr>); })}
            {rows.length === 0 && <tr><td colSpan={8}><div className="cs-empty">{data.workstations.length ? "No workstation matches." : "No agents enrolled yet."}</div></td></tr>}
          </tbody>
        </table></div>
      </div>

      <div className="cs-grid">
        <div className="cs-card"><h2>Blocked / observed attempts <span className="cs-sub">last {hours} h</span></h2>
          <div className="cs-table-wrap"><table className="cs-table">
            <thead><tr><th>When</th><th>Workstation</th><th>Program</th><th>User</th><th>Provider</th><th>Action</th></tr></thead>
            <tbody>
              {blocks.events.slice(0, 40).map((e) => (
                <tr key={e.id}><td className="cs-sub">{formatDateTime(e.timestamp, { mode: "short" })}</td>
                  <td>{e.agent_name}</td><td>{e.process_name || "?"}</td><td className="cs-sub">{e.user_name || "—"}</td>
                  <td>{e.provider_name}<div className="cs-sub">{e.remote_ip}</div></td>
                  <td><span className={`cs-badge ${e.action === "blocked" ? "cs-badge-danger" : "cs-badge-warning"}`}>{e.action}</span></td></tr>))}
              {blocks.events.length === 0 && <tr><td colSpan={6}><div className="cs-empty">No attempts reported in this window.</div></td></tr>}
            </tbody></table></div>
        </div>
        <div className="cs-card"><h2>Most blocked</h2>
          <h3 className="wf-h3">By provider</h3>
          <ul className="af-providers">{blocks.by_provider.map((p) => <li key={p.provider}><span className="af-prov-name">{p.provider}</span><span className="cs-badge">{p.count}</span></li>)}
            {blocks.by_provider.length === 0 && <li className="cs-sub">—</li>}</ul>
          <h3 className="wf-h3">By program</h3>
          <ul className="af-providers">{blocks.by_process.map((p) => <li key={p.process}><span className="af-prov-name">{p.process}</span><span className="cs-badge">{p.count}</span></li>)}
            {blocks.by_process.length === 0 && <li className="cs-sub">—</li>}</ul>
        </div>
      </div>

      {editing && <PolicyEditor agentName={editing} catalog={catalog} onClose={() => setEditing(null)} onChanged={load} />}
    </>
  );
}
