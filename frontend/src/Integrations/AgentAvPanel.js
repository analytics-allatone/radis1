import React, { useCallback, useEffect, useState } from "react";
import { LuShieldCheck, LuRefreshCw } from "react-icons/lu";

import api from "../api/api";
import useMe from "../hooks/useMe";
import { formatAgo, formatDateTime } from "../utils/timezone";
import "./AgentAvPanel.css";

const SEV = { 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical" };
const errText = (e) => e?.response?.data?.detail || e?.message || "request failed";

/**
 * Antivirus panel inside the agent full view (v9.1): the connectors that cover this host
 * (how it is matched), Isolate / Release and Scan where the vendor can do it (in-page
 * confirmation, audited), and the agent's latest antivirus detections.
 */
export default function AgentAvPanel({ agentName }) {
  const role = useMe()?.role || null;
  const canOperate = ["super_admin", "admin", "analyst"].includes(role);
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(null);          // {connector, release}

  const load = useCallback(async () => {
    try {
      const r = await api.get(`/av/agent/${encodeURIComponent(agentName)}`, { skipGlobalLoader: true });
      setData(r.data?.data || null); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [agentName]);
  useEffect(() => { load(); }, [load]);

  const act = async (c, path, body) => {
    setBusy(true); setErr(null); setMsg(null);
    try {
      const r = await api.post(`/av/connectors/${c.id}/${path}`, { agent_name: agentName, ...body }, { skipGlobalLoader: true });
      setMsg(r.data?.message || "done"); setConfirm(null);
    } catch (e) { setErr(errText(e)); } finally { setBusy(false); }
  };

  if (!data && !err) return null;
  const conns = data?.connectors || [];
  const dets = data?.detections || [];
  if (!err && conns.length === 0 && dets.length === 0) return null;      // no antivirus connected for this host: nothing to show
  return (
    <div className="agent-av" data-testid="agent-av">
      <div className="services-title">
        <span className="services-title-icon" aria-hidden="true" />
        <span className="services-title-text">
          Antivirus
          <em>connectors covering this host · its latest antivirus detections</em>
        </span>
        <button type="button" className="services-add-btn" onClick={load} title="Refresh"><LuRefreshCw aria-hidden="true" /> Refresh</button>
      </div>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {msg && <div className="cs-msg cs-msg-ok" role="status">{msg}</div>}
      {conns.length > 0 && (
        <ul className="agent-av-conns">
          {conns.map((c) => (
            <li key={c.id} className="agent-av-conn">
              <span className="agent-av-conn-main"><LuShieldCheck aria-hidden="true" /> <strong>{c.name}</strong>
                <span className="cs-sub"> · {c.label} · matched by {c.match}</span></span>
              {canOperate && (
                <span className="agent-av-actions">
                  {c.caps.includes("isolate") && (confirm?.connector === c.id ? (
                    <>
                      <span className="cs-sub">{confirm.release ? "Release this host from isolation?" : "Isolate this host: it loses every network connection except the vendor's."}</span>
                      <button type="button" className="cs-btn" onClick={() => setConfirm(null)} disabled={busy}>Cancel</button>
                      <button type="button" className={`cs-btn ${confirm.release ? "cs-btn-primary" : "cs-btn-danger"}`} disabled={busy}
                        onClick={() => act(c, "isolate", { confirm: true, release: confirm.release })} aria-label={`${confirm.release ? "Confirm release" : "Confirm isolate"} via ${c.name}`}>
                        {busy ? "…" : confirm.release ? "Release" : "Isolate now"}
                      </button>
                    </>
                  ) : (
                    <>
                      <button type="button" className="cs-btn cs-btn-danger" disabled={busy} onClick={() => setConfirm({ connector: c.id, release: false })} aria-label={`Isolate host via ${c.name}`}>Isolate host</button>
                      <button type="button" className="cs-btn" disabled={busy} onClick={() => setConfirm({ connector: c.id, release: true })} aria-label={`Release host via ${c.name}`}>Release</button>
                    </>
                  ))}
                  {c.caps.includes("scan") && <button type="button" className="cs-btn" disabled={busy} onClick={() => act(c, "scan", {})} aria-label={`Scan via ${c.name}`}>Scan</button>}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {dets.length === 0 ? <div className="cs-sub">No antivirus detection synced for this host.</div> : (
        <div className="cs-table-wrap">
          <table className="cs-table agent-av-table">
            <thead><tr><th>When</th><th>Severity</th><th>Threat</th><th>File</th><th>Action</th><th>Vendor</th></tr></thead>
            <tbody>
              {dets.slice(0, 20).map((d) => (
                <tr key={d.id}>
                  <td className="cs-sub" title={formatDateTime(d.ts)}>{formatAgo(d.ts)}</td>
                  <td><span className={`cs-badge ${d.severity >= 4 ? "cs-badge-danger" : d.severity === 3 ? "cs-badge-warning" : ""}`}>{SEV[d.severity] || d.severity}</span></td>
                  <td><strong>{d.threat || "—"}</strong></td>
                  <td className="cs-sub agent-av-file">{d.file || "—"}</td>
                  <td className="cs-sub">{[d.action, d.status].filter(Boolean).join(" · ") || "—"}</td>
                  <td className="cs-sub">{d.vendor_label}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
