/**
 * "Patch level" card (v9.1) inside the agent full view (Dashboard): the
 * agent's latest patch inventory in the full view's meta-item tiles, with a
 * link to Compliance → Patches for the lists.
 */
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import { formatAgo } from "../utils/timezone";
import { patchState } from "./patchFormat";
import "../Dashboard/AgentDashboard/AgentHealthPanel.css";
import "./AgentPatchCard.css";

export default function AgentPatchCard({ agentName }) {
  const [state, setState] = useState({ loading: true, error: null, data: null, missing: false });

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const res = await api.get(`/compliance/patches/${encodeURIComponent(agentName)}?limit=1`, { skipGlobalLoader: true });
      setState({ loading: false, error: null, data: res.data?.data || null, missing: false });
    } catch (err) {
      if (err?.response?.status === 404) setState({ loading: false, error: null, data: null, missing: true });
      else setState({ loading: false, data: null, missing: false, error: err?.response?.data?.detail || err?.message || "Could not load the patch level." });
    }
  }, [agentName]);
  useEffect(() => { load(); }, [load]);

  const d = state.data;
  const st = patchState(d);
  return (
    <div className="agent-health agent-patch" data-testid="agent-patch">
      <div className="services-title">
        <span className="services-title-icon" aria-hidden="true" />
        <span className="services-title-text">
          Patch level
          <em>installed and pending OS updates · from the agent's last patch inventory</em>
        </span>
        {d && <span className={`agent-health-badge agent-patch-badge-${st.tone}`}>{st.label}</span>}
        <Link className="services-add-btn" to={`/app/compliance/patches?agent=${encodeURIComponent(agentName)}`}>Lists →</Link>
        <button type="button" className="services-add-btn" onClick={load} title="Reload">↻ Refresh</button>
      </div>
      {state.loading && !d && <div className="services-status">Loading patch level…</div>}
      {state.error && <div className="services-status services-error">{state.error}</div>}
      {state.missing && (
        <div className="services-status">No patch inventory from this agent yet — it needs agent v9.1 (patch collector, sent 90 s after start and every 6 h) and must be online.</div>
      )}
      {d && (
        <div className="agent-fullview-meta agent-health-tiles">
          <div className="agent-meta-item"><span>OS build</span><strong>{d.os_build || "—"}{d.build && d.build.status === "behind" ? ` (behind by ${d.build.behind_by})` : d.build && d.build.status === "current" ? " (current)" : ""}</strong></div>
          <div className="agent-meta-item"><span>Pending security</span>
            <strong className={d.pending_security ? "agent-health-over" : ""}>{d.pending_total == null ? "unknown" : `${d.pending_security ?? 0} (${d.pending_critical ?? 0} critical)`}</strong></div>
          <div className="agent-meta-item"><span>Pending total</span><strong>{d.pending_total == null ? "unknown" : d.pending_total}</strong></div>
          <div className="agent-meta-item"><span>Installed</span><strong>{d.installed_count ?? "—"}</strong></div>
          <div className="agent-meta-item"><span>Last install</span><strong title={d.last_install_at || ""}>{d.last_install_at ? formatAgo(d.last_install_at) : "—"}</strong></div>
          <div className="agent-meta-item"><span>Reboot</span><strong className={d.reboot_pending ? "agent-health-over" : ""}>{d.reboot_pending == null ? "—" : d.reboot_pending ? `pending${d.reboot_days != null ? ` · ${d.reboot_days} d` : ""}` : "not needed"}</strong></div>
          {d.os_family === "linux" && <div className="agent-meta-item"><span>Kernel</span><strong>{d.kernel_running || "—"}{d.kernel_installed && d.kernel_installed !== d.kernel_running ? ` → ${d.kernel_installed}` : ""}</strong></div>}
          {d.detail && d.detail.defender && <div className="agent-meta-item"><span>Defender signatures</span><strong>{d.detail.defender.signature_version || "—"}{d.detail.defender.signature_age_days != null ? ` · ${d.detail.defender.signature_age_days} d` : ""}</strong></div>}
          <div className="agent-meta-item"><span>Scanned</span><strong title={d.scanned_at || ""}>{d.scanned_at ? formatAgo(d.scanned_at) : "—"}</strong></div>
        </div>
      )}
      {d && Object.keys(d.errors || {}).length > 0 && (
        <div className="services-status">Could not read: {Object.entries(d.errors).map(([k, v]) => `${k}: ${v}`).join(" · ")}</div>
      )}
    </div>
  );
}
