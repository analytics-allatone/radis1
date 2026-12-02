/**
 * v9.0 — deployment truth in the console.
 *
 *  LivePill         the "Live" column of the protected-applications table: Live 2/2 · Partial 1/2 ·
 *                   Not live · HTTP only · No gateway · Gateway offline (server label, never invented here)
 *  DeploymentPanel  click the pill: one row per gateway — state, reason, since, fix — with links to the
 *                   Gateways / Logs / Certificates tabs
 *  GatewayBanner    WAF overview: gateways that are offline or stalled, since when, the sites not live
 *                   there, and the fix
 *  useDeployProgress / DeployLine
 *                   after saving a site, an edit or a policy change: polls
 *                   /waf/sites/{id}/deployment?since=<deploy_since> every 5 s for up to 3 min —
 *                   "Waiting for gateways… live on 1 of 2", then success or the reason
 */
import React, { useCallback, useEffect, useRef, useState } from "react";

import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { formatDateTime } from "../utils/timezone";
import "./WafOps.css";

export const LIVE_TONE = { live: "wo-ok", partial: "wo-warn", degraded: "wo-warn", not_live: "wo-bad", no_gateways: "wo-info" };
export const STATE_TONE = {
  live_https: "wo-ok", live_http: "wo-ok", pending: "wo-info", stalled: "wo-bad", offline_missing: "wo-bad",
  offline_serving: "wo-warn", not_served: "wo-bad", not_assigned: "", unknown: "wo-info",
};
export const POLL_MS = 5000;
export const MAX_WAIT_MS = 180000;
const when = (iso) => (iso ? formatDateTime(iso, { seconds: false }) : "—");
const errText = (e) => e?.response?.data?.detail || e?.message || String(e);

/** The Live column. `dep` = site.deployment from /waf/overview (null while the API predates 9.0). */
export function LivePill({ dep, hostname, onClick }) {
  if (!dep) return <span className="cs-sub">—</span>;
  const tone = LIVE_TONE[dep.status] || "";
  return (
    <button type="button" className={`wo-pill wf-live-pill ${tone}`} onClick={onClick}
      title={dep.reason} aria-label={`Deployment of ${hostname}: ${dep.label}. Show per gateway`}>
      {dep.label}
    </button>
  );
}

function GatewayLinks({ onTab, cert }) {
  if (!onTab) return null;
  return (
    <span className="wf-dep-links">
      <button type="button" className="ip-link" onClick={() => onTab("gateways")}>Gateways</button>
      <button type="button" className="ip-link" onClick={() => onTab("logs")}>Logs</button>
      {cert && <button type="button" className="ip-link" onClick={() => onTab("certs")}>Certificates</button>}
    </span>
  );
}

/** Per-gateway deployment of one site. */
export function DeploymentPanel({ site, onClose, onTab }) {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(null);
  const load = useCallback(async () => {
    try {
      const r = await api.get(`/waf/sites/${site.id}/deployment`, { skipGlobalLoader: true });
      setData(r.data?.data || null); setErr(null);
    } catch (e) { setErr(errText(e)); }
  }, [site.id]);
  useEffect(() => { load(); const t = setInterval(load, POLL_MS * 2); return () => clearInterval(t); }, [load]);
  const go = (tab) => { onClose(); onTab?.(tab); };
  const rows = (data?.gateways || []).filter((g) => g.state !== "not_assigned");
  const other = (data?.gateways || []).filter((g) => g.state === "not_assigned");
  const s = data?.summary;
  return (
    <Drawer className="wf-drawer wf-drawer-wide" title={`Deployment — ${site.hostname}`}
      subtitle="What each WAF gateway really serves for this site" onClose={onClose}>
      {err && <div className="cs-msg cs-msg-err" role="alert">{err}</div>}
      {!data ? <div className="cs-empty">Loading…</div> : (
        <>
          <div className={`cs-msg ${s.status === "live" ? "cs-msg-ok" : "cs-msg-err"}`} role="status">
            <span className={`wo-pill ${LIVE_TONE[s.status] || ""}`}>{s.label}</span> {s.reason}
            {s.not_live_since && <div className="cs-sub">Not live since {when(s.not_live_since)}</div>}
          </div>
          {rows.length === 0 && (
            <div className="cs-empty">No gateway serves this site yet. Register one under WAF → Gateways and install it
              with the command shown there; it reports what it serves within 90 s of starting.
              <GatewayLinks onTab={go} /></div>
          )}
          <ul className="wf-dep-list">
            {rows.map((g) => (
              <li key={g.gateway_id} className="wf-dep-row">
                <div className="wf-dep-head">
                  <b>{g.gateway}</b>{g.group && <span className="cs-sub"> · group {g.group}</span>}
                  <span className={`wo-pill ${STATE_TONE[g.state] || ""}`}>{g.label}</span>
                  {g.change_pending && <span className="wo-pill wo-info">change deploying</span>}
                </div>
                <p className="wf-dep-reason">{g.reason}</p>
                <div className="cs-sub">
                  {g.since ? `Since ${when(g.since)}` : ""}{g.since && g.last_seen ? " · " : ""}
                  {g.last_seen ? `last contact ${when(g.last_seen)}` : "never connected"}
                  {g.certificate?.name ? ` · certificate ${g.certificate.name}` : ""}
                </div>
                {g.fix && <div className="wf-dep-fix"><b>Fix:</b> {g.fix}</div>}
                <GatewayLinks onTab={go} cert={g.state === "live_http" && site.tls} />
              </li>
            ))}
          </ul>
          {other.length > 0 && (
            <p className="cs-sub">Not assigned to this site (their HA group serves other sites): {other.map((g) => g.gateway).join(", ")}</p>
          )}
          <p className="cs-sub">Checked {when(data.checked_at)} · refreshes every 10 s</p>
        </>
      )}
    </Drawer>
  );
}

/** Overview banner: gateways that are offline or stalled. */
export function GatewayBanner({ alerts, onTab }) {
  if (!alerts?.length) return null;
  return (
    <div className="cs-msg cs-msg-err wf-gw-banner" role="alert">
      {alerts.map((a) => (
        <div key={a.gateway_id} className="wf-gw-banner-row">
          <b>{a.problem === "offline" ? "Gateway offline" : "Gateway stalled"}: {a.gateway}</b>
          {a.group ? <span className="cs-sub"> (group {a.group})</span> : null}
          {" — "}{a.problem === "offline" ? `no contact since ${when(a.since)}` : `configuration not applied since ${when(a.since)}`}
          {a.last_error ? `. Last error: ${a.last_error}` : ""}
          {a.sites_not_live?.length > 0 && <div>Not live there: {a.sites_not_live.join(", ")}</div>}
          {a.diagnosis && <div>Diagnosis: {a.diagnosis}</div>}
          <div className="wf-dep-fix"><b>Fix:</b> {a.fix}</div>
          <GatewayLinks onTab={onTab} />
        </div>
      ))}
    </div>
  );
}

/** Watches a site after a save until every online gateway runs it (or 3 min pass). */
export function useDeployProgress() {
  const [state, setState] = useState(null);       // {done, ok, message, timedOut, live_on, total}
  const timer = useRef(null);
  const stop = useCallback(() => { clearInterval(timer.current); timer.current = null; }, []);
  useEffect(() => stop, [stop]);
  const start = useCallback((siteId, since) => {
    stop();
    if (!siteId) { setState(null); return; }
    const began = Date.now();
    const at = since || new Date().toISOString();
    setState({ done: false, message: "Waiting for gateways…" });
    const tick = async () => {
      try {
        const r = await api.get(`/waf/sites/${siteId}/deployment`, { params: { since: at }, skipGlobalLoader: true });
        const d = r.data?.data?.deploy;
        if (!d) return;
        const timedOut = !d.done && Date.now() - began >= MAX_WAIT_MS;
        setState({ ...d, timedOut,
          message: timedOut ? `${d.message} — not every gateway applied it within 3 minutes; open the Live column for the reason`
            : d.message });
        if (d.done || timedOut) stop();
      } catch { /* keep polling until the timeout */
        if (Date.now() - began >= MAX_WAIT_MS) { setState({ done: true, ok: false, timedOut: true, message: "Could not read the deployment state" }); stop(); }
      }
    };
    tick();
    timer.current = setInterval(tick, POLL_MS);
  }, [stop]);
  return { state, start, reset: () => { stop(); setState(null); } };
}

export function DeployLine({ progress }) {
  if (!progress) return null;
  const cls = progress.done ? (progress.ok ? "wf-sync wf-sync-ok" : "wf-sync wf-sync-bad") : "wf-sync";
  return <span className={cls} role="status">{progress.message}</span>;
}
