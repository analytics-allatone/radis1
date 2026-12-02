/** Shared pieces of the Kubernetes page: the in-page action confirmation (type the name to confirm) and small
    status / usage cells. Actions need the operator ClusterRole on the cluster and write access to Kubernetes. */
import React, { useState } from "react";

import api from "../api/api";
import { Q, errText, Pill } from "../CloudMon/CloudMonParts";
import { statusTone, usagePct, fmtCores, fmtBytes } from "./k8sFormat";

export const ACTION_TEXT = {
  delete_pod: (a) => `Delete pod ${a.namespace}/${a.name}? Its controller (Deployment, StatefulSet, DaemonSet, Job) creates a new one; a bare pod is gone for good.`,
  rollout_restart: (a) => `Restart ${a.kind} ${a.namespace}/${a.name}? Its pods are replaced one by one (kubectl rollout restart).`,
  scale: (a) => `Scale ${a.kind} ${a.namespace}/${a.name} to the number of replicas below.`,
  cordon: (a) => `Cordon node ${a.name}? No new pods are scheduled on it; running pods stay.`,
  uncordon: (a) => `Uncordon node ${a.name}? New pods can be scheduled on it again.`,
};
const ACTION_BUTTON = { delete_pod: "Delete pod", rollout_restart: "Restart", scale: "Scale", cordon: "Cordon", uncordon: "Uncordon" };

/** In-page confirmation: the object name must be typed back; Scale also asks for replicas. */
export function ActionConfirm({ clusterId, act, onDone, onCancel }) {
  const [typed, setTyped] = useState("");
  const [replicas, setReplicas] = useState(act.replicas ?? 1);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const run = async (e) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try {
      const body = { action: act.action, kind: act.kind, namespace: act.namespace, name: act.name, confirm: typed };
      if (act.action === "scale") body.replicas = Number(replicas);
      const r = await api.post(`/k8s/clusters/${clusterId}/actions`, body, Q);
      onDone(r.data?.message || "done");
    } catch (x) { setErr(errText(x)); setBusy(false); }
  };
  const danger = act.action !== "uncordon";
  return (
    <form className="cs-msg cs-msg-err k8-confirm" role="alertdialog" aria-label="Confirm action" onSubmit={run}>
      <span>{ACTION_TEXT[act.action](act)}</span>
      {act.action === "scale" && (
        <label className="k8-inline">Replicas <input type="number" min="0" max="500" value={replicas} onChange={(e) => setReplicas(e.target.value)} aria-label="Replicas" /></label>
      )}
      <label className="k8-inline">Type <b className="cm-mono">{act.name}</b> to confirm
        <input value={typed} onChange={(e) => setTyped(e.target.value)} aria-label="Type the name to confirm" autoComplete="off" spellCheck={false} /></label>
      <span className="cm-actions">
        <button type="submit" className={`cs-btn ${danger ? "cs-btn-danger" : "cs-btn-primary"}`} disabled={busy || typed !== act.name}>{ACTION_BUTTON[act.action]}</button>
        <button type="button" className="cs-btn" onClick={onCancel}>Cancel</button>
      </span>
      {err && <span className="k8-err" role="alert">{err}</span>}
    </form>
  );
}

export function StatusPill({ status }) {
  return <Pill tone={statusTone(status)}>{status || "—"}</Pill>;
}

/** "153m / 1 (15%)" usage against a limit, with a thin bar. */
export function UsageCell({ used, limit, kind = "cpu" }) {
  const pct = usagePct(used, limit);
  const fmt = kind === "cpu" ? fmtCores : fmtBytes;
  if (used == null) return <span className="cm-muted">{limit ? `— / ${fmt(limit)}` : "—"}</span>;
  return (
    <span className="k8-usage" title={pct == null ? "no limit set" : `${pct}% of the limit`}>
      <span>{fmt(used)}{limit ? ` / ${fmt(limit)}` : ""}</span>
      {pct != null && <span className="k8-bar"><i className={pct >= 90 ? "danger" : pct >= 75 ? "warning" : ""} style={{ width: `${Math.min(100, pct)}%` }} /></span>}
    </span>
  );
}
