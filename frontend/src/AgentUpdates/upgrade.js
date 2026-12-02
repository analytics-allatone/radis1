/* Shared helpers for agent upgrades (v9.1): API calls, state labels, formatting. */
import api from "../api/api";

export const Q = { skipGlobalLoader: true };

export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};

export const ACTIVE_STATES = ["queued", "sent", "downloading", "installing", "restarting", "verifying"];
export const STATE_LABEL = {
  queued: "Queued", sent: "Sent", downloading: "Downloading", installing: "Installing", restarting: "Restarting",
  verifying: "Verifying", done: "Done", failed: "Failed", rolled_back: "Rolled back", offline: "Offline", skipped: "Skipped",
  cancelled: "Cancelled", running: "Running", paused: "Paused", stopped: "Stopped",
};
export const label = (s) => STATE_LABEL[s] || s || "—";
export const stateClass = (s) => {
  if (s === "done") return "au-ok";
  if (s === "failed" || s === "rolled_back" || s === "stopped") return "au-bad";
  if (s === "offline" || s === "skipped" || s === "cancelled" || s === "paused") return "au-dim";
  if (ACTIVE_STATES.includes(s) || s === "running") return "au-busy";
  return "";
};
export const isActive = (s) => ACTIVE_STATES.includes(s);

export const versionTuple = (v) => String(v || "").split(".").map((p) => parseInt(p, 10) || 0);
export const newer = (a, b) => {
  if (!a) return false;
  if (!b) return true;
  const x = versionTuple(a); const y = versionTuple(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d !== 0) return d > 0;
  }
  return false;
};

export const elapsed = (s) => {
  if (s == null) return "—";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60}s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const mb = (n) => (n == null ? "—" : `${(Number(n) / 1024 / 1024).toFixed(1)} MB`);
export const osLabel = (o) => (o === "windows" ? "Windows" : o === "linux" ? "Linux" : o || "unknown OS");

/** Starts an upgrade batch. body: {agents | group_ids | all, os, release_ids, concurrency, stop_after_failures, start_at, preview}. */
export const startBatch = (body) => api.post("/agent-updates/batches", body, Q).then((r) => r.data);
export const previewBatch = (body) => startBatch({ ...body, preview: true }).then((d) => d?.data);
export const fetchFleet = () => api.get("/agent-releases/fleet", Q).then((r) => r.data?.data);
export const fetchHistory = (name) => api.get(`/agent-updates/agents/${encodeURIComponent(name)}`, Q).then((r) => r.data?.data);
export const retryAgent = (name) => api.post(`/agent-updates/agents/${encodeURIComponent(name)}/retry`, {}, Q).then((r) => r.data);

/** "2 Linux · 1 Windows" */
export const osSummary = (items) => {
  const c = {};
  (items || []).forEach((i) => { const k = osLabel(i.os); c[k] = (c[k] || 0) + 1; });
  return Object.entries(c).map(([k, n]) => `${n} ${k}`).join(" · ") || "no agents";
};

/** "9.0.0, 9.0.2 → 9.1.0" from a plan */
export const versionSummary = (items) => {
  const from = [...new Set((items || []).map((i) => i.from_version || "unknown"))].sort();
  const to = [...new Set((items || []).map((i) => i.to_version).filter(Boolean))].sort();
  return `${from.join(", ") || "?"} → ${to.join(", ") || "?"}`;
};
