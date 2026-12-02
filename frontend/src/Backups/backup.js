/* Backups (v9.3): API calls, labels and formatting shared by the Destinations, Policies, History and (v9.6.0) Restore tabs. */
import api from "../api/api";

export const Q = { skipGlobalLoader: true };

export const err = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => `${(x.loc || []).slice(-1)[0] || ""}: ${x.msg || JSON.stringify(x)}`).join("; ");
  return d || e?.message || String(e);
};

export const PROVIDERS = [
  { id: "oci", label: "Oracle Cloud Object Storage" },
  { id: "s3", label: "Amazon S3" },
  { id: "azure", label: "Azure Blob Storage" },
  { id: "gcs", label: "Google Cloud Storage" },
  { id: "s3compat", label: "S3-compatible (Linode, Wasabi, MinIO)" },
];
export const providerLabel = (p) => (PROVIDERS.find((x) => x.id === p) || {}).label || p || "—";

export const ACTIVE = ["queued", "sent", "dumping", "ready", "uploading", "completing", "verifying", "retention", "cancelling"];
export const STATE_LABEL = {
  queued: "Queued", sent: "Sent", dumping: "Dumping", ready: "Ready", uploading: "Uploading", completing: "Completing",
  verifying: "Verifying", retention: "Retention", cancelling: "Cancelling", done: "Done", failed: "Failed", cancelled: "Cancelled",
};
export const stateLabel = (s) => STATE_LABEL[s] || s || "—";
export const stateClass = (s) => {
  if (s === "done") return "bk-ok";
  if (s === "failed") return "bk-bad";
  if (s === "cancelled") return "bk-dim";
  if (ACTIVE.includes(s)) return "bk-busy";
  return "";
};
export const isActive = (s) => ACTIVE.includes(s);

export const bytes = (n) => {
  if (n == null) return "—";
  const v = Number(n);
  if (v < 1024) return `${v} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i += 1; }
  return `${x.toFixed(x < 10 ? 1 : 0)} ${u[i]}`;
};
export const dur = (s) => {
  if (s == null) return "—";
  const v = Math.round(Number(s));
  if (v < 60) return `${v}s`;
  if (v < 3600) return `${Math.floor(v / 60)} min ${v % 60}s`;
  return `${Math.floor(v / 3600)} h ${Math.floor((v % 3600) / 60)} min`;
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const pct = (p) => (p && p.bytes_total ? Math.min(100, Math.round((Number(p.bytes_done || 0) / Number(p.bytes_total)) * 100)) : null);

/* v9.6.0 chains */
export const TYPE_LABEL = { full: "Full", incremental: "Incremental", log: "Log" };
export const typeLabel = (t) => TYPE_LABEL[t] || "Full";
export const modeText = (p) => {
  const o = p.options || {};
  const a = [o.mode === "incremental" ? `incremental · new full every ${o.full_every_days || 7} d` : "full every time"];
  if (o.pitr) a.push(`log every ${o.log_every_minutes || 5} min`);
  return a.join(" · ");
};
/** What a policy of this kind / engine / method can do, from the catalog. */
export const capsOf = (catalog, kind, engine, method) => {
  if (kind !== "database") return (catalog?.capabilities || {})[kind] || { incremental: false, pitr: false, restore: false, note: "" };
  const m = ((catalog?.engines || []).find((e) => e.engine === engine)?.methods || []).find((x) => x.id === method);
  return m || { incremental: false, pitr: false, restore: false, note: "" };
};
/** <input type="datetime-local" step="1"> value (local time) from an ISO time, and back to ISO with the zone. */
export const toLocalInput = (iso, up = false) => {
  if (!iso) return "";
  const d = new Date(iso);
  if (up && d.getMilliseconds()) d.setSeconds(d.getSeconds() + 1, 0);       // the box has whole seconds: the end of a range rounds up
  const z = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}T${z(d.getHours())}:${z(d.getMinutes())}:${z(d.getSeconds())}`;
};
export const fromLocalInput = (v) => {
  if (!v) return null;
  const d = new Date(v.length === 16 ? `${v}:00` : v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};
export const RESTORE_ACTIVE = ["queued", "running", "cancelling"];
export const restoreClass = (s) => (s === "done" ? "bk-ok" : s === "failed" ? "bk-bad" : RESTORE_ACTIVE.includes(s) ? "bk-busy" : "bk-dim");

export const KIND_LABEL = { database: "Database", app: "Application server", guardlynx: "RADIS itself" };

/** One line saying what a policy backs up. */
export const whatText = (p) => {
  const s = p.source || {};
  if (p.kind === "database") return `${s.engine || "?"} · ${s.method || "?"} · ${s.service_name || "?"}${s.databases?.length ? ` (${s.databases.join(", ")})` : ""}`;
  if (p.kind === "app") return `${(s.paths || []).length} path(s)${s.preset && s.preset !== "custom" ? ` · ${s.preset}` : ""}${s.excludes?.length ? ` · ${s.excludes.length} exclude(s)` : ""}`;
  return (s.include || []).join(", ");
};

export const keepText = (p) => {
  const a = [];
  if (p.keep_last) a.push(`last ${p.keep_last}`);
  if (p.keep_days) a.push(`${p.keep_days} days`);
  return a.length ? a.join(" + ") : "everything";
};

export const browserTz = () => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; }
};
export const timezones = () => {
  try { return Intl.supportedValuesOf("timeZone"); } catch { return ["UTC", "Asia/Kolkata", "Asia/Dubai", "Asia/Singapore", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney"]; }
};

/** Saves text as a file in the browser. */
export const saveText = (text, name, type = "text/plain") => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
};

export const copy = async (text) => {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
};

export const shellFor = (osKey) => (osKey === "windows" ? "Windows - PowerShell (Run as Administrator)" : "Linux - sh (as the agent's user, root)");

export const fetchRunLog = (id) => api.get(`/backups/runs/${id}/log`, { ...Q, responseType: "text" }).then((r) => (typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 1)));
