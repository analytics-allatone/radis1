/* Patch jobs (v9.3): API calls, labels and pure helpers shared by the install wizard, the job panel,
   the schedule editor, rollback and the OS-upgrade panel. No React here - unit-tested. */
import api from "../api/api";

export const Q = { skipGlobalLoader: true };

export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};

export const SCOPES = [
  ["security", "Security updates only"],
  ["critical_important", "Critical + important"],
  ["all", "All updates"],
  ["items", "Specific updates (KBs / packages)"],
];
export const SCOPE_LABEL = Object.fromEntries(SCOPES);
export const REBOOT_POLICIES = [
  ["never", "Never - report that a reboot is needed"],
  ["if_required", "If required by the updates"],
  ["always", "Always"],
];
export const REBOOT_LABEL = { never: "never", if_required: "if required", always: "always" };
export const KIND_LABEL = { install: "Install updates", rollback: "Roll back", os_check: "OS upgrade pre-check", os_upgrade: "OS upgrade" };
export const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export const STATE_LABEL = {
  queued: "Queued", sent: "Sent", running: "Running", rebooting: "Rebooting", verifying: "Verifying", done: "Done", partial: "Partly done",
  failed: "Failed", offline: "Offline", skipped: "Skipped", cancelled: "Cancelled", paused: "Paused", stopped: "Stopped",
};
export const ACTIVE = ["sent", "running", "rebooting", "verifying"];
export const stateLabel = (s) => STATE_LABEL[s] || s || "-";
export const stateTone = (s) => {
  if (s === "done") return "success";
  if (s === "failed" || s === "stopped") return "danger";
  if (s === "partial" || s === "rebooting" || s === "offline") return "warning";
  if (ACTIVE.includes(s) || s === "running" || s === "queued") return "accent";
  return "muted";
};
/** The state a finished batch is shown with: a batch whose jobs all failed is "failed", some failed "partial". */
export function batchState(b) {
  const c = (b && b.counts) || {};
  if (b && b.state === "done" && (c.failed || 0) > 0) return (c.done || 0) + (c.partial || 0) > 0 ? "partial" : "failed";
  return b ? b.state : null;
}

/** "Oracle Linux Server 9.4" (no repeated version). */
export const osName = (name, version) => `${name || ""}${version && !String(name || "").includes(version) ? ` ${version}` : ""}`.trim();

export const isLive = (s) => ["queued", "running", ...ACTIVE].includes(s);

const PHASE_TEXT = {
  accepted: "accepted by the agent", searching: "searching for updates", downloading: "downloading", installing: "installing",
  installed: "installed", install_failed: "an update failed", download_failed: "a download failed", uninstalling: "uninstalling",
  uninstalled: "uninstalled", checking: "checking", upgrading: "upgrading", preparing: "preparing", reboot_scheduled: "reboot scheduled",
  reboot_started: "restarting", reboot_skipped: "reboot needed - not done (policy)", reboot_failed: "reboot command failed",
  back_online: "back online", post_scan: "re-scanning", verified: "verified", verify_failed: "verification failed", finished: "finished",
  nothing_to_do: "nothing to install",
};

/** One line for the job row: "installing 3/12 - KB5070000" / the error / the last step. */
export function phaseText(j) {
  if (!j) return "";
  if (j.error && !isLive(j.state)) return j.error;
  const p = j.progress;
  if (p && p.m && isLive(j.state)) return `${PHASE_TEXT[p.phase] || p.phase} ${p.n ?? 0}/${p.m}${p.item ? ` - ${p.item}` : ""}`;
  if (j.state === "rebooting") return "the machine is restarting - waiting for the agent to come back";
  if (j.phase) return PHASE_TEXT[j.phase] || j.phase;
  const last = (j.steps || [])[(j.steps || []).length - 1];
  return last ? last.detail || last.step : "waiting for a free slot";
}

/** 0..100 for the job's progress bar (null = no bar). */
export function progressPct(j) {
  const p = j && j.progress;
  if (!p || !p.m) return null;
  return Math.max(0, Math.min(100, Math.round(((p.n || 0) / p.m) * 100)));
}

export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "-");
export const elapsed = (s) => {
  if (s == null) return "-";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
};
export const osLabel = (o) => (o === "windows" ? "Windows" : o === "linux" ? "Linux" : o || "unknown OS");

/** Request body for POST /patching/batches (and the target part of a schedule). */
export function targetBody(t) {
  if (t.kind === "all") return { all: true, os: t.os || null };
  if (t.kind === "groups") return { group_ids: (t.group_ids || []).map(Number), os: t.os || null };
  return { agents: t.agents || [], os: t.os || null };
}

export function paramsBody(f) {
  const p = { scope: f.scope, reboot: { policy: f.reboot_policy, delay_minutes: Number(f.reboot_delay) || 0, message: f.reboot_message || "" } };
  if (f.scope === "items") p.items = f.items || [];
  return p;
}

/** Client-side validation of the wizard form; {} when it may be submitted. */
export function validateInstall(f) {
  const e = {};
  if (f.target.kind === "agents" && !(f.target.agents || []).length) e.target = "Select at least one agent.";
  if (f.target.kind === "groups" && !(f.target.group_ids || []).length) e.target = "Select at least one group.";
  if (f.scope === "items" && !(f.items || []).length) e.items = "Pick at least one update.";
  const d = Number(f.reboot_delay);
  if (Number.isNaN(d) || d < 0 || d > 1440) e.reboot_delay = "0 to 1440 minutes.";
  if (/[^\x20-\x7e]/.test(f.reboot_message || "")) e.reboot_message = "Use plain ASCII characters (Windows shows this message as is).";
  if (f.when === "at" && !f.start_at) e.start_at = "Pick the start time.";
  if (f.when === "at" && f.start_at && new Date(f.start_at).getTime() < Date.now() - 60000) e.start_at = "The start time is in the past.";
  if (f.when === "recurring") Object.assign(e, validateSchedule(f.schedule));
  return e;
}

export function validateSchedule(s) {
  const e = {};
  if (!s) return { schedule: "Define the schedule." };
  if (!String(s.name || "").trim()) e.name = "Name the schedule.";
  if (s.frequency === "weekly" && !(s.weekdays || []).length) e.weekdays = "Pick at least one weekday.";
  if (s.frequency === "monthly") {
    const m = s.monthly || {};
    if (!["nth_weekday", "last_weekday", "day"].includes(m.type)) e.monthly = "Choose which day of the month.";
    else if (m.type === "day" && !(Number(m.day) >= 1 && Number(m.day) <= 31)) e.monthly = "Day 1 to 31.";
    else if (m.type === "nth_weekday" && !(Number(m.offset_days || 0) >= 0 && Number(m.offset_days || 0) <= 27)) e.monthly = "The offset is 0 to 27 days.";
  }
  const gap = Number(s.ring_gap_days || 0);
  if (s.use_rings && !(gap >= 0 && gap <= 30)) e.ring_gap_days = "0 to 30 days.";
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(s.window_start || "")) e.window_start = "HH:MM (24 h).";
  const m = Number(s.window_minutes);
  if (!m || m < 15 || m > 1440) e.window_minutes = "15 to 1440 minutes.";
  if (!s.timezone) e.timezone = "Pick a time zone.";
  return e;
}

export const browserTimezone = () => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; }
};

export const emptySchedule = (tz) => ({ name: "", frequency: "weekly", weekdays: [6], window_start: "02:00", window_minutes: 180, timezone: tz || browserTimezone(), enabled: true,
  monthly: null, use_rings: false, ring_gap_days: 0, ha_order: true });

/* v9.16 */
export const EMPTY_MONTHLY = { type: "nth_weekday", nth: 2, weekday: 1, offset_days: 0, months: [] };
export const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const RINGS = [["test", "Test"], ["pilot", "Pilot"], ["production", "Production"]];
export const RING_LABEL = Object.fromEntries(RINGS);

/** The monthly rule as the API takes it (numbers, only the fields of its type). */
export function monthlyBody(m) {
  if (!m) return null;
  const months = (m.months || []).map(Number).sort((a, b) => a - b);
  if (m.type === "day") return { type: "day", day: Number(m.day) || 1, months };
  if (m.type === "last_weekday") return { type: "last_weekday", weekday: Number(m.weekday) || 0, months };
  return { type: "nth_weekday", nth: Number(m.nth) || 1, weekday: Number(m.weekday) || 0, offset_days: Number(m.offset_days) || 0, months };
}

/** Everything of a schedule that says WHEN and in which order - sent with every save, so that Enable / Disable keeps it. */
export const scheduleBody = (s) => ({ frequency: s.frequency, weekdays: s.weekdays || [], monthly: s.frequency === "monthly" ? monthlyBody(s.monthly) : null,
  window_start: s.window_start, window_minutes: Number(s.window_minutes), timezone: s.timezone,
  use_rings: !!s.use_rings, ring_gap_days: s.use_rings ? Number(s.ring_gap_days) || 0 : 0, ha_order: s.ha_order !== false });

/** The typed hostname confirms the upgrade (case-insensitive, trimmed, exact otherwise). */
export const hostnameMatches = (typed, expected) => !!expected && String(typed || "").trim().toLowerCase() === String(expected).trim().toLowerCase();

/** A check status -> badge tone. */
export const checkTone = (s) => (s === "ok" ? "success" : s === "fail" ? "danger" : "warning");

/** "3 ok, 1 warning, 1 failed" for a pre-check result. */
export function precheckSummary(pc) {
  if (!pc) return "not checked";
  if (pc.error) return pc.error;
  const c = { ok: 0, warn: 0, fail: 0 };
  (pc.checks || []).forEach((x) => { c[x.status] = (c[x.status] || 0) + 1; });
  return [c.fail ? `${c.fail} failed` : null, c.warn ? `${c.warn} warning${c.warn > 1 ? "s" : ""}` : null, `${c.ok} ok`].filter(Boolean).join(", ");
}

/** Default agent selection after the pre-checks: online, not skipped, nothing blocking. */
export const includeByDefault = (a) => !a.skip && !(a.precheck && (a.precheck.error || (a.precheck.blocking || []).length)) ? true : (!a.skip && !a.online);

export const saveText = (text, name) => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
};

/** Scroll a just-opened in-page panel into view (no-op where scrollIntoView is missing, e.g. jsdom). */
export const reveal = (el) => { if (el && typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "nearest", behavior: "smooth" }); };

/* ── API ───────────────────────────────────────────────────────────────── */
export const planJobs = (body) => api.post("/patching/plan", body, { ...Q, timeout: 120000 }).then((r) => r.data?.data);
export const startInstall = (body) => api.post("/patching/batches", body, Q).then((r) => r.data);
export const listBatches = (kind) => api.get("/patching/batches", { ...Q, params: kind ? { kind } : {} }).then((r) => r.data?.data || []);
export const getBatch = (id) => api.get(`/patching/batches/${id}`, Q).then((r) => r.data?.data);
export const batchAction = (id, action) => api.post(`/patching/batches/${id}/${action}`, {}, Q).then((r) => r.data);
export const jobLog = (id) => api.get(`/patching/jobs/${id}/log`, { ...Q, responseType: "text" }).then((r) => (typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 1)));
export const fetchJob = (id) => api.post(`/patching/jobs/${id}/fetch`, {}, Q).then((r) => r.data);
export const retryJob = (id) => api.post(`/patching/jobs/${id}/retry`, {}, Q).then((r) => r.data);
export const rollbackOptions = (agent, params) => api.get(`/patching/agents/${encodeURIComponent(agent)}/rollback-options`, { ...Q, params: params || {}, timeout: 90000 }).then((r) => r.data?.data);
export const startRollback = (body) => api.post("/patching/rollback", body, Q).then((r) => r.data);
export const osUpgradeStatus = () => api.get("/patching/os-upgrade", Q).then((r) => r.data?.data);
export const startOsCheck = (body) => api.post("/patching/os-upgrade/check", body, Q).then((r) => r.data);
export const startOsUpgrade = (body) => api.post("/patching/os-upgrade/upgrade", body, Q).then((r) => r.data);
export const listSchedules = () => api.get("/patching/schedules", Q).then((r) => r.data?.data || []);
export const saveSchedule = (id, body) => (id ? api.put(`/patching/schedules/${id}`, body, Q) : api.post("/patching/schedules", body, Q)).then((r) => r.data);
export const deleteSchedule = (id) => api.delete(`/patching/schedules/${id}`, Q).then((r) => r.data);
export const previewSchedule = (body) => api.post("/patching/schedules/preview", body, Q).then((r) => r.data?.data);
export const listTimezones = () => api.get("/patching/timezones", Q).then((r) => r.data?.data || []);

/* v9.16 patch policy */
const data = (r) => r.data?.data;
export const getPolicy = () => api.get("/patching/policy", Q).then(data);
export const savePolicy = (body) => api.put("/patching/policy", body, Q).then((r) => r.data);
export const getSla = () => api.get("/patching/sla", Q).then(data);
export const getUpdates = () => api.get("/patching/updates", Q).then(data);
export const approveUpdate = (item_id, note) => api.post("/patching/updates/approve", { item_id, note: note || null }, Q).then((r) => r.data);
export const unapproveUpdate = (item_id) => api.delete("/patching/updates/approve", { ...Q, params: { item_id } }).then((r) => r.data);
export const listBlackouts = () => api.get("/patching/blackouts", Q).then((r) => data(r) || []);
export const saveBlackout = (id, body) => (id ? api.put(`/patching/blackouts/${id}`, body, Q) : api.post("/patching/blackouts", body, Q)).then((r) => r.data);
export const deleteBlackout = (id) => api.delete(`/patching/blackouts/${id}`, Q).then((r) => r.data);
export const listExceptions = (all) => api.get("/patching/exceptions", { ...Q, params: all ? { all: true } : {} }).then((r) => data(r) || []);
export const addException = (body) => api.post("/patching/exceptions", body, Q).then((r) => r.data);
export const endException = (id) => api.post(`/patching/exceptions/${id}/end`, {}, Q).then((r) => r.data);
export const getRings = () => api.get("/patching/rings", Q).then(data);
export const setRings = (body) => api.put("/patching/rings", body, Q).then((r) => r.data);
export const day = (d) => (d ? new Date(`${String(d).slice(0, 10)}T00:00:00`).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" }) : "-");
