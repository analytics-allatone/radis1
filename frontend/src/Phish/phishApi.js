import api from "../api/api";

/* v9.21.0 - Security awareness / phishing simulation API client. */
const Q = { skipGlobalLoader: true };
const data = (r) => r?.data?.data;
const full = (r) => ({ data: r?.data?.data, message: r?.data?.message });

export const errText = (e, fb = "Something went wrong.") => {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => `${(x.loc || []).slice(1).join(".")}: ${x.msg}`).join("; ");
  return e?.message || fb;
};

/* ── labels ─────────────────────────────────────────────────────────────── */
export const STATUS_LABEL = { draft: "Draft", scheduled: "Scheduled", running: "Running", completed: "Completed", cancelled: "Cancelled" };
export const DIFF_LABEL = { easy: "Easy", medium: "Medium", hard: "Hard" };
export const CAT_LABEL = { link: "Link", credential: "Credential", attachment: "Attachment" };
export const OUTCOME_LABEL = {
  reported: "Reported", submitted: "Would submit", clicked: "Clicked", opened: "Opened only", no_interaction: "No interaction",
  not_sent: "Not sent", waiting: "Waiting to send",   // v9.22.1
};

/* ── overview ───────────────────────────────────────────────────────────── */
export const overview = () => api.get("/phish/overview", Q).then(data);

/* ── settings & senders ─────────────────────────────────────────────────── */
export const getSettings = () => api.get("/phish/settings", Q).then(data);
export const saveSettings = (body) => api.put("/phish/settings", body, Q).then(full);
export const senders = () => api.get("/phish/senders", Q).then(data);
export const readiness = () => api.get("/phish/readiness", Q).then(data);   // v9.22.0 setup checklist

/* ── audiences ──────────────────────────────────────────────────────────── */
export const audiences = () => api.get("/phish/audiences", Q).then(data);
export const audience = (id) => api.get(`/phish/audiences/${id}`, Q).then(data);
export const createAudience = (body) => api.post("/phish/audiences", body, Q).then(full);
export const deleteAudience = (id) => api.delete(`/phish/audiences/${id}`, Q).then(full);
export const addRecipients = (id, rows) => api.post(`/phish/audiences/${id}/recipients`, { rows }, Q).then(full);
export const uploadRecipients = (id, file) => {
  const fd = new FormData();
  fd.append("file", file);
  return api.post(`/phish/audiences/${id}/upload`, fd, { ...Q, headers: { "Content-Type": "multipart/form-data" } }).then(full);
};

/* ── templates ──────────────────────────────────────────────────────────── */
export const templates = () => api.get("/phish/templates", Q).then(data);
export const createTemplate = (body) => api.post("/phish/templates", body, Q).then(full);
export const saveTemplate = (id, body) => api.patch(`/phish/templates/${id}`, body, Q).then(full);
export const deleteTemplate = (id) => api.delete(`/phish/templates/${id}`, Q).then(full);

/* ── landing pages ──────────────────────────────────────────────────────── */
export const landingPages = () => api.get("/phish/landing-pages", Q).then(data);
export const createLanding = (body) => api.post("/phish/landing-pages", body, Q).then(full);
export const saveLanding = (id, body) => api.patch(`/phish/landing-pages/${id}`, body, Q).then(full);
export const deleteLanding = (id) => api.delete(`/phish/landing-pages/${id}`, Q).then(full);

/* ── campaigns ──────────────────────────────────────────────────────────── */
export const campaigns = () => api.get("/phish/campaigns", Q).then(data);
export const campaign = (id) => api.get(`/phish/campaigns/${id}`, Q).then(data);
export const createCampaign = (body) => api.post("/phish/campaigns", body, Q).then(full);
export const saveCampaign = (id, body) => api.patch(`/phish/campaigns/${id}`, body, Q).then(full);
export const deleteCampaign = (id) => api.delete(`/phish/campaigns/${id}`, Q).then(full);
export const previewCampaign = (id) => api.get(`/phish/campaigns/${id}/preview`, Q).then(data);
export const launchCampaign = (id) => api.post(`/phish/campaigns/${id}/launch`, {}, Q).then(full);
export const sendMore = (id) => api.post(`/phish/campaigns/${id}/send`, {}, Q).then(full);
export const testEmail = (body) => api.post("/phish/test-email", body, Q).then(full);   // v9.22.1
export const cancelCampaign = (id) => api.post(`/phish/campaigns/${id}/cancel`, {}, Q).then(full);
export const results = (id) => api.get(`/phish/campaigns/${id}/results`, Q).then(data);
export const markReported = (cid, tid) => api.post(`/phish/campaigns/${cid}/targets/${tid}/report`, {}, Q).then(full);

/* ── v9.23.0: scheduling, programmes, reports ───────────────────────────── */
export const scheduleCampaign = (id, start_at) => api.post(`/phish/campaigns/${id}/schedule`, { start_at }, Q).then(full);
export const unscheduleCampaign = (id) => api.post(`/phish/campaigns/${id}/unschedule`, {}, Q).then(full);
export const programs = () => api.get("/phish/programs", Q).then(data);
export const createProgram = (body) => api.post("/phish/programs", body, Q).then(full);
export const saveProgram = (id, body) => api.put(`/phish/programs/${id}`, body, Q).then(full);
export const deleteProgram = (id) => api.delete(`/phish/programs/${id}`, Q).then(full);
export const reports = () => api.get("/phish/reports", Q).then(data);
export const reportPeople = (params) => api.get("/phish/reports/people", { ...Q, params }).then(data);
export const reportPerson = (email) => api.get("/phish/reports/person", { ...Q, params: { email } }).then(data);

export const LEVEL_LABEL = { high: "High", medium: "Medium", low: "Low" };
export const SPREADS = [[0, "All at once"], [60, "Over 1 hour"], [240, "Over 4 hours"], [480, "Over 8 hours"], [1440, "Over 1 day"], [4320, "Over 3 days"], [7200, "Over 5 days"]];
export const browserZone = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (e) { return "UTC"; } };
export const ZONES = ["UTC", "Asia/Kolkata", "Asia/Dubai", "Asia/Singapore", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney"];
/** A stored moment as the viewer's local date and time. */
export const fmtWhen = (iso) => { if (!iso) return ""; const d = new Date(iso); return Number.isNaN(d.getTime()) ? "" : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); };
/** A stored moment as the value of an <input type="datetime-local"> (local time). */
export const toLocalInput = (iso) => { if (!iso) return ""; const d = new Date(iso); if (Number.isNaN(d.getTime())) return ""; const p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
export const fromLocalInput = (v) => { if (!v) return null; const d = new Date(v); return Number.isNaN(d.getTime()) ? null : d.toISOString(); };
/** The schedule of a campaign or programme in a few words. */
export const scheduleText = (c) => {
  const sp = SPREADS.find(([m]) => m === (c.spread_minutes || 0));
  const parts = [sp ? sp[1].toLowerCase() : `over ${c.spread_minutes} minutes`];
  if (c.window_start !== null && c.window_start !== undefined) parts.push(`${String(c.window_start).padStart(2, "0")}:00–${String(c.window_end).padStart(2, "0")}:00`);
  if (c.weekdays_only) parts.push("Monday to Friday");
  if ((c.window_start !== null && c.window_start !== undefined) || c.weekdays_only) parts.push(`${c.timezone || "UTC"} time`);
  return parts.join(", ");
};

/* ── v9.24.0: training, approval, the Microsoft 365 directory, the report mailbox ── */
export const training = (params) => api.get("/phish/training", { ...Q, params }).then(data);
export const assignTraining = (body) => api.post("/phish/training/assign", body, Q).then(full);
export const remindTraining = (id) => api.post(`/phish/training/${id}/remind`, {}, Q).then(full);
export const lessons = () => api.get("/phish/lessons", Q).then(data);
export const lesson = (id) => api.get(`/phish/lessons/${id}`, Q).then(data);
export const createLesson = (body) => api.post("/phish/lessons", body, Q).then(full);
export const saveLesson = (id, body) => api.put(`/phish/lessons/${id}`, body, Q).then(full);
export const deleteLesson = (id) => api.delete(`/phish/lessons/${id}`, Q).then(full);
export const requestApproval = (id, note = "") => api.post(`/phish/campaigns/${id}/request-approval`, { note }, Q).then(full);
export const approveCampaign = (id, note = "") => api.post(`/phish/campaigns/${id}/approve`, { note }, Q).then(full);
export const rejectCampaign = (id, note) => api.post(`/phish/campaigns/${id}/reject`, { note }, Q).then(full);
export const directories = () => api.get("/phish/directories", Q).then(data);
export const syncAudience = (id) => api.post(`/phish/audiences/${id}/sync`, {}, Q).then(full);
export const checkReportMailbox = () => api.post("/phish/report-mailbox/check", {}, Q).then(full);

export const TOPIC_LABEL = { credential: "Fake sign-in pages", link: "Suspicious links", attachment: "Attachments", general: "General" };
export const REASON_LABEL = { clicked: "Clicked a simulation", submitted: "Would have given a password", manual: "Assigned by hand" };
export const TRAIN_LABEL = { open: "Open", overdue: "Overdue", completed: "Completed" };
