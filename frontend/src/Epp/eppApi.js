import api from "../api/api";

/* v9.20.0 - Endpoint protection API */
const Q = { skipGlobalLoader: true };
const data = (r) => r?.data?.data;
const full = (r) => ({ data: r?.data?.data, message: r?.data?.message });
export const errText = (e, fb = "Something went wrong.") => {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => `${(x.loc || []).slice(1).join(".")}: ${x.msg}`).join("; ");
  return e?.message || fb;
};

export const overview = (days) => api.get("/epp/overview", { ...Q, params: { days } }).then(data);
export const detections = (params) => api.get("/epp/detections", { ...Q, params }).then(data);
export const detection = (id) => api.get(`/epp/detections/${id}`, Q).then(data);
export const updateDetections = (body) => api.patch("/epp/detections", body, Q).then(full);
export const mitigate = (body) => api.post("/epp/mitigate", body, Q).then(full);

export const policies = () => api.get("/epp/policies", Q).then(data);
export const createPolicy = (body) => api.post("/epp/policies", body, Q).then(full);
export const savePolicy = (id, body) => api.put(`/epp/policies/${id}`, body, Q).then(full);
export const deletePolicy = (id) => api.delete(`/epp/policies/${id}`, Q).then(full);
export const policyVersions = (id) => api.get(`/epp/policies/${id}/versions`, Q).then(data);
export const restoreVersion = (id, v) => api.post(`/epp/policies/${id}/versions/${v}/restore`, {}, Q).then(full);
export const auditPreview = (id) => api.get(`/epp/policies/${id}/audit-preview`, Q).then(data);

export const rules = () => api.get("/epp/rules", Q).then(data);
export const testRule = (body) => api.post("/epp/rules/test", body, Q).then(data);
export const createRule = (body) => api.post("/epp/rules", body, Q).then(full);
export const saveRule = (id, body) => api.put(`/epp/rules/${id}`, body, Q).then(full);
export const deleteRule = (id) => api.delete(`/epp/rules/${id}`, Q).then(full);
export const importYara = (body) => api.post("/epp/rules/import-yara", body, Q).then(full);

export const hashes = () => api.get("/epp/hashes", Q).then(data);
export const addHashes = (body) => api.post("/epp/hashes", body, Q).then(full);
export const deleteHash = (id) => api.delete(`/epp/hashes/${id}`, Q).then(full);

export const exclusions = () => api.get("/epp/exclusions", Q).then(data);
export const addExclusion = (body) => api.post("/epp/exclusions", body, Q).then(full);
export const deleteExclusion = (id) => api.delete(`/epp/exclusions/${id}`, Q).then(full);

export const machines = () => api.get("/epp/machines", Q).then(data);
export const pushMachine = (agent) => api.post(`/epp/machines/${encodeURIComponent(agent)}/push`, {}, Q).then(full);
export const scanMachine = (agent, body) => api.post(`/epp/machines/${encodeURIComponent(agent)}/scan`, body, { ...Q, timeout: 130000 }).then(full);

export const when = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
export const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
export const ENGINE_LABEL = { hash: "Hash blocklist", pattern: "Pattern rule", yara: "YARA rule", heuristic: "Heuristics", ransomware: "Ransomware" };
export const ACTION_LABEL = { detected: "Reported only", quarantined: "Quarantined", quarantine_failed: "Quarantine failed", killed: "Process killed", isolated: "Machine isolated" };
export const STATUS_LABEL = { new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };
export const MODE_LABEL = { off: "Off", audit: "Audit", protect: "Protect" };
export const STATE_LABEL = { off: "Off", audit: "Audit (report only)", protect: "Protected", out_of_date: "Policy out of date", not_reported: "No answer from the agent" };
export const duration = (s) => (s == null ? "—" : s < 1 ? "under 1 s" : s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d`);
