import api from "../api/api";

/* v9.18.0 - alert settings API */
const Q = { skipGlobalLoader: true };
const data = (r) => r?.data?.data;
const full = (r) => ({ data: r?.data?.data, message: r?.data?.message });
export const errText = (e, fallback = "Something went wrong.") => {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => `${(x.loc || []).slice(-1)[0] || ""}: ${x.msg}`).join("; ");
  return e?.message || fallback;
};
export const overview = () => api.get("/alerting/overview", Q).then(data);
export const savePolicy = (kind, scopeId, body) => api.put(`/alerting/policy/${kind}${scopeId ? `/${encodeURIComponent(scopeId)}` : ""}`, body, Q).then(full);
export const sendTest = (kind, scopeId, recipients) => api.post("/alerting/test", { kind, scope_id: scopeId || "", ...(recipients ? { recipients } : {}) }, Q).then(full);
export const patchRule = (ruleId, body) => api.patch(`/detections/rules/${encodeURIComponent(ruleId)}`, body, Q).then(full);
export const saveGroup = (id, body) => (id ? api.put(`/alerting/groups/${id}`, body, Q) : api.post("/alerting/groups", body, Q)).then(full);
export const deleteGroup = (id) => api.delete(`/alerting/groups/${id}`, Q).then(full);
export const saveTemplate = (id, body) => (id ? api.put(`/alerting/templates/${id}`, body, Q) : api.post("/alerting/templates", body, Q)).then(full);
export const deleteTemplate = (id) => api.delete(`/alerting/templates/${id}`, Q).then(full);
export const previewTemplate = (body) => api.post("/alerting/templates/preview", body, Q).then(data);
export const saveCustom = (id, body) => (id ? api.put(`/alerting/custom-rules/${id}`, body, Q) : api.post("/alerting/custom-rules", body, Q)).then(full);
export const deleteCustom = (id) => api.delete(`/alerting/custom-rules/${id}`, Q).then(full);
export const deliveries = (params) => api.get("/alerting/deliveries", { ...Q, params }).then(data);

export const SEV = { 5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info" };
export const LEVEL = { rule: "this alert", feature: "this feature", global: "All features" };
export const when = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "");
/** "window_minutes" -> "window minutes" */
export const paramLabel = (k) => String(k).replace(/_/g, " ");
