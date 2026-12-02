import api from "../api/api";

/* v9.19.0 - EDR API (isolation, quarantine, hunting, storyline) */
const Q = { skipGlobalLoader: true };
const data = (r) => r?.data?.data;
const full = (r) => ({ data: r?.data?.data, message: r?.data?.message });
export const errText = (e, fb = "Something went wrong.") => {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => x.msg).join("; ");
  return e?.message || fb;
};

export const isolationOf = (agent) => api.get(`/edr/isolation/${encodeURIComponent(agent)}`, Q).then(data);
export const isolationList = () => api.get("/edr/isolation", Q).then(data);
export const isolate = (body) => api.post("/edr/isolate", body, Q).then(full);
export const release = (body) => api.post("/edr/release", body, Q).then(full);

export const quarantineList = (params) => api.get("/edr/quarantine", { ...Q, params }).then(data);
export const quarantine = (body) => api.post("/edr/quarantine", body, Q).then(full);
export const restoreFile = (id, body) => api.post(`/edr/quarantine/${id}/restore`, body, Q).then(full);

export const huntCatalog = () => api.get("/edr/hunt/catalog", Q).then(data);
export const runHunt = (body) => api.post("/edr/hunt", body, Q).then(data);
export const saveHunt = (body) => api.post("/edr/hunt/saved", body, Q).then(full);
export const deleteHunt = (id) => api.delete(`/edr/hunt/saved/${id}`, Q).then(full);

export const storyline = (alertId) => api.get(`/edr/storyline/${alertId}`, Q).then(data);

export const when = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "");
export const SEV = { 5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info" };
