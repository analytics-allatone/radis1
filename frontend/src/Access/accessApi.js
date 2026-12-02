/**
 * Calls behind Administration → Users (v9.3): organizations, sites, roles,
 * users and scopes. Everything lives under /api/v1/rbac (see
 * src/api/v1/rbac_api.py); every change is audited server-side.
 */
import api from "../api/api";

export const Q = { skipGlobalLoader: true };

/** The API's error text for a failed call. */
export function err(e) {
  const d = e?.response?.data;
  if (typeof d?.detail === "string") return d.detail;
  if (Array.isArray(d?.detail)) return d.detail.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d?.message || e?.message || "Request failed";
}

const data = (r) => r?.data?.data;

export const rbacApi = {
  catalog: () => api.get("/rbac/catalog", Q).then(data),
  orgs: () => api.get("/rbac/organizations", Q).then(data),
  createOrg: (body) => api.post("/rbac/organizations", body, Q).then(data),
  updateOrg: (id, body) => api.put(`/rbac/organizations/${id}`, body, Q).then(data),
  deleteOrg: (id) => api.delete(`/rbac/organizations/${id}`, Q).then(data),
  moveAgents: (id, agentIds) => api.put(`/rbac/organizations/${id}/agents`, { agent_ids: agentIds }, Q).then((r) => r.data),
  allAgents: () => api.get("/rbac/agents", Q).then(data),
  sites: () => api.get("/rbac/sites", Q).then(data),
  createSite: (body) => api.post("/rbac/sites", body, Q).then(data),
  updateSite: (id, body) => api.put(`/rbac/sites/${id}`, body, Q).then(data),
  deleteSite: (id) => api.delete(`/rbac/sites/${id}`, Q).then(data),
  setSiteMembers: (id, body) => api.put(`/rbac/sites/${id}/members`, body, Q).then(data),
  roles: () => api.get("/rbac/roles", Q).then(data),
  createRole: (body) => api.post("/rbac/roles", body, Q).then(data),
  updateRole: (id, body) => api.put(`/rbac/roles/${id}`, body, Q).then(data),
  deleteRole: (id) => api.delete(`/rbac/roles/${id}`, Q).then(data),
  users: () => api.get("/rbac/users", Q).then(data),
  createUser: (body) => api.post("/rbac/users", body, Q).then(data),
  updateUser: (id, body) => api.put(`/rbac/users/${id}`, body, Q).then(data),
  deleteUser: (id) => api.delete(`/rbac/users/${id}`, Q).then(data),
  reset2fa: (id) => api.post(`/rbac/users/${id}/reset-2fa`, {}, Q).then(data),
  setPassword: (id, password) => api.post(`/rbac/users/${id}/password`, { password }, Q).then(data),
  scopeOptions: (orgId) => api.get("/rbac/scope-options", { ...Q, params: orgId ? { org_id: orgId } : {} }).then(data),
};

export const SCOPE_LABEL = { all: "All agents", sites: "Sites", groups: "Groups", agents: "Agents" };

/** "All agents of Default" / "Groups: Finance, HR" — one line for a table cell. */
export function scopeSummary(scope) {
  if (!scope || scope.kind === "all") return "All agents";
  const names = scope.labels && scope.labels.length ? scope.labels : (scope.ids || []).map((i) => `#${i}`);
  const shown = names.slice(0, 3).join(", ");
  return `${SCOPE_LABEL[scope.kind] || scope.kind}: ${shown}${names.length > 3 ? ` +${names.length - 3}` : ""}`;
}
