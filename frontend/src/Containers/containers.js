/* Shared bits of the Containers page (v9.4). */
export const Q = { skipGlobalLoader: true };

export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return d || e?.message || String(e);
};
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const ago = (iso) => {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};
export function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let v = Number(n); let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
export const fmtRate = (n) => (n == null ? "—" : `${fmtBytes(n)}/s`);
export const fmtPct = (n) => (n == null ? "—" : `${Number(n).toFixed(Number(n) < 10 ? 1 : 0)}%`);
export const short = (id) => String(id || "").slice(0, 12);

/** admin / analyst may run container actions (the server checks again). */
export const canAct = (role) => ["super_admin", "admin", "analyst"].includes(role);
export const canAdmin = (role) => ["super_admin", "admin"].includes(role);

export const STATE_TONE = { running: "ok", paused: "warn", restarting: "warn", created: "muted", exited: "muted", dead: "bad", gone: "muted", unknown: "muted" };
export const RUNTIME_LABEL = { docker: "Docker", podman: "Podman", containerd: "containerd", "cri-o": "CRI-O" };

export const ACTION_TEXT = {
  stop: "Stop the container (SIGTERM, SIGKILL after the grace period).",
  start: "Start the stopped container.",
  restart: "Stop and start the container.",
  kill: "Kill the container's main process at once (SIGKILL). For CRI: stop without grace.",
  pause: "Freeze every process of the container (cgroup freezer).",
  unpause: "Resume a paused container.",
  remove: "Remove the stopped container from the runtime (crictl rm).",
};

/** "agent/cid" from the URL -> [agent, cid] (agent names never contain "/"). */
export function splitRef(ref) {
  const s = String(ref || "");
  const i = s.lastIndexOf("/");
  return i > 0 ? [s.slice(0, i), s.slice(i + 1)] : [null, null];
}

export function k8sLabel(k) {
  if (!k || !k.pod) return null;
  return `${k.namespace}/${k.pod}${k.container ? ` · ${k.container}` : ""}`;
}
