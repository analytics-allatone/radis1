/** Pure helpers for the Kubernetes page (tested in k8sFormat.test.js). */
export { fmtBytes, fmtNum, rel, hhmm, minuteLabel, clockIso, minuteOf, dayOf } from "../CloudMon/cloudmonFormat";

export const TABS = [
  ["overview", "Overview"], ["nodes", "Nodes"], ["workloads", "Workloads"], ["pods", "Pods"], ["services", "Services & Ingress"],
  ["events", "Events"], ["security", "Security"], ["map", "Service map"],
];

export const MODES = {
  api: { label: "API", hint: "Read the cluster through the Kubernetes API with a read-only service-account token or a kubeconfig. Workloads, events, metrics, logs." },
  agent: { label: "Agent on each node", hint: "The RADIS-Agent runs as a DaemonSet on every node: processes, network flows and container logs inside the pods. No API access needed." },
  both: { label: "Both", hint: "API for workloads, events, metrics and logs, plus the node agent for processes, flows and container logs. Recommended." },
};

export const WORKLOAD_KINDS = ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"];

/** CPU in cores → "153m" / "1.96". */
export function fmtCores(v) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  if (n < 1) return `${Math.round(n * 1000)}m`;
  return n >= 10 ? n.toFixed(0) : String(parseFloat(n.toFixed(2)));
}

/** Age like kubectl: 45s, 12m, 5h, 3d, 2y. */
export function age(iso, now = Date.now()) {
  if (!iso) return "—";
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 120) return `${Math.round(s)}s`;
  if (s < 7200) return `${Math.round(s / 60)}m`;
  if (s < 172800) return `${Math.round(s / 3600)}h`;
  if (s < 2 * 365 * 86400) return `${Math.round(s / 86400)}d`;
  return `${Math.round(s / (365 * 86400))}y`;
}

/** Tone for a pod status word / workload status / node readiness. */
export function statusTone(s) {
  const v = String(s || "").toLowerCase();
  if (["running", "succeeded", "completed", "healthy", "ready", "connected", "active", "scheduled", "normal", "true"].includes(v)) return "success";
  if (["pending", "containercreating", "podinitializing", "init:running", "degraded", "terminating", "never synced", "scaled to 0", "suspended", "partly running", "agent mode", "low", "medium"].includes(v)) return "warning";
  if (["failed", "error", "crashloopbackoff", "imagepullbackoff", "errimagepull", "oomkilled", "unavailable", "notready", "unknown", "evicted", "createcontainerconfigerror", "warning", "high", "exited"].includes(v)) return "danger";
  if (v.startsWith("init:")) return "warning";
  return "muted";
}

/** "3/4 nodes ready" style ratio with its tone. */
export function readyRatio(ready, total) {
  if (!total) return { text: "—", tone: "muted" };
  return { text: `${ready}/${total}`, tone: ready === total ? "success" : ready === 0 ? "danger" : "warning" };
}

/** Pods by phase → ordered list [[phase, n]] (Running, Pending, Failed, Succeeded, others). */
export function phaseList(byPhase = {}) {
  const order = ["Running", "Pending", "Failed", "Succeeded", "Unknown"];
  return Object.entries(byPhase).sort((a, b) => {
    const ia = order.indexOf(a[0]); const ib = order.indexOf(b[0]);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
  });
}

/** Usage against a limit / request in percent (null when either is unknown). */
export function usagePct(used, limit) {
  if (used == null || !limit) return null;
  return Math.round((100 * Number(used)) / Number(limit));
}

/** Replicas column of a workload summary. */
export function replicas(kind, s = {}) {
  if (kind === "CronJob") return s.suspend ? "suspended" : `${s.active || 0} active`;
  if (kind === "Job") return `${s.succeeded || 0}/${s.completions ?? 1}${s.failed ? ` · ${s.failed} failed` : ""}`;
  if (kind === "DaemonSet") return `${s.ready || 0}/${s.desired || 0}`;
  if (kind === "Deployment") return `${s.available || 0}/${s.desired ?? 0}`;
  return `${s.ready || 0}/${s.desired ?? 0}`;
}

/** Link to the Containers page for one pod (contract with the containers area). */
export function containersLink({ k8s_cluster: c, namespace, pod } = {}) {
  const sp = new URLSearchParams();
  if (c) sp.set("k8s_cluster", c);
  if (namespace) sp.set("namespace", namespace);
  if (pod) sp.set("pod", pod);
  return `/app/containers?${sp.toString()}`;
}

/** Highlight level of one log line (for colouring). */
export function logLevel(msg) {
  const m = String(msg || "");
  if (/\b(ERROR|FATAL|PANIC|CRITICAL|Exception|Traceback)\b|panic:/i.test(m)) return "error";
  if (/\b(WARN|WARNING)\b/i.test(m)) return "warning";
  return "";
}

/** Merge a polled log tail into the lines shown (follow mode): keeps order, drops repeats by timestamp + text. */
export function mergeLines(prev = [], next = [], cap = 5000) {
  const seen = new Set(prev.map((l) => `${l.at}|${l.message}`));
  const out = prev.concat(next.filter((l) => !seen.has(`${l.at}|${l.message}`)));
  return out.length > cap ? out.slice(out.length - cap) : out;
}

/** Service map layout: columns ingress → service → workload → node / external. */
export function layoutMap(nodes = []) {
  const colOf = (n) => (n.type === "ingress" ? 0 : n.type === "service" ? 1 : n.type === "workload" ? 2 : 3);
  const cols = [[], [], [], []];
  nodes.forEach((n) => cols[colOf(n)].push(n));
  cols.forEach((c) => c.sort((a, b) => String(a.label).localeCompare(String(b.label))));
  const W = 1000; const rowH = 56;
  const H = Math.max(200, rowH * Math.max(...cols.map((c) => c.length), 1) + 40);
  const pos = {};
  cols.forEach((c, ci) => {
    const x = 16 + ci * ((W - 200) / 3);
    const gap = (H - 40) / Math.max(c.length, 1);
    c.forEach((n, i) => { pos[n.id] = { x, y: 20 + i * gap, w: 168, h: 40 }; });
  });
  return { pos, width: W, height: H };
}

export const EDGE_COLORS = { ingress: "#2563eb", endpoints: "#64748b", to_service: "#16a34a", pod_to_pod: "#0e9db8", egress: "#d97706", to_private: "#7c3aed", inbound: "#dc2626" };
export const EDGE_LABELS = { ingress: "ingress → service", endpoints: "service → pods (endpoints)", to_service: "pod → service", pod_to_pod: "pod → pod", egress: "egress to internet", to_private: "to private network", inbound: "inbound from outside" };

/** Trigger a browser download of text content. */
export function downloadText(filename, text, type = "text/plain") {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
