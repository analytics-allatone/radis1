/*
 * Events allowlist (v9.3) — the pure helpers behind the Allowlist tab, the
 * entry drawer and "Allowlist…" on an Events row.
 *
 * The server validates every entry (src/allowlist/matcher.py); what is here is
 * the same rules, kept just close enough to highlight a bad line or field as it
 * is typed. Nothing here invents a figure: counts and hits always come from the
 * API.
 */

export const Q = { skipGlobalLoader: true };

export const errText = (e) => {
  const d = e?.response?.data?.detail;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  if (d && typeof d === "object") return d.message || JSON.stringify(d);
  return d || e?.message || String(e);
};

/** Matchers whose value is a list (one value per line in the editor). */
export const LIST_KEYS = [
  "rule", "category", "process", "image", "sha256", "parent", "user",
  "dst_ip", "dst_port", "src_ip", "file_path", "registry_key",
];

/** Short labels for the matcher chips in the table. */
export const SHORT = {
  rule: "rule", category: "category", severity_max: "severity ≤", process: "process", image: "path",
  sha256: "sha256", parent: "parent", cmdline: "cmdline", user: "user", dst_ip: "dst", dst_port: "port",
  src_ip: "src", file_path: "file", registry_key: "registry", raw: "field",
};

export const SEVERITY_NAMES = { 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical" };

export const STATES = [
  { id: "", label: "Any state" },
  { id: "active", label: "Active" },
  { id: "disabled", label: "Disabled" },
  { id: "expired", label: "Expired" },
];

/** "C:\…\java.exe" — long values shortened from the left, where paths repeat. */
export function shorten(v, max = 46) {
  const s = String(v ?? "");
  return s.length > max ? `…${s.slice(s.length - max + 1)}` : s;
}

/** One chip per matcher: [{key, label, text, title}]. */
export function matcherChips(m = {}) {
  const out = [];
  for (const k of LIST_KEYS) {
    const vals = m[k];
    if (!vals || !vals.length) continue;
    const first = k === "sha256" ? `${vals[0].slice(0, 12)}…` : shorten(vals[0], 40);
    out.push({ key: k, label: SHORT[k], text: vals.length > 1 ? `${first} +${vals.length - 1}` : first, title: vals.join("\n") });
  }
  if (m.severity_max) out.push({ key: "severity_max", label: SHORT.severity_max, text: SEVERITY_NAMES[m.severity_max] || String(m.severity_max), title: "" });
  if (m.cmdline) out.push({ key: "cmdline", label: m.cmdline.op === "regex" ? "cmdline ~" : "cmdline", text: shorten(m.cmdline.value, 40), title: m.cmdline.value });
  for (const c of m.raw || []) {
    const v = Array.isArray(c.value) ? c.value.join(",") : c.value ?? "";
    out.push({ key: "raw", label: SHORT.raw, text: shorten(`${c.field} ${c.op} ${v}`.trim(), 40), title: `${c.field} ${c.op} ${v}` });
  }
  return out;
}

export function scopeText(e) {
  if (!e || !e.scope || e.scope === "all") return "All agents";
  const list = e[`scope_${e.scope}`] || [];
  const noun = { agents: "agent", groups: "group", sites: "site" }[e.scope];
  if (list.length === 1) return `${noun[0].toUpperCase()}${noun.slice(1)} ${list[0]}`;
  return `${list.length} ${noun}s`;
}

/* ── the form (what the drawer edits) ─────────────────────────────────── */

/** An entry / draft → the drawer's form state (lists as one-value-per-line text). */
export function toForm(e = {}) {
  const m = e.matchers || {};
  const lists = {};
  for (const k of LIST_KEYS) lists[k] = (m[k] || []).join("\n");
  return {
    name: e.name || "",
    reason: e.reason || "",
    owner: e.owner || "",
    kind: e.kind || "allowlist",
    action: e.action || "mute",
    enabled: e.enabled !== false,
    expires: e.expires_at ? String(e.expires_at).slice(0, 10) : "",
    expiresIso: e.expires_at || "",
    scope: e.scope || "all",
    scope_agents: e.scope_agents || [],
    scope_groups: e.scope_groups || [],
    scope_sites: e.scope_sites || [],
    lists,
    severity_max: m.severity_max ? String(m.severity_max) : "",
    cmdline_op: (m.cmdline && m.cmdline.op) || "contains",
    cmdline: (m.cmdline && m.cmdline.value) || "",
    raw: (m.raw || []).map((c) => ({ field: c.field, op: c.op, value: Array.isArray(c.value) ? c.value.join(",") : c.value ?? "" })),
  };
}

const lines = (t) => String(t || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

/** Expiry sent to the server: an unchanged stored date-time stays exact; a picked date = the end of that day (UTC). */
function expiryOut(f) {
  if (!f.expires) return null;
  if (f.expiresIso && String(f.expiresIso).slice(0, 10) === f.expires) return f.expiresIso;
  return f.expires;
}

/** The form → the API body. */
export function fromForm(f) {
  const matchers = {};
  for (const k of LIST_KEYS) {
    const v = lines(f.lists[k]);
    if (v.length) matchers[k] = v;
  }
  if (f.severity_max) matchers.severity_max = Number(f.severity_max);
  if (f.cmdline.trim()) matchers.cmdline = { op: f.cmdline_op, value: f.cmdline };
  const raw = f.raw.filter((c) => c.field.trim()).map((c) => {
    const op = c.op || "eq";
    if (op === "exists" || op === "not_exists") return { field: c.field.trim(), op };
    const value = op === "in" || op === "not_in" ? String(c.value).split(",").map((s) => s.trim()).filter(Boolean) : c.value;
    return { field: c.field.trim(), op, value };
  });
  if (raw.length) matchers.raw = raw;
  return {
    name: f.name.trim(),
    reason: f.reason.trim(),
    owner: f.owner.trim() || null,
    kind: f.kind,
    action: f.action,
    enabled: f.enabled,
    expires_at: expiryOut(f),
    scope: f.scope,
    scope_agents: f.scope === "agents" ? f.scope_agents : [],
    scope_groups: f.scope === "groups" ? f.scope_groups : [],
    scope_sites: f.scope === "sites" ? f.scope_sites : [],
    matchers,
  };
}

const SHA = /^[0-9a-fA-F]{64}$/;
const PORT = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]?\d))?$/;
const IPV6 = /^[0-9a-fA-F:.]+(\/(12[0-8]|1[01]\d|[1-9]?\d))?$/;

function portOk(s) {
  const m = PORT.exec(s);
  if (!m) return false;
  const a = Number(m[1]);
  const b = m[2] ? Number(m[2]) : a;
  return a >= 1 && a <= b && b <= 65535;
}

export function ipOk(s) {
  return IPV4.test(s) || (s.includes(":") && IPV6.test(s));
}

/** Field-level problems of an API body: {field: message}. Empty object = fine to send. */
export function problems(body, { forPreview = false } = {}) {
  const p = {};
  const m = body.matchers || {};
  if (!forPreview) {
    if (!body.name) p.name = "Give the entry a name.";
    if ((body.reason || "").length < 3) p.reason = "Say why this activity is known-good.";
    if (body.scope !== "all" && !(body[`scope_${body.scope}`] || []).length) p.scope = `Pick at least one ${body.scope.slice(0, -1)}.`;
    if (body.expires_at && Date.parse(body.expires_at.length === 10 ? `${body.expires_at}T23:59:59Z` : body.expires_at) <= Date.now()) {
      p.expires = "The expiry must be in the future.";
    }
  }
  const bad = (k, why) => { p[k] = why; };
  (m.sha256 || []).forEach((v) => { if (!SHA.test(v)) bad("sha256", `“${v}” is not a SHA-256 (64 hex characters).`); });
  (m.dst_ip || []).forEach((v) => { if (!ipOk(v)) bad("dst_ip", `“${v}” is not an IP address or CIDR range.`); });
  (m.src_ip || []).forEach((v) => { if (!ipOk(v)) bad("src_ip", `“${v}” is not an IP address or CIDR range.`); });
  (m.dst_port || []).forEach((v) => { if (!portOk(v)) bad("dst_port", `“${v}” is not a port (1-65535) or a range (8000-8100).`); });
  if (m.cmdline && m.cmdline.op === "regex") {
    try { new RegExp(m.cmdline.value); } catch (e) { bad("cmdline", "Not a valid regular expression."); }
  }
  const keys = Object.keys(m);
  if (body.kind === "rule_disable") {
    if (!m.rule) p.matchers = "Name the rule to disable.";
    else if (keys.some((k) => k !== "rule")) p.matchers = "“Disable this rule” matches the rule only.";
  } else if (!keys.length) {
    p.matchers = "Add at least one matcher — prefer image path + SHA-256 over a bare name.";
  } else if (keys.every((k) => k === "category" || k === "severity_max")) {
    p.matchers = "Category or severity alone would silence a whole class of activity — add a rule, process, path, hash, user, address or field.";
  }
  return p;
}

/* ── text lines (import / export) ──────────────────────────────────────── */

const LINE_KEYS = new Set([
  "name", "reason", "owner", "action", "kind", "enabled", "expires", "expires_at", "scope",
  ...LIST_KEYS, "severity_max", "severity", "cmdline", "cmdline_re", "field",
]);

/** Split on ';' that is not written as '\;'. */
function splitParts(s) {
  const out = [];
  let cur = "";
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === "\\" && s[i + 1] === ";") { cur += ";"; i += 1; continue; }
    if (s[i] === ";") { out.push(cur); cur = ""; continue; }
    cur += s[i];
  }
  out.push(cur);
  return out.map((x) => x.trim()).filter(Boolean);
}

/** Check one import line the way the server will: null when fine (or blank / comment), else the reason. */
export function lineProblem(line) {
  const s = String(line || "").trim();
  if (!s || s.startsWith("#")) return null;
  const seen = {};
  for (const part of splitParts(s)) {
    const i = part.indexOf("=");
    if (i < 1) return `“${part.slice(0, 30)}” is not key=value`;
    const k = part.slice(0, i).trim().toLowerCase();
    const v = part.slice(i + 1).trim();
    if (!LINE_KEYS.has(k)) return `unknown key “${k}”`;
    seen[k] = v;
    if (k === "action" && !["drop", "mute"].includes(v.toLowerCase())) return "action must be drop or mute";
    if (k === "sha256" && v.split(",").some((x) => !SHA.test(x.trim()))) return "sha256 needs 64 hex characters";
    if ((k === "dst_ip" || k === "src_ip") && v.split(",").some((x) => !ipOk(x.trim()))) return `${k}: not an IP or CIDR`;
    if (k === "dst_port" && v.split(",").some((x) => !portOk(x.trim()))) return "dst_port: a port or a range";
    if (k === "scope" && !/^(all|(agents|groups|sites):.+)$/i.test(v)) return "scope: all, agents:a,b, groups:g or sites:s";
    if ((k === "expires" || k === "expires_at") && v && Number.isNaN(Date.parse(v))) return "expires: a date (YYYY-MM-DD)";
  }
  if (!seen.name) return "name= is required";
  if ((seen.reason || "").length < 3) return "reason= is required (why it is known-good)";
  const matchers = Object.keys(seen).filter((k) => [...LIST_KEYS, "severity_max", "severity", "cmdline", "cmdline_re", "field"].includes(k));
  if (!matchers.length) return "at least one matcher (rule=, process=, image=, sha256=, …)";
  return null;
}

/** Every line's problem: [{no, raw, error}]. */
export function textProblems(text) {
  return String(text || "").split(/\r?\n/).map((raw, i) => ({ no: i + 1, raw, error: lineProblem(raw) })).filter((x) => x.error);
}

export function countLines(text) {
  return String(text || "").split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#")).length;
}

/* ── small visual helpers ─────────────────────────────────────────────── */

/** SVG polyline points for a sparkline of counts (oldest first). */
export function sparkPoints(values = [], w = 72, h = 18) {
  if (!values.length) return "";
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? w / (values.length - 1) : 0;
  return values.map((v, i) => `${(i * step).toFixed(1)},${(h - 1 - (v / max) * (h - 2)).toFixed(1)}`).join(" ");
}

export function fmt(n) {
  return Number(n || 0).toLocaleString();
}

export function when(iso) {
  return iso ? new Date(iso).toLocaleString() : "never";
}

/** "in 12 days" / "3 days ago" for an expiry. */
export function expiryText(iso, now = Date.now()) {
  if (!iso) return "No expiry";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const days = Math.round((t - now) / 86400000);
  if (t <= now) return `Expired ${new Date(t).toLocaleDateString()}`;
  if (days < 1) return "Expires today";
  return `Expires in ${days} day${days === 1 ? "" : "s"}`;
}

/** yyyy-mm-dd, n days from today (local), for the quick expiry buttons. */
export function inDays(n, from = new Date()) {
  const d = new Date(from.getTime() + n * 86400000);
  const pad = (x) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
