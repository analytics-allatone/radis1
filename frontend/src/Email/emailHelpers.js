/**
 * Email security — pure helpers (no React, no network). Unit-tested in
 * emailHelpers.test.js.
 */

export const VERDICTS = ["clean", "bulk", "spam", "suspicious", "phish", "malware"];

export const VERDICT_LABEL = {
  clean: "Clean", bulk: "Bulk", spam: "Spam", suspicious: "Suspicious", phish: "Phishing", malware: "Malware",
};

export const ACTIONS = ["deliver", "tag", "junk", "quarantine", "delete"];

export const ACTION_LABEL = {
  deliver: "Deliver", tag: "Tag (header / category / label)", junk: "Move to junk / spam",
  quarantine: "Quarantine", delete: "Delete (recoverable)",
};

export const KIND_LABEL = { m365: "Microsoft 365", gmail: "Google Workspace", mailserver: "Mail server" };

export const DIRECTION_LABEL = { inbound: "Inbound", outbound: "Outbound", internal: "Internal", unknown: "Unknown" };

/** cs-badge modifier for a verdict. */
export function verdictTone(v) {
  if (v === "phish" || v === "malware") return "cs-badge-danger";
  if (v === "spam" || v === "suspicious") return "cs-badge-warning";
  if (v === "clean") return "cs-badge-success";
  return "";
}

/** 0–100 score → tone used by the score pill. */
export function scoreTone(score) {
  const s = Number(score) || 0;
  if (s >= 70) return "danger";
  if (s >= 40) return "warning";
  return "ok";
}

const DOMAIN_RX = /^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{1,62}$/;
const LOCAL_RX = /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$/;

function isIPv4(v) {
  const p = v.split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255);
}

function isIPv6(v) {
  return /^[0-9a-f:]+$/.test(v) && v.includes(":") && (v.match(/::/g) || []).length <= 1 && v.split(":").length <= 8;
}

/**
 * One allow/block entry → {kind, value} or null. Mirrors email_security/lists.py:
 * address (a@x.com), domain (x.com, @x.com, *.x.com), ip (1.2.3.4, 10.0.0.0/8, IPv6).
 */
export function classifyEntry(raw) {
  let v = String(raw || "").trim().replace(/^[<"']+|[>"']+$/g, "").toLowerCase().replace(/\.$/, "");
  if (!v) return null;
  if (v.includes("/")) {
    const [ip, bits] = v.split("/");
    const n = Number(bits);
    if (/^\d+$/.test(bits) && ((isIPv4(ip) && n <= 32) || (isIPv6(ip) && n <= 128))) return { kind: "ip", value: `${ip}/${n}` };
    return null;
  }
  if (isIPv4(v) || isIPv6(v)) return { kind: "ip", value: v };
  if (v.includes("@") && !v.startsWith("@")) {
    const at = v.lastIndexOf("@");
    const local = v.slice(0, at);
    const dom = v.slice(at + 1);
    return LOCAL_RX.test(local) && DOMAIN_RX.test(dom) ? { kind: "address", value: `${local}@${dom}` } : null;
  }
  v = v.replace(/^@/, "").replace(/^\*\./, "");
  return DOMAIN_RX.test(v) ? { kind: "domain", value: v } : null;
}

/** Pasted text (commas, semicolons, spaces, new lines) → {valid: [{kind, value}], invalid: [text]} without duplicates. */
export function parseEntries(text) {
  const valid = [];
  const invalid = [];
  const seen = new Set();
  String(text || "")
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean)
    .forEach((tok) => {
      const c = classifyEntry(tok);
      if (!c) {
        if (!invalid.includes(tok)) invalid.push(tok);
        return;
      }
      const key = `${c.kind}:${c.value}`;
      if (!seen.has(key)) {
        seen.add(key);
        valid.push(c);
      }
    });
  return { valid, invalid };
}

/** "a@x.com, b@x.com\nc@x.com" → ["a@x.com", ...] (mailboxes, server IPs). */
export function splitList(text) {
  if (Array.isArray(text)) return text.map((s) => String(s).trim()).filter(Boolean);
  return String(text || "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}

/** Stable deep comparison for unsaved-changes indicators. */
export function isDirty(a, b) {
  const norm = (x) => JSON.stringify(x, (k, v) => (v && typeof v === "object" && !Array.isArray(v)
    ? Object.keys(v).sort().reduce((o, key) => { o[key] = v[key]; return o; }, {})
    : v));
  return norm(a) !== norm(b);
}

/** Message-list filters → query params, dropping empty values. */
export function buildMessageParams(filters, page = 1, pageSize = 25) {
  const p = { page, page_size: pageSize };
  Object.entries(filters || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && String(v).trim() !== "") p[k] = typeof v === "string" ? v.trim() : v;
  });
  return p;
}

export function fmtBytes(n) {
  if (n === null || n === undefined || n === "") return "—";
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return "—";
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(1)} MB`;
}

export function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" });
}

export function relTime(iso, now = Date.now()) {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "never";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

/** Overview trend rows → chart points with a short axis label. */
export function trendPoints(trend, bucket = "hour") {
  return (trend || []).map((p) => {
    const d = new Date(p.t);
    const label = bucket === "day"
      ? d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" })
      : d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" });
    const threats = (p.phish || 0) + (p.malware || 0);
    return { ...p, label, threats, junk: (p.spam || 0) + (p.bulk || 0) };
  });
}

/** Connector health → {tone, label} for the status pill. */
export function connectorHealth(c) {
  if (!c) return { tone: "", label: "—" };
  if (!c.enabled || c.status === "disabled") return { tone: "", label: "Disabled" };
  if (c.status === "error") return { tone: "cs-badge-danger", label: "Error" };
  if (c.status === "ok") return { tone: "cs-badge-success", label: "Healthy" };
  return { tone: "cs-badge-warning", label: c.kind === "mailserver" ? "Waiting for logs" : "Not polled yet" };
}

/** Empty-state copy: what to connect next, based on the overview's setup block. */
export function setupHint(setup) {
  if (!setup) return null;
  if (!setup.connectors) {
    return "No mail source connected yet. Add Microsoft 365, Google Workspace or your own mail server under Connectors — "
      + "messages appear here as soon as the first poll or mail log arrives.";
  }
  if (!(setup.org_domains || []).length) {
    return "Add your organisation's domains under Policy & lists so spoofing and lookalike domains are detected.";
  }
  return null;
}

/** Which actions make sense for a message in its current state. */
export function availableActions(msg) {
  if (!msg) return [];
  const q = msg.quarantine_state;
  if (q === "quarantined") return ["release", "release_allow", "delete"];
  if (q === "deleted") return ["release"];
  if (msg.connector_kind === "mailserver") return msg.queue_id ? ["quarantine", "delete"] : [];
  return ["quarantine", "junk", "delete"];
}

export const ACTION_BUTTON = {
  release: "Release", release_allow: "Release & allow sender", delete: "Delete", quarantine: "Quarantine",
  junk: "Move to junk",
};

/** Policy editor model ⇄ API body. */
export function policyBody(model) {
  const rules = {};
  VERDICTS.forEach((v) => {
    const r = (model.rules || {})[v];
    if (r) rules[v] = { min_score: Math.max(0, Math.min(100, Number(r.min_score) || 0)), action: r.action };
  });
  return {
    rules,
    org_domains: splitList(model.org_domains_text ?? (model.org_domains || []).join("\n")).map((d) => d.toLowerCase()),
    options: { ...(model.options || {}) },
  };
}
