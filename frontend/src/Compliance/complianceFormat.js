/**
 * Pure helpers for the compliance page — no React, so they can be unit tested.
 */

export const SECTIONS = [
  { id: "overview", label: "Overview" },
  { id: "inventory", label: "Inventory" },
  { id: "patching-os", label: "OS patching" },
  { id: "patching-db", label: "DB patching" },
  { id: "sources", label: "Regulatory sources" },
  { id: "controls", label: "Control detail" },
  { id: "posture", label: "Endpoint posture" },
  { id: "deviations", label: "Deviation alerts" },
  { id: "dataflow", label: "Data flow" },
  { id: "schedules", label: "Scheduled reports" },
];

export const LEVEL_ORDER = ["N", "N-1", "older", "eos", "unknown"];
export const LEVEL_LABEL = { N: "N (current)", "N-1": "N-1", older: "Older than N-1", eos: "End of support", unknown: "Unknown" };

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

export function pct(n) {
  if (n == null || Number.isNaN(n)) return "—";
  return `${Math.round(n * 10) / 10}%`;
}

export function num(n) {
  if (n == null) return "—";
  return new Intl.NumberFormat("en-IN").format(n);
}

export function relativeTime(iso, now = Date.now()) {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const diff = Math.round((now - t) / 1000);
  const abs = Math.abs(diff);
  const future = diff < 0;
  const fmt = (v, u) => `${future ? "in " : ""}${v} ${u}${v === 1 ? "" : "s"}${future ? "" : " ago"}`;
  if (abs < 60) return future ? "in a moment" : "just now";
  if (abs < 3600) return fmt(Math.round(abs / 60), "minute");
  if (abs < 86400) return fmt(Math.round(abs / 3600), "hour");
  return fmt(Math.round(abs / 86400), "day");
}

export function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" });
}

/** Tone for a verdict / status word, so colour is always backed by a word. */
export function toneOf(value) {
  const v = String(value || "").toLowerCase();
  if (["pass", "ok", "n", "closed", "success", "compliant", "active"].includes(v)) return "success";
  if (["partial", "stale", "n-1", "reopened", "warning", "manual", "older"].includes(v)) return "warning";
  if (["fail", "failed", "new", "eos", "critical", "danger", "breached"].includes(v)) return "danger";
  return "muted";
}

export function severityTone(sev) {
  const s = String(sev || "").toLowerCase();
  if (s === "critical" || s === "high") return "danger";
  if (s === "medium") return "warning";
  return "muted";
}

/** Sort controls: failing first, then by severity. */
export function sortControls(controls) {
  const v = { fail: 0, partial: 1, not_assessed: 2, manual: 3, pass: 4 };
  return [...(controls || [])].sort(
    (a, b) =>
      (v[a.verdict] ?? 9) - (v[b.verdict] ?? 9) ||
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      String(a.control_id).localeCompare(String(b.control_id)),
  );
}

/** Rows for a stacked bar: one per family with a count per level. */
export function familyRows(families) {
  return (families || []).map((f) => ({
    family: f.family,
    N: f.N || 0,
    "N-1": f["N-1"] || 0,
    older: f.older || 0,
    eos: f.eos || 0,
    unknown: f.unknown || 0,
    total: f.total || 0,
    compliant_percent: f.compliant_percent,
    exceptions: f.exceptions || 0,
    sla_breached: f.sla_breached || 0,
  }));
}

export function deviationDelta(summary) {
  const s = summary || {};
  return { new: s.NEW || 0, closed: s.CLOSED || 0, reopened: s.REOPENED || 0, unchanged: s.UNCHANGED || 0 };
}

/** Group deviations by change for the diff view, keeping server order inside each group. */
export function groupDeviations(items) {
  const g = { NEW: [], REOPENED: [], CLOSED: [], UNCHANGED: [] };
  (items || []).forEach((d) => {
    (g[d.change] || g.UNCHANGED).push(d);
  });
  return g;
}

export function cadenceLabel(s) {
  const map = { daily: "Daily", weekly: "Weekly", monthly: "Monthly" };
  return `${map[s.cadence] || s.cadence}${s.cron ? ` · ${s.cron}` : ""}`;
}

export const VERDICT_LABEL = {
  pass: "pass", partial: "partial", fail: "fail", not_assessed: "no data", manual: "manual — attach evidence",
};

export function verdictLabel(v, control) {
  if (v === "manual" && control && (control.evidence || []).some((e) => e.type === "attestation")) return "manual — attested";
  return VERDICT_LABEL[v] || String(v || "").replace(/_/g, " ");
}

export function fmtDay(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("en-IN", { dateStyle: "medium", timeZone: "UTC" });
}

/** Every coverage gap across controls, de-duplicated by text, with the controls it affects. */
export function collectGaps(controls) {
  const byText = new Map();
  (controls || []).forEach((c) => (c.coverage_gaps || []).forEach((g) => {
    if (c.automation === "manual") return;              // manual controls list their own "attach" hint
    const e = byText.get(g) || { gap: g, controls: [] };
    e.controls.push(c.control_id);
    byText.set(g, e);
  }));
  return [...byText.values()].sort((a, b) => b.controls.length - a.controls.length);
}

/** One-line posture facts for the endpoint table. */
export function postureFacts(p) {
  if (!p) return null;
  const av = p.antivirus || {};
  const avNames = [...new Set([...(av.products || []).filter((x) => x.enabled).map((x) => x.name), ...(av.edr_processes || [])])];
  const pt = p.patching || {};
  return {
    os: [p.os?.name, p.os?.build || p.os?.version].filter(Boolean).join(" · "),
    av: avNames.length ? avNames.join(", ") : (av.products || []).length ? "installed, not active" : "none found",
    avOk: Boolean(av.protected) || avNames.length > 0,
    firewall: p.firewall?.enabled == null ? "unknown" : p.firewall.enabled ? "on" : "OFF",
    encryption: p.disk_encryption?.system_volume_encrypted == null ? "unknown" : p.disk_encryption.system_volume_encrypted ? "encrypted" : "NOT encrypted",
    patch: pt.patch_age_days == null ? "unknown" : `${pt.patch_age_days} d ago${pt.pending_security ? ` · ${pt.pending_security} security pending` : ""}`,
    admins: (p.admins?.non_builtin_users || []).length,
  };
}
