/**
 * Pure helpers for the Patches tab, the OS compliance tab and the agent
 * "Patch level" card — no React, unit-tested.
 */

export const SEVERITY_ORDER = ["critical", "security", "other", "driver", "definition"];
export const SEVERITY_LABEL = { critical: "Critical", security: "Security", other: "Other", driver: "Driver", definition: "Definition" };
export const RESULT_LABEL = { pass: "Pass", fail: "Fail", unknown: "Unknown", not_applicable: "N/A" };
export const RESULT_ORDER = { fail: 0, unknown: 1, pass: 2, not_applicable: 3 };

export function severityTone(sev) {
  if (sev === "critical") return "danger";
  if (sev === "security") return "warning";
  return "muted";
}

export function resultTone(result) {
  if (result === "pass") return "success";
  if (result === "fail") return "danger";
  return "muted";
}

export function scoreTone(score, threshold = 80) {
  if (score == null) return "muted";
  if (score >= threshold) return "success";
  if (score >= threshold - 20) return "warning";
  return "danger";
}

export function fmtScore(score) {
  if (score == null || Number.isNaN(Number(score))) return "—";
  return `${Math.round(Number(score))}%`;
}

/** A one-line patch state for an agent row / card. */
export function patchState(inv, overdueDays = 30, rebootDays = 7) {
  if (!inv) return { tone: "muted", label: "no inventory", detail: "This agent has not sent a patch inventory yet." };
  if (inv.pending_total == null && inv.pending_security == null) {
    const why = (inv.errors && inv.errors.pending) || "the agent could not read pending updates";
    return { tone: "warning", label: "unknown", detail: `Pending updates unknown — ${why}` };
  }
  const parts = [];
  let tone = "success";
  if (inv.pending_critical) { parts.push(`${inv.pending_critical} critical`); tone = "danger"; }
  if (inv.pending_security) { parts.push(`${inv.pending_security} security`); if (tone === "success") tone = "warning"; }
  if (inv.reboot_pending) {
    parts.push(`reboot pending${inv.reboot_days != null ? ` ${inv.reboot_days} d` : ""}`);
    if (inv.reboot_days != null && inv.reboot_days >= rebootDays && tone === "success") tone = "warning";
  }
  if (inv.build && inv.build.status === "behind") { parts.push(`build behind by ${inv.build.behind_by}`); if (tone === "success") tone = "warning"; }
  if (!parts.length) return { tone, label: "up to date", detail: `${inv.pending_total || 0} update(s) pending, none security-related.` };
  return { tone, label: parts.join(" · "), detail: parts.join(", ") };
}

/** Filters the fleet rows for the Patches table. */
export function filterPatchRows(rows, f) {
  const q = (f.q || "").trim().toLowerCase();
  return (rows || []).filter((r) => {
    const inv = r.inventory;
    if (f.os && (inv ? inv.os_family : "none") !== f.os) return false;
    if (f.state === "security" && !(inv && (inv.pending_security || 0) > 0)) return false;
    if (f.state === "overdue" && !((r.overdue_security || 0) > 0)) return false;
    if (f.state === "reboot" && !(inv && inv.reboot_pending)) return false;
    if (f.state === "none" && inv) return false;
    if (f.state === "unknown" && !(inv && inv.pending_total == null)) return false;
    if (q && !`${r.agent_name} ${r.host_name || ""} ${(inv && inv.os_name) || ""}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

/** Sort: agents with critical, then security, then reboot, then the rest by name. */
export function sortPatchRows(rows) {
  const rank = (r) => {
    const inv = r.inventory;
    if (!inv) return 5;
    if (inv.pending_critical) return 0;
    if (inv.pending_security) return 1;
    if (r.overdue_security) return 1;
    if (inv.reboot_pending) return 2;
    if (inv.pending_total == null) return 3;
    return 4;
  };
  return [...(rows || [])].sort((a, b) => rank(a) - rank(b) || String(a.agent_name).localeCompare(String(b.agent_name)));
}

/** Turns the trend rows ({agent_name, day, score}) into one series per agent for recharts. */
export function trendSeries(rows, agents) {
  const days = [...new Set((rows || []).map((r) => r.day))].sort();
  const names = agents && agents.length ? agents : [...new Set((rows || []).map((r) => r.agent_name))].sort();
  const byKey = new Map((rows || []).map((r) => [`${r.agent_name}|${r.day}`, r.score]));
  const data = days.map((d) => {
    const point = { day: d };
    names.forEach((n) => { const s = byKey.get(`${n}|${d}`); point[n] = s == null ? null : Number(s); });
    return point;
  });
  return { days, names, data };
}

/** Filter + sort the control table of the OS compliance tab. */
export function filterControls(results, f) {
  const q = (f.q || "").trim().toLowerCase();
  return [...(results || [])]
    .filter((c) => (!f.result || c.result === f.result)
      && (!f.category || c.category === f.category)
      && (!q || `${c.id} ${c.title} ${c.reference} ${c.evidence || ""}`.toLowerCase().includes(q)))
    .sort((a, b) => (RESULT_ORDER[a.result] ?? 9) - (RESULT_ORDER[b.result] ?? 9) || String(a.id).localeCompare(String(b.id)));
}

export function csvEscape(v) {
  const s = v == null ? "" : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Fleet table → CSV text (what "Export CSV" on the fleet view downloads). */
export function fleetCsv(rows) {
  const head = ["agent", "host", "os", "version", "build", "build_status", "latest_build", "installed", "pending_total", "pending_security",
    "pending_critical", "overdue_security", "last_install", "reboot_pending", "reboot_days", "kernel_running", "kernel_installed", "scanned_at"];
  const lines = [head.join(",")];
  (rows || []).forEach((r) => {
    const i = r.inventory || {};
    lines.push([r.agent_name, r.host_name, i.os_name, i.os_version, i.os_build, i.build && i.build.status, i.build && i.build.latest,
      i.installed_count, i.pending_total, i.pending_security, i.pending_critical, r.overdue_security, i.last_install_at,
      i.reboot_pending, i.reboot_days, i.kernel_running, i.kernel_installed, i.scanned_at].map(csvEscape).join(","));
  });
  return lines.join("\n");
}

export function saveText(text, name, type = "text/csv") {
  const url = window.URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
