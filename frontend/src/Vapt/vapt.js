/**
 * VAPT helpers — pure functions (unit tested) shared by the VAPT page components.
 */
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
export const ACTIVE = ["queued", "running"];

export const AUTH_LABEL = {
  none: "Not authorised",
  waf: "Protected by this console's WAF",
  http_token: "HTTP token file",
  dns_txt: "DNS TXT record",
  written: "Written authorisation",
};

export const STATUS_LABEL = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
  interrupted: "Interrupted",
};

/** Sort findings worst first, then OWASP id, then title. */
export function sortFindings(list) {
  return [...(list || [])].sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || String(a.owasp).localeCompare(String(b.owasp))
    || String(a.title).localeCompare(String(b.title)));
}

/** Findings whose severity is in `active` (a Set); an empty set means "all". */
export function filterFindings(list, active, query = "") {
  const q = query.trim().toLowerCase();
  return (list || []).filter((f) =>
    (!active || active.size === 0 || active.has(f.severity))
    && (!q || `${f.title} ${f.location} ${f.owasp_name || f.owasp}`.toLowerCase().includes(q)));
}

export function countBy(list) {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  (list || []).forEach((f) => { if (out[f.severity] !== undefined) out[f.severity] += 1; });
  return out;
}

/** Badge tone for a risk rating / severity. */
export function sevTone(sev) {
  const s = String(sev || "").toLowerCase();
  if (s === "critical" || s === "high") return "cs-badge-danger";
  if (s === "medium") return "cs-badge-warning";
  if (s === "low") return "cs-badge-success";
  return "";
}

export function statusTone(status) {
  if (status === "completed") return "cs-badge-success";
  if (status === "failed" || status === "interrupted") return "cs-badge-danger";
  if (status === "running" || status === "queued") return "cs-badge-warning";
  return "";
}

export function when(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function duration(a, b) {
  if (!a || !b) return "—";
  const s = Math.max(0, Math.round((new Date(b) - new Date(a)) / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
}

/** The API's error text, whatever shape it came in. */
export function errText(e) {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  return e?.message || "Request failed";
}

/** Is a written-authorisation form complete and consistent? → error text or "". */
export function validateWritten(f, today = new Date().toISOString().slice(0, 10)) {
  if (!f.authoriser_name || f.authoriser_name.trim().length < 2) return "Enter who gave the authorisation.";
  if (!f.reference || !f.reference.trim()) return "Enter the document or ticket reference.";
  if (!f.authorised_on) return "Enter the date the authorisation was given.";
  if (f.authorised_on > today) return "The authorisation date cannot be in the future.";
  if (f.valid_until && f.valid_until < f.authorised_on) return "'Valid until' is before the authorisation date.";
  if (f.valid_until && f.valid_until < today) return "This authorisation has already expired.";
  return "";
}

/**
 * Turn an uploaded logo into a PNG data URL the API accepts. PNG passes through;
 * SVG is drawn onto a canvas (max 1200 px wide, aspect kept) and exported as PNG,
 * so the server never has to parse SVG.
 */
export function fileToPngDataUrl(file, maxWidth = 1200) {
  return new Promise((resolve, reject) => {
    const isSvg = file.type === "image/svg+xml" || /\.svg$/i.test(file.name || "");
    const isPng = file.type === "image/png" || /\.png$/i.test(file.name || "");
    if (!isSvg && !isPng) { reject(new Error("Choose a PNG or SVG file.")); return; }
    if (file.size > (isSvg ? 2_000_000 : 1_000_000)) { reject(new Error("The file is larger than 1 MB.")); return; }
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("Could not read the file."));
    reader.onload = () => {
      if (isPng) { resolve(reader.result); return; }
      const img = new Image();
      img.onload = () => {
        const w0 = img.naturalWidth || img.width || 600;
        const h0 = img.naturalHeight || img.height || 200;
        const k = Math.min(1, maxWidth / w0) * (w0 < 600 ? 600 / w0 : 1);
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(16, Math.round(w0 * k));
        canvas.height = Math.max(16, Math.round(h0 * k));
        const ctx = canvas.getContext("2d");
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        try { resolve(canvas.toDataURL("image/png")); } catch (e) { reject(new Error("The SVG could not be converted.")); }
      };
      img.onerror = () => reject(new Error("The SVG could not be read."));
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
}
