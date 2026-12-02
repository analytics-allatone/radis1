/* Pure helpers for the per-technology credential form (v9.3). The form itself is described by the server's
   catalog (GET /monitor-credentials/technologies, src/monitor_creds/catalog.py): fields with type, default,
   required, show_if, secret. Kept free of React so Jest can check every technology's form directly. */

/** The technology a reported engine name belongs to ("httpd" -> "apache", "jboss" -> "wildfly"). */
export function techForEngine(technologies, engine) {
  const e = String(engine || "").toLowerCase();
  if (!e) return null;
  const alias = { postgres: "postgresql", mongo: "mongodb", forms: "oracle_forms", reports: "oracle_forms" };
  const t = (technologies || []).find((x) => x.key === e || (x.engines || []).includes(e) || x.key === alias[e]);
  return t ? t.key : null;
}

/** show_if: every listed field's current value (else its default) must be one of the allowed values. */
export function isVisible(field, values, fields) {
  const cond = field.show_if || {};
  return Object.entries(cond).every(([k, allowed]) => {
    let v = values[k];
    if (v === undefined || v === null || v === "") {
      const f = (fields || []).find((x) => x.key === k);
      v = f ? f.default : v;
    }
    return allowed.includes(v);
  });
}

/** Starting values: the catalog defaults, overlaid with a stored credential's values (secrets always blank). */
export function initialValues(tech, existing) {
  const out = {};
  (tech?.fields || []).forEach((f) => {
    if (f.secret) out[f.key] = "";
    else if (f.type === "checkbox") out[f.key] = !!f.default;
    else out[f.key] = f.default === null || f.default === undefined ? "" : f.default;
  });
  if (existing && existing.values) {
    Object.entries(existing.values).forEach(([k, v]) => {
      if (k in out && v !== null && v !== undefined) out[k] = v;
    });
  }
  return out;
}

/** Labels of required, visible fields still empty. A secret already stored (editing) counts as filled. */
export function missingRequired(tech, values, secretsSet = {}) {
  const fields = tech?.fields || [];
  return fields.filter((f) => f.required && isVisible(f, values, fields)).filter((f) => {
    const v = values[f.key];
    if (f.secret && secretsSet[f.key]) return false;
    return v === undefined || v === null || String(v).trim() === "";
  }).map((f) => f.label);
}

/** What is sent to the API: the visible fields only (numbers as numbers, checkboxes as booleans). */
export function toPayload(tech, values) {
  const fields = tech?.fields || [];
  const out = {};
  fields.forEach((f) => {
    if (!isVisible(f, values, fields)) return;
    let v = values[f.key];
    if (f.type === "checkbox") v = !!v;
    else if (f.type === "number") v = v === "" || v === null || v === undefined ? null : Number(v);
    else if (typeof v === "string") v = v.trim();
    out[f.key] = v;
  });
  return out;
}

/** The grants text with the form's user / database put in. */
export function grantsText(grants, values) {
  if (!grants) return "";
  const user = (values.user_name || values.username || "").trim() || "guardlynx_mon";
  const db = (values.dbname || "").trim() || "postgres";
  return String(grants.text).split("{user}").join(user).split("{dbname}").join(db);
}

/** Groups in catalog order: [{group, items}] for the technology picker. */
export function grouped(technologies) {
  const out = [];
  (technologies || []).forEach((t) => {
    let g = out.find((x) => x.group === t.group);
    if (!g) { g = { group: t.group, items: [] }; out.push(g); }
    g.items.push(t);
  });
  return out;
}
