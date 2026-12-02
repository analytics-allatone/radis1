import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, CartesianGrid,
} from "recharts";

import api from "../api/api";
import StatCard from "../Reports/components/StatCard";
import {
  SECTIONS, LEVEL_ORDER, LEVEL_LABEL, pct, num, relativeTime, fmtDate, toneOf, severityTone,
  sortControls, familyRows, deviationDelta, groupDeviations, cadenceLabel, verdictLabel, collectGaps, postureFacts, fmtDay,
} from "./complianceFormat";
import { downloadFile } from "../Console/scheduleFormat";
import "./CompliancePage.css";
import useUrlFilters from "../hooks/useUrlFilters";
import PatchesTab from "./PatchesTab";            // v9.1 patch level data
import OsComplianceTab from "./OsComplianceTab";  // v9.1 OS-level compliance report

export const COMPLIANCE_TABS = [
  { id: "overview", label: "Overview" },
  { id: "patches", label: "Patches" },
  { id: "os", label: "OS compliance" },
];

/* ── small presentational pieces ──────────────────────────────────────────── */

function Badge({ tone = "muted", children }) {
  return <span className={`cp-badge cp-badge-${tone}`}>{children}</span>;
}

function Section({ id, title, lede, children, actions }) {
  return (
    <section className="cp-section" id={id} aria-labelledby={`${id}-h`}>
      <header className="cp-section-head">
        <div>
          <h2 id={`${id}-h`}>{title}</h2>
          {lede && <p className="cp-lede">{lede}</p>}
        </div>
        {actions && <div className="cp-section-actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

function Empty({ children = "Nothing to show yet." }) {
  return <div className="cp-empty">{children}</div>;
}

const LEVEL_FILL = {
  N: "var(--success)",
  "N-1": "#5b8def",
  older: "var(--warning)",
  eos: "var(--danger)",
  unknown: "var(--border-strong)",
};

function LevelChart({ families }) {
  const rows = familyRows(families);
  if (!rows.length) return <Empty />;
  return (
    <div className="cp-chart" role="img" aria-label="Patch level per family">
      <ResponsiveContainer width="100%" height={Math.max(180, rows.length * 34)}>
        <BarChart data={rows} layout="vertical" margin={{ left: 8, right: 16, top: 4, bottom: 4 }}>
          <CartesianGrid horizontal={false} stroke="var(--border)" />
          <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} />
          <YAxis type="category" dataKey="family" width={120} tick={{ fontSize: 12 }} />
          <Tooltip contentStyle={{ fontSize: 12 }} />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          {LEVEL_ORDER.map((lvl) => (
            <Bar key={lvl} dataKey={lvl} name={LEVEL_LABEL[lvl]} stackId="a" fill={LEVEL_FILL[lvl]} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function PatchTable({ data, kind }) {
  const rows = (data && data.items) || [];
  if (!rows.length) return <Empty />;
  return (
    <div className="cp-table-wrap">
      <table className="cp-table">
        <thead>
          <tr>
            <th>Asset</th>
            <th>{kind === "db" ? "Engine" : "OS"}</th>
            <th>Installed</th>
            <th>N</th>
            <th>N-1</th>
            <th>Level</th>
            <th>Exception</th>
            <th>SLA</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className={r.sla_breached ? "cp-row-danger" : ""}>
              <td>
                <div className="cp-cell-title">{r.asset_name}</div>
                <div className="cp-cell-sub">{r.owner || "—"} · {r.environment || "—"}</div>
              </td>
              <td>{r.family}</td>
              <td><code>{r.installed_version || "—"}</code></td>
              <td><code>{r.current_version || "—"}</code></td>
              <td><code>{r.previous_version || "—"}</code></td>
              <td>
                <Badge tone={toneOf(r.level)}>{LEVEL_LABEL[r.level] || r.level}</Badge>
                {r.end_of_support && <Badge tone="danger">EoS</Badge>}
              </td>
              <td className="cp-cell-wrap">
                {r.exception_reason ? (
                  <>
                    <div>{r.exception_reason}</div>
                    {r.exception_until && <div className="cp-cell-sub">until {fmtDate(r.exception_until)}</div>}
                  </>
                ) : "—"}
              </td>
              <td>
                {r.sla_breached ? <Badge tone="danger">Breached</Badge>
                  : r.sla_due ? <span className="cp-cell-sub">due {relativeTime(r.sla_due)}</span> : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FamilySummary({ families }) {
  if (!families || !families.length) return null;
  return (
    <div className="cp-family-grid">
      {families.map((f) => (
        <div className="cp-family" key={f.family}>
          <div className="cp-family-head">
            <strong>{f.family}</strong>
            <Badge tone={f.compliant_percent >= 90 ? "success" : f.compliant_percent >= 70 ? "warning" : "danger"}>
              {pct(f.compliant_percent)}
            </Badge>
          </div>
          <div className="cp-family-meta">
            <span>current <code>{f.current_version || "—"}</code></span>
            <span>N-1 <code>{f.previous_version || "—"}</code></span>
          </div>
          <div className="cp-family-counts">
            <span>{f.total} total</span>
            {f.eos > 0 && <span className="cp-text-danger">{f.eos} EoS</span>}
            {f.exceptions > 0 && <span className="cp-text-warning">{f.exceptions} exception{f.exceptions === 1 ? "" : "s"}</span>}
            {f.sla_breached > 0 && <span className="cp-text-danger">{f.sla_breached} SLA breach{f.sla_breached === 1 ? "" : "es"}</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

const errText = (e) => e?.response?.data?.detail || e?.message || "Request failed";

function AgentResults({ rows }) {
  const [all, setAll] = useState(false);
  if (!rows || !rows.length) return null;
  const shown = all ? rows : rows.slice(0, 12);
  return (
    <div className="cp-table-wrap cp-mt-sm">
      <table className="cp-table cp-table-compact" aria-label="Per-agent results">
        <thead><tr><th>Agent / item</th><th>Result</th><th>Evidence</th><th>Observed</th></tr></thead>
        <tbody>
          {shown.map((r) => (
            <tr key={r.agent}>
              <td><strong>{r.agent}</strong></td>
              <td><Badge tone={r.status === "no_data" ? "muted" : toneOf(r.status)}>{r.status === "no_data" ? "no data" : r.status}</Badge></td>
              <td className="cp-cell-wrap">{r.detail}</td>
              <td className="cp-cell-sub">{r.observed_at ? fmtDate(r.observed_at) : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > 12 && (
        <button type="button" className="cp-btn cp-btn-ghost cp-mt-sm" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${rows.length}`}
        </button>
      )}
    </div>
  );
}

function Attestations({ control, onChanged }) {
  const [rows, setRows] = useState([]);
  const [form, setForm] = useState(null);
  const [err, setErr] = useState(null);
  const [saving, setSaving] = useState(false);
  const id = control.control_id;

  const load = useCallback(async () => {
    try {
      const r = await api.get(`/compliance/controls/${encodeURIComponent(id)}/attestations`, { skipGlobalLoader: true });
      setRows(r.data?.data || []);
    } catch (e) { setErr(errText(e)); }
  }, [id]);
  useEffect(() => { setForm(null); setErr(null); load(); }, [load]);

  const save = async () => {
    if (!form.statement || form.statement.trim().length < 10) { setErr("Describe the evidence in at least 10 characters."); return; }
    setSaving(true);
    try {
      const fd = new FormData();
      fd.append("statement", form.statement.trim());
      if (form.evidence_date) fd.append("evidence_date", form.evidence_date);
      if (form.valid_until) fd.append("valid_until", form.valid_until);
      if (form.file) fd.append("file", form.file);
      await api.post(`/compliance/controls/${encodeURIComponent(id)}/attestations`, fd, { skipGlobalLoader: true });
      setForm(null); setErr(null);
      await load();
      onChanged && onChanged();
    } catch (e) { setErr(errText(e)); }
    finally { setSaving(false); }
  };

  return (
    <div className="cp-attest">
      {rows.length ? (
        <ul className="cp-list">
          {rows.map((a) => (
            <li key={a.id}>
              <strong>{a.attested_by}</strong> <span className="cp-cell-sub">attested {fmtDate(a.attested_at)}
                {a.evidence_date && <> · evidence dated {fmtDay(a.evidence_date)}</>}
                {a.valid_until && <> · valid until {fmtDay(a.valid_until)}</>}</span>
              {a.expired && <> <Badge tone="danger">expired</Badge></>}
              <div>{a.statement}</div>
              {a.file_name && (
                <button type="button" className="cp-btn cp-btn-ghost cp-mt-sm"
                  onClick={() => downloadFile(`/compliance/attestations/${a.id}/file`, a.file_name).catch((e) => setErr(errText(e)))}>
                  {a.file_name}
                </button>
              )}
            </li>
          ))}
        </ul>
      ) : <Empty>No evidence attached yet.</Empty>}
      {err && <div className="cp-error" role="alert">{err}</div>}
      {form ? (
        <div className="cp-attest-form" aria-label="Attach evidence">
          <label className="cp-field">Statement
            <textarea rows={3} value={form.statement} onChange={(e) => setForm({ ...form, statement: e.target.value })}
              placeholder={`What was done and by whom — e.g. ${control.title.toLowerCase()} reviewed on …`} />
          </label>
          <div className="cp-attest-row">
            <label className="cp-field">Evidence date
              <input type="date" value={form.evidence_date} onChange={(e) => setForm({ ...form, evidence_date: e.target.value })} />
            </label>
            <label className="cp-field">Valid until
              <input type="date" value={form.valid_until} onChange={(e) => setForm({ ...form, valid_until: e.target.value })} />
            </label>
            <label className="cp-field">File (≤ 15 MB)
              <input type="file" onChange={(e) => setForm({ ...form, file: e.target.files?.[0] || null })} />
            </label>
          </div>
          <p className="cp-cell-sub">An attestation records that you reviewed this evidence. The control stays “manual” — it is never shown as passed.</p>
          <div className="cp-attest-actions">
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => { setForm(null); setErr(null); }} disabled={saving}>Cancel</button>
            <button type="button" className="cp-btn" onClick={save} disabled={saving}>{saving ? "Saving…" : "Save attestation"}</button>
          </div>
        </div>
      ) : (
        <button type="button" className="cp-btn cp-mt-sm" onClick={() => setForm({ statement: "", evidence_date: "", valid_until: "", file: null })}>
          Attach evidence
        </button>
      )}
    </div>
  );
}

function ControlDetail({ control, onClose, onChanged }) {
  if (!control) return <div className="cp-control-detail"><Empty>Select a control.</Empty></div>;
  const evidence = control.evidence || [];
  const manual = control.automation === "manual";
  const gaps = control.coverage_gaps || [];
  return (
    <div className="cp-control-detail" role="region" aria-label={`Control ${control.control_id}`}>
      <div className="cp-detail-head">
        <div>
          <div className="cp-cell-sub">{control.control_id} · {control.source_code} · {control.category}</div>
          <h3>{control.title}</h3>
        </div>
        <div className="cp-detail-badges">
          <Badge tone={severityTone(control.severity)}>{control.severity}</Badge>
          <Badge tone={toneOf(control.verdict)}>{verdictLabel(control.verdict, control)}</Badge>
          <Badge tone="muted">{manual ? "manual" : "automatic"}</Badge>
          {onClose && <button type="button" className="cp-btn cp-btn-ghost" onClick={onClose}>Close</button>}
        </div>
      </div>

      <ol className="cp-chain">
        <li>
          <div className="cp-chain-label">Requirement</div>
          <p>{control.requirement}</p>
        </li>
        <li>
          <div className="cp-chain-label">Origin clause</div>
          <p><strong>{control.origin_clause || "—"}</strong></p>
          {control.origin_excerpt && <blockquote>{control.origin_excerpt}</blockquote>}
        </li>
        <li>
          <div className="cp-chain-label">{manual ? "Evidence (attested by a person)" : `Evidence facts (${evidence.length})`}</div>
          {!manual && (control.evidence_sources || []).length > 0 && (
            <p className="cp-cell-sub">Sources: {control.evidence_sources.join(" · ")}</p>
          )}
          {manual ? <Attestations control={control} onChanged={onChanged} /> : evidence.length ? (
            <ul className="cp-evidence">
              {evidence.map((e, i) => (
                <li key={i} className={`cp-evidence-${e.status || "info"}`}>
                  <span className="cp-evidence-type">{String(e.type || "").replace(/_/g, " ")}</span>
                  <div className="cp-evidence-body">
                    <div className="cp-evidence-label">{e.label}</div>
                    <div className="cp-evidence-value">{e.value}</div>
                    <div className="cp-cell-sub">observed {relativeTime(e.observed_at)}</div>
                  </div>
                  <Badge tone={toneOf(e.status)}>{e.status || "info"}</Badge>
                </li>
              ))}
            </ul>
          ) : <Empty>No evidence collected yet.</Empty>}
          {!manual && <AgentResults rows={control.agent_results} />}
        </li>
        <li>
          <div className="cp-chain-label">Verdict</div>
          <p>
            <Badge tone={toneOf(control.verdict)}>{verdictLabel(control.verdict, control)}</Badge>{" "}
            {control.verdict_reason}
          </p>
          <div className="cp-cell-sub">
            {control.assets_compliant != null && control.assets_in_scope ? (
              <>{control.assets_compliant} / {control.assets_in_scope} in scope compliant · </>
            ) : null}
            assessed {relativeTime(control.last_assessed_at)}
          </div>
          {gaps.length > 0 && (
            <div className="cp-gaps">
              <div className="cp-chain-label">Coverage gaps</div>
              <ul>{gaps.map((g) => <li key={g}>{g}</li>)}</ul>
            </div>
          )}
        </li>
      </ol>
    </div>
  );
}

function PostureTable({ rows, onScan, scanning }) {
  if (!rows) return <Empty />;
  if (!rows.length) return <Empty>No agents enrolled. Install the RADIS-Agent (Installation page) to collect endpoint posture.</Empty>;
  return (
    <div className="cp-table-wrap">
      <table className="cp-table cp-table-compact">
        <thead><tr><th>Agent</th><th>OS</th><th>Anti-malware</th><th>Firewall</th><th>Disk</th><th>Newest patch</th><th>Extra admins</th><th>Reported</th><th aria-label="Action" /></tr></thead>
        <tbody>
          {rows.map((r) => {
            const f = postureFacts(r.posture);
            return (
              <tr key={r.agent_name}>
                <td><div className="cp-cell-title">{r.agent_name}</div><div className="cp-cell-sub">{r.host_name || ""} · {r.status || "—"}</div></td>
                {f ? (
                  <>
                    <td className="cp-cell-wrap">{f.os || "—"}</td>
                    <td className="cp-cell-wrap"><Badge tone={f.avOk ? "success" : "danger"}>{f.avOk ? "active" : "missing"}</Badge> <span className="cp-cell-sub">{f.av}</span></td>
                    <td><Badge tone={f.firewall === "on" ? "success" : f.firewall === "OFF" ? "danger" : "muted"}>{f.firewall}</Badge></td>
                    <td><Badge tone={f.encryption === "encrypted" ? "success" : f.encryption === "unknown" ? "muted" : "danger"}>{f.encryption}</Badge></td>
                    <td>{f.patch}</td>
                    <td>{f.admins}</td>
                    <td className="cp-cell-sub">{fmtDate(r.collected_at)}{Object.keys(r.errors || {}).length ? <div>{Object.keys(r.errors).length} check(s) failed on the machine</div> : null}</td>
                  </>
                ) : (
                  <td colSpan={7} className="cp-cell-sub">No posture report — this agent needs v8.8 (posture collector) and must be online.</td>
                )}
                <td><button type="button" className="cp-btn cp-btn-ghost" onClick={() => onScan(r.agent_name)} disabled={scanning === r.agent_name}>
                  {scanning === r.agent_name ? "Collecting…" : "Collect now"}</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function DeviationRow({ d }) {
  return (
    <li className={`cp-dev cp-dev-${String(d.change || "").toLowerCase()}`}>
      <div className="cp-dev-main">
        <div className="cp-dev-top">
          <Badge tone={toneOf(d.change)}>{d.change}</Badge>
          <Badge tone={severityTone(d.severity)}>{d.severity}</Badge>
          <span className="cp-cell-sub">{d.control_id} · {d.source_code}</span>
        </div>
        <div className="cp-cell-title">{d.control_title}</div>
        <div className="cp-dev-detail">{d.detail}</div>
        <div className="cp-cell-sub">
          {d.asset ? <>{d.asset.display_name} ({d.asset.owner || "no owner"}) · </> : null}
          opened {relativeTime(d.opened_at)}
          {d.closed_at && <> · closed {relativeTime(d.closed_at)}</>}
          {d.reopened_count > 0 && <> · reopened ×{d.reopened_count}</>}
          {d.acknowledged_by && <> · ack by {d.acknowledged_by}</>}
        </div>
      </div>
      <div className="cp-dev-route">
        {(d.routed_to || []).length ? d.routed_to.map((r, i) => (
          <span key={i} className="cp-route" title={r.rule}>{r.channel} → {r.target}</span>
        )) : <span className="cp-cell-sub">not routed</span>}
      </div>
    </li>
  );
}

function DataFlow({ flow }) {
  if (!flow) return <Empty />;
  return (
    <div className="cp-flow">
      <div className="cp-flow-stages">
        {flow.stages.map((s, i) => (
          <React.Fragment key={s.id}>
            <div className="cp-stage">
              <div className="cp-stage-title">{s.title}</div>
              <ul>
                {s.items.map((it) => (
                  <li key={it.name}>
                    <strong>{it.name}</strong>
                    <span>{it.detail}</span>
                  </li>
                ))}
              </ul>
            </div>
            {i < flow.stages.length - 1 && <div className="cp-flow-arrow" aria-hidden="true">→</div>}
          </React.Fragment>
        ))}
      </div>
      <div className="cp-rule-sources">
        <div className="cp-stage-title">Rule sources feeding the engine</div>
        <div className="cp-rule-grid">
          {flow.rule_sources.map((r) => (
            <div className="cp-rule" key={r.name}>
              <strong>{r.name}</strong>
              <span>{r.detail}</span>
              <span className="cp-flow-arrow-sm" aria-hidden="true">↑ feeds {r.feeds}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ── page ─────────────────────────────────────────────────────────────────── */

export default function CompliancePage() {
  // v9.1: three tabs; the tab lives in the path (/app/compliance/patches)
  const params = useParams();
  const navigate = useNavigate();
  const tab = COMPLIANCE_TABS.some((t) => t.id === params.tab) ? params.tab : "overview";
  const goTab = (id) => navigate(id === "overview" ? "/app/compliance" : `/app/compliance/${id}`);
  const tabs = (
    <div className="cp-tabs" role="tablist" aria-label="Compliance sections">
      {COMPLIANCE_TABS.map((t) => (
        <button key={t.id} type="button" role="tab" id={`compliance-tab-${t.id}`} aria-controls={`compliance-panel-${t.id}`}
          aria-selected={tab === t.id} className={`cp-tab-btn ${tab === t.id ? "is-active" : ""}`} onClick={() => goTab(t.id)}>{t.label}</button>
      ))}
    </div>
  );
  if (tab !== "overview") {
    return (
      <div className="cp-page">
        <header className="cp-page-head">
          <div>
            <h1>Compliance &amp; patch posture</h1>
            <p className="cp-lede">{tab === "patches" ? "Patch level of every endpoint: installed and pending updates, reboot state, build currency."
              : "OS-level compliance: every endpoint judged against a CIS Level 1 aligned benchmark, with evidence and remediation."}</p>
          </div>
        </header>
        {tabs}
        {tab === "patches" ? <PatchesTab /> : <OsComplianceTab />}
      </div>
    );
  }
  return <ComplianceOverview tabs={tabs} />;
}

function ComplianceOverview({ tabs }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [selectedControl, setSelectedControl] = useState(null);
  // control and deviation filters live in the address (reload / Back keep them)
  const [view, setView] = useUrlFilters({ source: "", verdict: "", dev: "ALL" });
  const controlFilter = useMemo(() => ({ source: view.source, verdict: view.verdict }), [view.source, view.verdict]);
  const setControlFilter = (f) => setView({ source: f.source, verdict: f.verdict });
  const devFilter = view.dev;
  const setDevFilter = (d) => setView({ dev: d });
  const [active, setActive] = useState("overview");
  const [posture, setPosture] = useState(null);
  const [framework, setFramework] = useState("rbi");
  const [busy, setBusy] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, pst] = await Promise.all([
        api.get("/compliance/dashboard", { skipGlobalLoader: true }),
        api.get("/compliance/posture", { skipGlobalLoader: true }).catch(() => null),
      ]);
      setData(res.data?.data || null);
      if (pst) setPosture(pst.data?.data || []);
    } catch (e) {
      setError(`Could not load compliance data: ${e?.response?.data?.detail || e.message || "Failed to load"}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  // highlight the section in view
  useEffect(() => {
    if (!("IntersectionObserver" in window)) return undefined;
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((en) => { if (en.isIntersecting) setActive(en.target.id); });
      },
      { rootMargin: "-40% 0px -55% 0px" },
    );
    SECTIONS.forEach((s) => { const el = document.getElementById(s.id); if (el) obs.observe(el); });
    return () => obs.disconnect();
  }, [data]);

  const ov = data?.overview;
  const controls = useMemo(() => {
    const all = sortControls(data?.controls);
    return all.filter((c) =>
      (!controlFilter.source || c.source_code === controlFilter.source) &&
      (!controlFilter.verdict || c.verdict === controlFilter.verdict));
  }, [data, controlFilter]);
  const headline = useMemo(() => sortControls(data?.controls)[0] || null, [data]);
  const shownControl = (selectedControl && (data?.controls || []).find((c) => c.control_id === selectedControl.control_id)) || headline;
  const gaps = useMemo(() => collectGaps(data?.controls), [data]);

  const say = (t) => { setNotice(t); setTimeout(() => setNotice(null), 6000); };
  const evaluate = async () => {
    setBusy("eval");
    try {
      const r = await api.post("/compliance/evaluate", null, { skipGlobalLoader: true });
      const c = r.data?.data?.controls || {};
      say(`Evaluated ${Object.values(c).reduce((a, b) => a + b, 0)} controls from live evidence.`);
      await load();
    } catch (e) { setError(errText(e)); }
    finally { setBusy(null); }
  };
  const downloadReport = async () => {
    setBusy("pdf");
    try { await downloadFile("/compliance/report.pdf", `guardlynx-${framework}-compliance.pdf`, { framework }); }
    catch (e) { setError(errText(e)); }
    finally { setBusy(null); }
  };
  const scan = async (agent) => {
    setBusy(agent);
    try {
      await api.post(`/compliance/posture/${encodeURIComponent(agent)}/scan`, null, { skipGlobalLoader: true, timeout: 260000 });
      say(`${agent}: posture collected — controls are re-evaluated within a minute.`);
      await load();
    } catch (e) { setError(`${agent}: ${errText(e)}`); }
    finally { setBusy(null); }
  };

  const devs = data?.deviations;
  const delta = deviationDelta(devs?.summary);
  const grouped = useMemo(() => groupDeviations(devs?.items), [devs]);
  const devList = devFilter === "ALL"
    ? [...grouped.NEW, ...grouped.REOPENED, ...grouped.CLOSED, ...grouped.UNCHANGED]
    : grouped[devFilter] || [];

  const sampleMode = Boolean(data?.sample_mode);

  return (
    <div className="cp-page">
      <header className="cp-page-head">
        <div>
          <h1>Compliance &amp; patch posture</h1>
          <p className="cp-lede">
            Inventory, N-1 patching, regulatory controls and deviations in one scrolling view.
            {data?.generated_at && <> Generated {relativeTime(data.generated_at)}.</>}
          </p>
        </div>
        <div className="cp-page-actions">
          {sampleMode && <Badge tone="warning">SAMPLE DATA (dev flag)</Badge>}
          <select value={framework} onChange={(e) => setFramework(e.target.value)} aria-label="Report framework" className="cp-select">
            <option value="rbi">RBI (CSF 2016 + IT Governance 2023)</option>
            <option value="dpdp">DPDP Act 2023</option>
            <option value="all">All frameworks</option>
          </select>
          <button type="button" className="cp-btn" onClick={downloadReport} disabled={busy === "pdf"}>
            {busy === "pdf" ? "Preparing…" : "Download report (PDF)"}
          </button>
          <button type="button" className="cp-btn" onClick={evaluate} disabled={busy === "eval" || sampleMode}
            title="Re-evaluate every control from live agent and platform data now">
            {busy === "eval" ? "Evaluating…" : "Evaluate now"}
          </button>
          <button type="button" className="cp-btn" onClick={load} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </header>

      {tabs}
      <nav className="cp-jump" aria-label="Sections">
        {SECTIONS.map((s) => (
          <a key={s.id} href={`#${s.id}`} className={active === s.id ? "is-active" : ""}>{s.label}</a>
        ))}
      </nav>

      {error && <div className="cp-error" role="alert">{String(error)} <button type="button" className="cp-btn cp-btn-ghost" onClick={() => setError(null)}>Dismiss</button></div>}
      {notice && <div className="cp-notice" role="status">{notice}</div>}
      {data && !sampleMode && data.evaluation?.status === "failed" && (
        <div className="cp-error" role="alert">Last evaluation failed: {data.evaluation.error}</div>
      )}

      {/* ── Overview ──────────────────────────────────────────────────── */}
      <Section id="overview" title="Overview">
        <div className="cp-kpis">
          <StatCard loading={loading} label="Assets" value={num(ov?.assets?.total)}
            sub={ov ? `${num(ov.assets.managed)} managed · ${num(ov.assets.unmanaged)} unmanaged` : ""}
            subColor={ov && ov.assets.unmanaged > 0 ? "warning" : "success"} />
          <StatCard loading={loading} label="OS at N / N-1" value={pct(ov?.os_n1?.percent)}
            sub={ov ? `${ov.os_n1.compliant}/${ov.os_n1.total} · ${ov.os_n1.eos} EoS · ${ov.os_n1.sla_breached} SLA breaches` : ""}
            subColor={ov && ov.os_n1.sla_breached > 0 ? "danger" : "success"} />
          <StatCard loading={loading} label="DB at N / N-1" value={pct(ov?.db_n1?.percent)}
            sub={ov ? `${ov.db_n1.compliant}/${ov.db_n1.total} · ${ov.db_n1.eos} EoS · ${ov.db_n1.sla_breached} SLA breaches` : ""}
            subColor={ov && ov.db_n1.sla_breached > 0 ? "danger" : "success"} />
          <StatCard loading={loading} label="Controls passing" value={pct(ov?.controls?.percent)}
            sub={ov ? `${ov.controls.passing} pass · ${ov.controls.partial} partial · ${ov.controls.failing} fail · ${ov.controls.not_assessed} no data · ${ov.controls.manual ?? 0} manual` : ""}
            subColor={ov && ov.controls.failing > 0 ? "danger" : ov && ov.controls.partial > 0 ? "warning" : "success"} />
          <StatCard loading={loading} label="Open deviations" value={num(ov?.deviations?.open)}
            sub={ov ? `+${ov.deviations.new} new · −${ov.deviations.closed} closed · ↺${ov.deviations.reopened} reopened` : ""}
            subColor={ov && (ov.deviations.new + ov.deviations.reopened) > 0 ? "warning" : "success"} />
          <StatCard loading={loading} label="Critical alerts"
            value={ov ? num((ov.critical_alerts.security_24h || 0) + (ov.critical_alerts.compliance_open || 0)) : "—"}
            sub={ov ? `${ov.critical_alerts.security_24h} security (24 h) · ${ov.critical_alerts.compliance_open} compliance` : ""}
            subColor={ov && (ov.critical_alerts.security_24h + ov.critical_alerts.compliance_open) > 0 ? "danger" : "success"} />
        </div>
      </Section>

      {/* ── Inventory ─────────────────────────────────────────────────── */}
      <Section id="inventory" title="Inventory report"
        lede="What the programme must cover, who owns it, and what has no agent or integration behind it.">
        {data?.inventory ? (
          <div className="cp-grid-3">
            <div className="cp-card">
              <h3>By asset class</h3>
              <table className="cp-table cp-table-compact">
                <thead><tr><th>Class</th><th>Total</th><th>Managed</th><th>Coverage</th></tr></thead>
                <tbody>
                  {data.inventory.by_class.map((r) => (
                    <tr key={r.asset_class}>
                      <td className="cp-cap">{r.asset_class}</td><td>{r.total}</td><td>{r.managed}</td>
                      <td><Badge tone={r.managed === r.total ? "success" : "warning"}>{pct((100 * r.managed) / r.total)}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="cp-card">
              <h3>By owner</h3>
              <table className="cp-table cp-table-compact">
                <thead><tr><th>Owner</th><th>Total</th><th>Managed</th></tr></thead>
                <tbody>
                  {data.inventory.by_owner.map((r) => (
                    <tr key={r.owner}><td>{r.owner}</td><td>{r.total}</td><td>{r.managed}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="cp-card">
              <h3>Agent coverage</h3>
              <div className="cp-big">{pct(ov?.assets?.coverage_percent)}</div>
              <div className="cp-cell-sub">
                {data.inventory.agents.active} of {data.inventory.agents.total} enrolled agents active ·
                discovered via {data.inventory.by_discovery.map((d) => `${d.discovered_via} (${d.total})`).join(", ")}
              </div>
              <h3 className="cp-mt">Unmanaged assets ({data.inventory.unmanaged.length})</h3>
              {data.inventory.unmanaged.length ? (
                <ul className="cp-list">
                  {data.inventory.unmanaged.map((a) => (
                    <li key={a.id}>
                      <strong>{a.display_name}</strong>
                      <span className="cp-cell-sub"> · {a.asset_class} · {a.owner || "no owner"} · via {a.discovered_via || "?"} · seen {relativeTime(a.last_seen)}</span>
                    </li>
                  ))}
                </ul>
              ) : <Empty>Every inventoried asset is managed.</Empty>}
            </div>
          </div>
        ) : <Empty />}
      </Section>

      {/* ── OS patching ───────────────────────────────────────────────── */}
      <Section id="patching-os" title="OS patching — N-1 policy"
        lede="Each OS family against its current (N) and previous (N-1) supported release. End-of-support, approved exceptions and SLA breaches are called out.">
        <FamilySummary families={data?.patching_os?.families} />
        <LevelChart families={data?.patching_os?.families} />
        {(data?.patching_os?.items || []).length ? <PatchTable data={data?.patching_os} kind="os" /> : (
          <Empty>No N / N-1 version catalogue is loaded, so release levels are not graded here. Patch currency per endpoint
            (newest patch age, pending security updates) is evaluated from the agents’ posture reports — see control RBI-CSF-07-PATCH.</Empty>)}
      </Section>

      {/* ── DB patching ───────────────────────────────────────────────── */}
      <Section id="patching-db" title="Database patching &amp; compliance"
        lede="Per engine: N vs N-1 vs older, from the DB probes on each agent.">
        <FamilySummary families={data?.patching_db?.families} />
        <LevelChart families={data?.patching_db?.families} />
        {(data?.patching_db?.items || []).length ? <PatchTable data={data?.patching_db} kind="db" /> : (
          <Empty>No database release data yet: DB versions are graded once a version catalogue is loaded for the engines the DB probes monitor.</Empty>)}
      </Section>

      {/* ── Sources ───────────────────────────────────────────────────── */}
      <Section id="sources" title="Compliance by regulatory source"
        lede="RBI Master Directions and the Cyber Security Framework are synced from the RBI portal; DPDP from the rule library; customer policies are uploaded PDFs that become their own rule source.">
        {data?.sources?.length ? (
          <div className="cp-sources">
            {data.sources.map((s) => (
              <div className="cp-card cp-source" key={s.code}>
                <div className="cp-source-head">
                  <div>
                    <div className="cp-cell-sub">{s.code} · {String(s.kind).replace("_", " ")} · {s.issuer}</div>
                    <h3>{s.name}</h3>
                  </div>
                  <Badge tone={toneOf(s.sync_status)}>{s.sync_status || "—"}</Badge>
                </div>
                <div className="cp-source-stats">
                  <div><span className="cp-big-sm">{pct(s.verdicts.pass_percent)}</span><span className="cp-cell-sub">automated passing</span></div>
                  <div><span className="cp-big-sm">{s.verdicts.total}</span><span className="cp-cell-sub">controls</span></div>
                  <div className="cp-verdict-bar" aria-hidden="true">
                    <span style={{ flex: s.verdicts.pass }} className="cp-vb-pass" />
                    <span style={{ flex: s.verdicts.partial }} className="cp-vb-partial" />
                    <span style={{ flex: s.verdicts.fail }} className="cp-vb-fail" />
                    <span style={{ flex: s.verdicts.not_assessed + (s.verdicts.manual || 0) }} className="cp-vb-na" />
                  </div>
                </div>
                <div className="cp-cell-sub">
                  {s.verdicts.pass} pass · {s.verdicts.partial} partial · {s.verdicts.fail} fail · {s.verdicts.not_assessed} no data · {s.verdicts.manual || 0} manual
                  {s.version && <> · version {s.version}</>}
                  {s.document_name && <> · {s.document_name}</>}
                </div>
                <div className="cp-cell-sub">
                  last sync {relativeTime(s.last_sync_at)}{s.sync_detail && <> — {s.sync_detail}</>}
                </div>
                <button type="button" className="cp-btn cp-btn-ghost cp-mt-sm"
                  onClick={() => { setControlFilter({ source: s.code, verdict: "" }); document.getElementById("controls")?.scrollIntoView({ behavior: "smooth" }); }}>
                  View controls
                </button>
              </div>
            ))}
          </div>
        ) : <Empty>No evaluation yet — the evidence engine runs shortly after start-up; use Evaluate now.</Empty>}
        {gaps.length > 0 && (
          <div className="cp-card cp-mt">
            <h3>Coverage gaps ({gaps.length})</h3>
            <ul className="cp-list">
              {gaps.map((g) => <li key={g.gap}>{g.gap} <span className="cp-cell-sub">({g.controls.join(", ")})</span></li>)}
            </ul>
          </div>
        )}
      </Section>

      {/* ── Controls ──────────────────────────────────────────────────── */}
      <Section id="controls" title="Control detail"
        lede="Every finding reads the same way: requirement → origin clause → evidence facts → verdict."
        actions={(
          <div className="cp-filters">
            <select value={controlFilter.source} onChange={(e) => setControlFilter({ ...controlFilter, source: e.target.value })} aria-label="Filter by source">
              <option value="">All sources</option>
              {(data?.sources || []).map((s) => <option key={s.code} value={s.code}>{s.code}</option>)}
            </select>
            <select value={controlFilter.verdict} onChange={(e) => setControlFilter({ ...controlFilter, verdict: e.target.value })} aria-label="Filter by verdict">
              <option value="">All verdicts</option>
              <option value="fail">Fail</option><option value="partial">Partial</option>
              <option value="pass">Pass</option><option value="not_assessed">No data</option><option value="manual">Manual</option>
            </select>
          </div>
        )}>
        <div className="cp-controls-layout">
          <div className="cp-controls-list">
            {controls.length ? controls.map((c) => (
              <button type="button" key={c.control_id}
                className={`cp-control-row ${shownControl?.control_id === c.control_id ? "is-selected" : ""}`}
                onClick={() => setSelectedControl(c)}>
                <div className="cp-control-row-top">
                  <Badge tone={toneOf(c.verdict)}>{verdictLabel(c.verdict, c)}</Badge>
                  <Badge tone={severityTone(c.severity)}>{c.severity}</Badge>
                  <span className="cp-cell-sub">{c.control_id}</span>
                </div>
                <div className="cp-cell-title">{c.title}</div>
                <div className="cp-cell-sub">{c.source_code} · {c.category} · {c.automation === "manual" ? "manual evidence" : "automatic"}</div>
              </button>
            )) : <Empty>No controls match this filter.</Empty>}
          </div>
          <ControlDetail control={shownControl} onClose={selectedControl ? () => setSelectedControl(null) : null} onChanged={load} />
        </div>
      </Section>

      {/* ── Endpoint posture ──────────────────────────────────────────── */}
      <Section id="posture" title="Endpoint posture"
        lede="What each agent reported about its machine (every 6 h and on start): the facts the endpoint controls are judged on.">
        <PostureTable rows={posture} onScan={scan} scanning={busy} />
      </Section>

      {/* ── Deviations ────────────────────────────────────────────────── */}
      <Section id="deviations" title="Deviation alerts"
        lede={devs?.latest_run ? `Diff of run ${fmtDate(devs.latest_run.run_at)} against ${devs.previous_run ? fmtDate(devs.previous_run.run_at) : "no previous run"}.` : "Diff against the previous report run."}
        actions={(
          <div className="cp-filters">
            {["ALL", "NEW", "REOPENED", "CLOSED", "UNCHANGED"].map((k) => (
              <button type="button" key={k} className={`cp-chip ${devFilter === k ? "is-active" : ""}`} onClick={() => setDevFilter(k)}>
                {k === "ALL" ? "All" : k} {k !== "ALL" && <span className="cp-chip-n">{(grouped[k] || []).length}</span>}
              </button>
            ))}
          </div>
        )}>
        <div className="cp-kpis cp-kpis-3">
          <StatCard loading={loading} label="New" value={num(delta.new)} sub="since previous run" subColor={delta.new ? "danger" : "success"} />
          <StatCard loading={loading} label="Reopened" value={num(delta.reopened)} sub="were closed, failed again" subColor={delta.reopened ? "warning" : "success"} />
          <StatCard loading={loading} label="Closed" value={num(delta.closed)} sub="resolved this run" subColor="success" />
        </div>
        {devList.length ? <ul className="cp-devs">{devList.map((d) => <DeviationRow key={d.id} d={d} />)}</ul> : <Empty>No deviations in this view.</Empty>}

        <h3 className="cp-mt">Alert routing rules</h3>
        {devs?.routing_rules?.length ? (
          <div className="cp-table-wrap">
            <table className="cp-table cp-table-compact">
              <thead><tr><th>Rule</th><th>Matches</th><th>Channels</th><th>Escalate</th><th>Enabled</th></tr></thead>
              <tbody>
                {devs.routing_rules.map((r) => (
                  <tr key={r.id}>
                    <td>{r.name}</td>
                    <td className="cp-cell-wrap cp-cell-sub">
                      {[
                        r.match_severity && `severity ${r.match_severity.join("/")}`,
                        r.match_change && `change ${r.match_change.join("/")}`,
                        r.match_source && `source ${r.match_source.join(", ")}`,
                        r.match_category && `category ${r.match_category.join(", ")}`,
                      ].filter(Boolean).join(" · ") || "everything"}
                    </td>
                    <td>{(r.channels || []).map((c, i) => <span key={i} className="cp-route">{c.type} → {c.target}</span>)}</td>
                    <td>{r.escalate_after_minutes ? `${r.escalate_after_minutes} min` : "—"}</td>
                    <td><Badge tone={r.enabled ? "success" : "muted"}>{r.enabled ? "on" : "off"}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No routing rules configured.</Empty>}
      </Section>

      {/* ── Data flow ─────────────────────────────────────────────────── */}
      <Section id="dataflow" title="Data flow"
        lede="Sources → collection → normalise & enrich → correlation & compliance engine → outputs.">
        <DataFlow flow={data?.dataflow} />
      </Section>

      {/* ── Scheduled reports ─────────────────────────────────────────── */}
      <Section id="schedules" title="Scheduled reports"
        lede="Create, edit and run schedules under Administration → Policies."
        actions={<Link className="cp-btn cp-btn-ghost" to="/app/policies">Manage schedules</Link>}>
        {data?.scheduled_reports?.length ? (
          <div className="cp-table-wrap">
            <table className="cp-table">
              <thead><tr><th>Report</th><th>Cadence</th><th>Format</th><th>Recipients</th><th>Last run</th><th>Next run</th></tr></thead>
              <tbody>
                {data.scheduled_reports.map((s) => (
                  <tr key={s.id}>
                    <td><div className="cp-cell-title">{s.name}</div><div className="cp-cell-sub">{s.report_type}</div></td>
                    <td>{cadenceLabel(s)}<div className="cp-cell-sub">{s.timezone}</div></td>
                    <td><code>{String(s.format).toUpperCase()}</code></td>
                    <td className="cp-cell-wrap">{(s.recipients || []).join(", ") || "—"}<div className="cp-cell-sub">{(s.channels || []).join(", ")}</div></td>
                    <td>
                      <Badge tone={toneOf(s.last_status)}>{s.last_status || "never"}</Badge>
                      <div className="cp-cell-sub">{relativeTime(s.last_run_at)}{s.last_error && <> — {s.last_error}</>}</div>
                    </td>
                    <td>{s.enabled ? relativeTime(s.next_run_at) : <Badge tone="muted">paused</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No scheduled reports yet — add one under Administration → Policies.</Empty>}
      </Section>
    </div>
  );
}
