/* Full upgrade log of one job (v9.2.1): GET /agent-updates/jobs/{id}/log as text, Copy, Download,
 * "Fetch from agent" (POST …/fetch-log → agent_update_status → apply.log tail stored on the job). */
import React, { useCallback, useEffect, useState } from "react";
import { LuRefreshCw, LuCopy, LuDownload, LuFileText } from "react-icons/lu";
import api from "../api/api";
import Drawer from "../components/Drawer/Drawer";
import { Q, err } from "./upgrade";

export const fetchJobLog = (id) => api.get(`/agent-updates/jobs/${id}/log`, { ...Q, responseType: "text" }).then((r) => (typeof r.data === "string" ? r.data : JSON.stringify(r.data, null, 1)));
export const fetchFromAgent = (id) => api.post(`/agent-updates/jobs/${id}/fetch-log`, {}, Q).then((r) => r.data);

export default function JobLogDrawer({ job, onClose, onChanged }) {
  const [text, setText] = useState("");
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setText(await fetchJobLog(job.id)); setError(null); } catch (e) { setError(err(e)); }
  }, [job.id]);
  useEffect(() => { load(); }, [load]);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setMsg("copied"); } catch { setMsg("could not copy — select the text"); }
  };
  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = `agent-upgrade-job-${job.id}-${job.agent_name}.log`;
    a.click(); URL.revokeObjectURL(a.href);
  };
  const fromAgent = async () => {
    setBusy(true); setMsg(null); setError(null);
    try { const d = await fetchFromAgent(job.id); setMsg(d?.message || "fetched"); await load(); onChanged && onChanged(); }
    catch (e) { setError(err(e)); } finally { setBusy(false); }
  };
  return (
    <Drawer className="wo-drawer" label={`Upgrade log ${job.agent_name}`} onClose={onClose} width="xl">
      <div className="wo-form">
        <h2><LuFileText aria-hidden="true" /> Upgrade log — {job.agent_name} ({job.from_version || "?"} → {job.to_version})</h2>
        <p className="wo-hint">Everything the server and the agent recorded for job #{job.id}: token, command, download, the agent's raw answer and
          progress, the helper's <code>apply.log</code> and the agent's last update report. <b>Fetch from agent</b> asks the agent (9.1.1+, online)
          for its current status and apply.log right now.</p>
        <div className="cs-row" style={{ gap: 8, flexWrap: "wrap" }}>
          <button type="button" className="cs-btn" onClick={load}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          <button type="button" className="cs-btn" onClick={fromAgent} disabled={busy}><LuRefreshCw aria-hidden="true" /> {busy ? "Asking the agent…" : "Fetch from agent"}</button>
          <button type="button" className="cs-btn" onClick={copy} disabled={!text}><LuCopy aria-hidden="true" /> Copy</button>
          <button type="button" className="cs-btn" onClick={download} disabled={!text}><LuDownload aria-hidden="true" /> Download .log</button>
          {msg && <span className="cs-sub" role="status">{msg}</span>}
        </div>
        {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
        <pre className="cs-pre au-log au-log-full" aria-label="Full upgrade log">{text || (error ? "" : "loading…")}</pre>
      </div>
    </Drawer>
  );
}
