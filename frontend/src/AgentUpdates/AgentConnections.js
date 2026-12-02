/* v9.26.0 - Administration -> Agent updates -> Agent connections: which agents talk to this server encrypted,
   and the switch for the ones that do not. Real data from GET /agent-updates/transport (each agent's own
   status ping); nothing is switched without the agent first proving that the encrypted connection works. */
import React, { useCallback, useEffect, useState } from "react";
import { LuLock, LuLockOpen, LuRefreshCw } from "react-icons/lu";
import api from "../api/api";
import { Q, err, when } from "./upgrade";

const pill = (a, res) => {
  if (res && res.ok && res.changed && res.want !== a.transport) return <span className="au-pill au-busy">Switched - waiting for the agent to confirm</span>;
  if (a.transport === "tls") return <span className="au-pill au-ok"><LuLock aria-hidden="true" /> Encrypted</span>;
  if (a.transport === "plain") return <span className="au-pill au-warn"><LuLockOpen aria-hidden="true" /> Not encrypted</span>;
  return <span className="au-pill au-dim">Not reported</span>;
};
const order = (a) => (a.transport === "tls" ? 2 : a.online ? 0 : 1);

export default function AgentConnections() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msgBad, setMsgBad] = useState(false);
  const [confirm, setConfirm] = useState(null);
  const [results, setResults] = useState({});
  const [denied, setDenied] = useState(false);   // the page above already says who may manage agents

  const load = useCallback(async () => {
    try { const r = await api.get("/agent-updates/transport", Q); const d = r.data?.data; setData(d && Array.isArray(d.agents) ? d : null); setError(null); }
    catch (e) { if (e?.response?.status === 403) setDenied(true); else setError(err(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const run = async (names, encrypted) => {
    setConfirm(null); setBusy(true); setMsg(null); setError(null);
    try {
      const r = await api.post("/agent-updates/transport/switch", { agents: names, encrypted }, Q);
      const d = r.data?.data || {};
      const next = {};
      (d.results || []).forEach((x) => { next[x.agent_name] = { ...x, want: encrypted ? "tls" : "plain" }; });
      setResults((old) => ({ ...old, ...next }));
      setMsgBad(!d.ok && !!d.failed);
      setMsg(`${d.ok || 0} of ${d.sent || 0} ${d.sent === 1 ? "agent" : "agents"} ${encrypted ? "switched to the encrypted connection" : "switched back to the connection without encryption"}.${d.failed ? ` ${d.failed} not switched - the reason is in the agent's row.` : ""}`);
      await load();
      setTimeout(load, 9000);   // each agent reports its connection itself with its next status ping
    } catch (e) { setError(err(e)); }
    setBusy(false);
  };

  const agents = [...(data?.agents || [])].sort((a, b) => order(a) - order(b) || a.agent_name.localeCompare(b.agent_name));
  const c = data?.counts || {};
  const ready = agents.filter((a) => a.transport !== "tls" && a.online && a.can_switch);
  const cert = data?.certificate || {};

  if (denied) return null;
  return (
    <section className="cs-card au-conn" aria-labelledby="au-conn" data-testid="au-conn">
      <div className="cs-row">
        <h2 id="au-conn"><LuLock aria-hidden="true" /> Agent connections</h2>
        {data && <span className="cs-sub">{c.total} {c.total === 1 ? "agent" : "agents"} · <b>{c.encrypted} encrypted</b> · {c.plain} not encrypted{c.unknown ? ` · ${c.unknown} not reported` : ""}</span>}
        <span className="au-conn-actions">
          <button type="button" className="cs-btn" onClick={load} disabled={busy}><LuRefreshCw aria-hidden="true" /> Refresh</button>
          <button type="button" className="cs-btn cs-btn-primary" disabled={busy || !data?.enabled || ready.length === 0}
            onClick={() => setConfirm({ text: `Switch ${ready.length} online ${ready.length === 1 ? "agent" : "agents"} to the encrypted connection (port ${data.port})? Each agent tests the new connection first and keeps the old one if the test fails.`, names: ready.map((a) => a.agent_name), encrypted: true, go: "Switch to encrypted" })}>
            <LuLock aria-hidden="true" /> Switch all to encrypted</button>
        </span>
      </div>
      <p className="cs-sub">Every agent has its own account on this server and can only send its own data. Encryption adds that nobody on the network between the agent and
        the server can read that data or the agent's password, and that the agent checks it is talking to this server.</p>
      {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
      {msg && <div className={`cs-msg ${msgBad ? "cs-msg-err" : "cs-msg-ok"}`} role="status">{msg}</div>}
      {data?.problem && <div className="cs-msg cs-msg-err" role="alert">{data.problem}</div>}
      {data && !data.enabled && !data.problem && (
        <div className="cs-empty cl-howto"><b>Encryption is not switched on.</b> Agents connect on port {data.plain_port} without encryption. To switch it on, run on the RADIS server, in the RADIS folder:
          <code className="au-conn-cmd">bash agent-tls.sh enable ADDRESS</code>
          <span>ADDRESS is every name or IP address agents use to reach this server. It creates the certificates, opens the encrypted port {data.port} and makes new agents use it. Then come back here to move the agents that are already installed.</span></div>)}
      {data?.enabled && (
        <p className="au-conn-state"><span className="au-pill au-ok"><LuLock aria-hidden="true" /> On</span> New agents are installed encrypted on port <b>{data.port}</b>.
          {cert.found
            ? <> The server's certificate is valid for <b>{(cert.names || []).filter((n) => !["sentinelmqtt", "localhost", "127.0.0.1"].includes(n)).join(", ") || "no outside address"}</b>{cert.not_after ? <> until {when(cert.not_after)}</> : null}. An agent that reaches the server by another address refuses the switch.</>
            : <> <span className="cl-danger">The encrypted port does not answer: {cert.error || "no certificate found"}.</span></>}</p>)}
      {confirm && (
        <div className="wv-confirm" role="alertdialog" aria-label="Confirm"><span>{confirm.text}</span>
          <button type="button" className="cs-btn cs-btn-primary" onClick={() => run(confirm.names, confirm.encrypted)}>{confirm.go}</button>
          <button type="button" className="cs-btn" onClick={() => setConfirm(null)}>Cancel</button></div>)}
      {data && agents.length === 0 && <div className="cs-empty">No agent has been installed, so there is no connection to show.</div>}
      {agents.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table">
          <thead><tr><th>Agent</th><th>Agent version</th><th>State</th><th>Connection</th><th>Last seen</th><th aria-label="Action" /></tr></thead>
          <tbody>{agents.map((a) => {
            const res = results[a.agent_name];
            const why = !data.enabled ? null : !a.can_switch ? `Update to ${data.min_agent_version} first` : !a.online ? "Offline" : null;
            return (
              <tr key={a.agent_name}>
                <td><b>{a.agent_name}</b>{a.host_name && a.host_name !== a.agent_name ? <div className="cs-sub">{a.host_name}</div> : null}</td>
                <td className="wo-mono">{a.agent_version || "unknown"}</td>
                <td>{a.online ? "Online" : "Offline"}</td>
                <td>{pill(a, res)}{res && res.error ? <div className="cs-sub cl-danger au-conn-why">{res.error}</div> : null}</td>
                <td>{a.last_seen_at ? when(a.last_seen_at) : "never"}</td>
                <td className="au-conn-act">
                  {a.transport !== "tls" && (why
                    ? <span className="cs-sub">{why}</span>
                    : <button type="button" className="cs-btn" disabled={busy || !data.enabled} onClick={() => run([a.agent_name], true)}>Switch to encrypted</button>)}
                  {a.transport === "tls" && a.online && a.can_switch && (
                    <button type="button" className="cs-btn" disabled={busy}
                      onClick={() => setConfirm({ text: `Switch ${a.agent_name} back to the connection WITHOUT encryption (port ${data.plain_port})? Its data and password travel readable on the network again.`, names: [a.agent_name], encrypted: false, go: "Switch back" })}>Switch back</button>)}
                </td>
              </tr>);
          })}</tbody></table></div>)}
      {data?.enabled && c.total > 0 && c.encrypted === c.total && (
        <p className="cs-sub">Every agent is encrypted. To stop accepting connections without encryption from other machines, run on the RADIS server: <code>bash agent-tls.sh close-plain</code></p>)}
    </section>
  );
}
