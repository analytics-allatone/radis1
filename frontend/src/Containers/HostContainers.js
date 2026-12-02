/* The "Containers" tab of the XDR Desktops drill-down (v9.4): the containers this agent reports, each opening
   the container drill-down (processes, logs, network, actions) in place; a link to the Containers page. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/api";
import ContainerDrawer, { StateChip } from "./ContainerDrawer";
import { Q, RUNTIME_LABEL, errText, fmtBytes, fmtPct, k8sLabel, short } from "./containers";
import "./Containers.css";

export default function HostContainers({ agentName, onPivot }) {
  const [d, setD] = useState(null);
  const [err, setErr] = useState(null);
  const [open, setOpen] = useState(null);
  useEffect(() => {
    let live = true;
    api.get("/containers", { ...Q, params: { agent: agentName } })
      .then((r) => live && setD(r.data?.data)).catch((e) => live && setErr(errText(e)));
    return () => { live = false; };
  }, [agentName]);
  if (err) return <div className="ipd-err">{err}</div>;
  if (!d) return <div className="ipd-empty">Loading containers…</div>;
  const rows = d.containers || [];
  return (
    <>
      <div className="cs-row"><h4 className="xdd-h4">Containers <span className="cs-sub">· {rows.length}</span></h4>
        <Link className="ct-link" to={`/app/containers?agent=${encodeURIComponent(agentName)}`}>Open on the Containers page</Link></div>
      {rows.length === 0 && <div className="ipd-empty">{agentName} reports no container - no Docker, Podman, containerd or CRI-O answers there, or the agent is older than 9.4.</div>}
      {rows.length > 0 && (
        <div className="cs-table-wrap"><table className="cs-table xdd-table">
          <thead><tr><th>Container</th><th>Image</th><th>State</th><th>Restarts</th><th>CPU</th><th>Memory</th><th>Kubernetes</th></tr></thead>
          <tbody>{rows.map((c) => (
            <tr key={c.container_id}>
              <td><button type="button" className="ra-entity" onClick={() => setOpen(c.container_id)}>{c.name || short(c.container_id)}</button>
                {c.privileged && <span className="ct-flag ct-flag-bad"> privileged</span>}<div className="cs-sub">{RUNTIME_LABEL[c.runtime] || c.runtime}</div></td>
              <td className="ct-wrap ct-img">{c.image || "—"}</td>
              <td><StateChip state={c.state} /></td>
              <td>{c.restart_count ?? "—"}</td>
              <td>{c.state === "running" ? fmtPct(c.cpu_percent) : "—"}</td>
              <td className="cs-sub">{c.state === "running" ? fmtBytes(c.mem_bytes) : "—"}</td>
              <td className="cs-sub">{k8sLabel(c.k8s) || "—"}</td>
            </tr>))}</tbody>
        </table></div>
      )}
      {open && <ContainerDrawer agentName={agentName} containerId={open} onClose={() => setOpen(null)} onOpen={(a, cid) => a === agentName && setOpen(cid)} onPivot={onPivot} />}
    </>
  );
}
