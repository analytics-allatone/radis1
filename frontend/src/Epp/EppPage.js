import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

import useCan from "../hooks/useCan";
import Detections, { DetectionDrawer } from "./Detections";
import Exclusions from "./Exclusions";
import Machines from "./Machines";
import Overview from "./Overview";
import Policies from "./Policies";
import Rules from "./Rules";
import { detections } from "./eppApi";
import "../Console/Console.css";
import "./Epp.css";

/* v9.20.0 - Endpoint protection (XDR → Endpoint protection): one page, six tabs. The tab and an open detection
   are in the address (?tab=detections&d=12) so a view can be linked. */
const TABS = [["overview", "Security overview"], ["detections", "Detections"], ["policies", "Policies"], ["rules", "Rules & blocklist"], ["exclusions", "Exclusions"], ["machines", "Machines"]];

export default function EppPage() {
  const [sp, setSp] = useSearchParams();
  const tab = TABS.some(([k]) => k === sp.get("tab")) ? sp.get("tab") : "overview";
  const openId = sp.get("d") ? Number(sp.get("d")) : null;
  const canEdit = useCan("xdr-protect").write;
  const [open, setOpen] = useState(null);
  const count = useCallback(() => detections({ status: "open", limit: 1 }).then((x) => setOpen(x.count)).catch(() => {}), []);
  useEffect(() => { count(); }, [count, tab]);
  const go = (t, d) => { const n = {}; if (t !== "overview") n.tab = t; if (d) n.d = String(d); setSp(n, { replace: false }); };
  return (
    <div className="cs-page epp">
      <header className="cs-head"><div><h1>Endpoint protection</h1>
        <p className="cs-lede">What the RADIS agent does on the machine itself: it checks files as they are written, watches for ransomware behaviour, and acts the way the machine's policy says.</p></div></header>
      <div className="as-tabs" role="tablist" aria-label="Endpoint protection">
        {TABS.map(([k, l]) => <button key={k} type="button" role="tab" aria-selected={tab === k} className={`as-tab${tab === k ? " on" : ""}`} onClick={() => go(k)}>
          {l}{k === "detections" && open ? <> <span className="epp-b critical" aria-label={`${open} open`}>{open}</span></> : null}</button>)}
      </div>
      {tab === "overview" && <><Overview onGo={(t) => go(t)} onOpen={(id) => go("overview", id)} />{openId && <DetectionDrawer id={openId} canEdit={canEdit} onClose={() => go("overview")} onChanged={count} />}</>}
      {tab === "detections" && <Detections canEdit={canEdit} openId={openId} onOpen={(id) => { go("detections", id); if (!id) count(); }} />}
      {tab === "policies" && <Policies />}
      {tab === "rules" && <Rules />}
      {tab === "exclusions" && <Exclusions />}
      {tab === "machines" && <Machines canEdit={canEdit} />}
    </div>);
}
