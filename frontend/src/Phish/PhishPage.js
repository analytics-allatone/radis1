import React from "react";
import { useSearchParams } from "react-router-dom";

import useCan from "../hooks/useCan";
import Audiences from "./Audiences";
import Campaigns from "./Campaigns";
import Programs from "./Programs";
import Reports from "./Reports";
import Landing from "./Landing";
import Overview from "./Overview";
import Settings from "./Settings";
import Templates from "./Templates";
import Training from "./Training";
import "../Console/Console.css";
import "./Phish.css";

/* v9.21.0 - Security awareness → Phishing simulation. One page, six tabs; the tab is in the address
   (?tab=campaigns) so a view can be linked. Everything targets your own people; credentials are never stored. */
const TABS = [
  ["overview", "Overview"], ["campaigns", "Campaigns"], ["programs", "Programmes"], ["training", "Training"], ["reports", "Reports"],
  ["audiences", "Audiences"], ["templates", "Templates"], ["landing", "Landing pages"], ["settings", "Settings"],
];

export default function PhishPage() {
  const [sp, setSp] = useSearchParams();
  const tab = TABS.some(([k]) => k === sp.get("tab")) ? sp.get("tab") : "overview";
  const canEdit = useCan("awareness").write;
  const go = (t) => { const n = {}; if (t !== "overview") n.tab = t; setSp(n, { replace: false }); };
  return (
    <div className="cs-page phish">
      <header className="cs-head"><div>
        <h1>Phishing simulation</h1>
        <p className="cs-lede ph-lede">Run safe, consented phishing exercises against your own staff, measure who clicks, and turn every
          click into a teachable moment. External recipients are refused, and no real credentials are ever captured.</p>
      </div></header>
      <div className="as-tabs" role="tablist" aria-label="Phishing simulation">
        {TABS.map(([k, l]) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k}
            className={`as-tab${tab === k ? " on" : ""}`} onClick={() => go(k)}>{l}</button>
        ))}
      </div>
      {tab === "overview" && <Overview onGo={go} canEdit={canEdit} />}
      {tab === "programs" && <Programs canEdit={canEdit} />}
      {tab === "training" && <Training canEdit={canEdit} />}
      {tab === "reports" && <Reports />}
      {tab === "campaigns" && <Campaigns canEdit={canEdit} onGo={go} />}
      {tab === "audiences" && <Audiences canEdit={canEdit} />}
      {tab === "templates" && <Templates canEdit={canEdit} />}
      {tab === "landing" && <Landing canEdit={canEdit} />}
      {tab === "settings" && <Settings canEdit={canEdit} onGo={go} />}
    </div>
  );
}
