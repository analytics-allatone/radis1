import React, { useCallback, useEffect, useRef, useState } from "react";
import { LuMail, LuLayoutDashboard, LuInbox, LuShieldAlert, LuShieldCheck, LuSlidersHorizontal, LuPlug } from "react-icons/lu";

import api from "../api/api";
import EmailOverview from "./EmailOverview";
import EmailMessages, { messageFilterToUrl } from "./EmailMessages";
import EmailQuarantine from "./EmailQuarantine";
import EmailPolicy from "./EmailPolicy";
import EmailConnectors from "./EmailConnectors";
import EmailAuth from "./EmailAuth";
import "../Console/Console.css";
import "../Waf/WafPage.css";
import "./EmailPage.css";
import useUrlFilters from "../hooks/useUrlFilters";

const TABS = [
  { id: "overview", label: "Overview", icon: LuLayoutDashboard },
  { id: "messages", label: "Messages", icon: LuInbox },
  { id: "quarantine", label: "Quarantine", icon: LuShieldAlert },
  { id: "authentication", label: "SPF · DKIM · DMARC", icon: LuShieldCheck },   // v9.25.0
  { id: "policy", label: "Policy & lists", icon: LuSlidersHorizontal },
  { id: "connectors", label: "Connectors", icon: LuPlug },
];

/** Who may act: admin + analyst act on mail and lists; only admins manage connector credentials. */
export function rolePerms(role) {
  const canAct = ["super_admin", "admin", "analyst"].includes(role);
  return { canAct, canAdmin: ["super_admin", "admin"].includes(role) };
}

/** `embedded`: rendered inside XDR → Email security (v8.8) — no page wrapper or title of its own.
 *  The tab is in the address (?tab=connectors opens Connectors directly; reload and Back keep it). */
export default function EmailPage({ initialTab = "overview", embedded = false }) {
  const [view, setView] = useUrlFilters({ tab: initialTab });
  const tab = TABS.some((t) => t.id === view.tab) ? view.tab : "overview";
  const setTab = useCallback((t) => setView({ tab: t }), [setView]);
  const [role, setRole] = useState(null);
  const tabRefs = useRef({});

  useEffect(() => {
    api.get("/me", { skipGlobalLoader: true })
      .then((r) => setRole(r.data?.data?.role || "view_only"))
      .catch(() => setRole("view_only"));
  }, []);

  const perms = rolePerms(role);

  // an overview figure opens Messages with its filter: one URL change, so Back
  // returns to the overview
  const openMessages = useCallback((filter) => {
    const { _at, ...f } = filter || {};   // eslint-disable-line no-unused-vars
    setView({ tab: "messages", ...messageFilterToUrl(f), mpage: "" });
  }, [setView]);

  // arrow keys move between tabs (WAI-ARIA tabs pattern)
  const onTabKey = (e) => {
    const i = TABS.findIndex((t) => t.id === tab);
    let next = null;
    if (e.key === "ArrowRight") next = TABS[(i + 1) % TABS.length];
    if (e.key === "ArrowLeft") next = TABS[(i - 1 + TABS.length) % TABS.length];
    if (e.key === "Home") next = TABS[0];
    if (e.key === "End") next = TABS[TABS.length - 1];
    if (next) {
      e.preventDefault();
      setTab(next.id);
      tabRefs.current[next.id]?.focus();
    }
  };

  return (
    <div className={embedded ? "wf-page em-page em-embedded" : "cs-page wf-page em-page"}>
      {embedded ? (
        <div className="cs-row em-embedded-head">
          <p className="cs-lede">Phishing, malware, spoofing and spam across Microsoft 365, Google Workspace and your
            own mail servers — scored, quarantined by policy, and raised to the SOC.</p>
          {role && !perms.canAct && <span className="cs-badge">Read-only access</span>}
        </div>
      ) : (
        <div className="cs-head">
          <div>
            <h1><LuMail aria-hidden="true" /> Email security</h1>
            <p className="cs-lede">Phishing, malware, spoofing and spam across Microsoft 365, Google Workspace and your
              own mail servers — scored, quarantined by policy, and raised to the SOC.</p>
          </div>
          {role && !perms.canAct && <span className="cs-badge">Read-only access</span>}
        </div>
      )}

      <div className="wf-tabs" role="tablist" aria-label="Email security views" onKeyDown={onTabKey}>
        {TABS.map(({ id, label, icon: Icon }) => (
          <button key={id} type="button" role="tab" id={`em-tab-${id}`} aria-controls={`em-panel-${id}`}
            aria-selected={tab === id} tabIndex={tab === id ? 0 : -1}
            ref={(el) => { tabRefs.current[id] = el; }}
            className={`wf-tab ${tab === id ? "active" : ""}`} onClick={() => setTab(id)}>
            <Icon aria-hidden="true" /> {label}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`em-panel-${tab}`} aria-labelledby={`em-tab-${tab}`} className="em-panel">
        {tab === "overview" && <EmailOverview onOpenMessages={openMessages} onGoTo={setTab} />}
        {tab === "messages" && <EmailMessages perms={perms} />}
        {tab === "quarantine" && <EmailQuarantine perms={perms} />}
        {tab === "authentication" && <EmailAuth perms={perms} />}
        {tab === "policy" && <EmailPolicy perms={perms} />}
        {tab === "connectors" && <EmailConnectors perms={perms} />}
      </div>
    </div>
  );
}
