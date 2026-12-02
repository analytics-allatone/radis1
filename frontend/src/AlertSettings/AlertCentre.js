import React from "react";
import { useSearchParams } from "react-router-dom";

import ChannelsManager from "../Channels/ChannelsManager";
import AlertSettings from "./AlertSettings";
import "../Console/Console.css";
import "./AlertSettings.css";

/* v9.18.0 - the page that was "Messages" is "Alerts": Alert settings (who is told about what) and Channels (the receivers
   and sender accounts, unchanged). The tab is in the address (?tab=channels), so reload and Back keep it. */
export default function AlertCentre() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "channels" ? "channels" : "settings";
  const go = (t) => { const n = new URLSearchParams(); if (t === "channels") n.set("tab", "channels"); setParams(n); };
  return (
    <div className="cs-page">
      <header className="cs-head"><div><h1>Alerts</h1>
        <p className="cs-lede">Which alerts exist for each feature, when they fire, who is told and with which words - and the channels they are sent through.</p></div></header>
      <div className="as-tabs" role="tablist" aria-label="Alerts">
        <button type="button" role="tab" aria-selected={tab === "settings"} className={`as-tab${tab === "settings" ? " on" : ""}`} onClick={() => go("settings")}>Alert settings</button>
        <button type="button" role="tab" aria-selected={tab === "channels"} className={`as-tab${tab === "channels" ? " on" : ""}`} onClick={() => go("channels")}>Channels</button>
      </div>
      {tab === "settings" ? <AlertSettings /> : <ChannelsManager />}
    </div>);
}
