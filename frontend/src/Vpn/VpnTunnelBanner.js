/* v9.1 — "this host is behind a VPN tunnel that is down" banner for pages that monitor a host
   (DB health, device pages). Renders nothing unless /vpn/status says the host sits inside a tunnel
   route whose connection is not connected. One request per host, re-checked every 30 s. */
import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuNetwork } from "react-icons/lu";

import api from "../api/api";
import "./Vpn.css";

export default function VpnTunnelBanner({ host }) {
  const [t, setT] = useState(null);
  useEffect(() => {
    if (!host) { setT(null); return undefined; }
    let live = true;
    const check = () => api.get("/vpn/status", { params: { host }, skipGlobalLoader: true })
      .then((r) => live && setT(r.data?.data?.host?.tunnel || null))
      .catch(() => live && setT(null));
    check();
    const id = setInterval(check, 30000);
    return () => { live = false; clearInterval(id); };
  }, [host]);
  if (!t || !t.down) return null;
  return (
    <div className="vp-banner" role="alert">
      <LuNetwork aria-hidden="true" />
      <div>
        <b>{host}</b> is inside the VPN route {t.route} of connection <b>{t.name}</b>, which is <b>{t.state}</b>
        {t.last_error ? `: ${t.last_error}` : ""}. Data from this host cannot be collected from the server until the tunnel is up.
        {t.last_fix ? ` ${t.last_fix}.` : ""} <Link to={`/app/vpn?id=${t.connection_id}`}>Open VPN connections</Link>
      </div>
    </div>
  );
}
