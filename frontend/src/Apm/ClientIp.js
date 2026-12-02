import React, { useState } from "react";

import BlockIp from "./BlockIp";

/* v9.14 - the client of a request. Behind a web server WebLogic logs that server as the client;
   the server then gives the visitor's address from the web server's log (client_via = what
   WebLogic logged), or client_note when it could not be found.
   v9.16.1 - the address is a button: a click opens "Block this address" (nothing is blocked before Block is pressed
   there). Not offered when the address is the web server's own (client_note): blocking it would cut the application off. */
function IpButton({ r }) {
  const [open, setOpen] = useState(false);
  return (<>
    <button type="button" className="apm-ipbtn apm-mono" title={`${r.client_ip} - click for the block option`} aria-label={`${r.client_ip}: block this address`}
      onClick={(e) => { e.stopPropagation(); setOpen(true); }} onKeyDown={(e) => e.stopPropagation()}>{r.client_ip}</button>
    {open && <BlockIp ip={r.client_ip} request={r} onClose={() => setOpen(false)} />}
  </>);
}

export default function ClientIp({ r, block = true }) {
  if (!r || !r.client_ip) return <span className="apm-mono">-</span>;
  if (r.client_via) {
    return (
      <span className="apm-mono" title={`WebLogic logged ${r.client_via} (the web server in front of it). The visitor's address is from the web server's access log, matched by ${r.client_matched || "time"}.`}>
        {block ? <IpButton r={r} /> : r.client_ip} <span className="cs-sub apm-clientvia">via web server</span>
      </span>);
  }
  if (r.client_note) {
    return (
      <span className="apm-mono" title={r.client_note}>
        {r.client_ip} <span className="cs-sub apm-clientvia apm-clientwarn">web server's address</span>
      </span>);
  }
  return block ? <IpButton r={r} /> : <span className="apm-mono">{r.client_ip}</span>;
}
