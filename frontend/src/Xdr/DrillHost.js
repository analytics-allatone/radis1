import React, { useCallback, useState } from "react";

import { IpDrillDownView } from "../Response/IpDrillDown";
import ProcessDrillDown from "./ProcessDrillDown";
import CountryDrillDown from "./CountryDrillDown";
import FileDrillDown from "./FileDrillDown";   // v9.1
import PortDrillDown from "./PortDrillDown";   // v9.3
import SubnetDrillDown from "./SubnetDrillDown";   // v9.3
import DesktopDrillDown from "./DesktopDrillDown";   // v9.3

/**
 * DrillHost — one drawer, a stack of pivots: IP → agent → process,
 * country → IP → process, port → listener → desktop, subnet → host … (v9.3:
 * port, subnet and desktop targets). Each view gets `onPivot` (push) and, below
 * the first level, `onBack` (pop). Closing the drawer closes the whole stack.
 */
export default function DrillHost({ initial, onClose, minutes }) {
  const [stack, setStack] = useState([initial]);
  const push = useCallback((t) => setStack((s) => [...s, t]), []);
  const back = useCallback(() => setStack((s) => (s.length > 1 ? s.slice(0, -1) : s)), []);
  const top = stack[stack.length - 1];
  if (!top) return null;
  const common = { onClose, onPivot: push, onBack: stack.length > 1 ? back : undefined };
  const key = `${stack.length}-${top.type}`;
  if (top.type === "process") {
    return <ProcessDrillDown key={key} {...common} agentName={top.agent_name} processName={top.process_name}
                             processExecutable={top.process_executable} />;
  }
  if (top.type === "file") {
    return <FileDrillDown key={key} {...common} path={top.path} sha256={top.sha256} agentName={top.agent_name} />;
  }
  if (top.type === "port") return <PortDrillDown key={key} {...common} port={top.port} ip={top.ip} />;
  if (top.type === "subnet") return <SubnetDrillDown key={key} {...common} cidr={top.cidr} />;
  if (top.type === "desktop") return <DesktopDrillDown key={key} {...common} agentName={top.agent_name} tab={top.tab} />;
  if (top.type === "country") return <CountryDrillDown key={key} {...common} cc={top.cc} minutes={top.minutes || minutes} />;
  return <IpDrillDownView key={key} {...common} ip={top.ip} />;
}
