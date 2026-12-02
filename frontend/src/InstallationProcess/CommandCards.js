/* Shell-labelled command cards with Windows / Linux tabs (v9.3).

   Every command the Installation page shows (install, enrol through VPN, uninstall, manual upgrade) is a card
   whose header says where to run it — "Windows - PowerShell (Run as Administrator)", "Windows - Command
   Prompt (cmd.exe, as Administrator)", "Linux - bash as root (sudo)" — with a Copy button and one line on
   what it does. macOS has no agent: its tab is disabled and says so.

   Cards come from the API ({id, os, shell, label, command, what}); shellCheck re-checks each command and a
   card that fails says so instead of offering a broken command for copying. */
import React, { useEffect, useState } from "react";

import useCopyFlash from "../hooks/useCopyFlash";
import { checkCommand } from "./shellCheck";
import "./InstallCommands.css";

export const MAC_NOTE = "macOS - not supported yet (no RADIS-Agent for macOS).";

const OS_TABS = [
  { id: "windows", label: "Windows" },
  { id: "linux", label: "Linux" },
];

export default function CommandCards({ cards, os = "windows", title, hint, testId = "command-cards", macNote = MAC_NOTE }) {
  const [tab, setTab] = useState(os === "linux" ? "linux" : "windows");
  const [flash, copy] = useCopyFlash();
  useEffect(() => { setTab(os === "linux" ? "linux" : "windows"); }, [os]);

  const list = (cards || []).filter((c) => c.os === tab);
  return (
    <section className="ic-cards" data-testid={testId} aria-label={title || "Commands"}>
      {title && <div className="ic-cards-head"><h3>{title}</h3>{hint && <p className="cs-sub">{hint}</p>}</div>}
      <div className="ic-tabs" role="tablist" aria-label="Operating system">
        {OS_TABS.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id}
            className={`ic-tab ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
        <button type="button" role="tab" aria-selected="false" aria-disabled="true" disabled className="ic-tab ic-tab-off"
          title={macNote}>macOS - not supported yet</button>
      </div>
      {list.length === 0 && <p className="cs-sub">No command for this operating system.</p>}
      {list.map((c) => {
        const probs = checkCommand(c);
        const key = `${testId}-${c.id}`;
        return (
          <article key={c.id} className="ic-card" data-testid={`card-${c.id}`}>
            <header className="ic-card-head">
              <span className={`ic-shell ic-shell-${c.shell}`} aria-hidden="true">{c.shell === "bash" ? "$" : c.shell === "cmd" ? "C:\\>" : "PS>"}</span>
              <span className="ic-card-label">{c.label}</span>
              <button type="button" className={`cs-btn ic-copy ${flash.id === key ? "copied" : ""}`}
                onClick={() => copy(key, c.command)} disabled={probs.length > 0}
                aria-label={`Copy: ${c.label}`}>
                {flash.id === key ? (flash.ok ? "Copied" : "Select and copy by hand") : "Copy"}
              </button>
            </header>
            <pre className="ic-cmd"><code>{c.command}</code></pre>
            {c.what && <p className="ic-what">{c.what}</p>}
            {probs.length > 0 && (
              <p className="cs-msg cs-msg-err" role="alert">This command failed its check ({probs.join(", ")}) - do not run it; report it.</p>
            )}
          </article>
        );
      })}
      <p className="ic-mac cs-sub">{macNote}</p>
    </section>
  );
}
