/* Compliance -> Patches: the patch-operations section (v9.3) - Patch jobs | Schedules | OS upgrade.
   v9.16 adds Policy | Approvals | Exceptions | Blackout dates | Rings.
   The sub-view and the selected batch live in the URL (?pview=jobs|schedules|policy|approvals|exceptions|blackouts|rings|os&pbatch=<id>). */
import React from "react";

import PatchJobsPanel from "./PatchJobsPanel";
import SchedulesPanel from "./SchedulesPanel";
import OsUpgradePanel from "./OsUpgradePanel";
import { PolicyPanel, ApprovalsPanel, ExceptionsPanel, BlackoutsPanel, RingsPanel } from "./PatchPolicyPanels";
import "./Patching.css";

const VIEWS = [["jobs", "Patch jobs"], ["schedules", "Schedules"], ["policy", "Policy"], ["approvals", "Approvals"], ["exceptions", "Exceptions"],
  ["blackouts", "Blackout dates"], ["rings", "Rings"], ["os", "OS upgrade"]];

export default function PatchOps({ view, batch, onView, onBatch, canInstall, canAdmin, refreshKey }) {
  const v = VIEWS.some(([k]) => k === view) ? view : "jobs";
  const openBatch = (id) => { onView("jobs"); onBatch(id); };
  return (
    <section className="pj-section" aria-labelledby="pj-ops-h">
      <div className="cp-section-head">
        <div>
          <h2 id="pj-ops-h">Patch operations</h2>
          <p className="cp-lede">Install updates, roll back an update, upgrade the OS version - with pre-checks, a reboot policy, schedules, a patch policy (SLA, deferral, exceptions, blackout dates, rings) and a full log per agent.</p>
        </div>
      </div>
      <div className="cp-tabs pj-subtabs" role="tablist" aria-label="Patch operations">
        {VIEWS.map(([k, l]) => (
          <button key={k} type="button" role="tab" id={`pj-tab-${k}`} aria-selected={v === k} aria-controls={`pj-panel-${k}`}
            className={`cp-tab-btn ${v === k ? "is-active" : ""}`} onClick={() => onView(k)}>{l}</button>))}
      </div>
      <div role="tabpanel" id={`pj-panel-${v}`} aria-labelledby={`pj-tab-${v}`}>
        {v === "jobs" && <PatchJobsPanel selected={batch} onSelect={onBatch} canControl={canInstall} canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "schedules" && <SchedulesPanel canAdmin={canAdmin} refreshKey={refreshKey} onOpenBatch={openBatch} />}
        {v === "policy" && <PolicyPanel canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "approvals" && <ApprovalsPanel canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "exceptions" && <ExceptionsPanel canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "blackouts" && <BlackoutsPanel canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "rings" && <RingsPanel canAdmin={canAdmin} refreshKey={refreshKey} />}
        {v === "os" && <OsUpgradePanel canAdmin={canAdmin} refreshKey={refreshKey} onOpenBatch={openBatch} />}
      </div>
    </section>
  );
}
