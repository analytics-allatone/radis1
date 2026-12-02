/**
 * The console's pages, as a table the desktop can route inside a window.
 *
 * Each entry is the SAME component App.js mounts for that address — the
 * desktop has no copies of its own, so a page that changes in the console
 * changes in its window too. App.js stays the console's route list (it is
 * shared with every other area, so this file does not reach into it); a test
 * (pageRoutes.test.js) reads App.js and fails when a signed-in page exists
 * there without a row here, or a sidebar entry points nowhere.
 *
 * Adding a page: one import + one row. `element` is the component, `props`
 * its props, `redirect` a function (search) => address for moved pages.
 */
import React from "react";
import { Navigate, useLocation } from "react-router-dom";

import Dashboard from "../Dashboard/Dashboard";
import InstallationProcess from "../InstallationProcess/InstallationProcess";
import AgentCardGrid from "../Dashboard/AgentDashboard/AgentCardGrid";
import SOC2Report from "../Reports/SOC2Report";
import CompliancePage from "../Compliance/CompliancePage";
import BoardPage from "../Board/BoardPage";
import XdrPage from "../Xdr/XdrPage";
import SocPage from "../Soc/SocPage";
import SyslogPage from "../Syslog/SyslogPage";
import NetmonPage from "../Netmon/NetmonPage";
import WafPage from "../Waf/WafPage";
import AiFlowsPage from "../AiFlows/AiFlowsPage";
import ApmPage from "../Apm/ApmPage";
import VaptPage from "../Vapt/VaptPage";
import VulnPage from "../Vulnerabilities/VulnPage";   // v9.3
import SettingsPage from "../Console/SettingsPage";
import ActivityLogsPage from "../Console/ActivityLogsPage";
import GroupsPage from "../Console/GroupsPage";
import PoliciesPage from "../Console/PoliciesPage";
import AccessManagement from "../Access/AccessManagement";
import AccountsPage from "../Saas/AccountsPage";   // v9.17.0 SaaS operator page
import HuntPage from "../Edr/HuntPage";   // v9.19.0 EDR
import Storyline from "../Edr/Storyline";
import EppPage from "../Epp/EppPage";   // v9.20.0 endpoint protection
import PhishPage from "../Phish/PhishPage";   // v9.21.0 security awareness / phishing simulation
import CapacityDashboard from "../Reports/CapacityDashboard";
import AgentInfoDashboard from "../Reports/AgentInfoDashboard";
import DbHealthPage from "../DbHealth/DbHealthPage";
import DbTrendsPage from "../DbHealth/DbTrendsPage";
import EventsPage from "../Events/EventsPage";
import Messaging from "../Messaging/Messaging";
import AlertCentre from "../AlertSettings/AlertCentre";   // v9.18.0 Alerts = alert settings + channels
import IntegrationsPage from "../Integrations/IntegrationsPage";
import CloudPage from "../Cloud/CloudPage";
import CloudMonPage from "../CloudMon/CloudMonPage";   // v9.2
import KubernetesPage from "../Kubernetes/KubernetesPage";   // v9.4
import IdentityPage from "../Identity/IdentityPage";   // v9.1.1
import DashboardsPage from "../Dashboards/DashboardsPage";   // v9.2
import ThreatPage from "../Threat/ThreatPage";       // v9.1
import VpnPage from "../Vpn/VpnPage";               // v9.1
import AgentUpdatesPage from "../AgentUpdates/AgentUpdatesPage";   // v9.1.1
import BackupsPage from "../Backups/BackupsPage";   // v9.3
import DatabasePage from "../Database/DatabasePage";   // v9.5.3
import ContainersPage from "../Containers/ContainersPage";   // v9.4
import DbReplicationPage from "../DbHealth/DbReplicationPage";   // v9.1

/** Keeps the query string when an old address is forwarded (App.js does the same). */
function Forward({ to, fix }) {
  const { search } = useLocation();
  const sp = new URLSearchParams(search);
  if (fix) fix(sp);
  const s = sp.toString();
  return <Navigate to={{ pathname: to, search: s ? `?${s}` : "" }} replace />;
}

export const DESKTOP_ROUTES = [
  { path: "/app/dashboard", element: Dashboard },
  { path: "/app/agents", element: Dashboard, props: { mode: "agents" } },
  { path: "/app/endpoints", redirect: true,
    element: Forward, props: { to: "/app/agents", fix: (sp) => { if (!sp.has("view")) sp.set("view", "table"); } } },
  { path: "/app/integrations", element: IntegrationsPage },
  { path: "/app/installation", element: InstallationProcess },
  { path: "/app/agentDetailsCard", element: AgentCardGrid },
  { path: "/app/overview", element: BoardPage },
  { path: "/app/xdr", element: XdrPage },
  { path: "/app/xdr/:tab", element: XdrPage },
  { path: "/app/xdr/desktop/:agent", element: XdrPage },   // v9.3 desktop drill-down
  { path: "/app/soc", element: SocPage, chrome: "dark" },
  { path: "/app/syslog", element: SyslogPage },
  { path: "/app/network", element: NetmonPage },
  { path: "/app/waf", element: WafPage },
  { path: "/app/email", redirect: true, element: Forward, props: { to: "/app/xdr/email" } },
  { path: "/app/flows", element: AiFlowsPage },
  { path: "/app/apm", element: ApmPage },
  { path: "/app/vapt", element: VaptPage },
  { path: "/app/vulnerabilities", element: VulnPage },   // v9.3
  { path: "/app/settings", element: SettingsPage },
  { path: "/app/cloud", element: CloudPage },
  { path: "/app/cloud-monitoring", element: CloudMonPage },   // v9.2
  { path: "/app/kubernetes", element: KubernetesPage },   // v9.4
  { path: "/app/identity", element: IdentityPage },   // v9.1.1
  { path: "/app/dashboards", element: DashboardsPage },
  { path: "/app/dashboards/explore", element: DashboardsPage, props: { explore: true } },
  { path: "/app/threat", element: ThreatPage },
  { path: "/app/vpn", element: VpnPage },
  { path: "/app/agent-updates", element: AgentUpdatesPage },
  { path: "/app/backups", element: BackupsPage },   // v9.3
  { path: "/app/database", element: DatabasePage },   // v9.5.3
  { path: "/app/containers", element: ContainersPage },   // v9.4
  { path: "/app/db-replication", element: DbReplicationPage },
  { path: "/app/activity-logs", element: ActivityLogsPage },
  { path: "/app/groups", element: GroupsPage },
  { path: "/app/policies", element: PoliciesPage },
  { path: "/app/compliance", element: CompliancePage },
  { path: "/app/compliance/:tab", element: CompliancePage },   // v9.1 patches / os
  { path: "/app/reports/soc2", element: SOC2Report },
  { path: "/app/reports/capacity1", element: CapacityDashboard },
  { path: "/app/reports/capacity", element: CapacityDashboard },
  { path: "/app/reports/agent-info", element: AgentInfoDashboard },
  { path: "/app/access", element: AccessManagement },
  { path: "/app/accounts", element: AccountsPage },
  { path: "/app/xdr/protection", element: EppPage },
  { path: "/app/xdr/hunt", element: HuntPage },
  { path: "/app/xdr/storyline/:id", element: Storyline },
  { path: "/app/awareness/phishing", element: PhishPage },   // v9.21.0 security awareness
  { path: "/app/messages1", element: Messaging },
  { path: "/app/messages", element: AlertCentre },
  { path: "/app/grafanaDashboard", redirect: true, element: Forward, props: { to: "/app/dashboards" } },
  { path: "/app/events", element: EventsPage },
  { path: "/app/alerts", redirect: true, element: Forward, props: { to: "/app/events" } },
  { path: "/app/db-trends", element: DbTrendsPage },
  { path: "/app/db-health", element: DbHealthPage },
];

/** Addresses App.js serves without the signed-in chrome; never desktop apps. */
export const PUBLIC_ROUTES = [
  "/app", "/app/login", "/app/register", "/app/forgot-password", "/app/enter-otp", "/app/scan-qr",
  "/app/verify-otp", "/app/unauthorized", "/app/2fa/enable", "/app/2fa/setup", "/app/2fa/verify",
  "/app/2fa/email-otp", "/app/desktop",
  "/app/trial", "/app/trial/verify", "/app/trial/setup",   // v9.17.0 SaaS mode: trial sign-up
  "/app/design-system",   // v9.18.0: only a redirect to Settings -> Design system
];
