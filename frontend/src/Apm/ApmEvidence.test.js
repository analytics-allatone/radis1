import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import EvidencePanel, { highlight } from "./ApmEvidence";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn() } }));

const ok = (data) => Promise.resolve({ data: { status: "success", message: "ok", data } });

const WAF = {
  component: "waf", note: null, missing: [],
  reason: "ModSecurity rule 942100 (SQL Injection Attack Detected via libinjection) matched on ARGS:user → 403",
  waf: { rule_id: "942100", category: "sqli", event_id: 77 },
  lines: [
    { id: 1, ts: "2026-10-29T06:10:30Z", source: "/var/log/sentinel-waf/modsec_audit.json", rule_id: "942100", severity: "2",
      line: '{"message": "SQL Injection Attack Detected via libinjection", "details": {"ruleId": "942100"}}', extra: {} },
    { id: 2, ts: "2026-10-29T06:10:30Z", source: "/var/log/sentinel-waf/error.log", rule_id: null, severity: "error",
      line: '2026/10/29 06:10:30 [error] 7#7: *9 access forbidden by rule, client: 185.220.101.44', extra: {} },
  ],
};
const EMPTY_APP = {
  component: "app", reason: "app time 400 ms = upstream_response_time 2.90 s − DB time 2.50 s", lines: [], waf: null,
  note: "No log line was correlated with this request.",
  missing: [{ agent_name: "erp-web-01", path: "/opt/tomcat/logs/catalina.out", status: "unreadable",
    hint: "The agent cannot read /opt/tomcat/logs/catalina.out. Run the agent as root/SYSTEM or add its user to the group that owns the log." },
  { agent_name: "erp-web-01", path: "(none found) app", status: "not_found", hint: "No app log found.",
    looked_for: ["/opt/wildfly*/standalone/log/server.log", "/var/log/tomcat*/catalina.out"] }],
};

beforeEach(() => {
  jest.clearAllMocks();
  Object.assign(navigator, { clipboard: { writeText: jest.fn(() => Promise.resolve()) } });
});

test("highlight wraps every occurrence of the rule id", () => {
  const parts = highlight("rule 942100 matched; id 942100", "942100");
  expect(parts.filter((p) => typeof p !== "string")).toHaveLength(2);
  expect(highlight("no rule", null)).toEqual(["no rule"]);
});

test("denied at the WAF: reason, raw lines with the rule highlighted, copy, WAF links", async () => {
  api.get.mockReturnValue(ok({ request_id: "blk", components: { waf: WAF } }));
  const onCat = jest.fn();
  const onEvent = jest.fn();
  render(<EvidencePanel requestId="blk" component="waf" hopMs={6} denied onWafCategory={onCat} onWafEvent={onEvent} />);
  expect(screen.getByRole("heading", { name: /Why this component DENIED the request/ })).toBeInTheDocument();
  expect(await screen.findByTestId("apm-reason")).toHaveTextContent("matched on ARGS:user → 403");
  expect(api.get).toHaveBeenCalledWith("/apm/requests/blk/evidence", expect.objectContaining({ params: { component: "waf" } }));

  const items = screen.getAllByRole("listitem");
  expect(items).toHaveLength(2);
  expect(within(items[0]).getByText("modsec_audit.json")).toBeInTheDocument();
  expect(within(items[0]).getByText("942100", { selector: "mark" })).toBeInTheDocument();
  expect(within(items[1]).getByText(/access forbidden by rule/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Copy line 2" }));
  await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(WAF.lines[1].line));
  fireEvent.click(screen.getByRole("button", { name: /Copy all/ }));
  await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(2));

  fireEvent.click(screen.getByRole("button", { name: "all sqli events in the WAF" }));
  expect(onCat).toHaveBeenCalledWith("sqli");
  fireEvent.click(screen.getByRole("button", { name: "WAF event #77" }));
  expect(onEvent).toHaveBeenCalled();
});

test("no evidence: says which log could not be read and where it looked", async () => {
  api.get.mockReturnValue(ok({ request_id: "r1", components: { app: EMPTY_APP } }));
  render(<EvidencePanel requestId="r1" component="app" hopMs={400} />);
  expect(screen.getByRole("heading", { name: /Why this component took 400 ms/ })).toBeInTheDocument();
  expect(await screen.findByText("No log line was correlated with this request.")).toBeInTheDocument();
  expect(screen.getByText(/Cannot read \/opt\/tomcat\/logs\/catalina\.out on erp-web-01/)).toBeInTheDocument();
  expect(screen.getByText(/add its user to the group that owns the log/)).toBeInTheDocument();
  expect(screen.getByText(/\/opt\/wildfly\*\/standalone\/log\/server\.log/)).toBeInTheDocument();
  expect(screen.queryByRole("listitem")).not.toBeInTheDocument();
});

test("request without an id uses its key", async () => {
  api.get.mockReturnValue(ok({ components: { db: { component: "db", reason: null, lines: [], missing: [], note: "x" } } }));
  render(<EvidencePanel reqKey="live:9" component="db" hopMs={1500} />);
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/apm/requests/live%3A9/evidence", expect.anything()));
  expect(await screen.findByTestId("apm-reason")).toHaveTextContent("No reason can be derived");
});
