/**
 * v9.5.4 Linode token scopes: after Test, the account card names the scopes the token lacks (those parts are
 * skipped) and says how to create a token with them; the Test message carries the same detail.
 *
 *   CI=true npm test -- --watchAll=false src/CloudMon/LinodeScopes954
 */
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import api from "../api/api";
import AccountsTab from "./AccountsTab";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), patch: jest.fn(), put: jest.fn(), delete: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { status: "success", message, data } });
const HELP = "Cloud Manager -> your profile (top right) -> API Tokens -> Create a Personal Access Token, set these to Read Only (or Select All -> Read Only), then paste the new token with Edit on this account";
const DETAIL = { identity: "guardlynx-ro", account: null, scopes: { Linodes: "missing", Volumes: "ok", Events: "missing" }, missing: ["Linodes", "Events"],
  detail: "can read Volumes; missing Linodes: Read Only, Events: Read Only - those parts are skipped", help: HELP };
const ACC = { id: 7, provider: "linode", provider_label: "Linode (Akamai)", name: "linode-prod", credential_hint: "token …9f2a", config: {}, regions: [],
  status: "ok", counts: { volume: 2 }, schedules: { inventory_min: 15, metrics_min: 5, events_min: 5, cost_hours: 24 }, budget_per_min: 60,
  last_sync: new Date().toISOString(), last_summary: { notes: ["token lacks Linodes: Read Only, Events: Read Only - skipped Linodes, account events. " + HELP] },
  last_test_at: new Date().toISOString(), last_test_ok: true, last_test_detail: DETAIL };

beforeEach(() => {
  jest.resetAllMocks();
  api.get.mockImplementation(() => ok({}));
});

test("the card names the missing scopes and how to fix the token; Test says the same", async () => {
  api.post.mockImplementation(() => ok({ ...ACC, ok: true }, "connection works"));
  const reload = jest.fn();
  render(<MemoryRouter><AccountsTab accounts={[ACC]} reload={reload} canManage addOpen={false} setAddOpen={() => {}} /></MemoryRouter>);
  const note = screen.getByRole("note");
  expect(note).toHaveTextContent("Token lacks Linodes: Read Only, Events: Read Only - those parts are skipped.");
  expect(note).toHaveTextContent("API Tokens -> Create a Personal Access Token");
  expect(screen.getByText(/token lacks Linodes: Read Only, Events: Read Only - skipped Linodes, account events/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Test/ }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloudmon/accounts/7/test", undefined, expect.anything()));
  expect(await screen.findByText(/linode-prod: connection works — can read Volumes; missing Linodes: Read Only, Events: Read Only/)).toBeInTheDocument();
  expect(reload).toHaveBeenCalled();
});

test("no note when the token has every scope", () => {
  render(<MemoryRouter><AccountsTab accounts={[{ ...ACC, last_summary: { notes: [] }, last_test_detail: { ...DETAIL, missing: [], help: null } }]} reload={() => {}} canManage addOpen={false} setAddOpen={() => {}} /></MemoryRouter>);
  expect(screen.queryByRole("note")).not.toBeInTheDocument();
});
