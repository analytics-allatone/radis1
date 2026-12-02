/**
 * v9.6.7 — a stored sender account can be checked again: "Verified & Active" was only ever set when the
 * account was registered, so an Outlook 365 app that lost (or never had) the right to send still looked fine.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import ChannelsManager from "./ChannelsManager";
import api from "../api/api";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
  absoluteApiUrl: (p) => p,
  logout: jest.fn(),
}));

const ACCOUNT = { id: 7, label: "Infra mailbox", channel_type: "outlook365", identifier: "infra@bank.in", is_verified: true, is_active: true };

beforeEach(() => {
  jest.clearAllMocks();
  api.get.mockImplementation((path) => Promise.resolve({ data: String(path).includes("channel-accounts") ? { accounts: [ACCOUNT] } : { channels: [] } }));
});

async function openSenders() {
  render(<MemoryRouter><ChannelsManager /></MemoryRouter>);
  const check = () => screen.queryByRole("button", { name: "Check now" });
  if (!check()) {
    const opener = Array.from(document.querySelectorAll("button.ch-header-btn")).find((b) => b.textContent.trim() === "Senders");
    fireEvent.click(opener);
  }
  return screen.findByRole("button", { name: "Check now" });
}

test("a refused check shows the provider's reason and the account is no longer shown as verified", async () => {
  api.post.mockResolvedValue({ data: { id: 7, ok: false, identifier: "infra@bank.in",
    detail: "The app can sign in but has no permission to send mail. The app currently has: Directory.Read.All." } });
  fireEvent.click(await openSenders());
  const status = await screen.findByRole("status");
  expect(status).toHaveTextContent("Not usable: The app can sign in but has no permission to send mail.");
  expect(api.post).toHaveBeenCalledWith("/channel-accounts/7/verify");
  await waitFor(() => expect(screen.getByText("Inactive")).toBeInTheDocument());
});

test("a passed check says so; a check that cannot run is reported, not hidden", async () => {
  api.post.mockResolvedValueOnce({ data: { id: 7, ok: true, identifier: "infra@bank.in", detail: "The provider accepted the stored credentials." } });
  const btn = await openSenders();
  fireEvent.click(btn);
  expect(await screen.findByRole("status")).toHaveTextContent("Checked: The provider accepted the stored credentials.");
  expect(screen.getByText("Verified & Active")).toBeInTheDocument();
  api.post.mockRejectedValueOnce({ response: { status: 500, data: { detail: "server error" } } });
  fireEvent.click(screen.getByRole("button", { name: "Check now" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/^Not usable: /));
});
