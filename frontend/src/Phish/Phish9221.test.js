/* v9.22.1 - "not a single mail delivered": the console shows the mail provider's reason, offers Send again,
   and lets the operator send one test e-mail before a campaign. */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

import api from "../api/api";
import { Results, TestEmail } from "./Campaigns";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), patch: jest.fn(), delete: jest.fn() } }));
const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const refuse = (detail) => Promise.reject({ response: { status: 400, data: { detail } } });
const WHY = "Gmail refused the sign-in: the account needs an App Password";
const person = (email, over = {}) => ({ id: 1, email, name: "", department: "IT", status: "sent", opened: false, clicked: false, submitted: false, reported: false, outcome: "no_interaction", send_error: null, ...over });
const RES = (over = {}) => ({ campaign: { id: 5, name: "Q1", status: "running" },
  funnel: { sent: 0, opened: 0, clicked: 0, submitted: 0, reported: 0, open_rate: 0, click_rate: 0, submit_rate: 0, report_rate: 0, targets: 2, not_sent: 2, waiting: 0 },
  targets: [person("a@acme.test", { status: "failed", outcome: "not_sent", send_error: WHY }), person("b@acme.test", { id: 2, status: "failed", outcome: "not_sent", send_error: WHY })],
  send_errors: [{ reason: WHY, count: 2 }], ...over });
beforeEach(() => { jest.clearAllMocks(); });

test("results say how many e-mails were not sent and why, and Send again retries them", async () => {
  api.get.mockImplementation(() => ok(RES()));
  api.post.mockImplementation(() => ok({ sent: 2, failed: 0, remaining: 0 }, "2 e-mail(s) sent."));
  render(<Results id={5} canEdit onBack={() => {}} />);
  const box = await screen.findByTestId("phish-send-errors");
  expect(box).toHaveTextContent("2 of 2 e-mail(s) could not be sent");
  expect(box).toHaveTextContent("App Password");
  expect(box).toHaveTextContent("(2 recipients)");
  expect(screen.getAllByText("Not sent").length).toBe(2);
  expect(screen.queryByRole("button", { name: "Mark reported" })).not.toBeInTheDocument();   // nothing to report on an unsent mail
  fireEvent.click(screen.getByRole("button", { name: "Send again to 2 not sent" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/phish/campaigns/5/send", {}, expect.anything()));
  expect(await screen.findByText("2 e-mail(s) sent.")).toBeInTheDocument();
});

test("sent but unopened: the page explains junk / quarantine instead of leaving the user guessing", async () => {
  const f = { ...RES().funnel, sent: 2, not_sent: 0 };
  api.get.mockImplementation(() => ok(RES({ funnel: f, send_errors: [], targets: [person("a@acme.test"), person("b@acme.test", { id: 2 })] })));
  render(<Results id={5} canEdit onBack={() => {}} />);
  expect(await screen.findByTestId("phish-delivery-note")).toHaveTextContent(/Junk or quarantine/);
  expect(screen.queryByTestId("phish-send-errors")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Send again/ })).not.toBeInTheDocument();
});

test("a test e-mail shows the provider's refusal in the page, or that it was sent", async () => {
  api.post.mockImplementationOnce(() => refuse(WHY)).mockImplementationOnce(() => ok({ ok: true }, "Test e-mail sent to me@acme.test from sim@acme.test."));
  render(<TestEmail accountId={9} templateId={1} />);
  const btn = screen.getByRole("button", { name: "Send test" });
  expect(btn).toBeDisabled();                                                     // no address yet
  fireEvent.change(screen.getByLabelText("Send a test e-mail first"), { target: { value: " me@acme.test " } });
  fireEvent.click(btn);
  expect(await screen.findByText(new RegExp(WHY))).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledWith("/phish/test-email", { account_id: 9, template_id: 1, to: "me@acme.test" }, expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Send test" }));
  expect(await screen.findByText(/Test e-mail sent to me@acme.test/)).toBeInTheDocument();
});
