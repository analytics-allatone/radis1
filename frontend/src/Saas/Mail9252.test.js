import React from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import api from "../api/api";
import AccountsPage from "./AccountsPage";
import { TrialSignup } from "./TrialPages";
import { resetSaasInfo } from "./saasApi";

/* v9.25.2 - the operator sees which mail accounts send the verification links and can test each one; the customer can
   ask for the link again from the "check your email" screen. */
jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
  setCookie: jest.fn(), getCookie: jest.fn(() => ""), deleteCookie: jest.fn() }));
jest.mock("../Header/Header", () => () => null);

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
function wire(map) {
  api.get.mockImplementation((url) => (map[url] === undefined ? fail(404, "not found") : ok(typeof map[url] === "function" ? map[url]() : map[url])));
}
const LIST = { accounts: [], limits: { max_accounts: 20, used: 0 }, problems: [], public_base: "http://radis.test:8000", trial_days: 30, confirm_day: 21 };
const SETTINGS = { agreement_version: "v1", agreement_text: "Clause one.", price_inr: 25000, gst_percent: 18, signup_open: true };
const ENVG = { key: "env:gmail", origin: "env", kind: "gmail", label: "GMAIL_* in .env", sender: "old@gmail.com", server: "smtp.gmail.com:587" };
const CONS = { key: "console:4", origin: "console", kind: "gmail", label: "Alerts (console sender)", sender: "ops@gmail.com", server: "smtp.gmail.com:587" };
const INFO = { mode: "saas", operator: "Allatone Solutions Private Limited", trial_days: 30, signup_open: true, places_left: 5 };
beforeEach(() => { jest.clearAllMocks(); resetSaasInfo(); });
afterEach(() => { jest.useRealTimers(); });

test("the operator sees the mail accounts in order and each one's test result with its reason", async () => {
  wire({ "/saas/admin/accounts": LIST, "/saas/admin/settings": SETTINGS, "/saas/admin/mail": { accounts: [ENVG, CONS], notes: ["GMAIL_APP_PASSWORD is not 16 characters long: it must be a Google app password, not the normal Gmail password."], ready: true } });
  api.post.mockImplementation(() => ok({ accounts: [{ ...ENVG, ok: false, error: "The mail server refused the sign-in. [SMTPAuthenticationError: 535]" }, { ...CONS, ok: true, error: null }], notes: [] },
    "1 of 2 mail account(s) sent the test mail to me@allatone.test."));
  render(<AccountsPage />);
  const card = await screen.findByTestId("saas-mail");
  expect(within(card).getByText(/not 16 characters long/)).toBeInTheDocument();
  const rows = within(card).getAllByRole("row").slice(1);
  expect(rows[0]).toHaveTextContent("1GMAIL_* in .envold@gmail.comsmtp.gmail.com:587not tested yet");
  expect(rows[1]).toHaveTextContent("2Alerts (console sender)ops@gmail.comsmtp.gmail.com:587not tested yet");
  fireEvent.click(within(card).getByRole("button", { name: "Send test mail" }));
  expect(within(card).getByRole("alert")).toHaveTextContent("Enter the email address the test mail should go to.");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(card).getByLabelText("Send a test mail to"), { target: { value: " me@allatone.test " } });
  fireEvent.click(within(card).getByRole("button", { name: "Send test mail" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/admin/mail/test", { to: "me@allatone.test" }, expect.anything()));
  expect(await within(card).findByText(/1 of 2 mail account\(s\) sent the test mail to me@allatone.test\. Look in the inbox and in the spam folder\./)).toBeInTheDocument();
  const after = within(card).getAllByRole("row").slice(1);
  expect(after[0]).toHaveTextContent("not sentThe mail server refused the sign-in. [SMTPAuthenticationError: 535]");
  expect(after[1]).toHaveTextContent(/sent$/);
});

test("with no mail account the card says where to add one, and offers no test", async () => {
  wire({ "/saas/admin/accounts": LIST, "/saas/admin/settings": SETTINGS, "/saas/admin/mail": { accounts: [], notes: [], ready: false } });
  render(<AccountsPage />);
  const card = await screen.findByTestId("saas-mail");
  expect(card).toHaveTextContent("This server has no mail account, so no verification link or reset code can be sent. Add a Gmail or Outlook 365 sender under Alerts → Channels → Add Sender");
  expect(within(card).queryByRole("button", { name: "Send test mail" })).toBeNull();
});

test("an older server without the mail endpoint shows no mail card", async () => {
  wire({ "/saas/admin/accounts": LIST, "/saas/admin/settings": SETTINGS });
  render(<AccountsPage />);
  await screen.findByTestId("saas-settings");
  expect(screen.queryByTestId("saas-mail")).toBeNull();
});

test("the customer can send the link again after 30 seconds, and is told when it still fails", async () => {
  jest.useFakeTimers();
  wire({ "/saas/info": INFO });
  const answers = [ok({ sent: true, mail_error: null }), ok({ sent: true, mail_error: null }), ok({ sent: false, mail_error: "x" })];
  api.post.mockImplementation(() => answers.shift());
  render(<MemoryRouter initialEntries={["/app/trial"]}><Routes><Route path="/app/trial" element={<TrialSignup />} /></Routes></MemoryRouter>);
  await screen.findByRole("heading", { name: "Start your 30-day RADIS trial" });
  const fill = { "First name": "Asha", "Last name": "Verma", "Contact number": "+91 98765 43210", "Work email": "Asha@Example.test", "Designation": "IT Manager", "Company name": "Example Traders" };
  Object.entries(fill).forEach(([l, v]) => fireEvent.change(screen.getByLabelText(l), { target: { value: v } }));
  fireEvent.click(screen.getByRole("button", { name: "Create my trial account" }));
  expect(await screen.findByRole("heading", { name: "Check your email" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Send the link again in 30 s" })).toBeDisabled();
  for (let i = 0; i < 30; i += 1) act(() => { jest.advanceTimersByTime(1000); });
  const again = screen.getByRole("button", { name: "Send the link again" });
  expect(again).toBeEnabled();
  fireEvent.click(again);
  expect(await screen.findByText("A new link was sent to asha@example.test.")).toBeInTheDocument();
  expect(api.post).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("button", { name: "Send the link again in 30 s" })).toBeDisabled();
  for (let i = 0; i < 30; i += 1) act(() => { jest.advanceTimersByTime(1000); });
  fireEvent.click(screen.getByRole("button", { name: "Send the link again" }));
  expect(await screen.findByRole("heading", { name: "Your account is waiting for verification" })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("The verification email could still not be sent from this server.");
});
