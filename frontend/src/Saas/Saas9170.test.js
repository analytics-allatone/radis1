import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import api from "../api/api";
import { resetMe, setMe } from "../hooks/useMe";
import { NAV_ITEMS, NAV_SECTIONS } from "../Sidebar/navConfig";
import AccountsPage from "./AccountsPage";
import TrialBanner from "./TrialBanner";
import { TrialSetup, TrialSignup, TrialVerify } from "./TrialPages";
import { getOnboardingToken, resetSaasInfo, setOnboardingToken } from "./saasApi";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() },
  setCookie: jest.fn(), getCookie: jest.fn(), deleteCookie: jest.fn(), clearAuthCookies: jest.fn() }));
jest.mock("../Header/Header", () => () => null);

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const fail = (status, detail, extra = {}) => Promise.reject({ response: { status, data: { detail, ...extra } } });
const INFO = { mode: "saas", signup_open: true, places_left: 3, trial_days: 30, confirm_day: 21, operator: "Allatone Solutions Private Limited", payments: "not_connected" };
const ACCT = { status: "onboarding", company: "Example Traders", email: "asha@example.test", first_name: "Asha", designation: "IT Manager",
  steps: { email_verified: true, password_set: true, payment: false, agreement: false }, upi_id: null, gstin: null, payment_state: "not_set" };
const ONB = (account = ACCT) => ({ account, agreement: { version: "v1", text: "Clause one.\nClause two.", operator: INFO.operator },
  price: { price_inr: 25000, gst_percent: 18, gst_inr: 4500, total_inr: 29500 }, payments: "not_connected", trial_days: 30, confirm_day: 21 });
let gets;
function wire(map) {
  gets = [];
  api.get.mockImplementation((url, cfg) => { gets.push([url, cfg]); const v = typeof map[url] === "function" ? map[url](cfg) : map[url]; return v === undefined ? fail(404, "not found") : (v && v.then ? v : ok(v)); });
}
const at = (path, el, state) => render(<MemoryRouter initialEntries={[{ pathname: path.split("?")[0], search: path.includes("?") ? `?${path.split("?")[1]}` : "", state }]}>
  <Routes><Route path="/app/trial" element={el} /><Route path="/app/trial/verify" element={el} /><Route path="/app/trial/setup" element={el} />
    <Route path="/app/login" element={<div>SIGN-IN PAGE</div>} /></Routes></MemoryRouter>);
beforeEach(() => { jest.clearAllMocks(); resetSaasInfo(); resetMe(); setOnboardingToken(""); });

test("sign-up asks for the six details, names what is missing, and says honestly when the mail was not sent", async () => {
  wire({ "/saas/info": INFO });
  api.post.mockImplementation(() => ok({ sent: false, mail_error: "This server has no mail account." }));
  at("/app/trial", <TrialSignup />);
  expect(await screen.findByRole("heading", { name: "Start your 30-day RADIS trial" })).toBeInTheDocument();
  for (const l of ["First name", "Last name", "Contact number", "Work email", "Designation", "Company name"]) expect(screen.getByLabelText(l)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("First name"), { target: { value: "Asha" } });
  fireEvent.click(screen.getByRole("button", { name: "Create my trial account" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Please fill in: last name, work email, contact number, company name, designation.");
  expect(api.post).not.toHaveBeenCalled();
  const fill = { "Last name": "Verma", "Contact number": "+91 98765 43210", "Work email": "Asha@Example.test", "Designation": "IT Manager", "Company name": "Example Traders" };
  Object.entries(fill).forEach(([l, v]) => fireEvent.change(screen.getByLabelText(l), { target: { value: v } }));
  fireEvent.click(screen.getByRole("button", { name: "Create my trial account" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/signup", { first_name: "Asha", last_name: "Verma", phone: "+91 98765 43210", email: "Asha@Example.test",
    designation: "IT Manager", company: "Example Traders" }, expect.objectContaining({ skipAuthToken: true })));
  expect(await screen.findByRole("heading", { name: "Your account is waiting for verification" })).toBeInTheDocument();
  expect(screen.getByText(/could not be sent from this server\. Your sign-up is saved/)).toBeInTheDocument();
  expect(screen.queryByText(/no mail account/)).toBeNull();          // v9.25.1: server settings are not shown to a visitor
  expect(screen.queryByText(/Check your email/)).toBeNull();
});

test("sign-up says so when it is closed or full - with no dead form - and an on-premises RADIS has no sign-up", async () => {
  wire({ "/saas/info": { ...INFO, places_left: 0 } });
  const { unmount } = at("/app/trial", <TrialSignup />);
  expect(await screen.findByRole("heading", { name: "All trial places are taken" })).toBeInTheDocument();
  expect(screen.getByText(/Please contact Allatone Solutions Private Limited/)).toBeInTheDocument();
  expect(screen.queryByRole("textbox")).toBeNull();                       // v9.25.1: never fields that cannot be typed in
  unmount(); resetSaasInfo();
  wire({ "/saas/info": { ...INFO, signup_open: false } });
  const second = at("/app/trial", <TrialSignup />);
  expect(await screen.findByRole("heading", { name: "Trial sign-up is closed" })).toBeInTheDocument();
  second.unmount(); resetSaasInfo();
  wire({ "/saas/info": { mode: "onprem" } });
  at("/app/trial", <TrialSignup />);
  expect(await screen.findByRole("heading", { name: "No trial sign-up here" })).toBeInTheDocument();
});

test("v9.25.1: every sign-up field can be typed in, a missing field is marked on the field, and a bad email is refused before sending", async () => {
  wire({ "/saas/info": INFO });
  at("/app/trial", <TrialSignup />);
  await screen.findByRole("heading", { name: "Start your 30-day RADIS trial" });
  const labels = ["First name", "Last name", "Contact number", "Work email", "Designation", "Company name"];
  labels.forEach((l) => { const el = screen.getByLabelText(l); expect(el).toBeEnabled(); expect(el).not.toHaveAttribute("readonly"); });
  fireEvent.click(screen.getByRole("button", { name: "Create my trial account" }));
  labels.forEach((l) => expect(screen.getByLabelText(l)).toHaveAttribute("aria-invalid", "true"));
  labels.forEach((l) => fireEvent.change(screen.getByLabelText(l), { target: { value: l === "Work email" ? "not-an-address" : "x" } }));
  expect(screen.getByLabelText("First name")).toHaveValue("x");
  expect(screen.getByLabelText("First name")).not.toHaveAttribute("aria-invalid");
  fireEvent.click(screen.getByRole("button", { name: "Create my trial account" }));
  expect(screen.getByRole("alert")).toHaveTextContent("The work email does not look like an email address.");
  expect(api.post).not.toHaveBeenCalled();
});

test("the verification link is used once; then the password is chosen and the set-up continues signed in", async () => {
  wire({ "/saas/info": INFO, "/saas/onboarding": ONB() });
  api.post.mockImplementation((url) => (url === "/saas/verify" ? ok({ company: "Example Traders", email: "asha@example.test", password_token: "PT" })
    : url === "/saas/password" ? ok({ email: "asha@example.test" }) : url === "/saas/login" ? ok({ onboarding_token: "ONB-TOKEN" }) : fail(404, "x")));
  at("/app/trial/verify?token=RAW", <TrialVerify />);
  expect(await screen.findByRole("heading", { name: "Email verified" })).toBeInTheDocument();
  expect(api.post.mock.calls.filter(([u]) => u === "/saas/verify")).toEqual([["/saas/verify", { token: "RAW" }, expect.anything()]]);
  fireEvent.change(screen.getByLabelText("Password (12 characters or more)"), { target: { value: "short" } });
  fireEvent.click(screen.getByRole("button", { name: "Save password and continue" }));
  expect(screen.getByRole("alert")).toHaveTextContent("The password needs 12 characters or more.");
  fireEvent.change(screen.getByLabelText("Password (12 characters or more)"), { target: { value: "Customer-pass-2026!" } });
  fireEvent.change(screen.getByLabelText("Password again"), { target: { value: "Customer-pass-2026?" } });
  fireEvent.click(screen.getByRole("button", { name: "Save password and continue" }));
  expect(screen.getByRole("alert")).toHaveTextContent("The two passwords are not the same.");
  fireEvent.change(screen.getByLabelText("Password again"), { target: { value: "Customer-pass-2026!" } });
  fireEvent.click(screen.getByRole("button", { name: "Save password and continue" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/password", { token: "PT", password: "Customer-pass-2026!" }, expect.anything()));
  await waitFor(() => expect(getOnboardingToken()).toBe("ONB-TOKEN"));
});

test("a link that does not work says why", async () => {
  wire({ "/saas/info": INFO });
  api.post.mockImplementation(() => fail(400, "This link is not valid any more."));
  at("/app/trial/verify?token=OLD", <TrialVerify />);
  expect(await screen.findByRole("heading", { name: "This link does not work" })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("This link is not valid any more.");
});

test("set-up: sign in, payment details (nothing is charged), agreement with tick and name, creation, ready", async () => {
  let account = ACCT;
  wire({ "/saas/info": INFO, "/saas/onboarding": () => ok(ONB(account)) });
  api.post.mockImplementation((url, body) => {
    if (url === "/saas/login") return body.password === "right-password-12" ? ok({ onboarding_token: "T1" }) : fail(401, "Email or password is not right.");
    if (url === "/saas/onboarding/payment") { account = { ...account, steps: { ...account.steps, payment: true }, upi_id: body.upi_id, payment_state: "recorded" }; return ok({}); }
    if (url === "/saas/onboarding/agreement") { account = { ...account, status: "provisioning", provision_step: "tables" }; return ok({}); }
    return fail(404, "x");
  });
  at("/app/trial/setup", <TrialSetup />, { email: "asha@example.test" });
  expect(await screen.findByRole("heading", { name: "Continue setting up your trial" })).toBeInTheDocument();
  expect(screen.getByLabelText("Email")).toHaveValue("asha@example.test");          // carried over from the sign-in page
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is not right.");
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "right-password-12" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  // payment
  expect(await screen.findByRole("heading", { name: "Payment details" })).toBeInTheDocument();
  expect(gets.find(([u]) => u === "/saas/onboarding")[1].headers.Authorization).toBe("Bearer T1");
  expect(screen.getByText(/No payment is taken on this page\./)).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /Monthly amount after the trial/ })).toHaveTextContent("₹29,500");
  fireEvent.change(screen.getByLabelText("UPI ID"), { target: { value: " asha@okbank " } });
  fireEvent.click(screen.getByRole("button", { name: "Save and continue to the agreement" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/onboarding/payment", { upi_id: "asha@okbank", gstin: null }, expect.anything()));
  // agreement
  expect(await screen.findByRole("heading", { name: "Agreement" })).toBeInTheDocument();
  expect(screen.getByLabelText("Agreement text")).toHaveTextContent("Clause one. Clause two.");
  expect(screen.getByText(/Between/)).toHaveTextContent("Between Example Traders and Allatone Solutions Private Limited · version v1");
  fireEvent.click(screen.getByRole("button", { name: "Accept and create my RADIS" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Tick the box to accept the agreement.");
  fireEvent.click(screen.getByRole("checkbox"));
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Accept and create my RADIS" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Type your full name as your signature.");
  expect(api.post.mock.calls.some(([u]) => u === "/saas/onboarding/agreement")).toBe(false);
  fireEvent.change(screen.getByLabelText("Type your full name as your signature"), { target: { value: "Asha Verma" } });
  fireEvent.click(screen.getByRole("button", { name: "Accept and create my RADIS" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/onboarding/agreement", { accepted: true, full_name: "Asha Verma", version: "v1" }, expect.anything()));
  expect(await screen.findByRole("heading", { name: "Your RADIS is being created" })).toBeInTheDocument();
  expect(screen.getByText(/Installing RADIS in it/).closest("li")).toHaveClass("now");
});

test("ready: the customer's own database, role, agent port and trial end; a failed creation offers to try again", async () => {
  setOnboardingToken("T1");
  const ready = { ...ACCT, status: "trial", steps: { email_verified: true, password_set: true, payment: true, agreement: true }, database: "radis_example_traders", agent_port: 21001,
    trial: { days_total: 30, trial_end: "2026-12-24T10:00:00+00:00", confirm_day: 21 } };
  wire({ "/saas/info": INFO, "/saas/onboarding": ONB(ready) });
  const { unmount } = at("/app/trial/setup", <TrialSetup />);
  expect(await screen.findByRole("heading", { name: "Your RADIS is ready" })).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /Database/ })).toHaveTextContent("radis_example_traders, used by this account only");
  expect(screen.getByRole("row", { name: /Agents connect on/ })).toHaveTextContent("port 21001");
  expect(screen.getByRole("row", { name: /^Trial/ })).toHaveTextContent("30 days, until 24 December 2026");
  expect(screen.getByRole("link", { name: "Sign in to my RADIS" })).toHaveAttribute("href", "/app/login");
  unmount(); resetSaasInfo();
  wire({ "/saas/info": INFO, "/saas/onboarding": ONB({ ...ACCT, status: "failed", steps: { ...ACCT.steps, payment: true }, provision_error: "the new RADIS did not start" }) });
  at("/app/trial/setup", <TrialSetup />);
  expect(await screen.findByText(/Creating your RADIS did not work last time: the new RADIS did not start\. Accept again to try once more\./)).toBeInTheDocument();
});

// ── inside a customer's console ──────────────────────────────────────────────
const TRIAL = { status: "trial", company: "Example Traders", day: 21, days_total: 30, days_left: 10, trial_end: "2026-12-24T10:00:00+00:00", confirm_due: true, confirm_day: 21,
  confirm_choice: null, can_confirm: true, operator: INFO.operator, price: { price_inr: 25000, gst_percent: 18, total_inr: 29500 } };

test("the trial banner shows only in a customer's RADIS, and from day 21 asks the super admin how to continue", async () => {
  wire({ "/saas/trial": TRIAL });
  setMe({ email: "ops@allatone.test", deployment: { mode: "saas" } });
  const { unmount } = render(<TrialBanner />);
  await Promise.resolve();
  expect(screen.queryByTestId("trial-banner")).toBeNull();                 // the operator's own staff: nothing, and nothing asked
  expect(api.get.mock.calls.some(([u]) => u === "/saas/trial")).toBe(false);
  unmount();
  setMe({ email: "asha@example.test", deployment: { mode: "tenant" } });
  api.post.mockImplementation(() => ok({ ...TRIAL, status: "confirmed", confirm_choice: "po", confirm_due: false }, "Recorded. Your RADIS keeps running while the purchase order is processed."));
  render(<TrialBanner />);
  const banner = await screen.findByTestId("trial-banner");
  expect(banner).toHaveTextContent("Trial: day 21 of 30. 10 days left, until 24 December 2026. Please tell us how you want to continue.");
  fireEvent.click(within(banner).getByRole("button", { name: "Choose now" }));
  const box = screen.getByRole("dialog", { name: "How do you want to continue?" });
  expect(within(box).getByRole("radio", { name: /Continue with monthly billing by UPI/ }).closest("label")).toHaveTextContent("₹29,500 a month including GST");
  expect(within(box).getByText(/nothing is debited from this page/)).toBeInTheDocument();
  fireEvent.click(within(box).getByRole("button", { name: "Save my answer" }));
  expect(within(box).getByRole("alert")).toHaveTextContent("Choose one of the three.");
  fireEvent.click(within(box).getByRole("radio", { name: /We will send a purchase order/ }));
  fireEvent.click(within(box).getByRole("button", { name: "Save my answer" }));
  expect(within(box).getByRole("alert")).toHaveTextContent("Enter the purchase order number and the email of your accounts department.");
  expect(api.post).not.toHaveBeenCalled();
  fireEvent.change(within(box).getByLabelText("Purchase order number"), { target: { value: "PO-77" } });
  fireEvent.change(within(box).getByLabelText("Email of your accounts department"), { target: { value: "accounts@example.test" } });
  fireEvent.click(within(box).getByRole("button", { name: "Save my answer" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/trial/confirm", { choice: "po", po_number: "PO-77", po_email: "accounts@example.test" }, expect.anything()));
  expect(await within(box).findByRole("status")).toHaveTextContent("Your RADIS keeps running while the purchase order is processed.");
  fireEvent.click(within(box).getByRole("button", { name: "Close" }));
  expect(screen.getByTestId("trial-banner")).toHaveTextContent("Your answer: a purchase order.");
  expect(within(screen.getByTestId("trial-banner")).getByRole("button", { name: "Change my answer" })).toBeInTheDocument();
});

test("a user who is not a super admin sees the banner without the button; an on-premises RADIS shows nothing", async () => {
  wire({ "/saas/trial": { ...TRIAL, can_confirm: false } });
  setMe({ email: "analyst@example.test", deployment: { mode: "tenant" } });
  const { unmount } = render(<TrialBanner />);
  expect(await screen.findByTestId("trial-banner")).toBeInTheDocument();
  expect(screen.queryByRole("button")).toBeNull();
  unmount();
  setMe({ email: "a@b.test", deployment: { mode: "onprem" } });
  render(<TrialBanner />);
  await Promise.resolve();
  expect(screen.queryByTestId("trial-banner")).toBeNull();
});

test("the menu entry Customer accounts is marked for the operator's RADIS only", () => {
  expect(NAV_ITEMS["customer-accounts"]).toMatchObject({ label: "Customer accounts", path: "/app/accounts", saasOnly: true });
  expect(NAV_SECTIONS.find((s) => s.title === "Administration").items).toContain("customer-accounts");
});

// ── the operator's page ──────────────────────────────────────────────────────
const ROW = { id: 7, slug: "example-traders", company: "Example Traders", contact: "Asha Verma", email: "asha@example.test", phone: "+91 98765 43210", designation: "IT Manager",
  status: "trial", created_at: "2026-11-24T10:00:00+00:00", payment_state: "recorded", upi_id: "asha@okbank", gstin: null, slot: 1, database: "radis_example_traders",
  agent_port: 21001, address: "http://radis.test:8000/t/example-traders", extended_days: 0, process: { running: true, memory_mb: 246, restarts: 0 },
  agreement: { version: "v1", name: "Asha Verma", ip: "203.0.113.9", at: "2026-11-24T10:05:00+00:00", text_sha256: "abc" },
  trial: { day: 3, days_total: 30, days_left: 28, trial_end: "2026-12-24T10:00:00+00:00", confirm_choice: null, confirm_due: false } };
const LIST = (rows = [ROW]) => ({ accounts: rows, limits: { max_accounts: 20, used: 1 }, problems: ["This server has no mail account: verification links are not sent."],
  public_base: "http://radis.test:8000", trial_days: 30, confirm_day: 21 });
const SETTINGS = { agreement_version: "v1", agreement_text: "Clause one.", price_inr: 25000, gst_percent: 18, signup_open: true, agreement_is_placeholder: false };

test("accounts page: the list with state, trial and memory; problems in words; extend needs days and a reason", async () => {
  wire({ "/saas/admin/accounts": LIST(), "/saas/admin/accounts/7": { account: ROW, events: [{ at: "2026-11-24T10:06:00+00:00", actor: "system", action: "radis.created", detail: { slot: 1 } }], log_tail: "a | b" },
    "/saas/admin/settings": SETTINGS });
  api.post.mockImplementation(() => ok(ROW, "Trial of Example Traders extended by 7 day(s)."));
  render(<AccountsPage />);
  const row = (await screen.findByRole("button", { name: "Open Example Traders" })).closest("tr");
  expect(row).toHaveTextContent("trial");
  expect(row).toHaveTextContent("day 3 of 30 · until 24 December 2026");
  expect(row).toHaveTextContent("running · 246 MB");
  expect(screen.getByText(/1 of 20 places in use/)).toBeInTheDocument();
  expect(screen.getByText("This server has no mail account: verification links are not sent.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Open Example Traders" }));
  const det = await screen.findByTestId("account-detail");
  expect(within(det).getByRole("row", { name: /^Agreement/ })).toHaveTextContent("version v1, accepted by Asha Verma");
  expect(within(det).getByRole("row", { name: /^Payment details/ })).toHaveTextContent("recorded only - no gateway connected");
  expect(within(det).getByRole("row", { name: /^RADIS/ })).toHaveTextContent("database radis_example_traders · address http://radis.test:8000/t/example-traders · agent port 21001 · running, 246 MB");
  expect(within(det).queryByRole("button", { name: "End and delete" })).toBeNull();        // a running RADIS cannot be deleted from here
  expect(within(det).getByText("RADIS created")).toBeInTheDocument();
  fireEvent.click(within(det).getByRole("button", { name: "Extend trial" }));
  const box = screen.getByRole("dialog", { name: "Extend the trial" });
  const go = within(box).getByRole("button", { name: "Extend the trial" });
  expect(go).toBeDisabled();                                                              // no reason yet
  fireEvent.change(within(box).getByLabelText("Reason (kept in the history)"), { target: { value: "one more week" } });
  expect(go).toBeEnabled();
  fireEvent.click(go);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/admin/accounts/7/extend", { days: 7, reason: "one more week" }, expect.anything()));
  expect(await within(box).findByRole("status")).toHaveTextContent("extended by 7 day(s)");
});

test("accounts page: deleting needs the company name typed; a new verification link is shown once with whether it was mailed", async () => {
  const stopped = { ...ROW, status: "suspended", process: { running: false } };
  const waiting = { ...ROW, id: 8, company: "Beta Steel", email: "b@beta.test", status: "pending_verify", slot: null, trial: null, agreement: null, database: null, process: { running: false } };
  wire({ "/saas/admin/accounts": LIST([stopped, waiting]), "/saas/admin/accounts/7": { account: stopped, events: [], log_tail: null },
    "/saas/admin/accounts/8": { account: waiting, events: [], log_tail: null }, "/saas/admin/settings": SETTINGS });
  api.post.mockImplementation((url) => (url.endsWith("/verify-link") ? ok({ link: "http://radis.test:8000/app/trial/verify?token=NEW", sent: false, mail_error: "no mail account" }, "New link made")
    : ok(stopped, "Example Traders ended; database radis_example_traders deleted.")));
  render(<AccountsPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Open Example Traders" }));
  fireEvent.click(within(await screen.findByTestId("account-detail")).getByRole("button", { name: "End and delete" }));
  let box = screen.getByRole("dialog", { name: "End the account and delete its database" });
  expect(within(box).getByRole("alert")).toHaveTextContent("This deletes the database radis_example_traders with everything Example Traders collected. It cannot be undone.");
  const del = within(box).getByRole("button", { name: "End the account and delete its database" });
  fireEvent.change(within(box).getByLabelText("Reason (kept in the history)"), { target: { value: "customer left" } });
  fireEvent.change(within(box).getByLabelText(/Type the company name to confirm/), { target: { value: "example traders" } });
  expect(del).toBeDisabled();                                                             // not exactly the name
  fireEvent.change(within(box).getByLabelText(/Type the company name to confirm/), { target: { value: "Example Traders" } });
  fireEvent.click(del);
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/saas/admin/accounts/7/delete", { company: "Example Traders", reason: "customer left" }, expect.anything()));
  fireEvent.click(await within(box).findByRole("button", { name: "Close" }));
  fireEvent.click(screen.getByRole("button", { name: "Open Beta Steel" }));
  await waitFor(() => expect(screen.getByTestId("account-detail")).toHaveTextContent("Beta Steel"));
  fireEvent.click(within(screen.getByTestId("account-detail")).getByRole("button", { name: "New verification link" }));
  box = screen.getByRole("dialog", { name: "New verification link" });
  fireEvent.click(within(box).getByRole("button", { name: "New verification link" }));
  expect(await within(box).findByText("http://radis.test:8000/app/trial/verify?token=NEW")).toBeInTheDocument();
  expect(within(box).getByText(/The mail was NOT sent: no mail account\. Pass the link on yourself\./)).toBeInTheDocument();
});

test("sign-up settings: Save and Cancel; a changed agreement text is sent with its version; the standard terms are called out", async () => {
  wire({ "/saas/admin/accounts": LIST([]), "/saas/admin/settings": { ...SETTINGS, agreement_is_standard: true, price_inr: null } });
  api.put.mockImplementation(() => ok({}, "Saved"));
  render(<AccountsPage />);
  const card = await screen.findByTestId("saas-settings");
  expect(await within(card).findByText(/new customers accept the/)).toBeInTheDocument();
  const save = within(card).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  fireEvent.change(within(card).getByLabelText(/Price per month before GST/), { target: { value: "25000" } });
  expect(within(card).getByText("Customers see ₹25,000 + ₹4,500 GST = ₹29,500 a month.")).toBeInTheDocument();
  fireEvent.click(within(card).getByRole("button", { name: "Cancel" }));
  expect(within(card).getByLabelText(/Price per month before GST/)).toHaveValue(null);
  expect(save).toBeDisabled();
  fireEvent.change(within(card).getByLabelText(/Agreement text/), { target: { value: "The real agreement." } });
  fireEvent.change(within(card).getByLabelText(/Agreement version/), { target: { value: "v2" } });
  fireEvent.click(save);
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/saas/admin/settings", { agreement_text: "The real agreement.", agreement_version: "v2", clear_price: true, gst_percent: 18, signup_open: true },
    expect.anything()));
  expect(screen.getByText(/No sign-ups yet\. The sign-up page is http:\/\/radis\.test:8000\/app\/trial/)).toBeInTheDocument();
});
