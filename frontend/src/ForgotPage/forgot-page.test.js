import React from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import api from "../api/api";
import ForgotPage from "./forgot-page";

/* v9.25.1 - forgot password: the address is checked first, the page says the server's own sentence, the code step
   has a timed "send a new code", and the password step ends on a clear "changed" screen. */

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("../theme/ThemeToggle", () => () => null);

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const fail = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const page = (state) => render(<MemoryRouter initialEntries={[{ pathname: "/app/forgot-password", state }]}><Routes>
  <Route path="/app/forgot-password" element={<ForgotPage />} /><Route path="/app/login" element={<div>SIGN-IN PAGE</div>} />
  <Route path="/app/trial/setup" element={<div>TRIAL SET-UP PAGE</div>} /></Routes></MemoryRouter>);
const type = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
beforeEach(() => { jest.clearAllMocks(); });
afterEach(() => { jest.useRealTimers(); });

test("an address without an account is refused with the server's sentence and the page stays on the email step", async () => {
  api.post.mockImplementation(() => fail(404, "No RADIS account uses this email address. Check the spelling, or ask your administrator for an account."));
  page();
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Enter your email address.");
  type("Email address", "nobody");
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  expect(screen.getByRole("alert")).toHaveTextContent("This does not look like an email address.");
  expect(api.post).not.toHaveBeenCalled();
  type("Email address", " Nobody@Example.test ");
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("No RADIS account uses this email address.");
  expect(api.post).toHaveBeenCalledWith("/forgot-password", { email: "nobody@example.test" }, expect.objectContaining({ skipAuthToken: true }));
  expect(screen.queryByLabelText("6-digit code")).toBeNull();
});

test("a mail that could not be sent is said so - the page does not move to the code step", async () => {
  api.post.mockImplementation(() => fail(503, "The verification code could not be sent: this RADIS has no mail account set up. Ask your administrator - the reason is in the audit log."));
  page({ email: "asha@example.test" });
  expect(screen.getByLabelText("Email address")).toHaveValue("asha@example.test");       // carried over from the sign-in page
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("could not be sent: this RADIS has no mail account set up");
  expect(screen.queryByLabelText("6-digit code")).toBeNull();
});

test("code, wrong code, a new code after the wait, then the new password and the sign-in page", async () => {
  jest.useFakeTimers();
  const calls = [];
  api.post.mockImplementation((url, body) => {
    calls.push([url, body]);
    if (url === "/forgot-password") return ok({ sent: true, expires_minutes: 15 }, "A 6-digit code is on its way to asha@example.test.");
    if (url === "/verify-code") return body.code === "123456" ? ok({ verified: true }) : fail(400, "That code is not right or has expired. Ask for a new one.");
    return body.newPassword === "short1" ? fail(422, "Password must have: at least 10 characters") : ok({ reset: true });
  });
  page();
  type("Email address", "asha@example.test");
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  expect(await screen.findByText("A 6-digit code is on its way to asha@example.test.")).toBeInTheDocument();
  const verify = screen.getByRole("button", { name: "Verify code" });
  expect(verify).toBeDisabled();
  type("6-digit code", "12a34-5");                                       // only digits are kept
  expect(screen.getByLabelText("6-digit code")).toHaveValue("12345");
  type("6-digit code", "999999");
  fireEvent.click(verify);
  expect(await screen.findByRole("alert")).toHaveTextContent("That code is not right or has expired.");
  expect(screen.getByRole("button", { name: /Send a new code in \d+ s/ })).toBeDisabled();
  for (let i = 0; i < 31; i += 1) act(() => { jest.advanceTimersByTime(1000); });
  fireEvent.click(screen.getByRole("button", { name: "Send a new code" }));
  await waitFor(() => expect(calls.filter(([u]) => u === "/forgot-password")).toHaveLength(2));
  type("6-digit code", "123456");
  fireEvent.click(screen.getByRole("button", { name: "Verify code" }));
  expect(await screen.findByLabelText("New password")).toBeInTheDocument();
  type("New password", "A-long-passw0rd"); type("New password again", "A-long-passw0rD");
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(screen.getByRole("alert")).toHaveTextContent("The two passwords are not the same.");
  type("New password again", "A-long-passw0rd");
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  expect(await screen.findByRole("heading", { name: "Your password is changed" })).toBeInTheDocument();
  expect(calls[calls.length - 1]).toEqual(["/reset-password", { email: "asha@example.test", code: "123456", newPassword: "A-long-passw0rd" }]);
  fireEvent.click(screen.getByRole("button", { name: "Go to sign in" }));
  expect(screen.getByText("SIGN-IN PAGE")).toBeInTheDocument();
});

test("a trial account that has no RADIS yet continues on the trial set-up page", async () => {
  api.post.mockImplementation((url) => (url === "/reset-password" ? ok({ reset: true, trial_setup: true }) : ok({ sent: true })));
  page();
  type("Email address", "owner@example.test");
  fireEvent.click(screen.getByRole("button", { name: "Send verification code" }));
  type(await screen.findByLabelText("6-digit code") && "6-digit code", "123456");
  fireEvent.click(screen.getByRole("button", { name: "Verify code" }));
  await screen.findByLabelText("New password");
  type("New password", "A-long-passw0rd"); type("New password again", "A-long-passw0rd");
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  fireEvent.click(await screen.findByRole("button", { name: "Continue setting up my trial" }));
  expect(screen.getByText("TRIAL SET-UP PAGE")).toBeInTheDocument();
});
