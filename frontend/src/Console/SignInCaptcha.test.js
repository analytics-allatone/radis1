/**
 * v9.6.3 — Settings → Sign-in CAPTCHA (admins). Explicit Save / Cancel; the provider's secret
 * key is never shown; an empty secret keeps the stored one; non-admins do not see the card.
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

import api from "../api/api";
import SignInCaptcha from "./SignInCaptcha";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), put: jest.fn() } }));

const BASE = { mode: "off", after: 3, provider: "builtin", site_key: "", has_secret: false, updated_by: null, updated_at: null, window_minutes: 15,
  modes: ["off", "always", "after_failures"],
  providers: [{ id: "builtin", name: "RADIS picture" }, { id: "turnstile", name: "Cloudflare Turnstile" }, { id: "hcaptcha", name: "hCaptcha" }, { id: "recaptcha", name: "Google reCAPTCHA v2" }] };
const reply = (d) => ({ data: { data: d } });

beforeEach(() => { jest.clearAllMocks(); });

test("a non-admin does not see the card", async () => {
  api.get.mockRejectedValue({ response: { status: 403 } });
  const { container } = render(<SignInCaptcha />);
  await waitFor(() => expect(api.get).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});

test("nothing is written until Save; Cancel puts the stored values back", async () => {
  api.get.mockResolvedValue(reply(BASE));
  render(<SignInCaptcha />);
  const save = await screen.findByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  expect(screen.getByRole("radio", { name: /^Off/ })).toBeChecked();

  fireEvent.click(screen.getByRole("radio", { name: /After failed sign-ins/ }));
  fireEvent.change(screen.getByLabelText(/Failed sign-ins before/), { target: { value: "5" } });
  expect(api.put).not.toHaveBeenCalled();
  expect(save).toBeEnabled();

  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("radio", { name: /^Off/ })).toBeChecked();
  expect(save).toBeDisabled();

  fireEvent.click(screen.getByRole("radio", { name: /After failed sign-ins/ }));
  fireEvent.change(screen.getByLabelText(/Failed sign-ins before/), { target: { value: "5" } });
  api.put.mockResolvedValue(reply({ ...BASE, mode: "after_failures", after: 5 }));
  fireEvent.click(save);
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/login-captcha/settings",
    { mode: "after_failures", after: 5, provider: "builtin", site_key: null, secret: null }, expect.anything()));
  expect(await screen.findByText(/Sign-in CAPTCHA saved/)).toBeInTheDocument();
  expect(save).toBeDisabled();
});

test("a threshold outside 1-20 cannot be saved", async () => {
  api.get.mockResolvedValue(reply({ ...BASE, mode: "after_failures" }));
  render(<SignInCaptcha />);
  fireEvent.change(await screen.findByLabelText(/Failed sign-ins before/), { target: { value: "40" } });
  expect(screen.getByRole("alert")).toHaveTextContent("between 1 and 20");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
});

test("a provider needs both keys; a stored secret is kept when the field stays empty", async () => {
  api.get.mockResolvedValue(reply({ ...BASE, mode: "always" }));
  render(<SignInCaptcha />);
  fireEvent.change(await screen.findByLabelText("CAPTCHA"), { target: { value: "hcaptcha" } });
  expect(screen.getByRole("alert")).toHaveTextContent("hCaptcha needs its site key.");
  fireEvent.change(screen.getByLabelText("Site key"), { target: { value: "site-123" } });
  expect(screen.getByRole("alert")).toHaveTextContent("hCaptcha needs its secret key.");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Secret key"), { target: { value: "sec-456" } });
  api.put.mockResolvedValue(reply({ ...BASE, mode: "always", provider: "hcaptcha", site_key: "site-123", has_secret: true }));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenCalledWith("/login-captcha/settings",
    { mode: "always", after: 3, provider: "hcaptcha", site_key: "site-123", secret: "sec-456" }, expect.anything()));

  // after saving: the secret is not shown; changing only the mode sends no secret
  await waitFor(() => expect(screen.getByLabelText("Secret key")).toHaveValue(""));
  expect(screen.getByLabelText("Secret key")).toHaveAttribute("placeholder", "Stored — leave empty to keep it");
  fireEvent.click(screen.getByRole("radio", { name: /After failed sign-ins/ }));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.put).toHaveBeenLastCalledWith("/login-captcha/settings",
    { mode: "after_failures", after: 3, provider: "hcaptcha", site_key: "site-123", secret: null }, expect.anything()));
});
