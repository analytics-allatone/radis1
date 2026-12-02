/**
 * v9.6.3 — the CAPTCHA on the console login page. GET /login-captcha decides what is asked:
 * nothing, the RADIS picture, or a provider's widget. The answer travels with the password;
 * after a failed attempt a new challenge is fetched (a picture works once, and failed attempts
 * can switch the CAPTCHA on).
 */
import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";

import api from "../api/api";
import Login from "./Login";
import { TwoFactorProvider } from "../TwoFactor/TwoFactorContext";

jest.mock("../api/api", () => ({
  __esModule: true,
  default: { post: jest.fn(), get: jest.fn() },
  getCookie: jest.fn(), setCookie: jest.fn(), logout: jest.fn(),
}));

const SIGNED_IN = { data: { status: "success", data: { access_token: "t", refresh_token: "r", two_fa_enabled: false, challenge_token: null } } };
const PICTURE = (n) => ({ data: { data: { required: true, provider: "builtin", picture: `data:image/svg+xml;base64,PIC${n}`, token: `tok-${n}`, length: 5 } } });
const NONE = { data: { data: { required: false } } };

const renderLogin = () => render(
  <MemoryRouter initialEntries={["/app/login"]}>
    <TwoFactorProvider>
      <Routes>
        <Route path="/app/login" element={<Login />} />
        <Route path="/app/dashboard" element={<div>Dashboard page</div>} />
      </Routes>
    </TwoFactorProvider>
  </MemoryRouter>
);
const fill = () => {
  fireEvent.change(screen.getByLabelText(/^email$/i), { target: { value: "ops@example.in" } });
  fireEvent.change(screen.getByLabelText(/^password$/i), { target: { value: "sentinel123" } });
};
const submit = () => fireEvent.click(screen.getByRole("button", { name: /sign in/i }));

beforeEach(() => { jest.clearAllMocks(); localStorage.clear(); api.post.mockResolvedValue(SIGNED_IN); });

test("no CAPTCHA asked: nothing is shown and nothing extra is sent", async () => {
  api.get.mockResolvedValue(NONE);
  renderLogin();
  await waitFor(() => expect(api.get).toHaveBeenCalledWith("/login-captcha", expect.anything()));
  expect(screen.queryByLabelText(/characters in the picture/)).not.toBeInTheDocument();
  fill(); submit();
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/login", { email: "ops@example.in", password: "sentinel123" }, expect.anything()));
});

test("the picture is shown, must be answered, and its token goes with the password", async () => {
  api.get.mockResolvedValue(PICTURE(1));
  renderLogin();
  const box = await screen.findByLabelText("Type the 5 characters in the picture");
  expect(screen.getByRole("img", { name: "CAPTCHA: 5 characters to type" })).toHaveAttribute("src", "data:image/svg+xml;base64,PIC1");

  fill(); submit();
  expect(await screen.findByText("Complete the CAPTCHA to sign in.")).toBeInTheDocument();
  expect(api.post).not.toHaveBeenCalled();

  fireEvent.change(box, { target: { value: " akm47 " } });
  submit();
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/login",
    { email: "ops@example.in", password: "sentinel123", captcha_token: "tok-1", captcha_answer: "akm47" }, expect.anything()));
  expect(await screen.findByText("Dashboard page")).toBeInTheDocument();
});

test("a wrong answer shows the server's message and a new picture", async () => {
  api.get.mockResolvedValueOnce(PICTURE(1)).mockResolvedValue(PICTURE(2));
  api.post.mockRejectedValue({ response: { status: 428, data: { detail: "Those were not the characters in the picture. Try the new one." } } });
  renderLogin();
  fireEvent.change(await screen.findByLabelText(/characters in the picture/), { target: { value: "WRONG" } });
  fill(); submit();
  expect(await screen.findByText("Those were not the characters in the picture. Try the new one.")).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("img", { name: /^CAPTCHA:/ })).toHaveAttribute("src", "data:image/svg+xml;base64,PIC2"));
  expect(screen.getByLabelText(/characters in the picture/)).toHaveValue("");
});

test("\"Show another picture\" fetches a new one", async () => {
  api.get.mockResolvedValueOnce(PICTURE(1)).mockResolvedValue(PICTURE(2));
  renderLogin();
  await screen.findByRole("img", { name: /^CAPTCHA:/ });
  fireEvent.click(screen.getByRole("button", { name: "Show another picture" }));
  await waitFor(() => expect(screen.getByRole("img", { name: /^CAPTCHA:/ })).toHaveAttribute("src", "data:image/svg+xml;base64,PIC2"));
});

test("the CAPTCHA appears after failed sign-ins switch it on", async () => {
  api.get.mockResolvedValueOnce(NONE).mockResolvedValue(PICTURE(3));
  api.post.mockRejectedValue({ response: { status: 401, data: { detail: "Invalid email or password" } } });
  renderLogin();
  await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));
  fill(); submit();
  expect(await screen.findByText("Invalid email or password")).toBeInTheDocument();
  expect(await screen.findByLabelText(/characters in the picture/)).toBeInTheDocument();
});

test("a provider widget is rendered with the site key and its response is sent", async () => {
  api.get.mockResolvedValue({ data: { data: { required: true, provider: "turnstile", site_key: "0x4AAA-site",
    script: "https://challenges.cloudflare.com/turnstile/v0/api.js", widget_class: "cf-turnstile", field: "cf-turnstile-response" } } });
  renderLogin();
  await screen.findByText("Confirm you are not a robot");
  // eslint-disable-next-line testing-library/no-node-access
  const widget = document.querySelector(".cf-turnstile");
  expect(widget).toHaveAttribute("data-sitekey", "0x4AAA-site");
  // eslint-disable-next-line testing-library/no-node-access
  expect(document.querySelector('script[src="https://challenges.cloudflare.com/turnstile/v0/api.js"]')).not.toBeNull();
  // the provider's script fills a hidden field when the visitor passes
  const hidden = document.createElement("input");
  hidden.type = "hidden"; hidden.name = "cf-turnstile-response"; hidden.value = "provider-response-1";
  widget.appendChild(hidden);
  fill();
  await waitFor(() => { submit(); expect(api.post).toHaveBeenCalledWith("/login",
    { email: "ops@example.in", password: "sentinel123", captcha_response: "provider-response-1" }, expect.anything()); }, { timeout: 3000 });
});
