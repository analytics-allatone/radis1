/** v9.9.0 - Microsoft IIS: the setup window lists the sites, has no reload box and can add the request id. */
import React from "react";
import { render, screen, fireEvent, within, waitFor } from "@testing-library/react";

import { ConfigureNow } from "./ApmConfigure";
import api from "../api/api";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));
jest.mock("../components/Drawer/Drawer", () => ({ __esModule: true, default: ({ title, subtitle, children, footer }) => (
  <div role="dialog" aria-label={title}><p>{subtitle}</p>{children}<div data-testid="footer">{footer}</div></div>) }));

const C = { id: "web|WIN1|C:\\inetpub\\logs\\LogFiles\\W3SVC1", title: "Microsoft IIS · WIN1",
  configure: { supported: true, component: "iis", agent_name: "WIN1", what: "Microsoft IIS: every site's log in the W3C format with Time taken", needs_restart: false } };
const PREVIEW = {
  success: true, component: "iis", file: "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config", no_change: false,
  diff: "@@ [name='Shop'].logFile.logExtFileFlags  (sites: Shop)\n-logExtFileFlags=\"Date,Time\"\n+logExtFileFlags=\"Date,Time,TimeTaken\"\n",
  notes: ["2 IIS site(s)", "IIS applies logging changes at once: no iisreset and no site restart; requests in progress are not affected."],
  components: [
    { kind: "site", name: "Default Web Site", id: "1", ok: true, format: "W3C", enabled: true, fields: "Date, Time, TimeTaken", inherits: true,
      folder: "C:\\inetpub\\logs\\LogFiles\\W3SVC1", bindings: ["http *:80:"] },
    { kind: "site", name: "Shop", id: "2", ok: false, format: "W3C", enabled: true, fields: "Date, Time", inherits: false,
      folder: "C:\\inetpub\\logs\\LogFiles\\W3SVC2", bindings: ["http *:8080:shop.example.com"] }],
};

beforeEach(() => { jest.clearAllMocks(); });

test("the sites are listed, the request id is a choice, Apply sends it and nothing offers a reload", async () => {
  api.post.mockImplementation((url, body) => Promise.resolve({ data: { data: body.action === "preview" ? PREVIEW
    : { success: true, status: "applied", file: PREVIEW.file, backup_path: "C:\\sentinel-agent\\apm-state\\apm-iis-1.json", tested: { ok: true, output: "read back: every changed site now logs time-taken in the W3C format" } } } }));
  render(<ConfigureNow c={C} />);
  fireEvent.click(screen.getByRole("button", { name: /Configure now/ }));
  const dlg = await screen.findByRole("dialog", { name: "Configure Microsoft IIS · WIN1" });
  const table = await within(dlg).findByRole("table");
  expect(api.post.mock.calls[0][1]).toMatchObject({ component: "iis", action: "preview", request_id: false });
  expect(within(table).getByRole("rowheader", { name: /Default Web Site/ })).toBeInTheDocument();
  expect(within(table).getByText("request time logged")).toBeInTheDocument();
  expect(within(table).getByText("no request time")).toBeInTheDocument();
  expect(within(table).getByText(/W3SVC2/)).toBeInTheDocument();
  expect(within(dlg).queryByLabelText(/reload now/)).toBeNull();
  expect(within(dlg).getByText("IIS applies it at once - nothing is restarted")).toBeInTheDocument();
  expect(within(dlg).queryByLabelText(/Main configuration file/)).toBeNull();
  expect(within(dlg).getByText(/an IIS restore point/)).toBeInTheDocument();

  fireEvent.click(within(dlg).getByLabelText(/also log the X-Request-ID header/));
  await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2));
  expect(api.post.mock.calls[1][1]).toMatchObject({ action: "preview", request_id: true });
  await within(dlg).findByRole("table");
  fireEvent.click(within(dlg).getByRole("button", { name: "Apply" }));
  expect(await within(dlg).findByText(/Applied to/)).toBeInTheDocument();
  expect(api.post.mock.calls[2][1]).toMatchObject({ component: "iis", action: "apply", request_id: true });
  expect(within(dlg).getByText("Check")).toBeInTheDocument();
  expect(within(dlg).getByText(/read back: every changed site/)).toBeInTheDocument();
});

test("a machine without IIS says so and Apply stays off", async () => {
  api.post.mockResolvedValue({ data: { data: { success: false, component: "iis", file: "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
    error: "no IIS configuration on this machine", hint: "IIS does not seem to be installed here." } } });
  render(<ConfigureNow c={C} />);
  fireEvent.click(screen.getByRole("button", { name: /Configure now/ }));
  expect(await screen.findByText(/no IIS configuration on this machine/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled();
  expect(screen.queryByLabelText(/also log the X-Request-ID header/)).toBeNull();
});
