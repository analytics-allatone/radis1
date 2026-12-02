/**
 * v9.1 ImagePicker: OS family dropdown → image version; unsupported families greyed out;
 * the chosen image's family is pre-selected; Marketplace images that need their terms show
 * the links and "Accept the terms and subscribe" (POST /images/subscribe), then reload.
 */
import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import ImagePicker from "./ImagePicker";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn() } }));

const ok = (data, message = "ok") => Promise.resolve({ data: { data, message } });
const FAMILIES = (rockySubscribed) => ({
  families: [
    { os: "Oracle Linux", version: "9", label: "Oracle Linux 9", source: "platform", supported: true,
      images: [{ id: "ocid1.image..ol94", name: "Oracle-Linux-9.4", subscribed: true, source: "platform" },
               { id: "ocid1.image..ol93", name: "Oracle-Linux-9.3", subscribed: true, source: "platform" }] },
    { os: "Canonical Ubuntu", version: "24.04", label: "Ubuntu 24.04", source: "platform", supported: true,
      images: [{ id: "ocid1.image..ub24", name: "Canonical-Ubuntu-24.04", subscribed: true, source: "platform" }] },
    { os: "Windows", version: "Server 2022", label: "Windows Server 2022", source: "platform", supported: false,
      images: [{ id: "ocid1.image..win", name: "Windows-Server-2022", subscribed: true, source: "platform" }] },
    { os: "Rocky Linux 9", version: "", label: "Rocky Linux 9", source: "marketplace", supported: true, publisher: "RESF", summary: "official",
      listing_id: "ocid1.appcataloglisting..rocky", needs_agreement: !rockySubscribed,
      images: [{ id: "ocid1.image..rocky", name: "Rocky Linux 9 9.4", version: "9.4-2024.09.30", subscribed: rockySubscribed, source: "marketplace",
                 listing_id: "ocid1.appcataloglisting..rocky" }] },
  ], images: [], note: null,
});

function H({ start = "" }) {
  const [v, setV] = React.useState(start);
  return <><ImagePicker accountId={4} shape="VM.Standard.E4.Flex" value={v} onChange={setV} idPrefix="t" /><output data-testid="v">{v}</output></>;
}

beforeEach(() => {
  jest.clearAllMocks();
  let subscribed = false;
  api.get.mockImplementation((url) => {
    if (url.endsWith("/images")) return ok(FAMILIES(subscribed));
    if (url.endsWith("/images/agreements")) return ok({ eula_link: "https://eula.example/x", oracle_terms_of_use_link: "https://oracle.example/tou" });
    return ok({});
  });
  api.post.mockImplementation((url) => {
    if (url.endsWith("/images/subscribe")) { subscribed = true; return ok({ subscribed: true }, "terms accepted — Rocky Linux 9 9.4 can be launched"); }
    return ok({});
  });
});

test("OS family then version; Windows cannot be chosen; the chosen image selects its family", async () => {
  render(<H start="ocid1.image..ub24" />);
  const os = await screen.findByLabelText("Operating system");
  await waitFor(() => expect(os.value).toMatch(/platform:Ubuntu 24.04/));
  expect(within(os).getByRole("option", { name: /Windows Server 2022 \(cannot run the gateway\)/ })).toBeDisabled();
  expect(screen.getByLabelText("Image version").value).toBe("ocid1.image..ub24");
  // switch the OS → the newest image of that family is picked
  fireEvent.change(os, { target: { value: os.options[0].value } });
  expect(screen.getByTestId("v").textContent).toBe("ocid1.image..ol94");
  const ver = screen.getByLabelText("Image version");
  expect(within(ver).getAllByRole("option").map((o) => o.textContent)).toEqual(["Oracle-Linux-9.4", "Oracle-Linux-9.3"]);
  fireEvent.change(ver, { target: { value: "ocid1.image..ol93" } });
  expect(screen.getByTestId("v").textContent).toBe("ocid1.image..ol93");
  expect(api.get).toHaveBeenCalledWith("/cloud/accounts/4/images", expect.objectContaining({ params: { shape: "VM.Standard.E4.Flex" } }));
});

test("a Marketplace image shows its terms and subscribes on accept", async () => {
  render(<H />);
  const os = await screen.findByLabelText("Operating system");
  const rocky = within(os).getByRole("option", { name: /Rocky Linux 9 — Marketplace/ });
  fireEvent.change(os, { target: { value: rocky.value } });
  expect(screen.getByTestId("v").textContent).toBe("ocid1.image..rocky");
  expect(within(screen.getByLabelText("Image version")).getByRole("option", { name: /terms not accepted/ })).toBeInTheDocument();
  expect(screen.getByText(/terms must be accepted for this compartment/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Show the terms" }));
  expect(await screen.findByRole("link", { name: /Publisher EULA/ })).toHaveAttribute("href", "https://eula.example/x");
  expect(screen.getByRole("link", { name: /Oracle terms of use/ })).toHaveAttribute("href", "https://oracle.example/tou");
  fireEvent.click(screen.getByRole("button", { name: "Accept the terms and subscribe" }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith("/cloud/accounts/4/images/subscribe",
    { listing_id: "ocid1.appcataloglisting..rocky", version: "9.4-2024.09.30" }, expect.anything()));
  expect(await screen.findByText(/terms accepted — Rocky/)).toBeInTheDocument();
  await screen.findByText(/Terms accepted — ready to launch/);
  expect(screen.queryByRole("button", { name: "Show the terms" })).not.toBeInTheDocument();
  expect(screen.getByTestId("v").textContent).toBe("ocid1.image..rocky");
});

test("without a shape the picker waits; a note from the server is shown", async () => {
  api.get.mockImplementation((url) => (url.endsWith("/images") ? ok({ families: FAMILIES(true).families.slice(0, 1), images: [],
    note: "Marketplace images not listed: missing policy read app-catalog-listing" }) : ok({})));
  const { rerender } = render(<ImagePicker accountId={4} shape="" value="" onChange={() => {}} idPrefix="t" />);
  expect(screen.getByLabelText("Operating system")).toBeDisabled();
  expect(within(screen.getByLabelText("Operating system")).getByRole("option", { name: "choose the shape first" })).toBeInTheDocument();
  rerender(<ImagePicker accountId={4} shape="VM.Standard.E4.Flex" value="" onChange={() => {}} idPrefix="t" />);
  expect(await screen.findByText(/missing policy read app-catalog-listing/)).toBeInTheDocument();
});
