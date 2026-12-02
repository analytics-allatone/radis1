/**
 * Scope picker (v9.3): all / sites / groups / agents, searchable checklists, switching kind clears the
 * selection, empty states say what to do.
 */
import React, { useState } from "react";
import { render, screen, fireEvent } from "@testing-library/react";

import ScopePicker from "./ScopePicker";

const OPTIONS = {
  sites: [{ id: 1, name: "Mumbai DC" }, { id: 2, name: "Pune branch" }],
  groups: [{ id: 10, name: "finance" }],
  agents: [{ id: 100, name: "web-01", host_name: "web01", main_ip: "10.0.0.1", os: "linux" },
    { id: 101, name: "db-01", host_name: "db01", main_ip: "10.0.0.2", os: "linux" },
    { id: 102, name: "win-07", host_name: "WIN-07", main_ip: "10.0.1.7", os: "windows" }],
};

function Harness({ options = OPTIONS, initial = { kind: "all", ids: [] } }) {
  const [v, setV] = useState(initial);
  return (<><ScopePicker options={options} value={v} onChange={setV} /><output data-testid="v">{JSON.stringify(v)}</output></>);
}
const v = () => JSON.parse(screen.getByTestId("v").textContent);

test("all agents by default; picking agents with search", () => {
  render(<Harness />);
  expect(screen.getByText(/including agents added later/)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Agents"));
  expect(v()).toEqual({ kind: "agents", ids: [] });
  fireEvent.change(screen.getByLabelText("Search agents"), { target: { value: "10.0.1" } });
  expect(screen.queryByText("web-01")).toBeNull();
  fireEvent.click(screen.getByLabelText(/win-07/));
  expect(v()).toEqual({ kind: "agents", ids: [102] });
  expect(screen.getByText("1 selected")).toBeInTheDocument();
});

test("select shown, then switching kind clears the ids", () => {
  render(<Harness initial={{ kind: "sites", ids: [] }} />);
  fireEvent.click(screen.getByRole("button", { name: "Select shown" }));
  expect(v().ids.sort()).toEqual([1, 2]);
  fireEvent.click(screen.getByLabelText("Groups"));
  expect(v()).toEqual({ kind: "groups", ids: [] });
  fireEvent.click(screen.getByLabelText(/finance/));
  expect(v()).toEqual({ kind: "groups", ids: [10] });
});

test("empty organization: the picker says how to get sites / agents", () => {
  render(<Harness options={{ sites: [], groups: [], agents: [] }} initial={{ kind: "sites", ids: [] }} />);
  expect(screen.getByText(/no sites yet. Create one on the Sites tab/)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Agents"));
  expect(screen.getByText(/no agents yet. Install one/)).toBeInTheDocument();
});
