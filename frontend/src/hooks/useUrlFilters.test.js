import React from "react";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";

import useUrlFilters, { readFilters, writeFilters } from "./useUrlFilters";

const DEF = { hours: 24, sev: "", page: 1, denied: false };

test("read/write are typed after the defaults and leave defaults out", () => {
  expect(readFilters("?hours=168&sev=4&denied=1", DEF)).toEqual({ hours: 168, sev: "4", page: 1, denied: true });
  expect(readFilters("?hours=abc", DEF).hours).toBe(24);
  expect(writeFilters("?hours=168&x=1", { hours: 24, sev: "5" }, DEF)).toBe("?x=1&sev=5");
  expect(writeFilters("?sev=5", { sev: "" }, DEF)).toBe("");
  expect(writeFilters("", { hours: "6" }, DEF)).toBe("?hours=6");
  expect(writeFilters("?waf.hours=6", { hours: 1 }, DEF, "soc.")).toBe("?waf.hours=6&soc.hours=1");
});

function Page() {
  const [f, set, reset, untouched] = useUrlFilters(DEF);
  const { search } = useLocation();
  return (
    <div>
      <output data-testid="search">{search}</output>
      <output data-testid="hours">{f.hours}</output>
      <button type="button" onClick={() => set({ hours: 168, page: 1 })}>7 days</button>
      <button type="button" onClick={() => { set({ sev: "4" }); set({ page: 3 }); }}>two setters</button>
      {!untouched && <button type="button" onClick={() => reset()}>Clear filters</button>}
    </div>
  );
}

test("filters go to the query string, setters chain, clear resets in place", () => {
  render(<MemoryRouter initialEntries={["/app/soc?keep=1"]}><Page /></MemoryRouter>);
  expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "7 days" }));
  expect(screen.getByTestId("search")).toHaveTextContent("?keep=1&hours=168");
  fireEvent.click(screen.getByRole("button", { name: "two setters" }));
  expect(screen.getByTestId("search")).toHaveTextContent("?keep=1&hours=168&sev=4&page=3");
  fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  expect(screen.getByTestId("search")).toHaveTextContent(/^\?keep=1$/);
  expect(screen.getByTestId("hours")).toHaveTextContent("24");
});

test("a view opened from a link starts from it", () => {
  render(<MemoryRouter initialEntries={["/app/soc?hours=6"]}><Page /></MemoryRouter>);
  expect(screen.getByTestId("hours")).toHaveTextContent("6");
});

function Plain() {
  const [f, set, reset] = useUrlFilters(DEF);
  return (
    <div>
      <output data-testid="hours">{f.hours}</output>
      <button type="button" onClick={() => set({ hours: 168 })}>7 days</button>
      <button type="button" onClick={() => reset()}>Clear filters</button>
    </div>
  );
}

test("outside a router the same API keeps state locally", () => {
  render(<Plain />);
  fireEvent.click(screen.getByRole("button", { name: "7 days" }));
  expect(screen.getByTestId("hours")).toHaveTextContent("168");
  fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  expect(screen.getByTestId("hours")).toHaveTextContent("24");
});
