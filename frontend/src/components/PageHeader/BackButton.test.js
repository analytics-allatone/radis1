/**
 * Back: to the previous page when it was reached inside the console, else to
 * the page's logical parent; an explicit onBack (full-screen layers, desktop
 * windows) replaces navigation; inside a desktop window a page-level Back is
 * not shown.
 */
import React from "react";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter, Routes, Route, useLocation, useNavigate } from "react-router-dom";

import BackButton, { hasInAppHistory } from "./BackButton";
import PageHeader from "./PageHeader";
import { UrlStateScope } from "../../hooks/useUrlFilters";

function Where() {
  const { pathname } = useLocation();
  return <output data-testid="where">{pathname}</output>;
}

afterEach(() => window.history.replaceState(null, ""));

test("without in-app history it goes to the parent and says where", () => {
  window.history.replaceState({ idx: 0 }, "");
  render(
    <MemoryRouter initialEntries={["/app/soc"]}>
      <BackButton />
      <Routes><Route path="*" element={<Where />} /></Routes>
    </MemoryRouter>
  );
  const btn = screen.getByRole("button", { name: "Back to Overview" });
  fireEvent.click(btn);
  expect(screen.getByTestId("where")).toHaveTextContent("/app/overview");
});

test("with in-app history it steps back", () => {
  function Go() {
    const navigate = useNavigate();
    return <button type="button" onClick={() => navigate("/app/db-trends")}>open trends</button>;
  }
  render(
    <MemoryRouter initialEntries={["/app/dashboard"]}>
      <Go />
      <BackButton />
      <Routes><Route path="*" element={<Where />} /></Routes>
    </MemoryRouter>
  );
  window.history.replaceState({ idx: 1 }, "");   // what BrowserRouter records for a second entry
  fireEvent.click(screen.getByRole("button", { name: "open trends" }));
  expect(screen.getByTestId("where")).toHaveTextContent("/app/db-trends");
  expect(hasInAppHistory()).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect(screen.getByTestId("where")).toHaveTextContent("/app/dashboard");
});

test("onBack replaces navigation (full-screen layers)", () => {
  const onBack = jest.fn();
  render(<MemoryRouter><BackButton onBack={onBack} /></MemoryRouter>);
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect(onBack).toHaveBeenCalled();
});

test("inside a desktop window only an explicit onBack shows", () => {
  render(
    <MemoryRouter>
      <UrlStateScope.Provider value="soc.">
        <BackButton />
        <BackButton onBack={() => {}} label="Desktop" />
      </UrlStateScope.Provider>
    </MemoryRouter>
  );
  expect(screen.getAllByRole("button")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Desktop" })).toBeInTheDocument();
});

test("works outside a router with onBack", () => {
  const onBack = jest.fn();
  render(<BackButton onBack={onBack} label="All devices" />);
  fireEvent.click(screen.getByRole("button", { name: "All devices" }));
  expect(onBack).toHaveBeenCalled();
});

test("PageHeader puts Back before the title", () => {
  window.history.replaceState({ idx: 0 }, "");
  render(
    <MemoryRouter initialEntries={["/app/db-trends"]}>
      <PageHeader title="Database trends" actions={<button type="button">Refresh</button>} />
    </MemoryRouter>
  );
  const buttons = screen.getAllByRole("button");
  expect(buttons[0]).toHaveTextContent("Back to Agents and services");
  expect(screen.getByRole("heading", { name: "Database trends" })).toBeInTheDocument();
});
