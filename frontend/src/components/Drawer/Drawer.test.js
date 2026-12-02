/**
 * The shared right drawer: rendered into <body> above the top bar (z-index
 * 1000 via .gl-drawer), Close at the top and the bottom, Esc closes the top
 * one only.
 */
import React, { useState } from "react";
import { render, screen, fireEvent } from "@testing-library/react";

import Drawer, { DrawerFooter, openDrawerCount, useDrawerEscape } from "./Drawer";

test("renders into body with Close at the top and the bottom", () => {
  const onClose = jest.fn();
  const { container } = render(
    <div style={{ transform: "translateZ(0)" }}>
      <Drawer title="IP 203.0.113.9" onClose={onClose}><p>details</p></Drawer>
    </div>
  );
  const dlg = screen.getByRole("dialog", { name: "IP 203.0.113.9" });
  expect(container).not.toContainElement(dlg);          // portalled out of the page
  expect(dlg).toHaveClass("gl-drawer");
  expect(dlg).toHaveAttribute("data-gl-drawer");
  const top = screen.getByRole("button", { name: "Close" , description: "" });
  expect(top).toBeInTheDocument();
  const closes = screen.getAllByRole("button", { name: "Close" });
  expect(closes).toHaveLength(2);
  expect(closes[0]).toHaveAttribute("data-drawer-close", "top");
  expect(closes[1]).toHaveAttribute("data-drawer-close", "bottom");
  fireEvent.click(closes[0]);
  fireEvent.click(closes[1]);
  expect(onClose).toHaveBeenCalledTimes(2);
});

test("keeps an existing drawer's class and markup; footer can be replaced", () => {
  render(
    <Drawer className="wf-drawer wf-drawer-wide" label="Policy" onClose={() => {}} footer={false}>
      <button type="button">Apply</button>
    </Drawer>
  );
  const dlg = screen.getByRole("dialog", { name: "Policy" });
  expect(dlg).toHaveClass("gl-drawer", "wf-drawer", "wf-drawer-wide");
  expect(screen.queryByRole("button", { name: "Close" })).toBeNull();
  expect(screen.getByRole("button", { name: "Apply" })).toBeInTheDocument();
});

test("the scrim closes unless told not to", () => {
  const a = jest.fn();
  const { unmount } = render(<Drawer label="A" onClose={a}>x</Drawer>);
  fireEvent.click(document.querySelector(".gl-drawer-scrim")); // eslint-disable-line testing-library/no-node-access
  expect(a).toHaveBeenCalledTimes(1);
  unmount();
  const b = jest.fn();
  render(<Drawer label="B" onClose={b} closeOnScrim={false}>x</Drawer>);
  fireEvent.click(document.querySelector(".gl-drawer-scrim")); // eslint-disable-line testing-library/no-node-access
  expect(b).not.toHaveBeenCalled();
});

function Stack() {
  const [outer, setOuter] = useState(true);
  const [inner, setInner] = useState(true);
  return (
    <>
      {outer && <Drawer label="WAF event" onClose={() => setOuter(false)}>event</Drawer>}
      {inner && <Drawer label="IP drill-down" onClose={() => setInner(false)}>ip</Drawer>}
    </>
  );
}

test("Esc closes only the top-most drawer, then the next", () => {
  const pageEsc = jest.fn();
  window.addEventListener("keydown", pageEsc);
  render(<Stack />);
  expect(openDrawerCount()).toBe(2);
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "IP drill-down" })).toBeNull();
  expect(screen.getByRole("dialog", { name: "WAF event" })).toBeInTheDocument();
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: "WAF event" })).toBeNull();
  expect(openDrawerCount()).toBe(0);
  // the page underneath never saw the Esc a drawer consumed
  expect(pageEsc).not.toHaveBeenCalled();
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(pageEsc).toHaveBeenCalledTimes(1);
  window.removeEventListener("keydown", pageEsc);
});

test("DrawerFooter and useDrawerEscape work for a hand-built panel", () => {
  const onClose = jest.fn();
  function Panel() {
    useDrawerEscape(onClose);
    return <aside><DrawerFooter onClose={onClose}><span>3 changes</span></DrawerFooter></aside>;
  }
  render(<Panel />);
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(onClose).toHaveBeenCalledTimes(2);
  expect(screen.getByText("3 changes")).toBeInTheDocument();
});

test("the panel sits at the drawer layer, above the top bar (CSS contract)", () => {
  const css = require("fs").readFileSync(require("path").join(__dirname, "Drawer.css"), "utf8");
  const tokens = require("fs").readFileSync(require("path").join(__dirname, "../../styles/phi.css"), "utf8");
  expect(css).toMatch(/\.gl-drawer\.gl-drawer \{[^}]*z-index: var\(--z-drawer, 1000\)/);
  expect(tokens).toMatch(/--z-drawer: 1000;/);
  const header = Number(tokens.match(/--z-header: (\d+);/)[1]);
  const full = Number(tokens.match(/--z-fullscreen: (\d+);/)[1]);
  expect(header).toBeLessThan(1000);
  expect(full).toBeLessThan(1000);
  expect(header).toBeLessThan(full);
});
