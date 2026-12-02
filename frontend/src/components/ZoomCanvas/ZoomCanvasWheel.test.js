/**
 * v9.5.5 the mouse wheel on a ZoomCanvas (the Desktop wallpaper, Fleet view, machine map) scrolls like a page;
 * Ctrl / Cmd + wheel and a trackpad pinch zoom; a list inside the canvas that can still scroll keeps the wheel.
 */
import React from "react";
import { fireEvent, render } from "@testing-library/react";

import ZoomCanvas from "./ZoomCanvas";

const zoomOf = (c) => Number(c.querySelector(".zc").getAttribute("data-zoom"));
const layerT = (c) => c.querySelector(".zc-layer").style.transform;

test("plain wheel scrolls, shift + wheel scrolls sideways, Ctrl / Cmd + wheel zooms", () => {
  const { container } = render(<ZoomCanvas label="Desktop"><div style={{ height: 3000 }}>icons</div></ZoomCanvas>);
  const box = container.querySelector(".zc");
  fireEvent.wheel(box, { deltaY: 120, clientX: 100, clientY: 100 });
  expect(zoomOf(container)).toBe(1);
  expect(layerT(container)).toContain("translate(0px, ");
  expect(layerT(container)).not.toContain("translate(0px, 0px)");
  const afterDown = layerT(container);
  fireEvent.wheel(box, { deltaY: -120 });
  expect(layerT(container)).not.toBe(afterDown);                    // and back up
  fireEvent.wheel(box, { deltaY: 40, shiftKey: true });
  expect(zoomOf(container)).toBe(1);
  fireEvent.wheel(box, { deltaY: -100, ctrlKey: true, clientX: 100, clientY: 100 });
  expect(zoomOf(container)).toBeGreaterThan(1);
  const z = zoomOf(container);
  fireEvent.wheel(box, { deltaY: 100, metaKey: true, clientX: 100, clientY: 100 });
  expect(zoomOf(container)).toBeLessThan(z);
});

test("wheel=\"zoom\" keeps the old behaviour", () => {
  const { container } = render(<ZoomCanvas label="Map" wheel="zoom"><div>graph</div></ZoomCanvas>);
  fireEvent.wheel(container.querySelector(".zc"), { deltaY: -100, clientX: 10, clientY: 10 });
  expect(zoomOf(container)).toBeGreaterThan(1);
});

test("a scrollable list inside the canvas keeps the wheel while it can scroll", () => {
  const { container, getByTestId } = render(<ZoomCanvas label="Desktop"><div data-testid="list" style={{ overflowY: "auto", height: 100 }}>x</div></ZoomCanvas>);
  const list = getByTestId("list");
  Object.defineProperty(list, "scrollHeight", { value: 500 });
  Object.defineProperty(list, "clientHeight", { value: 100 });
  list.scrollTop = 0;
  const before = layerT(container);
  fireEvent.wheel(list, { deltaY: 100 });
  expect(layerT(container)).toBe(before);                         // the list scrolls, not the canvas
  list.scrollTop = 400;
  fireEvent.wheel(list, { deltaY: 100 });                           // at its end: the canvas scrolls
  expect(layerT(container)).not.toBe(before);
});
