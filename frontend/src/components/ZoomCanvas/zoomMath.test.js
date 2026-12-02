import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";

import ZoomCanvas from "./ZoomCanvas";
import { clampK, fitView, gridSpacing, MAX_K, MIN_K, pct, pinch, wheelFactor, zoomAt } from "./zoomMath";

test("zoomAt keeps the point under the pointer fixed", () => {
  const v = zoomAt({ x: 10, y: 20, k: 1 }, 2, 110, 120);
  // canvas point under (110, 120) was (100, 100); after zoom it must still be there
  expect((110 - v.x) / v.k).toBeCloseTo(100);
  expect((120 - v.y) / v.k).toBeCloseTo(100);
  expect(v.k).toBe(2);
});

test("zoom is practically unbounded but finite", () => {
  let v = { x: 0, y: 0, k: 1 };
  for (let i = 0; i < 200; i += 1) v = zoomAt(v, 2, 0, 0);
  expect(v.k).toBe(MAX_K);
  for (let i = 0; i < 400; i += 1) v = zoomAt(v, 0.5, 0, 0);
  expect(v.k).toBe(MIN_K);
  expect(clampK(NaN)).toBe(1);
});

test("grid spacing folds into [base, 2 base) at any scale", () => {
  [0.0003, 0.01, 0.5, 1, 1.7, 3, 77, 9000].forEach((k) => {
    const { size } = gridSpacing(k, 24);
    expect(size).toBeGreaterThanOrEqual(24 - 1e-9);
    expect(size).toBeLessThan(48 + 1e-9);
  });
});

test("fitView centres the box", () => {
  const v = fitView({ x: 0, y: 0, w: 1000, h: 500 }, 600, 600, 0);
  expect(v.k).toBeCloseTo(0.6);
  expect(v.x).toBeCloseTo(0);
  expect(v.y).toBeCloseTo((600 - 300) / 2);
});

test("pinch zooms by the finger distance and follows the midpoint", () => {
  const v = pinch({ x: 0, y: 0, k: 1 }, { x: 0, y: 0 }, { x: 100, y: 0 }, { x: 0, y: 0 }, { x: 200, y: 0 });
  expect(v.k).toBeCloseTo(2);
});

test("wheel factor: down zooms out, up zooms in, pinch faster", () => {
  expect(wheelFactor({ deltaY: 100 })).toBeLessThan(1);
  expect(wheelFactor({ deltaY: -100 })).toBeGreaterThan(1);
  expect(wheelFactor({ deltaY: -10, ctrlKey: true })).toBeGreaterThan(wheelFactor({ deltaY: -10 }));
  expect(pct(1)).toBe("100%");
  expect(pct(250)).toBe("250×");
});

test("toolbar and keys zoom; 0 resets", () => {
  render(<ZoomCanvas label="Test"><button type="button">inside</button></ZoomCanvas>);
  const canvas = screen.getByRole("group", { name: /Test/ });
  fireEvent.click(screen.getByRole("button", { name: "Zoom in" }));
  expect(canvas.getAttribute("data-zoom")).toBe("1.2500");
  fireEvent.keyDown(canvas, { key: "+" });
  expect(Number(canvas.getAttribute("data-zoom"))).toBeCloseTo(1.5625);
  fireEvent.keyDown(canvas, { key: "0" });
  expect(canvas.getAttribute("data-zoom")).toBe("1.0000");
  fireEvent.click(screen.getByRole("button", { name: "Zoom out" }));
  expect(canvas.getAttribute("data-zoom")).toBe("0.8000");
  expect(screen.getByRole("button", { name: "inside" })).toBeInTheDocument();
});
