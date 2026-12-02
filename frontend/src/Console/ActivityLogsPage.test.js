import React from "react";
import { render, screen, fireEvent } from "@testing-library/react";
import { detailLines, DetailCell } from "./ActivityLogsPage";

test("detail becomes key: value lines (objects as JSON, empty as nothing)", () => {
  expect(detailLines(null)).toEqual([]);
  expect(detailLines("plain")).toEqual(["plain"]);
  expect(detailLines({ host: "a.example", n: 3, list: [1, 2], none: null })).toEqual([
    "host: a.example", "n: 3", "list: [1,2]", "none: —",
  ]);
});

test("a long detail is clamped and can be expanded", () => {
  const detail = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`k${i}`, "x".repeat(40)]));
  const { container } = render(<DetailCell detail={detail} />);
  expect(container.querySelector(".al-detail-text.clamped")).not.toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show all" }));
  expect(container.querySelector(".al-detail-text.clamped")).toBeNull();
  expect(screen.getByRole("button", { name: "Show less" })).toBeInTheDocument();
});

test("a short detail has no toggle", () => {
  render(<DetailCell detail={{ ok: true }} />);
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByText("ok: true")).toBeInTheDocument();
});
