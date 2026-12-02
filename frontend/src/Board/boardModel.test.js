import {
  defaultBoard, sanitizeBoard, addWidget, removeWidget, applyLayout, toLayout, nextFreeY, COLS,
} from "./boardModel";

describe("boardModel", () => {
  test("default board has widgets inside the grid", () => {
    const b = defaultBoard();
    expect(b.widgets.length).toBeGreaterThan(5);
    b.widgets.forEach((w) => {
      expect(w.x + w.w).toBeLessThanOrEqual(COLS);
      expect(w.i).toBeTruthy();
    });
  });

  test("sanitize rejects junk and unknown widget types", () => {
    expect(sanitizeBoard(null)).toBeNull();
    expect(sanitizeBoard({ widgets: "nope" })).toBeNull();
    expect(sanitizeBoard({ widgets: [{ i: "a", type: "kpi", x: 0, y: 0, w: 3, h: 2 }] })).toBeNull();
    const ok = sanitizeBoard({ widgets: [{ i: "a", type: "kpi_agents", x: 99, y: -4, w: 99, h: 0 }] });
    expect(ok.widgets[0]).toMatchObject({ x: COLS - 1, y: 0, w: COLS, h: 1 });
  });

  test("add places below everything; remove removes", () => {
    let b = defaultBoard();
    const y = nextFreeY(b.widgets);
    b = addWidget(b, "clock");
    const added = b.widgets[b.widgets.length - 1];
    expect(added.y).toBe(y);
    expect(removeWidget(b, added.i).widgets.find((w) => w.i === added.i)).toBeUndefined();
  });

  test("layout round-trips", () => {
    let b = defaultBoard();
    const layout = toLayout(b).map((l) => ({ ...l, x: 1, y: l.y + 1 }));
    b = applyLayout(b, layout);
    expect(b.widgets[0].x).toBe(1);
  });
});
