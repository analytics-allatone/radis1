/**
 * The window manager: open / focus / minimize / maximize / close, stacking,
 * geometry, and a deep link into a window that is already open.
 */
import { windowsReducer, initialWindows, visibleWindow, stackOrder } from "./windowManager";

const g = { x: 0, y: 0, w: 800, h: 600 };
const open = (s, id, address = `/app/${id}`) => windowsReducer(s, { type: "open", id, address, geometry: g });

test("opening stacks windows in launch order and focuses the newest", () => {
  let s = open(initialWindows, "waf");
  s = open(s, "soc");
  expect(s.order).toEqual(["waf", "soc"]);
  expect(s.active).toBe("soc");
  expect(visibleWindow(s)).toBe("soc");
  expect(stackOrder(s)).toEqual(["waf", "soc"]);
  s = windowsReducer(s, { type: "focus", id: "waf" });
  expect(stackOrder(s)).toEqual(["soc", "waf"]);
  expect(s.order).toEqual(["waf", "soc"]); // the taskbar keeps launch order
});

test("minimize hides the window but keeps it; the next window underneath becomes active", () => {
  let s = open(open(initialWindows, "waf"), "soc");
  s = windowsReducer(s, { type: "minimize", id: "soc" });
  expect(s.windows.soc.minimized).toBe(true);
  expect(s.order).toEqual(["waf", "soc"]);
  expect(s.active).toBe("waf");
  s = windowsReducer(s, { type: "minimize", id: "waf" });
  expect(s.active).toBeNull();
  expect(visibleWindow(s)).toBeNull();
  s = windowsReducer(s, { type: "restore", id: "soc" });
  expect(s.windows.soc.minimized).toBe(false);
  expect(visibleWindow(s)).toBe("soc");
});

test("re-opening an open app brings it to the front and navigates it to a new deep link", () => {
  let s = open(open(initialWindows, "waf", "/app/waf?tab=overview"), "soc");
  s = windowsReducer(s, { type: "minimize", id: "waf" });
  s = windowsReducer(s, { type: "open", id: "waf", address: "/app/waf?tab=proxy", geometry: g });
  expect(s.order).toEqual(["waf", "soc"]);
  expect(s.active).toBe("waf");
  expect(s.windows.waf).toMatchObject({ minimized: false, address: "/app/waf?tab=proxy", navigateTo: "/app/waf?tab=proxy", nav: 1 });
  // same address again: no navigation request
  const again = windowsReducer(s, { type: "open", id: "waf", address: "/app/waf?tab=proxy", geometry: g });
  expect(again.windows.waf.nav).toBe(1);
});

test("maximize toggles and focuses; geometry and location updates are kept", () => {
  let s = open(initialWindows, "waf");
  s = windowsReducer(s, { type: "toggleMaximize", id: "waf" });
  expect(s.windows.waf.maximized).toBe(true);
  s = windowsReducer(s, { type: "toggleMaximize", id: "waf" });
  expect(s.windows.waf.maximized).toBe(false);
  s = windowsReducer(s, { type: "move", id: "waf", x: 50, y: 60 });
  s = windowsReducer(s, { type: "resize", id: "waf", geometry: { w: 900, h: 700 } });
  expect(s.windows.waf.geometry).toEqual({ x: 50, y: 60, w: 900, h: 700 });
  s = windowsReducer(s, { type: "locate", id: "waf", address: "/app/waf?tab=logs" });
  expect(s.windows.waf.address).toBe("/app/waf?tab=logs");
  expect(windowsReducer(s, { type: "locate", id: "waf", address: "/app/waf?tab=logs" })).toBe(s);
});

test("close removes the window and hands focus down; show desktop minimizes all", () => {
  let s = open(open(open(initialWindows, "a"), "b"), "c");
  s = windowsReducer(s, { type: "close", id: "c" });
  expect(s.order).toEqual(["a", "b"]);
  expect(s.active).toBe("b");
  s = windowsReducer(s, { type: "showDesktop" });
  expect(s.active).toBeNull();
  expect(Object.values(s.windows).every((w) => w.minimized)).toBe(true);
  expect(windowsReducer(s, { type: "close", id: "zzz" })).toBe(s);
  expect(windowsReducer(s, { type: "nothing" })).toBe(s);
});

test("clicking the wallpaper clears the active window without touching the stack", () => {
  let s = open(initialWindows, "a");
  s = windowsReducer(s, { type: "focus", id: null });
  expect(s.active).toBeNull();
  expect(s.windows.a.minimized).toBe(false);
});
