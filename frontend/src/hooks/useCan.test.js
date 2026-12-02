import { levelFor, canRead } from "./useCan";

test("a page the server does not know yet falls back to its parent module (v9.3.2)", () => {
  const me = { effective_permissions: { "xdr-map": "write", agents: "read" } };
  expect(levelFor(me, "xdr-desktops")).toBe("write");
  expect(canRead({ effective_permissions: { "xdr-map": "none" } }, "xdr-desktops")).toBe(false);
});

test("an explicit permission wins over the fallback; unknown pages without fallback stay closed", () => {
  expect(levelFor({ effective_permissions: { "xdr-desktops": "read", "xdr-map": "write" } }, "xdr-desktops")).toBe("read");
  expect(levelFor({ effective_permissions: { "xdr-desktops": "none", "xdr-map": "write" } }, "xdr-desktops")).toBe("none");
  expect(levelFor({ effective_permissions: { agents: "write" } }, "something-new")).toBe("none");
  expect(levelFor({ effective_permissions: {} }, "settings")).toBe("write");
});
