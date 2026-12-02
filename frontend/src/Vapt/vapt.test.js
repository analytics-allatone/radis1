import { countBy, errText, filterFindings, sevTone, sortFindings, validateWritten } from "./vapt";

const F = [
  { id: 1, severity: "low", owasp: "A05", title: "nosniff", location: "https://a/" },
  { id: 2, severity: "critical", owasp: "A05", title: ".git exposed", location: "https://a/.git/HEAD" },
  { id: 3, severity: "high", owasp: "A01", title: "CORS", location: "https://a/" },
  { id: 4, severity: "info", owasp: "A05", title: "WAF", location: "https://a/" },
];

test("sorts worst first", () => {
  expect(sortFindings(F).map((f) => f.id)).toEqual([2, 3, 1, 4]);
});

test("filters by severity set and text", () => {
  expect(filterFindings(F, new Set()).length).toBe(4);
  expect(filterFindings(F, new Set(["critical", "high"])).map((f) => f.id)).toEqual([2, 3]);
  expect(filterFindings(F, new Set(), ".git").map((f) => f.id)).toEqual([2]);
});

test("counts and tones", () => {
  expect(countBy(F)).toEqual({ critical: 1, high: 1, medium: 0, low: 1, info: 1 });
  expect(sevTone("Critical")).toBe("cs-badge-danger");
  expect(sevTone("medium")).toBe("cs-badge-warning");
  expect(sevTone("Minimal")).toBe("");
});

test("written authorisation validation", () => {
  const ok = { authoriser_name: "A. Person", reference: "REF-1", authorised_on: "2026-10-01", valid_until: "" };
  expect(validateWritten(ok, "2026-10-30")).toBe("");
  expect(validateWritten({ ...ok, authoriser_name: "" }, "2026-10-30")).toMatch(/who gave/);
  expect(validateWritten({ ...ok, authorised_on: "2026-11-01" }, "2026-10-30")).toMatch(/future/);
  expect(validateWritten({ ...ok, valid_until: "2026-09-01" }, "2026-10-30")).toMatch(/before/);
  expect(validateWritten({ ...ok, valid_until: "2026-10-15" }, "2026-10-30")).toMatch(/expired/);
});

test("error text from API shapes", () => {
  expect(errText({ response: { data: { detail: "nope" } } })).toBe("nope");
  expect(errText({ response: { data: { detail: [{ msg: "a" }, { msg: "b" }] } } })).toBe("a; b");
  expect(errText({ message: "Network Error" })).toBe("Network Error");
});
