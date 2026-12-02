import { age, containersLink, fmtCores, layoutMap, logLevel, mergeLines, phaseList, readyRatio, replicas, statusTone, usagePct } from "./k8sFormat";

test("cpu cores like kubectl top", () => {
  expect(fmtCores(0.153)).toBe("153m");
  expect(fmtCores(1.96)).toBe("1.96");
  expect(fmtCores(2.5)).toBe("2.5");
  expect(fmtCores(1)).toBe("1");
  expect(fmtCores(12.4)).toBe("12");
  expect(fmtCores(null)).toBe("—");
});

test("age, ratios, tones, replicas", () => {
  const now = Date.parse("2026-11-07T12:00:00Z");
  expect(age("2026-11-07T11:59:30Z", now)).toBe("30s");
  expect(age("2026-11-07T11:30:00Z", now)).toBe("30m");
  expect(age("2026-11-07T06:00:00Z", now)).toBe("6h");
  expect(age("2026-11-01T12:00:00Z", now)).toBe("6d");
  expect(readyRatio(1, 2)).toEqual({ text: "1/2", tone: "warning" });
  expect(readyRatio(0, 2).tone).toBe("danger");
  expect(readyRatio(0, 0).text).toBe("—");
  expect(statusTone("CrashLoopBackOff")).toBe("danger");
  expect(statusTone("Init:ImagePullBackOff")).toBe("warning");
  expect(statusTone("Running")).toBe("success");
  expect(replicas("Deployment", { available: 0, desired: 2 })).toBe("0/2");
  expect(replicas("Job", { succeeded: 1, completions: 1, failed: 2 })).toBe("1/1 · 2 failed");
  expect(replicas("CronJob", { suspend: true })).toBe("suspended");
  expect(usagePct(0.153, 1)).toBe(15);
  expect(usagePct(5, null)).toBeNull();
  expect(phaseList({ Succeeded: 1, Running: 4, Pending: 2 }).map(([k]) => k)).toEqual(["Running", "Pending", "Succeeded"]);
});

test("containers page link carries the contract parameters", () => {
  expect(containersLink({ k8s_cluster: "oke-prod", namespace: "shop", pod: "web-1" })).toBe("/app/containers?k8s_cluster=oke-prod&namespace=shop&pod=web-1");
});

test("follow mode merges without repeating lines; log levels", () => {
  const a = [{ at: "1", message: "x" }, { at: "2", message: "y" }];
  expect(mergeLines(a, [{ at: "2", message: "y" }, { at: "3", message: "z" }]).map((l) => l.at)).toEqual(["1", "2", "3"]);
  expect(mergeLines(a, [{ at: "3", message: "z" }], 2).map((l) => l.at)).toEqual(["2", "3"]);
  expect(logLevel("ERROR db timeout")).toBe("error");
  expect(logLevel("panic: cannot connect")).toBe("error");
  expect(logLevel("WARN slow")).toBe("warning");
  expect(logLevel("GET / 200")).toBe("");
});

test("service map columns: ingress, service, workload, external", () => {
  const { pos } = layoutMap([{ id: "ing:a", type: "ingress", label: "a" }, { id: "svc:b", type: "service", label: "b" }, { id: "wl:c", type: "workload", label: "c" }, { id: "ext:1.2.3.4", type: "external", label: "1.2.3.4" }]);
  expect(pos["ing:a"].x).toBeLessThan(pos["svc:b"].x);
  expect(pos["svc:b"].x).toBeLessThan(pos["wl:c"].x);
  expect(pos["wl:c"].x).toBeLessThan(pos["ext:1.2.3.4"].x);
});
