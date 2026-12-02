import {
  severityMeta, fmtNum, fmtBytes, relTime, mergeTimelines, searchAlerts, severityCounts, headlineMetrics,
} from "./socFormat";

describe("socFormat", () => {
  test("severity metadata", () => {
    expect(severityMeta(5)).toMatchObject({ label: "critical", tone: "danger" });
    expect(severityMeta(99).tone).toBe("muted");
  });

  test("number and byte formatting", () => {
    expect(fmtNum(null)).toBe("—");
    expect(fmtNum(12500)).toBe("12.5K");
    expect(fmtNum(2_400_000)).toBe("2.4M");
    expect(fmtBytes(1536)).toBe("1.5 KB");
  });

  test("relative time", () => {
    const now = Date.parse("2026-10-23T12:00:00Z");
    expect(relTime("2026-10-23T11:59:30Z", now)).toBe("30s");
    expect(relTime("2026-10-23T10:00:00Z", now)).toBe("2h");
    expect(relTime(null, now)).toBe("—");
  });

  test("merges endpoint and firewall timelines on the bucket", () => {
    const rows = mergeTimelines(
      [{ bucket: "2026-10-23T10:00:00+00:00", process: 4, network: 6 }],
      [{ bucket: "2026-10-23T10:00:00+00:00", allowed: 3, denied: 2, threats: 1 },
       { bucket: "2026-10-23T11:00:00+00:00", allowed: 5, denied: 0, threats: 0 }],
    );
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ endpoint: 10, allowed: 3, denied: 2, threats: 1 });
    expect(rows[1]).toMatchObject({ endpoint: 0, allowed: 5 });
  });

  test("search scans analyst-relevant fields", () => {
    const rows = [
      { detail: "LSASS dump", agent_name: "web-01", technique: "attack.t1003" },
      { detail: "Curl download", agent_name: "db-02", entity: "curl.exe" },
    ];
    expect(searchAlerts(rows, "t1003")).toHaveLength(1);
    expect(searchAlerts(rows, "CURL")).toHaveLength(1);
    expect(searchAlerts(rows, "")).toHaveLength(2);
  });

  test("severity counts drop zeroes and keep order", () => {
    expect(severityCounts({ 5: 2, 3: 1, 1: 0 }).map((r) => r.s)).toEqual([5, 3]);
  });

  test("headline metrics tone reflects risk", () => {
    const m = headlineMetrics({
      overview: { alerts: { total: 7, by_severity: { 5: 2 } }, agents: { total: 3, active: 3 } },
      syslog: { by_action: { deny: 4 }, by_type: { threat: 1 } },
      xdr: { totals: { remote_ips: 12, inbound: 5, outbound: 7 } },
      netmon: { devices: { by_status: { up: 2, down: 1 } } },
    });
    const byId = Object.fromEntries(m.map((x) => [x.id, x]));
    expect(byId.alerts.tone).toBe("danger");
    expect(byId.agents.tone).toBe("ok");
    expect(byId.devices.tone).toBe("danger");
    expect(byId.conns.value).toBe(12);
  });
});
