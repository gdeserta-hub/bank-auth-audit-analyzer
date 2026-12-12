import { describe, expect, it } from "vitest";
import { analyzeAuthLogs } from "../src/analyzer.js";
import { toCsv } from "../src/cli.js";

describe("Bank Auth Audit Analyzer", () => {
  it("detects brute-force, failed-then-success login, and off-hours activity", () => {
    const result = analyzeAuthLogs([
      { timestamp: "2026-12-13T10:00:00Z", userId: "u-1", ip: "10.0.0.5", status: "failure" },
      { timestamp: "2026-12-13T10:01:00Z", userId: "u-1", ip: "10.0.0.5", status: "failure" },
      { timestamp: "2026-12-13T10:02:00Z", userId: "u-1", ip: "10.0.0.5", status: "failure" },
      { timestamp: "2026-12-13T10:03:00Z", userId: "u-1", ip: "10.0.0.5", status: "success" },
      { timestamp: "2026-12-13T23:30:00Z", userId: "u-2", ip: "10.0.0.8", status: "success" }
    ]);
    const types = result.alerts.map((a) => a.type);
    expect(types).toContain("BRUTE_FORCE_ATTEMPTS");
    expect(types).toContain("FAILED_THEN_SUCCESS_LOGIN");
    expect(types).toContain("OFF_HOURS_ACTIVITY");
  });

  it("formats alerts cleanly as CSV and handles empty logs", () => {
    const empty = analyzeAuthLogs([]);
    expect(empty.totalAlerts).toBe(0);
    const csv = toCsv([{ type: "OFF_HOURS_ACTIVITY", severity: "medium", timestamp: "2026-12-13T23:30:00Z", userId: "u-2", ip: "10.0.0.8", reason: "Outside hours" }]);
    expect(csv).toContain("OFF_HOURS_ACTIVITY");
  });

  it("produces zero alerts for normal in-hours logins without failures", () => {
    const normal = analyzeAuthLogs([
      { timestamp: "2026-12-13T09:15:00Z", userId: "u-3", ip: "10.0.0.12", status: "success" },
      { timestamp: "2026-12-13T14:20:00Z", userId: "u-4", ip: "10.0.0.15", status: "success" }
    ]);
    expect(normal.totalAlerts).toBe(0);
    expect(normal.alerts).toHaveLength(0);
  });
});
