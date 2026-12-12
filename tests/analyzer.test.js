import { describe, expect, it } from "vitest";
import { analyzeAuthLogs } from "../src/analyzer.js";
import { toCsv } from "../src/cli.js";

describe("Bank Auth Audit Analyzer", () => {
  it("detects brute-force, failed-then-success login, and off-hours activity", () => {
    const logs = [
      { timestamp: "2026-12-13T10:01:00Z", userId: "usr-02", ip: "192.168.50.88", event: "login", status: "failure" },
      { timestamp: "2026-12-13T10:02:00Z", userId: "usr-02", ip: "192.168.50.88", event: "login", status: "failure" },
      { timestamp: "2026-12-13T10:03:00Z", userId: "usr-02", ip: "192.168.50.88", event: "login", status: "failure" },
      { timestamp: "2026-12-13T10:03:30Z", userId: "usr-02", ip: "192.168.50.88", event: "login", status: "success" },
      { timestamp: "2026-12-13T23:30:00Z", userId: "usr-03", ip: "10.10.2.40", event: "admin_access", status: "success" }
    ];
    const report = analyzeAuthLogs(logs);
    const types = report.alerts.map((a) => a.type);
    expect(types).toContain("BRUTE_FORCE_ATTEMPTS");
    expect(types).toContain("FAILED_THEN_SUCCESS_LOGIN");
    expect(types).toContain("OFF_HOURS_ACTIVITY");
  });

  it("formats alerts cleanly as CSV", () => {
    const csv = toCsv([
      { type: "OFF_HOURS_ACTIVITY", severity: "medium", timestamp: "2026-12-13T23:30:00Z", userId: "usr-03", ip: "10.10.2.40", reason: "Outside hours" }
    ]);
    expect(csv).toContain("OFF_HOURS_ACTIVITY");
    expect(csv).toContain("usr-03");
  });
});
