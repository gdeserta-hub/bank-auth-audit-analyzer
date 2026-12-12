function analyzeAuthLogs(logs, options = {}) {
  const windowMs = (options.windowMinutes || 5) * 60 * 1000;
  const failureThreshold = options.failureThreshold || 3;
  const businessStartHour = options.businessStartHour ?? 6;
  const businessEndHour = options.businessEndHour ?? 22;

  if (!Array.isArray(logs)) {
    throw new Error("Logs input must be an array");
  }

  const validLogs = logs
    .map((entry, idx) => ({ ...entry, _index: idx, _ts: Date.parse(entry.timestamp) }))
    .filter((entry) => Number.isFinite(entry._ts))
    .sort((a, b) => a._ts - b._ts);

  const alerts = [];
  const failuresByActor = new Map();

  for (const item of validLogs) {
    const actorKey = item.ip || item.userId || "unknown";
    const hour = new Date(item._ts).getUTCHours();

    if (hour < businessStartHour || hour >= businessEndHour) {
      alerts.push({
        type: "OFF_HOURS_ACTIVITY",
        severity: "medium",
        timestamp: item.timestamp,
        userId: item.userId || null,
        ip: item.ip || null,
        reason: "Activity occurred outside configured hours (" + businessStartHour + ":00-" + businessEndHour + ":00 UTC)"
      });
    }

    if (item.status === "failure") {
      const list = failuresByActor.get(actorKey) || [];
      list.push(item);
      const recent = list.filter((f) => item._ts - f._ts <= windowMs);
      failuresByActor.set(actorKey, recent);

      if (recent.length === failureThreshold) {
        alerts.push({
          type: "BRUTE_FORCE_ATTEMPTS",
          severity: "high",
          timestamp: item.timestamp,
          userId: item.userId || null,
          ip: item.ip || null,
          reason: recent.length + " failed auth attempts within " + (options.windowMinutes || 5) + " minutes"
        });
      }
    } else if (item.status === "success") {
      const recentFailures = (failuresByActor.get(actorKey) || []).filter(
        (f) => item._ts - f._ts <= windowMs
      );
      if (recentFailures.length >= 2) {
        alerts.push({
          type: "FAILED_THEN_SUCCESS_LOGIN",
          severity: "critical",
          timestamp: item.timestamp,
          userId: item.userId || null,
          ip: item.ip || null,
          reason: "Successful auth after " + recentFailures.length + " recent failures"
        });
      }
    }
  }

  return {
    totalLogs: validLogs.length,
    totalAlerts: alerts.length,
    alerts
  };
}

module.exports = { analyzeAuthLogs };
