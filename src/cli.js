const fs = require("fs");
const path = require("path");
const { analyzeAuthLogs } = require("./analyzer");

function toCsv(alerts) {
  const headers = ["type", "severity", "timestamp", "userId", "ip", "reason"];
  const q = String.fromCharCode(34);
  const escape = (v) => q + String(v ?? "").split(q).join(q + q) + q;
  const rows = alerts.map((a) => headers.map((h) => escape(a[h])).join(","));
  return [headers.join(","), ...rows].join("\n") + "\n";
}

function runCli(argv = process.argv.slice(2)) {
  const inputArg = argv.find((a) => a.startsWith("--input="));
  const outArg = argv.find((a) => a.startsWith("--out="));
  const formatArg = argv.find((a) => a.startsWith("--format="));
  const inputPath = inputArg ? inputArg.split("=")[1] : path.join(__dirname, "../data/sample-auth-logs.json");
  const format = formatArg ? formatArg.split("=")[1] : "json";
  const raw = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  const report = analyzeAuthLogs(raw);
  console.log("Analyzed " + report.totalLogs + " logs -> " + report.totalAlerts + " alerts detected.");
  for (const alert of report.alerts) {
    console.log("[" + alert.severity.toUpperCase() + "] " + alert.type + " | " + alert.timestamp + " | user=" + (alert.userId || "-") + " ip=" + (alert.ip || "-") + " | " + alert.reason);
  }
  if (outArg) {
    const outPath = outArg.split("=")[1];
    const content = format === "csv" ? toCsv(report.alerts) : JSON.stringify(report, null, 2) + "\n";
    fs.writeFileSync(outPath, content);
    console.log("Exported " + format.toUpperCase() + " report to " + outPath);
  }
  return report;
}

if (require.main === module) { runCli(); }

module.exports = { runCli, toCsv };
