const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DATA_DIR = path.join(__dirname, "..", "data");
const SCANS_FILE = path.join(DATA_DIR, "scans.json");

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(SCANS_FILE)) {
    fs.writeFileSync(SCANS_FILE, JSON.stringify([], null, 2), "utf8");
  }
}

function readAllScans() {
  ensureStore();
  try {
    const raw = fs.readFileSync(SCANS_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeAllScans(records) {
  ensureStore();
  const tmpFile = `${SCANS_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(records, null, 2), "utf8");
  fs.renameSync(tmpFile, SCANS_FILE);
}

function recordScan(entry) {
  const scans = readAllScans();
  const record = {
    id: entry.id || crypto.randomUUID().slice(0, 8),
    timestamp: entry.timestamp || new Date().toISOString(),
    targetType: entry.targetType || "dockerfile",
    targetName: entry.targetName || "Untitled Target",
    score: entry.score ?? 0,
    beforeScore: entry.beforeScore ?? entry.score ?? 0,
    afterScore: entry.afterScore ?? null,
    grade: entry.grade || "F",
    summary: entry.summary || { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
    scanTimeMs: entry.scanTimeMs ?? 0,
    remediated: Boolean(entry.remediated),
    remediationEngine: entry.remediationEngine || null,
    findings: Array.isArray(entry.findings) ? entry.findings : [],
  };

  scans.unshift(record);
  const trimmed = scans.slice(0, 200);
  writeAllScans(trimmed);
  return record;
}

function attachRemediationToLatestOrCreate({
  targetType,
  targetName,
  beforeScan,
  afterScan,
  engine,
}) {
  const scans = readAllScans();
  const existing = scans.find(
    (s) =>
      s.targetType === targetType &&
      !s.remediated &&
      s.score === beforeScan.score &&
      s.summary?.total === beforeScan.summary?.total,
  );

  if (existing) {
    existing.remediated = true;
    existing.beforeScore = beforeScan.score;
    existing.afterScore = afterScan.score;
    existing.remediationEngine = engine;
    existing.afterSummary = afterScan.summary;
    existing.uplift = afterScan.score - beforeScan.score;
    writeAllScans(scans);
    return existing;
  }

  return recordScan({
    targetType,
    targetName: targetName || `${targetType}-remediation`,
    score: beforeScan.score,
    beforeScore: beforeScan.score,
    afterScore: afterScan.score,
    grade: beforeScan.grade,
    summary: beforeScan.summary,
    scanTimeMs: beforeScan.scanTimeMs,
    remediated: true,
    remediationEngine: engine,
    findings: beforeScan.findings,
  });
}

function getAnalytics() {
  const scans = readAllScans();
  const totalScans = scans.length;
  const remediatedScans = scans.filter(
    (s) => s.remediated && typeof s.afterScore === "number",
  );

  const avgScore =
    totalScans > 0
      ? Math.round(scans.reduce((acc, s) => acc + (Number(s.score) || 0), 0) / totalScans)
      : 0;

  const avgUplift =
    remediatedScans.length > 0
      ? Number(
          (
            remediatedScans.reduce(
              (acc, s) => acc + ((s.afterScore || 0) - (s.beforeScore || s.score || 0)),
              0,
            ) / remediatedScans.length
          ).toFixed(1),
        )
      : 0;

  const avgScanTimeMs =
    totalScans > 0
      ? Number(
          (
            scans.reduce((acc, s) => acc + (Number(s.scanTimeMs) || 0), 0) / totalScans
          ).toFixed(2),
        )
      : 0;

  const totalsBySeverity = scans.reduce(
    (acc, s) => {
      acc.critical += s.summary?.critical || 0;
      acc.high += s.summary?.high || 0;
      acc.medium += s.summary?.medium || 0;
      acc.low += s.summary?.low || 0;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0 },
  );

  return {
    totalScans,
    remediatedCount: remediatedScans.length,
    avgScore,
    avgUplift,
    avgScanTimeMs,
    totalsBySeverity,
  };
}

function clearHistory() {
  writeAllScans([]);
}

function exportHistoryCsv() {
  const scans = readAllScans();
  const headers = [
    "id",
    "timestamp",
    "targetType",
    "targetName",
    "beforeScore",
    "afterScore",
    "uplift",
    "grade",
    "totalFindings",
    "critical",
    "high",
    "medium",
    "low",
    "scanTimeMs",
    "remediated",
    "remediationEngine",
  ];

  const rows = scans.map((s) => {
    const before = s.beforeScore ?? s.score ?? 0;
    const after = typeof s.afterScore === "number" ? s.afterScore : "";
    const uplift = typeof s.afterScore === "number" ? s.afterScore - before : "";
    return [
      s.id,
      s.timestamp,
      s.targetType,
      `"${String(s.targetName || "").replace(/"/g, '""')}"`,
      before,
      after,
      uplift,
      s.grade,
      s.summary?.total ?? 0,
      s.summary?.critical ?? 0,
      s.summary?.high ?? 0,
      s.summary?.medium ?? 0,
      s.summary?.low ?? 0,
      s.scanTimeMs ?? 0,
      s.remediated ? "true" : "false",
      s.remediationEngine || "",
    ].join(",");
  });

  return [headers.join(","), ...rows].join("\n");
}

module.exports = {
  SCANS_FILE,
  readAllScans,
  recordScan,
  attachRemediationToLatestOrCreate,
  getAnalytics,
  clearHistory,
  exportHistoryCsv,
};
