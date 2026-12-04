const express = require("express");
const { scanDockerfile } = require("../scanner/dockerfileRules");
const { scanCompose } = require("../scanner/composeRules");
const { scanLiveContainers } = require("../scanner/liveDockerScanner");
const { remediateConfiguration } = require("../services/aiRemediator");
const {
  readAllScans,
  recordScan,
  attachRemediationToLatestOrCreate,
  getAnalytics,
  clearHistory,
  exportHistoryCsv,
} = require("../services/storage");

const router = express.Router();

function resolveTargetPayload(body = {}) {
  if (typeof body.compose === "string" && body.compose.trim()) {
    return { targetType: "compose", content: body.compose, targetName: body.targetName || "docker-compose.yml" };
  }
  if (typeof body.dockerfile === "string" && body.dockerfile.trim()) {
    return { targetType: "dockerfile", content: body.dockerfile, targetName: body.targetName || "Dockerfile" };
  }

  const targetType = body.targetType === "compose" ? "compose" : "dockerfile";
  const content = typeof body.content === "string" ? body.content : body.source;
  const defaultName = targetType === "compose" ? "docker-compose.yml" : "Dockerfile";

  return {
    targetType,
    content,
    targetName: body.targetName || defaultName,
  };
}

router.get("/health", (req, res) => {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  res.json({
    status: "ok",
    service: "CloudGuard AI",
    benchmark: "CIS Docker Benchmark v1.6.0",
    aiConfigured: Boolean(apiKey && apiKey !== "your-gemini-api-key-here"),
    timestamp: new Date().toISOString(),
  });
});

router.post("/scan", (req, res) => {
  const { targetType, content, targetName } = resolveTargetPayload(req.body);
  if (typeof content !== "string" || content.trim().length === 0) {
    return res.status(400).json({
      error: "Provide non-empty Dockerfile or docker-compose.yml contents.",
    });
  }

  try {
    const result =
      targetType === "compose" ? scanCompose(content) : scanDockerfile(content);

    const saved = recordScan({
      targetType,
      targetName,
      score: result.score,
      beforeScore: result.score,
      grade: result.grade,
      summary: result.summary,
      scanTimeMs: result.scanTimeMs,
      findings: result.findings,
    });

    return res.json({
      ...result,
      recordId: saved.id,
      targetName,
    });
  } catch (err) {
    const status = err.statusCode || 400;
    return res.status(status).json({ error: err.message || "Scan failed." });
  }
});

router.get("/containers/scan", async (req, res) => {
  try {
    const result = await scanLiveContainers();
    if (result.available && result.runningCount > 0) {
      recordScan({
        targetType: "live-containers",
        targetName: `Docker Runtime (${result.runningCount} container${result.runningCount === 1 ? "" : "s"})`,
        score: result.score,
        beforeScore: result.score,
        grade: result.grade,
        summary: result.summary,
        scanTimeMs: result.scanTimeMs,
        findings: result.findings,
      });
    }
    return res.json(result);
  } catch (err) {
    return res.status(500).json({
      available: false,
      daemonStatus: "error",
      error: err.message || "Failed to scan live containers.",
    });
  }
});

router.post("/remediate", async (req, res) => {
  const { targetType, content, targetName } = resolveTargetPayload(req.body);
  if (typeof content !== "string" || content.trim().length === 0) {
    return res.status(400).json({
      error: "Provide non-empty Dockerfile or docker-compose.yml contents to remediate.",
    });
  }

  try {
    const remediation = await remediateConfiguration({
      targetType,
      source: content,
      findings: req.body?.findings,
    });

    attachRemediationToLatestOrCreate({
      targetType,
      targetName,
      beforeScan: remediation.beforeScan,
      afterScan: remediation.afterScan,
      engine: remediation.engine,
    });

    return res.json({
      targetType: remediation.targetType,
      engine: remediation.engine,
      fixedCode: remediation.fixedCode,
      explanations: remediation.explanations,
      beforeScore: remediation.beforeScore,
      afterScore: remediation.afterScore,
      scoreUplift: remediation.scoreUplift,
      beforeSummary: remediation.beforeSummary,
      afterSummary: remediation.afterSummary,
      remainingFindings: remediation.remainingFindings,
    });
  } catch (err) {
    const status = err.statusCode || 500;
    return res.status(status).json({ error: err.message || "Remediation failed." });
  }
});

router.get("/history", (req, res) => {
  const history = readAllScans();
  const analytics = getAnalytics();
  res.json({ history, analytics });
});

router.delete("/history", (req, res) => {
  clearHistory();
  res.json({ status: "cleared", history: [], analytics: getAnalytics() });
});

router.get("/history/export", (req, res) => {
  const format = String(req.query.format || "json").toLowerCase();
  if (format === "csv") {
    const csv = exportHistoryCsv();
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="cloudguard-benchmark-metrics.csv"',
    );
    return res.send(csv);
  }

  const payload = {
    exportedAt: new Date().toISOString(),
    benchmark: "CIS Docker Benchmark v1.6.0",
    analytics: getAnalytics(),
    scans: readAllScans(),
  };
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader(
    "Content-Disposition",
    'attachment; filename="cloudguard-security-report.json"',
  );
  return res.send(JSON.stringify(payload, null, 2));
});

module.exports = router;
