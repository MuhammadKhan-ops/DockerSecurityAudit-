const assert = require("assert");
const fs = require("fs");
const path = require("path");
const http = require("http");
const corsTestOrigin = "https://cloudguard-pages.example";
process.env.CORS_ORIGIN = corsTestOrigin;
const app = require("../server");
const {
  remediateDockerfileFallback,
  remediateComposeFallback,
} = require("../services/aiRemediator");

function request(baseUrl, method, urlPath, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = http.request(
      `${baseUrl}${urlPath}`,
      {
        method,
        headers: {
          "Content-Type": "application/json",
          ...(data ? { "Content-Length": Buffer.byteLength(data) } : {}),
          ...extraHeaders,
        },
      },
      (res) => {
        let raw = "";
        res.on("data", (chunk) => {
          raw += chunk;
        });
        res.on("end", () => {
          let parsed = raw;
          try {
            parsed = JSON.parse(raw);
          } catch {
            // Non-JSON response (e.g. CSV)
          }
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      },
    );
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

async function runVerification() {
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`CloudGuard AI test server listening at ${baseUrl}`);

  try {
    // 1. Health check
    const health = await request(baseUrl, "GET", "/api/health");
    assert.strictEqual(health.status, 200, "GET /api/health should return 200");
    assert.strictEqual(health.body.status, "ok");
    console.log("PASS: GET /api/health");

    // 2. Configured cross-origin API access
    const preflight = await request(baseUrl, "OPTIONS", "/api/scan", null, {
      Origin: corsTestOrigin,
      "Access-Control-Request-Method": "POST",
    });
    assert.strictEqual(preflight.status, 204);
    assert.strictEqual(preflight.headers["access-control-allow-origin"], corsTestOrigin);
    console.log("PASS: configured API CORS preflight");

    // 3. Static frontend and relative asset paths
    const homepage = await request(baseUrl, "GET", "/");
    assert.strictEqual(homepage.status, 200, "GET / should serve the frontend");
    assert.ok(homepage.body.includes('href="./styles.css"'));
    assert.ok(homepage.body.includes('src="./app.js"'));
    const stylesheet = await request(baseUrl, "GET", "/styles.css");
    assert.strictEqual(stylesheet.status, 200, "GET /styles.css should return 200");
    console.log("PASS: static frontend and relative assets");

    // 4. Scan vulnerable Dockerfile
    const vulnDockerfile = fs.readFileSync(
      path.join(__dirname, "..", "samples", "Dockerfile.vuln"),
      "utf8",
    );
    const dfScan = await request(baseUrl, "POST", "/api/scan", {
      targetType: "dockerfile",
      targetName: "samples/Dockerfile.vuln",
      content: vulnDockerfile,
    });
    assert.strictEqual(dfScan.status, 200, "Dockerfile scan should return 200");
    assert.ok(typeof dfScan.body.score === "number" && dfScan.body.score < 50);
    assert.ok(typeof dfScan.body.scanTimeMs === "number");

    const dfRuleIds = new Set(dfScan.body.findings.map((f) => f.id));
    for (const expected of [
      "CIS-4.1",
      "CIS-4.2",
      "CIS-4.10",
      "CIS-4.4",
      "CIS-4.8",
      "CIS-4.9",
      "CIS-4.6",
      "CIS-4.7",
      "CIS-4.11",
    ]) {
      assert.ok(dfRuleIds.has(expected), `Expected Dockerfile rule ${expected} to trigger`);
    }
    console.log(
      `PASS: POST /api/scan (Dockerfile) -> score=${dfScan.body.score}/100, findings=${dfScan.body.summary.total}, time=${dfScan.body.scanTimeMs}ms`,
    );

    // 5. Scan vulnerable docker-compose.yml
    const vulnCompose = fs.readFileSync(
      path.join(__dirname, "..", "samples", "docker-compose.vuln.yml"),
      "utf8",
    );
    const composeScan = await request(baseUrl, "POST", "/api/scan", {
      targetType: "compose",
      targetName: "samples/docker-compose.vuln.yml",
      content: vulnCompose,
    });
    assert.strictEqual(composeScan.status, 200, "Compose scan should return 200");
    assert.ok(typeof composeScan.body.score === "number" && composeScan.body.score < 50);

    const composeRuleIds = new Set(composeScan.body.findings.map((f) => f.id));
    for (const expected of [
      "CIS-5.4",
      "CIS-5.31",
      "CIS-5.9",
      "CIS-5.15",
      "CIS-5.3",
      "CIS-5.12",
      "CIS-5.10",
      "CIS-5.11",
      "CIS-5.25",
      "CIS-5.2",
      "CIS-5.1",
      "CIS-5.13",
    ]) {
      assert.ok(composeRuleIds.has(expected), `Expected Compose rule ${expected} to trigger`);
    }
    console.log(
      `PASS: POST /api/scan (Compose) -> score=${composeScan.body.score}/100, findings=${composeScan.body.summary.total}, time=${composeScan.body.scanTimeMs}ms`,
    );

    // 6. Remediate Dockerfile & assert afterScore > beforeScore
    const dfRemediate = await request(baseUrl, "POST", "/api/remediate", {
      targetType: "dockerfile",
      targetName: "samples/Dockerfile.vuln",
      content: vulnDockerfile,
      findings: dfScan.body.findings,
    });
    assert.strictEqual(dfRemediate.status, 200, "Dockerfile remediate should return 200");
    assert.ok(
      dfRemediate.body.afterScore > dfRemediate.body.beforeScore,
      `Expected Dockerfile afterScore (${dfRemediate.body.afterScore}) > beforeScore (${dfRemediate.body.beforeScore})`,
    );
    assert.ok(dfRemediate.body.fixedCode.length > 0);
    assert.ok(Array.isArray(dfRemediate.body.explanations) && dfRemediate.body.explanations.length > 0);
    console.log(
      `PASS: POST /api/remediate (Dockerfile) -> ${dfRemediate.body.beforeScore} -> ${dfRemediate.body.afterScore}/100 (engine=${dfRemediate.body.engine})`,
    );

    // 7. Remediate Compose & assert afterScore > beforeScore
    const composeRemediate = await request(baseUrl, "POST", "/api/remediate", {
      targetType: "compose",
      targetName: "samples/docker-compose.vuln.yml",
      content: vulnCompose,
      findings: composeScan.body.findings,
    });
    assert.strictEqual(composeRemediate.status, 200, "Compose remediate should return 200");
    assert.ok(
      composeRemediate.body.afterScore > composeRemediate.body.beforeScore,
      `Expected Compose afterScore (${composeRemediate.body.afterScore}) > beforeScore (${composeRemediate.body.beforeScore})`,
    );
    console.log(
      `PASS: POST /api/remediate (Compose) -> ${composeRemediate.body.beforeScore} -> ${composeRemediate.body.afterScore}/100 (engine=${composeRemediate.body.engine})`,
    );

    // 8. Additional edge-case regressions
    const emptyDf = await request(baseUrl, "POST", "/api/scan", {
      targetType: "dockerfile",
      content: "# comments only",
    });
    assert.strictEqual(emptyDf.status, 400);

    const missingUserCompose = await request(baseUrl, "POST", "/api/scan", {
      targetType: "compose",
      content: "services:\n  api:\n    image: alpine:3.20\n",
    });
    assert.strictEqual(missingUserCompose.status, 200);
    assert.ok(
      missingUserCompose.body.findings.some((finding) => finding.id === "CIS-5.2"),
      "Compose service without an explicit user should trigger CIS-5.2",
    );

    const permissionFix = remediateDockerfileFallback(
      "FROM alpine:3.20\nRUN chmod 777 /app\n",
    );
    assert.ok(permissionFix.fixedCode.includes("chmod 755"));
    assert.ok(!permissionFix.fixedCode.includes("$1755"));

    const missingUserFix = remediateComposeFallback(
      "services:\n  api:\n    image: alpine:3.20\n",
    );
    assert.ok(missingUserFix.fixedCode.includes("user: 10001:10001"));
    console.log("PASS: malformed Dockerfile, missing Compose user, and permission remediation edge cases");

    // 9. History & Research Exports
    const history = await request(baseUrl, "GET", "/api/history");
    assert.strictEqual(history.status, 200, "GET /api/history should return 200");
    assert.ok(Array.isArray(history.body.history) && history.body.history.length >= 2);
    assert.ok(typeof history.body.analytics?.totalScans === "number");
    console.log(`PASS: GET /api/history -> ${history.body.history.length} records`);

    const csvExport = await request(baseUrl, "GET", "/api/history/export?format=csv");
    assert.strictEqual(csvExport.status, 200);
    assert.ok(String(csvExport.body).includes("beforeScore,afterScore,uplift"));
    console.log("PASS: GET /api/history/export?format=csv");

    // 10. Live Docker Container Scan
    const liveScan = await request(baseUrl, "GET", "/api/containers/scan");
    assert.strictEqual(liveScan.status, 200, "GET /api/containers/scan should gracefully return 200");
    assert.ok(["online", "offline"].includes(liveScan.body.daemonStatus));
    console.log(
      `PASS: GET /api/containers/scan -> daemonStatus=${liveScan.body.daemonStatus}, runningCount=${liveScan.body.runningCount}`,
    );

    console.log("\nALL VERIFICATION CHECKS PASSED SUCCESSFULLY.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

runVerification().catch((err) => {
  console.error("VERIFICATION FAILED:", err);
  process.exit(1);
});
