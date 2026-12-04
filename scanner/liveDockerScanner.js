const { performance } = require("perf_hooks");
const Docker = require("dockerode");
const { calculateComplianceMetrics } = require("./scoring");

const DANGEROUS_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "SYS_MODULE",
  "DAC_OVERRIDE",
  "SYS_RAWIO",
]);

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      const timer = setTimeout(() => {
        const err = new Error(`${label} timed out after ${ms}ms`);
        err.code = "ETIMEDOUT";
        reject(err);
      }, ms);
      timer.unref();
    }),
  ]);
}

function auditContainerInspect(info) {
  const name = (info.Name || info.Id || "unknown").replace(/^\//, "");
  const image = info.Config?.Image || "unknown";
  const hostCfg = info.HostConfig || {};
  const cfg = info.Config || {};
  const mounts = Array.isArray(info.Mounts) ? info.Mounts : [];
  const findings = [];

  const pushFinding = (id, cisRef, severity, title, detail, suggestion) => {
    findings.push({
      id,
      cisRef,
      severity,
      title,
      container: name,
      image,
      detail,
      suggestion,
      target: "live-container",
    });
  };

  if (hostCfg.Privileged === true) {
    pushFinding(
      "CIS-5.4",
      "CIS 5.4",
      "critical",
      "Container running in privileged mode",
      `Container "${name}" has HostConfig.Privileged=true.`,
      "Recreate container without --privileged.",
    );
  }

  const sockMount = mounts.find(
    (m) =>
      String(m.Source || "").includes("docker.sock") ||
      String(m.Destination || "").includes("docker.sock"),
  );
  if (sockMount) {
    pushFinding(
      "CIS-5.31",
      "CIS 5.31",
      "critical",
      "Docker socket mounted in running container",
      `Container "${name}" mounts ${sockMount.Source || "/var/run/docker.sock"}.`,
      "Remove the Docker socket mount or isolate via a scoped socket proxy.",
    );
  }

  if (String(hostCfg.NetworkMode || "").toLowerCase() === "host") {
    pushFinding(
      "CIS-5.9",
      "CIS 5.9",
      "high",
      "Container shares host network namespace",
      `Container "${name}" uses NetworkMode=host.`,
      "Attach the container to a dedicated bridge network instead of --network=host.",
    );
  }

  if (String(hostCfg.PidMode || "").toLowerCase() === "host") {
    pushFinding(
      "CIS-5.15",
      "CIS 5.15",
      "high",
      "Container shares host PID namespace",
      `Container "${name}" uses PidMode=host.`,
      "Remove --pid=host to isolate container processes.",
    );
  }

  const capAdd = Array.isArray(hostCfg.CapAdd) ? hostCfg.CapAdd : [];
  const riskyCaps = capAdd.filter((c) =>
    DANGEROUS_CAPS.has(String(c).toUpperCase().replace(/^CAP_/, "")),
  );
  if (riskyCaps.length > 0) {
    pushFinding(
      "CIS-5.3",
      "CIS 5.3",
      "critical",
      "Dangerous Linux capabilities granted at runtime",
      `Container "${name}" has CapAdd: ${riskyCaps.join(", ")}.`,
      "Drop all capabilities and remove dangerous CapAdd flags.",
    );
  }

  const capDrop = Array.isArray(hostCfg.CapDrop)
    ? hostCfg.CapDrop.map((c) => String(c).toUpperCase().replace(/^CAP_/, ""))
    : [];
  if (!capDrop.includes("ALL")) {
    pushFinding(
      "CIS-5.3b",
      "CIS 5.3",
      "medium",
      "Default capabilities not dropped",
      `Container "${name}" is not running with --cap-drop=ALL.`,
      "Run container with --cap-drop=ALL and add back only strictly required capabilities.",
    );
  }

  if (!hostCfg.ReadonlyRootfs) {
    pushFinding(
      "CIS-5.12",
      "CIS 5.12",
      "medium",
      "Root filesystem mounted read-write",
      `Container "${name}" lacks ReadonlyRootfs=true.`,
      "Enable --read-only and use tmpfs for ephemeral writes.",
    );
  }

  if (!hostCfg.Memory || hostCfg.Memory === 0) {
    pushFinding(
      "CIS-5.10",
      "CIS 5.10",
      "medium",
      "No runtime memory limit enforced",
      `Container "${name}" has Memory=0 (unbounded host RAM consumption).`,
      "Enforce a memory cap with --memory.",
    );
  }

  if (!hostCfg.NanoCpus && !hostCfg.CpuQuota && !hostCfg.CpuShares) {
    pushFinding(
      "CIS-5.11",
      "CIS 5.11",
      "medium",
      "No runtime CPU limit enforced",
      `Container "${name}" has no CPU quota, shares, or NanoCpus cap.`,
      "Enforce CPU limits with --cpus.",
    );
  }

  const secOpts = Array.isArray(hostCfg.SecurityOpt)
    ? hostCfg.SecurityOpt.map((s) => String(s).toLowerCase())
    : [];
  if (!secOpts.some((s) => s.includes("no-new-privileges"))) {
    pushFinding(
      "CIS-5.25",
      "CIS 5.25",
      "high",
      "no-new-privileges security option disabled",
      `Container "${name}" does not enforce no-new-privileges.`,
      "Run container with --security-opt=no-new-privileges:true.",
    );
  }

  const user = String(cfg.User || "").trim().toLowerCase();
  if (!user || /^(?:root|0)(?::(?:root|0))?$/.test(user)) {
    pushFinding(
      "CIS-4.1",
      "CIS 4.1",
      "high",
      "Running container process as root",
      `Container "${name}" runs as "${cfg.User || "root (default)"}".`,
      "Configure a non-root USER in the image or pass --user <uid>:<gid>.",
    );
  }

  const metrics = calculateComplianceMetrics(findings);
  return {
    id: (info.Id || "").slice(0, 12),
    name,
    image,
    state: info.State?.Status || "running",
    created: info.Created,
    ...metrics,
    findings,
  };
}

async function scanLiveContainers() {
  const start = performance.now();
  const docker = new Docker();

  try {
    await withTimeout(docker.ping(), 2500, "Docker daemon ping");
    const list = await withTimeout(
      docker.listContainers({ all: false }),
      4000,
      "Docker listContainers",
    );

    const containers = [];
    const allFindings = [];

    for (const entry of list) {
      const inspect = await withTimeout(
        docker.getContainer(entry.Id).inspect(),
        3000,
        `Inspect container ${entry.Id.slice(0, 12)}`,
      );
      const audited = auditContainerInspect(inspect);
      containers.push(audited);
      allFindings.push(...audited.findings);
    }

    const metrics = calculateComplianceMetrics(allFindings);
    const scanTimeMs = Number((performance.now() - start).toFixed(2));

    return {
      available: true,
      daemonStatus: "online",
      runningCount: containers.length,
      containers,
      findings: allFindings,
      ...metrics,
      scanTimeMs,
      scannedAt: new Date().toISOString(),
    };
  } catch (err) {
    const scanTimeMs = Number((performance.now() - start).toFixed(2));
    return {
      available: false,
      daemonStatus: "offline",
      message:
        "Docker daemon is offline or unreachable. Start Docker Desktop / dockerd to audit live containers.",
      errorDetail: err.message,
      runningCount: 0,
      containers: [],
      findings: [],
      benchmark: "CIS Docker Benchmark v1.6.0",
      score: null,
      grade: "N/A",
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
      scanTimeMs,
      scannedAt: new Date().toISOString(),
    };
  }
}

module.exports = {
  auditContainerInspect,
  scanLiveContainers,
};
