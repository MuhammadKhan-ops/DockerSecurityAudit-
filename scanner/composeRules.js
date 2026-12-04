const { performance } = require("perf_hooks");
const yaml = require("js-yaml");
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

const SECRET_KEY_RE =
  /(?:PASS(?:WORD|WD)?|TOKEN|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|JWT[_-]?SECRET|DB_PASS)/i;

function findServiceLine(rawLines, serviceName, fieldHint) {
  const svcRegex = new RegExp(`^\\s{2,}${escapeRegex(serviceName)}\\s*:`);
  const svcIdx = rawLines.findIndex((line) => svcRegex.test(line));
  if (svcIdx === -1) return 1;
  if (!fieldHint) return svcIdx + 1;

  const fieldRegex = new RegExp(`^\\s{4,}${escapeRegex(fieldHint)}\\s*:`);
  for (let i = svcIdx + 1; i < rawLines.length; i += 1) {
    if (/^\s{2}[A-Za-z0-9_.-]+\s*:/.test(rawLines[i])) break;
    if (fieldRegex.test(rawLines[i])) return i + 1;
  }
  return svcIdx + 1;
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function makeComposeFinding(rule, serviceName, line, detail) {
  return {
    id: rule.id,
    cisRef: rule.cisRef,
    severity: rule.severity,
    title: rule.title,
    service: serviceName,
    line,
    detail,
    suggestion: rule.suggestion,
    target: "compose",
  };
}

function extractVolumes(volumes) {
  if (!Array.isArray(volumes)) return [];
  return volumes.map((v) => {
    if (typeof v === "string") return v;
    if (v && typeof v === "object") {
      return `${v.source || ""}:${v.target || ""}`;
    }
    return "";
  });
}

function extractEnvPairs(environment) {
  const pairs = [];
  if (Array.isArray(environment)) {
    for (const entry of environment) {
      if (typeof entry !== "string") continue;
      const eq = entry.indexOf("=");
      if (eq > 0) {
        pairs.push({
          key: entry.slice(0, eq).trim(),
          value: entry.slice(eq + 1).trim(),
        });
      }
    }
  } else if (environment && typeof environment === "object") {
    for (const [key, val] of Object.entries(environment)) {
      pairs.push({
        key,
        value: val === null || val === undefined ? "" : String(val),
      });
    }
  }
  return pairs;
}

const COMPOSE_RULES = [
  {
    id: "CIS-5.4",
    cisRef: "CIS 5.4",
    severity: "critical",
    title: "Privileged container mode enabled",
    suggestion:
      "Remove `privileged: true` and grant only minimal, explicit Linux capabilities if strictly required.",
    check(serviceName, svc, rawLines) {
      if (svc.privileged === true) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "privileged"),
            `Service "${serviceName}" sets privileged: true, granting full host kernel access.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.31",
    cisRef: "CIS 5.31",
    severity: "critical",
    title: "Docker socket mounted inside container",
    suggestion:
      "Remove `/var/run/docker.sock` volume mount; exposing the Docker socket enables trivial container escape and root host takeover.",
    check(serviceName, svc, rawLines) {
      const mounts = extractVolumes(svc.volumes);
      const sockMount = mounts.find((m) => m.includes("docker.sock"));
      if (sockMount) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "volumes"),
            `Service "${serviceName}" mounts Docker socket (${sockMount}).`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.9",
    cisRef: "CIS 5.9",
    severity: "high",
    title: "Host network namespace shared (network_mode: host)",
    suggestion:
      "Remove `network_mode: host` and use isolated user-defined bridge networks with explicit port mappings.",
    check(serviceName, svc, rawLines) {
      if (String(svc.network_mode || "").toLowerCase() === "host") {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "network_mode"),
            `Service "${serviceName}" uses network_mode: host, bypassing container network isolation.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.15",
    cisRef: "CIS 5.15",
    severity: "high",
    title: "Host PID namespace shared (pid: host)",
    suggestion:
      "Remove `pid: host` so container processes cannot inspect or signal processes running on the host.",
    check(serviceName, svc, rawLines) {
      if (String(svc.pid || "").toLowerCase() === "host") {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "pid"),
            `Service "${serviceName}" sets pid: host.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.16",
    cisRef: "CIS 5.16",
    severity: "high",
    title: "Host IPC namespace shared (ipc: host)",
    suggestion: "Remove `ipc: host` to isolate shared memory segments from the host.",
    check(serviceName, svc, rawLines) {
      if (String(svc.ipc || "").toLowerCase() === "host") {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "ipc"),
            `Service "${serviceName}" sets ipc: host.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.3",
    cisRef: "CIS 5.3",
    severity: "critical",
    title: "Dangerous Linux capabilities added (cap_add)",
    suggestion:
      "Remove dangerous capabilities such as ALL, SYS_ADMIN, NET_ADMIN, and SYS_PTRACE from `cap_add`.",
    check(serviceName, svc, rawLines) {
      const caps = Array.isArray(svc.cap_add) ? svc.cap_add : [];
      const risky = caps.filter((c) => DANGEROUS_CAPS.has(String(c).toUpperCase()));
      if (risky.length > 0) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "cap_add"),
            `Service "${serviceName}" adds dangerous capabilities: ${risky.join(", ")}.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.3b",
    cisRef: "CIS 5.3",
    severity: "medium",
    title: "Linux capabilities not dropped (missing cap_drop: ALL)",
    suggestion:
      "Add `cap_drop: [ALL]` and only re-enable specific non-privileged capabilities if needed.",
    check(serviceName, svc, rawLines) {
      const dropped = Array.isArray(svc.cap_drop)
        ? svc.cap_drop.map((c) => String(c).toUpperCase())
        : [];
      if (!dropped.includes("ALL")) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" does not drop all default capabilities with cap_drop: [ALL].`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.12",
    cisRef: "CIS 5.12",
    severity: "medium",
    title: "Container root filesystem is writable",
    suggestion:
      "Set `read_only: true` on the service and mount `tmpfs` for ephemeral writable directories like `/tmp`.",
    check(serviceName, svc, rawLines) {
      if (svc.read_only !== true) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" lacks read_only: true.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.10",
    cisRef: "CIS 5.10",
    severity: "medium",
    title: "Missing memory resource limit",
    suggestion:
      "Configure `mem_limit` or `deploy.resources.limits.memory` to prevent memory exhaustion DoS.",
    check(serviceName, svc, rawLines) {
      const hasMem =
        Boolean(svc.mem_limit) ||
        Boolean(svc.deploy?.resources?.limits?.memory);
      if (!hasMem) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" has no memory limit configured.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.11",
    cisRef: "CIS 5.11",
    severity: "medium",
    title: "Missing CPU resource limit",
    suggestion:
      "Configure `cpus` or `deploy.resources.limits.cpus` to prevent CPU starvation of co-located services.",
    check(serviceName, svc, rawLines) {
      const hasCpu =
        svc.cpus !== undefined ||
        svc.cpu_quota !== undefined ||
        svc.deploy?.resources?.limits?.cpus !== undefined;
      if (!hasCpu) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" has no CPU quota/limit configured.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.25",
    cisRef: "CIS 5.25",
    severity: "high",
    title: "Privilege escalation not restricted (no-new-privileges)",
    suggestion:
      "Add `security_opt: ['no-new-privileges:true']` to block setuid/setgid privilege escalation.",
    check(serviceName, svc, rawLines) {
      const opts = Array.isArray(svc.security_opt)
        ? svc.security_opt.map((o) => String(o).toLowerCase())
        : [];
      const hasNoNewPriv = opts.some((o) => o.includes("no-new-privileges:true"));
      if (!hasNoNewPriv) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" does not enforce no-new-privileges:true in security_opt.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.2",
    cisRef: "CIS 5.2 / 4.1",
    severity: "high",
    title: "Service configured to run as root user",
    suggestion: "Set `user` to a non-root UID:GID (e.g. `10001:10001`).",
    check(serviceName, svc, rawLines) {
      if (svc.user === undefined) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName),
            `Service "${serviceName}" does not explicitly set a non-root user.`,
          ),
        ];
      }
      const u = String(svc.user).trim().toLowerCase();
      if (/^(?:root|0)(?::(?:root|0))?$/.test(u)) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "user"),
            `Service "${serviceName}" explicitly sets user: "${svc.user}".`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.1",
    cisRef: "CIS 4.2",
    severity: "high",
    title: "Service image uses :latest or untagged image",
    suggestion: "Pin the service `image` to an immutable version tag or SHA256 digest.",
    check(serviceName, svc, rawLines) {
      if (!svc.image || typeof svc.image !== "string") return [];
      const img = svc.image.trim();
      if (img.includes("@sha256:") || img.startsWith("$")) return [];
      const lastSlash = img.lastIndexOf("/");
      const colon = img.lastIndexOf(":");
      const tag = colon > lastSlash ? img.slice(colon + 1) : "";
      if (!tag || tag.toLowerCase() === "latest") {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "image"),
            `Service "${serviceName}" image "${img}" uses ${tag ? ":latest" : "no explicit tag"}.`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-5.13",
    cisRef: "CIS 4.10",
    severity: "critical",
    title: "Hardcoded secret in Compose environment",
    suggestion:
      "Replace hardcoded secrets with `${ENV_VAR}` references, `.env` files excluded from VCS, or Docker secrets.",
    check(serviceName, svc, rawLines) {
      const pairs = extractEnvPairs(svc.environment);
      const leaked = pairs.filter(
        ({ key, value }) =>
          SECRET_KEY_RE.test(key) &&
          value.length > 0 &&
          !/^\$\{?.+\}?$/.test(value),
      );
      if (leaked.length > 0) {
        return [
          makeComposeFinding(
            this,
            serviceName,
            findServiceLine(rawLines, serviceName, "environment"),
            `Service "${serviceName}" contains hardcoded secret(s) in environment: ${leaked
              .map((l) => l.key)
              .join(", ")}.`,
          ),
        ];
      }
      return [];
    },
  },
];

function scanCompose(source) {
  const start = performance.now();
  let parsed;
  try {
    parsed = yaml.load(source);
  } catch (err) {
    const error = new Error(`Invalid docker-compose YAML: ${err.message}`);
    error.statusCode = 400;
    throw error;
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    !parsed.services ||
    typeof parsed.services !== "object" ||
    Array.isArray(parsed.services)
  ) {
    const error = new Error("docker-compose.yml must contain a valid top-level `services` mapping.");
    error.statusCode = 400;
    throw error;
  }

  const rawLines = String(source).split(/\r?\n/);
  const findings = [];
  const serviceNames = Object.keys(parsed.services);

  for (const serviceName of serviceNames) {
    const svc = parsed.services[serviceName];
    if (!svc || typeof svc !== "object") continue;
    for (const rule of COMPOSE_RULES) {
      findings.push(...rule.check(serviceName, svc, rawLines));
    }
  }

  const metrics = calculateComplianceMetrics(findings);
  const scanTimeMs = Number((performance.now() - start).toFixed(2));

  return {
    targetType: "compose",
    servicesScanned: serviceNames,
    rulesEvaluated: COMPOSE_RULES.length * serviceNames.length,
    findings,
    ...metrics,
    scanTimeMs,
    scannedAt: new Date().toISOString(),
  };
}

module.exports = {
  COMPOSE_RULES,
  scanCompose,
};
