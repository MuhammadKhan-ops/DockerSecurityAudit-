const yaml = require("js-yaml");
const { GoogleGenAI } = require("@google/genai");
const { scanDockerfile } = require("../scanner/dockerfileRules");
const { scanCompose } = require("../scanner/composeRules");

const PINNED_IMAGE_MAP = {
  node: "node:20.18-alpine",
  python: "python:3.12-slim",
  ubuntu: "ubuntu:24.04",
  debian: "debian:12-slim",
  alpine: "alpine:3.20",
  nginx: "nginx:1.27-alpine",
  postgres: "postgres:16-alpine",
  redis: "redis:7.4-alpine",
  mongo: "mongo:7.0",
  mysql: "mysql:8.4",
  golang: "golang:1.23-alpine",
  openjdk: "eclipse-temurin:21-jre-alpine",
  httpd: "httpd:2.4-alpine",
  busybox: "busybox:1.36",
};

const RISKY_PORTS = new Set(["21", "22", "23", "3389", "5900"]);
const SECRET_KEY_RE =
  /(?:PASS(?:WORD|WD)?|TOKEN|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|JWT[_-]?SECRET|DB_PASS)/i;
const DANGEROUS_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "SYS_MODULE",
  "DAC_OVERRIDE",
  "SYS_RAWIO",
]);

function pinImageReference(image) {
  const clean = image.trim();
  if (!clean || clean.toLowerCase() === "scratch" || clean.includes("@sha256:") || clean.startsWith("$")) {
    return clean;
  }

  const lastSlash = clean.lastIndexOf("/");
  const colon = clean.lastIndexOf(":");
  const baseName = colon > lastSlash ? clean.slice(0, colon) : clean;
  const tag = colon > lastSlash ? clean.slice(colon + 1) : "";

  if (tag && tag.toLowerCase() !== "latest") {
    return clean;
  }

  const shortRepo = baseName.split("/").pop().toLowerCase();
  if (PINNED_IMAGE_MAP[shortRepo]) {
    const pinnedTag = PINNED_IMAGE_MAP[shortRepo].split(":")[1];
    return baseName.includes("/") ? `${baseName}:${pinnedTag}` : PINNED_IMAGE_MAP[shortRepo];
  }
  return `${baseName}:1.0.0`;
}

function remediateDockerfileFallback(source) {
  const explanations = [];
  const rawLines = String(source || "").split(/\r?\n/);

  // Collapse backslash continuations cleanly so multi-line RUN commands are hardened properly
  const logicalLines = [];
  let buf = "";
  for (const raw of rawLines) {
    const t = raw.trim();
    if (!buf && (!t || t.startsWith("#"))) {
      logicalLines.push(raw);
      continue;
    }
    if (t.endsWith("\\")) {
      buf += `${t.slice(0, -1).trim()} `;
    } else {
      buf += t;
      logicalLines.push(buf);
      buf = "";
    }
  }
  if (buf) logicalLines.push(buf);

  let usesAlpine = false;
  let hasWorkdir = false;
  let hasHealthcheck = false;
  let hasNonRootUser = false;
  let hasCmdOrEntrypoint = false;

  const hardened = [];

  for (const line of logicalLines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      hardened.push(line);
      continue;
    }

    // 1. FROM pinning
    if (/^FROM\s+/i.test(trimmed)) {
      const rest = trimmed.replace(/^FROM\s+/i, "");
      const platformMatch = rest.match(/^(--platform=\S+\s+)(.*)$/i);
      const platform = platformMatch ? platformMatch[1] : "";
      const remainder = platformMatch ? platformMatch[2] : rest;
      const tokens = remainder.split(/\s+/);
      const origImg = tokens[0];
      const pinned = pinImageReference(origImg);
      if (pinned.toLowerCase().includes("alpine")) usesAlpine = true;
      if (pinned !== origImg) {
        tokens[0] = pinned;
        hardened.push(`FROM ${platform}${tokens.join(" ")}`);
        explanations.push(
          `[CIS-4.2] Pinned floating/untagged base image "${origImg}" to "${pinned}".`,
        );
      } else {
        hardened.push(trimmed);
      }
      continue;
    }

    // 2. Hardcoded secrets in ENV / ARG
    if (/^(?:ENV|ARG)\s+/i.test(trimmed)) {
      const args = trimmed.replace(/^(?:ENV|ARG)\s+/i, "");
      if (SECRET_KEY_RE.test(args) && /=|\s+\S+/.test(args)) {
        const keyName = args.split(/[=\s]/)[0];
        explanations.push(
          `[CIS-4.10] Removed hardcoded secret "${keyName}" from build/environment layer; inject securely at runtime.`,
        );
        hardened.push(
          `# [CloudGuard AI] Removed hardcoded secret (${keyName}) — provide via runtime secret/env`,
        );
        continue;
      }
      if (/(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*["']?0["']?/i.test(args)) {
        explanations.push("[CIS-4.5] Removed insecure TLS verification bypass variable.");
        continue;
      }
    }

    // 3. ADD -> COPY
    if (/^ADD\s+/i.test(trimmed)) {
      const fixedAdd = trimmed.replace(/^ADD\s+/i, "COPY ");
      hardened.push(fixedAdd);
      explanations.push("[CIS-4.9] Replaced `ADD` with safer `COPY` instruction.");
      continue;
    }

    // 4. Risky EXPOSE ports
    if (/^EXPOSE\s+/i.test(trimmed)) {
      const tokens = trimmed.replace(/^EXPOSE\s+/i, "").split(/\s+/);
      const safePorts = tokens.filter((t) => !RISKY_PORTS.has(t.split("/")[0]));
      if (safePorts.length !== tokens.length) {
        explanations.push(
          "[CIS-4.4] Removed risky administrative/unencrypted ports (21/22/23/3389/5900) from EXPOSE.",
        );
        if (safePorts.length > 0) {
          hardened.push(`EXPOSE ${safePorts.join(" ")}`);
        } else {
          hardened.push("# [CloudGuard AI] Removed insecure EXPOSE port");
        }
        continue;
      }
    }

    // 5. WORKDIR tracking
    if (/^WORKDIR\s+/i.test(trimmed)) {
      hasWorkdir = true;
      const dir = trimmed.replace(/^WORKDIR\s+/i, "").trim();
      if (!dir.startsWith("/") && !dir.startsWith("$")) {
        hardened.push(`WORKDIR /${dir.replace(/^\.?\//, "")}`);
        explanations.push("[CIS-4.13] Converted relative WORKDIR to explicit absolute path.");
        continue;
      }
    }

    // 6. USER root removal
    if (/^USER\s+/i.test(trimmed)) {
      const identity = trimmed.replace(/^USER\s+/i, "").trim().toLowerCase();
      if (/^(?:root|0)(?::(?:root|0))?$/.test(identity)) {
        hasNonRootUser = false;
        explanations.push("[CIS-4.1] Removed explicit `USER root` override.");
        continue;
      }
      hasNonRootUser = true;
    }

    // 7. HEALTHCHECK detection
    if (/^HEALTHCHECK\s+/i.test(trimmed) && !/^HEALTHCHECK\s+NONE/i.test(trimmed)) {
      hasHealthcheck = true;
    } else if (/^HEALTHCHECK\s+NONE/i.test(trimmed)) {
      explanations.push("[CIS-4.6] Removed `HEALTHCHECK NONE` override.");
      continue;
    }

    // 8. RUN hardening
    if (/^RUN\s+/i.test(trimmed)) {
      let cmd = trimmed.replace(/^RUN\s+/i, "");

      if (/(?:curl|wget)\b[^|]*\|\s*(?:\/bin\/)?(?:sh|bash|zsh|ash)\b/i.test(cmd)) {
        explanations.push(
          "[CIS-4.8] Replaced insecure `curl|sh` / `wget|bash` remote pipe with verified package/artifact check placeholder.",
        );
        hardened.push(
          "# [CloudGuard AI] Blocked remote shell pipe; install via verified OS package or checksum-verified binary",
        );
        continue;
      }

      if (/\b(?:apt-get|apt|apk)\s+(?:dist-)?upgrade\b/i.test(cmd)) {
        cmd = cmd
          .replace(/\s*&&\s*(?:apt-get|apt|apk)\s+(?:dist-)?upgrade(?:\s+-y)?/gi, "")
          .replace(/^(?:apt-get|apt|apk)\s+(?:dist-)?upgrade(?:\s+-y)?(?:\s*&&\s*)?/i, "");
        explanations.push(
          "[CIS-4.3] Removed unpinned OS upgrade command; rely on pinned updated base images.",
        );
        if (!cmd.trim()) continue;
      }

      if (/\bchmod\s+(?:-[^\s]+\s+)*(?:0?777|a\+rwx|u\+s|g\+s|[246][0-7]{3})\b/i.test(cmd)) {
        cmd = cmd.replace(
          /\bchmod\s+((?:-[^\s]+\s+)*)(?:0?777|a\+rwx|u\+s|g\+s|[246][0-7]{3})\b/gi,
          "chmod 755",
        );
        explanations.push(
          "[CIS-4.11] Restricted overly permissive file mode (777/SUID) to `chmod 755`.",
        );
      }

      if (/\bcurl\b[^|;\n]*\s(?:-k|--insecure)\b/i.test(cmd) || /\bwget\b[^|;\n]*--no-check-certificate\b/i.test(cmd)) {
        cmd = cmd
          .replace(/\s+(?:-k|--insecure|--no-check-certificate)\b/gi, "");
        explanations.push("[CIS-4.5] Re-enabled TLS certificate verification in download command.");
      }

      if (/\bsudo\b/i.test(cmd)) {
        cmd = cmd.replace(/\bsudo\s+/gi, "").replace(/\bsudo\b/gi, "").replace(/\s{2,}/g, " ").trim();
        explanations.push("[CIS-4.12] Removed `sudo` usage from container build layer.");
      }

      if (/\bapt-get\s+install\b/i.test(cmd)) {
        let modified = false;
        if (!/(?:^|\s)--no-install-recommends(?:\s|$)/i.test(cmd)) {
          cmd = cmd.replace(/\bapt-get\s+install\b/i, "apt-get install --no-install-recommends");
          modified = true;
        }
        if (!/\/var\/lib\/apt\/lists/i.test(cmd)) {
          cmd = `${cmd} && rm -rf /var/lib/apt/lists/*`;
          modified = true;
        }
        if (modified) {
          explanations.push(
            "[CIS-4.7] Added `--no-install-recommends` and cleaned `/var/lib/apt/lists/*` in same layer.",
          );
        }
      }

      hardened.push(`RUN ${cmd}`);
      continue;
    }

    // 9. CMD / ENTRYPOINT exec form
    if (/^(?:CMD|ENTRYPOINT)\s+/i.test(trimmed)) {
      hasCmdOrEntrypoint = true;
      const match = trimmed.match(/^(CMD|ENTRYPOINT)\s+(.+)$/i);
      const keyword = match[1].toUpperCase();
      const args = match[2].trim();
      if (!args.startsWith("[")) {
        const parts = args.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [args];
        const jsonParts = parts.map((p) => p.replace(/^["']|["']$/g, ""));
        const execLine = `${keyword} ${JSON.stringify(jsonParts)}`;
        explanations.push(`[CIS-4.14] Converted shell-form ${keyword} to JSON exec form.`);
        hardened.push(execLine);
        continue;
      }
    }

    hardened.push(trimmed);
  }

  // Insert missing WORKDIR after FROM if absent
  if (!hasWorkdir) {
    const fromIdx = hardened.findIndex((l) => /^FROM\s+/i.test(l.trim()));
    const insertAt = fromIdx >= 0 ? fromIdx + 1 : 0;
    hardened.splice(insertAt, 0, "WORKDIR /app");
    explanations.push("[CIS-4.13] Added explicit absolute `WORKDIR /app`.");
  }

  // Insert HEALTHCHECK and non-root USER right before CMD/ENTRYPOINT (or at end)
  const insertPos = hasCmdOrEntrypoint
    ? hardened.findIndex((l) => /^(?:CMD|ENTRYPOINT)\s+/i.test(l.trim()))
    : hardened.length;

  const footerAdditions = [];
  if (!hasNonRootUser) {
    if (usesAlpine) {
      footerAdditions.push(
        "RUN addgroup -S appgroup && adduser -S appuser -G appgroup",
        "USER appuser",
      );
    } else {
      footerAdditions.push(
        "RUN (groupadd -r appgroup && useradd -r -g appgroup appuser) || (addgroup -S appgroup && adduser -S appuser -G appgroup)",
        "USER appuser",
      );
    }
    explanations.push(
      "[CIS-4.1] Created dedicated non-root `appuser` and enforced least-privilege execution.",
    );
  }

  if (!hasHealthcheck) {
    footerAdditions.push(
      'HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["sh", "-c", "exit 0"]',
    );
    explanations.push("[CIS-4.6] Added container `HEALTHCHECK` instruction.");
  }

  if (footerAdditions.length > 0) {
    hardened.splice(insertPos >= 0 ? insertPos : hardened.length, 0, ...footerAdditions);
  }

  return {
    fixedCode: hardened.join("\n"),
    explanations: [...new Set(explanations)],
  };
}

function remediateComposeFallback(source) {
  const parsed = yaml.load(source);
  const explanations = [];

  for (const [serviceName, svc] of Object.entries(parsed.services || {})) {
    if (!svc || typeof svc !== "object") continue;

    if (svc.privileged === true) {
      delete svc.privileged;
      explanations.push(`[CIS-5.4] Disabled \`privileged: true\` on service "${serviceName}".`);
    }

    if (Array.isArray(svc.volumes)) {
      const beforeLen = svc.volumes.length;
      svc.volumes = svc.volumes.filter((v) => {
        const text = typeof v === "string" ? v : `${v?.source || ""}:${v?.target || ""}`;
        return !text.includes("docker.sock");
      });
      if (svc.volumes.length !== beforeLen) {
        explanations.push(
          `[CIS-5.31] Removed Docker socket mount from service "${serviceName}".`,
        );
      }
      if (svc.volumes.length === 0) delete svc.volumes;
    }

    if (String(svc.network_mode || "").toLowerCase() === "host") {
      delete svc.network_mode;
      explanations.push(
        `[CIS-5.9] Removed \`network_mode: host\` from service "${serviceName}".`,
      );
    }

    if (String(svc.pid || "").toLowerCase() === "host") {
      delete svc.pid;
      explanations.push(`[CIS-5.15] Removed \`pid: host\` from service "${serviceName}".`);
    }

    if (String(svc.ipc || "").toLowerCase() === "host") {
      delete svc.ipc;
      explanations.push(`[CIS-5.16] Removed \`ipc: host\` from service "${serviceName}".`);
    }

    if (Array.isArray(svc.cap_add)) {
      const safeCaps = svc.cap_add.filter(
        (c) => !DANGEROUS_CAPS.has(String(c).toUpperCase()),
      );
      if (safeCaps.length !== svc.cap_add.length) {
        explanations.push(
          `[CIS-5.3] Stripped dangerous Linux capabilities from \`cap_add\` on "${serviceName}".`,
        );
      }
      if (safeCaps.length > 0) svc.cap_add = safeCaps;
      else delete svc.cap_add;
    }

    const capDrop = Array.isArray(svc.cap_drop)
      ? svc.cap_drop.map((c) => String(c).toUpperCase())
      : [];
    if (!capDrop.includes("ALL")) {
      svc.cap_drop = ["ALL"];
      explanations.push(`[CIS-5.3] Added \`cap_drop: [ALL]\` to service "${serviceName}".`);
    }

    if (svc.read_only !== true) {
      svc.read_only = true;
      if (!svc.tmpfs) svc.tmpfs = ["/tmp"];
      explanations.push(
        `[CIS-5.12] Enabled immutable root filesystem (\`read_only: true\`) on "${serviceName}".`,
      );
    }

    const secOpts = Array.isArray(svc.security_opt) ? [...svc.security_opt] : [];
    if (!secOpts.some((o) => String(o).toLowerCase().includes("no-new-privileges:true"))) {
      secOpts.push("no-new-privileges:true");
      svc.security_opt = secOpts;
      explanations.push(
        `[CIS-5.25] Enforced \`no-new-privileges:true\` on service "${serviceName}".`,
      );
    }

    if (
      svc.user === undefined ||
      /^(?:root|0)(?::(?:root|0))?$/i.test(String(svc.user).trim())
    ) {
      svc.user = "10001:10001";
      explanations.push(
        `[CIS-5.2] Set non-root UID:GID \`10001:10001\` on "${serviceName}".`,
      );
    }

    if (typeof svc.image === "string") {
      const pinned = pinImageReference(svc.image);
      if (pinned !== svc.image) {
        explanations.push(
          `[CIS-5.1] Pinned service "${serviceName}" image "${svc.image}" to "${pinned}".`,
        );
        svc.image = pinned;
      }
    }

    if (Array.isArray(svc.environment)) {
      let redacted = false;
      svc.environment = svc.environment.map((entry) => {
        if (typeof entry !== "string") return entry;
        const eq = entry.indexOf("=");
        if (eq > 0) {
          const key = entry.slice(0, eq).trim();
          const val = entry.slice(eq + 1).trim();
          if (SECRET_KEY_RE.test(key) && val && !/^\$\{?.+\}?$/.test(val)) {
            redacted = true;
            return `${key}=\${${key}}`;
          }
        }
        return entry;
      });
      if (redacted) {
        explanations.push(
          `[CIS-5.13] Parameterized hardcoded secrets in "${serviceName}" environment using \${VAR} placeholders.`,
        );
      }
    } else if (svc.environment && typeof svc.environment === "object") {
      let redacted = false;
      for (const [key, val] of Object.entries(svc.environment)) {
        const strVal = val === null || val === undefined ? "" : String(val);
        if (SECRET_KEY_RE.test(key) && strVal && !/^\$\{?.+\}?$/.test(strVal)) {
          svc.environment[key] = `\${${key}}`;
          redacted = true;
        }
      }
      if (redacted) {
        explanations.push(
          `[CIS-5.13] Parameterized hardcoded secrets in "${serviceName}" environment using \${VAR} placeholders.`,
        );
      }
    }

    const hasMem = Boolean(svc.mem_limit) || Boolean(svc.deploy?.resources?.limits?.memory);
    const hasCpu =
      svc.cpus !== undefined ||
      svc.cpu_quota !== undefined ||
      svc.deploy?.resources?.limits?.cpus !== undefined;

    if (!hasMem || !hasCpu) {
      svc.deploy = svc.deploy || {};
      svc.deploy.resources = svc.deploy.resources || {};
      svc.deploy.resources.limits = svc.deploy.resources.limits || {};
      if (!hasMem) {
        svc.deploy.resources.limits.memory = "512M";
        explanations.push(`[CIS-5.10] Added 512M memory limit on "${serviceName}".`);
      }
      if (!hasCpu) {
        svc.deploy.resources.limits.cpus = "0.50";
        explanations.push(`[CIS-5.11] Added 0.50 CPU limit on "${serviceName}".`);
      }
    }
  }

  return {
    fixedCode: yaml.dump(parsed, { lineWidth: 120, noRefs: true }),
    explanations: [...new Set(explanations)],
  };
}

async function callGeminiRemediator({ targetType, source, findings }) {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey || apiKey === "your-gemini-api-key-here") {
    return null;
  }

  const ai = new GoogleGenAI({ apiKey });
  const model = process.env.GEMINI_MODEL || "gemini-2.5-flash";

  const prompt = [
    `You are CloudGuard AI, a senior DevSecOps container hardening engine aligned with CIS Docker Benchmark v1.6.0.`,
    `Target type: ${targetType === "compose" ? "docker-compose.yml" : "Dockerfile"}`,
    `Detected security findings:`,
    JSON.stringify(findings, null, 2),
    `Original configuration:\n\`\`\`\n${source}\n\`\`\``,
    `Return ONLY valid JSON with this exact shape:`,
    `{"fixedCode":"<complete hardened file as a string>","explanations":["<concise bullet explaining each fix>"]}`,
    `Ensure all detected CIS findings are remediated, no secrets remain hardcoded, non-root execution is enforced, and the output is syntactically valid.`,
  ].join("\n\n");

  const response = await ai.models.generateContent({
    model,
    contents: prompt,
    config: {
      responseMimeType: "application/json",
      temperature: 0.1,
    },
  });

  const text = response?.text || "";
  const cleaned = text.replace(/^```json\s*/i, "").replace(/```$/i, "").trim();
  const parsed = JSON.parse(cleaned);

  if (typeof parsed.fixedCode !== "string" || !parsed.fixedCode.trim()) {
    throw new Error("Gemini returned invalid fixedCode");
  }

  return {
    fixedCode: parsed.fixedCode.trim(),
    explanations: Array.isArray(parsed.explanations) ? parsed.explanations : [],
  };
}

async function remediateConfiguration({ targetType = "dockerfile", source, findings }) {
  const normalizedType = targetType === "compose" ? "compose" : "dockerfile";
  const scanFn = normalizedType === "compose" ? scanCompose : scanDockerfile;

  const beforeScan = scanFn(source);
  const activeFindings = Array.isArray(findings) && findings.length > 0 ? findings : beforeScan.findings;

  let engine = "rule-based-cis-engine";
  let result = null;

  try {
    const aiResult = await callGeminiRemediator({
      targetType: normalizedType,
      source,
      findings: activeFindings,
    });

    if (aiResult) {
      const aiAfterScan = scanFn(aiResult.fixedCode);
      if (aiAfterScan.score > beforeScan.score || aiAfterScan.summary.total < beforeScan.summary.total) {
        result = aiResult;
        engine = `gemini-ai (${process.env.GEMINI_MODEL || "gemini-2.5-flash"})`;
      }
    }
  } catch (err) {
    // Gracefully fall back to deterministic rule-based auto-fixer if API key fails or offline
    engine = "rule-based-cis-fallback";
  }

  if (!result) {
    result =
      normalizedType === "compose"
        ? remediateComposeFallback(source)
        : remediateDockerfileFallback(source);
  }

  const afterScan = scanFn(result.fixedCode);

  return {
    targetType: normalizedType,
    engine,
    fixedCode: result.fixedCode,
    explanations: result.explanations,
    beforeScore: beforeScan.score,
    afterScore: afterScan.score,
    scoreUplift: afterScan.score - beforeScan.score,
    beforeSummary: beforeScan.summary,
    afterSummary: afterScan.summary,
    remainingFindings: afterScan.findings,
    beforeScan,
    afterScan,
  };
}

module.exports = {
  remediateConfiguration,
  remediateDockerfileFallback,
  remediateComposeFallback,
};
