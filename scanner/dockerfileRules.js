const { performance } = require("perf_hooks");
const { calculateComplianceMetrics } = require("./scoring");

const RISKY_PORTS = new Set(["21", "22", "23", "3389", "5900"]);
const SECRET_KEY_RE =
  /(?:PASS(?:WORD|WD)?|TOKEN|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?KEY|CREDENTIALS?|JWT[_-]?SECRET|DB_PASS)/i;

/**
 * Parses a Dockerfile into logical instructions while preserving starting line
 * numbers across backslash line continuations.
 */
function parseDockerfileInstructions(source) {
  const rawLines = String(source || "").split(/\r?\n/);
  const instructions = [];
  let buffer = "";
  let startLine = null;

  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = rawLines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) {
      if (!buffer) continue;
      // Comment inside a multiline continuation shouldn't break the buffer
      continue;
    }

    if (startLine === null) {
      startLine = i + 1;
    }

    if (trimmed.endsWith("\\")) {
      buffer += `${trimmed.slice(0, -1).trim()} `;
    } else {
      buffer += trimmed;
      const match = buffer.match(/^([A-Za-z]+)\s*(.*)$/);
      if (match) {
        instructions.push({
          instruction: match[1].toUpperCase(),
          args: match[2].trim(),
          text: buffer.trim(),
          number: startLine,
        });
      }
      buffer = "";
      startLine = null;
    }
  }

  if (buffer) {
    const match = buffer.match(/^([A-Za-z]+)\s*(.*)$/);
    if (match) {
      instructions.push({
        instruction: match[1].toUpperCase(),
        args: match[2].trim(),
        text: buffer.trim(),
        number: startLine || rawLines.length,
      });
    }
  }

  return instructions;
}

function makeFinding(rule, line, detail) {
  return {
    id: rule.id,
    cisRef: rule.cisRef,
    severity: rule.severity,
    title: rule.title,
    line: line ? line.number : 1,
    detail: detail || (line ? line.text : ""),
    suggestion: rule.suggestion,
    target: "dockerfile",
  };
}

const DOCKERFILE_RULES = [
  {
    id: "CIS-4.1",
    cisRef: "CIS 4.1",
    severity: "high",
    title: "Container runs as root or lacks non-root USER",
    suggestion:
      "Create a dedicated unprivileged user/group (e.g. groupadd/useradd or addgroup/adduser) and switch to it with USER in the final build stage.",
    check(instructions) {
      const lastFromIdx = instructions.reduce(
        (idx, inst, i) => (inst.instruction === "FROM" ? i : idx),
        -1,
      );
      const finalStage =
        lastFromIdx >= 0 ? instructions.slice(lastFromIdx + 1) : instructions;
      const userInsts = finalStage.filter((i) => i.instruction === "USER");

      if (userInsts.length === 0) {
        return [
          makeFinding(
            this,
            instructions[lastFromIdx] || instructions[0],
            "No USER instruction found in the final build stage; container defaults to root (UID 0).",
          ),
        ];
      }

      const lastUser = userInsts[userInsts.length - 1];
      const identity = lastUser.args.split(/\s+/)[0].toLowerCase();
      if (/^(?:root|0)(?::(?:root|0))?$/.test(identity)) {
        return [
          makeFinding(
            this,
            lastUser,
            `Final USER instruction explicitly runs as privileged identity: "${lastUser.text}".`,
          ),
        ];
      }
      return [];
    },
  },
  {
    id: "CIS-4.2",
    cisRef: "CIS 4.2",
    severity: "high",
    title: "Floating :latest or untagged base image",
    suggestion:
      "Pin the base image in FROM to an immutable version tag (e.g. node:20.18-alpine) or a SHA256 digest.",
    check(instructions) {
      const stageAliases = new Set();
      const findings = [];

      for (const inst of instructions) {
        if (inst.instruction !== "FROM") continue;
        const cleanArgs = inst.args.replace(/^--platform=\S+\s+/i, "");
        const parts = cleanArgs.split(/\s+/);
        const image = parts[0] || "";
        const asIdx = parts.findIndex((p) => p.toUpperCase() === "AS");
        if (asIdx !== -1 && parts[asIdx + 1]) {
          stageAliases.add(parts[asIdx + 1].toLowerCase());
        }

        const lowerImg = image.toLowerCase();
        if (
          !image ||
          lowerImg === "scratch" ||
          image.includes("@sha256:") ||
          stageAliases.has(lowerImg) ||
          image.startsWith("$")
        ) {
          continue;
        }

        const lastSlash = image.lastIndexOf("/");
        const colon = image.lastIndexOf(":");
        const tag = colon > lastSlash ? image.slice(colon + 1) : "";
        if (!tag || tag.toLowerCase() === "latest") {
          findings.push(
            makeFinding(
              this,
              inst,
              `Base image "${image}" uses ${tag ? ":latest" : "no explicit version tag"}.`,
            ),
          );
        }
      }
      return findings;
    },
  },
  {
    id: "CIS-4.10",
    cisRef: "CIS 4.10",
    severity: "critical",
    title: "Hardcoded secret or credential in ENV/ARG",
    suggestion:
      "Remove plaintext secrets from ENV and ARG; use Docker BuildKit --mount=type=secret or inject credentials securely at runtime.",
    check(instructions) {
      return instructions
        .filter((i) => i.instruction === "ENV" || i.instruction === "ARG")
        .filter((i) => {
          const pairs = i.args.match(/[A-Za-z_][A-Za-z0-9_]*\s*(?:=|\s|$)/g) || [i.args];
          return pairs.some((p) => SECRET_KEY_RE.test(p)) && /=|\s+\S+/.test(i.args);
        })
        .map((inst) =>
          makeFinding(
            this,
            inst,
            `Sensitive key detected in build/environment instruction: "${inst.text}".`,
          ),
        );
    },
  },
  {
    id: "CIS-4.4",
    cisRef: "CIS 4.4 / Network",
    severity: "critical",
    title: "Risky administrative or unencrypted port exposed",
    suggestion:
      "Do not expose SSH (22), Telnet (23), FTP (21), RDP (3389), or VNC (5900) inside containers; use docker exec or an external bastion.",
    check(instructions) {
      const findings = [];
      for (const inst of instructions) {
        if (inst.instruction !== "EXPOSE") continue;
        const tokens = inst.args.split(/\s+/);
        const flagged = tokens.filter((tok) => {
          const port = tok.split("/")[0].trim();
          return RISKY_PORTS.has(port);
        });
        if (flagged.length > 0) {
          findings.push(
            makeFinding(
              this,
              inst,
              `High-risk port(s) exposed (${flagged.join(", ")}): "${inst.text}".`,
            ),
          );
        }
      }
      return findings;
    },
  },
  {
    id: "CIS-4.8",
    cisRef: "CIS 4.8",
    severity: "critical",
    title: "Remote script piped directly into shell",
    suggestion:
      "Avoid curl|sh or wget|bash; download artifacts, verify SHA256 checksums or GPG signatures, and then execute.",
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            i.instruction === "RUN" &&
            /(?:curl|wget)\b[^|]*\|\s*(?:\/bin\/)?(?:sh|bash|zsh|ash)\b/i.test(i.args),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.9",
    cisRef: "CIS 4.9",
    severity: "medium",
    title: "ADD used instead of COPY",
    suggestion:
      "Replace ADD with COPY for local files and directories to prevent unexpected remote fetches or implicit archive extraction.",
    check(instructions) {
      return instructions
        .filter((i) => i.instruction === "ADD")
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.6",
    cisRef: "CIS 4.6",
    severity: "medium",
    title: "Missing HEALTHCHECK instruction",
    suggestion:
      "Add a HEALTHCHECK instruction (e.g. HEALTHCHECK --interval=30s --timeout=5s CMD ...) so orchestrators can verify container liveness.",
    check(instructions) {
      const hasHealthcheck = instructions.some(
        (i) => i.instruction === "HEALTHCHECK" && !/^NONE$/i.test(i.args),
      );
      if (hasHealthcheck) return [];
      return [
        makeFinding(
          this,
          instructions[instructions.length - 1] || instructions[0],
          "No active HEALTHCHECK instruction defined in Dockerfile.",
        ),
      ];
    },
  },
  {
    id: "CIS-4.7",
    cisRef: "CIS 4.7",
    severity: "low",
    title: "apt-get install missing --no-install-recommends or cache cleanup",
    suggestion:
      "Use `apt-get install -y --no-install-recommends` and remove `/var/lib/apt/lists/*` in the same RUN layer to shrink image attack surface.",
    check(instructions) {
      return instructions
        .filter((i) => i.instruction === "RUN" && /\bapt-get\s+install\b/i.test(i.args))
        .filter(
          (i) =>
            !/(?:^|\s)--no-install-recommends(?:\s|$)/i.test(i.args) ||
            !/\/var\/lib\/apt\/lists/i.test(i.args),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.11",
    cisRef: "CIS 4.11",
    severity: "high",
    title: "Overly permissive file permissions (chmod 777 / SUID)",
    suggestion:
      "Apply least-privilege permissions (e.g. chmod 755 for executables, 644 for configs) and avoid world-writable or setuid bits.",
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            i.instruction === "RUN" &&
            (/\bchmod\s+(?:-[^\s]+\s+)*(?:0?777|a\+rwx)\b/i.test(i.args) ||
              /\bchmod\s+(?:-[^\s]+\s+)*(?:u\+s|g\+s|[246][0-7]{3})\b/i.test(i.args)),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.3",
    cisRef: "CIS 4.3",
    severity: "medium",
    title: "Unpinned OS upgrade (apt-get upgrade / dist-upgrade)",
    suggestion:
      "Avoid `apt-get upgrade` or `apk upgrade` inside Dockerfiles; rebuild from an updated pinned base image instead.",
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            i.instruction === "RUN" &&
            /\b(?:apt-get|apt|apk)\s+(?:dist-)?upgrade\b/i.test(i.args),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.5",
    cisRef: "CIS 4.5",
    severity: "high",
    title: "TLS/SSL certificate verification disabled",
    suggestion:
      "Remove --insecure, -k, --no-check-certificate, or NODE_TLS_REJECT_UNAUTHORIZED=0 so downloads and API calls validate TLS certificates.",
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            (i.instruction === "RUN" &&
              (/\bcurl\b[^|;\n]*\s(?:-k|--insecure)\b/i.test(i.args) ||
                /\bwget\b[^|;\n]*--no-check-certificate\b/i.test(i.args))) ||
            ((i.instruction === "ENV" || i.instruction === "ARG") &&
              /(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*["']?0["']?/i.test(
                i.args,
              )),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.12",
    cisRef: "CIS 4.12",
    severity: "medium",
    title: "sudo installed or executed inside container",
    suggestion:
      "Do not install or use sudo inside containers; perform privileged build steps before switching to a non-root USER.",
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            i.instruction === "RUN" &&
            (/\bsudo\b/i.test(i.args) || /\binstall\b[^&\n;]*\bsudo\b/i.test(i.args)),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
  {
    id: "CIS-4.13",
    cisRef: "CIS 4.13",
    severity: "low",
    title: "Missing explicit absolute WORKDIR",
    suggestion:
      "Set an explicit absolute WORKDIR (e.g. WORKDIR /app) rather than relying on the root directory or relative paths.",
    check(instructions) {
      const workdirs = instructions.filter((i) => i.instruction === "WORKDIR");
      if (workdirs.length === 0) {
        return [
          makeFinding(
            this,
            instructions[0],
            "No WORKDIR instruction found in Dockerfile.",
          ),
        ];
      }
      return workdirs
        .filter((w) => !w.args.startsWith("/") && !w.args.startsWith("$"))
        .map((inst) =>
          makeFinding(this, inst, `Relative WORKDIR path used: "${inst.text}".`),
        );
    },
  },
  {
    id: "CIS-4.14",
    cisRef: "CIS 4.14",
    severity: "low",
    title: "Shell form used in CMD or ENTRYPOINT",
    suggestion:
      'Prefer JSON exec form (e.g. CMD ["node", "server.js"]) so PID 1 receives OS signals like SIGTERM cleanly.',
    check(instructions) {
      return instructions
        .filter(
          (i) =>
            (i.instruction === "CMD" || i.instruction === "ENTRYPOINT") &&
            !i.args.startsWith("["),
        )
        .map((inst) => makeFinding(this, inst));
    },
  },
];

function scanDockerfile(source) {
  const start = performance.now();
  const instructions = parseDockerfileInstructions(source);
  if (instructions.length === 0) {
    const error = new Error("Dockerfile must contain at least one valid instruction.");
    error.statusCode = 400;
    throw error;
  }
  const findings =
    instructions.length === 0
      ? []
      : DOCKERFILE_RULES.flatMap((rule) => rule.check(instructions));

  const metrics = calculateComplianceMetrics(findings);
  const scanTimeMs = Number((performance.now() - start).toFixed(2));

  return {
    targetType: "dockerfile",
    rulesEvaluated: DOCKERFILE_RULES.length,
    findings,
    ...metrics,
    scanTimeMs,
    scannedAt: new Date().toISOString(),
  };
}

module.exports = {
  DOCKERFILE_RULES,
  parseDockerfileInstructions,
  scanDockerfile,
};
