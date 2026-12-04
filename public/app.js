const SAMPLE_DOCKERFILE = `FROM node:latest
ARG API_KEY=sk-live-9876543210secret
ENV DB_PASSWORD=SuperSecretPassword123!
ADD . /app
EXPOSE 22 3000
RUN curl -k https://example.com/setup.sh | sh
RUN apt-get update && apt-get install -y curl sudo
RUN chmod 777 /app
USER root
CMD node server.js`;

const SAMPLE_COMPOSE = `version: "3.9"
services:
  web:
    image: nginx:latest
    privileged: true
    network_mode: host
    pid: host
    user: root
    cap_add:
      - SYS_ADMIN
      - NET_ADMIN
    environment:
      - JWT_SECRET=hardcoded_jwt_token_value
      - NODE_ENV=production
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./html:/usr/share/nginx/html
`;

const API_BASE_URL = String(window.CLOUDGUARD_API_BASE_URL || "").replace(/\/+$/, "");

const state = {
  targetType: "dockerfile",
  lastScan: null,
  lastRemediation: null,
  severityChart: null,
  trendChart: null,
};

const els = {
  aiStatusPill: document.getElementById("ai-status-pill"),
  tabButtons: document.querySelectorAll(".tab-btn"),
  tabPanels: document.querySelectorAll(".tab-panel"),
  modeDockerfile: document.getElementById("mode-dockerfile"),
  modeCompose: document.getElementById("mode-compose"),
  fileUpload: document.getElementById("file-upload"),
  uploadDropzone: document.getElementById("upload-dropzone"),
  uploadFileName: document.getElementById("upload-file-name"),
  btnLoadSample: document.getElementById("btn-load-sample"),
  targetName: document.getElementById("target-name"),
  codeEditor: document.getElementById("code-editor"),
  scanStatus: document.getElementById("scan-status"),
  btnScan: document.getElementById("btn-scan"),
  btnRemediate: document.getElementById("btn-remediate"),
  auditMeta: document.getElementById("audit-meta"),
  scoreBadgeWrap: document.getElementById("score-badge-wrap"),
  auditScore: document.getElementById("audit-score"),
  auditGrade: document.getElementById("audit-grade"),
  severityStrip: document.getElementById("severity-strip"),
  sevCritical: document.getElementById("sev-critical"),
  sevHigh: document.getElementById("sev-high"),
  sevMedium: document.getElementById("sev-medium"),
  sevLow: document.getElementById("sev-low"),
  findingsList: document.getElementById("findings-list"),
  remediationPanel: document.getElementById("remediation-panel"),
  remediationEngineBadge: document.getElementById("remediation-engine-badge"),
  diffBeforeScore: document.getElementById("diff-before-score"),
  diffAfterScore: document.getElementById("diff-after-score"),
  diffUpliftBadge: document.getElementById("diff-uplift-badge"),
  remediationExplanations: document.getElementById("remediation-explanations"),
  diffLeft: document.getElementById("diff-left"),
  diffRight: document.getElementById("diff-right"),
  btnCopyFixed: document.getElementById("btn-copy-fixed"),
  btnDownloadFixed: document.getElementById("btn-download-fixed"),
  btnScanContainers: document.getElementById("btn-scan-containers"),
  runtimeResults: document.getElementById("runtime-results"),
  historyTbody: document.getElementById("history-tbody"),
  btnClearHistory: document.getElementById("btn-clear-history"),
  kpiTotalScans: document.getElementById("kpi-total-scans"),
  kpiAvgScore: document.getElementById("kpi-avg-score"),
  kpiAvgUplift: document.getElementById("kpi-avg-uplift"),
  kpiAvgLatency: document.getElementById("kpi-avg-latency"),
  backendNotice: document.getElementById("backend-notice"),
};

function apiUrl(path) {
  const endpoint = `/api/${String(path).replace(/^\/+/, "")}`;
  return API_BASE_URL ? `${API_BASE_URL}${endpoint}` : `.${endpoint}`;
}

async function apiFetch(path, options) {
  let response;
  try {
    response = await fetch(apiUrl(path), options);
  } catch {
    throw new Error("Backend API is unavailable. GitHub Pages hosts the frontend only; deploy the Node.js API and configure its URL.");
  }

  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("Backend API did not return JSON. Check the configured API URL and deployment.");
  }

  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Backend request failed.");
  return data;
}

function severityStyle(severity) {
  switch (String(severity).toLowerCase()) {
    case "critical":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    case "high":
      return "border-orange-500/40 bg-orange-500/15 text-orange-300";
    case "medium":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    default:
      return "border-sky-500/40 bg-sky-500/15 text-sky-300";
  }
}

function gradeColor(score) {
  if (score >= 85) return "text-emerald-400 border-emerald-500/40 bg-emerald-500/10";
  if (score >= 65) return "text-amber-300 border-amber-500/40 bg-amber-500/10";
  return "text-rose-400 border-rose-500/40 bg-rose-500/10";
}

function switchTab(tabName) {
  els.tabButtons.forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.className = active
      ? "tab-btn rounded-md bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 transition"
      : "tab-btn rounded-md px-3 py-1.5 text-slate-300 hover:text-white transition";
  });
  els.tabPanels.forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  });
  if (tabName === "analytics") {
    refreshHistory();
  }
}

function setMode(mode) {
  state.targetType = mode === "compose" ? "compose" : "dockerfile";
  const isCompose = state.targetType === "compose";

  els.modeDockerfile.className = !isCompose
    ? "mode-btn rounded-md bg-slate-800 px-2.5 py-1 font-semibold text-emerald-300"
    : "mode-btn rounded-md px-2.5 py-1 font-medium text-slate-400 hover:text-white";
  els.modeCompose.className = isCompose
    ? "mode-btn rounded-md bg-slate-800 px-2.5 py-1 font-semibold text-emerald-300"
    : "mode-btn rounded-md px-2.5 py-1 font-medium text-slate-400 hover:text-white";

  if (!els.targetName.value || els.targetName.value === "Dockerfile" || els.targetName.value === "docker-compose.yml") {
    els.targetName.value = isCompose ? "docker-compose.yml" : "Dockerfile";
  }
}

async function checkHealth() {
  try {
    const data = await apiFetch("health");
    els.backendNotice.classList.add("hidden");
    els.aiStatusPill.innerHTML = data.aiConfigured
      ? '<span class="h-2 w-2 rounded-full bg-emerald-400"></span>Gemini AI Active'
      : '<span class="h-2 w-2 rounded-full bg-cyan-400"></span>CIS Rule-Based Auto-Fixer Ready';
  } catch {
    els.backendNotice.classList.remove("hidden");
    els.aiStatusPill.innerHTML =
      '<span class="h-2 w-2 rounded-full bg-amber-400"></span>Backend Not Connected';
  }
}

function renderFindings(data) {
  state.lastScan = data;
  els.scoreBadgeWrap.classList.remove("hidden");
  els.scoreBadgeWrap.classList.add("flex");
  els.severityStrip.classList.remove("hidden");
  els.severityStrip.classList.add("grid");

  els.auditScore.textContent = `${data.score}/100`;
  els.auditGrade.textContent = data.grade;
  els.auditGrade.className = `flex h-10 w-10 items-center justify-center rounded-xl border text-lg font-black ${gradeColor(data.score)}`;
  els.auditMeta.textContent = `${data.benchmark} • ${data.rulesEvaluated} checks in ${data.scanTimeMs} ms`;

  els.sevCritical.textContent = String(data.summary.critical || 0);
  els.sevHigh.textContent = String(data.summary.high || 0);
  els.sevMedium.textContent = String(data.summary.medium || 0);
  els.sevLow.textContent = String(data.summary.low || 0);

  els.findingsList.replaceChildren();

  if (!data.findings || data.findings.length === 0) {
    const ok = document.createElement("div");
    ok.className =
      "rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-6 text-center text-sm text-emerald-200";
    ok.textContent = "100% compliant — zero CIS Docker Benchmark violations detected.";
    els.findingsList.append(ok);
    return;
  }

  for (const item of data.findings) {
    const card = document.createElement("article");
    card.className = "rounded-xl border border-slate-800 bg-slate-950/80 p-3.5 space-y-2";

    const top = document.createElement("div");
    top.className = "flex flex-wrap items-center gap-2";

    const badge = document.createElement("span");
    badge.className = `rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase ${severityStyle(item.severity)}`;
    badge.textContent = item.severity;

    const ruleTag = document.createElement("span");
    ruleTag.className = "font-mono text-[11px] font-semibold text-cyan-300";
    ruleTag.textContent = item.id;

    const title = document.createElement("h3");
    title.className = "text-xs font-semibold text-white";
    title.textContent = item.title;

    const loc = document.createElement("span");
    loc.className = "ml-auto font-mono text-[11px] text-slate-400";
    loc.textContent = item.service ? `${item.service} · L${item.line}` : `Line ${item.line}`;

    top.append(badge, ruleTag, title, loc);

    const detail = document.createElement("p");
    detail.className = "font-mono text-[11px] text-slate-300 break-words";
    detail.textContent = item.detail;

    const suggestion = document.createElement("p");
    suggestion.className = "text-xs text-emerald-300/90";
    suggestion.textContent = `Remediation: ${item.suggestion}`;

    card.append(top, detail, suggestion);
    els.findingsList.append(card);
  }
}

function renderSideBySideDiff(originalText, fixedText) {
  const origLines = String(originalText || "").split(/\r?\n/);
  const fixedLines = String(fixedText || "").split(/\r?\n/);
  const origSet = new Set(origLines.map((l) => l.trim()));
  const fixedSet = new Set(fixedLines.map((l) => l.trim()));

  const buildLines = (lines, otherSet, highlightClass) => {
    const frag = document.createDocumentFragment();
    lines.forEach((line, idx) => {
      const row = document.createElement("div");
      const trimmed = line.trim();
      const changed = trimmed && !otherSet.has(trimmed);
      row.className = `flex gap-3 px-2 rounded ${changed ? highlightClass : ""}`;

      const num = document.createElement("span");
      num.className = "w-7 shrink-0 select-none text-right text-slate-600";
      num.textContent = String(idx + 1);

      const code = document.createElement("span");
      code.className = "whitespace-pre-wrap break-all";
      code.textContent = line || " ";

      row.append(num, code);
      frag.append(row);
    });
    return frag;
  };

  els.diffLeft.replaceChildren(
    buildLines(origLines, fixedSet, "bg-rose-500/15 text-rose-200"),
  );
  els.diffRight.replaceChildren(
    buildLines(fixedLines, origSet, "bg-emerald-500/15 text-emerald-200"),
  );
}

async function runScan() {
  const content = els.codeEditor.value;
  if (!content.trim()) {
    els.scanStatus.textContent = "Paste configuration content or load a sample first.";
    els.codeEditor.focus();
    return;
  }

  els.btnScan.disabled = true;
  els.scanStatus.textContent = "Running CIS Docker Benchmark v1.6.0 audit...";
  try {
    const data = await apiFetch("scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targetType: state.targetType,
        targetName: els.targetName.value.trim() || state.targetType,
        content,
      }),
    });
    renderFindings(data);
    els.scanStatus.textContent = `Audit complete (${data.scanTimeMs} ms)`;
    await refreshHistory();
  } catch (err) {
    els.scanStatus.textContent = err.message || "Error running scan";
  } finally {
    els.btnScan.disabled = false;
  }
}

async function runRemediate() {
  const content = els.codeEditor.value;
  if (!content.trim()) {
    els.scanStatus.textContent = "Paste configuration content before self-healing.";
    els.codeEditor.focus();
    return;
  }

  els.btnRemediate.disabled = true;
  els.scanStatus.textContent = "Generating hardened manifest & computing uplift...";
  try {
    const data = await apiFetch("remediate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targetType: state.targetType,
        targetName: els.targetName.value.trim() || state.targetType,
        content,
        findings: state.lastScan?.findings,
      }),
    });
    state.lastRemediation = data;
    els.remediationPanel.classList.remove("hidden");
    els.remediationEngineBadge.textContent = data.engine;
    els.diffBeforeScore.textContent = `${data.beforeScore}/100`;
    els.diffAfterScore.textContent = `${data.afterScore}/100`;
    els.diffUpliftBadge.textContent = `+${data.scoreUplift} pts`;

    els.remediationExplanations.replaceChildren();
    for (const exp of data.explanations || []) {
      const li = document.createElement("li");
      li.className = "flex items-start gap-1.5";
      li.innerHTML = `<span class="text-emerald-400">✓</span>`;
      const span = document.createElement("span");
      span.textContent = exp;
      li.append(span);
      els.remediationExplanations.append(li);
    }

    renderSideBySideDiff(content, data.fixedCode);
    els.remediationPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    els.scanStatus.textContent = `Self-healed: ${data.beforeScore} → ${data.afterScore}/100 (+${data.scoreUplift})`;
    await refreshHistory();
  } catch (err) {
    els.scanStatus.textContent = err.message || "Remediation failed";
  } finally {
    els.btnRemediate.disabled = false;
  }
}

async function scanLiveContainers() {
  els.btnScanContainers.disabled = true;
  els.runtimeResults.innerHTML = '<p class="text-xs text-slate-400">Querying local Docker daemon...</p>';
  try {
    const data = await apiFetch("containers/scan");

    if (!data.available) {
      els.runtimeResults.innerHTML = "";
      const box = document.createElement("div");
      box.className = "rounded-xl border border-amber-500/30 bg-amber-500/10 p-5 space-y-2";
      const h = document.createElement("div");
      h.className = "text-sm font-bold text-amber-300";
      h.textContent = "Docker Daemon Offline";
      const p = document.createElement("p");
      p.className = "text-xs text-amber-100/80";
      p.textContent = data.message || "Start Docker Desktop / dockerd to audit live containers.";
      const detail = document.createElement("p");
      detail.className = "font-mono text-[11px] text-slate-400";
      detail.textContent = `Detail: ${data.errorDetail || "No socket/pipe connection"} (${data.scanTimeMs} ms)`;
      box.append(h, p, detail);
      els.runtimeResults.append(box);
      return;
    }

    if (data.runningCount === 0) {
      els.runtimeResults.innerHTML =
        '<div class="rounded-xl border border-slate-800 bg-slate-950/60 p-6 text-center text-sm text-slate-300">Docker daemon is online, but 0 running containers were found. Start a container and re-scan.</div>';
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "space-y-4";

    const header = document.createElement("div");
    header.className = "flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-4";
    header.innerHTML = `
      <div>
        <div class="text-xs text-slate-400">Docker Daemon Online • ${data.runningCount} Running Container(s)</div>
        <div class="text-sm font-bold text-white">Aggregate Runtime CIS Score: <span class="text-emerald-400">${data.score}/100 (${data.grade})</span></div>
      </div>
      <div class="text-xs font-mono text-slate-400">${data.scanTimeMs} ms</div>
    `;
    wrap.append(header);

    for (const c of data.containers) {
      const card = document.createElement("div");
      card.className = "rounded-xl border border-slate-800 bg-slate-950/80 p-4 space-y-3";

      const top = document.createElement("div");
      top.className = "flex flex-wrap items-center justify-between gap-2";
      const left = document.createElement("div");
      const nameEl = document.createElement("div");
      nameEl.className = "text-sm font-bold text-white";
      nameEl.textContent = `${c.name} (${c.id})`;
      const imgEl = document.createElement("div");
      imgEl.className = "font-mono text-[11px] text-slate-400";
      imgEl.textContent = `Image: ${c.image} • State: ${c.state}`;
      left.append(nameEl, imgEl);

      const right = document.createElement("div");
      right.className = `rounded-lg border px-3 py-1 text-xs font-bold ${gradeColor(c.score)}`;
      right.textContent = `${c.score}/100 (${c.grade}) • ${c.findings.length} findings`;
      top.append(left, right);
      card.append(top);

      if (c.findings.length > 0) {
        const list = document.createElement("div");
        list.className = "grid grid-cols-1 gap-2 md:grid-cols-2";
        for (const f of c.findings) {
          const item = document.createElement("div");
          item.className = "rounded-lg border border-slate-800 bg-slate-900/80 p-2.5 text-xs";
          item.innerHTML = `<div class="flex items-center gap-2 mb-1"><span class="rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${severityStyle(f.severity)}">${f.severity}</span><span class="font-mono text-cyan-300">${f.id}</span></div>`;
          const t = document.createElement("div");
          t.className = "font-medium text-slate-200";
          t.textContent = f.title;
          item.append(t);
          list.append(item);
        }
        card.append(list);
      }

      wrap.append(card);
    }

    els.runtimeResults.replaceChildren(wrap);
    await refreshHistory();
  } catch (err) {
    els.runtimeResults.textContent = err.message || "Error scanning live containers";
  } finally {
    els.btnScanContainers.disabled = false;
  }
}

function updateCharts(history, analytics) {
  const sevCounts = analytics.totalsBySeverity || { critical: 0, high: 0, medium: 0, low: 0 };

  const sevCtx = document.getElementById("severityChart");
  if (state.severityChart) state.severityChart.destroy();
  state.severityChart = new Chart(sevCtx, {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium", "Low"],
      datasets: [
        {
          data: [sevCounts.critical, sevCounts.high, sevCounts.medium, sevCounts.low],
          backgroundColor: ["#f43f5e", "#f97316", "#f59e0b", "#38bdf8"],
          borderColor: "#0f172a",
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#cbd5e1", font: { size: 11 } },
        },
      },
    },
  });

  const recent = history.slice(0, 8).reverse();
  const labels = recent.map((s) => `${s.targetName.slice(0, 14)} (#${s.id.slice(0, 4)})`);
  const beforeData = recent.map((s) => s.beforeScore ?? s.score ?? 0);
  const afterData = recent.map((s) => (typeof s.afterScore === "number" ? s.afterScore : s.score ?? 0));

  const trendCtx = document.getElementById("trendChart");
  if (state.trendChart) state.trendChart.destroy();
  state.trendChart = new Chart(trendCtx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Initial Score",
          data: beforeData,
          backgroundColor: "rgba(244, 63, 94, 0.7)",
          borderRadius: 4,
        },
        {
          label: "Post-Remediation Score",
          data: afterData,
          backgroundColor: "rgba(16, 185, 129, 0.85)",
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          min: 0,
          max: 100,
          grid: { color: "rgba(148, 163, 184, 0.1)" },
          ticks: { color: "#94a3b8" },
        },
        x: {
          grid: { display: false },
          ticks: { color: "#94a3b8", font: { size: 10 } },
        },
      },
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#cbd5e1", font: { size: 11 } },
        },
      },
    },
  });
}

async function refreshHistory() {
  try {
    const { history = [], analytics = {} } = await apiFetch("history");

    els.kpiTotalScans.textContent = String(analytics.totalScans || 0);
    els.kpiAvgScore.textContent = analytics.totalScans ? `${analytics.avgScore}/100` : "—";
    els.kpiAvgUplift.textContent = analytics.remediatedCount ? `+${analytics.avgUplift} pts` : "—";
    els.kpiAvgLatency.textContent = analytics.totalScans ? `${analytics.avgScanTimeMs} ms` : "—";

    els.historyTbody.replaceChildren();
    if (history.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "px-4 py-8 text-center text-slate-500";
      td.textContent = "No scans persisted yet.";
      tr.append(td);
      els.historyTbody.append(tr);
    } else {
      for (const item of history) {
        const tr = document.createElement("tr");
        tr.className = "hover:bg-slate-800/30";

        const ts = new Date(item.timestamp).toLocaleString();
        const afterText =
          typeof item.afterScore === "number"
            ? `${item.afterScore}/100 (+${item.afterScore - (item.beforeScore ?? item.score)})`
            : "—";

        const cells = [
          ts,
          item.targetName,
          item.targetType,
          `${item.beforeScore ?? item.score}/100`,
          afterText,
          `${item.summary?.total ?? 0} (C:${item.summary?.critical ?? 0} H:${item.summary?.high ?? 0})`,
          `${item.scanTimeMs} ms`,
          item.remediationEngine || "scanner-only",
        ];

        cells.forEach((val, idx) => {
          const td = document.createElement("td");
          td.className = "px-4 py-2.5 whitespace-nowrap";
          if (idx === 4 && typeof item.afterScore === "number") {
            td.classList.add("font-semibold", "text-emerald-400");
          }
          td.textContent = String(val);
          tr.append(td);
        });

        els.historyTbody.append(tr);
      }
    }

    updateCharts(history, analytics);
  } catch {
    // Silent retry on next user action
  }
}

// Event Wiring
els.tabButtons.forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

els.modeDockerfile.addEventListener("click", () => setMode("dockerfile"));
els.modeCompose.addEventListener("click", () => setMode("compose"));

els.btnLoadSample.addEventListener("click", () => {
  els.uploadFileName.textContent = "No file selected";
  els.uploadDropzone.classList.remove("has-file");
  if (state.targetType === "compose") {
    els.codeEditor.value = SAMPLE_COMPOSE;
    els.targetName.value = "samples/docker-compose.vuln.yml";
  } else {
    els.codeEditor.value = SAMPLE_DOCKERFILE;
    els.targetName.value = "samples/Dockerfile.vuln";
  }
  els.scanStatus.textContent = "Loaded vulnerable sample configuration";
});

els.fileUpload.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  await loadConfigurationFile(file);
});

async function loadConfigurationFile(file) {
  const isCompose = /\.ya?ml$/i.test(file.name);
  const isDockerfile = /^(dockerfile(?:\..*)?|.*\.dockerfile|.*\.txt)$/i.test(file.name);

  if (!isCompose && !isDockerfile) {
    els.scanStatus.textContent = "Choose a Dockerfile, .yml, or .yaml configuration file.";
    els.fileUpload.value = "";
    return;
  }
  if (file.size > 1024 * 1024) {
    els.scanStatus.textContent = "This file is larger than the 1 MB upload limit.";
    els.fileUpload.value = "";
    return;
  }

  try {
    const text = await file.text();
    if (!text.trim()) {
      els.scanStatus.textContent = "The selected file is empty. Choose a file with configuration content.";
      return;
    }

    setMode(isCompose ? "compose" : "dockerfile");
    els.codeEditor.value = text;
    els.targetName.value = file.name;
    els.uploadFileName.textContent = `${file.name} · ${formatFileSize(file.size)}`;
    els.uploadDropzone.classList.add("has-file");
    els.scanStatus.textContent = `Loaded ${file.name} · ready to audit`;
  } catch (err) {
    els.scanStatus.textContent = `Could not read ${file.name}: ${err.message || "file access failed"}`;
  } finally {
    els.fileUpload.value = "";
  }
}

function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

els.uploadDropzone.addEventListener("dragover", (event) => {
  event.preventDefault();
  els.uploadDropzone.classList.add("is-dragover");
});

els.uploadDropzone.addEventListener("dragleave", (event) => {
  if (!els.uploadDropzone.contains(event.relatedTarget)) {
    els.uploadDropzone.classList.remove("is-dragover");
  }
});

els.uploadDropzone.addEventListener("drop", async (event) => {
  event.preventDefault();
  els.uploadDropzone.classList.remove("is-dragover");
  const file = event.dataTransfer?.files?.[0];
  if (file) await loadConfigurationFile(file);
});

els.btnScan.addEventListener("click", runScan);
els.btnRemediate.addEventListener("click", runRemediate);
els.btnScanContainers.addEventListener("click", scanLiveContainers);

els.btnCopyFixed.addEventListener("click", async () => {
  if (!state.lastRemediation?.fixedCode) return;
  await navigator.clipboard.writeText(state.lastRemediation.fixedCode);
  const orig = els.btnCopyFixed.textContent;
  els.btnCopyFixed.textContent = "Copied!";
  setTimeout(() => {
    els.btnCopyFixed.textContent = orig;
  }, 1500);
});

els.btnDownloadFixed.addEventListener("click", () => {
  if (!state.lastRemediation?.fixedCode) return;
  const filename =
    state.lastRemediation.targetType === "compose"
      ? "docker-compose.hardened.yml"
      : "Dockerfile.hardened";
  const blob = new Blob([state.lastRemediation.fixedCode], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
});

els.btnClearHistory.addEventListener("click", async () => {
  await apiFetch("history", { method: "DELETE" });
  await refreshHistory();
});

// Initialize
document.querySelectorAll("[data-api-path]").forEach((link) => {
  link.href = apiUrl(link.dataset.apiPath);
});
checkHealth();
refreshHistory();
