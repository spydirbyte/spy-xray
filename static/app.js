const SEVERITY_COLOR = {
  high: "var(--high)",
  medium: "var(--medium)",
  low: "var(--low)",
};

const domainInput = document.getElementById("domain-input");
const scanButton = document.getElementById("scan-button");
const inputError = document.getElementById("input-error");
const radarSection = document.getElementById("radar-section");
const mapSection = document.getElementById("map-section");
const resultsSection = document.getElementById("results-section");
const resultsTitle = document.getElementById("results-title");
const resultsSummary = document.getElementById("results-summary");
const findingsFeed = document.getElementById("findings-feed");
const cleanState = document.getElementById("clean-state");
const stepLog = document.getElementById("step-log");
const graphSvg = document.getElementById("graph");
const gaugeSvg = document.getElementById("gauge");
const gaugeDelta = document.getElementById("gauge-delta");
const geoMapSvg = document.getElementById("geo-map");

const NS = "http://www.w3.org/2000/svg";

const COLORS = {
  accent: getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#49d3ff",
  accent2: getComputedStyle(document.documentElement).getPropertyValue("--accent-2").trim() || "#8a6bff",
  high: getComputedStyle(document.documentElement).getPropertyValue("--high").trim() || "#ff6b6b",
  medium: getComputedStyle(document.documentElement).getPropertyValue("--medium").trim() || "#ffb454",
  low: getComputedStyle(document.documentElement).getPropertyValue("--low").trim() || "#ffd23d",
  green: "#3ddc97",
  grid: "#12202b",
};

const SEVERITY_COLOR_RESOLVED = {
  high: COLORS.high,
  medium: COLORS.medium,
  low: COLORS.low,
};

/* ---------- network graph ---------- */

let graphNodes = {};
const graphCenter = { x: 210, y: 210 };

function buildGraph(domain) {
  graphSvg.innerHTML = "";
  graphNodes = {};

  for (const r of [60, 110, 170]) {
    const c = document.createElementNS(NS, "circle");
    c.setAttribute("cx", graphCenter.x);
    c.setAttribute("cy", graphCenter.y);
    c.setAttribute("r", r);
    c.setAttribute("fill", "none");
    c.setAttribute("stroke", "#12202b");
    c.setAttribute("stroke-width", "1");
    graphSvg.appendChild(c);
  }

  const centerGroup = document.createElementNS(NS, "g");
  const centerCircle = document.createElementNS(NS, "circle");
  centerCircle.setAttribute("cx", graphCenter.x);
  centerCircle.setAttribute("cy", graphCenter.y);
  centerCircle.setAttribute("r", 22);
  centerCircle.setAttribute("fill", "#0e1522");
  centerCircle.setAttribute("stroke", COLORS.accent);
  centerCircle.setAttribute("stroke-width", "2");
  centerGroup.appendChild(centerCircle);

  const centerLabel = document.createElementNS(NS, "text");
  centerLabel.setAttribute("x", graphCenter.x);
  centerLabel.setAttribute("y", graphCenter.y + 40);
  centerLabel.setAttribute("text-anchor", "middle");
  centerLabel.setAttribute("class", "graph-hostname-label");
  centerLabel.textContent = domain;
  centerGroup.appendChild(centerLabel);

  graphSvg.appendChild(centerGroup);
}

function hashAngle(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash * 31 + str.charCodeAt(i)) % 360;
  }
  return (hash * Math.PI) / 180;
}

function getOrCreateGraphNode(hostname) {
  if (graphNodes[hostname]) return graphNodes[hostname];

  const angle = hashAngle(hostname);
  const jitter = 100 + (hashAngle(hostname + "r") % 70);
  const x = graphCenter.x + Math.cos(angle) * jitter;
  const y = graphCenter.y + Math.sin(angle) * jitter;

  const line = document.createElementNS(NS, "line");
  line.setAttribute("x1", graphCenter.x);
  line.setAttribute("y1", graphCenter.y);
  line.setAttribute("x2", x);
  line.setAttribute("y2", y);
  line.setAttribute("stroke", "#12202b");
  line.setAttribute("stroke-width", "1");
  graphSvg.appendChild(line);

  const circle = document.createElementNS(NS, "circle");
  circle.setAttribute("cx", x);
  circle.setAttribute("cy", y);
  circle.setAttribute("r", 5);
  circle.setAttribute("class", "node-idle");
  circle.setAttribute("stroke-width", "1.5");
  graphSvg.appendChild(circle);

  const node = { circle, line, x, y };
  graphNodes[hostname] = node;
  return node;
}

function updateGraphNode(hostname, phase) {
  const node = getOrCreateGraphNode(hostname);
  const cls = { probe: "node-probe", clear: "node-clear", verify: "node-probe" }[phase] || "node-idle";
  node.circle.setAttribute("class", cls);
  node.circle.setAttribute("r", phase === "idle" ? 5 : 7);
  if (phase === "probe" || phase === "verify") {
    node.circle.style.animation = "pulseNode 0.9s ease-in-out infinite";
  } else {
    node.circle.style.animation = "";
  }
}

function markGraphNodeExposed(hostname) {
  const node = getOrCreateGraphNode(hostname);
  node.circle.setAttribute("class", "node-exposed");
  node.circle.setAttribute("r", 8);
  node.line.setAttribute("stroke", COLORS.high);
  node.line.setAttribute("stroke-width", "1.5");
  node.circle.style.animation = "";
}

/* ---------- exposure gauge ---------- */

function drawGauge(score, previousScore) {
  gaugeSvg.innerHTML = "";
  const cx = 100, cy = 100, r = 78;
  const color = score >= 60 ? COLORS.high : score >= 25 ? COLORS.medium : COLORS.accent;

  const bg = document.createElementNS(NS, "circle");
  bg.setAttribute("cx", cx);
  bg.setAttribute("cy", cy);
  bg.setAttribute("r", r);
  bg.setAttribute("fill", "none");
  bg.setAttribute("stroke", "#12202b");
  bg.setAttribute("stroke-width", "14");
  gaugeSvg.appendChild(bg);

  const circumference = 2 * Math.PI * r;
  const arc = document.createElementNS(NS, "circle");
  arc.setAttribute("cx", cx);
  arc.setAttribute("cy", cy);
  arc.setAttribute("r", r);
  arc.setAttribute("fill", "none");
  arc.setAttribute("stroke", color);
  arc.setAttribute("stroke-width", "14");
  arc.setAttribute("stroke-linecap", "round");
  arc.setAttribute("stroke-dasharray", `${circumference}`);
  arc.setAttribute("stroke-dashoffset", `${circumference}`);
  arc.setAttribute("transform", `rotate(-90 ${cx} ${cy})`);
  arc.style.transition = "stroke-dashoffset 1.2s cubic-bezier(0.16, 1, 0.3, 1)";
  gaugeSvg.appendChild(arc);

  requestAnimationFrame(() => {
    const offset = circumference - (score / 100) * circumference;
    arc.setAttribute("stroke-dashoffset", `${offset}`);
  });

  const number = document.createElementNS(NS, "text");
  number.setAttribute("x", cx);
  number.setAttribute("y", cy + 6);
  number.setAttribute("text-anchor", "middle");
  number.setAttribute("fill", color);
  number.style.fontFamily = "Space Grotesk, sans-serif";
  number.style.fontWeight = "700";
  number.style.fontSize = "34px";
  number.textContent = "0";
  gaugeSvg.appendChild(number);

  const label = document.createElementNS(NS, "text");
  label.setAttribute("x", cx);
  label.setAttribute("y", cy + 26);
  label.setAttribute("text-anchor", "middle");
  label.setAttribute("class", "gauge-label");
  label.textContent = "/ 100";
  gaugeSvg.appendChild(label);

  animateNumber(number, 0, score, 1200);

  gaugeDelta.className = "gauge-delta";
  if (previousScore === null || previousScore === undefined) {
    gaugeDelta.textContent = "first scan on record";
  } else if (score > previousScore) {
    gaugeDelta.textContent = `up from ${previousScore} last scan`;
    gaugeDelta.classList.add("up");
  } else if (score < previousScore) {
    gaugeDelta.textContent = `down from ${previousScore} last scan`;
    gaugeDelta.classList.add("down");
  } else {
    gaugeDelta.textContent = "unchanged since last scan";
  }
}

function animateNumber(el, from, to, duration) {
  const start = performance.now();
  function tick(now) {
    const progress = Math.min(1, (now - start) / duration);
    const value = Math.round(from + (to - from) * progress);
    el.textContent = value;
    if (progress < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/* ---------- geo map ---------- */

function buildGeoMap() {
  geoMapSvg.innerHTML = "";
  const w = 800, h = 400;

  for (let x = 0; x <= w; x += 80) {
    const l = document.createElementNS(NS, "line");
    l.setAttribute("x1", x); l.setAttribute("y1", 0);
    l.setAttribute("x2", x); l.setAttribute("y2", h);
    l.setAttribute("stroke", "#12202b");
    geoMapSvg.appendChild(l);
  }
  for (let y = 0; y <= h; y += 50) {
    const l = document.createElementNS(NS, "line");
    l.setAttribute("x1", 0); l.setAttribute("y1", y);
    l.setAttribute("x2", w); l.setAttribute("y2", y);
    l.setAttribute("stroke", "#12202b");
    geoMapSvg.appendChild(l);
  }
  const equator = document.createElementNS(NS, "line");
  equator.setAttribute("x1", 0); equator.setAttribute("y1", h / 2);
  equator.setAttribute("x2", w); equator.setAttribute("y2", h / 2);
  equator.setAttribute("stroke", "#1b2536");
  equator.setAttribute("stroke-width", "1.5");
  geoMapSvg.appendChild(equator);
}

function projectLatLon(lat, lon) {
  const x = ((lon + 180) / 360) * 800;
  const y = ((90 - lat) / 180) * 400;
  return { x, y };
}

function addGeoMarker(lat, lon, label, severity) {
  if (lat == null || lon == null) return;
  const { x, y } = projectLatLon(lat, lon);
  const color = SEVERITY_COLOR_RESOLVED[severity] || "#6d7d8f";

  const ring = document.createElementNS(NS, "circle");
  ring.setAttribute("cx", x);
  ring.setAttribute("cy", y);
  ring.setAttribute("r", 3);
  ring.setAttribute("fill", "none");
  ring.setAttribute("stroke", color);
  ring.setAttribute("stroke-width", "2");
  ring.style.animation = "mapPing 1.8s ease-out infinite";
  geoMapSvg.appendChild(ring);

  const dot = document.createElementNS(NS, "circle");
  dot.setAttribute("cx", x);
  dot.setAttribute("cy", y);
  dot.setAttribute("r", 3);
  dot.setAttribute("fill", color);
  geoMapSvg.appendChild(dot);

  const text = document.createElementNS(NS, "text");
  text.setAttribute("x", x + 8);
  text.setAttribute("y", y + 3);
  text.setAttribute("class", "graph-hostname-label");
  text.textContent = label;
  geoMapSvg.appendChild(text);
}

/* ---------- step log + findings ---------- */

function addStepLine(message, isCurrent) {
  const prevCurrent = stepLog.querySelector(".step-line.current");
  if (prevCurrent) prevCurrent.classList.remove("current");

  const line = document.createElement("div");
  line.className = "step-line" + (isCurrent ? " current" : "");
  line.textContent = "> " + message;
  stepLog.appendChild(line);
  stepLog.scrollTop = stepLog.scrollHeight;

  while (stepLog.children.length > 40) {
    stepLog.removeChild(stepLog.firstChild);
  }
}

function renderFinding(finding, container) {
  const card = document.createElement("div");
  card.className = "finding-card" + (finding.is_new ? " is-new" : "");
  card.style.borderLeftColor = SEVERITY_COLOR[finding.severity] || "#6d7d8f";

  const newBadge = finding.is_new ? `<span class="new-badge">new</span>` : "";
  const confidenceBadge = finding.confidence && finding.confidence !== "info"
    ? `<span class="confidence-chip confidence-${finding.confidence}">${finding.confidence}</span>`
    : "";
  const hostingLine = finding.hosting_provider
    ? `<p class="finding-hosting">hosted by: ${escapeHtml(finding.hosting_provider)}${finding.city ? ` &middot; ${escapeHtml(finding.city)}, ${escapeHtml(finding.country)}` : ""}</p>`
    : "";
  const cnameLine = finding.cname_chain && finding.cname_chain.length
    ? `<p class="finding-cname">cname chain: ${finding.cname_chain.map(escapeHtml).join(" &rarr; ")}</p>`
    : "";

  const jarmLine = finding.jarm_match === true
    ? `<p class="finding-jarm match">TLS fingerprint (JARM) matches your domain exactly</p>`
    : finding.jarm_match === false
    ? `<p class="finding-jarm no-match">TLS fingerprint (JARM) does not match your domain</p>`
    : "";

  const portsLine = finding.open_ports && finding.open_ports.length
    ? `<div class="finding-ports">${finding.open_ports.map((p) => `<span class="port-chip">${p.port}/${escapeHtml(p.service)}</span>`).join("")}</div>`
    : "";

  const screenshotLine = finding.screenshot_b64
    ? `<div class="finding-screenshot"><img src="data:image/png;base64,${finding.screenshot_b64}" alt="screenshot of ${escapeHtml(finding.location)}" /></div>`
    : "";

  card.innerHTML = `
    <div class="finding-header">
      ${newBadge}
      <span class="severity-chip" style="background:${SEVERITY_COLOR[finding.severity] || "#6d7d8f"}">${finding.severity}</span>
      ${confidenceBadge}
      <span class="finding-location">${escapeHtml(finding.location)}</span>
    </div>
    <p class="finding-evidence">${escapeHtml(finding.evidence)}</p>
    ${hostingLine}
    ${cnameLine}
    ${jarmLine}
    ${portsLine}
    ${screenshotLine}
    <p class="finding-fix">${escapeHtml(finding.remediation)}</p>
  `;
  container.appendChild(card);
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function normalizeDomain(value) {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
}

/**
 * Wraps the SSE connection to /api/scan for one domain. Both single-domain
 * mode and batch mode use this, they just pass different handlers, single
 * mode drives the graph/gauge/map, batch mode drives a table row.
 */
function scanDomainStream(domain, handlers, deep) {
  const url = `/api/scan?domain=${encodeURIComponent(domain)}${deep ? "&deep=1" : ""}`;
  const source = new EventSource(url);

  source.onmessage = (evt) => {
    const data = JSON.parse(evt.data);
    if (data.type === "step" && handlers.onStep) handlers.onStep(data);
    else if (data.type === "finding" && handlers.onFinding) handlers.onFinding(data.finding);
    else if (data.type === "done") {
      source.close();
      if (handlers.onDone) handlers.onDone(data);
    } else if (data.type === "error") {
      source.close();
      if (handlers.onError) handlers.onError(data.message);
    }
  };

  source.onerror = () => {
    source.close();
    if (handlers.onError) handlers.onError("connection to the scan stream dropped");
  };

  return source;
}

/* ---------- main scan flow ---------- */

function startScan() {
  const domain = normalizeDomain(domainInput.value);
  inputError.textContent = "";

  if (!domain || !domain.includes(".")) {
    inputError.textContent = "enter a real domain, like example.com";
    return;
  }

  scanButton.disabled = true;
  scanButton.textContent = "hunting...";

  radarSection.style.display = "block";
  mapSection.style.display = "none";
  resultsSection.style.display = "none";
  findingsFeed.innerHTML = "";
  cleanState.style.display = "none";
  stepLog.innerHTML = "";
  buildGraph(domain);
  buildGeoMap();
  drawGauge(0, null);

  resultsTitle.textContent = `findings for ${domain}`;
  resultsSummary.textContent = "";

  let findingCount = 0;
  const counts = { high: 0, medium: 0, low: 0 };
  let mapHasMarkers = false;
  const deep = document.getElementById("deep-checkbox").checked;

  scanDomainStream(domain, {
    onStep(data) {
      addStepLine(data.message, true);
      if (data.hostname) updateGraphNode(data.hostname, data.phase);
    },
    onFinding(finding) {
      findingCount += 1;
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
      resultsSection.style.display = "block";
      renderFinding(finding, findingsFeed);

      if (finding.category === "origin-ip-exposure") {
        markGraphNodeExposed(finding.location);
      }
      if (finding.lat != null && finding.lon != null) {
        mapSection.style.display = "block";
        mapHasMarkers = true;
        addGeoMarker(finding.lat, finding.lon, finding.location, finding.severity);
      }
      resultsSummary.textContent = `${findingCount} finding(s): ${counts.high} high, ${counts.medium} medium, ${counts.low} low`;
    },
    onDone(data) {
      addStepLine("scan complete", false);
      resultsSection.style.display = "block";
      drawGauge(data.score, data.previous_score);
      if (findingCount === 0) {
        cleanState.style.display = "block";
        resultsSummary.textContent = "0 findings";
      } else if (data.new_finding_count > 0) {
        resultsSummary.textContent += ` (${data.new_finding_count} new since last scan)`;
      }
      if (!mapHasMarkers) mapSection.style.display = "none";
      finishScan();
    },
    onError(message) {
      addStepLine(message, false);
      inputError.textContent = message;
      finishScan();
    },
  }, deep);
}

function finishScan() {
  scanButton.disabled = false;
  scanButton.textContent = "hunt";
}

scanButton.addEventListener("click", startScan);
domainInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") startScan();
});

/* ---------- mode tabs ---------- */

const tabSingle = document.getElementById("tab-single");
const tabBatch = document.getElementById("tab-batch");
const singleMode = document.getElementById("single-mode");
const batchMode = document.getElementById("batch-mode");

tabSingle.addEventListener("click", () => {
  tabSingle.classList.add("mode-tab-active");
  tabBatch.classList.remove("mode-tab-active");
  singleMode.style.display = "block";
  batchMode.style.display = "none";
});

tabBatch.addEventListener("click", () => {
  tabBatch.classList.add("mode-tab-active");
  tabSingle.classList.remove("mode-tab-active");
  batchMode.style.display = "block";
  singleMode.style.display = "none";
});

/* ---------- batch mode ---------- */

const batchFileInput = document.getElementById("batch-file-input");
const batchTextarea = document.getElementById("batch-textarea");
const batchScanButton = document.getElementById("batch-scan-button");
const batchCancelButton = document.getElementById("batch-cancel-button");
const batchProgress = document.getElementById("batch-progress");
const batchError = document.getElementById("batch-error");
const batchResultsSection = document.getElementById("batch-results-section");
const batchTable = document.getElementById("batch-table");
const batchExportButton = document.getElementById("batch-export-button");

let batchCancelled = false;
let batchResults = [];

batchFileInput.addEventListener("change", () => {
  const file = batchFileInput.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    batchTextarea.value = reader.result;
  };
  reader.readAsText(file);
});

function parseDomainList(text) {
  const seen = new Set();
  const domains = [];
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const domain = normalizeDomain(line);
    if (domain && domain.includes(".") && !seen.has(domain)) {
      seen.add(domain);
      domains.push(domain);
    }
  }
  return domains;
}

function severityBreakdown(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

function buildBatchRow(domain) {
  const row = document.createElement("div");
  row.className = "batch-row";

  const header = document.createElement("div");
  header.className = "batch-row-header";
  header.innerHTML = `
    <span class="batch-row-chevron">&#9656;</span>
    <span class="batch-row-domain">${escapeHtml(domain)}</span>
    <span class="batch-row-counts" data-role="counts"></span>
    <span class="batch-row-status" data-role="status">queued</span>
    <span class="batch-row-score" data-role="score">&mdash;</span>
  `;

  const detail = document.createElement("div");
  detail.className = "batch-row-detail";
  detail.setAttribute("data-role", "detail");

  header.addEventListener("click", () => {
    row.classList.toggle("expanded");
  });

  row.appendChild(header);
  row.appendChild(detail);
  batchTable.appendChild(row);

  return {
    row,
    statusEl: header.querySelector('[data-role="status"]'),
    scoreEl: header.querySelector('[data-role="score"]'),
    countsEl: header.querySelector('[data-role="counts"]'),
    detailEl: detail,
  };
}

function setBatchRowCounts(els, findings) {
  const counts = severityBreakdown(findings);
  els.countsEl.innerHTML = ["high", "medium", "low"]
    .filter((sev) => counts[sev] > 0)
    .map((sev) => `<span class="batch-count-chip" style="background:${SEVERITY_COLOR_RESOLVED[sev]}">${counts[sev]}</span>`)
    .join("");
}

async function runBatchScan() {
  const domains = parseDomainList(batchTextarea.value);
  batchError.textContent = "";

  if (domains.length === 0) {
    batchError.textContent = "add at least one domain, one per line";
    return;
  }

  batchCancelled = false;
  batchResults = [];
  batchTable.innerHTML = "";
  batchResultsSection.style.display = "block";
  batchScanButton.disabled = true;
  batchScanButton.textContent = "scanning...";
  batchCancelButton.style.display = "inline-block";

  const rows = domains.map((domain) => ({ domain, els: buildBatchRow(domain) }));
  const batchDeep = document.getElementById("batch-deep-checkbox").checked;

  for (let i = 0; i < rows.length; i++) {
    if (batchCancelled) {
      rows[i].els.statusEl.textContent = "skipped";
      continue;
    }

    const { domain, els } = rows[i];
    batchProgress.textContent = `scanning ${i + 1} of ${rows.length}: ${domain}`;
    els.statusEl.textContent = "scanning";
    els.statusEl.classList.add("scanning");

    const findings = [];

    await new Promise((resolve) => {
      scanDomainStream(domain, {
        onFinding(finding) {
          findings.push(finding);
          setBatchRowCounts(els, findings);
          renderFinding(finding, els.detailEl);
        },
        onDone(data) {
          els.statusEl.classList.remove("scanning");
          els.statusEl.textContent = findings.length === 0 ? "clear" : "exposed";
          els.scoreEl.textContent = data.score;
          batchResults.push({ domain, score: data.score, findings });
          resolve();
        },
        onError(message) {
          els.statusEl.classList.remove("scanning");
          els.statusEl.classList.add("error");
          els.statusEl.textContent = "error";
          els.detailEl.innerHTML = `<p class="finding-evidence">${escapeHtml(message)}</p>`;
          batchResults.push({ domain, score: null, findings: [], error: message });
          resolve();
        },
      }, batchDeep);
    });
  }

  batchProgress.textContent = batchCancelled
    ? `stopped, ${batchResults.length} of ${rows.length} scanned`
    : `done, ${rows.length} domain(s) scanned`;
  batchScanButton.disabled = false;
  batchScanButton.textContent = "scan all";
  batchCancelButton.style.display = "none";
}

batchScanButton.addEventListener("click", runBatchScan);
batchCancelButton.addEventListener("click", () => {
  batchCancelled = true;
});

batchExportButton.addEventListener("click", () => {
  const lines = ["domain,score,high,medium,low,status"];
  for (const r of batchResults) {
    const counts = severityBreakdown(r.findings);
    const status = r.error ? "error" : r.findings.length === 0 ? "clear" : "exposed";
    lines.push([r.domain, r.score ?? "", counts.high, counts.medium, counts.low, status].join(","));
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "spy-xray-batch-results.csv";
  a.click();
  URL.revokeObjectURL(url);
});
