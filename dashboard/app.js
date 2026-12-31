"use strict";

const elements = {
  apiStatus: document.querySelector("#apiStatus"),
  lastUpdated: document.querySelector("#lastUpdated"),
  errorBanner: document.querySelector("#errorBanner"),
  totalPackets: document.querySelector("#totalPackets"),
  totalAlerts: document.querySelector("#totalAlerts"),
  criticalAlerts: document.querySelector("#criticalAlerts"),
  highAlerts: document.querySelector("#highAlerts"),
  uniqueSources: document.querySelector("#uniqueSources"),
  trafficRows: document.querySelector("#trafficRows"),
  alertRows: document.querySelector("#alertRows"),
  latestSecurityRows: document.querySelector("#latestSecurityRows"),
  alertCount: document.querySelector("#alertCount"),
  topSources: document.querySelector("#topSources"),
  trafficChart: document.querySelector("#trafficChart"),
  trafficChartStage: document.querySelector("#trafficChartStage"),
  trafficTooltip: document.querySelector("#trafficTooltip"),
  alertSearch: document.querySelector("#alertSearch"),
  severityFilter: document.querySelector("#severityFilter"),
  statusFilter: document.querySelector("#statusFilter"),
  alertDialog: document.querySelector("#alertDialog"),
  alertDetails: document.querySelector("#alertDetails"),
  mlStatus: document.querySelector("#mlStatus"),
  anomalyRows: document.querySelector("#anomalyRows"),
  anomalyCount: document.querySelector("#anomalyCount"),
  refreshButton: document.querySelector("#refreshButton"),
  applyFilters: document.querySelector("#applyFilters"),
  closeDialog: document.querySelector("#closeDialog"),
  snowToggle: document.querySelector("#snowToggle"),
  snowCanvas: document.querySelector("#snowCanvas"),
};

const requiredElements = [
  "apiStatus",
  "lastUpdated",
  "errorBanner",
  "totalPackets",
  "totalAlerts",
  "criticalAlerts",
  "highAlerts",
  "uniqueSources",
  "trafficRows",
  "alertRows",
  "latestSecurityRows",
  "alertCount",
  "topSources",
  "trafficChart",
  "trafficChartStage",
  "trafficTooltip",
  "alertSearch",
  "severityFilter",
  "statusFilter",
  "alertDialog",
  "alertDetails",
  "mlStatus",
  "anomalyRows",
  "anomalyCount",
  "refreshButton",
  "applyFilters",
  "closeDialog",
  "snowToggle",
  "snowCanvas",
];

for (const name of requiredElements) {
  if (!elements[name]) {
    throw new Error(`Dashboard is missing the required element: ${name}`);
  }
}

let refreshInProgress = false;
let latestTrafficRecords = [];
let chartBuckets = [];
let chartGeometry = { left: 42, plotWidth: 1 };
let snowEnabled = false;
let snowFrame = null;
let snowflakes = [];
let snowContext = null;

const SNOW_COOKIE = "tcp_sentinel_snow";
const SNOW_STORAGE_KEY = "tcp-sentinel-dashboard-snow-enabled";

async function fetchJson(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;

    try {
      const body = await response.json();
      if (body.detail) detail = body.detail;
    } catch {
      // Keep the HTTP status text for a non-JSON error response.
    }

    throw new Error(detail);
  }

  return response.json();
}

function setText(element, value) {
  element.textContent = value == null ? "—" : String(value);
}

function formatTime(value) {
  if (!value) return "—";

  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function formatClock(value) {
  if (!value) return "—";

  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function createCell(text, className = "") {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = text == null || text === "" ? "—" : String(text);
  return cell;
}

function renderTrafficRows(records) {
  elements.trafficRows.replaceChildren();

  for (const record of records.slice(0, 20)) {
    const row = document.createElement("tr");

    row.append(
      createCell(formatTime(record.captured_at)),
      createCell(record.source_ip),
      createCell(record.destination_ip),
      createCell(`${record.source_port} → ${record.destination_port}`),
      createCell(record.tcp_flags || "—"),
      createCell(record.packet_size),
    );

    elements.trafficRows.append(row);
  }

  if (records.length === 0) {
    const row = document.createElement("tr");
    const cell = createCell("No traffic records in the database.");
    cell.colSpan = 6;
    row.append(cell);
    elements.trafficRows.append(row);
  }
}

function renderTopSources(sources) {
  elements.topSources.replaceChildren();

  if (!Array.isArray(sources) || sources.length === 0) {
    const item = document.createElement("li");
    item.className = "muted";
    item.textContent = "No source activity in this window.";
    elements.topSources.append(item);
    return;
  }

  for (const source of sources.slice(0, 6)) {
    const item = document.createElement("li");
    item.className = "source-item";

    const address = document.createElement("span");
    address.textContent = source.source_ip;

    const count = document.createElement("span");
    count.textContent = `${source.packet_count} packets`;

    item.append(address, count);
    elements.topSources.append(item);
  }
}

function buildChartBuckets(records, bucketCount = 12) {
  const validRecords = records
    .map((record) => ({
      timestamp: new Date(record.captured_at).getTime(),
    }))
    .filter((record) => Number.isFinite(record.timestamp));

  if (validRecords.length === 0) return [];

  let minimum = Math.min(...validRecords.map((item) => item.timestamp));
  let maximum = Math.max(...validRecords.map((item) => item.timestamp));

  if (minimum === maximum) {
    minimum -= 30_000;
    maximum += 30_000;
  }

  const duration = maximum - minimum;
  const buckets = Array.from({ length: bucketCount }, (_, index) => ({
    count: 0,
    start: minimum + (duration * index) / bucketCount,
    end: minimum + (duration * (index + 1)) / bucketCount,
  }));

  for (const record of validRecords) {
    const index = Math.min(
      bucketCount - 1,
      Math.floor(((record.timestamp - minimum) / duration) * bucketCount),
    );
    buckets[index].count += 1;
  }

  return buckets;
}

function renderTimeline(records) {
  const canvas = elements.trafficChart;
  const context = canvas.getContext("2d");
  if (!context) return;

  const width = Math.max(canvas.clientWidth, 320);
  const height = 230;
  const ratio = Math.min(window.devicePixelRatio || 1, 2);

  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  context.clearRect(0, 0, width, height);

  const left = 42;
  const right = 12;
  const top = 14;
  const bottom = 30;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;

  chartGeometry = { left, plotWidth };
  chartBuckets = buildChartBuckets(records);

  context.font = "10px Segoe UI, Arial, sans-serif";
  context.lineWidth = 1;

  if (chartBuckets.length === 0) {
    context.fillStyle = "#94A3B8";
    context.fillText("No timestamped traffic records to chart", left, top + 24);
    return;
  }

  const peak = Math.max(...chartBuckets.map((bucket) => bucket.count), 1);

  for (let line = 0; line <= 3; line += 1) {
    const y = top + (plotHeight * line) / 3;
    const value = Math.round((peak * (3 - line)) / 3);

    context.strokeStyle = "#20262E";
    context.beginPath();
    context.moveTo(left, y);
    context.lineTo(width - right, y);
    context.stroke();

    context.fillStyle = "#94A3B8";
    context.textAlign = "right";
    context.fillText(String(value), left - 8, y + 3);
  }

  const points = chartBuckets.map((bucket, index) => ({
    x: left + (plotWidth * index) / (chartBuckets.length - 1),
    y: top + plotHeight - (bucket.count / peak) * plotHeight,
  }));

  context.beginPath();
  context.moveTo(points[0].x, top + plotHeight);
  for (const point of points) context.lineTo(point.x, point.y);
  context.lineTo(points[points.length - 1].x, top + plotHeight);
  context.closePath();
  context.fillStyle = "rgba(59, 130, 246, 0.10)";
  context.fill();

  context.beginPath();
  points.forEach((point, index) => {
    if (index === 0) context.moveTo(point.x, point.y);
    else context.lineTo(point.x, point.y);
  });
  context.strokeStyle = "#3B82F6";
  context.lineWidth = 2;
  context.stroke();

  for (const point of points) {
    context.beginPath();
    context.arc(point.x, point.y, 3, 0, Math.PI * 2);
    context.fillStyle = "#3B82F6";
    context.fill();
  }

  context.textAlign = "left";
  context.fillStyle = "#94A3B8";
  context.fillText(formatClock(new Date(chartBuckets[0].start)), left, height - 8);
  context.textAlign = "center";
  context.fillText(
    formatClock(new Date(chartBuckets[Math.floor(chartBuckets.length / 2)].start)),
    left + plotWidth / 2,
    height - 8,
  );
  context.textAlign = "right";
  context.fillText(
    formatClock(new Date(chartBuckets[chartBuckets.length - 1].end)),
    width - right,
    height - 8,
  );
  context.textAlign = "left";
}

function bindChartTooltip() {
  const canvas = elements.trafficChart;
  const tooltip = elements.trafficTooltip;

  canvas.addEventListener("pointermove", (event) => {
    if (chartBuckets.length === 0) {
      tooltip.hidden = true;
      return;
    }

    const bounds = canvas.getBoundingClientRect();
    const localX = event.clientX - bounds.left;
    const relativeX = localX - chartGeometry.left;

    if (relativeX < 0 || relativeX > chartGeometry.plotWidth) {
      tooltip.hidden = true;
      return;
    }

    const index = Math.max(
      0,
      Math.min(
        chartBuckets.length - 1,
        Math.round(
          (relativeX / chartGeometry.plotWidth) * (chartBuckets.length - 1),
        ),
      ),
    );
    const bucket = chartBuckets[index];

    tooltip.textContent =
      `${formatClock(new Date(bucket.start))}–${formatClock(new Date(bucket.end))} · ` +
      `${bucket.count} packet${bucket.count === 1 ? "" : "s"}`;
    tooltip.style.left = `${Math.min(
      Math.max(8, localX + 12),
      bounds.width - 205,
    )}px`;
    tooltip.style.top = `${Math.max(8, event.clientY - bounds.top + 10)}px`;
    tooltip.hidden = false;
  });

  canvas.addEventListener("pointerleave", () => {
    tooltip.hidden = true;
  });
}

function renderLatestSecurityEvents(alerts) {
  elements.latestSecurityRows.replaceChildren();

  if (!Array.isArray(alerts) || alerts.length === 0) {
    const row = document.createElement("tr");
    const cell = createCell("No security alerts have been recorded.");
    cell.colSpan = 6;
    row.append(cell);
    elements.latestSecurityRows.append(row);
    return;
  }

  for (const alert of alerts.slice(0, 5)) {
    const severity = String(alert.severity || "unknown").toLowerCase();
    const row = document.createElement("tr");

    row.append(
      createCell(formatTime(alert.created_at)),
      createCell(severity, `severity severity-${severity}`),
      createCell(alert.category),
      createCell(alert.source_ip || "—"),
      createCell(alert.risk_score),
      createCell(alert.status, "status"),
    );

    elements.latestSecurityRows.append(row);
  }
}

function renderAnomalies(modelStatus, response) {
  elements.anomalyRows.replaceChildren();

  const items = Array.isArray(response.items) ? response.items : [];
  const modelLoaded = Boolean(modelStatus.model_loaded && response.model_loaded);

  setText(elements.mlStatus, modelLoaded ? "Model loaded" : "Model unavailable");
  elements.mlStatus.classList.toggle("offline", !modelLoaded);

  if (!modelLoaded || items.length === 0) {
    const row = document.createElement("tr");
    const cell = createCell(
      response.message ||
        modelStatus.message ||
        "No anomaly candidates found.",
    );
    cell.colSpan = 4;
    row.append(cell);
    elements.anomalyRows.append(row);

    setText(
      elements.anomalyCount,
      "Anomaly scores are indicators for analyst review.",
    );
    return;
  }

  for (const item of items) {
    const row = document.createElement("tr");
    const deviations = (item.top_feature_deviations || [])
      .map((entry) => `${entry.feature}: ${Number(entry.deviation).toFixed(2)}`)
      .join(", ");

    row.append(
      createCell(formatTime(item.window_start)),
      createCell(item.source_ip),
      createCell(Number(item.anomaly_score).toFixed(4), "anomaly-score"),
      createCell(deviations, "feature-deviations"),
    );

    elements.anomalyRows.append(row);
  }

  setText(
    elements.anomalyCount,
    `${response.count} candidate window(s). Model scores are not risk scores.`,
  );
}

function addStatusButton(container, alert, label, status) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.dataset.alertId = alert.alert_id;
  button.dataset.nextStatus = status;
  container.append(button);
}

function renderAlertRows(alerts) {
  elements.alertRows.replaceChildren();

  for (const alert of alerts) {
    const severity = String(alert.severity || "unknown").toLowerCase();
    const row = document.createElement("tr");

    row.append(
      createCell(formatTime(alert.created_at)),
      createCell(severity, `severity severity-${severity}`),
      createCell(alert.category),
      createCell(alert.source_ip || "—"),
      createCell(alert.risk_score),
      createCell(alert.status, "status"),
    );

    const actionCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";

    const detailsButton = document.createElement("button");
    detailsButton.type = "button";
    detailsButton.textContent = "Details";
    detailsButton.dataset.alertId = alert.alert_id;
    detailsButton.dataset.action = "details";
    actions.append(detailsButton);

    if (alert.status === "new") {
      addStatusButton(actions, alert, "Acknowledge", "acknowledged");
    }

    if (alert.status === "new" || alert.status === "acknowledged") {
      addStatusButton(actions, alert, "Resolve", "resolved");
      addStatusButton(actions, alert, "False positive", "false_positive");
    }

    actionCell.append(actions);
    row.append(actionCell);
    elements.alertRows.append(row);
  }

  if (alerts.length === 0) {
    const row = document.createElement("tr");
    const cell = createCell("No alerts match these filters.");
    cell.colSpan = 7;
    row.append(cell);
    elements.alertRows.append(row);
  }
}

function currentAlertQuery() {
  const params = new URLSearchParams({ limit: "100" });

  if (elements.alertSearch.value.trim()) {
    params.set("search", elements.alertSearch.value.trim());
  }
  if (elements.severityFilter.value) {
    params.set("severity", elements.severityFilter.value);
  }
  if (elements.statusFilter.value) {
    params.set("status", elements.statusFilter.value);
  }

  return params.toString();
}

async function showAlertDetails(alertId) {
  const alert = await fetchJson(
    `/api/v1/alerts/${encodeURIComponent(alertId)}`,
  );
  elements.alertDetails.replaceChildren();

  const details = [
    ["Alert ID", alert.alert_id],
    ["Created", formatTime(alert.created_at)],
    ["Category", alert.category],
    ["Severity", alert.severity],
    ["Risk score", alert.risk_score],
    ["Source IP", alert.source_ip || "—"],
    ["Destination IP", alert.destination_ip || "—"],
    ["Status", alert.status],
    ["Description", alert.description],
    ["Evidence", JSON.stringify(alert.evidence, null, 2)],
  ];

  for (const [label, value] of details) {
    const term = document.createElement("dt");
    term.textContent = label;

    const description = document.createElement("dd");
    description.textContent = value == null ? "—" : String(value);

    elements.alertDetails.append(term, description);
  }

  elements.alertDialog.showModal();
}

async function refreshDashboard() {
  if (refreshInProgress) return;

  refreshInProgress = true;
  elements.errorBanner.hidden = true;

  try {
    const [
      trafficSummary,
      trafficPage,
      allAlerts,
      criticalAlerts,
      highAlerts,
      recentAlerts,
      filteredAlerts,
      modelStatus,
      anomalyResponse,
    ] = await Promise.all([
      fetchJson("/api/v1/traffic/summary"),
      fetchJson("/api/v1/traffic/records?limit=500"),
      fetchJson("/api/v1/alerts?limit=1"),
      fetchJson("/api/v1/alerts?severity=critical&limit=1"),
      fetchJson("/api/v1/alerts?severity=high&limit=1"),
      fetchJson("/api/v1/alerts?limit=5"),
      fetchJson(`/api/v1/alerts?${currentAlertQuery()}`),
      fetchJson("/api/v1/ml/status"),
      fetchJson("/api/v1/ml/anomalies?lookback_hours=24&limit=20"),
    ]);

    latestTrafficRecords = trafficPage.items || [];

    setText(elements.totalPackets, trafficSummary.total_packets);
    setText(elements.totalAlerts, allAlerts.total);
    setText(elements.criticalAlerts, criticalAlerts.total);
    setText(elements.highAlerts, highAlerts.total);
    setText(elements.uniqueSources, trafficSummary.unique_source_ips);

    setText(elements.apiStatus, "API connected");
    elements.apiStatus.classList.remove("offline");
    setText(elements.lastUpdated, `Updated ${new Date().toLocaleTimeString()}`);

    renderTopSources(trafficSummary.top_sources || []);
    renderTimeline(latestTrafficRecords);
    renderTrafficRows(latestTrafficRecords);
    renderLatestSecurityEvents(recentAlerts.items || []);
    renderAlertRows(filteredAlerts.items || []);
    renderAnomalies(modelStatus, anomalyResponse);

    setText(
      elements.alertCount,
      `Showing ${(filteredAlerts.items || []).length} of ${filteredAlerts.total} matching alerts.`,
    );
  } catch (error) {
    setText(elements.apiStatus, "API unavailable");
    elements.apiStatus.classList.add("offline");
    elements.errorBanner.textContent =
      `Could not load dashboard data: ${error.message}`;
    elements.errorBanner.hidden = false;
  } finally {
    refreshInProgress = false;
  }
}

async function handleAlertAction(event) {
  const button = event.target.closest("button[data-alert-id]");
  if (!button) return;

  try {
    if (button.dataset.action === "details") {
      await showAlertDetails(button.dataset.alertId);
      return;
    }

    button.disabled = true;
    await fetchJson(
      `/api/v1/alerts/${encodeURIComponent(button.dataset.alertId)}/status`,
      {
        method: "PATCH",
        body: JSON.stringify({ status: button.dataset.nextStatus }),
      },
    );

    await refreshDashboard();
  } catch (error) {
    elements.errorBanner.textContent = `Alert action failed: ${error.message}`;
    elements.errorBanner.hidden = false;
  } finally {
    button.disabled = false;
  }
}

function readCookie(name) {
  const prefix = `${name}=`;
  const cookie = document.cookie
    .split("; ")
    .find((item) => item.startsWith(prefix));

  return cookie ? decodeURIComponent(cookie.slice(prefix.length)) : null;
}

function readSnowPreference() {
  const cookieValue = readCookie(SNOW_COOKIE);

  if (cookieValue !== null) {
    return ["1", "true", "on"].includes(cookieValue.toLowerCase());
  }

  try {
    const savedValue = localStorage.getItem(SNOW_STORAGE_KEY);
    return savedValue === "true" || savedValue === "1";
  } catch {
    return false;
  }
}

function writeSnowPreference(enabled) {
  const securePart = location.protocol === "https:" ? "; Secure" : "";

  document.cookie =
    `${SNOW_COOKIE}=${enabled ? "1" : "0"}; ` +
    `Path=/; Max-Age=31536000; SameSite=Lax${securePart}`;

  try {
    localStorage.setItem(SNOW_STORAGE_KEY, String(enabled));
  } catch {
    // The cookie is the cross-page preference.
  }
}

function updateSnowButton() {
  elements.snowToggle.textContent = snowEnabled ? "Snow: On" : "Snow: Off";
  elements.snowToggle.setAttribute("aria-pressed", String(snowEnabled));
}

function createSnowflakes() {
  const count = Math.min(100, Math.max(30, Math.round(window.innerWidth / 14)));

  snowflakes = Array.from({ length: count }, () => ({
    x: Math.random() * window.innerWidth,
    y: Math.random() * window.innerHeight,
    radius: Math.random() * 1.5 + 0.6,
    speed: Math.random() * 0.65 + 0.3,
    drift: Math.random() * 0.4 - 0.2,
    opacity: Math.random() * 0.4 + 0.2,
  }));
}

function resizeSnowCanvas() {
  const ratio = Math.min(window.devicePixelRatio || 1, 2);

  elements.snowCanvas.width = Math.round(window.innerWidth * ratio);
  elements.snowCanvas.height = Math.round(window.innerHeight * ratio);
  snowContext.setTransform(ratio, 0, 0, ratio, 0, 0);

  createSnowflakes();
}

function drawSnow() {
  if (!snowEnabled) return;

  snowContext.clearRect(0, 0, window.innerWidth, window.innerHeight);

  for (const flake of snowflakes) {
    snowContext.beginPath();
    snowContext.fillStyle = `rgba(232, 240, 247, ${flake.opacity})`;
    snowContext.arc(flake.x, flake.y, flake.radius, 0, Math.PI * 2);
    snowContext.fill();

    flake.y += flake.speed;
    flake.x += flake.drift;

    if (flake.y > window.innerHeight + 4) {
      flake.y = -4;
      flake.x = Math.random() * window.innerWidth;
    }

    if (flake.x < -4) flake.x = window.innerWidth + 4;
    if (flake.x > window.innerWidth + 4) flake.x = -4;
  }

  snowFrame = window.requestAnimationFrame(drawSnow);
}

function stopSnow() {
  if (snowFrame !== null) {
    window.cancelAnimationFrame(snowFrame);
    snowFrame = null;
  }

  snowContext.clearRect(0, 0, window.innerWidth, window.innerHeight);
}

function applySnowPreference(enabled) {
  snowEnabled = enabled;
  updateSnowButton();

  if (snowEnabled) {
    resizeSnowCanvas();

    if (snowFrame === null) {
      drawSnow();
    }
  } else {
    stopSnow();
  }
}

function initializeSnowfall() {
  snowContext = elements.snowCanvas.getContext("2d");

  if (!snowContext) {
    elements.snowToggle.disabled = true;
    return;
  }

  applySnowPreference(readSnowPreference());

  elements.snowToggle.addEventListener("click", () => {
    const nextValue = !snowEnabled;
    writeSnowPreference(nextValue);
    applySnowPreference(nextValue);
  });

  window.addEventListener("resize", () => {
    if (snowEnabled) resizeSnowCanvas();
    renderTimeline(latestTrafficRecords);
  });

  window.setInterval(() => {
    const sharedPreference = readSnowPreference();

    if (sharedPreference !== snowEnabled) {
      applySnowPreference(sharedPreference);
    }
  }, 1000);
}

elements.refreshButton.addEventListener("click", refreshDashboard);
elements.applyFilters.addEventListener("click", refreshDashboard);
elements.alertRows.addEventListener("click", handleAlertAction);

elements.closeDialog.addEventListener("click", () => {
  elements.alertDialog.close();
});

elements.alertSearch.addEventListener("keydown", (event) => {
  if (event.key === "Enter") refreshDashboard();
});

bindChartTooltip();
initializeSnowfall();
refreshDashboard();
window.setInterval(refreshDashboard, 5000);