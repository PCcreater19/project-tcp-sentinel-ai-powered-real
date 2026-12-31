"use strict";

const apiStatus = document.querySelector("#apiStatus");
const pageMessage = document.querySelector("#pageMessage");
const snowToggle = document.querySelector("#snowToggle");
const snowCanvas = document.querySelector("#snowCanvas");

const SNOW_COOKIE = "tcp_sentinel_snow";
const SNOW_STORAGE_KEY = "tcp-sentinel-dashboard-snow-enabled";

let snowEnabled = false;
let snowFrame = null;
let snowflakes = [];
let snowContext = null;

function formatTime(value) {
  if (!value) return "—";

  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function setMessage(element, message) {
  element.textContent = message || "";
}

function readCookie(name) {
  const prefix = `${name}=`;
  const cookie = document.cookie
    .split("; ")
    .find((item) => item.startsWith(prefix));

  return cookie ? decodeURIComponent(cookie.slice(prefix.length)) : null;
}

function readSnowPreference() {
  const value = readCookie(SNOW_COOKIE);

  if (value !== null) {
    return ["1", "true", "on"].includes(value.toLowerCase());
  }

  try {
    const saved = localStorage.getItem(SNOW_STORAGE_KEY);
    return saved === "true" || saved === "1";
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
    // The cookie is shared between localhost ports.
  }
}

function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function updateSnowButton() {
  snowToggle.textContent = snowEnabled ? "Snow: On" : "Snow: Off";
  snowToggle.setAttribute("aria-pressed", String(snowEnabled));
  snowToggle.title = prefersReducedMotion()
    ? "Snowfall is manually controlled by this button"
    : "Turn snowfall on or off";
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

  snowCanvas.width = Math.round(window.innerWidth * ratio);
  snowCanvas.height = Math.round(window.innerHeight * ratio);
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
  snowContext = snowCanvas.getContext("2d");

  if (!snowContext) {
    snowToggle.disabled = true;
    return;
  }

  applySnowPreference(readSnowPreference());

  snowToggle.addEventListener("click", () => {
    const nextValue = !snowEnabled;
    writeSnowPreference(nextValue);
    applySnowPreference(nextValue);
  });

  window.addEventListener("resize", () => {
    if (snowEnabled) resizeSnowCanvas();
  });

  window.setInterval(() => {
    const sharedValue = readSnowPreference();

    if (sharedValue !== snowEnabled) {
      applySnowPreference(sharedValue);
    }
  }, 1000);
}

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  let body = {};
  try {
    body = await response.json();
  } catch {
    body = {};
  }

  if (!response.ok) {
    const detail = Array.isArray(body.detail)
      ? body.detail.map((item) => item.msg || "Invalid request").join(", ")
      : body.detail;

    throw new Error(detail || `Request failed (${response.status})`);
  }

  apiStatus.textContent = "API connected";
  return body;
}

function renderTable(container, headers, rows, emptyMessage) {
  container.replaceChildren();

  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");

  for (const header of headers) {
    const cell = document.createElement("th");
    cell.textContent = header;
    headerRow.append(cell);
  }

  thead.append(headerRow);
  table.append(thead);

  const tbody = document.createElement("tbody");

  if (rows.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = headers.length;
    cell.textContent = emptyMessage;
    row.append(cell);
    tbody.append(row);
  } else {
    for (const values of rows) {
      const row = document.createElement("tr");

      values.forEach((value, index) => {
        const cell = document.createElement("td");
        cell.textContent = value == null ? "—" : String(value);

        if (headers[index] === "Severity" && value) {
          const severity = String(value).toLowerCase();
          cell.className = `severity severity-${severity}`;
        }

        row.append(cell);
      });

      tbody.append(row);
    }
  }

  table.append(tbody);
  container.append(table);
}

async function loadSummary() {
  const summary = await apiRequest(
    "/api/v1/threats/summary?lookback_hours=24",
  );

  document.querySelector("#totalAlerts").textContent = summary.total_alerts;
  document.querySelector("#criticalAlerts").textContent =
    summary.alerts_by_severity?.critical || 0;
  document.querySelector("#highAlerts").textContent =
    summary.alerts_by_severity?.high || 0;
  document.querySelector("#detectionEvents").textContent =
    summary.detection_events;
  document.querySelector("#uniqueSources").textContent =
    summary.unique_source_ips;
}

function riskLabel(score) {
  if (score <= 29) return "Low";
  if (score <= 59) return "Medium";
  if (score <= 79) return "High";
  return "Critical";
}

function renderSourceAnalysis(data) {
  const results = document.querySelector("#sourceResults");
  results.hidden = false;

  document.querySelector("#sourcePackets").textContent = data.packet_count;
  document.querySelector("#sourceBytes").textContent = data.total_bytes;
  document.querySelector("#sourcePorts").textContent =
    data.unique_destination_ports;
  document.querySelector("#sourceLastSeen").textContent =
    formatTime(data.last_seen);

  const alertScores = (data.alerts || [])
    .map((item) => Number(item.risk_score))
    .filter((score) => Number.isFinite(score) && score >= 0 && score <= 100);

  const riskScoreElement = document.querySelector("#sourceRiskScore");
  const riskCategoryElement = document.querySelector("#sourceRiskCategory");

  if (alertScores.length === 0) {
    riskScoreElement.textContent = "—";
    riskCategoryElement.textContent = "No scored alert";
    riskCategoryElement.className = "risk-label";
  } else {
    const highestScore = Math.max(...alertScores);
    const category = riskLabel(highestScore).toLowerCase();

    riskScoreElement.textContent = String(highestScore);
    riskCategoryElement.textContent = riskLabel(highestScore);
    riskCategoryElement.className = `risk-label risk-${category}`;
  }

  renderTable(
    document.querySelector("#portResults"),
    ["Destination port", "Packets"],
    (data.top_destination_ports || []).map((item) => [
      item.destination_port,
      item.packet_count,
    ]),
    "No destination-port records in this period.",
  );

  renderTable(
    document.querySelector("#alertResults"),
    ["Created", "Category", "Severity", "Score", "Status"],
    (data.alerts || []).map((item) => [
      formatTime(item.created_at),
      item.category,
      item.severity,
      item.risk_score,
      item.status,
    ]),
    "No alerts for this source in this period.",
  );

  renderTable(
    document.querySelector("#detectionResults"),
    ["Time", "Category", "Detector", "Confidence"],
    (data.detection_events || []).map((item) => [
      formatTime(item.occurred_at),
      item.category,
      item.detector,
      Number(item.confidence).toFixed(2),
    ]),
    "No detection events for this source in this period.",
  );

  const reputation = data.latest_reputation;
  document.querySelector("#reputationResult").textContent = reputation
    ? `${reputation.provider}: ${reputation.lookup_status}; score ${
        reputation.reputation_score ?? "unavailable"
      }; ${reputation.verdict ?? "no verdict"}`
    : "No stored reputation lookup.";
}

async function analyzeSource() {
  const address = document.querySelector("#sourceIp").value.trim();
  if (!address) return;

  setMessage(
    document.querySelector("#sourceMessage"),
    "Loading source analysis…",
  );

  try {
    const data = await apiRequest(
      `/api/v1/threats/sources/${encodeURIComponent(address)}?lookback_hours=24&limit=25`,
    );

    renderSourceAnalysis(data);
    setMessage(document.querySelector("#sourceMessage"), "");
  } catch (error) {
    document.querySelector("#sourceResults").hidden = true;
    setMessage(document.querySelector("#sourceMessage"), error.message);
  }
}

async function lookupReputation() {
  const address = document.querySelector("#sourceIp").value.trim();

  if (!address) {
    setMessage(
      document.querySelector("#sourceMessage"),
      "Enter an IP address first.",
    );
    return;
  }

  setMessage(
    document.querySelector("#sourceMessage"),
    "Checking reputation…",
  );

  try {
    const result = await apiRequest(
      `/api/v1/intelligence/ip/${encodeURIComponent(address)}/lookup`,
      { method: "POST" },
    );

    document.querySelector("#sourceResults").hidden = false;
    document.querySelector("#reputationResult").textContent =
      `${result.provider}: ${result.lookup_status}; score ${
        result.reputation_score ?? "unavailable"
      }; ${result.verdict ?? "no verdict"}`;

    setMessage(document.querySelector("#sourceMessage"), "");
  } catch (error) {
    setMessage(document.querySelector("#sourceMessage"), error.message);
  }
}

async function loadReports() {
  const result = await apiRequest("/api/v1/reports?limit=20&offset=0");

  renderTable(
    document.querySelector("#reportResults"),
    ["Title", "Generated", "Period", "Alerts", "Summary"],
    (result.items || []).map((item) => [
      item.title,
      formatTime(item.generated_at),
      `${formatTime(item.period_start)} to ${formatTime(item.period_end)}`,
      item.alert_count,
      item.summary,
    ]),
    "No reports have been generated.",
  );
}

async function createReport(event) {
  event.preventDefault();

  const startValue = document.querySelector("#periodStart").value;
  const endValue = document.querySelector("#periodEnd").value;
  const title = document.querySelector("#reportTitle").value.trim();

  if (!startValue || !endValue || !title) {
    setMessage(
      document.querySelector("#reportMessage"),
      "Enter a title and both report dates.",
    );
    return;
  }

  if (new Date(endValue) <= new Date(startValue)) {
    setMessage(
      document.querySelector("#reportMessage"),
      "Period end must be later than period start.",
    );
    return;
  }

  setMessage(
    document.querySelector("#reportMessage"),
    "Generating report…",
  );

  try {
    await apiRequest("/api/v1/reports", {
      method: "POST",
      body: JSON.stringify({
        title,
        period_start: new Date(startValue).toISOString(),
        period_end: new Date(endValue).toISOString(),
      }),
    });

    setMessage(
      document.querySelector("#reportMessage"),
      "Report generated.",
    );
    await loadReports();
  } catch (error) {
    setMessage(document.querySelector("#reportMessage"), error.message);
  }
}

async function refreshPage() {
  try {
    apiStatus.textContent = "Loading";
    await Promise.all([loadSummary(), loadReports()]);
    setMessage(pageMessage, "");
  } catch (error) {
    apiStatus.textContent = "API unavailable";
    setMessage(pageMessage, error.message);
  }
}

document.querySelector("#sourceForm").addEventListener("submit", (event) => {
  event.preventDefault();
  analyzeSource();
});

document.querySelector("#lookupButton").addEventListener("click", lookupReputation);
document.querySelector("#reportForm").addEventListener("submit", createReport);
document.querySelector("#refreshButton").addEventListener("click", refreshPage);

initializeSnowfall();
refreshPage();