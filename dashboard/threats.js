"use strict";

const apiStatus = document.querySelector("#apiStatus");
const pageMessage = document.querySelector("#pageMessage");

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function setMessage(element, message) {
  element.textContent = message || "";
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
    throw new Error(body.detail || `Request failed (${response.status})`);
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
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value == null ? "—" : String(value);
        row.append(cell);
      }
      tbody.append(row);
    }
  }

  table.append(tbody);
  container.append(table);
}

async function loadSummary() {
  const summary = await apiRequest("/api/v1/threats/summary?lookback_hours=24");
  document.querySelector("#totalAlerts").textContent = summary.total_alerts;
  document.querySelector("#criticalAlerts").textContent =
    summary.alerts_by_severity.critical || 0;
  document.querySelector("#highAlerts").textContent =
    summary.alerts_by_severity.high || 0;
  document.querySelector("#detectionEvents").textContent =
    summary.detection_events;
  document.querySelector("#uniqueSources").textContent =
    summary.unique_source_ips;
}

function renderSourceAnalysis(data) {
  document.querySelector("#sourceResults").hidden = false;
  document.querySelector("#sourcePackets").textContent = data.packet_count;
  document.querySelector("#sourceBytes").textContent = data.total_bytes;
  document.querySelector("#sourcePorts").textContent =
    data.unique_destination_ports;
  document.querySelector("#sourceLastSeen").textContent =
    formatTime(data.last_seen);

  renderTable(
    document.querySelector("#portResults"),
    ["Destination port", "Packets"],
    data.top_destination_ports.map((item) => [
      item.destination_port,
      item.packet_count,
    ]),
    "No destination-port records in this period.",
  );

  renderTable(
    document.querySelector("#alertResults"),
    ["Created", "Category", "Severity", "Score", "Status"],
    data.alerts.map((item) => [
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
    data.detection_events.map((item) => [
      formatTime(item.occurred_at),
      item.category,
      item.detector,
      Number(item.confidence).toFixed(2),
    ]),
    "No detection events for this source in this period.",
  );

  const reputation = data.latest_reputation;
  const reputationText = reputation
    ? `${reputation.provider}: ${reputation.lookup_status}; score ${
        reputation.reputation_score ?? "unavailable"
      }; ${reputation.verdict ?? "no verdict"}`
    : "No stored reputation lookup.";
  document.querySelector("#reputationResult").textContent = reputationText;
}

async function analyzeSource() {
  const input = document.querySelector("#sourceIp");
  const address = input.value.trim();
  if (!address) return;

  setMessage(document.querySelector("#sourceMessage"), "Loading source analysis…");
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

  setMessage(document.querySelector("#sourceMessage"), "Checking reputation…");
  try {
    const result = await apiRequest(
      `/api/v1/intelligence/ip/${encodeURIComponent(address)}/lookup`,
      { method: "POST" },
    );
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
    result.items.map((item) => [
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

  setMessage(document.querySelector("#reportMessage"), "Generating report…");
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

refreshPage();