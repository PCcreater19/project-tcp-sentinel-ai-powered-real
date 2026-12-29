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
  alertCount: document.querySelector("#alertCount"),
  topSources: document.querySelector("#topSources"),
  trafficChart: document.querySelector("#trafficChart"),
  alertSearch: document.querySelector("#alertSearch"),
  severityFilter: document.querySelector("#severityFilter"),
  statusFilter: document.querySelector("#statusFilter"),
  alertDialog: document.querySelector("#alertDialog"),
  alertDetails: document.querySelector("#alertDetails"),
  mlStatus: document.querySelector("#mlStatus"),
  anomalyRows: document.querySelector("#anomalyRows"),
  anomalyCount: document.querySelector("#anomalyCount"),
};

let refreshInProgress = false;
let latestTrafficRecords = [];

async function fetchJson(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });

  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (body.detail) detail = body.detail;
    } catch {
      // Keep the HTTP status text when the response is not JSON.
    }
    throw new Error(detail);
  }

  return response.json();
}

function setText(element, value) {
  element.textContent = String(value);
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}

function createCell(text, className = "") {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = text ?? "—";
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

  if (sources.length === 0) {
    const item = document.createElement("li");
    item.className = "muted";
    item.textContent = "No source activity in this window.";
    elements.topSources.append(item);
    return;
  }

  for (const source of sources) {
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

function renderTimeline(records) {
  const canvas = elements.trafficChart;
  const context = canvas.getContext("2d");
  if (!context) return;

  const ratio = window.devicePixelRatio || 1;
  const width = Math.max(canvas.clientWidth, 300);
  const height = 220;

  canvas.width = width * ratio;
  canvas.height = height * ratio;
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  context.clearRect(0, 0, width, height);

  const left = 36;
  const right = 12;
  const top = 14;
  const bottom = 28;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;

  context.strokeStyle = "#26384c";
  context.fillStyle = "#91a2b7";
  context.font = "11px Segoe UI, Arial, sans-serif";

  for (let line = 0; line <= 3; line += 1) {
    const y = top + (plotHeight * line) / 3;
    context.beginPath();
    context.moveTo(left, y);
    context.lineTo(width - right, y);
    context.stroke();
  }

  if (records.length === 0) {
    context.fillText("No traffic records to chart", left + 8, top + 28);
    return;
  }

  const timestamps = records
    .map((record) => new Date(record.captured_at).getTime())
    .filter(Number.isFinite);

  if (timestamps.length === 0) {
    context.fillText("No valid timestamps to chart", left + 8, top + 28);
    return;
  }

  let minimum = Math.min(...timestamps);
  let maximum = Math.max(...timestamps);
  if (minimum === maximum) maximum = minimum + 1;

  const binCount = 12;
  const bins = new Array(binCount).fill(0);

  for (const timestamp of timestamps) {
    const index = Math.min(
      binCount - 1,
      Math.floor(((timestamp - minimum) / (maximum - minimum)) * binCount),
    );
    bins[index] += 1;
  }

  const peak = Math.max(...bins, 1);
  const gap = 5;
  const barWidth = (plotWidth - gap * (binCount - 1)) / binCount;

  bins.forEach((count, index) => {
    const barHeight = (count / peak) * (plotHeight - 8);
    const x = left + index * (barWidth + gap);
    const y = top + plotHeight - barHeight;

    context.fillStyle = "#50d3b2";
    context.fillRect(x, y, barWidth, barHeight);
  });

  context.fillStyle = "#91a2b7";
  context.fillText("Older", left, height - 7);
  context.fillText("Newer", width - right - 38, height - 7);
}

function renderAnomalies(modelStatus, response) {
  elements.anomalyRows.replaceChildren();

  const modelLoaded = modelStatus.model_loaded && response.model_loaded;
  setText(elements.mlStatus, modelLoaded ? "Model loaded" : "Model unavailable");
  elements.mlStatus.classList.toggle("offline", !modelLoaded);

  if (!modelLoaded || response.items.length === 0) {
    const row = document.createElement("tr");
    const cell = createCell(
      response.message || modelStatus.message || "No anomaly candidates found.",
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

  for (const item of response.items) {
    const row = document.createElement("tr");
    const deviations = item.top_feature_deviations
      .map((entry) => `${entry.feature}: ${entry.deviation.toFixed(2)}`)
      .join(", ");

    row.append(
      createCell(formatTime(item.window_start)),
      createCell(item.source_ip),
      createCell(item.anomaly_score.toFixed(4), "anomaly-score"),
      createCell(deviations, "feature-deviations"),
    );
    elements.anomalyRows.append(row);
  }

  setText(
    elements.anomalyCount,
    `${response.count} candidate window(s). Scores are model-relative, not risk scores.`,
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
    const row = document.createElement("tr");
    row.append(
      createCell(formatTime(alert.created_at)),
      createCell(alert.severity, `severity severity-${alert.severity}`),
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
  const alert = await fetchJson(`/api/v1/alerts/${encodeURIComponent(alertId)}`);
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
    description.textContent = value;

    elements.alertDetails.append(term, description);
  }

  elements.alertDialog.showModal();
}

async function refreshDashboard() {
  if (refreshInProgress) return;
  refreshInProgress = true;
  elements.errorBanner.hidden = true;

  try {
    const alertPath = `/api/v1/alerts?${currentAlertQuery()}`;
    const [
      trafficSummary,
      trafficPage,
      allAlerts,
      criticalAlerts,
      highAlerts,
      filteredAlerts,
      modelStatus,
      anomalyResponse,
    ] = await Promise.all([
      fetchJson("/api/v1/traffic/summary"),
      fetchJson("/api/v1/traffic/records?limit=500"),
      fetchJson("/api/v1/alerts?limit=1"),
      fetchJson("/api/v1/alerts?severity=critical&limit=1"),
      fetchJson("/api/v1/alerts?severity=high&limit=1"),
      fetchJson(alertPath),
      fetchJson("/api/v1/ml/status"),
      fetchJson("/api/v1/ml/anomalies?lookback_hours=24&limit=20"),
    ]);

    latestTrafficRecords = trafficPage.items;
    setText(elements.totalPackets, trafficSummary.total_packets);
    setText(elements.totalAlerts, allAlerts.total);
    setText(elements.criticalAlerts, criticalAlerts.total);
    setText(elements.highAlerts, highAlerts.total);
    setText(elements.uniqueSources, trafficSummary.unique_source_ips);
    setText(elements.apiStatus, "API connected");
    elements.apiStatus.classList.remove("offline");
    setText(elements.lastUpdated, `Updated ${new Date().toLocaleTimeString()}`);

    renderTopSources(trafficSummary.top_sources);
    renderTrafficRows(latestTrafficRecords);
    renderTimeline(latestTrafficRecords);
    renderAlertRows(filteredAlerts.items);
    renderAnomalies(modelStatus, anomalyResponse);

    setText(
      elements.alertCount,
      `Showing ${filteredAlerts.items.length} of ${filteredAlerts.total} matching alerts.`,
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

document.querySelector("#refreshButton").addEventListener("click", refreshDashboard);
document.querySelector("#applyFilters").addEventListener("click", refreshDashboard);
elements.alertRows.addEventListener("click", handleAlertAction);

document.querySelector("#closeDialog").addEventListener("click", () => {
  elements.alertDialog.close();
});

elements.alertSearch.addEventListener("keydown", (event) => {
  if (event.key === "Enter") refreshDashboard();
});

window.addEventListener("resize", () => renderTimeline(latestTrafficRecords));

refreshDashboard();
window.setInterval(refreshDashboard, 5000);