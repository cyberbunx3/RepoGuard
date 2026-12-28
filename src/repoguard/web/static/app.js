"use strict";

const meta = document.querySelector('meta[name="repoguard-session"]');
const secret = meta.content;
meta.remove();

const $ = (id) => document.getElementById(id);
let timer = null;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

async function api(path, body) {
  const options = { headers: { "X-RepoGuard-Secret": secret }, credentials: "same-origin" };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "The request failed.");
  return data;
}

function showError(message) {
  $("error").textContent = message || "";
  $("error").hidden = !message;
}

function setBusy(busy, message) {
  $("progress").hidden = !busy;
  $("inspect").disabled = busy;
  $("message").textContent = message || "";
}

function list(title, items) {
  const section = el("div");
  section.append(el("h2", title));
  const ul = el("ul");
  for (const item of items) ul.append(el("li", item));
  section.append(ul);
  return section;
}

function finding(item) {
  const box = el("details", null, item.severity);
  const summary = el("summary");
  summary.append(el("span", item.severity_label, "tag"), el("span", item.title));
  const dl = el("dl");
  for (const [label, value] of item.fields) {
    const dd = el("dd");
    dd.append(label === "Code" ? el("code", value, value.includes("\n") ? "lines" : null)
      : document.createTextNode(value));
    dl.append(el("dt", label), dd);
  }
  box.append(summary, dl);
  if (item.severity === "high") box.open = true;
  return box;
}

function render(report) {
  const root = $("report");
  root.replaceChildren();

  const outcome = el("div", null, `outcome ${report.outcome_key}`);
  outcome.append(el("h2", report.outcome), el("p", report.summary));
  for (const line of report.incomplete) outcome.append(el("p", line));
  root.append(outcome);

  root.append(el("h2", "Coverage"));
  const table = el("table");
  for (const [name, status, key] of report.coverage) {
    const row = el("tr");
    row.append(el("td", name), el("td", status, `status-${key}`));
    table.append(row);
  }
  root.append(table, el("p", `Files inspected: ${report.files_seen}`, "muted"));

  root.append(el("h2", `Findings (${report.findings.length})`));
  if (!report.findings.length) root.append(el("p", "No findings were reported."));
  for (const item of report.findings) root.append(finding(item));

  if (report.gaps.length) root.append(list("What was not inspected", report.gaps));
  if (report.notes.length) root.append(list("Notes and limitations", report.notes));
  root.append(el("p", report.disclaimer, "muted"));
}

function update(status) {
  clearTimeout(timer);
  if (status.state === "running" || status.state === "cancelling") {
    setBusy(true, status.message);
    $("cancel").disabled = status.state === "cancelling";
    timer = setTimeout(poll, 1000);
    return;
  }
  setBusy(false);
  if (status.state === "done") render(status.report);
  else if (status.state === "error" || status.state === "cancelled") showError(status.message);
}

async function poll() {
  try {
    update(await api("/api/status"));
  } catch (err) {
    setBusy(false);
    showError(err.message);
  }
}

const REFERENCE_STATES = {
  fresh: ["Up to date", "complete"], outdated: ["Outdated", "incomplete"],
  missing: ["Not downloaded", "incomplete"], damaged: ["Damaged", "incomplete"],
};

async function loadReference() {
  const root = $("reference");
  try {
    const { datasets } = await api("/api/reference");
    const table = el("table");
    const head = el("tr");
    for (const label of ["Data", "Ecosystem", "Last update", "Age", "Status"]) head.append(el("th", label));
    table.append(head);
    for (const d of datasets) {
      const [text, key] = REFERENCE_STATES[d.state] || REFERENCE_STATES.damaged;
      const row = el("tr");
      row.append(el("td", d.capability), el("td", d.ecosystem),
        el("td", d.updated ? new Date(d.updated).toLocaleString() : "—"),
        el("td", d.age_days === null ? "—" : `${d.age_days} of ${d.limit_days} days`),
        el("td", d.unscoped ? `${text}, incomplete coverage (${d.unscoped} unidentified)`
          : d.excluded ? `${text}, ${d.excluded} ${d.excluded === 1 ? "record" : "records"} excluded` : text,
          `status-${d.unscoped ? "incomplete" : key}`));
      table.append(row);
    }
    root.replaceChildren(el("h2", "Reference data"), table,
      el("p", "To download or refresh this data, run repoguard update-reference in a terminal.", "muted"));
  } catch (_) {
    root.replaceChildren(el("h2", "Reference data"), el("p", "Reference data status is unavailable."));
  }
}
loadReference();

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showError("");
  $("report").replaceChildren();
  setBusy(true, "Starting");
  try {
    update(await api("/api/inspect", { url: $("url").value.trim() }));
  } catch (err) {
    setBusy(false);
    showError(err.message);
  }
});

$("cancel").addEventListener("click", async () => {
  try {
    update(await api("/api/cancel", {}));
  } catch (err) {
    showError(err.message);
  }
});

$("quit").addEventListener("click", async () => {
  clearTimeout(timer);
  try { await api("/api/quit", {}); } catch (_) { /* service may already be stopping */ }
  document.querySelector("main").replaceChildren(el("p", "RepoGuard has stopped. You can close this tab."));
});
