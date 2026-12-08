const $ = (selector) => document.querySelector(selector);
let latestDomain = "";
let toastTimer;

function showToast(message) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2800);
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function setBusy(button, busy, label) {
  button.disabled = busy;
  if (busy) {
    button.dataset.originalText = button.textContent;
    button.textContent = label;
  } else if (button.dataset.originalText) {
    button.textContent = button.dataset.originalText;
    delete button.dataset.originalText;
  }
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function loadStatus() {
  try {
    const data = await api("/api/status");
    const nameservers = data.resolver.nameservers || [];
    $("#resolverNames").textContent = nameservers.length ? nameservers.join(" · ") : "Resolver not detected";
    $("#resolverSource").textContent = data.resolver.note || data.resolver.source;
  } catch (error) {
    $("#resolverNames").textContent = "Unable to read resolver";
    $("#resolverSource").textContent = error.message;
  }
}

function renderRecords(records) {
  const grid = $("#recordGrid");
  grid.replaceChildren();
  const types = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "DMARC"];
  for (const type of types) {
    const data = records[type] || { records: [], ttl: null, state: "Not checked" };
    const card = element("article", "record-card");
    const head = element("div", "record-card-head");
    head.append(element("span", "", type === "DMARC" ? "_DMARC TXT" : `${type} RECORD`));
    head.append(element("span", "record-count", String(data.records.length)));
    const values = element("div", "record-values");
    if (data.records.length) {
      data.records.slice(0, 4).forEach((value) => values.append(element("div", "record-value", value)));
      if (data.records.length > 4) values.append(element("div", "record-empty", `+ ${data.records.length - 4} more`));
    } else {
      values.append(element("div", "record-empty", data.state || "No records returned"));
    }
    if (data.ttl !== null && data.ttl !== undefined) values.append(element("div", "record-empty", `TTL ${data.ttl}s`));
    card.append(head, values);
    grid.append(card);
  }
}

function renderFindings(findings) {
  const list = $("#findingsList");
  list.replaceChildren();
  for (const finding of findings || []) {
    const row = element("article", `finding ${finding.severity || "info"}`);
    row.append(element("span", "finding-mark"));
    const body = element("div", "");
    body.append(element("strong", "", finding.title || "Finding"));
    body.append(element("p", "", finding.detail || ""));
    row.append(body);
    list.append(row);
  }
  $("#findingCount").textContent = `${(findings || []).length} signal(s)`;
}

function renderResult(result) {
  latestDomain = result.domain;
  $("#resultEmpty").hidden = true;
  $("#resultPanel").hidden = false;
  $("#resultDomain").textContent = result.domain;
  $("#resultTime").textContent = `Checked ${formatDate(result.checked_at)}`;
  const status = $("#resultStatus");
  status.textContent = result.summary;
  status.className = "status-pill" + (result.warning_count ? " warning" : (result.summary.includes("Informational") ? " info" : ""));
  renderRecords(result.records || {});
  renderFindings(result.findings || []);
  $("#resultResolver").textContent = `Resolver: ${(result.resolver || []).join(", ") || "system resolver"}`;
}

async function analyzeDomain(domain) {
  const button = $("#analyzeButton");
  setBusy(button, true, "Checking DNS…");
  $("#formError").hidden = true;
  try {
    const data = await api("/api/analyze", { method: "POST", body: JSON.stringify({ domain }) });
    renderResult(data.result);
    await Promise.all([loadHistory(), loadStats()]);
    showToast(`DNS check completed for ${data.result.domain}`);
  } catch (error) {
    $("#formError").textContent = error.message;
    $("#formError").hidden = false;
  } finally {
    setBusy(button, false);
  }
}

async function loadWatchlist() {
  const data = await api("/api/watchlist");
  const list = $("#watchItems");
  list.replaceChildren();
  $("#watchCount").textContent = String(data.items.length);
  if (!data.items.length) {
    list.append(element("div", "small-empty", "Your watchlist is empty."));
    return;
  }
  for (const item of data.items) {
    const row = element("div", "watch-item");
    const name = element("div", "watch-domain", item.domain);
    name.append(element("small", "watch-meta", `Added ${formatDate(item.added_at)}`));
    const check = element("button", "text-button", "Check");
    check.type = "button";
    check.addEventListener("click", () => analyzeDomain(item.domain));
    const remove = element("button", "delete-watch", "×");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${item.domain}`);
    remove.addEventListener("click", async () => {
      try {
        await api(`/api/watchlist/${item.id}`, { method: "DELETE" });
        await loadWatchlist();
        await loadStats();
        showToast(`${item.domain} removed from watchlist`);
      } catch (error) { showToast(error.message); }
    });
    row.append(name, check, remove);
    list.append(row);
  }
}

async function loadHistory() {
  const data = await api("/api/history");
  const body = $("#historyBody");
  body.replaceChildren();
  if (!data.items.length) {
    const tr = element("tr");
    const td = element("td", "table-empty", "No scans yet. Analyze a domain to begin.");
    td.colSpan = 4;
    tr.append(td);
    body.append(tr);
    return data.items;
  }
  for (const item of data.items) {
    const tr = element("tr");
    tr.append(element("td", "table-domain", item.domain));
    tr.append(element("td", "", formatDate(item.checked_at)));
    tr.append(element("td", "", item.summary));
    tr.append(element("td", "", String(item.warning_count)));
    body.append(tr);
  }
  return data.items;
}

async function loadStats() {
  try {
    const [history, watchlist] = await Promise.all([api("/api/history"), api("/api/watchlist")]);
    $("#statScans").textContent = String(history.items.length);
    $("#statWatch").textContent = String(watchlist.items.length);
    $("#statWarnings").textContent = String(history.items.reduce((total, item) => total + Number(item.warning_count || 0), 0));
    $("#watchCount").textContent = String(watchlist.items.length);
  } catch (_) { /* status is shown elsewhere */ }
}

$("#analyzeForm").addEventListener("submit", (event) => {
  event.preventDefault();
  analyzeDomain($("#domainInput").value);
});

$("#watchForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("#watchInput");
  $("#watchError").hidden = true;
  try {
    const data = await api("/api/watchlist", { method: "POST", body: JSON.stringify({ domain: input.value }) });
    input.value = "";
    await loadWatchlist();
    await loadStats();
    showToast(`${data.item.domain} added to watchlist`);
  } catch (error) {
    $("#watchError").textContent = error.message;
    $("#watchError").hidden = false;
  }
});

$("#scanWatchlist").addEventListener("click", async () => {
  const button = $("#scanWatchlist");
  setBusy(button, true, "Checking watchlist…");
  $("#watchMessage").textContent = "DNS lookups are running. This may take a little while.";
  try {
    const data = await api("/api/watchlist/scan", { method: "POST", body: "{}" });
    $("#watchMessage").textContent = `Completed ${data.results.length} domain check(s).`;
    if (data.results.length) renderResult(data.results[0]);
    await Promise.all([loadHistory(), loadStats()]);
    showToast("Watchlist checks completed");
  } catch (error) {
    $("#watchMessage").textContent = error.message;
  } finally { setBusy(button, false); }
});

$("#addResultWatchlist").addEventListener("click", async () => {
  if (!latestDomain) return;
  try {
    await api("/api/watchlist", { method: "POST", body: JSON.stringify({ domain: latestDomain }) });
    await Promise.all([loadWatchlist(), loadStats()]);
    showToast(`${latestDomain} added to watchlist`);
  } catch (error) { showToast(error.message); }
});

$("#refreshStatus").addEventListener("click", loadStatus);
$("#refreshHistory").addEventListener("click", async () => { await loadHistory(); await loadStats(); showToast("History refreshed"); });

document.querySelectorAll(".sample-domain").forEach((button) => {
  button.addEventListener("click", () => {
    $("#domainInput").value = button.dataset.domain;
    $("#domainInput").focus();
  });
});

async function initialize() {
  try {
    await Promise.all([loadStatus(), loadWatchlist(), loadHistory(), loadStats()]);
  } catch (error) { showToast(`Dashboard data could not load: ${error.message}`); }
}
initialize();
