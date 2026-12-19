const $ = (selector) => document.querySelector(selector);
const escapeHtml = (value) => String(value)
  .replaceAll("&", "&amp;")
  .replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;")
  .replaceAll('"', "&quot;")
  .replaceAll("'", "&#039;");

function selected(name) {
  return document.querySelector(`input[name="${name}"]:checked`).value;
}

function renderMarkdownLite(text) {
  return escapeHtml(text)
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    .split("\n\n")
    .map((paragraph) => `<p>${paragraph.replaceAll("\n", "<br>")}</p>`)
    .join("");
}

async function checkHealth() {
  try {
    const response = await fetch("/api/health");
    const data = await response.json();
    $("#health").classList.add("ready");
    $("#health").innerHTML = `<span></span> Ready · ${data.knowledge_documents} sources indexed`;
  } catch (_) {
    $("#health").textContent = "System unavailable";
  }
}

const logs = $("#logs");
let sampleRequest = 0;

function showRaw(raw) {
  logs.hidden = !raw;
  $("#preview-pane").hidden = raw;
  $("#preview").setAttribute("aria-pressed", String(!raw));
  $("#edit").setAttribute("aria-pressed", String(raw));
  if (raw) logs.focus();
}

function updatePreview() {
  const lines = logs.value.split(/\r?\n/).filter(line => line.trim());
  $("#count").textContent = lines.length + (lines.length === 1 ? " line" : " lines");
  const rows = $("#rows");
  rows.replaceChildren();
  // Keep the preview small without truncating the submitted text.
  for (const line of lines.slice(0, 200)) {
    const row = rows.insertRow();
    let item;
    try { item = JSON.parse(line); } catch { /* Plain SSH line */ }
    if (!item?.event_type) {
      const cell = row.insertCell();
      cell.colSpan = 4;
      cell.textContent = line;
      continue;
    }
    const time = String(item.timestamp || "—");
    const clock = time.match(/^\d{4}-\d\d-\d\dT(\d\d:\d\d:\d\d)Z$/);
    const stamp = row.insertCell();
    stamp.textContent = clock ? clock[1] + "Z" : time;
    stamp.title = time;
    const event = row.insertCell();
    event.textContent = String(item.event_type).replaceAll("_", " ");
    event.title = String(item.message || "");
    event.className = "event";
    row.insertCell().textContent = item.user || item.hostname || "—";
    row.insertCell().textContent = item.source_ip || "—";
  }
  if (lines.length > 200) $("#count").textContent += " · First 200 shown in table";
  if (!lines.length) {
    const cell = rows.insertRow().insertCell();
    cell.colSpan = 4;
    cell.textContent = "Load a scenario or paste events in Raw logs.";
  }
}

function invalidate() {
  sampleRequest++;
  $("#results").hidden = true;
  $("#error").hidden = true;
}

async function loadSample(php = false) {
  invalidate();
  const request = sampleRequest;
  try {
    const response = await fetch(php ? "/api/sample/php2shell" : "/api/sample");
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (request !== sampleRequest) return;
    logs.value = data.logs;
    $("#question").value = php
      ? "Is this PHP runtime affected by PHP2Shell, and which patch should be applied?"
      : $("#question").defaultValue;
    updatePreview();
    showRaw(false);
    $("#count").textContent += php ? " · PHP inventory" : " · Account takeover sample";
  } catch {
    if (request !== sampleRequest) return;
    $("#error").textContent = "Could not load the sample. Please try again.";
    $("#error").hidden = false;
  }
}

function renderResults(data) {
  $("#results").hidden = false;
  $("#risk-score").textContent = data.risk_score;
  $("#risk-ring").style.setProperty("--risk", `${data.risk_score * 3.6}deg`);
  $("#severity").textContent = data.severity.toUpperCase();
  $("#confidence").textContent = `${Math.round(data.confidence * 100)}% detection confidence`;
  $("#latency").textContent = `${data.metadata.events_parsed} events · ${data.metadata.latency_ms} ms`;
  $("#answer").innerHTML = renderMarkdownLite(data.answer);

  $("#risk-factors").innerHTML = data.risk_factors.map((factor) => `
    <div class="risk-factor">
      <span>${escapeHtml(factor.reason)}</span><strong>+${factor.points}</strong>
    </div>
  `).join("");

  $("#findings").innerHTML = data.findings.map((finding) => `
    <div class="finding">
      <div class="finding-title">
        <span>${escapeHtml(finding.title)}</span>
        <span class="badge">${escapeHtml(finding.severity.toUpperCase())}</span>
      </div>
      <p>${escapeHtml(finding.evidence)}</p>
      ${finding.mitre_technique ? `<span class="mitre">${escapeHtml(finding.mitre_technique)} · ${escapeHtml(finding.mitre_name)}</span>` : ""}
    </div>
  `).join("");

  $("#timeline").innerHTML = data.timeline.map((event) => `
    <div class="timeline-item ${event.suspicious ? "suspicious" : ""}">
      <div class="timeline-time">${escapeHtml(event.timestamp)}</div>
      <div class="timeline-label">${escapeHtml(event.label)}</div>
      <div class="timeline-detail">${escapeHtml(event.detail)}</div>
    </div>
  `).join("");

  $("#actions").innerHTML = data.recommended_actions
    .map((action) => `<li>${escapeHtml(action)}</li>`).join("");

  $("#sources").innerHTML = data.citations.map((source) => `
    <div class="source">
      <div class="source-score">[${source.number}] MATCH ${Math.round(source.score * 100)}%</div>
      <a href="${escapeHtml(source.url)}" target="_blank" rel="noreferrer">${escapeHtml(source.title)} ↗</a>
      <p>${escapeHtml(source.excerpt)}</p>
    </div>
  `).join("");

  $("#metadata").textContent = Object.entries(data.metadata)
    .map(([key, value]) => `${key}=${value}`).join("  ·  ");
  $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function analyze() {
  const button = $("#analyze");
  const error = $("#error");
  error.hidden = true;
  const request = ++sampleRequest;
  button.disabled = true;
  button.textContent = "Investigating…";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        question: $("#question").value,
        logs: $("#logs").value,
        mode: selected("mode"),
        explanation_mode: selected("explanation"),
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Analysis failed");
    if (request === sampleRequest) renderResults(data);
  } catch (problem) {
    if (request !== sampleRequest) return;
    error.textContent = problem.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
    button.innerHTML = "Run investigation <span>→</span>";
  }
}

$("#load-sample").addEventListener("click", () => loadSample());
$("#load-php2shell").addEventListener("click", () => loadSample(true));
$("#preview").addEventListener("click", () => { updatePreview(); showRaw(false); });
$("#edit").addEventListener("click", () => showRaw(true));
$(".workspace").addEventListener("input", invalidate);
logs.addEventListener("input", () => {
  $("#count").textContent = logs.value.split(/\r?\n/).filter(line => line.trim()).length + " lines";
});
$("#clear").addEventListener("click", () => {
  invalidate();
  logs.value = "";
  updatePreview();
  showRaw(true);
});
$("#analyze").addEventListener("click", analyze);
checkHealth();
updatePreview();
loadSample();
