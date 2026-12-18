/* CodeGuardian AI - single-page UI (no build step, no external assets).
   Everything rendered from scan data is escaped: findings contain code from untrusted repositories. */
"use strict";

const $app = document.getElementById("app");
const SEVS = ["critical", "major", "minor", "info"];
const CATS = ["vulnerability", "bug", "error", "code_smell"];
const NODE_LABELS = {
  prepare_repo: "Prepare repo", scan: "Scan (fan-out)", validate_findings: "Validate findings", build_report: "Build report",
  validate_report: "Validate report", decide_pr: "Decide PR", publish: "Publish", human_review: "Human review",
  apply_override: "Apply override", fail: "Fail closed",
};
let pollTimer = null;
let CONFIG = null;

// ------------------------------------------------------------------ helpers
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtNum = (n) => (n ?? 0).toLocaleString();
const pct = (x) => (x == null ? "–" : `${Math.round(x * 100)}%`);
const ago = (iso) => {
  if (!iso) return "";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now"; if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`; return new Date(iso).toLocaleDateString();
};
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const pill = (s, text) => `<span class="pill ${esc(s)}">${esc(text ?? String(s ?? "").replace(/_/g, " "))}</span>`;
const apiKey = () => localStorage.getItem("cg_api_key") || "";

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (apiKey()) headers["X-API-Key"] = apiKey();
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    const k = prompt("This CodeGuardian API is secured. Enter the API key:");
    if (k) { localStorage.setItem("cg_api_key", k); return api(path, opts); }
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const j = await res.json();
      if (typeof j.detail === "string") msg = j.detail;
      else if (Array.isArray(j.detail)) msg = j.detail.map((d) => `${(d.loc || []).filter((p) => p !== "body").join(".") || "request"}: ${d.msg}`).join("; ");
      else if (j.detail) msg = JSON.stringify(j.detail);
    } catch (_) {}
    throw new Error(msg);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("json") ? res.json() : res.text();
}
const withKey = (url) => (apiKey() ? `${url}?key=${encodeURIComponent(apiKey())}` : url);

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.classList.add("show");
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 3200);
}
const tip = document.getElementById("tooltip");
document.addEventListener("mousemove", (e) => {
  const el = e.target.closest("[data-tip]");
  if (!el) { tip.classList.remove("show"); return; }
  tip.textContent = el.getAttribute("data-tip");
  tip.style.left = `${Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${e.clientY + 14}px`;
  tip.classList.add("show");
});

function openDrawer(html) {
  document.getElementById("drawerInner").innerHTML = html;
  document.getElementById("drawer").classList.add("open");
}
function closeDrawer() { document.getElementById("drawer").classList.remove("open"); }
document.getElementById("drawer").addEventListener("click", (e) => { if (e.target.id === "drawer" || e.target.closest("[data-close]")) closeDrawer(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

// ------------------------------------------------------------------ charts (inline SVG)
function barChart(data, { height = 180, label = "scans" } = {}) {
  if (!data.length) return `<div class="empty">No data yet</div>`;
  const W = 560, H = height, pad = { l: 30, r: 8, t: 10, b: 26 };
  const max = Math.max(1, ...data.map((d) => d.value));
  const step = (W - pad.l - pad.r) / data.length;
  const bw = Math.max(6, Math.min(28, step - 2));
  const y = (v) => H - pad.b - (v / max) * (H - pad.t - pad.b);
  const ticks = [0, Math.ceil(max / 2), max];
  let g = ticks.map((t) => `<line class="gridline" x1="${pad.l}" x2="${W - pad.r}" y1="${y(t)}" y2="${y(t)}"/><text class="axis" x="${pad.l - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`).join("");
  data.forEach((d, i) => {
    const x = pad.l + i * step + (step - bw) / 2, top = y(d.value), h = Math.max(0, H - pad.b - top);
    const r = Math.min(4, h);
    const path = h > 0 ? `M${x},${H - pad.b} V${top + r} Q${x},${top} ${x + r},${top} H${x + bw - r} Q${x + bw},${top} ${x + bw},${top + r} V${H - pad.b} Z` : "";
    g += `<g data-tip="${esc(d.label)}: ${d.value} ${label}"><rect x="${pad.l + i * step}" y="${pad.t}" width="${step}" height="${H - pad.t - pad.b}" fill="transparent"/><path class="bar" d="${path}"/></g>`;
    if (data.length <= 14) g += `<text class="axis" x="${x + bw / 2}" y="${H - 8}" text-anchor="middle">${esc(d.short || d.label)}</text>`;
  });
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="bar chart">${g}</svg>`;
}
function sevBars(counts) {
  const max = Math.max(1, ...SEVS.map((s) => counts[s] || 0));
  return SEVS.map((s) => `<div class="hbar" data-tip="${s}: ${counts[s] || 0} findings">${sev(s)}<div class="track"><div class="fill" style="--c:var(--${s});width:${((counts[s] || 0) / max) * 100}%"></div></div><div class="v">${fmtNum(counts[s] || 0)}</div></div>`).join("");
}
function decisionBars(dec) {
  const map = { BLOCK: "critical", APPROVE: "good", APPROVE_WITH_WARNINGS: "minor", "APPROVE (override)": "accent" };
  const entries = Object.entries(dec || {});
  if (!entries.length) return `<div class="empty">No PR decisions yet</div>`;
  const max = Math.max(1, ...entries.map((e) => e[1]));
  return entries.map(([k, v]) => `<div class="hbar" style="grid-template-columns:170px 1fr 46px" data-tip="${esc(k)}: ${v}">${pill(k.split(" ")[0], k.replace(/_/g, " "))}<div class="track"><div class="fill" style="--c:var(--${map[k] || "info"});width:${(v / max) * 100}%"></div></div><div class="v">${v}</div></div>`).join("");
}

// ------------------------------------------------------------------ router
const routes = {
  dashboard: renderDashboard, new: renderNewScan, scans: renderScans, scan: renderScan, prs: renderPRs,
  memory: renderMemory, kb: renderKB, evaluation: renderEvaluation, agents: renderAgents, observability: renderObservability,
};
function route() {
  clearInterval(pollTimer); pollTimer = null; closeDrawer();
  const parts = (location.hash.replace(/^#\/?/, "") || "dashboard").split("/");
  let name = parts[0];
  if (name === "scans" && parts[1]) name = "scan";
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === (name === "scan" ? "scans" : name)));
  (routes[name] || renderDashboard)(parts.slice(1)).catch((e) => { $app.innerHTML = `<div class="card callout bad">Error: ${esc(e.message)}</div>`; });
}
window.addEventListener("hashchange", route);

async function loadConfig() {
  try {
    CONFIG = await api("/api/config");
    const m = CONFIG.modes;
    const live = (v) => !/offline|local|in-process|simulated/i.test(v);
    document.getElementById("modeBox").innerHTML = `<div style="margin-bottom:6px"><b>Runtime</b></div>` + Object.entries(m).map(([k, v]) =>
      `<div class="mode-row" title="${esc(v)}"><span><i class="dot" style="background:${live(v) ? "#0aac23" : "#8a94a3"}"></i>${esc(k.replace(/_/g, " "))}</span><span>${esc(v.split(" (")[0])}</span></div>`).join("");
    const o = CONFIG.observability || {};
    const ext = [["Grafana", o.grafana_url], ["Kibana", o.kibana_url], ["Jaeger", o.jaeger_url], ["Prometheus", o.prometheus_url]].filter(([, u]) => u);
    document.getElementById("obsNav").innerHTML = ext.length ? `<div class="nav-ext-title">Monitoring tools</div>` +
      ext.map(([n, u]) => `<a href="${esc(u)}" target="_blank" rel="noopener">${esc(n)}<span>↗</span></a>`).join("") : "";
  } catch (e) { /* surfaced on pages */ }
}

// ------------------------------------------------------------------ observability
const GRAFANA_DASHBOARDS = [["cg-platform-health", "1. Platform Health"], ["cg-agent-performance", "2. Agent Performance"],
  ["cg-llm-usage", "3. LLM Usage and Cost"], ["cg-pr-gate", "4. PR Gate and Quality"], ["cg-errors-logs", "5. Errors and Logs"],
  ["cg-scans-alerts", "6. Scans and Alerts"]];
const KIBANA_DASHBOARDS = [["cg-observability", "1. Logs Overview"], ["cg-k-pipeline", "2. Scan Pipeline"],
  ["cg-k-errors", "3. Errors and HTTP"], ["cg-k-traces", "4. Traces"], ["cg-k-metrics", "5. Metrics from Prometheus"]];

async function renderObservability() {
  const { tools, stats } = await api("/api/observability");
  const o = CONFIG?.observability || {};
  const links = {
    prometheus: o.prometheus_url ? [["Alerts", `${o.prometheus_url}/alerts`], ["Targets", `${o.prometheus_url}/targets`], ["Query", `${o.prometheus_url}/query`]] : [],
    grafana: o.grafana_url ? GRAFANA_DASHBOARDS.map(([uid, t]) => [t, `${o.grafana_url}/d/${uid}`]) : [],
    kibana: o.kibana_url ? KIBANA_DASHBOARDS.map(([id, t]) => [t, `${o.kibana_url}/app/dashboards#/view/${id}`]).concat([["Discover (all logs)", `${o.kibana_url}/app/discover`]]) : [],
    jaeger: o.jaeger_url ? [["Search traces", `${o.jaeger_url}/search?service=orchestrator&operation=scan`]] : [],
    elasticsearch: [],
  };
  const number = {
    prometheus: stats.targets_total != null ? `${stats.targets_up}/${stats.targets_total} targets up · ${(stats.alerts_firing || []).length} alert(s) firing` +
      ((stats.alerts_firing || []).length ? `: ${stats.alerts_firing.join(", ")}` : "") : "",
    elasticsearch: stats.log_lines_24h != null ? `${fmtNum(stats.log_lines_24h)} log lines · ${fmtNum(stats.spans_24h || 0)} span docs · ${fmtNum(stats.metric_docs_24h || 0)} metric docs (24 h)` : "",
  };
  const title = (n) => n.charAt(0).toUpperCase() + n.slice(1);
  $app.innerHTML = `<div class="page-head"><div><h1>Observability</h1><p>Metrics, logs and traces of every CodeGuardian container, and how the tools connect.</p></div></div>
  <div class="obs-grid">${tools.map((t) => `<div class="card">
    <h2>${esc(title(t.name))} ${t.configured ? pill(t.healthy ? "ok" : "error", t.healthy ? "connected" : "unreachable") : pill("pending", "not configured")}</h2>
    <p class="small muted">${esc(t.role)}</p>${number[t.name] ? `<p><b>${esc(number[t.name])}</b></p>` : ""}
    ${t.url ? `<p class="small"><a href="${esc(t.url)}" target="_blank" rel="noopener">${esc(t.url)}</a></p>` : ""}
    <div class="obs-links">${(links[t.name] || []).map(([n, u]) => `<a class="btn small" target="_blank" rel="noopener" href="${esc(u)}">${esc(n)}</a>`).join("")}</div></div>`).join("")}</div>
  <div class="card"><h2>How they connect</h2><pre class="code">app services ── /metrics ─────────────▶ Prometheus ──▶ Grafana (5 dashboards)
      │                                      │
      │                                      └─ Metricbeat (PromQL every 30 s) ─┐
      ├── JSON logs + METRIC events ─▶ Filebeat ─▶ Logstash ─▶ Elasticsearch ◀──┘ ──▶ Kibana (5 dashboards)
      └── OpenTelemetry spans ──────▶ Jaeger ──────────────────▶ Elasticsearch       Grafana also reads it
Every log line carries the trace_id, so Kibana and Grafana link straight to the trace in Jaeger.</pre></div>`;
}

// ------------------------------------------------------------------ dashboard
async function renderDashboard() {
  const [m, runs] = await Promise.all([api("/api/metrics"), api("/api/scans?limit=8")]);
  const days = m.scans_per_day.map((d) => ({ label: d.day, short: d.day.slice(5), value: d.count }));
  $app.innerHTML = `
  <div class="page-head"><div><h1>Security overview</h1><p>Agentic code review, vulnerability scanning and PR gating across your repositories.</p></div>
    <div class="row"><a class="btn" href="#/prs">Simulate a PR</a><button class="btn primary" id="quickScan">Scan seeded demo repo</button></div></div>
  <div class="grid g6">
    ${stat("Scans", fmtNum(m.total_scans), `${m.completed} completed · ${m.failed} failed`)}
    ${stat("Avg duration", `${m.avg_duration_s}s`, "per scan")}
    ${stat("PR block rate", pct(m.block_rate), `${m.pr_scans} PR scans`)}
    ${stat("Validator rejections", pct(m.validator_rejection_rate), "false positives filtered")}
    ${stat("Tokens / scan", fmtNum(m.avg_tokens_per_scan), `≈ $${m.avg_cost_per_scan_usd} per scan`)}
    ${stat("Awaiting review", fmtNum(m.awaiting_review), "blocked PRs (override possible)")}
  </div>
  <div class="grid g3" style="margin-top:16px">
    <div class="card"><h2>Scans per day <span class="sub">last 14 days</span></h2>${barChart(days)}</div>
    <div class="card"><h2>Confirmed findings by severity <span class="sub">all scans</span></h2>${sevBars(m.findings_by_severity)}
      <p class="small muted" style="margin-top:12px">Memory: ${m.memory.open} open · ${m.memory.fixed} fixed · ${m.memory.feedback} developer decisions</p></div>
    <div class="card"><h2>PR gate decisions</h2>${decisionBars(m.decisions)}<p class="small muted" style="margin-top:12px">Avg ${m.avg_tool_calls} MCP/A2A tool calls per scan.</p></div>
  </div>
  <div class="card"><h2>Recent scans <a class="sub" href="#/scans">View all →</a></h2>${runsTable(runs)}</div>`;
  document.getElementById("quickScan").onclick = async () => {
    const r = await api("/api/scans", { method: "POST", body: JSON.stringify({ repo: "demo" }) });
    location.hash = `#/scans/${r.scan_id}`;
  };
}
const stat = (label, value, hint) => `<div class="stat"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="hint">${esc(hint || "")}</div></div>`;

function runsTable(runs) {
  if (!runs.length) return `<div class="empty">No scans yet. Start one from <a href="#/new">New scan</a>.</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>Scan</th><th>Repository</th><th>Mode</th><th>Status</th><th>Decision</th><th>Risk</th>
    <th class="num">Crit</th><th class="num">Major</th><th class="num">Minor</th><th class="num">Info</th><th class="num">Duration</th><th>When</th></tr></thead><tbody>
    ${runs.map((r) => {
      const c = r.counts || {};
      const risk = r.summary?.overall_risk;
      return `<tr class="click" onclick="location.hash='#/scans/${esc(r.id)}'"><td class="mono small">${esc(r.label || r.id)}</td><td>${esc(r.repo_display || r.repo)}</td>
      <td>${esc(r.mode)}</td><td>${pill(r.status)}</td><td>${r.decision ? pill(r.decision.split(" ")[0], r.decision.replace(/_/g, " ")) : "<span class='muted'>–</span>"}</td>
      <td class="risk-${esc(risk)}"><b>${esc(risk || "–")}</b></td>
      <td class="num">${c.critical ?? "–"}</td><td class="num">${c.major ?? "–"}</td><td class="num">${c.minor ?? "–"}</td><td class="num">${c.info ?? "–"}</td>
      <td class="num">${r.duration_s ? r.duration_s + "s" : "–"}</td><td class="muted small">${ago(r.created_at)}</td></tr>`;
    }).join("")}</tbody></table></div>`;
}

// ------------------------------------------------------------------ new scan
async function renderNewScan() {
  $app.innerHTML = `
  <div class="page-head"><div><h1>New repository scan</h1><p>Flow A: clone → static analysis + LLM/RAG → code validation → report → report validation → publish.</p></div></div>
  <div class="grid g2">
    <div class="card"><h2>Scan request</h2>
      <form id="scanForm" class="grid" style="gap:12px">
        <label class="field">Repository <span class="help">An https Git URL, a local folder path (dev), or <code>demo</code> for the seeded test repository.</span>
          <input name="repo" value="demo" required></label>
        <label class="field">Branch / ref<input name="ref" value="main"></label>
        <details><summary class="small muted" style="cursor:pointer">Advanced: fault injection (Phase 8 checkpoint)</summary>
          <label class="field" style="margin-top:8px">Corrupt the report draft <span class="help">Inject a fake path and a bad CWE id so the Report Validation Agent rejects the draft.</span>
          <select name="corrupt"><option value="none">None</option><option value="once">Once: rebuild should self-correct</option><option value="always">Always: loops back, then fails closed</option></select></label>
        </details>
        <div class="row"><button class="btn primary" type="submit">Start scan</button><span class="muted small">Runs in the background; you'll see live progress.</span></div>
      </form></div>
    <div class="card"><h2>What happens</h2>
      <ol class="small" style="line-height:1.9;padding-left:18px;margin:0">
        <li><b>Orchestrator (LangGraph)</b> clones through <code>repo-mcp</code> and builds the file inventory.</li>
        <li><b>Repo Scanner Agent</b> (A2A) runs Semgrep, Bandit, Ruff, Gitleaks and pip-audit through <code>analysis-mcp</code>, in parallel per directory group, then reasons over risky files with Azure OpenAI and RAG.</li>
        <li><b>Code Validation Agent</b> re-reads the code around each finding, checks the evidence, applies developer feedback memory, and rejects false positives.</li>
        <li><b>Report Generator Agent</b> builds HTML, PDF and JSON reports.</li>
        <li><b>Report Validation Agent</b> (Foundry Agent Service, or local) checks paths, lines, evidence and counts; on defects the graph loops back, then fails closed.</li>
        <li>Report stored, findings remembered (new / existing / fixed).</li>
      </ol></div>
  </div>`;
  document.getElementById("scanForm").onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const r = await api("/api/scans", { method: "POST", body: JSON.stringify({ repo: f.get("repo"), ref: f.get("ref") || "main", corrupt: f.get("corrupt") }) });
    toast("Scan started"); location.hash = `#/scans/${r.scan_id}`;
  };
}

// ------------------------------------------------------------------ scans list
async function renderScans() {
  const runs = await api("/api/scans?limit=200");
  $app.innerHTML = `<div class="page-head"><div><h1>Scans &amp; reports</h1><p>Every full-repository and pull-request scan, with its report and audit trail.</p></div>
    <a class="btn primary" href="#/new">New scan</a></div><div class="card">${runsTable(runs)}</div>`;
}

// ------------------------------------------------------------------ scan detail
function pipeline(run) {
  const steps = run.steps || [];
  const isPR = run.mode === "pr";
  const order = ["prepare_repo", "scan", "validate_findings", "build_report", "validate_report", ...(isPR ? ["decide_pr"] : []), "publish", ...(isPR ? ["human_review", "apply_override"] : [])];
  if (steps.some((s) => s.node === "fail")) order.push("fail");
  return `<div class="pipeline">${order.map((n, i) => {
    const mine = steps.filter((s) => s.node === n);
    let status = "skipped", detail = "", extra = "";
    if (mine.length) {
      const last = mine[mine.length - 1];
      status = mine.some((s) => s.status === "running") ? "running" : mine.some((s) => s.status === "error") ? "error" : last.status;
      detail = n === "scan" ? `${mine.length} parallel group(s) · ${mine.filter((s) => s.status === "ok").length} done` : (last.detail || "");
      const dur = mine.reduce((a, s) => Math.max(a, s.duration_ms || 0), 0);
      extra = mine.length > 1 && n !== "scan" ? ` · ×${mine.length}` : "";
      extra += dur ? ` · ${(dur / 1000).toFixed(1)}s` : "";
    }
    const icon = status === "running" ? `<span class="spin"></span> running` : status === "ok" ? "✓ done" : status === "error" ? "✗ error" : status === "waiting" ? "⏸ waiting" : "–";
    return `${i ? '<div class="parrow">›</div>' : ""}<div class="pnode ${status}"><div class="t">${esc(NODE_LABELS[n] || n)}</div><div class="d">${esc(detail)}</div><div class="s">${icon}${esc(extra)}</div></div>`;
  }).join("")}</div>`;
}

async function renderScan([id]) {
  const run = await api(`/api/scans/${encodeURIComponent(id)}`);
  const active = ["queued", "running"].includes(run.status);
  let details = null;
  if (!active) { try { details = await api(`/api/scans/${encodeURIComponent(id)}/details`); } catch (_) {} }
  const es = details?.executive_summary || run.summary;
  const c = es?.counts_by_severity || run.counts || {};
  const urls = run.report_urls || {};
  $app.innerHTML = `
  <div class="page-head"><div><h1>${esc(run.repo_display || run.repo)} ${pill(run.status)} ${run.decision ? pill(run.decision.split(" ")[0], run.decision.replace(/_/g, " ")) : ""}</h1>
    <p class="mono small">${esc(run.id)} · ${esc(run.mode)} scan · ref ${esc(run.ref || "")} ${run.commit ? "· commit " + esc(String(run.commit).slice(0, 12)) : ""} · ${ago(run.created_at)}${run.label ? " · " + esc(run.label) : ""}</p></div>
    <div class="row">${urls.html ? `<a class="btn" target="_blank" rel="noopener" href="${withKey(urls.html)}">HTML report</a>` : ""}${urls.pdf ? `<a class="btn" target="_blank" rel="noopener" href="${withKey(urls.pdf)}">PDF</a>` : ""}${urls.json ? `<a class="btn" target="_blank" rel="noopener" href="${withKey(urls.json)}">JSON</a>` : ""}</div></div>
  ${observabilityLinks(run)}
  <div class="card"><h2>Workflow <span class="sub">LangGraph · thread ${esc(run.id)}</span></h2>${pipeline(run)}
    ${run.error ? `<div class="callout bad"><b>Failed closed:</b> ${esc(run.error)}</div>` : ""}
    ${run.status === "awaiting_review" ? `<div class="callout warn"><b>Blocked:</b> this PR is paused at the human-in-the-loop step. An authorised reviewer can approve an override (recorded with reason, user and timestamp) in the PR tab below.</div>` : ""}
  </div>
  ${es ? `<div class="grid g6">
    <div class="stat"><div class="label">Overall risk</div><div class="value risk-${esc(es.overall_risk)}">${esc(es.overall_risk)}</div><div class="hint">${es.blocking_findings} blocking</div></div>
    ${SEVS.map((s) => `<div class="stat"><div class="label">${sev(s)}</div><div class="value">${c[s] || 0}</div></div>`).join("")}
    <div class="stat"><div class="label">Validator</div><div class="value">${run.validation_stats ? run.validation_stats.rejected : "–"}</div><div class="hint">rejected of ${run.validation_stats ? run.validation_stats.candidates : "–"} candidates</div></div>
  </div>` : ""}
  <div id="scanBody">${active ? `<div class="card"><div class="empty"><span class="spin"></span> Scan in progress… this page refreshes automatically.</div></div>` : ""}</div>`;
  if (active) { pollTimer = setInterval(async () => { const r = await api(`/api/scans/${encodeURIComponent(id)}`); if (!["queued", "running"].includes(r.status)) route(); else refreshPipeline(r); }, 1500); return; }
  if (details) renderScanTabs(run, details);
}
function refreshPipeline(run) { const p = document.querySelector(".pipeline"); if (p) p.outerHTML = pipeline(run); }

function renderScanTabs(run, d) {
  const tabs = [
    ["findings", `Findings<span class="count">${d.findings.length}</span>`],
    ["suppressed", `Suppressed<span class="count">${d.suppressed.length}</span>`],
    ["rejected", `Rejected by validator<span class="count">${d.rejected.length}</span>`],
    ...(d.advisory?.length ? [["advisory", `AI review notes<span class="count">${d.advisory.length}</span>`]] : []),
    ["validation", "Report validation"],
    ...(run.mode === "pr" ? [["pr", "PR decision"]] : []),
    ["trace", "A2A / MCP trace"], ["report", "Report preview"], ["tools", "Tools & scope"],
  ];
  const body = document.getElementById("scanBody");
  body.innerHTML = `<div class="card"><div class="tabs">${tabs.map(([k, l], i) => `<button data-tab="${k}" class="${i ? "" : "active"}">${l}</button>`).join("")}</div><div id="tabBody"></div></div>`;
  const show = (k) => {
    body.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === k));
    const el = document.getElementById("tabBody");
    if (k === "findings") findingsTab(el, run, d.findings);
    if (k === "suppressed") el.innerHTML = suppressedTable(run, d.suppressed);
    if (k === "rejected") el.innerHTML = rejectedTable(d.rejected);
    if (k === "advisory") el.innerHTML = `<p class="muted small">Suggestions from the LLM that no deterministic analyser corroborated. Shown for manual review; they are not findings and never block a merge.</p>` +
      `<table><thead><tr><th>Note</th><th>Location</th><th>Explanation</th><th>Validator</th></tr></thead><tbody>${d.advisory.map((f) =>
      `<tr><td><b>${esc(f.title)}</b> ${f.cwe ? `<span class="tag">${esc(f.cwe)}</span>` : ""}</td><td class="mono small">${esc(f.file_path)}:${f.start_line}</td><td class="small">${esc(f.explanation)}</td><td class="small muted">${esc(f.justification || "")}</td></tr>`).join("")}</tbody></table>`;
    if (k === "validation") el.innerHTML = validationView(d);
    if (k === "pr") prView(el, run, d);
    if (k === "trace") traceView(el, run);
    if (k === "report") el.innerHTML = run.report_urls?.html ? `<iframe title="report" sandbox src="${withKey(run.report_urls.html)}" style="width:100%;height:75vh;border:1px solid var(--line);border-radius:8px"></iframe>` : `<div class="empty">No report stored (scan failed closed).</div>`;
    if (k === "tools") el.innerHTML = toolsView(d);
  };
  body.querySelectorAll(".tabs button").forEach((b) => (b.onclick = () => show(b.dataset.tab)));
  show(run.status === "awaiting_review" && run.mode === "pr" ? "pr" : "findings");
}

function findingsTab(el, run, findings) {
  el.innerHTML = `<div class="filters"><input id="fq" placeholder="Filter by title, file, CWE…"><select id="fs"><option value="">All severities</option>${SEVS.map((s) => `<option>${s}</option>`).join("")}</select>
    <select id="fc"><option value="">All categories</option>${CATS.map((s) => `<option value="${s}">${s.replace("_", " ")}</option>`).join("")}</select>
    <select id="ft"><option value="">New & existing</option><option>new</option><option>existing</option></select></div><div id="ftable"></div>`;
  const draw = () => {
    const q = document.getElementById("fq").value.toLowerCase(), s = document.getElementById("fs").value, c = document.getElementById("fc").value, t = document.getElementById("ft").value;
    const rows = findings.filter((f) => (!s || f.severity === s) && (!c || f.category === c) && (!t || f.status === t) &&
      (!q || `${f.title} ${f.file_path} ${f.cwe || ""} ${f.rule_id || ""}`.toLowerCase().includes(q)));
    document.getElementById("ftable").innerHTML = rows.length ? `<div class="table-wrap"><table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Category</th><th>Location</th><th>Ref</th><th class="num">Conf.</th><th>Status</th><th>Source</th></tr></thead><tbody>
      ${rows.map((f) => `<tr class="click" data-fid="${esc(f.report_id)}"><td class="mono small">${esc(f.report_id)}</td><td>${sev(f.severity)}</td><td><b>${esc(f.title)}</b></td>
      <td>${esc(f.category.replace("_", " "))}</td><td class="mono small">${esc(f.file_path)}:${f.start_line}</td><td class="small">${esc(f.cwe || "")}</td>
      <td class="num">${(f.confidence ?? 0).toFixed(2)}</td><td>${pill(f.status)}</td><td class="small muted">${esc(f.tool || "")}</td></tr>`).join("")}</tbody></table></div>`
      : `<div class="empty">No findings match.</div>`;
    document.querySelectorAll("tr[data-fid]").forEach((tr) => (tr.onclick = () => findingDrawer(run, findings.find((f) => f.report_id === tr.dataset.fid))));
  };
  ["fq", "fs", "fc", "ft"].forEach((i) => document.getElementById(i).addEventListener("input", draw));
  draw();
}

function findingDrawer(run, f) {
  openDrawer(`<div class="row"><span class="mono muted">${esc(f.report_id)}</span>${sev(f.severity)}${pill(f.status)}<span class="spacer"></span><button class="btn small" data-close>Close ✕</button></div>
    <h3>${esc(f.title)}</h3>
    <div class="kv"><div>Category</div><div>${esc(f.category.replace("_", " "))}</div><div>Location</div><div class="mono">${esc(f.file_path)} · lines ${f.start_line}–${f.end_line}</div>
      <div>References</div><div>${f.cwe ? `<span class="tag">${esc(f.cwe)}</span>` : ""}${f.owasp ? `<span class="tag">${esc(f.owasp)}</span>` : ""}${f.rule_id ? `<span class="tag">${esc(f.rule_id)}</span>` : ""}</div>
      <div>Detected by</div><div>${esc(f.tool || "")}</div><div>Confidence</div><div>${(f.confidence ?? 0).toFixed(2)}</div><div>Fingerprint</div><div class="mono small">${esc(f.fingerprint || "")}</div></div>
    <b>Evidence</b><pre class="code">${esc(f.evidence)}</pre>
    <b>Explanation</b><p>${esc(f.explanation)}</p>
    <b>Suggested fix</b><p>${esc(f.suggested_fix)}</p>${f.fix_example ? `<pre class="code">${esc(f.fix_example)}</pre>` : ""}
    ${f.justification ? `<div class="callout"><b>Code Validation Agent:</b> ${esc(f.justification)}</div>` : ""}
    ${f.sources?.length ? `<p class="small muted"><b>Knowledge sources (RAG):</b> ${f.sources.map(esc).join(" · ")}</p>` : ""}
    <div class="card" style="margin-top:16px"><h2>Developer feedback <span class="sub">stored in long-term memory, applied on the next scan</span></h2>
      <div class="row"><input id="fbUser" placeholder="Your name" value="${esc(localStorage.getItem("cg_user") || "")}" style="width:160px"><input id="fbReason" placeholder="Reason (optional)" style="flex:1"></div>
      <div class="row" style="margin-top:10px"><button class="btn" data-fb="false_positive">Mark false positive</button><button class="btn" data-fb="accepted_risk">Accept risk</button><button class="btn" data-fb="fixed">Mark fixed</button></div></div>`);
  document.querySelectorAll("[data-fb]").forEach((b) => (b.onclick = async () => {
    const user = document.getElementById("fbUser").value.trim();
    if (!user) return toast("Enter your name first");
    localStorage.setItem("cg_user", user);
    await api("/api/feedback", { method: "POST", body: JSON.stringify({ repo: run.repo_display, fingerprint: f.fingerprint, decision: b.dataset.fb, user,
      reason: document.getElementById("fbReason").value, finding_title: f.title, file_path: f.file_path }) });
    toast(`Recorded "${b.dataset.fb.replace("_", " ")}". The next scan will suppress it.`); closeDrawer();
  }));
}

function suppressedTable(run, rows) {
  if (!rows.length) return `<div class="empty">Nothing suppressed. Mark a finding as false positive or accepted risk, then re-scan: it moves here.</div>`;
  return `<table><thead><tr><th>Finding</th><th>Location</th><th>Decision</th><th>By</th><th>When</th><th>Reason</th></tr></thead><tbody>${rows.map((f) =>
    `<tr><td>${sev(f.severity)} ${esc(f.title)}</td><td class="mono small">${esc(f.file_path)}:${f.start_line}</td><td>${pill(f.suppression)}</td><td>${esc(f.suppressed_by)}</td><td class="small muted">${esc((f.suppressed_at || "").slice(0, 19))}</td><td>${esc(f.suppression_reason)}</td></tr>`).join("")}</tbody></table>`;
}
function rejectedTable(rows) {
  if (!rows.length) return `<div class="empty">The Code Validation Agent rejected no candidates.</div>`;
  return `<p class="muted small">Candidate findings that the Code Validation Agent rejected as false positives, with its reasoning. They never reach the report.</p>
  <table><thead><tr><th>Candidate</th><th>Location</th><th>Tool</th><th>Why rejected</th></tr></thead><tbody>${rows.map((f) =>
    `<tr><td>${sev(f.severity)} ${esc(f.title)}</td><td class="mono small">${esc(f.file_path)}:${f.start_line}</td><td class="small">${esc(f.tool || "")}</td><td>${esc(f.justification || "")}</td></tr>`).join("")}</tbody></table>`;
}
function validationView(d) {
  const v = d.validation;
  if (!v) return `<div class="callout bad">Report validation did not approve a report. ${(d.report_defects || []).map((x) => esc(x.check + ": " + x.message)).join("<br>")}</div>`;
  return `<div class="callout ${v.status === "approved" ? "good" : "bad"}"><b>${esc(v.status.toUpperCase())}</b> by ${esc(v.validator)}</div>
    <div class="grid g2"><div><b>Checks performed</b><ul>${v.checks_performed.map((c) => `<li class="${v.defects.some((x) => x.check === c) ? "check-bad" : "check-ok"}" style="list-style:none">${esc(c.replace(/_/g, " "))}</li>`).join("")}</ul></div>
    <div><b>Notes</b>${v.judgement_notes.length ? `<ul>${v.judgement_notes.map((n) => `<li class="small">${esc(n)}</li>`).join("")}</ul>` : "<p class='muted'>None</p>"}
    ${v.defects.length ? `<b>Defects</b><ul>${v.defects.map((x) => `<li>${esc(x.check)}: ${esc(x.message)}</li>`).join("")}</ul>` : ""}</div></div>`;
}
function toolsView(d) {
  return `<div class="grid g2"><div><b>Analysers</b><table><thead><tr><th>Tool</th><th>Status</th><th>Detail</th></tr></thead><tbody>${dedupeTools(d.tool_status).map((t) =>
    `<tr><td>${esc(t.tool)}</td><td>${pill(t.status === "ok" ? "ok" : t.status === "offline" || t.status === "unavailable" ? "waiting" : t.status, t.status)}</td><td class="small muted">${esc(t.engine || t.reason || (t.count != null ? t.count + " findings" : ""))}</td></tr>`).join("")}</tbody></table></div>
    <div><b>Untrusted instructions detected (ignored)</b>${d.injection_markers.length ? `<ul>${d.injection_markers.map((m) => `<li class="small"><span class="mono">${esc(m.path)}:${m.line}</span> ${esc(m.text)}</li>`).join("")}</ul>` : "<p class='muted'>None</p>"}
    ${d.changed_files?.length ? `<b>Changed files</b><ul>${d.changed_files.map((f) => `<li class="mono small">${esc(f)}</li>`).join("")}</ul>` : ""}
    <p class="small muted">Workspace: <span class="mono">${esc(d.workspace || "")}</span></p></div></div>`;
}
const dedupeTools = (list) => Object.values((list || []).reduce((a, t) => { const p = a[t.tool]; if (!p || (p.status !== "ok" && t.status === "ok")) a[t.tool] = { ...t }; else if (p.count != null && t.count != null) p.count += t.count; return a; }, {}));

function observabilityLinks(run) {
  const o = CONFIG?.observability || {}, links = [];
  const rison = (q) => `'${q.replace(/['!]/g, "!$&")}'`;
  const btn = (href, text, primary) => `<a class="btn small${primary ? " primary" : ""}" target="_blank" rel="noopener" href="${esc(href)}">${esc(text)}</a>`;
  if (o.kibana_url) {
    const g = "_g=(time:(from:now-7d,to:now))";
    // the saved search "Scan pipeline events": one row per scan step, one column per field
    const steps = `(query:(language:kuery,query:${rison(`scan_id:"${run.id}" and metric:*`)}))`;
    links.push(btn(`${o.kibana_url}/app/discover#/view/cg-s-pipeline?${g}&_a=${encodeURIComponent(steps)}`, "Scan steps in Kibana", true));
    const all = `(dataSource:(dataViewId:'codeguardian-logs',type:dataView),query:(language:kuery,query:${rison(`scan_id:"${run.id}"`)}))`;
    links.push(btn(`${o.kibana_url}/app/discover#/?${g}&_a=${encodeURIComponent(all)}`, "All logs of this scan"));
  }
  if (o.jaeger_url && run.trace_id) links.push(btn(`${o.jaeger_url}/trace/${run.trace_id}`, "Trace in Jaeger"));
  if (o.grafana_url) links.push(btn(`${o.grafana_url}/d/cg-scans-alerts?var-scan_id=${encodeURIComponent(run.id)}&from=now-7d&to=now`, "This scan in Grafana"));
  return links.length ? `<div class="row" style="gap:8px;margin:0 0 14px;flex-wrap:wrap;align-items:center">${links.join("")}${run.trace_id ? `<span class="small muted">trace_id <span class="mono">${esc(run.trace_id)}</span></span>` : ""}</div>` : "";
}

async function traceView(el, run) {
  const { trace } = await api(`/api/scans/${encodeURIComponent(run.id)}/trace`);
  if (!trace.length) { el.innerHTML = `${observabilityLinks(run)}<div class="empty">No trace recorded.</div>`; return; }
  const a2aHops = trace.filter((h) => h.protocol.startsWith("A2A"));
  const mcp = trace.filter((h) => h.protocol === "MCP");
  const t0 = Math.min(...trace.map((h) => h.started_at - (h.duration_ms || 0) / 1000));
  const t1 = Math.max(...trace.map((h) => h.started_at + (h.protocol === "MCP" ? 0 : (h.duration_ms || 0) / 1000)));
  const span = Math.max(0.001, t1 - t0);
  const byTarget = mcp.reduce((a, h) => { const k = `${h.target}.${h.operation}`; a[k] = (a[k] || 0) + 1; return a; }, {});
  el.innerHTML = `${observabilityLinks(run)}<p class="muted small">All hops share the correlation id <span class="mono">${esc(run.id)}</span> (A2A contextId / log scan_id). ${a2aHops.length} A2A tasks · ${mcp.length} MCP tool calls.</p>
  <table><thead><tr><th>Protocol</th><th>From → to</th><th>Skill</th><th>Task state</th><th class="num">ms</th><th style="width:34%">Timeline</th></tr></thead><tbody>
  ${a2aHops.map((h) => { const start = h.started_at - t0; const w = (h.duration_ms / 1000) / span * 100; return `<tr><td>${pill("running", h.protocol)}</td><td>${esc(h.source)} → <b>${esc(h.target)}</b></td><td class="mono small">${esc(h.operation)}${h.attempt > 1 ? " (retry " + h.attempt + ")" : ""}</td><td>${pill(h.status === "ok" ? "ok" : "error", h.task_state || h.status)}</td><td class="num">${fmtNum(Math.round(h.duration_ms))}</td><td><div class="wf"><span class="${h.status === "ok" ? "" : "err"}" style="left:${start / span * 100}%;width:${w}%"></span></div></td></tr>`; }).join("")}
  </tbody></table>
  <h3 style="font-size:14px;margin:18px 0 8px">MCP tool calls</h3><div class="row">${Object.entries(byTarget).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<span class="tag mono">${esc(k)} ×${v}</span>`).join("")}</div>`;
}

async function prView(el, run, d) {
  const dec = d.decision || run.gate || {};
  const actions = (await api("/api/github/actions?limit=200")).filter((a) => run.pr && ((a.head_sha && a.head_sha === run.pr.head_sha) || (a.commit_id && a.commit_id === run.pr.head_sha) ||
    (a.action === "update_check_run" && run.pr.check_run_id && a.check_run_id === run.pr.check_run_id))).reverse();
  const review = actions.find((a) => a.action === "submit_review");
  el.innerHTML = `<div class="grid g2"><div>
    <div class="callout ${dec.decision === "BLOCK" ? "bad" : "good"}"><b>${esc((run.decision || dec.decision || "").replace(/_/g, " "))}</b>: ${esc(dec.reason || "")}</div>
    ${dec.blocking?.length ? `<b>Blocking findings</b><ul>${dec.blocking.map((b) => `<li class="small">${esc(b)}</li>`).join("")}</ul>` : ""}
    ${dec.warnings?.length ? `<b>Warnings</b><ul>${dec.warnings.map((b) => `<li class="small">${esc(b)}</li>`).join("")}</ul>` : ""}
    <p class="small muted">Policy (section 4.4) is applied in code by the PR Gate Agent: any critical/major vulnerability, bug or error → BLOCK; minor/smells only → APPROVE with warnings; none → APPROVE; scan or report-validation failure → BLOCK (fail closed).</p>
    ${run.status === "awaiting_review" ? `<div class="card"><h2>Human override <span class="sub">authorised reviewers: ${esc((CONFIG?.override_users || []).join(", "))}</span></h2>
      <div class="grid" style="gap:10px"><label class="small muted" for="ovUser">Reviewer</label><select id="ovUser">${(() => { const users = CONFIG?.override_users || [], last = localStorage.getItem("cg_user"); return users.map((u) => `<option${u === last ? " selected" : ""}>${esc(u)}</option>`).join(""); })()}</select><textarea id="ovReason" style="min-height:80px" placeholder="Mandatory reason, e.g. 'False positive confirmed with security team; ticket SEC-123'"></textarea>
      <div class="row"><button class="btn primary" id="ovBtn">Approve override</button><button class="btn" id="ovReject">Keep blocked</button></div></div></div>` : ""}
    ${run.review ? `<div class="callout bad"><b>Kept blocked</b> by ${esc(run.review.user)} at ${esc(run.review.timestamp)}: ${esc(run.review.reason)}</div>` : ""}
    ${run.override ? `<div class="callout good"><b>Override recorded</b> by ${esc(run.override.user)} at ${esc(run.override.timestamp)}: ${esc(run.override.reason)}</div>` : ""}
  </div><div><b>GitHub ${run.pr?.simulated ? "(simulated test PR: nothing is posted to GitHub)" : ""}</b>
    ${run.pr?.html_url ? `<p class="small">Real pull request: <a href="${esc(run.pr.html_url)}" target="_blank" rel="noopener">${esc(run.pr.owner)}/${esc(run.pr.repo)}#${esc(run.pr.number)}</a>. The <b>CodeGuardian AI</b> status and the review are posted there when the scan finishes.</p>` : ""}
    ${actions.length ? actions.map((a) => `<div class="small" style="margin:8px 0"><span class="tag">${esc(a.action)}</span> ${a.conclusion ? pill(a.conclusion === "success" ? "ok" : "error", "check: " + a.conclusion) : ""}${a.event ? pill(a.event === "APPROVE" ? "ok" : "error", "review: " + a.event) : ""}</div>`).join("") : "<p class='muted small'>No GitHub actions recorded.</p>"}
    ${review ? `<div class="md">${esc(review.body)}</div>` : ""}</div></div>`;
  const send = async (approve) => {
    const user = document.getElementById("ovUser").value.trim(), reason = document.getElementById("ovReason").value.trim();
    if (!user) return toast("Choose a reviewer first (no authorised reviewers are configured in OVERRIDE_USERS)");
    if (approve && reason.length < 5) return toast("Give a reason (at least 5 characters) to approve an override");
    if (!approve && reason && reason.length < 5) return toast("The reason must be at least 5 characters, or leave it empty");
    localStorage.setItem("cg_user", user);
    try { await api(`/api/scans/${encodeURIComponent(run.id)}/override`, { method: "POST", body: JSON.stringify({ user, reason: reason || "Kept blocked by reviewer", approve }) }); toast("Decision recorded; resuming workflow"); setTimeout(route, 1500); }
    catch (e) { toast(e.message); }
  };
  const b = document.getElementById("ovBtn"); if (b) { b.onclick = () => send(true); document.getElementById("ovReject").onclick = () => send(false); }
}

// ------------------------------------------------------------------ PR gate
async function renderPRs() {
  const [scen, runs, cfg] = await Promise.all([api("/api/prs/scenarios"), api("/api/scans?mode=pr&limit=50"), Promise.resolve(CONFIG)]);
  $app.innerHTML = `<div class="page-head"><div><h1>Pull request gate</h1><p>Flow B: signed webhook → scan changed files (and their importers) → validate → gate policy → check run + review.</p></div></div>
  <div class="grid g2">
    <div class="card"><h2>GitHub integration</h2>
      <p class="small">Webhook endpoint: <span class="mono">${esc((cfg?.public_base_url || location.origin).replace(/\/$/, ""))}/webhooks/github</span> ${cfg?.webhook_configured ? pill("ok", "secret configured") : pill("waiting", "WEBHOOK_SECRET not set")}</p>
      <ul class="small" style="line-height:1.8"><li>HMAC <code>X-Hub-Signature-256</code> verified on the raw body before anything else; unsigned requests → 401.</li>
      <li>Only <code>pull_request</code> opened / synchronize / reopened; duplicates are dropped by delivery id.</li>
      <li>Check run <b>CodeGuardian AI</b>: in_progress → success/failure with line annotations; review APPROVE / REQUEST_CHANGES.</li>
      <li>Enable branch protection on <code>main</code> requiring the <b>CodeGuardian AI</b> check.</li></ul>
      <p class="small muted">GitHub mode: ${esc(cfg?.modes?.github || "")}</p></div>
    <div class="card"><h2>New pull request <span class="sub">${cfg?.github_repo ? `opens a real PR on <b>${esc(cfg.github_repo)}</b>` : "GitHub not connected: simulated only"}</span></h2>
      <input id="cpTitle" placeholder="Pull request title" value="Add command runner" style="width:100%;margin-bottom:8px">
      <input id="cpPath" value="app/db/new_feature.py" style="width:100%;margin-bottom:8px" aria-label="File path"><textarea id="cpBody" style="min-height:120px" aria-label="File content">import os\n\ndef run(cmd):\n    return os.system("echo " + cmd)\n</textarea>
      <div class="row" style="margin-top:8px">${cfg?.github_repo ? `<button class="btn primary" id="cpGitHub">Open PR on GitHub</button>` : ""}<button class="btn${cfg?.github_repo ? "" : " primary"}" id="cpRun">Simulate (demo repo)</button></div>
      ${cfg?.github_repo ? `<div class="row" style="margin-top:14px;gap:8px"><span class="small muted">Scan an existing PR on ${esc(cfg.github_repo)}: #</span><input id="ghNum" type="number" min="1" style="width:90px" aria-label="PR number"><button class="btn small" id="ghScan">Scan PR</button></div>` : ""}</div>
  </div>
  <div class="card"><h2>10-PR test set <span class="sub">expected decision shown; run any scenario</span></h2><div class="grid g3">
    ${scen.map((s) => `<div class="scenario"><div class="row"><span class="mono small muted">#${s.number}</span>${pill(s.expected === "BLOCK" ? "BLOCK" : "APPROVE", "expect " + s.expected)}</div>
      <div class="title">${esc(s.title)}</div><div class="small muted">${esc(s.description)}</div><div class="small mono">${s.files.map(esc).join(", ")}</div>
      <div><button class="btn small" data-scen="${esc(s.id)}">Run scenario</button></div></div>`).join("")}</div></div>
  <div class="card"><h2>PR scans</h2>${runsTable(runs)}</div>`;
  document.querySelectorAll("[data-scen]").forEach((b) => (b.onclick = async () => {
    b.disabled = true; const r = await api("/api/prs/simulate", { method: "POST", body: JSON.stringify({ scenario: b.dataset.scen }) }); location.hash = `#/scans/${r.scan_id}`;
  }));
  const prFiles = () => ({ [document.getElementById("cpPath").value.trim()]: document.getElementById("cpBody").value.replace(/\\n/g, "\n") });
  const prTitle = () => document.getElementById("cpTitle").value.trim() || "Custom PR";
  document.getElementById("cpRun").onclick = async () => {
    const r = await api("/api/prs/simulate", { method: "POST", body: JSON.stringify({ title: prTitle(), files: prFiles() }) }); location.hash = `#/scans/${r.scan_id}`;
  };
  const gh = document.getElementById("cpGitHub");
  if (gh) gh.onclick = async () => {
    if (prTitle().length < 3) return toast("Give the pull request a title");
    gh.disabled = true; gh.textContent = "Opening PR on GitHub...";
    try {
      const r = await api("/api/prs/github", { method: "POST", body: JSON.stringify({ title: prTitle(), files: prFiles() }) });
      toast(`Opened PR #${r.number} on GitHub; scanning it now`); location.hash = `#/scans/${r.scan_id}`;
    } catch (e) { toast(e.message); gh.disabled = false; gh.textContent = "Open PR on GitHub"; }
  };
  const ghScan = document.getElementById("ghScan");
  if (ghScan) ghScan.onclick = async () => {
    const number = parseInt(document.getElementById("ghNum").value, 10);
    if (!number) return toast("Enter the pull request number");
    try {
      const r = await api("/api/prs/github/scan", { method: "POST", body: JSON.stringify({ number }) });
      toast(r.status === "already_scanning" ? `PR #${number} is already being scanned` : `Scanning PR #${number}`); location.hash = `#/scans/${r.scan_id}`;
    } catch (e) { toast(e.message); }
  };
}

// ------------------------------------------------------------------ memory
async function renderMemory() {
  const [fb, mem, ov] = await Promise.all([api("/api/feedback"), api("/api/memory"), api("/api/overrides")]);
  $app.innerHTML = `<div class="page-head"><div><h1>Memory &amp; feedback</h1><p>Long-term memory: findings history (new / existing / fixed), developer decisions consulted by the Code Validation Agent, and the override audit trail.</p></div></div>
  <div class="grid g3">${stat("Open findings", mem.stats.open, "tracked by fingerprint")}${stat("Fixed", mem.stats.fixed, "disappeared in a later full scan")}${stat("Developer decisions", mem.stats.feedback, "false positive / accepted risk / fixed")}</div>
  <div class="card" style="margin-top:16px"><h2>Developer feedback</h2>${fb.length ? `<table><thead><tr><th>Finding</th><th>Repository</th><th>Decision</th><th>By</th><th>When</th><th>Reason</th><th></th></tr></thead><tbody>${fb.map((f) =>
    `<tr><td>${esc(f.finding_title)} <div class="small mono muted">${esc(f.file_path)}</div></td><td>${esc(f.repo)}</td><td>${pill(f.decision)}</td><td>${esc(f.user)}</td><td class="small muted">${esc((f.timestamp || "").slice(0, 19))}</td><td>${esc(f.reason)}</td>
    <td><button class="btn small danger" data-del="${esc(f.fingerprint)}" data-repo="${esc(f.repo)}">Remove</button></td></tr>`).join("")}</tbody></table>` : `<div class="empty">No feedback yet. Open a finding and mark it as a false positive.</div>`}</div>
  <div class="card"><h2>Override audit trail</h2>${ov.length ? `<table><thead><tr><th>Scan</th><th>PR</th><th>Decision</th><th>Reviewer</th><th>Reason</th><th>When</th></tr></thead><tbody>${ov.map((o) =>
    `<tr><td class="mono small"><a href="#/scans/${esc(o.scan_id)}">${esc(o.scan_id)}</a></td><td>${esc(o.pr?.title || "")}</td><td>${o.approved === false ? pill("error", "Kept blocked") : pill("ok", "Approved override")}</td><td>${esc(o.user)}</td><td>${esc(o.reason)}</td><td class="small muted">${esc((o.timestamp || "").slice(0, 19))}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No overrides recorded.</div>`}</div>
  <div class="card"><h2>Findings history <span class="sub">most recent 500</span></h2><div class="table-wrap"><table><thead><tr><th>Finding</th><th>Location</th><th>Severity</th><th>State</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${mem.findings.slice(0, 200).map((f) =>
    `<tr><td>${esc(f.title)}</td><td class="mono small">${esc(f.file_path)}:${f.start_line}</td><td>${sev(f.severity)}</td><td>${pill(f.state === "open" ? "existing" : "ok", f.state)}</td><td class="small muted">${esc((f.first_seen || "").slice(0, 16))}</td><td class="small muted">${esc((f.last_seen || "").slice(0, 16))}</td></tr>`).join("")}</tbody></table></div></div>`;
  document.querySelectorAll("[data-del]").forEach((b) => (b.onclick = async () => {
    await api(`/api/feedback?repo=${encodeURIComponent(b.dataset.repo)}&fingerprint=${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" }); toast("Removed"); route();
  }));
}

// ------------------------------------------------------------------ knowledge base
async function renderKB() {
  const st = await api("/api/kb/stats");
  $app.innerHTML = `<div class="page-head"><div><h1>Knowledge base (RAG)</h1><p>OWASP Top 10, CWE entries, secure-coding guides, organisation standards and remediation patterns that ground every finding.</p></div></div>
  <div class="grid g3">${stat("Chunks", st.chunks, st.backend)}${stat("Sources", Object.keys(st.by_source).length, "documents")}${stat("Topics", Object.keys(st.by_topic).length, Object.keys(st.by_topic).join(", "))}</div>
  <div class="card" style="margin-top:16px"><h2>Search <span class="sub">hybrid search (Azure AI Search) or BM25 (local)</span></h2>
    <form id="kbForm" class="row"><input id="kbq" style="flex:1" placeholder="How should SQL queries be built safely in Python?" value="How should SQL queries be built safely in Python?">
    <select id="kbl"><option value="python">Python</option><option value="javascript">JavaScript</option><option value="">Any language</option></select><button class="btn primary">Search</button></form>
    <div class="row small muted" style="margin-top:8px">Try: ${["Is it safe to unpickle data from a cookie?", "Where should API keys be stored?", "policy for vulnerable dependencies", "bare except allowed?"].map((q) => `<a href="#" data-q="${esc(q)}">${esc(q)}</a>`).join(" · ")}</div>
    <div id="kbRes" style="margin-top:14px"></div></div>`;
  const run = async () => {
    const res = await api(`/api/kb/search?q=${encodeURIComponent(document.getElementById("kbq").value)}&language=${document.getElementById("kbl").value}`);
    document.getElementById("kbRes").innerHTML = res.length ? res.map((r, i) => `<div class="card" style="box-shadow:none"><div class="row"><b>[${i + 1}] ${esc(r.title)}</b><span class="spacer"></span>${r.cwe_id ? `<span class="tag">${esc(r.cwe_id)}</span>` : ""}${r.owasp_id ? `<span class="tag">${esc(r.owasp_id)}</span>` : ""}${r.rule_id ? `<span class="tag">${esc(r.rule_id)}${r.mandatory ? " · mandatory" : ""}</span>` : ""}<span class="tag">score ${esc(r.score)}</span></div>
      <div class="small muted">${esc(r.source)} · ${esc(r.topic)} · ${esc(r.language)}</div><p class="small" style="white-space:pre-wrap">${esc(r.content.split("\n").slice(1).join("\n"))}</p></div>`).join("") : `<div class="empty">No results</div>`;
  };
  document.getElementById("kbForm").onsubmit = (e) => { e.preventDefault(); run(); };
  document.querySelectorAll("[data-q]").forEach((a) => (a.onclick = (e) => { e.preventDefault(); document.getElementById("kbq").value = a.dataset.q; run(); }));
  run();
}

// ------------------------------------------------------------------ evaluation
async function renderEvaluation() {
  const [ev, status] = await Promise.all([api("/api/evaluation"), api("/api/evaluation/status")]);
  const sc = ev.scan_default, pr = ev.pr_suite, ex = ev.experiments;
  const crit = sc?.success_criteria || {};
  $app.innerHTML = `<div class="page-head"><div><h1>Evaluation</h1><p>Precision and recall against the seeded repository's ground truth, PR decision accuracy, and prompt/retrieval experiments (section 8).</p></div>
    <div class="row">${status.state === "running" ? `<span class="muted"><span class="spin"></span> evaluation running…</span>` : ""}
    <button class="btn" data-ev="scan">Run scan evaluation</button><button class="btn" data-ev="prs">Run 10-PR suite</button><button class="btn primary" data-ev="all">Run everything</button></div></div>
  ${sc ? `<div class="grid g6">${stat("Recall", pct(sc.final.recall), "target ≥ 80%")}${stat("Precision", pct(sc.final.precision), "target ≥ 80%")}${stat("F1", sc.final.f1.toFixed(2), "")}
    ${stat("Vuln. recall", pct(sc.final.by_category.vulnerability.recall), "target ≥ 90%")}${stat("Report validity", pct(sc.report_validity), "target 100%")}${stat("PR accuracy", pr ? pct(pr.accuracy) : "–", "10-PR test set")}</div>
  <div class="grid g2" style="margin-top:16px"><div class="card"><h2>Success criteria (section 1.6) <span class="sub">${esc(sc.timestamp)}</span></h2>
    ${Object.entries(crit).map(([k, v]) => `<div class="${v ? "check-ok" : "check-bad"}" style="margin:6px 0">${esc(k)}</div>`).join("")}
    <div class="${pr && pr.accuracy === 1 ? "check-ok" : "check-bad"}" style="margin:6px 0">PR decision accuracy == 100%</div>
    <h3 style="font-size:14px;margin-top:16px">Validation impact (Phase 5 → Phase 6)</h3>
    <table><thead><tr><th></th><th class="num">Raw scanner</th><th class="num">Final report</th></tr></thead><tbody>
    <tr><td>Reported</td><td class="num">${sc.baseline_phase5.reported}</td><td class="num">${sc.final.reported}</td></tr>
    <tr><td>False positives</td><td class="num">${sc.baseline_phase5.false_positives}</td><td class="num">${sc.final.false_positives}</td></tr>
    <tr><td>Precision</td><td class="num">${pct(sc.baseline_phase5.precision)}</td><td class="num">${pct(sc.final.precision)}</td></tr>
    <tr><td>Recall</td><td class="num">${pct(sc.baseline_phase5.recall)}</td><td class="num">${pct(sc.final.recall)}</td></tr></tbody></table>
    <p class="small muted">Mode: ${sc.config.llm ? "Azure OpenAI" : "offline reasoner (no LLM)"} · prompt ${esc(sc.config.prompt_version)} · RAG ${esc(sc.config.use_rag)} (k=${esc(sc.config.rag_top_k)}) · citation coverage ${pct(sc.citation_coverage)}</p></div>
  <div class="card"><h2>Recall by category</h2>${Object.entries(sc.final.by_category).map(([k, v]) => `<div class="hbar" style="grid-template-columns:120px 1fr 70px" data-tip="${esc(k)}: ${v.found}/${v.seeded}"><span>${esc(k.replace("_", " "))}</span><div class="track"><div class="fill" style="--c:var(--accent);width:${(v.recall || 0) * 100}%"></div></div><div class="v">${v.found}/${v.seeded}</div></div>`).join("")}
    ${sc.final.false_positive_list.length ? `<h3 style="font-size:14px">False positives</h3><ul>${sc.final.false_positive_list.map((x) => `<li class="small mono">${esc(x.file)}:${x.line} ${esc(x.title)}</li>`).join("")}</ul>` : ""}
    ${sc.final.missed.length ? `<h3 style="font-size:14px">Missed</h3><ul>${sc.final.missed.map((x) => `<li class="small">${esc(x.id)} ${esc(x.description)}</li>`).join("")}</ul>` : ""}</div></div>
  <div class="card"><h2>Ground truth <span class="sub">${sc.final.seeded} seeded defects</span></h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>Found</th><th>File</th><th class="num">Line</th><th>Category</th><th>Severity</th><th>CWE</th><th>Description</th></tr></thead><tbody>
    ${sc.final.per_item.map((g) => `<tr><td class="mono small">${esc(g.id)}</td><td class="${g.found ? "check-ok" : "check-bad"}"></td><td class="mono small">${esc(g.file)}</td><td class="num">${g.line}</td><td>${esc(g.category)}</td><td>${sev(g.severity)}</td><td class="small">${esc(g.cwe)}</td><td>${esc(g.description)}</td></tr>`).join("")}</tbody></table></div></div>`
  : `<div class="card"><div class="empty">No evaluation results yet. Click <b>Run everything</b>.</div></div>`}
  ${pr ? `<div class="card"><h2>PR gate test set <span class="sub">accuracy ${pct(pr.accuracy)} · max latency ${pr.max_latency_s}s</span></h2><table><thead><tr><th>Scenario</th><th>Expected</th><th>Decision</th><th>Correct</th><th class="num">Latency</th></tr></thead><tbody>
    ${pr.cases.map((c) => `<tr class="click" onclick="location.hash='#/scans/${esc(c.scan_id)}'"><td>${esc(c.title)}</td><td>${pill(c.expected)}</td><td>${pill(c.decision.split(" ")[0], c.decision.replace(/_/g, " "))}</td><td class="${c.correct ? "check-ok" : "check-bad"}"></td><td class="num">${c.latency_s}s</td></tr>`).join("")}</tbody></table></div>` : ""}
  ${ex ? `<div class="card"><h2>Experiments <span class="sub">prompt version × retrieval setting, same test set</span></h2><table><thead><tr><th>Variant</th><th>LLM</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">Citation coverage</th><th class="num">Tokens</th></tr></thead><tbody>
    ${ex.map((e) => `<tr><td class="mono small">${esc(e.label)}</td><td>${e.llm ? "Azure OpenAI" : "offline"}</td><td class="num">${pct(e.precision)}</td><td class="num">${pct(e.recall)}</td><td class="num">${e.f1.toFixed(2)}</td><td class="num">${pct(e.citation_coverage)}</td><td class="num">${fmtNum(e.tokens)}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
  document.querySelectorAll("[data-ev]").forEach((b) => (b.onclick = async () => {
    try { await api(`/api/evaluation/run?kind=${b.dataset.ev}`, { method: "POST" }); toast("Evaluation started"); pollTimer = setInterval(async () => { const s = await api("/api/evaluation/status"); if (s.state === "idle") route(); }, 3000); route(); }
    catch (e) { toast(e.message); }
  }));
  if (status.state === "running") pollTimer = setInterval(async () => { const s = await api("/api/evaluation/status"); if (s.state === "idle") route(); }, 3000);
}

// ------------------------------------------------------------------ agents
async function renderAgents() {
  const [agents, mcps] = await Promise.all([api("/api/agents"), api("/api/mcp")]);
  $app.innerHTML = `<div class="page-head"><div><h1>Agents &amp; tools</h1><p>A2A agent cards (agent-to-agent) and MCP servers (agent-to-tool). Each agent runs as its own container in Azure Container Apps.</p></div></div>
  <h3 style="font-size:14px;color:var(--ink-2);text-transform:uppercase;letter-spacing:.05em">A2A agents</h3>
  <div class="grid g3">${agents.map((a) => `<div class="card"><h2>${esc(a.name)} ${pill(a.healthy ? "ok" : "error", a.healthy ? "healthy" : "down")}</h2>
    <p class="small muted">${esc(a.card?.description || a.error || "")}</p><p class="small mono">${esc(a.url)}</p>
    ${(a.card?.skills || []).map((s) => `<div class="small" style="margin:6px 0"><span class="tag mono">${esc(s.id)}</span> ${esc(s.description)}</div>`).join("")}
    <details class="small"><summary class="muted" style="cursor:pointer">Agent card JSON</summary><pre class="code">${esc(JSON.stringify(a.card, null, 2))}</pre></details></div>`).join("")}
    <div class="card"><h2>orchestrator ${pill("ok", "healthy")}</h2><p class="small muted">LangGraph workflow with SQLite checkpointer; A2A client; GitHub webhook; this UI.</p>
    <p class="small">Runtime: ${CONFIG ? Object.entries(CONFIG.modes).map(([k, v]) => `<span class="tag">${esc(k)}: ${esc(v)}</span>`).join("") : ""}</p></div></div>
  <h3 style="font-size:14px;color:var(--ink-2);text-transform:uppercase;letter-spacing:.05em;margin-top:8px">MCP servers</h3>
  <div class="grid g3">${mcps.map((m) => `<div class="card"><h2>${esc(m.name)} ${pill(m.healthy ? "ok" : "error", m.healthy ? "healthy" : "down")}</h2><p class="small mono muted">${esc(m.url)}</p>
    ${(m.tools || []).map((t) => `<div class="small" style="margin:6px 0"><span class="tag mono">${esc(t.name)}</span> ${esc(t.description)}</div>`).join("")}${m.error ? `<p class="small">${esc(m.error)}</p>` : ""}</div>`).join("")}</div>
  ${CONFIG?.graph ? `<div class="card"><h2>LangGraph workflow definition <span class="sub">Mermaid</span></h2><pre class="code">${esc(CONFIG.graph)}</pre></div>` : ""}`;
}

loadConfig().then(route);
