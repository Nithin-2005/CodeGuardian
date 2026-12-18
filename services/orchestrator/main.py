"""CodeGuardian AI Orchestrator: API, GitHub webhook and web UI (Phases 8, 10, 13, 14).

Run locally:  uvicorn services.orchestrator.main:app --reload --port 8000
Secured API:  set CODEGUARDIAN_API_KEY; clients send `X-API-Key` (the UI asks for it)."""
from __future__ import annotations

import hmac
import json
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, HTTPException, Request  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse, Response  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from common import a2a, mcp_client, memory, metrics, reports, tracing  # noqa: E402
from common.config import get_settings  # noqa: E402
from common.models import Feedback  # noqa: E402
from common.store import get_store  # noqa: E402
from services.orchestrator import graph, progress, runner  # noqa: E402
from services.orchestrator.webhook import router as webhook_router  # noqa: E402

STATIC = Path(__file__).resolve().parent / "static"
API_KEY = os.environ.get("CODEGUARDIAN_API_KEY", "")

app = FastAPI(title="CodeGuardian AI", version="1.0.0",
              description="Agentic AI code review, vulnerability scanning and pull-request security gate.")
app.include_router(webhook_router)
metrics.install(app, "orchestrator")
tracing.install(app, "orchestrator")


@app.middleware("http")
async def api_key_guard(request: Request, call_next):
    path = request.url.path
    if API_KEY and path.startswith("/api/") and path != "/api/auth":
        supplied = request.headers.get("x-api-key") or request.query_params.get("key", "")
        if not hmac.compare_digest(supplied, API_KEY):
            return JSONResponse(status_code=401, content={"detail": "missing or invalid API key"})
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not path.startswith("/api/reports/"):
        response.headers.setdefault("X-Frame-Options", "DENY")
    return response


# ------------------------------------------------------------------ models
class ScanIn(BaseModel):
    repo: str = Field("demo", description="https Git URL, local path (dev) or 'demo'")
    ref: str = "main"
    corrupt: str = Field("none", pattern="^(none|once|always)$", description="fault injection for the retry demo")


class SimulatePRIn(BaseModel):
    scenario: str | None = None
    title: str | None = None
    files: dict[str, str] | None = None


class OverrideIn(BaseModel):
    user: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=5, max_length=2000)
    approve: bool = True


class FeedbackIn(BaseModel):
    repo: str
    fingerprint: str
    decision: str = Field(pattern="^(false_positive|accepted_risk|fixed)$")
    user: str = Field(min_length=1, max_length=100)
    reason: str = ""
    finding_title: str = ""
    file_path: str = ""


# ------------------------------------------------------------------ basics
@app.get("/health")
def health():
    return {"status": "ok", "service": "orchestrator"}


@app.get("/api/auth")
def auth_required():
    return {"api_key_required": bool(API_KEY)}


@app.get("/api/config")
def config():
    s = get_settings()
    return {"modes": s.mode_summary(), "limits": {"max_files": s.max_files, "max_llm_files": s.max_llm_files,
                                                  "scan_timeout_seconds": s.scan_timeout_seconds,
                                                  "token_budget_per_scan": s.token_budget_per_scan,
                                                  "report_retry_limit": s.report_retry_limit, "rag_top_k": s.rag_top_k},
            "prompt_version": s.prompt_version, "override_users": s.override_users,
            "webhook_configured": bool(s.webhook_secret), "public_base_url": s.public_base_url,
            "github_repo": s.github_repo if (s.github_token or s.github_app_id) else "",
            "observability": {"jaeger_url": s.jaeger_ui_url, "kibana_url": s.kibana_url, "grafana_url": s.grafana_url,
                              "prometheus_url": s.prometheus_url},
            "graph": graph.graph_mermaid()}


OBS_TOOLS = [  # name, browser URL setting, what it does
    ("prometheus", "prometheus_url", "Collects metrics from every service every 15 s and evaluates 13 alert rules"),
    ("grafana", "grafana_url", "6 dashboards over Prometheus metrics, alerts and Elasticsearch logs"),
    ("kibana", "kibana_url", "Logs, scan METRIC events and traces stored in Elasticsearch"),
    ("jaeger", "jaeger_ui_url", "Distributed traces: one trace per scan across all containers"),
    ("elasticsearch", "", "Stores logs, trace spans and Prometheus results (via Metricbeat)"),
]


@app.get("/api/observability")
def observability():
    """Is each monitoring tool reachable from the app, plus a few live numbers from each."""
    import httpx

    s = get_settings()
    out = []
    for name, url_attr, role in OBS_TOOLS:
        health = os.environ.get(f"OBS_HEALTH_{name.upper()}", "")
        entry = {"name": name, "role": role, "url": getattr(s, url_attr, "") if url_attr else "", "configured": bool(health)}
        if health:
            try:
                r = httpx.get(health, timeout=3)
                entry["healthy"] = r.status_code == 200
            except Exception as exc:  # noqa: BLE001
                entry["healthy"], entry["error"] = False, str(exc)[:120]
        out.append(entry)
    stats: dict = {}
    prom = os.environ.get("OBS_HEALTH_PROMETHEUS", "").replace("/-/ready", "")
    if prom:
        try:
            res = httpx.get(f"{prom}/api/v1/query", params={"query": "up"}, timeout=3).json()["data"]["result"]
            stats["targets_up"] = sum(1 for r in res if r["value"][1] == "1")
            stats["targets_total"] = len(res)
            alerts = httpx.get(f"{prom}/api/v1/alerts", timeout=3).json()["data"]["alerts"]
            stats["alerts_firing"] = [a["labels"].get("alertname") for a in alerts if a.get("state") == "firing"]
        except Exception:  # noqa: BLE001
            pass
    es = os.environ.get("OBS_HEALTH_ELASTICSEARCH", "").replace("/_cluster/health", "")
    if es:
        for key, index in (("log_lines_24h", "codeguardian-logs-*"), ("metric_docs_24h", "codeguardian-metrics-*"), ("spans_24h", "jaeger-span-*")):
            field = "startTimeMillis" if index.startswith("jaeger") else "@timestamp"
            try:
                body = {"query": {"range": {field: {"gte": "now-24h"}}}}
                stats[key] = httpx.post(f"{es}/{index}/_count", json=body, timeout=3).json().get("count", 0)
            except Exception:  # noqa: BLE001
                pass
    return {"tools": out, "stats": stats}


@app.get("/api/agents")
def agents():
    out = []
    for name in a2a.AGENTS:
        url = a2a.agent_url(name)
        entry = {"name": name, "url": url or "in-process", "remote": bool(url)}
        try:
            entry["card"] = a2a.get_card(name)
            entry["healthy"] = True
            if url:
                import httpx

                entry["healthy"] = httpx.get(url.rstrip("/") + "/health", timeout=3).status_code == 200
        except Exception as exc:  # noqa: BLE001
            entry["healthy"] = False
            entry["error"] = str(exc)[:200]
        out.append(entry)
    return out


@app.get("/api/mcp")
def mcp_servers():
    out = []
    s = get_settings()
    for name, attr in (("repo", "repo_mcp_url"), ("analysis", "analysis_mcp_url"), ("github", "github_mcp_url")):
        entry = {"name": f"{name}-mcp", "url": getattr(s, attr) or "in-process (memory transport)"}
        try:
            entry["tools"] = mcp_client.list_tools(name)
            entry["healthy"] = True
        except Exception as exc:  # noqa: BLE001
            entry["healthy"] = False
            entry["error"] = str(exc)[:200]
        out.append(entry)
    return out


# ------------------------------------------------------------------ scans
def _strip(run: dict) -> dict:
    return {k: v for k, v in run.items() if k not in ("trace",)}


@app.post("/api/scans", status_code=202)
def create_scan(body: ScanIn):
    if body.repo != "demo" and not body.repo.startswith("https://") and os.environ.get("ALLOW_LOCAL_PATHS", "true") != "true":
        raise HTTPException(400, "repo must be an https URL or 'demo'")
    sid = runner.start_scan(body.repo, ref=body.ref, corrupt=body.corrupt)
    return {"scan_id": sid}


@app.get("/api/scans")
def list_scans(mode: str | None = None, limit: int = 100):
    runs = [_strip(r) for r in progress.list_runs(500) if not mode or r.get("mode") == mode]
    return runs[:limit]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    run = progress.get(scan_id)
    if not run:
        raise HTTPException(404, "scan not found")
    return _strip(run)


def _state(scan_id: str) -> dict:
    snap = graph.get_app().get_state({"configurable": {"thread_id": scan_id}})
    if not snap or not snap.values:
        raise HTTPException(404, "no workflow state for this scan")
    return snap.values


@app.get("/api/scans/{scan_id}/report")
def get_report(scan_id: str):
    data = reports.load(scan_id, "report.json")
    if data:
        return Response(data, media_type="application/json")
    st = _state(scan_id)
    if st.get("report_draft"):
        return st["report_draft"]
    raise HTTPException(404, "report not available")


@app.get("/api/scans/{scan_id}/details")
def scan_details(scan_id: str):
    st = _state(scan_id)
    report = st.get("report_draft") or {}
    return {"findings": report.get("findings", []), "suppressed": st.get("suppressed", []),
            "rejected": st.get("rejected", []), "advisory": st.get("advisory", []), "validation": report.get("validation"),
            "decision": st.get("decision"), "tool_status": st.get("tool_status", []),
            "injection_markers": st.get("injection_markers", []), "changed_files": st.get("changed_files", []),
            "errors": st.get("errors", []), "report_defects": st.get("report_defects", []),
            "executive_summary": report.get("executive_summary"), "overview": report.get("overview"),
            "recommendations": report.get("recommendations"), "workspace": st.get("workspace")}


@app.get("/api/scans/{scan_id}/trace")
def scan_trace(scan_id: str):
    run = progress.get(scan_id)
    if not run:
        raise HTTPException(404, "scan not found")
    return {"scan_id": scan_id, "trace": run.get("trace", [])}


@app.post("/api/scans/{scan_id}/override")
def override(scan_id: str, body: OverrideIn):
    run = progress.get(scan_id)
    if not run:
        raise HTTPException(404, "scan not found")
    if run.get("status") != "awaiting_review":
        raise HTTPException(409, f"scan is {run.get('status')}, not awaiting review")
    if body.user not in get_settings().override_users:
        raise HTTPException(403, f"{body.user} is not an authorised reviewer (OVERRIDE_USERS)")
    progress.update(scan_id, status="running")
    runner.resume_scan(scan_id, {"approve": body.approve, "user": body.user, "reason": body.reason})
    return {"status": "resumed"}


@app.get("/api/reports/{scan_id}/{name}")
def download_report(scan_id: str, name: str):
    try:
        data = reports.load(scan_id, name)
    except ValueError:
        raise HTTPException(400, "invalid path") from None
    if data is None:
        raise HTTPException(404, "report not found")
    media = {"json": "application/json", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}[name.rsplit(".", 1)[-1]]
    headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:"} if name.endswith(".html") else {}
    return Response(data, media_type=media, headers=headers)


# ------------------------------------------------------------------ PR gate
def _pr_cases() -> list[dict]:
    from evaluation.evaluate import load_pr_cases

    return load_pr_cases()


@app.get("/api/prs/scenarios")
def pr_scenarios():
    return [{k: c[k] for k in ("id", "number", "title", "description", "expected")} | {"files": list(c["files"])}
            for c in _pr_cases()]


@app.get("/api/prs/scenarios/{scenario_id}")
def pr_scenario(scenario_id: str):
    for c in _pr_cases():
        if c["id"] == scenario_id:
            return c
    raise HTTPException(404, "scenario not found")


@app.post("/api/prs/simulate", status_code=202)
def simulate_pr(body: SimulatePRIn):
    if body.scenario:
        case = next((c for c in _pr_cases() if c["id"] == body.scenario), None)
        if not case:
            raise HTTPException(404, "scenario not found")
        files, title, number = case["files"], case["title"], case["number"]
    else:
        if not body.files:
            raise HTTPException(400, "files required")
        files, title, number = body.files, body.title or "Custom PR", 900 + int(time.time()) % 99
    pr = {"owner": "demo", "repo": "acme-shop", "number": number, "head_sha": f"sim{int(time.time())}", "title": title,
          "simulated": True}
    sid = runner.start_scan("demo", mode="pr", pr=pr, simulate_changes={"files": files}, label=f"PR #{number}: {title}")
    return {"scan_id": sid}


class GitHubPRIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    files: dict[str, str] = Field(min_length=1, max_length=20)
    description: str = Field(default="", max_length=5000)


class GitHubPRScanIn(BaseModel):
    number: int = Field(gt=0)


def _github_repo() -> tuple[str, str]:
    s = get_settings()
    if not s.github_token and not s.github_app_id:
        raise HTTPException(409, "GitHub is not connected: add GITHUB_TOKEN (or a GitHub App) to .env")
    if not s.github_repo or s.github_repo.count("/") != 1:
        raise HTTPException(409, "Set GITHUB_REPO=owner/name in .env to choose where pull requests are opened")
    owner, name = s.github_repo.split("/")
    return owner, name


def _github_call(tool: str, args: dict) -> dict:
    try:
        return mcp_client.call("github", tool, args, caller="orchestrator")
    except Exception as exc:  # noqa: BLE001 - surface GitHub's reason (e.g. missing token permission)
        msg = str(exc)
        if "403" in msg:
            msg += " (check the token's permissions: Contents and Pull requests need Read and write)"
        raise HTTPException(502, f"GitHub {tool} failed: {msg[:400]}") from None


def _start_github_pr_scan(info: dict, by: str) -> dict:
    from services.orchestrator.webhook import claim_pr_scan

    owner, name = info["owner"], info["repo"]
    scan_id = f"pr-{owner}-{name}-{info['number']}-{info['head_sha'][:7]}".lower()
    if not claim_pr_scan(owner, name, info["head_sha"], by):
        return {"scan_id": scan_id, "pr_url": info.get("html_url"), "number": info["number"], "status": "already_scanning"}
    pr = {k: info.get(k) for k in ("owner", "repo", "number", "head_sha", "head_ref", "base_ref", "title", "author",
                                   "html_url")}
    runner.start_scan(info["clone_url"], ref=info["head_sha"], mode="pr", pr=pr, scan_id=scan_id,
                      label=f"PR #{info['number']}: {info.get('title', '')}")
    return {"scan_id": scan_id, "pr_url": info.get("html_url"), "number": info["number"], "status": "started"}


@app.post("/api/prs/github", status_code=202)
def open_github_pr(body: GitHubPRIn):
    """Open a real pull request on GITHUB_REPO with the given files, then scan it (result posted back to GitHub)."""
    owner, name = _github_repo()
    branch = f"codeguardian/pr-{time.strftime('%Y%m%d-%H%M%S')}"
    _github_call("create_branch", {"owner": owner, "repo": name, "branch": branch, "base": "main"})
    for path, content in body.files.items():
        _github_call("put_file", {"owner": owner, "repo": name, "branch": branch, "path": path, "content": content,
                                  "message": f"{body.title}: {path}"})
    info = _github_call("create_pull_request", {
        "owner": owner, "repo": name, "head": branch, "base": "main", "title": body.title,
        "body": (body.description + "\n\n" if body.description else "") + "_Opened from CodeGuardian AI._"})
    return _start_github_pr_scan(info, "ui:create")


@app.post("/api/prs/github/scan", status_code=202)
def scan_github_pr(body: GitHubPRScanIn):
    """Scan an existing pull request on GITHUB_REPO by number (e.g. one opened directly on GitHub)."""
    owner, name = _github_repo()
    info = _github_call("get_pull_request", {"owner": owner, "repo": name, "number": body.number})
    if info.get("state") != "open":
        raise HTTPException(409, f"PR #{body.number} is {info.get('state')}; only open pull requests can be scanned")
    return _start_github_pr_scan(info, "ui:scan")


@app.get("/api/github/actions")
def github_actions(limit: int = 50):
    p = get_settings().data_dir / "github_simulated_actions.jsonl"
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8").splitlines()[-limit:]
    return [json.loads(line) for line in reversed(lines)]


@app.get("/api/overrides")
def overrides():
    return get_store().query("overrides", None, 200)


# ------------------------------------------------------------------ memory / feedback
@app.post("/api/feedback")
def add_feedback(body: FeedbackIn):
    return memory.add_feedback(Feedback(**body.model_dump()))


@app.get("/api/feedback")
def list_feedback(repo: str | None = None):
    return get_store().query("feedback", memory.repo_key(repo) if repo else None, 500)


@app.delete("/api/feedback")
def delete_feedback(repo: str, fingerprint: str):
    memory.remove_feedback(repo, fingerprint)
    return {"status": "deleted"}


@app.get("/api/memory")
def memory_view(repo: str | None = None):
    store = get_store()
    findings = store.query("findings", memory.repo_key(repo) if repo else None, 2000)
    return {"stats": memory.memory_stats(repo), "findings": findings[:500]}


# ------------------------------------------------------------------ knowledge base
@app.get("/api/kb/search")
def kb_search(q: str, language: str = "python", k: int = 5):
    from rag.retrieve import retrieve

    return retrieve(q, language=language or None, k=min(max(k, 1), 10))


@app.get("/api/kb/stats")
def kb_stats():
    from rag.retrieve import _load_local

    docs = _load_local().docs
    return {"chunks": len(docs), "by_topic": Counter(d.get("topic") for d in docs),
            "by_source": Counter(d.get("source") for d in docs),
            "backend": "Azure AI Search" if get_settings().search_endpoint else "local BM25"}


# ------------------------------------------------------------------ evaluation & metrics
@app.get("/api/evaluation")
def evaluation_results():
    res_dir = ROOT / "evaluation" / "results"
    out = {}
    for name in ("scan_default", "pr_suite", "experiments"):
        p = res_dir / f"{name}.json"
        out[name] = json.loads(p.read_text()) if p.exists() else None
    from evaluation.evaluate import load_ground_truth

    out["ground_truth"] = load_ground_truth()
    return out


_eval_running = {"state": "idle"}


@app.post("/api/evaluation/run", status_code=202)
def run_evaluation(kind: str = "scan"):
    import threading

    from evaluation import evaluate

    if _eval_running["state"] == "running":
        raise HTTPException(409, "evaluation already running")

    def job():
        _eval_running["state"] = "running"
        try:
            if kind in ("scan", "all"):
                evaluate.run_scan_eval()
            if kind in ("prs", "all"):
                evaluate.run_pr_suite()
            if kind in ("experiments", "all"):
                evaluate.run_experiments()
            evaluate.write_sheet()
        finally:
            _eval_running["state"] = "idle"

    threading.Thread(target=job, daemon=True).start()
    return {"status": "started", "kind": kind}


@app.get("/api/evaluation/status")
def evaluation_status():
    return _eval_running


@app.get("/api/metrics")
def metrics():
    runs = progress.list_runs(1000)
    done = [r for r in runs if r.get("status") in ("completed", "awaiting_review", "failed")]
    per_day: dict[str, int] = defaultdict(int)
    for r in runs:
        per_day[(r.get("created_at") or "")[:10]] += 1
    prs = [r for r in done if r.get("mode") == "pr"]
    blocked = [r for r in prs if (r.get("decision") or "").startswith("BLOCK")]
    sev = Counter()
    for r in done:
        for k, v in (r.get("counts") or {}).items():
            sev[k] += v
    cand = sum((r.get("validation_stats") or {}).get("candidates", 0) for r in done)
    rej = sum((r.get("validation_stats") or {}).get("rejected", 0) for r in done)
    durations = [r.get("duration_s") or 0 for r in done if r.get("duration_s")]
    tokens = [(r.get("usage") or {}).get("tokens", 0) for r in done]
    decisions = Counter(r.get("decision") or "n/a" for r in prs)
    return {
        "total_scans": len(runs), "completed": sum(1 for r in runs if r.get("status") == "completed"),
        "failed": sum(1 for r in runs if r.get("status") == "failed"),
        "awaiting_review": sum(1 for r in runs if r.get("status") == "awaiting_review"),
        "scans_per_day": [{"day": d, "count": c} for d, c in sorted(per_day.items())][-14:],
        "avg_duration_s": round(sum(durations) / len(durations), 1) if durations else 0,
        "pr_scans": len(prs), "block_rate": round(len(blocked) / len(prs), 3) if prs else 0,
        "validator_rejection_rate": round(rej / cand, 3) if cand else 0,
        "avg_tokens_per_scan": round(sum(tokens) / len(tokens)) if tokens else 0,
        "avg_cost_per_scan_usd": round(sum((r.get("usage") or {}).get("cost_usd", 0) for r in done) / len(done), 4) if done else 0,
        "avg_tool_calls": round(sum((r.get("usage") or {}).get("tool_calls", 0) for r in done) / len(done), 1) if done else 0,
        "findings_by_severity": {k: sev.get(k, 0) for k in ("critical", "major", "minor", "info")},
        "decisions": dict(decisions), "memory": memory.memory_stats(),
        "generated_at": datetime.utcnow().isoformat(),
    }


# ------------------------------------------------------------------ UI
app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})
