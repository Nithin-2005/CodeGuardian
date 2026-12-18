# CodeGuardian AI

**Agentic AI code review, vulnerability scanning and pull-request security gate on Microsoft Azure.**

A team of cooperating agents scans a repository or a pull request, confirms each finding against the
real code, explains it in plain language with OWASP and CWE citations, produces HTML, PDF and JSON
reports, and blocks or approves the PR under a deterministic, auditable policy.

| Concept | Where it lives |
|---|---|
| Multi-agent design (6 agents) | `services/*` (orchestrator, scanner, validator, report, report-validator, pr-gate) |
| LangChain (model, tools, structured output) | `common/llm.py`, `services/scanner_agent/agent.py`, `services/validator_agent/agent.py`, `rag/tools.py` |
| LangGraph (state, fan-out, conditional retry, HITL, checkpointer) | `services/orchestrator/graph.py` |
| MCP servers (streamable HTTP) | `mcp_servers/repo_mcp`, `mcp_servers/analysis_mcp`, `mcp_servers/github_mcp` |
| A2A protocol (agent cards, JSON-RPC tasks, signed tokens) | `common/a2a.py`, `services/*/a2a_server.py` |
| RAG (Azure AI Search hybrid / local BM25) | `rag/` (`ingest.py`, `retrieve.py`, `data/`) |
| Memory (short-term checkpoints, long-term Cosmos DB, feedback, semantic) | `common/memory.py`, `common/store.py` |
| Microsoft Agent Framework + Foundry Agent Service | `services/orchestrator/maf_workflow.py`, `services/pr_gate_agent/maf_agent.py`, `services/report_validator_agent/foundry.py` |
| Monitoring + observability (metrics, logs, traces) | `common/metrics.py`, `common/logging.py`, `common/tracing.py`, `monitoring/` (Prometheus, Grafana, ELK, Jaeger) |
| Containers + Azure deployment | `*/Dockerfile`, `docker-compose.yml` (19 containers), `infra/deploy.sh` |
| Evaluation (precision/recall, PR accuracy, experiments) | `evaluation/`, `docs/evaluation_sheet.md` |

## Architecture

```mermaid
flowchart LR
  dev[Developer opens or updates a PR] -- signed webhook --> orch
  user[User: web UI on :8000] -- scans, PR gate, overrides --> orch
  subgraph APP[CodeGuardian services: one container each]
    orch[Orchestrator<br/>LangGraph + checkpointer<br/>API + UI]:::ext
    subgraph AG[A2A agents]
      scan[Repo Scanner]
      val[Code Validation]
      rep[Report Generator]
      rv[Report Validation<br/>local or Foundry]
      gate[PR Gate]
    end
    subgraph MCPS[MCP tool servers]
      rmcp[(repo-mcp<br/>read-only repo)]
      amcp[(analysis-mcp<br/>Semgrep Bandit Ruff<br/>Gitleaks pip-audit)]
      gmcp[(github-mcp)]
    end
    orch -- A2A tasks --> AG
    AG -- MCP tool calls --> MCPS
  end
  AG -. reasoning .-> aoai[Azure OpenAI<br/>gpt-4.1]
  AG -. RAG .-> srch[Azure AI Search<br/>or local BM25]
  orch -. memory .-> cosmos[(Cosmos DB)]
  orch -. reports .-> blob[(Blob Storage)]
  gmcp --> gh[GitHub<br/>PRs, commit status, review]
  APP -. metrics, logs, traces .-> obs[[Monitoring and observability<br/>see the next diagram]]
  classDef ext fill:#fde7d9,stroke:#e07b39
```

Locally, GitHub reaches the webhook through a cloudflared tunnel (`scripts/connect-github.ps1`). In Azure, the services run in Azure Container Apps (`infra/deploy.sh`). Every Azure dependency has a local fallback, so the whole system also runs without Azure.

### Monitoring and observability

```mermaid
flowchart LR
  subgraph APP[9 CodeGuardian containers]
    svc[orchestrator, 5 agents, 3 MCP servers]
  end
  svc -- "GET /metrics every 15 s" --> prom[Prometheus :9090]
  cad[cAdvisor<br/>CPU, memory, network<br/>of every container] --> prom
  svc -- "JSON logs with trace_id" --> dlog[(Docker log files)]
  dlog --> fb[Filebeat<br/>log agent]
  fb --> ls[Logstash<br/>parse fields, drop noise]
  ls --> es[(Elasticsearch :9200)]
  svc -- "OpenTelemetry spans" --> jg[Jaeger :16686]
  jg -- "stores spans" --> es
  prom -- "PromQL every 30 s" --> mb[Metricbeat]
  mb --> es
  es --> kb[Kibana :5601<br/>5 dashboards]
  prom --> gf[Grafana :3000<br/>5 dashboards]
  app2[CodeGuardian app<br/>Observability page] -. "health + links" .-> prom & gf & kb & jg
  es --> gf
  kb -. "trace_id link" .-> jg
  gf -. "trace_id link" .-> jg
```

| Signal | Question it answers | How it is collected | Where you look |
|---|---|---|---|
| Metrics + alerts | Is something wrong? | Every service exposes `GET /metrics` (`common/metrics.py`); cAdvisor measures the containers; Prometheus scrapes both and evaluates the alert rules | Grafana: 1–4 and 6. Scans and Alerts; Prometheus /alerts |
| Logs | What went wrong? | One JSON line per event on stdout (`common/logging.py`), including one structured METRIC event per scan step; Filebeat → Logstash → Elasticsearch | Kibana 1–3, and Grafana: 5. Errors and Logs |
| Traces | Where did it go wrong? | OpenTelemetry in every service (`common/tracing.py`); the `traceparent` header follows each A2A and MCP call; Jaeger stores the spans in Elasticsearch | Jaeger, or a `trace_id` link in Kibana or Grafana |

**Alerts:** Prometheus evaluates 13 alert rules (`monitoring/prometheus/alerts.yml`):
- service down; 5xx rate; unhandled exceptions; slow agents and scans;
- failed scans; critical findings; blocked PRs;
- LLM failures and token spend; container memory.

You can see them in three places: http://localhost:9090/alerts, Grafana **6. Scans and Alerts** (firing alerts plus every scan from Elasticsearch, with step events, logs and trace links), and Kibana (Metricbeat copies the firing alerts).

Prometheus also reaches Kibana: Metricbeat runs PromQL queries every 30 s and stores the results in Elasticsearch (`monitoring/metricbeat/metricbeat.yml`).

The tools link to each other:
- the app's **Observability** page shows whether each tool is reachable and links to every dashboard;
- every Grafana dashboard has buttons for Kibana, Jaeger, Prometheus and the app;
- every Kibana dashboard has a navigation panel with the same links.

The whole stack is 19 containers in `docker-compose.yml`:
- **9 app services:** orchestrator, 5 agents, 3 MCP servers;
- **monitoring:** Prometheus, Grafana, cAdvisor;
- **observability:** Elasticsearch, Logstash, Kibana, Filebeat, Metricbeat, Jaeger, and the one-shot `kibana-setup`.

**Workflow (LangGraph):** `prepare_repo → scan (fan-out per directory) → validate_findings → build_report → validate_report → [approved] decide_pr → publish → [blocked] human_review (interrupt) → apply_override`. Defects loop back to `build_report` up to `REPORT_RETRY_LIMIT` times. Any error or an exhausted time budget goes to `fail`, which fails closed.

## Quick start (local, no Azure needed)

```bash
python -m venv .venv && . .venv/Scripts/activate      # Windows; use bin/activate on Linux/macOS
pip install -r requirements.txt
python -m rag.ingest                                   # builds the local knowledge index
uvicorn services.orchestrator.main:app --port 8000     # open http://localhost:8000
```

In the UI, click **Scan seeded demo repo**, then open **PR gate** and run the 10 scenarios. Without
`AOAI_ENDPOINT` the agents use the deterministic *offline reasoner*. The sidebar shows which
components are live and which are local stand-ins.

**Whole stack in containers (app + monitoring + observability, 19 containers):**

```bash
cp .env.example .env             # optional: fill in Azure settings; empty values use the local fallbacks
docker compose up -d --build     # first start pulls the Elastic images; Kibana needs ~2 minutes
```

| What | Address |
|---|---|
| CodeGuardian app (scans, PR gate, Observability page) | http://localhost:8000 |
| Grafana: 6 dashboards (user `admin`, password `GRAFANA_ADMIN_PASSWORD`) | http://localhost:3000 |
| Prometheus: targets and 13 alert rules | http://localhost:9090/alerts |
| Kibana: logs, scan METRIC events, traces, metrics (5 dashboards) | http://localhost:5601 |
| Jaeger: distributed traces | http://localhost:16686 |

To connect a real GitHub repository to the PR gate, put `GITHUB_TOKEN`, `GITHUB_REPO` and `WEBHOOK_SECRET` in `.env`, then run
`.\scripts\connect-github.ps1` (tunnel + webhook).

**Tests and evaluation:**

```bash
pytest                                     # unit, tool, agent, workflow, integration and security tests
python -m evaluation.evaluate --all        # precision/recall, 10-PR suite, experiments -> docs/evaluation_sheet.md
python -m services.orchestrator.maf_workflow --concurrent   # Microsoft Agent Framework track
```

## Deploy to Azure

```bash
az login && az account set -s <subscription-id>
./infra/deploy.sh                    # RG=rg-codeguardian-dev LOC=centralindia by default
```

The script is idempotent and repeatable in a new resource group (`RG=... ./infra/deploy.sh`). It creates
the resource group, ACR, Log Analytics, Application Insights, Azure OpenAI (`chat` + `embed`
deployments), AI Search, Cosmos DB (serverless), Storage (reports + Azure Files), Key Vault and a
user-assigned managed identity with least-privilege roles. It then stores generated secrets in Key
Vault, builds the 9 images with `az acr build` (tagged with the git commit), and deploys the
Container Apps: the orchestrator with **external** ingress, everything else **internal**. Last, it
seeds the knowledge base. No secrets are in code or images: apps use managed identity and Key Vault
secret references. Clean up with `./infra/destroy.sh`, or `./infra/destroy.sh --stop` to scale to zero.

**GitHub PR gate:** create a GitHub App (or webhook) with *Pull requests: read & write*, *Checks: read
& write* and *Contents: read*. Point it at `https://<orchestrator>/webhooks/github` with the
`webhook-secret` from Key Vault. Store the App key in Key Vault (`GITHUB_PRIVATE_KEY_FILE=... ./infra/deploy.sh`)
or a fine-grained token (`GITHUB_TOKEN=...`). Then enable **branch protection** on `main` that requires the
**CodeGuardian AI** check. Overrides are restricted to `OVERRIDE_USERS` and need a reason; they are
stored in Cosmos DB.

**Foundry Agent Service:** create a Foundry project, run
`FOUNDRY_PROJECT_ENDPOINT=<endpoint> python -m services.report_validator_agent.foundry --model chat [--repo-mcp-url <public url>]`,
then set `FOUNDRY_PROJECT_ENDPOINT` (and `FOUNDRY_AGENT_ID=report-validator`) on the report-validator
app. Mechanical checks always run locally as defence in depth.

## Configuration reference
See `.env.example` (Appendix B). Every Azure setting is optional locally. Key limits: `MAX_FILES`,
`MAX_LLM_FILES`, `MAX_TOKENS_PER_FILE`, `SCAN_TIMEOUT_SECONDS`, `TOKEN_BUDGET_PER_SCAN`,
`REPORT_RETRY_LIMIT`, `RAG_TOP_K`, `PROMPT_VERSION`.

## Results (seeded repository)
| Mode | Precision | Recall | Vuln. recall | PR accuracy | Tokens / scan |
|---|---|---|---|---|---|
| Azure OpenAI `gpt-4.1` + RAG | 90% (3 FP) | 100% | 9/9 | 10/10 | ~47k (≈ $0.24) |
| Offline reasoner (no LLM) | 100% | 100% | 9/9 | 10/10 | 0 |

Report validity is 100% in both modes. Before validation the raw scanner reports 14 false positives in
LLM mode and 3 in offline mode; the Code Validation Agent removes them. Model-only suggestions that no
analyser corroborates appear as **AI review notes**: they are advisory and never block a merge. See
`docs/evaluation_sheet.md`, and `docs/design_note.md` for caveats (the rules and the seeded repository
were built together).

## 20-minute demo script
1. **Full scan** (Dashboard → *Scan seeded demo repo*): watch the pipeline fan out, then open findings, evidence, citations and the HTML/PDF report.
2. **Blocked PR**: PR gate → *Add user search by email* → BLOCK, with annotations and the simulated check/review.
3. **Approved PR**: *Order lookup with parameterised query* → APPROVE.
4. **Memory**: on a finding, *Mark false positive*, re-scan, and it moves to *Suppressed*; other findings show *existing*.
5. **A2A trace**: scan → *A2A / MCP trace*, every hop under one correlation id.
6. **Metrics**: Dashboard KPIs (duration, block rate, validator rejection rate, tokens and cost per scan) and the Evaluation page.
Bonus: *New scan → fault injection "always"* shows the report loop running twice and then failing closed. A blocked PR shows the human override.

## Monitoring (Prometheus + Grafana)
`docker compose up -d` also starts **Prometheus**, **Grafana** and **cAdvisor**, so the whole stack (12 containers) runs in Docker.

| | Address | Notes |
|---|---|---|
| Grafana | http://localhost:3000 | user `admin`, password `GRAFANA_ADMIN_PASSWORD` from `.env` |
| Prometheus | http://localhost:9090 | *Status → Targets* shows all 11 scrape targets |

- Every service (orchestrator, 5 agents, 3 MCP servers) exposes `GET /metrics` (`common/metrics.py`).
- Grafana opens on **1. Platform Health**. The **CodeGuardian AI** folder holds five numbered dashboards (`monitoring/grafana/dashboards/codeguardian/`). Each one links to the other four with buttons at the top.

  | Dashboard | Shows | Data from |
  |---|---|---|
  | 1. Platform Health | services up or down, requests per minute, 5xx rate, p95 response time, CPU/memory/network per container (Service filter) | Prometheus, cAdvisor |
  | 2. Agent Performance | A2A tasks and MCP tool calls per agent or server, task times, scan times, slowest traced operations, latest scans with trace links | Prometheus, Jaeger spans in Elasticsearch |
  | 3. LLM Usage and Cost | model in use, calls, prompt and completion tokens, latency, failures, estimated cost per scan and per hour | Prometheus (`codeguardian_llm_*`) |
  | 4. PR Gate and Quality | BLOCK/APPROVE decisions, block rate, findings by severity, human reviews, scan results and times | Prometheus (`codeguardian_*`) |
  | 5. Errors and Logs | errors, warnings, 5xx responses, exceptions and failed scans by service; the raw logs, with trace links (Service filter) | Elasticsearch (ELK), Prometheus |

- The two community dashboards from grafana.com are in the **Imported from grafana.com** folder:
  - **Services**, from [FastAPI Observability (16110)](https://grafana.com/grafana/dashboards/16110): requests, latency (average and p99), 2xx/5xx rates, exceptions and in-flight requests per service. Pick the service in *Application Name*. Its two Loki log panels were removed, because this stack has no Loki.
  - **Containers**, from [Cadvisor exporter (14282)](https://grafana.com/grafana/dashboards/14282): CPU, memory and network per container.
- Business metrics are also in Prometheus: `codeguardian_scans_total`, `codeguardian_pr_decisions_total`, `codeguardian_findings_total`, `codeguardian_scan_duration_seconds`, `codeguardian_llm_tokens_total`, `codeguardian_human_reviews_total`, and per service `codeguardian_llm_calls_total`, `codeguardian_llm_tokens_by_type_total`, `codeguardian_llm_request_duration_seconds`, `codeguardian_llm_info`.
- cAdvisor must be v0.55 or later on Docker Desktop. Older versions cannot read containers stored by the containerd image store ("failed to identify the read-write layer ID").

## Observability: logs (ELK) and traces (Jaeger)
Metrics (above) show **that** something is wrong. Logs show **what** went wrong. Traces show **where**: which service, and which call inside it. All of it runs in containers: 19 in the whole stack.

| | Address | What it is for |
|---|---|---|
| Kibana | http://localhost:5601/app/dashboards#/view/cg-observability | five numbered dashboards: 1. Logs Overview, 2. Scan Pipeline (METRIC events per scan step), 3. Errors and HTTP, 4. Traces, 5. Metrics from Prometheus |
| Jaeger | http://localhost:16686 | distributed traces: one trace per scan, across all 9 app containers |
| Elasticsearch | http://localhost:9200 | stores the logs (`codeguardian-logs-*`) and the trace spans (`jaeger-span-*`) |

**Logs (Elasticsearch, Logstash, Kibana + Filebeat).**
1. Every service writes one JSON line per log event: `service`, `level`, `scan_id`, `trace_id`, `span_id` and `msg` (`common/logging.py`).
   - That includes one access line per HTTP request (`http_method`, `url_path`, `http_status`, `duration_ms`), written inside the request's trace, so it carries the real trace id. Uvicorn's own access log is turned off, because it runs after the request has finished and can't know the trace id.
   - MCP calls send the `traceparent` header themselves, because the MCP SDK's HTTP client (httpx2) isn't covered by the OpenTelemetry httpx instrumentation.
2. **Filebeat**, the log agent, tails every container's Docker log and adds the compose service name (`monitoring/filebeat/filebeat.yml`).
3. **Logstash** parses each line into fields (`monitoring/logstash/pipeline/codeguardian.conf`):
   - JSON app logs, uvicorn access lines (method, path, status) and cAdvisor lines;
   - it drops health-check and Prometheus-scrape noise.
4. **Elasticsearch** stores the logs in daily `codeguardian-logs-YYYY.MM.dd` indices.
5. **Kibana** shows them. The one-shot `kibana-setup` container imports the data views, a saved search and the dashboard (`monitoring/kibana/`). The first dashboard, 1. Logs Overview, shows:
   - log volume and errors per service;
   - log levels;
   - HTTP status codes;
   - spans per service and the slowest operations;
   - the log table. Clicking a `trace_id` in it opens that trace in Jaeger.

**Traces (OpenTelemetry → Jaeger).** Every service is instrumented with OpenTelemetry (`common/tracing.py`).
- Each scan is one trace:
  - a root `scan` span;
  - one `node …` span per LangGraph step;
  - `A2A agent.skill` and `MCP server.tool` spans.
- The W3C `traceparent` header travels on every A2A and MCP HTTP call, so the callee's spans join the same trace in its own container.
- Jaeger stores spans in the same Elasticsearch (`monitoring/jaeger/config.yaml`), so traces survive restarts.

**Finding a root cause:**
1. Open a scan in the app.
2. On the **A2A / MCP trace** tab, use **View distributed trace in Jaeger** (find the slow or red span) or **Logs of this scan in Kibana** (read the error).
3. Grafana also has **Jaeger** and **Elasticsearch (logs)** datasources, linked both ways (*Explore*).

Elasticsearch security is turned off for this local stack, so its ports listen on 127.0.0.1 only. Turn security on (`xpack.security.enabled`) before exposing it anywhere. With no `OTEL_EXPORTER_OTLP_ENDPOINT` set (local runs, tests), tracing is a no-op.

## Making a pull request (repeatable)
`scripts/pr.ps1` can be run any number of times; it never reuses a branch name and always starts from GitHub's latest `main`.

```powershell
.\scripts\pr.ps1 -Message "Describe the change"   # commit on a new branch, push, print the PR link
.\scripts\pr.ps1 -Message "Address review"        # on a branch with an open PR: adds to that PR
.\scripts\pr.ps1 -Finish                          # after merge/close: back to an up-to-date main, tidy branches
```
It refuses to commit `.env`. If Windows blocks the script, run it as
`powershell -ExecutionPolicy Bypass -File .\scripts\pr.ps1 -Message "..."`.

## Repository layout
```
common/            shared schema (models.py), config, logging, metrics, tracing, MCP/A2A clients, memory, store, LLM
mcp_servers/       repo_mcp, analysis_mcp (normalisers/), github_mcp  - each with a Dockerfile
rag/               data/ (knowledge docs), ingest.py, retrieve.py, tools.py
services/          orchestrator (graph.py, webhook.py, main.py, static UI), scanner_agent, validator_agent,
                   report_agent (templates/), report_validator_agent (foundry.py), pr_gate_agent (maf_agent.py)
evaluation/        seeded_repo/, ground_truth.csv, decoys.csv, prs/ (10-PR set), evaluate.py
infra/             deploy.sh, destroy.sh
monitoring/        prometheus/, grafana/ (provisioning, dashboards/codeguardian + imported), logstash/, filebeat/,
                   kibana/ (saved objects + setup.sh), metricbeat/, jaeger/ (config.yaml)
scripts/           pr.ps1 (repeatable PRs), connect-github.ps1 + webhook_relay.py (live GitHub webhook)
docs/              design_note.md, maf_vs_langgraph.md, evaluation_sheet.md, CodeGuardian_AI_ELK_Observability.pptx
tests/             pytest suite
```
