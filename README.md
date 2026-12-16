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
| Containers + Azure deployment | `*/Dockerfile`, `docker-compose.yml`, `infra/deploy.sh` |
| Evaluation (precision/recall, PR accuracy, experiments) | `evaluation/`, `docs/evaluation_sheet.md` |

## Architecture

```mermaid
flowchart LR
  dev[Developer opens PR] -- signed webhook --> orch
  user[User / scheduler] -- POST /api/scans --> orch
  subgraph ACA[Azure Container Apps environment]
    orch[Orchestrator<br/>LangGraph + checkpointer<br/>API + UI]:::ext
    scan[Repo Scanner Agent]
    val[Code Validation Agent]
    rep[Report Generator Agent]
    rv[Report Validation Agent<br/>local or Foundry]
    gate[PR Gate Agent]
    rmcp[(repo-mcp)]
    amcp[(analysis-mcp<br/>Semgrep Bandit Ruff<br/>Gitleaks pip-audit)]
    gmcp[(github-mcp)]
    orch -- A2A --> scan & val & rep & rv & gate
    scan -- MCP --> rmcp & amcp
    val -- MCP --> rmcp
    rv -- MCP --> rmcp
    gate -- MCP --> gmcp
  end
  scan & val -. reasoning .-> aoai[Azure OpenAI]
  scan & val -. RAG .-> srch[Azure AI Search<br/>OWASP / CWE / standards]
  orch -. memory, reports .-> cosmos[(Cosmos DB + Blob)]
  gmcp --> gh[GitHub check run + review]
  classDef ext fill:#fde7d9,stroke:#e07b39
```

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

**All services in containers (A2A + MCP over the network):**

```bash
docker compose up --build        # http://localhost:8000, 9 containers
```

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
- Grafana is provisioned automatically (`monitoring/grafana/`) with two dashboards imported from grafana.com, in the **CodeGuardian AI** folder:
  - **Services**, from [FastAPI Observability (16110)](https://grafana.com/grafana/dashboards/16110): requests, latency (average and p99), 2xx/5xx rates, exceptions and in-flight requests per service. Pick the service in *Application Name*. Its two Loki log panels were removed, because this stack has no Loki.
  - **Containers**, from [Cadvisor exporter (14282)](https://grafana.com/grafana/dashboards/14282): CPU, memory and network per container.
- Business metrics are also in Prometheus: `codeguardian_scans_total`, `codeguardian_pr_decisions_total`, `codeguardian_findings_total`, `codeguardian_scan_duration_seconds`, `codeguardian_llm_tokens_total`.
- cAdvisor must be v0.55 or later on Docker Desktop. Older versions cannot read containers stored by the containerd image store ("failed to identify the read-write layer ID").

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
common/            shared schema (models.py), config, logging, MCP/A2A clients, memory, store, LLM
mcp_servers/       repo_mcp, analysis_mcp (normalisers/), github_mcp  - each with a Dockerfile
rag/               data/ (knowledge docs), ingest.py, retrieve.py, tools.py
services/          orchestrator (graph.py, webhook.py, main.py, static UI), scanner_agent, validator_agent,
                   report_agent (templates/), report_validator_agent (foundry.py), pr_gate_agent (maf_agent.py)
evaluation/        seeded_repo/, ground_truth.csv, decoys.csv, prs/ (10-PR set), evaluate.py
infra/             deploy.sh, destroy.sh
docs/              design_note.md, maf_vs_langgraph.md, evaluation_sheet.md
tests/             pytest suite
```
