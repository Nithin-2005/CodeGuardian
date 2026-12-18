# CodeGuardian AI: design note (Phase 14)

## Architecture in one paragraph
A LangGraph **orchestrator** receives a scan request or a signed GitHub webhook. It reaches five
**A2A agents** (scanner, code validator, report generator, report validator, PR gate), and each
runs as its own container with an agent card and HMAC-signed internal tokens. Agents use tools
only through three **MCP servers**: repo-mcp (a sandboxed, read-only repository),
analysis-mcp (Semgrep, Bandit, Ruff, Gitleaks and pip-audit, normalised to the Finding schema) and
github-mcp (checks and reviews). **RAG** (Azure AI Search, with local BM25 as a fallback) grounds
every finding in OWASP, CWE, the language guides and the organisation's standards.
**Memory** (Cosmos DB, with SQLite as a fallback) stores findings history, developer feedback and
override audits, and **Blob Storage** holds the reports. **Azure OpenAI** (gpt-4.1) provides
reasoning, and the **Foundry Agent Service** can host the Report Validation Agent.

**Monitoring and observability** run beside the app, in the same 19-container compose stack:
* **Metrics:** every service exposes Prometheus metrics: HTTP traffic, scans, PR decisions,
  findings, LLM calls, tokens and cost. cAdvisor adds per-container CPU and memory. Grafana shows
  five dashboards: Platform Health, Agent Performance, LLM Usage and Cost, PR Gate and Quality, and
  Errors and Logs.
* **Logs:** every log line is JSON carrying the scan id and the OpenTelemetry trace id. Filebeat
  ships it through Logstash into **Elasticsearch**, and **Kibana** shows it (the ELK stack). Each scan step also logs one
  structured METRIC event (candidates, validated, decision, duration...), so filtering by scan_id shows the scan
  step by step. Metricbeat copies key Prometheus metrics into Elasticsearch too, so Kibana has metrics as well.
* **Traces:** every request is traced with OpenTelemetry across the A2A and MCP calls, and
  **Jaeger** stores the spans in the same Elasticsearch. A trace id in any log line opens the full
  cross-container trace.

## Key decisions
1. **Deterministic evidence, LLM judgement.** Analysers find the evidence. The LLM explains,
   prioritises and validates, and its findings are dropped unless the quoted code exists at the
   reported lines. The gate policy is plain Python: the LLM never approves a PR.
2. **Two validation layers.** The Code Validation Agent re-reads the code around each finding
   (existence, evidence match, reachability through callers, mitigations, memory suppression,
   de-duplication across tools). The Report Validation Agent runs mechanical checks (paths, lines,
   evidence, counts, duplicates, ID formats) in Python before any judgement check.
3. **Fail closed everywhere.** Scanner errors, a report that is still defective after two rebuilds,
   an exhausted time budget or an A2A timeout (one retry) all route to `fail`. In PR mode that posts
   a failing check.
4. **Graceful local mode.** Every Azure dependency has a local stand-in behind the same interface:
   the offline reasoner, BM25, SQLite, local disk, in-process MCP and A2A, and simulated GitHub. The
   full system therefore runs, and is tested, on a laptop with `pytest`. Configuration switches
   each piece to Azure.
5. **Observability by correlation, not by volume.** The same trace id appears in the trace
   (Jaeger), in every log line, and in each HTTP access line that the services write while the
   request is still being traced. Uvicorn's own access log is turned off, because it runs after the
   trace has ended. MCP calls inject the `traceparent` header themselves, because the MCP SDK's HTTP
   client is not auto-instrumented. Going from "error rate up" in Grafana to the failing log line
   and its exact span takes three clicks.
6. **Prompt-injection posture.** Repository text is wrapped as untrusted data in every prompt.
   Injection markers are detected, reported and ignored. Findings text never changes tool permissions.

## What worked
* With the offline reasoner, the seeded repository scores 100% precision and 100% recall, PR
  decision accuracy is 10/10, and the Code Validation Agent removes all 3 decoys (literal-only SQL,
  an MD5 ETag and a literal `shell=True` command).
* Fan-out per directory group keeps a full scan to about 5 seconds locally. The checkpointer
  makes blocked PRs resumable after a restart.

* With Azure OpenAI gpt-4.1 the first LLM run scored only 68% precision: the model added speculative
  findings and its judge accepted decoys. Three generic changes raised precision to 90% at 100% recall,
  with PR accuracy 10/10:
  1. Deterministic rejections are final.
  2. A stricter judge prompt rejects hypothetical issues, style preferences and process advice.
  3. Findings only the LLM reported become confirmed only when the judge confirms reachability with
     high confidence on a CWE known to the knowledge base. All others are advisory **AI review notes**
     that cannot block a merge.

## What failed or needed rework
* The first dedupe merged two adjacent hard-coded secrets because it treated neighbouring lines as
  overlapping. The fix requires real line overlap.
* Live pip-audit results drift over time (new 2026 advisories for Flask and requests). The seeded
  repository now pins only the intended vulnerable package, and an offline advisory snapshot is
  the fallback when the analysis container has no egress.
* The newest MCP (v2) and A2A SDKs changed their APIs. MCP v2 `MCPServer` and `Client` are used
  directly. The A2A wire protocol (agent card + JSON-RPC `message/send` + Task/Artifacts) is
  implemented in `common/a2a.py` so its behaviour stays explicit and testable.

## Honest limitations
* The seeded repository and the deterministic rules were developed together. Expect lower precision
  and recall on unfamiliar code until Azure OpenAI is enabled and prompts are evaluated (use
  `python -m evaluation.evaluate --experiments` with `AOAI_ENDPOINT` set).
* The orchestrator runs as a single replica (in-process run state and a SQLite checkpointer). Moving
  run state to Cosmos and using a Postgres checkpointer would allow horizontal scale.
* The Foundry and MAF agent code was written against the installed SDKs (azure-ai-projects 2.12,
  agent-framework 1.27) but needs a Foundry project to exercise end to end.

## Improvement ideas
Auto-fix suggestions as PR review comments with suggested-change blocks; incremental scans keyed on
file hash; SARIF export to GitHub code scanning; a Cosmos-backed LangGraph checkpointer; per-team
policy files; and a learned ranking of validator confidence from developer feedback.
