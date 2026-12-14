# LangGraph vs Microsoft Agent Framework: one-page comparison (Phase 11B)

Both tracks drive the **same** A2A agents and MCP tools on the seeded repository and give
identical results (31 candidates → 28 validated, 3 rejected, decision BLOCK). The
gate decision is deterministic code (`services/pr_gate_agent/policy.py`) in both tracks.

| Dimension | LangGraph (`services/orchestrator/graph.py`) | Microsoft Agent Framework (`services/orchestrator/maf_workflow.py`, `services/pr_gate_agent/maf_agent.py`) |
|---|---|---|
| Versions used | langgraph 1.3.3, langgraph-checkpoint-sqlite 3.2.0 | agent-framework-core 1.27.0 |
| Lines of code | ~420 for the full production graph (10 nodes, retries, fail-closed, HITL, progress tracking) | ~130 for sequential + concurrent workflows (4–6 executors, no retry/HITL); ~90 for the MAF PR Gate agent |
| State handling | One typed `ScanState` with reducers (`operator.add` on `candidate_findings`, `tool_status`…) merges fan-out branches automatically | Messages flow along edges; each executor sends a new dict downstream; fan-in delivers a `list` to the merge executor, so merging is explicit code |
| Control flow | Conditional edges (`route_after_report_check`), `Send` for dynamic fan-out (one branch per file group, decided at runtime) | `add_chain`, `add_fan_out_edges` / `add_fan_in_edges`, switch-case edge groups; the fan-out width is fixed when the graph is built |
| Human-in-the-loop | `interrupt()` in `human_review` and `Command(resume=…)`; the run pauses for days and resumes after a restart | `ctx.request_info` / request-response events; resuming needs checkpoint storage plus an event loop that answers the request |
| Checkpointing | Built-in checkpointer per thread (SQLite here; Postgres/Cosmos community savers); `get_state` gives an inspectable snapshot used by the UI | `CheckpointStorage` (in-memory / file) per superstep; resume from a checkpoint id |
| Observability | Our own progress records + A2A/MCP trace; LangSmith optional | OpenTelemetry built in (spans per executor/agent) and exports straight to Application Insights / Foundry tracing |
| Agents and tools | LangChain chat model + `with_structured_output`; MCP via our client | First-class `Agent` with function tools (`@tool`) and `MCPStreamableHTTPTool`; the same agent can be hosted in Foundry |
| Deployment | Plain Python in our FastAPI container | Same container, or hosted agents in Foundry Agent Service (agent as a service) |

**Observations**

* **What worked:** LangGraph's reducers and `Send` made the per-directory fan-out and the
  "loop back to build_report, then fail closed" policy short and testable. Its `interrupt` gave
  durable human override with an audit trail for almost no code.
* **MAF strengths:** the workflow API is compact and strongly typed per executor; OpenTelemetry
  and the Azure/Foundry integration (managed identity, hosted agents, MCP tools) are native.
  For agent-centric tasks (an LLM agent that calls the policy tool and the GitHub MCP tools)
  MAF needs the least glue code.
* **Trade-off:** the governed pipeline (state, retries, fail-closed, long-lived pauses) stays on
  LangGraph. MAF is the better fit for Azure-native agents that will run in Foundry. That is why the
  Report Validation Agent is the agent hosted in Foundry.
* **Caveat:** MAF and Foundry change quickly (several A2A and hosting features are in preview).
  The code records the versions above; re-check class names when upgrading.
