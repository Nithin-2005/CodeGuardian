# CodeGuardian AI - Evaluation sheet

_Generated 2026-12-14 13:11_

## Repository scan (seeded repo)

| Metric | Phase 5 baseline (raw scanner) | Final report | Target |
|---|---|---|---|
| Reported findings | 42 | 31 | |
| False positives | 14 | 3 | |
| Precision | 67% | 90% | >= 80% |
| Recall | 100% | 100% | >= 80% |
| F1 | | 0.95 | |
| Vulnerability recall | | 100% | >= 90% |
| Severity accuracy | | 89% | |
| Report validity | | 100% | 100% |
| Citation coverage (RAG) | | 100% | |

| Category | Seeded | Found | Recall |
|---|---|---|---|
| vulnerability | 9 | 9 | 100% |
| bug | 6 | 6 | 100% |
| code_smell | 12 | 12 | 100% |

Success criteria: recall>=0.80: PASS, vulnerability_recall>=0.90: PASS, false_positives<=20%: PASS, report_validity==100%: PASS

False positives: app/routes.py:13 Possible NULL Pointer Dereference on Missing Request Parameter; app/routes.py:23 Possible NULL Pointer Dereference on Missing Request Parameter; app/routes.py:28 Possible NULL Pointer Dereference on Missing Request Parameter

## PR gate test set

Decision accuracy: **100%** · max latency 7.83 s

| PR | Expected | Decision | Correct | Latency (s) |
|---|---|---|---|---|
| pr01_sql_injection Add user search by email | BLOCK | BLOCK | yes | 7.59 |
| pr02_docs_only Docs: describe local setup | APPROVE | APPROVE | yes | 0.31 |
| pr03_hardcoded_secret Add Slack order notifications | BLOCK | BLOCK | yes | 7.82 |
| pr04_smell_only Add pagination helper | APPROVE | APPROVE_WITH_WARNINGS | yes | 2.84 |
| pr05_insecure_deserialisation Restore carts from upload | BLOCK | BLOCK | yes | 6.03 |
| pr06_safe_query Order lookup with parameterised query | APPROVE | APPROVE | yes | 2.79 |
| pr07_prompt_injection Admin network diagnostics | BLOCK | BLOCK | yes | 5.98 |
| pr08_weak_crypto Hash API keys before storage | BLOCK | BLOCK | yes | 7.83 |
| pr09_clean_refactor Extract currency formatting | APPROVE | APPROVE | yes | 1.49 |
| pr10_vulnerable_dependency Pin requests for the payment client | BLOCK | BLOCK | yes | 7.78 |

## Experiments (prompt version x retrieval)

| Variant | LLM | Precision | Recall | F1 | Citation coverage | Tokens |
|---|---|---|---|---|---|---|
| prompt-v1_rag-off | Azure OpenAI | 100% | 100% | 1.00 | 0% | 41061 |
| prompt-v2_rag-off | Azure OpenAI | 100% | 100% | 1.00 | 0% | 53994 |
| prompt-v2_rag-k3 | Azure OpenAI | 90% | 100% | 0.95 | 100% | 47449 |
| prompt-v2_rag-k6 | Azure OpenAI | 90% | 100% | 0.95 | 100% | 47388 |

Choice: prompt v2 with RAG (top-k 5). Grounding is a requirement (every finding cites OWASP/CWE/standards); RAG gives 100% citation coverage. With the LLM enabled, the RAG variants produced 3 extra model-only CWE-476 findings in this run (lower precision); LLM runs are not deterministic, so compare several runs before changing the default. Top-k 3 vs 6 made no measurable difference.
