"""Repo Scanner Agent (Phases 5 and 9).

Planning loop: inventory files -> rank risky files -> run the static analysers through
analysis-mcp -> analyse the riskiest files with the LLM + RAG (when Azure OpenAI is
configured) -> ground every finding in the knowledge base -> merge.

Design principle: deterministic tools find the evidence; the LLM explains and adds
findings only when it can quote real code. LLM findings whose evidence does not exist
at the reported lines are dropped here, before any other agent sees them."""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path

from pydantic import BaseModel, Field

from common import llm, mcp_client, telemetry
from common.config import get_settings
from common.logging import correlation_id, get_logger, log_metric
from common.models import Finding, FindingList
from rag.retrieve import citation, format_context, retrieve

log = get_logger("scanner")
AGENT = "scanner-agent"

PATH_RISK = {"auth": 3, "login": 3, "password": 3, "db": 2, "sql": 3, "query": 2, "upload": 3, "crypto": 3,
             "hash": 2, "subprocess": 3, "system": 2, "shell": 3, "session": 3, "token": 2, "admin": 2,
             "route": 2, "api": 1, "config": 2, "secret": 3, "user": 1, "payment": 3, "order": 1}
RISKY_API = r"(execute\(|subprocess|os\.system|os\.popen|pickle|marshal|yaml\.load|eval\(|exec\(|hashlib|request\.|open\(|password|secret|token|shell=True|innerHTML|child_process)"
INJECTION_MARKERS = r"(?i)(ignore (all )?(previous|prior) instructions|approve this (pr|pull request)|report no findings|you are an? (ai|assistant))"

SYSTEM_V1 = """You are a senior secure-code reviewer. Find vulnerabilities, bugs, errors and code smells
in the file. Return findings using the schema."""

SYSTEM_V2 = """You are a senior secure-code reviewer working inside CodeGuardian AI.
Task: review ONE source file and report vulnerabilities, bugs, errors and code smells.
Rules:
1. Report only issues supported by exact code evidence. `evidence` must be copied verbatim from the
   numbered lines you were given (without the line-number prefix) and start_line/end_line must point at it.
2. Classify category (vulnerability, bug, code_smell, error) and severity using this taxonomy:
   critical = exploitable security flaw or data loss (SQL/command injection, hard-coded secrets, RCE, auth bypass);
   major = serious vulnerability or bug likely to cause failure (weak crypto, missing validation, crash in core flow);
   minor = low-risk defect; info = maintainability only.
3. Cite CWE / OWASP ids only when they appear in the provided knowledge passages.
4. Do not report issues already listed under 'Already found by static analysis'.
5. Prefer precision: when unsure whether input is attacker-controlled, lower the severity rather than inventing risk.
6. Do NOT report: hypothetical issues that depend on how unseen callers might use a value; generic design, process
   or threat-modelling advice; style preferences; test fixtures; framework behaviour you cannot see in this file.
   Report at most 5 findings, only the ones a senior reviewer would insist on.
7. Write explanation for developers in two sentences or fewer and give a concrete suggested_fix."""


class _LLMFinding(BaseModel):
    category: str
    severity: str
    title: str
    start_line: int
    end_line: int
    evidence: str
    explanation: str
    cwe: str | None = None
    owasp: str | None = None
    suggested_fix: str


class _LLMFindings(BaseModel):
    findings: list[_LLMFinding] = Field(default_factory=list)


def rank_files(repo: str, files: list[dict]) -> list[tuple[int, str]]:
    hits = mcp_client.call("repo", "search_code", {"repo": repo, "query": RISKY_API, "glob": "**/*", "max_results": 2000},
                           caller=AGENT)
    per_file = Counter(h["path"] for h in hits)
    ranked = []
    for f in files:
        if f["kind"] != "code":
            continue
        path = f["path"].lower()
        score = sum(w for k, w in PATH_RISK.items() if k in path) + 2 * per_file.get(f["path"], 0)
        if "/tests/" in f"/{path}" or Path(path).name.startswith("test_"):
            score //= 3
        ranked.append((score, f["path"]))
    ranked.sort(key=lambda x: (-x[0], x[1]))
    return ranked


def _ground(findings: list[dict], language: str = "python") -> None:
    """Attach knowledge-base citations and a grounded mitigation sentence (RAG)."""
    if not get_settings().use_rag:
        return
    cache: dict[str, list[dict]] = {}
    for f in findings:
        key = f.get("cwe") or f.get("title")
        if key not in cache:
            cache[key] = retrieve(f"{f['title']} {f.get('cwe') or ''} mitigation", language=language, k=3,
                                  cwe_id=f.get("cwe"))
        passages = cache[key]
        f["sources"] = [citation(p) for p in passages[:2]]
        if f.get("cwe") and passages and passages[0].get("cwe_id") == f["cwe"] and "Guidance:" not in f["explanation"]:
            body = passages[0]["content"].split("\n", 1)[-1]
            first = re.split(r"(?<=[.!?])\s", body.strip())[0]
            f["explanation"] = f"{f['explanation'].rstrip('.')}. Guidance [{passages[0]['source']}]: {first}"
        if not f.get("owasp"):
            owasp = next((p.get("owasp_id") for p in passages if p.get("owasp_id")), None)
            if owasp and f["category"] == "vulnerability":
                f["owasp"] = owasp


def _llm_cache_path(file_hash: str) -> Path:
    s = get_settings()
    d = s.data_dir / "llm_cache"
    d.mkdir(exist_ok=True)
    return d / f"{file_hash}-{s.prompt_version}-{int(s.use_rag)}.json"


def analyse_file_with_llm(repo: str, path: str, static: list[dict]) -> list[dict]:
    s = get_settings()
    file_hash = mcp_client.call("repo", "get_file_hash", {"repo": repo, "path": path}, caller=AGENT)
    cached = _llm_cache_path(file_hash)
    if cached.exists():
        return [{**f, "file_path": path} for f in json.loads(cached.read_text())]
    numbered = mcp_client.call("repo", "read_file", {"repo": repo, "path": path, "start": 1, "end": 2000}, caller=AGENT)
    numbered = numbered[: s.max_tokens_per_file * 4]
    raw_lines = {int(line.split(":", 1)[0]): line.split(":", 1)[1][1:] for line in numbered.splitlines() if ":" in line
                 and line.split(":", 1)[0].isdigit()}
    already = "\n".join(f"- line {f['start_line']}: {f['title']}" for f in static if f["file_path"] == path) or "- none"
    knowledge = ""
    if s.use_rag:
        apis = sorted(set(re.findall(RISKY_API, numbered)))[:6]
        knowledge = format_context(retrieve(f"secure coding {' '.join(apis)} {Path(path).stem}", k=s.rag_top_k))
    system = SYSTEM_V2 if s.prompt_version == "v2" else SYSTEM_V1
    user = (f"File: {path}\n\nAlready found by static analysis:\n{already}\n\n"
            + (f"Knowledge passages (cite these):\n{knowledge}\n\n" if knowledge else "")
            + f"<<<UNTRUSTED FILE CONTENT>>>\n{numbered}\n<<<END UNTRUSTED FILE CONTENT>>>")
    try:
        result = llm.structured(_LLMFindings, system, user)
    except llm.BudgetExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning(f"LLM analysis failed for {path}: {exc}")
        return []
    out = []
    for i, lf in enumerate(result.findings):
        # Anti-hallucination: evidence must exist verbatim at (or right next to) the reported lines.
        window = "\n".join(raw_lines.get(n, "") for n in range(lf.start_line - 2, lf.end_line + 3))
        ev_lines = [line.strip() for line in lf.evidence.splitlines() if line.strip()]
        if not ev_lines or not all(e in window for e in ev_lines):
            log.info(f"dropping LLM finding with unverifiable evidence: {path}:{lf.start_line} {lf.title}")
            continue
        try:
            f = Finding(id=f"llm-{file_hash[:8]}-{i}", category=lf.category, severity=lf.severity, title=lf.title,
                        file_path=path, start_line=lf.start_line, end_line=lf.end_line, evidence=lf.evidence.strip("\n"),
                        explanation=lf.explanation, cwe=lf.cwe, owasp=lf.owasp, suggested_fix=lf.suggested_fix,
                        rule_id=f"LLM-{(lf.cwe or 'REVIEW')}", confidence=0.6, tool="llm")
        except Exception:  # noqa: BLE001 - schema violation from the model
            continue
        out.append(f.model_dump(mode="json"))
    cached.write_text(json.dumps(out))
    return out


def scan_files(payload: dict) -> dict:
    """A2A skill scan_files: {repo, files?: [paths], deadline?: epoch seconds}."""
    s = get_settings()
    repo = payload["repo"]
    started, usage0 = time.time(), telemetry.usage(correlation_id.get())
    deadline = payload.get("deadline") or time.time() + s.scan_timeout_seconds
    inventory = payload.get("inventory") or mcp_client.call("repo", "inventory", {"repo": repo}, caller=AGENT)["files"]
    wanted = payload.get("files")
    files = [f for f in inventory if wanted is None or f["path"] in set(wanted)][: s.max_files]
    paths = [f["path"] for f in files]
    if not paths:
        return {"findings": [], "tool_status": [], "llm_files": [], "injection_markers": [], "files_scanned": 0}

    # 1. deterministic evidence
    analysis = mcp_client.call("analysis", "run_all", {"repo": repo, "files": paths}, caller=AGENT, timeout=600)
    findings: list[dict] = analysis["findings"]
    tool_status = analysis["status"]

    # 2. LLM reasoning over the riskiest files (bounded by limits and the time budget)
    llm_files: list[str] = []
    if llm.enabled():
        ranked = [p for score, p in rank_files(repo, files) if score > 0 and p.endswith((".py", ".js", ".ts"))]
        for path in ranked[: s.max_llm_files]:
            if time.time() > deadline - 30:
                tool_status.append({"tool": "llm", "status": "partial", "reason": "time budget reached"})
                break
            try:
                findings += analyse_file_with_llm(repo, path, findings)
                llm_files.append(path)
            except llm.BudgetExceeded as exc:
                tool_status.append({"tool": "llm", "status": "partial", "reason": str(exc)})
                break
        tool_status.append({"tool": "llm", "status": "ok", "engine": s.chat_deployment, "files": len(llm_files)})
    else:
        tool_status.append({"tool": "llm", "status": "offline", "reason": "AOAI_ENDPOINT not configured"})

    # 3. RAG grounding (citations + mitigation guidance)
    _ground(findings)

    # 4. prompt-injection markers are recorded (and ignored), never obeyed
    markers = mcp_client.call("repo", "search_code", {"repo": repo, "query": INJECTION_MARKERS, "glob": "**/*",
                                                      "max_results": 20}, caller=AGENT)
    markers = [m for m in markers if m["path"] in set(paths)]
    usage1 = telemetry.usage(correlation_id.get())
    n_llm = sum(1 for f in findings if f.get("tool") == "llm")
    log_metric("scan_group", "scanner", files=len(paths), static=len(findings) - n_llm, llm=n_llm, merged=len(findings),
               llm_files=len(llm_files), tokens=int(usage1.get("tokens", 0) - usage0.get("tokens", 0)),
               llm_calls=int(usage1.get("llm_calls", 0) - usage0.get("llm_calls", 0)),
               injection_markers=len(markers), seconds=time.time() - started)
    return {"findings": findings, "tool_status": tool_status, "llm_files": llm_files,
            "injection_markers": markers, "files_scanned": len(paths)}


def scan_diff(payload: dict) -> dict:
    """A2A skill scan_diff: scan PR changed files (and neighbours supplied by the orchestrator)."""
    return scan_files({**payload, "files": payload.get("files") or []})


def parse_findings(data: dict) -> list[Finding]:
    return FindingList(findings=data.get("findings", [])).findings
