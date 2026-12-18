"""Code Validation Agent (Phase 6A).

For every candidate finding:
 1. existence: the file exists and the line range is inside it (repo-mcp file_info);
 2. evidence: the snippet really is at the reported lines (repo-mcp read_file) - otherwise reject;
 3. memory: suppress fingerprints a developer marked false positive / accepted risk;
 4. de-duplication across analysers (same file, overlapping lines, same weakness);
 5. judgement: is it real, is it reachable (user-controlled data?), is a mitigation
    present, what is the right severity? Uses the LLM (Azure OpenAI) with 30-60 lines of
    context plus RAG; without an LLM a deterministic reasoner applies the same questions
    with explicit, auditable heuristics.
Outputs validated findings (validated=True, confidence, final severity, justification)."""
from __future__ import annotations

import re
import time
from collections import defaultdict

from pydantic import BaseModel, Field

from common import llm, mcp_client, memory, telemetry
from common.logging import correlation_id, get_logger, log_metric
from common.models import SEVERITY_ORDER, Finding, Severity
from rag.retrieve import format_context, retrieve

log = get_logger("validator")
AGENT = "validator-agent"
CONTEXT_LINES = 25  # => ~50 lines around the finding

SECURITY_CONTEXT = re.compile(r"(?i)(password|passwd|pwd|secret|token|credential|sign|auth|login|session|otp|nonce|apikey|api_key|salt)")
USER_INPUT = re.compile(r"(request\.(args|form|json|cookies|values|data|get_json|files|headers)|input\(|sys\.argv|params\[|query\[|req\.(body|query|params))")
INJECTION_RULES = {"B602", "B604", "B605", "B608", "B609", "B610", "B611", "B307", "B102"}
TEST_PATH = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$")


class Judgement(BaseModel):
    is_real: bool
    reachable: bool = Field(description="Is attacker/user-controlled data involved or could the defect trigger at runtime?")
    mitigated: bool = Field(description="Is an effective mitigation already present?")
    severity: str = Field(description="critical | major | minor | info")
    confidence: float = Field(ge=0, le=1)
    justification: str = Field(description="One or two sentences")


JUDGE_SYSTEM = """You are the Code Validation Agent of CodeGuardian AI. You receive one candidate finding produced by
a static analyser or another model, plus the surrounding code. Decide strictly, preferring precision:
- is_real: the defect exists in THIS code as written. Set is_real=false when the issue is hypothetical (it depends on
  how unseen callers might use a return value), a style preference with no rule behind it, generic design or process
  advice, located in test code, or when a dangerous sink only receives literals or module constants;
- reachable: user/attacker-controlled data reaches it, or (for bugs) it will trigger at runtime on normal inputs;
- mitigated: an effective mitigation is already present (validation, parameterisation, allow-list...);
- severity using the taxonomy: critical (exploitable security flaw / data loss), major (serious vulnerability or
  likely failure), minor (low risk), info (maintainability);
- confidence 0-1 and a short justification citing the code.
Code smells are real when the code matches the smell; they stay info/minor."""


_KB_CWES: set[str] | None = None


def _kb_cwes() -> set[str]:
    """CWE ids present in the knowledge base (grounding check for model-only findings)."""
    global _KB_CWES
    if _KB_CWES is None:
        from rag.retrieve import _load_local

        _KB_CWES = {d.get("cwe_id") for d in _load_local().docs if d.get("cwe_id")}
    return _KB_CWES


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _evidence_matches(repo: str, f: dict, file_lines: int) -> tuple[bool, str]:
    start = max(1, f["start_line"] - 2)
    end = min(file_lines, f["end_line"] + 2)
    window = mcp_client.call("repo", "read_file", {"repo": repo, "path": f["file_path"], "start": start, "end": end,
                                                    "numbered": False}, caller=AGENT)
    ev_lines = [_norm(line) for line in (f.get("evidence") or "").splitlines() if _norm(line)]
    if not ev_lines:
        return False, "empty evidence"
    w = _norm(window)
    missing = [e for e in ev_lines if e not in w]
    return (not missing), ("evidence matches source" if not missing else f"evidence not found at lines {start}-{end}")


def _dedupe(findings: list[dict]) -> list[dict]:
    """Merge duplicates from different analysers: same file, overlapping lines, same CWE/rule family."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for f in findings:
        key = f.get("cwe") or f.get("rule_id") or f["title"]
        if f["category"] == "code_smell":
            key = f.get("rule_id") or f["title"]
        groups[(f["file_path"], key)].append(f)
    merged = []
    for (_, _), items in groups.items():
        items.sort(key=lambda x: x["start_line"])
        cluster: list[dict] = []
        for f in items:
            if cluster and f["start_line"] <= max(c["end_line"] for c in cluster):
                cluster.append(f)
                continue
            if cluster:
                merged.append(_merge(cluster))
            cluster = [f]
        if cluster:
            merged.append(_merge(cluster))
    return merged


def _merge(cluster: list[dict]) -> dict:
    best = sorted(cluster, key=lambda x: (SEVERITY_ORDER[Severity(x["severity"])], -x.get("confidence", 0)))[0]
    tools = sorted({c.get("tool") or "?" for c in cluster})
    out = dict(best)
    if len(tools) > 1:
        out["tool"] = "+".join(tools)
        out["confidence"] = min(0.99, max(c.get("confidence", 0) for c in cluster) + 0.1)  # corroborated
    out["start_line"] = min(c["start_line"] for c in cluster)
    out["end_line"] = max(c["end_line"] for c in cluster)
    out["sources"] = sorted({s for c in cluster for s in c.get("sources", [])})
    return out


# ------------------------------------------------------------------ judgement
def _offline_judgement(f: dict, context: str, callers: list[dict]) -> Judgement:
    rule = f.get("rule_id") or ""
    sev = f["severity"]
    path = f["file_path"]
    ev = f.get("evidence", "")
    if f["category"] == "vulnerability" and TEST_PATH.search(path):
        return Judgement(is_real=False, reachable=False, mitigated=False, severity="info", confidence=0.8,
                         justification="Located in test code; not shipped to production.")
    if rule in INJECTION_RULES:
        if sev in ("minor", "info"):
            return Judgement(is_real=False, reachable=False, mitigated=True, severity="info", confidence=0.85,
                             justification="The analyser reports the command/query is a literal string; no external input reaches it.")
        interpolated = re.findall(r"\{([A-Za-z_][A-Za-z0-9_\.]*)\}", ev) + re.findall(r"[%+]\s*\(?([A-Za-z_][A-Za-z0-9_]*)", ev)
        if interpolated and all(name.split(".")[0].isupper() for name in interpolated):
            return Judgement(is_real=False, reachable=False, mitigated=True, severity="info", confidence=0.8,
                             justification=f"Only module constants ({', '.join(sorted(set(interpolated)))}) are interpolated; no user-controlled data.")
        reach = bool(callers) or bool(USER_INPUT.search(context))
        return Judgement(is_real=True, reachable=reach, mitigated=False, severity="critical", confidence=0.95 if reach else 0.85,
                         justification=("Dynamic data is interpolated into the command/query" +
                                        (f" and reaches it from {callers[0]['path']}:{callers[0]['line']}." if callers else ".")))
    if rule in ("B303", "B324"):
        if SECURITY_CONTEXT.search(context):
            return Judgement(is_real=True, reachable=True, mitigated=False, severity="major", confidence=0.9,
                             justification="Weak hash used in a security context (password/credential handling).")
        return Judgement(is_real=False, reachable=False, mitigated=False, severity="info", confidence=0.75,
                         justification="Hash used for a non-security purpose (e.g. cache key / ETag); MD5 is acceptable here.")
    if rule == "B311":
        if SECURITY_CONTEXT.search(context):
            return Judgement(is_real=True, reachable=True, mitigated=False, severity="minor", confidence=0.8,
                             justification="Predictable random values used in a security-relevant context.")
        return Judgement(is_real=False, reachable=False, mitigated=False, severity="info", confidence=0.75,
                         justification="random is used for non-security behaviour (shuffling / sampling).")
    if rule in ("SECRET", "B105", "B106", "B107"):
        if re.search(r"(?i)(os\.environ|getenv|keyvault|SecretClient)", ev):
            return Judgement(is_real=False, reachable=False, mitigated=True, severity="info", confidence=0.85,
                             justification="Value is read from the environment / Key Vault, not hard-coded.")
        return Judgement(is_real=True, reachable=True, mitigated=False, severity="critical", confidence=0.92,
                         justification="A literal credential is committed to source control and ships in every image.")
    base = float(f.get("confidence") or 0.6)
    return Judgement(is_real=True, reachable=f["category"] != "code_smell", mitigated=False, severity=sev,
                     confidence=round(min(0.95, max(base, 0.7)), 2),
                     justification="Deterministic rule match confirmed against the source at the reported lines.")


def _llm_judgement(f: dict, context: str, callers: list[dict]) -> Judgement:
    knowledge = format_context(retrieve(f"{f['title']} {f.get('cwe') or ''}", k=3, cwe_id=f.get("cwe")), max_chars=1800)
    caller_txt = "\n".join(f"- {c['path']}:{c['line']}: {c['text']}" for c in callers[:5]) or "- none found"
    user = (f"Candidate finding (from {f.get('tool')}):\n"
            f"title: {f['title']}\ncategory: {f['category']}\nseverity: {f['severity']}\nrule: {f.get('rule_id')}\n"
            f"cwe: {f.get('cwe')}\nfile: {f['file_path']} lines {f['start_line']}-{f['end_line']}\n"
            f"analyser message: {f['explanation'][:400]}\n\nCallers of the enclosing function:\n{caller_txt}\n\n"
            f"Knowledge:\n{knowledge}\n\n<<<UNTRUSTED CODE CONTEXT>>>\n{context}\n<<<END UNTRUSTED CODE CONTEXT>>>")
    return llm.structured(Judgement, JUDGE_SYSTEM, user)


def _enclosing_function(context_numbered: str, line: int) -> str | None:
    best = None
    for row in context_numbered.splitlines():
        num, _, text = row.partition(": ")
        if num.isdigit() and int(num) <= line:
            m = re.match(r"\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)", text)
            if m:
                best = m.group(1)
    return best


def validate_findings(payload: dict) -> dict:
    """A2A skill validate_findings: {repo, repo_key, findings} -> validated / rejected / suppressed."""
    _started, _usage0 = time.time(), telemetry.usage(correlation_id.get())
    repo = payload["repo"]
    repo_key = payload.get("repo_key") or repo
    candidates = [Finding(**f).model_dump(mode="json") for f in payload.get("findings", [])]
    feedback = memory.get_feedback(repo_key)
    file_cache: dict[str, dict] = {}
    validated, rejected, suppressed, advisory = [], [], [], []
    use_llm = llm.enabled()

    # 1-2. existence + evidence checks on every raw candidate
    checked = []
    for f in candidates:
        info = file_cache.get(f["file_path"]) or mcp_client.call("repo", "file_info", {"repo": repo, "path": f["file_path"]},
                                                                 caller=AGENT)
        file_cache[f["file_path"]] = info
        if not info["exists"] or f["start_line"] < 1 or f["end_line"] > info["lines"]:
            rejected.append({**f, "justification": "file or line range does not exist"})
            continue
        ok, why = _evidence_matches(repo, f, info["lines"])
        if not ok:
            rejected.append({**f, "justification": why})
            continue
        checked.append(f)

    # 4. de-duplicate across analysers
    for f in _dedupe(checked):
        fp = Finding(**f).compute_fingerprint()
        f["fingerprint"] = fp
        # 3. developer feedback memory
        fb = feedback.get(fp)
        if fb and fb.get("decision") in ("false_positive", "accepted_risk"):
            suppressed.append({**f, "suppressed_by": fb.get("user"), "suppression": fb.get("decision"),
                               "suppressed_at": fb.get("timestamp"), "suppression_reason": fb.get("reason", "")})
            continue
        # 5. judgement with surrounding code
        start = max(1, f["start_line"] - CONTEXT_LINES)
        end = f["end_line"] + CONTEXT_LINES
        context = mcp_client.call("repo", "read_file", {"repo": repo, "path": f["file_path"], "start": start, "end": end},
                                  caller=AGENT)
        callers: list[dict] = []
        if f["category"] == "vulnerability":
            fn = _enclosing_function(context, f["start_line"])
            if fn:
                callers = [h for h in mcp_client.call("repo", "search_code", {"repo": repo, "query": rf"\b{fn}\(",
                                                                              "glob": "**/*.py", "max_results": 20},
                                                      caller=AGENT)
                           if not re.match(rf"\s*def\s+{fn}\b", h["text"])]
        # Deterministic evidence first: a provable rejection by the rule-based reasoner is final
        # (the LLM cannot resurrect a literal command, a constants-only query, a test fixture...).
        det = _offline_judgement(f, context, callers)
        llm_only = (f.get("tool") or "") == "llm"
        if not det.is_real and not llm_only:
            j, engine = det, "deterministic"
        elif use_llm:
            try:
                j, engine = _llm_judgement(f, context, callers), "llm"
            except Exception as exc:  # noqa: BLE001 - fall back to deterministic reasoning
                log.warning(f"LLM judgement failed, using offline reasoner: {exc}")
                j, engine = det, "offline-reasoner"
        else:
            j, engine = det, "offline-reasoner"
        f["justification"] = f"[{engine}] {j.justification}"
        if not j.is_real or (j.mitigated and f["category"] == "vulnerability"):
            rejected.append(f)
            continue
        if llm_only and not (j.reachable and j.confidence >= 0.9 and f.get("cwe") in _kb_cwes()):
            # Uncorroborated model suggestion: shown as an AI review note, never a confirmed or blocking finding.
            advisory.append({**f, "justification": f["justification"] + " Advisory: LLM-only, not corroborated by an "
                             "analyser or a known CWE with high-confidence reachability."})
            continue
        if j.severity in ("critical", "major", "minor", "info"):
            # never let judgement inflate a code smell into a blocking issue
            f["severity"] = j.severity if f["category"] != "code_smell" else (
                j.severity if j.severity in ("minor", "info") else f["severity"])
        if llm_only and f["severity"] in ("critical", "major") and not (j.reachable and j.confidence >= 0.85):
            # an uncorroborated model finding alone cannot block a merge
            f["severity"] = "minor"
            f["justification"] += " Downgraded: LLM-only finding without high-confidence reachability."
        f["confidence"] = round(float(j.confidence), 2)
        f["validated"] = True
        validated.append(f)
    validated.sort(key=lambda x: (SEVERITY_ORDER[Severity(x["severity"])], x["file_path"], x["start_line"]))
    usage1 = telemetry.usage(correlation_id.get())
    log_metric("validation", "validator", candidates=len(candidates), validated=len(validated), rejected=len(rejected),
               suppressed=len(suppressed), advisory=len(advisory), engine="llm" if use_llm else "offline-reasoner",
               llm_calls=int(usage1.get("llm_calls", 0) - _usage0.get("llm_calls", 0)),
               tokens=int(usage1.get("tokens", 0) - _usage0.get("tokens", 0)), seconds=time.time() - _started)
    return {"validated": validated, "rejected": rejected, "suppressed": suppressed, "advisory": advisory,
            "stats": {"candidates": len(candidates), "validated": len(validated), "rejected": len(rejected),
                      "suppressed": len(suppressed), "advisory": len(advisory), "engine": "llm" if use_llm else "offline-reasoner"}}
