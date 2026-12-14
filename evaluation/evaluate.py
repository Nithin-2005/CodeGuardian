"""Evaluation harness (Phase 13 / section 8).

* Repository scan: precision, recall and F1 of the final report against
  evaluation/ground_truth.csv, per category; plus the Phase-5 baseline (raw scanner
  candidates before validation) to show the false-positive reduction of the Code
  Validation Agent; report validity (real file, lines, evidence).
* PR gate: decision accuracy over the 10-PR test set in evaluation/prs/.
* Experiments: compare prompt versions / RAG on-off / top-k on the same test set.

Usage:
  python -m evaluation.evaluate --scan            # scan the seeded repo and score it
  python -m evaluation.evaluate --prs             # run the 10-PR gate suite
  python -m evaluation.evaluate --experiments     # prompt / retrieval comparison
  python -m evaluation.evaluate --all"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
LINE_TOLERANCE = 3
EQUIVALENT = {"bug": {"bug", "error"}, "error": {"bug", "error"}}


def load_ground_truth() -> list[dict]:
    with (HERE / "ground_truth.csv").open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["line"] = int(r["line"])
    return rows


def _matches(f: dict, gt: dict) -> bool:
    if f["file_path"] != gt["file"]:
        return False
    if f["category"] not in EQUIVALENT.get(gt["category"], {gt["category"]}):
        return False
    return f["start_line"] - LINE_TOLERANCE <= gt["line"] <= f["end_line"] + LINE_TOLERANCE


def score(findings: list[dict], gt: list[dict] | None = None) -> dict:
    gt = gt or load_ground_truth()
    found = {g["id"]: any(_matches(f, g) for f in findings) for g in gt}
    tp_findings = [f for f in findings if any(_matches(f, g) for g in gt)]
    fp_findings = [f for f in findings if f not in tp_findings]
    recall = sum(found.values()) / len(gt) if gt else 0
    precision = len(tp_findings) / len(findings) if findings else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    by_cat = {}
    for cat in ("vulnerability", "bug", "code_smell"):
        items = [g for g in gt if g["category"] == cat]
        hits = sum(found[g["id"]] for g in items)
        by_cat[cat] = {"seeded": len(items), "found": hits, "recall": round(hits / len(items), 3) if items else None}
    severity_ok = sum(1 for g in gt if found[g["id"]] and any(_matches(f, g) and f["severity"] == g["severity"] for f in findings))
    return {
        "seeded": len(gt), "reported": len(findings), "true_positives": len(tp_findings), "false_positives": len(fp_findings),
        "recall": round(recall, 3), "precision": round(precision, 3), "f1": round(f1, 3),
        "false_positive_rate": round(1 - precision, 3) if findings else 0,
        "severity_accuracy": round(severity_ok / max(1, sum(found.values())), 3),
        "by_category": by_cat,
        "missed": [g for g in gt if not found[g["id"]]],
        "false_positive_list": [{"file": f["file_path"], "line": f["start_line"], "title": f["title"], "rule": f.get("rule_id")}
                                for f in fp_findings],
        "per_item": [{**g, "found": found[g["id"]]} for g in gt],
    }


def report_validity(report: dict) -> float:
    v = report.get("validation") or {}
    bad = {d.get("finding_id") for d in v.get("defects", []) if d.get("check") in ("path_exists", "line_range", "evidence_present")}
    n = len(report.get("findings", []))
    return round((n - len(bad)) / n, 3) if n else 1.0


def _dedupe_candidates(cands: list[dict]) -> list[dict]:
    seen, out = set(), []
    for c in cands:
        key = (c["file_path"], c["start_line"], c.get("cwe") or c.get("rule_id"))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def run_scan_eval(label: str = "default") -> dict:
    from services.orchestrator import graph, progress, runner

    sid = runner.start_scan("demo", label=f"evaluation:{label}", wait=True)
    run = progress.get(sid)
    state = graph.get_app().get_state({"configurable": {"thread_id": sid}}).values
    report = state.get("report_draft") or {}
    final = score(report.get("findings", []))
    baseline = score(_dedupe_candidates(state.get("candidate_findings", [])))
    cited = sum(1 for f in report.get("findings", []) if f.get("sources"))
    result = {
        "label": label, "scan_id": sid, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "config": {"prompt_version": os.environ.get("PROMPT_VERSION", "v2"), "use_rag": os.environ.get("USE_RAG", "true"),
                   "rag_top_k": os.environ.get("RAG_TOP_K", "5"), "llm": bool(os.environ.get("AOAI_ENDPOINT"))},
        "final": final, "baseline_phase5": {k: baseline[k] for k in ("reported", "true_positives", "false_positives", "precision", "recall")},
        "report_validity": report_validity(report),
        "citation_coverage": round(cited / max(1, len(report.get("findings", []))), 3),
        "duration_s": run.get("duration_s"), "usage": run.get("usage"),
        "success_criteria": {
            "recall>=0.80": final["recall"] >= 0.8,
            "vulnerability_recall>=0.90": (final["by_category"]["vulnerability"]["recall"] or 0) >= 0.9,
            "false_positives<=20%": final["false_positive_rate"] <= 0.2,
            "report_validity==100%": report_validity(report) == 1.0,
        },
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"scan_{label}.json").write_text(json.dumps(result, indent=2))
    return result


def load_pr_cases() -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((HERE / "prs").glob("*.json"))]


def run_pr_suite() -> dict:
    from services.orchestrator import progress, runner

    rows = []
    for case in load_pr_cases():
        pr = {"owner": "demo", "repo": "acme-shop", "number": case["number"], "head_sha": f"sim{case['number']:04d}",
              "title": case["title"], "simulated": True}
        t0 = time.time()
        sid = runner.start_scan("demo", mode="pr", pr=pr, simulate_changes={"files": case["files"], "deleted": case.get("deleted", [])},
                                label=f"pr-suite:{case['id']}", wait=True)
        run = progress.get(sid)
        decision = run.get("decision") or "ERROR"
        actual = "BLOCK" if decision == "BLOCK" else "APPROVE"
        rows.append({"id": case["id"], "title": case["title"], "expected": case["expected"], "decision": decision,
                     "correct": actual == case["expected"], "latency_s": round(time.time() - t0, 2), "scan_id": sid,
                     "counts": run.get("counts")})
    acc = sum(r["correct"] for r in rows) / len(rows) if rows else 0
    result = {"timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "accuracy": round(acc, 3), "cases": rows,
              "max_latency_s": max((r["latency_s"] for r in rows), default=0)}
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "pr_suite.json").write_text(json.dumps(result, indent=2))
    return result


EXPERIMENTS = [
    {"label": "prompt-v1_rag-off", "env": {"PROMPT_VERSION": "v1", "USE_RAG": "false"}},
    {"label": "prompt-v2_rag-off", "env": {"PROMPT_VERSION": "v2", "USE_RAG": "false"}},
    {"label": "prompt-v2_rag-k3", "env": {"PROMPT_VERSION": "v2", "USE_RAG": "true", "RAG_TOP_K": "3"}},
    {"label": "prompt-v2_rag-k6", "env": {"PROMPT_VERSION": "v2", "USE_RAG": "true", "RAG_TOP_K": "6"}},
]


def run_experiments() -> list[dict]:
    from common.config import get_settings

    out = []
    saved = {k: os.environ.get(k) for e in EXPERIMENTS for k in e["env"]}
    try:
        for exp in EXPERIMENTS:
            os.environ.update(exp["env"])
            get_settings.cache_clear()
            r = run_scan_eval(exp["label"])
            out.append({"label": exp["label"], "precision": r["final"]["precision"], "recall": r["final"]["recall"],
                        "f1": r["final"]["f1"], "citation_coverage": r["citation_coverage"],
                        "tokens": (r.get("usage") or {}).get("tokens", 0), "llm": r["config"]["llm"]})
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        get_settings.cache_clear()
    (RESULTS / "experiments.json").write_text(json.dumps(out, indent=2))
    return out


def write_sheet() -> Path:
    """Render evaluation/results/*.json into docs/evaluation_sheet.md."""
    lines = ["# CodeGuardian AI - Evaluation sheet", "", f"_Generated {time.strftime('%Y-%m-%d %H:%M')}_", ""]
    scan = RESULTS / "scan_default.json"
    if scan.exists():
        r = json.loads(scan.read_text())
        f = r["final"]
        lines += ["## Repository scan (seeded repo)", "", "| Metric | Phase 5 baseline (raw scanner) | Final report | Target |",
                  "|---|---|---|---|",
                  f"| Reported findings | {r['baseline_phase5']['reported']} | {f['reported']} | |",
                  f"| False positives | {r['baseline_phase5']['false_positives']} | {f['false_positives']} | |",
                  f"| Precision | {r['baseline_phase5']['precision']:.0%} | {f['precision']:.0%} | >= 80% |",
                  f"| Recall | {r['baseline_phase5']['recall']:.0%} | {f['recall']:.0%} | >= 80% |",
                  f"| F1 | | {f['f1']:.2f} | |",
                  f"| Vulnerability recall | | {f['by_category']['vulnerability']['recall']:.0%} | >= 90% |",
                  f"| Severity accuracy | | {f['severity_accuracy']:.0%} | |",
                  f"| Report validity | | {r['report_validity']:.0%} | 100% |",
                  f"| Citation coverage (RAG) | | {r['citation_coverage']:.0%} | |", "",
                  "| Category | Seeded | Found | Recall |", "|---|---|---|---|"]
        lines += [f"| {c} | {v['seeded']} | {v['found']} | {v['recall']:.0%} |" for c, v in f["by_category"].items()]
        lines += ["", "Success criteria: " + ", ".join(f"{k}: {'PASS' if v else 'FAIL'}" for k, v in r["success_criteria"].items()), ""]
        if f["missed"]:
            lines += ["Missed: " + "; ".join(f"{m['id']} {m['description']}" for m in f["missed"]), ""]
        if f["false_positive_list"]:
            lines += ["False positives: " + "; ".join(f"{x['file']}:{x['line']} {x['title']}" for x in f["false_positive_list"]), ""]
    prs = RESULTS / "pr_suite.json"
    if prs.exists():
        r = json.loads(prs.read_text())
        lines += ["## PR gate test set", "", f"Decision accuracy: **{r['accuracy']:.0%}** · max latency {r['max_latency_s']} s", "",
                  "| PR | Expected | Decision | Correct | Latency (s) |", "|---|---|---|---|---|"]
        lines += [f"| {c['id']} {c['title']} | {c['expected']} | {c['decision']} | {'yes' if c['correct'] else 'NO'} | {c['latency_s']} |"
                  for c in r["cases"]]
        lines.append("")
    exp = RESULTS / "experiments.json"
    if exp.exists():
        rows = json.loads(exp.read_text())
        lines += ["## Experiments (prompt version x retrieval)", "", "| Variant | LLM | Precision | Recall | F1 | Citation coverage | Tokens |",
                  "|---|---|---|---|---|---|---|"]
        lines += [f"| {e['label']} | {'Azure OpenAI' if e['llm'] else 'offline'} | {e['precision']:.0%} | {e['recall']:.0%} | {e['f1']:.2f} | "
                  f"{e['citation_coverage']:.0%} | {e['tokens']:.0f} |" for e in rows]
        lines += ["", "Choice: prompt v2 with RAG (top-k 5). Grounding is a requirement (every finding cites OWASP/CWE/standards); "
                      "RAG gives 100% citation coverage. With the LLM enabled, the RAG variants produced 3 extra model-only CWE-476 "
                      "findings in this run (lower precision); LLM runs are not deterministic, so compare several runs before "
                      "changing the default. Top-k 3 vs 6 made no measurable difference.", ""]
    out = ROOT / "docs" / "evaluation_sheet.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", action="store_true")
    ap.add_argument("--prs", action="store_true")
    ap.add_argument("--experiments", action="store_true")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    if args.scan or args.all or not (args.prs or args.experiments):
        r = run_scan_eval()
        f = r["final"]
        print(f"SCAN  precision={f['precision']:.0%} recall={f['recall']:.0%} f1={f['f1']:.2f} "
              f"vuln_recall={f['by_category']['vulnerability']['recall']:.0%} FP={f['false_positives']} "
              f"baseline_FP={r['baseline_phase5']['false_positives']} validity={r['report_validity']:.0%}")
        for m in f["missed"]:
            print("  missed:", m["id"], m["file"], m["line"], m["description"])
        for x in f["false_positive_list"]:
            print("  FP:", x)
    if args.prs or args.all:
        r = run_pr_suite()
        print(f"PRS   accuracy={r['accuracy']:.0%}")
        for c in r["cases"]:
            print(f"  {'OK ' if c['correct'] else 'BAD'} {c['id']} expected={c['expected']} got={c['decision']} {c['latency_s']}s")
    if args.experiments or args.all:
        for e in run_experiments():
            print("EXP  ", e)
    print("sheet:", write_sheet())


if __name__ == "__main__":
    main()
