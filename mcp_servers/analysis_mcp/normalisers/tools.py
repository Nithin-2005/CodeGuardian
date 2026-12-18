"""Runners + normalisers for Bandit, Semgrep, Ruff, Gitleaks and pip-audit.

Every function returns (findings, status) where findings follow the Finding schema
and status records whether the tool ran, was unavailable, or failed."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import make_finding
from .rules import BANDIT_SKIP, LITERAL_SENSITIVE, RULES

HERE = Path(__file__).resolve().parent.parent
TIMEOUT = int(os.environ.get("ANALYSER_TIMEOUT_SECONDS", "240"))


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})


def _rel(base: Path, p: str) -> str:
    path = Path(p)
    if not path.is_absolute():
        path = (base / path)
    try:
        return str(path.resolve().relative_to(base.resolve())).replace("\\", "/")
    except ValueError:
        return p.replace("\\", "/")


def _limit(files: list[str] | None, base: Path, suffixes: tuple[str, ...]) -> list[str]:
    if files is None:
        return [str(base)]
    return [str(base / f) for f in files if f.endswith(suffixes) and (base / f).is_file()]


# ---------------------------------------------------------------- Bandit
def run_bandit(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    targets = _limit(files, base, (".py",))
    if not targets:
        return [], {"tool": "bandit", "status": "skipped", "reason": "no python files"}
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", "--skip", ",".join(sorted(BANDIT_SKIP - {"B105_test"}))]
    cmd += ["-r", *targets] if files is None else targets
    try:
        out = _run(cmd, cwd=base)
        data = json.loads(out.stdout or "{}")
    except FileNotFoundError:
        return [], {"tool": "bandit", "status": "unavailable"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "bandit", "status": "failed", "reason": str(exc)[:200]}
    findings = []
    for r in data.get("results", []):
        rid = r.get("test_id", "")
        if rid in BANDIT_SKIP or rid not in RULES:
            continue
        rel = _rel(base, r["filename"])
        if "/tests/" in f"/{rel}" and rid in ("B105", "B106", "B311"):
            continue
        downgrade = rid in LITERAL_SENSITIVE and r.get("issue_severity") == "LOW"
        lines = r.get("line_range") or [r.get("line_number", 1)]
        conf = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}.get(r.get("issue_confidence", "MEDIUM"), 0.6)
        f = make_finding(base=base, rule_id=rid, tool="bandit", file_path=rel, start=min(lines), end=max(lines),
                         detail=r.get("issue_text"), downgrade=downgrade, confidence=conf)
        if f:
            findings.append(f)
    return findings, {"tool": "bandit", "status": "ok", "count": len(findings)}


# ---------------------------------------------------------------- Ruff
RUFF_SELECT = ["F401", "F403", "F811", "F821", "F841", "E711", "E722", "B006", "B008", "C901", "PLR0913",
               "PLR0912", "PLW0603"]


def run_linter(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    exe = shutil.which("ruff")
    targets = _limit(files, base, (".py",))
    if not targets:
        return [], {"tool": "ruff", "status": "skipped", "reason": "no python files"}
    cmd = [exe] if exe else [sys.executable, "-m", "ruff"]
    cmd += ["check", "--isolated", "--output-format", "json", "--no-cache", "--select", ",".join(RUFF_SELECT),
            "--config", "lint.mccabe.max-complexity=10", "--config", "lint.pylint.max-args=6",
            "--config", "lint.pylint.max-branches=12", "--exit-zero", *targets]
    try:
        out = _run(cmd, cwd=base)
        data = json.loads(out.stdout or "[]")
    except FileNotFoundError:
        return [], {"tool": "ruff", "status": "unavailable"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "ruff", "status": "failed", "reason": str(exc)[:200]}
    findings = []
    for r in data:
        rid = r.get("code")
        if rid not in RULES:
            continue
        rel = _rel(base, r["filename"])
        start = r["location"]["row"]
        end = r.get("end_location", {}).get("row", start)
        if rid in ("C901", "PLR0913", "PLR0912"):
            end = start  # anchor on the def line
        f = make_finding(base=base, rule_id=rid, tool="ruff", file_path=rel, start=start, end=end,
                         detail=r.get("message"), confidence=0.85)
        if f:
            findings.append(f)
    return findings, {"tool": "ruff", "status": "ok", "count": len(findings)}


# ---------------------------------------------------------------- Semgrep
def run_semgrep(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    exe = shutil.which("semgrep")
    if not exe:
        return [], {"tool": "semgrep", "status": "unavailable", "reason": "semgrep not installed (included in the analysis-mcp image)"}
    targets = _limit(files, base, (".py", ".js", ".ts", ".jsx", ".tsx"))
    if not targets:
        return [], {"tool": "semgrep", "status": "skipped"}
    cmd = [exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
           "--config", str(HERE / "semgrep_rules.yml"), *targets]
    try:
        out = _run(cmd, cwd=base)
        data = json.loads(out.stdout or "{}")
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "semgrep", "status": "failed", "reason": str(exc)[:200]}
    findings = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        rid = meta.get("codeguardian_rule") or "SEMGREP"
        if rid not in RULES:
            continue
        rel = _rel(base, r["path"])
        check = r.get("check_id", rid).split(".")[-1]
        # keep the canonical CodeGuardian rule id (validators reason on it); record Semgrep's check id in the text
        f = make_finding(base=base, rule_id=rid, tool="semgrep", file_path=rel, start=r["start"]["line"],
                         end=r["end"]["line"], detail=f"{r.get('extra', {}).get('message')} (semgrep: {check})",
                         confidence=0.75, title=meta.get("title"))
        if f:
            findings.append(f)
    return findings, {"tool": "semgrep", "status": "ok", "count": len(findings)}


# ---------------------------------------------------------------- Secrets
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Stripe key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Generic API key", re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{16,})['\"]")),
    ("Connection string password", re.compile(r"(?i)://[^:/\s]+:([^@\s]{6,})@")),
]
_PLACEHOLDER = re.compile(r"(?i)(example|changeme|placeholder|dummy|your[_-]|xxxx|<|\$\{|os\.environ|getenv)")


def _regex_secrets(base: Path, files: list[str] | None) -> list[dict]:
    findings = []
    paths = [base / f for f in files] if files is not None else [p for p in base.rglob("*") if p.is_file()]
    for p in paths:
        if not p.is_file() or p.suffix in {".png", ".jpg", ".gif", ".zip", ".pdf", ".lock"} or ".git" in p.parts:
            continue
        rel = _rel(base, str(p))
        for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            for label, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if m and not _PLACEHOLDER.search(line):
                    f = make_finding(base=base, rule_id="SECRET", tool="secret-scan", file_path=rel, start=i,
                                     title=f"Hard-coded secret ({label})",
                                     detail=f"A value matching the '{label}' pattern is committed in source code.",
                                     confidence=0.85)
                    if f:
                        findings.append(f)
                    break
    return findings


def run_secret_scan(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    exe = shutil.which("gitleaks")
    if not exe:
        found = _regex_secrets(base, files)
        return found, {"tool": "secret-scan", "status": "ok", "engine": "built-in patterns (gitleaks not installed)",
                       "count": len(found)}
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "gl.json"
        cmd = [exe, "detect", "--no-git", "--source", str(base), "--report-format", "json", "--report-path",
               str(report), "--exit-code", "0", "--no-banner"]
        try:
            _run(cmd)
            data = json.loads(report.read_text() or "[]") if report.exists() else []
        except Exception as exc:  # noqa: BLE001
            found = _regex_secrets(base, files)
            return found, {"tool": "secret-scan", "status": "ok", "engine": f"built-in (gitleaks failed: {exc})"}
    findings = []
    wanted = set(files) if files is not None else None
    for r in data:
        rel = _rel(base, r.get("File", ""))
        if wanted is not None and rel not in wanted:
            continue
        f = make_finding(base=base, rule_id="SECRET", tool="gitleaks", file_path=rel, start=r.get("StartLine", 1),
                         end=r.get("EndLine"), title=f"Hard-coded secret ({r.get('RuleID', 'gitleaks')})",
                         detail=f"Gitleaks rule {r.get('RuleID')} matched committed credentials.", confidence=0.9)
        if f:
            findings.append(f)
    # gitleaks has no rule for some generic patterns; merge built-in matches on other lines
    seen = {(f["file_path"], f["start_line"]) for f in findings}
    findings += [f for f in _regex_secrets(base, files) if (f["file_path"], f["start_line"]) not in seen]
    return findings, {"tool": "secret-scan", "status": "ok", "engine": "gitleaks", "count": len(findings)}


# ---------------------------------------------------------------- Dependencies
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)")


def _version_tuple(v: str) -> tuple:
    parts = []
    for p in re.split(r"[.\-]", v):
        parts.append(int(p) if p.isdigit() else 0)
    return tuple(parts + [0] * (4 - len(parts)))


def _offline_audit(base: Path, req: Path) -> list[dict]:
    advisories = json.loads((HERE / "advisories.json").read_text())
    rel = _rel(base, str(req))
    findings = []
    for i, line in enumerate(req.read_text(errors="ignore").splitlines(), 1):
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, version = m.group(1).lower().replace("_", "-"), m.group(2)
        for adv in advisories.get(name, []):
            if _version_tuple(version) < _version_tuple(adv["fixed"]):
                f = make_finding(base=base, rule_id="DEP-VULN", tool="dependency-audit", file_path=rel, start=i,
                                 title=f"Vulnerable dependency {name}=={version} ({adv['id']})",
                                 detail=f"{adv['summary']} Fixed in {adv['fixed']}.",
                                 fix=f"Upgrade {name} to {adv['fixed']} or later.", confidence=0.95)
                if f:
                    findings.append(f)
                break
    return findings


def run_dependency_audit(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    reqs = [p for p in base.rglob("requirements*.txt") if ".git" not in p.parts]
    if files is not None:
        reqs = [p for p in reqs if _rel(base, str(p)) in set(files)]
    if not reqs:
        return [], {"tool": "dependency-audit", "status": "skipped", "reason": "no requirements files"}
    findings: list[dict] = []
    engine = "offline advisory DB"
    exe = shutil.which("pip-audit")
    use_online = exe and os.environ.get("DEPENDENCY_AUDIT_ONLINE", "true").lower() == "true"
    for req in reqs:
        rel = _rel(base, str(req))
        got_online = False
        if use_online:
            try:
                out = _run([exe, "-r", str(req), "--no-deps", "--disable-pip", "--format", "json", "--progress-spinner", "off"],
                           timeout=90)
                data = json.loads(out.stdout or "{}")
                lines = req.read_text(errors="ignore").splitlines()
                for dep in data.get("dependencies", []):
                    for vuln in dep.get("vulns", [])[:1]:
                        line_no = next((i for i, text in enumerate(lines, 1)
                                        if text.lower().replace("_", "-").startswith(dep["name"].lower())), 1)
                        fixed = ", ".join(vuln.get("fix_versions", [])) or "a patched release"
                        f = make_finding(base=base, rule_id="DEP-VULN", tool="pip-audit", file_path=rel, start=line_no,
                                         title=f"Vulnerable dependency {dep['name']}=={dep['version']} ({vuln['id']})",
                                         detail=(vuln.get("description") or "Known vulnerability.")[:400] + f" Fixed in {fixed}.",
                                         fix=f"Upgrade {dep['name']} to {fixed}.", confidence=0.95)
                        if f:
                            findings.append(f)
                got_online = True
                engine = "pip-audit (OSV/PyPI)"
            except Exception:  # noqa: BLE001 - offline or blocked egress -> fall back
                got_online = False
        if not got_online:
            findings += _offline_audit(base, req)
    return findings, {"tool": "dependency-audit", "status": "ok", "engine": engine, "count": len(findings)}
