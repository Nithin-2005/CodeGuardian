"""CodeGuardian AST rules for bugs and code smells that general linters miss.

Deterministic, syntax-based checks: off-by-one loop bounds, None dereference after
Optional-returning calls, resource leaks, division by possibly-empty collections,
long functions, deep nesting, duplicated code, unreachable code and poor naming."""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from . import make_finding

OPTIONAL_CALLS = {"get", "match", "search", "fullmatch", "find_one", "first", "getenv"}
LONG_FUNCTION_LINES = 50
MAX_NESTING = 4
MEANINGLESS_NAMES = {"fn", "func", "foo", "bar", "baz", "tmp", "temp", "do", "doit", "thing", "stuff", "helper2", "a", "b",
                     "c", "d", "f", "g", "h", "x", "y", "z", "q"}
BLOCKS = (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith)


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


class _FunctionVisitor:
    def __init__(self, base: Path, rel: str, tree: ast.Module):
        self.base, self.rel, self.tree = base, rel, tree
        self.findings: list[dict] = []
        self.bodies: dict[str, list[tuple[str, int]]] = {}

    def add(self, rule: str, node: ast.AST, end: int | None = None, detail: str | None = None, conf: float = 0.7):
        start = getattr(node, "lineno", 1)
        end_line = end if end is not None else (getattr(node, "end_lineno", None) or start)
        f = make_finding(base=self.base, rule_id=rule, tool="codeguardian-rules", file_path=self.rel, start=start,
                         end=end_line, detail=detail, confidence=conf)
        if f:
            self.findings.append(f)

    # ---------------------------------------------------------------- rules
    def run(self) -> list[dict]:
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.check_function(node)
            if isinstance(node, ast.Call):
                self.check_off_by_one(node)
            if isinstance(node, ast.ClassDef) and node.name.lower() in MEANINGLESS_NAMES:
                self.add("CG-S005", node, end=node.lineno, detail=f"Class name '{node.name}' does not describe its purpose.")
        for body_hash, occurrences in self.bodies.items():
            if len(occurrences) > 1:
                first = occurrences[0]
                for name, line in occurrences[1:]:
                    f = make_finding(base=self.base, rule_id="CG-S003", tool="codeguardian-rules", file_path=self.rel,
                                     start=line, end=line,
                                     detail=f"Function '{name}' duplicates the body of '{first[0]}' (line {first[1]}).",
                                     confidence=0.8)
                    if f:
                        self.findings.append(f)
        return self.findings

    def check_off_by_one(self, call: ast.Call) -> None:
        if _name(call.func) != "range" or not call.args:
            return
        stop = call.args[-1] if len(call.args) <= 2 else call.args[1]
        if (isinstance(stop, ast.BinOp) and isinstance(stop.op, ast.Add)
                and isinstance(stop.left, ast.Call) and _name(stop.left.func) == "len"
                and isinstance(stop.right, ast.Constant) and stop.right.value == 1):
            self.add("CG-B001", call, end=call.lineno,
                     detail="range(len(seq) + 1) iterates one index past the end of the sequence (IndexError).",
                     conf=0.8)

    def check_function(self, fn: ast.FunctionDef) -> None:
        length = (fn.end_lineno or fn.lineno) - fn.lineno + 1
        if length > LONG_FUNCTION_LINES:
            self.add("CG-S001", fn, end=fn.lineno, detail=f"Function '{fn.name}' is {length} lines long.")
        if fn.name.lower() in MEANINGLESS_NAMES or (len(fn.name) == 1):
            self.add("CG-S005", fn, end=fn.lineno, detail=f"Function name '{fn.name}' does not describe its behaviour.")
        depth, deep_node = self._max_depth(fn.body, 0)
        if depth > MAX_NESTING and deep_node is not None:
            self.add("CG-S002", deep_node, end=deep_node.lineno,
                     detail=f"Code in '{fn.name}' is nested {depth} levels deep.")
        self._duplicate_body(fn)
        self._unreachable(fn.body)
        self._none_deref(fn)
        self._resource_leak(fn)
        self._division(fn)

    def _max_depth(self, body: list[ast.stmt], depth: int):
        best, node_at = depth, None
        for stmt in body:
            if isinstance(stmt, BLOCKS):
                inner = []
                for attr in ("body", "orelse", "finalbody"):
                    inner += getattr(stmt, attr, []) or []
                for h in getattr(stmt, "handlers", []) or []:
                    inner += h.body
                d, n = self._max_depth(inner, depth + 1)
                if d > best:
                    best, node_at = d, (n or stmt)
        return best, node_at

    def _duplicate_body(self, fn: ast.FunctionDef) -> None:
        if len(fn.body) < 4:
            return
        dump = "".join(ast.dump(s, annotate_fields=False) for s in fn.body)
        h = hashlib.sha256(dump.encode()).hexdigest()
        self.bodies.setdefault(h, []).append((fn.name, fn.lineno))

    def _unreachable(self, body: list[ast.stmt]) -> None:
        for idx, stmt in enumerate(body):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)) and idx + 1 < len(body):
                dead = body[idx + 1]
                self.add("CG-S004", dead, end=body[-1].end_lineno or dead.lineno,
                         detail="Statements after return/raise can never execute.", conf=0.9)
                break
            for attr in ("body", "orelse", "finalbody"):
                inner = getattr(stmt, attr, None)
                if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                    self._unreachable(inner)

    def _none_deref(self, fn: ast.FunctionDef) -> None:
        """v = x.get(...) / re.match(...) followed by v.attr or v[...] with no None check."""
        optional_vars: dict[str, ast.Assign] = {}
        for stmt in ast.walk(fn):
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call) and _name(stmt.value.func) in OPTIONAL_CALLS):
                call = stmt.value
                # dict.get(key, default) with a non-None default is safe
                if _name(call.func) == "get" and len(call.args) >= 2 and not (
                        isinstance(call.args[1], ast.Constant) and call.args[1].value is None):
                    continue
                optional_vars[stmt.targets[0].id] = stmt
        if not optional_vars:
            return
        checked: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert, ast.BoolOp)):
                test = getattr(node, "test", node)
                for n in ast.walk(test):
                    if isinstance(n, ast.Name) and n.id in optional_vars:
                        checked.add(n.id)
        reported: set[str] = set()
        for node in ast.walk(fn):
            target = None
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                target = node.value.id
            elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
                target = node.value.id
            if target in optional_vars and target not in checked and target not in reported:
                assign = optional_vars[target]
                if node.lineno > assign.lineno:
                    reported.add(target)
                    self.add("CG-B002", node, end=node.lineno,
                             detail=f"'{target}' comes from {_name(assign.value.func)}() which can return None "
                                    f"(line {assign.lineno}) and is used without a None check.")

    def _resource_leak(self, fn: ast.FunctionDef) -> None:
        closed = {n.func.value.id for n in ast.walk(fn)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "close"
                  and isinstance(n.func.value, ast.Name)}
        returned = {n.value.id for n in ast.walk(fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Name)}
        for stmt in ast.walk(fn):
            if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)):
                continue
            var, func = stmt.targets[0].id, stmt.value.func
            fname = _name(func)
            if var in closed or var in returned:
                continue
            if fname == "open" and isinstance(func, ast.Name):
                self.add("CG-B003", stmt, end=stmt.lineno,
                         detail=f"File handle '{var}' is opened without a context manager and never closed.")
            elif fname == "connect" and isinstance(func, ast.Attribute) and _name(func.value) in ("sqlite3", "psycopg2", "pymysql"):
                self.add("CG-B004", stmt, end=stmt.lineno,
                         detail=f"Database connection '{var}' is never closed; connections leak on every call.")

    def _division(self, fn: ast.FunctionDef) -> None:
        guarded = set()
        for node in ast.walk(fn):
            if isinstance(node, (ast.If, ast.IfExp, ast.Assert)):
                for n in ast.walk(node.test):
                    if isinstance(n, ast.Name):
                        guarded.add(n.id)
        for node in ast.walk(fn):
            if (isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod))
                    and isinstance(node.right, ast.Call) and _name(node.right.func) == "len"
                    and node.right.args and isinstance(node.right.args[0], ast.Name)
                    and node.right.args[0].id not in guarded):
                self.add("CG-B005", node, end=node.lineno,
                         detail=f"Division by len({node.right.args[0].id}) raises ZeroDivisionError when it is empty.")


def run_code_rules(base: Path, files: list[str] | None = None) -> tuple[list[dict], dict]:
    targets = files if files is not None else [
        str(p.relative_to(base)).replace("\\", "/") for p in base.rglob("*.py")
        if not any(part.startswith(".") or part in {"venv", "node_modules"} for part in p.relative_to(base).parts)]
    findings: list[dict] = []
    errors = 0
    for rel in targets:
        if not rel.endswith(".py"):
            continue
        p = base / rel
        if not p.is_file():
            continue
        try:
            tree = ast.parse(p.read_text(errors="ignore"), filename=rel)
        except SyntaxError as exc:
            errors += 1
            f = make_finding(base=base, rule_id="F821", tool="codeguardian-rules", file_path=rel,
                             start=exc.lineno or 1, title="Syntax error", detail=f"File does not parse: {exc.msg}",
                             severity="major", confidence=0.95)
            if f:
                f["category"] = "error"
                findings.append(f)
            continue
        findings += _FunctionVisitor(base, rel, tree).run()
    return findings, {"tool": "codeguardian-rules", "status": "ok", "count": len(findings), "parse_errors": errors}
