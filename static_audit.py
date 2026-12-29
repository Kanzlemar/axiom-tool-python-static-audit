import ast
from typing import Any, Dict, List

def audit_python_source(code: str) -> Dict[str, Any]:
    src = str(code or "")
    if not src.strip():
        return {"ok": False, "error": "empty_code", "findings": []}
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return {"ok": False, "error": f"syntax_error: {exc}", "findings": []}
    with_open_lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "open":
                        with_open_lines.add(sub.lineno)
    findings: List[Dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "open" and node.lineno not in with_open_lines:
                findings.append({"rule": "unclosed_open", "line": node.lineno, "severity": "medium"})
            elif node.func.id in ("eval", "exec"):
                findings.append({"rule": "dynamic_eval_exec", "line": node.lineno, "severity": "high"})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in list(node.args.defaults) + [x for x in node.args.kw_defaults if x is not None]:
                if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                    findings.append({"rule": "mutable_default_arg", "line": node.lineno, "severity": "medium"})
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            findings.append({"rule": "bare_except", "line": node.lineno, "severity": "low"})
    findings.sort(key=lambda x: (x["line"], x["rule"]))
    risk = min(100, sum(30 if f["severity"] == "high" else (15 if f["severity"] == "medium" else 8) for f in findings))
    return {"ok": True, "finding_count": len(findings), "risk_score": risk, "findings": findings}
