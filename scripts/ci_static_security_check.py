"""
AST-aware Static Security Checker for CI/CD (MP75-09).

Scans active Python source files under backend/ (excluding tests/ and __pycache__)
for high-risk anti-patterns without external dependencies:
  - bare built-in eval() / exec() calls (attribute calls like Redis client.eval()
    for Lua scripts are explicitly NOT flagged)
  - subprocess calls with shell=True
  - pickle.load() / pickle.loads() / cPickle.load(s)
  - yaml.load() without SafeLoader / CSafeLoader
  - HTTP/TLS requests with verify=False

Exit codes:
  0  No findings.
  1  One or more security findings detected (blocking).
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader"})


def scan_source(source: str, filename: str) -> list[str]:
    tree = ast.parse(source, filename=filename)
    findings: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        # 1. Bare built-in eval() / exec() — NOT method calls like redis client.eval()
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            findings.append(f"{filename}:{node.lineno}: forbidden built-in {node.func.id}() call")

        # 2. Attribute calls
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            base = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

            if base in ("pickle", "cPickle") and attr in ("load", "loads"):
                findings.append(f"{filename}:{node.lineno}: unsafe {base}.{attr}() deserialization")

            if base == "yaml" and attr == "load":
                loader_safe = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_name = (
                            kw.value.attr
                            if isinstance(kw.value, ast.Attribute)
                            else (kw.value.id if isinstance(kw.value, ast.Name) else "")
                        )
                        if loader_name in _SAFE_YAML_LOADERS:
                            loader_safe = True
                if not loader_safe:
                    findings.append(f"{filename}:{node.lineno}: unsafe yaml.load() without SafeLoader")

        # 3. shell=True keyword arg
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                findings.append(f"{filename}:{node.lineno}: dangerous shell=True argument")
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                findings.append(f"{filename}:{node.lineno}: disabled TLS verification (verify=False)")

    return findings


def scan_directory(root: Path) -> list[str]:
    all_findings: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if "tests" in path.parts or "__pycache__" in path.parts or "node_modules" in path.parts:
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(PROJECT_ROOT)) if path.is_relative_to(PROJECT_ROOT) else str(path)
        all_findings.extend(scan_source(source, rel))
    return all_findings


def main() -> int:
    findings = scan_directory(BACKEND_DIR)
    if findings:
        for item in findings:
            print(f"SECURITY_FINDING: {item}", file=sys.stderr)
        print(f"FAIL static_security_check findings={len(findings)}", file=sys.stderr)
        return 1
    print("OK static_security_check findings=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
