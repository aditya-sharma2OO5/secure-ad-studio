#!/usr/bin/env python3
"""Fail the build on fallback values and weakened gates. Human-owned: agents must not edit.

Usage:  python scripts/check_no_fallbacks.py [repo_root]
This is a pattern check. It does not prove that no fallback exists.
"""
import ast
import pathlib
import re
import sys

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", "tests",
             "outputs", "evidence", "docs", "__pycache__"}
JS_SUFFIXES = {".ts", ".tsx", ".js", ".jsx"}
ENV_FALLBACK = re.compile(r"(process\.env|import\.meta\.env)(\.\w+|\[[^\]]+\])\s*(\|\||\?\?)")
EMPTY_CATCH = re.compile(r"catch\s*(\([^)]*\))?\s*\{\s*\}")
LOCAL_URL = re.compile(r"localhost|127\.0\.0\.1")
SHELL_DEFAULT = re.compile(r"(?<!\$)\$\{[A-Za-z_]\w*:?-")
WEAK_GATE = re.compile(r"\|\|\s*true\b|continue-on-error:\s*true")
USES = re.compile(r"^\s*(-\s*)?uses:\s*([^\s#]+)")
PINNED = re.compile(r"@[0-9a-f]{40}$|@sha256:[0-9a-f]{64}$")


def is_literal(node):
    return isinstance(node, ast.Constant) and node.value is not None and not isinstance(node.value, bool)


def is_model(node):
    """True for ORM lookups such as session.get(Job, job_id)."""
    name = getattr_name(node)
    return name is not None and name[:1].isupper() and not name.isupper()


def is_required_field(node):
    """True for Field(...) declarations that carry no default."""
    if not (isinstance(node, ast.Call) and getattr_name(node.func) == "Field"):
        return False
    if any(k.arg in {"default", "default_factory"} for k in node.keywords):
        return False
    return all(isinstance(a, ast.Constant) and a.value is Ellipsis for a in node.args)


def scan_python(text, name):
    found = []
    for node in ast.walk(ast.parse(text, filename=name)):
        if isinstance(node, ast.Call):
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else None
            defaults = list(node.args[1:2]) + [k.value for k in node.keywords if k.arg == "default"]
            has_default = any(not (isinstance(d, ast.Constant) and d.value is None) for d in defaults)
            if attr in {"get", "getenv"} and node.args and has_default and not is_model(node.args[0]):
                # Route decorators such as @router.get("/x") take no positional default.
                found.append((node.lineno, attr + " with a default"))
            if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) == 3:
                found.append((node.lineno, "getattr with a default"))
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            if any(is_literal(v) for v in node.values[1:]):
                found.append((node.lineno, "'or <literal>' fallback"))
        elif isinstance(node, ast.ExceptHandler):
            broad = node.type is None or (isinstance(node.type, ast.Name)
                                          and node.type.id in {"Exception", "BaseException"})
            quiet = all(isinstance(b, (ast.Pass, ast.Continue, ast.Return)) for b in node.body)
            if broad and quiet:
                found.append((node.lineno, "swallowed exception"))
        elif isinstance(node, ast.ClassDef):
            if any(getattr_name(b) == "BaseSettings" for b in node.bases):
                for item in node.body:
                    if (isinstance(item, ast.AnnAssign) and item.value is not None
                            and not is_required_field(item.value)):
                        found.append((item.lineno, "settings field with a default"))
    return found


def getattr_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def scan_lines(text, patterns):
    return [(number, why)
            for number, line in enumerate(text.splitlines(), 1)
            for pattern, why in patterns if pattern.search(line)]


def scan_file(path, rel):
    posix = rel.as_posix()
    workflow = posix.startswith(".github/")
    compose = path.suffix in {".yml", ".yaml"} and "compose" in path.name
    shell = path.suffix in {".sh", ".ps1"} or path.name.startswith("Dockerfile")
    if not (path.suffix == ".py" or path.suffix in JS_SUFFIXES or compose or shell
            or (workflow and path.suffix in {".yml", ".yaml"})):
        return None
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".py":
        return scan_python(text, posix)
    if path.suffix in JS_SUFFIXES:
        patterns = [(ENV_FALLBACK, "environment fallback"), (EMPTY_CATCH, "empty catch")]
        if posix.startswith("frontend/src/"):
            patterns.append((LOCAL_URL, "local URL in frontend source"))
        return scan_lines(text, patterns)
    patterns = [(SHELL_DEFAULT, "variable default"), (WEAK_GATE, "weakened gate")]
    found = scan_lines(text, patterns)
    if workflow:
        for number, line in enumerate(text.splitlines(), 1):
            match = USES.match(line)
            if match and not match.group(2).startswith("./") and not PINNED.search(match.group(2)):
                found.append((number, "action not pinned to a commit SHA"))
    return found


def main():
    if len(sys.argv) > 2:
        sys.exit("usage: check_no_fallbacks.py [repo_root]")
    root = pathlib.Path(sys.argv[1] if len(sys.argv) == 2 else ".").resolve()
    allow_file = root / "tests" / "fallback_allowlist.txt"
    allowed = set()
    if allow_file.exists():  # an absent allowlist allows nothing
        for line in allow_file.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                allowed.add(line.split()[0])
    scanned, problems = 0, []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if not path.is_file() or SKIP_DIRS.intersection(rel.parts[:-1]):
            continue
        if path.resolve() == pathlib.Path(__file__).resolve():
            continue
        found = scan_file(path, rel)
        if found is None:
            continue
        scanned += 1
        for number, why in found:
            key = f"{rel.as_posix()}:{number}"
            if key not in allowed:
                problems.append(f"{key}  {why}")
    if scanned == 0:
        sys.exit("FAIL: no files scanned; check the repository root")
    if problems:
        print("\n".join(problems))
        sys.exit(f"FAIL: {len(problems)} finding(s) in {scanned} file(s)")
    print(f"OK: no pattern matches in {scanned} file(s)")


if __name__ == "__main__":
    main()
