"""Generate robustness and security test cases for untested Python functions.

For every public top-level function that no existing test mentions, a pytest
module is generated that calls the function with edge-case and attack inputs
chosen from its type hints, one parameter at a time. Each call must finish
within a time limit and either return or raise a documented-style input error
(ValueError, TypeError, ...). Crashes with other exceptions, hangs and
catastrophic regex backtracking show up as failing tests.

Functions that look like they have side effects (deleting, sending, writing,
executing, network access) are never called; they are listed as skipped so a
generated suite can be run safely.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .walk import Project, SourceFile

NUL = chr(0)
ZWSP = chr(0x200B)
RLO = chr(0x202E)

STR_CASES = [
    "", " ", "a" * 100_000, "../../../../etc/passwd", "..\\..\\windows\\win.ini", "' OR '1'='1' --",
    "\"; DROP TABLE users; --", "<script>alert(1)</script>", "{{7*7}}${7*7}", "$(id)`id`;id|id",
    "http://127.0.0.1:9/latest/meta-data/", "file:///etc/passwd", f"name{NUL}.txt", f"ad{ZWSP}min",
    f"abc{RLO}cba", "%s%s%s%n", (chr(0xE9) + chr(0x301)) * 50, "-1", "NaN", "null", "[]", "{}", "a" * 64 + "!" * 64,
]  # fmt: skip
INT_CASES = [0, -1, 1, 2**31 - 1, 2**31, -(2**63), 10**30]
FLOAT_CASES = [0.0, -0.0, 1e308, -1e308, 5e-324, "float('nan')", "float('inf')", "float('-inf')"]
BYTES_CASES = ["b''", "bytes(range(256))", "b'\\x00' * 65536", "b'\\xff\\xfe' * 1000"]
LIST_CASES = ["[]", "[None]", "list(range(100_000))", "[[[[[]]]]]", "['']"]
DICT_CASES = ["{}", "{'__proto__': {'admin': True}}", "{'': None}", "_deep_dict(500)", "{'a': float('nan')}"]
ANY_CASES = ["None", "''", "0", "'A' * 100_000", "[]", "{}", "object()"]

SIDE_EFFECT_NAME = re.compile(
    r"(?i)(?:^|_)(?:delete|del|remove|rm|drop|purge|truncate|destroy|kill|shutdown|reboot|send|post|put|patch|"
    r"upload|download|write|save|store|persist|commit|push|publish|deploy|exec|execute|run|spawn|charge|pay|refund|"
    r"email|mail|sms|notify|create|insert|update|migrate|install|uninstall|format|wipe|reset|login|logout)(?:_|$)"
)
SIDE_EFFECT_CALL = re.compile(
    r"^(?:os\.(?:remove|unlink|rmdir|removedirs|system|popen|kill|rename|replace|chmod|chown)|shutil\.\w+|subprocess\.\w+|"
    r"requests\.\w+|httpx\.\w+|urllib\.request\.\w+|socket\.\w+|smtplib\.\w+|sqlite3\.connect|psycopg2?\.connect|"
    r"boto3\.\w+|\w+\.(?:execute|commit|send|sendall|write|write_text|write_bytes|unlink|delete|save|post|put)|exec|eval|open)$"
)
ALLOWED_ERRORS = (
    "(ValueError, TypeError, OverflowError, UnicodeError, ArithmeticError, LookupError, RecursionError, OSError)"
)


@dataclass
class Param:
    name: str
    annotation: str
    has_default: bool
    kind: str  # positional | keyword


@dataclass
class Target:
    module: str
    name: str
    params: list[Param]
    is_async: bool
    file: str
    line: int


@dataclass
class GenResult:
    targets: list[Target] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    already_tested: int = 0
    files: dict[str, str] = field(default_factory=dict)  # relative path -> source


def _module_name(f: SourceFile, root: Path) -> str | None:
    rel = Path(f.rel)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[0] in ("src", "lib"):
        parts = parts[1:]
    if not parts or parts[-1] == "__main__":
        return None
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not all(p.isidentifier() for p in parts):
        return None
    return ".".join(parts)


def _is_test_file(rel: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$", rel))


WRITE_METHODS = {
    "save", "savefig", "write", "write_text", "write_bytes", "writelines", "unlink", "rmdir", "mkdir", "makedirs",
    "touch", "rename", "replace", "chmod", "remove", "delete", "truncate", "execute", "executemany", "commit",
    "send", "sendall", "sendto", "post", "put", "patch", "request", "urlopen", "to_csv", "to_excel", "to_parquet",
    "to_json", "to_sql", "dump", "upload_file", "put_object", "kill", "terminate", "Popen", "run", "call", "spawn",
}  # fmt: skip


def _side_effects(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    if SIDE_EFFECT_NAME.search(fn.name):
        return f"name suggests side effects ({fn.name})"
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if SIDE_EFFECT_CALL.match(name):
                if name == "open" and not any(
                    isinstance(a, ast.Constant) and isinstance(a.value, str) and any(m in a.value for m in "wax+")
                    for a in [*node.args[1:2], *(k.value for k in node.keywords if k.arg == "mode")]
                ):
                    continue
                return f"calls {name}()"
            if isinstance(node.func, ast.Attribute) and node.func.attr in WRITE_METHODS:
                return f"calls .{node.func.attr}()"
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            return "modifies global state"
    return None


ENTRY_MODULES = {"cli", "__main__", "main", "manage", "commands", "command", "tasks", "jobs", "scripts", "app",
                 "server", "wsgi", "asgi", "worker", "daemon", "setup", "conftest"}  # fmt: skip


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


_STR = {"str", "AnyStr"}
_PATH = {"Path", "PurePath", "PathLike", "os.PathLike", "pathlib.Path"}
_SEQ = {
    "list",
    "List",
    "Sequence",
    "Iterable",
    "tuple",
    "Tuple",
    "set",
    "Set",
    "frozenset",
    "Collection",
    "MutableSequence",
}
_MAP = {"dict", "Dict", "Mapping", "MutableMapping"}
_SCALARS = {"bool", "int", "float", "Decimal", "bytes", "bytearray"}


def _parts(annotation: str) -> list[str]:
    """Split 'Optional[X]' and 'X | None' into their member base types."""
    a = annotation.replace("typing.", "").replace(" ", "")
    if a.startswith("Optional[") and a.endswith("]"):
        return [*_parts(a[9:-1]), "None"]
    if a.startswith("Union[") and a.endswith("]"):
        a = a[6:-1].replace(",", "|")
    out = []
    depth = 0
    cur = ""
    for ch in a:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "|" and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x for x in out if x]


def _base(member: str) -> str:
    return member.split("[", 1)[0]


def _inner(member: str) -> list[str]:
    """Top-level type arguments of 'list[int]' / 'dict[str, Any]'."""
    if "[" not in member or not member.endswith("]"):
        return []
    body = member[member.index("[") + 1 : -1]
    out, depth, cur = [], 0, ""
    for ch in body:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x for x in out if x and x != "..."]


def supported(annotation: str) -> bool:
    """True when realistic, type-correct edge cases can be generated for this annotation."""
    parts = _parts(annotation)
    if not parts:
        return False
    for m in parts:
        base = _base(m)
        if base not in _STR | _PATH | _SEQ | _MAP | _SCALARS | {"None"}:
            return False
        if base in _SEQ | _MAP and not all(x in ("Any", "object") or supported(x) for x in _inner(m)):
            return False
    return True


def _cases_for(annotation: str) -> list[str]:
    parts = _parts(annotation)
    cases: list[str] = []
    for member in parts:
        base = _base(member)
        inner = [x for x in _inner(member) if x not in ("Any", "object")]
        if base in _STR:
            cases += [repr(x) for x in STR_CASES]
        elif base in _PATH:
            cases += [f"Path({x!r})" for x in STR_CASES if NUL not in x and len(x) < 1000]
        elif base == "bool":
            cases += ["True", "False"]
        elif base == "int":
            cases += [repr(x) for x in INT_CASES]
        elif base in ("float", "Decimal"):
            cases += [x if isinstance(x, str) else repr(x) for x in FLOAT_CASES]
        elif base in ("bytes", "bytearray"):
            cases += BYTES_CASES
        elif base in _SEQ and inner and base not in ("tuple", "Tuple"):
            elems = _cases_for(inner[0])
            cases += ["[]", *(f"[{e}]" for e in elems[:10]), f"[{elems[0]}] * 10000"]
        elif base in _SEQ and not inner:
            cases += LIST_CASES
        elif base in _SEQ:
            cases += ["()"]
        elif base in _MAP and len(inner) == 2:
            keys, vals = _cases_for(inner[0]), _cases_for(inner[1])
            cases += ["{}", *(f"{{{k}: {vals[0]}}}" for k in keys[:8]), *(f"{{{keys[0]}: {v}}}" for v in vals[:8])]
        elif base in _MAP:
            cases += DICT_CASES
    if "None" in parts:
        cases.insert(0, "None")
    return list(dict.fromkeys(cases))


def _typical(p: Param) -> str:
    base = next((_base(x) for x in _parts(p.annotation) if x != "None"), "str")
    if base in ("int",):
        return "1"
    if base in ("float", "Decimal"):
        return "1.0"
    if base == "bool":
        return "False"
    if base in ("bytes", "bytearray"):
        return "b'data'"
    if base in _PATH:
        return "Path(__file__)"
    if base in _SEQ:
        return "[]"
    if base in _MAP:
        return "{}"
    return "'text'"


def _project_side_effects(modules: dict[str, ast.Module]) -> dict[tuple[str, str], str]:
    """Side-effect reasons for every top-level function, following calls across project modules."""
    funcs: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    names: dict[str, dict[str, tuple[str, str]]] = {}  # module -> local name -> (module, function)
    mods: dict[str, dict[str, str]] = {}  # module -> alias -> module
    for mod, tree in modules.items():
        local_names: dict[str, tuple[str, str]] = {}
        aliases: dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs[(mod, node.name)] = node
                local_names[node.name] = (mod, node.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                base = mod.split(".")
                base = base[: len(base) - node.level] if node.level else []
                target = ".".join([*base, *(node.module.split(".") if node.module else [])])
                for a in node.names:
                    local = a.asname or a.name
                    if f"{target}.{a.name}" in modules:
                        aliases[local] = f"{target}.{a.name}"
                    else:
                        local_names[local] = (target, a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        names[mod] = local_names
        mods[mod] = aliases
    effects = {key: r for key, fn in funcs.items() if (r := _side_effects(fn))}
    changed = True
    while changed:
        changed = False
        for key, fn in funcs.items():
            if key in effects:
                continue
            mod = key[0]
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                ref = None
                if isinstance(node.func, ast.Name):
                    ref = names[mod].get(node.func.id)
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    target = mods[mod].get(node.func.value.id)
                    ref = (target, node.func.attr) if target else None
                if ref and ref in effects:
                    effects[key] = f"calls {ref[0].rsplit('.', 1)[-1]}.{ref[1]}(), which {effects[ref]}"[:200]
                    changed = True
                    break
    return effects


def find_targets(project: Project) -> GenResult:
    result = GenResult()
    files = [f for f in project.by_language("Python")]
    test_text = chr(10).join(f.text() for f in files if _is_test_file(f.rel))
    parsed: dict[str, tuple[SourceFile, ast.Module]] = {}
    for f in files:
        if (
            _is_test_file(f.rel)
            or f.path.name in ("setup.py", "conftest.py", "manage.py")
            or "/migrations/" in f"/{f.rel}"
        ):
            continue
        module = _module_name(f, project.root)
        if not module:
            continue
        try:
            parsed[module] = (f, ast.parse(f.text()))
        except (SyntaxError, ValueError, RecursionError):
            continue
    all_effects = _project_side_effects({m: t for m, (_, t) in parsed.items()})
    for module, (f, tree) in parsed.items():
        effects = {name: r for (m, name), r in all_effects.items() if m == module}
        entry_module = module.rsplit(".", 1)[-1] in ENTRY_MODULES
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name.startswith("_"):
                continue
            if entry_module or node.decorator_list:
                result.skipped.append({
                    "function": f"{module}.{node.name}",
                    "reason": "entry-point module" if entry_module else "decorated (framework or command handler)",
                    "file": f.rel,
                })  # fmt: skip
                continue
            if re.search(rf"\b{re.escape(node.name)}\s*\(", test_text) or re.search(
                rf"\bimport\b[^\n]*\b{re.escape(node.name)}\b", test_text
            ):
                result.already_tested += 1
                continue
            reason = effects.get(node.name)
            if node.args.vararg or node.args.kwarg:
                reason = reason or "takes *args/**kwargs"
            if reason:
                result.skipped.append({"function": f"{module}.{node.name}", "reason": reason, "file": f.rel})
                continue
            params = []
            all_args = [*node.args.posonlyargs, *node.args.args]
            defaults_start = len(all_args) - len(node.args.defaults)
            n_posonly = len(node.args.posonlyargs)
            for i, a in enumerate(all_args):
                kind = "positional" if i < n_posonly else "keyword"
                params.append(
                    Param(a.arg, ast.unparse(a.annotation) if a.annotation else "", i >= defaults_start, kind)
                )
            for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
                params.append(Param(a.arg, ast.unparse(a.annotation) if a.annotation else "", d is not None, "keyword"))
            bad = [q for q in params if not q.has_default and not supported(q.annotation)]
            if bad:
                q = bad[0]
                why = (
                    f"parameter '{q.name}' has no type hint"
                    if not q.annotation
                    else f"parameter '{q.name}' needs a {q.annotation}"
                )
                result.skipped.append({"function": f"{module}.{node.name}", "reason": why, "file": f.rel})
                continue
            params = [q for q in params if supported(q.annotation)]  # unsupported optionals keep their defaults
            result.targets.append(
                Target(module, node.name, params, isinstance(node, ast.AsyncFunctionDef), f.rel, node.lineno)
            )
    return result


HEADER = '''"""Generated by auditwright gen-tests: robustness and security edge cases.

Review before committing. Each case calls one function with one unusual
argument; the call must finish within {timeout}s and either return or raise an
input-validation error {allowed}.
A failure means the function crashed in an unexpected way or hung (for
example catastrophic regex backtracking) on that input.
"""

import asyncio
import concurrent.futures
from pathlib import Path

import pytest

{imports}

ALLOWED = {allowed}
TIMEOUT = {timeout}


def _deep_dict(depth):
    d = {{}}
    for _ in range(depth):
        d = {{"k": d}}
    return d


def _call(fn, args, kwargs):
    def run():
        result = fn(*args, **kwargs)
        if asyncio.iscoroutine(result):
            return asyncio.run(result)
        return result

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(run)
    try:
        return future.result(timeout=TIMEOUT)
    except ALLOWED:
        return None
    except concurrent.futures.TimeoutError:
        pytest.fail(f"{{fn.__name__}} did not finish within {{TIMEOUT}}s (possible hang or ReDoS)")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
'''


def render(module: str, targets: list[Target], timeout: float = 5.0) -> str:
    names = sorted({t.name for t in targets})
    out = [HEADER.format(timeout=timeout, allowed=ALLOWED_ERRORS, imports=f"from {module} import {', '.join(names)}")]
    for t in targets:
        cases: list[tuple[str, str, str]] = []  # (id, args, kwargs)
        positional = [p for p in t.params if p.kind == "positional"]
        required_kw = [p for p in t.params if p.kind == "keyword" and not p.has_default]
        for p in t.params:
            for j, value in enumerate(_cases_for(p.annotation)[:24]):
                args = [value if q is p else _typical(q) for q in positional]
                kwargs = {q.name: (value if q is p else _typical(q)) for q in required_kw}
                if p.kind == "keyword":
                    kwargs[p.name] = value
                cases.append((f"{p.name}-{j}", "[" + ", ".join(args) + "]",
                              "{" + ", ".join(f"{k!r}: {v}" for k, v in kwargs.items()) + "}"))  # fmt: skip
        if not t.params:
            cases.append(("no-args", "[]", "{}"))
        out.append(f"\n\n# {t.file}:{t.line}")
        out.append('@pytest.mark.parametrize(\n    ("args", "kwargs"),\n    [')
        for cid, a, k in cases:
            out.append(f"        pytest.param({a}, {k}, id={cid!r}),")
        out.append("    ],\n)")
        out.append(f"def test_{t.name}_edge_cases(args, kwargs):\n    _call({t.name}, args, kwargs)")
    return "\n".join(out) + "\n"


def generate(project: Project, out_dir: str = "tests/generated", timeout: float = 5.0) -> GenResult:
    result = find_targets(project)
    by_module: dict[str, list[Target]] = {}
    for t in result.targets:
        by_module.setdefault(t.module, []).append(t)
    for module, targets in sorted(by_module.items()):
        fname = f"test_aw_{module.replace('.', '_')}.py"
        result.files[f"{out_dir}/{fname}"] = render(module, targets, timeout)
    return result
