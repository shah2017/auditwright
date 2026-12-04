"""Python analysis on the syntax tree, with intra-procedural taint tracking.

Two kinds of taint are tracked through assignments, string building, method
calls and containers inside each function:

* ``user``: data an attacker controls (web request fields, ``input()``,
  ``sys.argv``, parameters of route handlers, serverless ``event`` payloads).
* ``llm``: text produced by a language model (chat/completion responses,
  agent/chain outputs). Model output must be treated as untrusted because a
  prompt injection anywhere in the model's context can steer it.

When tainted data reaches a dangerous sink (shell, eval, SQL, file paths,
outbound requests, templates, redirects, deserialisation) a finding is raised.
Known sanitisers (``int()``, ``shlex.quote``, ``html.escape``,
``secure_filename`` and friends) clear taint. Structural rules that need no
taint (disabled TLS verification, unsafe YAML, weak hashes, debug mode,
``trust_remote_code`` and more) run on the same tree.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from ..model import Finding, RuleMeta
from ..walk import SourceFile
from .base import register, snippet, suppressed

A03 = "A03:2021 Injection"
A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A05 = "A05:2021 Security Misconfiguration"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"
A10 = "A10:2021 Server-Side Request Forgery"
LLM01 = "LLM01:2025 Prompt Injection"
LLM05 = "LLM05:2025 Improper Output Handling"
LLM03 = "LLM03:2025 Supply Chain"


def _r(id_, title, cat, sev, cwe, owasp, fix) -> RuleMeta:
    return register(RuleMeta(id_, title, cat, sev, cwe, owasp, fix))


R = {
    "cmd": _r("AW-PY-001", "Command injection", "code", "critical", "CWE-78", A03,
              "Pass an argument list without shell=True, validate input against an allow-list, or use shlex.quote."),
    "code": _r("AW-PY-002", "Code injection", "code", "critical", "CWE-94", A03,
               "Never evaluate untrusted input. Use ast.literal_eval for literals or an explicit dispatch table."),
    "sql": _r("AW-PY-003", "SQL injection", "code", "critical", "CWE-89", A03,
              "Use parameterised queries: cursor.execute(\"... WHERE id = %s\", (value,))."),
    "sqlfmt": _r("AW-PY-004", "SQL built with string formatting", "code", "medium", "CWE-89", A03,
                 "Use query parameters instead of f-strings, %, + or .format when building SQL."),
    "path": _r("AW-PY-005", "Path traversal", "code", "high", "CWE-22", A01,
               "Resolve the path and check it stays inside an allowed base directory; use werkzeug's secure_filename for names."),
    "ssrf": _r("AW-PY-006", "Server-side request forgery", "code", "high", "CWE-918", A10,
               "Allow-list destination hosts and schemes; block private, loopback and link-local addresses after DNS resolution."),
    "ssti": _r("AW-PY-007", "Server-side template injection", "code", "critical", "CWE-1336", A03,
               "Render fixed templates and pass data as variables; never build a template from input."),
    "xss": _r("AW-PY-008", "Cross-site scripting via unescaped markup", "code", "high", "CWE-79", A03,
              "Let the template engine escape output; do not wrap untrusted data in Markup/mark_safe."),
    "redirect": _r("AW-PY-009", "Open redirect", "code", "medium", "CWE-601", A01,
                   "Redirect only to relative paths or an allow-list of hosts."),
    "deser": _r("AW-PY-010", "Unsafe deserialisation", "code", "high", "CWE-502", A08,
                "Use JSON or another data-only format; never unpickle data that crossed a trust boundary."),
    "yaml": _r("AW-PY-011", "Unsafe YAML load", "code", "high", "CWE-502", A08,
               "Use yaml.safe_load or Loader=yaml.SafeLoader."),
    "tls": _r("AW-PY-012", "TLS certificate verification disabled", "code", "high", "CWE-295", A02,
              "Keep verification on; for private CAs pass the CA bundle path (verify='/path/ca.pem')."),
    "hash": _r("AW-PY-013", "Weak hash algorithm", "crypto", "low", "CWE-328", A02,
               "Use SHA-256 or stronger; for passwords use argon2, scrypt or bcrypt. Pass usedforsecurity=False for non-security uses."),
    "rand": _r("AW-PY-014", "Predictable randomness for a secret", "crypto", "medium", "CWE-338", A02,
               "Use the secrets module (secrets.token_urlsafe, secrets.choice) for tokens, passwords and keys."),
    "debug": _r("AW-PY-015", "Debug mode enabled", "config", "medium", "CWE-489", A05,
                "Drive debug from an environment variable that is off in production."),
    "mktemp": _r("AW-PY-016", "Insecure temporary file", "code", "medium", "CWE-377", A05,
                 "Use tempfile.mkstemp or NamedTemporaryFile, which create the file atomically."),
    "jwt": _r("AW-PY-017", "JWT signature verification disabled", "code", "critical", "CWE-347", A07,
              "Always verify signatures and pin algorithms=['RS256'] (or your algorithm); never accept 'none'."),
    "chmod": _r("AW-PY-018", "World-writable file permissions", "code", "medium", "CWE-732", A01,
                "Use the narrowest mode that works, for example 0o600 for secrets and 0o644 for public files."),
    "xxe": _r("AW-PY-019", "XML external entity processing", "code", "high", "CWE-611", A05,
              "Disable entity resolution (resolve_entities=False, no_network=True) or use defusedxml."),
    "redos": _r("AW-PY-020", "Regular expression with catastrophic backtracking", "code", "medium", "CWE-1333", A05,
                "Remove nested quantifiers such as (a+)+ or (.*)*, or bound the input length before matching."),
    "timing": _r("AW-PY-021", "Timing-unsafe secret comparison", "crypto", "low", "CWE-208", A02,
                 "Compare secrets with hmac.compare_digest."),
    "bind": _r("AW-PY-022", "Service bound to all interfaces", "config", "low", "CWE-1327", A05,
               "Bind to 127.0.0.1 unless the service must be reachable from other hosts, and put it behind a firewall."),
    "evaldyn": _r("AW-PY-023", "Dynamic code evaluation", "code", "medium", "CWE-95", A03,
                  "Replace eval/exec with explicit parsing or a dispatch table."),
    "shell": _r("AW-PY-024", "Shell command built at run time", "code", "medium", "CWE-78", A03,
                "Pass a list of arguments without shell=True."),
    "secretkey": _r("AW-PY-025", "Hard-coded application secret", "secrets", "high", "CWE-798", A07,
                    "Load secrets from the environment or a secret manager and rotate the exposed value."),
    "cors": _r("AW-PY-026", "CORS allows any origin with credentials", "config", "high", "CWE-942", A05,
               "List the exact trusted origins when credentials are allowed."),
    "tar": _r("AW-PY-027", "Archive extraction without path filtering", "code", "medium", "CWE-22", A01,
              "Use tarfile's filter='data' (Python 3.12+) or validate every member path before extracting."),
    "dispatch": _r("AW-PY-028", "Untrusted dynamic attribute dispatch", "code", "high", "CWE-470", A03,
                   "Map allowed names to functions explicitly instead of getattr on untrusted names."),
    "llm_sink": _r("AW-AI-001", "LLM output reaches a code, command or SQL sink", "ai", "critical", "CWE-94", LLM05,
                   "Treat model output as untrusted input: never execute it; validate it against a strict schema and allow-list of actions."),
    "llm_prompt": _r("AW-AI-002", "Untrusted input placed in the system prompt", "ai", "medium", "CWE-1427", LLM01,
                     "Keep system prompts fixed; pass user content in user-role messages and delimit it clearly."),
    "llm_html": _r("AW-AI-003", "LLM output rendered as HTML without escaping", "ai", "high", "CWE-79", LLM05,
                   "Escape model output or render it as text; sanitise any Markdown-to-HTML conversion."),
    "llm_fetch": _r("AW-AI-004", "LLM output controls a URL, file path or redirect", "ai", "high", "CWE-918", LLM05,
                    "Validate model-chosen URLs and paths against an allow-list before use."),
    "remote_code": _r("AW-AI-005", "Model loading executes remote code", "ai", "high", "CWE-829", LLM03,
                      "Remove trust_remote_code=True or pin the model to a reviewed commit (revision='<sha>')."),
    "torch": _r("AW-AI-006", "Model file loaded with pickle", "ai", "medium", "CWE-502", LLM03,
                "Use torch.load(..., weights_only=True) or the safetensors format."),
    "mass": _r("AW-PY-029", "Mass assignment", "code", "high", "CWE-915", A01,
               "Copy only an explicit allow-list of fields from the request; never pass the whole body as **kwargs."),
    "crlf": _r("AW-PY-030", "HTTP header injection", "code", "medium", "CWE-113", A03,
               "Reject CR and LF in values written to headers or cookies."),
    "fmtstr": _r("AW-PY-031", "User-controlled format string", "code", "high", "CWE-134", A03,
                 "Never call .format() on user input; format a fixed template with the input as an argument."),
    "userregex": _r("AW-PY-032", "User-controlled regular expression", "code", "medium", "CWE-1333", A03,
                    "Escape user input with re.escape, or bound its length and use timeouts."),
    "remote_exec": _r("AW-PY-033", "Downloaded code is executed", "supply-chain", "critical", "CWE-494", A08,
                      "Ship code through your package manager with pinned hashes; never exec, eval or unpickle downloaded content."),
    "noauth": _r("AW-PY-034", "Sensitive route without an authentication check", "code", "medium", "CWE-306", A07,
                 "Protect admin, debug and internal routes with an authentication and authorisation decorator or middleware."),
    "jwtkey": _r("AW-PY-035", "Weak or hard-coded JWT signing key", "secrets", "high", "CWE-321", A07,
                 "Load a random key of at least 256 bits from a secret manager, or use asymmetric keys (RS256/ES256)."),
    "upload": _r("AW-PY-036", "Unrestricted file upload", "code", "high", "CWE-434", A01,
                 "Generate the stored file name yourself, check type and size, and store uploads outside the web root."),
    "cookie": _r("AW-PY-037", "Cookie without security flags", "config", "medium", "CWE-614", A05,
                 "Set secure=True, httponly=True and samesite='Lax' (or 'Strict') on session and auth cookies."),
}  # fmt: skip

# -- sources, sanitisers, sinks ------------------------------------------------------------

_USER_SOURCE = re.compile(
    r"^(?:flask\.)?(?:self\.)?request\.(?:args|form|values|json|data|files|cookies|headers|get_json|GET|POST|"
    r"body|query_params|path_params|query|params|stream|get_data|content|text|match_info|rel_url|url)\b"
    r"|^self\.get_(?:argument|arguments|query_argument|body_argument|cookie)$"
)
# Command-line input comes from the operator running the program, not from a remote attacker.
_CLI_SOURCE = re.compile(r"^sys\.argv\b|^input$|^raw_input$|^sys\.stdin\b|^os\.read$")
_PRIORITY = {"cli": 0, "remote": 1, "user": 2, "llm": 3}
# Content downloaded at run time: dangerous when executed or deserialised.
_REMOTE_SOURCE = re.compile(
    r"^(?:requests|httpx|urllib3)\.(?:get|post|request)$|^urllib\.request\.urlopen$|^urlopen$|^(?:requests\.)?Session\(\)\.get$"
)
_SENSITIVE_ROUTE = re.compile(
    r"(?i)/(?:admin|debug|internal|manage|management|console|actuator|_debug|ops|superuser|backoffice)\b"
)
_AUTH_DECORATOR = re.compile(
    r"(?i)login|auth|permission|require|staff|admin_required|roles?|jwt|token|protected|secured|Depends"
)
_LLM_CALL = re.compile(
    r"(?:\.chat\.completions\.create|\.completions\.create|\.messages\.create|\.responses\.create|"
    r"\.generate_content|\.ainvoke|\.invoke|\.apredict|\.predict|\.arun|\.run|\.chat|\.complete|\.stream)$"
)
_LLM_OWNER = re.compile(r"(?i)(client|llm|chain|agent|model|openai|chat|completion|crew|graph|assistant)")

SANITISERS = {
    "int", "float", "bool", "len", "abs", "round", "ord", "hash", "id", "isinstance", "type",
    "shlex.quote", "pipes.quote", "html.escape", "markupsafe.escape", "escape", "bleach.clean",
    "secure_filename", "werkzeug.utils.secure_filename", "os.path.basename", "uuid.UUID", "ipaddress.ip_address",
    "urllib.parse.quote", "quote", "quote_plus", "urllib.parse.quote_plus", "json.dumps", "re.escape",
    "hashlib.sha256", "hmac.new", "datetime.fromisoformat", "Decimal", "validate", "sanitize", "sanitise",
}  # fmt: skip

CMD_SINKS = {
    "os.system", "os.popen", "os.popen2", "os.popen3", "subprocess.getoutput", "subprocess.getstatusoutput",
    "commands.getoutput", "asyncio.create_subprocess_shell", "pty.spawn",
}  # fmt: skip
SUBPROCESS = {
    "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
    "asyncio.create_subprocess_exec", "os.execv", "os.execvp", "os.execl", "os.execlp", "os.spawnv", "os.spawnl",
}  # fmt: skip
CODE_SINKS = {"eval", "exec", "compile", "__import__", "importlib.import_module", "runpy.run_path", "runpy.run_module"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "execute_sql", "mogrify"}
SQL_FUNCS = {"text", "sqlalchemy.text", "pandas.read_sql", "pd.read_sql", "pd.read_sql_query"}
PATH_SINKS = {
    "open", "io.open", "codecs.open", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.rename",
    "os.replace", "os.makedirs", "os.mkdir", "os.listdir", "os.scandir", "os.chmod", "shutil.rmtree", "shutil.copy",
    "shutil.copyfile", "shutil.copytree", "shutil.move", "send_file", "flask.send_file", "FileResponse",
    "Path", "pathlib.Path", "aiofiles.open", "np.load", "numpy.load",
}  # fmt: skip
SSRF_SINKS = re.compile(
    r"^(?:requests|httpx|urllib3|aiohttp)\.(?:get|post|put|patch|delete|head|options|request|stream)$"
    r"|^urllib\.request\.(?:urlopen|Request|urlretrieve)$|^urlopen$|^(?:http\.client\.)?HTTPS?Connection$"
    r"|^(?:requests\.)?Session\(\)\.(?:get|post|put|delete|request)$|^PoolManager\(\)\.request$"
)
TEMPLATE_SINKS = {"render_template_string", "flask.render_template_string", "jinja2.Template", "Template.from_string"}
MARKUP_SINKS = {
    "Markup",
    "markupsafe.Markup",
    "mark_safe",
    "django.utils.safestring.mark_safe",
    "HttpResponse",
    "HTMLResponse",
}
REDIRECT_SINKS = {"redirect", "flask.redirect", "HttpResponseRedirect", "RedirectResponse", "django.shortcuts.redirect"}
DESER = {
    "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "dill.loads", "dill.load", "marshal.loads",
    "marshal.load", "shelve.open", "jsonpickle.decode", "joblib.load", "pandas.read_pickle", "pd.read_pickle",
    "cloudpickle.loads", "cloudpickle.load",
}  # fmt: skip
_HTTP_CALLS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "request",
    "stream",
    "Client",
    "AsyncClient",
    "Session",
    "urlopen",
    "send",
}
ROUTE_DECORATORS = re.compile(
    r"(?:^|\.)(?:route|get|post|put|patch|delete|api_view|websocket|api_route|action|view_config|endpoint|handler)$"
)
_SAFE_TYPES = {
    "int",
    "float",
    "bool",
    "UUID",
    "date",
    "datetime",
    "Decimal",
    "PositiveInt",
    "conint",
    "Session",
    "Request",
    "Response",
    "BackgroundTasks",
}
SECRET_NAME = re.compile(r"(?i)(token|secret|passw|pwd|api_?key|otp|nonce|salt|csrf|session_?id|signature)")
SECRET_ASSIGN = re.compile(
    r"(?i)^(?:SECRET_KEY|secret_key|JWT_SECRET(?:_KEY)?|SIGNING_KEY|APP_SECRET|SESSION_SECRET|ENCRYPTION_KEY)$"
)
PLACEHOLDER = re.compile(
    r"(?i)(change.?me|your[_-]|example|dummy|placeholder|xxx|todo|<|\$\{|\{\{|test|fake|sample|secret$)"
)
_REDOS = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


def dotted(node: ast.AST) -> str:
    """'a.b.c' for Name/Attribute chains; calls in the chain become 'f()'."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        elif isinstance(node, ast.Call):
            inner = dotted(node.func)
            parts.append(inner + "()" if inner else "()")
            break
        elif isinstance(node, ast.Subscript):
            node = node.value
        else:
            break
    return ".".join(reversed(parts))


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _is_formatted_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return _has_str(node.left) or _has_str(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _has_str(node.func.value)
    return False


def _has_str(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.BinOp):
        return _has_str(node.left) or _has_str(node.right)
    return isinstance(node, ast.JoinedStr)


class _FunctionTaint:
    """Taint state for one function body (flow-insensitive, iterated to a fixpoint)."""

    def __init__(self, env: dict[str, str]) -> None:
        self.env = dict(env)

    def kind(self, node: ast.AST | None) -> str | None:  # noqa: C901 - one dispatch over node types
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, ast.Attribute):
            if _USER_SOURCE.match(dotted(node)):
                return "user"
            if _CLI_SOURCE.match(dotted(node)):
                return "cli"
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                return self.env.get(f"self.{node.attr}")
            return self.kind(node.value)
        if isinstance(node, ast.Subscript):
            d = dotted(node.value)
            if _USER_SOURCE.match(d):
                return "user"
            if _CLI_SOURCE.match(d):
                return "cli"
            return self.kind(node.value)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in SANITISERS or name.rsplit(".", 1)[-1] in SANITISERS:
                return None
            if _USER_SOURCE.match(name):
                return "user"
            if _CLI_SOURCE.match(name):
                return "cli"
            if _REMOTE_SOURCE.match(name):
                return "remote"
            if _LLM_CALL.search("." + name) and _LLM_OWNER.search(name):
                return "llm"
            if isinstance(node.func, ast.Attribute):
                owner = self.kind(node.func.value)
                if owner:
                    return owner
            for a in [*node.args, *(k.value for k in node.keywords)]:
                k = self.kind(a)
                if k:
                    return k
            return None
        if isinstance(node, ast.JoinedStr):
            return self._any(node.values)
        if isinstance(node, ast.FormattedValue):
            return self.kind(node.value)
        if isinstance(node, ast.BinOp):
            return self.kind(node.left) or self.kind(node.right)
        if isinstance(node, ast.BoolOp):
            return self._any(node.values)
        if isinstance(node, ast.IfExp):
            return self.kind(node.body) or self.kind(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._any(node.elts)
        if isinstance(node, ast.Dict):
            return self._any([v for v in node.values if v is not None])
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.kind(node.value)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self.kind(node.elt) or self._any([g.iter for g in node.generators])
        return None

    def _any(self, nodes) -> str | None:
        for n in nodes:
            k = self.kind(n)
            if k:
                return k
        return None

    def assign(self, targets: list[ast.AST], value: ast.AST | None) -> bool:
        k = self.kind(value)
        changed = False
        for t in targets:
            for name in _target_names(t):
                if k and _PRIORITY[k] > _PRIORITY.get(self.env.get(name, ""), -1):
                    self.env[name] = k
                    changed = True
        return changed


def _target_names(t: ast.AST) -> Iterator[str]:
    if isinstance(t, ast.Name):
        yield t.id
    elif isinstance(t, (ast.Tuple, ast.List)):
        for e in t.elts:
            yield from _target_names(e)
    elif isinstance(t, ast.Starred):
        yield from _target_names(t.value)
    elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
        yield f"self.{t.attr}"
    elif isinstance(t, ast.Subscript):
        yield from _target_names(t.value)  # d["k"] = tainted taints d


_MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft", "write", "push"}


def _route_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
    env: dict[str, str] = {}
    params = [a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]]
    is_route = any(ROUTE_DECORATORS.search(dotted(d.func if isinstance(d, ast.Call) else d)) for d in fn.decorator_list)
    if is_route:
        annotations = {a.arg: a.annotation for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}
        for p in params:
            if p in ("self", "cls", "request", "req", "db", "session", "background_tasks", "response"):
                continue
            ann = dotted(annotations[p]) if annotations.get(p) is not None else ""
            if ann.rsplit(".", 1)[-1] in _SAFE_TYPES:
                continue  # the framework already parsed it into a harmless type
            env[p] = "user"
    if fn.name in ("handler", "lambda_handler", "main_handler") and params[:1] == ["event"]:
        env["event"] = "user"
    return env


class PythonAnalyzer:
    def __init__(self, f: SourceFile) -> None:
        self.f = f
        self.lines = f.lines()
        self.findings: list[Finding] = []

    def run(self) -> list[Finding]:
        try:
            tree = ast.parse(self.f.text(), filename=self.f.rel)
        except (SyntaxError, ValueError, RecursionError):
            return []
        scopes: list[tuple[ast.AST, dict[str, str]]] = [(tree, {})]
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scopes.append((node, _route_params(node)))
        seen: set[tuple[str, int, int]] = set()
        for scope, env in scopes:
            taint = _FunctionTaint(env)
            body = list(_own_nodes(scope))
            for _ in range(3):  # reach a fixpoint across loops and reassignments
                changed = False
                for n in body:
                    if isinstance(n, ast.Assign):
                        changed |= taint.assign(n.targets, n.value)
                    elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                        changed |= taint.assign([n.target], n.value)
                    elif isinstance(n, (ast.For, ast.AsyncFor)):
                        changed |= taint.assign([n.target], n.iter)
                    elif isinstance(n, (ast.With, ast.AsyncWith)):
                        for item in n.items:
                            if item.optional_vars is not None:
                                changed |= taint.assign([item.optional_vars], item.context_expr)
                    elif isinstance(n, ast.NamedExpr):
                        changed |= taint.assign([n.target], n.value)
                    elif (
                        isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Attribute)
                        and n.func.attr in _MUTATORS
                        and isinstance(n.func.value, ast.Name)
                    ):
                        # parts.append(tainted) taints the container itself
                        changed |= taint.assign(
                            [n.func.value], ast.Tuple(elts=[*n.args, *(k.value for k in n.keywords)])
                        )
                if not changed:
                    break
            for n in body:
                if isinstance(n, ast.Call):
                    self._call(n, taint, seen)
                elif isinstance(n, ast.Assign):
                    self._assign(n, seen)
                    for tgt in n.targets:
                        if (isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Attribute)
                                and tgt.value.attr == "headers" and taint.kind(n.value) == "user"):  # fmt: skip
                            self._add("crlf", n, "Request data is written into a response header.", seen)
                elif isinstance(n, ast.Compare):
                    self._compare(n, seen)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._route_auth(scope, seen)
        return self.findings

    # -- reporting ------------------------------------------------------------------
    def _add(self, key: str, node: ast.AST, msg: str, seen, *, confidence="high", severity=None) -> None:
        rule = R[key]
        line = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)
        sig = (rule.id, line, col)
        if sig in seen:
            return
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        if suppressed(text, rule.id):
            return
        seen.add(sig)
        kw = {"severity": severity} if severity else {}
        self.findings.append(
            Finding.from_rule(
                rule,
                msg,
                file=self.f.rel,
                line=line,
                column=col + 1,
                snippet=snippet(text),
                confidence=confidence,
                **kw,
            )
        )

    # -- checks ---------------------------------------------------------------------
    def _call(self, c: ast.Call, t: _FunctionTaint, seen) -> None:  # noqa: C901 - rule table
        name = dotted(c.func)
        short = name.rsplit(".", 1)[-1]
        first = c.args[0] if c.args else None

        def tk(node: ast.AST | None) -> str | None:
            kind = t.kind(node)
            return None if kind in ("cli", "remote") else kind  # operator input / downloads are handled separately

        k = tk(first)
        if t.kind(first) == "remote" and (
            name in CODE_SINKS
            or name in DESER
            or name in CMD_SINKS
            or (name in SUBPROCESS and _is_const(_kw(c, "shell"), True))
        ):
            self._add("remote_exec", c, f"Content downloaded at run time is passed to {name}().", seen)

        # Mass assignment: Model(**request.json), obj.update(**data), obj.__dict__.update(data)
        for kwarg in c.keywords:
            if kwarg.arg is None and tk(kwarg.value) == "user":
                self._add(
                    "mass", c, f"Every request field is passed to {name or 'a call'}() as keyword arguments.", seen
                )
        if short == "update" and name.endswith("__dict__.update") and c.args and tk(c.args[0]) == "user":
            self._add("mass", c, "Request data overwrites an object's attributes.", seen)
        if name == "setattr" and len(c.args) >= 2 and tk(c.args[1]) == "user":
            self._add("mass", c, "Request data chooses which attribute setattr() writes.", seen)

        if isinstance(c.func, ast.Attribute) and short in ("format", "format_map") and tk(c.func.value) == "user":
            self._add("fmtstr", c, "A user-supplied string is used as a format template.", seen)
        if (
            name.startswith("re.")
            and short in ("compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "split")
            and k == "user"
        ):
            self._add("userregex", c, "The regular expression itself comes from the request.", seen)
        if short in ("set_cookie", "add_header", "set_header", "putheader") or name.endswith("headers.add"):
            vals = [*c.args[1:], *(kw.value for kw in c.keywords if kw.arg in ("value", "val"))]
            if any(tk(v) == "user" for v in vals):
                self._add("crlf", c, f"Request data is written into a response header via {short}().", seen)
        if short == "set_cookie" and not (_is_const(_kw(c, "httponly"), True) and _is_const(_kw(c, "secure"), True)):
            self._add(
                "cookie", c, "A cookie is set without both httponly=True and secure=True.", seen, confidence="medium"
            )
        if short == "save" and isinstance(c.func, ast.Attribute) and tk(c.func.value) == "user" and k == "user":
            self._add("upload", c, "An uploaded file is saved under a path derived from the client's file name.", seen)
        if short == "encode" and "jwt" in name.lower() and len(c.args) >= 2:
            key = c.args[1]
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                weak = "short" if len(key.value) < 32 else "hard-coded"
                self._add("jwtkey", c, f"Tokens are signed with a {weak} literal key.", seen)
        shell_true = _is_const(_kw(c, "shell"), True)

        if name in CMD_SINKS or (name in SUBPROCESS and shell_true):
            if k == "llm":
                self._add("llm_sink", c, f"Model output is executed as a shell command via {name}().", seen)
            elif k:
                self._add("cmd", c, f"User-controlled data reaches {name}() and is run by a shell.", seen)
            elif first is not None and not isinstance(first, ast.Constant):
                self._add("shell", c, f"{name}() runs a command string built at run time through a shell.", seen,
                          confidence="medium")  # fmt: skip
        elif name in SUBPROCESS and k:
            key = "llm_sink" if k == "llm" else "cmd"
            self._add(key, c, f"{'Model output' if k == 'llm' else 'User input'} controls the program or arguments run by {name}().",
                      seen, severity=None if k == "llm" else "high")  # fmt: skip

        if name in CODE_SINKS or (name.endswith(".eval") and name.startswith(("builtins", "__builtins__"))):
            if k == "llm":
                self._add("llm_sink", c, f"Model output is evaluated as code by {name}().", seen)
            elif k:
                self._add("code", c, f"User-controlled data is evaluated as code by {name}().", seen)
            elif first is not None and not isinstance(first, ast.Constant) and name in ("eval", "exec"):
                self._add("evaldyn", c, f"{name}() evaluates a value computed at run time.", seen, confidence="medium")

        if (isinstance(c.func, ast.Attribute) and short in SQL_METHODS) or name in SQL_FUNCS:
            if k == "llm":
                self._add("llm_sink", c, f"Model output is executed as SQL by {name}().", seen)
            elif k:
                self._add("sql", c, f"User-controlled data is part of the SQL passed to {name}().", seen)
            elif first is not None and _is_formatted_string(first):
                self._add(
                    "sqlfmt", c, f"SQL passed to {name}() is built with string formatting.", seen, confidence="medium"
                )

        if (name in PATH_SINKS or short in ("send_file", "FileResponse")) and k:
            key = "llm_fetch" if k == "llm" else "path"
            self._add(
                key, c, f"{'Model output' if k == 'llm' else 'User input'} is used as a file path in {name}().", seen
            )

        if SSRF_SINKS.search(name) and (k or tk(_kw(c, "url"))):
            kk = k or tk(_kw(c, "url"))
            key = "llm_fetch" if kk == "llm" else "ssrf"
            self._add(
                key, c, f"{'Model output' if kk == 'llm' else 'User input'} decides where {name}() connects.", seen
            )

        if name in TEMPLATE_SINKS or short == "from_string":
            if k == "llm":
                self._add("llm_html", c, f"Model output becomes a template in {name}().", seen, severity="critical")
            elif k:
                self._add("ssti", c, f"User-controlled data becomes a template in {name}().", seen)

        if name in MARKUP_SINKS or short in ("Markup", "mark_safe"):
            if k == "llm":
                self._add("llm_html", c, f"Model output is marked as safe HTML by {name}().", seen)
            elif k and short != "HttpResponse":
                self._add("xss", c, f"User-controlled data is marked as safe HTML by {name}().", seen)

        if (name in REDIRECT_SINKS or short in ("redirect", "RedirectResponse")) and k:
            key = "llm_fetch" if k == "llm" else "redirect"
            self._add(key, c, f"{'Model output' if k == 'llm' else 'User input'} controls the redirect target.", seen)

        if name in DESER:
            if k:
                self._add("deser", c, f"Untrusted data is deserialised by {name}(), which can execute code.", seen,
                          severity="critical")  # fmt: skip
            else:
                self._add("deser", c, f"{name}() can execute code if the data is ever attacker-controlled.", seen,
                          confidence="medium", severity="medium")  # fmt: skip

        if name in ("yaml.load", "yaml.load_all"):
            loader = _kw(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
            if loader is None or "Safe" not in dotted(loader):
                self._add("yaml", c, "yaml.load without SafeLoader can construct arbitrary Python objects.", seen)
        elif name in ("yaml.unsafe_load", "yaml.full_load", "yaml.unsafe_load_all"):
            self._add("yaml", c, f"{name} can construct arbitrary Python objects.", seen)

        verify = _kw(c, "verify")
        if _is_const(verify, False) and short in _HTTP_CALLS:
            self._add("tls", c, f"{name}() is called with verify=False.", seen)
        if name in ("ssl._create_unverified_context", "_create_unverified_context"):
            self._add("tls", c, "An unverified SSL context accepts any certificate.", seen)

        if name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1") or (
            name == "hashlib.new" and first is not None and isinstance(first, ast.Constant)
            and str(first.value).lower() in ("md5", "sha1", "md4")
        ):  # fmt: skip
            if not _is_const(_kw(c, "usedforsecurity"), False):
                self._add("hash", c, f"{name} is not collision resistant.", seen, confidence="medium")

        if name == "tempfile.mktemp" or name == "mktemp":
            self._add("mktemp", c, "tempfile.mktemp is race-prone: another process can create the file first.", seen)

        if short in ("run",) and _is_const(_kw(c, "debug"), True):
            self._add("debug", c, "The application is started with debug=True.", seen)

        host = _kw(c, "host")
        if short in ("run", "serve") and isinstance(host, ast.Constant) and host.value in ("0.0.0.0", "::"):  # noqa: S104  # nosec B104 - detects binding, binds nothing
            self._add("bind", c, f"{name}() listens on every network interface.", seen, confidence="medium")

        if short == "decode" and "jwt" in name.lower():
            opts = _kw(c, "options")
            if _is_const(_kw(c, "verify"), False):
                self._add("jwt", c, "jwt.decode is called with verify=False.", seen)
            elif isinstance(opts, ast.Dict):
                for key, val in zip(opts.keys, opts.values, strict=False):
                    if _is_const(key, "verify_signature") and _is_const(val, False):
                        self._add("jwt", c, "JWT signature verification is turned off.", seen)
            algs = _kw(c, "algorithms")
            if isinstance(algs, (ast.List, ast.Tuple)) and any(
                isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algs.elts
            ):
                self._add("jwt", c, "The 'none' algorithm is accepted, so unsigned tokens are valid.", seen)

        if name in ("os.chmod", "chmod") and len(c.args) > 1 and isinstance(c.args[1], ast.Constant):
            mode = c.args[1].value
            if isinstance(mode, int) and mode & 0o002:
                self._add("chmod", c, f"Mode {oct(mode)} lets any local user modify the file.", seen)

        if short == "XMLParser" and (
            _is_const(_kw(c, "resolve_entities"), True) or _is_const(_kw(c, "no_network"), False)
        ):
            self._add("xxe", c, "The XML parser resolves external entities.", seen)
        if name in ("xml.dom.minidom.parseString", "xml.sax.parseString", "minidom.parseString") and k:
            self._add("xxe", c, "Untrusted XML is parsed with the standard library parser.", seen, severity="medium",
                      confidence="medium")  # fmt: skip

        if name.startswith("re.") and short in (
            "compile",
            "match",
            "search",
            "fullmatch",
            "findall",
            "finditer",
            "sub",
            "split",
        ):
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and _REDOS.search(first.value):
                self._add("redos", c, "This pattern nests quantifiers and can backtrack exponentially on crafted input.", seen,
                          confidence="medium")  # fmt: skip

        if short in ("extractall",) and "tar" in name.lower() and _kw(c, "filter") is None:
            self._add("tar", c, "extractall() without a filter can write files outside the target directory.", seen,
                      confidence="medium")  # fmt: skip

        if name == "getattr" and len(c.args) >= 2:
            kk = tk(c.args[1])
            if kk:
                key = "llm_sink" if kk == "llm" else "dispatch"
                self._add(key, c, f"{'Model output' if kk == 'llm' else 'User input'} chooses which attribute getattr() returns.",
                          seen, severity="high")  # fmt: skip

        if short == "from_pretrained" or short == "pipeline" or short == "AutoModel":
            if _is_const(_kw(c, "trust_remote_code"), True):
                self._add(
                    "remote_code", c, "trust_remote_code=True runs Python code shipped with the model repository.", seen
                )

        if name in ("torch.load",):
            if not _is_const(_kw(c, "weights_only"), True):
                self._add("torch", c, "torch.load unpickles the file and can execute code it contains.", seen)

        if short in ("CORSMiddleware",) or name in ("CORS", "flask_cors.CORS") or short == "add_middleware":
            origins = _kw(c, "allow_origins") or _kw(c, "origins")
            creds = _kw(c, "allow_credentials") or _kw(c, "supports_credentials")
            star = (
                isinstance(origins, ast.Constant)
                and origins.value == "*"
                or (isinstance(origins, (ast.List, ast.Tuple)) and any(_is_const(e, "*") for e in origins.elts))
            )
            if star and _is_const(creds, True):
                self._add("cors", c, "Any website can make credentialed requests to this API.", seen)

        # Untrusted text placed in a system prompt.
        if _LLM_CALL.search("." + name):
            system = _kw(c, "system") or _kw(c, "instructions")
            if system is not None and t.kind(system) == "user":
                self._add("llm_prompt", c, "User input is placed in the system prompt.", seen)
            for m in [_kw(c, "messages"), _kw(c, "input")]:
                if isinstance(m, ast.List):
                    for el in m.elts:
                        if isinstance(el, ast.Dict) and _dict_role(el) == "system":
                            content = _dict_get(el, "content")
                            if content is not None and t.kind(content) == "user":
                                self._add("llm_prompt", el, "User input is placed in a system-role message.", seen)

    def _route_auth(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, seen) -> None:
        paths, guarded = [], False
        for d in fn.decorator_list:
            dname = dotted(d.func if isinstance(d, ast.Call) else d)
            if _AUTH_DECORATOR.search(dname):
                guarded = True
            if (
                isinstance(d, ast.Call)
                and ROUTE_DECORATORS.search(dname)
                and d.args
                and isinstance(d.args[0], ast.Constant)
            ):
                paths.append(str(d.args[0].value))
        if not guarded and isinstance(fn.args, ast.arguments):
            guarded = any(
                _AUTH_DECORATOR.search(ast.unparse(x))
                for x in [*fn.args.defaults, *fn.args.kw_defaults]
                if x is not None
            )
        if not guarded:
            body_src = " ".join(dotted(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call))
            guarded = bool(
                re.search(
                    r"(?i)current_user|is_authenticated|check_auth|verify_|require_|abort\(40[13]|get_current_user|authorize",
                    body_src,
                )
            )
        for path in paths:
            if _SENSITIVE_ROUTE.search(path) and not guarded:
                self._add("noauth", fn, f"Route {path} has no visible authentication check.", seen, confidence="low")

    def _assign(self, n: ast.Assign, seen) -> None:
        for target in n.targets:
            tname = (
                target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ""
            )
            if not tname:
                continue
            v = n.value
            if isinstance(v, ast.Call):
                fn = dotted(v.func)
                if fn.startswith("random.") and SECRET_NAME.search(tname):
                    self._add("rand", n, f"{tname} is generated with the random module, which is predictable.", seen)
            if SECRET_ASSIGN.match(tname) and isinstance(v, ast.Constant) and isinstance(v.value, str):
                if len(v.value) >= 8 and not PLACEHOLDER.search(v.value):
                    self._add("secretkey", n, f"{tname} is a hard-coded string in source code.", seen)
            if (
                tname == "DEBUG"
                and _is_const(v, True)
                and self.f.path.name in ("settings.py", "config.py", "base.py", "production.py")
            ):
                self._add("debug", n, "DEBUG = True in a settings module.", seen, confidence="medium")

    def _compare(self, n: ast.Compare, seen) -> None:
        if len(n.ops) != 1 or not isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            return
        left, right = n.left, n.comparators[0]
        names = [dotted(x) for x in (left, right) if isinstance(x, (ast.Name, ast.Attribute, ast.Subscript))]
        consts = [x for x in (left, right) if isinstance(x, ast.Constant)]
        if consts and any(c.value in (None, "", True, False, 0) for c in consts):
            return
        if any(
            re.search(r"(?i)(signature|hmac|digest|token|password|secret|api_?key)$", nm.rsplit(".", 1)[-1])
            for nm in names
        ):
            if len(names) == 2 or consts:
                self._add(
                    "timing", n, "A secret is compared with ==, which leaks timing information.", seen, confidence="low"
                )


def _dict_role(d: ast.Dict) -> str | None:
    v = _dict_get(d, "role")
    return v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else None


def _dict_get(d: ast.Dict, key: str) -> ast.expr | None:
    for k, v in zip(d.keys, d.values, strict=False):
        if _is_const(k, key):
            return v
    return None


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Nodes belonging to this scope, not to nested functions or classes."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))


def analyze(files: list[SourceFile]) -> Iterator[Finding]:
    for f in files:
        if f.language == "Python":
            yield from PythonAnalyzer(f).run()
