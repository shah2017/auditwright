"""CI, container and infrastructure-as-code checks.

Workflow and manifest files are analysed line by line with indentation-aware
context (enough to know which job, step or resource a line belongs to), which
keeps the analysis dependency-free and robust to YAML styles a strict parser
would reject.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..model import Finding, RuleMeta
from ..walk import SourceFile
from .base import PatternRule, pattern_rule, register, snippet, suppressed

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A05 = "A05:2021 Security Misconfiguration"
A08 = "A08:2021 Software and Data Integrity Failures"


def _r(id_, title, cat, sev, cwe, owasp, fix) -> RuleMeta:
    return register(RuleMeta(id_, title, cat, sev, cwe, owasp, fix))


GHA_INJECT = _r(
    "AW-GHA-001",
    "Script injection in a workflow",
    "config",
    "critical",
    "CWE-78",
    A03,
    'Pass untrusted values through env: (FOO: ${{ github.event.issue.title }}) and use "$FOO" in the script.',
)
GHA_PRT = _r(
    "AW-GHA-002",
    "pull_request_target checks out untrusted code",
    "config",
    "critical",
    "CWE-829",
    A08,
    "Do not check out the PR head in pull_request_target workflows, or split into an unprivileged pull_request job plus a workflow_run job.",
)
GHA_PIN = _r(
    "AW-GHA-003",
    "Third-party action not pinned to a commit SHA",
    "supply-chain",
    "medium",
    "CWE-829",
    A08,
    "Pin to a full 40-character commit SHA (keep the version in a comment) and let Dependabot update it.",
)
GHA_PERM = _r(
    "AW-GHA-004",
    "Workflow token has write-all permissions",
    "config",
    "high",
    "CWE-250",
    A01,
    "Set permissions: contents: read at the top level and grant extra scopes per job.",
)
GHA_NOPERM = _r(
    "AW-GHA-005",
    "Workflow without explicit token permissions",
    "config",
    "low",
    "CWE-250",
    A01,
    "Add a top-level permissions: block (for example contents: read).",
)
GHA_SECRETS = _r(
    "AW-GHA-006",
    "Secret printed or passed on a command line",
    "config",
    "high",
    "CWE-532",
    A05,
    "Pass secrets through env: and never echo them; command lines appear in process listings and logs.",
)
GHA_SELF = _r(
    "AW-GHA-007",
    "Self-hosted runner on a public trigger",
    "config",
    "high",
    "CWE-250",
    A05,
    "Use GitHub-hosted runners for pull_request workflows, or isolate self-hosted runners per job.",
)
GHA_CREDS = _r(
    "AW-GHA-008",
    "Checkout persists credentials",
    "config",
    "low",
    "CWE-522",
    A05,
    "Set persist-credentials: false on actions/checkout unless a later step must push.",
)
GHA_ARTIFACT_POISON = _r(
    "AW-GHA-009",
    "workflow_run trusts artifacts from untrusted runs",
    "config",
    "high",
    "CWE-829",
    A08,
    "Treat downloaded artifacts as untrusted data: never execute them or write them into GITHUB_ENV.",
)
GHA_ENV = _r(
    "AW-GHA-010",
    "Untrusted data written to GITHUB_ENV or GITHUB_PATH",
    "config",
    "high",
    "CWE-94",
    A03,
    "Validate values before writing them to GITHUB_ENV/GITHUB_PATH; attackers can set LD_PRELOAD or PATH.",
)
DOCKER_ROOT = _r(
    "AW-DOCKER-001",
    "Container runs as root",
    "config",
    "medium",
    "CWE-250",
    A05,
    "Add a non-root USER before the final CMD/ENTRYPOINT.",
)
DOCKER_LATEST = _r(
    "AW-DOCKER-002",
    "Base image not pinned",
    "supply-chain",
    "medium",
    "CWE-1357",
    A08,
    "Pin the base image to a version and digest: FROM image:1.2.3@sha256:...",
)
DOCKER_SECRET = _r(
    "AW-DOCKER-003",
    "Secret baked into an image layer",
    "secrets",
    "high",
    "CWE-538",
    A02,
    "Use build secrets (RUN --mount=type=secret) or runtime environment variables; image layers are readable by anyone with the image.",
)
DOCKER_ADD = _r(
    "AW-DOCKER-004",
    "ADD downloads from a URL",
    "supply-chain",
    "medium",
    "CWE-494",
    A08,
    "Use curl with checksum verification, or ADD --checksum=sha256:... (BuildKit).",
)
K8S_PRIV = _r(
    "AW-K8S-001",
    "Privileged container or host namespace",
    "config",
    "high",
    "CWE-250",
    A05,
    "Remove privileged/hostNetwork/hostPID/hostIPC and add only the capabilities you need.",
)
K8S_SOCK = _r(
    "AW-K8S-002",
    "Container runtime socket mounted",
    "config",
    "critical",
    "CWE-250",
    A05,
    "Never mount docker.sock or containerd.sock into workloads; it grants root on the host.",
)
K8S_ROOT = _r(
    "AW-K8S-003",
    "Container may run as root or escalate",
    "config",
    "medium",
    "CWE-250",
    A05,
    "Set runAsNonRoot: true, allowPrivilegeEscalation: false and readOnlyRootFilesystem: true.",
)
K8S_HOSTPATH = _r(
    "AW-K8S-004",
    "hostPath volume",
    "config",
    "medium",
    "CWE-668",
    A05,
    "Use persistent volume claims instead of host paths.",
)
TF_OPEN = _r(
    "AW-TF-001",
    "Network open to the whole internet",
    "config",
    "high",
    "CWE-284",
    A01,
    "Restrict ingress CIDRs to known ranges; put admin ports behind a VPN or bastion.",
)
TF_PUBLIC = _r(
    "AW-TF-002",
    "Publicly readable storage",
    "config",
    "high",
    "CWE-284",
    A01,
    "Make buckets private and serve public content through a CDN with an origin access identity.",
)
TF_ENC = _r(
    "AW-TF-003",
    "Encryption at rest disabled",
    "config",
    "medium",
    "CWE-311",
    A02,
    "Enable encryption (storage_encrypted = true, encrypted = true, server-side encryption).",
)
TF_IAM = _r(
    "AW-TF-004",
    "IAM policy grants every action or resource",
    "config",
    "high",
    "CWE-269",
    A01,
    "Scope IAM actions and resources to what the workload needs.",
)
TF_SECRET = _r(
    "AW-TF-005",
    "Secret value hard-coded in infrastructure code",
    "secrets",
    "high",
    "CWE-798",
    A02,
    "Reference a secret manager or a sensitive variable supplied at apply time.",
)
NPMRC = _r(
    "AW-CFG-001",
    "Registry token committed in a config file",
    "secrets",
    "critical",
    "CWE-798",
    A02,
    "Use ${NPM_TOKEN} style environment references and rotate the exposed token.",
)
NGINX_AUTOINDEX = _r(
    "AW-CFG-002",
    "Directory listing enabled",
    "config",
    "medium",
    "CWE-548",
    A05,
    "Turn off autoindex / Options Indexes.",
)
TLS_OLD = _r("AW-CFG-003", "Obsolete TLS protocol enabled", "crypto", "medium", "CWE-326", A02,
             "Allow TLS 1.2 and 1.3 only.")  # fmt: skip

_UNTRUSTED_CTX = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
    r"comment\.body|review\.body|review_comment\.body|pages\.[^}]*\.page_name|commits\.[^}]*\.(?:message|author\.(?:email|name))|"
    r"head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|head_commit\.message|display_title)|discussion\.(?:title|body)|"
    r"inputs\.[A-Za-z0-9_\-]+)|github\.head_ref|inputs\.[A-Za-z0-9_\-]+|steps\.[^}]*\.outputs\.[^}]*|needs\.[^}]*\.outputs\.[^}]*)\s*\}\}"
)
_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
_TRIGGERS_PUBLIC = re.compile(r"\b(?:pull_request_target|pull_request|issue_comment|issues|discussion|workflow_run)\b")


def _f(meta: RuleMeta, f: SourceFile, line: int, msg: str, text: str, **kw) -> Finding | None:
    if suppressed(text, meta.id):
        return None
    return Finding.from_rule(meta, msg, file=f.rel, line=line, snippet=snippet(text), **kw)


def _is_workflow(f: SourceFile) -> bool:
    return f.rel.replace("\\", "/").startswith(".github/workflows/") and f.path.suffix in (".yml", ".yaml")


def workflow_findings(f: SourceFile) -> Iterator[Finding]:  # noqa: C901 - a single pass over the file
    lines = f.lines()
    text = f.text()
    head = "\n".join(lines[:60])
    on_prt = "pull_request_target" in head
    on_workflow_run = re.search(r"^\s*workflow_run\s*:", head, re.M) is not None
    public = bool(_TRIGGERS_PUBLIC.search(head))
    in_run = False
    run_indent = 0
    top_permissions = re.search(r"^permissions\s*:", text, re.M) is not None
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if re.match(r"^\s*-?\s*run\s*:", line):
            in_run = True
            run_indent = indent
        elif in_run and stripped and indent <= run_indent:
            in_run = False
        if (in_run or re.match(r"^\s*-?\s*script\s*:", line)) and _UNTRUSTED_CTX.search(line):
            fd = _f(
                GHA_INJECT,
                f,
                i,
                "An attacker-controlled expression is expanded inside a shell script.",
                line,
                confidence="high",
            )
            if fd:
                yield fd
        if in_run and re.search(r"\$\{\{\s*secrets\.", line) and re.search(r"\b(?:echo|printf|cat|curl|wget)\b", line):
            fd = _f(GHA_SECRETS, f, i, "A secret is expanded directly into a command line.", line)
            if fd:
                yield fd
        if (
            in_run
            and re.search(r">>\s*\"?\$\{?GITHUB_(?:ENV|PATH)", line)
            and (on_workflow_run or on_prt or _UNTRUSTED_CTX.search(line))
        ):
            fd = _f(GHA_ENV, f, i, "Values from an untrusted run are written to GITHUB_ENV/GITHUB_PATH.", line)
            if fd:
                yield fd
        m = _USES.match(line)
        if m:
            ref = m.group(1)
            if not ref.startswith(("./", "docker://")) and "@" in ref:
                owner = ref.split("/", 1)[0]
                version = ref.rsplit("@", 1)[1]
                if not re.fullmatch(r"[0-9a-f]{40}", version) and owner not in ("actions", "github"):
                    fd = _f(GHA_PIN, f, i, f"{ref} can change under the same tag.", line)
                    if fd:
                        yield fd
                elif not re.fullmatch(r"[0-9a-f]{40}", version):
                    fd = _f(
                        GHA_PIN,
                        f,
                        i,
                        f"{ref} is referenced by a movable tag.",
                        line,
                        severity="low",
                        confidence="medium",
                    )
                    if fd:
                        yield fd
            if ref.startswith("actions/checkout"):
                window = "\n".join(lines[i : i + 8])
                if on_prt and re.search(
                    r"ref:\s*\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)", window
                ):
                    fd = _f(
                        GHA_PRT,
                        f,
                        i,
                        "The PR's code is checked out with a privileged token and secrets available.",
                        line,
                    )
                    if fd:
                        yield fd
                if "persist-credentials: false" not in window:
                    fd = _f(
                        GHA_CREDS,
                        f,
                        i,
                        "The workflow token stays in .git/config for every later step.",
                        line,
                        confidence="medium",
                    )
                    if fd:
                        yield fd
            if on_workflow_run and ref.startswith(("actions/download-artifact", "dawidd6/action-download-artifact")):
                fd = _f(GHA_ARTIFACT_POISON, f, i, "Artifacts from a triggering (possibly fork) run are downloaded.", line,
                        confidence="medium", severity="medium")  # fmt: skip
                if fd:
                    yield fd
        if re.match(r"^\s*permissions\s*:\s*write-all\b", line):
            fd = _f(GHA_PERM, f, i, "Every job gets a token that can write to the repository.", line)
            if fd:
                yield fd
        if (
            public
            and re.match(r"^\s*runs-on\s*:.*self-hosted", line)
            and ("pull_request" in head or "issue_comment" in head)
        ):
            fd = _f(GHA_SELF, f, i, "Code from outside contributors can run on a persistent self-hosted runner.", line)
            if fd:
                yield fd
    if not top_permissions and "jobs:" in text:
        fd = _f(
            GHA_NOPERM,
            f,
            1,
            "The default token permissions apply (often read/write).",
            lines[0] if lines else "",
            confidence="medium",
        )
        if fd:
            yield fd


_SECRET_ENV = re.compile(
    r"(?i)^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)(?:\s*=\s*|\s+)(\S+)?"
)


def dockerfile_findings(f: SourceFile) -> Iterator[Finding]:
    lines = f.lines()
    user_set = False
    last_from = 0
    for i, line in enumerate(lines, 1):
        s = line.strip()
        up = s.upper()
        if up.startswith("FROM "):
            last_from = i
            user_set = False
            image = s.split()[1] if len(s.split()) > 1 else ""
            if image.lower() != "scratch" and "@sha256:" not in image and not image.startswith("$"):
                tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else "latest"
                sev = "medium" if tag == "latest" else "low"
                fd = _f(DOCKER_LATEST, f, i, f"{image} is {'not tagged (latest)' if tag == 'latest' else 'not pinned by digest'}.", line,
                        severity=sev, confidence="high" if tag == "latest" else "medium")  # fmt: skip
                if fd:
                    yield fd
        elif up.startswith("USER "):
            user_set = s.split()[1] not in ("root", "0", "0:0")
        m = _SECRET_ENV.match(s)
        if m and m.group(2) and not m.group(2).startswith("$"):
            fd = _f(DOCKER_SECRET, f, i, f"{m.group(1)} is set in the image.", line.replace(m.group(2), "****"))
            if fd:
                yield fd
        if up.startswith("ADD ") and re.search(r"\bhttps?://", s) and "--checksum" not in s:
            fd = _f(DOCKER_ADD, f, i, "Remote content is added without a checksum.", line)
            if fd:
                yield fd
    if last_from and not user_set:
        fd = _f(
            DOCKER_ROOT,
            f,
            last_from,
            "The final stage never switches to a non-root USER.",
            lines[last_from - 1],
            confidence="medium",
        )
        if fd:
            yield fd


def manifest_findings(f: SourceFile) -> Iterator[Finding]:
    text = f.text()
    k8s = bool(re.search(r"^\s*(?:apiVersion|kind)\s*:", text, re.M))
    compose = f.path.name.startswith(("docker-compose", "compose")) or re.search(r"^services\s*:", text, re.M)
    if not (k8s or compose):
        return
    for i, line in enumerate(f.lines(), 1):
        s = line.strip()
        if re.match(r"^(?:privileged|hostNetwork|hostPID|hostIPC)\s*:\s*true\b", s) or re.match(
            r"^(?:network_mode|pid|ipc)\s*:\s*[\"']?host", s
        ):
            fd = _f(K8S_PRIV, f, i, f"{s.split(':')[0]} gives the container host-level access.", line)
            if fd:
                yield fd
        if re.search(r"(?:docker|containerd|crio|podman)\.sock", s):
            fd = _f(K8S_SOCK, f, i, "The container runtime socket is exposed to the workload.", line)
            if fd:
                yield fd
        if re.match(r"^(?:allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false)", s):
            fd = _f(K8S_ROOT, f, i, "The pod security context allows root or privilege escalation.", line)
            if fd:
                yield fd
        if k8s and re.match(r"^-?\s*hostPath\s*:", s):
            fd = _f(K8S_HOSTPATH, f, i, "A host directory is mounted into the pod.", line, confidence="medium")
            if fd:
                yield fd
        if re.match(r"^-?\s*(?:cap_add|add)\s*:\s*\[?.*\b(?:SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE)\b", s):
            fd = _f(K8S_PRIV, f, i, "Powerful Linux capabilities are added.", line, severity="medium")
            if fd:
                yield fd


def terraform_findings(f: SourceFile) -> Iterator[Finding]:
    for i, line in enumerate(f.lines(), 1):
        s = line.strip()
        if s.startswith(("#", "//")):
            continue
        if re.search(
            r"(?:cidr_blocks|ipv6_cidr_blocks|source_ranges|source_address_prefix|cidr_ip)\s*=\s*\[?\s*\"(?:0\.0\.0\.0/0|::/0|\*)\"",
            s,
        ):
            fd = _f(TF_OPEN, f, i, "Ingress is allowed from any address.", line)
            if fd:
                yield fd
        if re.search(
            r"\bacl\s*=\s*\"public-read(?:-write)?\"|block_public_(?:acls|policy)\s*=\s*false|public_network_access_enabled\s*=\s*true|allow_blob_public_access\s*=\s*true",
            s,
        ):
            fd = _f(TF_PUBLIC, f, i, "Storage or a service is open to the public.", line)
            if fd:
                yield fd
        if re.search(r"\b(?:storage_encrypted|encrypted|enable_encryption|encryption_enabled)\s*=\s*false", s):
            fd = _f(TF_ENC, f, i, "Data is stored unencrypted.", line)
            if fd:
                yield fd
        if re.search(
            r"\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]|\"Resource\"\s*:\s*\"\*\"[^\n]*\"Effect\"\s*:\s*\"Allow\"",
            s,
        ):
            fd = _f(TF_IAM, f, i, "A policy allows every action or resource.", line, confidence="medium")
            if fd:
                yield fd
        m = re.search(r"\b(?:password|secret|access_key|secret_key|token|api_key)\s*=\s*\"([^\"$]{6,})\"", s)
        if m and not re.search(r"(?i)change|example|dummy|placeholder", m.group(1)):
            fd = _f(
                TF_SECRET, f, i, "A secret literal is set in infrastructure code.", line.replace(m.group(1), "****")
            )
            if fd:
                yield fd


def misc_findings(f: SourceFile) -> Iterator[Finding]:
    name = f.path.name
    if name in (
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pypirc",
        "pip.conf",
        ".netrc",
        ".git-credentials",
        ".docker/config.json",
    ):
        for i, line in enumerate(f.lines(), 1):
            m = re.search(r"(?i)(?:_authToken|npmAuthToken|_auth|password|token)\s*[=:]\s*[\"']?([^\s\"'$]{8,})", line)
            if m and not m.group(1).startswith("${"):
                fd = _f(NPMRC, f, i, f"A registry credential is stored in {name}.", line.replace(m.group(1), "****"))
                if fd:
                    yield fd
    if name.endswith(".conf") or name in ("nginx.conf", "httpd.conf", ".htaccess", "apache2.conf"):
        for i, line in enumerate(f.lines(), 1):
            s = line.strip()
            if re.match(r"^(?:autoindex\s+on|Options\s+[^#]*\+?Indexes)\b", s) and "-Indexes" not in s:
                fd = _f(NGINX_AUTOINDEX, f, i, "The server lists directory contents.", line)
                if fd:
                    yield fd
            if (
                re.match(r"^(?:ssl_protocols|SSLProtocol)\b", s)
                and re.search(r"\b(?:SSLv2|SSLv3|TLSv1(?:\.1)?)(?!\.[23])\b", s)
                and "-TLSv1" not in s
            ):
                fd = _f(TLS_OLD, f, i, "SSLv3, TLS 1.0 or TLS 1.1 is enabled.", line)
                if fd:
                    yield fd


PATTERNS: list[PatternRule] = [
    pattern_rule("AW-CFG-004", "Django/Flask debug or insecure settings", "config", "medium", ("Python",),
                 r"^\s*(?:ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']\s*\]|SESSION_COOKIE_SECURE\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|SECURE_SSL_REDIRECT\s*=\s*False)",
                 "A production security setting is disabled.", cwe="CWE-16", owasp=A05,
                 fix="Enable secure cookies and SSL redirect, and list allowed hosts explicitly.", files=r"settings"),
    pattern_rule("AW-CFG-005", "CSRF protection disabled", "config", "high", ("Python", "JavaScript", "TypeScript", "Ruby", "PHP", "Java"),
                 r"@csrf_exempt|csrf\s*\(\s*\{\s*ignoreMethods|protect_from_forgery\s+with:\s*:null_session|skip_before_action\s+:verify_authenticity_token|\.csrf\(\)\.disable\(\)|WTF_CSRF_ENABLED\s*=\s*False",  # auditwright: ignore
                 "Cross-site request forgery protection is turned off for at least one route.", cwe="CWE-352", owasp=A01,
                 fix="Keep CSRF protection on for cookie-authenticated, state-changing routes."),
]  # fmt: skip


def analyze(files: list[SourceFile]) -> Iterator[Finding]:
    for f in files:
        if _is_workflow(f):
            yield from workflow_findings(f)
        elif f.language == "Dockerfile":
            yield from dockerfile_findings(f)
        elif f.language == "YAML":
            yield from manifest_findings(f)
        elif f.language == "Terraform" or f.path.suffix == ".tfvars":
            yield from terraform_findings(f)
        yield from misc_findings(f)
