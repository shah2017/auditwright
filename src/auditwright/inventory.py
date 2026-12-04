"""Project overview: languages, frameworks, tooling and existing security controls."""

from __future__ import annotations

import re
from typing import Any

from .walk import CODE_LANGUAGES, Project

FRAMEWORKS = {
    "Django": r"\bdjango\b", "Flask": r"\bflask\b", "FastAPI": r"\bfastapi\b", "Starlette": r"\bstarlette\b",
    "Express": r"\"express\"", "Next.js": r"\"next\"", "React": r"\"react\"", "Vue": r"\"vue\"",
    "Svelte": r"\"svelte\"", "Angular": r"\"@angular/core\"", "NestJS": r"\"@nestjs/core\"", "Koa": r"\"koa\"",
    "Fastify": r"\"fastify\"", "Spring": r"spring-boot|org\.springframework", "Rails": r"\brails\b",
    "Laravel": r"laravel/framework", "Gin": r"gin-gonic/gin", "Echo": r"labstack/echo", "Fiber": r"gofiber/fiber",
    "ASP.NET": r"Microsoft\.AspNetCore", "Phoenix": r":phoenix", "Actix": r"actix-web", "Axum": r"\baxum\b",
}  # fmt: skip
AI_SDKS = {
    "OpenAI SDK": r"\bopenai\b", "LangChain": r"langchain", "LlamaIndex": r"llama[_-]index", "Hugging Face": r"transformers|huggingface",
    "Vercel AI SDK": r"\"ai\"\s*:|@ai-sdk/", "Google GenAI": r"google[.-]generativeai|google-genai|@google/genai",
    "Mistral": r"mistralai", "Cohere": r"\bcohere\b", "Ollama": r"\bollama\b", "LiteLLM": r"litellm",
    "MCP": r"@modelcontextprotocol|\bmcp\b", "CrewAI": r"crewai", "AutoGen": r"autogen", "DSPy": r"\bdspy\b",
}  # fmt: skip
MANIFESTS = (
    "requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "package.json", "go.mod", "Cargo.toml", "Gemfile",
    "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config", "mix.exs", "pubspec.yaml",
)  # fmt: skip


def build(project: Project) -> dict[str, Any]:
    langs: dict[str, dict[str, int]] = {}
    manifest_text = []
    names = set()
    rels = []
    for f in project.files():
        names.add(f.path.name)
        rels.append(f.rel)
        if f.language:
            entry = langs.setdefault(f.language, {"files": 0, "lines": 0})
            entry["files"] += 1
            if f.language in CODE_LANGUAGES or f.language in ("HTML", "SQL", "Terraform", "Dockerfile"):
                entry["lines"] += f.text().count("\n") + 1
        if f.path.name in MANIFESTS or f.path.name.endswith(".csproj"):
            manifest_text.append(f.text()[:200_000])
    blob = "\n".join(manifest_text)
    tests = []
    if "pytest" in blob or any(re.search(r"(^|/)(test_[^/]+|[^/]+_test)\.py$", r) for r in rels):
        tests.append("pytest")
    for name, pat in (("jest", r"\"jest\""), ("vitest", r"\"vitest\""), ("mocha", r"\"mocha\""), ("playwright", r"@playwright/test"),
                      ("cypress", r"\"cypress\""), ("rspec", r"rspec"), ("phpunit", r"phpunit"), ("junit", r"junit")):  # fmt: skip
        if re.search(pat, blob):
            tests.append(name)
    if "go.mod" in names and any(r.endswith("_test.go") for r in rels):
        tests.append("go test")
    if "Cargo.toml" in names:
        tests.append("cargo test")
    ci = [n for n, cond in (
        ("GitHub Actions", any(r.startswith(".github/workflows/") for r in rels)),
        ("GitLab CI", ".gitlab-ci.yml" in names), ("CircleCI", any(r.startswith(".circleci/") for r in rels)),
        ("Azure Pipelines", "azure-pipelines.yml" in names), ("Jenkins", "Jenkinsfile" in names),
        ("Bitbucket Pipelines", "bitbucket-pipelines.yml" in names),
    ) if cond]  # fmt: skip
    controls = {
        "security_policy": any(r.lower() in ("security.md", ".github/security.md", "docs/security.md") for r in rels),
        "dependabot": ".github/dependabot.yml" in rels or ".github/dependabot.yaml" in rels,
        "renovate": any(n in names for n in ("renovate.json", ".renovaterc", ".renovaterc.json")),
        "codeql": any("codeql" in r for r in rels if r.startswith(".github/workflows/")),
        "pre_commit": ".pre-commit-config.yaml" in names,
        "lockfiles": sorted(n for n in names if n.endswith((".lock", "-lock.json", "-lock.yaml")) or n == "go.sum"),
        "gitignore": ".gitignore" in names,
        "codeowners": any(r.endswith("CODEOWNERS") for r in rels),
        "license": any(n.upper().startswith(("LICENSE", "LICENCE", "COPYING")) for n in names),
    }
    return {
        "files_scanned": len(rels),
        "skipped": dict(project.skipped),
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1]["lines"])),
        "frameworks": sorted(k for k, p in FRAMEWORKS.items() if re.search(p, blob)),
        "ai_sdks": sorted(k for k, p in AI_SDKS.items() if re.search(p, blob)),
        "package_managers": sorted({m for m in MANIFESTS if m in names}),
        "test_frameworks": tests,
        "ci": ci,
        "containers": sorted(
            {"Dockerfile" for r in rels if r.endswith("Dockerfile") or "/Dockerfile" in r}
            | {"docker-compose" for n in names if n.startswith(("docker-compose", "compose."))}
        ),  # fmt: skip
        "iac": sorted(
            {"Terraform" for r in rels if r.endswith(".tf")}
            | {"Kubernetes" for f in project.by_language("YAML") if "apiVersion:" in f.text()[:4000]}
        ),  # fmt: skip
        "controls": controls,
    }
