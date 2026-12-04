"""Project file discovery.

Honours ``.gitignore`` files (a self-contained implementation of the common
syntax: globs, ``**``, anchoring, directory-only patterns and negation), skips
vendored and generated trees, never follows symlinks out of the project, and
refuses binary or oversized files. Everything downstream reads files only
through :class:`Project`, so these limits apply everywhere.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 200_000

DEFAULT_EXCLUDES = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", ".env.d", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", ".nox", "dist", "build", "target", ".next", ".nuxt", ".svelte-kit",
    "coverage", ".gradle", ".idea", ".vscode", "vendor", "bower_components", ".terraform", ".serverless",
    "Pods", "DerivedData", ".dart_tool", ".pub-cache", "site-packages", ".cache", ".auditwright",
}  # fmt: skip

LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin",
    ".cs": "C#", ".rs": "Rust", ".swift": "Swift", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++",
    ".hpp": "C++", ".scala": "Scala", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell",
    ".dart": "Dart", ".lua": "Lua", ".r": "R", ".sql": "SQL", ".vue": "Vue", ".svelte": "Svelte",
    ".html": "HTML", ".htm": "HTML", ".tf": "Terraform", ".yml": "YAML", ".yaml": "YAML", ".json": "JSON",
    ".toml": "TOML", ".xml": "XML", ".md": "Markdown", ".ex": "Elixir", ".exs": "Elixir",
}  # fmt: skip

CODE_LANGUAGES = {
    "Python", "JavaScript", "TypeScript", "Go", "Ruby", "PHP", "Java", "Kotlin", "C#", "Rust", "Swift", "C",
    "C++", "Scala", "Shell", "PowerShell", "Dart", "Lua", "Vue", "Svelte", "Elixir",
}  # fmt: skip


@dataclass
class SourceFile:
    path: Path
    rel: str
    size: int
    language: str = ""
    _text: str | None = field(default=None, repr=False)

    def text(self) -> str:
        if self._text is None:
            try:
                raw = self.path.read_bytes()[:MAX_FILE_BYTES]
            except OSError:
                raw = b""
            self._text = raw.decode("utf-8", "replace")
        return self._text

    def lines(self) -> list[str]:
        return self.text().splitlines()


# -- .gitignore -------------------------------------------------------------------------


@lru_cache(maxsize=4096)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i : i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern[i : i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = pattern[i + 1 : j].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = j
        elif c == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 1
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


@dataclass(frozen=True)
class IgnoreRule:
    base: str  # directory (relative, posix, "" for root) the .gitignore lives in
    pattern: str
    negate: bool
    dir_only: bool
    anchored: bool

    def matches(self, rel: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        if self.base:
            if not rel.startswith(self.base + "/"):
                return False
            rel = rel[len(self.base) + 1 :]
        rx = _glob_to_regex(self.pattern)
        if self.anchored:
            return bool(rx.match(rel))
        return bool(rx.match(rel.rsplit("/", 1)[-1])) or bool(rx.match(rel))


def parse_gitignore(text: str, base: str) -> list[IgnoreRule]:
    rules = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        if negate:
            line = line[1:]
        if line.startswith("\\"):
            line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/")
        anchored = "/" in line
        line = line.lstrip("/")
        if line:
            rules.append(IgnoreRule(base, line, negate, dir_only, anchored))
    return rules


def is_ignored(rules: list[IgnoreRule], rel: str, is_dir: bool) -> bool:
    ignored = False
    for r in rules:
        if r.matches(rel, is_dir):
            ignored = not r.negate
    return ignored


# -- walking ------------------------------------------------------------------------------


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return True
    return b"\0" in head


class Project:
    """A scanned project: its root and the files that are in scope."""

    def __init__(
        self,
        root: Path,
        *,
        exclude: list[str] | None = None,
        include_ignored: bool = False,
        max_file_bytes: int = MAX_FILE_BYTES,
    ) -> None:
        self.root = root.resolve()
        self.exclude = [e.strip("/") for e in (exclude or []) if e.strip("/")]
        self.include_ignored = include_ignored
        self.max_file_bytes = max_file_bytes
        self.skipped: dict[str, int] = {"ignored": 0, "binary": 0, "too_large": 0, "symlink": 0}
        self._files: list[SourceFile] | None = None

    def files(self) -> list[SourceFile]:
        if self._files is None:
            self._files = list(self._walk())
        return self._files

    def by_name(self, *names: str) -> list[SourceFile]:
        wanted = set(names)
        return [f for f in self.files() if f.path.name in wanted]

    def by_language(self, *langs: str) -> list[SourceFile]:
        wanted = set(langs)
        return [f for f in self.files() if f.language in wanted]

    def _excluded(self, rel: str) -> bool:
        return any(rel == e or rel.startswith(e + "/") or _glob_to_regex(e).match(rel) for e in self.exclude)

    def _walk(self):
        rules: list[IgnoreRule] = []
        count = 0
        stack: list[tuple[Path, str, list[IgnoreRule]]] = [(self.root, "", rules)]
        while stack:
            directory, rel_dir, inherited = stack.pop()
            local = list(inherited)
            gi = directory / ".gitignore"
            if not self.include_ignored and gi.is_file() and not gi.is_symlink():
                try:
                    local += parse_gitignore(gi.read_text("utf-8", "replace")[:200_000], rel_dir)
                except OSError:
                    pass
            try:
                entries = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError:
                continue
            subdirs = []
            for entry in entries:
                rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                if entry.is_symlink():
                    self.skipped["symlink"] += 1
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                if is_dir and entry.name in DEFAULT_EXCLUDES:
                    continue
                if self._excluded(rel) or (not self.include_ignored and is_ignored(local, rel, is_dir)):
                    self.skipped["ignored"] += 1
                    continue
                if is_dir:
                    subdirs.append((Path(entry.path), rel, local))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
                if size > self.max_file_bytes:
                    self.skipped["too_large"] += 1
                    continue
                path = Path(entry.path)
                if _looks_binary(path):
                    self.skipped["binary"] += 1
                    continue
                count += 1
                if count > MAX_FILES:
                    return
                ext = path.suffix.lower()
                lang = LANGUAGES.get(ext, "")
                name = path.name
                if name in ("Dockerfile", "Containerfile") or name.startswith("Dockerfile.") or ext == ".dockerfile":
                    lang = "Dockerfile"
                yield SourceFile(path, rel, size, lang)
            stack.extend(reversed(subdirs))
