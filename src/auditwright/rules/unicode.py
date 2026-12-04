"""Hidden and deceptive characters.

* Bidirectional controls ("Trojan Source", CVE-2021-42574): code that renders
  differently from how the compiler reads it.
* Unicode tag characters (U+E0000 block) and variation-selector runs: invisible
  text used to smuggle instructions to language models ("ASCII smuggling").
* Zero-width characters inside code or agent instruction files.
* Identifiers that mix Latin with Cyrillic or Greek look-alike letters
  (CVE-2021-42694 homoglyph attacks).

Characters are built from code points so this file itself contains none of them.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..model import Finding, RuleMeta
from ..walk import CODE_LANGUAGES, SourceFile
from .base import register, suppressed

A03 = "A03:2021 Injection"
LLM01 = "LLM01:2025 Prompt Injection"

BIDI = register(RuleMeta("AW-UNI-001", "Bidirectional control character (Trojan Source)", "unicode", "high", "CWE-1007", A03,
                         "Remove the character; code must read the same in an editor as it does to the compiler."))  # fmt: skip
TAGS = register(RuleMeta("AW-UNI-002", "Invisible Unicode tag characters (hidden prompt)", "ai", "high", "CWE-1427", LLM01,
                         "Delete the hidden text and treat the file as hostile until reviewed; strip tag characters from model inputs."))  # fmt: skip
ZW = register(RuleMeta("AW-UNI-003", "Zero-width character", "unicode", "medium", "CWE-1007", A03,
                       "Remove invisible characters from code and instruction files."))  # fmt: skip
HOMO = register(RuleMeta("AW-UNI-004", "Identifier mixes scripts (homoglyph)", "unicode", "high", "CWE-1007", A03,
                         "Rename the identifier using a single script."))  # fmt: skip
VARSEL = register(RuleMeta("AW-UNI-005", "Hidden data in variation selectors", "ai", "high", "CWE-1427", LLM01,
                           "Remove the run of variation selectors; it encodes invisible bytes."))  # fmt: skip

_BIDI_CHARS = "".join(chr(c) for c in [*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
_ZW_CHARS = "".join(chr(c) for c in (0x200B, 0x200C, 0x200D, 0x2060, 0x180E, 0x00AD))
_RX_BIDI = re.compile(f"[{_BIDI_CHARS}]")
_RX_TAGS = re.compile(f"[{chr(0xE0000)}-{chr(0xE007F)}]+")
_RX_ZW = re.compile(f"[{_ZW_CHARS}]")
_RX_VARSEL = re.compile(f"[{chr(0xFE00)}-{chr(0xFE0F)}{chr(0xE0100)}-{chr(0xE01EF)}]{{4,}}")
_RX_IDENT = re.compile(r"[^\W\d]\w*")
_FEFF = chr(0xFEFF)

AGENT_FILES = re.compile(
    r"(?i)(^|/)(?:AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|\.clinerules|"
    r"SKILL\.md|prompts?/|\.cursor/rules/|\.github/instructions/|rules/[^/]+\.mdc?$)"
)


def _script(ch: str) -> str:
    o = ord(ch)
    if 0x0041 <= o <= 0x024F:
        return "Latin"
    if 0x0370 <= o <= 0x03FF:
        return "Greek"
    if 0x0400 <= o <= 0x052F:
        return "Cyrillic"
    return ""


def _decode_tags(s: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def analyze(files: list[SourceFile]) -> Iterator[Finding]:  # noqa: C901 - one pass per line
    for f in files:
        is_code = f.language in CODE_LANGUAGES
        is_agent = bool(AGENT_FILES.search(f.rel))
        text = f.text()
        if not (_RX_BIDI.search(text) or _RX_TAGS.search(text) or _RX_ZW.search(text) or _RX_VARSEL.search(text)
                or (is_code and any(ord(c) > 0x7F for c in text))):  # fmt: skip
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if suppressed(line, "AW-UNI"):
                continue
            visible = line.replace(_FEFF, "")
            m = _RX_TAGS.search(visible)
            if m:
                hidden = _decode_tags(m.group(0))
                yield Finding.from_rule(
                    TAGS, f"{len(m.group(0))} invisible tag characters spell out: {hidden[:160]!r}",
                    file=f.rel, line=i, column=m.start() + 1, snippet=_visible(visible), confidence="high",
                )  # fmt: skip
            m = _RX_VARSEL.search(visible)
            if m:
                yield Finding.from_rule(
                    VARSEL, f"A run of {len(m.group(0))} variation selectors can carry hidden bytes.",
                    file=f.rel, line=i, column=m.start() + 1, snippet=_visible(visible),
                )  # fmt: skip
            if (is_code or is_agent) and _RX_BIDI.search(visible):
                yield Finding.from_rule(
                    BIDI, "A bidirectional override changes how this line is displayed.", file=f.rel, line=i,
                    snippet=_visible(visible), confidence="high",
                    severity="high" if is_code else "medium",
                )  # fmt: skip
            if (is_code or is_agent) and _RX_ZW.search(visible):
                yield Finding.from_rule(
                    ZW, "An invisible zero-width character is present.", file=f.rel, line=i,
                    snippet=_visible(visible), confidence="medium",
                )  # fmt: skip
            if is_code and any(ord(c) > 0x7F for c in visible):
                for ident in _RX_IDENT.findall(visible):
                    scripts = {_script(c) for c in ident if c.isalpha()} - {""}
                    if len(scripts) > 1 and "Latin" in scripts:
                        yield Finding.from_rule(
                            HOMO, f"'{_visible(ident)}' mixes {' and '.join(sorted(scripts))} letters.",
                            file=f.rel, line=i, snippet=_visible(visible), confidence="high",
                        )  # fmt: skip
                        break


def _visible(s: str) -> str:
    """Render invisible characters as <U+XXXX> so reports show them."""
    out = []
    for c in s[:300]:
        o = ord(c)
        if (
            c in _BIDI_CHARS
            or c in _ZW_CHARS
            or 0xE0000 <= o <= 0xE007F
            or 0xFE00 <= o <= 0xFE0F
            or 0xE0100 <= o <= 0xE01EF
        ):
            out.append(f"<U+{o:04X}>")
        else:
            out.append(c)
    return "".join(out)[:400]
