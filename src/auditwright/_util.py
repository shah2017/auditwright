"""Small helpers shared across modules."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

_CONTROL = re.compile("[" + "".join(chr(c) for c in [*range(0, 9), *range(11, 32), *range(127, 160)]) + "]")


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def safe_term(value: object, limit: int = 300) -> str:
    """Neutralise control characters before printing text that came from scanned files.

    A scanned file could otherwise embed terminal escape sequences that rewrite
    or hide lines of the report in the operator's terminal.
    """
    text = str(value).replace("\n", " ").replace("\r", " ")
    text = _CONTROL.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    return truncate(text, limit)


def truncate(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    return text[:limit] + "..."


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def redact(secret: str) -> str:
    """Show just enough of a secret to recognise it, never enough to use it."""
    if len(secret) <= 8:
        return "*" * len(secret)
    keep = 4 if len(secret) >= 16 else 2
    return f"{secret[:keep]}{'*' * min(12, len(secret) - keep - 2)}{secret[-2:]}"
