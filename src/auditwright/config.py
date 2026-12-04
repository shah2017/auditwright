"""Project configuration (auditwright.json) and baselines.

Example ``auditwright.json``::

    {
      "exclude": ["fixtures/", "*.min.js"],
      "disable": ["AW-PQ-001"],
      "severity": {"AW-GHA-005": "info"},
      "ignore": [{"rule": "AW-PY-004", "path": "scripts/", "reason": "admin-only tooling"}],
      "fail_on": "high",
      "baseline": ".auditwright-baseline.json"
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._util import atomic_write, utc_now
from .model import RANK, Finding

CONFIG_NAME = "auditwright.json"


class ConfigError(Exception):
    pass


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    severity: dict[str, str] = field(default_factory=dict)
    ignore: list[dict[str, str]] = field(default_factory=list)
    fail_on: str = "high"
    baseline: str = ""

    @classmethod
    def load(cls, root: Path, explicit: str | None = None) -> Config:
        path = Path(explicit) if explicit else root / CONFIG_NAME
        if not path.is_file():
            if explicit:
                raise ConfigError(f"config file not found: {path}")
            return cls()
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read {path.name}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{path.name} must contain a JSON object")
        cfg = cls(
            exclude=[str(x) for x in data.get("exclude", [])],
            disable=[str(x) for x in data.get("disable", [])],
            severity={str(k): str(v) for k, v in (data.get("severity") or {}).items()},
            ignore=[x for x in data.get("ignore", []) if isinstance(x, dict)],
            fail_on=str(data.get("fail_on", "high")),
            baseline=str(data.get("baseline", "")),
        )
        for sev in [cfg.fail_on, *cfg.severity.values()]:
            if sev not in RANK:
                raise ConfigError(f"unknown severity {sev!r} in {path.name}")
        return cfg

    def apply(self, findings: list[Finding]) -> tuple[list[Finding], int]:
        kept, dropped = [], 0
        for f in findings:
            if any(f.rule_id == d or f.rule_id.startswith(d.rstrip("*")) and d.endswith("*") for d in self.disable):
                dropped += 1
                continue
            if any(
                (not ig.get("rule") or ig["rule"] == f.rule_id)
                and (not ig.get("path") or f.file.replace("\\", "/").startswith(ig["path"]))
                and (not ig.get("fingerprint") or ig["fingerprint"] == f.fingerprint)
                for ig in self.ignore
            ):
                dropped += 1
                continue
            if f.rule_id in self.severity:
                f.severity = self.severity[f.rule_id]
            kept.append(f)
        return kept, dropped


def load_baseline(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return set()
    return {str(x["fingerprint"]) for x in data.get("findings", []) if isinstance(x, dict) and "fingerprint" in x}


def write_baseline(path: Path, findings: list[Finding]) -> None:
    doc: dict[str, Any] = {
        "created": utc_now(),
        "note": "Findings accepted at this point; auditwright reports only new ones when this baseline is used.",
        "findings": [
            {"fingerprint": f.fingerprint, "rule": f.rule_id, "file": f.file, "title": f.title}
            for f in sorted(findings, key=lambda f: (f.file, f.rule_id, f.fingerprint))
        ],
    }
    atomic_write(path, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
