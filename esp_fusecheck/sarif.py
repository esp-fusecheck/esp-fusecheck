"""SARIF 2.1.0 output (standard library only)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from .rules import Finding

_LEVELS = {"ERROR": "error", "WARN": "warning", "INFO": "note"}
_LINE_SUFFIX = re.compile(r":(\d+)$")


def _location(source: str, root: Path) -> dict[str, Any]:
    line = 1
    match = _LINE_SUFFIX.search(source)
    if match:
        line = int(match.group(1))
        source = source[: match.start()]

    path = Path(source).resolve()
    artifact: dict[str, str]
    try:
        artifact = {
            "uri": quote(path.relative_to(root).as_posix()),
            "uriBaseId": "%SRCROOT%",
        }
    except ValueError:
        # Outside the repo: keep the finding, but don't leak the full local path.
        artifact = {"uri": quote(path.name)}
    return {
        "physicalLocation": {
            "artifactLocation": artifact,
            "region": {"startLine": line},
        }
    }


def to_sarif(findings: list[Finding], root: Path | None = None) -> dict[str, Any]:
    """Build a SARIF log. `root` defaults to $GITHUB_WORKSPACE, then the cwd."""
    root = (root or Path(os.environ.get("GITHUB_WORKSPACE") or Path.cwd())).resolve()
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules.setdefault(
            f.rule_id,
            {"id": f.rule_id, "help": {"text": f.remediation}},
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVELS[f.severity],
                "message": {"text": f"{f.message} Fix: {f.remediation}"},
                "locations": [_location(f.source, root)],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "esp-fusecheck",
                        "version": __version__,
                        "informationUri": "https://github.com/esp-fusecheck/esp-fusecheck",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
