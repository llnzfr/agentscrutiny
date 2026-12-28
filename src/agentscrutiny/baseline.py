"""Accepted-finding baselines for agentscrutiny."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from . import WATERMARK, __version__
from .models import Finding

BASELINE_VERSION = 1


class BaselineError(ValueError):
    pass


def build_baseline(findings: Iterable[Finding], root: str = "") -> dict:
    fingerprints = sorted({f.fingerprint for f in findings})
    return {
        "tool": "agentscrutiny",
        "version": __version__,
        "watermark": WATERMARK,
        "baseline_version": BASELINE_VERSION,
        "root": root,
        "fingerprints": fingerprints,
    }


def write_baseline(path: str | Path, findings: Iterable[Finding], root: str = "") -> int:
    data = build_baseline(findings, root)
    target = Path(path)
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return len(data["fingerprints"])


def load_baseline(path: str | Path) -> set[str]:
    target = Path(path)
    if not target.is_file():
        raise BaselineError(f"baseline file not found: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {target}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BaselineError(f"invalid JSON in baseline {target}: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise BaselineError("baseline must be a JSON object")
    if data.get("baseline_version") != BASELINE_VERSION:
        raise BaselineError(f"unsupported baseline_version: {data.get('baseline_version')!r}")
    fingerprints = data.get("fingerprints")
    if not isinstance(fingerprints, list) or not all(isinstance(x, str) and x for x in fingerprints):
        raise BaselineError("baseline fingerprints must be a list of non-empty strings")
    return set(fingerprints)
