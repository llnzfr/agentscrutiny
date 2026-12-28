"""Command-line interface for agentscrutiny."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import WATERMARK, __version__
from .baseline import BaselineError, load_baseline, write_baseline
from .checks import ScanResult, run_checks
from .harden import HardenError, write_hardening
from .models import RULES, SEVERITY_ORDER, SEVERITIES
from .report import build_report, to_html, to_json, to_markdown, to_sarif, to_text

FORMATS = ("text", "json", "markdown", "html", "sarif")
FAIL_LEVELS = ("none", "low", "medium", "high", "critical")


def _write(text: str, out: str | None) -> None:
    if out is None or out == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    target = Path(out)
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def _scan(args: argparse.Namespace, *, apply_baseline: bool = True) -> ScanResult:
    path = Path(args.path)
    if not path.exists():
        raise ValueError(f"scan path not found: {args.path}")
    if not path.is_dir():
        raise ValueError(f"scan path is not a directory: {args.path}")
    baseline_set = None
    if apply_baseline and getattr(args, "baseline", None):
        baseline_set = load_baseline(args.baseline)
    return run_checks(
        path,
        ignore_patterns=getattr(args, "ignore", None) or [],
        baseline=baseline_set,
        min_severity=getattr(args, "min_severity", "low") or "low",
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    result = _scan(args)
    report = build_report(result)
    renderer = {
        "text": to_text,
        "json": to_json,
        "markdown": to_markdown,
        "html": to_html,
        "sarif": to_sarif,
    }[args.format]
    _write(renderer(report), args.out)
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    result = _scan(args, apply_baseline=False)
    out = args.out or ".agentscrutiny-baseline.json"
    count = write_baseline(out, result.findings, root=result.root)
    print(f"agentscrutiny: wrote {out} with {count} fingerprint(s) from {len(result.findings)} finding(s)")
    return 0


def _cmd_harden(args: argparse.Namespace) -> int:
    result = _scan(args, apply_baseline=False)
    report = build_report(result)
    out_dir = Path(args.out) if args.out else (Path(args.path) / ".agentscrutiny")
    written = write_hardening(report, out_dir, force=args.force)
    print(f"agentscrutiny: wrote {len(written)} starter file(s) in {out_dir}")
    for path in written:
        print(f"  {path}")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = [RULES[k] for k in sorted(RULES)]
    if args.json:
        payload = {
            "tool": "agentscrutiny",
            "version": __version__,
            "watermark": WATERMARK,
            "rules": [
                {
                    "id": r.id,
                    "title": r.title,
                    "weight": r.weight,
                    "category": r.category,
                    "description": r.description,
                    "remediation": r.remediation,
                }
                for r in rules
            ],
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 0
    print(f"agentscrutiny {__version__} rules ({len(rules)})")
    for r in rules:
        print(f"  {r.id}  +{r.weight:<2}  {r.title}")
        print(f"         {r.description}")
        print(f"         fix: {r.remediation}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentscrutiny",
        description="Scan repositories for AI agent attack surface and generate starter guardrails.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__} ({WATERMARK})")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="scan a repository")
    p.add_argument("path", nargs="?", default=".", help="repository directory (default: .)")
    p.add_argument("--format", choices=FORMATS, default="text", help="output format (default: text)")
    p.add_argument("--out", metavar="FILE", help="write output to FILE (or - for stdout)")
    p.add_argument("--fail-on", choices=FAIL_LEVELS, default="none",
                   help="exit 1 when a finding reaches this severity (default: none)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="hide findings below this severity (default: low)")
    p.add_argument("--ignore", action="append", metavar="GLOB",
                   help="ignore a path glob (repeatable)")
    p.add_argument("--baseline", metavar="FILE",
                   help="suppress findings whose fingerprints are in this baseline file")
    p.set_defaults(func=_cmd_scan)

    p = sub.add_parser("baseline", help="write accepted findings to a baseline file")
    p.add_argument("path", nargs="?", default=".", help="repository directory (default: .)")
    p.add_argument("--out", default=".agentscrutiny-baseline.json", help="baseline output file")
    p.add_argument("--ignore", action="append", metavar="GLOB", help="ignore a path glob (repeatable)")
    p.set_defaults(func=_cmd_baseline, min_severity="low", baseline=None)

    p = sub.add_parser("harden", help="generate starter guardrail files")
    p.add_argument("path", nargs="?", default=".", help="repository directory (default: .)")
    p.add_argument("--out", metavar="DIR", help="output directory (default: PATH/.agentscrutiny)")
    p.add_argument("--ignore", action="append", metavar="GLOB", help="ignore a path glob (repeatable)")
    p.add_argument("--force", action="store_true", help="overwrite existing generated files")
    p.set_defaults(func=_cmd_harden, min_severity="low", baseline=None)

    p = sub.add_parser("rules", help="list scan rules")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(func=_cmd_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (BaselineError, HardenError, ValueError, OSError, UnicodeError) as exc:
        print(f"agentscrutiny: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
