"""Command-line interface for sentri."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import ScanResult, scan

BANNER = "sentri"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentri",
        description="Fast, zero-config security linter: finds hardcoded secrets and dangerous code patterns.",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="Directory to scan (default: current directory)")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--min-severity", choices=["high", "medium", "low"], default="medium",
                        help="Fail (exit 1) only if findings at or above this severity exist")
    parser.add_argument("--max-findings", type=int, default=200,
                        help="Stop reporting after this many findings")
    parser.add_argument("--quiet", action="store_true",
                        help="Print nothing on success")
    parser.add_argument("--version", action="version", version=f"{BANNER} {__version__}")
    return parser


def render_text(result: ScanResult, max_findings: int) -> str:
    lines: list[str] = []
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(f"sentri: scanned {result.files_scanned} file(s) in {Path(result.root).name}/")
    lines.append(
        f"sentri: {counts['high']} high, {counts['medium']} medium, {counts['low']} low finding(s)"
    )
    if not result.findings:
        lines.append("sentri: clean.")
        return "\n".join(lines)
    for f in result.findings[:max_findings]:
        lines.append(
            f"[{f.severity.upper():6}] {f.path}:{f.line}:{f.column} {f.rule_id} - {f.description}"
        )
        lines.append(f"         match: {f.snippet}")
        lines.append(f"         fix:   {f.remediation}")
    remaining = len(result.findings) - max_findings
    if remaining > 0:
        lines.append(f"sentri: ...and {remaining} more finding(s) (raise --max-findings to see them)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"sentri: error: path not found: {target}", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"sentri: error: not a directory: {target}", file=sys.stderr)
        return 2

    result = scan(str(target))
    findings = result.filtered(args.min_severity)

    if args.format == "json":
        payload = {
            "root": result.root,
            "files_scanned": result.files_scanned,
            "findings": [f.as_dict() for f in findings],
            "counts": {
                s: sum(1 for f in result.findings if f.severity == s)
                for s in ("high", "medium", "low")
            },
        }
        print(json.dumps(payload, indent=2))
    elif not (args.quiet and not findings):
        print(render_text(result, args.max_findings))

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
