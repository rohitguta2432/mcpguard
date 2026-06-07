"""MCPGuard CLI entry point.

Usage:
    python -m mcpguard.scan <target.json>
    python -m mcpguard.scan --dir evals/fixtures/

Exit codes:
    0 — no critical or high findings
    1 — one or more critical/high findings (CI gate)
    2 — usage / IO error
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .loader import load_dir, load_file
from .report import write as write_report
from .rules import run_all_checks
from .score import summary


def _scan_one(manifest: dict[str, Any], source: str, *, quiet: bool = False) -> tuple[bool, int]:
    """Scan one manifest; print findings; return (has_critical_high, finding_count)."""
    from typing import Any  # already imported at module level, but keep local import tidy
    findings = run_all_checks(manifest)
    stats = summary(findings)

    if not quiet:
        grade = stats["grade"]
        total = stats["total"]
        print(f"\n[MCPGuard] {source}")
        print(f"  Grade: {grade}  |  Findings: {total}  "
              f"(critical={stats['by_severity']['critical']} "
              f"high={stats['by_severity']['high']} "
              f"medium={stats['by_severity']['medium']} "
              f"low={stats['by_severity']['low']})")
        if findings:
            for f in findings:
                print(f"  [{f.severity.upper():8s}] {f.id} — tool: {f.tool}")
                print(f"             {f.evidence}")

    write_report(findings, source)
    return stats["has_critical_or_high"], len(findings)


# Needed for the function signature above
from typing import Any


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mcpguard.scan",
        description="MCPGuard — security scanner for MCP manifests.",
    )
    parser.add_argument("target", nargs="?", help="Path to a manifest JSON file")
    parser.add_argument("--dir", metavar="DIR", help="Scan all *.json files under this directory")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-finding output")
    args = parser.parse_args(argv)

    if not args.target and not args.dir:
        parser.print_help()
        return 2

    any_critical_high = False

    if args.dir:
        directory = Path(args.dir)
        if not directory.is_dir():
            print(f"Error: '{args.dir}' is not a directory.", file=sys.stderr)
            return 2
        pairs = load_dir(directory)
        if not pairs:
            print(f"No JSON files found under {args.dir}.")
            return 0
        for path, manifest in pairs:
            flag, _ = _scan_one(manifest, str(path), quiet=args.quiet)
            any_critical_high = any_critical_high or flag

    elif args.target:
        path = Path(args.target)
        if not path.exists():
            print(f"Error: '{args.target}' not found.", file=sys.stderr)
            return 2
        try:
            manifest = load_file(path)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        flag, _ = _scan_one(manifest, str(path), quiet=args.quiet)
        any_critical_high = any_critical_high or flag

    print()
    if any_critical_high:
        print("GATE FAILED — critical or high findings detected.")
        return 1
    print("GATE PASSED — no critical or high findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
