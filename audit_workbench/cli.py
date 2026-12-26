"""Command line interface.

Examples:
    python3 audit.py scan examples/demo-vault
    python3 audit.py scan /path/to/foundry-project --out audit-output
    python3 audit.py check src/Vault.sol --fail-on-findings
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .checklist import build_checklist
from .detectors import run_detectors
from .maps import external_call_map, funds_map, permission_map
from .report import findings_markdown, maps_markdown, write_reports
from .scanner import scan_project


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", help="Foundry project directory or a single .sol file")
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="also scan test/ and script/ directories",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sol-audit-workbench",
        description=(
            "Audit triage workbench for Foundry projects: inventory, "
            "permission/funds/external-call maps, evidence-backed "
            "hypotheses, a feature-driven checklist, and a report draft. "
            "It never assigns severity on its own."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="full scan; writes working papers to --out")
    _add_common(scan)
    scan.add_argument("--out", default="audit-output", help="output directory (default: audit-output)")

    check = sub.add_parser("check", help="run detectors only and print findings")
    _add_common(check)
    check.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit with status 1 when any detector fires (for CI)",
    )

    maps = sub.add_parser("map", help="print the three audit maps only")
    _add_common(maps)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.target).expanduser()
    if not target.exists():
        print(f"error: target does not exist: {target}", file=sys.stderr)
        return 2

    sources = scan_project(target, include_tests=args.include_tests)
    if not sources:
        print(f"error: no .sol files found under {target}", file=sys.stderr)
        return 2

    if args.command == "map":
        print(
            maps_markdown(
                permission_map(sources), funds_map(sources), external_call_map(sources)
            )
        )
        return 0

    findings = run_detectors(sources)
    if args.command == "check":
        print(findings_markdown(findings))
        return 1 if (args.fail_on_findings and findings) else 0

    # scan
    checklist = build_checklist(sources)
    written = write_reports(
        Path(args.out),
        sources,
        permission_map(sources),
        funds_map(sources),
        external_call_map(sources),
        findings,
        checklist,
    )
    counts = Counter(f.detector for f in findings)
    print(f"Scanned {len(sources)} Solidity file(s) under {target}")
    print(f"Findings awaiting verification: {len(findings)}")
    for name, count in sorted(counts.items()):
        print(f"  {name}: {count}")
    print(f"Checklist items: {len(checklist)}")
    print("Wrote:")
    for path in written:
        print(f"  {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
