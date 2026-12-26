"""Markdown + JSON report writers.

Output is a set of working papers, not a verdict:

* ``00-inventory.md``  - what is in scope
* ``01-maps.md``       - permissions / funds / external calls
* ``02-findings.md``   - evidence-backed hypotheses awaiting verification
* ``03-checklist.md``  - feature-driven questions for the auditor
* ``04-report-draft.md`` - template for confirmed issues only
* ``findings.json`` / ``summary.json`` - machine-readable versions
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from . import __version__
from .checklist import ChecklistItem
from .maps import MapEntry
from .models import Finding, SourceFile


def _table(headers: list[str], rows: list[list[str]]) -> str:
    def esc(cell: str) -> str:
        return cell.replace("|", "\\|").replace("\n", " ")

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines.extend("| " + " | ".join(esc(c) for c in row) + " |" for row in rows)
    return "\n".join(lines)


def inventory_markdown(sources: list[SourceFile]) -> str:
    total_lines = sum(s.lines for s in sources)
    contracts = [c for s in sources for c in s.contracts]
    entry_points = [f for s in sources for f in s.functions if f.is_entry_point]
    out = [
        "# 00 - Project inventory",
        "",
        f"- Solidity files in scope: **{len(sources)}** ({total_lines} lines)",
        f"- Contracts / interfaces / libraries: **{len(contracts)}**",
        f"- External/public entry points: **{len(entry_points)}**",
        "",
        "## Files",
        "",
        _table(
            ["File", "Lines", "Pragma", "Contracts"],
            [
                [
                    s.path,
                    str(s.lines),
                    s.pragma or "-",
                    ", ".join(c.name for c in s.contracts) or "-",
                ]
                for s in sources
            ],
        ),
        "",
        "## Contracts and inheritance",
        "",
        _table(
            ["Contract", "Kind", "Location", "Inherits"],
            [
                [c.name, c.kind, f"{c.file}:{c.line}", ", ".join(c.inherits) or "-"]
                for c in contracts
            ],
        ),
        "",
        "> Scope note: vendored dependencies (`lib/`), build output (`out/`,",
        "> `cache/`), and tests are excluded by default. Confirm this matches",
        "> the agreed audit scope before relying on these working papers.",
        "",
    ]
    return "\n".join(out)


def _map_section(title: str, entries: list[MapEntry], empty: str) -> list[str]:
    lines = [f"## {title}", ""]
    if not entries:
        lines += [empty, ""]
        return lines
    lines += [
        _table(
            ["Location", "Detail", "Evidence"],
            [[f"{e.file}:{e.line}", e.detail, f"`{e.evidence}`"] for e in entries],
        ),
        "",
    ]
    return lines


def maps_markdown(
    permissions: list[MapEntry],
    funds: list[MapEntry],
    external_calls: list[MapEntry],
) -> str:
    lines = [
        "# 01 - Audit maps",
        "",
        "Read the three maps together: serious bugs usually sit where a",
        "permissionless entry point moves funds through an external call.",
        "",
    ]
    lines += _map_section(
        "Permission map (entry points and visible guards)",
        permissions,
        "_No external/public functions found._",
    )
    lines += _map_section(
        "Funds map (value in / out / mint / burn / approve)",
        funds,
        "_No value-moving calls found._",
    )
    lines += _map_section(
        "External call map (reentrancy review)",
        external_calls,
        "_No low-level external calls found._",
    )
    return "\n".join(lines)


def findings_markdown(findings: list[Finding]) -> str:
    lines = [
        "# 02 - Findings awaiting verification",
        "",
        "These are **hypotheses with evidence**, not confirmed vulnerabilities.",
        "Severity is intentionally left blank: it is assigned by the auditor",
        "after confirming reachability and impact, ideally with a PoC.",
        "",
    ]
    if not findings:
        lines += ["_No detector fired. That is not proof of safety._", ""]
        return "\n".join(lines)
    counts = Counter(f.detector for f in findings)
    lines += [
        _table(
            ["Detector", "Hits"],
            [[name, str(count)] for name, count in sorted(counts.items())],
        ),
        "",
    ]
    for i, finding in enumerate(findings, start=1):
        lines += [
            f"## F-{i:02d} [{finding.detector}] {finding.title}",
            "",
            f"- Location: `{finding.file}:{finding.line}`",
            f"- Confidence: {finding.confidence}",
            f"- Evidence: `{finding.evidence}`",
            f"- Hypothesis: {finding.hypothesis}",
            "- Verify before reporting:",
        ]
        lines += [f"  - [ ] {item}" for item in finding.needs_human]
        lines += [
            f"- Recommendation: {finding.recommendation}",
            "- Severity (auditor): _TBD_",
            "- Status: needs-verification",
            "",
        ]
    return "\n".join(lines)


def checklist_markdown(items: list[ChecklistItem]) -> str:
    lines = [
        "# 03 - Audit checklist",
        "",
        "Assembled from features detected in the codebase. Answer each item",
        "with evidence (file:line or a test), not from memory.",
        "",
    ]
    current_area = None
    for item in items:
        if item.area != current_area:
            current_area = item.area
            lines += [f"## {current_area} ({item.triggered_by})", ""]
        lines.append(f"- [ ] {item.question}")
    lines.append("")
    return "\n".join(lines)


def report_draft_markdown(findings: list[Finding]) -> str:
    lines = [
        "# 04 - Audit report draft",
        "",
        "> Move a hypothesis here only after it is confirmed, ideally with a",
        "> runnable Foundry PoC. Unconfirmed items stay in `02-findings.md`.",
        "",
        "## Executive summary",
        "",
        "_Scope, methodology, and overall assessment - written by the auditor._",
        "",
        "## Confirmed issues",
        "",
        "_None confirmed yet._",
        "",
        "### [SEVERITY] Title",
        "",
        "- Location: `file.sol:line`",
        "- Description: _what is wrong_",
        "- Impact: _who loses what, under which conditions_",
        "- Proof of concept: _Foundry test name / steps to reproduce_",
        "- Recommendation: _concrete fix_",
        "",
        "## Appendix: hypotheses not confirmed",
        "",
    ]
    if findings:
        lines += [
            _table(
                ["Detector", "Location", "Disposition"],
                [
                    [f.detector, f"{f.file}:{f.line}", "_confirmed / false positive / accepted risk_"]
                    for f in findings
                ],
            ),
            "",
        ]
    else:
        lines += ["_No hypotheses were generated._", ""]
    lines += [
        "## Limitations",
        "",
        "- Lexical (non-AST) analysis: detectors are heuristics for triage.",
        "- No cross-contract state-machine or economic modeling was performed.",
        "- Absence of findings is not a guarantee of safety.",
        "",
    ]
    return "\n".join(lines)


def write_reports(
    out_dir: Path,
    sources: list[SourceFile],
    permissions: list[MapEntry],
    funds: list[MapEntry],
    external_calls: list[MapEntry],
    findings: list[Finding],
    checklist: list[ChecklistItem],
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "00-inventory.md": inventory_markdown(sources),
        "01-maps.md": maps_markdown(permissions, funds, external_calls),
        "02-findings.md": findings_markdown(findings),
        "03-checklist.md": checklist_markdown(checklist),
        "04-report-draft.md": report_draft_markdown(findings),
        "findings.json": json.dumps(
            [f.to_dict() for f in findings], indent=2, ensure_ascii=False
        )
        + "\n",
        "summary.json": json.dumps(
            {
                "tool": "sol-audit-workbench",
                "version": __version__,
                "files": [s.to_dict() for s in sources],
                "maps": {
                    "permissions": [e.to_dict() for e in permissions],
                    "funds": [e.to_dict() for e in funds],
                    "external_calls": [e.to_dict() for e in external_calls],
                },
                "finding_counts": dict(Counter(f.detector for f in findings)),
                "checklist_items": len(checklist),
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
    }
    written = []
    for name, content in files.items():
        path = out_dir / name
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written
