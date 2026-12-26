"""The three audit maps: permissions, funds, and external calls.

These maps are the highest-value output of the workbench. Most serious bugs
live at the intersection of the three: a permissionless entry point that
moves funds through an external call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import SourceFile
from .scanner import line_of


@dataclass(frozen=True)
class MapEntry:
    kind: str
    file: str
    line: int
    detail: str
    evidence: str

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
            "evidence": self.evidence,
        }


_FUND_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("eth-out", re.compile(r"\.call\s*\{\s*value\s*:")),
    ("eth-out", re.compile(r"\.send\s*\(")),
    ("token-out", re.compile(r"\.safeTransfer\s*\(")),
    ("token-in", re.compile(r"\.(transferFrom|safeTransferFrom)\s*\(")),
    ("mint", re.compile(r"\b_?mint\s*\(")),
    ("burn", re.compile(r"\b_?burn\s*\(")),
    ("approve", re.compile(r"\.(approve|safeApprove|forceApprove)\s*\(")),
]
# `.transfer(` is ETH when the receiver is payable(...), a token otherwise.
_TRANSFER_RE = re.compile(r"\.transfer\s*\(")
_PAYABLE_RECEIVER_RE = re.compile(r"payable\s*\([^)]*\)\s*$")

_EXTERNAL_CALL_RE = re.compile(
    r"\.(call|delegatecall|staticcall)\s*(\{|\(|$)"
)


def permission_map(sources: list[SourceFile]) -> list[MapEntry]:
    """Every external/public function and the guards visible on it."""
    entries = []
    for source in sources:
        for func in source.functions:
            if not func.is_entry_point or not func.has_body:
                continue
            guards = ", ".join(func.modifiers) if func.modifiers else "NO MODIFIER"
            contract = func.contract or "?"
            entries.append(
                MapEntry(
                    kind="entry-point",
                    file=source.path,
                    line=func.line,
                    detail=f"{contract}.{func.name}() [{func.visibility}"
                    + (f", {func.mutability}" if func.mutability else "")
                    + f"] guards: {guards}",
                    evidence=source.line_text(func.line),
                )
            )
    return sorted(entries, key=lambda e: (e.file, e.line))


def funds_map(sources: list[SourceFile]) -> list[MapEntry]:
    """Every place value enters, leaves, is minted, burned, or approved."""
    entries = []
    seen: set[tuple[str, int, str]] = set()
    for source in sources:
        for kind, pattern in _FUND_PATTERNS:
            for match in pattern.finditer(source.code):
                line = line_of(source.code, match.start())
                key = (source.path, line, kind)
                if key in seen:
                    continue
                seen.add(key)
                entries.append(
                    MapEntry(
                        kind=kind,
                        file=source.path,
                        line=line,
                        detail=kind,
                        evidence=source.line_text(line),
                    )
                )
        for match in _TRANSFER_RE.finditer(source.code):
            line = line_of(source.code, match.start())
            before = source.code[max(0, match.start() - 80):match.start()]
            kind = "eth-out" if _PAYABLE_RECEIVER_RE.search(before) else "token-out"
            key = (source.path, line, kind)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                MapEntry(
                    kind=kind,
                    file=source.path,
                    line=line,
                    detail=kind,
                    evidence=source.line_text(line),
                )
            )
    return sorted(entries, key=lambda e: (e.file, e.line, e.kind))


def external_call_map(sources: list[SourceFile]) -> list[MapEntry]:
    """Every low-level external call, for reentrancy review."""
    entries = []
    for source in sources:
        for match in _EXTERNAL_CALL_RE.finditer(source.code):
            line = line_of(source.code, match.start())
            entries.append(
                MapEntry(
                    kind=match.group(1),
                    file=source.path,
                    line=line,
                    detail=match.group(1),
                    evidence=source.line_text(line),
                )
            )
    return sorted(entries, key=lambda e: (e.file, e.line))
