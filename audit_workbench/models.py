"""Core data model shared by every detector and report writer.

A Finding deliberately has no severity assigned by the tool. Severity depends
on asset value, reachability, and protocol context, so it stays ``None`` until
a human auditor confirms the issue.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Finding:
    detector: str
    title: str
    file: str
    line: int
    evidence: str
    hypothesis: str
    confidence: str = "medium"  # low | medium | high
    needs_human: tuple[str, ...] = ()
    recommendation: str = ""
    severity: str | None = None
    status: str = "needs-verification"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["needs_human"] = list(self.needs_human)
        return data


@dataclass
class ContractInfo:
    name: str
    kind: str  # contract | interface | library | abstract contract
    file: str
    line: int
    inherits: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FunctionInfo:
    name: str
    contract: str | None
    file: str
    line: int
    visibility: str = "internal"  # external | public | internal | private
    mutability: str = ""  # view | pure | payable | ""
    modifiers: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    signature: str = ""
    has_body: bool = True  # False for interface declarations

    @property
    def is_entry_point(self) -> bool:
        return self.visibility in {"external", "public"}

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SourceFile:
    path: str  # path relative to the scanned root, POSIX style
    absolute_path: str
    lines: int
    pragma: str = ""
    imports: list[str] = field(default_factory=list)
    contracts: list[ContractInfo] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    # Original text is kept for evidence snippets; ``code`` is the same text
    # with comments and string literals blanked out (newlines preserved), so
    # detectors never fire on commented-out code.
    text: str = field(default="", repr=False)
    code: str = field(default="", repr=False)

    def line_text(self, line: int) -> str:
        lines = self.text.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()
        return ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "lines": self.lines,
            "pragma": self.pragma,
            "imports": self.imports,
            "contracts": [c.to_dict() for c in self.contracts],
            "functions": [f.to_dict() for f in self.functions],
        }
