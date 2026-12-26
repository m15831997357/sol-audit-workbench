"""Project inventory: find Solidity sources and extract structure.

This is a lightweight lexical scanner, not a full Solidity parser. It blanks
comments and string literals before matching so detectors do not fire on
dead code, and it preserves line numbers throughout. The detector interface
is designed so this layer can later be swapped for a solc AST backend
without changing detector or report code.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import ContractInfo, FunctionInfo, SourceFile

EXCLUDED_DIRS = {".git", "lib", "node_modules", "out", "cache", "broadcast"}
TEST_DIRS = {"test", "tests", "script", "scripts"}

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_IMPORT_RE = re.compile(r"""import\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]""")
_CONTRACT_RE = re.compile(
    r"\b(abstract\s+contract|contract|interface|library)\s+([A-Za-z_]\w*)"
    r"(?:\s+is\s+([^{]+?))?\s*\{",
    re.DOTALL,
)
_FUNCTION_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^{;]*)([{;])",
    re.DOTALL,
)
_VISIBILITIES = ("external", "public", "internal", "private")
_MUTABILITIES = ("view", "pure", "payable")
# Tokens that appear in a function header but are not modifiers.
_HEADER_KEYWORDS = {
    "external", "public", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "returns", "memory", "calldata", "storage",
}


def blank_comments_and_strings(text: str) -> str:
    """Replace comments and string literals with spaces, keeping newlines.

    The result has exactly the same length and line layout as the input, so
    offsets and line numbers computed on it map back to the original file.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif text[i] in {"'", '"'}:
            quote = text[i]
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote or text[j] == "\n":
                    break
                j += 1
            j = min(j + 1, n)
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def line_of(text: str, offset: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, offset) + 1


def find_source_files(root: Path, include_tests: bool = False) -> list[Path]:
    """Collect .sol files under root, skipping vendored and build dirs."""
    if root.is_file():
        return [root] if root.suffix == ".sol" else []
    excluded = set(EXCLUDED_DIRS)
    if not include_tests:
        excluded |= TEST_DIRS
    files = []
    for path in sorted(root.rglob("*.sol")):
        rel_parts = path.relative_to(root).parts
        if any(part in excluded for part in rel_parts[:-1]):
            continue
        files.append(path)
    return files


def _parse_params(raw: str) -> list[str]:
    """Extract parameter names from a raw parameter list."""
    names = []
    for chunk in raw.split(","):
        tokens = [t for t in re.split(r"\s+", chunk.strip()) if t]
        # Drop location / indexed keywords; the last remaining token that is
        # a plain identifier is the parameter name.
        tokens = [t for t in tokens if t not in {"memory", "calldata", "storage", "indexed"}]
        if len(tokens) >= 2 and re.fullmatch(r"[A-Za-z_]\w*", tokens[-1]):
            names.append(tokens[-1])
    return names


def _parse_header(raw: str) -> tuple[str, str, list[str]]:
    """Split a function header tail into visibility, mutability, modifiers."""
    visibility = "internal"
    mutability = ""
    modifiers: list[str] = []
    # Remove return parameter lists and modifier arguments before tokenizing.
    cleaned = re.sub(r"returns\s*\([^)]*\)", " ", raw)
    cleaned = re.sub(r"\([^)]*\)", " ", cleaned)
    for token in re.split(r"\s+", cleaned.strip()):
        if not token:
            continue
        if token in _VISIBILITIES:
            visibility = token
        elif token in _MUTABILITIES:
            mutability = token
        elif token in _HEADER_KEYWORDS:
            continue
        elif re.fullmatch(r"[A-Za-z_]\w*", token):
            modifiers.append(token)
    return visibility, mutability, modifiers


def _contract_at(contracts: list[tuple[int, ContractInfo]], offset: int) -> str | None:
    """Name of the last contract declared at or before offset (heuristic)."""
    name = None
    for start, info in contracts:
        if start <= offset:
            name = info.name
        else:
            break
    return name


def scan_file(path: Path, root: Path) -> SourceFile:
    text = path.read_text(encoding="utf-8", errors="replace")
    code = blank_comments_and_strings(text)
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.name

    pragma_match = _PRAGMA_RE.search(code)
    source = SourceFile(
        path=rel,
        absolute_path=str(path),
        lines=len(text.splitlines()),
        pragma=pragma_match.group(1).strip() if pragma_match else "",
        imports=_IMPORT_RE.findall(text),
        text=text,
        code=code,
    )

    contract_starts: list[tuple[int, ContractInfo]] = []
    for match in _CONTRACT_RE.finditer(code):
        inherits = []
        if match.group(3):
            inherits = [
                part.strip().split("(")[0].strip()
                for part in match.group(3).split(",")
                if part.strip()
            ]
        info = ContractInfo(
            name=match.group(2),
            kind=" ".join(match.group(1).split()),
            file=rel,
            line=line_of(code, match.start()),
            inherits=inherits,
        )
        source.contracts.append(info)
        contract_starts.append((match.start(), info))

    for match in _FUNCTION_RE.finditer(code):
        visibility, mutability, modifiers = _parse_header(match.group(3))
        signature = " ".join(match.group(0).rstrip("{;").split())
        source.functions.append(
            FunctionInfo(
                name=match.group(1),
                contract=_contract_at(contract_starts, match.start()),
                file=rel,
                line=line_of(code, match.start()),
                visibility=visibility,
                mutability=mutability,
                modifiers=modifiers,
                params=_parse_params(match.group(2)),
                signature=signature,
                has_body=match.group(4) == "{",
            )
        )
    return source


def scan_project(root: Path, include_tests: bool = False) -> list[SourceFile]:
    base = root if root.is_dir() else root.parent
    return [scan_file(path, base) for path in find_source_files(root, include_tests)]


def function_body(source: SourceFile, func: FunctionInfo) -> str:
    """Best-effort extraction of a function body from blanked code.

    Used by detectors that need to know whether a guard exists inside the
    body (for example an explicit msg.sender check). Returns "" for
    declarations without a body.
    """
    pattern = re.compile(
        r"\bfunction\s+" + re.escape(func.name) + r"\s*\([^)]*\)[^{;]*\{",
        re.DOTALL,
    )
    # A file may overload a name; pick the declaration on the recorded line.
    for match in pattern.finditer(source.code):
        if line_of(source.code, match.start()) != func.line:
            continue
        depth = 1
        i = match.end()
        while i < len(source.code) and depth:
            if source.code[i] == "{":
                depth += 1
            elif source.code[i] == "}":
                depth -= 1
            i += 1
        return source.code[match.end():i - 1]
    return ""
