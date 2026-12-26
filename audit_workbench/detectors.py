"""Evidence-backed detectors.

Every detector follows the same contract:

* it reports *evidence* (file, line, source snippet) plus a hypothesis,
* it lists what a human still has to verify (``needs_human``),
* it never assigns severity.

Detectors run on comment/string-blanked code from the scanner, so commented
out code and string contents cannot trigger them. They are lexical
heuristics: precise enough for triage, honest about their limits, and each
one ships with a vulnerable and a fixed sample under ``samples/``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from .models import Finding, SourceFile
from .scanner import function_body, line_of

Detector = Callable[[SourceFile], Iterable[Finding]]


def _finding(source: SourceFile, offset: int, **kwargs) -> Finding:
    line = line_of(source.code, offset)
    return Finding(file=source.path, line=line, evidence=source.line_text(line), **kwargs)


def _statements(code: str) -> Iterable[tuple[int, str]]:
    """Yield (offset, statement) pairs split on semicolons and braces."""
    start = 0
    for match in re.finditer(r"[;{}]", code):
        chunk = code[start:match.start()]
        if chunk.strip():
            yield start, chunk
        start = match.end()


def _is_checked(statement: str, call_start_in_statement: int) -> bool:
    """Heuristic: is a call's return value assigned, returned, or asserted?"""
    prefix = statement[:call_start_in_statement]
    if re.search(r"\b(require|assert|if|return)\b", prefix):
        return True
    # Assignment, but not a comparison (==, !=, <=, >=).
    if re.search(r"(?<![=!<>])=(?!=)", prefix):
        return True
    return False


# --------------------------------------------------------------------------
# 1. tx.origin used for authentication
# --------------------------------------------------------------------------

def detect_tx_origin(source: SourceFile) -> Iterable[Finding]:
    for match in re.finditer(r"\btx\.origin\b", source.code):
        yield _finding(
            source,
            match.start(),
            detector="tx-origin-auth",
            title="tx.origin used in contract logic",
            hypothesis=(
                "If tx.origin gates authorization, a phishing contract can "
                "trick the legitimate account into calling it and pass the "
                "check from an intermediate contract."
            ),
            confidence="high",
            needs_human=(
                "Is this an authorization check, or a harmless use (e.g. logging)?",
                "Can an intermediate contract sit between the EOA and this call?",
            ),
            recommendation="Authorize with msg.sender (and explicit roles) instead of tx.origin.",
        )


# --------------------------------------------------------------------------
# 2. Unchecked low-level call / send
# --------------------------------------------------------------------------

_LOW_LEVEL_RE = re.compile(r"\.(call|send)\s*(\{|\(|$)")


def detect_unchecked_low_level_call(source: SourceFile) -> Iterable[Finding]:
    for offset, statement in _statements(source.code):
        for match in _LOW_LEVEL_RE.finditer(statement):
            if _is_checked(statement, match.start()):
                continue
            yield _finding(
                source,
                offset + match.start(),
                detector="unchecked-low-level-call",
                title=f"Unchecked return value of .{match.group(1)}()",
                hypothesis=(
                    "Low-level calls do not revert on failure. If accounting "
                    "was already updated, a failed transfer can silently "
                    "desynchronize balances from actual funds."
                ),
                confidence="high",
                needs_human=(
                    "Was state (balances, credits) updated before this call?",
                    "Can the recipient make this call fail on purpose?",
                ),
                recommendation="Capture the success flag and revert on failure, or use a checked helper.",
            )


# --------------------------------------------------------------------------
# 3. Unchecked ERC20 transfer / transferFrom
# --------------------------------------------------------------------------

_ERC20_RE = re.compile(r"([A-Za-z_][\w.\[\]]*)\.(transferFrom|transfer)\s*\(")


def detect_unchecked_erc20_transfer(source: SourceFile) -> Iterable[Finding]:
    for offset, statement in _statements(source.code):
        for match in _ERC20_RE.finditer(statement):
            receiver = match.group(1)
            # payable(x).transfer(...) is an ETH transfer: it reverts on
            # failure and returns nothing, so it is not this bug class.
            if receiver.startswith("payable") or receiver in {"msg.sender"}:
                continue
            if _is_checked(statement, match.start()):
                continue
            yield _finding(
                source,
                offset + match.start(),
                detector="unchecked-erc20-transfer",
                title=f"Unchecked return value of .{match.group(2)}()",
                hypothesis=(
                    "Some ERC20 tokens return false instead of reverting. "
                    "Ignoring the return value can credit deposits that "
                    "never arrived, or record payouts that never left."
                ),
                confidence="medium",
                needs_human=(
                    "Is the receiver really an ERC20 token (not an ETH address)?",
                    "Does the token revert on failure, or return false?",
                ),
                recommendation="Use SafeERC20 (safeTransfer / safeTransferFrom) or check the boolean.",
            )


# --------------------------------------------------------------------------
# 4. delegatecall
# --------------------------------------------------------------------------

_DELEGATECALL_RE = re.compile(r"([A-Za-z_][\w.\[\]]*)\.delegatecall\s*\(")


def detect_delegatecall(source: SourceFile) -> Iterable[Finding]:
    param_names = {p for func in source.functions for p in func.params}
    # A delegatecall to an immutable, deployment-pinned target is the
    # accepted pattern; flagging it would only train auditors to ignore us.
    immutable_names = set(
        re.findall(
            r"\baddress\s+(?:public\s+|private\s+|internal\s+)?immutable\s+([A-Za-z_]\w*)",
            source.code,
        )
    ) | set(
        re.findall(
            r"\baddress\s+immutable\s+(?:public\s+|private\s+|internal\s+)?([A-Za-z_]\w*)",
            source.code,
        )
    )
    for match in _DELEGATECALL_RE.finditer(source.code):
        target = match.group(1).split(".")[-1].strip("[]")
        if target in immutable_names:
            continue
        user_controlled = target in param_names
        yield _finding(
            source,
            match.start(),
            detector="delegatecall",
            title="delegatecall executes foreign code in this contract's context",
            hypothesis=(
                "delegatecall runs the target's code against this contract's "
                "storage and balance. "
                + (
                    "The target appears to come from a function parameter, "
                    "so a caller may be able to point it at attacker code "
                    "and take over storage or drain funds."
                    if user_controlled
                    else "Verify the target is immutable or strictly "
                    "access-controlled; a mutable target is a full takeover path."
                )
            ),
            confidence="high" if user_controlled else "medium",
            needs_human=(
                "Who can set or influence the delegatecall target?",
                "Can the called code write to sensitive storage slots (owner, implementation)?",
            ),
            recommendation="Pin the target (immutable / proxy implementation slot) and gate upgrades behind governance or a timelock.",
        )


# --------------------------------------------------------------------------
# 5. selfdestruct
# --------------------------------------------------------------------------

def detect_selfdestruct(source: SourceFile) -> Iterable[Finding]:
    for match in re.finditer(r"\b(selfdestruct|suicide)\s*\(", source.code):
        yield _finding(
            source,
            match.start(),
            detector="selfdestruct",
            title="selfdestruct is reachable in this codebase",
            hypothesis=(
                "If an attacker can reach selfdestruct, the contract can be "
                "destroyed (or, post-Cancun, its balance force-sent), "
                "breaking every dependent contract and accounting assumption."
            ),
            confidence="medium",
            needs_human=(
                "Which entry points can reach this, and who may call them?",
                "Do other contracts assume this contract or its balance persists?",
            ),
            recommendation="Remove selfdestruct unless there is a governed, timelocked shutdown path.",
        )


# --------------------------------------------------------------------------
# 6. Sensitive function without access control
# --------------------------------------------------------------------------

_SENSITIVE_RE = re.compile(
    r"^(mint\w*|burn\w*|\w*[Ww]ithdraw\w*|sweep\w*|rescue\w*|collect\w*|"
    r"pause|unpause|set[A-Z]\w*|update[A-Z]\w*|upgrade\w*|initialize\w*|"
    r"grant\w*|revoke\w*)$"
)
_ACCESS_MODIFIER_RE = re.compile(
    r"only|auth|owner|admin|role|governance|guardian|keeper|initializer",
    re.IGNORECASE,
)
_SENDER_CHECK_RE = re.compile(
    r"(msg\.sender\s*==|==\s*msg\.sender|_checkRole|hasRole|onlyOwner|_msgSender\(\)\s*==)"
)


def detect_sensitive_function(source: SourceFile) -> Iterable[Finding]:
    for func in source.functions:
        if not func.is_entry_point or not func.has_body or func.mutability in {"view", "pure"}:
            continue
        if not _SENSITIVE_RE.match(func.name):
            continue
        if any(_ACCESS_MODIFIER_RE.search(m) for m in func.modifiers):
            continue
        if _SENDER_CHECK_RE.search(function_body(source, func)):
            continue
        yield Finding(
            detector="sensitive-function-no-access-control",
            title=f"Sensitive function {func.name}() has no visible access control",
            file=source.path,
            line=func.line,
            evidence=source.line_text(func.line),
            hypothesis=(
                f"{func.name}() is {func.visibility} and carries no "
                "access-control modifier or explicit msg.sender check. If "
                "it moves funds, mints, or changes configuration, anyone "
                "may be able to call it."
            ),
            confidence="medium",
            needs_human=(
                "Is authorization enforced inside an internal function it calls?",
                "Is this intentionally permissionless (e.g. a public mint with caps)?",
            ),
            recommendation="Add an explicit role/owner check, or document why the function is permissionless.",
        )


# --------------------------------------------------------------------------
# 7. initialize() without an initializer guard
# --------------------------------------------------------------------------

def detect_initialize_guard(source: SourceFile) -> Iterable[Finding]:
    for func in source.functions:
        if not func.is_entry_point or not func.has_body or not func.name.startswith("initialize"):
            continue
        if any("initializer" in m.lower() for m in func.modifiers):
            continue
        body = function_body(source, func)
        if re.search(r"\b(initialized|_initialized)\b", body):
            continue
        yield Finding(
            detector="initialize-no-guard",
            title=f"{func.name}() has no initializer guard",
            file=source.path,
            line=func.line,
            evidence=source.line_text(func.line),
            hypothesis=(
                "An unguarded initializer can be called again — by anyone — "
                "to reset the owner or critical configuration, especially "
                "on a proxy whose implementation was left uninitialized."
            ),
            confidence="high",
            needs_human=(
                "Is there a one-time flag checked in a parent contract?",
                "Was the implementation contract itself initialized at deploy time?",
            ),
            recommendation="Use OpenZeppelin's initializer modifier and disable initializers on the implementation.",
        )


# --------------------------------------------------------------------------
# 8. Weak randomness from block values
# --------------------------------------------------------------------------

_RANDOM_CONTEXT_RE = re.compile(
    r"keccak256|%|random|winner|lottery|seed|shuffle", re.IGNORECASE
)


def detect_weak_randomness(source: SourceFile) -> Iterable[Finding]:
    for offset, statement in _statements(source.code):
        for match in re.finditer(r"\bblock\.(timestamp|hash|prevrandao|difficulty)\b", statement):
            kind = match.group(1)
            # block.timestamp alone is usually a deadline, which is fine.
            # It becomes a randomness problem only in a random-looking context.
            if kind == "timestamp" and not _RANDOM_CONTEXT_RE.search(statement):
                continue
            yield _finding(
                source,
                offset + match.start(),
                detector="weak-randomness",
                title=f"block.{kind} used in a randomness-sensitive context",
                hypothesis=(
                    "Block values are visible to, and partly influenceable "
                    "by, block producers and other callers in the same "
                    "block. Using them as randomness lets an attacker "
                    "predict or bias the outcome."
                ),
                confidence="high" if kind != "timestamp" else "medium",
                needs_human=(
                    "Does value depend on this outcome (prizes, mint traits, ordering)?",
                    "Can a caller revert or re-roll when the outcome is unfavorable?",
                ),
                recommendation="Use a verifiable randomness source (e.g. Chainlink VRF) or a commit-reveal scheme.",
            )


ALL_DETECTORS: dict[str, Detector] = {
    "tx-origin-auth": detect_tx_origin,
    "unchecked-low-level-call": detect_unchecked_low_level_call,
    "unchecked-erc20-transfer": detect_unchecked_erc20_transfer,
    "delegatecall": detect_delegatecall,
    "selfdestruct": detect_selfdestruct,
    "sensitive-function-no-access-control": detect_sensitive_function,
    "initialize-no-guard": detect_initialize_guard,
    "weak-randomness": detect_weak_randomness,
}


def run_detectors(sources: list[SourceFile]) -> list[Finding]:
    findings: list[Finding] = []
    for source in sources:
        for detector in ALL_DETECTORS.values():
            findings.extend(detector(source))
    findings.sort(key=lambda f: (f.file, f.line, f.detector))
    return findings
