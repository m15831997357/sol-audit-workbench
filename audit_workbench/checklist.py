"""Feature-driven audit checklist.

The checklist is assembled from what the codebase actually contains: a
project with a proxy gets upgrade checks, a project with signatures gets
replay checks, and so on. Each item is a question the auditor answers with
evidence, not a box the tool ticks by itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import SourceFile


@dataclass(frozen=True)
class ChecklistItem:
    area: str
    question: str
    triggered_by: str


# (area, trigger pattern, questions)
_FEATURES: list[tuple[str, str, list[str]]] = [
    (
        "Upgradeability / proxy",
        r"Proxy|Upgradeable|UUPS|implementation|delegatecall",
        [
            "Who can upgrade, and is there a timelock or multisig?",
            "Is the implementation initialized / are initializers disabled on it?",
            "Does the new implementation preserve storage layout (no slot collisions)?",
            "Can initialize() be called again after upgrade?",
        ],
    ),
    (
        "Price oracle",
        r"Chainlink|Aggregator|oracle|latestRoundData|getPrice|priceFeed",
        [
            "Is staleness checked (updatedAt / answeredInRound)?",
            "Can the price be manipulated within one block (spot / TWAP window)?",
            "What happens on zero, negative, or reverting oracle answers?",
            "Are decimals normalized consistently across feeds?",
        ],
    ),
    (
        "Signatures",
        r"ecrecover|ECDSA|permit|EIP712|signature|_hashTypedData",
        [
            "Is replay prevented (nonce, chainId, contract address in the digest)?",
            "Is signature malleability handled (low-s check)?",
            "Can a signature for one action be reused for another?",
            "What if the signer is a contract (EIP-1271)?",
        ],
    ),
    (
        "Staking / rewards accounting",
        r"stake|reward|accReward|rewardPerShare|emission",
        [
            "Does reward math use consistent precision and rounding direction?",
            "Can a user stake/withdraw in the same block to harvest rewards (flash loan)?",
            "Are rewards updated before every balance change?",
            "What happens when total stake is zero?",
        ],
    ),
    (
        "Vault / share accounting",
        r"vault|shares|totalAssets|convertToShares|deposit|redeem",
        [
            "Is the first-depositor / share-inflation attack mitigated (virtual shares, dead shares)?",
            "Does rounding always favor the vault, not the user?",
            "Can donations distort share price?",
            "Are deposits and withdrawals symmetric under fees?",
        ],
    ),
    (
        "Lending / liquidation",
        r"borrow|liquidat|collateral|healthFactor|LTV",
        [
            "Can a position become unliquidatable (bad debt) and who absorbs it?",
            "Is liquidation incentive bounded so it cannot be gamed?",
            "Are interest accrual and index updates applied before every check?",
        ],
    ),
    (
        "ERC20 handling",
        r"IERC20|ERC20|transferFrom|safeTransfer",
        [
            "Are fee-on-transfer and rebasing tokens supported or explicitly excluded?",
            "Is the actual received amount measured (balance delta), not assumed?",
            "Are approvals reset to zero before re-approving (USDT-style)?",
        ],
    ),
    (
        "Governance",
        r"governance|Governor|proposal|vote|timelock",
        [
            "Can voting power be flash-loaned (snapshot block in the past)?",
            "Is there a quorum / threshold bypass via delegation timing?",
            "Can a passed proposal execute different calldata than voted on?",
        ],
    ),
    (
        "Bridge / cross-chain",
        r"bridge|crossChain|messageHash|relayer|LayerZero|CCIP",
        [
            "Is message replay prevented across chains and forks?",
            "Who can relay, and what if the relayer is malicious or offline?",
            "Are source chain / sender validated, not just the payload?",
        ],
    ),
    (
        "Access control (always)",
        r".",
        [
            "List every privileged role: who holds it today, and how is it transferred?",
            "Can ownership be renounced or transferred to address(0) by accident?",
            "Are there two-step transfers for critical roles?",
            "Which functions are intentionally permissionless, and is that documented?",
        ],
    ),
    (
        "Reentrancy & external calls (always)",
        r".",
        [
            "For each external call: is state updated before the call (CEI)?",
            "Are read-only reentrancy paths into view functions priced by others?",
            "Do callbacks (ERC721/ERC1155/ERC777 hooks) reach inconsistent state?",
        ],
    ),
    (
        "Arithmetic & precision (always)",
        r".",
        [
            "Where is division done before multiplication (precision loss)?",
            "Are unchecked blocks proven not to overflow?",
            "Do decimal conversions round in the protocol's favor?",
        ],
    ),
]


def build_checklist(sources: list[SourceFile]) -> list[ChecklistItem]:
    corpus = "\n".join(source.code for source in sources)
    items: list[ChecklistItem] = []
    for area, pattern, questions in _FEATURES:
        match = re.search(pattern, corpus)
        if not match:
            continue
        trigger = "always included" if pattern == "." else f"matched `{match.group(0)}`"
        for question in questions:
            items.append(ChecklistItem(area=area, question=question, triggered_by=trigger))
    return items
