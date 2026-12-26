# 04 - Audit report draft

> Move a hypothesis here only after it is confirmed, ideally with a
> runnable Foundry PoC. Unconfirmed items stay in `02-findings.md`.

## Executive summary

_Scope, methodology, and overall assessment - written by the auditor._

## Confirmed issues

_None confirmed yet._

### [SEVERITY] Title

- Location: `file.sol:line`
- Description: _what is wrong_
- Impact: _who loses what, under which conditions_
- Proof of concept: _Foundry test name / steps to reproduce_
- Recommendation: _concrete fix_

## Appendix: hypotheses not confirmed

| Detector | Location | Disposition |
| --- | --- | --- |
| initialize-no-guard | src/Vault.sol:25 | _confirmed / false positive / accepted risk_ |
| sensitive-function-no-access-control | src/Vault.sol:25 | _confirmed / false positive / accepted risk_ |
| unchecked-erc20-transfer | src/Vault.sol:30 | _confirmed / false positive / accepted risk_ |
| sensitive-function-no-access-control | src/Vault.sol:35 | _confirmed / false positive / accepted risk_ |
| unchecked-erc20-transfer | src/Vault.sol:38 | _confirmed / false positive / accepted risk_ |
| sensitive-function-no-access-control | src/Vault.sol:41 | _confirmed / false positive / accepted risk_ |
| sensitive-function-no-access-control | src/Vault.sol:46 | _confirmed / false positive / accepted risk_ |
| tx-origin-auth | src/Vault.sol:47 | _confirmed / false positive / accepted risk_ |
| unchecked-low-level-call | src/Vault.sol:48 | _confirmed / false positive / accepted risk_ |
| weak-randomness | src/Vault.sol:57 | _confirmed / false positive / accepted risk_ |

## Limitations

- Lexical (non-AST) analysis: detectors are heuristics for triage.
- No cross-contract state-machine or economic modeling was performed.
- Absence of findings is not a guarantee of safety.
