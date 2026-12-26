# 02 - Findings awaiting verification

These are **hypotheses with evidence**, not confirmed vulnerabilities.
Severity is intentionally left blank: it is assigned by the auditor
after confirming reachability and impact, ideally with a PoC.

| Detector | Hits |
| --- | --- |
| initialize-no-guard | 1 |
| sensitive-function-no-access-control | 4 |
| tx-origin-auth | 1 |
| unchecked-erc20-transfer | 2 |
| unchecked-low-level-call | 1 |
| weak-randomness | 1 |

## F-01 [initialize-no-guard] initialize() has no initializer guard

- Location: `src/Vault.sol:25`
- Confidence: high
- Evidence: `function initialize(address newOwner) external {`
- Hypothesis: An unguarded initializer can be called again — by anyone — to reset the owner or critical configuration, especially on a proxy whose implementation was left uninitialized.
- Verify before reporting:
  - [ ] Is there a one-time flag checked in a parent contract?
  - [ ] Was the implementation contract itself initialized at deploy time?
- Recommendation: Use OpenZeppelin's initializer modifier and disable initializers on the implementation.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-02 [sensitive-function-no-access-control] Sensitive function initialize() has no visible access control

- Location: `src/Vault.sol:25`
- Confidence: medium
- Evidence: `function initialize(address newOwner) external {`
- Hypothesis: initialize() is external and carries no access-control modifier or explicit msg.sender check. If it moves funds, mints, or changes configuration, anyone may be able to call it.
- Verify before reporting:
  - [ ] Is authorization enforced inside an internal function it calls?
  - [ ] Is this intentionally permissionless (e.g. a public mint with caps)?
- Recommendation: Add an explicit role/owner check, or document why the function is permissionless.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-03 [unchecked-erc20-transfer] Unchecked return value of .transferFrom()

- Location: `src/Vault.sol:30`
- Confidence: medium
- Evidence: `token.transferFrom(msg.sender, address(this), amount);`
- Hypothesis: Some ERC20 tokens return false instead of reverting. Ignoring the return value can credit deposits that never arrived, or record payouts that never left.
- Verify before reporting:
  - [ ] Is the receiver really an ERC20 token (not an ETH address)?
  - [ ] Does the token revert on failure, or return false?
- Recommendation: Use SafeERC20 (safeTransfer / safeTransferFrom) or check the boolean.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-04 [sensitive-function-no-access-control] Sensitive function withdraw() has no visible access control

- Location: `src/Vault.sol:35`
- Confidence: medium
- Evidence: `function withdraw(uint256 amount) external {`
- Hypothesis: withdraw() is external and carries no access-control modifier or explicit msg.sender check. If it moves funds, mints, or changes configuration, anyone may be able to call it.
- Verify before reporting:
  - [ ] Is authorization enforced inside an internal function it calls?
  - [ ] Is this intentionally permissionless (e.g. a public mint with caps)?
- Recommendation: Add an explicit role/owner check, or document why the function is permissionless.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-05 [unchecked-erc20-transfer] Unchecked return value of .transfer()

- Location: `src/Vault.sol:38`
- Confidence: medium
- Evidence: `token.transfer(msg.sender, amount);`
- Hypothesis: Some ERC20 tokens return false instead of reverting. Ignoring the return value can credit deposits that never arrived, or record payouts that never left.
- Verify before reporting:
  - [ ] Is the receiver really an ERC20 token (not an ETH address)?
  - [ ] Does the token revert on failure, or return false?
- Recommendation: Use SafeERC20 (safeTransfer / safeTransferFrom) or check the boolean.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-06 [sensitive-function-no-access-control] Sensitive function mintShares() has no visible access control

- Location: `src/Vault.sol:41`
- Confidence: medium
- Evidence: `function mintShares(address to, uint256 amount) external {`
- Hypothesis: mintShares() is external and carries no access-control modifier or explicit msg.sender check. If it moves funds, mints, or changes configuration, anyone may be able to call it.
- Verify before reporting:
  - [ ] Is authorization enforced inside an internal function it calls?
  - [ ] Is this intentionally permissionless (e.g. a public mint with caps)?
- Recommendation: Add an explicit role/owner check, or document why the function is permissionless.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-07 [sensitive-function-no-access-control] Sensitive function emergencyWithdraw() has no visible access control

- Location: `src/Vault.sol:46`
- Confidence: medium
- Evidence: `function emergencyWithdraw() external {`
- Hypothesis: emergencyWithdraw() is external and carries no access-control modifier or explicit msg.sender check. If it moves funds, mints, or changes configuration, anyone may be able to call it.
- Verify before reporting:
  - [ ] Is authorization enforced inside an internal function it calls?
  - [ ] Is this intentionally permissionless (e.g. a public mint with caps)?
- Recommendation: Add an explicit role/owner check, or document why the function is permissionless.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-08 [tx-origin-auth] tx.origin used in contract logic

- Location: `src/Vault.sol:47`
- Confidence: high
- Evidence: `require(tx.origin == owner, "not owner");`
- Hypothesis: If tx.origin gates authorization, a phishing contract can trick the legitimate account into calling it and pass the check from an intermediate contract.
- Verify before reporting:
  - [ ] Is this an authorization check, or a harmless use (e.g. logging)?
  - [ ] Can an intermediate contract sit between the EOA and this call?
- Recommendation: Authorize with msg.sender (and explicit roles) instead of tx.origin.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-09 [unchecked-low-level-call] Unchecked return value of .call()

- Location: `src/Vault.sol:48`
- Confidence: high
- Evidence: `payable(msg.sender).call{value: address(this).balance}("");`
- Hypothesis: Low-level calls do not revert on failure. If accounting was already updated, a failed transfer can silently desynchronize balances from actual funds.
- Verify before reporting:
  - [ ] Was state (balances, credits) updated before this call?
  - [ ] Can the recipient make this call fail on purpose?
- Recommendation: Capture the success flag and revert on failure, or use a checked helper.
- Severity (auditor): _TBD_
- Status: needs-verification

## F-10 [weak-randomness] block.timestamp used in a randomness-sensitive context

- Location: `src/Vault.sol:57`
- Confidence: medium
- Evidence: `keccak256(abi.encodePacked(block.timestamp, msg.sender))`
- Hypothesis: Block values are visible to, and partly influenceable by, block producers and other callers in the same block. Using them as randomness lets an attacker predict or bias the outcome.
- Verify before reporting:
  - [ ] Does value depend on this outcome (prizes, mint traits, ordering)?
  - [ ] Can a caller revert or re-roll when the outcome is unfavorable?
- Recommendation: Use a verifiable randomness source (e.g. Chainlink VRF) or a commit-reveal scheme.
- Severity (auditor): _TBD_
- Status: needs-verification
