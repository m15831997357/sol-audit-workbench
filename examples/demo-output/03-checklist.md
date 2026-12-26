# 03 - Audit checklist

Assembled from features detected in the codebase. Answer each item
with evidence (file:line or a test), not from memory.

## Vault / share accounting (matched `deposit`)

- [ ] Is the first-depositor / share-inflation attack mitigated (virtual shares, dead shares)?
- [ ] Does rounding always favor the vault, not the user?
- [ ] Can donations distort share price?
- [ ] Are deposits and withdrawals symmetric under fees?
## ERC20 handling (matched `IERC20`)

- [ ] Are fee-on-transfer and rebasing tokens supported or explicitly excluded?
- [ ] Is the actual received amount measured (balance delta), not assumed?
- [ ] Are approvals reset to zero before re-approving (USDT-style)?
## Access control (always) (always included)

- [ ] List every privileged role: who holds it today, and how is it transferred?
- [ ] Can ownership be renounced or transferred to address(0) by accident?
- [ ] Are there two-step transfers for critical roles?
- [ ] Which functions are intentionally permissionless, and is that documented?
## Reentrancy & external calls (always) (always included)

- [ ] For each external call: is state updated before the call (CEI)?
- [ ] Are read-only reentrancy paths into view functions priced by others?
- [ ] Do callbacks (ERC721/ERC1155/ERC777 hooks) reach inconsistent state?
## Arithmetic & precision (always) (always included)

- [ ] Where is division done before multiplication (precision loss)?
- [ ] Are unchecked blocks proven not to overflow?
- [ ] Do decimal conversions round in the protocol's favor?
