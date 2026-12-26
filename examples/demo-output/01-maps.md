# 01 - Audit maps

Read the three maps together: serious bugs usually sit where a
permissionless entry point moves funds through an external call.

## Permission map (entry points and visible guards)

| Location | Detail | Evidence |
| --- | --- | --- |
| src/Vault.sol:25 | DemoVault.initialize() [external] guards: NO MODIFIER | `function initialize(address newOwner) external {` |
| src/Vault.sol:29 | DemoVault.deposit() [external] guards: NO MODIFIER | `function deposit(uint256 amount) external {` |
| src/Vault.sol:35 | DemoVault.withdraw() [external] guards: NO MODIFIER | `function withdraw(uint256 amount) external {` |
| src/Vault.sol:41 | DemoVault.mintShares() [external] guards: NO MODIFIER | `function mintShares(address to, uint256 amount) external {` |
| src/Vault.sol:46 | DemoVault.emergencyWithdraw() [external] guards: NO MODIFIER | `function emergencyWithdraw() external {` |
| src/Vault.sol:51 | DemoVault.enterLottery() [external, payable] guards: NO MODIFIER | `function enterLottery() external payable {` |
| src/Vault.sol:55 | DemoVault.pickWinner() [external] guards: NO MODIFIER | `function pickWinner() external {` |

## Funds map (value in / out / mint / burn / approve)

| Location | Detail | Evidence |
| --- | --- | --- |
| src/Vault.sol:30 | token-in | `token.transferFrom(msg.sender, address(this), amount);` |
| src/Vault.sol:38 | token-out | `token.transfer(msg.sender, amount);` |
| src/Vault.sol:48 | eth-out | `payable(msg.sender).call{value: address(this).balance}("");` |
| src/Vault.sol:59 | eth-out | `payable(players[rand]).transfer(address(this).balance);` |

## External call map (reentrancy review)

| Location | Detail | Evidence |
| --- | --- | --- |
| src/Vault.sol:48 | call | `payable(msg.sender).call{value: address(this).balance}("");` |
