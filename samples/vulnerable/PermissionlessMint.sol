// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: minting is open to everyone.
contract PermissionlessMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function mint(address to, uint256 amount) external {
        balances[to] += amount;
        totalSupply += amount;
    }
}
