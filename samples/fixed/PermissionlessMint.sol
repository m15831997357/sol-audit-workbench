// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: minting is restricted to the owner role.
contract PermissionlessMint {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        balances[to] += amount;
        totalSupply += amount;
    }
}
