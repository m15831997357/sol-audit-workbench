// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: the delegatecall target is pinned at deployment (immutable)
/// and execution is restricted to the owner.
contract UserControlledDelegatecall {
    address public owner;
    address public immutable implementation;

    constructor(address _implementation) {
        owner = msg.sender;
        implementation = _implementation;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function execute(bytes calldata data) external onlyOwner {
        (bool ok, ) = implementation.delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
