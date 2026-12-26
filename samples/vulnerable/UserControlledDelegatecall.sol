// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: anyone can delegatecall arbitrary code against this
/// contract's storage and balance.
contract UserControlledDelegatecall {
    address public owner;

    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
