// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: anyone can destroy the contract and take its balance.
contract Selfdestruct {
    function kill() external {
        selfdestruct(payable(msg.sender));
    }

    receive() external payable {}
}
