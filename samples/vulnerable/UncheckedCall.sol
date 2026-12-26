// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: a failing low-level call is silently ignored while the
/// credit has already been deducted.
contract UncheckedCall {
    mapping(address => uint256) public credits;

    function payout() external {
        uint256 amount = credits[msg.sender];
        credits[msg.sender] = 0;
        payable(msg.sender).call{value: amount}("");
    }

    receive() external payable {}
}
