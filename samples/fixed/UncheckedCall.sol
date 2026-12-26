// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: check the success flag and revert (restoring the credit)
/// when the transfer fails.
contract UncheckedCall {
    mapping(address => uint256) public credits;

    function payout() external {
        uint256 amount = credits[msg.sender];
        credits[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }

    receive() external payable {}
}
