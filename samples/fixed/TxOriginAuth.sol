// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: authorize the immediate caller with msg.sender.
contract TxOriginAuth {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function claim() external {
        require(msg.sender == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
