// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: tx.origin authentication can be phished via an
/// intermediate contract.
contract TxOriginAuth {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function claim() external {
        require(tx.origin == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable {}
}
