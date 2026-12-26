// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: no selfdestruct; shutdown is a governed pause instead.
contract Selfdestruct {
    address public owner;
    bool public paused;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function shutdown() external onlyOwner {
        paused = true;
    }

    receive() external payable {}
}
