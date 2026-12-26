// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: initialize() can be called again by anyone to seize
/// ownership, e.g. on an uninitialized proxy implementation.
contract UnguardedInitialize {
    address public owner;

    function initialize(address newOwner) external {
        owner = newOwner;
    }
}
