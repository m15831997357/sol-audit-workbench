// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: a one-time initializer guard (OpenZeppelin Initializable is
/// the production choice).
contract UnguardedInitialize {
    address public owner;
    bool private initialized;

    modifier initializer() {
        require(!initialized, "already initialized");
        initialized = true;
        _;
    }

    function initialize(address newOwner) external initializer {
        owner = newOwner;
    }
}
