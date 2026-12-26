// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Fixed: verify the boolean result (SafeERC20 is the production choice,
/// as it also handles tokens that return nothing).
contract UncheckedErc20 {
    IERC20 public token;
    mapping(address => uint256) public credits;

    constructor(IERC20 _token) {
        token = _token;
    }

    function payout() external {
        uint256 amount = credits[msg.sender];
        credits[msg.sender] = 0;
        bool ok = token.transfer(msg.sender, amount);
        require(ok, "transfer failed");
    }
}
