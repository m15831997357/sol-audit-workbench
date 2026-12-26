// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Vulnerable: block.timestamp is predictable, so the "random" winner
/// can be computed (and gamed) before entering.
contract WeakRandomness {
    address[] public players;
    address public winner;

    function enter() external payable {
        players.push(msg.sender);
    }

    function pickWinner() external {
        uint256 rand = uint256(
            keccak256(abi.encodePacked(block.timestamp, msg.sender))
        ) % players.length;
        winner = players[rand];
    }
}
