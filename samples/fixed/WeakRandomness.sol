// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Fixed: randomness arrives from a verifiable oracle callback
/// (e.g. Chainlink VRF); only the coordinator may deliver it.
contract WeakRandomness {
    address[] public players;
    address public winner;
    address public immutable coordinator;

    constructor(address _coordinator) {
        coordinator = _coordinator;
    }

    modifier onlyCoordinator() {
        require(msg.sender == coordinator, "not coordinator");
        _;
    }

    function enter() external payable {
        players.push(msg.sender);
    }

    function fulfillRandomness(uint256 randomWord) external onlyCoordinator {
        winner = players[randomWord % players.length];
    }
}
