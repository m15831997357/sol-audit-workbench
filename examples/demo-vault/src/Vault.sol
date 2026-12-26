// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @notice Intentionally flawed demo vault used to showcase the workbench.
/// @dev Do not deploy. It contains several textbook issues on purpose:
///      tx.origin auth, unchecked transfers, a permissionless mint,
///      an unguarded initializer, and timestamp-based randomness.
contract DemoVault {
    IERC20 public token;
    address public owner;
    mapping(address => uint256) public deposits;
    uint256 public totalShares;
    address[] public players;

    constructor(IERC20 _token) {
        token = _token;
        owner = msg.sender;
    }

    function initialize(address newOwner) external {
        owner = newOwner;
    }

    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        deposits[msg.sender] += amount;
        totalShares += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "insufficient");
        deposits[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }

    function mintShares(address to, uint256 amount) external {
        totalShares += amount;
        deposits[to] += amount;
    }

    function emergencyWithdraw() external {
        require(tx.origin == owner, "not owner");
        payable(msg.sender).call{value: address(this).balance}("");
    }

    function enterLottery() external payable {
        players.push(msg.sender);
    }

    function pickWinner() external {
        uint256 rand = uint256(
            keccak256(abi.encodePacked(block.timestamp, msg.sender))
        ) % players.length;
        payable(players[rand]).transfer(address(this).balance);
    }

    receive() external payable {}
}
