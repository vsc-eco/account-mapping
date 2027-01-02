// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/// @title VaultBackup
/// @notice The code the Magi bridge's vault address carries (EIP-7702). The vault
/// stays the plain address its TSS key pays from, and has the code before its first
/// deposit. A transfer to it takes a little more than 21,000 gas: wallets that ask
/// the node how much get it right, one sent with exactly 21,000 fails and the ETH
/// stays with the sender. If that key can no longer sign, `backup` (a shared
/// 2 of 3 wallet) announces it with start(), waits WAIT in public, and may then
/// move what the vault holds for WINDOW. An announcement nobody wants is ended by
/// the bridge moving the money to a new vault, as at every vault change.
///
/// Runs in the vault's own account: address(this) is the vault, and so is the
/// storage. The one slot is named after this contract's own address, so another
/// version attached later never finds an old announcement.
contract VaultBackup {
    uint256 public constant WAIT = 30 days;
    uint256 public constant WINDOW = 14 days;

    /// @notice The only address that may announce and move.
    address public immutable backup;
    bytes32 private immutable slot;

    event Started(uint256 readyAt);
    event Stopped();
    event Moved(address indexed to, uint256 value, bytes data);

    error ZeroBackup();
    error NotBackup();
    error NotReady();
    error AlreadyStarted();
    error MoveFailed();

    constructor(address backup_) {
        if (backup_ == address(0)) revert ZeroBackup();
        backup = backup_;
        slot = keccak256(abi.encode("magi.vault.backup", address(this)));
    }

    receive() external payable {}

    /// @dev An ETH deposit carries its instructions as data ("swap_to=..."): taken like
    /// on a plain address. Text never starts with one of the function selectors here.
    fallback() external payable {}

    /// @notice When the backup may move the money; 0: nothing announced.
    function readyAt() public view returns (uint256 at) {
        bytes32 s = slot;
        assembly {
            at := sload(s)
        }
    }

    /// @notice Announce it. A running announcement cannot be announced again, one
    /// whose window has passed can.
    function start() external {
        if (msg.sender != backup) revert NotBackup();
        uint256 at = readyAt();
        if (at != 0 && block.timestamp < at + WINDOW) revert AlreadyStarted();
        _set(block.timestamp + WAIT);
        emit Started(block.timestamp + WAIT);
    }

    /// @notice Take the announcement back.
    function stop() external {
        if (msg.sender != backup) revert NotBackup();
        _set(0);
        emit Stopped();
    }

    /// @notice Call `to` from the vault with `value` and `data`: an ETH transfer, or
    /// a token's transfer.
    function move(address to, uint256 value, bytes calldata data) external {
        if (msg.sender != backup) revert NotBackup();
        uint256 at = readyAt();
        if (at == 0 || block.timestamp < at || block.timestamp >= at + WINDOW) revert NotReady();
        (bool ok,) = to.call{value: value}(data);
        if (!ok) revert MoveFailed();
        emit Moved(to, value, data);
    }

    function _set(uint256 at) private {
        bytes32 s = slot;
        assembly {
            sstore(s, at)
        }
    }
}
