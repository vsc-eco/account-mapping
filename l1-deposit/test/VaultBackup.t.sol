// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {VaultBackup} from "../src/VaultBackup.sol";
import {MagiDepositV2} from "../src/MagiDepositV2.sol";
import {MockToken} from "./MagiDeposit.t.sol";

interface Vm7702 {
    function addr(uint256 key) external returns (address);
    function deal(address who, uint256 amount) external;
    function prank(address sender) external;
    function warp(uint256 time) external;
    function expectRevert(bytes4 sel) external;
    function signAndAttachDelegation(address implementation, uint256 key) external;
}

/// Moves like USDC: transfer returns true.
contract PayToken is MockToken {
    function transfer(address to, uint256 v) external returns (bool) {
        require(balanceOf[msg.sender] >= v, "insufficient");
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
        return true;
    }
}

contract VaultBackupTest {
    Vm7702 constant vm = Vm7702(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant KEY = 0xB0B5;
    address constant BACKUP = address(0xBAC0);
    address constant OTHER = address(0xA11CE);
    address payable constant SAFE = payable(address(0x5AFE));
    address payable vault;
    VaultBackup code;
    PayToken usdc;

    function setUp() public {
        vm.warp(1_800_000_000);
        vault = payable(vm.addr(KEY));
        code = new VaultBackup(BACKUP);
        usdc = new PayToken();
        vm.deal(vault, 10 ether);
        usdc.mint(vault, 5e6);
        _attach(code);
    }

    /// What the bridge does: the vault's key signs once, anyone sends it.
    function _attach(VaultBackup c) internal {
        vm.signAndAttachDelegation(address(c), KEY);
        (bool ok,) = address(0).call("");
        require(ok, "the call that carries the authorization");
        require(vault.codehash == keccak256(abi.encodePacked(hex"ef0100", address(c))), "delegated");
    }

    function _asVault() internal view returns (VaultBackup) {
        return VaultBackup(vault);
    }

    function _start() internal {
        vm.prank(BACKUP);
        _asVault().start();
    }

    function testMoneyAndAddressStay() public {
        require(vault.balance == 10 ether && usdc.balanceOf(vault) == 5e6, "nothing moved");
        // a plain deposit, and one through the deposit contract
        vm.deal(OTHER, 3 ether);
        vm.prank(OTHER);
        (bool ok,) = vault.call{value: 1 ether}("");
        require(ok, "plain deposit");
        MagiDepositV2 d = new MagiDepositV2(vault);
        vm.prank(OTHER);
        d.deposit{value: 1 ether}("hive:alice");
        require(vault.balance == 12 ether, "both arrived");
        // the vault still pays
        vm.prank(vault);
        (ok,) = SAFE.call{value: 2 ether}("");
        require(ok && SAFE.balance == 2 ether, "payout");
        vm.prank(vault);
        usdc.transfer(SAFE, 1e6);
        require(usdc.balanceOf(SAFE) == 1e6, "token payout");
    }

    /// A deposit with its instructions arrives, and does nothing else.
    function testADepositWithInstructionsArrives() public {
        string[5] memory data = [
            "deposit_to=hive:alice",
            "swap_to=hive:alice&asset_out=hbd&min_amount_out=1",
            "to_reserve=1",
            "a",
            unicode"\u010d=1"
        ];
        for (uint256 i; i < data.length; i++) {
            uint256 before = vault.balance;
            vm.deal(OTHER, 1 ether);
            vm.prank(OTHER);
            (bool ok,) = vault.call{value: 1 ether}(bytes(data[i]));
            require(ok && vault.balance == before + 1 ether, data[i]);
        }
        bytes4[7] memory fns = [
            VaultBackup.start.selector,
            VaultBackup.stop.selector,
            VaultBackup.move.selector,
            code.readyAt.selector,
            code.backup.selector,
            code.WAIT.selector,
            code.WINDOW.selector
        ];
        for (uint256 i; i < fns.length; i++) {
            bool plain = true;
            for (uint256 j; j < 4; j++) {
                plain = plain && uint8(fns[i][j]) < 0x80;
            }
            require(!plain, "a selector that is plain text");
        }
    }

    function testTheBackupMovesEverythingAfterTheWait() public {
        _start();
        vm.warp(1_800_000_000 + 30 days);
        vm.prank(BACKUP);
        _asVault().move(SAFE, 10 ether, "");
        vm.prank(BACKUP);
        _asVault().move(address(usdc), 0, abi.encodeCall(PayToken.transfer, (SAFE, 5e6)));
        require(SAFE.balance == 10 ether && usdc.balanceOf(SAFE) == 5e6, "all of it");
        require(vault.balance == 0 && usdc.balanceOf(vault) == 0, "nothing left");
    }

    function testNotOneSecondEarlier() public {
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.NotReady.selector);
        _asVault().move(SAFE, 1, "");
        _start();
        vm.warp(1_800_000_000 + 30 days - 1);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.NotReady.selector);
        _asVault().move(SAFE, 1, "");
    }

    function testAnOldAnnouncementOpensNothing() public {
        _start();
        vm.warp(1_800_000_000 + 44 days);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.NotReady.selector);
        _asVault().move(SAFE, 1, "");
        _start(); // it can be announced again, and waits again
        require(_asVault().readyAt() == 1_800_000_000 + 74 days, "a new wait");
    }

    function testAnnouncingAgainDoesNotMoveTheDate() public {
        _start();
        vm.warp(1_800_000_000 + 10 days);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.AlreadyStarted.selector);
        _asVault().start();
    }

    function testStop() public {
        _start();
        vm.prank(BACKUP);
        _asVault().stop();
        vm.warp(1_800_000_000 + 31 days);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.NotReady.selector);
        _asVault().move(SAFE, 1, "");
    }

    function testNobodyElse() public {
        address[3] memory who = [OTHER, vault, address(this)];
        for (uint256 i; i < 3; i++) {
            vm.prank(who[i]);
            vm.expectRevert(VaultBackup.NotBackup.selector);
            _asVault().start();
            vm.prank(who[i]);
            vm.expectRevert(VaultBackup.NotBackup.selector);
            _asVault().stop();
            vm.prank(who[i]);
            vm.expectRevert(VaultBackup.NotBackup.selector);
            _asVault().move(OTHER, 1, "");
        }
    }

    function testAFailedMoveIsNotSilent() public {
        _start();
        vm.warp(1_800_000_000 + 30 days);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.MoveFailed.selector);
        _asVault().move(SAFE, 11 ether, "");
    }

    /// Another version attached later starts without the old announcement.
    function testAnotherVersionFindsNoOldAnnouncement() public {
        _start();
        VaultBackup second = new VaultBackup(OTHER);
        _attach(second);
        require(_asVault().readyAt() == 0, "fresh");
        vm.warp(1_800_000_000 + 31 days);
        vm.prank(BACKUP);
        vm.expectRevert(VaultBackup.NotBackup.selector);
        _asVault().move(SAFE, 1, "");
        vm.prank(OTHER);
        vm.expectRevert(VaultBackup.NotReady.selector);
        _asVault().move(SAFE, 1, "");
    }
}
