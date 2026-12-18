// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {MagiDepositV2} from "../src/MagiDepositV2.sol";
import {Vm, MockToken} from "./MagiDeposit.t.sol";

contract MagiDepositV2Test {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant VAULT = address(0x88CBBA6B5e5d2c20d9cFC55f3b2fc18d073cCF14);
    address constant USER = address(0xA11CE);
    bytes32 constant DEPOSIT_SIG = keccak256("Deposit(address,address,uint256,string)");
    // A swap to a Bitcoin taproot receiver on Magi with the minimum and the
    // interface fee: 168 bytes, over MagiDeposit's 128.
    string constant LONG_SWAP =
        "s=did:pkh:bip122:000000000019d6689c085ae165831e93:bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr&a=starpro&c=MAGI&m=1234567890123&b=hive:altera.app&r=25";
    MagiDepositV2 d;

    function setUp() public {
        d = new MagiDepositV2(VAULT);
    }

    function _eq(uint256 a, uint256 b, string memory m) internal pure {
        require(a == b, m);
    }

    function testTheBoundIs256Bytes() public {
        vm.deal(USER, 1 ether);
        vm.prank(USER);
        d.deposit{value: 1}(string(new bytes(256)));
        vm.prank(USER);
        vm.expectRevert(MagiDepositV2.BadRecipient.selector);
        d.deposit{value: 1}(string(new bytes(257)));
        vm.prank(USER);
        vm.expectRevert(MagiDepositV2.BadRecipient.selector);
        d.deposit{value: 1}("");
    }

    function testATokenSwapWithTheFeeFitsAndIsLoggedWhole() public {
        _eq(bytes(LONG_SWAP).length, 168, "test instruction length");
        MockToken t = new MockToken();
        t.mint(USER, 5e6);
        vm.prank(USER);
        t.approve(address(d), 5e6);
        vm.recordLogs();
        vm.prank(USER);
        d.depositToken(address(t), 3e6, LONG_SWAP);
        _eq(t.balanceOf(VAULT), 3e6, "vault");
        _eq(t.balanceOf(address(d)), 0, "contract holds nothing");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _eq(logs.length, 2, "Transfer then Deposit");
        require(logs[1].emitter == address(d), "emitter");
        // The bridge reads both versions with one parser: same event, same encoding.
        require(logs[1].topics[0] == DEPOSIT_SIG, "same Deposit event as MagiDeposit");
        (uint256 amount, string memory recipient) = abi.decode(logs[1].data, (uint256, string));
        _eq(amount, 3e6, "amount");
        require(keccak256(bytes(recipient)) == keccak256(bytes(LONG_SWAP)), "recipient logged whole");
    }

    /// account-mapping derives this contract's address from these exact bytes
    /// (constants.DepositCreationCodeV2); a compiler or source change must
    /// update both, and this hash, together.
    function testCreationCodeIsTheOneTheBridgeDerivesItsAddressFrom() public pure {
        require(
            keccak256(type(MagiDepositV2).creationCode) == 0xc727ea3c5ec544dc3ba14374e751036ed061ca7bb4122ba6417d4b4f0fc6e105,
            "creation code changed: update account-mapping's DepositCreationCodeV2"
        );
    }

    function testPlainETHIsRefused() public {
        vm.deal(USER, 1 ether);
        vm.prank(USER);
        (bool ok,) = address(d).call{value: 1}("");
        require(!ok, "a plain transfer to the deposit contract must revert");
    }
}
