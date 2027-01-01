// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {AgoreumEscrowV2} from "../../src/AgoreumEscrowV2.sol";
import {MockUSDC} from "../mocks/Mocks.sol";

/// @notice Symbolic checks of createEscrowFor: for every caller, amount, limit
///         and moment, not for the ones a fuzzer happened to try.
contract EscrowV2SpendingHalmos is Test {
    AgoreumEscrowV2 internal escrow;
    MockUSDC internal usdc;

    address internal constant ADMIN = address(0xA11CE);
    address internal constant FEE = address(0xFEE);
    address internal constant BUYER = address(0xB0B0);
    address internal constant SPENDER = address(0x5BE4D);
    address internal constant PROVIDER = address(0xBEEF);
    uint256 internal constant HAS = 5_000e6;
    bytes32 internal constant ID = bytes32(uint256(1));

    function setUp() public {
        usdc = new MockUSDC();
        escrow = new AgoreumEscrowV2(ADMIN, ADMIN, FEE, 250, address(usdc), 250e6, HAS);
        usdc.mint(BUYER, HAS);
        vm.prank(BUYER);
        usdc.approve(address(escrow), type(uint256).max);
    }

    function _openAs(address caller, uint256 amount, uint64 review) internal returns (bool ok) {
        vm.prank(caller);
        (ok,) = address(escrow)
            .call(
                abi.encodeCall(
                    AgoreumEscrowV2.createEscrowFor,
                    (BUYER, ID, PROVIDER, address(usdc), amount, 1 days, review)
                )
            );
    }

    /// Whoever calls it, whatever they ask: only the approved spender, only within
    /// the limits and the time, and never with less than three days to look.
    function check_onlyTheApprovedSpenderWithinTheApproval(
        address caller,
        uint256 amount,
        uint256 limit,
        uint256 each,
        uint64 lasting,
        uint256 later,
        uint64 review
    ) public {
        vm.assume(limit > 0 && each > 0 && each <= limit);
        vm.assume(lasting > 0 && lasting <= 365 days && later <= 800 days);
        uint64 until = uint64(block.timestamp) + lasting;
        vm.prank(BUYER);
        escrow.approveSpending(SPENDER, address(usdc), limit, each, until);
        vm.warp(block.timestamp + later);

        if (_openAs(caller, amount, review)) {
            assert(caller == SPENDER);
            assert(amount > 0 && amount <= each && amount <= limit);
            // forge-lint: disable-next-line(block-timestamp)
            assert(block.timestamp <= until);
            assert(review >= 3 days);
            assert(escrow.getEscrow(ID).buyer == BUYER);
            assert(usdc.balanceOf(BUYER) == HAS - amount);
            assert(escrow.spendingOf(BUYER, SPENDER, address(usdc)).left == limit - amount);
        } else {
            assert(usdc.balanceOf(BUYER) == HAS);
            assert(escrow.spendingOf(BUYER, SPENDER, address(usdc)).left == limit);
        }
    }

    /// Once taken back, nobody opens anything for the buyer.
    function check_nothingOpensAfterItIsTakenBack(address caller, uint256 amount) public {
        vm.startPrank(BUYER);
        escrow.approveSpending(
            SPENDER, address(usdc), 100e6, 100e6, uint64(block.timestamp + 1 days)
        );
        escrow.approveSpending(SPENDER, address(usdc), 0, 0, 0);
        vm.stopPrank();
        assert(!_openAs(caller, amount, 3 days));
    }

    /// Every refund of an escrow a spender opened reaches the buyer in full.
    function check_aRefundReachesTheBuyerInFull(uint256 amount) public {
        vm.assume(amount > 0 && amount <= 250e6);
        vm.prank(BUYER);
        escrow.approveSpending(
            SPENDER, address(usdc), 250e6, 250e6, uint64(block.timestamp + 1 days)
        );
        assert(_openAs(SPENDER, amount, 3 days));
        vm.prank(PROVIDER);
        escrow.refund(ID);
        assert(usdc.balanceOf(BUYER) == HAS);
        assert(usdc.balanceOf(SPENDER) == 0 && usdc.balanceOf(address(escrow)) == 0);
    }
}
