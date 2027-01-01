// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {MockUSDC, FeeOnTransferToken, ReentrantToken} from "./mocks/Mocks.sol";

/// @dev Every way out of Funded and Disputed, both ends. Keys come from labels
///      (makeAddrAndKey), never small integers.
contract AgoreumEscrowV2Test is Test {
    AgoreumEscrowV2 internal escrow;
    MockUSDC internal usdc;

    address internal admin = makeAddr("v2-admin");
    address internal feeRecipient = makeAddr("v2-fee-recipient");
    address internal buyer;
    uint256 internal buyerKey;
    address internal provider;
    uint256 internal providerKey;
    address internal evaluator = makeAddr("v2-evaluator");
    address internal stranger = makeAddr("v2-stranger");

    uint256 internal constant FEE_BPS = 250;
    uint256 internal constant AMOUNT = 200e6;
    uint64 internal constant DELIVERY_WINDOW = 3 days;
    uint64 internal constant AUTO_RELEASE_WINDOW = 3 days;
    bytes32 internal constant ID = keccak256("v2-order-1");

    function setUp() public {
        (buyer, buyerKey) = makeAddrAndKey("v2-buyer");
        (provider, providerKey) = makeAddrAndKey("v2-provider");
        usdc = new MockUSDC();
        escrow = new AgoreumEscrowV2(
            admin, admin, feeRecipient, FEE_BPS, address(usdc), 250e6, 25_000e6
        );
        usdc.mint(buyer, 1_000_000e6);
        vm.prank(buyer);
        usdc.approve(address(escrow), type(uint256).max);
    }

    // ------------------------------------------------------------ helpers

    function _create(address eval) internal {
        vm.prank(buyer);
        escrow.createEscrow(
            ID, provider, address(usdc), AMOUNT, DELIVERY_WINDOW, AUTO_RELEASE_WINDOW, eval
        );
    }

    function _create() internal {
        _create(address(0));
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _fee(uint256 gross) internal pure returns (uint256) {
        return (gross * FEE_BPS) / 10_000;
    }

    function _disputeAsBuyer() internal {
        vm.prank(buyer);
        escrow.dispute(ID, "not what was ordered");
    }

    function _assertEmpty() internal view {
        assertEq(escrow.totalLocked(address(usdc)), 0, "something still counted as locked");
        assertEq(usdc.balanceOf(address(escrow)), 0, "the contract kept money");
    }

    // ------------------------------------------------------------ creation

    function test_creation_freezes_fee_split_and_evaluator() public {
        _create(evaluator);
        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(ID);
        assertEq(e.feeBps, FEE_BPS);
        assertEq(e.defaultSplitBps, 5_000);
        assertEq(e.evaluator, evaluator);
        assertEq(uint8(e.status), uint8(AgoreumEscrowV2.Status.Funded));
        vm.prank(admin);
        escrow.setFeeConfig(1_000, feeRecipient);
        assertEq(
            escrow.getEscrow(ID).feeBps, FEE_BPS, "a fee change reached an escrow already made"
        );
    }

    function test_a_party_cannot_be_its_own_evaluator() public {
        vm.startPrank(buyer);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrow(
            ID, provider, address(usdc), AMOUNT, DELIVERY_WINDOW, AUTO_RELEASE_WINDOW, buyer
        );
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrow(
            ID, provider, address(usdc), AMOUNT, DELIVERY_WINDOW, AUTO_RELEASE_WINDOW, provider
        );
        vm.stopPrank();
    }

    // ------------------------------------------------------------ concede at any time

    function test_the_provider_can_concede_a_dispute() public {
        _create();
        _disputeAsBuyer();
        vm.prank(provider);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), 1_000_000e6, "the buyer did not get everything back");
        _assertEmpty();
    }

    function test_the_buyer_can_concede_a_dispute() public {
        _create();
        vm.prank(provider);
        escrow.markDelivered(ID);
        vm.prank(provider);
        escrow.dispute(ID, "buyer silent");
        vm.prank(buyer);
        escrow.release(ID);
        assertEq(usdc.balanceOf(provider), AMOUNT - _fee(AMOUNT));
        assertEq(usdc.balanceOf(feeRecipient), _fee(AMOUNT));
        _assertEmpty();
    }

    /// A provider with nothing delivered cannot dispute, so it cannot hold back
    /// the buyer's refund after the deadline (2026-12-15 report). Both ends: the
    /// buyer still refunds alone, and once delivery is recorded the provider may
    /// dispute.
    function test_an_undelivered_provider_cannot_dispute_but_a_delivered_one_can() public {
        _create();
        vm.warp(block.timestamp + DELIVERY_WINDOW + 5 days);
        vm.prank(provider);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotDelivered.selector, ID));
        escrow.dispute(ID, "grief");
        vm.prank(buyer);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), 1_000_000e6, "the buyer's refund was held back");
        _assertEmpty();

        bytes32 other = keccak256("v2-delivered-dispute");
        vm.prank(buyer);
        escrow.createEscrow(
            other, provider, address(usdc), AMOUNT, DELIVERY_WINDOW, AUTO_RELEASE_WINDOW, address(0)
        );
        vm.prank(provider);
        escrow.markDelivered(other);
        vm.prank(provider);
        escrow.dispute(other, "buyer silent");
        assertEq(uint8(escrow.getEscrow(other).status), uint8(AgoreumEscrowV2.Status.Disputed));
    }

    function test_nobody_else_takes_a_disputed_escrow_alone() public {
        _create();
        vm.prank(provider);
        escrow.markDelivered(ID);
        _disputeAsBuyer();
        vm.warp(block.timestamp + 365 days);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, stranger));
        escrow.release(ID);
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, buyer));
        escrow.refund(ID);
        vm.prank(provider);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, provider));
        escrow.release(ID);
    }

    // ------------------------------------------------------------ the usual paths

    function test_auto_release_after_delivery_and_not_before() public {
        _create();
        vm.prank(provider);
        escrow.markDelivered(ID);
        uint64 releaseAt = escrow.getEscrow(ID).autoReleaseAt;
        vm.warp(releaseAt - 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, stranger));
        escrow.release(ID);
        vm.warp(releaseAt);
        vm.prank(stranger);
        escrow.release(ID);
        assertEq(usdc.balanceOf(provider), AMOUNT - _fee(AMOUNT));
        _assertEmpty();
    }

    function test_the_buyer_reclaims_after_the_deadline_with_no_delivery() public {
        _create();
        uint64 deadline = escrow.getEscrow(ID).deliveryDeadline;
        vm.warp(deadline - 1);
        vm.prank(buyer);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.DeadlineNotReached.selector, deadline, deadline - 1
            )
        );
        escrow.refund(ID);
        vm.warp(deadline);
        vm.prank(buyer);
        escrow.refund(ID);
        _assertEmpty();
    }

    // ------------------------------------------------------------ settlement by both parties

    function test_both_parties_settle_a_split_and_anyone_submits_it() public {
        _create();
        _disputeAsBuyer();
        uint256 split = 120e6;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = escrow.settlementDigest(ID, split, deadline);
        vm.prank(stranger);
        escrow.settleByParties(
            ID, split, deadline, _sign(buyerKey, digest), _sign(providerKey, digest)
        );
        assertEq(usdc.balanceOf(provider), split - _fee(split));
        assertEq(usdc.balanceOf(feeRecipient), _fee(split));
        assertEq(usdc.balanceOf(buyer), 1_000_000e6 - split);
        assertEq(uint8(escrow.statusOf(ID)), uint8(AgoreumEscrowV2.Status.Settled));
        _assertEmpty();
    }

    function test_a_settlement_needs_both_signatures_on_the_same_terms() public {
        _create();
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = escrow.settlementDigest(ID, 150e6, deadline);
        bytes32 other = escrow.settlementDigest(ID, 50e6, deadline);
        bytes memory buyerSig = _sign(buyerKey, digest);
        // The provider signed a different split.
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.settleByParties(ID, 150e6, deadline, buyerSig, _sign(providerKey, other));
        // The provider's signature twice, no buyer.
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.settleByParties(
            ID, 150e6, deadline, _sign(providerKey, digest), _sign(providerKey, digest)
        );
        assertEq(uint8(escrow.statusOf(ID)), uint8(AgoreumEscrowV2.Status.Funded));
    }

    function test_an_expired_or_used_settlement_is_refused() public {
        _create();
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = escrow.settlementDigest(ID, 100e6, deadline);
        bytes memory b = _sign(buyerKey, digest);
        bytes memory p = _sign(providerKey, digest);
        vm.warp(deadline + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.SignatureExpired.selector, deadline, deadline + 1
            )
        );
        escrow.settleByParties(ID, 100e6, deadline, b, p);
        vm.warp(deadline);
        escrow.settleByParties(ID, 100e6, deadline, b, p);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.InvalidStatus.selector, ID, AgoreumEscrowV2.Status.Settled
            )
        );
        escrow.settleByParties(ID, 100e6, deadline, b, p);
    }

    function test_a_split_above_the_amount_is_refused() public {
        _create();
        uint256 deadline = block.timestamp + 1 days;
        uint256 tooMuch = AMOUNT + 1;
        bytes32 digest = escrow.settlementDigest(ID, tooMuch, deadline);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SplitExceedsAmount.selector, tooMuch, AMOUNT)
        );
        escrow.settleByParties(
            ID, tooMuch, deadline, _sign(buyerKey, digest), _sign(providerKey, digest)
        );
    }

    // ------------------------------------------------------------ the evaluator the parties named

    function test_the_named_evaluator_settles_within_the_window_only() public {
        _create(evaluator);
        _disputeAsBuyer();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, stranger));
        escrow.settleByEvaluator(ID, 80e6);
        vm.prank(evaluator);
        escrow.settleByEvaluator(ID, 80e6);
        assertEq(usdc.balanceOf(provider), 80e6 - _fee(80e6));
        assertEq(usdc.balanceOf(buyer), 1_000_000e6 - 80e6);
        _assertEmpty();
    }

    function test_the_evaluator_cannot_act_after_the_window_or_without_a_dispute() public {
        _create(evaluator);
        vm.prank(evaluator);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.InvalidStatus.selector, ID, AgoreumEscrowV2.Status.Funded
            )
        );
        escrow.settleByEvaluator(ID, 0);
        _disputeAsBuyer();
        uint64 until = escrow.getEscrow(ID).disputedAt + escrow.DISPUTE_WINDOW();
        vm.warp(until);
        vm.prank(evaluator);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.DisputeWindowClosed.selector, until, until)
        );
        escrow.settleByEvaluator(ID, 0);
    }

    function test_with_no_evaluator_named_nobody_can_evaluate() public {
        _create();
        _disputeAsBuyer();
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, admin));
        escrow.settleByEvaluator(ID, AMOUNT);
    }

    // ------------------------------------------------------------ the rule fixed at creation

    function test_an_unsettled_dispute_without_delivery_refunds_the_buyer_on_time() public {
        _create();
        _disputeAsBuyer();
        uint64 until = escrow.getEscrow(ID).disputedAt + escrow.DISPUTE_WINDOW();
        vm.warp(until - 1);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.DisputeWindowOpen.selector, until, until - 1)
        );
        escrow.settleByRule(ID);
        vm.warp(until);
        vm.prank(stranger);
        escrow.settleByRule(ID);
        assertEq(usdc.balanceOf(buyer), 1_000_000e6);
        assertEq(usdc.balanceOf(provider), 0);
        _assertEmpty();
    }

    function test_an_unsettled_dispute_after_delivery_splits_in_half() public {
        _create();
        vm.prank(provider);
        escrow.markDelivered(ID);
        _disputeAsBuyer();
        vm.warp(escrow.getEscrow(ID).disputedAt + escrow.DISPUTE_WINDOW());
        escrow.settleByRule(ID);
        uint256 half = AMOUNT / 2;
        assertEq(usdc.balanceOf(provider), half - _fee(half));
        assertEq(usdc.balanceOf(feeRecipient), _fee(half));
        assertEq(usdc.balanceOf(buyer), 1_000_000e6 - AMOUNT + (AMOUNT - half));
        _assertEmpty();
    }

    // ------------------------------------------------------------ delivery statement bound to the terms

    function test_a_delivery_signature_binds_the_terms_and_expires() public {
        // Signed before the escrow existed: its terms hash was of an empty record.
        uint256 deadline = block.timestamp + 30 days;
        bytes memory early = _sign(providerKey, escrow.deliveryDigest(ID, deadline));
        _create();
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.markDeliveredWithSig(ID, deadline, early);

        bytes memory good = _sign(providerKey, escrow.deliveryDigest(ID, deadline));
        vm.warp(deadline + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.SignatureExpired.selector, deadline, deadline + 1
            )
        );
        escrow.markDeliveredWithSig(ID, deadline, good);
    }

    function test_a_current_delivery_signature_is_recorded() public {
        _create();
        uint256 deadline = block.timestamp + 1 days;
        vm.prank(stranger);
        escrow.markDeliveredWithSig(
            ID, deadline, _sign(providerKey, escrow.deliveryDigest(ID, deadline))
        );
        assertGt(escrow.getEscrow(ID).deliveredAt, 0);
    }

    // ------------------------------------------------------------ what admin can and cannot do

    function test_pause_stops_new_escrows_only() public {
        _create();
        vm.prank(admin);
        escrow.pause();
        vm.prank(buyer);
        vm.expectRevert();
        escrow.createEscrow(
            keccak256("v2-order-2"), provider, address(usdc), 1e6, 1 days, 1 days, address(0)
        );
        _disputeAsBuyer();
        vm.prank(provider);
        escrow.refund(ID);
        _assertEmpty();
    }

    function test_no_admin_power_moves_held_money() public {
        _create(evaluator);
        _disputeAsBuyer();
        uint256 held = usdc.balanceOf(address(escrow));
        vm.startPrank(admin);
        escrow.setFeeConfig(1_000, stranger);
        escrow.setCaps(address(usdc), 1, 1);
        escrow.tightenCaps(address(usdc), 0, 0);
        escrow.pause();
        escrow.grantRole(escrow.GOVERNOR_ROLE(), stranger);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, admin));
        escrow.settleByEvaluator(ID, AMOUNT);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, admin));
        escrow.release(ID);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, admin));
        escrow.refund(ID);
        vm.stopPrank();
        assertEq(usdc.balanceOf(address(escrow)), held, "an admin action moved held money");
        // And the fee change does not reach this escrow: the evaluator's split pays the frozen 2.5%.
        vm.prank(evaluator);
        escrow.settleByEvaluator(ID, 100e6);
        assertEq(
            usdc.balanceOf(stranger),
            _fee(100e6),
            "the new recipient got the frozen fee, at the frozen rate"
        );
    }

    // ------------------------------------------------------------ hostile tokens

    /// @dev The record is written before the transfer (no state change after an
    ///      external call); a token that delivers less must still be refused, and
    ///      the revert must take the record and the capacity with it.
    function test_a_fee_on_transfer_token_is_refused_and_leaves_nothing() public {
        FeeOnTransferToken feeToken = new FeeOnTransferToken(100); // 1%
        vm.prank(admin);
        escrow.setCaps(address(feeToken), type(uint256).max, type(uint256).max);
        feeToken.mint(buyer, AMOUNT);
        vm.startPrank(buyer);
        feeToken.approve(address(escrow), AMOUNT);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.UnsupportedToken.selector, AMOUNT, AMOUNT - (AMOUNT / 100)
            )
        );
        escrow.createEscrow(
            ID,
            provider,
            address(feeToken),
            AMOUNT,
            DELIVERY_WINDOW,
            AUTO_RELEASE_WINDOW,
            address(0)
        );
        vm.stopPrank();
        assertEq(
            uint256(escrow.statusOf(ID)), uint256(AgoreumEscrowV2.Status.None), "no record survives"
        );
        assertEq(escrow.totalLocked(address(feeToken)), 0, "no capacity taken");
        assertEq(feeToken.balanceOf(buyer), AMOUNT, "the buyer keeps the tokens");
    }

    function test_a_token_that_reenters_release_on_payout_pays_once() public {
        ReentrantToken evil = new ReentrantToken();
        vm.prank(admin);
        escrow.setCaps(address(evil), type(uint256).max, type(uint256).max);
        evil.mint(buyer, AMOUNT);
        vm.startPrank(buyer);
        evil.approve(address(escrow), AMOUNT);
        escrow.createEscrow(
            ID, provider, address(evil), AMOUNT, DELIVERY_WINDOW, AUTO_RELEASE_WINDOW, address(0)
        );
        vm.stopPrank();
        evil.arm(address(escrow), abi.encodeCall(AgoreumEscrowV2.release, (ID)));
        vm.prank(buyer);
        escrow.release(ID);
        assertEq(evil.reentryAttempts(), 1, "the token did try to re-enter");
        assertFalse(evil.lastReentrySucceeded(), "the second release was refused");
        assertEq(
            evil.lastReentryReturn(),
            abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector),
            "refused by the reentrancy guard itself"
        );
        assertEq(evil.balanceOf(provider), AMOUNT - _fee(AMOUNT), "paid once");
        assertEq(evil.balanceOf(address(escrow)), 0);
        assertEq(escrow.totalLocked(address(evil)), 0);
    }

    // ------------------------------------------------------------ born in its final role shape

    function test_roles_are_split_at_birth() public {
        address timelock = makeAddr("v2-timelock");
        address safe = makeAddr("v2-safe");
        AgoreumEscrowV2 split =
            new AgoreumEscrowV2(timelock, safe, feeRecipient, FEE_BPS, address(usdc), 1, 1);
        bytes32 adminRole = split.DEFAULT_ADMIN_ROLE();
        bytes32 governorRole = split.GOVERNOR_ROLE();
        assertTrue(split.hasRole(adminRole, timelock));
        assertFalse(split.hasRole(governorRole, timelock));
        assertTrue(split.hasRole(governorRole, safe));
        assertFalse(split.hasRole(adminRole, safe));
        assertFalse(split.hasRole(adminRole, address(this)));
        assertFalse(split.hasRole(governorRole, address(this)));

        // The Safe pauses and lowers at once, but cannot raise caps or change the fee.
        vm.startPrank(safe);
        split.pause();
        split.tightenCaps(address(usdc), 0, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, safe, adminRole
            )
        );
        split.setCaps(address(usdc), 250e6, 25_000e6);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, safe, adminRole
            )
        );
        split.setFeeConfig(0, safe);
        vm.stopPrank();

        // The timelock raises caps and sets the fee, but does not pause by itself.
        vm.startPrank(timelock);
        split.setCaps(address(usdc), 250e6, 25_000e6);
        split.setFeeConfig(100, feeRecipient);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, timelock, governorRole
            )
        );
        split.unpause();
        vm.stopPrank();
    }

    function test_every_role_address_is_required() public {
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        new AgoreumEscrowV2(address(0), admin, feeRecipient, FEE_BPS, address(usdc), 1, 1);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        new AgoreumEscrowV2(admin, address(0), feeRecipient, FEE_BPS, address(usdc), 1, 1);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        new AgoreumEscrowV2(admin, admin, address(0), FEE_BPS, address(usdc), 1, 1);
    }

    // ------------------------------------------------------------ rules no test held until 2027-01-01

    function test_nobody_but_the_buyer_releases_undelivered_work() public {
        _create();
        vm.warp(escrow.getEscrow(ID).autoReleaseAt);
        address[2] memory others = [stranger, provider];
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotDelivered.selector, ID));
            vm.prank(others[i]);
            escrow.release(ID);
        }
    }

    function test_the_rule_ends_a_dispute_and_nothing_else() public {
        _create();
        vm.prank(provider);
        escrow.markDelivered(ID);
        vm.warp(block.timestamp + 31 days);
        vm.expectPartialRevert(AgoreumEscrowV2.InvalidStatus.selector);
        escrow.settleByRule(ID);
    }

    function test_only_the_provider_records_delivery_and_not_while_disputed() public {
        _create();
        address[2] memory others = [stranger, buyer];
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(
                abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, others[i])
            );
            vm.prank(others[i]);
            escrow.markDelivered(ID);
        }
        _disputeAsBuyer();
        vm.expectPartialRevert(AgoreumEscrowV2.InvalidStatus.selector);
        vm.prank(provider);
        escrow.markDelivered(ID);
    }

    function test_the_caps_hold_and_the_governor_only_lowers_them() public {
        address token = address(usdc);
        vm.startPrank(admin);
        escrow.tightenCaps(token, AMOUNT, AMOUNT * 2 - 1);
        vm.expectRevert(AgoreumEscrowV2.CapsMayOnlyBeLowered.selector);
        escrow.tightenCaps(token, AMOUNT + 1, AMOUNT * 2 - 1);
        vm.expectRevert(AgoreumEscrowV2.CapsMayOnlyBeLowered.selector);
        escrow.tightenCaps(token, AMOUNT, AMOUNT * 2);
        vm.expectPartialRevert(AgoreumEscrowV2.InvalidCaps.selector);
        escrow.setCaps(token, AMOUNT + 1, AMOUNT);
        vm.stopPrank();
        _create();
        vm.expectPartialRevert(AgoreumEscrowV2.TotalLockedAboveCap.selector);
        vm.prank(buyer);
        escrow.createEscrow("second", provider, token, AMOUNT, 1 days, 1 days, address(0));
        vm.expectPartialRevert(AgoreumEscrowV2.EscrowAboveCap.selector);
        vm.prank(buyer);
        escrow.createEscrow("large", provider, token, AMOUNT + 1, 1 days, 1 days, address(0));
    }

    function test_the_fee_has_a_ceiling_at_birth_and_after() public {
        uint256 most = escrow.MAX_FEE_BPS();
        vm.expectPartialRevert(AgoreumEscrowV2.FeeTooHigh.selector);
        new AgoreumEscrowV2(admin, admin, feeRecipient, most + 1, address(usdc), 1, 1);
        vm.startPrank(admin);
        vm.expectPartialRevert(AgoreumEscrowV2.FeeTooHigh.selector);
        escrow.setFeeConfig(most + 1, feeRecipient);
        escrow.setFeeConfig(most, feeRecipient);
        assertEq(escrow.feeBps(), most);
        vm.stopPrank();
    }

    function test_pausing_and_lowering_need_the_governor() public {
        bytes4 no = IAccessControl.AccessControlUnauthorizedAccount.selector;
        vm.startPrank(stranger);
        vm.expectPartialRevert(no);
        escrow.pause();
        vm.expectPartialRevert(no);
        escrow.tightenCaps(address(usdc), 0, 0);
        vm.stopPrank();
    }

    function test_each_window_has_two_ends() public {
        uint64 least = escrow.MIN_WINDOW();
        uint64 most = escrow.MAX_WINDOW();
        uint64[2][4] memory bad =
            [[least - 1, least], [most + 1, least], [least, least - 1], [least, most + 1]];
        vm.startPrank(buyer);
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(AgoreumEscrowV2.InvalidWindow.selector);
            escrow.createEscrow(
                ID, provider, address(usdc), AMOUNT, bad[i][0], bad[i][1], address(0)
            );
        }
        escrow.createEscrow(ID, provider, address(usdc), AMOUNT, least, most, address(0));
        vm.stopPrank();
    }
}
