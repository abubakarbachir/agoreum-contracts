// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {MockUSDC, FeeOnTransferToken} from "./mocks/Mocks.sol";

/// @dev A buyer lets their agent's key open escrows. The buyer approved it with a
///      limit, the tokens are the buyer's, and the buyer controls every escrow.
contract AgoreumEscrowV2SpendingTest is Test {
    AgoreumEscrowV2 internal escrow;
    MockUSDC internal usdc;

    address internal admin = makeAddr("sp-admin");
    address internal feeRecipient = makeAddr("sp-fee-recipient");
    address internal buyer = makeAddr("sp-buyer");
    address internal agent = makeAddr("sp-agent-key");
    address internal provider = makeAddr("sp-provider");
    address internal stranger = makeAddr("sp-stranger");

    uint256 internal constant LIMIT = 100e6;
    uint256 internal constant EACH = 40e6;
    uint256 internal constant AMOUNT = 30e6;
    uint256 internal constant START = 1_000e6;
    uint64 internal constant DELIVERY = 1 days;
    uint64 internal constant REVIEW = 3 days;
    bytes32 internal constant ID = keccak256("sp-order-1");
    uint64 internal until;

    function setUp() public {
        usdc = new MockUSDC();
        escrow =
            new AgoreumEscrowV2(admin, admin, feeRecipient, 250, address(usdc), 250e6, 25_000e6);
        until = uint64(block.timestamp + 30 days);
        usdc.mint(buyer, START);
        vm.startPrank(buyer);
        usdc.approve(address(escrow), type(uint256).max);
        escrow.approveSpending(agent, address(usdc), LIMIT, EACH, until);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ helpers

    function _openAs(address caller, bytes32 id, uint256 amount) internal {
        vm.prank(caller);
        escrow.createEscrowFor(buyer, id, provider, address(usdc), amount, DELIVERY, REVIEW);
    }

    function _open() internal {
        _openAs(agent, ID, AMOUNT);
    }

    function _left() internal view returns (uint256) {
        return escrow.spendingOf(buyer, agent, address(usdc)).left;
    }

    function _nothingHappened(bytes32 id, uint256 left) internal view {
        assertEq(uint256(escrow.statusOf(id)), uint256(AgoreumEscrowV2.Status.None), "opened");
        assertEq(usdc.balanceOf(buyer), START, "the buyer's tokens moved");
        assertEq(_left(), left, "the limit was used up");
        assertEq(escrow.totalLocked(address(usdc)), 0, "counted as locked");
    }

    // ------------------------------------------------- whose escrow it is

    function test_the_named_buyer_pays_and_is_the_buyer() public {
        uint64 deadline = uint64(block.timestamp) + DELIVERY;
        // Whoever reads the chain learns the buyer from this event, not from storage.
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.EscrowCreated(
            ID,
            buyer,
            provider,
            address(usdc),
            AMOUNT,
            250,
            deadline,
            deadline + REVIEW,
            address(0),
            5_000
        );
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.EscrowOpenedFor(ID, buyer, agent, LIMIT - AMOUNT);
        _open();

        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(ID);
        assertEq(e.buyer, buyer);
        assertEq(e.provider, provider);
        assertEq(e.evaluator, address(0));
        assertEq(e.amount, AMOUNT);
        assertEq(usdc.balanceOf(buyer), START - AMOUNT, "from the buyer's wallet");
        assertEq(usdc.balanceOf(address(escrow)), AMOUNT);
        assertEq(_left(), LIMIT - AMOUNT);
    }

    function test_the_spender_gets_no_right_over_the_escrow() public {
        _open();
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        escrow.release(ID);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        escrow.dispute(ID, "x");
        vm.warp(block.timestamp + DELIVERY + 1);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        escrow.refund(ID);
        vm.stopPrank();
    }

    function test_a_refund_by_the_provider_goes_to_the_buyer() public {
        _open();
        vm.prank(provider);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), START);
        assertEq(usdc.balanceOf(agent), 0);
    }

    function test_the_buyer_takes_it_back_when_nothing_was_delivered() public {
        _open();
        vm.warp(block.timestamp + DELIVERY);
        vm.prank(buyer);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), START);
    }

    function test_an_unsettled_dispute_pays_the_buyers_share_to_the_buyer() public {
        _open();
        vm.prank(provider);
        escrow.markDelivered(ID);
        vm.prank(buyer);
        escrow.dispute(ID, "not what was asked");
        vm.warp(block.timestamp + 30 days);
        escrow.settleByRule(ID);
        assertEq(usdc.balanceOf(buyer), START - AMOUNT / 2);
        assertEq(usdc.balanceOf(agent), 0);
    }

    function test_the_buyer_releases() public {
        _open();
        vm.prank(buyer);
        escrow.release(ID);
        assertEq(usdc.balanceOf(provider), AMOUNT - (AMOUNT * 250) / 10_000);
    }

    /// A refund is not a fresh limit: otherwise a spender and a provider together
    /// could keep the buyer's tokens going round for ever.
    function test_a_refund_does_not_give_the_limit_back() public {
        _open();
        vm.prank(provider);
        escrow.refund(ID);
        assertEq(_left(), LIMIT - AMOUNT);
    }

    // ----------------------------------------------------- what is approved

    function test_nobody_spends_without_the_buyers_approval() public {
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, stranger));
        _openAs(stranger, ID, AMOUNT);
        _nothingHappened(ID, LIMIT);
    }

    /// The buyer's token allowance to this contract is not an approval of anybody.
    function test_a_spender_of_one_buyer_is_nobody_to_another() public {
        address other = makeAddr("sp-other-buyer");
        usdc.mint(other, START);
        vm.prank(other);
        usdc.approve(address(escrow), type(uint256).max);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        escrow.createEscrowFor(other, ID, provider, address(usdc), AMOUNT, DELIVERY, REVIEW);
        assertEq(usdc.balanceOf(other), START);
    }

    function test_an_approval_is_for_one_token() public {
        MockUSDC another = new MockUSDC();
        another.mint(buyer, START);
        vm.prank(buyer);
        another.approve(address(escrow), type(uint256).max);
        vm.prank(admin);
        escrow.setCaps(address(another), 250e6, 25_000e6);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        escrow.createEscrowFor(buyer, ID, provider, address(another), AMOUNT, DELIVERY, REVIEW);
    }

    function test_the_limit_for_one_escrow_holds_to_the_unit() public {
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SpendingAboveLimit.selector, EACH + 1, EACH)
        );
        _openAs(agent, ID, EACH + 1);
        _nothingHappened(ID, LIMIT);
        _openAs(agent, ID, EACH);
        assertEq(_left(), LIMIT - EACH);
    }

    function test_the_limit_in_all_holds_to_the_unit() public {
        _openAs(agent, "a", EACH);
        _openAs(agent, "b", EACH);
        uint256 rest = LIMIT - 2 * EACH;
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SpendingAboveLimit.selector, rest + 1, rest)
        );
        _openAs(agent, "c", rest + 1);
        _openAs(agent, "c", rest);
        assertEq(_left(), 0);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.SpendingAboveLimit.selector, 1, 0));
        _openAs(agent, "d", 1);
    }

    function test_it_holds_until_its_last_second_and_not_after() public {
        vm.warp(until);
        _open();
        vm.warp(uint256(until) + 1);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SpendingEnded.selector, until, until + 1)
        );
        _openAs(agent, "late", AMOUNT);
    }

    function test_the_buyer_takes_it_back_at_once_even_while_paused() public {
        vm.prank(admin);
        escrow.pause();
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.SpendingApproved(buyer, agent, address(usdc), 0, 0, 0);
        vm.prank(buyer);
        escrow.approveSpending(agent, address(usdc), 0, 0, 0);
        vm.prank(admin);
        escrow.unpause();
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, agent));
        _open();
        _nothingHappened(ID, 0);
    }

    function test_a_new_approval_replaces_the_old_one_and_does_not_add_to_it() public {
        _open();
        vm.prank(buyer);
        escrow.approveSpending(agent, address(usdc), 50e6, 10e6, until);
        AgoreumEscrowV2.Spending memory now_ = escrow.spendingOf(buyer, agent, address(usdc));
        assertEq(now_.left, 50e6);
        assertEq(now_.perEscrow, 10e6);
    }

    /// The token's own allowance is a second limit, and the buyer's to lower.
    function test_the_token_allowance_is_a_second_limit() public {
        vm.prank(buyer);
        usdc.approve(address(escrow), AMOUNT - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IERC20Errors.ERC20InsufficientAllowance.selector,
                address(escrow),
                AMOUNT - 1,
                AMOUNT
            )
        );
        _open();
        _nothingHappened(ID, LIMIT);
    }

    function test_an_approval_that_makes_no_sense_is_refused() public {
        uint64 nowTs = uint64(block.timestamp);
        vm.startPrank(buyer);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.approveSpending(address(0), address(usdc), LIMIT, EACH, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.approveSpending(buyer, address(usdc), LIMIT, EACH, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.approveSpending(agent, address(0), LIMIT, EACH, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidSpending.selector);
        escrow.approveSpending(agent, address(usdc), LIMIT, 0, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidSpending.selector);
        escrow.approveSpending(agent, address(usdc), LIMIT, LIMIT + 1, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidSpending.selector);
        escrow.approveSpending(agent, address(usdc), LIMIT, EACH, nowTs);
        vm.expectRevert(AgoreumEscrowV2.InvalidSpending.selector);
        escrow.approveSpending(agent, address(usdc), LIMIT, EACH, nowTs + 365 days + 1);
        escrow.approveSpending(agent, address(usdc), LIMIT, LIMIT, nowTs + 365 days);
        vm.stopPrank();
    }

    // --------------------------------------------- what a stolen key cannot do

    function test_the_spender_cannot_pay_itself() public {
        vm.prank(agent);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrowFor(buyer, ID, agent, address(usdc), AMOUNT, DELIVERY, REVIEW);
        _nothingHappened(ID, LIMIT);
    }

    function test_the_buyer_always_has_days_to_look() public {
        vm.prank(agent);
        vm.expectRevert(AgoreumEscrowV2.InvalidWindow.selector);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), AMOUNT, 1 hours, REVIEW - 1);

        // The quickest a spender and its provider can make it: still three days.
        vm.prank(agent);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), AMOUNT, 1 hours, REVIEW);
        uint256 opened = block.timestamp;
        vm.startPrank(provider);
        escrow.markDelivered(ID);
        vm.warp(opened + REVIEW);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, provider));
        escrow.release(ID);
        vm.stopPrank();
        vm.prank(buyer);
        escrow.dispute(ID, "I did not order this");
    }

    /// A stolen key asks for a year to deliver, to lock the buyer's tokens away. The
    /// buyer disputes at once and has them all back when the dispute window ends.
    function test_a_stolen_key_cannot_lock_the_tokens_away_for_a_year() public {
        vm.prank(agent);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), AMOUNT, 365 days, REVIEW);
        vm.prank(buyer);
        escrow.dispute(ID, "I did not order this");
        vm.warp(block.timestamp + 30 days);
        escrow.settleByRule(ID);
        assertEq(usdc.balanceOf(buyer), START);
    }

    /// The spender may itself be a contract with narrower rules of its own.
    function test_a_contract_can_be_the_spender() public {
        NarrowSpender narrow = new NarrowSpender(escrow, agent, provider);
        vm.prank(buyer);
        escrow.approveSpending(address(narrow), address(usdc), LIMIT, EACH, until);
        vm.prank(agent);
        vm.expectRevert("another seller");
        narrow.open(buyer, ID, stranger, address(usdc), AMOUNT);
        vm.prank(agent);
        narrow.open(buyer, ID, provider, address(usdc), AMOUNT);
        assertEq(escrow.getEscrow(ID).buyer, buyer);
        assertEq(usdc.balanceOf(address(narrow)), 0);
    }

    /// Every rule of an ordinary escrow holds, and a refusal uses up no limit.
    function test_the_rules_of_every_escrow_apply() public {
        vm.startPrank(agent);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrowFor(buyer, ID, buyer, address(usdc), AMOUNT, DELIVERY, REVIEW);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrowFor(buyer, ID, address(0), address(usdc), AMOUNT, DELIVERY, REVIEW);
        vm.expectRevert(AgoreumEscrowV2.InvalidAmount.selector);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), 0, DELIVERY, REVIEW);
        vm.expectRevert(AgoreumEscrowV2.InvalidWindow.selector);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), AMOUNT, 1 hours - 1, REVIEW);
        vm.stopPrank();

        vm.prank(admin);
        escrow.tightenCaps(address(usdc), AMOUNT - 1, 25_000e6);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.EscrowAboveCap.selector, AMOUNT, AMOUNT - 1)
        );
        _open();

        vm.prank(admin);
        escrow.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        _open();
        _nothingHappened(ID, LIMIT);
    }

    function test_an_id_already_taken_costs_nothing() public {
        _open();
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.EscrowAlreadyExists.selector, ID));
        _open();
        assertEq(_left(), LIMIT - AMOUNT);
        assertEq(usdc.balanceOf(buyer), START - AMOUNT);
    }

    function test_a_token_that_keeps_a_part_is_refused() public {
        FeeOnTransferToken odd = new FeeOnTransferToken(100);
        odd.mint(buyer, START);
        vm.prank(admin);
        escrow.setCaps(address(odd), 250e6, 25_000e6);
        vm.startPrank(buyer);
        odd.approve(address(escrow), type(uint256).max);
        escrow.approveSpending(agent, address(odd), LIMIT, EACH, until);
        vm.stopPrank();
        vm.prank(agent);
        vm.expectPartialRevert(AgoreumEscrowV2.UnsupportedToken.selector);
        escrow.createEscrowFor(buyer, ID, provider, address(odd), AMOUNT, DELIVERY, REVIEW);
        assertEq(odd.balanceOf(buyer), START);
        assertEq(escrow.spendingOf(buyer, agent, address(odd)).left, LIMIT);
    }

    /// Whatever is asked for, in whatever order: never more than was approved.
    function testFuzz_never_more_than_was_approved(uint256[8] calldata asked, uint256 limit)
        public
    {
        limit = bound(limit, 1, START);
        uint256 each = limit > EACH ? EACH : limit;
        vm.prank(buyer);
        escrow.approveSpending(agent, address(usdc), limit, each, until);
        uint256 taken;
        for (uint256 i = 0; i < asked.length; i++) {
            uint256 amount = bound(asked[i], 0, 60e6);
            vm.prank(agent);
            try escrow.createEscrowFor(
                buyer, bytes32(i + 1), provider, address(usdc), amount, DELIVERY, REVIEW
            ) {
                assertLe(amount, each);
                taken += amount;
            } catch {}
        }
        assertLe(taken, limit);
        assertEq(START - usdc.balanceOf(buyer), taken);
        assertEq(_left(), limit - taken);
    }
}

/// @dev One key, one seller: what a rules contract in front of the escrow could be.
contract NarrowSpender {
    AgoreumEscrowV2 internal immutable ESCROW;
    address internal immutable KEY;
    address internal immutable SELLER;

    constructor(AgoreumEscrowV2 escrow_, address key, address seller) {
        ESCROW = escrow_;
        KEY = key;
        SELLER = seller;
    }

    function open(address buyer, bytes32 id, address seller, address token, uint256 amount)
        external
    {
        require(msg.sender == KEY, "another key");
        require(seller == SELLER, "another seller");
        ESCROW.createEscrowFor(buyer, id, seller, token, amount, 1 days, 3 days);
    }
}
