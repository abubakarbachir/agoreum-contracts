// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {MockUSDC3009} from "./mocks/Mocks.sol";

/// @dev Drives random sequences of every escrow action, by the right and the
///      wrong callers, so the invariants hold over paths nobody wrote by hand.
contract V2Handler is Test {
    AgoreumEscrowV2 public escrow;
    MockUSDC3009 public usdc;
    address public buyer;
    uint256 internal buyerKey;
    address public provider;
    uint256 internal providerKey;
    address public evaluator = makeAddr("v2-inv-evaluator");
    /// Sends signature fundings; must never end up holding money.
    address public relayer = makeAddr("v2-inv-relayer");

    /// Opens escrows for the buyer; must never end up holding money either.
    address public spender = makeAddr("v2-inv-spender");
    /// What the buyer ever approved, and what the spender ever took of it.
    uint256 public everApproved;
    uint256 public everSpent;
    /// The largest amount the approval in force allows, kept beside the contract.
    uint256 internal modelLeft;
    uint256 internal modelEach;
    uint256 internal modelUntil;
    uint256 public openedOutsideTheApproval;

    bytes32[] public ids;
    uint256 public paidIn;
    /// Actions that went through, not just calls made: a passing invariant over
    /// calls that all failed would prove nothing.
    uint256 public exits;
    uint256 public disputes;
    uint256 public withdrawals;
    uint256 public openRefunds;
    /// Each of these must stay zero.
    uint256 public lateDisputes;
    uint256 public wrongKeyDisputes;
    uint256 public earlyRefunds;
    uint256 public withdrawnElsewhere;

    /// No party, no role, no approval.
    address public stranger = makeAddr("v2-inv-stranger");
    address public feeRecipient;

    constructor(AgoreumEscrowV2 escrow_, MockUSDC3009 usdc_, address feeRecipient_) {
        escrow = escrow_;
        usdc = usdc_;
        feeRecipient = feeRecipient_;
        (buyer, buyerKey) = makeAddrAndKey("v2-inv-buyer");
        (provider, providerKey) = makeAddrAndKey("v2-inv-provider");
        usdc.mint(buyer, type(uint128).max);
        vm.prank(buyer);
        usdc.approve(address(escrow), type(uint256).max);
    }

    function idCount() external view returns (uint256) {
        return ids.length;
    }

    function _caller(uint8 who) internal view returns (address) {
        if (who % 5 == 0) return buyer;
        if (who % 5 == 1) return provider;
        if (who % 5 == 2) return evaluator;
        return who % 5 == 3 ? spender : stranger;
    }

    function _pick(uint256 seed) internal view returns (bytes32) {
        return ids[seed % ids.length];
    }

    function create(uint256 amount, bool withEvaluator) external {
        amount = bound(amount, 1, 250e6);
        bytes32 id = keccak256(abi.encode("v2-inv", ids.length));
        vm.prank(buyer);
        try escrow.createEscrow(
            id,
            provider,
            address(usdc),
            amount,
            1 days,
            1 days,
            withEvaluator ? evaluator : address(0)
        ) {
            ids.push(id);
            paidIn += amount;
        } catch {}
    }

    /// The buyer funds with one ERC-3009 signature; the relayer sends it.
    function createSigned(uint256 amount, bool withEvaluator) external {
        amount = bound(amount, 1, 250e6);
        AgoreumEscrowV2.Funding memory f = AgoreumEscrowV2.Funding({
            escrowId: keccak256(abi.encode("v2-inv", ids.length)),
            buyer: buyer,
            provider: provider,
            token: address(usdc),
            amount: amount,
            deliveryWindow: 1 days,
            autoReleaseWindow: 1 days,
            evaluator: withEvaluator ? evaluator : address(0),
            validAfter: 0,
            validBefore: block.timestamp + 1 hours
        });
        bytes32 nonce = escrow.fundingNonce(
            f.escrowId,
            f.provider,
            f.token,
            f.amount,
            f.deliveryWindow,
            f.autoReleaseWindow,
            f.evaluator
        );
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                usdc.DOMAIN_SEPARATOR(),
                keccak256(
                    abi.encode(
                        usdc.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(),
                        buyer,
                        address(escrow),
                        amount,
                        f.validAfter,
                        f.validBefore,
                        nonce
                    )
                )
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(buyerKey, digest);
        vm.prank(relayer);
        try escrow.createEscrowWithAuthorization(f, abi.encodePacked(r, s, v)) {
            ids.push(f.escrowId);
            paidIn += amount;
        } catch {}
    }

    function approveSpender(uint256 limit, uint256 each, uint64 lasting) external {
        limit = bound(limit, 0, 1_000e6);
        each = limit == 0 ? 0 : bound(each, 1, limit);
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 until = uint64(block.timestamp) + uint64(bound(lasting, 1, 60 days));
        vm.prank(buyer);
        escrow.approveSpending(spender, address(usdc), limit, each, until);
        everApproved += limit;
        (modelLeft, modelEach, modelUntil) = (limit, each, until);
    }

    function createFor(uint256 amount, uint64 review) external {
        amount = bound(amount, 0, 300e6);
        review = uint64(bound(review, 1 hours, 30 days));
        bytes32 id = keccak256(abi.encode("v2-inv", ids.length));
        vm.prank(spender);
        try escrow.createEscrowFor(buyer, id, provider, address(usdc), amount, 1 days, review) {
            // forge-lint: disable-next-line(block-timestamp)
            bool ended = block.timestamp > modelUntil;
            if (amount > modelLeft || amount > modelEach || ended || review < 3 days) {
                openedOutsideTheApproval++;
            }
            ids.push(id);
            paidIn += amount;
            everSpent += amount;
            modelLeft -= amount;
        } catch {}
    }

    /// Somebody the buyer never approved.
    function createForAsAStranger(uint256 amount, address who) external {
        if (who == spender) return;
        bytes32 id = keccak256(abi.encode("v2-inv", ids.length));
        vm.prank(who);
        try escrow.createEscrowFor(
            buyer, id, provider, address(usdc), bound(amount, 0, 250e6), 1 days, 3 days
        ) {
            openedOutsideTheApproval++;
        } catch {}
    }

    function deliver(uint256 seed) external {
        if (ids.length == 0) return;
        vm.prank(provider);
        try escrow.markDelivered(_pick(seed)) {} catch {}
    }

    /// Delivered and at autoReleaseAt or later: the money is the provider's.
    function _releaseIsOpen(bytes32 id) internal view returns (bool) {
        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(id);
        // forge-lint: disable-next-line(block-timestamp)
        return e.deliveredAt != 0 && block.timestamp >= e.autoReleaseAt;
    }

    function disputeIt(uint256 seed, bool byBuyer) external {
        if (ids.length == 0) return;
        bytes32 id = _pick(seed);
        bool late = _releaseIsOpen(id);
        vm.prank(byBuyer ? buyer : provider);
        try escrow.dispute(id, "x") {
            disputes++;
            if (late) lateDisputes++;
        } catch {}
    }

    /// The buyer's signature, or the provider's in its place, sent by the relayer.
    function disputeSigned(uint256 seed, bool wrongKey) external {
        if (ids.length == 0) return;
        bytes32 id = _pick(seed);
        bool late = _releaseIsOpen(id);
        uint256 until = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(wrongKey ? providerKey : buyerKey, escrow.disputeDigest(id, "x", until));
        vm.prank(relayer);
        try escrow.disputeWithSig(id, "x", until, abi.encodePacked(r, s, v)) {
            disputes++;
            if (late) lateDisputes++;
            if (wrongKey) wrongKeyDisputes++;
        } catch {}
    }

    /// The issuer refuses or accepts a party, or the fee recipient, from now on.
    function blacklist(uint256 seed, bool value) external {
        address[3] memory who = [buyer, provider, feeRecipient];
        usdc.setBlacklisted(who[seed % 3], value);
    }

    function withdraw(uint256 seed) external {
        address[4] memory who = [buyer, provider, feeRecipient, stranger];
        address account = who[seed % 4];
        uint256 credit = escrow.owed(address(usdc), account);
        uint256 before = usdc.balanceOf(account);
        vm.prank(relayer);
        try escrow.withdraw(address(usdc), account) {
            withdrawals++;
            if (credit == 0 || usdc.balanceOf(account) != before + credit) withdrawnElsewhere++;
        } catch {}
    }

    /// After everybody left: a stranger ends every escrow still open.
    function finishAll() external {
        vm.warp(block.timestamp + 800 days);
        for (uint256 i = 0; i < ids.length; i++) {
            AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(ids[i]);
            vm.startPrank(stranger);
            if (e.status == AgoreumEscrowV2.Status.Disputed) {
                escrow.settleByRule(ids[i]);
            } else if (e.status == AgoreumEscrowV2.Status.Funded) {
                if (e.deliveredAt == 0) escrow.refund(ids[i]);
                else escrow.release(ids[i]);
            }
            vm.stopPrank();
        }
    }

    function release(uint256 seed, uint8 who) external {
        if (ids.length == 0) return;
        address caller = _caller(who);
        vm.prank(caller);
        try escrow.release(_pick(seed)) {
            exits++;
        } catch {}
    }

    function refund(uint256 seed, uint8 who) external {
        if (ids.length == 0) return;
        address caller = _caller(who);
        bytes32 id = _pick(seed);
        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(id);
        vm.prank(caller);
        try escrow.refund(id) {
            exits++;
            if (caller != buyer && caller != provider) {
                openRefunds++;
                // forge-lint: disable-next-line(block-timestamp)
                bool early = block.timestamp < e.autoReleaseAt;
                if (early || e.deliveredAt != 0 || e.status != AgoreumEscrowV2.Status.Funded) {
                    earlyRefunds++;
                }
            }
        } catch {}
    }

    function settleParties(uint256 seed, uint256 split) external {
        if (ids.length == 0) return;
        bytes32 id = _pick(seed);
        split = bound(split, 0, escrow.getEscrow(id).amount);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = escrow.settlementDigest(id, split, deadline);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(buyerKey, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(providerKey, digest);
        try escrow.settleByParties(
            id, split, deadline, abi.encodePacked(r1, s1, v1), abi.encodePacked(r2, s2, v2)
        ) {
            exits++;
        } catch {}
    }

    function evaluate(uint256 seed, uint256 split) external {
        if (ids.length == 0) return;
        bytes32 id = _pick(seed);
        split = bound(split, 0, escrow.getEscrow(id).amount);
        vm.prank(evaluator);
        try escrow.settleByEvaluator(id, split) {
            exits++;
        } catch {}
    }

    function rule(uint256 seed) external {
        if (ids.length == 0) return;
        try escrow.settleByRule(_pick(seed)) {
            exits++;
        } catch {}
    }

    function wait(uint256 secondsAhead) external {
        vm.warp(block.timestamp + bound(secondsAhead, 0, 40 days));
    }
}

contract AgoreumEscrowV2InvariantTest is Test {
    AgoreumEscrowV2 internal escrow;
    MockUSDC3009 internal usdc;
    V2Handler internal handler;
    address internal admin = makeAddr("v2-inv-admin");
    address internal feeRecipient = makeAddr("v2-inv-fees");

    function setUp() public {
        usdc = new MockUSDC3009();
        escrow = new AgoreumEscrowV2(
            admin, admin, feeRecipient, 250, address(usdc), 250e6, type(uint128).max
        );
        handler = new V2Handler(escrow, usdc, feeRecipient);
        targetContract(address(handler));
        // Ends every escrow at once, so it runs after a sequence and not within one.
        bytes4[] memory last = new bytes4[](1);
        last[0] = V2Handler.finishAll.selector;
        excludeSelector(FuzzSelector({addr: address(handler), selectors: last}));
    }

    /// The handler's exits really move money, so the invariants below are not
    /// holding over calls that all failed. A fixed sequence, not a check after
    /// each random run: a run whose calls all miss an exit is legitimate, and
    /// that check failed on one (three creates, nothing else) in CI on
    /// 2026-12-13 without any defect in the contract.
    function test_theHandlerReachesEveryExit() public {
        handler.create(10e6, false);
        handler.release(0, 0); // the buyer releases
        assertEq(handler.exits(), 1, "release");

        handler.create(10e6, false);
        handler.refund(1, 1); // the provider refunds
        assertEq(handler.exits(), 2, "refund");

        handler.create(10e6, false);
        handler.settleParties(2, 4e6); // both sign a split
        assertEq(handler.exits(), 3, "settleByParties");

        handler.create(10e6, true);
        handler.disputeIt(3, true);
        handler.evaluate(3, 5e6); // the evaluator, inside the window
        assertEq(handler.exits(), 4, "settleByEvaluator");

        handler.createSigned(10e6, false); // funded by the buyer's signature
        handler.release(4, 0);
        assertEq(handler.exits(), 5, "release of a signature-funded escrow");

        handler.create(10e6, false);
        handler.deliver(5); // a provider disputes only recorded work
        handler.disputeIt(5, false);
        handler.wait(31 days);
        handler.rule(5); // the rule, after the window
        assertEq(handler.exits(), 6, "settleByRule");
        assertEq(handler.disputes(), 2, "disputes");

        handler.approveSpender(50e6, 10e6, 1 days);
        handler.createFor(10e6, 3 days); // opened by the buyer's spender
        assertEq(handler.everSpent(), 10e6, "createEscrowFor");
        handler.release(6, 3); // which cannot release it
        assertEq(handler.exits(), 6, "the spender released");
        handler.release(6, 0);
        assertEq(handler.exits(), 7, "release of an escrow opened by a spender");
        assertEq(usdc.balanceOf(address(escrow)), 0, "every escrow left the contract");

        handler.create(10e6, false);
        handler.disputeSigned(7, true); // the wrong key
        assertEq(handler.disputes(), 2, "a wrong key disputed");
        handler.disputeSigned(7, false); // the buyer's signature
        assertEq(handler.disputes(), 3, "disputeWithSig");

        handler.create(10e6, false);
        handler.deliver(8);
        handler.wait(2 days); // autoReleaseAt
        handler.disputeIt(8, true);
        handler.disputeSigned(8, false);
        assertEq(handler.disputes(), 3, "a dispute once release was open");
        handler.blacklist(1, true); // the token refuses the provider
        handler.release(8, 4); // a stranger releases
        assertEq(handler.exits(), 8, "release by a stranger, provider refused");
        assertEq(escrow.owed(address(usdc), handler.provider()), 9.75e6, "credited");
        handler.withdraw(1);
        assertEq(handler.withdrawals(), 0, "withdrawn while refused");
        handler.blacklist(1, false);
        handler.withdraw(1);
        assertEq(handler.withdrawals(), 1, "withdraw");

        handler.create(10e6, false);
        handler.refund(9, 4); // too early for a stranger
        assertEq(handler.exits(), 8, "a stranger refunded early");
        handler.wait(2 days);
        handler.refund(9, 4);
        assertEq(handler.openRefunds(), 1, "refund by a stranger");
    }

    /// The contract holds exactly what it says is locked, and what it owes.
    function invariant_balance_equals_locked_plus_owed() public view {
        assertEq(
            usdc.balanceOf(address(escrow)),
            escrow.totalLocked(address(usdc)) + escrow.totalOwed(address(usdc))
        );
    }

    /// Only a party or the fee recipient is ever owed anything, and it adds up.
    function invariant_owed_adds_up() public view {
        uint256 sum = escrow.owed(address(usdc), handler.buyer())
            + escrow.owed(address(usdc), handler.provider())
            + escrow.owed(address(usdc), feeRecipient);
        assertEq(sum, escrow.totalOwed(address(usdc)));
    }

    /// Once anyone may release, nobody disputes, in either way.
    function invariant_no_dispute_once_release_is_open() public view {
        assertEq(handler.lateDisputes(), 0);
        assertEq(handler.wrongKeyDisputes(), 0);
    }

    /// A refund by somebody else was undelivered, undisputed and at autoReleaseAt.
    function invariant_an_open_refund_was_due() public view {
        assertEq(handler.earlyRefunds(), 0);
        assertEq(handler.withdrawnElsewhere(), 0);
    }

    /// Whatever happened, and whoever the token refuses, a stranger can end every
    /// escrow, and nothing is left locked.
    function afterInvariant() public {
        handler.finishAll();
        assertEq(escrow.totalLocked(address(usdc)), 0, "an escrow cannot be finished");
        assertEq(usdc.balanceOf(address(escrow)), escrow.totalOwed(address(usdc)));
    }

    /// No escrow paid out more than it took in, and an open one still holds all of it.
    function invariant_no_escrow_overpays() public view {
        uint256 open;
        for (uint256 i = 0; i < handler.idCount(); i++) {
            AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(handler.ids(i));
            assertLe(e.released + e.refunded, e.amount);
            if (
                e.status == AgoreumEscrowV2.Status.Funded
                    || e.status == AgoreumEscrowV2.Status.Disputed
            ) {
                assertEq(e.released + e.refunded, 0);
                open += e.amount;
            }
        }
        assertEq(
            open, escrow.totalLocked(address(usdc)), "open escrows and the locked total disagree"
        );
    }

    /// Every fee went to the fee recipient or is owed to it.
    function invariant_fees_reach_the_recipient() public view {
        assertEq(
            usdc.balanceOf(feeRecipient) + escrow.owed(address(usdc), feeRecipient),
            escrow.feesCollected(address(usdc))
        );
    }

    /// Money is conserved: what came in is held, or went to the parties or the fee recipient.
    function invariant_money_is_conserved() public view {
        uint256 out = usdc.balanceOf(handler.provider()) + usdc.balanceOf(feeRecipient)
            + usdc.balanceOf(address(escrow));
        uint256 buyerSpent = uint256(type(uint128).max) - usdc.balanceOf(handler.buyer());
        assertEq(out, buyerSpent);
        assertEq(usdc.balanceOf(handler.stranger()), 0);
    }

    /// Nothing the spender opened was outside the approval in force at that moment.
    function invariant_the_spender_keeps_to_the_approval() public view {
        assertEq(handler.openedOutsideTheApproval(), 0);
        assertLe(handler.everSpent(), handler.everApproved());
        assertEq(usdc.balanceOf(handler.spender()), 0);
    }

    /// Whoever sends a signature funding never gains or holds money from it.
    function invariant_the_relayer_holds_nothing() public view {
        assertEq(usdc.balanceOf(handler.relayer()), 0);
    }
}
