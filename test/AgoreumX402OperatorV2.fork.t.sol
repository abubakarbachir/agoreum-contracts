// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {ForkPin} from "./mocks/ForkPin.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgoreumX402OperatorV2} from "../src/AgoreumX402OperatorV2.sol";
import {IAuthCaptureEscrow} from "../src/interfaces/IAuthCaptureEscrow.sol";

interface IFiatTokenV2Mint {
    function masterMinter() external view returns (address);
    function configureMinter(address minter, uint256 allowance) external returns (bool);
    function mint(address to, uint256 amount) external returns (bool);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
}

/// @dev The x402 operator v2 against the real AuthCaptureEscrow and USDC on a Base
///      fork. Every way out of Held and Disputed without an arbiter, both ends.
contract X402OperatorV2ForkTest is Test {
    IAuthCaptureEscrow internal constant ESCROW =
        IAuthCaptureEscrow(0xf96815976523E00e65Be8f34cA5e64b4f41EB19c);
    address internal constant ERC3009_COLLECTOR = 0x8612dfdc421f80336cd14E8EF9cb1E765dB5ab88;
    address internal constant USDC_BASE_SEPOLIA = 0x036CbD53842c5426634e7929541eC2318f3dCF7e;
    address internal constant USDC_BASE_MAINNET = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    bytes32 internal constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    uint16 internal constant FEE_BPS = 250;
    uint256 internal constant AMOUNT = 100e6;
    uint48 internal constant DELIVERY_WINDOW = 3 days;
    uint48 internal constant AUTO_RELEASE_WINDOW = 3 days;

    uint256 internal constant BUYER_PK = uint256(keccak256("agoreum x402 v2 rehearsal buyer"));
    uint256 internal constant PROVIDER_PK =
        uint256(keccak256("agoreum x402 v2 rehearsal provider"));
    address internal buyer;
    address internal provider;
    address internal admin = makeAddr("v2x-admin");
    address internal feeRecipient = makeAddr("v2x-fees");
    address internal stranger = makeAddr("v2x-stranger");

    AgoreumX402OperatorV2 internal operator;
    address internal token;
    IERC20 internal usdc;
    bool internal active;

    function setUp() public {
        // The same lookup as the v1 operator suites, so CI's fork job, which sets
        // only ALCHEMY_BASE_URL_MAINNET, runs these instead of skipping them.
        string memory url = vm.envOr("X402_FORK_RPC_URL", string(""));
        if (bytes(url).length == 0) url = vm.envOr("ALCHEMY_BASE_URL_SEPOLIA", string(""));
        if (bytes(url).length == 0) url = vm.envOr("ALCHEMY_BASE_URL_MAINNET", string(""));
        if (bytes(url).length == 0) return;
        if (!ForkPin.select(url)) revert("configured fork RPC unavailable");
        active = true;
        token = block.chainid == 84532 ? USDC_BASE_SEPOLIA : USDC_BASE_MAINNET;
        usdc = IERC20(token);
        buyer = vm.addr(BUYER_PK);
        provider = vm.addr(PROVIDER_PK);
        operator = new AgoreumX402OperatorV2(
            ESCROW, token, ERC3009_COLLECTOR, admin, admin, feeRecipient, FEE_BPS, 250e6, 25_000e6
        );
        IFiatTokenV2Mint fiat = IFiatTokenV2Mint(token);
        vm.prank(fiat.masterMinter());
        fiat.configureMinter(address(this), type(uint256).max);
        fiat.mint(buyer, 1_000e6);
    }

    modifier onFork() {
        vm.skip(!active);
        _;
    }

    // ------------------------------------------------------------ fixtures

    function _terms(bytes32 orderId) internal view returns (AgoreumX402OperatorV2.Terms memory) {
        uint48 nowTs = uint48(block.timestamp);
        return AgoreumX402OperatorV2.Terms({
            orderId: orderId,
            deliveryDeadline: nowTs + DELIVERY_WINDOW,
            autoReleaseAt: nowTs + DELIVERY_WINDOW + AUTO_RELEASE_WINDOW
        });
    }

    function _info(AgoreumX402OperatorV2.Terms memory terms)
        internal
        view
        returns (IAuthCaptureEscrow.PaymentInfo memory)
    {
        uint48 expiry = terms.autoReleaseAt + operator.CLAIM_LAPSE();
        return IAuthCaptureEscrow.PaymentInfo({
            operator: address(operator),
            payer: buyer,
            receiver: provider,
            token: token,
            // AMOUNT is a constant far below type(uint120).max.
            // forge-lint: disable-next-line(unsafe-typecast)
            maxAmount: uint120(AMOUNT),
            preApprovalExpiry: uint48(block.timestamp) + 1 hours,
            authorizationExpiry: expiry,
            refundExpiry: expiry + 90 days,
            minFeeBps: FEE_BPS,
            maxFeeBps: FEE_BPS,
            feeReceiver: feeRecipient,
            salt: uint256(operator.saltFor(terms))
        });
    }

    function _agnosticHash(IAuthCaptureEscrow.PaymentInfo memory info)
        internal
        view
        returns (bytes32)
    {
        IAuthCaptureEscrow.PaymentInfo memory a = IAuthCaptureEscrow.PaymentInfo({
            operator: info.operator,
            payer: address(0),
            receiver: info.receiver,
            token: info.token,
            maxAmount: info.maxAmount,
            preApprovalExpiry: info.preApprovalExpiry,
            authorizationExpiry: info.authorizationExpiry,
            refundExpiry: info.refundExpiry,
            minFeeBps: info.minFeeBps,
            maxFeeBps: info.maxFeeBps,
            feeReceiver: info.feeReceiver,
            salt: info.salt
        });
        return ESCROW.getHash(a);
    }

    function _authorization(IAuthCaptureEscrow.PaymentInfo memory info)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIVE_WITH_AUTHORIZATION_TYPEHASH,
                info.payer,
                ERC3009_COLLECTOR,
                uint256(info.maxAmount),
                uint256(0),
                uint256(info.preApprovalExpiry),
                _agnosticHash(info)
            )
        );
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", IFiatTokenV2Mint(token).DOMAIN_SEPARATOR(), structHash)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(BUYER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _collect(bytes32 orderId)
        internal
        returns (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash)
    {
        AgoreumX402OperatorV2.Terms memory terms = _terms(orderId);
        info = _info(terms);
        operator.collect(info, terms, ERC3009_COLLECTOR, _authorization(info));
        hash = ESCROW.getHash(info);
    }

    function _sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _fee(uint256 gross) internal pure returns (uint256) {
        return (gross * FEE_BPS) / 10_000;
    }

    // ------------------------------------------------------------ the collector is fixed

    function test_only_the_fixed_collector_is_accepted() public onFork {
        AgoreumX402OperatorV2.Terms memory terms = _terms("v2x-collector");
        IAuthCaptureEscrow.PaymentInfo memory info = _info(terms);
        address custom = makeAddr("v2x-custom-collector");
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.WrongCollector.selector, custom)
        );
        operator.collect(info, terms, custom, "");
        operator.collect(info, terms, ERC3009_COLLECTOR, _authorization(info));
        assertEq(operator.heldAmount(ESCROW.getHash(info)), AMOUNT);
    }

    // ------------------------------------------------------------ one payment for an order

    /// @dev The same order signed again, only an expiry apart: another payment to the
    ///      escrow, with a valid signature of its own.
    function test_an_order_signed_twice_is_paid_once() public onFork {
        AgoreumX402OperatorV2.Terms memory terms = _terms("v2x-twice");
        IAuthCaptureEscrow.PaymentInfo memory first = _info(terms);
        IAuthCaptureEscrow.PaymentInfo memory refundLater = _info(terms);
        refundLater.refundExpiry += 1 days;
        IAuthCaptureEscrow.PaymentInfo memory sooner = _info(terms);
        sooner.preApprovalExpiry -= 1 minutes;
        uint256 before = usdc.balanceOf(buyer);
        operator.collect(first, terms, ERC3009_COLLECTOR, _authorization(first));

        bytes memory refused = abi.encodeWithSelector(
            AgoreumX402OperatorV2.OrderAlreadyPaid.selector, buyer, terms.orderId
        );
        bytes memory again = _authorization(refundLater);
        vm.expectRevert(refused);
        operator.collect(refundLater, terms, ERC3009_COLLECTOR, again);
        again = _authorization(sooner);
        vm.expectRevert(refused);
        operator.collect(sooner, terms, ERC3009_COLLECTOR, again);
        assertEq(operator.totalHeld(), AMOUNT);
        assertEq(before - usdc.balanceOf(buyer), AMOUNT);

        // Refunded is still paid once: the order is over, and a late second signature stays dead.
        vm.prank(provider);
        operator.refund(first);
        again = _authorization(sooner);
        vm.expectRevert(refused);
        operator.collect(sooner, terms, ERC3009_COLLECTOR, again);
        assertEq(usdc.balanceOf(buyer), before);
    }

    /// @dev Each second payment above is good on its own, so it is refused for being second.
    function test_the_second_signature_alone_would_be_taken() public onFork {
        AgoreumX402OperatorV2.Terms memory terms = _terms("v2x-alone");
        IAuthCaptureEscrow.PaymentInfo memory info = _info(terms);
        info.refundExpiry += 1 days;
        info.preApprovalExpiry -= 1 minutes;
        operator.collect(info, terms, ERC3009_COLLECTOR, _authorization(info));
        assertTrue(operator.orderPaid(buyer, terms.orderId));
        assertFalse(operator.orderPaid(provider, terms.orderId));
        assertFalse(operator.orderPaid(buyer, "v2x-another"));
    }

    // ------------------------------------------------------------ concede from a dispute

    function test_the_receiver_can_concede_a_dispute() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-concede-r");
        vm.prank(buyer);
        operator.dispute(info, "not delivered");
        vm.prank(provider);
        operator.refund(info);
        assertEq(usdc.balanceOf(buyer), 1_000e6);
        assertEq(operator.heldAmount(hash), 0);
        assertEq(operator.totalHeld(), 0);
    }

    function test_the_payer_can_concede_a_dispute() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("v2x-concede-p");
        vm.prank(provider);
        operator.markDelivered(info);
        vm.prank(provider);
        operator.dispute(info, "payer silent");
        vm.prank(buyer);
        operator.release(info);
        assertEq(usdc.balanceOf(provider), AMOUNT - _fee(AMOUNT));
        assertEq(usdc.balanceOf(feeRecipient), _fee(AMOUNT));
    }

    /// A receiver with nothing delivered cannot dispute, so it cannot delay the
    /// payer's reclaim (2026-12-15 report); once delivery is recorded it can.
    function test_an_undelivered_receiver_cannot_dispute_but_a_delivered_one_can() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-undelivered");
        vm.prank(provider);
        vm.expectRevert(abi.encodeWithSelector(AgoreumX402OperatorV2.NotDelivered.selector, hash));
        operator.dispute(info, "grief");
        vm.prank(provider);
        operator.markDelivered(info);
        vm.prank(provider);
        operator.dispute(info, "payer silent");
        assertEq(
            uint8(operator.paymentOf(hash).status), uint8(AgoreumX402OperatorV2.Status.Disputed)
        );
    }

    function test_nobody_else_moves_a_disputed_payment() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("v2x-locked");
        vm.prank(provider);
        operator.markDelivered(info);
        vm.prank(buyer);
        operator.dispute(info, "x");
        vm.warp(info.authorizationExpiry - 1);
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.NotAuthorized.selector, stranger)
        );
        operator.release(info);
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(AgoreumX402OperatorV2.NotAuthorized.selector, buyer));
        operator.refund(info);
    }

    // ------------------------------------------------------------ both parties sign a split

    function test_both_parties_settle_a_split() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-split");
        uint256 split = 60e6;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = operator.settlementDigest(hash, split, deadline);
        vm.prank(stranger);
        operator.settleByParties(
            info, split, deadline, _sig(BUYER_PK, digest), _sig(PROVIDER_PK, digest)
        );
        assertEq(usdc.balanceOf(provider), split - _fee(split));
        assertEq(usdc.balanceOf(feeRecipient), _fee(split));
        assertEq(usdc.balanceOf(buyer), 1_000e6 - split);
        assertEq(operator.heldAmount(hash), 0);
    }

    function test_a_split_signed_by_one_party_is_refused() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-one-sig");
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = operator.settlementDigest(hash, AMOUNT, deadline);
        vm.expectRevert(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.settleByParties(
            info, AMOUNT, deadline, _sig(PROVIDER_PK, digest), _sig(PROVIDER_PK, digest)
        );
    }

    // ------------------------------------------------------------ the rule

    function test_the_rule_refunds_an_undelivered_dispute_on_time() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-rule-refund");
        vm.prank(buyer);
        operator.dispute(info, "x");
        uint48 until = operator.paymentOf(hash).disputedAt + operator.DISPUTE_WINDOW();
        vm.warp(until - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.DisputeWindowOpen.selector, until, until - 1
            )
        );
        operator.settleByRule(info);
        vm.warp(until);
        operator.settleByRule(info);
        assertEq(usdc.balanceOf(buyer), 1_000e6);
    }

    function test_the_rule_splits_a_delivered_dispute_even_at_the_latest_dispute() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-rule-split");
        vm.prank(provider);
        operator.markDelivered(info);
        uint48 open = operator.paymentOf(hash).terms.autoReleaseAt;
        // From the second anyone may release, neither party disputes any more.
        vm.warp(open);
        address[2] memory parties = [buyer, provider];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(parties[i]);
            vm.expectRevert(
                abi.encodeWithSelector(AgoreumX402OperatorV2.DisputeTooLate.selector, open, open)
            );
            operator.dispute(info, "too late");
        }
        vm.warp(open - 1);
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.NotAuthorized.selector, stranger)
        );
        operator.release(info);
        vm.prank(buyer);
        operator.dispute(info, "just in time");
        // The rule's grace ends one second before the escrow stops capturing.
        vm.warp(info.authorizationExpiry - 1);
        operator.settleByRule(info);
        uint256 half = AMOUNT / 2;
        assertEq(usdc.balanceOf(provider), half - _fee(half));
        assertEq(usdc.balanceOf(buyer), 1_000e6 - half);
        assertEq(operator.heldAmount(hash), 0);
    }

    function test_an_undelivered_payment_is_disputed_while_the_rule_can_still_run() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("v2x-latest");
        uint48 latest = info.authorizationExpiry - operator.DISPUTE_WINDOW() - operator.RULE_GRACE();
        vm.warp(latest + 1);
        vm.prank(buyer);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.TooLateToDispute.selector, latest, latest + 1
            )
        );
        operator.dispute(info, "too late");
        vm.warp(latest);
        vm.prank(buyer);
        operator.dispute(info, "just in time");
        vm.warp(info.authorizationExpiry - 1);
        operator.settleByRule(info);
        assertEq(usdc.balanceOf(buyer), 1_000e6);
    }

    // ------------------------------------------------------------ a refund anybody may send

    function test_anybody_returns_an_undelivered_payment_from_autoReleaseAt() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-open-refund");
        uint48 open = operator.paymentOf(hash).terms.autoReleaseAt;
        vm.warp(open - 1);
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.NotAuthorized.selector, stranger)
        );
        operator.refund(info);
        vm.warp(open);
        vm.prank(stranger);
        operator.refund(info);
        assertEq(usdc.balanceOf(buyer), 1_000e6);
        assertEq(usdc.balanceOf(stranger), 0);
        assertEq(operator.totalHeld(), 0);
    }

    function test_nobody_refunds_delivered_or_disputed_work_for_the_payer() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-no-refund");
        vm.prank(provider);
        operator.markDelivered(info);
        vm.warp(operator.paymentOf(hash).terms.autoReleaseAt);
        address[2] memory others = [stranger, buyer];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(others[i]);
            vm.expectRevert(
                abi.encodeWithSelector(AgoreumX402OperatorV2.AlreadyDelivered.selector, hash)
            );
            operator.refund(info);
        }
        (IAuthCaptureEscrow.PaymentInfo memory other,) = _collect("v2x-no-refund-2");
        vm.prank(buyer);
        operator.dispute(other, "x");
        vm.warp(block.timestamp + DELIVERY_WINDOW + AUTO_RELEASE_WINDOW);
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.NotAuthorized.selector, stranger)
        );
        operator.refund(other);
    }

    // ------------------------------------------------------------ a dispute by signature

    function test_anybody_sends_the_payers_signed_dispute() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-signed");
        vm.prank(provider);
        operator.markDelivered(info);
        uint256 until = block.timestamp + 1 hours;
        bytes memory good = _sig(BUYER_PK, operator.disputeDigest(hash, "wrong work", until));
        bytes memory bad = _sig(PROVIDER_PK, operator.disputeDigest(hash, "wrong work", until));
        bytes memory other = _sig(BUYER_PK, operator.deliveryDigest(hash, until));

        vm.expectRevert(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.disputeWithSig(info, "wrong work", until, bad);
        vm.expectRevert(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.disputeWithSig(info, "wrong work", until, other);
        vm.expectRevert(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.disputeWithSig(info, "other words", until, good);
        vm.warp(until + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.SignatureExpired.selector, until, until + 1
            )
        );
        operator.disputeWithSig(info, "wrong work", until, good);

        vm.warp(until);
        vm.expectEmit(address(operator));
        emit AgoreumX402OperatorV2.PaymentDisputed(hash, buyer, "wrong work");
        vm.prank(stranger);
        operator.disputeWithSig(info, "wrong work", until, good);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.InvalidStatus.selector,
                hash,
                AgoreumX402OperatorV2.Status.Disputed
            )
        );
        operator.disputeWithSig(info, "wrong work", until, good);
    }

    function test_a_signed_dispute_is_too_late_when_a_sent_one_is() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-signed-late");
        vm.prank(provider);
        operator.markDelivered(info);
        uint48 open = operator.paymentOf(hash).terms.autoReleaseAt;
        bytes memory signature = _sig(BUYER_PK, operator.disputeDigest(hash, "x", open));
        vm.warp(open);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.DisputeTooLate.selector, open, open)
        );
        operator.disputeWithSig(info, "x", open, signature);
    }

    // ------------------------------------------------------------ fuzz: every exit conserves money

    /// @dev Everything the buyer started with ends with the buyer, the provider or
    ///      the fee recipient; nothing stays in the operator or held for the payment.
    function _assertConserved(bytes32 hash) internal view {
        assertEq(
            usdc.balanceOf(buyer) + usdc.balanceOf(provider) + usdc.balanceOf(feeRecipient), 1_000e6
        );
        assertEq(usdc.balanceOf(address(operator)), 0);
        assertEq(operator.heldAmount(hash), 0);
        assertEq(operator.totalHeld(), 0);
    }

    function testFuzz_any_signed_split_conserves_money_and_cannot_replay(
        uint256 split,
        bool disputeFirst,
        bool providerDisputes
    ) public onFork {
        split = bound(split, 0, AMOUNT);
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-fuzz-split");
        if (disputeFirst) {
            if (providerDisputes) {
                vm.prank(provider);
                operator.markDelivered(info);
            }
            vm.prank(providerDisputes ? provider : buyer);
            operator.dispute(info, "fuzz");
        }
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = operator.settlementDigest(hash, split, deadline);
        bytes memory payerSig = _sig(BUYER_PK, digest);
        bytes memory receiverSig = _sig(PROVIDER_PK, digest);
        vm.prank(stranger);
        operator.settleByParties(info, split, deadline, payerSig, receiverSig);
        assertEq(usdc.balanceOf(provider), split - _fee(split));
        assertEq(usdc.balanceOf(feeRecipient), _fee(split));
        assertEq(usdc.balanceOf(buyer), 1_000e6 - split);
        _assertConserved(hash);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.InvalidStatus.selector, hash, operator.paymentOf(hash).status
            )
        );
        operator.settleByParties(info, split, deadline, payerSig, receiverSig);
    }

    function testFuzz_a_split_above_what_is_held_is_refused(uint256 split) public onFork {
        split = bound(split, AMOUNT + 1, type(uint128).max);
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-fuzz-over");
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = operator.settlementDigest(hash, split, deadline);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumX402OperatorV2.SplitExceedsHeld.selector, split, AMOUNT)
        );
        operator.settleByParties(
            info, split, deadline, _sig(BUYER_PK, digest), _sig(PROVIDER_PK, digest)
        );
    }

    function testFuzz_the_rule_pays_by_its_formula_at_any_time_it_may_run(
        bool delivered,
        uint256 disputeAfter,
        uint256 settleAfter
    ) public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-fuzz-rule");
        if (delivered) {
            vm.prank(provider);
            operator.markDelivered(info);
        }
        uint48 latest = delivered
            ? operator.paymentOf(hash).terms.autoReleaseAt - 1
            : info.authorizationExpiry - operator.DISPUTE_WINDOW() - operator.RULE_GRACE();
        vm.warp(block.timestamp + bound(disputeAfter, 0, latest - block.timestamp));
        vm.prank(buyer);
        operator.dispute(info, "fuzz");
        uint256 earliest = block.timestamp + operator.DISPUTE_WINDOW();
        vm.warp(bound(settleAfter, earliest, info.authorizationExpiry - 1));
        vm.prank(stranger);
        operator.settleByRule(info);
        uint256 toProvider = delivered ? AMOUNT / 2 : 0;
        assertEq(usdc.balanceOf(provider), toProvider - _fee(toProvider));
        assertEq(usdc.balanceOf(buyer), 1_000e6 - toProvider);
        _assertConserved(hash);
    }

    // ------------------------------------------------------------ delivery statement

    function test_a_delivery_signature_expires() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("v2x-delivery");
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sig(PROVIDER_PK, operator.deliveryDigest(hash, deadline));
        vm.warp(deadline + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumX402OperatorV2.SignatureExpired.selector, deadline, deadline + 1
            )
        );
        operator.markDeliveredWithSig(info, deadline, sig);
        vm.warp(deadline);
        operator.markDeliveredWithSig(info, deadline, sig);
        assertGt(operator.paymentOf(hash).deliveredAt, 0);
    }

    // ------------------------------------------------------------ who may do what, and when

    function _deliver(IAuthCaptureEscrow.PaymentInfo memory info) internal {
        vm.prank(provider);
        operator.markDelivered(info);
    }

    function _refused(bytes4 why) internal {
        vm.expectPartialRevert(why);
    }

    function test_anybody_releases_delivered_work_from_autoReleaseAt() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("auto");
        _deliver(info);
        uint48 due = operator.paymentOf(hash).terms.autoReleaseAt;
        vm.warp(due - 1);
        _refused(AgoreumX402OperatorV2.NotAuthorized.selector);
        vm.prank(stranger);
        operator.release(info);
        vm.warp(due);
        vm.prank(stranger);
        operator.release(info);
        assertEq(usdc.balanceOf(provider), AMOUNT - _fee(AMOUNT));
        assertEq(usdc.balanceOf(feeRecipient), _fee(AMOUNT));
        assertEq(usdc.balanceOf(stranger), 0);
        assertEq(operator.totalHeld(), 0);
    }

    function test_nobody_but_the_payer_releases_undelivered_work() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("undelivered");
        vm.warp(operator.paymentOf(hash).terms.autoReleaseAt);
        address[2] memory others = [stranger, provider];
        for (uint256 i; i < 2; ++i) {
            _refused(AgoreumX402OperatorV2.NotDelivered.selector);
            vm.prank(others[i]);
            operator.release(info);
        }
        vm.prank(buyer);
        operator.release(info);
        assertEq(usdc.balanceOf(provider), AMOUNT - _fee(AMOUNT));
    }

    function test_only_the_receiver_records_delivery_once_and_in_time() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("delivery");
        uint48 deadline = operator.paymentOf(hash).terms.deliveryDeadline;
        address[2] memory others = [stranger, buyer];
        for (uint256 i; i < 2; ++i) {
            _refused(AgoreumX402OperatorV2.NotAuthorized.selector);
            vm.prank(others[i]);
            operator.markDelivered(info);
        }
        bytes memory byBuyer = _sig(BUYER_PK, operator.deliveryDigest(hash, deadline));
        _refused(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.markDeliveredWithSig(info, deadline, byBuyer);

        uint256 open = vm.snapshotState();
        vm.warp(deadline);
        _refused(AgoreumX402OperatorV2.DeliveryAfterDeadline.selector);
        _deliver(info);
        vm.revertToState(open);

        vm.prank(buyer);
        operator.dispute(info, "late");
        _refused(AgoreumX402OperatorV2.InvalidStatus.selector);
        _deliver(info);
        vm.revertToState(open);

        vm.warp(deadline - 1);
        _deliver(info);
        assertEq(operator.paymentOf(hash).deliveredAt, deadline - 1);
        _refused(AgoreumX402OperatorV2.AlreadyDelivered.selector);
        _deliver(info);
    }

    function test_the_rule_ends_a_dispute_and_nothing_else() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("no dispute");
        _deliver(info);
        vm.warp(block.timestamp + 31 days);
        _refused(AgoreumX402OperatorV2.InvalidStatus.selector);
        operator.settleByRule(info);
    }

    function test_the_payer_refunds_undelivered_work_from_the_deadline() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("payer refund");
        uint256 before = usdc.balanceOf(buyer);
        uint48 deadline = operator.paymentOf(hash).terms.deliveryDeadline;
        vm.warp(deadline - 1);
        _refused(AgoreumX402OperatorV2.DeadlineNotReached.selector);
        vm.prank(buyer);
        operator.refund(info);
        vm.warp(deadline);
        vm.prank(buyer);
        operator.refund(info);
        assertEq(usdc.balanceOf(buyer), before + AMOUNT, "all of it, no fee");
        assertEq(operator.totalHeld(), 0);
    }

    function test_a_split_needs_the_receiver_and_ends_at_its_deadline() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("split");
        uint256 until = block.timestamp + 1 hours;
        bytes32 digest = operator.settlementDigest(hash, 0, until);
        bytes memory byBuyer = _sig(BUYER_PK, digest);
        bytes memory byProvider = _sig(PROVIDER_PK, digest);
        _refused(AgoreumX402OperatorV2.InvalidSignature.selector);
        operator.settleByParties(info, 0, until, byBuyer, byBuyer);
        vm.warp(until + 1);
        _refused(AgoreumX402OperatorV2.SignatureExpired.selector);
        operator.settleByParties(info, 0, until, byBuyer, byProvider);
        vm.warp(until);
        operator.settleByParties(info, 0, until, byBuyer, byProvider);
        assertEq(
            uint8(operator.paymentOf(hash).status), uint8(AgoreumX402OperatorV2.Status.Settled)
        );
    }

    function test_a_stranger_cannot_dispute() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("stranger");
        _refused(AgoreumX402OperatorV2.NotAuthorized.selector);
        vm.prank(stranger);
        operator.dispute(info, "mine");
    }

    function test_the_payer_reclaims_at_expiry_and_the_cap_is_freed() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info, bytes32 hash) = _collect("expiry");
        _deliver(info);
        uint256 before = usdc.balanceOf(buyer);
        _refused(AgoreumX402OperatorV2.StillHeld.selector);
        operator.reconcile(info);
        vm.warp(info.authorizationExpiry - 1);
        vm.prank(buyer);
        vm.expectRevert();
        ESCROW.reclaim(info);
        vm.warp(info.authorizationExpiry);
        vm.prank(buyer);
        ESCROW.reclaim(info);
        assertEq(usdc.balanceOf(buyer), before + AMOUNT);
        _refused(AgoreumX402OperatorV2.NothingHeld.selector);
        vm.prank(stranger);
        operator.release(info);
        assertEq(operator.totalHeld(), AMOUNT);
        vm.prank(stranger);
        operator.reconcile(info);
        assertEq(operator.totalHeld(), 0);
        assertEq(
            uint8(operator.paymentOf(hash).status), uint8(AgoreumX402OperatorV2.Status.Reclaimed)
        );
    }

    // ------------------------------------------------------------ the shape of a payment

    function _shapeRefused(
        IAuthCaptureEscrow.PaymentInfo memory info,
        AgoreumX402OperatorV2.Terms memory terms,
        bytes4 why
    ) internal {
        bytes memory signed = _authorization(info);
        _refused(why);
        operator.collect(info, terms, ERC3009_COLLECTOR, signed);
    }

    function test_a_payment_of_another_shape_is_refused() public onFork {
        AgoreumX402OperatorV2.Terms memory terms = _terms("shape");
        IAuthCaptureEscrow.PaymentInfo memory info = _info(terms);
        info.operator = stranger;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.WrongOperator.selector);
        info = _info(terms);
        info.token = stranger;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.WrongToken.selector);
        info = _info(terms);
        info.receiver = buyer;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.SamePartyOnBothSides.selector);
        info = _info(terms);
        info.receiver = address(operator);
        _shapeRefused(info, terms, AgoreumX402OperatorV2.InvalidReceiver.selector);
        info = _info(terms);
        info.minFeeBps = FEE_BPS - 1;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.FeeNotFrozen.selector);
        info = _info(terms);
        info.maxFeeBps = FEE_BPS + 1;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.FeeNotFrozen.selector);
        info = _info(terms);
        info.feeReceiver = stranger;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.FeeRecipientMismatch.selector);
        info = _info(terms);
        info.salt += 1;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.SaltDoesNotBindTerms.selector);
        info = _info(terms);
        info.authorizationExpiry += 1;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.ClaimLapseMismatch.selector);
        info = _info(terms);
        info.refundExpiry = info.authorizationExpiry - 1;
        _shapeRefused(info, terms, AgoreumX402OperatorV2.RefundExpiryTooEarly.selector);
    }

    function test_each_window_has_two_ends() public onFork {
        uint48 nowTs = uint48(block.timestamp);
        uint48 least = operator.MIN_WINDOW();
        uint48 most = operator.MAX_WINDOW();
        uint48[2][4] memory bad = [
            [nowTs + least - 1, nowTs + 30 days],
            [nowTs + most + 1, nowTs + most + 1 + 1 days],
            [nowTs + 1 days, nowTs + 1 days + least - 1],
            [nowTs + 1 days, nowTs + 1 days + most + 1]
        ];
        for (uint256 i; i < 4; ++i) {
            AgoreumX402OperatorV2.Terms memory terms =
                AgoreumX402OperatorV2.Terms("window", bad[i][0], bad[i][1]);
            _shapeRefused(_info(terms), terms, AgoreumX402OperatorV2.WindowOutOfBounds.selector);
        }
        AgoreumX402OperatorV2.Terms memory good =
            AgoreumX402OperatorV2.Terms("window", nowTs + least, nowTs + least + least);
        IAuthCaptureEscrow.PaymentInfo memory info = _info(good);
        operator.collect(info, good, ERC3009_COLLECTOR, _authorization(info));
        assertEq(operator.totalHeld(), AMOUNT);
    }

    // ------------------------------------------------------------ caps, pause, roles

    function test_the_caps_hold_and_the_governor_only_lowers_them() public onFork {
        vm.startPrank(admin);
        operator.tightenCaps(AMOUNT - 1, AMOUNT);
        _refused(AgoreumX402OperatorV2.CapsMayOnlyBeLowered.selector);
        operator.tightenCaps(AMOUNT, AMOUNT);
        _refused(AgoreumX402OperatorV2.CapsMayOnlyBeLowered.selector);
        operator.tightenCaps(AMOUNT - 1, AMOUNT + 1);
        _refused(AgoreumX402OperatorV2.InvalidCaps.selector);
        operator.setCaps(AMOUNT + 1, AMOUNT);
        vm.stopPrank();
        AgoreumX402OperatorV2.Terms memory terms = _terms("cap");
        _shapeRefused(_info(terms), terms, AgoreumX402OperatorV2.PaymentAboveCap.selector);
        vm.prank(admin);
        operator.setCaps(AMOUNT, AMOUNT * 2 - 1);
        _collect("first");
        _shapeRefused(_info(terms), terms, AgoreumX402OperatorV2.TotalHeldAboveCap.selector);
    }

    function test_a_pause_stops_collecting_and_nothing_else() public onFork {
        (IAuthCaptureEscrow.PaymentInfo memory info,) = _collect("before the pause");
        vm.prank(admin);
        operator.pause();
        AgoreumX402OperatorV2.Terms memory terms = _terms("paused");
        _shapeRefused(_info(terms), terms, Pausable.EnforcedPause.selector);
        _deliver(info);
        vm.prank(buyer);
        operator.release(info);
        assertEq(operator.totalHeld(), 0);
        vm.prank(admin);
        operator.unpause();
        _collect("after the pause");
    }

    function test_every_admin_call_needs_its_role_and_a_sane_value() public onFork {
        bytes4 no = IAccessControl.AccessControlUnauthorizedAccount.selector;
        vm.startPrank(stranger);
        _refused(no);
        operator.pause();
        _refused(no);
        operator.unpause();
        _refused(no);
        operator.setCaps(1, 1);
        _refused(no);
        operator.tightenCaps(0, 0);
        _refused(no);
        operator.setFeeConfig(0, stranger);
        vm.stopPrank();
        uint16 most = operator.MAX_FEE_BPS();
        vm.startPrank(admin);
        _refused(AgoreumX402OperatorV2.FeeTooHigh.selector);
        operator.setFeeConfig(most + 1, feeRecipient);
        _refused(AgoreumX402OperatorV2.ZeroAddress.selector);
        operator.setFeeConfig(FEE_BPS, address(0));
        _refused(AgoreumX402OperatorV2.InvalidReceiver.selector);
        operator.setFeeConfig(FEE_BPS, address(operator));
        operator.setFeeConfig(most, stranger);
        vm.stopPrank();
        assertEq(operator.feeBps(), most);
        assertEq(operator.feeRecipient(), stranger);
    }
}
