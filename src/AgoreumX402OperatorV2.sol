// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {IAuthCaptureEscrow} from "./interfaces/IAuthCaptureEscrow.sol";

/// @title AgoreumX402OperatorV2
/// @notice Agoreum's lifecycle rules for payments held in Base's AuthCaptureEscrow,
///         with no arbiter: only the two parties, or a rule fixed when the payment
///         was made, decide where held money goes.
/// @dev Holds no funds and cannot: the money sits in the escrow singleton's token
///      store, and every call here pays only the payment's receiver, its fee
///      receiver or its payer. What differs from AgoreumX402Operator (v1):
///      1. No ARBITER_ROLE. A dispute ends by a split both parties signed, a full
///         concession by either party, or after DISPUTE_WINDOW the rule: a full
///         refund if no delivery was recorded, otherwise DEFAULT_SPLIT_BPS to the
///         receiver.
///      2. Either party may concede from a dispute (v1's receiver could not: an
///         outside report).
///      3. `collect` accepts only the token collector fixed at deployment, so the
///         payer named in a payment is the payer whose signature the collector
///         checked (v1 accepted any collector: an outside report). Fixed, not a
///         list an admin edits: a list someone can change is a lever.
///      4. The escrow refuses capture after `authorizationExpiry` (autoReleaseAt +
///         CLAIM_LAPSE), so a dispute is accepted only while the window and a
///         grace period for running the rule both fit before that expiry.
///      5. Once delivery is recorded and `autoReleaseAt` is reached, nobody can
///         dispute any more; from that second anybody may finish an undisputed
///         payment, to the receiver if delivery was recorded and to the payer if
///         not. The payer can dispute with a signature anybody sends.
///      What it cannot do, because it holds no money: credit a payout USDC refuses.
///      If USDC refuses the payer, the end of a dispute that pays the payer a part
///      waits, and after `authorizationExpiry` the payer alone can reclaim. If it
///      refuses the fee recipient, no payment already signed for that recipient can
///      be released or split; refunds work, and setFeeConfig helps new ones only.
contract AgoreumX402OperatorV2 is AccessControl, Pausable, ReentrancyGuard, EIP712 {
    // ----------------------------------------------------------------- Roles

    /// @notice May pause collection and lower the caps, at once.
    bytes32 public constant GOVERNOR_ROLE = keccak256("GOVERNOR_ROLE");

    // ----------------------------------------------------------------- Types

    struct Terms {
        bytes32 orderId;
        uint48 deliveryDeadline;
        uint48 autoReleaseAt;
    }

    enum Status {
        None,
        Held,
        Disputed,
        Released, // captured to the receiver (terminal)
        Refunded, // voided to the payer (terminal)
        Settled, // split by the parties or the rule (terminal)
        Reclaimed // taken back by the payer at the escrow after expiry (terminal)
    }

    struct Payment {
        Terms terms;
        Status status;
        uint16 feeBps;
        uint120 amount;
        uint48 deliveredAt;
        uint48 disputedAt;
    }

    // ------------------------------------------------------------- Constants

    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint16 public constant MAX_FEE_BPS = 1_000;
    uint48 public constant MIN_WINDOW = 1 hours;
    uint48 public constant MAX_WINDOW = 365 days;
    uint48 public constant CLAIM_LAPSE = 30 days;

    /// @notice How long a dispute may stay open before the rule ends it.
    uint48 public constant DISPUTE_WINDOW = 14 days;

    /// @notice Time kept after DISPUTE_WINDOW for anyone to run the rule before the
    ///         escrow stops accepting capture.
    uint48 public constant RULE_GRACE = 7 days;

    /// @notice The receiver's share when a delivered dispute is never settled: half.
    uint16 public constant DEFAULT_SPLIT_BPS = 5_000;

    bytes32 public constant DELIVERY_TYPEHASH =
        keccak256("Delivery(bytes32 paymentInfoHash,uint256 deadline)");
    bytes32 public constant SETTLEMENT_TYPEHASH =
        keccak256("Settlement(bytes32 paymentInfoHash,uint256 providerAmount,uint256 deadline)");
    bytes32 public constant DISPUTE_TYPEHASH =
        keccak256("Dispute(bytes32 paymentInfoHash,string reason,uint256 deadline)");
    bytes32 public constant SALT_TYPEHASH =
        keccak256("AgoreumTerms(bytes32 orderId,uint48 deliveryDeadline,uint48 autoReleaseAt)");

    // ------------------------------------------------------------ Immutables

    IAuthCaptureEscrow public immutable ESCROW;
    address public immutable TOKEN;
    /// @notice The only token collector `collect` accepts (the escrow's ERC-3009 collector).
    address public immutable COLLECTOR;

    // --------------------------------------------------------------- Storage

    mapping(bytes32 paymentInfoHash => Payment) private _payments;
    /// @notice Whether a payer has already paid an order. One payment per payer and
    ///         order, for good: a payment is keyed on everything signed, the expiries
    ///         included, so signing again for the same order is another payment, and
    ///         both could be collected. Keyed on the payer too, so nobody can take an
    ///         order id before its buyer pays.
    mapping(address payer => mapping(bytes32 orderId => bool)) public orderPaid;
    address public feeRecipient;
    uint16 public feeBps;
    uint256 public maxPaymentAmount;
    uint256 public maxTotalHeld;
    uint256 public totalHeld;

    // ---------------------------------------------------------------- Events

    event PaymentHeld(
        bytes32 indexed paymentInfoHash,
        bytes32 indexed orderId,
        address indexed payer,
        address receiver,
        uint256 amount,
        uint48 deliveryDeadline,
        uint48 autoReleaseAt
    );
    event PaymentReleased(
        bytes32 indexed paymentInfoHash,
        address indexed receiver,
        uint256 providerAmount,
        uint256 feeAmount,
        address releasedBy
    );
    event PaymentRefunded(
        bytes32 indexed paymentInfoHash, address indexed payer, uint256 amount, address refundedBy
    );
    event PaymentDisputed(bytes32 indexed paymentInfoHash, address indexed raisedBy, string reason);
    /// @param how "parties" or "rule".
    event PaymentSettled(
        bytes32 indexed paymentInfoHash,
        uint256 providerAmount,
        uint256 buyerAmount,
        uint256 feeAmount,
        string how,
        address submittedBy
    );
    event FeeConfigUpdated(uint16 feeBps, address feeRecipient);
    event CapsUpdated(uint256 maxPaymentAmount, uint256 maxTotalHeld);
    event PaymentReconciled(bytes32 indexed paymentInfoHash, uint256 amount);
    event PaymentDelivered(
        bytes32 indexed paymentInfoHash, address indexed receiver, address recordedBy
    );

    // ---------------------------------------------------------------- Errors

    error ZeroAddress();
    error WrongOperator(address operator);
    error WrongToken(address token);
    error WrongCollector(address tokenCollector);
    error SamePartyOnBothSides(address party);
    error InvalidReceiver(address receiver);
    error FeeNotFrozen(uint16 minFeeBps, uint16 maxFeeBps, uint16 expected);
    error FeeRecipientMismatch(address configured, address expected);
    error SaltDoesNotBindTerms(uint256 salt, bytes32 expected);
    error WindowOutOfBounds(uint48 deliveryDeadline, uint48 autoReleaseAt);
    error ClaimLapseMismatch(uint48 authorizationExpiry, uint48 expected);
    error RefundExpiryTooEarly(uint48 refundExpiry, uint48 authorizationExpiry);
    error InvalidStatus(bytes32 paymentInfoHash, Status actual);
    error OrderAlreadyPaid(address payer, bytes32 orderId);
    error NotAuthorized(address caller);
    error DeadlineNotReached(uint48 deadline, uint48 current);
    error NothingHeld(bytes32 paymentInfoHash);
    error SplitExceedsHeld(uint256 providerAmount, uint256 held);
    error FeeTooHigh(uint16 feeBps, uint16 maxFeeBps);
    error PaymentAboveCap(uint256 amount, uint256 cap);
    error TotalHeldAboveCap(uint256 heldAfter, uint256 cap);
    error InvalidCaps(uint256 maxPaymentAmount, uint256 maxTotalHeld);
    error CapsMayOnlyBeLowered();
    error StillHeld(bytes32 paymentInfoHash, uint256 held);
    error AlreadyDelivered(bytes32 paymentInfoHash);
    error NotDelivered(bytes32 paymentInfoHash);
    error DeliveryAfterDeadline(uint48 deadline, uint48 current);
    error InvalidSignature();
    error SignatureExpired(uint256 deadline, uint256 current);
    error TooLateToDispute(uint48 latest, uint48 current);
    error DisputeTooLate(uint48 autoReleaseAt, uint48 current);
    error DisputeWindowOpen(uint48 until, uint48 current);

    // ----------------------------------------------------------- Constructor

    /// @param roleAdmin Holds DEFAULT_ADMIN_ROLE: fee, raising caps, granting roles.
    ///        On mainnet a timelock, so each waits its delay.
    /// @param governor Holds GOVERNOR_ROLE: pause and lower caps, at once. On mainnet
    ///        the Safe that proposes to `roleAdmin`. Born in this shape: no handover.
    constructor(
        IAuthCaptureEscrow escrow,
        address token,
        address collector,
        address roleAdmin,
        address governor,
        address feeRecipient_,
        uint16 feeBps_,
        uint256 maxPaymentAmount_,
        uint256 maxTotalHeld_
    ) EIP712("AgoreumX402Operator", "2") {
        if (
            address(escrow) == address(0) || token == address(0) || collector == address(0)
                || roleAdmin == address(0) || governor == address(0) || feeRecipient_ == address(0)
        ) revert ZeroAddress();
        if (feeRecipient_ == address(this)) revert InvalidReceiver(feeRecipient_);
        if (feeBps_ > MAX_FEE_BPS) revert FeeTooHigh(feeBps_, MAX_FEE_BPS);
        ESCROW = escrow;
        TOKEN = token;
        COLLECTOR = collector;
        feeRecipient = feeRecipient_;
        feeBps = feeBps_;
        _setCaps(maxPaymentAmount_, maxTotalHeld_);
        _grantRole(DEFAULT_ADMIN_ROLE, roleAdmin);
        _grantRole(GOVERNOR_ROLE, governor);
        emit FeeConfigUpdated(feeBps_, feeRecipient_);
    }

    // ------------------------------------------------------------- Lifecycle

    /// @notice Fund a payment under Agoreum's terms. Permissionless; the payer's
    ///         ERC-3009 signature, checked by COLLECTOR, is the authority, and only
    ///         COLLECTOR is accepted, so it always is.
    function collect(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        Terms calldata terms,
        address tokenCollector,
        bytes calldata collectorData
    ) external whenNotPaused nonReentrant {
        if (tokenCollector != COLLECTOR) {
            revert WrongCollector(tokenCollector);
        }
        _requireAgoreumShape(paymentInfo);
        _requireTermsBound(paymentInfo, terms);

        bytes32 paymentInfoHash = ESCROW.getHash(paymentInfo);
        Payment storage payment = _payments[paymentInfoHash];
        if (payment.status != Status.None) revert InvalidStatus(paymentInfoHash, payment.status);
        if (orderPaid[paymentInfo.payer][terms.orderId]) {
            revert OrderAlreadyPaid(paymentInfo.payer, terms.orderId);
        }
        orderPaid[paymentInfo.payer][terms.orderId] = true;

        uint256 amount = paymentInfo.maxAmount;
        if (amount > maxPaymentAmount) revert PaymentAboveCap(amount, maxPaymentAmount);
        uint256 heldAfter = totalHeld + amount;
        if (heldAfter > maxTotalHeld) revert TotalHeldAboveCap(heldAfter, maxTotalHeld);
        totalHeld = heldAfter;

        payment.terms = terms;
        payment.status = Status.Held;
        payment.feeBps = paymentInfo.maxFeeBps;
        payment.amount = paymentInfo.maxAmount;

        emit PaymentHeld(
            paymentInfoHash,
            terms.orderId,
            paymentInfo.payer,
            paymentInfo.receiver,
            paymentInfo.maxAmount,
            terms.deliveryDeadline,
            terms.autoReleaseAt
        );
        ESCROW.authorize(paymentInfo, paymentInfo.maxAmount, tokenCollector, collectorData);
    }

    /// @notice Pay the receiver everything held, less the fee. The payer at any time,
    ///         from Held or Disputed; anyone after autoReleaseAt once delivery was
    ///         recorded and no dispute was raised.
    function release(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external nonReentrant {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        if (msg.sender != paymentInfo.payer) {
            if (payment.status != Status.Held) revert NotAuthorized(msg.sender);
            // forge-lint: disable-next-line(block-timestamp)
            if (block.timestamp < payment.terms.autoReleaseAt) revert NotAuthorized(msg.sender);
            if (payment.deliveredAt == 0) revert NotDelivered(paymentInfoHash);
        }
        uint256 held = _held(paymentInfoHash);
        if (held == 0) revert NothingHeld(paymentInfoHash);
        uint256 fee = (held * payment.feeBps) / BPS_DENOMINATOR;
        payment.status = Status.Released;
        totalHeld -= payment.amount;
        emit PaymentReleased(paymentInfoHash, paymentInfo.receiver, held - fee, fee, msg.sender);
        ESCROW.capture(paymentInfo, held, fee, paymentInfo.feeReceiver);
    }

    /// @notice Return everything held to the payer, no fee. The receiver at any time,
    ///         from Held or Disputed. While Held and with no delivery recorded, the
    ///         payer after the delivery deadline, and anyone from autoReleaseAt.
    function refund(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external nonReentrant {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        if (msg.sender != paymentInfo.receiver) {
            if (payment.status != Status.Held) revert NotAuthorized(msg.sender);
            // forge-lint: disable-next-line(block-timestamp)
            uint48 nowTs = uint48(block.timestamp);
            if (msg.sender != paymentInfo.payer && nowTs < payment.terms.autoReleaseAt) {
                revert NotAuthorized(msg.sender);
            }
            if (nowTs < payment.terms.deliveryDeadline) {
                revert DeadlineNotReached(payment.terms.deliveryDeadline, nowTs);
            }
            if (payment.deliveredAt != 0) revert AlreadyDelivered(paymentInfoHash);
        }
        uint256 held = _held(paymentInfoHash);
        if (held == 0) revert NothingHeld(paymentInfoHash);
        payment.status = Status.Refunded;
        totalHeld -= payment.amount;
        emit PaymentRefunded(paymentInfoHash, paymentInfo.payer, held, msg.sender);
        ESCROW.void(paymentInfo);
    }

    function markDelivered(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external {
        if (msg.sender != paymentInfo.receiver) revert NotAuthorized(msg.sender);
        _recordDelivery(paymentInfo);
    }

    /// @notice Record delivery with the receiver's signature over the payment and a
    ///         deadline, relayed by anyone.
    function markDeliveredWithSig(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        uint256 deadline,
        bytes calldata signature
    ) external {
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        bytes32 paymentInfoHash = ESCROW.getHash(paymentInfo);
        if (!SignatureChecker.isValidSignatureNow(
                paymentInfo.receiver, deliveryDigest(paymentInfoHash, deadline), signature
            )) revert InvalidSignature();
        _recordDelivery(paymentInfo);
    }

    /// @notice Freeze a held payment until the parties or the rule settle it. For a
    ///         recorded delivery only before autoReleaseAt; without one, only while the
    ///         window and RULE_GRACE both fit before the escrow's expiry.
    function dispute(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo, string calldata reason)
        external
    {
        _dispute(paymentInfo, msg.sender, reason);
    }

    /// @notice Dispute with the payer's signature, relayed by anyone: a payer who
    ///         holds no ETH can defend the payment too.
    /// @dev The payment's hash binds every term. No nonce: a payment goes from Held to
    ///      Disputed once and never back.
    function disputeWithSig(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        string calldata reason,
        uint256 deadline,
        bytes calldata signature
    ) external {
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        if (!SignatureChecker.isValidSignatureNow(
                paymentInfo.payer,
                disputeDigest(ESCROW.getHash(paymentInfo), reason, deadline),
                signature
            )) revert InvalidSignature();
        _dispute(paymentInfo, paymentInfo.payer, reason);
    }

    /// @dev Both ways to dispute end here, so their rules cannot differ.
    function _dispute(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        address raisedBy,
        string calldata reason
    ) private {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        if (payment.status != Status.Held) revert InvalidStatus(paymentInfoHash, payment.status);
        if (raisedBy != paymentInfo.payer && raisedBy != paymentInfo.receiver) {
            revert NotAuthorized(raisedBy);
        }
        // A receiver disputes only work it recorded: with nothing delivered the
        // rule pays the payer everything, so the dispute could only delay the
        // payer's reclaim (outside report, 2026-12-15). Refund or settle instead.
        if (raisedBy != paymentInfo.payer && payment.deliveredAt == 0) {
            revert NotDelivered(paymentInfoHash);
        }
        if (_held(paymentInfoHash) == 0) revert NothingHeld(paymentInfoHash);
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        // The second from which anyone may release: never both, never neither.
        if (payment.deliveredAt != 0 && nowTs >= payment.terms.autoReleaseAt) {
            revert DisputeTooLate(payment.terms.autoReleaseAt, nowTs);
        }
        uint48 latest = paymentInfo.authorizationExpiry - DISPUTE_WINDOW - RULE_GRACE;
        if (nowTs > latest) revert TooLateToDispute(latest, nowTs);
        payment.status = Status.Disputed;
        payment.disputedAt = nowTs;
        emit PaymentDisputed(paymentInfoHash, raisedBy, reason);
    }

    /// @notice Settle by a split both parties signed; anyone may submit it.
    function settleByParties(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        uint256 providerAmount,
        uint256 deadline,
        bytes calldata payerSignature,
        bytes calldata receiverSignature
    ) external nonReentrant {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        bytes32 digest = settlementDigest(paymentInfoHash, providerAmount, deadline);
        if (
            !SignatureChecker.isValidSignatureNow(paymentInfo.payer, digest, payerSignature)
                || !SignatureChecker.isValidSignatureNow(
                    paymentInfo.receiver, digest, receiverSignature
                )
        ) revert InvalidSignature();
        _settle(paymentInfo, paymentInfoHash, payment, providerAmount, "parties");
    }

    /// @notice End a dispute nobody settled, once DISPUTE_WINDOW has passed: a full
    ///         refund without a recorded delivery, otherwise DEFAULT_SPLIT_BPS.
    function settleByRule(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo)
        external
        nonReentrant
    {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        if (payment.status != Status.Disputed) {
            revert InvalidStatus(paymentInfoHash, payment.status);
        }
        uint48 until = payment.disputedAt + DISPUTE_WINDOW;
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        if (nowTs < until) revert DisputeWindowOpen(until, nowTs);
        uint256 held = _held(paymentInfoHash);
        uint256 providerAmount =
            payment.deliveredAt == 0 ? 0 : (held * DEFAULT_SPLIT_BPS) / BPS_DENOMINATOR;
        _settle(paymentInfo, paymentInfoHash, payment, providerAmount, "rule");
    }

    /// @notice Close out a payment the payer reclaimed at the escrow after expiry.
    function reconcile(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        uint256 held = _held(paymentInfoHash);
        if (held != 0) revert StillHeld(paymentInfoHash, held);
        payment.status = Status.Reclaimed;
        totalHeld -= payment.amount;
        emit PaymentReconciled(paymentInfoHash, payment.amount);
    }

    // ------------------------------------------------------------- Governance

    function setCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _setCaps(maxPaymentAmount_, maxTotalHeld_);
    }

    function tightenCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_)
        external
        onlyRole(GOVERNOR_ROLE)
    {
        if (maxPaymentAmount_ > maxPaymentAmount || maxTotalHeld_ > maxTotalHeld) {
            revert CapsMayOnlyBeLowered();
        }
        _setCaps(maxPaymentAmount_, maxTotalHeld_);
    }

    function setFeeConfig(uint16 newFeeBps, address newRecipient)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh(newFeeBps, MAX_FEE_BPS);
        if (newRecipient == address(0)) revert ZeroAddress();
        if (newRecipient == address(this)) revert InvalidReceiver(newRecipient);
        feeBps = newFeeBps;
        feeRecipient = newRecipient;
        emit FeeConfigUpdated(newFeeBps, newRecipient);
    }

    /// @notice Stop new payments. Never blocks a release, refund or settlement.
    function pause() external onlyRole(GOVERNOR_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GOVERNOR_ROLE) {
        _unpause();
    }

    // ----------------------------------------------------------------- Views

    function saltFor(Terms calldata terms) public pure returns (bytes32) {
        return keccak256(
            abi.encode(SALT_TYPEHASH, terms.orderId, terms.deliveryDeadline, terms.autoReleaseAt)
        );
    }

    function authorizationExpiryFor(uint48 autoReleaseAt) external pure returns (uint48) {
        return autoReleaseAt + CLAIM_LAPSE;
    }

    function paymentOf(bytes32 paymentInfoHash) external view returns (Payment memory) {
        return _payments[paymentInfoHash];
    }

    function heldAmount(bytes32 paymentInfoHash) external view returns (uint256) {
        return _held(paymentInfoHash);
    }

    function deliveryDigest(bytes32 paymentInfoHash, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(DELIVERY_TYPEHASH, paymentInfoHash, deadline)));
    }

    function settlementDigest(bytes32 paymentInfoHash, uint256 providerAmount, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(abi.encode(SETTLEMENT_TYPEHASH, paymentInfoHash, providerAmount, deadline))
        );
    }

    function disputeDigest(bytes32 paymentInfoHash, string calldata reason, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(DISPUTE_TYPEHASH, paymentInfoHash, keccak256(bytes(reason)), deadline)
            )
        );
    }

    // ------------------------------------------------------------- Internals

    function _requireAgoreumShape(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo)
        private
        view
    {
        if (paymentInfo.operator != address(this)) revert WrongOperator(paymentInfo.operator);
        if (paymentInfo.token != TOKEN) revert WrongToken(paymentInfo.token);
        if (paymentInfo.payer == paymentInfo.receiver) {
            revert SamePartyOnBothSides(paymentInfo.payer);
        }
        // Money paid to this contract could never leave it.
        if (paymentInfo.receiver == address(this)) revert InvalidReceiver(paymentInfo.receiver);
        uint16 fee = feeBps;
        if (paymentInfo.minFeeBps != fee || paymentInfo.maxFeeBps != fee) {
            revert FeeNotFrozen(paymentInfo.minFeeBps, paymentInfo.maxFeeBps, fee);
        }
        if (paymentInfo.feeReceiver != feeRecipient) {
            revert FeeRecipientMismatch(paymentInfo.feeReceiver, feeRecipient);
        }
    }

    function _requireTermsBound(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        Terms calldata terms
    ) private view {
        bytes32 expectedSalt = saltFor(terms);
        if (paymentInfo.salt != uint256(expectedSalt)) {
            revert SaltDoesNotBindTerms(paymentInfo.salt, expectedSalt);
        }
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        if (
            terms.deliveryDeadline < nowTs + MIN_WINDOW
                || terms.deliveryDeadline > nowTs + MAX_WINDOW
                || terms.autoReleaseAt < terms.deliveryDeadline + MIN_WINDOW
                || terms.autoReleaseAt > terms.deliveryDeadline + MAX_WINDOW
        ) revert WindowOutOfBounds(terms.deliveryDeadline, terms.autoReleaseAt);
        uint48 expectedExpiry = terms.autoReleaseAt + CLAIM_LAPSE;
        if (paymentInfo.authorizationExpiry != expectedExpiry) {
            revert ClaimLapseMismatch(paymentInfo.authorizationExpiry, expectedExpiry);
        }
        if (paymentInfo.refundExpiry < paymentInfo.authorizationExpiry) {
            revert RefundExpiryTooEarly(paymentInfo.refundExpiry, paymentInfo.authorizationExpiry);
        }
    }

    function _recordDelivery(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) private {
        (bytes32 paymentInfoHash, Payment storage payment) = _requireOpen(paymentInfo);
        if (payment.status != Status.Held) revert InvalidStatus(paymentInfoHash, payment.status);
        if (payment.deliveredAt != 0) revert AlreadyDelivered(paymentInfoHash);
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        if (nowTs >= payment.terms.deliveryDeadline) {
            revert DeliveryAfterDeadline(payment.terms.deliveryDeadline, nowTs);
        }
        payment.deliveredAt = nowTs;
        emit PaymentDelivered(paymentInfoHash, paymentInfo.receiver, msg.sender);
    }

    /// @dev Captures `providerAmount` (less the frozen fee) to the receiver and voids
    ///      the rest to the payer. Terminal before any external call.
    function _settle(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        bytes32 paymentInfoHash,
        Payment storage payment,
        uint256 providerAmount,
        string memory how
    ) private {
        uint256 held = _held(paymentInfoHash);
        if (held == 0) revert NothingHeld(paymentInfoHash);
        if (providerAmount > held) revert SplitExceedsHeld(providerAmount, held);
        uint256 fee = (providerAmount * payment.feeBps) / BPS_DENOMINATOR;
        uint256 buyerAmount = held - providerAmount;
        payment.status = Status.Settled;
        totalHeld -= payment.amount;
        emit PaymentSettled(
            paymentInfoHash, providerAmount - fee, buyerAmount, fee, how, msg.sender
        );
        if (providerAmount > 0) {
            ESCROW.capture(paymentInfo, providerAmount, fee, paymentInfo.feeReceiver);
        }
        if (buyerAmount > 0) ESCROW.void(paymentInfo);
    }

    /// @dev A payment that is Held or Disputed, by its hash.
    function _requireOpen(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo)
        private
        view
        returns (bytes32 paymentInfoHash, Payment storage payment)
    {
        paymentInfoHash = ESCROW.getHash(paymentInfo);
        payment = _payments[paymentInfoHash];
        if (payment.status != Status.Held && payment.status != Status.Disputed) {
            revert InvalidStatus(paymentInfoHash, payment.status);
        }
    }

    function _setCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_) private {
        if (maxPaymentAmount_ > maxTotalHeld_) {
            revert InvalidCaps(maxPaymentAmount_, maxTotalHeld_);
        }
        maxPaymentAmount = maxPaymentAmount_;
        maxTotalHeld = maxTotalHeld_;
        emit CapsUpdated(maxPaymentAmount_, maxTotalHeld_);
    }

    function _held(bytes32 paymentInfoHash) private view returns (uint256) {
        // slither-disable-next-line unused-return
        (, uint120 capturable,) = ESCROW.paymentState(paymentInfoHash);
        return capturable;
    }
}
