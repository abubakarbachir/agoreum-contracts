// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {IAuthCaptureEscrow} from "./interfaces/IAuthCaptureEscrow.sol";

/// @title AgoreumX402Operator
/// @notice Agoreum's lifecycle rules for payments held in Base's AuthCaptureEscrow.
///
/// @dev This contract holds no funds and cannot. The money sits in the escrow
///      singleton's token store for this operator; every function here that
///      moves any of it does so by calling the escrow, which pays only the
///      payment's `receiver`, its `feeReceiver`, or its `payer`. There is no
///      address argument on any lifecycle function, so there is nowhere else
///      for funds to go.
///
///      It is the `operator` named in every PaymentInfo it accepts. The escrow
///      gates authorize, capture and void on `msg.sender == operator`, so the
///      rules below are the only rules under which those calls ever happen.
///
///      Agoreum's own terms (order id, delivery deadline, auto-release time)
///      are bound to the buyer's signature through `PaymentInfo.salt`, which
///      `collect` recomputes from the terms it is handed. The buyer signs an
///      ERC-3009 authorization whose nonce is the hash of the whole
///      PaymentInfo, so nobody can present terms the buyer did not sign.
///
///      The semantics mirror AgoreumEscrow deliberately: buyer releases at any
///      time, anyone after auto-release; provider refunds at any time, buyer
///      after the delivery deadline; either party disputes; the arbiter splits.
///      One thing is new. `authorizationExpiry` is fixed at
///      `autoReleaseAt + CLAIM_LAPSE`, after which the escrow refuses capture
///      and lets the payer reclaim. A delivered order nobody claims for that
///      long returns to the buyer rather than sitting in a contract forever.
contract AgoreumX402Operator is AccessControl, Pausable, ReentrancyGuard, EIP712 {
    // ----------------------------------------------------------------- Roles

    /// @notice May decide disputes. Held by a Safe on mainnet.
    bytes32 public constant ARBITER_ROLE = keccak256("ARBITER_ROLE");

    /// @notice May pause collection and lower the caps, at once.
    bytes32 public constant GOVERNOR_ROLE = keccak256("GOVERNOR_ROLE");

    // ----------------------------------------------------------------- Types

    /// @notice Agoreum's terms for one payment, bound into the salt.
    struct Terms {
        /// @dev The Agoreum order, so the indexer can attribute the payment.
        bytes32 orderId;
        /// @dev After this the buyer may refund unilaterally.
        uint48 deliveryDeadline;
        /// @dev After this anyone may release to the provider.
        uint48 autoReleaseAt;
    }

    enum Status {
        None,
        Held, // funds in the escrow, awaiting delivery
        Disputed, // frozen pending arbitration
        Released, // captured to the provider (terminal)
        Refunded, // voided to the buyer (terminal)
        Settled, // split by the arbiter (terminal)
        Reclaimed // taken back by the payer at the escrow after expiry (terminal)
    }

    struct Payment {
        Terms terms;
        Status status;
        /// @dev The fee rate frozen for this payment, mirrored from PaymentInfo.
        uint16 feeBps;
        /// @dev What was collected, counted in `totalHeld` until the payment
        ///      reaches a terminal state.
        uint120 amount;
        /// @dev When the receiver recorded delivery; zero if never.
        uint48 deliveredAt;
    }

    // ------------------------------------------------------------- Constants

    uint256 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Hard ceiling on the platform fee. A governor cannot exceed it.
    uint16 public constant MAX_FEE_BPS = 1_000; // 10%

    /// @notice Bounds on how long funds may sit before a unilateral path opens.
    uint48 public constant MIN_WINDOW = 1 hours;
    uint48 public constant MAX_WINDOW = 365 days;

    /// @notice How long after auto-release becomes available a payment may
    ///         still be captured. After `autoReleaseAt + CLAIM_LAPSE` the escrow
    ///         refuses capture and the payer may reclaim.
    /// @dev The only place this duration exists. Every PaymentInfo this
    ///      operator accepts has `authorizationExpiry` exactly equal to
    ///      `autoReleaseAt + CLAIM_LAPSE`, checked in `collect`. Thirty days,
    ///      decided for Base Sepolia on 2026-09-12 and kept for mainnet on
    ///      2026-10-04 so that it matches AgoreumEscrow's ARBITRATION_WINDOW:
    ///      an undecided dispute ends in the buyer's favour on the same clock
    ///      on both rails.
    uint48 public constant CLAIM_LAPSE = 30 days;

    /// @notice EIP-712 type of the receiver's delivery statement.
    bytes32 public constant DELIVERY_TYPEHASH = keccak256("Delivery(bytes32 paymentInfoHash)");

    /// @notice Domain tag for the salt so it cannot collide with any other use
    ///         of the same three values.
    bytes32 public constant SALT_TYPEHASH =
        keccak256("AgoreumTerms(bytes32 orderId,uint48 deliveryDeadline,uint48 autoReleaseAt)");

    // ------------------------------------------------------------ Immutables

    /// @notice The canonical AuthCaptureEscrow singleton this operator drives.
    IAuthCaptureEscrow public immutable ESCROW;

    /// @notice The only token this operator accepts payments in.
    address public immutable TOKEN;

    // --------------------------------------------------------------- Storage

    mapping(bytes32 paymentInfoHash => Payment) private _payments;

    /// @notice Where platform fees are sent, for payments collected from now on.
    address public feeRecipient;

    /// @notice Fee applied to payments collected from now on, in basis points.
    uint16 public feeBps;

    /// @notice Largest single payment accepted, in token base units.
    uint256 public maxPaymentAmount;

    /// @notice Most that payments under this operator may hold in the escrow at
    ///         once, in token base units.
    uint256 public maxTotalHeld;

    /// @notice What payments under this operator hold in the escrow and have not
    ///         left it through the operator. A payment the payer reclaimed at
    ///         the escrow after expiry stays counted until `reconcile` is
    ///         called for it, so this can only overstate, which refuses new
    ///         payments early and loses nothing.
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
    event PaymentSettled(
        bytes32 indexed paymentInfoHash,
        uint256 providerAmount,
        uint256 buyerAmount,
        uint256 feeAmount,
        address settledBy
    );
    event FeeConfigUpdated(uint16 feeBps, address feeRecipient);
    event CapsUpdated(uint256 maxPaymentAmount, uint256 maxTotalHeld);
    /// @dev Named `PaymentReconciled`, not `PaymentReclaimed`: the escrow's own
    ///      reclaim event is `PaymentReclaimed(bytes32 indexed,uint256)`, and the
    ///      same signature here would be the same log topic, so an indexer
    ///      reading this contract's logs would take the bookkeeping for a second
    ///      reclaim (internal audit F-7).
    event PaymentReconciled(bytes32 indexed paymentInfoHash, uint256 amount);
    event PaymentDelivered(
        bytes32 indexed paymentInfoHash, address indexed receiver, address recordedBy
    );

    // ---------------------------------------------------------------- Errors

    error ZeroAddress();
    error WrongOperator(address operator);
    error WrongToken(address token);
    error SamePartyOnBothSides(address party);
    error FeeNotFrozen(uint16 minFeeBps, uint16 maxFeeBps, uint16 expected);
    error FeeRecipientMismatch(address configured, address expected);
    error SaltDoesNotBindTerms(uint256 salt, bytes32 expected);
    error WindowOutOfBounds(uint48 deliveryDeadline, uint48 autoReleaseAt);
    error ClaimLapseMismatch(uint48 authorizationExpiry, uint48 expected);
    error RefundExpiryTooEarly(uint48 refundExpiry, uint48 authorizationExpiry);
    error InvalidStatus(bytes32 paymentInfoHash, Status actual, Status required);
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
    error InvalidDeliverySignature();

    // ----------------------------------------------------------- Constructor

    constructor(
        IAuthCaptureEscrow escrow,
        address token,
        address admin,
        address arbiter,
        address feeRecipient_,
        uint16 feeBps_,
        uint256 maxPaymentAmount_,
        uint256 maxTotalHeld_
    ) EIP712("AgoreumX402Operator", "1") {
        if (
            address(escrow) == address(0) || token == address(0) || admin == address(0)
                || arbiter == address(0) || feeRecipient_ == address(0)
        ) revert ZeroAddress();
        if (feeBps_ > MAX_FEE_BPS) revert FeeTooHigh(feeBps_, MAX_FEE_BPS);

        ESCROW = escrow;
        TOKEN = token;
        feeRecipient = feeRecipient_;
        feeBps = feeBps_;
        _setCaps(maxPaymentAmount_, maxTotalHeld_);

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(GOVERNOR_ROLE, admin);
        _grantRole(ARBITER_ROLE, arbiter);

        emit FeeConfigUpdated(feeBps_, feeRecipient_);
    }

    // ------------------------------------------------------------- Lifecycle

    /// @notice Fund a payment: pull the buyer's tokens into the escrow under
    ///         Agoreum's terms. Permissionless, as the x402 `custom` operator
    ///         type requires; the buyer's signature is the authority.
    /// @dev Everything about `paymentInfo` the buyer did not sign is refused
    ///      here, and everything the buyer did sign is checked to be the shape
    ///      Agoreum issued. The escrow then checks the rest (expiry ordering,
    ///      double collection, the token actually arriving) and reverts if any
    ///      of it is wrong, which reverts this call too.
    function collect(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        Terms calldata terms,
        address tokenCollector,
        bytes calldata collectorData
    ) external whenNotPaused nonReentrant {
        _requireAgoreumShape(paymentInfo);
        _requireTermsBound(paymentInfo, terms);

        bytes32 paymentInfoHash = ESCROW.getHash(paymentInfo);
        Payment storage payment = _payments[paymentInfoHash];
        if (payment.status != Status.None) {
            revert InvalidStatus(paymentInfoHash, payment.status, Status.None);
        }

        uint256 amount = paymentInfo.maxAmount;
        if (amount > maxPaymentAmount) revert PaymentAboveCap(amount, maxPaymentAmount);
        uint256 heldAfter = totalHeld + amount;
        if (heldAfter > maxTotalHeld) revert TotalHeldAboveCap(heldAfter, maxTotalHeld);
        totalHeld = heldAfter;

        // Effects before the external call: a reentrant collect for the same
        // hash finds Status.Held and reverts above.
        payment.terms = terms;
        payment.status = Status.Held;
        payment.feeBps = paymentInfo.maxFeeBps;
        payment.amount = paymentInfo.maxAmount;

        // The fee rate and the authorization expiry are not repeated here: the
        // escrow's own PaymentAuthorized event carries the whole PaymentInfo.
        emit PaymentHeld(
            paymentInfoHash,
            terms.orderId,
            paymentInfo.payer,
            paymentInfo.receiver,
            paymentInfo.maxAmount,
            terms.deliveryDeadline,
            terms.autoReleaseAt
        );

        // The full amount, always. `amount == maxAmount` is Agoreum's rule (the
        // price is exact); the escrow enforces `amount <= maxAmount` itself.
        ESCROW.authorize(paymentInfo, paymentInfo.maxAmount, tokenCollector, collectorData);
    }

    /// @dev The parts of a PaymentInfo that must be exactly what Agoreum issues.
    function _requireAgoreumShape(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo)
        private
        view
    {
        if (paymentInfo.operator != address(this)) revert WrongOperator(paymentInfo.operator);
        if (paymentInfo.token != TOKEN) revert WrongToken(paymentInfo.token);
        if (paymentInfo.payer == paymentInfo.receiver) {
            revert SamePartyOnBothSides(paymentInfo.payer);
        }

        uint16 fee = feeBps;
        if (paymentInfo.minFeeBps != fee || paymentInfo.maxFeeBps != fee) {
            revert FeeNotFrozen(paymentInfo.minFeeBps, paymentInfo.maxFeeBps, fee);
        }
        if (paymentInfo.feeReceiver != feeRecipient) {
            revert FeeRecipientMismatch(paymentInfo.feeReceiver, feeRecipient);
        }
    }

    /// @dev The terms must be the ones the buyer signed (through the salt), inside
    ///      the bounds, and the expiry must be exactly the claim lapse after them.
    function _requireTermsBound(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        Terms calldata terms
    ) private view {
        bytes32 expectedSalt = saltFor(terms);
        if (paymentInfo.salt != uint256(expectedSalt)) {
            revert SaltDoesNotBindTerms(paymentInfo.salt, expectedSalt);
        }

        // Deadlines here are hours to days apart. A validator can nudge
        // block.timestamp by seconds, which cannot move a decision either way.
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        // Both windows are bounded above as well as below, as in AgoreumEscrow.
        // The buyer signed these terms, but a delivery deadline years away would
        // leave them unable to refund for that long, and it moves the claim
        // lapse, and with it the escrow's reclaim path, out by the same amount.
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

    /// @notice Pay the provider everything held, less the platform fee.
    /// @dev Callable by the buyer at any time (accepting delivery), or by anyone
    ///      once `autoReleaseAt` has passed and until the escrow's own
    ///      `authorizationExpiry`, after which the escrow reverts the capture.
    function release(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external nonReentrant {
        (bytes32 paymentInfoHash, Payment storage payment) =
            _requireStatus(paymentInfo, Status.Held);

        // forge-lint: disable-next-line(block-timestamp)
        bool autoReleaseDue = block.timestamp >= payment.terms.autoReleaseAt;
        if (msg.sender != paymentInfo.payer) {
            if (!autoReleaseDue) revert NotAuthorized(msg.sender);
            // Internal audit F-3: without the payer, only recorded delivery.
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

    /// @notice Return everything held to the buyer. No fee is taken.
    /// @dev Callable by the provider at any time (declining the work), or by the
    ///      buyer once the delivery deadline has passed without delivery.
    function refund(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external nonReentrant {
        (bytes32 paymentInfoHash, Payment storage payment) =
            _requireStatus(paymentInfo, Status.Held);

        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        if (msg.sender != paymentInfo.receiver) {
            if (msg.sender != paymentInfo.payer) revert NotAuthorized(msg.sender);
            if (nowTs < payment.terms.deliveryDeadline) {
                revert DeadlineNotReached(payment.terms.deliveryDeadline, nowTs);
            }
            // Internal audit F-3: after recorded delivery the payer disputes.
            if (payment.deliveredAt != 0) revert AlreadyDelivered(paymentInfoHash);
        }

        uint256 held = _held(paymentInfoHash);
        if (held == 0) revert NothingHeld(paymentInfoHash);

        payment.status = Status.Refunded;
        totalHeld -= payment.amount;
        emit PaymentRefunded(paymentInfoHash, paymentInfo.payer, held, msg.sender);

        ESCROW.void(paymentInfo);
    }

    /// @notice Record delivery, as the receiver (internal audit F-3).
    /// @dev Moves no money and is allowed while paused, like disputes.
    function markDelivered(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external {
        if (msg.sender != paymentInfo.receiver) revert NotAuthorized(msg.sender);
        _recordDelivery(paymentInfo);
    }

    /// @notice Record delivery with the receiver's EIP-712 signature over
    ///         `Delivery(paymentInfoHash)`, relayed by anyone, so a provider on
    ///         this gasless rail stays gasless. Contract wallets sign through
    ///         EIP-1271.
    function markDeliveredWithSig(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        bytes calldata signature
    ) external {
        bytes32 paymentInfoHash = ESCROW.getHash(paymentInfo);
        if (!SignatureChecker.isValidSignatureNow(
                paymentInfo.receiver, deliveryDigest(paymentInfoHash), signature
            )) revert InvalidDeliverySignature();
        _recordDelivery(paymentInfo);
    }

    /// @notice The EIP-712 digest a receiver signs to record delivery.
    function deliveryDigest(bytes32 paymentInfoHash) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(DELIVERY_TYPEHASH, paymentInfoHash)));
    }

    function _recordDelivery(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) private {
        (bytes32 paymentInfoHash, Payment storage payment) =
            _requireStatus(paymentInfo, Status.Held);
        if (payment.deliveredAt != 0) revert AlreadyDelivered(paymentInfoHash);
        // forge-lint: disable-next-line(block-timestamp)
        uint48 nowTs = uint48(block.timestamp);
        // After the deadline the payer may refund; a late record must not take
        // that away.
        if (nowTs >= payment.terms.deliveryDeadline) {
            revert DeliveryAfterDeadline(payment.terms.deliveryDeadline, nowTs);
        }
        payment.deliveredAt = nowTs;
        emit PaymentDelivered(paymentInfoHash, paymentInfo.receiver, msg.sender);
    }

    /// @notice Freeze a payment pending arbitration.
    /// @dev Either party may raise a dispute while funds are held. This closes
    ///      the unilateral auto-release path: an unresolved disagreement must
    ///      not resolve itself in the provider's favour by the passage of time.
    ///      It does not close the escrow's reclaim path, so a dispute the
    ///      arbiter never decides resolves in the buyer's favour at
    ///      `authorizationExpiry`.
    ///      Not paused by `pause()` (internal audit F-2): a pause leaves
    ///      auto-release open, so blocking disputes during one would let a
    ///      payment for undelivered work go out while the buyer could not
    ///      contest it. A dispute moves no money.
    function dispute(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo, string calldata reason)
        external
    {
        (bytes32 paymentInfoHash, Payment storage payment) =
            _requireStatus(paymentInfo, Status.Held);
        if (msg.sender != paymentInfo.payer && msg.sender != paymentInfo.receiver) {
            revert NotAuthorized(msg.sender);
        }
        if (_held(paymentInfoHash) == 0) revert NothingHeld(paymentInfoHash);

        payment.status = Status.Disputed;
        emit PaymentDisputed(paymentInfoHash, msg.sender, reason);
    }

    /// @notice Resolve a dispute by splitting what is held.
    /// @dev The only function an arbiter can use to move funds, and it can move
    ///      them only to the two parties and the fee recipient. The fee is taken
    ///      from the provider's share alone, so a buyer refunded in full pays
    ///      nothing. A non-zero provider share needs the escrow to still accept
    ///      capture, so it must land before `authorizationExpiry`; a full
    ///      refund to the buyer is a void and has no such limit.
    function settleDispute(
        IAuthCaptureEscrow.PaymentInfo calldata paymentInfo,
        uint256 providerAmount
    ) external nonReentrant onlyRole(ARBITER_ROLE) {
        (bytes32 paymentInfoHash, Payment storage payment) =
            _requireStatus(paymentInfo, Status.Disputed);

        uint256 held = _held(paymentInfoHash);
        if (held == 0) revert NothingHeld(paymentInfoHash);
        if (providerAmount > held) revert SplitExceedsHeld(providerAmount, held);

        uint256 fee = (providerAmount * payment.feeBps) / BPS_DENOMINATOR;
        uint256 buyerAmount = held - providerAmount;

        payment.status = Status.Settled;
        totalHeld -= payment.amount;
        emit PaymentSettled(paymentInfoHash, providerAmount - fee, buyerAmount, fee, msg.sender);

        if (providerAmount > 0) {
            ESCROW.capture(paymentInfo, providerAmount, fee, paymentInfo.feeReceiver);
        }
        if (buyerAmount > 0) ESCROW.void(paymentInfo);
    }

    /// @notice Close out a payment the payer reclaimed at the escrow.
    /// @dev After `authorizationExpiry` the escrow lets the payer take back an
    ///      uncaptured payment without the operator, which then still records it
    ///      as held and keeps counting it in `totalHeld`. Anyone may call this
    ///      once the escrow holds nothing for the payment; it moves no money.
    function reconcile(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo) external {
        bytes32 paymentInfoHash = ESCROW.getHash(paymentInfo);
        Payment storage payment = _payments[paymentInfoHash];
        if (payment.status != Status.Held && payment.status != Status.Disputed) {
            revert InvalidStatus(paymentInfoHash, payment.status, Status.Held);
        }
        uint256 held = _held(paymentInfoHash);
        if (held != 0) revert StillHeld(paymentInfoHash, held);

        payment.status = Status.Reclaimed;
        totalHeld -= payment.amount;
        emit PaymentReconciled(paymentInfoHash, payment.amount);
    }

    // ------------------------------------------------------------- Governance

    /// @notice Set the caps. `DEFAULT_ADMIN_ROLE` only, which on mainnet is a
    ///         48-hour timelock answering to the admin Safe.
    function setCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _setCaps(maxPaymentAmount_, maxTotalHeld_);
    }

    /// @notice Lower the caps at once. The governor can reduce exposure in an
    ///         incident without the timelock, and can never raise it.
    function tightenCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_)
        external
        onlyRole(GOVERNOR_ROLE)
    {
        if (maxPaymentAmount_ > maxPaymentAmount || maxTotalHeld_ > maxTotalHeld) {
            revert CapsMayOnlyBeLowered();
        }
        _setCaps(maxPaymentAmount_, maxTotalHeld_);
    }

    /// @notice Set the fee and recipient for payments collected after this call.
    /// @dev Payments already held keep the fee frozen in their PaymentInfo; the
    ///      escrow would refuse anything else at capture.
    ///      `DEFAULT_ADMIN_ROLE`, the 48-hour timelock on mainnet (internal
    ///      audit F-4).
    function setFeeConfig(uint16 newFeeBps, address newRecipient)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh(newFeeBps, MAX_FEE_BPS);
        if (newRecipient == address(0)) revert ZeroAddress();
        feeBps = newFeeBps;
        feeRecipient = newRecipient;
        emit FeeConfigUpdated(newFeeBps, newRecipient);
    }

    /// @notice Stop new payments being collected.
    /// @dev Release, refund, disputes and their settlement stay available while
    ///      paused, so funds already held can always leave and can always be
    ///      contested.
    function pause() external onlyRole(GOVERNOR_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GOVERNOR_ROLE) {
        _unpause();
    }

    // ----------------------------------------------------------------- Views

    /// @notice The salt a PaymentInfo must carry for these terms.
    function saltFor(Terms calldata terms) public pure returns (bytes32) {
        return keccak256(
            abi.encode(SALT_TYPEHASH, terms.orderId, terms.deliveryDeadline, terms.autoReleaseAt)
        );
    }

    /// @notice The authorization expiry a PaymentInfo must carry for these terms.
    function authorizationExpiryFor(uint48 autoReleaseAt) external pure returns (uint48) {
        return autoReleaseAt + CLAIM_LAPSE;
    }

    /// @notice Agoreum's record of a payment.
    function paymentOf(bytes32 paymentInfoHash) external view returns (Payment memory) {
        return _payments[paymentInfoHash];
    }

    /// @notice The operator's status, reconciled with the escrow.
    /// @dev A payment the operator still thinks is held or disputed, whose
    ///      escrow balance has gone to zero, was reclaimed by the payer after
    ///      `authorizationExpiry`. Reported as such rather than stored, so it
    ///      cannot disagree with the escrow.
    function statusOf(bytes32 paymentInfoHash)
        external
        view
        returns (Status status, bool reclaimed)
    {
        status = _payments[paymentInfoHash].status;
        if ((status == Status.Held || status == Status.Disputed) && _held(paymentInfoHash) == 0) {
            reclaimed = true;
        }
    }

    /// @notice What the escrow still holds for a payment.
    function heldAmount(bytes32 paymentInfoHash) external view returns (uint256) {
        return _held(paymentInfoHash);
    }

    // ------------------------------------------------------------- Internals

    function _setCaps(uint256 maxPaymentAmount_, uint256 maxTotalHeld_) private {
        if (maxPaymentAmount_ > maxTotalHeld_) {
            revert InvalidCaps(maxPaymentAmount_, maxTotalHeld_);
        }
        maxPaymentAmount = maxPaymentAmount_;
        maxTotalHeld = maxTotalHeld_;
        emit CapsUpdated(maxPaymentAmount_, maxTotalHeld_);
    }

    function _requireStatus(IAuthCaptureEscrow.PaymentInfo calldata paymentInfo, Status required)
        private
        view
        returns (bytes32 paymentInfoHash, Payment storage payment)
    {
        paymentInfoHash = ESCROW.getHash(paymentInfo);
        payment = _payments[paymentInfoHash];
        if (payment.status != required) {
            revert InvalidStatus(paymentInfoHash, payment.status, required);
        }
    }

    /// @dev Only the capturable amount answers "what does the escrow still hold".
    ///      `refundableAmount` is money already captured to the receiver, which
    ///      the escrow no longer holds, and `hasCollectedPayment` is implied by a
    ///      non-zero capturable amount. Ignoring both is the intent, not an
    ///      oversight; Slither's unused-return finding here is triaged in
    ///      docs/audit-readiness.md.
    function _held(bytes32 paymentInfoHash) private view returns (uint256) {
        // slither-disable-next-line unused-return
        (, uint120 capturable,) = ESCROW.paymentState(paymentInfoHash);
        return capturable;
    }
}
