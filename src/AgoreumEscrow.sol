// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/// @title AgoreumEscrow
/// @notice Holds ERC-20 payment for a single engagement between a buyer and a
///         provider, and releases it only under defined settlement conditions.
///
/// @dev Design rules, in order of importance:
///
///      1. **The contract can never pay out more than it took in.** Every escrow
///         tracks `amount`, `released` and `refunded`, and the only functions
///         that move money assert `released + refunded <= amount`. This is the
///         same invariant the off-chain database enforces, restated where it is
///         actually authoritative.
///
///      2. **State is written before value moves.** Every payout follows
///         checks-effects-interactions and is additionally wrapped in a
///         reentrancy guard. The guard is defence in depth: correct ordering
///         alone already prevents reentrancy, but escrow balances are worth
///         belt and braces.
///
///      3. **Money is never trapped.** Every funded escrow has at least one
///         terminal path available to it at all times. If a provider never
///         delivers, the buyer can reclaim after the deadline without needing
///         anyone's cooperation, including the platform's. A dispute the
///         arbiter never decides becomes refundable to the buyer after
///         `ARBITRATION_WINDOW` (internal audit F-1).
///
///      4. **The platform is not a custodian.** The operator can resolve
///         disputes and set the fee, but has no function that moves funds to
///         itself beyond the fee agreed when the escrow was created, and cannot
///         alter the fee on an escrow that already exists.
///
///      5. **Exposure is capped on chain.** Each token has a per-escrow cap and
///         a cap on the total it may hold at once, and a token without caps is
///         refused, so the caps double as the list of accepted tokens. Raising a
///         cap needs `DEFAULT_ADMIN_ROLE`, which on mainnet sits behind a 48-hour
///         timelock; the governor can only lower them, at once. The caps bound
///         what a defect here could lose while the contract earns trust.
///
///      6. **Delivery is recorded on chain** (internal audit F-3). The provider
///         records it, directly or by a signature anyone may relay, before the
///         delivery deadline. Auto-release needs it, so the provider is never
///         paid without the buyer for work it did not claim to deliver; and a
///         buyer's refund after the deadline needs its absence, so delivered work
///         cannot be taken back for free. After delivery the buyer's remedy is a
///         dispute.
///
///      Fee-on-transfer and rebasing tokens are deliberately unsupported: the
///      funding path records the balance actually received, and rejects any
///      token that delivers less than was sent. Supporting them silently would
///      make the accounting invariant unprovable.
contract AgoreumEscrow is AccessControl, Pausable, ReentrancyGuard, EIP712 {
    using SafeERC20 for IERC20;

    // ---------------------------------------------------------------- Roles

    /// @notice May resolve disputes. Held by the platform's operations key.
    bytes32 public constant ARBITER_ROLE = keccak256("ARBITER_ROLE");

    /// @notice May pause new escrows and lower the caps, at once.
    bytes32 public constant GOVERNOR_ROLE = keccak256("GOVERNOR_ROLE");

    // ----------------------------------------------------------------- Types

    enum Status {
        None, // never created
        Funded, // holding funds, work may proceed
        Released, // paid out to the provider (terminal)
        Refunded, // returned to the buyer (terminal)
        Disputed, // frozen pending arbitration
        Settled // split between both parties by an arbiter (terminal)
    }

    struct Escrow {
        address buyer;
        address provider;
        address token;
        uint256 amount; // gross, as actually received by this contract
        uint256 released; // paid to provider so far
        uint256 refunded; // returned to buyer so far
        uint256 feeBps; // frozen at creation; later changes cannot apply
        uint64 deliveryDeadline; // after this the buyer may reclaim unilaterally
        uint64 autoReleaseAt; // after this anyone may release, if delivery was recorded
        Status status;
        uint64 deliveredAt; // when the provider recorded delivery; zero if never
        uint64 disputedAt; // when the dispute was raised; zero if never
    }

    // ------------------------------------------------------------- Constants

    uint256 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Hard ceiling on the platform fee, enforced at compile time.
    /// @dev A governor cannot raise the fee above this, so no future operator,
    ///      including a compromised one, can set a confiscatory rate.
    uint256 public constant MAX_FEE_BPS = 1_000; // 10%

    /// @notice Bounds on how long funds may sit before a unilateral path opens.
    uint64 public constant MIN_WINDOW = 1 hours;
    uint64 public constant MAX_WINDOW = 365 days;

    /// @notice How long the arbiter has to decide a dispute before the buyer may
    ///         take a full refund. The same thirty days the x402 rail gives an
    ///         undecided payment before the buyer can reclaim it.
    uint64 public constant ARBITRATION_WINDOW = 30 days;

    /// @notice EIP-712 type of the provider's delivery statement.
    bytes32 public constant DELIVERY_TYPEHASH = keccak256("Delivery(bytes32 escrowId)");

    // --------------------------------------------------------------- Storage

    mapping(bytes32 escrowId => Escrow) private _escrows;

    /// @notice Where platform fees are sent.
    address public feeRecipient;

    /// @notice Fee applied to escrows created from now on, in basis points.
    uint256 public feeBps;

    /// @notice Total fees accrued per token, for reconciliation.
    mapping(address token => uint256) public feesCollected;

    /// @notice Largest single escrow accepted per token, in its base units.
    ///         Zero means the token is not accepted.
    mapping(address token => uint256) public maxEscrowAmount;

    /// @notice Most this contract may hold at once per token, in base units.
    mapping(address token => uint256) public maxTotalLocked;

    /// @notice What this contract holds per token across escrows that have not
    ///         reached a terminal state. Fees are paid out at settlement, so
    ///         this is the whole of what the contract should hold.
    mapping(address token => uint256) public totalLocked;

    // ---------------------------------------------------------------- Events

    event EscrowCreated(
        bytes32 indexed escrowId,
        address indexed buyer,
        address indexed provider,
        address token,
        uint256 amount,
        uint256 feeBps,
        uint64 deliveryDeadline,
        uint64 autoReleaseAt
    );
    event EscrowReleased(
        bytes32 indexed escrowId,
        address indexed provider,
        uint256 providerAmount,
        uint256 feeAmount,
        address releasedBy
    );
    event EscrowRefunded(
        bytes32 indexed escrowId, address indexed buyer, uint256 amount, address refundedBy
    );
    event EscrowDisputed(bytes32 indexed escrowId, address indexed raisedBy, string reason);
    event EscrowDelivered(bytes32 indexed escrowId, address indexed provider, address recordedBy);
    event EscrowSettled(
        bytes32 indexed escrowId,
        uint256 providerAmount,
        uint256 buyerAmount,
        uint256 feeAmount,
        address arbiter
    );
    event FeeConfigUpdated(uint256 feeBps, address feeRecipient);
    event CapsUpdated(address indexed token, uint256 maxEscrowAmount, uint256 maxTotalLocked);

    // ---------------------------------------------------------------- Errors

    error EscrowAlreadyExists(bytes32 escrowId);
    error EscrowNotFound(bytes32 escrowId);
    error InvalidStatus(bytes32 escrowId, Status actual, Status required);
    error NotAuthorized(address caller);
    error InvalidAddress();
    error InvalidAmount();
    error InvalidWindow();
    error FeeTooHigh(uint256 requested, uint256 maximum);
    error DeadlineNotReached(uint64 deadline, uint64 currentTime);
    error SplitExceedsAmount(uint256 providerAmount, uint256 buyerAmount, uint256 amount);
    error UnsupportedToken(uint256 sent, uint256 received);
    error EscrowAboveCap(uint256 amount, uint256 cap);
    error TotalLockedAboveCap(uint256 lockedAfter, uint256 cap);
    error InvalidCaps(uint256 maxEscrowAmount, uint256 maxTotalLocked);
    error CapsMayOnlyBeLowered();
    error AlreadyDelivered(bytes32 escrowId);
    error NotDelivered(bytes32 escrowId);
    error DeliveryAfterDeadline(uint64 deadline, uint64 currentTime);
    error InvalidDeliverySignature();
    error ArbitrationWindowOpen(uint64 until, uint64 currentTime);

    // ----------------------------------------------------------- Constructor

    /// @param capToken The first accepted token (USDC), with its caps, so the
    ///        contract is usable from deployment without a timelocked change.
    constructor(
        address admin,
        address arbiter,
        address feeRecipient_,
        uint256 feeBps_,
        address capToken,
        uint256 maxEscrowAmount_,
        uint256 maxTotalLocked_
    ) EIP712("AgoreumEscrow", "1") {
        if (admin == address(0) || arbiter == address(0) || feeRecipient_ == address(0)) {
            revert InvalidAddress();
        }
        if (feeBps_ > MAX_FEE_BPS) revert FeeTooHigh(feeBps_, MAX_FEE_BPS);
        _setCaps(capToken, maxEscrowAmount_, maxTotalLocked_);

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(GOVERNOR_ROLE, admin);
        _grantRole(ARBITER_ROLE, arbiter);

        feeRecipient = feeRecipient_;
        feeBps = feeBps_;

        emit FeeConfigUpdated(feeBps_, feeRecipient_);
    }

    // ------------------------------------------------------------ Escrow API

    /// @notice Create and fund an escrow in a single transaction.
    /// @dev The caller must have approved this contract for `amount` first.
    ///      Funding and creation are deliberately not separable: an escrow that
    ///      exists but is unfunded is a state with no useful meaning and one
    ///      more path to get wrong.
    /// @param escrowId Caller-supplied identifier, unique per escrow. The
    ///        backend derives this from the order so the two can be reconciled
    ///        without trusting log ordering.
    function createEscrow(
        bytes32 escrowId,
        address provider,
        address token,
        uint256 amount,
        uint64 deliveryWindow,
        uint64 autoReleaseWindow
    ) external nonReentrant whenNotPaused {
        if (_escrows[escrowId].status != Status.None) {
            revert EscrowAlreadyExists(escrowId);
        }
        if (provider == address(0) || token == address(0)) revert InvalidAddress();
        if (provider == msg.sender) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        _takeCapacity(token, amount);
        if (deliveryWindow < MIN_WINDOW || deliveryWindow > MAX_WINDOW) revert InvalidWindow();
        if (autoReleaseWindow < MIN_WINDOW || autoReleaseWindow > MAX_WINDOW) {
            revert InvalidWindow();
        }

        // Measure what actually arrived rather than trusting `amount`. A
        // fee-on-transfer token would deliver less, and crediting the requested
        // figure would let the contract promise more than it holds.
        IERC20 erc20 = IERC20(token);
        uint256 balanceBefore = erc20.balanceOf(address(this));
        erc20.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = erc20.balanceOf(address(this)) - balanceBefore;
        if (received != amount) revert UnsupportedToken(amount, received);

        uint64 nowTs = uint64(block.timestamp);
        uint64 deliveryDeadline = nowTs + deliveryWindow;
        uint64 autoReleaseAt = deliveryDeadline + autoReleaseWindow;

        // Written field by field: the record is unused (status None), so the
        // counters, delivery and dispute times are already zero.
        Escrow storage created = _escrows[escrowId];
        created.buyer = msg.sender;
        created.provider = provider;
        created.token = token;
        created.amount = amount;
        // Frozen here. A later fee change cannot reprice work that has already
        // been agreed and paid for.
        created.feeBps = feeBps;
        created.deliveryDeadline = deliveryDeadline;
        created.autoReleaseAt = autoReleaseAt;
        created.status = Status.Funded;

        emit EscrowCreated(
            escrowId, msg.sender, provider, token, amount, feeBps, deliveryDeadline, autoReleaseAt
        );
    }

    /// @notice Release the full amount to the provider, less the platform fee.
    /// @dev Callable by the buyer at any time (accepting delivery), or by anyone
    ///      once `autoReleaseAt` has passed. The permissionless path after the
    ///      deadline is deliberate: a provider must not depend on the buyer, or
    ///      on the platform, remaining available in order to be paid.
    function release(bytes32 escrowId) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Funded) {
            revert InvalidStatus(escrowId, escrow.status, Status.Funded);
        }

        // Deadlines here are hours to days apart. A validator can nudge
        // block.timestamp by seconds, which cannot move a decision either way.
        // forge-lint: disable-next-line(block-timestamp)
        bool autoReleaseDue = block.timestamp >= escrow.autoReleaseAt;
        if (msg.sender != escrow.buyer) {
            if (!autoReleaseDue) revert NotAuthorized(msg.sender);
            if (escrow.deliveredAt == 0) revert NotDelivered(escrowId);
        }

        uint256 amount = escrow.amount;
        uint256 fee = (amount * escrow.feeBps) / BPS_DENOMINATOR;
        uint256 providerAmount = amount - fee;

        // Effects first: the escrow is terminal before any token moves, so a
        // reentrant call finds Status.Released and reverts on the status check.
        escrow.released = amount;
        escrow.status = Status.Released;
        feesCollected[escrow.token] += fee;
        totalLocked[escrow.token] -= amount;

        _assertSolvent(escrow);

        _payOut(escrow.token, escrow.provider, providerAmount);
        _payOut(escrow.token, feeRecipient, fee);

        emit EscrowReleased(escrowId, escrow.provider, providerAmount, fee, msg.sender);
    }

    /// @notice Return the full amount to the buyer.
    /// @dev Callable by the provider at any time (declining the work), or by the
    ///      buyer once the delivery deadline has passed without delivery. No fee
    ///      is taken on a refund: the platform did not broker a completed
    ///      engagement, so it has not earned anything.
    function refund(bytes32 escrowId) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        _requireRefundAllowed(escrowId, escrow);

        uint256 amount = escrow.amount;

        escrow.refunded = amount;
        escrow.status = Status.Refunded;
        totalLocked[escrow.token] -= amount;

        _assertSolvent(escrow);

        _payOut(escrow.token, escrow.buyer, amount);

        emit EscrowRefunded(escrowId, escrow.buyer, amount, msg.sender);
    }

    /// @dev Who may refund, and when. The provider may always refund (declining
    ///      the work, or conceding a dispute). The buyer may refund a funded
    ///      escrow once the delivery deadline has passed with no delivery
    ///      recorded, and a disputed one once the arbiter has left it undecided
    ///      for `ARBITRATION_WINDOW`.
    function _requireRefundAllowed(bytes32 escrowId, Escrow storage escrow) private view {
        // Deadlines here are hours to days apart. A validator can nudge
        // block.timestamp by seconds, which cannot move a decision either way.
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        if (escrow.status == Status.Funded) {
            if (msg.sender == escrow.provider) return;
            if (msg.sender != escrow.buyer) revert NotAuthorized(msg.sender);
            if (nowTs < escrow.deliveryDeadline) {
                revert DeadlineNotReached(escrow.deliveryDeadline, nowTs);
            }
            if (escrow.deliveredAt != 0) revert AlreadyDelivered(escrowId);
            return;
        }
        if (escrow.status == Status.Disputed) {
            if (msg.sender == escrow.provider) return;
            if (msg.sender != escrow.buyer) revert NotAuthorized(msg.sender);
            uint64 until = escrow.disputedAt + ARBITRATION_WINDOW;
            if (nowTs < until) revert ArbitrationWindowOpen(until, nowTs);
            return;
        }
        revert InvalidStatus(escrowId, escrow.status, Status.Funded);
    }

    /// @notice Record delivery, as the provider.
    /// @dev Moves no money. Allowed while paused for the same reason disputes
    ///      are: it changes who may act next, not where funds go.
    function markDelivered(bytes32 escrowId) external {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (msg.sender != escrow.provider) revert NotAuthorized(msg.sender);
        _recordDelivery(escrowId, escrow);
    }

    /// @notice Record delivery with the provider's EIP-712 signature over
    ///         `Delivery(escrowId)`, relayed by anyone, so the provider needs no
    ///         gas. Contract wallets sign through EIP-1271.
    /// @dev The domain binds the signature to this contract and chain, and the
    ///      escrow id to one escrow; recording it twice is refused, so a
    ///      signature cannot be replayed into anything but a refusal.
    function markDeliveredWithSig(bytes32 escrowId, bytes calldata signature) external {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (!SignatureChecker.isValidSignatureNow(
                escrow.provider, deliveryDigest(escrowId), signature
            )) {
            revert InvalidDeliverySignature();
        }
        _recordDelivery(escrowId, escrow);
    }

    /// @notice The EIP-712 digest a provider signs to record delivery.
    function deliveryDigest(bytes32 escrowId) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(DELIVERY_TYPEHASH, escrowId)));
    }

    function _recordDelivery(bytes32 escrowId, Escrow storage escrow) private {
        if (escrow.status != Status.Funded) {
            revert InvalidStatus(escrowId, escrow.status, Status.Funded);
        }
        if (escrow.deliveredAt != 0) revert AlreadyDelivered(escrowId);
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        // After the deadline the buyer is entitled to a refund; a late delivery
        // record must not take that away.
        if (nowTs >= escrow.deliveryDeadline) {
            revert DeliveryAfterDeadline(escrow.deliveryDeadline, nowTs);
        }
        escrow.deliveredAt = nowTs;
        emit EscrowDelivered(escrowId, escrow.provider, msg.sender);
    }

    /// @notice Freeze an escrow pending arbitration.
    /// @dev Either party may raise a dispute while funds are held. This closes
    ///      the unilateral auto-release path, which is the point: an unresolved
    ///      disagreement must not resolve itself in the provider's favour purely
    ///      by the passage of time.
    ///      Not paused by `pause()` (internal audit F-2): a pause leaves
    ///      auto-release open, so blocking disputes during one would let a
    ///      payment for undelivered work go out while the buyer could not
    ///      contest it. A dispute moves no money.
    function dispute(bytes32 escrowId, string calldata reason) external {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Funded) {
            revert InvalidStatus(escrowId, escrow.status, Status.Funded);
        }
        if (msg.sender != escrow.buyer && msg.sender != escrow.provider) {
            revert NotAuthorized(msg.sender);
        }

        escrow.status = Status.Disputed;
        escrow.disputedAt = uint64(block.timestamp);
        emit EscrowDisputed(escrowId, msg.sender, reason);
    }

    /// @notice Resolve a dispute by splitting the escrowed amount.
    /// @dev The only function an arbiter can use to move funds, and it cannot
    ///      distribute more than the escrow holds. The fee is taken only from
    ///      the provider's share, so a buyer who is refunded in full pays
    ///      nothing for the failed engagement.
    function settleDispute(bytes32 escrowId, uint256 providerAmount, uint256 buyerAmount)
        external
        nonReentrant
        onlyRole(ARBITER_ROLE)
    {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Disputed) {
            revert InvalidStatus(escrowId, escrow.status, Status.Disputed);
        }

        uint256 amount = escrow.amount;
        // Unchecked addition would be safe under 0.8 anyway; the explicit check
        // exists so the failure is a named error rather than a panic.
        if (providerAmount > amount || buyerAmount > amount - providerAmount) {
            revert SplitExceedsAmount(providerAmount, buyerAmount, amount);
        }

        uint256 fee = (providerAmount * escrow.feeBps) / BPS_DENOMINATOR;
        uint256 providerNet = providerAmount - fee;
        // Any rounding dust left by an uneven split stays with the buyer rather
        // than accruing silently to the platform.
        uint256 buyerTotal = amount - providerAmount;

        escrow.released = providerAmount;
        escrow.refunded = buyerTotal;
        escrow.status = Status.Settled;
        feesCollected[escrow.token] += fee;
        totalLocked[escrow.token] -= amount;

        _assertSolvent(escrow);

        if (providerNet > 0) _payOut(escrow.token, escrow.provider, providerNet);
        if (buyerTotal > 0) _payOut(escrow.token, escrow.buyer, buyerTotal);
        if (fee > 0) _payOut(escrow.token, feeRecipient, fee);

        emit EscrowSettled(escrowId, providerNet, buyerTotal, fee, msg.sender);
    }

    // ------------------------------------------------------------- Governance

    /// @notice Update the fee taken on escrows created after this call.
    /// @dev Existing escrows keep the fee they were created with.
    ///      `DEFAULT_ADMIN_ROLE`, the 48-hour timelock on mainnet, not the
    ///      governor (internal audit F-4): repointing where fees go is not an
    ///      emergency action and should be public for two days first.
    function setFeeConfig(uint256 newFeeBps, address newRecipient)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (newFeeBps > MAX_FEE_BPS) {
            revert FeeTooHigh(newFeeBps, MAX_FEE_BPS);
        }
        if (newRecipient == address(0)) revert InvalidAddress();

        feeBps = newFeeBps;
        feeRecipient = newRecipient;
        emit FeeConfigUpdated(newFeeBps, newRecipient);
    }

    /// @notice Set a token's caps, or accept a new token.
    /// @dev `DEFAULT_ADMIN_ROLE` only, which on mainnet is a 48-hour timelock
    ///      answering to the admin Safe: raising exposure is never immediate.
    ///      Setting both caps to zero stops accepting the token; escrows already
    ///      held in it still settle.
    function setCaps(address token, uint256 maxEscrowAmount_, uint256 maxTotalLocked_)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _setCaps(token, maxEscrowAmount_, maxTotalLocked_);
    }

    /// @notice Lower a token's caps at once.
    /// @dev For the governor in an incident: it can reduce exposure without
    ///      waiting for the timelock, and can never raise it. A cap below what
    ///      is already locked only stops new escrows.
    function tightenCaps(address token, uint256 maxEscrowAmount_, uint256 maxTotalLocked_)
        external
        onlyRole(GOVERNOR_ROLE)
    {
        if (maxEscrowAmount_ > maxEscrowAmount[token] || maxTotalLocked_ > maxTotalLocked[token]) {
            revert CapsMayOnlyBeLowered();
        }
        _setCaps(token, maxEscrowAmount_, maxTotalLocked_);
    }

    /// @notice Stop new escrows being created.
    /// @dev Pausing deliberately does not block `release`, `refund` or
    ///      `settleDispute`. Funds already committed must always be able to
    ///      reach a terminal state, even while the platform is halted, a pause
    ///      that could strand money would be a custody risk, not a safety
    ///      mechanism.
    function pause() external onlyRole(GOVERNOR_ROLE) {
        _pause();
    }

    /// @notice Resume accepting new escrows.
    /// @dev Pausing never blocked release, refund or settlement, so unpausing
    ///      restores only the ability to create new ones.
    function unpause() external onlyRole(GOVERNOR_ROLE) {
        _unpause();
    }

    // ------------------------------------------------------------------ Views

    /// @notice The full escrow record.
    /// @dev Returns a zeroed struct for an unknown id, whose `status` is
    ///      `Status.None`. Callers must check that rather than assuming a zeroed
    ///      record is a funded one with zero amount.
    /// @param escrowId The escrow to read.
    function getEscrow(bytes32 escrowId) external view returns (Escrow memory) {
        return _escrows[escrowId];
    }

    /// @notice The lifecycle state of an escrow.
    /// @dev `Status.None` means it was never created, which is distinct from any
    ///      terminal state.
    /// @param escrowId The escrow to read.
    function statusOf(bytes32 escrowId) external view returns (Status) {
        return _escrows[escrowId].status;
    }

    /// @notice Amount still held by the contract for this escrow.
    function outstanding(bytes32 escrowId) external view returns (uint256) {
        Escrow storage escrow = _escrows[escrowId];
        return escrow.amount - escrow.released - escrow.refunded;
    }

    /// @notice Whether the provider can currently be paid without the buyer:
    ///         auto-release is due and delivery was recorded.
    function autoReleaseAvailable(bytes32 escrowId) external view returns (bool) {
        Escrow storage escrow = _escrows[escrowId];
        // forge-lint: disable-next-line(block-timestamp)
        return escrow.status == Status.Funded && block.timestamp >= escrow.autoReleaseAt
            && escrow.deliveredAt != 0;
    }

    /// @notice Whether the buyer can currently reclaim without the provider: the
    ///         deadline passed with nothing delivered, or a dispute went
    ///         undecided for `ARBITRATION_WINDOW`.
    function refundAvailable(bytes32 escrowId) external view returns (bool) {
        Escrow storage escrow = _escrows[escrowId];
        // forge-lint: disable-next-line(block-timestamp)
        uint256 nowTs = block.timestamp;
        if (escrow.status == Status.Funded) {
            return nowTs >= escrow.deliveryDeadline && escrow.deliveredAt == 0;
        }
        if (escrow.status == Status.Disputed) {
            return nowTs >= uint256(escrow.disputedAt) + ARBITRATION_WINDOW;
        }
        return false;
    }

    // -------------------------------------------------------------- Internals

    function _requireEscrow(bytes32 escrowId) private view returns (Escrow storage) {
        Escrow storage escrow = _escrows[escrowId];
        if (escrow.status == Status.None) revert EscrowNotFound(escrowId);
        return escrow;
    }

    /// @dev The contract's central accounting invariant, asserted on every path
    ///      that moves money, immediately after the state write and before the
    ///      transfer. If this ever fails the transaction reverts and nothing
    ///      moves, so an accounting bug cannot become a loss of funds.
    function _assertSolvent(Escrow storage escrow) private view {
        assert(escrow.released + escrow.refunded <= escrow.amount);
    }

    /// @dev Checks both caps and counts the escrow as locked. Before the
    ///      transfer, so a refusal moves nothing; a failed transfer reverts the
    ///      count with everything else.
    function _takeCapacity(address token, uint256 amount) private {
        uint256 escrowCap = maxEscrowAmount[token];
        if (amount > escrowCap) revert EscrowAboveCap(amount, escrowCap);
        uint256 lockedAfter = totalLocked[token] + amount;
        uint256 lockedCap = maxTotalLocked[token];
        if (lockedAfter > lockedCap) revert TotalLockedAboveCap(lockedAfter, lockedCap);
        totalLocked[token] = lockedAfter;
    }

    function _setCaps(address token, uint256 maxEscrowAmount_, uint256 maxTotalLocked_) private {
        if (token == address(0)) revert InvalidAddress();
        if (maxEscrowAmount_ > maxTotalLocked_) {
            revert InvalidCaps(maxEscrowAmount_, maxTotalLocked_);
        }
        maxEscrowAmount[token] = maxEscrowAmount_;
        maxTotalLocked[token] = maxTotalLocked_;
        emit CapsUpdated(token, maxEscrowAmount_, maxTotalLocked_);
    }

    function _payOut(address token, address to, uint256 value) private {
        if (value == 0) return;
        IERC20(token).safeTransfer(to, value);
    }
}
