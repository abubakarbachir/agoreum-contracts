// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IERC3009} from "./interfaces/IERC3009.sol";

/// @title AgoreumEscrowV2
/// @notice Holds ERC-20 payment for one engagement between a buyer and a provider.
///         Nobody but the two parties, or a rule fixed when the escrow was created,
///         can decide where the money goes: there is no arbiter and no role that
///         can appoint one.
/// @dev What differs from AgoreumEscrow (v1), and why:
///      1. No ARBITER_ROLE. v1 let an arbiter split any disputed escrow, which is
///         control over held funds. Here a dispute ends only by (a) both parties
///         signing the same split, (b) one party conceding in full, (c) an
///         evaluator the buyer named when it created the escrow, or (d) after
///         DISPUTE_WINDOW, a rule frozen at creation: a full refund if no delivery
///         was recorded, otherwise the split `defaultSplitBps`.
///      2. Either party may concede from a dispute: the provider refunds, the
///         buyer releases (v1's x402 operator could not, an outside report).
///      3. The provider's delivery signature binds the escrow's terms and a
///         deadline, not only its id (an outside report), so a signature made
///         before the escrow existed, or for other terms, records nothing.
///      4. A buyer can fund with one ERC-3009 signature instead of two
///         transactions (createEscrowWithAuthorization): anyone may send it, the
///         signer is the buyer, and the nonce commits to every term, so the buyer
///         needs no ETH and the sender can change nothing.
///      5. A buyer can let somebody else, in practice their own agent's key, open
///         escrows for them (createEscrowFor), only after approving it here with
///         a total limit, a limit for one escrow and an end (approveSpending).
///         The tokens come from the buyer's wallet and the buyer is the buyer:
///         every refund goes back to them, and only they release or dispute.
///      6. Once delivery is recorded and `autoReleaseAt` is reached, nobody can
///         dispute any more: from that second the money is the provider's, and
///         who sends the transaction first decides nothing (outside reports,
///         2026-12-16 and 2026-12-30).
///      7. From `autoReleaseAt` anybody may finish an undisputed escrow: to the
///         provider if delivery was recorded, to the buyer if it was not.
///      8. A payout the token refuses, a blacklisted party for instance, is
///         credited to that party (`owed`) instead of holding back the other
///         party's money. `withdraw` pays it to that same address only.
///      9. The buyer can dispute with a signature that anybody sends
///         (disputeWithSig), so a buyer without ETH can defend an escrow.
///      Unchanged from v1: funding measured as received, the fee frozen per
///      escrow at creation, caps, and a pause that stops new escrows only.
///      Admin can set the fee for new escrows (within MAX_FEE_BPS), who is paid
///      every fee from then on, those of open escrows too, and caps; the governor
///      can pause new escrows. No admin function moves held money, or changes what
///      a buyer or a provider is paid; the test suite enumerates them to hold that.
contract AgoreumEscrowV2 is AccessControl, Pausable, ReentrancyGuard, EIP712 {
    using SafeERC20 for IERC20;

    // ---------------------------------------------------------------- Roles

    /// @notice May pause new escrows and lower the caps, at once.
    bytes32 public constant GOVERNOR_ROLE = keccak256("GOVERNOR_ROLE");

    // ----------------------------------------------------------------- Types

    enum Status {
        None, // never created
        Funded, // holding funds, work may proceed
        Released, // paid to the provider (terminal)
        Refunded, // returned to the buyer (terminal)
        Disputed, // frozen until the parties, their evaluator or the rule settle it
        Settled // split between both parties (terminal)
    }

    struct Escrow {
        address buyer;
        address provider;
        address token;
        address evaluator; // zero when the buyer named none
        uint256 amount; // gross, as actually received
        uint256 released; // paid to the provider, fee included
        uint256 refunded; // returned to the buyer
        uint16 feeBps; // frozen at creation
        uint16 defaultSplitBps; // provider share if a delivered dispute is never settled
        uint64 deliveryDeadline;
        uint64 autoReleaseAt;
        uint64 deliveredAt;
        uint64 disputedAt;
        Status status;
    }

    /// @notice An escrow funded by the buyer's signature instead of the buyer's
    ///         own transaction: `createEscrowWithAuthorization`. `validAfter` and
    ///         `validBefore` are the authorization's own bounds.
    struct Funding {
        bytes32 escrowId;
        address buyer;
        address provider;
        address token;
        uint256 amount;
        uint64 deliveryWindow;
        uint64 autoReleaseWindow;
        address evaluator;
        uint256 validAfter;
        uint256 validBefore;
    }

    /// @notice What a buyer lets one spender do with one of the buyer's tokens.
    struct Spending {
        uint256 left; // still to be spent; a refund does not give it back
        uint256 perEscrow; // the most one escrow may take
        uint64 until; // the last second it holds
    }

    // ------------------------------------------------------------- Constants

    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_FEE_BPS = 1_000; // 10%
    uint64 public constant MIN_WINDOW = 1 hours;
    uint64 public constant MAX_WINDOW = 365 days;

    /// @notice How long a dispute may stay open before the rule fixed at
    ///         creation ends it.
    uint64 public constant DISPUTE_WINDOW = 30 days;

    /// @notice The provider share a delivered, unsettled dispute ends with: half.
    ///         Parties who both gave something lose by it, so settling between
    ///         themselves is in both their interests. It is no protection against
    ///         a provider who gave nothing and recorded a delivery all the same.
    ///         Frozen into every escrow when it is created.
    uint16 public constant DEFAULT_SPLIT_BPS = 5_000;

    /// @notice The shortest auto-release window of an escrow a spender opened. The
    ///         buyer did not choose its provider, so there are always days, not
    ///         hours, in which to see it and dispute, whatever the spender asks for.
    uint64 public constant MIN_REVIEW_WINDOW = 3 days;

    bytes32 public constant DELIVERY_TYPEHASH =
        keccak256("Delivery(bytes32 escrowId,bytes32 termsHash,uint256 deadline)");
    bytes32 public constant SETTLEMENT_TYPEHASH =
        keccak256("Settlement(bytes32 escrowId,uint256 providerAmount,uint256 deadline)");
    bytes32 public constant DISPUTE_TYPEHASH =
        keccak256("Dispute(bytes32 escrowId,bytes32 termsHash,string reason,uint256 deadline)");
    /// @notice The terms a buyer's ERC-3009 authorization commits to. Their hash,
    ///         with this contract's address, is the authorization's nonce, so the
    ///         signature funds this one escrow on these terms and nothing else.
    bytes32 public constant FUNDING_TYPEHASH = keccak256(
        "Funding(bytes32 escrowId,address provider,address token,uint256 amount,uint64 deliveryWindow,uint64 autoReleaseWindow,address evaluator)"
    );

    // --------------------------------------------------------------- Storage

    mapping(bytes32 escrowId => Escrow) private _escrows;
    address public feeRecipient;
    uint256 public feeBps;
    mapping(address token => uint256) public feesCollected;
    mapping(address token => uint256) public maxEscrowAmount;
    mapping(address token => uint256) public maxTotalLocked;
    mapping(address token => uint256) public totalLocked;
    /// @notice Payouts the token refused, kept for the account they belong to.
    ///         The contract's balance of a token is totalLocked + totalOwed.
    mapping(address token => mapping(address account => uint256)) public owed;
    mapping(address token => uint256) public totalOwed;
    mapping(address buyer => mapping(address spender => mapping(address token => Spending))) private
        _spending;

    // ---------------------------------------------------------------- Events

    event EscrowCreated(
        bytes32 indexed escrowId,
        address indexed buyer,
        address indexed provider,
        address token,
        uint256 amount,
        uint256 feeBps,
        uint64 deliveryDeadline,
        uint64 autoReleaseAt,
        address evaluator,
        uint16 defaultSplitBps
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
    /// @param how "parties" (both signed), "evaluator", or "rule" (the window ran out).
    event EscrowSettled(
        bytes32 indexed escrowId,
        uint256 providerAmount,
        uint256 buyerAmount,
        uint256 feeAmount,
        string how,
        address submittedBy
    );
    /// @notice The token refused this payout, so it is owed to `account`. It comes
    ///         before the event that ends the escrow, in the same transaction.
    event PayoutHeld(
        bytes32 indexed escrowId, address indexed account, address indexed token, uint256 amount
    );
    event PayoutWithdrawn(
        address indexed account, address indexed token, uint256 amount, address sentBy
    );
    /// @dev A limit of zero is an approval taken back.
    event SpendingApproved(
        address indexed buyer,
        address indexed spender,
        address indexed token,
        uint256 limit,
        uint256 perEscrow,
        uint64 until
    );
    /// @notice Beside EscrowCreated, for an escrow the buyer's spender opened.
    event EscrowOpenedFor(
        bytes32 indexed escrowId, address indexed buyer, address indexed spender, uint256 left
    );
    event FeeConfigUpdated(uint256 feeBps, address feeRecipient);
    event CapsUpdated(address indexed token, uint256 maxEscrowAmount, uint256 maxTotalLocked);

    // ---------------------------------------------------------------- Errors

    error EscrowAlreadyExists(bytes32 escrowId);
    error EscrowNotFound(bytes32 escrowId);
    error InvalidStatus(bytes32 escrowId, Status actual);
    error NotAuthorized(address caller);
    error InvalidAddress();
    error InvalidAmount();
    error InvalidWindow();
    error FeeTooHigh(uint256 requested, uint256 maximum);
    error DeadlineNotReached(uint64 deadline, uint64 currentTime);
    error SplitExceedsAmount(uint256 providerAmount, uint256 amount);
    error UnsupportedToken(uint256 sent, uint256 received);
    error EscrowAboveCap(uint256 amount, uint256 cap);
    error TotalLockedAboveCap(uint256 lockedAfter, uint256 cap);
    error InvalidCaps(uint256 maxEscrowAmount, uint256 maxTotalLocked);
    error CapsMayOnlyBeLowered();
    error AlreadyDelivered(bytes32 escrowId);
    error NotDelivered(bytes32 escrowId);
    error DeliveryAfterDeadline(uint64 deadline, uint64 currentTime);
    error InvalidSignature();
    error SignatureExpired(uint256 deadline, uint256 currentTime);
    error DisputeWindowOpen(uint64 until, uint64 currentTime);
    error DisputeWindowClosed(uint64 until, uint64 currentTime);
    error DisputeTooLate(uint64 autoReleaseAt, uint64 currentTime);
    error NothingOwed();

    error InvalidSpending();
    error SpendingEnded(uint64 until, uint64 currentTime);
    error SpendingAboveLimit(uint256 amount, uint256 allowed);

    // ----------------------------------------------------------- Constructor

    /// @param roleAdmin Holds DEFAULT_ADMIN_ROLE: the fee for new escrows, raising
    ///        caps, and granting roles. On mainnet a timelock, so each waits its delay.
    /// @param governor Holds GOVERNOR_ROLE: pause and lower caps, at once. On mainnet
    ///        the Safe that proposes to `roleAdmin`. Born in this shape: no handover.
    constructor(
        address roleAdmin,
        address governor,
        address feeRecipient_,
        uint256 feeBps_,
        address capToken,
        uint256 maxEscrowAmount_,
        uint256 maxTotalLocked_
    ) EIP712("AgoreumEscrow", "2") {
        if (roleAdmin == address(0) || governor == address(0)) {
            revert InvalidAddress();
        }
        _requireFeeRecipient(feeRecipient_);
        if (feeBps_ > MAX_FEE_BPS) revert FeeTooHigh(feeBps_, MAX_FEE_BPS);
        _setCaps(capToken, maxEscrowAmount_, maxTotalLocked_);
        _grantRole(DEFAULT_ADMIN_ROLE, roleAdmin);
        _grantRole(GOVERNOR_ROLE, governor);
        feeRecipient = feeRecipient_;
        feeBps = feeBps_;
        emit FeeConfigUpdated(feeBps_, feeRecipient_);
    }

    // ------------------------------------------------------------ Escrow API

    /// @notice Create and fund an escrow in one transaction.
    /// @param evaluator An address that may settle a dispute, or zero for none. The
    ///        buyer alone names it, and nothing here asks the provider, so a provider
    ///        should read it before working. It may not be the buyer or the provider.
    function createEscrow(
        bytes32 escrowId,
        address provider,
        address token,
        uint256 amount,
        uint64 deliveryWindow,
        uint64 autoReleaseWindow,
        address evaluator
    ) external nonReentrant whenNotPaused {
        _open(
            escrowId,
            msg.sender,
            provider,
            token,
            amount,
            deliveryWindow,
            autoReleaseWindow,
            evaluator
        );

        IERC20 erc20 = IERC20(token);
        uint256 balanceBefore = erc20.balanceOf(address(this));
        erc20.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = erc20.balanceOf(address(this)) - balanceBefore;
        if (received != amount) revert UnsupportedToken(amount, received);
    }

    /// @notice Create and fund an escrow with the buyer's ERC-3009 signature, sent
    ///         by anyone (in practice Agoreum's relayer, which pays the gas): the
    ///         buyer needs USDC and one signature, no ETH and no transaction.
    /// @dev The buyer signs USDC's ReceiveWithAuthorization(from = buyer, to = this
    ///      contract, value = amount, validAfter, validBefore, nonce) with
    ///      nonce = fundingNonce(the escrow's terms). So:
    ///      - only this contract can redeem it (ERC-3009's receive form requires
    ///        msg.sender == to), and only into this escrow;
    ///      - the nonce commits to the id, provider, token, amount, windows and
    ///        evaluator, so a relayer that changes any of them sends a signature
    ///        USDC refuses;
    ///      - the buyer recorded is the signer, never the caller;
    ///      - if this call reverts (a paused contract, an id already taken), the
    ///        authorization is not spent and the buyer may cancel it on USDC.
    ///      Every check of `createEscrow` applies unchanged, and the amount is
    ///      measured as received, as there.
    function createEscrowWithAuthorization(Funding calldata f, bytes calldata signature)
        external
        nonReentrant
        whenNotPaused
    {
        if (f.buyer == address(0)) revert InvalidAddress();
        _open(
            f.escrowId,
            f.buyer,
            f.provider,
            f.token,
            f.amount,
            f.deliveryWindow,
            f.autoReleaseWindow,
            f.evaluator
        );

        IERC20 erc20 = IERC20(f.token);
        uint256 balanceBefore = erc20.balanceOf(address(this));
        _receiveWithAuthorization(f, _fundingNonce(f), signature);
        uint256 received = erc20.balanceOf(address(this)) - balanceBefore;
        if (received != f.amount) revert UnsupportedToken(f.amount, received);
    }

    /// @notice Let `spender` open escrows with the caller's own tokens, up to
    ///         `limit` in all and `perEscrow` in one, until `until`. Replaces what
    ///         was approved before; a limit of zero takes it back at once.
    /// @dev Two approvals have to stand, and the buyer can end either: this one,
    ///      and the token's own allowance to this contract, which is itself a
    ///      second limit. Not stopped by a pause, so it can always be taken back.
    ///      It ends within MAX_WINDOW: nothing is approved for ever.
    ///      It replaces, it does not add up: what the spender opened before the
    ///      change landed stays opened, so lowering a limit cannot undo it.
    function approveSpending(
        address spender,
        address token,
        uint256 limit,
        uint256 perEscrow,
        uint64 until
    ) external {
        if (spender == address(0) || spender == msg.sender || token == address(0)) {
            revert InvalidAddress();
        }
        if (limit == 0) {
            delete _spending[msg.sender][spender][token];
            emit SpendingApproved(msg.sender, spender, token, 0, 0, 0);
            return;
        }
        if (perEscrow == 0 || perEscrow > limit) revert InvalidSpending();
        // forge-lint: disable-next-line(block-timestamp)
        if (until <= block.timestamp || until > block.timestamp + MAX_WINDOW) {
            revert InvalidSpending();
        }
        _spending[msg.sender][spender][token] = Spending(limit, perEscrow, until);
        emit SpendingApproved(msg.sender, spender, token, limit, perEscrow, until);
    }

    /// @notice Create and fund an escrow for a buyer who approved the caller with
    ///         `approveSpending`, from the buyer's wallet and within that limit.
    /// @dev The buyer is the buyer in every respect: `escrow.buyer` is written here,
    ///      before the token moves, and every refund and every buyer's share of a
    ///      settlement goes to that address and to no other. The caller gets no
    ///      right over the escrow. What a stolen spender key could still do is
    ///      open escrows with a provider of its choosing, so:
    ///      - it is bound by the limit, the limit for one escrow and the end;
    ///      - it cannot name itself as the provider;
    ///      - it cannot name an evaluator, who could settle a dispute its way;
    ///      - it cannot shorten the buyer's time to look below MIN_REVIEW_WINDOW.
    ///      The provider can be a second address of the thief, which records a
    ///      delivery at once. So up to half of the limit is lost even if the buyer
    ///      disputes in time, and all of it if they do not. The limit is the
    ///      protection: keep it small and its end near.
    ///      Every check of `createEscrow` applies unchanged.
    function createEscrowFor(
        address buyer,
        bytes32 escrowId,
        address provider,
        address token,
        uint256 amount,
        uint64 deliveryWindow,
        uint64 autoReleaseWindow
    ) external nonReentrant whenNotPaused {
        if (provider == msg.sender) revert InvalidAddress();
        if (autoReleaseWindow < MIN_REVIEW_WINDOW) revert InvalidWindow();
        uint256 left = _spend(buyer, token, amount);
        _open(
            escrowId, buyer, provider, token, amount, deliveryWindow, autoReleaseWindow, address(0)
        );
        emit EscrowOpenedFor(escrowId, buyer, msg.sender, left);

        IERC20 erc20 = IERC20(token);
        uint256 balanceBefore = erc20.balanceOf(address(this));
        // The buyer approved this caller, this much, until now: checked in _spend.
        // slither-disable-next-line arbitrary-send-erc20
        erc20.safeTransferFrom(buyer, address(this), amount);
        uint256 received = erc20.balanceOf(address(this)) - balanceBefore;
        if (received != amount) revert UnsupportedToken(amount, received);
    }

    /// @dev Takes `amount` from what `buyer` approved the caller to spend.
    function _spend(address buyer, address token, uint256 amount) private returns (uint256 left) {
        Spending storage approved = _spending[buyer][msg.sender][token];
        if (approved.until == 0) revert NotAuthorized(msg.sender);
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs > approved.until) revert SpendingEnded(approved.until, nowTs);
        if (amount > approved.perEscrow) revert SpendingAboveLimit(amount, approved.perEscrow);
        if (amount > approved.left) revert SpendingAboveLimit(amount, approved.left);
        left = approved.left - amount;
        approved.left = left;
    }

    /// @dev fundingNonce for the struct's terms; its own frame keeps the stack short.
    function _fundingNonce(Funding calldata f) private view returns (bytes32) {
        return fundingNonce(
            f.escrowId,
            f.provider,
            f.token,
            f.amount,
            f.deliveryWindow,
            f.autoReleaseWindow,
            f.evaluator
        );
    }

    /// @dev The one external call of a signature funding: USDC moves the buyer's
    ///      money to this contract if, and only if, the buyer signed these terms.
    function _receiveWithAuthorization(Funding calldata f, bytes32 nonce, bytes calldata signature)
        private
    {
        IERC3009(f.token)
            .receiveWithAuthorization(
                f.buyer, address(this), f.amount, f.validAfter, f.validBefore, nonce, signature
            );
    }

    /// @notice The ERC-3009 nonce a buyer signs to fund the escrow with these
    ///         terms through `createEscrowWithAuthorization`. Bound to this
    ///         contract's address, so it funds nothing on any other contract.
    function fundingNonce(
        bytes32 escrowId,
        address provider,
        address token,
        uint256 amount,
        uint64 deliveryWindow,
        uint64 autoReleaseWindow,
        address evaluator
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                FUNDING_TYPEHASH,
                address(this),
                escrowId,
                provider,
                token,
                amount,
                deliveryWindow,
                autoReleaseWindow,
                evaluator
            )
        );
    }

    /// @dev Every check and the whole record of a new escrow, shared by both ways
    ///      of funding one. Effects before the interaction: the escrow is written
    ///      in full here, before the caller touches the token, so no state changes
    ///      after an external call. If the token then delivers less than
    ///      `amount`, the caller's revert undoes the record with the transfer.
    function _open(
        bytes32 escrowId,
        address buyer,
        address provider,
        address token,
        uint256 amount,
        uint64 deliveryWindow,
        uint64 autoReleaseWindow,
        address evaluator
    ) private {
        if (_escrows[escrowId].status != Status.None) {
            revert EscrowAlreadyExists(escrowId);
        }
        if (provider == address(0) || token == address(0) || provider == buyer) {
            revert InvalidAddress();
        }
        // A payout to this contract would succeed and belong to nobody.
        if (provider == address(this)) revert InvalidAddress();
        if (evaluator == buyer || evaluator == provider) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        if (deliveryWindow < MIN_WINDOW || deliveryWindow > MAX_WINDOW) revert InvalidWindow();
        if (autoReleaseWindow < MIN_WINDOW || autoReleaseWindow > MAX_WINDOW) {
            revert InvalidWindow();
        }
        _takeCapacity(token, amount);

        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        Escrow storage created = _escrows[escrowId];
        created.buyer = buyer;
        created.provider = provider;
        created.token = token;
        created.evaluator = evaluator;
        created.amount = amount;
        // feeBps never exceeds MAX_FEE_BPS (1,000), checked on every write;
        // SafeCast reverts rather than truncate if that ever stopped holding.
        created.feeBps = SafeCast.toUint16(feeBps);
        created.defaultSplitBps = DEFAULT_SPLIT_BPS;
        created.deliveryDeadline = nowTs + deliveryWindow;
        created.autoReleaseAt = nowTs + deliveryWindow + autoReleaseWindow;
        created.status = Status.Funded;

        emit EscrowCreated(
            escrowId,
            buyer,
            provider,
            token,
            amount,
            feeBps,
            created.deliveryDeadline,
            created.autoReleaseAt,
            evaluator,
            DEFAULT_SPLIT_BPS
        );
    }

    /// @notice Pay the provider in full, less the fee.
    /// @dev The buyer at any time, from Funded or Disputed (accepting the work, or
    ///      conceding a dispute). Anyone once `autoReleaseAt` has passed after a
    ///      recorded delivery, if no dispute was raised.
    function release(bytes32 escrowId) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Funded && escrow.status != Status.Disputed) {
            revert InvalidStatus(escrowId, escrow.status);
        }
        if (msg.sender != escrow.buyer) {
            if (escrow.status != Status.Funded) revert NotAuthorized(msg.sender);
            // forge-lint: disable-next-line(block-timestamp)
            if (block.timestamp < escrow.autoReleaseAt) revert NotAuthorized(msg.sender);
            if (escrow.deliveredAt == 0) revert NotDelivered(escrowId);
        }
        // Terminal before any token moves, as on every path out.
        escrow.status = Status.Released;
        (uint256 net, uint256 fee) = _payProviderShare(escrowId, escrow, escrow.amount);
        emit EscrowReleased(escrowId, escrow.provider, net, fee, msg.sender);
    }

    /// @notice Return the full amount to the buyer. No fee is taken.
    /// @dev The provider at any time, from Funded or Disputed (declining the work,
    ///      or conceding a dispute). While Funded and with no delivery recorded, the
    ///      buyer once the delivery deadline passed, and anyone from `autoReleaseAt`:
    ///      until then only the buyer decides whether to wait for late work.
    function refund(bytes32 escrowId) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Funded && escrow.status != Status.Disputed) {
            revert InvalidStatus(escrowId, escrow.status);
        }
        if (msg.sender != escrow.provider) {
            if (escrow.status != Status.Funded) revert NotAuthorized(msg.sender);
            // forge-lint: disable-next-line(block-timestamp)
            uint64 nowTs = uint64(block.timestamp);
            if (msg.sender != escrow.buyer && nowTs < escrow.autoReleaseAt) {
                revert NotAuthorized(msg.sender);
            }
            if (nowTs < escrow.deliveryDeadline) {
                revert DeadlineNotReached(escrow.deliveryDeadline, nowTs);
            }
            if (escrow.deliveredAt != 0) revert AlreadyDelivered(escrowId);
        }
        uint256 amount = escrow.amount;
        escrow.refunded = amount;
        escrow.status = Status.Refunded;
        totalLocked[escrow.token] -= amount;
        _assertSolvent(escrow);
        _payOut(escrowId, escrow.token, escrow.buyer, amount);
        emit EscrowRefunded(escrowId, escrow.buyer, amount, msg.sender);
    }

    /// @notice Record delivery, as the provider. Moves no money.
    function markDelivered(bytes32 escrowId) external {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (msg.sender != escrow.provider) revert NotAuthorized(msg.sender);
        _recordDelivery(escrowId, escrow);
    }

    /// @notice Record delivery with the provider's signature, relayed by anyone.
    /// @dev The signature covers the escrow's terms hash and a deadline: it says
    ///      "I delivered this escrow, on these terms, and this statement expires".
    function markDeliveredWithSig(bytes32 escrowId, uint256 deadline, bytes calldata signature)
        external
    {
        Escrow storage escrow = _requireEscrow(escrowId);
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        if (!SignatureChecker.isValidSignatureNow(
                escrow.provider, deliveryDigest(escrowId, deadline), signature
            )) {
            revert InvalidSignature();
        }
        _recordDelivery(escrowId, escrow);
    }

    /// @notice Freeze an escrow until it is settled. Either party, while Funded, and
    ///         for a recorded delivery only before `autoReleaseAt`.
    function dispute(bytes32 escrowId, string calldata reason) external {
        _dispute(escrowId, _requireEscrow(escrowId), msg.sender, reason);
    }

    /// @notice Dispute with the buyer's signature, relayed by anyone: a buyer who
    ///         holds no ETH can defend the escrow too.
    /// @dev The signature covers the terms, the reason and a deadline. It needs no
    ///      nonce: an escrow goes from Funded to Disputed once and never back.
    function disputeWithSig(
        bytes32 escrowId,
        string calldata reason,
        uint256 deadline,
        bytes calldata signature
    ) external {
        Escrow storage escrow = _requireEscrow(escrowId);
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        if (!SignatureChecker.isValidSignatureNow(
                escrow.buyer, disputeDigest(escrowId, reason, deadline), signature
            )) {
            revert InvalidSignature();
        }
        _dispute(escrowId, escrow, escrow.buyer, reason);
    }

    /// @dev Both ways to dispute end here, so their rules cannot differ.
    function _dispute(
        bytes32 escrowId,
        Escrow storage escrow,
        address raisedBy,
        string calldata reason
    ) private {
        if (escrow.status != Status.Funded) {
            revert InvalidStatus(escrowId, escrow.status);
        }
        if (raisedBy != escrow.buyer && raisedBy != escrow.provider) {
            revert NotAuthorized(raisedBy);
        }
        // A provider disputes only work it recorded. With nothing delivered the
        // rule pays the buyer everything, so a provider's dispute could only hold
        // back a refund the buyer is owed, 30 days at a time (outside report,
        // 2026-12-15). Such a provider can still refund, or settle by parties.
        if (raisedBy != escrow.buyer && escrow.deliveredAt == 0) revert NotDelivered(escrowId);
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        // The second from which anyone may release: never both, never neither.
        if (escrow.deliveredAt != 0 && nowTs >= escrow.autoReleaseAt) {
            revert DisputeTooLate(escrow.autoReleaseAt, nowTs);
        }
        escrow.status = Status.Disputed;
        escrow.disputedAt = nowTs;
        emit EscrowDisputed(escrowId, raisedBy, reason);
    }

    /// @notice Settle by a split both parties signed. Anyone may submit it.
    /// @dev From Funded or Disputed. Each party signs
    ///      `Settlement(escrowId, providerAmount, deadline)`; contract wallets sign
    ///      through EIP-1271. A settlement is terminal, so a signature cannot be
    ///      used twice.
    function settleByParties(
        bytes32 escrowId,
        uint256 providerAmount,
        uint256 deadline,
        bytes calldata buyerSignature,
        bytes calldata providerSignature
    ) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Funded && escrow.status != Status.Disputed) {
            revert InvalidStatus(escrowId, escrow.status);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert SignatureExpired(deadline, block.timestamp);
        bytes32 digest = settlementDigest(escrowId, providerAmount, deadline);
        if (
            !SignatureChecker.isValidSignatureNow(escrow.buyer, digest, buyerSignature)
                || !SignatureChecker.isValidSignatureNow(escrow.provider, digest, providerSignature)
        ) revert InvalidSignature();
        _settle(escrowId, escrow, providerAmount, "parties");
    }

    /// @notice Settle a dispute, as the evaluator the buyer named at creation,
    ///         within DISPUTE_WINDOW.
    function settleByEvaluator(bytes32 escrowId, uint256 providerAmount) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Disputed) revert InvalidStatus(escrowId, escrow.status);
        if (escrow.evaluator == address(0) || msg.sender != escrow.evaluator) {
            revert NotAuthorized(msg.sender);
        }
        uint64 until = escrow.disputedAt + DISPUTE_WINDOW;
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs >= until) revert DisputeWindowClosed(until, nowTs);
        _settle(escrowId, escrow, providerAmount, "evaluator");
    }

    /// @notice End a dispute nobody settled, by the rule fixed at creation.
    ///         Anyone, once DISPUTE_WINDOW has passed: a full refund if no delivery
    ///         was recorded, otherwise the split `defaultSplitBps`.
    function settleByRule(bytes32 escrowId) external nonReentrant {
        Escrow storage escrow = _requireEscrow(escrowId);
        if (escrow.status != Status.Disputed) revert InvalidStatus(escrowId, escrow.status);
        uint64 until = escrow.disputedAt + DISPUTE_WINDOW;
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs < until) revert DisputeWindowOpen(until, nowTs);
        uint256 providerAmount = escrow.deliveredAt == 0
            ? 0
            : (escrow.amount * escrow.defaultSplitBps) / BPS_DENOMINATOR;
        _settle(escrowId, escrow, providerAmount, "rule");
    }

    /// @notice Pay `account` what the token refused to pay it before. Anyone may send
    ///         this, and it pays only `account`: there is no way to name another
    ///         address, so nobody can use this contract to pass a token's refusal by.
    /// @dev Still refused: the whole call reverts and the credit stays.
    function withdraw(address token, address account) external nonReentrant {
        uint256 amount = owed[token][account];
        if (amount == 0) revert NothingOwed();
        owed[token][account] = 0;
        totalOwed[token] -= amount;
        emit PayoutWithdrawn(account, token, amount, msg.sender);
        IERC20(token).safeTransfer(account, amount);
    }

    // ------------------------------------------------------------- Governance

    /// @notice The fee for escrows created after this call, and who is paid every
    ///         fee from now on, those of open escrows too.
    function setFeeConfig(uint256 newFeeBps, address newRecipient)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh(newFeeBps, MAX_FEE_BPS);
        _requireFeeRecipient(newRecipient);
        feeBps = newFeeBps;
        feeRecipient = newRecipient;
        emit FeeConfigUpdated(newFeeBps, newRecipient);
    }

    /// @notice Set a token's caps (behind the 48-hour timelock on mainnet).
    function setCaps(address token, uint256 maxEscrowAmount_, uint256 maxTotalLocked_)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _setCaps(token, maxEscrowAmount_, maxTotalLocked_);
    }

    /// @notice Lower a token's caps at once; never raise them.
    function tightenCaps(address token, uint256 maxEscrowAmount_, uint256 maxTotalLocked_)
        external
        onlyRole(GOVERNOR_ROLE)
    {
        if (maxEscrowAmount_ > maxEscrowAmount[token] || maxTotalLocked_ > maxTotalLocked[token]) {
            revert CapsMayOnlyBeLowered();
        }
        _setCaps(token, maxEscrowAmount_, maxTotalLocked_);
    }

    /// @notice Stop new escrows. Never blocks a release, refund or settlement.
    function pause() external onlyRole(GOVERNOR_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GOVERNOR_ROLE) {
        _unpause();
    }

    // ------------------------------------------------------------------ Views

    function getEscrow(bytes32 escrowId) external view returns (Escrow memory) {
        return _escrows[escrowId];
    }

    function statusOf(bytes32 escrowId) external view returns (Status) {
        return _escrows[escrowId].status;
    }

    function outstanding(bytes32 escrowId) external view returns (uint256) {
        Escrow storage escrow = _escrows[escrowId];
        return escrow.amount - escrow.released - escrow.refunded;
    }

    /// @notice What `buyer` lets `spender` still spend. All zero when nothing is approved.
    function spendingOf(address buyer, address spender, address token)
        external
        view
        returns (Spending memory)
    {
        return _spending[buyer][spender][token];
    }

    /// @notice The hash of everything a delivery statement is about.
    function termsHash(bytes32 escrowId) public view returns (bytes32) {
        Escrow storage e = _escrows[escrowId];
        return keccak256(
            abi.encode(
                escrowId,
                e.buyer,
                e.provider,
                e.token,
                e.amount,
                e.deliveryDeadline,
                e.autoReleaseAt,
                e.evaluator
            )
        );
    }

    function deliveryDigest(bytes32 escrowId, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(abi.encode(DELIVERY_TYPEHASH, escrowId, termsHash(escrowId), deadline))
        );
    }

    function settlementDigest(bytes32 escrowId, uint256 providerAmount, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(abi.encode(SETTLEMENT_TYPEHASH, escrowId, providerAmount, deadline))
        );
    }

    function disputeDigest(bytes32 escrowId, string calldata reason, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    DISPUTE_TYPEHASH,
                    escrowId,
                    termsHash(escrowId),
                    keccak256(bytes(reason)),
                    deadline
                )
            )
        );
    }

    // -------------------------------------------------------------- Internals

    function _requireFeeRecipient(address recipient) private view {
        if (recipient == address(0) || recipient == address(this)) revert InvalidAddress();
    }

    function _requireEscrow(bytes32 escrowId) private view returns (Escrow storage) {
        Escrow storage escrow = _escrows[escrowId];
        if (escrow.status == Status.None) revert EscrowNotFound(escrowId);
        return escrow;
    }

    function _recordDelivery(bytes32 escrowId, Escrow storage escrow) private {
        if (escrow.status != Status.Funded) revert InvalidStatus(escrowId, escrow.status);
        if (escrow.deliveredAt != 0) revert AlreadyDelivered(escrowId);
        // forge-lint: disable-next-line(block-timestamp)
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs >= escrow.deliveryDeadline) {
            revert DeliveryAfterDeadline(escrow.deliveryDeadline, nowTs);
        }
        escrow.deliveredAt = nowTs;
        emit EscrowDelivered(escrowId, escrow.provider, msg.sender);
    }

    /// @dev Pays `providerGross` to the provider less the fee, and the rest of the
    ///      escrow to the buyer. Both shares are recorded before any token moves, so
    ///      whoever reads the escrow during a payout reads how it ended. Only a credit
    ///      is written after a transfer, because only the transfer can tell that one is
    ///      needed; `owed` is written nowhere else but in `withdraw`, and every way to
    ///      either is nonReentrant.
    // slither-disable-next-line reentrancy-no-eth
    function _settle(
        bytes32 escrowId,
        Escrow storage escrow,
        uint256 providerGross,
        string memory how
    ) private {
        uint256 amount = escrow.amount;
        if (providerGross > amount) revert SplitExceedsAmount(providerGross, amount);
        uint256 buyerAmount = amount - providerGross;
        escrow.status = Status.Settled;
        escrow.refunded = buyerAmount;
        (uint256 net, uint256 fee) = _payProviderShare(escrowId, escrow, providerGross);
        _payOut(escrowId, escrow.token, escrow.buyer, buyerAmount);
        emit EscrowSettled(escrowId, net, buyerAmount, fee, how, msg.sender);
    }

    /// @dev Records and pays the provider's gross share less the frozen fee, and
    ///      releases the whole escrow from `totalLocked`. Callers record any buyer
    ///      share before this and pay it after. A credit written after a transfer:
    ///      see _settle.
    // slither-disable-next-line reentrancy-no-eth
    function _payProviderShare(bytes32 escrowId, Escrow storage escrow, uint256 providerGross)
        private
        returns (uint256 net, uint256 fee)
    {
        fee = (providerGross * escrow.feeBps) / BPS_DENOMINATOR;
        net = providerGross - fee;
        escrow.released = providerGross;
        feesCollected[escrow.token] += fee;
        totalLocked[escrow.token] -= escrow.amount;
        _assertSolvent(escrow);
        _payOut(escrowId, escrow.token, escrow.provider, net);
        _payOut(escrowId, escrow.token, feeRecipient, fee);
    }

    function _assertSolvent(Escrow storage escrow) private view {
        assert(escrow.released + escrow.refunded <= escrow.amount);
    }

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

    /// @dev Pays, or credits what the token refuses, so that one party's refusal
    ///      never holds back the other's money. A caller cannot turn a good payout
    ///      into a credit by sending too little gas: what is left after a failed
    ///      transfer is a 64th of the gas for each call on the way to the token (two
    ///      behind a proxy), and the credit costs more than that part of what a USDC
    ///      transfer needs. Every caller is nonReentrant.
    function _payOut(bytes32 escrowId, address token, address to, uint256 value) private {
        if (value == 0) return;
        if (_tryTransfer(token, to, value)) return;
        owed[token][to] += value;
        totalOwed[token] += value;
        emit PayoutHeld(escrowId, to, token, value);
    }

    /// @dev True only if the token moved the money by its own word: the call
    ///      succeeded and returned true, or nothing from an address that has code.
    function _tryTransfer(address token, address to, uint256 value) private returns (bool) {
        // slither-disable-next-line low-level-calls
        (bool ok, bytes memory answer) = token.call(abi.encodeCall(IERC20.transfer, (to, value)));
        if (!ok) return false;
        if (answer.length == 0) return token.code.length != 0;
        return answer.length >= 32 && abi.decode(answer, (uint256)) == 1;
    }
}
