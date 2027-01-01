// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

import {AgoreumX402OperatorV2} from "../src/AgoreumX402OperatorV2.sol";
import {IAuthCaptureEscrow} from "../src/interfaces/IAuthCaptureEscrow.sol";

interface IDeployedEscrow {
    function tokenStoreImplementation() external view returns (address);
}

/// @dev A token with the one USDC function the collector uses. The suites on a fork run
///      the same operator on real USDC; here thousands of payments need a local one.
contract Token3009 is ERC20 {
    bytes32 internal constant TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    mapping(address => mapping(bytes32 => bool)) public authorizationState;

    constructor() ERC20("USD Coin", "USDC") {}

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("USD Coin"),
                keccak256("2"),
                block.chainid,
                address(this)
            )
        );
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes calldata signature
    ) external {
        require(to == msg.sender, "caller must be the payee");
        // forge-lint: disable-next-line(block-timestamp)
        require(block.timestamp > validAfter && block.timestamp < validBefore, "not valid now");
        require(!authorizationState[from][nonce], "authorization is used");
        bytes32 structHash =
            keccak256(abi.encode(TYPEHASH, from, to, value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
        require(ECDSA.recover(digest, signature) == from, "invalid signature");
        authorizationState[from][nonce] = true;
        _transfer(from, to, value);
    }
}

/// @notice Every action of the v2 operator, by every kind of caller, at any time, next
///         to a model of the rules written from their description and not from the code.
///
/// @dev Each call is tried even when the model says it must fail. The model says
///      beforehand whether it may succeed and whom it pays; a different answer from the
///      contract, in either direction, is a disagreement and fails the suite.
contract X402V2Model is Test {
    IAuthCaptureEscrow internal constant ESCROW =
        IAuthCaptureEscrow(0xf96815976523E00e65Be8f34cA5e64b4f41EB19c);
    address internal constant ERC3009_COLLECTOR = 0x8612dfdc421f80336cd14E8EF9cb1E765dB5ab88;
    bytes32 internal constant RECEIVE_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    uint256 internal constant FEE_BPS = 250;
    uint256 internal constant NEVER = 0;

    struct Row {
        AgoreumX402OperatorV2.Status status;
        uint256 amount;
        uint256 deadline;
        uint256 autoReleaseAt;
        uint256 expiry;
        uint256 deliveredAt;
        uint256 disputedAt;
        bool reclaimed; // taken back at the escrow, the operator not told yet
    }

    AgoreumX402OperatorV2 public operator;
    address internal token;
    uint256 internal buyerPk;
    uint256 internal providerPk;
    address public buyer;
    address public provider;
    address internal stranger = address(0xCAFE);
    address internal feeRecipient;

    IAuthCaptureEscrow.PaymentInfo[] internal infos;
    Row[] internal rows;
    uint256 internal nextOrder;

    uint256 public calls;
    uint256 public toProvider;
    uint256 public toFees;
    uint256 public open; // the sum the operator must report as held
    uint256 public inEscrow; // the sum the escrow must really hold
    string public disagreement;

    constructor(
        AgoreumX402OperatorV2 operator_,
        address token_,
        uint256 buyerPk_,
        uint256 providerPk_,
        address feeRecipient_
    ) {
        operator = operator_;
        token = token_;
        buyerPk = buyerPk_;
        providerPk = providerPk_;
        buyer = vm.addr(buyerPk_);
        provider = vm.addr(providerPk_);
        feeRecipient = feeRecipient_;
    }

    function count() external view returns (uint256) {
        return rows.length;
    }

    function row(uint256 i) external view returns (Row memory) {
        return rows[i];
    }

    function infoAt(uint256 i) external view returns (IAuthCaptureEscrow.PaymentInfo memory) {
        return infos[i];
    }

    // ------------------------------------------------------------- actions

    function collect(uint256 amount, uint256 deliveryWindow, uint256 reviewWindow) external {
        calls++;
        _collect(amount, deliveryWindow, reviewWindow);
    }

    function release(uint256 seed, uint256 who, uint256 when) external {
        (uint256 i, address caller) = _begin(seed, who, when);
        _release(i, caller);
    }

    function refund(uint256 seed, uint256 who, uint256 when) external {
        (uint256 i, address caller) = _begin(seed, who, when);
        _refund(i, caller);
    }

    /// @dev Twice in the list of actions, as half of the rules start with a delivery.
    function deliver(uint256 seed, uint256 who) external {
        (uint256 i, address caller) = _begin(seed, who, NEVER);
        _deliver(i, caller, false);
    }

    function deliverBySignature(uint256 seed) external {
        (uint256 i,) = _begin(seed, 0, NEVER);
        _deliver(i, provider, true);
    }

    function dispute(uint256 seed, uint256 who, uint256 when) external {
        (uint256 i, address caller) = _begin(seed, who, when);
        _dispute(i, caller, false);
    }

    function disputeBySignature(uint256 seed) external {
        (uint256 i,) = _begin(seed, 0, NEVER);
        _dispute(i, buyer, true);
    }

    function settleByParties(uint256 seed, uint256 share) external {
        (uint256 i,) = _begin(seed, 0, NEVER);
        Row memory r = rows[i];
        share = bound(share, 0, r.amount + 1); // one more than is held is refused
        uint256 deadline = _now() + 1;
        bytes32 digest = operator.settlementDigest(ESCROW.getHash(infos[i]), share, deadline);
        bool may = _held(r) && share <= r.amount && (share == 0 || _now() < r.expiry);
        bool did;
        vm.prank(stranger);
        try operator.settleByParties(
            infos[i], share, deadline, _sign(buyerPk, digest), _sign(providerPk, digest)
        ) {
            did = true;
        } catch {}
        _agree(may, did, "settleByParties");
        if (did) _paid(i, AgoreumX402OperatorV2.Status.Settled, share);
    }

    function settleByRule(uint256 seed, uint256 when) external {
        (uint256 i,) = _begin(seed, 0, when);
        _settleByRule(i);
    }

    function reclaim(uint256 seed, uint256 who, uint256 when) external {
        (uint256 i, address caller) = _begin(seed, who, when);
        _reclaim(i, caller);
    }

    function reconcile(uint256 seed) external {
        (uint256 i,) = _begin(seed, 0, NEVER);
        _reconcile(i);
    }

    // ------------------------------------------------------------ the rules

    function _release(uint256 i, address caller) internal {
        Row memory r = rows[i];
        bool byTime = r.status == AgoreumX402OperatorV2.Status.Held && r.deliveredAt != 0
            && _now() >= r.autoReleaseAt;
        bool may = _held(r) && _now() < r.expiry && (caller == buyer || byTime);
        bool did;
        vm.prank(caller);
        try operator.release(infos[i]) {
            did = true;
        } catch {}
        _agree(may, did, "release");
        if (did) _paid(i, AgoreumX402OperatorV2.Status.Released, r.amount);
    }

    function _refund(uint256 i, address caller) internal {
        Row memory r = rows[i];
        bool missed = r.status == AgoreumX402OperatorV2.Status.Held && r.deliveredAt == 0;
        bool byTime = missed && (caller == buyer ? _now() >= r.deadline : _now() >= r.autoReleaseAt);
        bool may = _held(r) && (caller == provider || byTime);
        bool did;
        vm.prank(caller);
        try operator.refund(infos[i]) {
            did = true;
        } catch {}
        _agree(may, did, "refund");
        if (did) _paid(i, AgoreumX402OperatorV2.Status.Refunded, 0);
    }

    function _deliver(uint256 i, address caller, bool signed) internal {
        Row memory r = rows[i];
        bool may = caller == provider && r.status == AgoreumX402OperatorV2.Status.Held
            && r.deliveredAt == 0 && _now() < r.deadline;
        bool did;
        if (signed) {
            bytes32 digest = operator.deliveryDigest(ESCROW.getHash(infos[i]), _now());
            bytes memory signature = _sign(providerPk, digest);
            vm.prank(stranger);
            try operator.markDeliveredWithSig(infos[i], _now(), signature) {
                did = true;
            } catch {}
        } else {
            vm.prank(caller);
            try operator.markDelivered(infos[i]) {
                did = true;
            } catch {}
        }
        _agree(may, did, "markDelivered");
        if (did) rows[i].deliveredAt = _now();
    }

    function _dispute(uint256 i, address caller, bool signed) internal {
        Row memory r = rows[i];
        bool inTime = r.deliveredAt == 0 || _now() < r.autoReleaseAt;
        // The 14 day window and 7 days for anybody to run the rule must still fit.
        bool may = _held(r) && r.status == AgoreumX402OperatorV2.Status.Held && inTime
            && _now() + 21 days <= r.expiry
            && (caller == buyer || (caller == provider && r.deliveredAt != 0));
        bool did;
        if (signed) {
            bytes32 digest = operator.disputeDigest(ESCROW.getHash(infos[i]), "model", _now());
            bytes memory signature = _sign(buyerPk, digest);
            vm.prank(stranger);
            try operator.disputeWithSig(infos[i], "model", _now(), signature) {
                did = true;
            } catch {}
        } else {
            vm.prank(caller);
            try operator.dispute(infos[i], "model") {
                did = true;
            } catch {}
        }
        _agree(may, did, "dispute");
        if (did) {
            rows[i].status = AgoreumX402OperatorV2.Status.Disputed;
            rows[i].disputedAt = _now();
        }
    }

    function _settleByRule(uint256 i) internal {
        Row memory r = rows[i];
        uint256 share = r.deliveredAt == 0 ? 0 : r.amount / 2;
        bool may = _held(r) && r.status == AgoreumX402OperatorV2.Status.Disputed
            && _now() >= r.disputedAt + 14 days && (share == 0 || _now() < r.expiry);
        bool did;
        vm.prank(stranger);
        try operator.settleByRule(infos[i]) {
            did = true;
        } catch {}
        _agree(may, did, "settleByRule");
        if (did) _paid(i, AgoreumX402OperatorV2.Status.Settled, share);
    }

    function _reclaim(uint256 i, address caller) internal {
        Row memory r = rows[i];
        bool may = _held(r) && caller == buyer && _now() >= r.expiry;
        bool did;
        vm.prank(caller);
        try ESCROW.reclaim(infos[i]) {
            did = true;
        } catch {}
        _agree(may, did, "reclaim");
        if (did) {
            rows[i].reclaimed = true;
            inEscrow -= r.amount;
        }
    }

    function _reconcile(uint256 i) internal {
        bool may = rows[i].reclaimed && _isOpen(rows[i]);
        bool did;
        vm.prank(stranger);
        try operator.reconcile(infos[i]) {
            did = true;
        } catch {}
        _agree(may, did, "reconcile");
        if (did) {
            rows[i].status = AgoreumX402OperatorV2.Status.Reclaimed;
            open -= rows[i].amount;
        }
    }

    /// @notice End every payment still open, each from the present moment, without its
    ///         parties wherever the rules promise that.
    function finishAll() external {
        uint256 present = _now();
        for (uint256 i; i < rows.length; i++) {
            Row memory r = rows[i];
            if (!_isOpen(r)) continue;
            bool disputed = r.status == AgoreumX402OperatorV2.Status.Disputed;
            uint256 due = disputed ? r.disputedAt + 14 days : r.autoReleaseAt;
            if (due > present) vm.warp(due);
            if (r.reclaimed) {
                _reconcile(i);
            } else if (_now() >= r.expiry) {
                _reclaim(i, buyer);
                _reconcile(i);
            } else if (disputed) {
                _settleByRule(i);
            } else if (r.deliveredAt != 0) {
                _release(i, stranger);
            } else {
                _refund(i, stranger);
            }
            vm.warp(present);
        }
    }

    // -------------------------------------------------------------- helpers

    /// @dev Picks a payment, makes one when none is open, and moves the clock: mostly
    ///      to a moment at which a rule of this payment changes, or one second before.
    function _begin(uint256 seed, uint256 who, uint256 when)
        internal
        returns (uint256 i, address caller)
    {
        calls++;
        if (open == 0) _collect(seed, seed >> 64, seed >> 128);
        i = seed % rows.length;
        // Past payments are tried too, one time in eight.
        for (uint256 n; n < rows.length && !_isOpen(rows[i]) && seed % 8 != 0; n++) {
            i = (i + 1) % rows.length;
        }
        caller = who % 3 == 0 ? buyer : who % 3 == 1 ? provider : stranger;
        if (when == NEVER) return (i, caller);
        Row memory r = rows[i];
        uint256 kind = when % 7;
        uint256 to;
        if (kind == 0) to = r.deadline;
        else if (kind == 1) to = r.autoReleaseAt;
        else if (kind == 2) to = r.disputedAt + 14 days;
        else if (kind == 3) to = r.expiry - 21 days;
        else if (kind == 4) to = r.expiry;
        else to = _now() + (when >> 8) % 3 days;
        if ((when >> 4) % 2 == 1) to -= 1;
        if (to > _now()) vm.warp(to);
    }

    function _collect(uint256 amount, uint256 deliveryWindow, uint256 reviewWindow) internal {
        // Above both caps now and then: one payment above its own, and the sum.
        amount = bound(amount, 1, 260e6);
        uint256 deadline = _now() + bound(deliveryWindow, 1 hours, 10 days);
        uint256 autoReleaseAt = deadline + bound(reviewWindow, 1 hours, 10 days);
        // Three sums of a test clock and a few days, far below 2^48.
        // forge-lint: disable-start(unsafe-typecast)
        AgoreumX402OperatorV2.Terms memory terms = AgoreumX402OperatorV2.Terms({
            orderId: bytes32(++nextOrder),
            deliveryDeadline: uint48(deadline),
            autoReleaseAt: uint48(autoReleaseAt)
        });
        uint48 expiry = uint48(autoReleaseAt + 30 days);
        IAuthCaptureEscrow.PaymentInfo memory info = IAuthCaptureEscrow.PaymentInfo({
            operator: address(operator),
            payer: buyer,
            receiver: provider,
            token: token,
            maxAmount: uint120(amount),
            preApprovalExpiry: uint48(_now() + 30 minutes),
            authorizationExpiry: expiry,
            refundExpiry: expiry,
            minFeeBps: uint16(FEE_BPS),
            maxFeeBps: uint16(FEE_BPS),
            feeReceiver: feeRecipient,
            salt: uint256(operator.saltFor(terms))
        });
        // forge-lint: disable-end(unsafe-typecast)
        bool may = amount <= 250e6 && open + amount <= 1_000e6;
        bool did;
        bytes memory signature = _authorization(info);
        try operator.collect(info, terms, ERC3009_COLLECTOR, signature) {
            did = true;
        } catch {}
        _agree(may, did, "collect");
        if (!did) {
            // The caller needs a payment to act on, whatever the seed said.
            if (rows.length == 0) _collect(1e6, 1 days, 1 days);
            return;
        }
        infos.push(info);
        rows.push(
            Row({
                status: AgoreumX402OperatorV2.Status.Held,
                amount: amount,
                deadline: deadline,
                autoReleaseAt: autoReleaseAt,
                expiry: expiry,
                deliveredAt: 0,
                disputedAt: 0,
                reclaimed: false
            })
        );
        open += amount;
        inEscrow += amount;
    }

    /// @dev `share` of the payment goes to the provider, less the fee; the rest back.
    function _paid(uint256 i, AgoreumX402OperatorV2.Status status, uint256 share) internal {
        uint256 fee = share * FEE_BPS / 10_000;
        rows[i].status = status;
        open -= rows[i].amount;
        inEscrow -= rows[i].amount;
        toProvider += share - fee;
        toFees += fee;
    }

    function _agree(bool may, bool did, string memory what) internal {
        if (may == did || bytes(disagreement).length != 0) return;
        disagreement = string.concat(what, may ? " was refused" : " went through");
    }

    function _isOpen(Row memory r) internal pure returns (bool) {
        return r.status == AgoreumX402OperatorV2.Status.Held
            || r.status == AgoreumX402OperatorV2.Status.Disputed;
    }

    function _held(Row memory r) internal pure returns (bool) {
        return _isOpen(r) && !r.reclaimed;
    }

    /// @dev Read through the cheat code: the optimiser may reuse an earlier
    ///      `block.timestamp` after a warp.
    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _authorization(IAuthCaptureEscrow.PaymentInfo memory info)
        internal
        returns (bytes memory)
    {
        info.payer = address(0);
        bytes32 nonce = ESCROW.getHash(info);
        info.payer = buyer;
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIVE_WITH_AUTHORIZATION_TYPEHASH,
                info.payer,
                ERC3009_COLLECTOR,
                uint256(info.maxAmount),
                uint256(0),
                uint256(info.preApprovalExpiry),
                nonce
            )
        );
        return _sign(
            buyerPk,
            keccak256(abi.encodePacked("\x19\x01", Token3009(token).DOMAIN_SEPARATOR(), structHash))
        );
    }
}

/// @dev Something to call when there is no endpoint; every invariant then skips itself.
contract IdleV2 {
    uint256 public ticks;

    function tick() external {
        ticks++;
    }
}

/// @notice The v2 operator and the rules it is described by, in any order of events.
///
/// @dev The escrow, its token store and the collector are the deployed code, read once
///      from the chain and placed at their own addresses. Nothing else is asked of the
///      endpoint: on a fork each new payment would cost it a dozen reads.
/// forge-config: default.invariant.runs = 200
/// forge-config: default.invariant.depth = 64
/// forge-config: deep.invariant.runs = 1000
/// forge-config: deep.invariant.depth = 128
contract X402OperatorV2InvariantForkTest is Test {
    IAuthCaptureEscrow internal constant ESCROW =
        IAuthCaptureEscrow(0xf96815976523E00e65Be8f34cA5e64b4f41EB19c);
    address internal constant ERC3009_COLLECTOR = 0x8612dfdc421f80336cd14E8EF9cb1E765dB5ab88;
    uint256 internal constant MINTED = 1_000_000e6;

    AgoreumX402OperatorV2 internal operator;
    X402V2Model internal model;
    Token3009 internal usdc;
    address internal admin = makeAddr("v2m-admin");
    address internal feeRecipient = makeAddr("v2m-fees");
    bool internal active;

    function setUp() public {
        string memory url = vm.envOr("X402_FORK_RPC_URL", string(""));
        if (bytes(url).length == 0) url = vm.envOr("ALCHEMY_BASE_URL_SEPOLIA", string(""));
        if (bytes(url).length == 0) url = vm.envOr("ALCHEMY_BASE_URL_MAINNET", string(""));
        if (bytes(url).length == 0) {
            targetContract(address(new IdleV2()));
            return;
        }
        active = true;
        vm.warp(1_800_000_000);
        _place(url, address(ESCROW));
        _place(url, IDeployedEscrow(address(ESCROW)).tokenStoreImplementation());
        _place(url, ERC3009_COLLECTOR);
        usdc = new Token3009();
        address token = address(usdc);
        operator = new AgoreumX402OperatorV2(
            ESCROW, token, ERC3009_COLLECTOR, admin, admin, feeRecipient, 250, 250e6, 1_000e6
        );
        model = new X402V2Model(
            operator,
            token,
            uint256(keccak256("agoreum x402 v2 model buyer")),
            uint256(keccak256("agoreum x402 v2 model provider")),
            feeRecipient
        );
        usdc.mint(model.buyer(), MINTED);

        bytes4[] memory actions = new bytes4[](11);
        actions[0] = X402V2Model.collect.selector;
        actions[1] = X402V2Model.release.selector;
        actions[2] = X402V2Model.refund.selector;
        actions[3] = X402V2Model.deliver.selector;
        actions[4] = X402V2Model.deliverBySignature.selector;
        actions[5] = X402V2Model.dispute.selector;
        actions[6] = X402V2Model.disputeBySignature.selector;
        actions[7] = X402V2Model.settleByParties.selector;
        actions[8] = X402V2Model.settleByRule.selector;
        actions[9] = X402V2Model.reclaim.selector;
        actions[10] = X402V2Model.reconcile.selector;
        targetSelector(FuzzSelector({addr: address(model), selectors: actions}));
        targetContract(address(model));
    }

    /// @dev The deployed code of `where`, at its own address.
    function _place(string memory url, address where) private {
        bytes memory code =
            vm.rpc(url, "eth_getCode", string.concat('["', vm.toString(where), '","latest"]'));
        require(code.length != 0, "no code there");
        vm.etch(where, code);
    }

    /// @notice The contract allows exactly what the rules allow, no less and no more.
    function invariant_theContractAgreesWithTheRules() public {
        vm.skip(!active);
        assertEq(model.disagreement(), "");
    }

    /// @notice Every unit is where the rules say: nothing lost, made or misdirected.
    function invariant_everyUnitIsWhereTheRulesSay() public {
        vm.skip(!active);
        _checkMoney();
    }

    /// @notice The operator's own record of each payment, and of the sum it may hold
    ///         at once, is the truth.
    function invariant_theRecordIsTheTruth() public {
        vm.skip(!active);
        assertEq(operator.totalHeld(), model.open(), "totalHeld");
        assertLe(operator.totalHeld(), operator.maxTotalHeld(), "above the cap");
        for (uint256 i; i < model.count(); i++) {
            X402V2Model.Row memory r = model.row(i);
            bytes32 hash = ESCROW.getHash(model.infoAt(i));
            AgoreumX402OperatorV2.Payment memory p = operator.paymentOf(hash);
            assertEq(uint8(p.status), uint8(r.status), "status");
            assertEq(p.deliveredAt, r.deliveredAt, "deliveredAt");
            assertEq(p.disputedAt, r.disputedAt, "disputedAt");
            bool held = !r.reclaimed
                && (r.status == AgoreumX402OperatorV2.Status.Held
                    || r.status == AgoreumX402OperatorV2.Status.Disputed);
            assertEq(operator.heldAmount(hash), held ? r.amount : 0, "held amount");
        }
    }

    /// @notice From wherever a sequence stopped, every payment can still end, and
    ///         without its parties until the escrow's own expiry.
    function afterInvariant() public {
        if (!active) return;
        // A shrunk sequence may be a call or two long; only a full one must have acted.
        if (model.calls() >= 30) assertGt(model.count(), 0, "no payment was ever made");
        model.finishAll();
        assertEq(model.disagreement(), "", "at the end");
        assertEq(operator.totalHeld(), 0, "a payment could not end");
        assertEq(model.inEscrow(), 0, "money is left in the escrow");
        _checkMoney();
    }

    function _checkMoney() internal view {
        assertEq(usdc.balanceOf(model.provider()), model.toProvider(), "provider");
        assertEq(usdc.balanceOf(feeRecipient), model.toFees(), "fees");
        assertEq(
            usdc.balanceOf(ESCROW.getTokenStore(address(operator))), model.inEscrow(), "escrow"
        );
        assertEq(
            usdc.balanceOf(model.buyer()),
            MINTED - model.toProvider() - model.toFees() - model.inEscrow(),
            "buyer"
        );
        assertEq(usdc.balanceOf(address(operator)), 0, "the operator holds a token");
    }
}
