// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {BlacklistingToken, ReentrantToken, SilentlyFailingToken} from "./mocks/Mocks.sol";

/// @dev A token that returns nothing from transfer, as the oldest ones do.
contract QuietToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address who, uint256 amount) external {
        allowance[msg.sender][who] = amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @dev A wallet that is a contract and accepts its owner's signature.
contract OwnedWallet is IERC1271 {
    address internal immutable OWNER;

    constructor(address owner) {
        OWNER = owner;
    }

    function approve(ERC20 token, address who, uint256 amount) external {
        token.approve(who, amount);
    }

    function open(AgoreumEscrowV2 escrow, bytes32 id, address provider, address token, uint256 a)
        external
    {
        escrow.createEscrow(id, provider, token, a, 1 days, 1 days, address(0));
    }

    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        (address signer,,) = ECDSA.tryRecover(hash, signature);
        return signer == OWNER ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// @dev How an escrow ends when somebody is late, silent, refused by the token or
///      without ETH: the rules decided on 2026-12-30.
contract AgoreumEscrowV2FinishTest is Test {
    AgoreumEscrowV2 internal escrow;
    BlacklistingToken internal usdc;

    address internal admin = makeAddr("fin-admin");
    address internal fees = makeAddr("fin-fees");
    address internal stranger = makeAddr("fin-stranger");
    address internal spender = makeAddr("fin-spender");
    address internal buyer;
    uint256 internal buyerKey;
    address internal provider;
    uint256 internal providerKey;

    uint256 internal constant AMOUNT = 200e6;
    uint256 internal constant FEE = 5e6; // 2.5% of AMOUNT
    uint256 internal constant START = 1_000_000e6;
    uint64 internal constant WINDOW = 3 days;
    bytes32 internal constant ID = keccak256("fin-1");
    string internal constant WHY = "not what was ordered";

    function setUp() public {
        (buyer, buyerKey) = makeAddrAndKey("fin-buyer");
        (provider, providerKey) = makeAddrAndKey("fin-provider");
        usdc = new BlacklistingToken();
        escrow = new AgoreumEscrowV2(admin, admin, fees, 250, address(usdc), 250e6, 25_000e6);
        usdc.mint(buyer, START);
        vm.prank(buyer);
        usdc.approve(address(escrow), type(uint256).max);
    }

    // ------------------------------------------------------------ helpers

    function _open(bytes32 id) internal {
        vm.prank(buyer);
        escrow.createEscrow(id, provider, address(usdc), AMOUNT, WINDOW, WINDOW, address(0));
    }

    function _deliver(bytes32 id) internal {
        vm.prank(provider);
        escrow.markDelivered(id);
    }

    function _releaseAt() internal view returns (uint64) {
        return escrow.getEscrow(ID).autoReleaseAt;
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _status(bytes32 id) internal view returns (uint256) {
        return uint256(escrow.statusOf(id));
    }

    function _assertStatus(bytes32 id, AgoreumEscrowV2.Status wanted) internal view {
        assertEq(_status(id), uint256(wanted), "status");
    }

    function _assertBooks() internal view {
        assertEq(
            usdc.balanceOf(address(escrow)),
            escrow.totalLocked(address(usdc)) + escrow.totalOwed(address(usdc)),
            "the balance is not what is locked and owed"
        );
    }

    function _tooLate(uint64 openAt, uint64 nowTs) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(AgoreumEscrowV2.DisputeTooLate.selector, openAt, nowTs);
    }

    function _notAuthorized(address who) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(AgoreumEscrowV2.NotAuthorized.selector, who);
    }

    // ------------------------------------------------------------ 1. no late dispute

    function test_a_delivered_escrow_can_be_disputed_until_the_last_second() public {
        address[2] memory parties = [buyer, provider];
        for (uint256 i = 0; i < 2; i++) {
            bytes32 id = keccak256(abi.encode("last second", i));
            _open(id);
            _deliver(id);
            uint256 openAt = escrow.getEscrow(id).autoReleaseAt;
            vm.warp(openAt - 1);
            vm.prank(stranger);
            vm.expectRevert(_notAuthorized(stranger));
            escrow.release(id);
            vm.prank(parties[i]);
            escrow.dispute(id, WHY);
            _assertStatus(id, AgoreumEscrowV2.Status.Disputed);
        }
    }

    function test_a_delivered_escrow_cannot_be_disputed_once_release_is_open() public {
        _open(ID);
        _deliver(ID);
        uint64 openAt = _releaseAt();
        uint64[2] memory times = [openAt, openAt + 365 days];
        for (uint256 i = 0; i < 2; i++) {
            vm.warp(times[i]);
            vm.prank(buyer);
            vm.expectRevert(_tooLate(openAt, times[i]));
            escrow.dispute(ID, WHY);
            vm.prank(provider);
            vm.expectRevert(_tooLate(openAt, times[i]));
            escrow.dispute(ID, WHY);
        }
        vm.prank(stranger);
        escrow.release(ID);
        assertEq(usdc.balanceOf(provider), AMOUNT - FEE);
        assertEq(usdc.balanceOf(fees), FEE);
        _assertBooks();
    }

    function test_without_delivery_the_buyer_may_still_dispute_after_autoReleaseAt() public {
        _open(ID);
        vm.warp(_releaseAt() + 1);
        vm.prank(buyer);
        escrow.dispute(ID, WHY);
        _assertStatus(ID, AgoreumEscrowV2.Status.Disputed);
    }

    // ------------------------------------------------------------ 2. a refused payout is credited

    /// The five ways an escrow ends, each with the escrow in the state it needs.
    function _end(uint256 way, bytes32 id) internal {
        if (way == 0) {
            vm.prank(buyer);
            escrow.release(id);
        } else if (way == 1) {
            vm.prank(provider);
            escrow.refund(id);
        } else if (way == 2) {
            uint256 until = block.timestamp + 1 hours;
            bytes32 digest = escrow.settlementDigest(id, AMOUNT / 2, until);
            escrow.settleByParties(
                id, AMOUNT / 2, until, _sign(buyerKey, digest), _sign(providerKey, digest)
            );
        } else if (way == 3) {
            vm.prank(buyer);
            escrow.dispute(id, WHY);
            vm.prank(stranger);
            escrow.settleByEvaluator(id, AMOUNT / 2);
        } else {
            _deliver(id);
            vm.prank(buyer);
            escrow.dispute(id, WHY);
            vm.warp(block.timestamp + 30 days);
            escrow.settleByRule(id);
        }
    }

    function _openWithEvaluator(bytes32 id) internal {
        vm.prank(buyer);
        escrow.createEscrow(id, provider, address(usdc), AMOUNT, WINDOW, WINDOW, stranger);
    }

    /// What each party is due from each way out, whoever is refused.
    function _due(uint256 way) internal pure returns (uint256 toProvider, uint256 toBuyer) {
        if (way == 0) return (AMOUNT - FEE, 0);
        if (way == 1) return (0, AMOUNT);
        return (AMOUNT / 2 - FEE / 2, AMOUNT / 2);
    }

    function test_every_way_out_finishes_whoever_the_token_refuses() public {
        address[3] memory refused = [buyer, provider, fees];
        for (uint256 way = 0; way < 5; way++) {
            for (uint256 who = 0; who < 3; who++) {
                uint256 snapshot = vm.snapshotState();
                _openWithEvaluator(ID);
                usdc.setBlacklisted(refused[who], true);
                _end(way, ID);

                (uint256 p, uint256 b) = _due(way);
                uint256[3] memory due = [b, p, AMOUNT - p - b];
                for (uint256 i = 0; i < 3; i++) {
                    uint256 before = i == 0 ? START - AMOUNT : 0;
                    uint256 paid = usdc.balanceOf(refused[i]) - before;
                    uint256 credit = escrow.owed(address(usdc), refused[i]);
                    assertEq(paid, i == who ? 0 : due[i], "paid");
                    assertEq(credit, i == who ? due[i] : 0, "credited");
                }
                assertEq(escrow.totalOwed(address(usdc)), due[who]);
                assertEq(escrow.totalLocked(address(usdc)), 0, "still counted as locked");
                _assertBooks();
                assertTrue(vm.revertToState(snapshot));
            }
        }
    }

    function test_a_held_payout_is_announced_before_the_escrow_ends() public {
        _open(ID);
        usdc.setBlacklisted(provider, true);
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.PayoutHeld(ID, provider, address(usdc), AMOUNT - FEE);
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.EscrowReleased(ID, provider, AMOUNT - FEE, FEE, buyer);
        vm.prank(buyer);
        escrow.release(ID);
    }

    function test_withdraw_pays_only_the_account_whoever_sends_it() public {
        _open(ID);
        usdc.setBlacklisted(provider, true);
        _end(0, ID);
        vm.expectRevert(AgoreumEscrowV2.NothingOwed.selector);
        vm.prank(stranger);
        escrow.withdraw(address(usdc), stranger);

        // Still refused: nothing moves and the credit stays.
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(BlacklistingToken.Blacklisted.selector, provider));
        escrow.withdraw(address(usdc), provider);
        assertEq(escrow.owed(address(usdc), provider), AMOUNT - FEE);
        assertEq(escrow.totalOwed(address(usdc)), AMOUNT - FEE);

        // Accepted again: paid once, to the account, also while paused.
        usdc.setBlacklisted(provider, false);
        vm.prank(admin);
        escrow.pause();
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.PayoutWithdrawn(provider, address(usdc), AMOUNT - FEE, stranger);
        vm.prank(stranger);
        escrow.withdraw(address(usdc), provider);
        assertEq(usdc.balanceOf(provider), AMOUNT - FEE);
        assertEq(usdc.balanceOf(stranger), 0);
        assertEq(escrow.totalOwed(address(usdc)), 0);
        vm.expectRevert(AgoreumEscrowV2.NothingOwed.selector);
        escrow.withdraw(address(usdc), provider);
        _assertBooks();
    }

    function test_credits_of_one_account_add_up_and_leave_the_cap() public {
        usdc.setBlacklisted(provider, true);
        for (uint256 i = 0; i < 3; i++) {
            bytes32 id = keccak256(abi.encode("adds up", i));
            _open(id);
            _end(0, id);
        }
        assertEq(escrow.owed(address(usdc), provider), 3 * (AMOUNT - FEE));
        assertEq(escrow.totalLocked(address(usdc)), 0, "a refused party holds the cap");
        _assertBooks();
    }

    /// A token that answers false moved nothing; one that answers nothing did.
    function test_the_tokens_own_answer_decides() public {
        SilentlyFailingToken no = new SilentlyFailingToken();
        QuietToken quiet = new QuietToken();
        vm.startPrank(admin);
        escrow.setCaps(address(no), AMOUNT, AMOUNT);
        escrow.setCaps(address(quiet), AMOUNT, AMOUNT);
        vm.stopPrank();
        no.mint(buyer, AMOUNT);
        quiet.mint(buyer, AMOUNT);
        vm.startPrank(buyer);
        no.approve(address(escrow), AMOUNT);
        quiet.approve(address(escrow), AMOUNT);
        bytes32 a = keccak256("answers false");
        bytes32 b = keccak256("answers nothing");
        escrow.createEscrow(a, provider, address(no), AMOUNT, WINDOW, WINDOW, address(0));
        escrow.createEscrow(b, provider, address(quiet), AMOUNT, WINDOW, WINDOW, address(0));
        no.setFailTransfers(true);
        escrow.release(a);
        escrow.release(b);
        vm.stopPrank();
        assertEq(escrow.owed(address(no), provider), AMOUNT - FEE);
        assertEq(escrow.owed(address(no), fees), FEE);
        assertEq(no.balanceOf(address(escrow)), AMOUNT);
        assertEq(quiet.balanceOf(provider), AMOUNT - FEE);
        assertEq(escrow.totalOwed(address(quiet)), 0);
        no.setFailTransfers(false);
        escrow.withdraw(address(no), provider);
        assertEq(no.balanceOf(provider), AMOUNT - FEE);
    }

    function test_a_token_that_reenters_withdraw_is_paid_once() public {
        ReentrantToken evil = new ReentrantToken();
        vm.prank(admin);
        escrow.setCaps(address(evil), AMOUNT, AMOUNT);
        evil.mint(buyer, AMOUNT);
        vm.startPrank(buyer);
        evil.approve(address(escrow), AMOUNT);
        escrow.createEscrow(ID, provider, address(evil), AMOUNT, WINDOW, WINDOW, address(0));
        // The token refuses once, by a call that fails, so there is a credit to take.
        vm.mockCallRevert(address(evil), abi.encodeWithSelector(ERC20.transfer.selector), "no");
        escrow.release(ID);
        vm.stopPrank();
        vm.clearMockedCalls();
        assertEq(escrow.totalOwed(address(evil)), AMOUNT);

        bytes memory again = abi.encodeCall(AgoreumEscrowV2.withdraw, (address(evil), provider));
        evil.arm(address(escrow), again);
        escrow.withdraw(address(evil), provider);
        assertEq(evil.reentryAttempts(), 1, "the token did try to re-enter");
        assertFalse(evil.lastReentrySucceeded());
        assertEq(
            evil.lastReentryReturn(),
            abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector),
            "refused by the reentrancy guard itself"
        );
        assertEq(evil.balanceOf(provider), AMOUNT - FEE, "paid once");
        assertEq(escrow.totalOwed(address(evil)), FEE);
    }

    /// Whoever reads the escrow while the provider is being paid reads both shares.
    function test_both_shares_are_recorded_before_any_token_moves() public {
        ReentrantToken evil = new ReentrantToken();
        vm.prank(admin);
        escrow.setCaps(address(evil), AMOUNT, AMOUNT);
        evil.mint(buyer, AMOUNT);
        vm.startPrank(buyer);
        evil.approve(address(escrow), AMOUNT);
        escrow.createEscrow(ID, provider, address(evil), AMOUNT, WINDOW, WINDOW, address(0));
        vm.stopPrank();
        _deliver(ID);
        vm.prank(buyer);
        escrow.dispute(ID, WHY);
        vm.warp(block.timestamp + 30 days);

        evil.arm(address(escrow), abi.encodeCall(AgoreumEscrowV2.getEscrow, (ID)));
        escrow.settleByRule(ID);
        assertEq(evil.reentryAttempts(), 1, "the token did read during the payout");
        assertTrue(evil.lastReentrySucceeded());
        AgoreumEscrowV2.Escrow memory seen =
            abi.decode(evil.lastReentryReturn(), (AgoreumEscrowV2.Escrow));
        assertEq(uint8(seen.status), uint8(AgoreumEscrowV2.Status.Settled));
        assertEq(seen.released, AMOUNT / 2);
        assertEq(seen.refunded, AMOUNT / 2, "the buyer's share, before the provider's moved");
    }

    /// Too little gas may make the call fail, never turn a good payout into a credit.
    function testFuzz_no_amount_of_gas_turns_a_good_payout_into_a_credit(
        uint256 gasGiven,
        uint8 way
    ) public {
        way = way % 3;
        _open(ID);
        if (way == 2) {
            _deliver(ID);
            vm.prank(buyer);
            escrow.dispute(ID, WHY);
            vm.warp(block.timestamp + 30 days);
        }
        gasGiven = bound(gasGiven, 20_000, 400_000);
        bytes memory data = way == 0
            ? abi.encodeCall(AgoreumEscrowV2.release, (ID))
            : way == 1
                ? abi.encodeCall(AgoreumEscrowV2.refund, (ID))
                : abi.encodeCall(AgoreumEscrowV2.settleByRule, (ID));
        vm.prank(way == 1 ? provider : buyer);
        (bool ok,) = address(escrow).call{gas: gasGiven}(data);
        assertEq(escrow.totalOwed(address(usdc)), 0, "a good payout became a credit");
        if (ok) assertEq(usdc.balanceOf(address(escrow)), 0, "ended without paying");
        else assertEq(escrow.totalLocked(address(usdc)), AMOUNT);
    }

    function test_the_contract_is_never_a_party_or_the_fee_recipient() public {
        vm.prank(buyer);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.createEscrow(ID, address(escrow), address(usdc), AMOUNT, WINDOW, WINDOW, address(0));
        vm.prank(admin);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        escrow.setFeeConfig(250, address(escrow));
    }

    // ------------------------------------------------------------ 3. a dispute by signature

    function _signedDispute(uint256 key, uint256 until) internal view returns (bytes memory) {
        return _sign(key, escrow.disputeDigest(ID, WHY, until));
    }

    function test_anybody_sends_the_buyers_signed_dispute() public {
        _open(ID);
        _deliver(ID);
        uint256 until = block.timestamp + 1 hours;
        bytes memory signature = _signedDispute(buyerKey, until);
        vm.prank(admin);
        escrow.pause();
        vm.warp(until); // the last second it holds
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.EscrowDisputed(ID, buyer, WHY);
        vm.prank(stranger);
        escrow.disputeWithSig(ID, WHY, until, signature);
        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(ID);
        assertEq(uint256(e.status), uint256(AgoreumEscrowV2.Status.Disputed));
        assertEq(e.disputedAt, until);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.InvalidStatus.selector, ID, AgoreumEscrowV2.Status.Disputed
            )
        );
        escrow.disputeWithSig(ID, WHY, until, signature);
    }

    function test_a_signed_dispute_holds_for_nothing_else() public {
        _open(ID);
        bytes32 other = keccak256("fin-2");
        _open(other);
        uint256 until = block.timestamp + 1 hours;
        bytes memory signature = _signedDispute(buyerKey, until);
        bytes4 invalid = AgoreumEscrowV2.InvalidSignature.selector;

        vm.expectRevert(invalid); // other words
        escrow.disputeWithSig(ID, "never arrived", until, signature);
        vm.expectRevert(invalid); // another deadline
        escrow.disputeWithSig(ID, WHY, until + 1, signature);
        vm.expectRevert(invalid); // another escrow
        escrow.disputeWithSig(other, WHY, until, signature);
        bytes memory byProvider = _signedDispute(providerKey, until);
        vm.expectRevert(invalid); // the provider's key
        escrow.disputeWithSig(ID, WHY, until, byProvider);
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(invalid); // another chain
        escrow.disputeWithSig(ID, WHY, until, signature);
        vm.chainId(chain);
        // Another contract with the same escrow.
        AgoreumEscrowV2 twin =
            new AgoreumEscrowV2(admin, admin, fees, 250, address(usdc), 250e6, 25_000e6);
        vm.startPrank(buyer);
        usdc.approve(address(twin), AMOUNT);
        twin.createEscrow(ID, provider, address(usdc), AMOUNT, WINDOW, WINDOW, address(0));
        vm.stopPrank();
        vm.expectRevert(invalid);
        twin.disputeWithSig(ID, WHY, until, signature);
        // The other two statements are no dispute, and a dispute is no delivery.
        bytes memory delivery = _sign(buyerKey, escrow.deliveryDigest(ID, until));
        vm.expectRevert(invalid);
        escrow.disputeWithSig(ID, WHY, until, delivery);
        bytes memory settlement = _sign(buyerKey, escrow.settlementDigest(ID, AMOUNT, until));
        vm.expectRevert(invalid);
        escrow.disputeWithSig(ID, WHY, until, settlement);
        vm.expectRevert(invalid);
        escrow.markDeliveredWithSig(ID, until, byProvider);

        vm.warp(until + 1); // one second too late
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SignatureExpired.selector, until, until + 1)
        );
        escrow.disputeWithSig(ID, WHY, until, signature);
        _assertStatus(ID, AgoreumEscrowV2.Status.Funded);
    }

    function test_a_signature_made_before_the_escrow_disputes_nothing() public {
        uint256 until = block.timestamp + 1 hours;
        bytes memory signature = _signedDispute(buyerKey, until);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.EscrowNotFound.selector, ID));
        escrow.disputeWithSig(ID, WHY, until, signature);
        _open(ID);
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.disputeWithSig(ID, WHY, until, signature);
    }

    function test_a_signed_dispute_is_too_late_when_a_sent_one_is() public {
        _open(ID);
        _deliver(ID);
        uint64 openAt = _releaseAt();
        bytes memory signature = _signedDispute(buyerKey, openAt);
        vm.warp(openAt);
        vm.expectRevert(_tooLate(openAt, openAt));
        escrow.disputeWithSig(ID, WHY, openAt, signature);
    }

    function test_a_contract_wallet_disputes_by_its_owners_signature() public {
        OwnedWallet wallet = new OwnedWallet(buyer);
        usdc.mint(address(wallet), AMOUNT);
        wallet.approve(usdc, address(escrow), AMOUNT);
        wallet.open(escrow, ID, provider, address(usdc), AMOUNT);
        uint256 until = block.timestamp + 1 hours;
        bytes memory wrong = _signedDispute(providerKey, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.disputeWithSig(ID, WHY, until, wrong);
        escrow.disputeWithSig(ID, WHY, until, _signedDispute(buyerKey, until));
        _assertStatus(ID, AgoreumEscrowV2.Status.Disputed);
    }

    function testFuzz_only_the_buyers_key_disputes(uint256 key) public {
        key = boundPrivateKey(key);
        vm.assume(key != buyerKey);
        _open(ID);
        uint256 until = block.timestamp + 1 hours;
        bytes memory signature = _signedDispute(key, until);
        vm.expectRevert(AgoreumEscrowV2.InvalidSignature.selector);
        escrow.disputeWithSig(ID, WHY, until, signature);
    }

    /// The digest written out, so a client can compute the same one.
    function test_the_dispute_digest_is_the_documented_one() public {
        _open(ID);
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("AgoreumEscrow"),
                keccak256("2"),
                block.chainid,
                address(escrow)
            )
        );
        bytes32 message = keccak256(
            abi.encode(
                keccak256(
                    "Dispute(bytes32 escrowId,bytes32 termsHash,string reason,uint256 deadline)"
                ),
                ID,
                escrow.termsHash(ID),
                keccak256(bytes(WHY)),
                uint256(1_900_000_000)
            )
        );
        assertEq(
            escrow.disputeDigest(ID, WHY, 1_900_000_000),
            keccak256(abi.encodePacked(hex"1901", domain, message))
        );
    }

    // ------------------------------------------------------------ 4. a refund anybody may send

    function test_anybody_returns_an_undelivered_escrow_from_autoReleaseAt() public {
        _open(ID);
        uint64 openAt = _releaseAt();
        vm.warp(openAt - 1);
        vm.prank(stranger);
        vm.expectRevert(_notAuthorized(stranger));
        escrow.refund(ID);
        vm.warp(openAt);
        vm.expectEmit(address(escrow));
        emit AgoreumEscrowV2.EscrowRefunded(ID, buyer, AMOUNT, stranger);
        vm.prank(stranger);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), START);
        assertEq(usdc.balanceOf(stranger), 0);
        _assertBooks();
    }

    function test_only_the_buyer_refunds_between_the_deadline_and_autoReleaseAt() public {
        vm.prank(buyer);
        escrow.approveSpending(spender, address(usdc), AMOUNT, AMOUNT, uint64(block.timestamp + 1));
        vm.prank(spender);
        escrow.createEscrowFor(buyer, ID, provider, address(usdc), AMOUNT, WINDOW, WINDOW);
        vm.warp(escrow.getEscrow(ID).deliveryDeadline);
        address[2] memory others = [stranger, spender];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(others[i]);
            vm.expectRevert(_notAuthorized(others[i]));
            escrow.refund(ID);
        }
        vm.prank(buyer);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), START);
    }

    function test_nobody_refunds_a_delivered_escrow() public {
        _open(ID);
        _deliver(ID);
        vm.warp(_releaseAt());
        address[2] memory others = [stranger, buyer];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(others[i]);
            vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.AlreadyDelivered.selector, ID));
            escrow.refund(ID);
        }
    }

    function test_a_stranger_cannot_refund_a_disputed_escrow() public {
        _open(ID);
        vm.prank(buyer);
        escrow.dispute(ID, WHY);
        vm.warp(_releaseAt() + 1);
        vm.prank(stranger);
        vm.expectRevert(_notAuthorized(stranger));
        escrow.refund(ID);
    }

    function test_delivery_is_refused_from_the_deadline_on() public {
        _open(ID);
        uint64 deadline = escrow.getEscrow(ID).deliveryDeadline;
        vm.warp(deadline);
        vm.prank(provider);
        vm.expectRevert(
            abi.encodeWithSelector(
                AgoreumEscrowV2.DeliveryAfterDeadline.selector, deadline, deadline
            )
        );
        escrow.markDelivered(ID);
        vm.warp(deadline - 1);
        _deliver(ID);
        assertEq(escrow.getEscrow(ID).deliveredAt, deadline - 1);
        vm.prank(provider);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.AlreadyDelivered.selector, ID));
        escrow.markDelivered(ID);
    }

    // ------------------------------------------------------------ 5. a stolen spender key

    address internal thief = makeAddr("fin-thief");

    /// The thief holds the spender's key and names a second address of its own.
    function _steal(uint256 limit, uint256 each) internal returns (uint256 opened) {
        vm.prank(buyer);
        escrow.approveSpending(spender, address(usdc), limit, each, uint64(block.timestamp + 1));
        for (uint256 left = limit; left >= each; left -= each) {
            bytes32 id = keccak256(abi.encode("stolen", opened++));
            vm.prank(spender);
            escrow.createEscrowFor(buyer, id, thief, address(usdc), each, 1 hours, 3 days);
            vm.prank(thief);
            escrow.markDelivered(id);
        }
    }

    function test_a_stolen_key_takes_half_at_most_when_the_buyer_disputes() public {
        uint256 opened = _steal(500e6, 100e6);
        assertEq(opened, 5);
        for (uint256 i = 0; i < opened; i++) {
            vm.prank(buyer);
            escrow.dispute(keccak256(abi.encode("stolen", i)), "I ordered nothing");
        }
        vm.warp(block.timestamp + 30 days);
        for (uint256 i = 0; i < opened; i++) {
            escrow.settleByRule(keccak256(abi.encode("stolen", i)));
        }
        assertEq(START - usdc.balanceOf(buyer), 250e6, "half of the limit");
        assertEq(usdc.balanceOf(thief), 243.75e6, "half less the fee");
    }

    /// The known loss, written down so that nobody forgets it.
    function test_a_stolen_key_unnoticed_takes_the_limit_and_no_more() public {
        uint256 opened = _steal(500e6, 100e6);
        vm.warp(block.timestamp + 1 hours + 3 days);
        for (uint256 i = 0; i < opened; i++) {
            escrow.release(keccak256(abi.encode("stolen", i)));
        }
        assertEq(START - usdc.balanceOf(buyer), 500e6);
    }

    /// Split 0 here would let a buyer with a second key of their own never pay.
    function test_an_escrow_opened_by_a_spender_has_the_ordinary_split() public {
        _steal(100e6, 100e6);
        assertEq(
            escrow.getEscrow(keccak256(abi.encode("stolen", uint256(0)))).defaultSplitBps, 5_000
        );
    }
}
