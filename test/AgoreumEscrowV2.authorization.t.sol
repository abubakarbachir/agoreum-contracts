// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {MockUSDC3009} from "./mocks/Mocks.sol";

/// @notice A smart wallet in the ERC-1271 shape: valid when its owner signed the hash.
contract Mock1271Wallet {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4) {
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        return err == ECDSA.RecoverError.NoError && signer == owner
            ? bytes4(0x1626ba7e)
            : bytes4(0xffffffff);
    }
}

/// @dev createEscrowWithAuthorization: a buyer funds an escrow with one ERC-3009
///      signature and no transaction; anyone (Agoreum's relayer) sends it. Each
///      admission is paired with the refusal beside it. Keys come from labels.
contract AgoreumEscrowV2AuthorizationTest is Test {
    AgoreumEscrowV2 internal escrow;
    MockUSDC3009 internal usdc;

    address internal admin = makeAddr("v2a-admin");
    address internal feeRecipient = makeAddr("v2a-fee-recipient");
    address internal relayer = makeAddr("v2a-relayer");
    address internal evaluator = makeAddr("v2a-evaluator");
    address internal buyer;
    uint256 internal buyerKey;
    address internal provider;
    uint256 internal providerKey;

    uint256 internal constant FEE_BPS = 250;
    uint256 internal constant AMOUNT = 200e6;
    uint64 internal constant DELIVERY_WINDOW = 3 days;
    uint64 internal constant AUTO_RELEASE_WINDOW = 3 days;
    bytes32 internal constant ID = keccak256("v2a-order-1");

    function setUp() public {
        (buyer, buyerKey) = makeAddrAndKey("v2a-buyer");
        (provider, providerKey) = makeAddrAndKey("v2a-provider");
        usdc = new MockUSDC3009();
        escrow = new AgoreumEscrowV2(
            admin, admin, feeRecipient, FEE_BPS, address(usdc), 250e6, 25_000e6
        );
        usdc.mint(buyer, 1_000e6);
        // The buyer never approves the escrow and never sends a transaction.
    }

    // ------------------------------------------------------------ helpers

    function _funding(bytes32 id) internal view returns (AgoreumEscrowV2.Funding memory f) {
        f = AgoreumEscrowV2.Funding({
            escrowId: id,
            buyer: buyer,
            provider: provider,
            token: address(usdc),
            amount: AMOUNT,
            deliveryWindow: DELIVERY_WINDOW,
            autoReleaseWindow: AUTO_RELEASE_WINDOW,
            evaluator: address(0),
            validAfter: 0,
            validBefore: block.timestamp + 1 hours
        });
    }

    function _nonce(AgoreumEscrowV2 target, AgoreumEscrowV2.Funding memory f)
        internal
        view
        returns (bytes32)
    {
        return target.fundingNonce(
            f.escrowId,
            f.provider,
            f.token,
            f.amount,
            f.deliveryWindow,
            f.autoReleaseWindow,
            f.evaluator
        );
    }

    /// The buyer's signature over USDC's ReceiveWithAuthorization, as a wallet makes it.
    function _authorize(
        uint256 key,
        address from,
        address to,
        AgoreumEscrowV2.Funding memory f,
        bytes32 nonce
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                usdc.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(),
                from,
                to,
                f.amount,
                f.validAfter,
                f.validBefore,
                nonce
            )
        );
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signed(AgoreumEscrowV2.Funding memory f) internal view returns (bytes memory) {
        return _authorize(buyerKey, buyer, address(escrow), f, _nonce(escrow, f));
    }

    function _send(AgoreumEscrowV2.Funding memory f, bytes memory sig) internal {
        vm.prank(relayer);
        escrow.createEscrowWithAuthorization(f, sig);
    }

    function _assertNothingHappened(AgoreumEscrowV2.Funding memory f) internal view {
        assertEq(
            uint8(escrow.getEscrow(f.escrowId).status),
            uint8(AgoreumEscrowV2.Status.None),
            "an escrow exists"
        );
        assertEq(usdc.balanceOf(buyer), 1_000e6, "the buyer paid");
        assertEq(escrow.totalLocked(address(usdc)), 0, "capacity was taken");
    }

    // ------------------------------------------------------------ the admission

    function test_one_signature_funds_the_escrow_and_the_signer_is_the_buyer() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        bytes memory sig = _signed(f);
        vm.expectEmit(true, true, true, true, address(escrow));
        emit AgoreumEscrowV2.EscrowCreated(
            ID,
            buyer,
            provider,
            address(usdc),
            AMOUNT,
            FEE_BPS,
            uint64(block.timestamp) + DELIVERY_WINDOW,
            uint64(block.timestamp) + DELIVERY_WINDOW + AUTO_RELEASE_WINDOW,
            address(0),
            5_000
        );
        _send(f, sig);

        AgoreumEscrowV2.Escrow memory e = escrow.getEscrow(ID);
        assertEq(e.buyer, buyer, "the buyer is not the signer");
        assertEq(e.provider, provider);
        assertEq(e.amount, AMOUNT);
        assertEq(uint8(e.status), uint8(AgoreumEscrowV2.Status.Funded));
        assertEq(usdc.balanceOf(address(escrow)), AMOUNT);
        assertEq(usdc.balanceOf(buyer), 1_000e6 - AMOUNT);
        assertEq(usdc.balanceOf(relayer), 0, "the relayer paid or received money");
        assertEq(escrow.totalLocked(address(usdc)), AMOUNT);
        assertTrue(
            usdc.authorizationState(buyer, _nonce(escrow, f)), "the authorization was not spent"
        );
    }

    function test_a_signature_funded_escrow_refunds_the_signer_not_the_relayer() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        _send(f, _signed(f));
        vm.prank(provider);
        escrow.refund(ID);
        assertEq(usdc.balanceOf(buyer), 1_000e6, "the refund did not reach the buyer");
        assertEq(usdc.balanceOf(relayer), 0);
    }

    function test_a_signature_funded_escrow_releases_to_the_provider() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        _send(f, _signed(f));
        vm.prank(buyer);
        escrow.release(ID);
        uint256 fee = (AMOUNT * FEE_BPS) / 10_000;
        assertEq(usdc.balanceOf(provider), AMOUNT - fee);
        assertEq(escrow.totalLocked(address(usdc)), 0);
    }

    function test_the_buyer_can_also_send_it_themselves() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        bytes memory sig = _signed(f);
        vm.prank(buyer);
        escrow.createEscrowWithAuthorization(f, sig);
        assertEq(escrow.getEscrow(ID).buyer, buyer);
    }

    function test_a_smart_wallet_buyer_funds_with_an_erc1271_signature() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("v2a-wallet-owner");
        Mock1271Wallet wallet = new Mock1271Wallet(owner);
        usdc.mint(address(wallet), AMOUNT);
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        f.buyer = address(wallet);
        _send(f, _authorize(ownerKey, address(wallet), address(escrow), f, _nonce(escrow, f)));
        assertEq(escrow.getEscrow(ID).buyer, address(wallet));
        assertEq(usdc.balanceOf(address(wallet)), 0);

        // And the refusal beside it: the same wallet, signed by someone else.
        (, uint256 strangerKey) = makeAddrAndKey("v2a-not-the-owner");
        AgoreumEscrowV2.Funding memory g = _funding(keccak256("v2a-order-2"));
        g.buyer = address(wallet);
        usdc.mint(address(wallet), AMOUNT);
        bytes memory forged =
            _authorize(strangerKey, address(wallet), address(escrow), g, _nonce(escrow, g));
        vm.expectRevert("FiatTokenV2: invalid signature");
        _send(g, forged);
    }

    // ------------------------------------------------------------ the terms are the signature

    function test_a_relayer_that_changes_any_term_sends_a_signature_usdc_refuses() public {
        AgoreumEscrowV2.Funding memory signedFor = _funding(ID);
        bytes memory sig = _signed(signedFor);
        address other = makeAddr("v2a-other");

        AgoreumEscrowV2.Funding[7] memory changed;
        for (uint256 i = 0; i < 7; i++) {
            changed[i] = _funding(ID);
        }
        changed[0].escrowId = keccak256("v2a-another-order");
        changed[1].provider = other;
        changed[2].amount = AMOUNT - 1;
        changed[3].deliveryWindow = DELIVERY_WINDOW + 1;
        changed[4].autoReleaseWindow = AUTO_RELEASE_WINDOW + 1;
        changed[5].evaluator = other;
        changed[6].validBefore = signedFor.validBefore + 1;
        for (uint256 i = 0; i < 7; i++) {
            vm.expectRevert("FiatTokenV2: invalid signature");
            _send(changed[i], sig);
            _assertNothingHappened(changed[i]);
        }

        // Another buyer named with this buyer's signature: refused too.
        AgoreumEscrowV2.Funding memory asSomeoneElse = _funding(ID);
        asSomeoneElse.buyer = other;
        usdc.mint(other, AMOUNT);
        vm.expectRevert("FiatTokenV2: invalid signature");
        _send(asSomeoneElse, sig);

        // The unchanged terms still fund: the signature was good all along.
        _send(signedFor, sig);
        assertEq(escrow.getEscrow(ID).buyer, buyer);
    }

    function test_a_signature_for_another_escrow_contract_funds_nothing_here() public {
        AgoreumEscrowV2 elsewhere = new AgoreumEscrowV2(
            admin, admin, feeRecipient, FEE_BPS, address(usdc), 250e6, 25_000e6
        );
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        assertTrue(
            _nonce(elsewhere, f) != _nonce(escrow, f), "the nonce is not bound to the contract"
        );
        bytes memory forElsewhere =
            _authorize(buyerKey, buyer, address(elsewhere), f, _nonce(elsewhere, f));
        vm.expectRevert("FiatTokenV2: invalid signature");
        _send(f, forElsewhere);
        _assertNothingHappened(f);
    }

    function test_a_signature_funds_once() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        bytes memory sig = _signed(f);
        _send(f, sig);
        vm.expectRevert(abi.encodeWithSelector(AgoreumEscrowV2.EscrowAlreadyExists.selector, ID));
        _send(f, sig);
        assertEq(usdc.balanceOf(buyer), 1_000e6 - AMOUNT, "the buyer paid twice");
    }

    function test_the_authorization_window_is_enforced_both_ways() public {
        AgoreumEscrowV2.Funding memory early = _funding(ID);
        early.validAfter = block.timestamp + 10 minutes;
        early.validBefore = block.timestamp + 1 hours;
        bytes memory sig = _signed(early);
        vm.expectRevert("FiatTokenV2: authorization is not yet valid");
        _send(early, sig);
        _assertNothingHappened(early);
        vm.warp(block.timestamp + 11 minutes);
        _send(early, sig);
        assertEq(escrow.getEscrow(ID).buyer, buyer);

        AgoreumEscrowV2.Funding memory late = _funding(keccak256("v2a-order-late"));
        bytes memory lateSig = _signed(late);
        vm.warp(late.validBefore);
        vm.expectRevert("FiatTokenV2: authorization is expired");
        _send(late, lateSig);
        assertEq(uint8(escrow.getEscrow(late.escrowId).status), uint8(AgoreumEscrowV2.Status.None));
        assertEq(usdc.balanceOf(buyer), 1_000e6 - AMOUNT, "the expired authorization moved money");
    }

    // ------------------------------------------------------------ every rule of createEscrow still applies

    function test_a_pause_refuses_it_and_leaves_the_authorization_unspent() public {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        bytes memory sig = _signed(f);
        vm.prank(admin);
        escrow.pause();
        vm.expectRevert();
        _send(f, sig);
        _assertNothingHappened(f);
        assertFalse(
            usdc.authorizationState(buyer, _nonce(escrow, f)),
            "a refused funding spent the authorization"
        );
        vm.prank(admin);
        escrow.unpause();
        _send(f, sig);
        assertEq(escrow.getEscrow(ID).buyer, buyer);
    }

    function test_the_address_rules_apply_to_the_signer() public {
        // Each signature is made before expectRevert, which applies to the next call.
        AgoreumEscrowV2.Funding memory selfDeal = _funding(ID);
        selfDeal.provider = buyer;
        bytes memory selfDealSig = _signed(selfDeal);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        _send(selfDeal, selfDealSig);

        AgoreumEscrowV2.Funding memory ownEvaluator = _funding(ID);
        ownEvaluator.evaluator = buyer;
        bytes memory ownEvaluatorSig = _signed(ownEvaluator);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        _send(ownEvaluator, ownEvaluatorSig);

        AgoreumEscrowV2.Funding memory nobody = _funding(ID);
        nobody.buyer = address(0);
        bytes memory nobodySig = _signed(nobody);
        vm.expectRevert(AgoreumEscrowV2.InvalidAddress.selector);
        _send(nobody, nobodySig);

        AgoreumEscrowV2.Funding memory named = _funding(ID);
        named.evaluator = evaluator;
        _send(named, _signed(named));
        assertEq(escrow.getEscrow(ID).evaluator, evaluator);
    }

    function test_the_caps_apply() public {
        AgoreumEscrowV2.Funding memory tooBig = _funding(ID);
        tooBig.amount = 250e6 + 1;
        bytes memory sig = _signed(tooBig);
        vm.expectRevert();
        _send(tooBig, sig);
        _assertNothingHappened(tooBig);

        AgoreumEscrowV2.Funding memory atCap = _funding(ID);
        atCap.amount = 250e6;
        _send(atCap, _signed(atCap));
        assertEq(escrow.totalLocked(address(usdc)), 250e6);
    }

    function test_the_nonce_is_the_documented_hash_so_clients_can_compute_it() public view {
        AgoreumEscrowV2.Funding memory f = _funding(ID);
        bytes32 expected = keccak256(
            abi.encode(
                keccak256(
                    "Funding(bytes32 escrowId,address provider,address token,uint256 amount,uint64 deliveryWindow,uint64 autoReleaseWindow,address evaluator)"
                ),
                address(escrow),
                f.escrowId,
                f.provider,
                f.token,
                f.amount,
                f.deliveryWindow,
                f.autoReleaseWindow,
                f.evaluator
            )
        );
        assertEq(_nonce(escrow, f), expected);
    }
}
