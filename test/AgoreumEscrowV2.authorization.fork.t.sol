// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {ForkPin} from "./mocks/ForkPin.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";
import {Mock1271Wallet} from "./AgoreumEscrowV2.authorization.t.sol";

interface IFiatTokenV22 {
    function masterMinter() external view returns (address);
    function configureMinter(address minter, uint256 allowance) external returns (bool);
    function mint(address to, uint256 amount) external returns (bool);
    function DOMAIN_SEPARATOR() external view returns (bytes32);
    function RECEIVE_WITH_AUTHORIZATION_TYPEHASH() external view returns (bytes32);
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool);
}

/// @notice createEscrowWithAuthorization against the real USDC on Base (FiatToken
///         v2.2), not the mock: the `bytes signature` form of receiveWithAuthorization
///         exists, accepts an EOA's and an ERC-1271 wallet's signature, and refuses a
///         changed term. Read-only fork; nothing is sent to the real chain.
/// @dev Skips (reported as SKIP, never PASS) without BASE_MAINNET_RPC_URL or
///      ALCHEMY_BASE_URL_MAINNET; CI asserts the exact pass count.
contract EscrowV2AuthorizationForkTest is Test {
    address internal constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

    AgoreumEscrowV2 internal escrow;
    IFiatTokenV22 internal usdc = IFiatTokenV22(USDC);
    address internal admin = makeAddr("v2af-admin");
    address internal feeRecipient = makeAddr("v2af-fee-recipient");
    address internal relayer = makeAddr("v2af-relayer");
    address internal provider = makeAddr("v2af-provider");
    address internal buyer;
    uint256 internal buyerKey;
    bool internal active;

    uint256 internal constant AMOUNT = 25e6;
    bytes32 internal constant ID = keccak256("v2af-order-1");

    function setUp() public {
        string memory url = vm.envOr("BASE_MAINNET_RPC_URL", string(""));
        if (bytes(url).length == 0) {
            url = vm.envOr("ALCHEMY_BASE_URL_MAINNET", string(""));
        }
        if (bytes(url).length == 0) return;
        if (!ForkPin.select(url)) revert("configured fork RPC unavailable");
        active = true;

        (buyer, buyerKey) = makeAddrAndKey("v2af-buyer");
        escrow = new AgoreumEscrowV2(admin, admin, feeRecipient, 250, USDC, 250e6, 25_000e6);
        _mint(buyer, 100e6);
    }

    modifier onFork() {
        vm.skip(!active);
        _;
    }

    function _mint(address to, uint256 amount) internal {
        vm.prank(usdc.masterMinter());
        usdc.configureMinter(address(this), type(uint256).max);
        usdc.mint(to, amount);
    }

    function _funding(bytes32 id, address from)
        internal
        view
        returns (AgoreumEscrowV2.Funding memory)
    {
        return AgoreumEscrowV2.Funding({
            escrowId: id,
            buyer: from,
            provider: provider,
            token: USDC,
            amount: AMOUNT,
            deliveryWindow: 3 days,
            autoReleaseWindow: 3 days,
            evaluator: address(0),
            validAfter: 0,
            validBefore: block.timestamp + 1 hours
        });
    }

    function _nonce(AgoreumEscrowV2.Funding memory f) internal view returns (bytes32) {
        return escrow.fundingNonce(
            f.escrowId,
            f.provider,
            f.token,
            f.amount,
            f.deliveryWindow,
            f.autoReleaseWindow,
            f.evaluator
        );
    }

    function _authorize(uint256 signerSeed, AgoreumEscrowV2.Funding memory f)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                usdc.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(),
                f.buyer,
                address(escrow),
                f.amount,
                f.validAfter,
                f.validBefore,
                _nonce(f)
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            signerSeed, keccak256(abi.encodePacked("\x19\x01", usdc.DOMAIN_SEPARATOR(), structHash))
        );
        return abi.encodePacked(r, s, v);
    }

    function test_fork_real_usdc_funds_an_escrow_from_one_signature() public onFork {
        AgoreumEscrowV2.Funding memory f = _funding(ID, buyer);
        bytes memory sig = _authorize(buyerKey, f);
        vm.prank(relayer);
        escrow.createEscrowWithAuthorization(f, sig);

        assertEq(escrow.getEscrow(ID).buyer, buyer);
        assertEq(IERC20(USDC).balanceOf(address(escrow)), AMOUNT);
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6 - AMOUNT);
        assertEq(IERC20(USDC).balanceOf(relayer), 0);
        assertTrue(usdc.authorizationState(buyer, _nonce(f)));
    }

    function test_fork_real_usdc_refuses_a_changed_amount() public onFork {
        AgoreumEscrowV2.Funding memory f = _funding(ID, buyer);
        bytes memory sig = _authorize(buyerKey, f);
        f.amount = AMOUNT + 1;
        vm.prank(relayer);
        vm.expectRevert();
        escrow.createEscrowWithAuthorization(f, sig);
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6);
        assertEq(uint8(escrow.getEscrow(ID).status), uint8(AgoreumEscrowV2.Status.None));
    }

    function test_fork_real_usdc_accepts_a_smart_wallet_signature() public onFork {
        (address owner, uint256 ownerKey) = makeAddrAndKey("v2af-wallet-owner");
        Mock1271Wallet wallet = new Mock1271Wallet(owner);
        _mint(address(wallet), AMOUNT);
        AgoreumEscrowV2.Funding memory f = _funding(ID, address(wallet));
        bytes memory sig = _authorize(ownerKey, f);
        vm.prank(relayer);
        escrow.createEscrowWithAuthorization(f, sig);
        assertEq(escrow.getEscrow(ID).buyer, address(wallet));
        assertEq(IERC20(USDC).balanceOf(address(wallet)), 0);
    }

    function test_fork_a_paused_escrow_leaves_the_real_authorization_unspent() public onFork {
        AgoreumEscrowV2.Funding memory f = _funding(ID, buyer);
        bytes memory sig = _authorize(buyerKey, f);
        vm.prank(admin);
        escrow.pause();
        vm.prank(relayer);
        vm.expectRevert();
        escrow.createEscrowWithAuthorization(f, sig);
        assertFalse(
            usdc.authorizationState(buyer, _nonce(f)), "a refused funding spent the authorization"
        );
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6);
    }
}
