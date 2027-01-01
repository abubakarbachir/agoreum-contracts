// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ForkPin} from "./mocks/ForkPin.sol";
import {AgoreumEscrowV2} from "../src/AgoreumEscrowV2.sol";

interface IMintableUSDC {
    function masterMinter() external view returns (address);
    function configureMinter(address minter, uint256 allowance) external returns (bool);
    function mint(address to, uint256 amount) external returns (bool);
}

/// @notice createEscrowFor against the real USDC on Base, not the mock. Read-only
///         fork; nothing is sent to the real chain.
/// @dev Skips (reported as SKIP, never PASS) without BASE_MAINNET_RPC_URL or
///      ALCHEMY_BASE_URL_MAINNET; CI asserts the exact pass count.
contract EscrowV2SpendingForkTest is Test {
    address internal constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

    AgoreumEscrowV2 internal escrow;
    address internal admin = makeAddr("v2sf-admin");
    address internal buyer = makeAddr("v2sf-buyer");
    address internal agent = makeAddr("v2sf-agent-key");
    address internal provider = makeAddr("v2sf-provider");
    bool internal active;

    uint256 internal constant AMOUNT = 25e6;
    bytes32 internal constant ID = keccak256("v2sf-order-1");

    function setUp() public {
        string memory url = vm.envOr("BASE_MAINNET_RPC_URL", string(""));
        if (bytes(url).length == 0) {
            url = vm.envOr("ALCHEMY_BASE_URL_MAINNET", string(""));
        }
        if (bytes(url).length == 0) return;
        if (!ForkPin.select(url)) revert("configured fork RPC unavailable");
        active = true;

        escrow = new AgoreumEscrowV2(
            admin, admin, makeAddr("v2sf-fee-recipient"), 250, USDC, 250e6, 25_000e6
        );
        vm.prank(IMintableUSDC(USDC).masterMinter());
        IMintableUSDC(USDC).configureMinter(address(this), type(uint256).max);
        IMintableUSDC(USDC).mint(buyer, 100e6);
        vm.startPrank(buyer);
        IERC20(USDC).approve(address(escrow), 40e6);
        escrow.approveSpending(agent, USDC, 40e6, 30e6, uint64(block.timestamp + 1 days));
        vm.stopPrank();
    }

    modifier onFork() {
        vm.skip(!active);
        _;
    }

    function _open(bytes32 id, uint256 amount) internal {
        vm.prank(agent);
        escrow.createEscrowFor(buyer, id, provider, USDC, amount, 1 days, 3 days);
    }

    function test_fork_real_usdc_leaves_the_buyers_wallet_and_comes_back_to_it() public onFork {
        _open(ID, AMOUNT);
        assertEq(escrow.getEscrow(ID).buyer, buyer);
        assertEq(IERC20(USDC).balanceOf(address(escrow)), AMOUNT);
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6 - AMOUNT);
        assertEq(IERC20(USDC).balanceOf(agent), 0);
        vm.prank(provider);
        escrow.refund(ID);
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6);
    }

    function test_fork_real_usdc_stops_at_the_limit() public onFork {
        _open(ID, AMOUNT);
        vm.expectRevert(
            abi.encodeWithSelector(AgoreumEscrowV2.SpendingAboveLimit.selector, 15e6 + 1, 15e6)
        );
        _open("over", 15e6 + 1);
        _open("rest", 15e6);
        assertEq(IERC20(USDC).balanceOf(buyer), 60e6);
    }

    function test_fork_real_usdc_stops_when_the_allowance_is_taken_back() public onFork {
        vm.prank(buyer);
        IERC20(USDC).approve(address(escrow), 0);
        vm.expectRevert("ERC20: transfer amount exceeds allowance");
        _open(ID, AMOUNT);
        assertEq(IERC20(USDC).balanceOf(buyer), 100e6);
        assertEq(escrow.spendingOf(buyer, agent, USDC).left, 40e6);
    }
}
