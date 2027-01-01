// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice The part of ERC-3009 (transfer with authorization) the v2 escrow uses: the
///         receive form, which only the recipient can call, so nobody can take a
///         buyer's signature and move the money anywhere but into the escrow.
/// @dev The `bytes signature` overload is Circle's FiatToken v2.2 (USDC on Base). It
///      checks an ERC-1271 smart wallet's signature as well as an EOA's, so a smart
///      wallet can fund an escrow too.
interface IERC3009 {
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) external;

    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool);
}
