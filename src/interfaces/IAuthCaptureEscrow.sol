// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @title IAuthCaptureEscrow
/// @notice The surface of Base's AuthCaptureEscrow singleton that AgoreumX402Operator uses.
///
/// @dev Mirrors `base/commerce-payments` `src/AuthCaptureEscrow.sol` v1.1, deployed at
///      0xf96815976523E00e65Be8f34cA5e64b4f41EB19c on Base Sepolia and Base mainnet with
///      identical runtime bytecode (keccak256 prefix 33558f6cb3473317, checked 2026-09-12).
///      The struct layout must match field for field and type for type: `getHash` ABI-encodes
///      it, and the ERC-3009 nonce the buyer signs is derived from that hash.
interface IAuthCaptureEscrow {
    struct PaymentInfo {
        address operator;
        address payer;
        address receiver;
        address token;
        uint120 maxAmount;
        uint48 preApprovalExpiry;
        uint48 authorizationExpiry;
        uint48 refundExpiry;
        uint16 minFeeBps;
        uint16 maxFeeBps;
        address feeReceiver;
        uint256 salt;
    }

    event PaymentAuthorized(
        bytes32 indexed paymentInfoHash,
        PaymentInfo paymentInfo,
        uint256 amount,
        address tokenCollector
    );
    event PaymentCaptured(
        bytes32 indexed paymentInfoHash, uint256 amount, uint256 feeAmount, address feeReceiver
    );
    event PaymentVoided(bytes32 indexed paymentInfoHash, uint256 amount);
    event PaymentReclaimed(bytes32 indexed paymentInfoHash, uint256 amount);

    function authorize(
        PaymentInfo calldata paymentInfo,
        uint256 amount,
        address tokenCollector,
        bytes calldata collectorData
    ) external;

    function capture(
        PaymentInfo calldata paymentInfo,
        uint256 amount,
        uint256 feeAmount,
        address feeReceiver
    ) external;

    function void(PaymentInfo calldata paymentInfo) external;

    function reclaim(PaymentInfo calldata paymentInfo) external;

    function getHash(PaymentInfo calldata paymentInfo) external view returns (bytes32);

    function getTokenStore(address operator) external view returns (address);

    function paymentState(bytes32 paymentInfoHash)
        external
        view
        returns (bool hasCollectedPayment, uint120 capturableAmount, uint120 refundableAmount);
}
