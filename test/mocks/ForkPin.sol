// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Vm} from "forge-std/Vm.sol";

/// @notice Fork at the block CI pins, so Foundry's RPC cache answers repeat runs.
/// @dev Every fork test used to fork the chain's latest block. Nothing about a
///      latest-block fork can be cached, so each run fetched its state from the
///      provider again, and the fork, fuzz and invariant suites together were the
///      largest user of the platform's RPC allowance (October 2026: 37.4 million
///      compute units in sixteen days). With `FORK_BLOCK_NUMBER` set, the fork is
///      pinned and Foundry stores every response under ~/.foundry/cache/rpc,
///      which CI keeps between runs. Unset, a fork follows the latest block as
///      before, so a local run behaves exactly as it always did.
library ForkPin {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @return ok whether the fork was created and selected
    function select(string memory url) internal returns (bool ok) {
        uint256 pinned = VM.envOr("FORK_BLOCK_NUMBER", uint256(0));
        if (pinned == 0) {
            try VM.createSelectFork(url) returns (uint256) {
                return true;
            } catch {
                return false;
            }
        }
        try VM.createSelectFork(url, pinned) returns (uint256) {
            return true;
        } catch {
            return false;
        }
    }
}
