// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IBreakRegistry
/// @notice What a vault needs to know: has a public break of this algorithm been proven on chain?
interface IBreakRegistry {
    /// @notice True once a valid forgery for the algorithm's canary key has been submitted.
    function isBroken(bytes32 algorithm) external view returns (bool);

    /// @notice Block and time of the proven break, zero while the canary lives.
    function brokenAt(bytes32 algorithm) external view returns (uint64 blockNumber, uint64 timestamp);
}
