// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ICutawayFactory
/// @notice What a vault asks of the factory that created it.
interface ICutawayFactory {
    /// @notice True for the signature families vault keys may use. Fixed when the factory is deployed.
    function isAllowedFamily(address family) external view returns (bool);
}
