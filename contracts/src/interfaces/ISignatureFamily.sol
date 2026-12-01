// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ISignatureFamily
/// @notice One signature algorithm, packaged so a vault can depend on it and later drop it.
/// @dev Every family declares the algorithm it relies on. The BreakRegistry tracks a public
///      proof-of-break canary per algorithm; when one dies, every vault stops counting
///      signatures from every family that declares that algorithm.
interface ISignatureFamily {
    /// @notice Stable identifier of the underlying algorithm, e.g. keccak256("ML-DSA-87").
    function algorithm() external view returns (bytes32);

    /// @notice Human-readable name shown in apps and events.
    function name() external view returns (string memory);

    /// @notice Hardness assumption the algorithm rests on: "lattice", "hash" or "curve".
    function assumption() external view returns (string memory);

    /// @notice Whether `key` may be bound to a vault now: well formed and, where the family
    ///         depends on chain state, currently valid there. Checked when a vault is created
    ///         and when a policy is proposed, not on every signature.
    /// @dev Implementations return false for anything they do not accept; they never revert on input.
    function checkKey(bytes calldata key) external view returns (bool);

    /// @notice Checks `sig` over `message` for the family-specific `key`.
    /// @dev Not `view`: some families reach the Native lane through the cross-VM bridge,
    ///      which only accepts plain CALLs. Implementations return false for a bad signature,
    ///      a malformed key or an unavailable dependency; they never revert on input.
    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external returns (bool);
}
