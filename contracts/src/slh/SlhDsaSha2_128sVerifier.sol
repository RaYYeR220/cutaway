// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaSha2_128s} from "./SlhDsaSha2_128s.sol";

/// @title SLH-DSA-SHA2-128s verifier
/// @notice Stand-alone deployment of the SlhDsaSha2_128s library, for contracts that would
///         rather call a shared verifier than link the library themselves. Stateless, so one
///         deployment per chain is enough.
contract SlhDsaSha2_128sVerifier {
    /// @notice FIPS 205 parameter set this verifier accepts.
    string public constant PARAM_SET = "SLH-DSA-SHA2-128s";

    /// @notice Pure SLH-DSA.Verify with an empty context string.
    /// @param pk 32-byte public key, PK.seed || PK.root.
    /// @param message The signed message.
    /// @param sig 7,856-byte signature.
    /// @return True only for a valid signature; malformed input returns false.
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig) external view returns (bool) {
        return SlhDsaSha2_128s.verify(pk, message, sig);
    }

    /// @notice Pure SLH-DSA.Verify with an application context string of at most 255 bytes.
    function verifyWithContext(bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SlhDsaSha2_128s.verifyWithContext(pk, ctx, message, sig);
    }
}
