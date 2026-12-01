// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {SlhDsaSha2_128s} from "../slh/SlhDsaSha2_128s.sol";

/// @title SlhDsaSha2_128sFamily
/// @notice SLH-DSA-SHA2-128s (FIPS 205, NIST category 1), checked entirely inside the EVM with the
///         SHA-256 precompile. It depends on nothing but SHA-256 and works even when the Native lane
///         is unreachable. key = 32-byte public key (PK.seed || PK.root), sig = 7,856 bytes.
contract SlhDsaSha2_128sFamily is ISignatureFamily {
    bytes32 public constant ALGORITHM = keccak256("SLH-DSA-SHA2-128s");

    function algorithm() external pure returns (bytes32) {
        return ALGORITHM;
    }

    function name() external pure returns (string memory) {
        return "SLH-DSA-SHA2-128s";
    }

    function assumption() external pure returns (string memory) {
        return "hash";
    }

    function checkKey(bytes calldata key) external pure returns (bool) {
        return key.length == 32;
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external view returns (bool) {
        return SlhDsaSha2_128s.verify(key, message, sig);
    }
}
