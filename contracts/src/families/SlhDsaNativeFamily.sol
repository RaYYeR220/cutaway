// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {QorePrecompiles} from "../lib/QorePrecompiles.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";

/// @title SlhDsaNativeFamily
/// @notice SLH-DSA (FIPS 205, hash-based) checked by the Cutaway verifier contract on QoreChain's
///         Native (CosmWasm) lane, reached atomically through the cross-VM bridge.
/// @dev The larger parameter sets need SHA-512, which has no EVM precompile, so they are impractical
///      in Solidity; in the Native lane's wasm a SHA2-256s check costs about 125k gas (category 5),
///      against about 686k for SHA2-128s in the EVM (category 1). The verifier answers with
///      abi.encode(bytes32 MAGIC, bool valid); anything else counts as "not verified".
contract SlhDsaNativeFamily is ISignatureFamily {
    /// @notice Native verifier contract (qor1… address) on the bridge allowlist.
    string public verifier;
    /// @notice Parameter set name the verifier understands, e.g. "sha2-256s".
    string public paramSet;
    /// @notice Display name, e.g. "SLH-DSA-SHA2-256s".
    string private displayName;
    bytes32 private immutable ALGORITHM;
    bytes32 public immutable MAGIC;
    uint256 public immutable pkLength;
    uint256 public immutable sigLength;

    constructor(string memory verifier_, string memory paramSet_, string memory displayName_, uint256 pkLength_, uint256 sigLength_) {
        verifier = verifier_;
        paramSet = paramSet_;
        displayName = displayName_;
        ALGORITHM = keccak256(bytes(displayName_));
        MAGIC = sha256("cutaway.slh-verifier.v1");
        pkLength = pkLength_;
        sigLength = sigLength_;
    }

    function algorithm() external view returns (bytes32) {
        return ALGORITHM;
    }

    function name() external view returns (string memory) {
        return displayName;
    }

    function assumption() external pure returns (string memory) {
        return "hash";
    }

    function checkKey(bytes calldata key) external view returns (bool) {
        return key.length == pkLength;
    }

    /// @notice The JSON message the Native verifier receives for a check.
    function payloadFor(bytes calldata key, bytes calldata message, bytes calldata sig) public view returns (bytes memory) {
        return abi.encodePacked(
            '{"verify":{"param_set":"',
            paramSet,
            '","pk":"',
            Base64.encode(key),
            '","msg":"',
            Base64.encode(message),
            '","sig":"',
            Base64.encode(sig),
            '"}}'
        );
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external returns (bool) {
        if (key.length != pkLength || sig.length != sigLength) return false;
        (bool ok, bytes memory reply) = QorePrecompiles.callNative(verifier, payloadFor(key, message, sig));
        if (!ok || reply.length != 64) return false;
        bytes32 magic;
        uint256 valid;
        assembly {
            magic := mload(add(reply, 32))
            valid := mload(add(reply, 64))
        }
        return magic == MAGIC && valid == 1;
    }
}
