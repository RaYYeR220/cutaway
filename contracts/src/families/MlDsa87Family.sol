// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {QorePrecompiles} from "../lib/QorePrecompiles.sol";

/// @title MlDsa87Family
/// @notice ML-DSA-87 (FIPS 204) over raw message bytes, checked by QoreChain's pqcVerify precompile.
/// @dev key = the 2,592-byte public key. Used for public canaries, where the key belongs to nobody.
contract MlDsa87Family is ISignatureFamily {
    bytes32 public constant ALGORITHM = keccak256("ML-DSA-87");

    function algorithm() external pure returns (bytes32) {
        return ALGORITHM;
    }

    function name() external pure returns (string memory) {
        return "ML-DSA-87";
    }

    function assumption() external pure returns (string memory) {
        return "lattice";
    }

    function checkKey(bytes calldata key) external pure returns (bool) {
        return key.length == QorePrecompiles.ML_DSA_87_PK_LEN;
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external view returns (bool) {
        return QorePrecompiles.mlDsaVerify(key, sig, message);
    }
}
