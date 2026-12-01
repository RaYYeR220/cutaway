// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title Secp256k1Family
/// @notice Classical ECDSA over secp256k1: keccak256(message) signed by the key behind an address.
/// @dev key = 20-byte address, sig = 65 bytes (r, s, v). Low-s is enforced by OpenZeppelin's ECDSA.
///      Shor's algorithm breaks this family; it is here so the curve has a public canary too.
contract Secp256k1Family is ISignatureFamily {
    bytes32 public constant ALGORITHM = keccak256("ECDSA-secp256k1");

    function algorithm() external pure returns (bytes32) {
        return ALGORITHM;
    }

    function name() external pure returns (string memory) {
        return "ECDSA secp256k1";
    }

    function assumption() external pure returns (string memory) {
        return "curve";
    }

    function checkKey(bytes calldata key) external pure returns (bool) {
        return key.length == 20 && bytes20(key) != bytes20(0);
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external pure returns (bool) {
        if (key.length != 20 || sig.length != 65) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(keccak256(message), sig);
        return err == ECDSA.RecoverError.NoError && recovered == address(bytes20(key));
    }
}
