// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {QorePrecompiles} from "../lib/QorePrecompiles.sol";

/// @title MlDsa87AccountFamily
/// @notice The ML-DSA-87 key a QoreChain account registered on chain, as signed by the QoreX wallet.
/// @dev key = the 20-byte account address. The public key is read live with pqcKeyStatus on every
///      check, so an on-chain key rotation is followed automatically. Only a key registered with a
///      proof of possession counts. QoreX `signArbitrary` signs
///      "qorechain-msg-v1|" + chainId + "|" + data, so the same prefix is added here before pqcVerify.
contract MlDsa87AccountFamily is ISignatureFamily {
    bytes32 public constant ALGORITHM = keccak256("ML-DSA-87");

    /// @notice Native chain id the wallet binds into every message, e.g. "qorechain-diana".
    string public chainIdString;
    bytes private prefix;

    constructor(string memory chainId_) {
        chainIdString = chainId_;
        prefix = abi.encodePacked("qorechain-msg-v1|", chainId_, "|");
    }

    function algorithm() external pure returns (bytes32) {
        return ALGORITHM;
    }

    function name() external pure returns (string memory) {
        return "ML-DSA-87 account key (QoreX)";
    }

    function assumption() external pure returns (string memory) {
        return "lattice";
    }

    /// @notice The exact bytes the wallet signs for `message`.
    function signedBytes(bytes calldata message) external view returns (bytes memory) {
        return bytes.concat(prefix, message);
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external view returns (bool) {
        if (key.length != 20) return false;
        address account = address(bytes20(key));
        (bool usable, bytes memory pubkey) = QorePrecompiles.provenMlDsaKey(account);
        if (!usable) return false;
        return QorePrecompiles.mlDsaVerify(pubkey, sig, bytes.concat(prefix, message));
    }
}
