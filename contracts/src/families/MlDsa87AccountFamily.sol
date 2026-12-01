// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "../interfaces/ISignatureFamily.sol";
import {QorePrecompiles} from "../lib/QorePrecompiles.sol";

/// @title MlDsa87AccountFamily
/// @notice The ML-DSA-87 key of a QoreChain account, as signed by the QoreX wallet, pinned at the
///         moment it is bound to a vault.
/// @dev key = abi.encodePacked(address account, bytes32 keccak256(pubkey)), 52 bytes.
///      sig = pubkey (2,592 bytes) || ML-DSA-87 signature (4,627 bytes), packed, 7,219 bytes.
///
///      `verify` checks the signature against the pinned key only and never reads the chain's key
///      registry. Whoever holds the account key can rotate the account on chain, so following a
///      rotation would let a thief replace the owner's key in every vault with one stroke. A key
///      rotated on chain therefore changes nothing here; moving a vault to a new key is a policy
///      change like any other.
///
///      `checkKey` is where the registry counts: a key may be bound to a vault only while it is the
///      account's registered ML-DSA-87 key with a proof of possession.
///
///      QoreX `signArbitrary` signs "qorechain-msg-v1|" + chainId + "|" + data, so the same prefix
///      is added here before pqcVerify.
contract MlDsa87AccountFamily is ISignatureFamily {
    bytes32 public constant ALGORITHM = keccak256("ML-DSA-87");
    uint256 public constant KEY_LENGTH = 52;
    uint256 public constant SIG_LENGTH = QorePrecompiles.ML_DSA_87_PK_LEN + QorePrecompiles.ML_DSA_87_SIG_LEN;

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

    /// @notice True while the pinned key is the account's registered ML-DSA-87 key, proven by a
    ///         proof of possession.
    function checkKey(bytes calldata key) external view returns (bool) {
        if (key.length != KEY_LENGTH) return false;
        (bool usable, bytes memory pubkey) = QorePrecompiles.provenMlDsaKey(address(bytes20(key[:20])));
        return usable && keccak256(pubkey) == bytes32(key[20:]);
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external view returns (bool) {
        if (key.length != KEY_LENGTH || sig.length != SIG_LENGTH) return false;
        bytes calldata pubkey = sig[:QorePrecompiles.ML_DSA_87_PK_LEN];
        if (keccak256(pubkey) != bytes32(key[20:])) return false;
        return
            QorePrecompiles.mlDsaVerify(pubkey, sig[QorePrecompiles.ML_DSA_87_PK_LEN:], bytes.concat(prefix, message));
    }
}
