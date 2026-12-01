// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title QorePrecompiles
/// @notice Fail-closed wrappers around QoreChain's post-quantum and cross-VM precompiles.
/// @dev On QoreChain a call to an inactive precompile succeeds and returns empty data, so every
///      wrapper checks the length of what came back before trusting it. Addresses are written in
///      lower case on purpose (mixed case fails the checksum rule).
library QorePrecompiles {
    /// pqcVerify(bytes pubkey, bytes signature, bytes message) returns (bool) — ML-DSA-87, pure, empty context.
    address internal constant PQC_VERIFY = 0x0000000000000000000000000000000000000a01;
    /// pqcKeyStatus(address) returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)
    address internal constant PQC_KEY_STATUS = 0x0000000000000000000000000000000000000a02;
    /// executeCrossVMCall(uint8 targetVM, string targetContract, bytes payload) returns (bytes reply)
    address internal constant CROSS_VM_BRIDGE = 0x0000000000000000000000000000000000000901;

    uint8 internal constant ALG_ML_DSA_87 = 1;
    uint256 internal constant ML_DSA_87_PK_LEN = 2592;
    uint256 internal constant ML_DSA_87_SIG_LEN = 4627;
    /// Precompile input cap on QoreChain (GET /qorechain/pqc/v1/evm_limits).
    uint256 internal constant PRECOMPILE_INPUT_MAX = 16384;

    uint8 internal constant VM_NATIVE = 1;

    /// @notice ML-DSA-87 verification through the chain's own verifier. False on any anomaly.
    function mlDsaVerify(bytes memory pubkey, bytes memory sig, bytes memory message) internal view returns (bool) {
        if (pubkey.length != ML_DSA_87_PK_LEN || sig.length != ML_DSA_87_SIG_LEN) return false;
        bytes memory input = abi.encodeWithSelector(0xf52bde0a, pubkey, sig, message);
        if (input.length > PRECOMPILE_INPUT_MAX) return false;
        (bool ok, bytes memory ret) = PQC_VERIFY.staticcall(input);
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }

    /// @notice Reads the ML-DSA-87 key registered for `account`, if it is usable for authorisation:
    ///         registered, algorithm 1, full length and proven by a proof of possession.
    function provenMlDsaKey(address account) internal view returns (bool usable, bytes memory pubkey) {
        (bool ok, bytes memory ret) = PQC_KEY_STATUS.staticcall(abi.encodeWithSelector(0x850dfe51, account));
        // (bool, uint8, offset, bool) head is 128 bytes; an active precompile returns more.
        if (!ok || ret.length < 128) return (false, pubkey);
        bool registered;
        uint8 algorithmId;
        bool possessionProven;
        (registered, algorithmId, pubkey, possessionProven) = abi.decode(ret, (bool, uint8, bytes, bool));
        usable = registered && algorithmId == ALG_ML_DSA_87 && possessionProven && pubkey.length == ML_DSA_87_PK_LEN;
        if (!usable) pubkey = "";
    }

    /// @notice Calls a Native (CosmWasm) contract through the bridge. Never reverts.
    /// @return ok true when the bridge answered and the reply was decoded.
    function callNative(string memory target, bytes memory payload) internal returns (bool ok, bytes memory reply) {
        bytes memory ret;
        (ok, ret) = CROSS_VM_BRIDGE.call(
            abi.encodeWithSignature("executeCrossVMCall(uint8,string,bytes)", VM_NATIVE, target, payload)
        );
        // Reply is abi.encode(bytes): offset word + length word at minimum.
        if (!ok || ret.length < 64 || uint256(bytes32(ret)) != 32) return (false, reply);
        reply = abi.decode(ret, (bytes));
    }
}
