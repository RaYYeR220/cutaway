// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title QorePrecompiles
/// @notice Fail-closed wrappers around QoreChain's post-quantum and cross-VM precompiles.
/// @dev On QoreChain a call to an inactive precompile succeeds and returns empty data, so every
///      wrapper checks what came back before trusting it. Answers are parsed by hand with bounds
///      checks instead of abi.decode, so a malformed answer reads as "not usable" and never
///      reverts. Addresses are written in lower case on purpose (mixed case fails the checksum rule).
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
    /// Longest answer copied out of the key registry or the bridge. A longer one is refused
    /// without being copied, so an oversized answer cannot exhaust the caller's gas.
    uint256 internal constant RETURN_MAX = 16384;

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
    /// @dev Expects the canonical encoding of (bool, uint8, bytes, bool): four head words with the
    ///      bytes offset at 0x80, then the length word and the key. Any other shape, a dirty bool or
    ///      uint8, or a key that runs past the end of the answer counts as "not usable".
    function provenMlDsaKey(address account) internal view returns (bool usable, bytes memory pubkey) {
        (bool ok, bytes memory ret) = _staticCall(PQC_KEY_STATUS, abi.encodeWithSelector(0x850dfe51, account));
        if (!ok || ret.length < 0xa0) return (false, pubkey);
        uint256 registered;
        uint256 algorithmId;
        uint256 offset;
        uint256 possessionProven;
        uint256 len;
        assembly {
            registered := mload(add(ret, 0x20))
            algorithmId := mload(add(ret, 0x40))
            offset := mload(add(ret, 0x60))
            possessionProven := mload(add(ret, 0x80))
            len := mload(add(ret, 0xa0))
        }
        if (registered != 1 || algorithmId != ALG_ML_DSA_87 || offset != 0x80 || possessionProven != 1) {
            return (false, pubkey);
        }
        if (len != ML_DSA_87_PK_LEN || ret.length - 0xa0 < len) return (false, pubkey);
        pubkey = new bytes(len);
        assembly {
            mcopy(add(pubkey, 0x20), add(ret, 0xc0), len)
        }
        usable = true;
    }

    /// @notice Calls a Native (CosmWasm) contract through the bridge. Never reverts on the bridge's answer.
    /// @return ok true when the bridge answered with a well-formed abi.encode(bytes) reply.
    function callNative(string memory target, bytes memory payload) internal returns (bool ok, bytes memory reply) {
        bytes memory ret;
        (ok, ret) = _call(
            CROSS_VM_BRIDGE,
            abi.encodeWithSignature("executeCrossVMCall(uint8,string,bytes)", VM_NATIVE, target, payload)
        );
        // abi.encode(bytes): offset word (0x20), length word, then the data.
        if (!ok || ret.length < 64) return (false, reply);
        uint256 offset;
        uint256 len;
        assembly {
            offset := mload(add(ret, 0x20))
            len := mload(add(ret, 0x40))
        }
        if (offset != 32 || ret.length - 64 < len) return (false, reply);
        reply = new bytes(len);
        assembly {
            mcopy(add(reply, 0x20), add(ret, 0x60), len)
        }
    }

    function _staticCall(address target, bytes memory input) private view returns (bool, bytes memory) {
        bool ok;
        assembly {
            ok := staticcall(gas(), target, add(input, 0x20), mload(input), 0, 0)
        }
        return _answer(ok);
    }

    function _call(address target, bytes memory input) private returns (bool, bytes memory) {
        bool ok;
        assembly {
            ok := call(gas(), target, 0, add(input, 0x20), mload(input), 0, 0)
        }
        return _answer(ok);
    }

    /// @dev The answer of the call just made, copied only when the call succeeded and the answer
    ///      is at most RETURN_MAX bytes long.
    function _answer(bool ok) private pure returns (bool, bytes memory ret) {
        uint256 size;
        assembly {
            size := returndatasize()
        }
        if (!ok || size > RETURN_MAX) return (false, ret);
        ret = new bytes(size);
        assembly {
            returndatacopy(add(ret, 0x20), 0, size)
        }
        return (true, ret);
    }
}
