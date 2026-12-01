// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev Stand-ins for QoreChain's precompiles in the local EVM, which has none.
///      Signatures here are a deterministic toy scheme: the first 32 bytes must equal
///      keccak256(tag, key, message) and the length must match the real scheme. That is enough to
///      test authorisation logic and exact message construction; real ML-DSA-87 and SLH-DSA checks
///      run against the chain (scripts/) and against official test vectors (test/slh).
library ToySig {
    function mlDsa(bytes memory pk, bytes memory message) internal pure returns (bytes memory sig) {
        sig = new bytes(4627);
        bytes32 h = keccak256(abi.encodePacked("toy-ml-dsa-87", pk, message));
        assembly {
            mstore(add(sig, 32), h)
        }
    }

    function slh(bytes memory pk, bytes memory message, uint256 sigLen) internal pure returns (bytes memory sig) {
        sig = new bytes(sigLen);
        bytes32 h = keccak256(abi.encodePacked("toy-slh-dsa", pk, message));
        assembly {
            mstore(add(sig, 32), h)
        }
    }

    function isValidSlh(bytes memory pk, bytes memory message, bytes memory sig) internal pure returns (bool) {
        if (sig.length < 32) return false;
        bytes32 h;
        assembly {
            h := mload(add(sig, 32))
        }
        return h == keccak256(abi.encodePacked("toy-slh-dsa", pk, message));
    }
}

/// @dev Etched at 0x…0a01. pqcVerify(bytes pubkey, bytes signature, bytes message) returns (bool).
contract MockPqcVerify {
    fallback(bytes calldata input) external returns (bytes memory) {
        require(bytes4(input[:4]) == 0xf52bde0a, "selector");
        (bytes memory pk, bytes memory sig, bytes memory message) = abi.decode(input[4:], (bytes, bytes, bytes));
        if (pk.length != 2592 || sig.length != 4627) return abi.encode(false);
        bytes32 h;
        assembly {
            h := mload(add(sig, 32))
        }
        return abi.encode(h == keccak256(abi.encodePacked("toy-ml-dsa-87", pk, message)));
    }
}

/// @dev Etched at 0x…0a02. pqcKeyStatus(address) returns (bool, uint8, bytes, bool).
contract MockPqcKeyStatus {
    struct Entry {
        bool registered;
        uint8 alg;
        bytes pubkey;
        bool proven;
    }

    mapping(address => Entry) internal entries;

    function set(address account, bool registered, uint8 alg, bytes calldata pubkey, bool proven) external {
        entries[account] = Entry(registered, alg, pubkey, proven);
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        require(bytes4(input[:4]) == 0x850dfe51, "selector");
        address account = abi.decode(input[4:], (address));
        Entry storage e = entries[account];
        return abi.encode(e.registered, e.alg, e.pubkey, e.proven);
    }
}

/// @dev Etched at 0x…0901. Replies are registered per (target, payload) by the test; unknown calls
///      are refused like a non-allowlisted target. Calls are logged for assertions.
contract MockCrossVmBridge {
    mapping(bytes32 => bytes) internal replies;
    mapping(bytes32 => bool) internal known;
    bool public refuseAll;
    string[] public targets;
    bytes[] public payloads;

    function setReply(string calldata target, bytes calldata payload, bytes calldata reply) external {
        bytes32 k = keccak256(abi.encode(target, payload));
        replies[k] = reply;
        known[k] = true;
    }

    function setRefuseAll(bool v) external {
        refuseAll = v;
    }

    function callCount() external view returns (uint256) {
        return payloads.length;
    }

    function executeCrossVMCall(uint8 targetVM, string calldata target, bytes calldata payload)
        external
        returns (bytes memory)
    {
        require(targetVM == 1, "vm");
        require(!refuseAll, "cross-VM bridge call refused");
        targets.push(target);
        payloads.push(payload);
        bytes32 k = keccak256(abi.encode(target, payload));
        if (known[k]) return replies[k];
        // A receipt-style target accepts any note.
        if (bytes(target).length > 0 && keccak256(bytes(target)) == keccak256("qor1receipts")) return bytes("{}");
        revert("cross-VM bridge call refused: target not allowlisted");
    }
}
