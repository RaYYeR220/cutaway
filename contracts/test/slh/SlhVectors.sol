// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

/// @dev One signature verification case from test/vectors.
struct SlhCase {
    string label;
    /// "internal" (M' given directly), "external" (ACVP, pure) or "pure" (noble).
    string signatureInterface;
    bool expected;
    bytes pk;
    bytes context;
    bytes message;
    bytes sig;
}

/// @dev Field layout of slh-dsa-sha2-128s-acvp.json (alphabetical, as the JSON decoder expects).
struct AcvpJsonCase {
    bytes context;
    bytes message;
    bytes pk;
    string reason;
    bytes signature;
    string signatureInterface;
    uint256 tcId;
    bool testPassed;
    uint256 tgId;
}

/// @dev Field layout of slh-dsa-sha2-128s-noble.json.
struct NobleJsonCase {
    bytes context;
    bytes message;
    string name;
    bytes pk;
    bytes signature;
    string signatureInterface;
}

/// @dev Reads the JSON vector files written by contracts/tools. Each file is parsed with a single
///      cheatcode call: the ACVP file is ~650 KB, and handing it to the parser once per field
///      would copy it into memory hundreds of times.
abstract contract SlhVectors is Test {
    string internal constant ACVP_FILE = "slh-dsa-sha2-128s-acvp.json";
    string internal constant NOBLE_FILE = "slh-dsa-sha2-128s-noble.json";

    string private constant ACVP_TYPE =
        "AcvpJsonCase(bytes context,bytes message,bytes pk,string reason,bytes signature,string signatureInterface,uint256 tcId,bool testPassed,uint256 tgId)";
    string private constant NOBLE_TYPE =
        "NobleJsonCase(bytes context,bytes message,string name,bytes pk,bytes signature,string signatureInterface)";

    function _acvpCases() internal view returns (SlhCase[] memory cases) {
        AcvpJsonCase[] memory raw =
            abi.decode(vm.parseJsonTypeArray(_readVectors(ACVP_FILE), ".cases", ACVP_TYPE), (AcvpJsonCase[]));
        cases = new SlhCase[](raw.length);
        for (uint256 i; i < raw.length; ++i) {
            AcvpJsonCase memory r = raw[i];
            cases[i] = SlhCase({
                label: string.concat("tcId ", vm.toString(r.tcId), " (", r.reason, ")"),
                signatureInterface: r.signatureInterface,
                expected: r.testPassed,
                pk: r.pk,
                context: r.context,
                message: r.message,
                sig: r.signature
            });
        }
    }

    function _nobleCases() internal view returns (SlhCase[] memory cases) {
        NobleJsonCase[] memory raw =
            abi.decode(vm.parseJsonTypeArray(_readVectors(NOBLE_FILE), ".cases", NOBLE_TYPE), (NobleJsonCase[]));
        cases = new SlhCase[](raw.length);
        for (uint256 i; i < raw.length; ++i) {
            NobleJsonCase memory r = raw[i];
            cases[i] = SlhCase({
                label: r.name,
                signatureInterface: r.signatureInterface,
                expected: true,
                pk: r.pk,
                context: r.context,
                message: r.message,
                sig: r.signature
            });
        }
    }

    /// @dev Finds a noble case by name.
    function _nobleCase(string memory name) internal view returns (SlhCase memory) {
        SlhCase[] memory cases = _nobleCases();
        for (uint256 i; i < cases.length; ++i) {
            if (keccak256(bytes(cases[i].label)) == keccak256(bytes(name))) return cases[i];
        }
        revert(string.concat("no vector named ", name));
    }

    function _readVectors(string memory file) internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/", file));
    }

    function _isInternal(SlhCase memory c) internal pure returns (bool) {
        return keccak256(bytes(c.signatureInterface)) == keccak256("internal");
    }

    /// @dev M' for the pure interface: 0x00 || len(ctx) || ctx || M.
    function _framed(bytes memory ctx, bytes memory message) internal pure returns (bytes memory) {
        return bytes.concat(bytes1(0x00), bytes1(uint8(ctx.length)), ctx, message);
    }
}
