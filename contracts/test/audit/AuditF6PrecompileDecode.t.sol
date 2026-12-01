// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F6 (Low). QorePrecompiles promised fail-closed wrappers that "never revert", but both decoders
// trusted the precompile's ABI framing after a length check (abi.decode on the bridge reply and on the
// pqcKeyStatus answer). A malformed answer made BreakRegistry.claim revert in _mirror, so a proven
// break could not be recorded, and made the families revert instead of returning false.
// Fix: both answers are parsed by hand with bounds checks; anything malformed reads as "not usable".

import {AuditBase} from "./AuditBase.sol";
import {ToySig} from "../utils/Mocks.sol";
import {QorePrecompiles} from "../../src/lib/QorePrecompiles.sol";

/// @dev A bridge that "succeeds" with an abi.encode(bytes) header whose length word overruns the data.
contract MalformedBridge {
    fallback() external {
        assembly {
            mstore(0x00, 0x20)
            mstore(0x20, 1000)
            return(0x00, 0x40)
        }
    }
}

/// @dev A bridge that answers with far more data than any reply needs.
contract OversizedBridge {
    fallback() external {
        assembly {
            mstore(0x00, 0x20)
            mstore(0x20, 0x10000)
            return(0x00, 0x10040)
        }
    }
}

/// @dev A key-status precompile answering 128 bytes whose `bytes` offset points outside the reply.
contract MalformedKeyStatus {
    fallback() external {
        assembly {
            mstore(0x00, 1) // registered
            mstore(0x20, 1) // algorithm 1
            mstore(0x40, 0xffff) // offset of pubkey: out of range
            mstore(0x60, 1) // possessionProven
            return(0x00, 0x80)
        }
    }
}

/// @dev A key-status precompile whose length word claims a full key that is not there.
contract TruncatedKeyStatus {
    fallback() external {
        assembly {
            mstore(0x00, 1)
            mstore(0x20, 1)
            mstore(0x40, 0x80)
            mstore(0x60, 1)
            mstore(0x80, 2592)
            return(0x00, 0xa0)
        }
    }
}

contract AuditF6PrecompileDecodeTest is AuditBase {
    function test_BUG_F6a_malformedBridgeReplyBlocksProvenBreak() public {
        vm.etch(QorePrecompiles.CROSS_VM_BRIDGE, address(new MalformedBridge()).code);
        bytes memory m = registry.claimMessage(ALG_ML, address(this));
        bytes memory forgery = ToySig.mlDsa(canaryMl, m); // valid "forgery" in the toy scheme

        try registry.claim(ALG_ML, address(this), forgery) {} catch {}
        assertTrue(
            registry.isBroken(ALG_ML), "F6a: a valid proof of break was refused because the mirror reply was malformed"
        );
        assertFalse(registry.canary(ALG_ML).mirrored);
    }

    function test_BUG_F6a_oversizedBridgeReplyDoesNotBlockProvenBreak() public {
        vm.etch(QorePrecompiles.CROSS_VM_BRIDGE, address(new OversizedBridge()).code);
        bytes memory m = registry.claimMessage(ALG_ML, address(this));
        registry.claim(ALG_ML, address(this), ToySig.mlDsa(canaryMl, m));
        assertTrue(registry.isBroken(ALG_ML));
        assertFalse(registry.canary(ALG_ML).mirrored);
    }

    function test_BUG_F6b_nativeFamilyRevertsInsteadOfFalse() public {
        vm.etch(QorePrecompiles.CROSS_VM_BRIDGE, address(new MalformedBridge()).code);
        bytes memory sig = new bytes(29792);
        bool reverted;
        bool result = true;
        try slh256.verify(reserve256Pk, "hello", sig) returns (bool ok) {
            result = ok;
        } catch {
            reverted = true;
        }
        assertFalse(reverted, "F6b: SlhDsaNativeFamily.verify reverted on bridge output");
        assertFalse(result);
    }

    /// The account family reads the key registry only in checkKey now; it must answer false, not revert.
    function test_BUG_F6c_accountFamilyRevertsInsteadOfFalse() public {
        vm.etch(QorePrecompiles.PQC_KEY_STATUS, address(new MalformedKeyStatus()).code);
        bool reverted;
        bool result = true;
        try mlAccount.checkKey(ownerMainKey) returns (bool ok) {
            result = ok;
        } catch {
            reverted = true;
        }
        assertFalse(reverted, "F6c: MlDsa87AccountFamily reverted on key-status output");
        assertFalse(result);

        vm.etch(QorePrecompiles.PQC_KEY_STATUS, address(new TruncatedKeyStatus()).code);
        assertFalse(mlAccount.checkKey(ownerMainKey));

        // verify does not depend on the registry at all.
        assertTrue(mlAccount.verify(ownerMainKey, "hello", _signMain("hello")));
    }
}
