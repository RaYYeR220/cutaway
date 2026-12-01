// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ToySig, MockPqcVerify, MockPqcKeyStatus, MockCrossVmBridge} from "./Mocks.sol";
import {ISignatureFamily} from "../../src/interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "../../src/interfaces/IBreakRegistry.sol";
import {BreakRegistry} from "../../src/BreakRegistry.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";
import {CutawayFactory} from "../../src/CutawayFactory.sol";
import {MlDsa87Family} from "../../src/families/MlDsa87Family.sol";
import {MlDsa87AccountFamily} from "../../src/families/MlDsa87AccountFamily.sol";
import {Secp256k1Family} from "../../src/families/Secp256k1Family.sol";
import {SlhDsaNativeFamily} from "../../src/families/SlhDsaNativeFamily.sol";
import {QorePrecompiles} from "../../src/lib/QorePrecompiles.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @dev Test-only hash family standing in for the EVM SLH-DSA-SHA2-128s verifier (toy signatures).
contract ToySlh128Family is ISignatureFamily {
    function algorithm() external pure returns (bytes32) {
        return keccak256("SLH-DSA-SHA2-128s");
    }

    function name() external pure returns (string memory) {
        return "SLH-DSA-SHA2-128s";
    }

    function assumption() external pure returns (string memory) {
        return "hash";
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata sig) external pure returns (bool) {
        if (key.length != 32 || sig.length != 7856) return false;
        return ToySig.isValidSlh(key, message, sig);
    }
}

contract TestToken is ERC20 {
    constructor() ERC20("Test USD", "fUSD") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

abstract contract CutawayBase is Test {
    string internal constant NATIVE_VERIFIER = "qor1slhverifier";
    string internal constant RECEIPTS = "qor1receipts";

    MockPqcKeyStatus internal keyStatus;
    MockCrossVmBridge internal bridge;

    MlDsa87Family internal mlRaw;
    MlDsa87AccountFamily internal mlAccount;
    Secp256k1Family internal secp;
    SlhDsaNativeFamily internal slh256;
    ToySlh128Family internal slh128;

    BreakRegistry internal registry;
    CutawayFactory internal factory;
    TestToken internal fusd;

    bytes32 internal ALG_ML;
    bytes32 internal ALG_SECP;
    bytes32 internal ALG_SLH256;
    bytes32 internal ALG_SLH128;

    address internal owner = makeAddr("owner");
    bytes internal ownerMlPk;
    bytes internal reserve256Pk;
    bytes internal reserve128Pk;

    // Canary keys (nobody holds them; the toy scheme lets tests "forge" to simulate a break).
    bytes internal canaryMl;
    bytes internal canarySlh256;
    bytes internal canarySlh128;
    uint256 internal canarySecpSk = 0xC0FFEE;
    address internal canarySecpAddr;

    function setUp() public virtual {
        vm.etch(QorePrecompiles.PQC_VERIFY, address(new MockPqcVerify()).code);
        vm.etch(QorePrecompiles.PQC_KEY_STATUS, address(new MockPqcKeyStatus()).code);
        vm.etch(QorePrecompiles.CROSS_VM_BRIDGE, address(new MockCrossVmBridge()).code);
        keyStatus = MockPqcKeyStatus(payable(QorePrecompiles.PQC_KEY_STATUS));
        bridge = MockCrossVmBridge(QorePrecompiles.CROSS_VM_BRIDGE);

        mlRaw = new MlDsa87Family();
        mlAccount = new MlDsa87AccountFamily("qorechain-diana");
        secp = new Secp256k1Family();
        slh256 = new SlhDsaNativeFamily(NATIVE_VERIFIER, "sha2-256s", "SLH-DSA-SHA2-256s", 64, 29792);
        slh128 = new ToySlh128Family();

        ALG_ML = mlRaw.algorithm();
        ALG_SECP = secp.algorithm();
        ALG_SLH256 = slh256.algorithm();
        ALG_SLH128 = slh128.algorithm();

        ownerMlPk = _bytes("owner-ml-dsa", 2592);
        reserve256Pk = _bytes("reserve-256", 64);
        reserve128Pk = _bytes("reserve-128", 32);
        keyStatus.set(owner, true, 1, ownerMlPk, true);

        canaryMl = _bytes("Cutaway canary ML-DSA-87 v1", 2592);
        canarySlh256 = _bytes("Cutaway canary SLH-DSA-SHA2-256s v1", 64);
        canarySlh128 = _bytes("Cutaway canary SLH-DSA-SHA2-128s v1", 32);
        canarySecpAddr = vm.addr(canarySecpSk);

        BreakRegistry.CanarySpec[] memory specs = new BreakRegistry.CanarySpec[](4);
        specs[0] = BreakRegistry.CanarySpec(mlRaw, canaryMl, "SHAKE-256 test seed");
        specs[1] = BreakRegistry.CanarySpec(secp, abi.encodePacked(canarySecpAddr), "test key");
        specs[2] = BreakRegistry.CanarySpec(slh256, canarySlh256, "SHAKE-256 test seed");
        specs[3] = BreakRegistry.CanarySpec(slh128, canarySlh128, "SHAKE-256 test seed");
        registry = new BreakRegistry(specs, false, RECEIPTS);
        factory = new CutawayFactory(IBreakRegistry(address(registry)));
        fusd = new TestToken();
    }

    // ------------------------------------------------------------ helpers

    function _bytes(string memory seed, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 w = keccak256(abi.encodePacked(seed, i));
            for (uint256 j; j < 32 && i + j < len; ++j) {
                out[i + j] = w[j];
            }
        }
    }

    function _defaultPolicy() internal view returns (CutawayVault.Policy memory p) {
        p.modules = new CutawayVault.Module[](3);
        p.modules[0] = CutawayVault.Module(mlAccount, CutawayVault.Group.MAIN, abi.encodePacked(owner));
        p.modules[1] = CutawayVault.Module(slh256, CutawayVault.Group.RESERVE, reserve256Pk);
        p.modules[2] = CutawayVault.Module(slh128, CutawayVault.Group.RESERVE, reserve128Pk);
        p.assets = new address[](2);
        p.assets[0] = address(0);
        p.assets[1] = address(fusd);
        p.dailyLimits = new uint256[](2);
        p.dailyLimits[0] = 1 ether;
        p.dailyLimits[1] = 100e6;
        p.policyDelay = 1 days;
    }

    /// QoreX signArbitrary over `message` by the owner's account key.
    function _signMain(bytes memory message) internal view returns (bytes memory) {
        return _signMainWith(ownerMlPk, message);
    }

    /// Computed locally (no external call) so it is safe inside vm.expectRevert argument lists.
    function _signMainWith(bytes memory pk, bytes memory message) internal pure returns (bytes memory) {
        return ToySig.mlDsa(pk, bytes.concat("qorechain-msg-v1|qorechain-diana|", message));
    }

    /// Reserve SLH-DSA-SHA2-256s signature; registers the Native verifier's answer with the bridge mock.
    function _signReserve256(bytes memory message) internal returns (bytes memory sig) {
        sig = ToySig.slh(reserve256Pk, message, 29792);
        _armNative(reserve256Pk, message, sig, true);
    }

    function _signReserve128(bytes memory message) internal view returns (bytes memory) {
        return ToySig.slh(reserve128Pk, message, 7856);
    }

    function _armNative(bytes memory pk, bytes memory message, bytes memory sig, bool valid) internal {
        bytes memory payload = slh256.payloadFor(pk, message, sig);
        bridge.setReply(NATIVE_VERIFIER, payload, abi.encode(slh256.MAGIC(), valid));
    }

    function _sigs(bytes memory a, bytes memory b, bytes memory c) internal pure returns (bytes[] memory s) {
        s = new bytes[](3);
        s[0] = a;
        s[1] = b;
        s[2] = c;
    }

    function _createVault(CutawayVault.Policy memory p, bytes32 salt) internal returns (CutawayVault vault) {
        bytes memory message = factory.createMessage(p, salt);
        bytes[] memory sigs = new bytes[](p.modules.length);
        for (uint256 i; i < p.modules.length; ++i) {
            sigs[i] = _signFor(p.modules[i], message);
        }
        vault = CutawayVault(payable(factory.createVault(p, salt, sigs)));
    }

    function _signFor(CutawayVault.Module memory m, bytes memory message) internal returns (bytes memory) {
        if (address(m.family) == address(mlAccount)) {
            address acct = address(bytes20(m.key));
            (,, bytes memory pk,) = _status(acct);
            return _signMainWith(pk, message);
        }
        if (address(m.family) == address(slh256)) {
            bytes memory sig = ToySig.slh(m.key, message, 29792);
            _armNative(m.key, message, sig, true);
            return sig;
        }
        if (address(m.family) == address(slh128)) return ToySig.slh(m.key, message, 7856);
        revert("no signer for family");
    }

    function _status(address a) internal returns (bool, uint8, bytes memory, bool) {
        (bool ok, bytes memory ret) = QorePrecompiles.PQC_KEY_STATUS.call(abi.encodeWithSelector(0x850dfe51, a));
        require(ok, "status");
        return abi.decode(ret, (bool, uint8, bytes, bool));
    }

    /// Simulates a proven break: forges the canary signature (possible only in the toy scheme).
    function _breakLattice(address claimant) internal {
        bytes memory m = registry.claimMessage(ALG_ML, claimant);
        registry.claim(ALG_ML, claimant, ToySig.mlDsa(canaryMl, m));
    }

    function _breakSlh256(address claimant) internal {
        bytes memory m = registry.claimMessage(ALG_SLH256, claimant);
        bytes memory sig = ToySig.slh(canarySlh256, m, 29792);
        _armNative(canarySlh256, m, sig, true);
        registry.claim(ALG_SLH256, claimant, sig);
    }

    function _breakSlh128(address claimant) internal {
        bytes memory m = registry.claimMessage(ALG_SLH128, claimant);
        registry.claim(ALG_SLH128, claimant, ToySig.slh(canarySlh128, m, 7856));
    }

    function _breakCurve(address claimant) internal {
        bytes memory m = registry.claimMessage(ALG_SECP, claimant);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(canarySecpSk, keccak256(m));
        registry.claim(ALG_SECP, claimant, abi.encodePacked(r, s, v));
    }
}
