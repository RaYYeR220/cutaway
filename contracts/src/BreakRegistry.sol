// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "./interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";
import {QorePrecompiles} from "./lib/QorePrecompiles.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title BreakRegistry
/// @notice Public proof-of-break canaries, one per signature algorithm.
/// @dev Each canary is a public key that nobody holds: it is expanded from a published phrase
///      ("nothing up my sleeve"), so producing a valid signature for it means forging the scheme
///      itself. A forged ML-DSA-87 signature for a random public key is exactly the problem whose
///      hardness ML-DSA rests on, and the chain's own pqcVerify precompile is the judge.
///
///      The first valid forgery kills the canary for good, pays its bounty and is visible to every
///      vault that reads this registry in the same block. There is no owner and no admin: the canary
///      set is fixed at deployment and nothing can revive a dead canary.
///
///      A drill registry (isDrill = true) uses the same code with published secret keys, so the
///      whole sequence can be run on demand without breaking anything.
contract BreakRegistry is IBreakRegistry, ReentrancyGuard {
    using Strings for uint256;
    using Strings for address;

    struct CanarySpec {
        ISignatureFamily family;
        bytes key;
        string keyOrigin;
    }

    struct Canary {
        ISignatureFamily family;
        bytes key;
        string label;
        string assumption;
        string keyOrigin;
        uint64 brokenAtBlock;
        uint64 brokenAtTime;
        address claimant;
        bytes32 proofHash;
        uint256 bounty;
        bool mirrored;
    }

    /// @notice True for drill registries whose canary keys are published on purpose.
    bool public immutable isDrill;
    /// @notice Native-lane contract that receives a receipt of every break (empty = off).
    string public nativeMirror;

    bytes32[] private _algorithms;
    mapping(bytes32 algorithm => Canary) private _canaries;
    mapping(address => uint256) public unpaidBounty;

    event CanaryFunded(bytes32 indexed algorithm, address indexed funder, uint256 amount, uint256 total);
    event AlgorithmBroken(
        bytes32 indexed algorithm, string label, address indexed claimant, bytes32 proofHash, uint256 bounty, bool mirrored
    );

    error UnknownAlgorithm(bytes32 algorithm);
    error AlreadyBroken(bytes32 algorithm);
    error InvalidProof();
    error DuplicateAlgorithm(bytes32 algorithm);
    error NothingToWithdraw();
    error TransferFailed();

    constructor(CanarySpec[] memory specs, bool isDrill_, string memory nativeMirror_) {
        isDrill = isDrill_;
        nativeMirror = nativeMirror_;
        for (uint256 i; i < specs.length; ++i) {
            bytes32 alg = specs[i].family.algorithm();
            if (address(_canaries[alg].family) != address(0)) revert DuplicateAlgorithm(alg);
            Canary storage c = _canaries[alg];
            c.family = specs[i].family;
            c.key = specs[i].key;
            c.label = specs[i].family.name();
            c.assumption = specs[i].family.assumption();
            c.keyOrigin = specs[i].keyOrigin;
            _algorithms.push(alg);
        }
    }

    // ----------------------------------------------------------------- reads

    /// @inheritdoc IBreakRegistry
    function isBroken(bytes32 algorithm) external view returns (bool) {
        return _canaries[algorithm].brokenAtBlock != 0;
    }

    /// @inheritdoc IBreakRegistry
    function brokenAt(bytes32 algorithm) external view returns (uint64 blockNumber, uint64 timestamp) {
        Canary storage c = _canaries[algorithm];
        return (c.brokenAtBlock, c.brokenAtTime);
    }

    function algorithms() external view returns (bytes32[] memory) {
        return _algorithms;
    }

    function canary(bytes32 algorithm) external view returns (Canary memory) {
        return _canaries[algorithm];
    }

    /// @notice The exact message a forger must sign. It names the claimant, so a proof copied
    ///         out of the mempool cannot redirect the bounty.
    function claimMessage(bytes32 algorithm, address claimant) public view returns (bytes memory) {
        Canary storage c = _canaries[algorithm];
        if (address(c.family) == address(0)) revert UnknownAlgorithm(algorithm);
        return abi.encodePacked(
            "Cutaway proof of break\nalgorithm: ",
            c.label,
            "\nregistry: ",
            address(this).toHexString(),
            "\nchain: ",
            block.chainid.toString(),
            "\nclaimant: ",
            claimant.toHexString()
        );
    }

    // ---------------------------------------------------------------- writes

    /// @notice Adds QOR to a live canary's bounty.
    function fund(bytes32 algorithm) external payable {
        Canary storage c = _canaries[algorithm];
        if (address(c.family) == address(0)) revert UnknownAlgorithm(algorithm);
        if (c.brokenAtBlock != 0) revert AlreadyBroken(algorithm);
        c.bounty += msg.value;
        emit CanaryFunded(algorithm, msg.sender, msg.value, c.bounty);
    }

    /// @notice Submits a forged signature for a canary key. If it verifies, the algorithm is marked
    ///         broken for every vault reading this registry, from this block on.
    function claim(bytes32 algorithm, address claimant, bytes calldata proof) external nonReentrant {
        Canary storage c = _canaries[algorithm];
        if (address(c.family) == address(0)) revert UnknownAlgorithm(algorithm);
        if (c.brokenAtBlock != 0) revert AlreadyBroken(algorithm);
        if (!c.family.verify(c.key, claimMessage(algorithm, claimant), proof)) revert InvalidProof();

        uint256 bounty = c.bounty;
        c.brokenAtBlock = uint64(block.number);
        c.brokenAtTime = uint64(block.timestamp);
        c.claimant = claimant;
        c.proofHash = keccak256(proof);
        c.bounty = 0;
        c.mirrored = _mirror(c.label);

        emit AlgorithmBroken(algorithm, c.label, claimant, c.proofHash, bounty, c.mirrored);

        if (bounty != 0) {
            (bool ok,) = claimant.call{value: bounty}("");
            if (!ok) unpaidBounty[claimant] += bounty;
        }
    }

    /// @notice Pulls a bounty whose push payment failed.
    function withdrawBounty() external nonReentrant {
        uint256 amount = unpaidBounty[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        unpaidBounty[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @dev Best effort: a break must never be blocked by the Native receipt log being unavailable.
    function _mirror(string memory label) private returns (bool) {
        if (bytes(nativeMirror).length == 0) return false;
        bytes memory note = abi.encodePacked(
            isDrill ? "cutaway drill: " : "cutaway: ", label, " broken at block ", block.number.toString()
        );
        (bool ok,) = QorePrecompiles.callNative(nativeMirror, abi.encodePacked('{"record":{"note":"', note, '"}}'));
        return ok;
    }
}
