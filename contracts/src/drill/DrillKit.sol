// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BreakRegistry} from "../BreakRegistry.sol";
import {CutawayFactory} from "../CutawayFactory.sol";
import {CutawayVault} from "../CutawayVault.sol";
import {IBreakRegistry} from "../interfaces/IBreakRegistry.sol";
import {QDayVault} from "./QDayVault.sol";

/// @title DrillKit
/// @notice Sets up the lattice-break drill on chain, so anyone can watch it run with real
///         transactions: a drill BreakRegistry whose canary keys are published, and three vaults
///         holding the same amount for the same owner:
///           A. QDayVault, the workshop pattern: one ML-DSA-87 key, unaware of breaks.
///           B. a Cutaway vault with only the ML-DSA-87 key (canary-aware, no reserve).
///           C. a Cutaway vault with the ML-DSA-87 key and hash-based reserve keys.
/// @dev Drill registries are marked isDrill, and their keys are known to the demo service by
///      design. Nothing here touches the public registry. Only the account that created a drill's
///      registry can set up its vaults.
contract DrillKit {
    struct Drill {
        BreakRegistry registry;
        QDayVault control;
        address mainOnly;
        address cutaway;
        uint256 funded;
    }

    CutawayFactory public immutable factory;
    string public nativeMirror;
    Drill[] private _drills;
    mapping(address => bool) public isDrillContract;
    /// @notice Account that created each drill's registry, the only one allowed to set up its vaults.
    mapping(uint256 id => address) public drillCreator;

    event DrillRegistryCreated(uint256 indexed id, address registry);
    event DrillVaultsCreated(uint256 indexed id, address control, address mainOnly, address cutaway, uint256 eachAmount);

    error UnknownDrill(uint256 id);
    error AlreadySetUp(uint256 id);
    error NotCreator();
    error FundingFailed();

    constructor(CutawayFactory factory_, string memory nativeMirror_) {
        factory = factory_;
        nativeMirror = nativeMirror_;
    }

    function drillCount() external view returns (uint256) {
        return _drills.length;
    }

    function drill(uint256 id) external view returns (Drill memory) {
        if (id >= _drills.length) revert UnknownDrill(id);
        return _drills[id];
    }

    /// @notice Step 1: a fresh drill registry. Its address is needed for the vault creation texts.
    function newRegistry(BreakRegistry.CanarySpec[] calldata canaries) external returns (uint256 id, address registry) {
        BreakRegistry r = new BreakRegistry(canaries, true, nativeMirror);
        id = _drills.length;
        _drills.push();
        _drills[id].registry = r;
        drillCreator[id] = msg.sender;
        isDrillContract[address(r)] = true;
        emit DrillRegistryCreated(id, address(r));
        return (id, address(r));
    }

    /// @notice Step 2: the three vaults, each funded with msg.value / 3. The Cutaway vaults are
    ///         created through the factory, so every key proves possession as usual. Only the
    ///         creator of step 1 can run it.
    function newVaults(
        uint256 id,
        address owner,
        CutawayVault.Policy calldata mainOnlyPolicy,
        bytes[] calldata mainOnlySigs,
        CutawayVault.Policy calldata cutawayPolicy,
        bytes[] calldata cutawaySigs,
        bytes32 salt
    ) external payable {
        if (id >= _drills.length) revert UnknownDrill(id);
        if (msg.sender != drillCreator[id]) revert NotCreator();
        Drill storage d = _drills[id];
        if (address(d.control) != address(0)) revert AlreadySetUp(id);
        uint256 each = msg.value / 3;
        IBreakRegistry r = IBreakRegistry(address(d.registry));

        d.control = new QDayVault{value: each}(owner);
        d.mainOnly = factory.createVault(r, mainOnlyPolicy, salt, mainOnlySigs);
        d.cutaway = factory.createVault(r, cutawayPolicy, salt, cutawaySigs);
        d.funded = each;
        isDrillContract[address(d.control)] = true;
        isDrillContract[d.mainOnly] = true;
        isDrillContract[d.cutaway] = true;

        (bool ok1,) = d.mainOnly.call{value: each}("");
        (bool ok2,) = d.cutaway.call{value: msg.value - 2 * each}("");
        if (!ok1 || !ok2) revert FundingFailed();
        emit DrillVaultsCreated(id, address(d.control), d.mainOnly, d.cutaway, each);
    }
}
