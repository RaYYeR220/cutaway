// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayVault} from "./CutawayVault.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title CutawayFactory
/// @notice Creates vaults as minimal clones. A vault is only created when every one of its keys
///         signs the creation text, so no key can be bound to a vault without its holder, and a typo
///         in a reserve key cannot lock money away.
/// @dev Each vault names the BreakRegistry it trusts. `defaultRegistry` is the public one with
///      nothing-up-my-sleeve canaries; drill registries (published keys) are used for demonstrations.
contract CutawayFactory {
    using Strings for uint256;
    using Strings for address;

    address public immutable implementation;
    IBreakRegistry public immutable defaultRegistry;

    mapping(bytes32 keyHash => address[]) private _vaultsByKey;
    address[] private _allVaults;
    /// @notice True for every vault this factory created.
    mapping(address => bool) public isVault;

    event VaultCreated(address indexed vault, address indexed registry, bytes32 indexed policyHash, uint256 modules);

    error SignatureCount();
    error KeyDidNotSign(uint256 index);
    error BrokenAlgorithm(uint256 index);

    constructor(IBreakRegistry defaultRegistry_) {
        defaultRegistry = defaultRegistry_;
        implementation = address(new CutawayVault());
    }

    function vaultsByKey(bytes calldata key) external view returns (address[] memory) {
        return _vaultsByKey[keccak256(key)];
    }

    function allVaults() external view returns (address[] memory) {
        return _allVaults;
    }

    function vaultCount() external view returns (uint256) {
        return _allVaults.length;
    }

    function predictVault(IBreakRegistry registry, CutawayVault.Policy calldata policy, bytes32 salt)
        public
        view
        returns (address)
    {
        return Clones.predictDeterministicAddress(implementation, _salt(registry, policy, salt));
    }

    /// @notice Text every key of a new vault signs.
    function createMessage(IBreakRegistry registry, CutawayVault.Policy calldata policy, bytes32 salt)
        public
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            "Cutaway v1\naction: create vault\nvault: ",
            predictVault(registry, policy, salt).toHexString(),
            "\nregistry: ",
            address(registry).toHexString(),
            "\npolicy: ",
            uint256(keccak256(abi.encode(policy))).toHexString(32),
            "\nchain: ",
            block.chainid.toString()
        );
    }

    function createVault(
        IBreakRegistry registry,
        CutawayVault.Policy calldata policy,
        bytes32 salt,
        bytes[] calldata sigs
    ) external returns (address vault) {
        uint256 n = policy.modules.length;
        if (sigs.length != n) revert SignatureCount();
        bytes memory message = createMessage(registry, policy, salt);
        for (uint256 i; i < n; ++i) {
            CutawayVault.Module calldata m = policy.modules[i];
            if (registry.isBroken(m.family.algorithm())) revert BrokenAlgorithm(i);
            if (!m.family.verify(m.key, message, sigs[i])) revert KeyDidNotSign(i);
        }
        vault = Clones.cloneDeterministic(implementation, _salt(registry, policy, salt));
        CutawayVault(payable(vault)).initialize(registry, policy);
        for (uint256 i; i < n; ++i) {
            _vaultsByKey[keccak256(policy.modules[i].key)].push(vault);
        }
        _allVaults.push(vault);
        isVault[vault] = true;
        emit VaultCreated(vault, address(registry), keccak256(abi.encode(policy)), n);
    }

    function _salt(IBreakRegistry registry, CutawayVault.Policy calldata policy, bytes32 salt)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(registry, keccak256(abi.encode(policy)), salt));
    }
}
