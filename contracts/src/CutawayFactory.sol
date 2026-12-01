// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayVault} from "./CutawayVault.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";
import {ICutawayFactory} from "./interfaces/ICutawayFactory.sol";
import {ISignatureFamily} from "./interfaces/ISignatureFamily.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title CutawayFactory
/// @notice Creates vaults as minimal clones. A vault is only created when every one of its keys
///         signs the creation text, so no key can be bound to a vault without its holder, and a typo
///         in a reserve key cannot lock money away.
/// @dev Keys may only use the signature families fixed at deployment, so the code that decides
///      whether a signature counts is always code the factory knows. Each vault names the
///      BreakRegistry it trusts: `defaultRegistry` is the public one with nothing-up-my-sleeve
///      canaries; drill registries (published keys) are used for demonstrations.
contract CutawayFactory is ICutawayFactory {
    using Strings for uint256;
    using Strings for address;

    address public immutable implementation;
    IBreakRegistry public immutable defaultRegistry;

    mapping(address family => bool) private _allowedFamily;
    address[] private _allowedFamilies;
    mapping(bytes32 familyAndKey => address[]) private _vaultsByKey;
    address[] private _allVaults;
    /// @notice True for every vault this factory created.
    mapping(address => bool) public isVault;

    event VaultCreated(address indexed vault, address indexed registry, bytes32 indexed policyHash, uint256 modules);

    error SignatureCount();
    error FamilyNotAllowed(uint256 index);
    error KeyNotUsable(uint256 index);
    error KeyDidNotSign(uint256 index);
    error BrokenAlgorithm(uint256 index);

    constructor(IBreakRegistry defaultRegistry_, ISignatureFamily[] memory allowedFamilies_) {
        defaultRegistry = defaultRegistry_;
        implementation = address(new CutawayVault());
        for (uint256 i; i < allowedFamilies_.length; ++i) {
            address family = address(allowedFamilies_[i]);
            if (family == address(0) || _allowedFamily[family]) continue;
            _allowedFamily[family] = true;
            _allowedFamilies.push(family);
        }
    }

    /// @inheritdoc ICutawayFactory
    function isAllowedFamily(address family) public view returns (bool) {
        return _allowedFamily[family];
    }

    /// @notice Every family vault keys may use.
    function allowedFamilies() external view returns (address[] memory) {
        return _allowedFamilies;
    }

    /// @notice Vaults created with `key` of `family` among their keys. Policy changes made later
    ///         inside a vault are not reflected here.
    function vaultsByKey(address family, bytes calldata key) external view returns (address[] memory) {
        return _vaultsByKey[_keyId(family, key)];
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

    /// @notice Creates the vault, or returns it if it already exists. The address commits to the
    ///         registry, the policy and the salt, so a vault already there is exactly the one asked
    ///         for (for instance, someone copied this call from the mempool and landed first).
    function createVault(
        IBreakRegistry registry,
        CutawayVault.Policy calldata policy,
        bytes32 salt,
        bytes[] calldata sigs
    ) external returns (address vault) {
        bytes32 fullSalt = _salt(registry, policy, salt);
        vault = Clones.predictDeterministicAddress(implementation, fullSalt);
        if (isVault[vault]) return vault;

        uint256 n = policy.modules.length;
        if (sigs.length != n) revert SignatureCount();
        bytes memory message = createMessage(registry, policy, salt);
        for (uint256 i; i < n; ++i) {
            CutawayVault.Module calldata m = policy.modules[i];
            if (!_allowedFamily[address(m.family)]) revert FamilyNotAllowed(i);
            if (!m.family.checkKey(m.key)) revert KeyNotUsable(i);
            if (registry.isBroken(m.family.algorithm())) revert BrokenAlgorithm(i);
            if (!m.family.verify(m.key, message, sigs[i])) revert KeyDidNotSign(i);
        }
        Clones.cloneDeterministic(implementation, fullSalt);
        CutawayVault(payable(vault)).initialize(registry, policy);
        for (uint256 i; i < n; ++i) {
            _vaultsByKey[_keyId(address(policy.modules[i].family), policy.modules[i].key)].push(vault);
        }
        _allVaults.push(vault);
        isVault[vault] = true;
        emit VaultCreated(vault, address(registry), keccak256(abi.encode(policy)), n);
    }

    function _keyId(address family, bytes calldata key) private pure returns (bytes32) {
        return keccak256(abi.encode(family, key));
    }

    function _salt(IBreakRegistry registry, CutawayVault.Policy calldata policy, bytes32 salt)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(registry, keccak256(abi.encode(policy)), salt));
    }
}
