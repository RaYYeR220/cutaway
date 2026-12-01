// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "./interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/// @title CutawayVault
/// @notice A vault whose money answers to keys from more than one family of mathematics.
///
///         Keys sit in two groups. MAIN is the everyday key (the owner's ML-DSA-87 account key,
///         signed in QoreX). RESERVE holds hash-based SLH-DSA keys that rely on nothing but SHA-2.
///
///         - Up to the daily limit, one valid signature from any live key moves money.
///         - Above it, and for every policy change, each live group must sign.
///         - When the BreakRegistry records a proven break of an algorithm, every key of that
///           algorithm stops counting at once: its group is cut away, and the other group carries
///           the vault on its own. No transaction on the vault is needed for that to happen.
///         - If every group is cut away, nothing moves.
///
///         Anyone may submit a signed action (a relayer, a bot, the owner); authority comes only
///         from the signatures, never from msg.sender.
contract CutawayVault is ReentrancyGuard {
    using SafeERC20 for IERC20;
    using Strings for uint256;
    using Strings for address;

    enum Group {
        MAIN,
        RESERVE
    }

    struct Module {
        ISignatureFamily family;
        Group group;
        bytes key;
    }

    struct Policy {
        Module[] modules;
        address[] assets;
        uint256[] dailyLimits;
        uint64 policyDelay;
    }

    uint256 public constant MAX_MODULES = 4;
    uint64 public constant MAX_POLICY_DELAY = 30 days;
    /// @notice Asset id used for native QOR.
    address public constant QOR = address(0);

    IBreakRegistry public registry;
    address public factory;
    uint256 public nonce;
    uint64 public policyDelay;
    bytes32 public pendingPolicyHash;
    uint64 public pendingPolicyEta;

    Module[] private _modules;
    address[] private _limitedAssets;
    mapping(address asset => uint256) public dailyLimit;
    mapping(address asset => mapping(uint256 day => uint256)) public spentOn;

    event Initialized(address indexed registry, uint256 modules);
    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(address indexed asset, address indexed to, uint256 amount, bool aboveLimit, uint256 nonce);
    event PolicyProposed(bytes32 indexed policyHash, uint64 eta, uint256 nonce);
    event PolicyApplied(bytes32 indexed policyHash, uint256 modules);
    event PolicyCancelled(bytes32 indexed policyHash, uint256 nonce);

    error AlreadyInitialized();
    error BadPolicy();
    error Expired();
    error Frozen();
    error NotAuthorised();
    error SignatureCount();
    error NoPendingPolicy();
    error PolicyMismatch();
    error TooEarly();
    error UnusableModule(uint256 index);
    error TransferFailed();

    // ------------------------------------------------------------ set-up

    /// @dev Locks the implementation contract; clones start uninitialised.
    constructor() {
        factory = address(this);
    }

    /// @notice Called once by the factory, after it has checked that every key proved possession.
    function initialize(IBreakRegistry registry_, Policy calldata policy) external {
        if (factory != address(0)) revert AlreadyInitialized();
        factory = msg.sender;
        registry = registry_;
        _setPolicy(policy);
        emit Initialized(address(registry_), policy.modules.length);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------- reads

    function modules() external view returns (Module[] memory) {
        return _modules;
    }

    function limitedAssets() external view returns (address[] memory) {
        return _limitedAssets;
    }

    /// @notice Whether each key still counts (its algorithm has no proven break).
    function liveness() public view returns (bool[] memory live) {
        uint256 n = _modules.length;
        live = new bool[](n);
        for (uint256 i; i < n; ++i) {
            live[i] = !registry.isBroken(_modules[i].family.algorithm());
        }
    }

    /// @notice 0 = every configured group live, 1 = MAIN cut away, 2 = RESERVE cut away, 3 = frozen.
    ///         A group the vault never had is not "cut away": a MAIN-only vault reads 0 while its
    ///         key counts and 3 once it does not.
    function mode() public view returns (uint8) {
        (bool mainLive, bool reserveLive) = _groupLiveness();
        if (!mainLive && !reserveLive) return 3;
        (bool hasMain, bool hasReserve) = _groupsConfigured();
        if (hasMain && !mainLive) return 1;
        if (hasReserve && !reserveLive) return 2;
        return 0;
    }

    function _groupsConfigured() private view returns (bool hasMain, bool hasReserve) {
        uint256 n = _modules.length;
        for (uint256 i; i < n; ++i) {
            if (_modules[i].group == Group.MAIN) hasMain = true;
            else hasReserve = true;
        }
    }

    function remainingToday(address asset) public view returns (uint256) {
        uint256 limit = dailyLimit[asset];
        uint256 spent = spentOn[asset][block.timestamp / 1 days];
        return spent >= limit ? 0 : limit - spent;
    }

    function balanceOf(address asset) public view returns (uint256) {
        return asset == QOR ? address(this).balance : IERC20(asset).balanceOf(address(this));
    }

    /// @notice Text every key signs for a withdrawal. Plain text, so the wallet shows the user what
    ///         they approve.
    function withdrawMessage(address asset, address to, uint256 amount, uint256 nonce_, uint64 deadline)
        public
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            _header("withdraw"),
            "\nasset: ",
            asset == QOR ? "QOR" : asset.toHexString(),
            "\nto: ",
            to.toHexString(),
            "\namount: ",
            amount.toString(),
            _footer(nonce_, deadline)
        );
    }

    /// @notice Text every key signs to queue a policy change.
    function policyMessage(bytes32 hash_, uint256 nonce_, uint64 deadline) public view returns (bytes memory) {
        return abi.encodePacked(
            _header("change policy"), "\npolicy: ", uint256(hash_).toHexString(32), _footer(nonce_, deadline)
        );
    }

    /// @notice Text that cancels a queued policy change.
    function cancelMessage(bytes32 hash_, uint256 nonce_, uint64 deadline) public view returns (bytes memory) {
        return abi.encodePacked(
            _header("cancel policy"), "\npolicy: ", uint256(hash_).toHexString(32), _footer(nonce_, deadline)
        );
    }

    function policyHash(Policy calldata policy) public pure returns (bytes32) {
        return keccak256(abi.encode(policy));
    }

    // ------------------------------------------------------------ writes

    /// @notice Moves `amount` of `asset` to `to`. `sigs[i]` is the signature of key i (empty = none).
    function withdraw(address asset, address to, uint256 amount, uint64 deadline, bytes[] calldata sigs)
        external
        nonReentrant
    {
        if (block.timestamp > deadline) revert Expired();
        uint256 n = nonce;
        bool aboveLimit = amount > remainingToday(asset);
        _authorise(withdrawMessage(asset, to, amount, n, deadline), sigs, aboveLimit);

        nonce = n + 1;
        spentOn[asset][block.timestamp / 1 days] += amount;
        emit Withdrawn(asset, to, amount, aboveLimit, n);

        if (asset == QOR) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            IERC20(asset).safeTransfer(to, amount);
        }
    }

    /// @notice Queues a new policy (keys, limits, delay). Every live group signs, and every key of
    ///         the new policy proves possession by signing the same text (`newSigs`).
    function proposePolicy(Policy calldata policy, uint64 deadline, bytes[] calldata sigs, bytes[] calldata newSigs)
        external
        nonReentrant
    {
        if (block.timestamp > deadline) revert Expired();
        _checkPolicy(policy);
        bytes32 h = policyHash(policy);
        uint256 n = nonce;
        bytes memory message = policyMessage(h, n, deadline);
        _authorise(message, sigs, true);
        if (newSigs.length != policy.modules.length) revert SignatureCount();
        for (uint256 i; i < policy.modules.length; ++i) {
            Module calldata m = policy.modules[i];
            if (registry.isBroken(m.family.algorithm())) revert UnusableModule(i);
            if (!m.family.verify(m.key, message, newSigs[i])) revert UnusableModule(i);
        }
        nonce = n + 1;
        pendingPolicyHash = h;
        pendingPolicyEta = uint64(block.timestamp) + policyDelay;
        emit PolicyProposed(h, pendingPolicyEta, n);
    }

    /// @notice Applies the queued policy once its delay has passed. Anyone may call it.
    function applyPolicy(Policy calldata policy) external nonReentrant {
        bytes32 h = pendingPolicyHash;
        if (h == bytes32(0)) revert NoPendingPolicy();
        if (policyHash(policy) != h) revert PolicyMismatch();
        if (block.timestamp < pendingPolicyEta) revert TooEarly();
        pendingPolicyHash = bytes32(0);
        pendingPolicyEta = 0;
        _setPolicy(policy);
        emit PolicyApplied(h, policy.modules.length);
    }

    /// @notice Any single live key can cancel a queued change: a thief with one key can delay the
    ///         owner, but cannot rewrite the vault.
    function cancelPolicy(uint64 deadline, bytes[] calldata sigs) external nonReentrant {
        if (block.timestamp > deadline) revert Expired();
        bytes32 h = pendingPolicyHash;
        if (h == bytes32(0)) revert NoPendingPolicy();
        uint256 n = nonce;
        _authorise(cancelMessage(h, n, deadline), sigs, false);
        nonce = n + 1;
        pendingPolicyHash = bytes32(0);
        pendingPolicyEta = 0;
        emit PolicyCancelled(h, n);
    }

    // ---------------------------------------------------------- internals

    function _groupLiveness() private view returns (bool mainLive, bool reserveLive) {
        uint256 n = _modules.length;
        for (uint256 i; i < n; ++i) {
            Module storage m = _modules[i];
            if (registry.isBroken(m.family.algorithm())) continue;
            if (m.group == Group.MAIN) mainLive = true;
            else reserveLive = true;
        }
    }

    /// @dev `everyGroup` = each live group must contribute one valid signature; otherwise one valid
    ///      signature from any live key is enough. Keys of a broken algorithm are skipped entirely.
    function _authorise(bytes memory message, bytes[] calldata sigs, bool everyGroup) private {
        uint256 n = _modules.length;
        if (sigs.length != n) revert SignatureCount();
        bool mainLive;
        bool reserveLive;
        bool mainOk;
        bool reserveOk;
        for (uint256 i; i < n; ++i) {
            Module storage m = _modules[i];
            if (registry.isBroken(m.family.algorithm())) continue;
            bool isMain = m.group == Group.MAIN;
            if (isMain) mainLive = true;
            else reserveLive = true;
            if (sigs[i].length == 0) continue;
            if ((isMain && mainOk) || (!isMain && reserveOk)) continue;
            if (m.family.verify(m.key, message, sigs[i])) {
                if (isMain) mainOk = true;
                else reserveOk = true;
            }
        }
        if (!mainLive && !reserveLive) revert Frozen();
        bool ok = everyGroup ? ((!mainLive || mainOk) && (!reserveLive || reserveOk)) : (mainOk || reserveOk);
        if (!ok) revert NotAuthorised();
    }

    function _checkPolicy(Policy calldata policy) private pure {
        uint256 n = policy.modules.length;
        if (n == 0 || n > MAX_MODULES) revert BadPolicy();
        if (policy.assets.length != policy.dailyLimits.length || policy.assets.length > 8) revert BadPolicy();
        if (policy.policyDelay > MAX_POLICY_DELAY) revert BadPolicy();
        for (uint256 i; i < n; ++i) {
            if (address(policy.modules[i].family) == address(0) || policy.modules[i].key.length == 0) {
                revert BadPolicy();
            }
        }
    }

    function _setPolicy(Policy calldata policy) private {
        _checkPolicy(policy);
        delete _modules;
        for (uint256 i; i < policy.modules.length; ++i) {
            _modules.push(policy.modules[i]);
        }
        for (uint256 i; i < _limitedAssets.length; ++i) {
            delete dailyLimit[_limitedAssets[i]];
        }
        _limitedAssets = policy.assets;
        for (uint256 i; i < policy.assets.length; ++i) {
            dailyLimit[policy.assets[i]] = policy.dailyLimits[i];
        }
        policyDelay = policy.policyDelay;
    }

    function _header(string memory action) private view returns (bytes memory) {
        return abi.encodePacked("Cutaway v1\naction: ", action, "\nvault: ", address(this).toHexString());
    }

    function _footer(uint256 nonce_, uint64 deadline) private view returns (bytes memory) {
        return abi.encodePacked(
            "\nnonce: ",
            nonce_.toString(),
            "\nvalid until: ",
            uint256(deadline).toString(),
            "\nchain: ",
            block.chainid.toString()
        );
    }
}
