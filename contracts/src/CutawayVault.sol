// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISignatureFamily} from "./interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "./interfaces/IBreakRegistry.sol";
import {ICutawayFactory} from "./interfaces/ICutawayFactory.sol";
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
///         - Above it, each live group must sign. An asset without a daily limit always needs
///           every live group.
///         - A policy change (keys, limits, delays) needs every live group and waits `policyDelay`.
///           Only every live group together can cancel it.
///         - Recovery is for an owner who lost one group: one valid signature from any live key
///           queues a new policy that waits the longer `recoveryDelay`. Any live key of a group
///           that did not sign it can cancel it, and a normal policy change replaces it.
///         - When the BreakRegistry records a proven break of an algorithm, every key of that
///           algorithm stops counting at once: its group is cut away, and the other group carries
///           the vault on its own. No transaction on the vault is needed for that to happen.
///         - If every group is cut away, nothing moves.
///
///         Every signed text carries an id the signer picks (any 32 bytes) and a deadline, and can
///         be used once: the vault records the hash of each text it acts on. Nothing another key
///         signs can use up a text the owner signed, so a signature made in advance stays valid
///         whatever else happens in the vault in the meantime.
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

    /// @dev `recoveryDelay` must be at least `policyDelay`. A recovery needs a single key, so the
    ///      recovery delay is the time the owner has to notice and cancel a hostile one; zero
    ///      means any single key can take the vault over at once.
    struct Policy {
        Module[] modules;
        address[] assets;
        uint256[] dailyLimits;
        uint64 policyDelay;
        uint64 recoveryDelay;
    }

    /// @notice Every loop over keys or limited assets is bounded by these two caps.
    uint256 public constant MAX_MODULES = 4;
    uint256 public constant MAX_ASSETS = 8;
    uint64 public constant MAX_POLICY_DELAY = 30 days;
    /// @notice A single key can never take a vault over faster than this.
    uint64 public constant MIN_RECOVERY_DELAY = 1 hours;
    /// @notice Asset id used for native QOR.
    address public constant QOR = address(0);

    uint8 private constant MAIN_BIT = 1;
    uint8 private constant RESERVE_BIT = 2;

    IBreakRegistry public registry;
    uint64 public policyDelay;
    address public factory;
    uint64 public recoveryDelay;
    /// @notice For a pending recovery: the keys whose signatures queued it (bit i = key i). The
    ///         recovery applies only while at least one of them still counts.
    uint8 public recoveryKeys;
    bytes32 public pendingPolicyHash;
    uint64 public pendingPolicyEta;
    /// @notice True when the pending change is a recovery rather than a normal policy change.
    bool public pendingIsRecovery;
    /// @notice Groups that signed the pending recovery: 1 = MAIN, 2 = RESERVE, 3 = both.
    uint8 public recoverySigners;

    Module[] private _modules;
    address[] private _limitedAssets;
    mapping(address asset => uint256) public dailyLimit;
    /// @notice Amount of each asset that left on each UTC day (block.timestamp / 1 days).
    mapping(address asset => mapping(uint256 day => uint256)) public spentOn;
    /// @notice Ids of signed actions that have been carried out.
    /// @notice Signed texts already acted on, by keccak256 of the text. Keying by the whole text, not
    ///         the id alone, means a key holder who copies an id cannot spend it first.
    mapping(bytes32 messageHash => bool) public used;

    event Initialized(address indexed registry, uint256 modules);
    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(address indexed asset, address indexed to, uint256 amount, bool aboveLimit, bytes32 indexed id);
    event PolicyProposed(bytes32 indexed policyHash, uint64 eta, bytes32 indexed id);
    event RecoveryProposed(bytes32 indexed policyHash, uint64 eta, uint8 signers, bytes32 indexed id);
    event PolicyApplied(bytes32 indexed policyHash, uint256 modules);
    event PolicyCancelled(bytes32 indexed policyHash, bytes32 indexed id);

    error AlreadyInitialized();
    error BadPolicy();
    error Expired();
    error Frozen();
    error IdUsed();
    error RecoveryVoided();
    error NotAuthorised();
    error SignatureCount();
    error NoPendingPolicy();
    error PendingChange();
    error PolicyMismatch();
    error TooEarly();
    error UnusableModule(uint256 index);
    error TransferFailed();

    // ------------------------------------------------------------ set-up

    /// @dev Locks the implementation contract; clones start uninitialised.
    constructor() {
        factory = address(this);
    }

    /// @notice Called once by the factory, after it has checked every key.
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
        uint8 live;
        uint8 configured;
        uint256 n = _modules.length;
        for (uint256 i; i < n; ++i) {
            Module storage m = _modules[i];
            uint8 bit = _bit(m.group);
            configured |= bit;
            if (!registry.isBroken(m.family.algorithm())) live |= bit;
        }
        if (live == 0) return 3;
        if ((configured & MAIN_BIT) != 0 && (live & MAIN_BIT) == 0) return 1;
        if ((configured & RESERVE_BIT) != 0 && (live & RESERVE_BIT) == 0) return 2;
        return 0;
    }

    /// @notice Amount of `asset` that may still leave today on a single key.
    /// @dev Limits run by UTC calendar day (block.timestamp / 1 days), not by a rolling 24-hour
    ///      window. The whole limit is available again at 00:00 UTC, so one key can spend a day's
    ///      limit just before midnight and the next day's just after.
    ///      Cannot underflow: once `spent` reaches the limit (withdrawals above it, signed by every
    ///      live group, count too) the answer is 0. `spentOn` grows with checked arithmetic.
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
    function withdrawMessage(address asset, address to, uint256 amount, bytes32 id, uint64 deadline)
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
            _footer(id, deadline)
        );
    }

    /// @notice Text every live group signs to queue a policy change.
    function policyMessage(bytes32 hash_, bytes32 id, uint64 deadline) public view returns (bytes memory) {
        return _policyText("change policy", hash_, id, deadline);
    }

    /// @notice Text a single live key signs to queue a recovery.
    function recoveryMessage(bytes32 hash_, bytes32 id, uint64 deadline) public view returns (bytes memory) {
        return _policyText("recover", hash_, id, deadline);
    }

    /// @notice Text that cancels the pending change or recovery.
    function cancelMessage(bytes32 hash_, bytes32 id, uint64 deadline) public view returns (bytes memory) {
        return _policyText("cancel policy", hash_, id, deadline);
    }

    function policyHash(Policy calldata policy) public pure returns (bytes32) {
        return keccak256(abi.encode(policy));
    }

    // ------------------------------------------------------------ writes

    /// @notice Moves `amount` of `asset` to `to`. `sigs[i]` is the signature of key i (empty = none).
    /// @dev Checks, then effects, then the transfer, under `nonReentrant`. Both transfer paths
    ///      check their result: native QOR reverts with `TransferFailed` if the call fails, and
    ///      SafeERC20 reverts on a revert or a `false` return.
    function withdraw(address asset, address to, uint256 amount, uint64 deadline, bytes32 id, bytes[] calldata sigs)
        external
        nonReentrant
    {
        bytes memory message = withdrawMessage(asset, to, amount, id, deadline);
        _use(deadline, message);
        bool aboveLimit = amount > remainingToday(asset) || dailyLimit[asset] == 0;
        (uint8 signed, uint8 live,) = _authorise(message, sigs);
        if (aboveLimit ? signed != live : signed == 0) revert NotAuthorised();

        spentOn[asset][block.timestamp / 1 days] += amount;
        emit Withdrawn(asset, to, amount, aboveLimit, id);

        if (asset == QOR) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            IERC20(asset).safeTransfer(to, amount);
        }
    }

    /// @notice Queues a new policy (keys, limits, delays) that applies after `policyDelay`. Every
    ///         live group signs, and every key of the new policy proves possession by signing the
    ///         same text (`newSigs`). Replaces any pending change or recovery.
    function proposePolicy(
        Policy calldata policy,
        uint64 deadline,
        bytes32 id,
        bytes[] calldata sigs,
        bytes[] calldata newSigs
    ) external nonReentrant {
        _checkPolicy(policy);
        bytes32 h = policyHash(policy);
        bytes memory message = policyMessage(h, id, deadline);
        _use(deadline, message);
        (uint8 signed, uint8 live,) = _authorise(message, sigs);
        if (signed != live) revert NotAuthorised();
        _checkNewKeys(policy, message, newSigs);

        uint64 eta = uint64(block.timestamp) + policyDelay;
        pendingPolicyHash = h;
        pendingPolicyEta = eta;
        pendingIsRecovery = false;
        recoverySigners = 0;
        recoveryKeys = 0;
        emit PolicyProposed(h, eta, id);
    }

    /// @notice Queues a new policy on one valid signature from any live key, for an owner who lost
    ///         a group. It applies after `recoveryDelay`, unless a live key of a group that did not
    ///         sign it cancels it first or a normal policy change replaces it. It cannot replace a
    ///         pending change or another pending recovery. Every key of the new policy proves
    ///         possession by signing the same text (`newSigs`).
    function proposeRecovery(
        Policy calldata policy,
        uint64 deadline,
        bytes32 id,
        bytes[] calldata sigs,
        bytes[] calldata newSigs
    ) external nonReentrant {
        if (pendingPolicyHash != bytes32(0)) revert PendingChange();
        _checkPolicy(policy);
        bytes32 h = policyHash(policy);
        bytes memory message = recoveryMessage(h, id, deadline);
        _use(deadline, message);
        (uint8 signed,, uint8 keys) = _authorise(message, sigs);
        if (signed == 0) revert NotAuthorised();
        _checkNewKeys(policy, message, newSigs);

        uint64 eta = uint64(block.timestamp) + recoveryDelay;
        pendingPolicyHash = h;
        pendingPolicyEta = eta;
        pendingIsRecovery = true;
        recoverySigners = signed;
        recoveryKeys = keys;
        emit RecoveryProposed(h, eta, signed, id);
    }

    /// @notice Applies the queued policy once its delay has passed. Refused while no key of the
    ///         new policy is live, so a policy cut away during its delay never freezes the vault.
    ///         A recovery is also refused once every key that signed it has been cut away: a
    ///         proven break voids that algorithm's past signatures as well as its new ones.
    /// @dev Anyone may call it, by design: the policy was fixed by its hash when it was queued,
    ///      so the caller picks only the moment (after the delay), never the content. Running it
    ///      first or later changes nothing.
    function applyPolicy(Policy calldata policy) external nonReentrant {
        bytes32 h = pendingPolicyHash;
        if (h == bytes32(0)) revert NoPendingPolicy();
        if (policyHash(policy) != h) revert PolicyMismatch();
        if (block.timestamp < pendingPolicyEta) revert TooEarly();
        if (pendingIsRecovery && !_anySignerLive(recoveryKeys)) revert RecoveryVoided();
        if (!_anyLive(policy.modules)) revert Frozen();
        _clearPending();
        _setPolicy(policy);
        emit PolicyApplied(h, policy.modules.length);
    }

    /// @notice Cancels the pending change. A normal change needs every live group, the same
    ///         authority that queued it: a single stolen key cannot veto the owner. A recovery
    ///         needs one valid signature from a live key of a group that did not sign it, so the
    ///         owner's other group stops a recovery queued by a thief.
    function cancelPolicy(uint64 deadline, bytes32 id, bytes[] calldata sigs) external nonReentrant {
        bytes32 h = pendingPolicyHash;
        if (h == bytes32(0)) revert NoPendingPolicy();
        bytes memory message = cancelMessage(h, id, deadline);
        _use(deadline, message);
        (uint8 signed, uint8 live,) = _authorise(message, sigs);
        bool ok = pendingIsRecovery ? (signed & ~recoverySigners) != 0 : signed == live;
        if (!ok) revert NotAuthorised();
        _clearPending();
        emit PolicyCancelled(h, id);
    }

    // ---------------------------------------------------------- internals

    function _bit(Group group) private pure returns (uint8) {
        return group == Group.MAIN ? MAIN_BIT : RESERVE_BIT;
    }

    function _use(uint64 deadline, bytes memory message) private {
        if (block.timestamp > deadline) revert Expired();
        bytes32 key = keccak256(message);
        if (used[key]) revert IdUsed();
        used[key] = true;
    }

    /// @dev Checks `sigs` against the current keys. Keys of a broken algorithm are skipped entirely;
    ///      a family that reverts counts as no signature (fail closed). Returns the groups that
    ///      produced a valid signature and the groups that are live, as MAIN_BIT | RESERVE_BIT
    ///      masks, and the keys that produced them (bit i = key i). The loop runs over at most
    ///      MAX_MODULES keys.
    function _authorise(bytes memory message, bytes[] calldata sigs)
        private
        returns (uint8 signed, uint8 live, uint8 keys)
    {
        uint256 n = _modules.length;
        if (sigs.length != n) revert SignatureCount();
        for (uint256 i; i < n; ++i) {
            Module storage m = _modules[i];
            if (registry.isBroken(m.family.algorithm())) continue;
            uint8 bit = _bit(m.group);
            live |= bit;
            if (sigs[i].length == 0 || (signed & bit) != 0) continue;
            try m.family.verify(m.key, message, sigs[i]) returns (bool ok) {
                if (ok) {
                    signed |= bit;
                    keys |= uint8(1) << i;
                }
            } catch {}
        }
        if (live == 0) revert Frozen();
    }

    /// @dev Every key of a proposed policy: a family the factory allows, a key the family accepts
    ///      now, an algorithm without a proven break, and a signature over `message` by the key.
    function _checkNewKeys(Policy calldata policy, bytes memory message, bytes[] calldata newSigs) private {
        uint256 n = policy.modules.length;
        if (newSigs.length != n) revert SignatureCount();
        ICutawayFactory f = ICutawayFactory(factory);
        for (uint256 i; i < n; ++i) {
            Module calldata m = policy.modules[i];
            if (
                !f.isAllowedFamily(address(m.family)) || !m.family.checkKey(m.key)
                    || registry.isBroken(m.family.algorithm()) || !m.family.verify(m.key, message, newSigs[i])
            ) revert UnusableModule(i);
        }
    }

    function _anyLive(Module[] calldata modules_) private view returns (bool) {
        for (uint256 i; i < modules_.length; ++i) {
            if (!registry.isBroken(modules_[i].family.algorithm())) return true;
        }
        return false;
    }

    /// @dev Whether any key in `keys` (bit i = key i) still counts.
    function _anySignerLive(uint8 keys) private view returns (bool) {
        for (uint256 i; i < _modules.length; ++i) {
            if ((keys >> i) & 1 == 1 && !registry.isBroken(_modules[i].family.algorithm())) return true;
        }
        return false;
    }

    function _clearPending() private {
        pendingPolicyHash = bytes32(0);
        pendingPolicyEta = 0;
        pendingIsRecovery = false;
        recoverySigners = 0;
        recoveryKeys = 0;
    }

    function _checkPolicy(Policy calldata policy) private pure {
        uint256 n = policy.modules.length;
        if (n == 0 || n > MAX_MODULES) revert BadPolicy();
        if (policy.assets.length != policy.dailyLimits.length || policy.assets.length > MAX_ASSETS) revert BadPolicy();
        if (policy.policyDelay > MAX_POLICY_DELAY) revert BadPolicy();
        if (
            policy.recoveryDelay < policy.policyDelay || policy.recoveryDelay < MIN_RECOVERY_DELAY
                || policy.recoveryDelay > MAX_POLICY_DELAY
        ) revert BadPolicy();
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
        recoveryDelay = policy.recoveryDelay;
    }

    function _policyText(string memory action, bytes32 hash_, bytes32 id, uint64 deadline)
        private
        view
        returns (bytes memory)
    {
        return abi.encodePacked(_header(action), "\npolicy: ", uint256(hash_).toHexString(32), _footer(id, deadline));
    }

    function _header(string memory action) private view returns (bytes memory) {
        return abi.encodePacked("Cutaway v1\naction: ", action, "\nvault: ", address(this).toHexString());
    }

    function _footer(bytes32 id, uint64 deadline) private view returns (bytes memory) {
        return abi.encodePacked(
            "\nid: ",
            uint256(id).toHexString(32),
            "\nvalid until: ",
            uint256(deadline).toString(),
            "\nchain: ",
            block.chainid.toString()
        );
    }
}
