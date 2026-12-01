// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayFactory} from "./CutawayFactory.sol";
import {DrillKit} from "./drill/DrillKit.sol";

/// @title CutawayRouter
/// @notice The single entry point a relayer calls. QoreChain EVM windows can be scoped to a short
///         list of target contracts, and Cutaway vaults are created on demand, so the relayer's
///         window lists this router, the factory and the drill kit, and the router forwards only to
///         contracts those two created (or to the public break registry).
/// @dev Vault actions carry their own authority in signatures and ignore msg.sender, so forwarding
///      adds no power. The router carries no value: whatever a relayer key holds stays with it.
///      Reverts from the target are passed through unchanged.
contract CutawayRouter {
    CutawayFactory public immutable factory;
    DrillKit public immutable drillKit;

    event Relayed(address indexed target, bytes4 indexed selector);

    error UnknownTarget(address target);

    constructor(CutawayFactory factory_, DrillKit drillKit_) {
        factory = factory_;
        drillKit = drillKit_;
    }

    function isKnown(address target) public view returns (bool) {
        return factory.isVault(target) || target == address(factory.defaultRegistry())
            || (address(drillKit) != address(0) && drillKit.isDrillContract(target));
    }

    function relay(address target, bytes calldata data) external returns (bytes memory ret) {
        if (!isKnown(target)) revert UnknownTarget(target);
        bool ok;
        (ok, ret) = target.call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        emit Relayed(target, data.length >= 4 ? bytes4(data[:4]) : bytes4(0));
    }
}
