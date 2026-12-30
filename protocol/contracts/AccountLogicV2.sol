// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {AccountLogic} from "./AccountLogic.sol";

/// @title AccountLogicV2
/// @notice Upgrade target. Same authorization rules as the first logic, with a
/// distinct runtime code hash so the pending code hash names this version.
contract AccountLogicV2 is AccountLogic {
    function logicVersion() external pure override returns (uint256) {
        return 2;
    }
}
