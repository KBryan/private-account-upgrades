// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {AccountStorage} from "./AccountStorage.sol";
import {PolicyStore} from "./PolicyStore.sol";
import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";

/// @title StealthAccount
/// @notice Persistent shell for a policy-controlled account.
/// Funds and upgrade state stay here. Every call except a plain ether transfer
/// runs in the current logic contract.
/// The shell declares no functions besides receive and fallback, so a later
/// logic version can add a selector without a shell upgrade.
contract StealthAccount is AccountStorage {
    error ZeroPolicyHash();
    error ZeroImplementation();
    error ZeroVerifier();

    constructor(
        PolicyStore store_,
        IPolicyVerifier verifier_,
        address implementation_,
        bytes32 senderPolicyHash_
    ) {
        if (senderPolicyHash_ == bytes32(0)) revert ZeroPolicyHash();
        if (implementation_ == address(0) || implementation_.code.length == 0) revert ZeroImplementation();
        if (address(verifier_) == address(0) || address(verifier_).code.length == 0) revert ZeroVerifier();
        store = store_;
        verifier = verifier_;
        implementation = implementation_;
        senderPolicyHash = senderPolicyHash_;
    }

    receive() external payable {}

    fallback() external payable {
        address impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
