// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {PolicyStore} from "./PolicyStore.sol";
import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";

/// @notice Storage shared by the account shell and every logic contract.
/// Logic runs by delegatecall in the shell's storage, so the shell and every
/// logic version must keep this layout identical. New fields are appended only.
/// A logic contract must not declare its own storage, and must not insert a
/// field before an existing one. The reentrancy lock lives in transient storage
/// and is not part of this layout.
contract AccountStorage {
    PolicyStore public store;
    IPolicyVerifier public verifier;
    address public implementation;
    bytes32 public senderPolicyHash;
    uint64 public nonce;

    bytes32 public pendingCodeHash;
    address public pendingImplementation;
    IPolicyVerifier public pendingVerifier;
    uint256 public pendingCitedBlock;
    uint256 public pendingRoot;
    bool public upgradePending;

    uint64 public upgradeNonce;
    bytes32 public pendingVerifierCodeHash;
    uint256 public pendingExpiryBlock;
}
