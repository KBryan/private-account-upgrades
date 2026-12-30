// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {VerifierV2} from "./verifier/Groth16VerifierV2.sol";

/// @notice Second Groth16 verifier deployment.
/// It returns the same policy-level identifier as the first adapter when both
/// are constructed with that identifier. Its runtime code hash still differs,
/// and the account binds that code hash in the upgrade record.
/// This is a verifier change. It is not a hash-based proof system.
contract PolicyVerifierV2 is IPolicyVerifier {
    VerifierV2 public immutable inner;
    bytes32 public immutable policyVerifierId;

    error EmptyVerifier();
    error ZeroVerifierId();

    constructor(VerifierV2 inner_, bytes32 policyVerifierId_) {
        if (address(inner_).code.length == 0) revert EmptyVerifier();
        if (policyVerifierId_ == bytes32(0)) revert ZeroVerifierId();
        inner = inner_;
        policyVerifierId = policyVerifierId_;
    }

    function verifierId() external view returns (bytes32) {
        return policyVerifierId;
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        inner.verifyProof(proof, input);
    }
}
