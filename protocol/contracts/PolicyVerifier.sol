// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Verifier} from "./verifier/Groth16Verifier.sol";

/// @notice Adapter around the generated Groth16 verifier.
/// @dev `verifierId` is the policy-level identifier of this proof system and
/// setup. It is not the runtime code hash of this adapter. A later adapter for
/// the same setup returns the same identifier, so one policy can cover accounts
/// that have not all switched adapters yet.
/// The proof system is Groth16 over BLS12-381, not BN254. It is pairing
/// based and uses a local trusted setup. It is not a hash-based proof.
contract PolicyVerifier is IPolicyVerifier {
    Verifier public immutable inner;
    bytes32 public immutable policyVerifierId;

    error EmptyVerifier();
    error ZeroVerifierId();

    constructor(Verifier inner_, bytes32 policyVerifierId_) {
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
