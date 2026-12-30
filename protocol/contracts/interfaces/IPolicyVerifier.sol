// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Pluggable verifier. The identifier is bound into every policy commitment.
/// The identifier names the proof system the policy accepts. The account chooses
/// which verifier contract checks a proof, and binds that contract's code hash
/// when it schedules an upgrade.
interface IPolicyVerifier {
    function verifierId() external view returns (bytes32);

    /// @dev Public inputs are the 17 field limbs documented in PARAMETERS.md.
    /// The implementation reverts when the proof is invalid.
    function verify(bytes calldata proof, uint256[17] calldata input) external view;
}
