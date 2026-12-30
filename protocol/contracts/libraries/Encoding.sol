// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Encodings pinned to draft ERC commit b17f7a06bac755084d5754d37ee1e22674d8dd0a.
/// The spend sighash adds a relayer fee and an expiry. The update sighash is
/// the draft encoding.
library Encoding {
    function policyKey(bytes32 secret, bytes32 programHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, programHash));
    }

    function salt(bytes32 secret, uint64 index) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, bytes8(index)));
    }

    function senderPolicyHash(bytes32 salt_, bytes32 policyKey_) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(salt_, policyKey_));
    }

    function senderCommitment(uint256 chainId, bytes32 accountOrNote) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), accountOrNote));
    }

    function senderCommitment(uint256 chainId, address account) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), account));
    }

    /// @notice Draft update sighash, used by `PolicyStore.set`.
    function updateSighash(
        uint256 chainId,
        address store,
        bytes32 policyKey_,
        uint64 nonce,
        bytes32 newCommitment
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), store, policyKey_, bytes8(nonce), newCommitment));
    }

    function spendSighash(
        uint256 chainId,
        address account,
        address recipient,
        uint256 amount,
        bytes32 calldataHash,
        uint64 nonce,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_SPEND_V2"),
            bytes8(uint64(chainId)),
            account,
            recipient,
            amount,
            calldataHash,
            bytes8(nonce),
            feeRecipient,
            feeAmount,
            bytes8(expiry)
        ));
    }

    /// @notice Schedule sighash. Distinct from spend, execute, and cancel.
    /// The implementation address and the verifier code hash are bound here
    /// and checked again at execution.
    function scheduleSighash(
        uint256 chainId,
        address account,
        address newImplementation,
        bytes32 codeHash,
        address newVerifier,
        bytes32 verifierCodeHash,
        bytes32 root,
        uint64 upgradeNonce,
        uint64 approvalExpiry,
        uint256 pendingExpiryBlock
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_UPGRADE_SCHEDULE_V2"),
            bytes8(uint64(chainId)),
            account,
            newImplementation,
            codeHash,
            newVerifier,
            verifierCodeHash,
            root,
            bytes8(upgradeNonce),
            bytes8(approvalExpiry),
            bytes8(uint64(pendingExpiryBlock))
        ));
    }

    /// @notice Execute sighash. A schedule proof cannot satisfy this digest.
    function executeSighash(
        uint256 chainId,
        address account,
        address pendingImplementation,
        bytes32 codeHash,
        address pendingVerifier,
        bytes32 verifierCodeHash,
        uint256 citedBlock,
        bytes32 root,
        uint64 upgradeNonce,
        uint64 approvalExpiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_UPGRADE_EXECUTE_V2"),
            bytes8(uint64(chainId)),
            account,
            pendingImplementation,
            codeHash,
            pendingVerifier,
            verifierCodeHash,
            bytes8(uint64(citedBlock)),
            root,
            bytes8(upgradeNonce),
            bytes8(approvalExpiry)
        ));
    }

    /// @notice Cancel sighash. Bound to the pending record and the upgrade nonce.
    function cancelSighash(
        uint256 chainId,
        address account,
        bytes32 codeHash,
        address pendingVerifier,
        uint256 citedBlock,
        uint64 upgradeNonce,
        uint64 approvalExpiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_UPGRADE_CANCEL_V2"),
            bytes8(uint64(chainId)),
            account,
            codeHash,
            pendingVerifier,
            bytes8(uint64(citedBlock)),
            bytes8(upgradeNonce),
            bytes8(approvalExpiry)
        ));
    }

    function limbs(bytes32 word) internal pure returns (uint256 hi, uint256 lo) {
        hi = uint256(word) >> 128;
        lo = uint256(word) & type(uint128).max;
    }
}
