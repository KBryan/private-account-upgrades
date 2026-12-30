// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {AccountStorage} from "./AccountStorage.sol";
import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @title AccountLogic
/// @notice First logic version. Spends, the escape hatch, and the two-phase upgrade.
/// @dev scheduleUpgrade, executeUpgrade, and cancelUpgrade each verify a proof
/// themselves. They set is_update, so a spend proof cannot authorize an upgrade.
/// The approval flag is written by this contract. The caller does not supply it.
/// Execution is authorized by the verifier this account currently trusts.
/// A proof under the pending verifier is only a liveness check.
contract AccountLogic is AccountStorage {
    uint256 public constant MAX_PENDING_LIFE = 256;

    error CallFailed();
    error Expired();
    error BadFee();
    error BadRoot();
    error NotCurrentRoot();
    error NoPendingUpgrade();
    error DelayOpen();
    error PendingExpired();
    error BadPendingExpiry();
    error CodeHashMismatch();
    error VerifierMismatch();
    error ZeroTarget();
    error DirectCall();
    error SelfCall();
    error VerifierIdMismatch();
    error Reentered();

    uint256 private constant LOCK_SLOT = uint256(keccak256("ppk.account.lock")) - 1;

    event Spent(address indexed recipient, uint256 amount, uint64 nonce, bool escape);
    event UpgradeScheduled(
        bytes32 indexed codeHash,
        address implementation,
        address verifier,
        uint256 citedBlock,
        uint256 root,
        uint256 expiryBlock
    );
    event UpgradeCancelled(bytes32 indexed codeHash, address implementation, address verifier);
    event Upgraded(bytes32 indexed codeHash, address implementation, address verifier);

    /// @dev The bare logic contract has no account storage. A direct call must
    /// not spend or upgrade using that empty storage.
    modifier onlyAccount() {
        if (address(store) == address(0) || implementation == address(0)) revert DirectCall();
        _;
    }

    /// @dev Transient lock. A verifier or a spend recipient must not reenter
    /// spend, escape, schedule, execute, or cancel on the same account.
    modifier nonReentrant() {
        uint256 slot = LOCK_SLOT;
        uint256 locked;
        assembly {
            locked := tload(slot)
        }
        if (locked != 0) revert Reentered();
        assembly {
            tstore(slot, 1)
        }
        _;
        assembly {
            tstore(slot, 0)
        }
    }

    /// @notice Logic version recorded in the runtime code.
    function logicVersion() external pure virtual returns (uint256) {
        return 1;
    }

    function spend(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external onlyAccount nonReentrant {
        store.requireRecentRoot(root);
        _authorizeSpend(recipient, amount, data, feeRecipient, feeAmount, expiry, bytes32(root), proof, false, bytes32(0), bytes32(0));
        emit Spent(recipient, amount, nonce - 1, false);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    function escape(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        bytes32 policyKey,
        bytes calldata proof
    ) external onlyAccount nonReentrant {
        bytes32 stored = store.policyCommitments(policyKey);
        _authorizeSpend(recipient, amount, data, feeRecipient, feeAmount, expiry, bytes32(0), proof, true, policyKey, stored);
        emit Spent(recipient, amount, nonce - 1, true);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    /// @notice Record a pending upgrade. The cited root must be current now.
    /// A later schedule may replace the pending record only with another current root.
    function scheduleUpgrade(
        address newImplementation,
        IPolicyVerifier newVerifier,
        uint256 root,
        uint64 approvalExpiry,
        uint256 pendingExpiry,
        bytes calldata proof
    ) external onlyAccount nonReentrant {
        if (block.timestamp > approvalExpiry) revert Expired();
        if (newImplementation == address(0) || newImplementation.code.length == 0) revert ZeroTarget();
        if (address(newVerifier) == address(0) || address(newVerifier).code.length == 0) revert ZeroTarget();
        if (newVerifier.verifierId() != verifier.verifierId()) revert VerifierIdMismatch();
        if (root == 0 || root != store.currentRoot()) revert NotCurrentRoot();
        if (pendingExpiry <= block.number + store.MAX_ROOT_AGE()) revert BadPendingExpiry();
        if (pendingExpiry > block.number + MAX_PENDING_LIFE) revert BadPendingExpiry();

        bytes32 codeHash = newImplementation.codehash;
        bytes32 verifierCodeHash = address(newVerifier).codehash;
        bytes32 sighash = Encoding.scheduleSighash(
            block.chainid,
            address(this),
            newImplementation,
            codeHash,
            address(newVerifier),
            verifierCodeHash,
            bytes32(root),
            upgradeNonce,
            approvalExpiry,
            pendingExpiry
        );
        _verifyUpgrade(verifier, sighash, bytes32(root), proof);

        pendingCodeHash = codeHash;
        pendingImplementation = newImplementation;
        pendingVerifier = newVerifier;
        pendingVerifierCodeHash = verifierCodeHash;
        pendingCitedBlock = block.number;
        pendingRoot = root;
        pendingExpiryBlock = pendingExpiry;
        upgradePending = true;
        upgradeNonce += 1;
        emit UpgradeScheduled(codeHash, newImplementation, address(newVerifier), block.number, root, pendingExpiry);
    }

    /// @notice Apply the pending upgrade after MAX_ROOT_AGE blocks.
    /// The current verifier authorizes execution at update level.
    /// If the pending verifier is different, it must also accept a proof of the
    /// same statement. That second check is liveness, not authority.
    function executeUpgrade(
        uint256 root,
        uint64 approvalExpiry,
        bytes calldata proof,
        bytes calldata newProof
    ) external onlyAccount nonReentrant {
        if (!upgradePending) revert NoPendingUpgrade();
        if (block.timestamp > approvalExpiry) revert Expired();
        if (block.number > pendingExpiryBlock) revert PendingExpired();
        if (block.number <= pendingCitedBlock + store.MAX_ROOT_AGE()) revert DelayOpen();
        _requireExecuteRoot(root);
        if (pendingImplementation.code.length == 0 || pendingImplementation.codehash != pendingCodeHash) {
            revert CodeHashMismatch();
        }
        if (address(pendingVerifier).code.length == 0 || address(pendingVerifier).codehash != pendingVerifierCodeHash) {
            revert VerifierMismatch();
        }

        bytes32 sighash = Encoding.executeSighash(
            block.chainid,
            address(this),
            pendingImplementation,
            pendingCodeHash,
            address(pendingVerifier),
            pendingVerifierCodeHash,
            pendingCitedBlock,
            bytes32(root),
            upgradeNonce,
            approvalExpiry
        );
        _verifyUpgrade(verifier, sighash, bytes32(root), proof);
        if (address(pendingVerifier) != address(verifier)) {
            _verifyUpgrade(pendingVerifier, sighash, bytes32(root), newProof);
        }

        implementation = pendingImplementation;
        verifier = pendingVerifier;
        _clearPending();
        upgradeNonce += 1;
        emit Upgraded(implementation.codehash, implementation, address(verifier));
    }

    /// @notice Drop a pending upgrade. The current verifier checks an update-level proof.
    function cancelUpgrade(uint64 approvalExpiry, bytes calldata proof) external onlyAccount nonReentrant {
        if (!upgradePending) revert NoPendingUpgrade();
        if (block.timestamp > approvalExpiry) revert Expired();
        uint256 root = store.currentRoot();
        bytes32 sighash = Encoding.cancelSighash(
            block.chainid,
            address(this),
            pendingCodeHash,
            address(pendingVerifier),
            pendingCitedBlock,
            upgradeNonce,
            approvalExpiry
        );
        _verifyUpgrade(verifier, sighash, bytes32(root), proof);
        emit UpgradeCancelled(pendingCodeHash, pendingImplementation, address(pendingVerifier));
        _clearPending();
        upgradeNonce += 1;
    }

    /// @dev The execute root must be current now, or it must have stayed current
    /// after the schedule block. A root replaced in the schedule block does not
    /// qualify. If the store changed after the schedule, a root born at or before
    /// the schedule cannot execute, even if that root is still recent.
    function _requireExecuteRoot(uint256 root) internal view {
        store.requireRecentRoot(root);
        if (root == store.currentRoot()) return;
        if (store.replacedAt(root) <= pendingCitedBlock) revert BadRoot();
        if (store.lastRootChange() > pendingCitedBlock && store.rootBornAt(root) <= pendingCitedBlock) {
            revert BadRoot();
        }
    }

    function _clearPending() internal {
        upgradePending = false;
        pendingCodeHash = bytes32(0);
        pendingImplementation = address(0);
        pendingVerifier = IPolicyVerifier(address(0));
        pendingVerifierCodeHash = bytes32(0);
        pendingCitedBlock = 0;
        pendingRoot = 0;
        pendingExpiryBlock = 0;
    }

    function _authorizeSpend(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        bytes32 root,
        bytes calldata proof,
        bool publicPath,
        bytes32 policyKey,
        bytes32 stored
    ) internal {
        if (block.timestamp > expiry) revert Expired();
        if (feeAmount != 0 && feeRecipient == address(0)) revert BadFee();
        bytes32 sighash = Encoding.spendSighash(
            block.chainid,
            address(this),
            recipient,
            amount,
            keccak256(data),
            nonce,
            feeRecipient,
            feeAmount,
            expiry
        );
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(this));
        uint256[17] memory input = _inputs(sender, sighash, root, publicPath, policyKey, stored, verifier.verifierId(), 0);
        verifier.verify(proof, input);
        nonce += 1;
    }

    /// @dev The upgrade proof always uses the private path and is_update = 1.
    /// The public verifier identifier is the policy-level id returned by the
    /// verifier contract being called.
    function _verifyUpgrade(
        IPolicyVerifier proofVerifier,
        bytes32 sighash,
        bytes32 root,
        bytes calldata proof
    ) internal view {
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(this));
        uint256[17] memory input = _inputs(
            sender,
            sighash,
            root,
            false,
            bytes32(0),
            bytes32(0),
            proofVerifier.verifierId(),
            1
        );
        proofVerifier.verify(proof, input);
    }

    function _inputs(
        bytes32 sender,
        bytes32 sighash,
        bytes32 root,
        bool publicPath,
        bytes32 policyKey,
        bytes32 stored,
        bytes32 verifierId,
        uint256 isUpdate
    ) internal view returns (uint256[17] memory input) {
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(root);
        (input[6], input[7]) = Encoding.limbs(senderPolicyHash);
        if (publicPath) {
            (input[8], input[9]) = Encoding.limbs(policyKey);
            (input[10], input[11]) = Encoding.limbs(stored);
        }
        (input[12], input[13]) = Encoding.limbs(verifierId);
        input[14] = 1;
        input[15] = publicPath ? 1 : 0;
        input[16] = isUpdate;
    }

    function _pay(address recipient, uint256 amount, bytes calldata data) internal {
        if (recipient == address(this)) revert SelfCall();
        (bool ok,) = recipient.call{value: amount}(data);
        if (!ok) revert CallFailed();
    }

    function _payFee(address feeRecipient, uint256 feeAmount) internal {
        if (feeAmount == 0) return;
        if (feeRecipient == address(this)) revert SelfCall();
        (bool ok,) = feeRecipient.call{value: feeAmount}("");
        if (!ok) revert CallFailed();
    }
}
