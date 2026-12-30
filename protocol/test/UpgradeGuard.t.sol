// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {AccountFactory} from "../contracts/AccountFactory.sol";
import {AccountLogic} from "../contracts/AccountLogic.sol";
import {AccountLogicV2} from "../contracts/AccountLogicV2.sol";
import {AccountLogic} from "../contracts/AccountLogic.sol";
import {StealthAccount} from "../contracts/StealthAccount.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

/// @dev Accepts a proof only when the account set the expected approval flag
/// and the sighash matches the bound digest.
contract LevelVerifier is IPolicyVerifier {
    bytes32 public expectedSighash;
    uint256 public expectedUpdate;
    bytes32 public immutable id;

    constructor(bytes32 id_) {
        id = id_;
    }

    function bind(bytes32 sighash, uint256 isUpdate) external {
        expectedSighash = sighash;
        expectedUpdate = isUpdate;
    }

    function verifierId() external view returns (bytes32) {
        return id;
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        if (proof.length != 1 || proof[0] != 0x01) revert("proof");
        if (input[16] != expectedUpdate) revert("level");
        (uint256 hi, uint256 lo) = Encoding.limbs(expectedSighash);
        if (input[2] != hi || input[3] != lo) revert("sighash");
    }
}

/// @dev Accepts every proof. Used only as a malicious pending verifier.
contract AcceptAllVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

contract ReenterRecipient {
    AccountLogic public account;
    uint256 public root;
    bool public blocked;

    function arm(AccountLogic account_, uint256 root_) external {
        account = account_;
        root = root_;
    }

    receive() external payable {
        try account.spend(address(0xBEEF), 1, "", address(0), 0, type(uint64).max, root, hex"01") {
            blocked = false;
        } catch {
            blocked = true;
        }
    }
}

/// @notice Contract guards around the two-phase upgrade, with a binding verifier.
contract UpgradeGuardTest is Test {
    LevelVerifier v1;
    LevelVerifier v2;
    PolicyStore store;
    AccountLogic logic;
    AccountLogicV2 logicV2;
    AccountFactory factory;
    AccountLogic account;
    AccountLogic sibling;

    uint64 constant APPROVAL = type(uint64).max;

    function setUp() public {
        v1 = new LevelVerifier(bytes32(uint256(1)));
        v2 = new LevelVerifier(bytes32(uint256(1)));
        store = new PolicyStore(v1);
        logic = new AccountLogic();
        logicV2 = new AccountLogicV2();
        factory = new AccountFactory(store, v1, address(logic));
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(7)), bytes32(uint256(0xA11CE)));
        account = AccountLogic(payable(factory.create(sph)));
        sibling = AccountLogic(payable(factory.create(Encoding.senderPolicyHash(bytes32(uint256(8)), bytes32(uint256(0xA11CE))))));
        vm.deal(address(account), 1 ether);
        vm.deal(address(sibling), 1 ether);
    }

    function test_spendLevelCannotSchedule() public {
        uint256 root = store.currentRoot();
        v1.bind(_scheduleHash(address(account), root, 0), 0);
        vm.expectRevert();
        _scheduleCall(account, root);
        assertFalse(account.upgradePending());
    }

    function test_scheduleThenExecuteAfterDelay() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        assertTrue(account.upgradePending());
        assertEq(account.pendingCitedBlock(), block.number);
        assertEq(account.nonce(), 0);
        assertEq(account.upgradeNonce(), 1);

        v1.bind(_executeHash(account, root, APPROVAL), 1);
        v2.bind(_executeHash(account, root, APPROVAL), 1);
        vm.expectRevert(AccountLogic.DelayOpen.selector);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");

        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
        assertEq(address(account.verifier()), address(v2));
        assertFalse(account.upgradePending());
        assertEq(AccountLogic(address(account)).logicVersion(), 2);
        assertEq(account.upgradeNonce(), 2);
    }

    function test_scheduleProofCannotExecute() public {
        uint256 root = store.currentRoot();
        bytes32 scheduleHash = _scheduleHash(address(account), root, 0);
        v1.bind(scheduleHash, 1);
        _scheduleCall(account, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);

        v1.bind(scheduleHash, 1);
        v2.bind(scheduleHash, 1);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
        assertEq(account.implementation(), address(logic));
    }

    function test_siblingCannotUseAnotherAccountsSchedule() public {
        uint256 root = store.currentRoot();
        v1.bind(_scheduleHash(address(account), root, 0), 1);
        vm.expectRevert();
        _scheduleCall(sibling, root);
        assertFalse(sibling.upgradePending());
    }

    function test_pendingUpgradeSurvivesAFailedExecute() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        v1.bind(bytes32(uint256(0xdead)), 1);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
        assertEq(account.pendingImplementation(), address(logicV2));

        v1.bind(_executeHash(account, root, APPROVAL), 1);
        v2.bind(_executeHash(account, root, APPROVAL), 1);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    function test_spendLevelCannotExecute() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        v1.bind(_executeHash(account, root, APPROVAL), 0);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
        assertEq(account.implementation(), address(logic));
    }

    function test_executeUsesTheCurrentVerifier() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        // The pending verifier accepts the digest. The current verifier does not.
        v2.bind(_executeHash(account, root, APPROVAL), 1);
        v1.bind(bytes32(uint256(0xdead)), 1);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
    }

    function test_alwaysAcceptPendingVerifierCannotExecuteAfterReplacement() public {
        AcceptAllVerifier evil = new AcceptAllVerifier();
        uint256 root = store.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        bytes32 sighash = Encoding.scheduleSighash(
            block.chainid,
            address(account),
            address(logicV2),
            address(logicV2).codehash,
            address(evil),
            address(evil).codehash,
            bytes32(root),
            0,
            APPROVAL,
            pendingExpiry
        );
        v1.bind(sighash, 1);
        account.scheduleUpgrade(address(logicV2), evil, root, APPROVAL, pendingExpiry, hex"01");

        bytes32 next = bytes32(uint256(0xB0B));
        v1.bind(Encoding.updateSighash(block.chainid, address(store), bytes32(uint256(9)), 0, next), 1);
        store.set(bytes32(uint256(9)), next, 0, hex"01");
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);

        // The always-accept pending verifier would approve any proof. Execution
        // still asks the verifier this account currently trusts.
        v1.bind(bytes32(uint256(0xdead)), 1);
        uint256 fresh = store.currentRoot();
        vm.expectRevert();
        account.executeUpgrade(fresh, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
        assertEq(account.implementation(), address(logic));
    }

    function test_rootBornBeforeScheduleRejectedAfterStoreChange() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        uint256 cited = account.pendingCitedBlock();
        vm.roll(cited + 1);

        bytes32 nextKey = bytes32(uint256(0xB0B));
        v1.bind(Encoding.updateSighash(block.chainid, address(store), bytes32(uint256(9)), 0, nextKey), 1);
        store.set(bytes32(uint256(9)), nextKey, 0, hex"01");
        vm.roll(cited + store.MAX_ROOT_AGE() + 1);
        store.requireRecentRoot(root);

        v1.bind(_executeHash(account, root, APPROVAL), 1);
        vm.expectRevert(AccountLogic.BadRoot.selector);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
    }

    function test_sameBlockReplacementRejectsTheScheduleRoot() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        bytes32 nextKey = bytes32(uint256(0xB0B));
        v1.bind(Encoding.updateSighash(block.chainid, address(store), bytes32(uint256(9)), 0, nextKey), 1);
        store.set(bytes32(uint256(9)), nextKey, 0, hex"01");
        assertEq(store.replacedAt(root), account.pendingCitedBlock());

        vm.roll(account.pendingCitedBlock() + store.MAX_ROOT_AGE() + 1);
        v1.bind(_executeHash(account, root, APPROVAL), 1);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());

        uint256 fresh = store.currentRoot();
        v1.bind(_executeHash(account, fresh, APPROVAL), 1);
        v2.bind(_executeHash(account, fresh, APPROVAL), 1);
        account.executeUpgrade(fresh, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    function test_staleRootCannotScheduleOrOverwrite() public {
        uint256 oldRoot = store.currentRoot();
        _schedule(account, oldRoot);
        bytes32 nextKey = bytes32(uint256(0xB0B));
        v1.bind(Encoding.updateSighash(block.chainid, address(store), bytes32(uint256(9)), 0, nextKey), 1);
        store.set(bytes32(uint256(9)), nextKey, 0, hex"01");
        store.requireRecentRoot(oldRoot);

        v1.bind(_scheduleHash(address(account), oldRoot, account.upgradeNonce()), 1);
        vm.expectRevert(AccountLogic.NotCurrentRoot.selector);
        account.scheduleUpgrade(address(logic), v1, oldRoot, APPROVAL, block.number + 200, hex"01");
        assertEq(account.pendingImplementation(), address(logicV2));
    }

    function test_spendDoesNotConsumeTheUpgradeNonce() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        uint64 expiry = type(uint64).max;
        bytes32 spendHash = Encoding.spendSighash(
            block.chainid, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry
        );
        v1.bind(spendHash, 0);
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");
        assertEq(account.nonce(), 1);
        assertEq(account.upgradeNonce(), 1);

        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        v1.bind(_executeHash(account, root, APPROVAL), 1);
        v2.bind(_executeHash(account, root, APPROVAL), 1);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    function test_cancelUpgradeClearsThePendingRecord() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        bytes32 cancelHash = Encoding.cancelSighash(
            block.chainid,
            address(account),
            account.pendingCodeHash(),
            address(v2),
            account.pendingCitedBlock(),
            account.upgradeNonce(),
            APPROVAL
        );
        v1.bind(cancelHash, 1);
        account.cancelUpgrade(APPROVAL, hex"01");
        assertFalse(account.upgradePending());
        assertEq(account.implementation(), address(logic));
        assertEq(account.upgradeNonce(), 2);
    }

    function test_expiredPendingUpgradeCannotExecute() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        vm.roll(account.pendingExpiryBlock() + 1);
        v1.bind(_executeHash(account, root, APPROVAL), 1);
        vm.expectRevert(AccountLogic.PendingExpired.selector);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
    }

    function test_expiredUpgradeApprovalRejected() public {
        uint256 root = store.currentRoot();
        vm.warp(100);
        v1.bind(_scheduleHash(address(account), root, 0), 1);
        vm.expectRevert(AccountLogic.Expired.selector);
        account.scheduleUpgrade(address(logicV2), v2, root, 99, block.number + 200, hex"01");
    }

    function test_verifierWithoutCodeRejected() public {
        uint256 root = store.currentRoot();
        vm.expectRevert(AccountLogic.ZeroTarget.selector);
        account.scheduleUpgrade(address(logicV2), IPolicyVerifier(address(0x1234)), root, APPROVAL, block.number + 200, hex"01");
    }

    function test_swappedVerifierCodeHashRejected() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        // pendingVerifier is the third slot group. Overwrite it with another contract.
        AcceptAllVerifier other = new AcceptAllVerifier();
        vm.store(address(account), bytes32(uint256(7)), bytes32(uint256(uint160(address(other)))));
        assertEq(address(account.pendingVerifier()), address(other));
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        vm.expectRevert(AccountLogic.VerifierMismatch.selector);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logic));
    }

    function test_siblingCannotReplayAnExecute() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        _schedule(sibling, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        bytes32 accountHash = _executeHash(account, root, APPROVAL);
        v1.bind(accountHash, 1);
        v2.bind(accountHash, 1);
        vm.expectRevert();
        sibling.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(sibling.upgradePending());
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    function test_spendCannotCallUpgradeThroughPay() public {
        uint256 root = store.currentRoot();
        uint64 expiry = type(uint64).max;
        bytes memory data = abi.encodeWithSignature(
            "scheduleUpgrade(address,address,uint256,uint64,uint256,bytes)",
            address(logicV2),
            address(v2),
            root,
            APPROVAL,
            block.number + 200,
            hex"01"
        );
        bytes32 spendHash = Encoding.spendSighash(
            block.chainid, address(account), address(account), 0, keccak256(data), 0, address(0), 0, expiry
        );
        v1.bind(spendHash, 0);
        vm.expectRevert(AccountLogic.SelfCall.selector);
        account.spend(address(account), 0, data, address(0), 0, expiry, root, hex"01");
        assertFalse(account.upgradePending());
    }

    function test_spendRecipientCannotReenter() public {
        ReenterRecipient recipient = new ReenterRecipient();
        uint256 root = store.currentRoot();
        recipient.arm(account, root);
        uint64 expiry = type(uint64).max;
        v1.bind(
            Encoding.spendSighash(
                block.chainid, address(account), address(recipient), 1, keccak256(""), 0, address(0), 0, expiry
            ),
            0
        );
        account.spend(address(recipient), 1, "", address(0), 0, expiry, root, hex"01");
        assertTrue(recipient.blocked());
        assertEq(account.nonce(), 1);
        assertEq(address(recipient).balance, 1);
    }

    function test_directImplementationCallRejected() public {
        uint256 root = store.currentRoot();
        vm.expectRevert(AccountLogic.DirectCall.selector);
        logic.scheduleUpgrade(address(logicV2), v2, root, APPROVAL, block.number + 200, hex"01");
    }

    function test_siblingsMigrateSeparatelyWithSpendsBetween() public {
        uint256 root = store.currentRoot();
        _schedule(account, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        v1.bind(_executeHash(account, root, APPROVAL), 1);
        v2.bind(_executeHash(account, root, APPROVAL), 1);
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(address(account.verifier()), address(v2));
        assertEq(address(sibling.verifier()), address(v1));

        uint64 expiry = type(uint64).max;
        v2.bind(
            Encoding.spendSighash(block.chainid, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry),
            0
        );
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");

        v1.bind(
            Encoding.spendSighash(block.chainid, address(sibling), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry),
            0
        );
        sibling.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");

        _schedule(sibling, root);
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        v1.bind(_executeHash(sibling, root, APPROVAL), 1);
        v2.bind(_executeHash(sibling, root, APPROVAL), 1);
        sibling.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertEq(address(sibling.verifier()), address(v2));

        v2.bind(
            Encoding.spendSighash(
                block.chainid, address(sibling), address(0xBEEF), 1, keccak256(""), sibling.nonce(), address(0), 0, expiry
            ),
            0
        );
        sibling.spend(address(0xBEEF), 1, "", address(0), 0, expiry, root, hex"01");
        assertEq(address(0xBEEF).balance, 3);
    }

    /// Reproduction: passes while the bug is present.
    /// An unrelated store update after the schedule creates a root that is newer
    /// than the schedule but still holds the old policy. That root stays usable
    /// for MAX_ROOT_AGE blocks after the owner replaces the policy.
    function test_repro_rootBetweenScheduleAndReplacementIsAccepted() public {
        (uint256 cited, uint256 oldPolicyRoot) = _scheduleUnrelatedUpdateThenReplace(2);
        vm.roll(cited + 65);
        _bindExecute(oldPolicyRoot);
        account.executeUpgrade(oldPolicyRoot, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    /// A replacement as late as S+64 can still be bypassed through S+128.
    function test_repro_lateReplacementLastBlock() public {
        (uint256 cited, uint256 oldPolicyRoot) = _scheduleUnrelatedUpdateThenReplace(64);
        vm.roll(cited + 129);
        _bindExecute(oldPolicyRoot);
        vm.expectRevert(PolicyStore.StaleRoot.selector);
        account.executeUpgrade(oldPolicyRoot, APPROVAL, hex"01", hex"01");
        vm.roll(cited + 128);
        account.executeUpgrade(oldPolicyRoot, APPROVAL, hex"01", hex"01");
        assertEq(account.implementation(), address(logicV2));
    }

    function _scheduleUnrelatedUpdateThenReplace(uint256 replaceAfter)
        internal
        returns (uint256 cited, uint256 oldPolicyRoot)
    {
        _schedule(account, store.currentRoot());
        cited = account.pendingCitedBlock();
        vm.roll(cited + 1);
        _set(bytes32(uint256(9)), bytes32(uint256(0xB0B)), 0); // unrelated policy
        oldPolicyRoot = store.currentRoot();
        vm.roll(cited + replaceAfter);
        _set(bytes32(uint256(0xA11CE)), bytes32(uint256(0xCAFE)), 1); // this account's policy
        assertTrue(store.currentRoot() != oldPolicyRoot);
    }

    function _set(bytes32 key, bytes32 next, uint32 low) internal {
        v1.bind(Encoding.updateSighash(block.chainid, address(store), key, store.nonces(key), next), 1);
        store.set(key, next, low, hex"01");
    }

    function _bindExecute(uint256 root) internal {
        bytes32 h = _executeHash(account, root, APPROVAL);
        v1.bind(h, 1);
        v2.bind(h, 1);
    }

    function _schedule(AccountLogic target, uint256 root) internal {
        v1.bind(_scheduleHash(address(target), root, target.upgradeNonce()), 1);
        _scheduleCall(target, root);
    }

    function _scheduleCall(AccountLogic target, uint256 root) internal {
        target.scheduleUpgrade(address(logicV2), v2, root, APPROVAL, block.number + 200, hex"01");
    }

    function _scheduleHash(address target, uint256 root, uint64 upgradeNonce) internal view returns (bytes32) {
        return Encoding.scheduleSighash(
            block.chainid,
            target,
            address(logicV2),
            address(logicV2).codehash,
            address(v2),
            address(v2).codehash,
            bytes32(root),
            upgradeNonce,
            APPROVAL,
            block.number + 200
        );
    }

    function _executeHash(AccountLogic target, uint256 root, uint64 approvalExpiry) internal view returns (bytes32) {
        return Encoding.executeSighash(
            block.chainid,
            address(target),
            target.pendingImplementation(),
            target.pendingCodeHash(),
            address(target.pendingVerifier()),
            target.pendingVerifierCodeHash(),
            target.pendingCitedBlock(),
            bytes32(root),
            target.upgradeNonce(),
            approvalExpiry
        );
    }
}
