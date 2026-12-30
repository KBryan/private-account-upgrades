// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {PolicyVerifier} from "../contracts/PolicyVerifier.sol";
import {PolicyVerifierV2} from "../contracts/PolicyVerifierV2.sol";
import {Verifier} from "../contracts/verifier/Groth16Verifier.sol";
import {VerifierV2} from "../contracts/verifier/Groth16VerifierV2.sol";
import {AccountFactory} from "../contracts/AccountFactory.sol";
import {AccountLogic} from "../contracts/AccountLogic.sol";
import {AccountLogicV2} from "../contracts/AccountLogicV2.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";

contract AcceptAllVerifier is IPolicyVerifier {
    bytes32 public immutable id;

    constructor(bytes32 id_) {
        id = id_;
    }

    function verifierId() external view returns (bytes32) {
        return id;
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

/// @notice Real Groth16 proofs for the private upgrade, including a verifier change.
contract UpgradeProofTest is Test {
    PolicyStore store;
    PolicyVerifier v1;
    PolicyVerifierV2 v2;
    AccountLogic logic;
    AccountLogicV2 logicV2;
    AccountFactory factory;
    AccountLogic account;
    AccountLogic sibling;

    bytes32 secret = bytes32(uint256(0x11) * _repeat());
    bytes[] spendSecrets;
    bytes[] updateSecrets;
    bytes[] guardianSecrets;
    bytes[] pubs;
    bytes policy;
    bytes32 policyKey;
    bytes32 policyVerifierId;

    uint64 constant APPROVAL = type(uint64).max;

    // Store updates in order, so the prover can rebuild the tree after a stranger's update.
    string ops;
    uint32 rotateLow;

    function setUp() public {
        if (!vm.exists("prover/keys/proving.key")) vm.skip(true);
        Verifier inner = new Verifier();
        policyVerifierId = address(inner).codehash;
        v1 = new PolicyVerifier(inner, policyVerifierId);
        v2 = new PolicyVerifierV2(new VerifierV2(), policyVerifierId);
        store = new PolicyStore(v1);
        store.allowVerifier(v2);
        logic = new AccountLogic();
        logicV2 = new AccountLogicV2();
        factory = new AccountFactory(store, v1, address(logic));
        _loadKeys();
        policy = _policy(policyVerifierId);
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        account = AccountLogic(payable(factory.create(_sph(0))));
        sibling = AccountLogic(payable(factory.create(_sph(1))));
        vm.deal(address(account), 1 ether);
        vm.deal(address(sibling), 1 ether);
    }

    function test_privateUpgradeChangesVerifier() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        bytes memory scheduleProof =
            _proveSchedule(address(account), 0, policy, updateSecrets, root, account.upgradeNonce(), pendingExpiry);

        bytes memory spendProof = _proveUpgradeFlag(
            address(account), 0, policy, spendSecrets, root, account.upgradeNonce(), pendingExpiry, false
        );
        vm.expectRevert();
        account.scheduleUpgrade(address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, spendProof);

        uint256 gasBefore = gasleft();
        account.scheduleUpgrade(
            address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, scheduleProof
        );
        emit log_named_uint("schedule upgrade gas", gasBefore - gasleft());
        assertTrue(account.upgradePending());
        assertEq(v1.verifierId(), v2.verifierId());

        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, scheduleProof, scheduleProof);

        vm.expectRevert();
        sibling.scheduleUpgrade(
            address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, scheduleProof
        );

        bytes memory execProof = _proveExecute(address(account), 0, policy, updateSecrets, root, account.upgradeNonce());
        gasBefore = gasleft();
        account.executeUpgrade(root, APPROVAL, execProof, execProof);
        emit log_named_uint("execute upgrade gas", gasBefore - gasleft());
        assertEq(account.implementation(), address(logicV2));
        assertEq(address(account.verifier()), address(v2));
        assertEq(AccountLogic(address(account)).logicVersion(), 2);

        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 sighash = Encoding.spendSighash(
            block.chainid, address(account), address(0xBEEF), 0.01 ether, keccak256(""), account.nonce(), address(0), 0, expiry
        );
        bytes memory spend = _proveSpend(address(account), 0, policy, spendSecrets, root, sighash);
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, spend);
        assertEq(address(0xBEEF).balance, 0.01 ether);

        // The sibling is still on the first verifier and can still spend.
        bytes32 siblingHash = Encoding.spendSighash(
            block.chainid, address(sibling), address(0xBEEF), 0.01 ether, keccak256(""), sibling.nonce(), address(0), 0, expiry
        );
        bytes memory siblingSpend = _proveSpend(address(sibling), 1, policy, spendSecrets, root, siblingHash);
        sibling.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, siblingSpend);
        assertEq(address(sibling.verifier()), address(v1));
    }

    function test_replacedPolicyCannotExecutePendingUpgrade() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        bytes memory scheduleProof =
            _proveSchedule(address(account), 0, policy, updateSecrets, root, account.upgradeNonce(), pendingExpiry);
        account.scheduleUpgrade(
            address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, scheduleProof
        );

        bytes memory oldPolicy = policy;
        bytes[] memory oldUpdate = _copy(updateSecrets);
        _rotateKeys();
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        root = store.currentRoot();

        try this.proveExecuteExternal(address(account), oldPolicy, oldUpdate, root, account.upgradeNonce()) {
            revert("replaced policy proved");
        } catch {
            assertTrue(account.upgradePending());
        }
        assertEq(account.implementation(), address(logic));

        bytes memory fresh = _proveExecute(address(account), 0, policy, updateSecrets, root, account.upgradeNonce());
        account.executeUpgrade(root, APPROVAL, fresh, fresh);
        assertEq(account.implementation(), address(logicV2));
    }

    function test_alwaysAcceptPendingVerifierCannotExecuteAfterReplacement() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        AcceptAllVerifier evil = new AcceptAllVerifier(policyVerifierId);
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
            account.upgradeNonce(),
            APPROVAL,
            pendingExpiry
        );
        bytes memory scheduleProof = _provePrivate(address(account), 0, policy, updateSecrets, root, sighash, 1);
        account.scheduleUpgrade(address(logicV2), evil, root, APPROVAL, pendingExpiry, scheduleProof);

        _rotateKeys();
        vm.roll(block.number + store.MAX_ROOT_AGE() + 1);
        root = store.currentRoot();

        vm.expectRevert();
        account.executeUpgrade(root, APPROVAL, hex"01", hex"01");
        assertTrue(account.upgradePending());
        assertEq(account.implementation(), address(logic));
    }

    // A stranger updates their own policy just before the owner's transaction lands.

    function test_rootRace_execute() public {
        _realSchedule();
        vm.roll(account.pendingCitedBlock() + 65);
        uint256 root = store.currentRoot();
        bytes memory proof = _proveExecute(address(account), 0, policy, updateSecrets, root, account.upgradeNonce());
        _strangerUpdates();
        vm.expectRevert(AccountLogic.NotCurrentRoot.selector);
        account.executeUpgrade(root, APPROVAL, proof, proof);
        assertEq(account.implementation(), address(logic));
    }

    function test_rootRace_schedule() public {
        uint256 root = store.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        bytes memory proof = _proveSchedule(address(account), 0, policy, updateSecrets, root, 0, pendingExpiry);
        _strangerUpdates();
        vm.expectRevert(AccountLogic.NotCurrentRoot.selector);
        account.scheduleUpgrade(address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, proof);
        assertFalse(account.upgradePending());
    }

    function test_rootRace_cancel() public {
        _realSchedule();
        uint256 root = store.currentRoot();
        bytes32 sighash = Encoding.cancelSighash(
            block.chainid,
            address(account),
            account.pendingCodeHash(),
            address(v2),
            account.pendingCitedBlock(),
            account.upgradeNonce(),
            APPROVAL
        );
        bytes memory proof = _provePrivate(address(account), 0, policy, updateSecrets, root, sighash, 1);
        uint256 clean = vm.snapshotState();
        account.cancelUpgrade(APPROVAL, proof);
        assertFalse(account.upgradePending());
        vm.revertToState(clean);

        _strangerUpdates();
        vm.expectRevert();
        account.cancelUpgrade(APPROVAL, proof);
        assertTrue(account.upgradePending());
    }

    // The replaced policy holds a valid proof for the root between schedule and rotation.

    function test_replacedPolicy_rotatedAt2() public {
        _replacedPolicy(2, AccountLogic.NotCurrentRoot.selector);
    }

    function test_replacedPolicy_rotatedAt64() public {
        _replacedPolicy(64, AccountLogic.NotCurrentRoot.selector);
    }

    function test_replacedPolicy_rotatedAt65() public {
        _replacedPolicy(65, AccountLogic.NotCurrentRoot.selector);
    }

    function _replacedPolicy(uint256 rotateAt, bytes4 err) internal {
        _realSchedule();
        uint256 cited = account.pendingCitedBlock();
        vm.roll(cited + 1);
        _strangerUpdates();
        uint256 root = store.currentRoot();
        bytes memory proof = _proveExecute(address(account), 0, policy, updateSecrets, root, account.upgradeNonce());
        vm.roll(cited + rotateAt);
        uint256 beforeRotation = vm.snapshotState();
        _rotateKeys();
        vm.roll(cited + 65);
        if (err != bytes4(0)) vm.expectRevert(err);
        account.executeUpgrade(root, APPROVAL, proof, proof);
        assertEq(account.implementation() == address(logicV2), err == bytes4(0));

        // Control: without the rotation, the same proof is accepted.
        vm.revertToState(beforeRotation);
        vm.roll(cited + 65);
        account.executeUpgrade(root, APPROVAL, proof, proof);
        assertEq(account.implementation(), address(logicV2));
    }

    function _realSchedule() internal {
        uint256 root = store.currentRoot();
        uint256 pendingExpiry = block.number + 200;
        bytes memory proof =
            _proveSchedule(address(account), 0, policy, updateSecrets, root, account.upgradeNonce(), pendingExpiry);
        account.scheduleUpgrade(address(logicV2), IPolicyVerifier(address(v2)), root, APPROVAL, pendingExpiry, proof);
    }

    /// @dev The stranger has their own secret, keys and policy, and a real update proof.
    function _strangerUpdates() internal {
        bytes32 ownerSecret = secret;
        bytes32 ownerKey = policyKey;
        bytes memory ownerPolicy = policy;
        bytes[] memory ownerPubs = _copy(pubs);

        bytes[] memory keys = new bytes[](3);
        for (uint256 i = 0; i < 3; i++) (keys[i], pubs[3 + i]) = _freshKey();
        secret = keccak256("stranger");
        policy = _policy(policyVerifierId);
        policyKey = Encoding.policyKey(secret, keccak256(policy));
        bytes32 key = policyKey;
        bytes32 next = keccak256("stranger next");
        bytes memory proof = _proveUpdate(
            policy,
            keys,
            Encoding.senderCommitment(block.chainid, address(store)),
            Encoding.updateSighash(block.chainid, address(store), key, 0, next),
            bytes32(0)
        );
        store.set(key, next, 0, proof);
        ops = string.concat('{"key":"', vm.toString(key), '","value":"', vm.toString(next), '"}');

        (secret, policyKey, policy, pubs) = (ownerSecret, ownerKey, ownerPolicy, ownerPubs);
        rotateLow = key < ownerKey ? 1 : 0;
    }

    function proveExecuteExternal(
        address account_,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        uint64 upgradeNonce
    ) external returns (bytes memory) {
        return _proveExecute(account_, 0, policy_, keys, root, upgradeNonce);
    }

    function _rotateKeys() internal {
        bytes memory currentPolicy = policy;
        bytes[] memory currentUpdate = _copy(updateSecrets);
        bytes[] memory nextPubs = new bytes[](9);
        for (uint256 i = 0; i < 3; i++) {
            (spendSecrets[i], nextPubs[i]) = _freshKey();
            (updateSecrets[i], nextPubs[3 + i]) = _freshKey();
            nextPubs[6 + i] = pubs[6 + i];
        }
        pubs = nextPubs;
        bytes memory nextPolicy = _policyWithKeys(policyVerifierId);
        bytes32 nextCommitment = Encoding.policyKey(secret, keccak256(nextPolicy));
        bytes32 sender = Encoding.senderCommitment(block.chainid, address(store));
        bytes32 sighash =
            Encoding.updateSighash(block.chainid, address(store), policyKey, store.nonces(policyKey), nextCommitment);
        bytes memory proof =
            _proveUpdate(currentPolicy, currentUpdate, sender, sighash, store.policyCommitments(policyKey));
        store.set(policyKey, nextCommitment, rotateLow, proof);
        policy = nextPolicy;
    }

    function _freshKey() internal returns (bytes memory secretKey, bytes memory publicKey) {
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "keygen";
        string memory json = string(vm.ffi(cmd));
        return (vm.parseJsonBytes(json, ".secret"), vm.parseJsonBytes(json, ".public"));
    }

    function _proveSchedule(
        address account_,
        uint64 index,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        uint64 upgradeNonce,
        uint256 pendingExpiry
    ) internal returns (bytes memory) {
        bytes32 sighash = Encoding.scheduleSighash(
            block.chainid,
            account_,
            address(logicV2),
            address(logicV2).codehash,
            address(v2),
            address(v2).codehash,
            bytes32(root),
            upgradeNonce,
            APPROVAL,
            pendingExpiry
        );
        return _provePrivate(account_, index, policy_, keys, root, sighash, 1);
    }

    function _proveExecute(
        address account_,
        uint64 index,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        uint64 upgradeNonce
    ) internal returns (bytes memory) {
        AccountLogic target = AccountLogic(payable(account_));
        bytes32 sighash = Encoding.executeSighash(
            block.chainid,
            account_,
            target.pendingImplementation(),
            target.pendingCodeHash(),
            address(target.pendingVerifier()),
            target.pendingVerifierCodeHash(),
            target.pendingCitedBlock(),
            bytes32(root),
            upgradeNonce,
            APPROVAL
        );
        return _provePrivate(account_, index, policy_, keys, root, sighash, 1);
    }

    function _proveUpgradeFlag(
        address account_,
        uint64 index,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        uint64 upgradeNonce,
        uint256 pendingExpiry,
        bool isUpdate
    ) internal returns (bytes memory) {
        bytes32 sighash = Encoding.scheduleSighash(
            block.chainid,
            account_,
            address(logicV2),
            address(logicV2).codehash,
            address(v2),
            address(v2).codehash,
            bytes32(root),
            upgradeNonce,
            APPROVAL,
            pendingExpiry
        );
        return _provePrivate(account_, index, policy_, keys, root, sighash, isUpdate ? 1 : 0);
    }

    function _proveSpend(
        address account_,
        uint64 index,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        bytes32 sighash
    ) internal returns (bytes memory) {
        return _provePrivate(account_, index, policy_, keys, root, sighash, 0);
    }

    function _provePrivate(
        address account_,
        uint64 index,
        bytes memory policy_,
        bytes[] memory keys,
        uint256 root,
        bytes32 sighash,
        uint256 isUpdate
    ) internal returns (bytes memory) {
        bytes32 sender = Encoding.senderCommitment(block.chainid, account_);
        bytes32 stored = store.policyCommitments(policyKey);
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(Encoding.salt(secret, index)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy_),
            '","stored":"', vm.toString(stored),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(root)),
            '","senderPolicyHash":"', vm.toString(_sph(index)),
            '","policyKeyPublic":"', vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(policyVerifierId),
            '","senderPolicyPresent":1,"publicPath":0,"isUpdate":', vm.toString(isUpdate),
            ',"recovery":0,"authUsed":[1,1,0],"authSig":', _signRole(keys, sender, sighash),
            ',"treeOps":', _treeOps(),
            "}"
        );
        return _prove(req);
    }

    function _proveUpdate(
        bytes memory currentPolicy,
        bytes[] memory keys,
        bytes32 sender,
        bytes32 sighash,
        bytes32 stored
    ) internal returns (bytes memory) {
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(bytes32(0)),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(currentPolicy),
            '","stored":"', vm.toString(stored),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(0)),
            '","senderPolicyHash":"', vm.toString(bytes32(0)),
            '","policyKeyPublic":"', vm.toString(policyKey),
            '","policyHashPublic":"', vm.toString(stored),
            '","verifierId":"', vm.toString(policyVerifierId),
            '","senderPolicyPresent":0,"publicPath":1,"isUpdate":1,"recovery":0',
            ',"authUsed":[1,1,0],"authSig":', _signRole(keys, sender, sighash),
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function _treeOps() internal view returns (string memory) {
        if (bytes(ops).length != 0) return string.concat("[", ops, "]");
        bytes32 stored = store.policyCommitments(policyKey);
        if (stored == bytes32(0)) return "[]";
        return string.concat('[{"key":"', vm.toString(policyKey), '","value":"', vm.toString(stored), '"}]');
    }

    function _prove(string memory req) internal returns (bytes memory) {
        string memory path = string.concat("cache/prove-", vm.toString(keccak256(bytes(req))), ".json");
        vm.writeFile(path, req);
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/prove-ffi.sh";
        cmd[1] = path;
        return vm.parseJsonBytes(string(vm.ffi(cmd)), ".proofHex");
    }

    function _signRole(bytes[] memory keys, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory out = "[";
        for (uint256 i = 0; i < 3; i++) {
            if (i > 0) out = string.concat(out, ",");
            if (i < 2) {
                out = string.concat(out, '"', _sign(keys[i], sender, sighash), '"');
            } else {
                out = string.concat(out, '""');
            }
        }
        return string.concat(out, "]");
    }

    function _sign(bytes memory key, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory body = string.concat(
            '{"secret":"', vm.toString(key),
            '","sender":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '"}'
        );
        string memory path = string.concat("cache/sign-", vm.toString(keccak256(bytes(body))), ".json");
        vm.writeFile(path, body);
        string[] memory cmd = new string[](3);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "sign";
        cmd[2] = path;
        return vm.parseJsonString(string(vm.ffi(cmd)), ".signature");
    }

    function _loadKeys() internal {
        for (uint256 i = 0; i < 3; i++) spendSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) updateSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) guardianSecrets.push(_keygen());
    }

    function _keygen() internal returns (bytes memory) {
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "keygen";
        string memory json = string(vm.ffi(cmd));
        pubs.push(vm.parseJsonBytes(json, ".public"));
        return vm.parseJsonBytes(json, ".secret");
    }

    function _policy(bytes32 verifierId) internal view returns (bytes memory) {
        return _policyWithKeys(verifierId);
    }

    function _policyWithKeys(bytes32 verifierId) internal view returns (bytes memory out) {
        out = new bytes(328);
        out[0] = 0x01;
        out[1] = 0x01;
        out[2] = 0x02;
        out[3] = 0x02;
        out[4] = 0x02;
        out[5] = 0x03;
        out[6] = 0x03;
        out[7] = 0x03;
        for (uint256 i = 0; i < 9; i++) {
            bytes memory key = pubs[i];
            for (uint256 j = 0; j < 32; j++) out[8 + i * 32 + j] = key[j];
        }
        for (uint256 j = 0; j < 32; j++) out[296 + j] = verifierId[j];
    }

    function _copy(bytes[] memory keys) internal pure returns (bytes[] memory out) {
        out = new bytes[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) out[i] = keys[i];
    }

    function _sph(uint64 index) internal view returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }

    function _repeat() internal pure returns (uint256) {
        return 0x0101010101010101010101010101010101010101010101010101010101010101;
    }
}
