// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {UpgradeGuardTest, LevelVerifier} from "./UpgradeGuard.t.sol";
import {AccountLogic} from "../contracts/AccountLogic.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

/// @notice Root timing over many blocks, with a mock verifier. No proving key needed.
/// Real proofs for the same cases are in UpgradeProof.t.sol.
/// Run the fuzz test with --gas-limit 1000000000000.
contract UpgradeRootRuleTest is UpgradeGuardTest {
    uint256 n;
    function _set(bytes32 key) internal {
        bytes32 next = bytes32(uint256(0xB0B00) + ++n);
        uint32 low = key == bytes32(uint256(0xA11CE)) && store.leafIndexPlusOne(bytes32(uint256(9))) != 0 ? 1 : 0;
        v1.bind(Encoding.updateSighash(block.chainid, address(store), key, store.nonces(key), next), 1);
        store.set(key, next, low, hex"01");
    }
    function _stranger() internal { _set(bytes32(uint256(9))); }
    function _rotate() internal { _set(bytes32(uint256(0xA11CE))); }
    function _exec(uint256 r) internal returns (bool ok) {
        bytes32 h = _executeHash(account, r, APPROVAL);
        v1.bind(h, 1); v2.bind(h, 1);
        try account.executeUpgrade(r, APPROVAL, hex"01", hex"01") { ok = true; } catch {}
    }
    function _trySchedule(uint256 r) internal returns (bool ok) {
        v1.bind(_scheduleHash(address(account), r, account.upgradeNonce()), 1);
        try account.scheduleUpgrade(address(logicV2), v2, r, APPROVAL, block.number + 200, hex"01") { ok = true; } catch {}
    }

    // Proof cites the root of the previous block; a stranger updates once per block.
    function test_rule_spam_execute() public {
        _schedule(account, store.currentRoot());
        uint256 s = account.pendingCitedBlock();
        uint256 done;
        for (uint256 b = s + 65; b <= account.pendingExpiryBlock() && done == 0; b++) {
            uint256 r = store.currentRoot();
            vm.roll(b);
            _stranger();
            if (_exec(r)) { done = b - s; break; }
        }
        assertEq(done, 65);
    }
    function test_rule_spam_schedule() public {
        bool ok;
        for (uint256 i; i < 50 && !ok; i++) {
            uint256 r = store.currentRoot();
            vm.roll(block.number + 1);
            _stranger();
            ok = _trySchedule(r);
        }
        assertTrue(ok);
    }
    // Old policy = can prove any root from before the rotation. Try them all in every block.
    function _attack(uint256 mask, uint256 rot) internal returns (uint256 at) {
        uint256[] memory roots = new uint256[](260);
        uint256 k;
        _schedule(account, store.currentRoot());
        uint256 s = account.pendingCitedBlock();
        roots[k++] = store.currentRoot();
        for (uint256 d = 0; d <= 199; d++) {
            vm.roll(s + d);
            if (d == rot) _rotate();
            if (d < 130 && (mask >> d) & 1 == 1) { _stranger(); if (d < rot) roots[k++] = store.currentRoot(); }
            if (d > 64 && d >= rot) for (uint256 i; i < k; i++) if (_exec(roots[i])) return d;
        }
    }
    /// forge-config: default.fuzz.runs = 50
    function testFuzz_rule_rotationInWindow_blocks(uint256 mask, uint256 rot) public {
        assertEq(_attack(mask, bound(rot, 0, 64)), 0);
    }
    function test_rule_rotateAfterWindow() public {
        assertEq(_attack(2, 65), 65);
    }
    // Owner rotated; the old key still cites a pre-rotation root.
    function test_rule_oldKeyAfterRotation() public {
        uint256 old = store.currentRoot();
        vm.roll(block.number + 1); _rotate();
        vm.roll(block.number + 64);
        bool ok = _trySchedule(old);
        assertTrue(ok);
        if (ok) { uint256 s = block.number; for (uint256 d = 1; d < 200; d++) { vm.roll(s + d); assertFalse(_exec(old)); } }
    }
}
